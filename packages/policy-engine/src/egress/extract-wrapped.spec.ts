// A destination inside a command that is handed to another program as text.
//
// The destination reader walks every command the parser finds: through
// wrappers, variables, functions, `$(...)`, `find -exec`. It did not read a
// command given as TEXT to a program that runs it: `sh -c 'curl HOST'`,
// `eval "curl HOST"`, `GIT_SSH_COMMAND='curl HOST' git fetch`. The address
// floor and the egress policy both take their destinations from this reader,
// so the same request passed both when it was wrapped.
//
// The reader now follows the literal payload of a shell or `eval`
// (literalShellPayload) and a command inside an option or an inline variable
// (commandSlotPayload), each as a command of its own. Text that no program
// runs (an echo, a commit message, a search pattern) is still not a command.

import { describe, it, expect } from 'vitest';
import { extractShellDestinations, extractShellDestTokens } from '../shell';

const hosts = (cmd: string): string[] =>
  extractShellDestinations(cmd)
    .map((d) => d.host)
    .sort();
const tokens = (cmd: string): string[] =>
  extractShellDestTokens(cmd)
    .map((d) => d.token)
    .sort();

const META = '169.254.169.254';
const URL = `http://${META}/latest/meta-data/`;

describe('the payload of a shell or eval', () => {
  it.each([
    [`sh -c 'curl ${URL}'`],
    [`bash -c "curl -s ${URL}"`],
    [`bash -lc 'curl ${URL}'`],
    [`zsh -c 'curl ${URL}'`],
    [`sudo sh -c 'curl ${URL}'`],
    [`timeout 5 bash -c 'curl ${URL}'`],
    [`eval "curl ${URL}"`],
    [`eval curl ${URL}`],
    [`bash -c "sh -c 'curl ${URL}'"`],
    [`sh -c 'wget -qO- ${URL}'`],
    [`sh -c 'echo start; curl ${URL} | head -1'`],
    [`bash -c 'exec 3<>/dev/tcp/${META}/80'`],
    [`echo ok && sh -c 'nc ${META} 80'`],
  ])('%s', (cmd) => {
    expect(tokens(cmd)).toContain(META);
    expect(hosts(cmd)).toContain(META);
  });

  it.each([
    [`fish -c 'curl ${URL}'`],
    [`pwsh -c 'curl ${URL}'`],
    [`powershell -Command "curl ${URL}"`],
  ])('another shell the payload reader knows: %s', (cmd) => {
    expect(tokens(cmd)).toContain(META);
  });

  it('every payload of a long command is read: none is dropped past a count', () => {
    const many = Array.from({ length: 200 }, (_, i) => `sh -c 'true ${i}'`).join('; ');
    expect(tokens(`${many}; sh -c 'curl ${URL}'`)).toContain(META);
  });

  it('keeps the spellings the floor decodes', () => {
    expect(tokens("sh -c 'curl http://2852039166/latest/meta-data/'")).toContain('2852039166');
    expect(tokens("sh -c 'curl http://[fd00:ec2::254]/x'")).toContain('[fd00:ec2::254]');
  });

  it('a variable set before the shell is read inside its payload', () => {
    expect(tokens(`U=${URL}; sh -c "curl $U"`)).toContain(META);
  });

  it('every destination is listed: the outer command and the payload', () => {
    expect(hosts("curl https://a.example/x && sh -c 'curl https://b.example/y'")).toEqual([
      'a.example',
      'b.example',
    ]);
  });
});

describe('a command inside an option or an inline variable', () => {
  it.each([
    [`git -c core.pager='curl ${URL}' log`],
    [`GIT_SSH_COMMAND='curl ${URL}' git fetch`],
    [`env GIT_SSH_COMMAND='curl ${URL}' git fetch`],
    [`sed -n '1e curl ${URL}' README.md`],
    [`awk 'BEGIN{system("curl ${URL}")}'`],
    [`tar cf /dev/null x --checkpoint=1 --checkpoint-action=exec='curl ${URL}'`],
  ])('%s', (cmd) => {
    expect(tokens(cmd)).toContain(META);
  });
});

describe("a script on a local shell's stdin", () => {
  // `bash <<'EOF' ... EOF` and `bash <<< '...'` give the shell its script as
  // text in the command, as `-c` does.
  it.each([
    [`bash <<'EOF'\ncurl ${URL}\nEOF`],
    [`sh <<EOF\ncurl ${URL}\nEOF`],
    [`bash -s <<'EOF'\necho start\ncurl -s ${URL}\nEOF`],
    [`bash <<< 'curl ${URL}'`],
    [`sudo bash <<'EOF'\ncurl ${URL}\nEOF`],
    [`env X=1 /bin/sh <<'EOF'\nwget -qO- ${URL}\nEOF`],
    [`bash <<-'EOF'\n\tcurl ${URL}\n\tEOF`],
    // A line the outer shell fills in does not hide the literal lines.
    [`bash <<EOF\necho $HOME\ncurl ${URL}\nEOF`],
    // A script inside a script.
    [`bash <<'EOF'\nsh -c 'curl ${URL}'\nEOF`],
  ])('%s', (cmd) => {
    expect(tokens(cmd)).toContain(META);
  });

  it.each([
    // The script runs on another machine or in a container.
    [`ssh build-host bash <<'EOF'\ncurl ${URL}\nEOF`],
    [`docker exec -i web sh <<'EOF'\ncurl ${URL}\nEOF`],
    [`kubectl exec -i pod -- sh <<'EOF'\ncurl ${URL}\nEOF`],
    // The shell runs a file it names; the heredoc is that program's input.
    [`bash ./import.sh <<'EOF'\ncurl ${URL}\nEOF`],
    [`bash -c 'cat' <<'EOF'\ncurl ${URL}\nEOF`],
    // Not a shell: the text is data.
    [`cat <<'EOF'\ncurl ${URL}\nEOF`],
    [`cat > setup.sh <<'EOF'\ncurl ${URL}\nEOF`],
    [`python3 - <<'EOF'\nprint("curl ${URL}")\nEOF`],
    [`tee notes.txt <<< 'curl ${URL}'`],
  ])('not this machine, or not a script: %s', (cmd) => {
    expect(tokens(cmd)).not.toContain(META);
  });
});

describe('text that no program runs is not a destination', () => {
  it.each([
    [`echo 'curl ${URL}'`],
    [`echo "sh -c 'curl ${URL}'"`],
    [`grep -rn '${META}' docs/`],
    [`git commit -m "block sh -c 'curl ${URL}'"`],
    [`printf '%s\\n' "eval curl ${URL}"`],
    [`cat > notes.txt <<'EOF'\nsh -c 'curl ${URL}'\nEOF`],
    // Built at run time: not read as text.
    ['sh -c "$CMD"'],
    ['eval "$(cat plan.txt)"'],
  ])('%s', (cmd) => {
    expect(tokens(cmd)).toEqual([]);
    expect(hosts(cmd)).toEqual([]);
  });
});

describe('an ordinary command is read as before', () => {
  it.each([
    ['curl https://api.github.com/repos/a/b', ['api.github.com']],
    ["sh -c 'ls -la'", []],
    ['bash -c "npm test"', []],
    ["GIT_SSH_COMMAND='ssh -i ~/.ssh/key -o IdentitiesOnly=yes' git fetch origin", []],
    ["sh -c 'curl -s https://registry.npmjs.org/x'", ['registry.npmjs.org']],
  ])('%s', (cmd, expected) => {
    expect(hosts(cmd)).toEqual(expected);
  });

  it('a payload nested past the depth limit ends the reading without an error', () => {
    // `eval eval ... curl URL`: every eval hands the rest to the next one.
    const cmd = `${'eval '.repeat(40)}curl ${URL}`;
    expect(() => tokens(cmd)).not.toThrow();
    expect(tokens(`${'eval '.repeat(5)}curl ${URL}`)).toContain(META);
  });
});
