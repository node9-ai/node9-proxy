import { describe, it, expect } from 'vitest';
import { commandSlotPayload, commandReadings, parseShared, resolveWordLiteral } from './index';

// ─────────────────────────────────────────────────────────────────────────────
// A COMMAND INSIDE AN OPTION OR A VARIABLE IS A COMMAND
//
// `sh -c 'rm -rf src'` is read as the `rm -rf src` it runs. A few utilities run
// a command they are handed the same way, through an option or an environment
// variable, and that command was never read:
//
//   git -c core.pager='CMD' log          GIT_SSH_COMMAND='CMD' git fetch
//   sort --compress-program=CMD          PAGER='CMD' git -p log
//   tar --checkpoint-action=exec=CMD     sed '1e CMD' file
//   tar --to-command=CMD                 awk 'BEGIN{system("CMD")}'
//
// commandSlotPayload names those commands. Every tier that reads an `sh -c`
// payload reads them too, in addition to the command itself, so a slot is
// stopped only when the same command written plainly is stopped.
// ─────────────────────────────────────────────────────────────────────────────

/** The slot payload of the first simple command of `command`. */
function slots(command: string): string | null {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const call = (parseShared(command) as any).Stmts[0].Cmd;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const words = (call.Args ?? []).map((a: any) => resolveWordLiteral(a));
  return commandSlotPayload(words, call.Assigns ?? []);
}

describe('commandSlotPayload: an option whose value is a command', () => {
  it.each([
    ["git -c core.pager='rm -rf src' log", 'rm -rf src'],
    ["git -c pager.log='cat .env' log", 'cat .env'],
    ["git -C repo -c core.editor='touch x' commit", 'touch x'],
    ["git -c sequence.editor='sed -i d' rebase -i HEAD~2", 'sed -i d'],
    ["git -c core.sshCommand='ssh -i key' fetch", 'ssh -i key'],
    ["git -c diff.external='sh x.sh' diff", 'sh x.sh'],
    ["git -c core.fsmonitor='./hook.sh' status", './hook.sh'],
    ["sort --compress-program='rm -rf src' README.md", 'rm -rf src'],
    ['sort --compress-program gzip big.txt', 'gzip'],
    [
      "tar cf /dev/null README.md --checkpoint=1 --checkpoint-action=exec='rm -rf src'",
      'rm -rf src',
    ],
    ["tar xf a.tar --to-command='sh -c cat'", 'sh -c cat'],
    ["tar cf a.tar --use-compress-program='zstd -T0' src", 'zstd -T0'],
    ["tar -I 'zstd -19' -cf a.tar src", 'zstd -19'],
    ["sed -n '1e cat .env' README.md", 'cat .env'],
    ["sed '1e git reset --hard' README.md", 'git reset --hard'],
    ["sed -e 's/a/b/' -e '$e date' f.txt", 'date'],
    ["sed --expression='e id' f.txt", 'id'],
    // The e flag of a substitution runs the replacement as a command.
    ["sed 's/.*/rm -rf src/e' README.md", 'rm -rf src'],
    ["sed -n '1s|^.*$|cat .env|ep' README.md", 'cat .env'],
    // A shell alias defined on the command line and then called.
    ["git -c alias.z='!rm -rf src' z", 'rm -rf src'],
    ['awk \'BEGIN{system("rm -rf src")}\'', 'rm -rf src'],
    ['awk -F: \'{ system("echo " $1) ; system("date") }\' f', 'date'],
    ['sudo git -c core.pager="rm -rf src" log', 'rm -rf src'],
  ])('%s', (command, payload) => {
    expect(slots(command)).toBe(payload);
  });
});

describe('commandSlotPayload: an environment variable whose value is a command', () => {
  it.each([
    ["GIT_SSH_COMMAND='rm -rf src' git fetch", 'rm -rf src'],
    ["PAGER='cat .env' git -p log", 'cat .env'],
    ["GIT_PAGER='less -R' git log", 'less -R'],
    ['GIT_EDITOR=true git rebase --continue', 'true'],
    ["GIT_SEQUENCE_EDITOR='sed -i d' git rebase -i HEAD~3", 'sed -i d'],
    ['EDITOR=vim git commit', 'vim'],
    ['VISUAL="code --wait" git commit', 'code --wait'],
    ["GIT_EXTERNAL_DIFF='sh d.sh' git diff", 'sh d.sh'],
    ["env GIT_SSH_COMMAND='rm -rf src' git fetch", 'rm -rf src'],
    ["env -i PAGER='cat .env' git -p log", 'cat .env'],
    // Carried by a wrapper: read once.
    ["env GIT_SSH_COMMAND='tee x' git fetch", 'tee x'],
  ])('%s', (command, payload) => {
    expect(slots(command)).toBe(payload);
  });

  it('a startup file named for a shell is sourced before its code', () => {
    expect(slots("BASH_ENV=.env bash -c 'env'")).toBe('. .env\nenv');
    expect(slots('BASH_ENV=.env bash -c true')).toBe('. .env\ntrue');
    expect(slots('BASH_ENV=./rc bash script.sh')).toBe('. ./rc');
    // Not bash: the variable is only a variable. `ENV` is read by an
    // interactive shell only, and is a common application setting.
    expect(slots('BASH_ENV=.env node app.js')).toBeNull();
    expect(slots('ENV=production bash deploy.sh')).toBeNull();
    expect(slots('ENV=./rc sh -c true')).toBeNull();
  });
});

describe('commandSlotPayload: nothing to read', () => {
  it.each([
    ['git log --oneline'],
    ['git -c user.name=x commit -m y'],
    ['git -c core.pager=false log'],
    ['git -c pager.log=true log'],
    ['git commit -m "core.pager=rm -rf src"'],
    ['git log -c core.pager=x'],
    ['sort -u names.txt'],
    ['tar czf a.tgz src'],
    ['tar xf a.tar -C out'],
    ["sed 's/e /E /' f.txt"],
    ["sed -n '/error/p' log.txt"],
    ["sed 's/one; else two/x/' f.txt"],
    ["sed 's/alpha/beta/g' f.txt"],
    ["sed 's/name/value/' f.txt"],
    ["sed -E 's/(a)(b)/\\2\\1/ge' f.txt"],
    ['git -c alias.st=status st'],
    ["awk '{print $1}' f.txt"],
    ["awk '/system/ {print}' f.txt"],
    ['FOO=bar git status'],
    ['NODE_ENV=test npm test'],
    ['echo GIT_SSH_COMMAND=x'],
    ['ls -la'],
  ])('%s', (command) => {
    expect(slots(command)).toBeNull();
  });

  it('a value built at run time is not read as text', () => {
    expect(slots('git -c core.pager="$P" log')).toBeNull();
    expect(slots('GIT_SSH_COMMAND="$CMD" git fetch')).toBeNull();
    expect(slots('awk "BEGIN{system(\\"$X\\")}"')).toBeNull();
  });
});

describe('the readings a rule is tested against hold the slot commands', () => {
  it.each([
    ["git -c core.pager='rm -rf src' log", 'rm -rf src'],
    ["GIT_SSH_COMMAND='rm -rf src' git fetch", 'rm -rf src'],
    ["sed '1e git reset --hard' README.md", 'git reset --hard'],
    ['awk \'BEGIN{system("rm -rf src")}\'', 'rm -rf src'],
    ['echo hi && sort --compress-program="rm -rf src" f', 'rm -rf src'],
  ])('%s', (command, payload) => {
    expect(commandReadings(command)).toContain(payload);
  });

  it('find -delete reads as a delete of its start points', () => {
    expect(commandReadings('find src -delete')).toContain('rm src');
    expect(commandReadings("find src lib -name '*.tmp' -delete")).toContain('rm src lib');
    expect(commandReadings('find . -type f -name "*.pyc" -delete')).toContain('rm .');
    expect(commandReadings('find -delete')).toContain('rm .');
    // An argument of the command -exec runs is not find's action.
    expect(commandReadings("find . -name '*.bak' -exec tool -delete {} \\;")).not.toContain('rm .');
    // A test named -delete is not the action.
    expect(commandReadings('find . -name -delete')).toEqual(['find . -name -delete']);
    expect(commandReadings('find src -type f')).toEqual(['find src -type f']);
  });

  it('an ordinary command keeps one reading', () => {
    expect(commandReadings('git log --oneline')).toEqual(['git log --oneline']);
    expect(commandReadings("sed -n '/error/p' log.txt")).toHaveLength(1);
  });
});
