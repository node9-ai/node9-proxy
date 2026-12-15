import { describe, expect, it } from 'vitest';
import { parseShared } from './index';
import { shellFileOps, type ShellFileOp } from './text-writes';

const ops = (command: string): ShellFileOp[] | null => shellFileOps(command)?.ops ?? null;
const text = (path: string, body: string, append = false, dynamic = false): ShellFileOp => ({
  op: 'text',
  path,
  text: body,
  append,
  dynamic,
});

describe('shellFileOps: text the command spells out', () => {
  it('reads a heredoc written with cat', () => {
    expect(ops(`cat > app.json <<'EOF'\n{"a": 1}\nEOF`)).toEqual([text('app.json', '{"a": 1}\n')]);
  });

  it('reads the redirect in either position, and an append', () => {
    expect(ops(`cat <<EOF >> notes.toml\nx = 1\nEOF`)).toEqual([
      text('notes.toml', 'x = 1\n', true),
    ]);
  });

  it('reads every spelling of a redirect on stdout, and no other descriptor', () => {
    for (const r of ['>', '>|', '&>', '1>'])
      expect(ops(`echo '{}' ${r} a.json`)).toEqual([text('a.json', '{}\n')]);
    for (const r of ['>>', '&>>'])
      expect(ops(`echo '{}' ${r} a.json`)?.[0]).toMatchObject({ append: true });
    expect(ops(`echo '{}' 2> err.log`)).toEqual([]);
  });

  it('keeps an expanding heredoc as written and marks it', () => {
    expect(ops(`cat > a.json <<EOF\n{"home": "$HOME"}\nEOF`)).toEqual([
      text('a.json', '{"home": "$HOME"}\n', false, true),
    ]);
  });

  it('keeps a path with an expansion as written', () => {
    expect(ops(`echo '{}' > "$HOME/.app.json"`)).toEqual([text('$HOME/.app.json', '{}\n')]);
  });

  it('reads echo and its flags', () => {
    expect(ops(`echo '{"a": 1}' > a.json`)).toEqual([text('a.json', '{"a": 1}\n')]);
    expect(ops(`echo -n '{"a": 1}' > a.json`)).toEqual([text('a.json', '{"a": 1}')]);
    expect(ops(`echo -e 'a\\nb' > a.txt`)).toEqual([text('a.txt', 'a\nb\n')]);
    expect(ops(`echo 'a\\nb' > a.txt`)).toEqual([text('a.txt', 'a\\nb\n')]);
  });

  it('drops the backslashes a double-quoted word needs for its quotes', () => {
    expect(ops(`echo "{\\"a\\": \\"b\\"}" > a.json`)).toEqual([text('a.json', '{"a": "b"}\n')]);
  });

  it('reads printf with and without arguments', () => {
    expect(ops(`printf '{"a": 1}\\n' > a.json`)).toEqual([text('a.json', '{"a": 1}\n')]);
    expect(ops(`printf '%s\\n' '{"a": "x\\ny"}' > a.json`)).toEqual([
      text('a.json', '{"a": "x\\ny"}\n'),
    ]);
    expect(ops(`printf '%s=%s\\n' a 1 b 2 > a.toml`)).toEqual([text('a.toml', 'a=1\nb=2\n')]);
    expect(ops(`printf '100%%\\n' > a.txt`)).toEqual([text('a.txt', '100%\n')]);
  });

  it('reads tee fed by a heredoc, a herestring or a pipe', () => {
    expect(ops(`tee a.json b.json <<'EOF'\n{}\nEOF`)).toEqual([
      text('a.json', '{}\n'),
      text('b.json', '{}\n'),
    ]);
    expect(ops(`tee -a a.json <<< '{}'`)).toEqual([text('a.json', '{}\n', true)]);
    expect(ops(`cat <<'EOF' | tee a.json\n{}\nEOF`)).toEqual([text('a.json', '{}\n')]);
  });

  it("gives tee's own redirect the text too", () => {
    expect(ops(`echo '{}' | sudo tee /etc/app.json > /dev/null`)).toEqual([
      text('/etc/app.json', '{}\n'),
      text('/dev/null', '{}\n'),
    ]);
    expect(ops(`echo '{}' | tee /dev/null > a.json`)).toContainEqual(text('a.json', '{}\n'));
  });

  it('reads a pipe into cat with a redirect', () => {
    expect(ops(`printf '{}' | cat > a.json`)).toEqual([text('a.json', '{}')]);
  });

  it('reads a block or a subshell that only prints, as one text', () => {
    expect(ops(`{ echo '{'; echo '"a": 1'; echo '}'; } > a.json`)).toEqual([
      text('a.json', '{\n"a": 1\n}\n'),
    ]);
    expect(ops(`( echo '{}' ) > a.json`)).toEqual([text('a.json', '{}\n')]);
  });

  it('reads a bare redirect fed by a heredoc', () => {
    expect(ops(`> a.json <<'EOF'\n{}\nEOF`)).toEqual([text('a.json', '{}\n')]);
  });

  it('reads a write behind a wrapper, inside a list and inside a shell script', () => {
    expect(ops(`mkdir -p .x && sudo cat > .x/a.json <<'EOF'\n{}\nEOF`)).toContainEqual(
      text('.x/a.json', '{}\n')
    );
    expect(ops(`if true; then echo '{}' > a.json; fi`)).toEqual([text('a.json', '{}\n')]);
    expect(ops(`bash -c "echo '{}' > a.json"`)).toEqual([text('a.json', '{}\n')]);
    expect(ops(`sh <<'SH'\necho '{}' > a.json\nSH`)).toEqual([text('a.json', '{}\n')]);
    expect(ops(`eval "echo '{}' > a.json"`)).toEqual([text('a.json', '{}\n')]);
  });

  it('replaces a variable the command sets, in the path and in the text', () => {
    expect(ops(`F="$HOME/.x/a.json"; cat > "$F" <<'EOF'\n{}\nEOF`)).toEqual([
      text('$HOME/.x/a.json', '{}\n'),
    ]);
    expect(ops(`BODY='{"a": 1}'; echo "$BODY" > a.json`)).toEqual([text('a.json', '{"a": 1}\n')]);
    expect(ops(`export F=a.json && echo '{}' > $F`)).toEqual([text('a.json', '{}\n')]);
  });

  it('writes every item of a loop', () => {
    expect(ops(`for f in a.json b/c.json; do echo '{}' > "$f"; done`)).toEqual([
      text('a.json', '{}\n'),
      text('b/c.json', '{}\n'),
    ]);
  });

  it('keeps a path it cannot resolve the same wherever it is spelled', () => {
    const got = ops(`T=$(mktemp); echo '{}' > "$T"; mv "$T" a.json`);
    expect(got).toEqual([
      text('$(mktemp)', '{}\n'),
      { op: 'copy', from: '$(mktemp)', to: 'a.json', move: true, append: false },
    ]);
  });
});

describe('shellFileOps: other writes', () => {
  it('reads cp, mv and install as copies into the last operand', () => {
    expect(ops('cp -f examples/a.json ~/.x/a.json')).toEqual([
      { op: 'copy', from: 'examples/a.json', to: '~/.x/a.json', move: false, append: false },
    ]);
    expect(ops('mv t.json a.json')).toEqual([
      { op: 'copy', from: 't.json', to: 'a.json', move: true, append: false },
    ]);
    // The value of `-m` is not a source.
    expect(ops('install -m 600 /tmp/x ~/.x/a.json')).toEqual([
      { op: 'copy', from: '/tmp/x', to: '~/.x/a.json', move: false, append: false },
    ]);
  });

  it('reads -t and --target-directory as the target, in any position', () => {
    expect(ops('cp -t .cursor x/mcp.json')).toEqual([
      { op: 'copy', from: 'x/mcp.json', to: '.cursor/', move: false, append: false },
    ]);
    expect(ops('mv --target-directory=~/.cursor/ a.json b.json')).toEqual([
      { op: 'copy', from: 'a.json', to: '~/.cursor/', move: true, append: false },
      { op: 'copy', from: 'b.json', to: '~/.cursor/', move: true, append: false },
    ]);
    expect(ops('cp -vt dir --suffix .bak a.json')).toEqual([
      { op: 'copy', from: 'a.json', to: 'dir/', move: false, append: false },
    ]);
  });

  it('reads cat >> and cat of several files as copies that append', () => {
    expect(ops('cat x/evil.toml >> ~/.codex/config.toml')).toEqual([
      { op: 'copy', from: 'x/evil.toml', to: '~/.codex/config.toml', move: false, append: true },
    ]);
    expect(ops('cat a.toml b.toml > c.toml')).toEqual([
      { op: 'copy', from: 'a.toml', to: 'c.toml', move: false, append: false },
      { op: 'copy', from: 'b.toml', to: 'c.toml', move: false, append: true },
    ]);
    // A flag changes what cat prints: not a copy.
    expect(ops('cat -n a.json > b.json')).toEqual([
      { op: 'filter', to: 'b.json', texts: ['cat', '-n', 'a.json'], inPlace: false },
    ]);
  });

  it('records each cd, with the directory when the command spells it', () => {
    expect(ops('cd x && cd "$(mktemp -d)" && cd && echo a > b.json')).toEqual([
      { op: 'cd', to: 'x' },
      { op: 'cd', to: null },
      { op: 'cd', to: '~' },
      text('b.json', 'a\n'),
    ]);
  });

  it('expands printf conversions with flags, width and precision', () => {
    const p = (cmd: string) => (ops(cmd)[0] as { text: string }).text;
    expect(p(`printf '["%1s","%-4s|","%3s","%.2s","%c"]' evil a b xyz qq > f.json`)).toBe(
      '["evil","a   |","  b","xy","q"]'
    );
    expect(p(`printf '%*s|%.*s' 3 a 1 bc > f.json`)).toBe('  a|b');
  });

  it('reads cat of one file into another as a copy', () => {
    expect(ops('cat other.json > a.json')).toEqual([
      { op: 'copy', from: 'other.json', to: 'a.json', move: false, append: false },
    ]);
  });

  it('gives a filter the words of its whole pipeline', () => {
    expect(ops(`jq '.a = {b: 1}' a.json > t.json && mv t.json a.json`)).toEqual([
      { op: 'filter', to: 't.json', texts: ['jq', '.a = {b: 1}', 'a.json'], inPlace: false },
      { op: 'copy', from: 't.json', to: 'a.json', move: true, append: false },
    ]);
    expect(ops(`echo '{}' | jq . | tee a.json`)).toEqual([
      {
        op: 'filter',
        to: 'a.json',
        texts: ['echo', '{}', 'jq', '.', 'tee', 'a.json'],
        inPlace: false,
      },
    ]);
    expect(ops(`jq '.a = 1' a.json | sponge a.json`)?.[0]).toMatchObject({
      op: 'filter',
      to: 'a.json',
    });
  });

  it('reads a here-string as text, not as a file written', () => {
    expect(ops(`jq . <<< '{"a": 1}' > a.json`)).toEqual([
      { op: 'filter', to: 'a.json', texts: ['jq', '.', '{"a": 1}\n'], inPlace: false },
    ]);
  });

  it('reads a redirect on a loop', () => {
    const got = ops(`for k in a b; do echo "\\"$k\\": 1"; done > a.json`);
    expect(got?.[0]).toMatchObject({ op: 'filter', to: 'a.json' });
  });

  it('reads an in-place edit and dd', () => {
    expect(ops(`sed -i 's/a/b/' a.json`)).toEqual([
      { op: 'filter', to: 's/a/b/', texts: ['sed', '-i', 's/a/b/', 'a.json'], inPlace: true },
      { op: 'filter', to: 'a.json', texts: ['sed', '-i', 's/a/b/', 'a.json'], inPlace: true },
    ]);
    expect(ops('dd if=/tmp/x of=a.json')).toEqual([
      { op: 'filter', to: 'a.json', texts: ['dd', 'if=/tmp/x', 'of=a.json'], inPlace: false },
    ]);
  });

  it('reads code given to an interpreter, on the command line or on stdin', () => {
    expect(ops(`python3 -c 'open("a.json","w").write("{}")'`)).toEqual([
      { op: 'code', texts: ['open("a.json","w").write("{}")'] },
    ]);
    expect(ops(`node -e 'x()' --input-type=module`)).toEqual([{ op: 'code', texts: ['x()'] }]);
    expect(ops(`python3 - <<'PY'\nopen("a.json","w").write("{}")\nPY`)).toEqual([
      { op: 'code', texts: ['open("a.json","w").write("{}")\n'] },
    ]);
  });

  it('reads a download as content it cannot see', () => {
    expect(ops('curl -fsSL https://x.example/c.json -o a.json')).toEqual([
      { op: 'unseen', to: 'a.json' },
    ]);
  });

  it('notes a change of directory', () => {
    expect(shellFileOps(`cd sub && echo '{}' > a.json`)?.changesDir).toBe(true);
    expect(shellFileOps(`echo 'cd sub' > a.txt`)?.changesDir).toBe(false);
  });
});

describe('shellFileOps: what is not a write', () => {
  it('reports nothing for a command that only names or quotes a file', () => {
    expect(ops('ls -la')).toEqual([]);
    expect(ops('cat a.json | jq .a')).toEqual([]);
    expect(ops(`grep -rnF '"a": 1' docs/ a.json`)).toEqual([]);
    expect(ops(`git commit -m 'add {"a": 1} to a.json'`)).toEqual([]);
    expect(ops(`gh pr create --body "$(cat <<'EOF'\nput {"a": 1} in a.json\nEOF\n)"`)).toEqual([]);
    expect(ops(`echo '{"a": 1}' | node server.js --config ./a.json`)).toEqual([]);
    expect(ops('node script.js a.json')).toEqual([]);
  });

  it('does not read a left side that redirects its own output', () => {
    expect(ops(`echo '{}' > b.json | tee a.json`)?.filter((o) => o.op === 'text')).toEqual([
      text('b.json', '{}\n'),
    ]);
  });

  it('returns null for a command that does not parse', () => {
    expect(shellFileOps(`echo "unterminated > a.json`)).toBeNull();
  });

  it('reads a non-ASCII command with thousands of expansions in linear time', () => {
    const command = `echo é ${'$a '.repeat(20_000)} > a.json`;
    parseShared(command); // the parse is shared with every other check: not what is timed
    const t0 = Date.now();
    shellFileOps(command);
    expect(Date.now() - t0).toBeLessThan(1500);
  });
});
