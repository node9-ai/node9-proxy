// runView: the command as a rule about what runs reads it (fw#536). The text a
// text-only program prints, searches for or stores is blanked; everything else
// is left exactly as written, and a command that can run text somewhere else
// is not touched at all.
import { describe, it, expect } from 'vitest';
import { runView } from './index';

describe('runView blanks the text of text-only programs', () => {
  it.each([
    ["grep -rn 'drop table' docs | head -3", 'grep "" "" "" | head -3'],
    ['echo done "all good" plain', 'echo "" "" ""'],
    [
      "cat > n.md <<'EOF'\nline one\nline two\nEOF\nnpx vitest run a",
      "cat > n.md <<'EOF'\nEOF\nnpx vitest run a",
    ],
    ["tee n.md <<-'EOF'\n\tline\n\tEOF", "tee n.md <<-'EOF'\nEOF"],
    ["cat > a <<'A' 2> b <<'B'\none\nA\ntwo\nB\nls", "cat > a <<'A' 2> b <<'B'\nA\nB\nls"],
    ["cat <<< 'some text' > f", 'cat <<< "" > f'],
    ["npm test 2>&1 | grep -c 'x y' | tail -1", 'npm test 2>&1 | grep "" "" | tail -1'],
    ["echo 'a b' | npm test | grep 'x y'", 'echo \'a b\' | npm test | grep ""'],
    ["if true; then echo 'x y' > log; fi", 'if true; then echo "" > log; fi'],
  ])('%j', (command, view) => {
    expect(runView(command)).toBe(view);
  });

  it('keeps an argument with a variable or a substitution in it', () => {
    expect(runView('echo "home is $HOME" "$(id -u)" done')).toBe(
      'echo "home is $HOME" "$(id -u)" ""'
    );
  });

  it('keeps a heredoc the shell expands', () => {
    const command = 'cat > n.md <<EOF\nuser $(id -u)\nEOF';
    expect(runView(command)).toBe(command);
  });
});

describe('runView leaves the command as written', () => {
  it.each([
    ['a shell reads the output', "echo 'x y' | sh"],
    ['a later command is a shell', "cat > x.sh <<'EOF'\nls\nEOF\nbash x.sh"],
    ['a later command is a path', "cat > x.sh <<'EOF'\nls\nEOF\n./x.sh"],
    ['a remote executor', "echo 'x y' > f; ssh host uptime"],
    ['the text goes to a shell script', "cat > run.sh <<'EOF'\nls -la\nEOF"],
    ['the text goes to a shell startup file', "echo 'x y' >> ~/.zshrc"],
    ['a later stage writes a shell script', "echo 'x y' | sort | tee out.sh"],
    ['the text goes to a hook', "echo 'x y' > .husky/hooks/pre-push"],
    ['a later command is an interpreter', "cat > t.py <<'EOF'\nprint(1)\nEOF\npython3 t.py"],
    ['a later command is a script runner', "echo 'x y' > t.ts; npx tsx t.ts"],
    ['a shell named as an operand', "echo 'x y' > t.sh; nohup bash t.sh"],
    ['a function is defined', "f() { :; }; echo 'x y'"],
    ['a command word is a variable', "echo 'x y'; $run it"],
    ['a stage that is not a plain filter', "echo 'x y' | sed 's/x/y/'"],
    ['a wrapper before the program', "nohup echo 'x y'"],
    ['inside a command substitution', 'ls "$(echo \'x y\')"'],
    ['a program that is not text-only', "watch 'x y'"],
    ['ripgrep told to run a program', "rg --pre 'x y' pattern"],
    ['a block piped on', "{ echo 'x y'; } | awk '{print}'"],
    ['a command that does not parse', "echo 'x y"],
  ])('%s', (_name, command) => {
    expect(runView(command)).toBe(command);
  });
});
