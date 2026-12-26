// A command the shell parser rejects (node9Firewall#518). bash runs the
// statements before a bad expansion and the lines after it, and closes a
// heredoc at the end of the text; a rejected command used to be read by no
// gate. parseShared recovers the readable part, and the engine asks about a
// command read only in part.
import { analyzeGit } from './git';
import { afterEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import { beginAnalysisBudget, parseShared, parseSharedWhole, unreadSyntaxOf } from './index';
import { collectFileAccesses } from '../files/protected-access';
import { evaluatePolicy, type PolicyConfig } from '../policy';
import { configurableValues } from '../catalog-knobs';

const failed = (tree: unknown): boolean => typeof tree === 'symbol';
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const statements = (tree: any): number => tree.Stmts.length;
const context = { cwd: '/work', homeDirs: ['/home/u'] };
const reads = (command: string): string[] =>
  collectFileAccesses('Bash', { command }, context)
    .filter((a) => a.operation === 'read')
    .map((a) => a.path);

afterEach(() => {
  beginAnalysisBudget(null);
});

describe('a command that parses', () => {
  it('is untouched and carries no mark', () => {
    expect(statements(parseShared('echo a; echo b'))).toBe(2);
    expect(unreadSyntaxOf('echo a; echo b')).toBeNull();
  });
});

describe('an unclosed heredoc', () => {
  it.each([
    ['cat .env; cat <<EOF', 2],
    ['cat <<EOF\nline one\nline two', 1],
    ['bash <<EOF\ncat .env', 1],
    ["cat <<'EOF'\n$(not run)", 1],
    ['cat <<-EOF\n\tbody', 1],
    ['cat <<A; cat <<B\nbody', 2],
  ])('is closed at the end of the text, as bash does: %j', (command, count) => {
    const tree = parseShared(command);
    expect(failed(tree)).toBe(false);
    expect(statements(tree)).toBe(count);
    // Read whole: no question.
    expect(unreadSyntaxOf(command)).toBeNull();
  });

  it('reads the statements before it', () => {
    expect(reads('cat .env; cat <<EOF')).toContain('.env');
  });

  it('is not repaired when a later line holds the delimiter text', () => {
    // bash and the parser could disagree on where such a body ends.
    const command = 'cat <<EOF\nbody\n EOF trailing\ncat .env';
    parseShared(command);
    expect(unreadSyntaxOf(command)).not.toBeNull();
  });

  it.skipIf(process.platform === 'win32')(
    'matches bash: the text after an unclosed heredoc is its body, not commands',
    () => {
      for (const script of [
        'cat <<EOF\necho RAN',
        'cat <<EOF\nline\necho RAN',
        "cat <<'EOF'\necho RAN",
        'cat <<-EOF\n\techo RAN',
        'true; cat <<EOF\necho RAN',
      ]) {
        const r = spawnSync('bash', ['-c', script], { encoding: 'utf8' });
        expect(r.error).toBeUndefined();
        // bash prints the line as data: `echo RAN`, never a bare `RAN`.
        expect(r.stdout.split('\n')).not.toContain('RAN');
        expect(r.stdout).toContain('echo RAN');
        expect(unreadSyntaxOf(script) ?? (parseShared(script), unreadSyntaxOf(script))).toBeNull();
      }
    }
  );
});

describe('a bad construct after a command', () => {
  it.each([
    'cat .env; echo ${1x}',
    'cat .env; echo ${ x}',
    'cat .env; echo ${@:-${x}}${}',
    'cat .env && echo ${ x}',
    'cat .env | tee ${ x}',
    'cat .env\necho ${ x}',
  ])('the part before it is read, and the text counts as partly read: %j', (command) => {
    expect(failed(parseShared(command))).toBe(false);
    expect(unreadSyntaxOf(command)).not.toBeNull();
    expect(reads(command)).toContain('.env');
  });

  it('the lines after the bad line are read too', () => {
    const command = 'echo ${ x}\ncat .env';
    expect(statements(parseShared(command))).toBe(1);
    expect(reads(command)).toContain('.env');
    expect(unreadSyntaxOf(command)).not.toBeNull();
  });

  it('both sides of the bad line are read', () => {
    const command = 'cat a.txt\necho ${ x}\ncat b.txt';
    expect(statements(parseShared(command))).toBe(2);
    expect(reads(command)).toEqual(expect.arrayContaining(['a.txt', 'b.txt']));
  });

  it('positions in the tree are positions in the command, past a non-ASCII word', () => {
    const command = 'cat "né.txt"; cat tail.txt; echo ${ x}';
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const tree: any = parseShared(command);
    const bytes = Buffer.from(command, 'utf8');
    const second = tree.Stmts[1];
    expect(bytes.subarray(second.pos, second.end).toString('utf8')).toBe('cat tail.txt');
    expect(reads(command)).toEqual(expect.arrayContaining(['né.txt', 'tail.txt']));
  });

  it('finds the readable part above a long body the error sits under', () => {
    // 40 lines of an unclosed string after two complete statements: the cut
    // jumps to where the parser stopped, it does not walk the lines.
    const command = 'cat a.txt\ncat b.txt\necho "' + 'line\n'.repeat(40);
    // The lines of the string parse by themselves and are read as well:
    // bash runs none of this text, and a wider reading only adds caution.
    expect(failed(parseShared(command))).toBe(false);
    expect(reads(command)).toEqual(expect.arrayContaining(['a.txt', 'b.txt']));
  });

  it('reads a heredoc body as data when a later line is broken', () => {
    const command = "cat > notes.md <<'EOF'\ncat .env\nEOF\nfoo() {";
    expect(statements(parseShared(command))).toBe(1);
    expect(reads(command)).not.toContain('.env');
  });

  it('never cuts after a backslash-newline: bash joins the two lines', () => {
    const command = 'echo a \\\n${ x}';
    parseShared(command);
    // Nothing before the bad construct is a complete statement.
    expect(failed(parseSharedWhole(command))).toBe(true);
    expect(unreadSyntaxOf(command)).not.toBeNull();
  });

  it('the message is one bounded line with no position prefix', () => {
    const command = 'ls; echo ${ x}';
    parseShared(command);
    const message = unreadSyntaxOf(command)!;
    expect(message).not.toMatch(/^cmd:|\n/);
    expect(message.length).toBeLessThanOrEqual(120);
  });
});

describe('a command with no readable part', () => {
  it.each(['cat .e(n|x)v', 'echo "`foo(`"; cat .env', 'echo ${ x} | cat .env'])(
    'counts as partly read whatever was recovered: %j',
    (command) => {
      expect(unreadSyntaxOf(command)).not.toBeNull();
      expect(failed(parseSharedWhole(command))).toBe(true);
    }
  );
});

describe('what a caller is told', () => {
  it('unreadSyntaxOf answers for a text never parsed before, and again from the cache', () => {
    const command = 'cat .env; echo ${ cache}';
    const first = unreadSyntaxOf(command);
    expect(first).not.toBeNull();
    expect(unreadSyntaxOf(command)).toBe(first);
  });

  it('parseSharedWhole gives a partly read text as not parsed', () => {
    const command = 'ls; echo ${ whole}';
    expect(failed(parseShared(command))).toBe(false);
    expect(failed(parseSharedWhole(command))).toBe(true);
    expect(failed(parseSharedWhole('ls; echo ok'))).toBe(false);
  });
});

describe('limits', () => {
  it('gives up after 16 cuts, and the text still counts as partly read', () => {
    // 40 boundaries inside one unclosed brace group: no cut parses.
    const command = '{ ' + 'echo a; '.repeat(40) + 'echo ${ x}';
    expect(failed(parseShared(command))).toBe(true);
    expect(unreadSyntaxOf(command)).not.toBeNull();
  });

  it('past 64 KB only the heredoc repair is tried', () => {
    const big = 'echo ' + 'a'.repeat(70 * 1024);
    const broken = `${big}; echo \${ x}`;
    expect(failed(parseShared(broken))).toBe(true);
    expect(unreadSyntaxOf(broken)).not.toBeNull();
    const heredoc = `${big}; cat <<EOF`;
    expect(failed(parseShared(heredoc))).toBe(false);
    expect(unreadSyntaxOf(heredoc)).toBeNull();
  });

  it('a long line earlier in the process does not cost the next command its position', () => {
    // The parser reports no column after a line past 65,535 characters.
    parseShared('echo ' + 'b'.repeat(70 * 1024) + '; echo ${ x}');
    const command = 'cat .env; echo ${ after}';
    expect(failed(parseShared(command))).toBe(false);
    expect(reads(command)).toContain('.env');
  });

  it('a spent budget ends recovery and nothing is cached', () => {
    const command = 'ls; echo ${ budget}';
    beginAnalysisBudget(-1);
    expect(failed(parseShared(command))).toBe(true);
    beginAnalysisBudget(null);
    expect(failed(parseShared(command))).toBe(false);
  });
});

describe('the verdict of a command read in part', () => {
  const config: PolicyConfig = {
    policy: {
      sandboxPaths: [],
      dangerousWords: [],
      ignoredTools: [],
      toolInspection: {},
      smartRules: [],
      dlp: { enabled: false, scanIgnoredTools: false },
    },
    settings: { mode: 'standard' },
  };
  const judge = (command: string, checks?: Record<string, string>) =>
    evaluatePolicy(
      checks ? { ...config, policy: { ...config.policy, checks } } : config,
      'Bash',
      { command },
      context
    );

  it('is a question that names the syntax problem', async () => {
    const v = await judge('ls -la; echo ${ x}');
    expect(v).toMatchObject({
      decision: 'review',
      ruleName: 'review-unreadable-syntax',
      checkId: 'commands.unreadable',
    });
    expect(v.reason).toContain('could not read part of this command');
    expect(v.reason).toContain('mksh');
  });

  it.each(['ls -la', 'cat <<EOF\nhello', 'ls; cat <<EOF'])(
    'asks nothing about a command read whole: %j',
    async (command) => {
      expect((await judge(command)).decision).toBe('allow');
    }
  );

  it.each([
    // A text another tool reads, which is not shell: no question.
    `grep -oiE "[a-z]+@x\\.com|(report|submit)[^.]{0,9}\\." notes.txt`,
    `python3 -c "import json;print(json.load(open('package.json')))"`,
    `grep -n "evaluatePolicy(" src/a.ts | head -3`,
  ])('asks nothing about a text inside the command that is not shell: %j', async (command) => {
    expect((await judge(command)).ruleName).not.toBe('review-unreadable-syntax');
  });

  it.each([
    "bash <<'EOF'\necho ${ x} | cat notes.txt\nEOF",
    "bash -c 'echo ${ x} | cat notes.txt'",
    "echo 'echo ${ x} | cat notes.txt' | bash",
    "eval 'echo ${ x} | cat notes.txt'",
    `bash -c 'bash -c "ls; echo \${ x}"'`,
  ])('asks about a text handed to a shell that is read in part: %j', async (command) => {
    expect((await judge(command)).decision).toBe('review');
  });

  it.each(['run_shell_command', 'execute_bash', 'shell'])(
    'asks under every tool name that carries a shell command: %s',
    async (tool) => {
      const v = await evaluatePolicy(config, tool, { command: 'ls -la; echo ${ x}' }, context);
      expect(v).toMatchObject({ decision: 'review', ruleName: 'review-unreadable-syntax' });
    }
  );

  it('a git text rule is not reported as covered by the structural reading', () => {
    expect(analyzeGit('echo ${ x} | git push --force').parsed).toBe(false);
    expect(analyzeGit('git status').parsed).toBe(true);
  });

  it.each([
    'bash -c "echo \\$(date)"',
    'bash -c "x=\\$(ls | wc -l); echo \\$((x+1))"',
    'bash -c "for f in *; do echo \\"\\$f\\"; done"',
    `sh -c "sh -c \\"sh -c 'sh -c \\\\\\"echo FOUR\\\\\\"'\\""`,
  ])('asks nothing about an escaped expansion in a double-quoted script: %s', async (command) => {
    expect((await judge(command)).ruleName).not.toBe('review-unreadable-syntax');
  });

  it.each(['bash -c "echo \\${ x} | cat notes.txt"', 'X=\'ls; echo ${ x}\'; bash -c "$X"'])(
    'reads a script as the shell is handed it: %s',
    async (command) => {
      expect((await judge(command)).ruleName).toBe('review-unreadable-syntax');
    }
  );

  it('finds a broken script behind many harmless ones', async () => {
    const command = "sh -c 'true'; ".repeat(12) + "eval 'echo ${ x} | cat notes.txt'";
    expect((await judge(command)).decision).toBe('review');
  });

  it('cannot be turned off', async () => {
    const v = await judge('ls; echo ${ x}', { 'commands.unreadable': 'off' });
    expect(v.decision).toBe('review');
  });

  it('asks nothing about broken text that is data, not a script', async () => {
    const v = await judge("cat > notes.md <<'EOF'\nls; echo ${ x}\nEOF");
    expect(v.decision).toBe('allow');
  });

  it('a text rule still reads all of a command read in part', async () => {
    // The structural git reading sees only the part that parses; the rule's
    // pattern reads the whole text and keeps speaking.
    const rule = {
      name: 'review-force-push',
      tool: 'bash',
      conditions: [{ field: 'command', op: 'matches' as const, value: 'git push.*--force' }],
      verdict: 'block' as const,
      reason: 'force push',
    };
    const withRule = { ...config, policy: { ...config.policy, smartRules: [rule] } };
    const v = await evaluatePolicy(
      withRule,
      'Bash',
      { command: 'echo ${ x} | git push --force' },
      context
    );
    expect(v.decision).toBe('block');
  });

  it('can be set to review or block from a file or a workspace, and to nothing weaker', () => {
    expect(configurableValues('commands.unreadable')).toEqual(['review', 'block']);
  });

  it('follows the check: block stops it, and a top-level zsh glob is asked about', async () => {
    expect((await judge('ls; echo ${ x}', { 'commands.unreadable': 'block' })).decision).toBe(
      'block'
    );
    expect((await judge('cat .e(n|x)v')).decision).toBe('review');
  });
});
