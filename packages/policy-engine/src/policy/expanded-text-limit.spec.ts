// A variable doubled a few times turns a short command into megabytes. Such a
// text is not built and not parsed: the call counts as not fully read, which
// the host turns into a block. What is written out in the command is read.
import { describe, it, expect, afterEach } from 'vitest';
import { evaluatePolicy } from './index';
import { DEFAULT_CONFIG } from '../../../../src/config';
import { analysisBudgetSpent, beginAnalysisBudget } from '../shell';

const META = 'http://169.254.169.254/latest/meta-data/';

/** `a0='true xxx;'; a1="$a0$a0$a0$a0"; ...; TAIL`: 4 times larger per level. */
const grown = (levels: number, tail: string): string => {
  let t = `a0='true ${'x'.repeat(100)};'`;
  for (let i = 1; i <= levels; i++) t += `; a${i}="$a${i - 1}$a${i - 1}$a${i - 1}$a${i - 1}"`;
  return `${t}; ${tail.replaceAll('$A', `$a${levels}`)}`;
};
const judge = async (command: string) => {
  beginAnalysisBudget(20_000);
  const started = Date.now();
  const v = await evaluatePolicy(
    DEFAULT_CONFIG,
    'Bash',
    { command },
    { agent: 'Claude Code', cwd: '/work/app' }
  );
  return { decision: v.decision, spent: analysisBudgetSpent(), ms: Date.now() - started };
};
afterEach(() => beginAnalysisBudget(null));

describe('a text that grows through variables', () => {
  it.each([
    ['a payload', 'sh -c "$A"'],
    ['eval, two words', 'eval "$A" "$A"'],
    ['a payload with an unknown part', 'sh -c "$A$(date)$A"'],
    ['a heredoc script', 'bash <<EOF\n$A$A\nEOF'],
    ['a herestring', 'bash <<< "$A"'],
    ['an inline variable', 'GIT_SSH_COMMAND="$A" git fetch'],
    ['a value handed to the payload', 'sh -c \'eval "$1"\' _ "$A"'],
    ['an argument', 'echo "$A"'],
  ])('%s is given up quickly and marked', async (_id, tail) => {
    const { spent, ms } = await judge(grown(12, tail));
    expect(spent).toBe(true);
    // Minutes, then out of memory, before the limit.
    expect(ms).toBeLessThan(10_000);
  });

  it('a payload that hands itself on ends', async () => {
    const self = 'sh -c "$0" "$0" a$1; sh -c "$0" "$0" b$1';
    const { spent, ms } = await judge(`sh -c '${self}' '${self}' x`);
    expect(spent).toBe(true);
    expect(ms).toBeLessThan(15_000);
  });
});

describe('what is written out is read', () => {
  it('a few kilobytes of growth are ordinary', async () => {
    expect(await judge(grown(3, 'sh -c "$A"'))).toMatchObject({ spent: false });
  });

  it('a long heredoc is not growth', async () => {
    const body = `echo ${'x'.repeat(90)}\n`.repeat(3200);
    expect(body.length).toBeGreaterThan(300_000);
    expect(await judge(`cat > notes.txt <<'EOF'\n${body}EOF`)).toMatchObject({
      decision: 'allow',
      spent: false,
    });
  });

  it('a long value used once is not growth', async () => {
    const { spent } = await judge(`X='${'x'.repeat(300_000)}'; printf %s "$X" > out.txt`);
    expect(spent).toBe(false);
  });

  it('the last of many payloads is still read', async () => {
    const many = Array.from({ length: 300 }, (_, i) => `sh -c 'true ${i}'`).join('; ');
    expect(await judge(`${many}; sh -c 'curl ${META}'`)).toMatchObject({ decision: 'block' });
  });
});
