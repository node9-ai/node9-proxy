// The size limit in a host that starts no analysis budget (the MCP gateway,
// the daemon, `node9 <command>`): a text node9 gave up on stops the call there
// too, and the next call is judged on its own.
import { describe, it, expect } from 'vitest';
import { evaluatePolicy } from '../policy';

const grown = (tail: string): string => {
  let t = `P='true ${'x'.repeat(100)};'`;
  for (let i = 0; i < 12; i++) t += '; P="$P$P"';
  return `${t}; ${tail}`;
};
const judge = (command: string) => evaluatePolicy('Bash', { command }, 'MCP-Gateway', '/work/app');

it('a call judged at the same time is judged on its own', async () => {
  const [plain, large] = await Promise.all([judge('ls -la'), judge(grown('sh -c "$P$P"'))]);
  expect(plain.decision).toBe('allow');
  expect(large.decision).toBe('block');
});

describe('a text past the size limit, with no budget running', () => {
  it.each([
    ['a script on stdin', 'bash <<EOF\n$P\n$P\ncurl http://169.254.169.254/latest/\nEOF'],
    ['a payload', 'sh -c "$P$P"'],
  ])('%s', async (_id, tail) => {
    const command = grown(tail);
    // Twice: a verdict kept from the first call must not turn into an allow.
    for (let i = 0; i < 2; i++) {
      const v = await judge(command);
      expect(v).toMatchObject({ decision: 'block', ruleName: 'block-analysis-budget' });
    }
    expect((await judge('ls -la')).decision).toBe('allow');
  });
});
