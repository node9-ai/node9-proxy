import { describe, it, expect } from 'vitest';
import { analyzeFsOperation } from '../shell/index';

// ─────────────────────────────────────────────────────────────────────────────
// picomatch (4.0.7, the latest) backtracks exponentially on extglob and brace
// patterns. The advisory that named it, GHSA-fc5q-39xc-vjpf, was withdrawn on
// 2026-11-18, but the cost below was measured on node9's own inputs and does
// not depend on it. The jail judges globs taken from the agent's own command
// (`find -name P`, `cat ~/.e*`), so the PATTERN is hostile input.
//
// Until node9Firewall#509 those patterns went to picomatch, on the reasoning
// that the INPUT is always one of node9's own short names. That reasoning was
// wrong: against `id_rsa`, picomatch needs 363 ms for `+(*)z`, over 8 s for
// `+(*)+(*)z` and for ten `{*,?}`, and the real 2.75.0 hook did not return in
// 150 s on `find . -name '+(!(e))+(!(e))+(!(e))+(!(e))+(!(e))z' | xargs cat`.
// A hook that does not return is a hook that fails open at its time limit.
//
// Agent-written patterns no longer reach picomatch at all. The jail and the
// file gate use shell/glob-match.ts, which moves a set of positions through
// the pattern and never backtracks; eslint keeps picomatch out of shell/ and
// files/. picomatch stays for smart-rule patterns, which the rule author
// writes, not the agent.
//
// This test is the guard at the command level: real jail evaluation of
// hostile commands must stay fast, through every path a pattern can take.
// ─────────────────────────────────────────────────────────────────────────────

const repeat = (unit: string, times: number): string => unit.repeat(times);

const HOSTILE = [
  `find . -name '+(*a)+(*a)+(*a)+(*a)+(*a)+(*a)z' -exec cat {} +`,
  `find . -name '+(*e)+(*e)+(*e)+(*e)+(*e)+(*e)+(*e)z' -exec cat {} +`,
  `cat +(*e)+(*e)+(*e)+(*e)+(*e)+(*e)+(*e)z`,
  `shopt -s extglob; cat .+(*e)+(*e)+(*e)+(*e)+(*e)+(*e)z`,
  `cat ~/.ssh/+(*s)+(*s)+(*s)+(*s)+(*s)+(*s)z`,
  `cat ~/+(*/)+(*/)+(*/)+(*/)+(*/)+(*/)z/id_rsa`,
  `cat ~/.+(*s)+(*s)+(*s)+(*s)+(*s)z/id_rsa`,
  `ls -la +(*a)+(*a)+(*a)+(*a)+(*a)+(*a)+(*a)z`,
  // The two commands that hung the 2.75.0 hook (measured 2026-11-28).
  `find . -name '${repeat('+(!(e))', 8)}z' | xargs cat`,
  `cat $(find ~/.ssh -name '${repeat('!(*e)', 56)}z')`,
  // The same families unquoted: before #509 the operand was dropped before
  // any matcher saw it, so these rows tested nothing.
  `shopt -s extglob\ncat .${repeat('+(!(e))', 8)}z`,
  `cat ${repeat('+(*)', 12)}z`,
  `cat ~/.ssh/${repeat('!(*e|*n)', 20)}z`,
  `cat ~/.${repeat('*(*)', 12)}z/id_rsa`,
  `for f in ${repeat('@(+(*))', 10)}z; do cat "$f"; done`,
  // Braces alone hang a backtracking matcher too.
  `cat ${repeat('{*,?}', 6)}z`,
  `find . -name '${repeat('{*,?}', 10)}z' -exec cat {} +`,
  // Past the matcher's limits: refused, not attempted.
  `cat ${repeat('{*,?}', 40)}z`,
  `cat .e${repeat('+(!(e))', 60)}`,
  `find . -name '${repeat('+(*)', 200)}z' | xargs cat`,
];

describe('node9Firewall#509 guard: hostile extglobs stay fast in the jail', () => {
  it.each(HOSTILE)('%s', (command) => {
    const started = performance.now();
    analyzeFsOperation(command);
    // A ReDoS here is seconds to minutes; a normal evaluation is milliseconds.
    // The bound is loose so a slow Windows runner never flakes it.
    expect(performance.now() - started).toBeLessThan(2000);
  });

  it('still judges a plain jailed glob read as a read of .env (control)', () => {
    expect(analyzeFsOperation('cat .e*')?.verdict).toBe('block');
  });
});
