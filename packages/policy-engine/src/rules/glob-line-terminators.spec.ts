import { describe, it, expect } from 'vitest';
import pm from 'picomatch';
import { evaluateSmartConditions } from './index';
import type { SmartRule } from '../types';

// CVE-2026-138148 / GHSA-xf29-59h2-f9gj: picomatch <= 4.0.7 compiles `**`
// without the dotAll flag, so a globstar segment never crosses a line
// terminator (\n, \r, U+2028, U+2029). A tool argument is written by the agent,
// so `/w/a\nb/.env` would slip past a `**/.env` block rule, and `/w/a\nb/prod/x`
// would satisfy a `notMatchesGlob **/prod/**` allow rule.
//
// node9 is not exposed because evaluateSmartConditions collapses every run of
// whitespace to one space BEFORE the glob is matched. That collapse was added
// for regex rules; this spec pins it for globs. If it ever moves after the
// glob match, or the glob reads the raw value, these cases fail.

const TERMINATORS = [
  ['LF', '\n'],
  ['CR', '\r'],
  ['CRLF', '\r\n'],
  ['LINE SEPARATOR', '\u2028'],
  ['PARAGRAPH SEPARATOR', '\u2029'],
] as const;

const rule = (op: 'matchesGlob' | 'notMatchesGlob', value: string): SmartRule => ({
  name: 'glob-line-terminator',
  tool: 'write',
  verdict: op === 'matchesGlob' ? 'block' : 'allow',
  conditions: [{ field: 'file_path', op, value }],
});

describe('glob rules and line terminators in the argument (GHSA-xf29-59h2-f9gj)', () => {
  it('the raw picomatch matcher really misses these paths (the advisory still applies)', () => {
    // If picomatch ships the fix this turns red: the guard below is then no
    // longer load-bearing and the audit exemption can be dropped.
    expect(pm.isMatch('/w/a\nb/.env', '**/.env')).toBe(false);
    expect(pm.isMatch('/w/a\nb/prod/x', '**/prod/**')).toBe(false);
  });

  it.each(TERMINATORS)('%s: a matchesGlob block rule still matches', (_name, t) => {
    const blockEnv = rule('matchesGlob', '**/.env');
    expect(evaluateSmartConditions({ file_path: `/w/a${t}b/.env` }, blockEnv)).toBe(true);
    const blockTree = rule('matchesGlob', '/home/u/.ssh/**');
    expect(evaluateSmartConditions({ file_path: `/home/u/.ssh/a${t}b` }, blockTree)).toBe(true);
  });

  it.each(TERMINATORS)('%s: a notMatchesGlob allow rule is not satisfied', (_name, t) => {
    const allowOutsideProd = rule('notMatchesGlob', '**/prod/**');
    expect(evaluateSmartConditions({ file_path: `/w/a${t}b/prod/x` }, allowOutsideProd)).toBe(
      false
    );
  });

  it('control: a path outside the pattern keeps its verdicts', () => {
    expect(
      evaluateSmartConditions({ file_path: '/w/a/b.txt' }, rule('matchesGlob', '**/.env'))
    ).toBe(false);
    expect(
      evaluateSmartConditions({ file_path: '/w/ok/x' }, rule('notMatchesGlob', '**/prod/**'))
    ).toBe(true);
  });
});
