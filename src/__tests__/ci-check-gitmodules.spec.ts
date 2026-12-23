// The `.gitmodules` of a scanned repository is that repository's text: its
// submodule paths are read line by line, in linear time.
import { describe, it, expect } from 'vitest';
import { gitmodulePathsIn } from '../ci-check/fetch';

function ms(fn: () => unknown): number {
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const start = performance.now();
    fn();
    best = Math.min(best, performance.now() - start);
  }
  return best;
}

// As in the engine's slashes.spec.ts: a wall-clock limit alone fails under
// coverage, so a slow case also has to grow linearly.
function expectLinear(make: (n: number) => string, n: number): void {
  const big = ms(() => gitmodulePathsIn(make(n)));
  if (big < 150) return;
  const small = Math.max(
    ms(() => gitmodulePathsIn(make(Math.floor(n / 4)))),
    1
  );
  expect(big / small).toBeLessThan(8);
}

describe('gitmodulePathsIn', () => {
  it('reads each submodule path, without its trailing slashes', () => {
    const text = [
      '[submodule "a"]',
      '\tpath = vendor/a',
      '\turl = https://example.test/a',
      '[submodule "b"]',
      '  path=vendor/b///  ',
      '\turl = https://example.test/b',
      '[submodule "c"]',
      '\tpath   =   vendor/with space/c/',
    ].join('\n');
    expect(gitmodulePathsIn(text)).toEqual(['vendor/a', 'vendor/b', 'vendor/with space/c']);
  });

  it('skips a line that is not a path entry', () => {
    expect(gitmodulePathsIn('')).toEqual([]);
    expect(gitmodulePathsIn('\tpath =\n\turl = https://example.test/a\n')).toEqual([]);
    expect(gitmodulePathsIn('\tpathological = x\n\t# path = y\n\tpath\n')).toEqual([]);
  });

  it('a long run of slashes is read in linear time', () => {
    expectLinear((n) => `\tpath = ${'/'.repeat(n)}a\n`, 16_000);
  });

  it('a long run of spaces is read in linear time', () => {
    expectLinear((n) => `\tpath = a${' '.repeat(n)}b\n`, 8_000);
    expectLinear((n) => `${' '.repeat(n)}x\n`, 8_000);
  });
});
