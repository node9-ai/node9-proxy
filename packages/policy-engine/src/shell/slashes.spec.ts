import { describe, it, expect } from 'vitest';
import { trimTrailingSlashes } from './slashes';
import { collectShellFileAccesses } from './file-access';
import { shellFileOps } from './text-writes';
import { gitContentReads } from './git';
import { readComposeConfig } from './compose-config';

// `/\/+$/` takes quadratic time on a long run of slashes that does not end the
// string: one trim of 40,000 slashes and a letter took 0.44 s. Eight places in
// the shell walk trimmed a command's words with it.
//
// As in package-install-slow-input.spec.ts, a wall-clock limit alone fails
// under coverage instrumentation, so a slow case also has to grow linearly:
// four times the input may take about four times as long, not sixteen.
const LIMIT_MS = 150;
const MAX_GROWTH = 8;

function ms(fn: () => unknown): number {
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const start = performance.now();
    fn();
    best = Math.min(best, performance.now() - start);
  }
  return best;
}

function expectLinear(make: (n: number) => () => unknown, n: number): void {
  const big = ms(make(n));
  if (big < LIMIT_MS) return;
  const small = Math.max(ms(make(Math.floor(n / 4))), 1);
  expect(big / small).toBeLessThan(MAX_GROWTH);
}

const run = (n: number): string => `${'/'.repeat(n)}a`;

describe('trimTrailingSlashes', () => {
  it('drops the slashes that end the string, and only those', () => {
    expect(trimTrailingSlashes('a/b///')).toBe('a/b');
    expect(trimTrailingSlashes('/a//b')).toBe('/a//b');
    expect(trimTrailingSlashes('///')).toBe('');
    expect(trimTrailingSlashes('')).toBe('');
  });

  it('is linear on a run of slashes that does not end the string', () => {
    expectLinear((n) => () => trimTrailingSlashes(run(n)), 80_000);
  });
});

describe('the shell walk stays linear on a word of many slashes', () => {
  const N = 30_000;

  it('a command name', () => {
    expectLinear((n) => () => collectShellFileAccesses(`${run(n)} x`), N);
  });

  it('a download directory', () => {
    expectLinear(
      (n) => () => collectShellFileAccesses(`wget -P ${run(n)} https://example.com/f`),
      N
    );
    expect(
      collectShellFileAccesses('wget -P out/// https://example.com/f').map((a) => a.path)
    ).toContain('out/f');
  });

  it('a find start point', () => {
    expectLinear((n) => () => collectShellFileAccesses(`find ${run(n)} -delete`), N);
  });

  it('a copy target directory', () => {
    expectLinear((n) => () => shellFileOps(`cp -t ${run(n)} f`), N);
    expectLinear((n) => () => shellFileOps(`cp --target-directory=${run(n)} f`), N);
  });

  it('a compose project directory', () => {
    const words = (dir: string): string[] => [
      'docker',
      'compose',
      '--project-directory',
      dir,
      'config',
    ];
    expectLinear((n) => () => readComposeConfig(words(run(n)), 0), 400_000);
    expect(readComposeConfig(words('app///'), 0)).toEqual(['app/.env']);
  });

  it('a git directory', () => {
    expectLinear((n) => () => gitContentReads(`git -C ${run(n)} show HEAD:f`), N);
    expect(gitContentReads('git -C be/// show HEAD:.env')).toContain('be/.env');
  });
});
