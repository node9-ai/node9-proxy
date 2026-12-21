import { describe, it, expect } from 'vitest';
import {
  extractMcpLaunchInstalls,
  extractPackageInstalls,
  mcpServerLaunches,
} from './package-install';

// CodeQL js/polynomial-redos on the release PR (node9-ai/node9-proxy#526): four
// patterns backtracked quadratically on a crafted word. Each case below took
// 0.3 to 0.9 s on the old patterns at full size.
//
// A wall-clock limit alone failed under coverage instrumentation (154 ms on a
// linear pattern, node9-ai/node9-proxy#532), so each case also measures how the
// time grows: four times the input takes about four times as long when the
// parse is linear, and about sixteen times as long when it is quadratic. A case
// passes when it is fast, or when its growth is clearly linear.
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

/** Linear on `make(n)`: fast at full size, or at most MAX_GROWTH times slower
 *  on four times the input. */
function expectLinear(make: (n: number) => () => unknown, n: number): void {
  const big = ms(make(n));
  if (big < LIMIT_MS) return;
  const small = Math.max(ms(make(Math.floor(n / 4))), 1);
  expect(big / small).toBeLessThan(MAX_GROWTH);
}

describe('package parsing stays linear on crafted words', () => {
  it('a shell flag made of many letters', () => {
    expectLinear(
      (n) => () => extractPackageInstalls(`bash -${'c'.repeat(n)}1 'npm i left-pad'`),
      45_000
    );
  });

  it('a pip pin with many version parts that does not end like one', () => {
    expectLinear(
      (n) => () => extractPackageInstalls(`pip install 'x==0${'.0'.repeat(n)},'`),
      24_000
    );
  });

  it('a PowerShell script with a long run of spaces', () => {
    const script = (n: number) => `npx -y left-pad${' '.repeat(n)}x`;
    expectLinear((n) => () => extractMcpLaunchInstalls('pwsh', ['-Command', script(n)]), 45_000);
    expect(
      extractMcpLaunchInstalls('pwsh', ['-Command', script(45_000)]).map((r) => r.name)
    ).toEqual(['left-pad']);
  });
});

describe('a shell reads the words bash reads', () => {
  it.each([
    ['bash -c "npm i left-pad"', ['left-pad']],
    ['bash -lc "npm i left-pad"', ['left-pad']],
    ['sh -xc "npm i left-pad"', ['left-pad']],
    // `-C` is noclobber: the word after it is a script file.
    ['bash -C "npm i left-pad"', []],
    ['bash -l "npm i left-pad"', []],
    ['bash --c "npm i left-pad"', []],
  ])('%s', (cmd, want) => {
    expect(extractPackageInstalls(cmd).map((r) => r.name)).toEqual(want);
  });

  it.each([
    ['pip install requests==2.31.0', 'requests', '2.31.0'],
    ['pip install requests===2.31.0', 'requests', '2.31.0'],
    ['pip install "requests== v2.31.0"', 'requests', '2.31.0'],
    ['pip install requests==2.31.0rc1', 'requests', '2.31.0rc1'],
    ['pip install requests==2.31.0+local.1', 'requests', '2.31.0+local.1'],
    ['pip install requests==2.*', 'requests', undefined],
    ['pip install "requests>=2.0"', 'requests', undefined],
    ['pip install requests[security]==2.31.0', 'requests', '2.31.0'],
    // Extras count only right after the name, as PEP 508 writes them.
    ['pip install "requests [security] == 2.31.0"', 'requests', undefined],
    ['pip install Ruamel.Yaml', 'ruamel-yaml', undefined],
    ['pip install x-==1.0', 'x', undefined],
  ])('%s', (cmd, name, version) => {
    const rows = extractPackageInstalls(cmd);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ name, version });
  });

  it('a pip spec that runs onto a second line is not a registry package', () => {
    expect(extractPackageInstalls(`pip install 'requests==1.0\nx'`)).toEqual([]);
  });

  it.each([
    ['& npx -y left-pad', ['left-pad']],
    ['{ npx -y left-pad }', ['left-pad']],
    ['  {  npx -y left-pad  }  ', ['left-pad']],
    ['npx -y left-pad', ['left-pad']],
    ['{', []],
  ])('PowerShell -Command %j', (script, want) => {
    expect(extractMcpLaunchInstalls('pwsh', ['-Command', script]).map((r) => r.name)).toEqual(want);
  });
});

describe('an MCP entry env is kept as data', () => {
  it('a variable named __proto__ is an ordinary variable', () => {
    const parsed = JSON.parse(
      '{"mcpServers":{"a":{"command":"npx","args":["-y","left-pad"],"env":{"__proto__":"x","TOKEN":"y"}}}}'
    );
    const [l] = mcpServerLaunches(parsed);
    expect(Object.getPrototypeOf(l.env)).toBe(Object.prototype);
    expect(Object.keys(l.env ?? {}).sort()).toEqual(['TOKEN', '__proto__']);
    expect(Object.getOwnPropertyDescriptor(l.env, '__proto__')?.value).toBe('x');
  });
});
