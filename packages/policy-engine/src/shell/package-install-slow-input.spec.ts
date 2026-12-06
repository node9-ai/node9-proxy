import { describe, it, expect } from 'vitest';
import {
  extractMcpLaunchInstalls,
  extractPackageInstalls,
  mcpServerLaunches,
} from './package-install';

// CodeQL js/polynomial-redos on the release PR (node9-ai/node9-proxy#526): four
// patterns backtracked quadratically on a crafted word. Each case below took
// 0.3 to 0.9 s on the old patterns; the hook budget is shared with every other
// check, so one word must stay far below that. The limit is loose on purpose:
// a slow CI machine passes, a quadratic pattern does not.
const LIMIT_MS = 150;

function timed<T>(fn: () => T): { value: T; ms: number } {
  const start = performance.now();
  const value = fn();
  return { value, ms: performance.now() - start };
}

describe('package parsing stays linear on crafted words', () => {
  it('a shell flag made of many letters', () => {
    const cmd = `bash -${'c'.repeat(45_000)}1 'npm i left-pad'`;
    const { ms } = timed(() => extractPackageInstalls(cmd));
    expect(ms).toBeLessThan(LIMIT_MS);
  });

  it('a pip pin with many version parts that does not end like one', () => {
    const cmd = `pip install 'x==0${'.0'.repeat(24_000)},'`;
    const { ms } = timed(() => extractPackageInstalls(cmd));
    expect(ms).toBeLessThan(LIMIT_MS);
  });

  it('a PowerShell script with a long run of spaces', () => {
    const script = `npx -y left-pad${' '.repeat(45_000)}x`;
    const { value, ms } = timed(() => extractMcpLaunchInstalls('pwsh', ['-Command', script]));
    expect(ms).toBeLessThan(LIMIT_MS);
    expect(value.map((r) => r.name)).toEqual(['left-pad']);
  });
});

describe('the rewritten patterns read the same words as before', () => {
  it.each([
    ['bash -c "npm i left-pad"', ['left-pad']],
    ['bash -lc "npm i left-pad"', ['left-pad']],
    ['sh -xc "npm i left-pad"', ['left-pad']],
    ['bash -C "npm i left-pad"', ['left-pad']],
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
