// runPackageCheck on the inputs the real caller produces: the orchestrator
// passes the agent's tool name ('Bash') and its args ({ command }). Network is
// a stubbed global fetch keyed by URL; the local index lives in a temp HOME.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { checkPackageNames, runPackageCheck, type PackageCheckConfig } from '../check';
import { _resetRegistryCache } from '../registries';
import { registryInfo } from '../registry';
import { _setPopularNamesForTests } from '../lookalike';
import { writeMeta, writeShard, shardOf, indexKey } from '../osv-index';
import type { PackageEcosystem } from '@node9/policy-engine';

const CFG: PackageCheckConfig = {
  enabled: true,
  onMalicious: 'block',
  newPackage: 'review',
  installScript: 'review',
  lookalike: 'review',
  establishedAge: 'off',
  maxAgeHours: 48,
  onlineFallback: true,
  allow: [],
};
const OLD = '2020-01-01T00:00:00Z';

let home: string;
let origHome: string | undefined;
// os.homedir() reads USERPROFILE on Windows, HOME elsewhere: set both.
let origUserProfile: string | undefined;
let routes: Record<string, (init?: RequestInit) => Response | Promise<Response>>;
let calls: string[];

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}
function npmDoc(latest: string, opts: { modified?: string; installScript?: boolean } = {}) {
  return json({
    name: 'x',
    modified: opts.modified ?? OLD,
    'dist-tags': { latest },
    versions: { [latest]: { hasInstallScript: opts.installScript || undefined } },
  });
}
function indexWith(eco: PackageEcosystem, name: string, entries: object[], fresh = true) {
  const key = indexKey(eco, name);
  writeShard(eco, shardOf(key), { [key]: entries as never });
  writeMeta(eco, {
    syncedAt: fresh ? new Date().toISOString() : OLD,
    lastModifiedMs: 0,
    records: 1,
    mode: 'full',
  });
}
const bash = (command: string) => ['Bash', { command }] as const;

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgcheck-'));
  origHome = process.env.HOME;
  process.env.HOME = home;
  origUserProfile = process.env.USERPROFILE;
  process.env.USERPROFILE = home;
  process.env.NODE9_NPM_REGISTRY_URL = 'http://registry.test';
  process.env.NODE9_PYPI_URL = 'http://pypi.test';
  process.env.NODE9_OSV_API_URL = 'http://osv.test';
  routes = {};
  calls = [];
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    calls.push(String(url));
    const route = routes[String(url)];
    if (!route) throw new Error(`unexpected fetch ${url}`);
    return route(init);
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  process.env.HOME = origHome;
  if (origUserProfile === undefined) delete process.env.USERPROFILE;
  else process.env.USERPROFILE = origUserProfile;
  delete process.env.NODE9_NPM_REGISTRY_URL;
  delete process.env.NODE9_PYPI_URL;
  delete process.env.NODE9_OSV_API_URL;
  fs.rmSync(home, { recursive: true, force: true });
});

describe('runPackageCheck — malicious', () => {
  it('blocks a pinned version the local index covers, advisory id in the reason', async () => {
    indexWith('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', versions: ['1.0.0'] }]);
    routes['http://registry.test/node9-canary-mal'] = () => npmDoc('1.0.0');
    const r = await runPackageCheck(...bash('npm install node9-canary-mal@1.0.0'), CFG);
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('MAL-0000-0001');
    expect(r.reason).toContain('node9-canary-mal@1.0.0');
  });
  it('resolves an unpinned install to latest through the registry, then blocks', async () => {
    indexWith('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', versions: ['2.0.0'] }]);
    routes['http://registry.test/node9-canary-mal'] = () => npmDoc('2.0.0');
    const r = await runPackageCheck(...bash('npx node9-canary-mal'), CFG);
    expect(r.verdict).toBe('block');
  });
  it('a record for other versions only, version unknown → review, not block', async () => {
    indexWith('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', versions: ['9.9.9'] }]);
    const r = await runPackageCheck(...bash('npm i node9-canary-mal'), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
    });
    expect(r.verdict).toBe('review');
    expect(r.findings[0].kind).toBe('malicious-unpinned');
  });
  it('a pinned version outside the record is clean', async () => {
    indexWith('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', versions: ['9.9.9'] }]);
    const r = await runPackageCheck(...bash('npm i node9-canary-mal@1.0.0'), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
    });
    expect(r.verdict).toBe('allow');
  });
  it.each([
    'uvx node9-canary-py@1.0.0 serve',
    'uvx node9-canary-py==1.0.0 serve',
    'uv tool run node9-canary-py@1.0.0',
    'uv tool install node9-canary-py@1.0.0',
    'uvx --from node9-canary-py@1.0.0 canary serve',
    'poetry add node9-canary-py@1.0.0',
    'pip install node9-canary-py==1.0.0',
    // A Windows spelling of the program, and a command behind winpty or wsl.
    'pip.exe install node9-canary-py==1.0.0',
    'python.exe -m pip install node9-canary-py==1.0.0',
    'uvx.exe node9-canary-py@1.0.0 serve',
    'winpty pip install node9-canary-py==1.0.0',
    'wsl pip install node9-canary-py==1.0.0',
    'wsl -d Ubuntu uvx node9-canary-py@1.0.0 serve',
  ])('blocks a PyPI version however the command pins it: %s', async (command) => {
    indexWith('PyPI', 'node9-canary-py', [{ id: 'MAL-0000-0002', versions: ['1.0.0'] }]);
    // The release document of the pinned version; the latest release is clean
    // and is never what the command installs.
    routes['http://pypi.test/pypi/node9-canary-py/1.0.0/json'] = () =>
      json({ info: { version: '1.0.0' }, urls: [{ upload_time_iso_8601: OLD }] });
    const r = await runPackageCheck(...bash(command), CFG);
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('MAL-0000-0002');
    expect(r.reason).toContain('node9-canary-py@1.0.0');
    expect(calls).not.toContain('http://pypi.test/pypi/node9-canary-py/json');
  });
  it('a PyPI version pinned with @ outside the record is clean', async () => {
    indexWith('PyPI', 'node9-canary-py', [{ id: 'MAL-0000-0002', versions: ['1.0.0'] }]);
    routes['http://pypi.test/pypi/node9-canary-py/1.0.1/json'] = () =>
      json({ info: { version: '1.0.1' }, urls: [{ upload_time_iso_8601: OLD }] });
    const r = await runPackageCheck(...bash('uvx node9-canary-py@1.0.1 serve'), CFG);
    expect(r.verdict).toBe('allow');
  });
  it('uvx name@latest still resolves through the registry', async () => {
    indexWith('PyPI', 'node9-canary-py', [{ id: 'MAL-0000-0002', versions: ['2.0.0'] }]);
    routes['http://pypi.test/pypi/node9-canary-py/json'] = () =>
      json({ info: { version: '2.0.0' }, urls: [{ upload_time_iso_8601: OLD }] });
    const r = await runPackageCheck(...bash('uvx node9-canary-py@latest'), CFG);
    expect(r.verdict).toBe('block');
  });
  it('onMalicious: review downgrades the block', async () => {
    indexWith('PyPI', 'node9-canary-py', [{ id: 'MAL-0000-0002', all: true }]);
    const r = await runPackageCheck(...bash('pip install node9_canary.py==1.0'), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
      onMalicious: 'review',
    });
    expect(r.verdict).toBe('review');
    expect(r.reason).toContain('MAL-0000-0002');
  });
  it('falls back to OSV online when there is no index', async () => {
    routes['http://registry.test/node9-canary-mal'] = () => npmDoc('3.0.0');
    routes['http://osv.test/v1/querybatch'] = () =>
      json({ results: [{ vulns: [{ id: 'GHSA-xxxx' }, { id: 'MAL-0000-0003' }] }] });
    const r = await runPackageCheck(...bash('pnpm add node9-canary-mal'), CFG);
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('MAL-0000-0003');
    expect(r.reason).not.toContain('GHSA');
  });
  it('a fresh index that has nothing makes NO online call', async () => {
    indexWith('npm', 'node9-canary-other', [{ id: 'MAL-0000-0004', all: true }]);
    const r = await runPackageCheck(...bash('npm i node9-canary-clean@1.0.0'), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
      lookalike: 'off',
    });
    expect(r.verdict).toBe('allow');
    expect(calls).toEqual([]);
  });
});

describe('runPackageCheck — registry signals', () => {
  it('reviews an npm package with an install script', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-native'] = () =>
      npmDoc('1.0.0', { installScript: true });
    const r = await runPackageCheck(...bash('npm i node9-canary-native'), CFG);
    expect(r.verdict).toBe('review');
    expect(r.reason).toContain('install script');
  });
  it('reviews a package published inside maxAgeHours', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-young'] = () =>
      npmDoc('1.0.0', { modified: new Date(Date.now() - 3 * 3_600_000).toISOString() });
    const r = await runPackageCheck(...bash('yarn add node9-canary-young'), CFG);
    expect(r.verdict).toBe('review');
    expect(r.findings.map((f) => f.kind)).toEqual(['new']);
  });
  it('PyPI age comes from the release upload time', async () => {
    indexWith('PyPI', 'node9-canary-other', []);
    routes['http://pypi.test/pypi/node9-canary-young/json'] = () =>
      json({
        info: { version: '0.1.0' },
        urls: [{ upload_time_iso_8601: new Date(Date.now() - 3_600_000).toISOString() }],
      });
    const r = await runPackageCheck(...bash('uv add node9-canary-young'), CFG);
    expect(r.verdict).toBe('review');
  });
  it('an old package with no install script is allowed', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-old'] = () => npmDoc('1.0.0');
    expect((await runPackageCheck(...bash('npm i node9-canary-old'), CFG)).verdict).toBe('allow');
  });
});

describe('runPackageCheck — fails open', () => {
  it('registry and OSV both down: allow, with recorded misses', async () => {
    routes['http://registry.test/node9-canary-x'] = () => {
      throw new Error('ECONNREFUSED');
    };
    routes['http://osv.test/v1/querybatch'] = () => json({}, 503);
    const r = await runPackageCheck(...bash('npm i node9-canary-x'), CFG);
    expect(r.verdict).toBe('allow');
    expect(r.misses.length).toBeGreaterThanOrEqual(2);
  });
  it('no endpoint at all (NODE9_TESTING without overrides): allow with a miss, no fetch', async () => {
    delete process.env.NODE9_NPM_REGISTRY_URL;
    delete process.env.NODE9_OSV_API_URL;
    const r = await runPackageCheck(...bash('npm i node9-canary-x'), CFG);
    expect(r.verdict).toBe('allow');
    expect(r.misses.length).toBeGreaterThan(0);
    expect(calls).toEqual([]);
  });
});

describe('runPackageCheck — scope', () => {
  it('skips non-shell tools, non-install commands, disabled config and allow-listed names', async () => {
    indexWith('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', all: true }]);
    expect(
      (await runPackageCheck('Write', { command: 'npm i node9-canary-mal' }, CFG)).verdict
    ).toBe('allow');
    expect((await runPackageCheck(...bash('npm run build'), CFG)).verdict).toBe('allow');
    expect(
      (await runPackageCheck(...bash('npm i node9-canary-mal'), { ...CFG, enabled: false })).verdict
    ).toBe('allow');
    expect(
      (
        await runPackageCheck(...bash('npm i node9-canary-mal'), {
          ...CFG,
          allow: ['node9-canary-*'],
        })
      ).verdict
    ).toBe('allow');
    expect(calls).toEqual([]);
  });
});

// /code-review: packages past the 10th used to be allowed unchecked, so ten
// benign names in front of a malicious one waved it through.
describe('runPackageCheck — many packages in one command', () => {
  it('the 11th package is still checked against the local index', async () => {
    indexWith('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', all: true }]);
    const benign = Array.from({ length: 10 }, (_, i) => `node9-canary-ok${i}@1.0.0`).join(' ');
    const r = await runPackageCheck(...bash(`npm i ${benign} node9-canary-mal@1.0.0`), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
    });
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('MAL-0000-0001');
  });
  it('packages past the 10th make no network call', async () => {
    indexWith('npm', 'node9-canary-other', [], false); // stale index: a miss would go online
    routes['http://osv.test/v1/querybatch'] = () => json({ results: [{ vulns: [] }] });
    const pkgs = Array.from({ length: 12 }, (_, i) => `node9-canary-p${i}@1.0.0`).join(' ');
    await runPackageCheck(...bash(`npm i ${pkgs}`), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
    });
    expect(calls.filter((c) => c.includes('querybatch'))).toHaveLength(10);
  });
});

describe('runPackageCheck — miss text past the network cap', () => {
  it('names the cap, not the config, for packages 11+ with no index', async () => {
    const pkgs = Array.from({ length: 11 }, (_, i) => `node9-canary-p${i}@1.0.0`).join(' ');
    routes['http://osv.test/v1/querybatch'] = () => json({ results: [{ vulns: [] }] });
    for (let i = 0; i < 10; i++)
      routes[`http://registry.test/node9-canary-p${i}`] = () => npmDoc('1.0.0');
    const r = await runPackageCheck(...bash(`npm i ${pkgs}`), CFG);
    const capped = r.misses.filter((m) => m.includes('node9-canary-p10'));
    expect(capped.length).toBeGreaterThan(0);
    expect(capped[0]).toContain('per-command network cap');
    expect(capped[0]).not.toContain('online fallback off');
  });
});

describe('registry lookup URL', () => {
  it('encodes every slash of a package name, not only the first', async () => {
    routes['http://registry.test/@scope%2Fpkg'] = () => npmDoc('1.0.0');
    routes['http://registry.test/@scope%2Fpkg%2F..%2Fother'] = () => npmDoc('1.0.0');
    await registryInfo('npm', '@scope/pkg', undefined, 48 * 3_600_000);
    await registryInfo('npm', '@scope/pkg/../other', undefined, 48 * 3_600_000);
    expect(calls).toEqual([
      'http://registry.test/@scope%2Fpkg',
      'http://registry.test/@scope%2Fpkg%2F..%2Fother',
    ]);
  });
});

// Design 2.1: one knob per outcome. Each one drops only its own finding.
describe('runPackageCheck — newPackage / installScript knobs', () => {
  function youngWithScript() {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-both'] = () =>
      npmDoc('1.0.0', {
        installScript: true,
        modified: new Date(Date.now() - 3 * 3_600_000).toISOString(),
      });
  }
  it('both on: two findings', async () => {
    youngWithScript();
    const r = await runPackageCheck(...bash('npm i node9-canary-both'), CFG);
    expect(r.findings.map((f) => f.kind).sort()).toEqual(['install-script', 'new']);
  });
  it('newPackage off: only the install-script finding', async () => {
    youngWithScript();
    const r = await runPackageCheck(...bash('npm i node9-canary-both'), {
      ...CFG,
      newPackage: 'off',
    });
    expect(r.findings.map((f) => f.kind)).toEqual(['install-script']);
  });
  it('installScript off: only the age finding', async () => {
    youngWithScript();
    const r = await runPackageCheck(...bash('npm i node9-canary-both'), {
      ...CFG,
      installScript: 'off',
    });
    expect(r.findings.map((f) => f.kind)).toEqual(['new']);
  });
  it('both off: one registry call for the version, no age or install-script finding', async () => {
    youngWithScript();
    const r = await runPackageCheck(...bash('npm i node9-canary-both'), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
    });
    expect(r.verdict).toBe('allow');
    expect(r.findings).toEqual([]);
    expect(calls.filter((c) => c.includes('registry.test'))).toEqual([
      'http://registry.test/node9-canary-both',
    ]);
  });
  // node9Firewall#412: the Soft level turns both signals off, and the lookup
  // that resolves the version went with them, so an unpinned install of a
  // package with an old malicious version was held while Standard allowed it.
  it('both off: an unpinned install resolves to a clean latest and is allowed', async () => {
    indexWith('npm', 'node9-canary-past', [{ id: 'MAL-0000-0412', versions: ['1.0.0'] }]);
    routes['http://registry.test/node9-canary-past'] = () => npmDoc('2.0.0');
    const r = await runPackageCheck(...bash('npm install node9-canary-past'), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
    });
    expect(r.verdict).toBe('allow');
    expect(r.findings).toEqual([]);
  });
  it('all three signals off: a pinned malicious version still blocks, with no registry call', async () => {
    indexWith('npm', 'node9-canary-past', [{ id: 'MAL-0000-0412', versions: ['1.0.0'] }]);
    const r = await runPackageCheck(...bash('npm install node9-canary-past@1.0.0'), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
      lookalike: 'off',
    });
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('MAL-0000-0412');
    expect(calls).toEqual([]);
  });
});

// ── Design 2.2: npx runs the copy in node_modules ───────────────────────────
import { resolveInstalled } from '../local-resolve';

function projectWith(pkgs: Record<string, string>): string {
  const project = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-npx-'));
  for (const [name, version] of Object.entries(pkgs)) {
    const dir = path.join(project, 'node_modules', ...name.split('/'));
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version }));
  }
  return project;
}

describe('resolveInstalled', () => {
  it('finds a package in node_modules, walking up from a subdirectory, scopes included', () => {
    const project = projectWith({ eslint: '9.1.0', '@types/node': '22.1.0' });
    const deep = path.join(project, 'src', 'pages');
    fs.mkdirSync(deep, { recursive: true });
    expect(resolveInstalled('eslint', deep)?.version).toBe('9.1.0');
    expect(resolveInstalled('@types/node', deep)?.version).toBe('22.1.0');
    expect(resolveInstalled('missing-pkg', deep)).toBeNull();
    fs.rmSync(project, { recursive: true, force: true });
  });
  it('resolves nothing for a relative or missing cwd, or a name with a path in it', () => {
    expect(resolveInstalled('eslint', undefined)).toBeNull();
    expect(resolveInstalled('eslint', 'relative/dir')).toBeNull();
    expect(resolveInstalled('../x', os.tmpdir())).toBeNull();
  });
});

describe('runPackageCheck — npx with an installed copy', () => {
  let project: string;
  beforeEach(() => {
    project = projectWith({ eslint: '9.1.0' });
  });
  afterEach(() => fs.rmSync(project, { recursive: true, force: true }));

  it('T1: allows and makes no network call', async () => {
    indexWith('npm', 'node9-canary-other', []);
    const r = await runPackageCheck(...bash('npx eslint src/'), CFG, project);
    expect(r.verdict).toBe('allow');
    expect(calls).toEqual([]);
  });
  it('T2: an installed version the index covers still blocks, saying "installed"', async () => {
    indexWith('npm', 'eslint', [{ id: 'MAL-0000-0009', versions: ['9.1.0'] }]);
    const r = await runPackageCheck(...bash('npx eslint .'), CFG, project);
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('MAL-0000-0009');
    expect(r.reason).toContain('installed');
    expect(calls).toEqual([]);
  });
  it('T3: with no node_modules the registry is asked as before', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/eslint'] = () => npmDoc('10.0.0');
    const r = await runPackageCheck(...bash('npx eslint .'), CFG, os.tmpdir());
    expect(r.verdict).toBe('allow');
    expect(calls).toEqual(['http://registry.test/eslint']);
  });
  it('npx with a tag or a range is a download, not the local copy', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/eslint'] = () => npmDoc('10.0.0');
    await runPackageCheck(...bash('npx eslint@next .'), CFG, project);
    await runPackageCheck(...bash('npx eslint@^10 .'), CFG, project);
    expect(calls.filter((c) => c.endsWith('/eslint'))).toHaveLength(2);
  });
  it('T5: pnpm dlx and a pinned npx version always go to the registry', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/eslint'] = () => npmDoc('10.0.0');
    await runPackageCheck(...bash('pnpm dlx eslint .'), CFG, project);
    await runPackageCheck(...bash('npx eslint@10.0.0 .'), CFG, project);
    expect(calls.filter((c) => c.endsWith('/eslint'))).toHaveLength(2);
  });
  it('an unreadable local index records a miss and allows', async () => {
    const r = await runPackageCheck(...bash('npx eslint .'), CFG, project);
    expect(r.verdict).toBe('allow');
    expect(r.misses.some((m) => m.includes('installed copy'))).toBe(true);
  });
});

// ── Design 2.3: age from the version's own publish time ─────────────────────
describe('runPackageCheck — npm age is version-true', () => {
  const FRESH = new Date(Date.now() - 3 * 3_600_000).toISOString();
  const ninetyDays = new Date(Date.now() - 90 * 24 * 3_600_000).toISOString();
  const isAbbrev = (init?: RequestInit) =>
    String((init?.headers as Record<string, string> | undefined)?.Accept ?? '').includes(
      'install-v1'
    );

  it('T6: a prerelease moved `modified`, but latest is old → no age finding', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-stable'] = (init) =>
      isAbbrev(init)
        ? npmDoc('2.0.0', { modified: FRESH })
        : json({ time: { '2.0.0': ninetyDays, '3.0.0-beta.1': FRESH } });
    const r = await runPackageCheck(...bash('npm i node9-canary-stable'), CFG);
    expect(r.verdict).toBe('allow');
    expect(calls.filter((c) => c.endsWith('node9-canary-stable'))).toHaveLength(2);
  });
  it('a genuinely new latest is still a finding', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-young'] = (init) =>
      isAbbrev(init) ? npmDoc('2.0.0', { modified: FRESH }) : json({ time: { '2.0.0': FRESH } });
    const r = await runPackageCheck(...bash('npm i node9-canary-young'), CFG);
    expect(r.findings.map((f) => f.kind)).toEqual(['new']);
  });
  it('an old `modified` needs no second request', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-old'] = () => npmDoc('1.0.0');
    await runPackageCheck(...bash('npm i node9-canary-old'), CFG);
    expect(calls).toHaveLength(1);
  });
  it('newPackage off: the full document is never fetched', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-fresh'] = (init) =>
      isAbbrev(init) ? npmDoc('2.0.0', { modified: FRESH }) : json({ time: { '2.0.0': FRESH } });
    const r = await runPackageCheck(...bash('npm i node9-canary-fresh'), {
      ...CFG,
      newPackage: 'off',
    });
    expect(r.verdict).toBe('allow');
    expect(calls).toHaveLength(1);
  });
  it('T7: full document over the cap → the finding stays and a miss says why', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-big'] = (init) =>
      isAbbrev(init)
        ? npmDoc('2.0.0', { modified: FRESH })
        : new Response('{}', {
            status: 200,
            headers: { 'content-length': String(17 * 1024 * 1024) },
          });
    const r = await runPackageCheck(...bash('npm i node9-canary-big'), CFG);
    expect(r.findings.map((f) => f.kind)).toEqual(['new']);
    expect(r.misses.some((m) => m.includes('age from the package modified time'))).toBe(true);
  });
});

describe('package resolution regressions', () => {
  let project: string;
  beforeEach(() => {
    project = projectWith({ eslint: '9.1.0' });
  });
  afterEach(() => fs.rmSync(project, { recursive: true, force: true }));

  it.each(['npm install eslint', 'pnpm dlx eslint', 'npx eslint@next'])(
    'checks a later download: %s',
    async (download) => {
      indexWith('npm', 'eslint', [{ id: 'MAL-TEST-DOWNLOAD', versions: ['10.0.0'] }]);
      routes['http://registry.test/eslint'] = () =>
        json({
          modified: OLD,
          'dist-tags': { latest: '10.0.0', next: '10.0.0' },
          versions: { '10.0.0': {} },
        });
      const r = await runPackageCheck(...bash(`npx eslint . && ${download}`), CFG, project);
      expect(r.verdict).toBe('block');
      expect(r.reason).toContain('MAL-TEST-DOWNLOAD');
    }
  );

  it('checks the installed version after a literal directory change', async () => {
    const app = path.join(project, 'app', 'node_modules', 'eslint');
    fs.mkdirSync(app, { recursive: true });
    fs.writeFileSync(
      path.join(app, 'package.json'),
      JSON.stringify({ name: 'eslint', version: '10.0.0' })
    );
    indexWith('npm', 'eslint', [{ id: 'MAL-TEST-CWD', versions: ['10.0.0'] }]);
    const r = await runPackageCheck(...bash('cd app && npx eslint .'), CFG, project);
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('MAL-TEST-CWD');
    expect(calls).toEqual([]);
  });

  it('does not use the original directory for workspace or prefix overrides', async () => {
    indexWith('npm', 'eslint', [{ id: 'MAL-TEST-REMOTE', versions: ['10.0.0'] }]);
    routes['http://registry.test/eslint'] = () => npmDoc('10.0.0');
    const r = await runPackageCheck(...bash('npm --prefix /other exec eslint'), CFG, project);
    expect(r.verdict).toBe('block');
    expect(calls).not.toEqual([]);
  });

  it('uses an exact matching installed version without a registry call', async () => {
    indexWith('npm', 'node9-canary-other', []);
    const r = await runPackageCheck(...bash('npx eslint@9.1.0 .'), CFG, project);
    expect(r.verdict).toBe('allow');
    expect(calls).toEqual([]);
  });

  it.each(['next', '^10.0.0'])('checks the version selected by %s, not latest', async (spec) => {
    indexWith('npm', 'eslint', [{ id: 'MAL-TEST-SPEC', versions: ['10.1.0'] }]);
    routes['http://registry.test/eslint'] = () =>
      json({
        modified: OLD,
        'dist-tags': { latest: '9.1.0', next: '10.1.0' },
        versions: { '9.1.0': {}, '10.1.0': {} },
      });
    const r = await runPackageCheck(...bash(`npx eslint@${spec}`), CFG, project);
    expect(r.verdict).toBe('block');
    expect(r.findings[0].version).toBe('10.1.0');
  });
});

it('resolves a bare npm alias to the target package latest', async () => {
  indexWith('npm', 'eslint', [{ id: 'MAL-TEST-ALIAS', versions: ['10.0.0'] }]);
  routes['http://registry.test/eslint'] = () => npmDoc('10.0.0');
  const result = await runPackageCheck(...bash('npm install lint@npm:eslint'), CFG);
  expect(result.verdict).toBe('block');
  expect(result.findings[0].version).toBe('10.0.0');
});

describe('runPackageCheck — beyond npm and PyPI (node9Firewall#360)', () => {
  const osvAnswer = (ids: string[][]) => () =>
    json({ results: ids.map((list) => ({ vulns: list.map((id) => ({ id })) })) });

  it('a pinned RubyGems version OSV online marks malicious blocks; no registry is asked', async () => {
    routes['http://osv.test/v1/querybatch'] = osvAnswer([['MAL-0000-0101']]);
    const r = await runPackageCheck(...bash('gem install example-mal-gem -v 1.0.0'), CFG);
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('RubyGems package "example-mal-gem@1.0.0"');
    expect(r.reason).toContain('MAL-0000-0101');
    expect(calls).toEqual(['http://osv.test/v1/querybatch']);
  });

  it('unpinned with a malicious record online: review, as an unpinned npm install is', async () => {
    routes['http://osv.test/v1/querybatch'] = osvAnswer([['MAL-0000-0102']]);
    const r = await runPackageCheck(...bash('dotnet add package Example.Mal'), CFG);
    expect(r.verdict).toBe('review');
    expect(r.reason).toContain('NuGet package "Example.Mal" has known malicious versions');
    expect(r.misses).toEqual([]);
  });

  it('the online query carries the OSV ecosystem name and the name as written', async () => {
    let body = '';
    routes['http://osv.test/v1/querybatch'] = (init) => {
      body = String(init?.body);
      return osvAnswer([[]])();
    };
    await runPackageCheck(...bash('code --install-extension Acme.Widget@1.2.3'), CFG);
    expect(JSON.parse(body)).toEqual({
      queries: [{ package: { name: 'Acme.Widget', ecosystem: 'VSCode' }, version: '1.2.3' }],
    });
  });

  it('a Go package path is looked up by every module prefix, longest first', async () => {
    let body = '';
    routes['http://osv.test/v1/querybatch'] = (init) => {
      body = String(init?.body);
      return osvAnswer([[], [], ['MAL-0000-0103'], []])();
    };
    const r = await runPackageCheck(
      ...bash('go install example.test/owner/mod/cmd/tool@latest'),
      CFG
    );
    expect(
      JSON.parse(body).queries.map((q: { package: { name: string } }) => q.package.name)
    ).toEqual([
      'example.test/owner/mod/cmd/tool',
      'example.test/owner/mod/cmd',
      'example.test/owner/mod',
      'example.test/owner',
    ]);
    expect(r.verdict).toBe('review');
    expect(r.reason).toContain('MAL-0000-0103');
  });

  it('a Go module the local index marks malicious in every version blocks a sub-package install', async () => {
    indexWith('Go', 'example.test/owner/mod', [{ id: 'MAL-0000-0104', all: true }]);
    const r = await runPackageCheck(...bash('go get example.test/owner/mod/sub@v1.0.0'), CFG);
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('Go module "example.test/owner/mod/sub@1.0.0"');
    expect(calls).toEqual([]);
  });

  it('a clean fresh crates.io index allows without any network call', async () => {
    indexWith('crates.io', 'example-other', [{ id: 'MAL-0000-0105', all: true }]);
    const r = await runPackageCheck(...bash('cargo add example-clean@1.0.0'), CFG);
    expect(r.verdict).toBe('allow');
    expect(calls).toEqual([]);
    expect(r.misses).toEqual([]);
  });

  it('crates.io names match across - and _', async () => {
    indexWith('crates.io', 'example-mal-crate', [{ id: 'MAL-0000-0106', versions: ['0.1.0'] }]);
    const r = await runPackageCheck(...bash('cargo add example_mal_crate@0.1.0'), CFG);
    expect(r.verdict).toBe('block');
  });

  it('OSV online down: allow with a miss, and still no registry request', async () => {
    routes['http://osv.test/v1/querybatch'] = () => json({}, 503);
    const r = await runPackageCheck(...bash('composer require acme/widget'), CFG);
    expect(r.verdict).toBe('allow');
    expect(r.misses.join(' ')).toContain('Packagist package "acme/widget"');
    expect(calls).toEqual(['http://osv.test/v1/querybatch']);
  });
});

describe('runPackageCheck — abbreviated document over the size cap (fw#372 A10)', () => {
  const tooLarge = () =>
    new Response('{}', {
      status: 200,
      headers: { 'content-type': 'application/json', 'content-length': String(17 * 1024 * 1024) },
    });
  it('resolves the version from the version document, so a record for other versions is not a block', async () => {
    indexWith('npm', 'node9-canary-big', [{ id: 'MAL-0000-0002', versions: ['1.0.0'] }]);
    routes['http://registry.test/node9-canary-big'] = tooLarge;
    routes['http://registry.test/node9-canary-big/latest'] = () =>
      json({ name: 'node9-canary-big', version: '2.0.0', scripts: { test: 'vitest' } });
    const r = await runPackageCheck(...bash('npm i node9-canary-big'), {
      ...CFG,
      newPackage: 'off',
    });
    expect(r.verdict).toBe('allow');
    expect(r.misses.join('\n')).toMatch(/size cap/);
    expect(calls).toContain('http://registry.test/node9-canary-big/latest');
  });
  it('an install script in the version document is still a finding', async () => {
    routes['http://registry.test/node9-canary-big'] = tooLarge;
    routes['http://registry.test/node9-canary-big/latest'] = () =>
      json({
        name: 'node9-canary-big',
        version: '2.0.0',
        scripts: { postinstall: 'node setup.js' },
      });
    const r = await runPackageCheck(...bash('npm i node9-canary-big'), {
      ...CFG,
      newPackage: 'off',
    });
    expect(r.verdict).toBe('review');
    expect(r.findings.map((f) => f.kind)).toContain('install-script');
  });
  it('a range that latest does not satisfy claims no version, so a record keeps its review (review finding)', async () => {
    indexWith('npm', 'node9-canary-big', [{ id: 'MAL-0000-0003', versions: ['1.4.1'] }]);
    routes['http://registry.test/node9-canary-big'] = tooLarge;
    routes['http://registry.test/node9-canary-big/latest'] = () =>
      json({ name: 'node9-canary-big', version: '3.0.0', scripts: {} });
    const r = await runPackageCheck(...bash('npm i node9-canary-big@^1.2.0'), {
      ...CFG,
      newPackage: 'off',
      installScript: 'off',
    });
    expect(r.verdict).toBe('review');
    expect(r.findings[0].kind).toBe('malicious-unpinned');
  });
  it('a pinned version reads its own document', async () => {
    routes['http://registry.test/node9-canary-big'] = tooLarge;
    routes['http://registry.test/node9-canary-big/1.5.0'] = () =>
      json({ name: 'node9-canary-big', version: '1.5.0', scripts: {} });
    const r = await runPackageCheck(...bash('npm i node9-canary-big@1.5.0'), {
      ...CFG,
      newPackage: 'off',
    });
    expect(r.verdict).toBe('allow');
    expect(calls).toContain('http://registry.test/node9-canary-big/1.5.0');
  });
});

describe('runPackageCheck — registry documents between 2 MB and 16 MB are read (node9Firewall#393)', () => {
  const FRESH = new Date(Date.now() - 3 * 3_600_000).toISOString();
  /** A document whose Content-Length declares `mb` megabytes; the body is the JSON. */
  const sized = (body: unknown, mb: number) =>
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'content-type': 'application/json', 'content-length': String(mb * 1024 * 1024) },
    });
  it('npm: a 6 MB abbreviated document (nx) keeps its version list, so the release history is read', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-nx'] = () =>
      sized(
        {
          name: 'node9-canary-nx',
          modified: OLD,
          'dist-tags': { latest: '2.0.0' },
          versions: {
            '1.0.0': { hasInstallScript: true },
            '2.0.0': { hasInstallScript: true },
          },
        },
        6
      );
    const r = await runPackageCheck(...bash('pnpm add node9-canary-nx'), CFG);
    // The previous release ran the same script: no finding, no fallback miss.
    expect(r.verdict).toBe('allow');
    expect(r.misses).toEqual([]);
    expect(calls).not.toContain('http://registry.test/node9-canary-nx/latest');
  });
  it('PyPI: a 3 MB project document (boto3) still yields the version and its age', async () => {
    indexWith('PyPI', 'node9-canary-other', []);
    routes['http://pypi.test/pypi/node9-canary-big-py/json'] = () =>
      sized(
        {
          info: { version: '1.2.0' },
          urls: [{ filename: 'node9_canary_big_py-1.2.0.tar.gz', upload_time_iso_8601: FRESH }],
          releases: {
            '1.1.0': [{ filename: 'node9_canary_big_py-1.1.0.tar.gz' }],
            '1.2.0': [{ filename: 'node9_canary_big_py-1.2.0.tar.gz' }],
          },
        },
        3
      );
    const r = await runPackageCheck(...bash('pip install node9-canary-big-py'), CFG);
    expect(r.findings.map((f) => f.kind)).toEqual(['new']);
    expect(r.findings[0].version).toBe('1.2.0');
    // The only miss left is the provenance read this fake registry does not
    // serve; the document itself was read in full.
    expect(r.misses.join(' ')).not.toMatch(/metadata unavailable|too large/);
  });
});

describe('runPackageCheck: what the message claims about a name the registry does not have', () => {
  const QUIET = { ...CFG, newPackage: 'off' as const, installScript: 'off' as const };
  const absent = () => new Response('{"error":"Not found"}', { status: 404 });
  const found = () => new Response(null, { status: 200 });
  it('only the 404 is known: the message says the name is not there today, and what a later registration would do', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-nowhere'] = absent;
    const r = await runPackageCheck(...bash('npm install node9-canary-nowhere'), QUIET);
    expect(r.reason).toContain(
      '"node9-canary-nowhere" does not exist on npm today; if someone registers the name later, this command installs their code'
    );
    expect(r.findings[0].claim).toBeUndefined();
    // A 404 does not prove the name can be registered: the message never says it can.
    expect(r.reason).not.toMatch(/can be registered|anyone can register/i);
  });
  it('npm: an existing package one separator away is named, and the message says the install fails', async () => {
    indexWith('npm', 'node9canarytwin', []);
    routes['http://registry.test/node9canarytwin'] = absent;
    routes['http://registry.test/node9-canarytwin'] = found;
    const r = await runPackageCheck(...bash('npm install node9canarytwin'), QUIET);
    expect(r.verdict).toBe('review');
    expect(r.findings.map((f) => [f.kind, f.claim])).toEqual([
      ['absent', { state: 'similar-exists', similar: 'node9-canarytwin' }],
    ]);
    expect(r.reason).toContain(
      '"node9canarytwin" does not exist on npm, and "node9-canarytwin" does (the same name apart from separators); npm refuses a new name that close to an existing one, so the install fails. "node9-canarytwin" may be the package that was meant'
    );
    expect(r.reason).not.toMatch(/registers the name later/);
  });
  it('PyPI: the same, with the separator removed', async () => {
    indexWith('PyPI', 'node9-canary-twin', []);
    routes['http://pypi.test/pypi/node9-canary-twin/json'] = absent;
    routes['http://pypi.test/pypi/node9-canarytwin/json'] = found;
    const r = await runPackageCheck(...bash('pip install node9-canary-twin'), QUIET);
    expect(r.findings[0].claim).toEqual({ state: 'similar-exists', similar: 'node9-canarytwin' });
    expect(r.reason).toContain(
      '"node9-canary-twin" does not exist on PyPI, and "node9-canarytwin" does (the same name apart from separators); PyPI refuses a new name that close to an existing one, so the install fails. "node9-canarytwin" may be the package that was meant'
    );
  });
  it('PyPI: a standard library module is named as one, with no probe', async () => {
    indexWith('PyPI', 'sqlite3', []);
    routes['http://pypi.test/pypi/sqlite3/json'] = absent;
    const r = await runPackageCheck(...bash('pip install sqlite3'), QUIET);
    expect(r.findings.map((f) => [f.kind, f.claim])).toEqual([['absent', { state: 'stdlib' }]]);
    expect(r.reason).toContain(
      '"sqlite3" is a Python standard library module, not a PyPI project; PyPI does not allow that name, so the install fails'
    );
    expect(calls.filter((c) => c.startsWith('http://pypi.test/'))).toEqual([
      'http://pypi.test/pypi/sqlite3/json',
    ]);
  });
  it('PyPI: a quarantined project is registered, and the message says so', async () => {
    indexWith('PyPI', 'node9-canary-other', []);
    routes['http://pypi.test/pypi/node9-canary-held/json'] = absent;
    routes['http://pypi.test/simple/node9-canary-held/'] = () =>
      new Response(JSON.stringify({ files: [], 'project-status': { status: 'quarantined' } }), {
        status: 200,
      });
    const r = await runPackageCheck(...bash('pip install node9-canary-held'), QUIET);
    expect(r.verdict).toBe('review');
    expect(r.findings.map((f) => [f.kind, f.claim])).toEqual([
      ['absent', { state: 'quarantined' }],
    ]);
    expect(r.reason).toContain(
      '"node9-canary-held" is registered on PyPI, and PyPI has quarantined the project, so the install fails today'
    );
    expect(r.reason).not.toMatch(/does not exist|registers the name|malicious/);
  });
  it('the hook never reads the full PyPI project list', async () => {
    indexWith('PyPI', 'node9-canary-nowhere', []);
    routes['http://pypi.test/pypi/node9-canary-nowhere/json'] = absent;
    await runPackageCheck(...bash('pip install node9-canary-nowhere'), QUIET);
    expect(calls).not.toContain('http://pypi.test/simple/');
  });
  it('a name that may come from a private registry is never probed', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-private'] = absent;
    routes['http://registry.test/node9canary-private'] = found;
    const r = await runPackageCheck(
      ...bash('npm install --registry https://npm.corp.example node9-canary-private'),
      QUIET
    );
    expect(r.findings).toEqual([]);
    expect(calls.filter((c) => c !== 'http://registry.test/node9-canary-private')).toEqual([]);
  });
});

describe('runPackageCheck — a name the registry does not have, and a takeover placeholder (node9Firewall#385 wave 3)', () => {
  const QUIET = { ...CFG, newPackage: 'off' as const, installScript: 'off' as const };
  const absent = () => new Response('{"error":"Not found"}', { status: 404 });
  it('npm: a 404 on the package document is a review that names the registry', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-nowhere'] = absent;
    const r = await runPackageCheck(...bash('npm install node9-canary-nowhere'), QUIET);
    expect(r.verdict).toBe('review');
    expect(r.findings.map((f) => f.kind)).toEqual(['absent']);
    expect(r.reason).toContain('"node9-canary-nowhere" does not exist on npm');
    expect(r.misses).toEqual([]);
  });
  it('PyPI: an unpinned install of a name no project has is a review', async () => {
    indexWith('PyPI', 'node9-canary-other', []);
    routes['http://pypi.test/pypi/node9-canary-nowhere/json'] = absent;
    const r = await runPackageCheck(...bash('pip install node9-canary-nowhere'), QUIET);
    expect(r.findings.map((f) => f.kind)).toEqual(['absent']);
    expect(r.reason).toContain('does not exist on PyPI');
  });
  it('PyPI: a pinned install 404s for a version the project never had, which says nothing about the name', async () => {
    indexWith('PyPI', 'node9-canary-other', []);
    routes['http://pypi.test/pypi/node9-canary-real/9.9.9/json'] = absent;
    const r = await runPackageCheck(...bash('pip install node9-canary-real==9.9.9'), QUIET);
    expect(r.verdict).toBe('allow');
    expect(r.misses.join(' ')).toContain('registry metadata unavailable');
  });
  it('a pinned npm install still asks the registry when only this signal is on', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-nowhere'] = absent;
    const r = await runPackageCheck(...bash('npm i node9-canary-nowhere@1.0.0'), QUIET);
    expect(r.findings.map((f) => f.kind)).toEqual(['absent']);
  });
  it('a removed package keeps its malicious record: block, with the absent note beside it', async () => {
    indexWith('npm', 'node9-canary-gone', [{ id: 'MAL-0000-0009', all: true }]);
    routes['http://registry.test/node9-canary-gone'] = absent;
    const r = await runPackageCheck(...bash('npm i node9-canary-gone'), QUIET);
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('MAL-0000-0009');
    expect(r.findings.map((f) => f.kind).sort()).toEqual(['absent', 'malicious']);
  });
  it('lookalike off: a 404 is a miss, never a finding', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-nowhere'] = absent;
    const r = await runPackageCheck(...bash('npm install node9-canary-nowhere'), {
      ...QUIET,
      lookalike: 'off',
    });
    expect(r.verdict).toBe('allow');
    expect(r.findings).toEqual([]);
  });
  it('a registry named on the command line: the public 404 proves nothing', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-private'] = absent;
    const r = await runPackageCheck(
      ...bash('npm install --registry https://npm.corp.example node9-canary-private'),
      QUIET
    );
    expect(r.findings).toEqual([]);
  });
  it('a private registry in the project .npmrc: no finding', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-private'] = absent;
    const project = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgcheck-proj-'));
    try {
      fs.writeFileSync(path.join(project, '.npmrc'), 'registry=https://npm.corp.example/\n');
      const r = await runPackageCheck(...bash('npm install node9-canary-private'), QUIET, project);
      expect(r.findings).toEqual([]);
      // The same command from a project without that file asks.
      const plain = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgcheck-plain-'));
      try {
        const r2 = await runPackageCheck(...bash('npm install node9-canary-private'), QUIET, plain);
        expect(r2.findings.map((f) => f.kind)).toEqual(['absent']);
      } finally {
        fs.rmSync(plain, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(project, { recursive: true, force: true });
    }
  });
  it('a public mirror in the config does not count as a private registry', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-nowhere'] = absent;
    const project = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgcheck-proj-'));
    try {
      fs.writeFileSync(path.join(project, '.npmrc'), 'registry=https://registry.npmjs.org/\n');
      const r = await runPackageCheck(...bash('npm install node9-canary-nowhere'), QUIET, project);
      expect(r.findings.map((f) => f.kind)).toEqual(['absent']);
    } finally {
      fs.rmSync(project, { recursive: true, force: true });
    }
  });
  it('an allowlisted name is never looked up, so never absent', async () => {
    const r = await runPackageCheck(...bash('npm install node9-canary-nowhere'), {
      ...QUIET,
      allow: ['node9-canary-*'],
    });
    expect(r.verdict).toBe('allow');
    expect(calls).toEqual([]);
  });
  it("npm's security holding package in place of a removed one is a review", async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-held'] = () =>
      json({
        name: 'node9-canary-held',
        description: 'security holding package',
        modified: OLD,
        'dist-tags': { latest: '0.0.1-security' },
        versions: { '0.0.1-security': {} },
      });
    const r = await runPackageCheck(...bash('npm i node9-canary-held'), QUIET);
    expect(r.verdict).toBe('review');
    expect(r.findings.map((f) => f.kind)).toEqual(['placeholder']);
    expect(r.reason).toContain('removed by npm as malicious');
  });
  it('a real package whose latest happens to end in -security, among other versions, is not a placeholder', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-sec'] = () =>
      json({
        name: 'node9-canary-sec',
        modified: OLD,
        'dist-tags': { latest: '2.0.0-security' },
        versions: { '1.0.0': {}, '2.0.0-security': {} },
      });
    const r = await runPackageCheck(...bash('npm i node9-canary-sec'), QUIET);
    expect(r.findings).toEqual([]);
  });
});

describe('runPackageCheck — a name that looks like a popular one (node9Firewall#385 wave 3)', () => {
  const QUIET = { ...CFG, newPackage: 'off' as const, installScript: 'off' as const };
  const DAY = 86_400_000;
  const isAbbrev = (init?: RequestInit) =>
    String((init?.headers as Record<string, string> | undefined)?.Accept ?? '').includes(
      'install-v1'
    );
  /** An npm package with one version, created `ageDays` ago. */
  const npmPackage = (createdMs: number) => (init?: RequestInit) =>
    isAbbrev(init)
      ? npmDoc('1.0.0')
      : json({ time: { created: new Date(createdMs).toISOString(), '1.0.0': OLD } });
  beforeEach(() => {
    process.env.NODE9_NPM_DOWNLOADS_URL = 'http://downloads.test';
    _setPopularNamesForTests({ npm: ['node9-canary-famous'], PyPI: ['node9-canary-famous'] });
    indexWith('npm', 'node9-canary-other', []);
    indexWith('PyPI', 'node9-canary-other', []);
  });
  afterEach(() => {
    _setPopularNamesForTests(null);
    delete process.env.NODE9_NPM_DOWNLOADS_URL;
  });

  it('a young package one letter off a popular name is a review that names both', async () => {
    routes['http://registry.test/node9-canary-famuos'] = npmPackage(Date.now() - 12 * DAY);
    const r = await runPackageCheck(...bash('npm install node9-canary-famuos'), QUIET);
    expect(r.verdict).toBe('review');
    expect(r.findings.map((f) => f.kind)).toEqual(['lookalike']);
    expect(r.reason).toContain('looks like "node9-canary-famous" (one letter off)');
    expect(r.reason).toContain('first published 12 days ago');
  });
  it('the age already known and old: the downloads still decide, the document is not read twice', async () => {
    const FRESH = new Date(Date.now() - 3 * 3_600_000).toISOString();
    // Modified inside the window: npmInfo reads the full document (created 900 days ago).
    routes['http://registry.test/node9-canary-famuos'] = (init) =>
      isAbbrev(init)
        ? npmDoc('1.0.0', { modified: FRESH })
        : json({ time: { created: new Date(Date.now() - 900 * DAY).toISOString(), '1.0.0': OLD } });
    routes['http://downloads.test/downloads/point/last-week/node9-canary-famuos'] = () =>
      json({ downloads: 17, package: 'node9-canary-famuos' });
    const r = await runPackageCheck(...bash('npm install node9-canary-famuos'), QUIET);
    expect(r.findings.map((f) => f.kind)).toEqual(['lookalike']);
    expect(r.reason).toContain('had 17 downloads last week');
    expect(calls.filter((u) => u === 'http://registry.test/node9-canary-famuos')).toHaveLength(2);
  });
  it('an old package with few downloads is a review by its downloads', async () => {
    routes['http://registry.test/node9-canary-famuos'] = npmPackage(Date.now() - 900 * DAY);
    routes['http://downloads.test/downloads/point/last-week/node9-canary-famuos'] = () =>
      json({ downloads: 17, package: 'node9-canary-famuos' });
    const r = await runPackageCheck(...bash('npm install node9-canary-famuos'), QUIET);
    expect(r.findings.map((f) => f.kind)).toEqual(['lookalike']);
    expect(r.reason).toContain('had 17 downloads last week');
  });
  it('an old, well-downloaded neighbour is a real package: no finding', async () => {
    routes['http://registry.test/node9-canary-famuos'] = npmPackage(Date.now() - 900 * DAY);
    routes['http://downloads.test/downloads/point/last-week/node9-canary-famuos'] = () =>
      json({ downloads: 48_000, package: 'node9-canary-famuos' });
    const r = await runPackageCheck(...bash('npm install node9-canary-famuos'), QUIET);
    expect(r.verdict).toBe('allow');
    expect(r.findings).toEqual([]);
  });
  it('a name the downloads API never counted has no downloads', async () => {
    routes['http://registry.test/node9-canary-famuos'] = npmPackage(Date.now() - 900 * DAY);
    routes['http://downloads.test/downloads/point/last-week/node9-canary-famuos'] = () =>
      json({ error: 'package node9-canary-famuos not found' }, 404);
    const r = await runPackageCheck(...bash('npm install node9-canary-famuos'), QUIET);
    expect(r.reason).toContain('had 0 downloads last week');
  });
  it('age and downloads both unreadable: a miss, not a finding', async () => {
    routes['http://registry.test/node9-canary-famuos'] = (init) =>
      isAbbrev(init) ? npmDoc('1.0.0') : json({}, 503);
    routes['http://downloads.test/downloads/point/last-week/node9-canary-famuos'] = () =>
      json({}, 503);
    const r = await runPackageCheck(...bash('npm install node9-canary-famuos'), QUIET);
    expect(r.verdict).toBe('allow');
    expect(r.misses.join(' ')).toContain('age and downloads could not be read');
  });
  it('absent and alike: one finding that says both', async () => {
    routes['http://registry.test/node9-canary-famuos'] = () =>
      new Response('{"error":"Not found"}', { status: 404 });
    const r = await runPackageCheck(...bash('npm install node9-canary-famuos'), QUIET);
    expect(r.findings.map((f) => f.kind)).toEqual(['lookalike']);
    expect(r.reason).toContain('looks like "node9-canary-famous"');
    expect(r.reason).toContain('does not exist on npm');
  });
  it('PyPI: the project document says when the project first existed', async () => {
    const young = new Date(Date.now() - 20 * DAY).toISOString();
    routes['http://pypi.test/pypi/node9-canary-famuos/json'] = () =>
      json({
        info: { version: '0.2.0' },
        urls: [{ filename: 'node9_canary_famuos-0.2.0.tar.gz', upload_time_iso_8601: young }],
        releases: {
          '0.1.0': [{ filename: 'node9_canary_famuos-0.1.0.tar.gz', upload_time_iso_8601: young }],
          '0.2.0': [{ filename: 'node9_canary_famuos-0.2.0.tar.gz', upload_time_iso_8601: young }],
        },
      });
    const r = await runPackageCheck(...bash('pip install node9-canary-famuos'), QUIET);
    expect(r.findings.map((f) => f.kind)).toEqual(['lookalike']);
    expect(r.reason).toContain('first published 20 days ago');
    expect(calls).toHaveLength(1);
  });
  it('the popular name itself, and a name nothing resembles, are not looked into', async () => {
    routes['http://registry.test/node9-canary-famous'] = npmPackage(Date.now() - 5 * DAY);
    routes['http://registry.test/node9-canary-nothing-alike'] = npmPackage(Date.now() - 5 * DAY);
    for (const name of ['node9-canary-famous', 'node9-canary-nothing-alike']) {
      calls.length = 0;
      const r = await runPackageCheck(...bash(`npm install ${name}`), QUIET);
      expect(r.findings, name).toEqual([]);
      expect(calls, name).toEqual([`http://registry.test/${name}`]);
    }
  });
  it('the 2.27.0 registrySignals:false turns this signal off with the others (no registry call)', async () => {
    routes['http://registry.test/node9-canary-famuos'] = npmPackage(Date.now() - 5 * DAY);
    const r = await runPackageCheck(...bash('npm install node9-canary-famuos@1.0.0'), {
      ...QUIET,
      lookalike: 'off',
    });
    expect(r.findings).toEqual([]);
    expect(calls).toEqual([]);
  });
  it('lookalike off: nothing is compared', async () => {
    routes['http://registry.test/node9-canary-famuos'] = npmPackage(Date.now() - 5 * DAY);
    const r = await runPackageCheck(...bash('npm install node9-canary-famuos'), {
      ...QUIET,
      lookalike: 'off',
    });
    expect(r.findings).toEqual([]);
    expect(calls).toEqual(['http://registry.test/node9-canary-famuos']);
  });
});

describe('runPackageCheck — a young release of an established package (node9Firewall#385 wave 3, A3 option b)', () => {
  const DAY = 86_400_000;
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
  const isAbbrev = (init?: RequestInit) =>
    String((init?.headers as Record<string, string> | undefined)?.Accept ?? '').includes(
      'install-v1'
    );
  /** An npm package: created `createdMs` ago, previous release `previousMs` ago, latest 3 h old. */
  const established =
    (createdMs: number, previousMs: number, withCreated = true) =>
    (init?: RequestInit) =>
      isAbbrev(init)
        ? json({
            name: 'x',
            modified: ago(3 * 3_600_000),
            'dist-tags': { latest: '1.1.0' },
            versions: { '1.0.0': {}, '1.1.0': {} },
          })
        : json({
            time: {
              ...(withCreated ? { created: ago(createdMs) } : {}),
              '1.0.0': ago(previousMs),
              '1.1.0': ago(3 * 3_600_000),
            },
          });
  beforeEach(() => indexWith('npm', 'node9-canary-other', []));

  it('Standard: a package over a year old that released within 180 days is its cadence, no finding', async () => {
    routes['http://registry.test/node9-canary-steady'] = established(900 * DAY, 20 * DAY);
    const r = await runPackageCheck(...bash('npm install node9-canary-steady'), CFG);
    expect(r.verdict).toBe('allow');
    expect(r.findings).toEqual([]);
  });
  it('Strict (establishedAge: review): the same release still asks', async () => {
    routes['http://registry.test/node9-canary-steady'] = established(900 * DAY, 20 * DAY);
    const r = await runPackageCheck(...bash('npm install node9-canary-steady'), {
      ...CFG,
      establishedAge: 'review',
    });
    expect(r.findings.map((f) => f.kind)).toEqual(['new']);
  });
  it('a revival: the previous release is over 180 days old, so the young one asks', async () => {
    routes['http://registry.test/node9-canary-dormant'] = established(900 * DAY, 200 * DAY);
    const r = await runPackageCheck(...bash('npm install node9-canary-dormant'), CFG);
    expect(r.findings.map((f) => f.kind)).toEqual(['new']);
  });
  it('a package under a year old asks', async () => {
    routes['http://registry.test/node9-canary-young'] = established(100 * DAY, 10 * DAY);
    const r = await runPackageCheck(...bash('npm install node9-canary-young'), CFG);
    expect(r.findings.map((f) => f.kind)).toEqual(['new']);
  });
  it('the creation time unreadable: the finding is kept', async () => {
    routes['http://registry.test/node9-canary-nocreated'] = established(900 * DAY, 20 * DAY, false);
    const r = await runPackageCheck(...bash('npm install node9-canary-nocreated'), CFG);
    expect(r.findings.map((f) => f.kind)).toEqual(['new']);
  });
  it('a new install script on the steady release is its own finding and stands', async () => {
    routes['http://registry.test/node9-canary-steady'] = (init) =>
      isAbbrev(init)
        ? json({
            name: 'x',
            modified: ago(3 * 3_600_000),
            'dist-tags': { latest: '1.1.0' },
            versions: { '1.0.0': {}, '1.1.0': { hasInstallScript: true } },
          })
        : json({
            time: { created: ago(900 * DAY), '1.0.0': ago(20 * DAY), '1.1.0': ago(3 * 3_600_000) },
          });
    const r = await runPackageCheck(...bash('npm install node9-canary-steady'), CFG);
    expect(r.findings.map((f) => f.kind)).toEqual(['install-script']);
  });
  it('PyPI, pinned: the project document gives the creation and the previous release', async () => {
    indexWith('PyPI', 'node9-canary-other', []);
    const fresh = ago(3 * 3_600_000);
    routes['http://pypi.test/pypi/node9-canary-steady/1.1.0/json'] = () =>
      json({
        info: { version: '1.1.0' },
        urls: [{ filename: 'node9_canary_steady-1.1.0.tar.gz', upload_time_iso_8601: fresh }],
      });
    routes['http://pypi.test/pypi/node9-canary-steady/json'] = () =>
      json({
        info: { version: '1.1.0' },
        urls: [{ filename: 'node9_canary_steady-1.1.0.tar.gz', upload_time_iso_8601: fresh }],
        releases: {
          '1.0.0': [{ filename: 'a-1.0.0.tar.gz', upload_time_iso_8601: ago(800 * DAY) }],
          '1.0.5': [{ filename: 'a-1.0.5.tar.gz', upload_time_iso_8601: ago(20 * DAY) }],
          '1.1.0': [{ filename: 'a-1.1.0.tar.gz', upload_time_iso_8601: fresh }],
        },
      });
    const r = await runPackageCheck(...bash('pip install node9-canary-steady==1.1.0'), CFG);
    expect(r.findings).toEqual([]);
    const strict = await runPackageCheck(...bash('pip install node9-canary-steady==1.1.0'), {
      ...CFG,
      establishedAge: 'review',
    });
    expect(strict.findings.map((f) => f.kind)).toEqual(['new']);
  });
});

describe('runPackageCheck — the release before this one (node9Firewall#385)', () => {
  const FRESH = new Date(Date.now() - 3 * 3_600_000).toISOString();
  const isAbbrev = (init?: RequestInit) =>
    String((init?.headers as Record<string, string> | undefined)?.Accept ?? '').includes(
      'install-v1'
    );
  type V = { script?: boolean; prov?: boolean };
  const prov = (name: string, v: string) => ({
    url: `http://registry.test/-/npm/v1/attestations/${name}@${v}`,
    provenance: { predicateType: 'https://slsa.dev/provenance/v1' },
  });
  /** An abbreviated document with a version list, newest = latest. */
  function npmHistory(name: string, versions: Record<string, V>, modified = OLD) {
    const keys = Object.keys(versions);
    return json({
      name,
      modified,
      'dist-tags': { latest: keys[keys.length - 1] },
      versions: Object.fromEntries(
        keys.map((v) => [
          v,
          {
            hasInstallScript: versions[v].script || undefined,
            dist: versions[v].prov ? { attestations: prov(name, v) } : {},
          },
        ])
      ),
    });
  }
  /** An npm attestation document whose SLSA provenance names `repo`. */
  function attestation(repo: string) {
    const statement = {
      predicate: { buildDefinition: { externalParameters: { workflow: { repository: repo } } } },
    };
    return json({
      attestations: [
        { predicateType: 'https://github.com/npm/attestation/tree/main/specs/publish/v0.1' },
        {
          predicateType: 'https://slsa.dev/provenance/v1',
          bundle: {
            dsseEnvelope: { payload: Buffer.from(JSON.stringify(statement)).toString('base64') },
          },
        },
      ],
    });
  }
  const att = (name: string, v: string) =>
    `http://registry.test/-/npm/v1/attestations/${name}@${v}`;

  describe('install scripts', () => {
    it('a script the previous release also ran is no finding (esbuild, bcrypt)', async () => {
      indexWith('npm', 'node9-canary-other', []);
      routes['http://registry.test/node9-canary-native'] = () =>
        npmHistory('node9-canary-native', { '1.0.0': { script: true }, '1.1.0': { script: true } });
      const r = await runPackageCheck(...bash('npm i node9-canary-native'), CFG);
      expect(r.verdict).toBe('allow');
      expect(calls).toHaveLength(1);
    });
    it('a script that appears in this release is a finding (the Shai-Hulud shape)', async () => {
      indexWith('npm', 'node9-canary-other', []);
      routes['http://registry.test/node9-canary-native'] = () =>
        npmHistory('node9-canary-native', { '1.0.0': {}, '1.1.0': { script: true } });
      const r = await runPackageCheck(...bash('npm i node9-canary-native'), CFG);
      expect(r.findings.map((f) => f.kind)).toEqual(['install-script']);
    });
    it('a first release with a script is a finding', async () => {
      indexWith('npm', 'node9-canary-other', []);
      routes['http://registry.test/node9-canary-native'] = () =>
        npmHistory('node9-canary-native', { '1.0.0': { script: true } });
      const r = await runPackageCheck(...bash('npm i node9-canary-native'), CFG);
      expect(r.findings.map((f) => f.kind)).toEqual(['install-script']);
    });
    it('a prerelease is not "the release before"', async () => {
      indexWith('npm', 'node9-canary-other', []);
      routes['http://registry.test/node9-canary-native'] = () =>
        npmHistory('node9-canary-native', {
          '1.0.0': {},
          '1.1.0-beta.1': { script: true },
          '1.1.0': { script: true },
        });
      const r = await runPackageCheck(...bash('npm i node9-canary-native'), CFG);
      expect(r.findings.map((f) => f.kind)).toEqual(['install-script']);
    });
  });

  describe('provenance (npm)', () => {
    const young = (versions: Record<string, V>) => (init?: RequestInit) =>
      isAbbrev(init)
        ? npmHistory('node9-canary-ci', versions, FRESH)
        : json({ time: { '2.0.0': FRESH } });

    it('a young release built from the same repository as the one before it passes', async () => {
      indexWith('npm', 'node9-canary-other', []);
      routes['http://registry.test/node9-canary-ci'] = young({
        '1.0.0': { prov: true },
        '2.0.0': { prov: true, script: true },
      });
      routes[att('node9-canary-ci', '2.0.0')] = () => attestation('https://github.com/acme/ci');
      routes[att('node9-canary-ci', '1.0.0')] = () => attestation('https://github.com/Acme/ci.git');
      const r = await runPackageCheck(...bash('npm i node9-canary-ci'), CFG);
      expect(r.verdict).toBe('allow');
      expect(r.findings).toEqual([]);
    });
    it('built from another repository: the findings stay', async () => {
      indexWith('npm', 'node9-canary-other', []);
      routes['http://registry.test/node9-canary-ci'] = young({
        '1.0.0': { prov: true },
        '2.0.0': { prov: true },
      });
      routes[att('node9-canary-ci', '2.0.0')] = () => attestation('https://github.com/evil/fork');
      routes[att('node9-canary-ci', '1.0.0')] = () => attestation('https://github.com/acme/ci');
      const r = await runPackageCheck(...bash('npm i node9-canary-ci'), CFG);
      expect(r.findings.map((f) => f.kind)).toEqual(['new']);
    });
    it('provenance that disappears is a finding, even outside the age window, with no extra request', async () => {
      indexWith('npm', 'node9-canary-other', []);
      routes['http://registry.test/node9-canary-ci'] = () =>
        npmHistory('node9-canary-ci', { '1.0.0': { prov: true }, '1.0.1': {} });
      const r = await runPackageCheck(...bash('npm i node9-canary-ci'), CFG);
      expect(r.verdict).toBe('review');
      expect(r.findings.map((f) => f.kind)).toEqual(['provenance-drop']);
      expect(r.reason).toContain('without the provenance its previous release (1.0.0) had');
      expect(calls).toHaveLength(1);
    });
    it('an unreadable provenance record keeps the findings and records a miss', async () => {
      indexWith('npm', 'node9-canary-other', []);
      routes['http://registry.test/node9-canary-ci'] = young({
        '1.0.0': { prov: true },
        '2.0.0': { prov: true },
      });
      routes[att('node9-canary-ci', '2.0.0')] = () => json({}, 500);
      routes[att('node9-canary-ci', '1.0.0')] = () => attestation('https://github.com/acme/ci');
      const r = await runPackageCheck(...bash('npm i node9-canary-ci'), CFG);
      expect(r.findings.map((f) => f.kind)).toEqual(['new']);
      expect(r.misses.join('\n')).toContain('provenance unreadable');
    });
    it('a known malicious release is blocked whatever its provenance', async () => {
      indexWith('npm', 'node9-canary-ci', [{ id: 'MAL-0000-0009', versions: ['2.0.0'] }]);
      routes['http://registry.test/node9-canary-ci'] = young({
        '1.0.0': { prov: true },
        '2.0.0': { prov: true },
      });
      routes[att('node9-canary-ci', '2.0.0')] = () => attestation('https://github.com/acme/ci');
      routes[att('node9-canary-ci', '1.0.0')] = () => attestation('https://github.com/acme/ci');
      const r = await runPackageCheck(...bash('npm i node9-canary-ci'), CFG);
      expect(r.verdict).toBe('block');
    });
  });

  describe('provenance (PyPI)', () => {
    const recent = new Date(Date.now() - 3_600_000).toISOString();
    const project = (name: string) =>
      json({
        info: { version: '2.0' },
        urls: [{ upload_time_iso_8601: recent, filename: `${name}-2.0.tar.gz` }],
        releases: {
          '1.9': [{ filename: `${name}-1.9.tar.gz` }],
          '2.0rc1': [{ filename: `${name}-2.0rc1.tar.gz` }],
          '2.0': [{ filename: `${name}-2.0.tar.gz` }],
        },
      });
    const integrity = (name: string, v: string) =>
      `http://pypi.test/integrity/${name}/${v}/${name}-${v}.tar.gz/provenance`;
    const bundle = (repository: string) =>
      json({
        version: 1,
        attestation_bundles: [{ publisher: { kind: 'GitHub', repository, workflow: 'r.yml' } }],
      });

    it('a young release uploaded by the same Trusted Publisher repository passes', async () => {
      indexWith('PyPI', 'node9-canary-other', []);
      routes['http://pypi.test/pypi/node9-canary-py/json'] = () => project('node9-canary-py');
      routes[integrity('node9-canary-py', '2.0')] = () => bundle('acme/py');
      routes[integrity('node9-canary-py', '1.9')] = () => bundle('acme/py');
      const r = await runPackageCheck(...bash('pip install node9-canary-py'), CFG);
      expect(r.verdict).toBe('allow');
    });
    it('a pinned install reads the history it needs only because of a finding', async () => {
      indexWith('PyPI', 'node9-canary-other', []);
      routes['http://pypi.test/pypi/node9-canary-py/2.0/json'] = () =>
        json({
          info: { version: '2.0' },
          urls: [{ upload_time_iso_8601: recent, filename: 'node9-canary-py-2.0.tar.gz' }],
        });
      routes['http://pypi.test/pypi/node9-canary-py/json'] = () => project('node9-canary-py');
      routes[integrity('node9-canary-py', '2.0')] = () => bundle('acme/py');
      routes[integrity('node9-canary-py', '1.9')] = () => bundle('acme/py');
      const r = await runPackageCheck(...bash('pip install node9-canary-py==2.0'), CFG);
      expect(r.verdict).toBe('allow');
      expect(calls).toContain('http://pypi.test/pypi/node9-canary-py/json');
    });
    it('no provenance where the previous release had it: a finding of its own', async () => {
      indexWith('PyPI', 'node9-canary-other', []);
      routes['http://pypi.test/pypi/node9-canary-py/json'] = () => project('node9-canary-py');
      routes[integrity('node9-canary-py', '2.0')] = () => new Response('', { status: 404 });
      routes[integrity('node9-canary-py', '1.9')] = () => bundle('acme/py');
      const r = await runPackageCheck(...bash('pip install node9-canary-py'), CFG);
      expect(r.findings.map((f) => f.kind)).toEqual(['new', 'provenance-drop']);
    });
    it('neither release has provenance: the age finding stays', async () => {
      indexWith('PyPI', 'node9-canary-other', []);
      routes['http://pypi.test/pypi/node9-canary-py/json'] = () => project('node9-canary-py');
      routes[integrity('node9-canary-py', '2.0')] = () => new Response('', { status: 404 });
      routes[integrity('node9-canary-py', '1.9')] = () => new Response('', { status: 404 });
      const r = await runPackageCheck(...bash('pip install node9-canary-py'), CFG);
      expect(r.findings.map((f) => f.kind)).toEqual(['new']);
    });
  });
});

// A scan of history asks the advisory service once for everything it found,
// not once per call: the check reports what the index could not settle, and
// takes the answers back on a second reading.
describe('runPackageCheck: a history lookup', () => {
  const OFFLINE = { offline: true } as const;

  it('reports the queries the index could not settle, and sends nothing', async () => {
    const asked: Array<{ queries: object[]; publicOnly: boolean }> = [];
    const r = await runPackageCheck(...bash('pip install node9-canary-mal==1.4.0'), CFG, home, {
      ...OFFLINE,
      history: { unanswered: (queries, publicOnly) => asked.push({ queries, publicOnly }) },
    });
    expect(r.verdict).toBe('allow');
    expect(r.misses.join(' ')).toContain('no online lookup');
    expect(asked).toEqual([
      {
        queries: [{ ecosystem: 'PyPI', name: 'node9-canary-mal', version: '1.4.0' }],
        publicOnly: true,
      },
    ]);
    expect(calls).toEqual([]);
  });

  it('a pinned version the answers name is blocked, with the advisory id', async () => {
    const unanswered = vi.fn();
    const r = await runPackageCheck(...bash('pip install node9-canary-mal==1.4.0'), CFG, home, {
      ...OFFLINE,
      history: {
        answers: (q) => (q.name === 'node9-canary-mal' ? ['MAL-0000-0007'] : undefined),
        unanswered,
      },
    });
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('MAL-0000-0007');
    expect(r.misses).toEqual([]);
    expect(unanswered).not.toHaveBeenCalled();
    expect(calls).toEqual([]);
  });

  it('an unpinned install the answers name is a review: some version is on the list', async () => {
    const r = await runPackageCheck(...bash('pip install node9-canary-mal'), CFG, home, {
      ...OFFLINE,
      history: { answers: () => ['MAL-0000-0007'] },
    });
    expect(r.verdict).toBe('review');
    expect(r.reason).toContain('has known malicious versions');
  });

  it('an empty answer settles the package: allowed, no miss, nothing left to ask', async () => {
    const unanswered = vi.fn();
    const r = await runPackageCheck(...bash('npm install node9-canary-ok@2.0.0'), CFG, home, {
      ...OFFLINE,
      history: { answers: () => [], unanswered },
    });
    expect(r).toMatchObject({ verdict: 'allow', misses: [] });
    expect(unanswered).not.toHaveBeenCalled();
  });

  it('the index answers first: a package it covers is never reported as unanswered', async () => {
    indexWith('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', versions: ['1.0.0'] }]);
    const unanswered = vi.fn();
    const r = await runPackageCheck(...bash('npm install node9-canary-mal@1.0.0'), CFG, home, {
      ...OFFLINE,
      history: { unanswered },
    });
    expect(r.verdict).toBe('block');
    expect(unanswered).not.toHaveBeenCalled();
  });

  it('npx with a copy in node_modules is reported and answered like an install', async () => {
    const dir = path.join(home, 'node_modules', 'node9-canary-mal');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ version: '1.4.0' }));
    const unanswered = vi.fn();
    await runPackageCheck(...bash('npx node9-canary-mal'), CFG, home, {
      ...OFFLINE,
      history: { unanswered },
    });
    const query = { ecosystem: 'npm', name: 'node9-canary-mal', version: '1.4.0' };
    expect(unanswered).toHaveBeenCalledWith([query], true);
    const r = await runPackageCheck(...bash('npx node9-canary-mal'), CFG, home, {
      ...OFFLINE,
      history: { answers: () => ['MAL-0000-0007'] },
    });
    expect(r.verdict).toBe('block');
    expect(r.reason).toContain('installed npm package "node9-canary-mal@1.4.0"');
  });

  it('a registry flag on the command marks the names as not for the public service', async () => {
    const seen: boolean[] = [];
    await runPackageCheck(
      ...bash('npm install node9-canary-int@1.0.0 --registry https://npm.corp.example'),
      CFG,
      home,
      { ...OFFLINE, history: { unanswered: (_q, publicOnly) => seen.push(publicOnly) } }
    );
    expect(seen).toEqual([false]);
  });
});

// A package of a private registry: its name is compared with the local index
// and asked of no public service (docs: private-package-names-design, phase 1).
describe('runPackageCheck: names that may belong to a private registry', () => {
  let project: string;
  const HELD = 'it can come from a private registry';
  beforeEach(() => {
    _resetRegistryCache();
    project = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgcheck-private-'));
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    _setPopularNamesForTests(null);
    fs.rmSync(project, { recursive: true, force: true });
  });
  const file = (name: string, text: string) => fs.writeFileSync(path.join(project, name), text);

  const CASES: Array<[string, () => void, string, PackageEcosystem, string]> = [
    [
      'a scope mapped in .npmrc',
      () => file('.npmrc', '@node9-canary-corp:registry=https://npm.corp.example/\n'),
      'npm install @node9-canary-corp/billing-core',
      'npm',
      '@node9-canary-corp/billing-core',
    ],
    [
      'the default registry replaced in .npmrc',
      () => file('.npmrc', 'registry=https://repo.corp.example/npm/\n'),
      'npm install node9-canary-billing-core',
      'npm',
      'node9-canary-billing-core',
    ],
    [
      'an extra index in PIP_EXTRA_INDEX_URL',
      () => vi.stubEnv('PIP_EXTRA_INDEX_URL', 'https://pypi.corp.example/simple'),
      'pip install node9-canary-billing',
      'PyPI',
      'node9-canary-billing',
    ],
    [
      'index-url in pip.conf',
      () => file('pip.conf', '[global]\nindex-url = https://pypi.corp.example/simple\n'),
      'pip install node9-canary-billing==2.1.0',
      'PyPI',
      'node9-canary-billing',
    ],
    [
      'a registry named on the command',
      () => {},
      'npm install --registry https://npm.corp.example node9-canary-billing-core',
      'npm',
      'node9-canary-billing-core',
    ],
    [
      'an index named on the command',
      () => {},
      'uvx --index-url https://pypi.corp.example/simple node9-canary-mcp',
      'PyPI',
      'node9-canary-mcp',
    ],
    [
      'a registry on this machine',
      () => {},
      'npm install --registry http://localhost:4873 node9-canary-billing-core',
      'npm',
      'node9-canary-billing-core',
    ],
  ];

  it.each(CASES)(
    '%s, no local index: nothing is asked, and it is a miss',
    async (_n, setup, cmd) => {
      setup();
      const r = await runPackageCheck(...bash(cmd), CFG, project);
      expect(calls).toEqual([]);
      expect(r.verdict).toBe('allow');
      expect(r.misses.join('\n')).toContain(HELD);
    }
  );

  it.each(CASES)(
    '%s, a current local index: nothing is asked, and nothing is missing',
    async (_n, setup, cmd, eco) => {
      setup();
      indexWith(eco, 'node9-canary-other', []);
      const r = await runPackageCheck(...bash(cmd), CFG, project);
      expect(calls).toEqual([]);
      expect(r).toMatchObject({ verdict: 'allow', misses: [], checked: 1 });
    }
  );

  it.each(CASES)(
    '%s: a name on the malicious list is still stopped',
    async (_n, setup, cmd, eco, name) => {
      setup();
      indexWith(eco, name, [{ id: 'MAL-0000-0009', all: true }]);
      const r = await runPackageCheck(...bash(cmd), CFG, project);
      expect(calls).toEqual([]);
      expect(r.verdict).toBe('block');
      expect(r.reason).toContain('MAL-0000-0009');
    }
  );

  it('a mixed command: only the name outside the mapped scope is asked', async () => {
    file('.npmrc', '@node9-canary-corp:registry=https://npm.corp.example/\n');
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-pub'] = () => npmDoc('1.0.0');
    const r = await runPackageCheck(
      ...bash('npm install @node9-canary-corp/core node9-canary-pub@1.0.0'),
      { ...CFG, newPackage: 'off' },
      project
    );
    expect(calls).toEqual(['http://registry.test/node9-canary-pub']);
    expect(r.checked).toBe(2);
  });

  it('one of the most downloaded names is public behind any registry: it is asked', async () => {
    file('.npmrc', 'registry=https://repo.corp.example/npm/\n');
    _setPopularNamesForTests({ npm: ['node9-canary-popular'], PyPI: [] });
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-popular'] = () => npmDoc('1.0.0');
    await runPackageCheck(
      ...bash('npm install node9-canary-popular@1.0.0 node9-canary-own@1.0.0'),
      { ...CFG, newPackage: 'off' },
      project
    );
    expect(calls).toEqual(['http://registry.test/node9-canary-popular']);
  });

  it('a name outside the mapped scope can only be public: a 404 for it is still a finding', async () => {
    file('.npmrc', '@node9-canary-corp:registry=https://npm.corp.example/\n');
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-nowhere'] = () => json({}, 404);
    const r = await runPackageCheck(
      ...bash('npm install @node9-canary-corp/core node9-canary-nowhere'),
      CFG,
      project
    );
    expect(r.findings.map((f) => [f.pkg.name, f.kind])).toEqual([
      ['node9-canary-nowhere', 'absent'],
    ]);
  });

  it('a private registry for Python says nothing about npm names', async () => {
    file('pip.conf', '[global]\nindex-url = https://pypi.corp.example/simple\n');
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-pub'] = () => npmDoc('1.0.0');
    await runPackageCheck(
      ...bash('npm install node9-canary-pub@1.0.0'),
      { ...CFG, newPackage: 'off' },
      project
    );
    expect(calls).toEqual(['http://registry.test/node9-canary-pub']);
  });

  it('a private name takes no place under the per-command cap', async () => {
    file('.npmrc', '@node9-canary-corp:registry=https://npm.corp.example/\n');
    indexWith('npm', 'node9-canary-other', []);
    const names = Array.from({ length: 10 }, (_, i) => `node9-canary-pub${i}`);
    for (const n of names) routes[`http://registry.test/${n}`] = () => npmDoc('1.0.0');
    await runPackageCheck(
      ...bash(
        `npm install @node9-canary-corp/a @node9-canary-corp/b ${names.map((n) => `${n}@1.0.0`).join(' ')}`
      ),
      { ...CFG, newPackage: 'off' },
      project
    );
    expect([...calls].sort()).toEqual(names.map((n) => `http://registry.test/${n}`).sort());
  });

  it('an MCP server entry that names a registry: its package is asked of nobody', async () => {
    const r = await runPackageCheck(
      'Write',
      {
        file_path: path.join(project, '.mcp.json'),
        content: JSON.stringify({
          mcpServers: {
            own: {
              command: 'npx',
              args: ['-y', 'node9-canary-mcp'],
              env: { NPM_CONFIG_REGISTRY: 'https://npm.corp.example/' },
            },
          },
        }),
      },
      CFG,
      project
    );
    expect(calls).toEqual([]);
    expect(r.checked).toBe(1);
    expect(r.misses.join('\n')).toContain(HELD);
  });
});

// The company's list of its own packages (design, phase 2).
describe('runPackageCheck: the list of own packages', () => {
  let project: string;
  const OWN = {
    ...CFG,
    newPackage: 'off' as const,
    internal: ['@node9-canary-corp/*', 'node9-canary-own*'],
  };
  beforeEach(() => {
    _resetRegistryCache();
    project = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgcheck-own-'));
  });
  afterEach(() => {
    _setPopularNamesForTests(null);
    fs.rmSync(project, { recursive: true, force: true });
  });
  const pub = (name: string) => (routes[`http://registry.test/${name}`] = () => npmDoc('1.0.0'));

  it('a listed name is asked of nobody, with no private registry anywhere', async () => {
    const r = await runPackageCheck(
      ...bash('npm install node9-canary-own-billing @node9-canary-corp/core'),
      OWN,
      project
    );
    expect(calls).toEqual([]);
    expect(r.checked).toBe(2);
    expect(r.misses.join('\n')).toContain('it can come from a private registry');
  });

  it('a listed name on the malicious list is still stopped', async () => {
    indexWith('npm', 'node9-canary-own-billing', [{ id: 'MAL-0000-0010', all: true }]);
    const r = await runPackageCheck(...bash('npm install node9-canary-own-billing'), OWN, project);
    expect(calls).toEqual([]);
    expect(r.verdict).toBe('block');
  });

  it('with a list, a name that is not on it is looked up even behind a private registry', async () => {
    fs.writeFileSync(path.join(project, '.npmrc'), 'registry=https://repo.corp.example/npm/\n');
    indexWith('npm', 'node9-canary-other', []);
    pub('node9-canary-pub');
    await runPackageCheck(
      ...bash('npm install node9-canary-pub@1.0.0 node9-canary-own-billing@1.0.0'),
      OWN,
      project
    );
    expect(calls).toEqual(['http://registry.test/node9-canary-pub']);
    // Without the list the same name stays on the machine (phase 1).
    calls.length = 0;
    await runPackageCheck(
      ...bash('npm install node9-canary-pub@1.0.0'),
      { ...OWN, internal: [] },
      project
    );
    expect(calls).toEqual([]);
  });

  it('with a list, a 404 behind a private registry is still no finding: the list may be incomplete', async () => {
    fs.writeFileSync(path.join(project, '.npmrc'), 'registry=https://repo.corp.example/npm/\n');
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-forgotten'] = () => json({}, 404);
    const r = await runPackageCheck(
      ...bash('npm install node9-canary-forgotten'),
      { ...OWN, newPackage: 'review' },
      project
    );
    expect(r.findings).toEqual([]);
  });

  it('a scope the configuration maps stays private beside the list', async () => {
    fs.writeFileSync(
      path.join(project, '.npmrc'),
      '@node9-canary-other-scope:registry=https://npm.corp.example/\n'
    );
    indexWith('npm', 'node9-canary-other', []);
    await runPackageCheck(...bash('npm install @node9-canary-other-scope/x@1.0.0'), OWN, project);
    expect(calls).toEqual([]);
  });

  it('a listed name is private even when it is one of the most downloaded', async () => {
    _setPopularNamesForTests({ npm: ['node9-canary-own-popular'], PyPI: [] });
    indexWith('npm', 'node9-canary-other', []);
    await runPackageCheck(...bash('npm install node9-canary-own-popular@1.0.0'), OWN, project);
    expect(calls).toEqual([]);
  });

  it('PyPI: a pattern written with one separator matches a name written with another', async () => {
    indexWith('PyPI', 'node9-canary-other', []);
    const r = await runPackageCheck(
      ...bash('pip install node9_canary.py_billing==1.0.0'),
      { ...OWN, internal: ['node9_canary_py_*'] },
      project
    );
    expect(calls).toEqual([]);
    expect(r.checked).toBe(1);
  });

  it('a pattern that names every package is left out: the lookups stay on', async () => {
    indexWith('npm', 'node9-canary-other', []);
    pub('node9-canary-pub');
    await runPackageCheck(
      ...bash('npm install node9-canary-pub@1.0.0'),
      { ...OWN, internal: ['*', '**', '@*/*'] },
      project
    );
    expect(calls).toEqual(['http://registry.test/node9-canary-pub']);
  });

  it('the list is by name, whatever the case it was written in', async () => {
    indexWith('npm', 'node9-canary-other', []);
    await runPackageCheck(
      ...bash('npm install @node9-canary-corp/core@1.0.0'),
      { ...OWN, internal: ['@Node9-Canary-Corp/*'] },
      project
    );
    expect(calls).toEqual([]);
  });
});

// One of the company's own packages in an install the public registry can
// answer: dependency confusion (design, phase 3). Decided with no request.
describe('runPackageCheck: your own package, from the public registry', () => {
  let project: string;
  // Every other signal off: the finding is its own.
  const OWN = {
    ...CFG,
    newPackage: 'off' as const,
    installScript: 'off' as const,
    lookalike: 'off' as const,
    internal: ['@node9-canary-corp/*', 'node9-canary-own*', 'node9_canary_py_*'],
  };
  const NPMRC = () => path.join(project, '.npmrc');
  beforeEach(() => {
    _resetRegistryCache();
    project = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgcheck-confusion-'));
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    fs.rmSync(project, { recursive: true, force: true });
  });
  const run = (command: string, cfg: PackageCheckConfig = OWN) =>
    runPackageCheck(...bash(command), cfg, project);
  const kinds = (r: { findings: { kind: string }[] }) => r.findings.map((f) => f.kind);

  it('npm: no private registry is set up, so the public one answers. Asked, with no request', async () => {
    const r = await run('npm install node9-canary-own-billing');
    expect(calls).toEqual([]);
    expect(r.verdict).toBe('review');
    expect(kinds(r)).toEqual(['own-from-public']);
    expect(r.reason).toContain("one of your company's packages");
    expect(r.reason).toContain('no private registry is set up for it here');
  });

  it('a name that is not on the list is never this finding', async () => {
    routes['http://registry.test/node9-canary-pub'] = () => npmDoc('1.0.0');
    indexWith('npm', 'node9-canary-other', []);
    const r = await run('npm install node9-canary-pub@1.0.0');
    expect(kinds(r)).toEqual([]);
  });

  it('with no list there is no such finding, whatever the registries', async () => {
    routes['http://registry.test/node9-canary-own-billing'] = () => npmDoc('1.0.0');
    indexWith('npm', 'node9-canary-other', []);
    const r = await run('npm install node9-canary-own-billing@1.0.0', { ...OWN, internal: [] });
    expect(kinds(r)).toEqual([]);
  });

  it('npm: a scope mapped to a private registry is served by it, also when the command names the public one', async () => {
    fs.writeFileSync(NPMRC(), '@node9-canary-corp:registry=https://npm.corp.example/\n');
    expect(kinds(await run('npm install @node9-canary-corp/core'))).toEqual([]);
    expect(
      kinds(await run('npm install @node9-canary-corp/core --registry https://registry.npmjs.org'))
    ).toEqual([]);
    // The mapping is per scope: an unscoped own package still has no registry.
    expect(kinds(await run('npm install node9-canary-own-billing'))).toEqual(['own-from-public']);
  });

  it('npm: a private default registry serves it; a public one named on the command does not', async () => {
    fs.writeFileSync(NPMRC(), 'registry=https://repo.corp.example/npm/\n');
    expect(kinds(await run('pnpm add node9-canary-own-billing'))).toEqual([]);
    expect(
      kinds(await run('npm install node9-canary-own-billing --registry=https://registry.npmjs.org'))
    ).toEqual(['own-from-public']);
  });

  it('npm: a private registry named on the command serves it', async () => {
    expect(
      kinds(await run('npm install node9-canary-own-billing --registry https://npm.corp.example'))
    ).toEqual([]);
    expect(
      kinds(
        await run('npm_config_registry=https://npm.corp.example yarn add node9-canary-own-billing')
      )
    ).toEqual([]);
  });

  it('npm: a package of the same repository, linked by the workspace, is not fetched', async () => {
    const src = path.join(project, 'packages', 'core');
    fs.mkdirSync(src, { recursive: true });
    fs.writeFileSync(
      path.join(src, 'package.json'),
      JSON.stringify({ name: '@node9-canary-corp/core', version: '1.4.0' })
    );
    fs.mkdirSync(path.join(project, 'node_modules', '@node9-canary-corp'), { recursive: true });
    fs.symlinkSync(src, path.join(project, 'node_modules', '@node9-canary-corp', 'core'), 'dir');
    expect(kinds(await run('npm install @node9-canary-corp/core -w apps/web'))).toEqual([]);
    // A version the linked copy does not have is fetched.
    expect(kinds(await run('npm install @node9-canary-corp/core@9.9.9'))).toEqual([
      'own-from-public',
    ]);
  });

  it('npm: an installed copy that is not a workspace link does not excuse the install', async () => {
    const dir = path.join(project, 'node_modules', 'node9-canary-own-billing');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'node9-canary-own-billing', version: '1.0.0' })
    );
    expect(kinds(await run('npm install node9-canary-own-billing'))).toEqual(['own-from-public']);
  });

  it('pip: a private index beside PyPI does not help, pip takes the highest version from any', async () => {
    const r = await run(
      'pip install --extra-index-url https://pypi.corp.example/simple node9-canary-py-billing'
    );
    expect(calls).toEqual([]);
    expect(kinds(r)).toEqual(['own-from-public']);
    expect(r.reason).toContain('pip takes the highest version from any index');
    vi.stubEnv('PIP_EXTRA_INDEX_URL', 'https://pypi.corp.example/simple');
    _resetRegistryCache();
    expect(kinds(await run('pip install node9-canary-py-billing'))).toEqual(['own-from-public']);
  });

  it('pip: a private index in place of PyPI serves it (flag, variable, pip.conf)', async () => {
    expect(
      kinds(await run('pip install -i https://pypi.corp.example/simple node9-canary-py-billing'))
    ).toEqual([]);
    expect(
      kinds(
        await run(
          'PIP_INDEX_URL=https://pypi.corp.example/simple python -m pip install node9-canary-py-billing'
        )
      )
    ).toEqual([]);
    fs.mkdirSync(path.join(home, '.config', 'pip'), { recursive: true });
    fs.writeFileSync(
      path.join(home, '.config', 'pip', 'pip.conf'),
      '[global]\nindex-url = https://pypi.corp.example/simple\n'
    );
    _resetRegistryCache();
    expect(kinds(await run('pip install node9-canary-py-billing'))).toEqual([]);
    // PyPI named on the command takes the place of the configured index.
    expect(
      kinds(await run('pip install --index-url https://pypi.org/simple node9-canary-py-billing'))
    ).toEqual(['own-from-public']);
  });

  it('pip: an extra index in pip.conf leaves PyPI the default; --no-index takes PyPI away', async () => {
    fs.mkdirSync(path.join(home, '.config', 'pip'), { recursive: true });
    fs.writeFileSync(
      path.join(home, '.config', 'pip', 'pip.conf'),
      '[global]\nextra-index-url = https://pypi.corp.example/simple\n'
    );
    _resetRegistryCache();
    expect(kinds(await run('pip install node9-canary-py-billing'))).toEqual(['own-from-public']);
    expect(
      kinds(await run('pip install --no-index --find-links ./wheels node9-canary-py-billing'))
    ).toEqual([]);
  });

  it('uv: stops at the first index that has the name, so a private index is enough', async () => {
    expect(
      kinds(
        await run(
          'uv pip install --extra-index-url https://pypi.corp.example/simple node9-canary-py-billing'
        )
      )
    ).toEqual([]);
    // With no private index, PyPI answers.
    expect(kinds(await run('uv add node9-canary-py-billing'))).toEqual(['own-from-public']);
  });

  it('uv: a strategy that weighs every index together brings PyPI back', async () => {
    const r = await run(
      'uv pip install --index-strategy unsafe-best-match --extra-index-url https://pypi.corp.example/simple node9-canary-py-billing'
    );
    expect(kinds(r)).toEqual(['own-from-public']);
    expect(r.reason).toContain('no private index comes before PyPI here');
    fs.writeFileSync(
      path.join(project, 'uv.toml'),
      'index-strategy = "unsafe-first-match"\n[[index]]\nurl = "https://pypi.corp.example/simple"\n'
    );
    _resetRegistryCache();
    expect(kinds(await run('uv add node9-canary-py-billing'))).toEqual(['own-from-public']);
  });

  it('another Python front end is judged only when no private index is configured', async () => {
    expect(kinds(await run('poetry add node9-canary-py-billing'))).toEqual(['own-from-public']);
    fs.writeFileSync(
      path.join(project, 'pyproject.toml'),
      '[[tool.poetry.source]]\nname = "corp"\nurl = "https://pypi.corp.example/simple"\n'
    );
    _resetRegistryCache();
    expect(kinds(await run('poetry add node9-canary-py-billing'))).toEqual([]);
  });

  it('an ecosystem whose private settings are not read is not judged', async () => {
    indexWith('Go', 'node9-canary-other', []);
    const r = await run('go get node9-canary-own.example/billing@v1.0.0', {
      ...OWN,
      internal: ['node9-canary-own.example/*'],
    });
    expect(kinds(r)).toEqual([]);
  });

  it('pip: PyPI added back beside a private default index still answers', async () => {
    expect(
      kinds(
        await run(
          'pip install -i https://pypi.corp.example/simple --extra-index-url https://pypi.org/simple node9-canary-py-billing'
        )
      )
    ).toEqual(['own-from-public']);
    vi.stubEnv('PIP_INDEX_URL', 'https://pypi.corp.example/simple');
    vi.stubEnv('PIP_EXTRA_INDEX_URL', 'https://pypi.org/simple');
    _resetRegistryCache();
    expect(kinds(await run('pip install node9-canary-py-billing'))).toEqual(['own-from-public']);
  });

  it('a popular-name list that cannot be loaded does not switch the malicious check off', async () => {
    const broken = {
      get npm(): string[] {
        throw new Error('chunk missing');
      },
      get PyPI(): string[] {
        throw new Error('chunk missing');
      },
    };
    _setPopularNamesForTests(broken);
    try {
      fs.writeFileSync(NPMRC(), 'registry=https://repo.corp.example/npm/\n');
      indexWith('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0021', all: true }]);
      const r = await run('npm install node9-canary-mal');
      expect(r.verdict).toBe('block');
    } finally {
      _setPopularNamesForTests(null);
    }
  });

  it('a negated or brace pattern is left out: it would name packages it does not spell', async () => {
    routes['http://registry.test/node9-canary-pub'] = () => npmDoc('1.0.0');
    indexWith('npm', 'node9-canary-other', []);
    const r = await run('npm install node9-canary-pub', {
      ...OWN,
      internal: ['!node9-canary-own-*', '{*,node9-canary-own}', '+(node9|canary)*'],
    });
    expect(calls).toEqual(['http://registry.test/node9-canary-pub']);
    expect(kinds(r)).toEqual([]);
  });

  it('a known-malicious record still stops the install', async () => {
    indexWith('npm', 'node9-canary-own-billing', [{ id: 'MAL-0000-0020', all: true }]);
    const r = await run('npm install node9-canary-own-billing');
    expect(r.verdict).toBe('block');
  });

  it('a name the company allow-lists is not checked at all', async () => {
    const r = await run('npm install node9-canary-own-billing', {
      ...OWN,
      allow: ['node9-canary-own-*'],
    });
    expect(r.verdict).toBe('allow');
  });
});

describe('checkPackageNames: names the caller marks private', () => {
  it('asks only about the others', async () => {
    indexWith('npm', 'node9-canary-other', []);
    routes['http://registry.test/node9-canary-pub'] = () => npmDoc('1.0.0');
    const req = (name: string) => ({
      ecosystem: 'npm' as const,
      manager: 'npx',
      name,
      version: '1.0.0',
      raw: `${name}@1.0.0`,
    });
    const out = await checkPackageNames([req('node9-canary-own'), req('node9-canary-pub')], {
      networkCap: 30,
      isPrivate: (i) => i === 0,
    });
    expect(calls).toEqual(['http://registry.test/node9-canary-pub']);
    expect(out.map((c) => c.registryAsked)).toEqual([false, true]);
  });
});
