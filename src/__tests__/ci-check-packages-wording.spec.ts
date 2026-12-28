// fw#481: what scan-repo says about a package name that is not on its registry. A 404 proves
// that no project has the name today; it does not prove anyone can register it. PyPI refuses a
// name that an existing project is too close to, and a standard library module name; npm
// refuses an unscoped name that equals an existing one without punctuation. The finding says
// which of these is known, and never more. Stubbed fetch; package names are synthetic canaries.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { scanTree, addPackageFindings } from '../ci-check';
import { checkAddedDeps } from '../ci-check/package-check';
import type { CiFinding, RepoTree, ScanResult } from '../ci-check/types';

function tree(files: Record<string, string>): RepoTree {
  return {
    source: 'owner/repo',
    notes: [],
    files: Object.entries(files).map(([p, content]) => ({ path: p, content })),
    paths: Object.keys(files),
    pathsComplete: true,
  };
}
const MCP = (argv: string[]) =>
  JSON.stringify({ mcpServers: { srv: { command: argv[0], args: argv.slice(1) } } }, null, 2);
const doc = (...lines: string[]) => '```bash\n' + lines.join('\n') + '\n```\n';

const REG = 'http://registry.test';
const PYPI = 'http://pypi.test';
const OSV = 'http://osv.test';
let home: string;
let saved: Record<string, string | undefined>;
let routes: Record<string, (init?: RequestInit) => Response>;
let calls: { url: string; method: string }[];

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const exists = () => new Response(null, { status: 200 });
/** PyPI's list of every project, as its Simple index serves it. */
const pypiIndex = (names: string[]) => () =>
  json({ meta: { 'api-version': '1.4' }, projects: names.map((name) => ({ name })) });

/** PyPI's page of one project, as the Simple API serves it. */
const projectPage = (status: string) => () =>
  json({ meta: { 'api-version': '1.4' }, files: [], versions: [], 'project-status': { status } });

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-wording-'));
  saved = {
    HOME: process.env.HOME,
    USERPROFILE: process.env.USERPROFILE,
    NODE9_TESTING: process.env.NODE9_TESTING,
    NODE9_NPM_REGISTRY_URL: process.env.NODE9_NPM_REGISTRY_URL,
    NODE9_PYPI_URL: process.env.NODE9_PYPI_URL,
    NODE9_OSV_API_URL: process.env.NODE9_OSV_API_URL,
    NODE9_NPM_DOWNLOADS_URL: process.env.NODE9_NPM_DOWNLOADS_URL,
  };
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.NODE9_TESTING = '1';
  process.env.NODE9_NPM_REGISTRY_URL = REG;
  process.env.NODE9_PYPI_URL = PYPI;
  process.env.NODE9_OSV_API_URL = OSV;
  process.env.NODE9_NPM_DOWNLOADS_URL = 'http://downloads.test';
  routes = {};
  calls = [];
  routes[`${OSV}/v1/querybatch`] = (init) => {
    const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
    return json({ results: body.queries.map(() => ({})) });
  };
  // Every name is unknown to these registries unless a route says otherwise.
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    calls.push({ url: String(url), method: init?.method ?? 'GET' });
    const route = routes[String(url)];
    return route ? route(init) : new Response('not found', { status: 404 });
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  fs.rmSync(home, { recursive: true, force: true });
});

const absentOf = (r: ScanResult): CiFinding[] =>
  r.findings.filter((f) => f.rule === 'CI-3.package-absent');
const textOf = (f: CiFinding) => [f.title, ...f.signals, f.fix].join('\n');
const asked = (url: string) => calls.filter((c) => c.url === url).length;
/** No finding may claim what a 404 does not prove. */
const OVERCLAIM = /anyone can register|can be registered by anyone|nobody owns|unregistered/i;

async function scan(files: Record<string, string>, opts = {}): Promise<ScanResult> {
  return addPackageFindings(scanTree(tree(files)), { cacheDir: null, ...opts });
}

describe('PyPI: a missing name', () => {
  it('an existing project with the same name apart from a separator: named, and not registrable', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-aaa', 'n9-canary-twin', 'n9-canary-zzz']);
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('pip install n9canarytwin') }));
    expect([f.severity, f.tier]).toEqual(['advisory', 'review']);
    expect(f.signals.join('\n')).toContain(
      'n9canarytwin is not on PyPI, and n9-canary-twin is. PyPI treats the two names as the same (they differ only by separators or look-alike characters) and refuses a new project that close to an existing one, so nobody can register n9canarytwin while n9-canary-twin exists: the command fails'
    );
    expect(f.fix).toBe(
      'If n9-canary-twin is the package you meant, write that name. Check it first: a similar name is not proof that it is the right package.'
    );
    expect(textOf(f)).not.toMatch(OVERCLAIM);
    expect(textOf(f)).not.toMatch(/registered later/);
  });

  it('look-alike characters count as the same name too', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-tool']);
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('pip install n9-canary-t00l') }));
    expect(f.signals.join('\n')).toContain('n9-canary-t00l is not on PyPI, and n9-canary-tool is.');
  });

  it('on an auto-run surface the registry refusing the name makes it medium, not high', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-twin']);
    const res = await scan({ '.mcp.json': MCP(['uvx', 'n9canarytwin']) });
    const [f] = absentOf(res);
    expect([f.severity, f.tier]).toEqual(['medium', 'alert']);
    expect(f.title).toBe('Package started by itself is not on PyPI: n9canarytwin');
    expect(res.worst).toBe('medium');
  });

  it('the full list has no similar project: the stronger text, and it says what was not checked', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-aaa', 'n9-canary-zzz']);
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('pip install n9-canary-alone') }));
    expect(f.signals.join('\n')).toContain(
      "n9-canary-alone is not on PyPI, and no PyPI project has a name close enough for PyPI to refuse it (checked against the full project list). Whoever registers the name first decides what this command installs. PyPI's own list of blocked names is not public and was not checked"
    );
    expect(f.fix).toBe(
      'Use the published package name (it may be scoped, or the tool may be installed another way). If the package is yours, publish it and pin a version.'
    );
    expect(textOf(f)).not.toMatch(OVERCLAIM);
  });

  it('the same name started by itself stays high', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-aaa']);
    const [f] = absentOf(await scan({ '.mcp.json': MCP(['uvx', 'n9-canary-alone']) }));
    expect([f.severity, f.tier]).toEqual(['high', 'alert']);
  });

  it('the list cannot be read: only what the 404 proves, never the stronger text', async () => {
    routes[`${PYPI}/simple/`] = () => new Response('boom', { status: 500 });
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('pip install n9-canary-alone') }));
    expect(f.signals.join('\n')).toContain(
      'n9-canary-alone is not on PyPI today: the command fails now, and if the name is registered later it fetches whatever was published under it'
    );
    expect(textOf(f)).not.toMatch(/no PyPI project has a name close enough/);
    expect(textOf(f)).not.toMatch(OVERCLAIM);
  });

  it('the list cannot be read, but a probe finds the similar project', async () => {
    routes[`${PYPI}/simple/`] = () => new Response('boom', { status: 500 });
    routes[`${PYPI}/pypi/n9-canarytwin/json`] = exists;
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('pip install n9canarytwin') }));
    expect(f.signals.join('\n')).toContain('n9canarytwin is not on PyPI, and n9-canarytwin is.');
  });

  it('the list is read once for every missing name of a scan, and not at all when none is missing', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-twin']);
    const res = await scan({
      'CLAUDE.md': doc(
        'pip install n9canarytwin',
        'pip install n9-canary-a',
        'pip install n9-canary-b'
      ),
    });
    expect(absentOf(res)).toHaveLength(3);
    expect(asked(`${PYPI}/simple/`)).toBe(1);
    // No guessed variant is asked when the list answered.
    expect(calls.filter((c) => c.method === 'HEAD')).toEqual([]);

    calls = [];
    routes[`${PYPI}/pypi/n9-canary-real/json`] = () =>
      json({ info: { version: '1.0.0' }, urls: [{ filename: 'x.whl' }] });
    await scan({ 'CLAUDE.md': doc('pip install n9-canary-real') });
    expect(asked(`${PYPI}/simple/`)).toBe(0);
  });

  it('a standard library module: said as one, and the list is not read', async () => {
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('pip install sqlite3') }));
    expect(f.signals.join('\n')).toContain(
      'sqlite3 is a module of the Python standard library, not a PyPI project. PyPI does not allow a project by that name, so nothing can be registered under it: the command fails'
    );
    expect(f.fix).toBe('Remove sqlite3 from the install command: it ships with Python.');
    expect(asked(`${PYPI}/simple/`)).toBe(0);
    expect(textOf(f)).not.toMatch(OVERCLAIM);
  });

  it('a module of an older Python is never called free to register, whatever the list holds', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-aaa']);
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('pip install cStringIO') }));
    expect(f.signals.join('\n')).toContain('cstringio is not on PyPI today');
    expect(textOf(f)).not.toMatch(/close enough|Whoever registers/);
  });

  it('a name the list holds (a project with no release) is taken, and said to be', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-aaa', 'n9-canary-norelease']);
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('pip install n9-canary-norelease') }));
    expect(f.signals.join('\n')).toContain(
      "n9-canary-norelease is on PyPI's project list, so the name is taken, but PyPI has no release of it to install: the command fails today, and whoever holds the name decides what it installs once they publish"
    );
    expect(f.fix).toContain('If the project is yours, publish a release and pin a version.');
    expect(textOf(f)).not.toMatch(/close enough|Whoever registers|registered later/);
    expect(textOf(f)).not.toMatch(OVERCLAIM);
  });

  it('started by itself, a taken name with no release stays high: its holder can publish', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-norelease']);
    const [f] = absentOf(await scan({ '.mcp.json': MCP(['uvx', 'n9-canary-norelease']) }));
    expect([f.severity, f.tier]).toEqual(['high', 'alert']);
  });

  it('a quarantined name is registered: never called open, nor malicious', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-aaa']);
    routes[`${PYPI}/simple/n9-canary-held/`] = projectPage('quarantined');
    const res = await scan({ 'CLAUDE.md': doc('pip install n9-canary-held') });
    const [f] = absentOf(res);
    expect(f.severity).toBe('advisory');
    expect(f.title).toBe('Instructions name a package PyPI has quarantined: n9-canary-held');
    expect(f.signals.join('\n')).toContain(
      'n9-canary-held is registered on PyPI, and PyPI has quarantined the project, so nothing can be installed from it: the command fails today'
    );
    expect(textOf(f)).not.toMatch(
      /malicious|close enough|Whoever registers|registered later|is not on PyPI/i
    );
    expect(textOf(f)).not.toMatch(OVERCLAIM);
    // Its state is known, so the full list is not needed.
    expect(asked(`${PYPI}/simple/`)).toBe(0);
  });

  it('started by itself, a quarantined name stays high', async () => {
    routes[`${PYPI}/simple/n9-canary-held/`] = projectPage('quarantined');
    const [f] = absentOf(await scan({ '.mcp.json': MCP(['uvx', 'n9-canary-held']) }));
    expect([f.severity, f.tier]).toEqual(['high', 'alert']);
    expect(f.title).toBe('Package started by itself is quarantined on PyPI: n9-canary-held');
  });

  it('a quarantined name that looks like a popular one is not said to be missing', async () => {
    routes[`${PYPI}/simple/reqeusts/`] = projectPage('quarantined');
    const res = await scan({ 'CLAUDE.md': doc('pip install reqeusts') });
    const [f] = res.findings.filter((x) => x.rule === 'CI-3.package-lookalike');
    expect(f.signals.join('\n')).toContain('and PyPI has quarantined it');
    expect(textOf(f)).not.toMatch(/does not exist/);
  });

  it('the page of the name cannot be read: never called open, and asked again next time', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-aaa']);
    routes[`${PYPI}/simple/n9-canary-held/`] = () => new Response('boom', { status: 503 });
    const cacheDir = path.join(home, 'cache');
    const files = { 'CLAUDE.md': doc('pip install n9-canary-held') };
    const [f] = absentOf(await scan(files, { cacheDir }));
    expect(f.signals.join('\n')).toContain('n9-canary-held is not on PyPI today');
    expect(textOf(f)).not.toMatch(/close enough|Whoever registers/);
    routes[`${PYPI}/simple/n9-canary-held/`] = projectPage('quarantined');
    const [again] = absentOf(await scan(files, { cacheDir }));
    expect(again.signals.join('\n')).toContain('PyPI has quarantined the project');
  });

  it('the page of an active project with no release says the name is taken, without the list', async () => {
    routes[`${PYPI}/simple/n9-canary-norelease/`] = projectPage('active');
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('pip install n9-canary-norelease') }));
    expect(f.signals.join('\n')).toContain('so the name is taken');
    expect(asked(`${PYPI}/simple/`)).toBe(0);
  });

  it('the list is not read once the time is up, and no variant is probed', async () => {
    const start = Date.parse('2026-06-01T00:00:00Z');
    let now = start;
    const clock = vi.spyOn(Date, 'now').mockImplementation(() => now);
    try {
      // The lookup of the name itself uses up the budget.
      routes[`${PYPI}/pypi/n9canarytwin/json`] = () => {
        now = start + 61_000;
        return new Response('not found', { status: 404 });
      };
      routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-twin']);
      const [f] = absentOf(
        await scan({ 'CLAUDE.md': doc('pip install n9canarytwin') }, { deadline: start + 60_000 })
      );
      expect(f.signals.join('\n')).toContain('n9canarytwin is not on PyPI today');
      expect(asked(`${PYPI}/simple/`)).toBe(0);
      expect(calls.filter((c) => c.method === 'HEAD')).toEqual([]);
    } finally {
      clock.mockRestore();
    }
  });

  it('the list cannot be read and the time runs out: the probes stop', async () => {
    const start = Date.parse('2026-06-01T00:00:00Z');
    let now = start;
    const clock = vi.spyOn(Date, 'now').mockImplementation(() => now);
    try {
      routes[`${PYPI}/simple/`] = () => {
        now = start + 61_000;
        return new Response('boom', { status: 500 });
      };
      const res = await scan(
        { 'CLAUDE.md': doc('pip install n9canarytwin', 'pip install n9canaryother') },
        { deadline: start + 60_000 }
      );
      expect(absentOf(res)).toHaveLength(2);
      expect(calls.filter((c) => c.method === 'HEAD')).toEqual([]);
    } finally {
      clock.mockRestore();
    }
  });

  it('a cached answer keeps what was known about the name', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-twin']);
    const cacheDir = path.join(home, 'cache');
    const files = { 'CLAUDE.md': doc('pip install n9canarytwin') };
    const [first] = absentOf(await scan(files, { cacheDir }));
    calls = [];
    const [again] = absentOf(await scan(files, { cacheDir }));
    expect(calls).toEqual([]);
    expect(again.signals).toEqual(first.signals);
    expect(again.signals.join('\n')).toContain('n9-canary-twin is.');
  });
});

describe('npm: a missing name', () => {
  it('an existing package one hyphen away: named, and the text says npm refuses the name', async () => {
    routes[`${REG}/n9-canarytwin`] = exists;
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('npx n9canarytwin') }));
    expect(f.signals.join('\n')).toContain(
      'n9canarytwin is not on npm, and n9-canarytwin is. The names differ only by punctuation, and npm refuses a new unscoped name that close to an existing one: the command fails'
    );
    expect(f.fix).toContain('If n9-canarytwin is the package you meant');
    expect(textOf(f)).not.toMatch(OVERCLAIM);
  });

  it('no similar package found: only what the 404 proves', async () => {
    const [f] = absentOf(await scan({ 'CLAUDE.md': doc('npx n9-canary-alone') }));
    expect(f.signals.join('\n')).toContain(
      'n9-canary-alone is not on npm today: the command fails now, and if the name is registered later it fetches whatever was published under it'
    );
    // npm has no public list of every name, so the stronger text is never used for it.
    expect(textOf(f)).not.toMatch(/close enough|full project list/);
    expect(textOf(f)).not.toMatch(OVERCLAIM);
  });

  it('started by itself: high with no similar package, medium with one', async () => {
    const alone = await scan({ '.mcp.json': MCP(['npx', '-y', 'n9-canary-alone']) });
    expect(absentOf(alone).map((f) => [f.severity, f.title])).toEqual([
      ['high', 'Package started by itself is not on npm: n9-canary-alone'],
    ]);
    routes[`${REG}/n9-canarytwin`] = exists;
    const twin = await scan({ '.mcp.json': MCP(['npx', '-y', 'n9canarytwin']) });
    expect(absentOf(twin).map((f) => f.severity)).toEqual(['medium']);
  });

  it('a scoped name under a scope nobody holds is not probed for variants', async () => {
    const [f] = absentOf(await scan({ '.mcp.json': MCP(['npx', '-y', '@n9free/n9tool']) }));
    expect(f.signals.join('\n')).toContain('@n9free/n9tool is not on npm today');
    expect(calls.filter((c) => c.method === 'HEAD')).toEqual([]);
  });
});

describe('PR mode: a dependency the change adds', () => {
  const dep = (ecosystem: 'npm' | 'PyPI', name: string) => ({
    ecosystem,
    name,
    spec: name,
    file: ecosystem === 'npm' ? 'package.json' : 'requirements.txt',
  });
  const none = { privateNpm: false, privatePy: false };

  it('only the 404 is known: high, and no claim that anyone can register it', async () => {
    const { findings } = await checkAddedDeps([dep('npm', 'n9-canary-alone')], none, {
      cacheDir: null,
    });
    expect(findings.map((f) => [f.rule, f.severity])).toEqual([
      ['CI-3.dependency-added-absent', 'high'],
    ]);
    expect(findings[0].signals.join('\n')).toContain(
      'n9-canary-alone is not on npm: the install fails today, and if someone registers the name it installs their code (a package name an AI model invented is the usual source)'
    );
    expect(textOf(findings[0])).not.toMatch(OVERCLAIM);
  });

  it('a similar existing package: medium, named, and the install is said to fail', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-twin']);
    const { findings } = await checkAddedDeps([dep('PyPI', 'n9canarytwin')], none, {
      cacheDir: null,
    });
    expect(findings.map((f) => f.severity)).toEqual(['medium']);
    expect(findings[0].signals.join('\n')).toContain(
      'n9canarytwin is not on PyPI, and n9-canary-twin is: the registry refuses a new name that close to an existing one, so the install fails. n9-canary-twin may be the package that was meant'
    );
  });

  it('a taken name with no release: high, and not said to be free', async () => {
    routes[`${PYPI}/simple/`] = pypiIndex(['n9-canary-norelease']);
    const { findings } = await checkAddedDeps([dep('PyPI', 'n9-canary-norelease')], none, {
      cacheDir: null,
    });
    expect(findings.map((f) => [f.severity, f.title])).toEqual([
      ['high', 'Added dependency has no release on PyPI: n9-canary-norelease'],
    ]);
    expect(findings[0].signals.join('\n')).toContain(
      "is on PyPI's project list but has no release"
    );
    expect(textOf(findings[0])).not.toMatch(/registers the name/);
  });

  it('a quarantined name: high, said to be registered and quarantined', async () => {
    routes[`${PYPI}/simple/n9-canary-held/`] = projectPage('quarantined');
    const { findings } = await checkAddedDeps([dep('PyPI', 'n9-canary-held')], none, {
      cacheDir: null,
    });
    expect(findings.map((f) => [f.severity, f.title])).toEqual([
      ['high', 'Added dependency is quarantined on PyPI: n9-canary-held'],
    ]);
    expect(findings[0].signals.join('\n')).toContain('PyPI has quarantined the project');
    expect(textOf(findings[0])).not.toMatch(/registers the name|is not on PyPI|malicious/i);
  });

  it('a quarantined look-alike is left out when a private index may serve the name', async () => {
    routes[`${PYPI}/simple/reqeusts/`] = projectPage('quarantined');
    const { findings } = await checkAddedDeps(
      [dep('PyPI', 'reqeusts')],
      { ...none, privatePy: true },
      { cacheDir: null }
    );
    expect(findings).toEqual([]);
  });

  it('a standard library module added as a dependency: medium, said as one', async () => {
    const { findings } = await checkAddedDeps([dep('PyPI', 'sqlite3')], none, { cacheDir: null });
    expect(findings.map((f) => f.severity)).toEqual(['medium']);
    expect(findings[0].signals.join('\n')).toContain('standard library');
  });
});
