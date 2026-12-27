// fw#481: the registry step asks every package name inside a time budget, in an order that
// puts what matters first, and says so everywhere when names were left out. Before this, the
// first 100 names were asked and the rest were not, with one note the pull request comment
// never showed. Stubbed fetch keyed by URL; package names are synthetic canaries.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { createRequire } from 'module';
import { scanTree, addPackageFindings, packageRefsOf } from '../ci-check';
import { checkAddedDeps, packageDeadline } from '../ci-check/package-check';
import { packagesLine, renderScan, renderScanMarkdown } from '../ci-check/render';
import type { RepoTree, ScanResult } from '../ci-check/types';

const comment = createRequire(__filename)(path.resolve(__dirname, '../../comment.js')) as {
  renderComment: (r: object) => string;
};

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
const doc = (lines: string[]) => '```bash\n' + lines.join('\n') + '\n```\n';

const OLD = '2020-01-01T00:00:00Z';
const REG = 'http://registry.test';
const PYPI = 'http://pypi.test';
const OSV = 'http://osv.test';
let home: string;
let saved: Record<string, string | undefined>;
let routes: Record<string, (init?: RequestInit) => Response>;
let calls: string[];
/** Every npm name exists unless a route says otherwise. */
let npmDefault: () => Response;

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const npmPresent = () =>
  json({ modified: OLD, 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': {} } });
const pypiPresent = () =>
  json({ info: { version: '1.0.0' }, urls: [{ upload_time_iso_8601: OLD, filename: 'x.whl' }] });
const absent = () => new Response('not found', { status: 404 });

/** The npm package names asked of the registry, in the order asked. */
const npmAsked = () =>
  calls
    .filter((c) => c.startsWith(`${REG}/`) && !c.includes('/-/'))
    .map((c) => c.slice(REG.length + 1));
const pypiAsked = () =>
  calls
    .filter((c) => c.startsWith(`${PYPI}/pypi/`))
    .map((c) => c.slice(`${PYPI}/pypi/`.length).replace(/\/json$/, ''));

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-budget-'));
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
  npmDefault = npmPresent;
  routes[`${OSV}/v1/querybatch`] = (init) => {
    const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
    return json({ results: body.queries.map(() => ({})) });
  };
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    const u = String(url);
    calls.push(u);
    const route = routes[u];
    if (route) return route(init);
    if (u.startsWith(`${REG}/`) && !u.includes('/-/')) return npmDefault();
    // PyPI's list of every project, read when a PyPI name is missing: empty here.
    if (u === `${PYPI}/simple/`) return json({ meta: {}, projects: [] });
    if (u.startsWith(`${PYPI}/pypi/`)) return pypiPresent();
    return absent();
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  fs.rmSync(home, { recursive: true, force: true });
});

const pkg = (r: ScanResult) => r.findings.filter((f) => f.rule.startsWith('CI-3.package-'));
const names = (n: number, prefix = 'n9-canary-n') =>
  Array.from({ length: n }, (_, i) => `${prefix}${String(i).padStart(3, '0')}`);

describe('every package name is asked', () => {
  it('150 names in one scan: all asked, nothing left out', async () => {
    const res = await addPackageFindings(
      scanTree(tree({ 'CLAUDE.md': doc(names(150).map((n) => `npx ${n}`)) })),
      { cacheDir: null }
    );
    expect(res.packages).toEqual({ names: 150, checked: 150, capped: 0, failed: 0 });
    expect(new Set(npmAsked()).size).toBe(150);
    expect(res.notes.filter((n) => n.startsWith('packages:'))).toEqual([]);
  });

  it('a missing name that is the 140th named is found', async () => {
    routes[`${REG}/n9-canary-n139`] = absent;
    const res = await addPackageFindings(
      scanTree(tree({ 'CLAUDE.md': doc(names(150).map((n) => `npx ${n}`)) })),
      { cacheDir: null }
    );
    expect(pkg(res).map((f) => [f.rule, f.locator])).toEqual([
      ['CI-3.package-absent', 'npm:n9-canary-n139'],
    ]);
  });
});

describe('the order of the lookups', () => {
  it('auto-run, then names the change adds, then commands by use, then dependency lists', async () => {
    const files = {
      // Read first and named most often: without the order these would be asked first.
      'skills/s/package.json': JSON.stringify({ dependencies: { 'n9-canary-list': '^1.0.0' } }),
      'skills/s/SKILL.md': doc(['npx n9-canary-once', 'npx n9-canary-twice', 'npx n9-canary-new']),
      'skills/t/SKILL.md': doc(['npx n9-canary-twice']),
      '.mcp.json': MCP(['npx', '-y', 'n9-canary-auto']),
    };
    const base = {
      ...files,
      'skills/s/SKILL.md': doc(['npx n9-canary-once', 'npx n9-canary-twice']),
    };
    await addPackageFindings(scanTree(tree(files)), {
      cacheDir: null,
      concurrency: 1,
      base: packageRefsOf(scanTree(tree(base))),
    });
    expect(npmAsked()).toEqual([
      'n9-canary-auto',
      'n9-canary-new',
      'n9-canary-twice',
      'n9-canary-once',
      'n9-canary-list',
    ]);
  });

  it('without a base, a name used once keeps its place by use', async () => {
    await addPackageFindings(
      scanTree(
        tree({
          'a/SKILL.md': doc(['npx n9-canary-once', 'npx n9-canary-twice']),
          'b/SKILL.md': doc(['npx n9-canary-twice']),
        })
      ),
      { cacheDir: null, concurrency: 1 }
    );
    expect(npmAsked()).toEqual(['n9-canary-twice', 'n9-canary-once']);
  });
});

describe('the time budget', () => {
  it('the default budget is 60 s, shortened so the step ends 100 s into the process', () => {
    const now = 1_000_000;
    expect(packageDeadline(undefined, now, 3_000)).toBe(now + 60_000);
    expect(packageDeadline(undefined, now, 70_000)).toBe(now + 30_000);
    // A slow read of the repository still leaves the step a floor of 10 s.
    expect(packageDeadline(undefined, now, 99_000)).toBe(now + 10_000);
    expect(packageDeadline(undefined, now, 500_000)).toBe(now + 10_000);
    // A budget given by hand is taken as given.
    expect(packageDeadline(300, now, 500_000)).toBe(now + 300_000);
  });

  it('when the time is up, the rest are not asked, and every output says so', async () => {
    let clock = Date.parse('2026-06-01T00:00:00Z');
    vi.spyOn(Date, 'now').mockImplementation(() => clock);
    // The second lookup takes the scan past its deadline.
    routes[`${REG}/n9-canary-n001`] = () => {
      clock += 120_000;
      return npmPresent();
    };
    const res = await addPackageFindings(
      scanTree(tree({ 'CLAUDE.md': doc(names(8).map((n) => `npx ${n}`)) })),
      { cacheDir: null, concurrency: 1, deadline: clock + 60_000 }
    );
    expect(npmAsked()).toEqual(['n9-canary-n000', 'n9-canary-n001']);
    expect(res.packages).toEqual({ names: 8, checked: 2, capped: 6, failed: 0, stopped: 'time' });
    const note = res.notes.find((n) => n.startsWith('packages:')) ?? '';
    expect(note).toMatch(/6 of 8 package names were not asked of npm or PyPI/);
    expect(note).toMatch(/time limit/);
    expect(note).toContain('n9-canary-n002, n9-canary-n003, n9-canary-n004');
    expect(note).toMatch(/and 1 more/);
    expect(packagesLine(res)).toMatch(/8 package\(s\) named, 2 checked .*6 not asked/);
    // Not a clean bill of health in any renderer.
    const text = renderScan(res);
    expect(text).toMatch(/no alerts in what was checked/);
    expect(text).not.toMatch(/agent-security: clean/);
    expect(renderScanMarkdown(res)).toMatch(/6 not asked/);
    // The scan read every file: `incomplete` keeps that meaning (founder decision 2026-12-27).
    expect(res.incomplete).toBe(false);
  });

  it('a deadline already passed asks nothing and finds nothing', async () => {
    routes[`${REG}/n9-canary-n000`] = absent;
    const res = await addPackageFindings(
      scanTree(tree({ 'CLAUDE.md': doc(names(3).map((n) => `npx ${n}`)) })),
      { cacheDir: null, deadline: Date.now() - 1 }
    );
    expect(npmAsked()).toEqual([]);
    expect(pkg(res)).toEqual([]);
    expect(res.packages).toMatchObject({ checked: 0, capped: 3, stopped: 'time' });
  });

  it('five failed lookups in a row stop the rest, and the note says the registry stopped answering', async () => {
    npmDefault = () => new Response('down', { status: 503 });
    const res = await addPackageFindings(
      scanTree(tree({ 'CLAUDE.md': doc(names(9).map((n) => `npx ${n}`)) })),
      { cacheDir: null, concurrency: 1 }
    );
    expect(npmAsked()).toHaveLength(5);
    expect(res.packages).toMatchObject({ names: 9, capped: 4, stopped: 'failures' });
    expect(res.notes.join(' ')).toMatch(/4 of 9 package names were not asked .* stopped answering/);
  });

  it('the safety ceiling still holds, and says it is a limit', async () => {
    const res = await addPackageFindings(
      scanTree(tree({ 'CLAUDE.md': doc(names(4).map((n) => `npx ${n}`)) })),
      { cacheDir: null, networkCap: 3, concurrency: 1 }
    );
    expect(res.packages).toMatchObject({ names: 4, checked: 3, capped: 1, stopped: 'limit' });
    expect(res.notes.join(' ')).toMatch(/over the limit of 3 registry lookups/);
  });

  it('PyPI names are asked past the hundredth too', async () => {
    routes[`${PYPI}/pypi/n9-canary-p119/json`] = absent;
    const res = await addPackageFindings(
      scanTree(
        tree({ 'CLAUDE.md': doc(names(120, 'n9-canary-p').map((n) => `pip install ${n}`)) })
      ),
      { cacheDir: null }
    );
    expect(new Set(pypiAsked()).size).toBe(120);
    expect(pkg(res).map((f) => f.locator)).toEqual(['PyPI:n9-canary-p119']);
  });

  it('dependencies a change adds share the deadline, and a name left out is a note', async () => {
    const added = names(3).map((name) => ({
      ecosystem: 'npm' as const,
      name,
      spec: `${name}@^1.0.0`,
      file: 'package.json',
    }));
    const res = await checkAddedDeps(
      added,
      { privateNpm: false, privatePy: false },
      { cacheDir: null, deadline: Date.now() - 1 }
    );
    expect(npmAsked()).toEqual([]);
    expect(res.findings).toEqual([]);
    expect(res.notes.join(' ')).toMatch(
      /dependencies: 3 added dependency name\(s\) were not asked of npm or PyPI/
    );
  });
});

describe('the pull request comment of the Action', () => {
  const clean = {
    source: 'x',
    findings: [],
    inspected: ['CLAUDE.md'],
    notes: [],
    worst: null,
    incomplete: false,
  };
  const diff = {
    base: 'ok',
    added: [],
    escalated: [],
    unchanged: [],
    removed: [],
    worstIntroduced: null,
    incomplete: false,
  };
  const partial = { names: 750, checked: 538, capped: 212, failed: 0, stopped: 'time' };
  const finding = {
    check: 'CI-2',
    rule: 'CI-2.injectable-workflow',
    severity: 'high',
    title: 'Injectable workflow',
    file: '.github/workflows/a.yml',
    signals: ['s'],
    fix: 'f',
  };

  it('says how many names were not asked, on the green branch too', () => {
    for (const r of [
      { ...clean, packages: partial },
      { ...clean, packages: partial, diff },
      { ...clean, packages: partial, findings: [finding], worst: 'high' },
    ]) {
      const out = comment.renderComment(r);
      expect(out).toMatch(/212 of 750 package names were not asked of npm or PyPI/);
      expect(out).toMatch(/time limit/);
    }
  });

  it('says nothing about lookups when every name was asked', () => {
    const all = { names: 750, checked: 750, capped: 0, failed: 0 };
    expect(comment.renderComment({ ...clean, packages: all, diff })).not.toMatch(/not asked/);
    expect(comment.renderComment(clean)).not.toMatch(/not asked/);
    // An offline run asked nothing by choice: it has no `stopped`.
    const offline = { names: 5, checked: 0, capped: 5, failed: 0 };
    expect(comment.renderComment({ ...clean, packages: offline })).not.toMatch(/not asked/);
  });
});
