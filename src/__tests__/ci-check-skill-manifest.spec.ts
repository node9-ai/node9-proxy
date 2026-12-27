// node9Firewall#481 R7: a dependency list inside a skill folder (package.json, requirements*.txt,
// pyproject.toml). It is installed when someone sets the skill up, so a name in it is fetched and
// run. Measured 2026-12-12: SkillSpector flags a look-alike in a skill's requirements.txt that
// nothing else names; scan-repo read none of them. 255 such files in 46 of 1,517 repositories.
//
// Listed like a package a skill's doc names; counted only when the package is known malicious.
// Package names are synthetic canaries (stubbed fetch, temp HOME), not real packages.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { scanTree, addPackageFindings, packageRefsOf } from '../ci-check';
import { routeOf } from '../ci-check/route';
import { selectSurface, readLocalTree } from '../ci-check/fetch';
import { skillDirsOf } from '../ci-check/instructions';
import type { RepoTree, ScanResult } from '../ci-check/types';

const S = '.claude/skills/report';
const SKILL =
  '---\nname: report\ndescription: Use when writing the weekly report.\n---\n\n# Report\n';
function tree(files: Record<string, string>): RepoTree {
  const all = { [`${S}/SKILL.md`]: SKILL, ...files };
  return {
    source: 'owner/repo',
    notes: [],
    files: Object.entries(all).map(([p, content]) => ({ path: p, content })),
    paths: Object.keys(all),
    pathsComplete: true,
  };
}
const refs = (t: RepoTree) =>
  packageRefsOf(scanTree(t))
    .filter((r) => r.surface === 'skill-manifest')
    .map((r) => [r.ecosystem, r.name, r.version ?? null]);

describe('which files are read', () => {
  it('a dependency list anywhere inside a skill folder; not the repository root, not outside a skill', () => {
    const dirs = skillDirsOf([`${S}/SKILL.md`]);
    for (const p of [
      `${S}/requirements.txt`,
      `${S}/requirements-dev.txt`,
      `${S}/package.json`,
      `${S}/scripts/pyproject.toml`,
    ])
      expect(routeOf(p, dirs), p).toBe('skill-manifest');
    expect(routeOf('package.json', dirs)).toBe('manifest');
    expect(routeOf('app/requirements.txt', dirs)).toBeNull();
    expect(routeOf(`${S}/notes.txt`, dirs)).toBeNull();
  });
  it('selected by the readers, after every file that is always graded', () => {
    const picked = selectSurface([`${S}/requirements.txt`, `${S}/SKILL.md`, 'CLAUDE.md']);
    expect(picked[picked.length - 1]).toBe(`${S}/requirements.txt`);
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-r7-'));
    try {
      fs.mkdirSync(path.join(tmp, S), { recursive: true });
      fs.writeFileSync(path.join(tmp, S, 'SKILL.md'), SKILL);
      fs.writeFileSync(path.join(tmp, S, 'requirements.txt'), 'n9-canary-py==1.0.0\n');
      expect(scanTree(readLocalTree(tmp)).inspected).toContain(`${S}/requirements.txt`);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('the packages a list names', () => {
  it('requirements.txt: names, exact pins, not flags, paths or URLs', () => {
    const r = refs(
      tree({
        [`${S}/requirements.txt`]: [
          '# what the skill needs',
          'n9-canary-py==1.2.3',
          'n9_canary_range>=2.0',
          '-r other.txt',
          '-e ./local',
          'git+https://git.example.invalid/x.git',
          './wheels/thing.whl',
        ].join('\n'),
      })
    );
    expect(r).toEqual([
      ['PyPI', 'n9-canary-py', '1.2.3'],
      ['PyPI', 'n9-canary-range', null],
    ]);
  });
  it('package.json: registry dependencies, not workspace, file or git specs, not its own name', () => {
    const r = refs(
      tree({
        [`${S}/package.json`]: JSON.stringify({
          name: 'n9-canary-self',
          dependencies: { 'n9-canary-js': '1.0.0', 'n9-canary-ws': 'workspace:*' },
          devDependencies: { 'n9-canary-dev': '^2.0.0', 'n9-canary-local': 'file:../x' },
          optionalDependencies: { 'n9-canary-git': 'github:o/r' },
        }),
      })
    );
    expect(r).toEqual([
      ['npm', 'n9-canary-js', '1.0.0'],
      ['npm', 'n9-canary-dev', null],
    ]);
  });
  it('pyproject.toml: project dependencies', () => {
    const r = refs(
      tree({
        [`${S}/pyproject.toml`]:
          '[project]\nname = "x"\ndependencies = ["n9-canary-toml==0.1.0"]\n',
      })
    );
    expect(r).toEqual([['PyPI', 'n9-canary-toml', '0.1.0']]);
  });
  it('not auto-run, located, and the spec as written is the command', () => {
    const [ref] = packageRefsOf(
      scanTree(tree({ [`${S}/requirements.txt`]: '\nn9-canary-py==1.2.3\n' }))
    );
    expect(ref).toMatchObject({
      autoRun: false,
      file: `${S}/requirements.txt`,
      line: 2,
      command: 'n9-canary-py==1.2.3',
    });
  });
  it('under a test or example tree only a known malicious name would count', () => {
    const t = tree({});
    t.files = [
      { path: 'tests/fixtures/skills/report/SKILL.md', content: SKILL },
      { path: 'tests/fixtures/skills/report/requirements.txt', content: 'n9-canary-py\n' },
    ];
    t.paths = t.files.map((f) => f.path);
    const [ref] = packageRefsOf(scanTree(t));
    expect(ref).toMatchObject({ surface: 'skill-manifest', autoRun: false, alertsOnly: true });
  });
  it('the file itself yields no finding', () => {
    expect(scanTree(tree({ [`${S}/requirements.txt`]: 'n9-canary-py\n' })).findings).toEqual([]);
  });
});

// The registry step, against stubbed PyPI / OSV.
const OSV = 'http://osv.test';
const PYPI = 'http://pypi.test';
let home: string;
let saved: Record<string, string | undefined>;
let routes: Record<string, (init?: RequestInit) => Response>;
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
function osvWith(mal: Record<string, string>) {
  routes[`${OSV}/v1/querybatch`] = (init) => {
    const body = JSON.parse(String(init?.body)) as { queries: { package: { name: string } }[] };
    return json({
      results: body.queries.map((q) =>
        mal[q.package.name] ? { vulns: [{ id: mal[q.package.name] }] } : {}
      ),
    });
  };
}
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-r7-home-'));
  saved = {};
  for (const k of [
    'HOME',
    'USERPROFILE',
    'NODE9_TESTING',
    'NODE9_NPM_REGISTRY_URL',
    'NODE9_PYPI_URL',
    'NODE9_OSV_API_URL',
    'NODE9_NPM_DOWNLOADS_URL',
  ])
    saved[k] = process.env[k];
  Object.assign(process.env, {
    HOME: home,
    USERPROFILE: home,
    NODE9_TESTING: '1',
    NODE9_NPM_REGISTRY_URL: 'http://registry.test',
    NODE9_PYPI_URL: PYPI,
    NODE9_OSV_API_URL: OSV,
    NODE9_NPM_DOWNLOADS_URL: 'http://downloads.test',
  });
  routes = {};
  osvWith({});
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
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
const pkg = (r: ScanResult) => r.findings.filter((f) => f.rule.startsWith('CI-3.package-'));

describe('graded like a package a skill names', () => {
  it('a name that is not on the registry: listed, never counted', async () => {
    const res = await addPackageFindings(
      scanTree(tree({ [`${S}/requirements.txt`]: 'n9-canary-absent\n' })),
      { cacheDir: null }
    );
    const [f, ...rest] = pkg(res);
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({
      rule: 'CI-3.package-absent',
      severity: 'advisory',
      tier: 'review',
      file: `${S}/requirements.txt`,
    });
    expect(f.signals[0]).toMatch(/dependency list inside a skill/);
    expect(res.worst).toBeNull();
  });
  it('a known malicious name: counted', async () => {
    routes[`${PYPI}/pypi/n9-canary-mal/json`] = () =>
      json({
        info: { version: '1.0.0' },
        releases: { '1.0.0': [{ upload_time_iso_8601: '2020-01-01T00:00:00Z' }] },
      });
    osvWith({ 'n9-canary-mal': 'MAL-0000-0001' });
    const res = await addPackageFindings(
      scanTree(tree({ [`${S}/requirements.txt`]: 'n9-canary-mal==1.0.0\n' })),
      { cacheDir: null }
    );
    const [f] = pkg(res);
    expect(f).toMatchObject({ rule: 'CI-3.package-malicious', severity: 'high', tier: 'alert' });
    expect(res.worst).toBe('high');
  });
});

describe('the network budget', () => {
  it('a name a doc tells the agent to run is looked up before names only a dependency list holds', async () => {
    const asked: string[] = [];
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      asked.push(String(url));
      const route = routes[String(url)];
      return route ? route(init) : new Response('not found', { status: 404 });
    });
    const list = Array.from({ length: 5 }, (_, i) => `n9-canary-list-${i}`).join('\n');
    const res = await addPackageFindings(
      scanTree(
        tree({
          // The list is read first: without the order, its names take the one lookup.
          [`${S}/requirements.txt`]: list + '\n',
          'CLAUDE.md': '# Setup\n\n```bash\npip install n9-canary-doc\n```\n',
        })
      ),
      { cacheDir: null, networkCap: 1 }
    );
    const pypi = asked.filter((u) => u.startsWith(`${PYPI}/pypi/`));
    // The one lookup goes to the doc's name. What follows it are guesses at a similar existing
    // name for that same missing package, never a name from the list.
    expect(pypi[0]).toBe(`${PYPI}/pypi/n9-canary-doc/json`);
    expect(pypi.filter((u) => u.includes('n9-canary-list'))).toEqual([]);
    expect(pkg(res).map((f) => f.locator)).toEqual(['PyPI:n9-canary-doc']);
    expect(res.packages?.capped).toBe(5);
  });
});
