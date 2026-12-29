// node9Firewall#481: the Action on a repository that is a catalog of agent skills
// (design: skill-catalog-pr-check-design.md). A pull request that adds an install command for a
// wrong package name must show the name, what the registry says and the fix; a name that was there
// before must stay quiet; and the check never fails because of a name in instructions.
// Stubbed fetch; package names are synthetic canaries.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import path from 'path';
import { createRequire } from 'module';
import { scanTree, addPackageFindings, packageRefsOf, mergeAddedDeps } from '../ci-check';
import { checkAddedDeps } from '../ci-check/package-check';
import { diffScans } from '../ci-check/diff';
import { renderScan, renderScanMarkdown } from '../ci-check/render';
import { checkPackageNames, runPackageCheck, type PackageCheckConfig } from '../supply-chain/check';
import { standingFindings } from '../addons/package-standing';
import type { CiFinding, RepoTree, ScanDiff, ScanResult } from '../ci-check/types';
import type { NameCheck } from '../supply-chain/check';

const c = createRequire(__filename)(path.resolve(__dirname, '../../comment.js')) as {
  decide: (w: string | null, f: string, i?: boolean) => { conclusion: string; exitCode: number };
  renderComment: (r: object) => string;
  annotationLines: (r: object) => string[];
  checkSummary: (r: object) => { title: string; summary: string };
  withPackageNames: (conclusion: string, r: object) => string;
};

const PYPI = 'http://pypi.test';
const REG = 'http://registry.test';
const OSV = 'http://osv.test';
const ENV = {
  NODE9_TESTING: '1',
  NODE9_NPM_REGISTRY_URL: REG,
  NODE9_PYPI_URL: PYPI,
  NODE9_OSV_API_URL: OSV,
  NODE9_NPM_DOWNLOADS_URL: 'http://downloads.test',
};
let saved: Record<string, string | undefined>;
let routes: Record<string, () => Response>;
const json = (body: unknown) =>
  new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });

beforeEach(() => {
  saved = Object.fromEntries(Object.keys(ENV).map((k) => [k, process.env[k]]));
  Object.assign(process.env, ENV);
  routes = {};
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    if (String(url) === `${OSV}/v1/querybatch`) {
      const { queries } = JSON.parse(String(init?.body)) as {
        queries: { package?: { name?: string } }[];
      };
      return json({
        results: queries.map((q) =>
          q.package?.name === 'n9-canary-evil' ? { vulns: [{ id: 'MAL-2026-1' }] } : {}
        ),
      });
    }
    const route = routes[String(url)];
    return route ? route() : new Response('not found', { status: 404 });
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  for (const [k, v] of Object.entries(saved))
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
});

const doc = (...lines: string[]) => '```bash\n' + lines.join('\n') + '\n```\n';
const tree = (files: Record<string, string>): RepoTree => ({
  source: 'owner/repo',
  notes: [],
  files: Object.entries(files).map(([p, content]) => ({ path: p, content })),
  paths: Object.keys(files),
  pathsComplete: true,
});
/** What `scan-repo --base` does: one memo, the base's names known to the head's lookups. */
async function pr(
  before: Record<string, string>,
  after: Record<string, string>
): Promise<ScanResult & { diff: ScanDiff }> {
  const memo = new Map<string, NameCheck>();
  const baseScan = scanTree(tree(before));
  const head = await addPackageFindings(scanTree(tree(after)), {
    cacheDir: null,
    memo,
    base: packageRefsOf(baseScan),
  });
  const diff = diffScans(await addPackageFindings(baseScan, { cacheDir: null, memo }), head);
  return { ...head, findings: diff.honoured, worst: diff.worstAll, diff };
}
const scan = (files: Record<string, string>) =>
  addPackageFindings(scanTree(tree(files)), { cacheDir: null });
const pkgRules = (fs: CiFinding[]) =>
  fs.filter((f) => f.rule.startsWith('CI-3.')).map((f) => `${f.rule} ${f.locator}`);

const OLD = 'skills/mid/SKILL.md';
const NEW = 'skills/new/SKILL.md';
const absent = doc('pip install n9-canary-gone');

/** PyPI's project document of a package with the given releases. */
function pypiProject(
  name: string,
  over: { summary?: string; deps?: string[] | null; size?: number; releases?: number } = {}
): void {
  const file = {
    filename: 'x.whl',
    size: over.size ?? 1400,
    upload_time_iso_8601: '2024-01-01T00:00:00Z',
  };
  const n = over.releases ?? 1;
  routes[`${PYPI}/pypi/${name}/json`] = () =>
    json({
      info: { version: `0.0.${n}`, summary: over.summary ?? '', requires_dist: over.deps ?? null },
      urls: [file],
      releases: Object.fromEntries(Array.from({ length: n }, (_, i) => [`0.0.${i + 1}`, [file]])),
    });
}

describe('a name that was in the repository before stays quiet', () => {
  it('the change adds a file that sorts before the old one', async () => {
    const r = await pr({ [OLD]: absent }, { [OLD]: absent, 'skills/aaa/SKILL.md': absent });
    expect(pkgRules(r.diff.added)).toEqual([]);
    expect(pkgRules(r.diff.removed)).toEqual([]);
    expect(pkgRules(r.diff.unchanged)).toEqual(['CI-3.package-absent PyPI:n9-canary-gone']);
  });

  it('the skill folder is renamed and nothing else', async () => {
    const r = await pr({ [OLD]: absent }, { 'skills/other/SKILL.md': absent });
    expect([pkgRules(r.diff.added), pkgRules(r.diff.removed)]).toEqual([[], []]);
    expect(c.renderComment(r)).not.toContain('n9-canary-gone');
  });

  it('really removing the last command that names it is still a fix', async () => {
    const r = await pr({ [OLD]: absent }, { [OLD]: '# nothing\n' });
    expect(pkgRules(r.diff.removed)).toEqual(['CI-3.package-absent PyPI:n9-canary-gone']);
  });

  it('an old name that the change now starts by itself is new, counted, and not "fixed"', async () => {
    const mcp = JSON.stringify({ mcpServers: { s: { command: 'uvx', args: ['n9-canary-gone'] } } });
    const r = await pr({ [OLD]: absent }, { [OLD]: absent, '.mcp.json': mcp });
    expect(r.diff.added.map((f) => [f.rule, f.file])).toContainEqual([
      'CI-3.package-absent',
      '.mcp.json',
    ]);
    expect(r.diff.worstIntroduced).toBe('high');
    expect(pkgRules(r.diff.removed)).toEqual([]);
  });
});

describe('a name the change adds is shown, with the fact and the fix', () => {
  const added = () => pr({ [OLD]: '# old\n' }, { [OLD]: '# old\n', [NEW]: absent });

  it('in the comment: no green mark, not under "usually harmless", never counted', async () => {
    const r = await added();
    const md = c.renderComment(r);
    expect(md).toContain('🟡 1 package name to check');
    expect(md).toContain('that needs a look before merging.** It does not fail the check.');
    expect(md).toContain(
      '- **Instructions name a package that is not on PyPI: `n9-canary-gone`** in `skills/new/SKILL.md:2`'
    );
    expect(md).toContain('n9-canary-gone is not on PyPI today');
    expect(md).toContain('**Fix:** Use the published package name');
    expect(md).not.toMatch(/✅|introduces no|usually harmless|text for a person/);
    expect(r.diff.worstIntroduced).toBeNull();
    // Even the strictest gate passes; the check-run is neutral, not green.
    const d = c.decide(r.diff.worstIntroduced, 'medium');
    expect([d.exitCode, c.withPackageNames(d.conclusion, r)]).toEqual([0, 'neutral']);
    expect(c.checkSummary(r).title).toBe('1 package name to check');
    expect(c.checkSummary(r).summary).toContain('**Fix:**');
  });

  it('in the CLI: Markdown and terminal', async () => {
    const r = await added();
    const md = renderScanMarkdown(r, r.diff);
    expect(md).toContain('not on PyPI: `n9-canary-gone`** in `skills/new/SKILL.md:2`');
    expect(md).toContain('**Fix:** Use the published package name');
    expect(md).not.toMatch(/introduces no|usually harmless/);
    const text = renderScan(r, r.diff);
    expect(text).toContain('this change adds 1 package name to check');
    expect(text).toContain('→ Use the published package name');
    expect(text).not.toContain('this change introduced nothing');
  });

  it('as a warning on the line, which a pull request from a fork gets too', async () => {
    expect(c.annotationLines(await added())).toEqual([
      expect.stringMatching(
        /^::warning file=skills\/new\/SKILL\.md,line=2,title=node9%3A package name to check::Instructions name a package that is not on PyPI: n9-canary-gone\. Use the published/
      ),
    ]);
  });

  it('beside an alert: the alert leads, the name is still open', async () => {
    const r = await added();
    const alert = {
      check: 'CI-2',
      rule: 'CI-2.injectable-workflow',
      tier: 'alert',
      severity: 'high',
      title: 'X',
      file: 'w.yml',
      signals: ['s'],
      fix: 'f',
    } as unknown as CiFinding;
    const both = {
      ...r,
      worst: 'high',
      findings: [alert, ...r.findings],
      diff: { ...r.diff, worstIntroduced: 'high', added: [alert, ...r.diff.added] },
    };
    const md = c.renderComment(both);
    expect(md.indexOf('High: action needed')).toBeLessThan(md.indexOf('n9-canary-gone'));
    expect(md.indexOf('n9-canary-gone')).toBeLessThan(md.indexOf('<details>'));
    expect(c.checkSummary(both).title).toContain('worst: high, 1 package name to check');
  });

  it('more than ten names: every one is named', async () => {
    const cmds = Array.from({ length: 13 }, (_, i) => `pip install n9-canary-g${i}x`);
    const r = await pr({}, { [NEW]: doc(...cmds) });
    const md = c.renderComment(r);
    expect(md).toContain('🟡 13 package names to check');
    expect(md).toContain('- and 3 more: `');
    for (let i = 0; i < 13; i++) {
      expect(md).toContain(`\`n9-canary-g${i}x\``);
      expect(renderScanMarkdown(r, r.diff)).toContain(`\`n9-canary-g${i}x\``);
    }
    expect(c.annotationLines(r)).toHaveLength(10);
  });

  it('text from the repository stays inert', () => {
    const f = {
      check: 'CI-3',
      rule: 'CI-3.package-absent',
      tier: 'review',
      severity: 'advisory',
      title: 'Instructions name <!-- @team\n### x',
      file: 'a`b\n### ✅ ok/SKILL.md',
      locator: 'npm:x`\n### y',
      signals: ['`npx x`: doc', 'fact <!-- @team\n### z'],
      fix: 'fix',
    };
    const r = { worst: null, findings: [f], notes: [], diff: { base: 'ok', added: [f] } };
    const md = c.renderComment(r);
    expect(md.split('\n').filter((l) => l.startsWith('#'))).toHaveLength(1);
    expect(md.replace(/`[^`\n]*`/g, '')).not.toMatch(/<!-- @|@team/);
    expect(c.annotationLines(r).join('\n').split('\n')).toHaveLength(1);
  });

  it('with no base to compare, the item stays in "Worth a look" but says the fact and the fix', async () => {
    const r = await scan({ [NEW]: absent });
    for (const md of [c.renderComment(r), renderScanMarkdown(r)]) {
      expect(md).toContain('Worth a look');
      expect(md).toContain('n9-canary-gone is not on PyPI today');
      expect(md).toContain('**Fix:** Use the published package name');
      expect(md).not.toContain('text for a person?');
    }
  });

  it('a lookup that failed is said, for a new name only', async () => {
    const down = () => new Response('no', { status: 503 });
    routes[`${PYPI}/pypi/n9-canary-new/json`] = down;
    routes[`${PYPI}/pypi/n9-canary-old/json`] = down;
    const old = doc('pip install n9-canary-old');
    const r = await pr({ [OLD]: old }, { [OLD]: old, [NEW]: doc('pip install n9-canary-new') });
    expect(r.packages?.unanswered).toEqual(['n9-canary-new']);
    const md = c.renderComment(r);
    expect(md).toContain(
      '**⚠️ Not checked:** there is no answer from npm or PyPI for `n9-canary-new`'
    );
    expect(md).not.toMatch(/✅|introduces no|n9-canary-old/);
    expect(c.withPackageNames('success', r)).toBe('neutral');
    expect(renderScanMarkdown(r, r.diff)).toContain(
      'no answer from npm or PyPI for `n9-canary-new`'
    );
    expect(renderScan(r, r.diff)).toContain('no answer from npm or PyPI for n9-canary-new');
  });

  it('names left out when the registry stops answering are said too, all of them counted', async () => {
    const names = Array.from({ length: 30 }, (_, i) => `n9-canary-d${i}x`);
    for (const n of names)
      routes[`${PYPI}/pypi/${n}/json`] = () => new Response('no', { status: 503 });
    const r = await pr({}, { [NEW]: doc(...names.map((n) => `pip install ${n}`)) });
    expect(r.packages?.capped).toBeGreaterThan(0);
    expect(r.packages?.unanswered?.sort()).toEqual([...names].sort());
    expect(c.renderComment(r)).toMatch(/Not checked:.* and 20 more, so/);
    expect(renderScanMarkdown(r, r.diff)).toMatch(/Not checked:.* and 20 more, so/);
  });

  it('a dependency the change adds that got no answer is said, unless its registry is private', async () => {
    routes[`${PYPI}/pypi/n9-canary-dep/json`] = () => new Response('no', { status: 503 });
    const dep = {
      ecosystem: 'PyPI' as const,
      name: 'n9-canary-dep',
      spec: 'n9-canary-dep',
      file: 'requirements.txt',
    };
    const opts = { cacheDir: null };
    const res = await checkAddedDeps([dep], { privateNpm: false, privatePy: false }, opts);
    expect(res.unanswered).toEqual(['n9-canary-dep']);
    const base = scanTree(tree({ [OLD]: '# old\n' }));
    const head = mergeAddedDeps(base, res.findings, res.notes, res.unanswered);
    const r = { ...head, diff: diffScans(base, head) };
    expect(c.renderComment(r)).toContain('no answer from npm or PyPI for `n9-canary-dep`');
    expect(c.renderComment(r)).not.toMatch(/✅|introduces no/);
    expect(c.withPackageNames('success', r)).toBe('neutral');
    const priv = await checkAddedDeps([dep], { privateNpm: false, privatePy: true }, opts);
    expect(priv.unanswered).toBeUndefined();
  });

  it('a failed lookup does not turn an old malicious version into a warning', async () => {
    // OSV has a record of some version; without the registry nobody knows which one is installed.
    const evil = 'n9-canary-evil';
    const down = () => new Response('no', { status: 503 });
    routes[`${PYPI}/pypi/${evil}/json`] = down;
    routes[`${REG}/${evil}`] = down;
    for (const [file, text] of [
      [NEW, doc(`pip install ${evil}`)],
      [NEW, doc(`npm install ${evil}`)],
      ['.mcp.json', JSON.stringify({ mcpServers: { a: { command: 'uvx', args: [evil] } } })],
    ]) {
      const r = await pr({}, { [file]: text });
      expect(r.findings.filter((f) => f.rule.startsWith('CI-3.package-'))).toEqual([]);
      expect(r.packages?.unanswered).toEqual([evil]);
      expect(r.notes.join()).toContain(`not graded. No answer for: ${evil}`);
      expect(c.renderComment(r)).toContain(`no answer from npm or PyPI for \`${evil}\``);
    }
    const dep = { ecosystem: 'PyPI' as const, name: evil, spec: evil, file: 'requirements.txt' };
    const res = await checkAddedDeps(
      [dep],
      { privateNpm: false, privatePy: false },
      { cacheDir: null }
    );
    expect([res.findings, res.unanswered]).toEqual([[], [evil]]);
    expect(res.notes.join()).toContain(`not graded. No answer for: ${evil}`);
  });

  it('the shared check keeps the record: what an installed MCP server is known for stays', async () => {
    routes[`${REG}/n9-canary-evil`] = () => new Response('no', { status: 503 });
    const [check] = await checkPackageNames(
      [{ ecosystem: 'npm', manager: 'npx', name: 'n9-canary-evil', raw: 'n9-canary-evil' }],
      { networkCap: 1 }
    );
    expect(check.noAnswer).toBe(true);
    expect(standingFindings(check, Date.now()).map((f) => f.rule)).toEqual([
      'mcp.package-malicious-record',
    ]);
  });

  it('a failed lookup does not hide a malicious version that is written in the command', async () => {
    routes[`${PYPI}/pypi/n9-canary-evil/json`] = () => new Response('no', { status: 503 });
    const { findings } = await scan({ [NEW]: doc('pip install n9-canary-evil==1.0.0') });
    expect(findings.map((f) => [f.rule, f.severity])).toEqual([['CI-3.package-malicious', 'high']]);
  });

  it('a pull request that adds nothing stays green', async () => {
    const r = await pr({ [OLD]: absent }, { [OLD]: `${absent}\nmore\n` });
    expect(c.renderComment(r)).toMatch(/✅[\s\S]*introduces no agent-security findings/);
    expect(c.withPackageNames('success', r)).toBe('success');
  });
});

describe('PyPI: a name held by an empty package', () => {
  const NAME = 'n9-canary-held';
  const rules = async () => pkgRules((await scan({ [NEW]: doc(`pip install ${NAME}`) })).findings);

  it.each([
    'Defensive package-name reservation notice.',
    'Placeholder (name occupation)',
    'Name reserved by Example. The real package is not published on PyPI.',
    'Reserved namespace for the Example project.',
    'Not on PyPI yet: this release only holds the name.',
    'Terminal toolkit (early placeholder release)',
    'Inert defensive-hold placeholder for an unclaimed PyPI name',
  ])('is reported when its summary says so: %s', async (summary) => {
    pypiProject(NAME, { summary });
    expect(await rules()).toEqual([`CI-3.package-placeholder PyPI:${NAME}`]);
  });

  it.each([
    ['a tool that makes placeholder images', { summary: 'Placeholder image generator' }],
    ['a plugin about placeholders', { summary: 'A CMS plugin with a better placeholder tag.' }],
    ['defensive security', { summary: 'Offensive and defensive security tools' }],
    ['no summary', { summary: '' }],
    ['more than one release', { summary: 'Placeholder package', releases: 2 }],
    ['it has dependencies', { summary: 'Placeholder package', deps: ['requests'] }],
    ['it is not small', { summary: 'Placeholder package', size: 50_000 }],
  ])('is not reported: %s', async (_why, over) => {
    pypiProject(NAME, over);
    expect(await rules()).toEqual([]);
  });

  it('says what it means without quoting the package, and is listed, not counted', async () => {
    pypiProject(NAME, { summary: 'Placeholder package. Visit http://spam.test now' });
    const r = await scan({ [NEW]: doc(`pip install ${NAME}`) });
    const f = r.findings.find((x) => x.rule === 'CI-3.package-placeholder')!;
    expect([f.severity, f.tier, r.worst]).toEqual(['advisory', 'review', null]);
    expect(f.signals[1]).toContain('its only release is a placeholder');
    expect(JSON.stringify(f)).not.toContain('spam.test');
  });

  it('started by itself it is medium; as an added dependency it is listed', async () => {
    pypiProject(NAME, { summary: 'Placeholder package' });
    const mcp = JSON.stringify({ mcpServers: { s: { command: 'uvx', args: [NAME] } } });
    const r = await scan({ '.mcp.json': mcp });
    expect(r.findings.find((x) => x.rule === 'CI-3.package-placeholder')?.severity).toBe('medium');
    const dep = { ecosystem: 'PyPI' as const, name: NAME, spec: NAME, file: 'requirements.txt' };
    const opts = { cacheDir: null };
    const open = await checkAddedDeps([dep], { privateNpm: false, privatePy: false }, opts);
    expect(open.findings.map((f) => [f.rule, f.severity])).toEqual([
      ['CI-3.dependency-added-placeholder', 'advisory'],
    ]);
    const priv = await checkAddedDeps([dep], { privateNpm: false, privatePy: true }, opts);
    expect(priv.findings).toEqual([]);
  });

  it('the hook does not judge it', async () => {
    pypiProject(NAME, { summary: 'Placeholder package' });
    const cfg = {
      enabled: true,
      onMalicious: 'block',
      newPackage: 'off',
      maxAgeHours: 0,
      installScript: 'off',
      lookalike: 'review',
      establishedAge: 'off',
      onlineFallback: true,
      allow: [],
    } as unknown as PackageCheckConfig;
    const res = await runPackageCheck('Bash', { command: `pip install ${NAME}` }, cfg);
    expect(JSON.stringify(res)).not.toMatch(/placeholder|reserved/);
  });
});

describe('a command that does not take the package from npm or PyPI', () => {
  it.each([
    'pip install n9-canary-gone -i https://wheels.example.test/whl/',
    'pip install n9-canary-gone --index-url https://wheels.example.test/simple',
    'uv pip install n9-canary-gone --extra-index-url https://wheels.example.test/simple',
    'pip install n9-canary-gone --no-index --find-links=./wheels',
    'npm install n9-canary-gone --registry https://npm.example.test',
    'npx --no-install n9-canary-gone',
    'npx --no n9-canary-gone',
  ])('a 404 there proves nothing: %s', async (cmd) => {
    expect(pkgRules((await scan({ [NEW]: doc(cmd) })).findings)).toEqual([]);
  });

  it.each([
    'pip install n9-canary-gone -i https://pypi.org/simple',
    'pip install n9-canary-gone',
    'uvx n9-canary-gone -f out.txt',
    'uvx n9-canary-gone -i https://data.example.test/in.csv',
    'npx n9-canary-gone --no-install',
  ])('is judged as usual: %s', async (cmd) => {
    expect(pkgRules((await scan({ [NEW]: doc(cmd) })).findings)).toHaveLength(1);
  });

  it.each([
    'npx --no-install n9-canary-own && npm install n9-canary-gone',
    'pip install n9-canary-own -i https://wheels.example.test/whl/ ; pip install n9-canary-gone',
    'pip install n9-canary-gone -i https://wheels.example.test/whl/ || pip install n9-canary-gone',
  ])('an option belongs to its own statement: %s', async (cmd) => {
    const r = await scan({ [NEW]: doc(cmd) });
    expect(
      r.findings.filter((f) => f.rule === 'CI-3.package-absent').map((f) => f.locator)
    ).toEqual([expect.stringMatching(/:n9-canary-gone$/)]);
  });

  it.each([
    'pip install n9-canary-gone --extra-index-url https://wheels.example.test/simple',
    'pip install n9-canary-gone -f https://wheels.example.test/whl.html',
    'pip install n9-canary-gone --find-links ./wheels',
    'uv pip install n9-canary-gone -f https://wheels.example.test/whl.html',
  ])(
    'a source beside PyPI leaves PyPI in the search: reported, with that said: %s',
    async (cmd) => {
      const r = await scan({ [NEW]: doc(cmd) });
      const f = r.findings.find((x) => x.rule === 'CI-3.package-absent')!;
      expect(f.severity).toBe('advisory');
      expect(f.signals[1]).toContain('Both are searched and the higher version is taken');
      expect(f.signals[1]).not.toContain('the command fails');
      expect(f.fix).toContain('`--index-url`');
    }
  );

  it('the same name in a plain command is still reported, whichever comes first', async () => {
    const own = doc('pip install n9-canary-gone -i https://wheels.example.test/whl/');
    for (const files of [
      { 'skills/a/SKILL.md': own, 'skills/b/SKILL.md': absent },
      { 'skills/a/SKILL.md': absent, 'skills/b/SKILL.md': own },
    ]) {
      const r = await scan(files);
      const f = r.findings.filter((x) => x.rule === 'CI-3.package-absent');
      expect(f.map((x) => x.signals[0])).toEqual([
        expect.stringMatching(/^`pip install n9-canary-gone`/),
      ]);
      expect(f[0].signals.join()).not.toContain('also named');
    }
  });

  it('a known malicious name is reported all the same', async () => {
    const r = await scan({
      [NEW]: doc('pip install n9-canary-evil==1.0.0 -i https://wheels.example.test/whl/'),
    });
    expect(pkgRules(r.findings)).toEqual(['CI-3.package-malicious PyPI:n9-canary-evil']);
  });

  const EVIL = 'CI-3.package-malicious PyPI:n9-canary-evil';
  const TWIN = 'CI-3.package-absent PyPI:n9canarytwin';
  /** PyPI's full project list: it holds n9-canary-twin, so PyPI refuses n9canarytwin. */
  const listTwin = () => {
    routes[`${PYPI}/simple/`] = () =>
      json({ meta: { 'api-version': '1.1' }, projects: [{ name: 'n9-canary-twin' }] });
  };

  it.each([
    'pip install n9-canary-evil -i https://wheels.example.test/whl/',
    'pip install n9-canary-evil --index-url https://wheels.example.test/simple',
    'pip install n9-canary-evil --no-index --find-links=./wheels',
  ])('a malicious record of some version of the PyPI name is not about it: %s', async (cmd) => {
    expect(pkgRules((await scan({ [NEW]: doc(cmd) })).findings)).toEqual([]);
  });

  it.each([
    'pip install n9-canary-evil',
    'pip install n9-canary-evil -i https://pypi.org/simple',
    'pip install n9-canary-evil --extra-index-url https://wheels.example.test/simple',
    'pip install n9-canary-evil -f https://wheels.example.test/whl.html',
    'pip install n9-canary-own -i https://wheels.example.test/whl/ && pip install n9-canary-evil',
    'uv pip install n9-canary-evil --extra-index-url https://wheels.example.test/simple',
    'uv add n9-canary-evil --index https://wheels.example.test/simple',
    'pip install n9-canary-evil -i https://wheels.example.test/simple --extra-index-url https://pypi.org/simple',
    'pip install n9-canary-evil -i https://pypi.tuna.tsinghua.edu.cn/simple',
    'npm install n9-canary-evil --registry https://registry.npmmirror.com',
    'pip install n9-canary-evil -i https://wheels.example.test/whl/ || uv pip install n9-canary-evil --extra-index-url https://wheels.example.test/simple',
  ])('while the public package can be the one installed, it is reported: %s', async (cmd) => {
    expect(pkgRules((await scan({ [NEW]: doc(cmd) })).findings)).toContain(
      cmd.startsWith('npm') ? EVIL.replace('PyPI', 'npm') : EVIL
    );
  });

  it.each([
    'pip install n9canarytwin -f https://wheels.example.test/whl.html',
    'uv pip install n9canarytwin -f https://wheels.example.test/whl.html',
    'pip install n9canarytwin --extra-index-url https://wheels.example.test/simple',
  ])('a name PyPI lets nobody register, with a source beside it: quiet: %s', async (cmd) => {
    listTwin();
    expect(pkgRules((await scan({ [NEW]: doc(cmd) })).findings)).toEqual([]);
  });

  it('the same name with no other source is a broken command, and a free name stays open', async () => {
    listTwin();
    const broken = await scan({ [NEW]: doc('pip install n9canarytwin') });
    expect(pkgRules(broken.findings)).toEqual([TWIN]);
    expect(broken.findings[0].signals[1]).toContain('the command fails');
    const free = await scan({
      [NEW]: doc('pip install n9-canary-gone -f https://wheels.example.test/whl.html'),
    });
    expect(free.findings[0].signals[1]).toContain('Both are searched');
  });

  it.each([
    [EVIL, 'pip install n9-canary-evil', '-i https://wheels.example.test/whl/'],
    [TWIN, 'pip install n9canarytwin', '-f https://wheels.example.test/whl.html'],
  ])('%s: only the plain command is named, whichever comes first', async (rule, plain, option) => {
    listTwin();
    const own = doc(`${plain} ${option}`);
    for (const [a, b] of [
      [own, doc(plain)],
      [doc(plain), own],
    ]) {
      const { findings } = await scan({ 'skills/a/SKILL.md': a, 'skills/b/SKILL.md': b });
      expect(pkgRules(findings)).toContain(rule);
      expect(new Set(findings.map((f) => f.file)).size).toBe(1);
      expect(findings[0].file).toBe(a === own ? 'skills/b/SKILL.md' : 'skills/a/SKILL.md');
      expect(findings.flatMap((f) => f.signals).join()).not.toContain('also named');
    }
  });
});
