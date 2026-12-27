/**
 * fw#481 on the shipped binary: `node9 scan-repo <dir> --json` asks npm about every package
 * name a skills catalog names, not the first 100, and says so when its time runs out. npm and
 * OSV are served by a local HTTP server (NODE9_TESTING routes the lookups there; nothing leaves
 * the machine). Package names are synthetic canaries.
 * Requirements: `npm run build` first (dist/cli.js).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, execFileSync } from 'child_process';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const itCli = it.skipIf(!fs.existsSync(CLI));

const TOTAL = 130;
const MISSING = 'n9-canary-s125';
const name = (i: number) => `n9-canary-s${String(i).padStart(3, '0')}`;

let server: http.Server;
let base: string;
let hits: string[] = [];
let repo: string;
let home: string;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    hits.push(req.url ?? '');
    if (req.url === '/v1/querybatch') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const q = JSON.parse(body) as { queries: unknown[] };
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ results: q.queries.map(() => ({})) }));
      });
      return;
    }
    // Every canary exists on this registry except the one under test and the one a change adds.
    if (/^\/n9-canary-s\d{3}$/.test(req.url ?? '') && req.url !== `/${MISSING}`) {
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          modified: '2020-01-01T00:00:00Z',
          'dist-tags': { latest: '1.0.0' },
          versions: { '1.0.0': {} },
        })
      );
      return;
    }
    res.statusCode = 404;
    res.end('not found');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-budget-home-'));
  repo = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-budget-repo-'));
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      stdio: 'ignore',
    });
  git('init', '-q');
  // One skill per name, each named once: by use alone the last ones were never asked.
  for (let i = 0; i < TOTAL; i++) {
    const dir = path.join(repo, 'skills', `s${String(i).padStart(3, '0')}`);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'SKILL.md'),
      `---\nname: s${i}\ndescription: Synthetic skill.\n---\n\n\`\`\`bash\nnpx ${name(i)}\n\`\`\`\n`
    );
  }
  fs.writeFileSync(
    path.join(repo, 'package.json'),
    JSON.stringify({ name: 'n9-canary-fixture', version: '1.0.0', dependencies: {} })
  );
  git('add', '.');
  git('commit', '-qm', 'base');
  // The change under review also adds a dependency nobody has published.
  fs.writeFileSync(
    path.join(repo, 'package.json'),
    JSON.stringify({
      name: 'n9-canary-fixture',
      version: '1.0.0',
      dependencies: { 'n9-canary-dep-added': '^1.0.0' },
    })
  );
  // The change under review adds one skill, which names a package nobody has published.
  const added = path.join(repo, 'skills', 'zz-added');
  fs.mkdirSync(added, { recursive: true });
  fs.writeFileSync(
    path.join(added, 'SKILL.md'),
    '---\nname: added\ndescription: Synthetic skill.\n---\n\n```bash\nnpx n9-canary-added\n```\n'
  );
});

afterAll(() => {
  server.close();
  fs.rmSync(repo, { recursive: true, force: true });
  fs.rmSync(home, { recursive: true, force: true });
});

/** Async spawn: the mock registry runs in this process, so a sync spawn would deadlock it. */
function scan(...extra: string[]): Promise<{ status: number | null; stdout: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, 'scan-repo', repo, ...extra], {
      cwd: home,
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        NODE9_TESTING: '1',
        NODE9_NO_TELEMETRY: '1',
        NODE9_NPM_REGISTRY_URL: base,
        NODE9_OSV_API_URL: base,
        NODE9_PYPI_URL: base,
        NODE9_NPM_DOWNLOADS_URL: base,
      },
    });
    let stdout = '';
    child.stdout.on('data', (c) => (stdout += c));
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout }));
  });
}

const absentNames = (out: { findings: { rule: string; locator?: string }[] }) =>
  out.findings
    .filter((f) => f.rule === 'CI-3.package-absent')
    .map((f) => f.locator)
    .sort();

describe('scan-repo: every package name is asked, inside a time budget', () => {
  itCli('131 names: all asked, and the missing ones past the hundredth are found', async () => {
    hits = [];
    const r = await scan('--json');
    expect(r.status).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.packages).toEqual({ names: TOTAL + 1, checked: TOTAL + 1, capped: 0, failed: 0 });
    expect(absentNames(out)).toEqual(['npm:n9-canary-added', `npm:${MISSING}`]);
    expect(out.incomplete).toBe(false);
    expect(out.notes.filter((n: string) => n.startsWith('packages:'))).toEqual([]);
  });

  itCli('with a base, the name the change adds is among the first asked', async () => {
    fs.rmSync(path.join(home, '.node9'), { recursive: true, force: true });
    hits = [];
    const r = await scan('--json', '--base', 'HEAD');
    // 2: the dependency the change adds is not on the registry, which is a high finding.
    expect(r.status).toBe(2);
    const out = JSON.parse(r.stdout);
    const asked = hits.filter((h) => h.startsWith('/n9-canary-'));
    // By use it is one of 131 names used once, read last; 16 lookups start at once.
    expect(asked.indexOf('/n9-canary-added')).toBeGreaterThanOrEqual(0);
    expect(asked.indexOf('/n9-canary-added')).toBeLessThan(32);
    // The dependency the change adds is asked before any of the head's 131 names.
    expect(asked[0]).toBe('/n9-canary-dep-added');
    expect(
      out.diff.added.map((f: { rule: string; locator?: string }) => [f.rule, f.locator]).sort()
    ).toEqual([
      ['CI-3.dependency-added-absent', 'npm:n9-canary-dep-added'],
      ['CI-3.package-absent', 'npm:n9-canary-added'],
    ]);
  });

  itCli('--package-check-seconds 0: nothing is asked, and the result says so', async () => {
    fs.rmSync(path.join(home, '.node9'), { recursive: true, force: true });
    hits = [];
    const r = await scan('--json', '--package-check-seconds', '0');
    expect(r.status).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(hits.filter((h) => h.startsWith('/n9-canary-'))).toEqual([]);
    expect(out.packages).toEqual({
      names: TOTAL + 1,
      checked: 0,
      capped: TOTAL + 1,
      failed: 0,
      stopped: 'time',
    });
    expect(absentNames(out)).toEqual([]);
    expect(out.notes.join(' ')).toMatch(/131 of 131 package names were not asked of npm or PyPI/);
    // Every file was read: the result is not `incomplete`, and the text output is not "clean".
    expect(out.incomplete).toBe(false);
    const text = await scan('--package-check-seconds', '0');
    expect(text.stdout).toMatch(/no alerts in what was checked/);
    expect(text.stdout).toMatch(/131 not asked/);
    expect(text.stdout).not.toMatch(/agent-security: clean/);
  });
});
