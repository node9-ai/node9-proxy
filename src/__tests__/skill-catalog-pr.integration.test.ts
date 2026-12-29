/**
 * node9Firewall#481: the Action on a pull request to a catalog of agent skills, end to end
 * (design: skill-catalog-pr-check-design.md). The built CLI with a local registry, then comment.js
 * as the process action.yml runs, with a GitHub API that refuses every write: what a pull request
 * from a fork gets. And the base step of action.yml itself, on a real merge commit.
 * Package names are synthetic canaries. Requirements: `npm run build` first (dist/cli.js).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync, execFileSync } from 'child_process';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';
import { parse as parseYaml } from 'yaml';

const ROOT = path.resolve(__dirname, '../..');
const CLI = path.join(ROOT, 'dist/cli.js');
const itCli = it.skipIf(!fs.existsSync(CLI));
const itPosix = it.skipIf(process.platform === 'win32');

let dir: string;
let server: http.Server;
let base: string;

const git = (cwd: string, ...a: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  }).trim();
const write = (root: string, file: string, text: string) => {
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  fs.writeFileSync(path.join(root, file), text);
};
const skill = (name: string, ...cmds: string[]) =>
  `---\nname: ${name}\ndescription: Use when testing.\n---\n\n\`\`\`bash\n${cmds.join('\n')}\n\`\`\`\n`;

beforeAll(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-catalog-'));
  server = http.createServer((req, res) => {
    const json = (o: unknown) => {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(o));
    };
    if (req.url === '/v1/querybatch') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () =>
        json({ results: (JSON.parse(body) as { queries: unknown[] }).queries.map(() => ({})) })
      );
      return;
    }
    const file = { filename: 'x.whl', size: 900, upload_time_iso_8601: '2024-01-01T00:00:00Z' };
    if (req.url === '/pypi/n9-canary-empty/json')
      return json({
        info: { version: '0.0.1', summary: 'Name reservation placeholder', requires_dist: null },
        urls: [file],
        releases: { '0.0.1': [file] },
      });
    if (req.url === '/simple/n9-canary-held/')
      return json({ files: [], 'project-status': { status: 'quarantined' } });
    res.statusCode = 404;
    res.end();
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => {
  server.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

/** Async: the registry runs in this process, so a sync spawn would deadlock it. */
function scan(repo: string, ...extra: string[]) {
  const home = fs.mkdtempSync(path.join(dir, 'home-'));
  return new Promise<{ status: number | null; stdout: string }>((resolve, reject) => {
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

/** comment.js as action.yml runs it, with every write to GitHub answered `status`. */
function comment(result: string, status: number, env: Record<string, string> = {}) {
  const at = fs.mkdtempSync(path.join(dir, 'job-'));
  const f = (n: string) => path.join(at, n);
  fs.writeFileSync(
    f('fetch.cjs'),
    `global.fetch = async (u, o) => o.method === 'GET'
       ? { ok: true, status: 200, json: async () => [] }
       : { ok: ${status} < 300, status: ${status}, json: async () => ({}) };`
  );
  fs.writeFileSync(f('result.json'), result);
  fs.writeFileSync(
    f('event.json'),
    JSON.stringify({
      pull_request: {
        number: 7,
        head: { sha: 'a'.repeat(40), repo: { full_name: 'stranger/catalog' } },
        base: { repo: { full_name: 'owner/catalog' } },
      },
    })
  );
  const r = spawnSync(process.execPath, ['-r', f('fetch.cjs'), path.join(ROOT, 'comment.js')], {
    encoding: 'utf8',
    env: {
      ...process.env,
      GITHUB_TOKEN: 'read-only',
      GITHUB_REPOSITORY: 'owner/catalog',
      GITHUB_EVENT_PATH: f('event.json'),
      GITHUB_STEP_SUMMARY: f('summary.md'),
      NODE9_RESULT: f('result.json'),
      NODE9_FAIL_ON: 'medium',
      NODE9_FAIL_ON_SCOPE: 'introduced',
      ...env,
    },
  });
  expect(r.error).toBeUndefined();
  return {
    ...r,
    summary: fs.existsSync(f('summary.md')) ? fs.readFileSync(f('summary.md'), 'utf8') : '',
  };
}

describe('a pull request that adds a skill with wrong package names', () => {
  itCli(
    'from a fork: visible in the job summary and on the lines, and the job passes',
    async () => {
      const repo = path.join(dir, 'catalog');
      write(repo, 'skills/mid/SKILL.md', skill('mid', 'pip install n9-canary-old'));
      git(dir, 'init', '-q', repo);
      git(repo, 'add', '.');
      git(repo, 'commit', '-qm', 'base');
      write(
        repo,
        'skills/aaa/SKILL.md',
        skill(
          'aaa',
          'pip install n9-canary-gone',
          'pip install n9-canary-held',
          'pip install n9-canary-empty',
          'pip install n9-canary-old',
          'pip install n9-canary-gone2 -i https://wheels.example.test/whl/'
        )
      );
      const r = await scan(repo, '--base', 'HEAD', '--json');
      expect(r.status).toBe(0);
      const out = JSON.parse(r.stdout);
      expect(out.diff.added.map((f: { locator: string }) => f.locator).sort()).toEqual([
        'PyPI:n9-canary-empty',
        'PyPI:n9-canary-gone',
        'PyPI:n9-canary-held',
      ]);

      const job = comment(r.stdout, 403);
      expect(job.status, job.stderr).toBe(0);
      expect(job.summary).toContain('🟡 3 package names to check');
      expect(job.summary).toContain(
        'n9-canary-held is registered on PyPI, and PyPI has quarantined'
      );
      expect(job.summary).toContain('`n9-canary-empty`** in `skills/aaa/SKILL.md:9`');
      expect(job.summary).not.toMatch(/n9-canary-old|n9-canary-gone2|✅/);
      expect(job.stdout.match(/^::warning file=skills\/aaa\/SKILL\.md,line=\d+/gm)).toHaveLength(3);
      expect(job.stdout).toContain(
        'GitHub refused the comment (HTTP 403). A pull request from a fork gets a read-only token'
      );
      expect(job.stdout).toContain('GitHub refused the check-run (HTTP 403)');

      // With a token that can write, nothing is said about a refusal.
      const own = comment(r.stdout, 201);
      expect([own.status, /refused/.test(own.stdout)]).toEqual([0, false]);
      // The two switches keep working; the summary is still there.
      const quiet = comment(r.stdout, 403, { NODE9_COMMENT: 'false', NODE9_ANNOTATE: 'false' });
      expect(quiet.stdout).not.toMatch(/::warning|refused the comment/);
      expect(quiet.summary).toContain('3 package names to check');
    }
  );

  it('a scan that was skipped says so in the job summary', () => {
    const job = comment('', 403, { NODE9_SKIPPED: 'pull_request_target' });
    expect([job.status, /did not scan this PR/.test(job.summary)]).toEqual([0, true]);
  });
});

describe('action.yml: which commit the pull request is compared with', () => {
  const action = parseYaml(fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8')) as {
    runs: { steps: { id?: string; run?: string; env?: Record<string, string> }[] };
  };
  const step = (id: string) => action.runs.steps.find((s) => s.id === id)!;

  function baseOf(workspace: string, baseSha: string, headSha: string): string {
    const out = path.join(fs.mkdtempSync(path.join(dir, 'out-')), 'o');
    const r = spawnSync('bash', ['-e', '-o', 'pipefail', '-c', step('base').run!], {
      encoding: 'utf8',
      env: {
        ...process.env,
        GITHUB_WORKSPACE: workspace,
        GITHUB_OUTPUT: out,
        NODE9_BASE_SHA: baseSha,
        NODE9_HEAD_SHA: headSha,
      },
    });
    expect(r.status, r.stderr).toBe(0);
    return fs.readFileSync(out, 'utf8').trim().replace(/^sha=/, '');
  }

  itPosix('the merge commit: its first parent, not a base.sha that main has left behind', () => {
    const origin = path.join(dir, 'origin');
    git(dir, 'init', '-q', '-b', 'main', origin);
    git(origin, 'config', 'uploadpack.allowAnySHA1InWant', 'true');
    write(origin, 'a.md', 'a');
    git(origin, 'add', '.');
    git(origin, 'commit', '-qm', 'one');
    const stale = git(origin, 'rev-parse', 'HEAD');
    git(origin, 'checkout', '-qb', 'pr');
    write(origin, 'pr.md', 'pr');
    git(origin, 'add', '.');
    git(origin, 'commit', '-qm', 'pr');
    const head = git(origin, 'rev-parse', 'HEAD');
    git(origin, 'checkout', '-q', 'main');
    write(origin, 'other.md', 'merged by someone else');
    git(origin, 'add', '.');
    git(origin, 'commit', '-qm', 'two');
    const tip = git(origin, 'rev-parse', 'HEAD');
    git(origin, 'checkout', '-qb', 'merge');
    git(origin, 'merge', '-q', '--no-ff', '--no-edit', 'pr');

    // What actions/checkout leaves: depth 1, detached at the merge commit.
    const ws = path.join(dir, 'ws');
    git(dir, 'clone', '-q', '--depth', '1', '--branch', 'merge', `file://${origin}`, ws);
    expect(baseOf(ws, stale, head)).toBe(tip);
    // The commit was fetched, so the scan can read it.
    expect(git(ws, 'cat-file', '-t', tip)).toBe('commit');
    // Another checkout (the head itself, or a merge that is not this pull request's).
    expect(baseOf(ws, stale, 'f'.repeat(40))).toBe(stale);
    const headWs = path.join(dir, 'head-ws');
    git(dir, 'clone', '-q', '--depth', '1', '--branch', 'pr', `file://${origin}`, headWs);
    expect(baseOf(headWs, stale, head)).toBe(stale);
    // No repository at all: the event's sha, and the step does not fail the job.
    expect(baseOf(fs.mkdtempSync(path.join(dir, 'none-')), stale, head)).toBe(stale);
  });

  it('the scan step uses it', () => {
    expect(step('scan').env!.NODE9_BASE_SHA).toBe(
      '${{ steps.base.outputs.sha || github.event.pull_request.base.sha }}'
    );
  });
});
