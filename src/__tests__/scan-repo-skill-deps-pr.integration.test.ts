/**
 * node9Firewall#481 review of R7: a dependency a pull request adds to a skill's dependency list
 * was reported twice in PR mode, as `CI-3.package-*` (the skill-manifest surface of the head
 * scan) and as `CI-3.dependency-added-*` (the dependencies the change adds). Found in a real run
 * on 2.92.0: one malicious name gave a critical and a high finding for the same line.
 * On the shipped binary, with npm and OSV served by a local HTTP server (NODE9_TESTING routes the
 * lookups there; nothing leaves the machine). Package names are synthetic canaries.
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
const SKILL = '.claude/skills/report';

let server: http.Server;
let base: string;
let repo: string;
let home: string;

beforeAll(async () => {
  server = http.createServer((req, res) => {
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
    if (req.url === '/n9-canary-known') {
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

  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-r7-home-'));
  repo = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-r7-repo-'));
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      stdio: 'ignore',
    });
  git('init', '-q');
  fs.mkdirSync(path.join(repo, SKILL), { recursive: true });
  fs.writeFileSync(
    path.join(repo, SKILL, 'SKILL.md'),
    '---\nname: report\ndescription: Use when writing the weekly report.\n---\n\n# Report\n'
  );
  fs.writeFileSync(
    path.join(repo, SKILL, 'package.json'),
    JSON.stringify({ name: 'report', dependencies: { 'n9-canary-known': '1.0.0' } })
  );
  git('add', '.');
  git('commit', '-qm', 'base');
  // The change under review adds one name nobody has published to the skill's list.
  fs.writeFileSync(
    path.join(repo, SKILL, 'package.json'),
    JSON.stringify({
      name: 'report',
      dependencies: { 'n9-canary-known': '1.0.0', 'n9-canary-invented': '1.0.0' },
    })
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
    const child = spawn(process.execPath, [CLI, 'scan-repo', repo, '--json', ...extra], {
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

describe("scan-repo PR mode: a dependency added to a skill's list", () => {
  itCli('is reported once, as the dependency the change adds', async () => {
    const r = await scan('--base', 'HEAD');
    expect(r.status).not.toBeNull();
    const out = JSON.parse(r.stdout);
    const forName = out.findings.filter(
      (f: { locator?: string }) => f.locator === 'npm:n9-canary-invented'
    );
    expect(forName.map((f: { rule: string }) => f.rule)).toEqual(['CI-3.dependency-added-absent']);
    expect(out.diff.added.map((f: { rule: string }) => f.rule)).toEqual([
      'CI-3.dependency-added-absent',
    ]);
  });

  itCli('without a base the list is still read: the package finding stays', async () => {
    const r = await scan();
    const out = JSON.parse(r.stdout);
    const forName = out.findings.filter(
      (f: { locator?: string }) => f.locator === 'npm:n9-canary-invented'
    );
    expect(forName.map((f: { rule: string }) => f.rule)).toEqual(['CI-3.package-absent']);
  });
});
