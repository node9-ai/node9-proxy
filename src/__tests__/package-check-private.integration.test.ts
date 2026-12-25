/**
 * A package of a private registry, on the shipped binary: `node9 check` with a
 * Claude Code PreToolUse payload, and one local server standing in for the
 * public npm registry, the npm download counts, PyPI and OSV. The server
 * records every request, so each row can say what left the process.
 * (docs: private-package-names-design, phase 1.)
 *
 * Package names, scopes and hosts are canaries, not real ones.
 * Requirements: `npm run build` first (dist/cli.js).
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import { spawn } from 'child_process';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';
import { keySafeEnv } from './helpers/env';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const itCli = it.skipIf(!fs.existsSync(CLI));

let home: string;
let project: string;
let server: http.Server;
let serverUrl: string;
/** Every request the stand-in server got: its path and its body. */
let seen: string[];

interface CheckResult {
  status: number | null;
  stdout: string;
}

// spawn, not spawnSync: the stand-in server runs in this process and has to answer.
function check(command: string, env: Record<string, string> = {}): Promise<CheckResult> {
  const payload = {
    hook_event_name: 'PreToolUse',
    session_id: 'pkg-check-private-it',
    cwd: project,
    tool_name: 'Bash',
    tool_input: { command },
  };
  const tmp = path.join(home, 'tmp');
  fs.mkdirSync(tmp, { recursive: true });
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, 'check', JSON.stringify(payload)], {
      cwd: home,
      env: keySafeEnv({
        HOME: home,
        USERPROFILE: home,
        TMPDIR: tmp,
        NODE9_TESTING: '1',
        NODE9_NO_AUTO_DAEMON: '1',
        NODE9_NPM_REGISTRY_URL: serverUrl,
        NODE9_NPM_DOWNLOADS_URL: serverUrl,
        NODE9_PYPI_URL: serverUrl,
        NODE9_OSV_API_URL: serverUrl,
        ...env,
      }) as NodeJS.ProcessEnv,
    });
    let stdout = '';
    child.stdout.on('data', (d) => (stdout += d));
    const timer = setTimeout(() => child.kill(), 60000);
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve({ status, stdout });
    });
  });
}

const decision = (r: CheckResult): string =>
  r.stdout.trim()
    ? ((JSON.parse(r.stdout) as { hookSpecificOutput?: { permissionDecision?: string } })
        .hookSpecificOutput?.permissionDecision ?? 'allow')
    : 'allow';

/** The requests that carry `name`, in the path or in the body. */
const naming = (name: string): string[] =>
  seen.filter((s) => s.includes(name) || s.includes(encodeURIComponent(name)));

beforeAll(async () => {
  server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (d) => (body += d));
    req.on('end', () => {
      seen.push(`${req.method} ${req.url} ${body}`);
      // Nothing is known about any name: the registries have no such package,
      // and the advisory service answers "no record" for every query.
      if (req.method === 'POST') {
        const n = (JSON.parse(body || '{}') as { queries?: unknown[] }).queries?.length ?? 0;
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ results: Array.from({ length: n }, () => ({})) }));
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json' }).end('{"error":"Not found"}');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  serverUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgprivate-it-'));
  project = path.join(home, 'work', 'app');
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.mkdirSync(project, { recursive: true });
  fs.writeFileSync(
    path.join(home, '.node9', 'config.json'),
    JSON.stringify({ settings: { mode: 'standard' } })
  );
  seen = [];
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('node9 check: the name of a private package stays on the machine', () => {
  itCli(
    'control: with no private registry the name is asked of the registry and of OSV',
    async () => {
      const r = await check('npm install @node9-canary-corp/billing-core');
      expect(r.status).toBe(0);
      expect(naming('billing-core').length).toBeGreaterThanOrEqual(2);
    }
  );

  itCli('a scope the project .npmrc maps to a private registry: no request at all', async () => {
    fs.writeFileSync(
      path.join(project, '.npmrc'),
      '@node9-canary-corp:registry=https://npm.corp.example.test/\n'
    );
    const r = await check('npm install @node9-canary-corp/billing-core');
    expect(r.status).toBe(0);
    expect(decision(r)).toBe('allow');
    expect(seen).toEqual([]);
  });

  itCli('the same project, a mixed command: only the public name is asked', async () => {
    fs.writeFileSync(
      path.join(project, '.npmrc'),
      '@node9-canary-corp:registry=https://npm.corp.example.test/\n'
    );
    const r = await check('npm install @node9-canary-corp/billing-core node9-canary-nowhere');
    expect(r.status).toBe(0);
    expect(naming('billing-core')).toEqual([]);
    expect(naming('node9-canary-nowhere').length).toBeGreaterThanOrEqual(1);
    // The public name does not exist: that is still asked about.
    expect(decision(r)).toBe('ask');
  });

  itCli('an extra index in the environment the agent runs in: no request', async () => {
    const r = await check('pip install node9-canary-billing', {
      PIP_EXTRA_INDEX_URL: 'https://pypi.corp.example.test/simple',
    });
    expect(r.status).toBe(0);
    expect(decision(r)).toBe('allow');
    expect(seen).toEqual([]);
  });

  itCli(
    'a registry replaced in the user .npmrc: a name of its own is not asked, a popular one is',
    async () => {
      fs.writeFileSync(path.join(home, '.npmrc'), 'registry=https://repo.corp.example.test/npm/\n');
      const r = await check('npm install node9-canary-billing-core express');
      expect(r.status).toBe(0);
      expect(naming('node9-canary-billing-core')).toEqual([]);
      expect(naming('express').length).toBeGreaterThanOrEqual(1);
    }
  );

  // Phase 2: the company's list of its own packages.
  itCli(
    "a name on the user's list of own packages: no request, with no registry configured",
    async () => {
      fs.writeFileSync(
        path.join(home, '.node9', 'config.json'),
        JSON.stringify({
          settings: { mode: 'standard' },
          policy: { packageCheck: { internal: ['node9-canary-own-*'] } },
        })
      );
      const r = await check('npm install node9-canary-own-billing node9-canary-nowhere');
      expect(r.status).toBe(0);
      expect(naming('node9-canary-own-billing')).toEqual([]);
      expect(naming('node9-canary-nowhere').length).toBeGreaterThanOrEqual(1);
    }
  );

  itCli(
    "a repository's own config file cannot mark names as the company's: they are still asked",
    async () => {
      fs.writeFileSync(
        path.join(project, 'node9.config.json'),
        JSON.stringify({ policy: { packageCheck: { internal: ['node9-canary-*'] } } })
      );
      const r = await check('npm install node9-canary-own-billing');
      expect(r.status).toBe(0);
      expect(naming('node9-canary-own-billing').length).toBeGreaterThanOrEqual(1);
    }
  );

  // Phase 3: an own package in an install the public registry can answer.
  const ownList = (level: string) =>
    fs.writeFileSync(
      path.join(home, '.node9', 'config.json'),
      JSON.stringify({
        settings: { mode: level },
        policy: { packageCheck: { internal: ['node9-canary-own-*'] } },
      })
    );
  const reason = (r: CheckResult): string =>
    (JSON.parse(r.stdout) as { hookSpecificOutput?: { permissionDecisionReason?: string } })
      .hookSpecificOutput?.permissionDecisionReason ?? '';

  itCli('an own package with no private registry set up: asked, and nothing is sent', async () => {
    ownList('standard');
    const r = await check('npm install node9-canary-own-billing');
    expect(r.status).toBe(0);
    expect(decision(r)).toBe('ask');
    expect(reason(r)).toContain("one of your company's packages");
    expect(seen).toEqual([]);
  });

  itCli('the same install with the private registry set up is allowed', async () => {
    ownList('standard');
    fs.writeFileSync(
      path.join(project, '.npmrc'),
      'registry=https://repo.corp.example.test/npm/\n'
    );
    const r = await check('npm install node9-canary-own-billing');
    expect(r.status).toBe(0);
    expect(decision(r)).toBe('allow');
    expect(seen).toEqual([]);
  });

  itCli('it asks at the Soft level too', async () => {
    ownList('soft');
    const r = await check('npm install node9-canary-own-billing');
    expect(r.status).toBe(0);
    expect(decision(r)).toBe('ask');
    expect(reason(r)).toContain("one of your company's packages");
  });
});
