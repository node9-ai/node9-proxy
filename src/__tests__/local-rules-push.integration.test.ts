// fw#550 step B at the real CLI: `node9 policy push` sends the person's own
// rules from ~/.node9/config.json and prints the dashboard's line. A local
// listener plays the dashboard. The spawned CLI has no terminal, so it must
// print the link and never open a browser. Requires a build.
import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import { spawn } from 'child_process';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const REVIEW = 'https://app.example.test/platform/import-rules?machine=k1&workspace=w1';
const cleanup: Array<() => void> = [];

afterEach(() => {
  for (const f of cleanup.splice(0)) f();
});

const mine = {
  name: 'my-deploy-block',
  tool: 'Bash',
  conditions: [{ field: 'command', op: 'matches', value: 'zzdeploy' }],
  verdict: 'block',
};

function seededHome(): string {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-local-rules-push-'));
  cleanup.push(() => fs.rmSync(home, { recursive: true, force: true }));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.writeFileSync(
    path.join(home, '.node9', 'config.json'),
    JSON.stringify({ policy: { smartRules: [mine] } })
  );
  // A browser opener that leaves a mark: it must never run here.
  fs.mkdirSync(path.join(home, 'stubs'));
  for (const s of ['xdg-open', 'open']) {
    fs.writeFileSync(
      path.join(home, 'stubs', s),
      `#!/bin/sh\necho opened > "${path.join(home, 'opened')}"\n`,
      { mode: 0o755 }
    );
  }
  return home;
}

function run(home: string, apiUrl: string): Promise<{ code: number | null; out: string }> {
  const env: Record<string, string> = {
    ...(process.env as Record<string, string>),
    HOME: home,
    USERPROFILE: home,
    LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
    APPDATA: path.join(home, 'AppData', 'Roaming'),
    PATH: `${path.join(home, 'stubs')}${path.delimiter}${process.env.PATH ?? ''}`,
    DISPLAY: ':0',
    NODE9_API_KEY: 'n9_test_key',
    NODE9_API_URL: apiUrl,
    NODE9_NO_AUTO_DAEMON: '1',
    NODE9_NO_TELEMETRY: '1',
    NO_COLOR: '1',
  };
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, 'policy', 'push'], { env });
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (out += d));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, out }));
  });
}

async function dashboard(answer: unknown) {
  const bodies: Array<Record<string, unknown>> = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (d) => (raw += d));
    req.on('end', () => {
      const snap = req.url?.endsWith('/policy/snapshot');
      if (snap) bodies.push(JSON.parse(raw) as Record<string, unknown>);
      res.statusCode = snap ? 201 : 404;
      res.end(JSON.stringify(snap ? answer : {}));
    });
  });
  cleanup.push(() => server.close());
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}/intercept`, bodies };
}

describe('node9 policy push: the person’s own rules (integration)', () => {
  beforeAll(() => {
    expect(fs.existsSync(CLI), `built CLI missing at ${CLI}; run npm run build`).toBe(true);
  });

  it('sends the rules as written and prints the link for an admin, without opening a browser', async () => {
    const home = seededHome();
    const d = await dashboard({
      ok: true,
      localRules: { pending: 1, canImport: true, reviewUrl: REVIEW },
    });
    const r = await run(home, d.url);
    expect(r.code, r.out).toBe(0);
    expect(d.bodies).toHaveLength(1);
    expect(d.bodies[0].localRules).toEqual([mine]);
    expect(r.out).toContain(`1 local rule is not in the dashboard. Review and add it: ${REVIEW}`);
    expect(r.out).not.toContain('Opened it in your browser');
    expect(fs.existsSync(path.join(home, 'opened'))).toBe(false);
  });

  it('a member is told only an admin can add them, and gets no link', async () => {
    const home = seededHome();
    const d = await dashboard({
      ok: true,
      localRules: { pending: 1, canImport: false, reviewUrl: REVIEW },
    });
    const r = await run(home, d.url);
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain(
      'Your 1 local rule does not apply in this workspace. Only a workspace admin can add it'
    );
    expect(r.out).not.toContain(REVIEW);
  });

  it('an older dashboard that answers nothing about them: no extra line', async () => {
    const home = seededHome();
    const d = await dashboard({ ok: true });
    const r = await run(home, d.url);
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain('Policy mirrored to the dashboard');
    expect(r.out).not.toContain('local rule');
  });
});
