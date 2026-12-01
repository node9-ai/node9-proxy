// The once-a-day usage ping (fw#503) through the REAL hook: `dist/cli.js check`
// starts a detached `node9 telemetry ping`, which posts `daily_active` to a
// local server. Requires `npm run build` first.

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawn } from 'child_process';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const CALL = { tool_name: 'Bash', tool_input: { command: 'ls' }, hook_event_name: 'PreToolUse' };

let home = '';
let server: http.Server;
let bodies: Array<Record<string, unknown>> = [];
let port = 0;

beforeEach(async () => {
  expect(fs.existsSync(CLI), 'run npm run build first').toBe(true);
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-telemetry-int-'));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  bodies = [];
  server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (req.url === '/api/v1/telemetry') bodies.push(JSON.parse(body));
      res.end('{"ok":true}');
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  port = (server.address() as AddressInfo).port;
});
afterEach(() => {
  server.close();
  fs.rmSync(home, { recursive: true, force: true });
});

function runCheck(extra: Record<string, string> = {}): Promise<{
  status: number | null;
  stderr: string;
}> {
  const env: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    NODE9_NO_AUTO_DAEMON: '1',
    NODE9_TELEMETRY_URL: `http://127.0.0.1:${port}`,
    ...extra,
  };
  // The real hook outside a test run and outside CI: those switches are what
  // the other cases turn on one at a time.
  for (const k of [
    'NODE9_TESTING',
    'NODE9_NO_TELEMETRY',
    'DO_NOT_TRACK',
    'CI',
    'GITHUB_ACTIONS',
    'GITLAB_CI',
    'TF_BUILD',
    'BUILDKITE',
    'NODE9_API_KEY',
    'NODE9_API_URL',
  ])
    if (!(k in extra)) delete env[k];
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, 'check', JSON.stringify(CALL)], {
      env,
      cwd: home,
    });
    let stderr = '';
    child.stderr.on('data', (c) => (stderr += c));
    child.on('close', (status) => resolve({ status, stderr }));
  });
}

async function waitFor(n: number, ms: number): Promise<void> {
  const until = Date.now() + ms;
  while (bodies.length < n && Date.now() < until) await new Promise((r) => setTimeout(r, 100));
}

const choose = (choice: 'on' | 'off') =>
  fs.writeFileSync(path.join(home, '.node9', 'telemetry.json'), JSON.stringify({ choice }));
const stamp = () => path.join(home, '.node9', 'telemetry-day');

describe('daily_active from the hook', () => {
  it('sends one ping on the first tool call of the day, and none on the next', async () => {
    choose('on');
    const first = await runCheck();
    expect(first.status).toBe(0);
    expect(first.stderr).toBe('');
    await waitFor(1, 15_000);
    expect(bodies).toHaveLength(1);
    expect(bodies[0]).toMatchObject({ event: 'daily_active', os: process.platform });
    expect(Object.keys(bodies[0]).sort()).toEqual(
      ['agents_detected', 'event', 'machine_id', 'node9_version', 'os'].sort()
    );
    expect(String(bodies[0].machine_id)).toBe(
      fs.readFileSync(path.join(home, '.node9', 'machine-id'), 'utf8').trim()
    );

    const second = await runCheck();
    expect(second.status).toBe(0);
    await new Promise((r) => setTimeout(r, 2000));
    expect(bodies).toHaveLength(1);
  }, 60_000);

  it('sends nothing on an install that never saw the notice', async () => {
    const r = await runCheck();
    expect(r.status).toBe(0);
    await new Promise((r) => setTimeout(r, 2000));
    expect(bodies).toEqual([]);
  }, 60_000);

  it('sends nothing and writes nothing under DO_NOT_TRACK=1', async () => {
    choose('on');
    const r = await runCheck({ DO_NOT_TRACK: '1' });
    expect(r.status).toBe(0);
    await new Promise((r) => setTimeout(r, 2000));
    expect(bodies).toEqual([]);
    expect(fs.existsSync(stamp())).toBe(false);
  }, 60_000);

  it('sends nothing after node9 telemetry off', async () => {
    choose('on');
    const off = await new Promise<number | null>((resolve) => {
      const c = spawn(process.execPath, [CLI, 'telemetry', 'off'], {
        env: { ...process.env, HOME: home, USERPROFILE: home },
      });
      c.on('close', resolve);
    });
    expect(off).toBe(0);
    const r = await runCheck();
    expect(r.status).toBe(0);
    await new Promise((r) => setTimeout(r, 2000));
    expect(bodies).toEqual([]);
  }, 60_000);
});

// Review fixes (fw#503): the one switch covers scan-repo, the hook-spawned
// ping never writes the config, and a logged-in install stays off on `init`.
function runCli(
  args: string[],
  extra: Record<string, string> = {}
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const env: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    NODE9_NO_AUTO_DAEMON: '1',
    NODE9_TELEMETRY_URL: `http://127.0.0.1:${port}`,
    ...extra,
  };
  for (const k of [
    'NODE9_TESTING',
    'NODE9_NO_TELEMETRY',
    'DO_NOT_TRACK',
    'CI',
    'GITHUB_ACTIONS',
    'GITLAB_CI',
    'TF_BUILD',
    'BUILDKITE',
    'NODE9_API_KEY',
    'NODE9_API_URL',
  ])
    if (!(k in extra)) delete env[k];
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, ...args], { env, cwd: home });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => (stdout += c));
    child.stderr.on('data', (c) => (stderr += c));
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

describe('one switch for every count', () => {
  it('node9 telemetry off stops the scan-repo count too', async () => {
    const target = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-telemetry-scan-'));
    try {
      // Control: with no choice recorded, scan-repo is opt-out and sends.
      const sent = await runCli(['scan-repo', target, '--json']);
      expect(sent.status).not.toBeNull();
      await waitFor(1, 10_000);
      expect(bodies.map((b) => b.event)).toEqual(['scan_repo']);

      choose('off');
      const off = await runCli(['scan-repo', target, '--json']);
      expect(off.status).not.toBeNull();
      await new Promise((r) => setTimeout(r, 2000));
      expect(bodies).toHaveLength(1);
    } finally {
      fs.rmSync(target, { recursive: true, force: true });
    }
  }, 120_000);

  it('the hook-spawned ping never rewrites config.json', async () => {
    const file = path.join(home, '.node9', 'config.json');
    const legacy = JSON.stringify({ settings: { mode: 'standard' } }, null, 2) + '\n';
    fs.writeFileSync(file, legacy);
    choose('on');
    const ping = await runCli(['telemetry', 'ping']);
    expect(ping.status).toBe(0);
    expect(ping.stdout + ping.stderr).toBe('');
    expect(fs.readFileSync(file, 'utf8')).toBe(legacy);
    expect(bodies.map((b) => b.event)).toEqual(['daily_active']);

    // Control: any other command does migrate this file.
    await runCli(['telemetry', 'status']);
    expect(fs.readFileSync(file, 'utf8')).not.toBe(legacy);
  }, 60_000);

  it('init on a fresh machine shows the notice and turns the count on', async () => {
    const r = await runCli(['init', '--skip-setup']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('node9 telemetry off');
    expect(
      JSON.parse(fs.readFileSync(path.join(home, '.node9', 'telemetry.json'), 'utf8'))
    ).toEqual({ choice: 'on' });
  }, 60_000);

  it('init on a logged-in install from before the notice leaves the count off', async () => {
    fs.writeFileSync(path.join(home, '.node9', 'credentials.json'), '{}');
    const r = await runCli(['init', '--skip-setup']);
    expect(r.status).toBe(0);
    expect(r.stdout).not.toContain('node9 telemetry off');
    expect(fs.existsSync(path.join(home, '.node9', 'telemetry.json'))).toBe(false);
  }, 60_000);
});
