// fw#503 B3, through the REAL CLI (`dist/cli.js login`): a browser login sends
// login_started and login_finished (with how it ended) to the usage count.
// One local server plays the device-auth endpoints (start, then a poll that
// says "denied") and the telemetry endpoint. NODE9_TESTING is NOT set: it
// turns every ping off. The child is spawned async because the stub server
// runs in this process. Requires a build.

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawn } from 'child_process';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
let home = '';
let server: http.Server;
let base = '';
let pings: Array<Record<string, unknown>> = [];
let devicePaths: string[] = [];

beforeEach(async () => {
  expect(fs.existsSync(CLI), 'run npm run build first').toBe(true);
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-login-pings-int-'));
  fs.mkdirSync(path.join(home, 'stubs'));
  for (const s of ['systemctl', 'loginctl', 'launchctl', 'xdg-open', 'open']) {
    fs.writeFileSync(path.join(home, 'stubs', s), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  }
  pings = [];
  devicePaths = [];
  server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/api/v1/telemetry') {
        pings.push(JSON.parse(body) as Record<string, unknown>);
        res.end('{"ok":true}');
      } else if (req.url === '/device/start') {
        devicePaths.push(req.url);
        res.end(
          JSON.stringify({
            verificationUrl: `${base}/approve`,
            userCode: 'ABCD-EFGH',
            pollToken: 'poll-token',
            expiresInSec: 30,
            intervalSec: 0.01,
          })
        );
      } else if (req.url === '/device/poll') {
        devicePaths.push(req.url);
        res.end(JSON.stringify({ status: 'denied' }));
      } else {
        res.statusCode = 404;
        res.end('{}');
      }
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterEach(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  fs.rmSync(home, { recursive: true, force: true });
});

function runLogin(extraEnv: Record<string, string> = {}) {
  const env: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    PATH: `${path.join(home, 'stubs')}${path.delimiter}${process.env.PATH ?? ''}`,
    NODE9_NO_AUTO_DAEMON: '1',
    NODE9_TELEMETRY_URL: base,
    ...extraEnv,
  };
  for (const k of [
    'NODE9_TESTING',
    'NODE9_NO_TELEMETRY',
    'DO_NOT_TRACK',
    'NODE9_API_KEY',
    'NODE9_API_URL',
    'CI',
    'GITHUB_ACTIONS',
    'GITLAB_CI',
    'TF_BUILD',
    'BUILDKITE',
  ])
    if (!(k in extraEnv)) delete env[k];
  return new Promise<{ status: number | null; out: string; error?: Error }>((resolve) => {
    const child = spawn(
      process.execPath,
      [CLI, 'login', '--no-browser', '--api-url', `${base}/device/start`],
      { env, cwd: home }
    );
    let out = '';
    child.stdout.on('data', (c) => (out += c));
    child.stderr.on('data', (c) => (out += c));
    const timer = setTimeout(() => child.kill(), 30_000);
    child.on('error', (error) => {
      clearTimeout(timer);
      resolve({ status: null, out, error });
    });
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve({ status, out });
    });
  });
}

describe('node9 login usage pings', () => {
  it.skipIf(process.platform === 'win32')(
    'a fresh machine: the notice, the dashboard start, then login started and cancelled',
    async () => {
      const r = await runLogin();
      expect(r.error).toBeUndefined();
      expect(r.status).toBe(1);
      expect(r.out).toContain('denied in the browser');
      expect(devicePaths).toEqual(['/device/start', '/device/poll']);
      // Sorted: the pings travel on separate sockets, so arrival order varies.
      const got = pings
        .map((p) => [p.event, p.choice ?? p.result])
        .sort((x, y) => String(x[0]).localeCompare(String(y[0])));
      expect(got).toEqual([
        ['login_finished', 'cancelled'],
        ['login_started', undefined],
        ['wizard_started', 'dashboard'],
      ]);
      const id = fs.readFileSync(path.join(home, '.node9', 'machine-id'), 'utf8').trim();
      expect(new Set(pings.map((p) => p.machine_id))).toEqual(new Set([id]));
      // Nothing from the login travels with the count.
      expect(JSON.stringify(pings)).not.toMatch(/poll-token|ABCD-EFGH/);
    },
    40_000
  );

  it.skipIf(process.platform === 'win32')(
    'NODE9_NO_TELEMETRY=1: the login runs, nothing is counted',
    async () => {
      const r = await runLogin({ NODE9_NO_TELEMETRY: '1' });
      expect(r.error).toBeUndefined();
      expect(r.status).toBe(1);
      expect(devicePaths).toEqual(['/device/start', '/device/poll']);
      expect(pings).toEqual([]);
    },
    40_000
  );
});
