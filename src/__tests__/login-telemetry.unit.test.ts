// `node9 login` on a fresh machine shows the usage notice and counts a
// dashboard start, as the wizard does (fw#503). Before this, the path the home
// page gives (`npm install -g node9-ai`, then `node9 login`) never turned the
// count on, so those machines were never seen, not even by daily_active.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';

import { startLoginTelemetry } from '../cli/first-run';
import { TELEMETRY_NOTICE, readTelemetryChoice, writeTelemetryChoice } from '../telemetry';
import { getMachineId } from '../machine-id';

let home = '';
let bodies: string[] = [];
let server: http.Server;

beforeEach(async () => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-login-telemetry-'));
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  for (const k of [
    'NODE9_TESTING',
    'NODE9_NO_TELEMETRY',
    'DO_NOT_TRACK',
    'CI',
    'GITHUB_ACTIONS',
    'GITLAB_CI',
    'TF_BUILD',
    'BUILDKITE',
  ])
    vi.stubEnv(k, '');
  bodies = [];
  server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      bodies.push(body);
      res.end('{"ok":true}');
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  vi.stubEnv('NODE9_TELEMETRY_URL', `http://127.0.0.1:${(server.address() as AddressInfo).port}`);
});
afterEach(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  vi.unstubAllEnvs();
  fs.rmSync(home, { recursive: true, force: true });
});

const fresh = { hasConfig: false, hasCredentials: false };

describe('startLoginTelemetry', () => {
  it('on a fresh machine: prints the notice once, turns the count on, sends one dashboard start', async () => {
    const print = vi.fn();
    await startLoginTelemetry(fresh, print);
    expect(print).toHaveBeenCalledTimes(1);
    expect(print).toHaveBeenCalledWith(TELEMETRY_NOTICE);
    expect(readTelemetryChoice()).toBe('on');
    expect(bodies).toHaveLength(1);
    expect(JSON.parse(bodies[0])).toMatchObject({
      event: 'wizard_started',
      choice: 'dashboard',
      machine_id: getMachineId(home),
    });
  });

  it.each([
    ['a config file', { hasConfig: true, hasCredentials: false }],
    ['a stored login', { hasConfig: false, hasCredentials: true }],
  ])('on a machine with %s: no notice, no ping, the choice stays unset', async (_l, env) => {
    const print = vi.fn();
    await startLoginTelemetry(env, print);
    expect(print).not.toHaveBeenCalled();
    expect(readTelemetryChoice()).toBeNull();
    expect(bodies).toEqual([]);
  });

  it('does not count a re-login of a machine that already said on', async () => {
    writeTelemetryChoice('on');
    await startLoginTelemetry({ hasConfig: true, hasCredentials: true }, vi.fn());
    expect(bodies).toEqual([]);
  });

  it('never overrides an earlier off, even on a fresh machine', async () => {
    writeTelemetryChoice('off');
    const print = vi.fn();
    await startLoginTelemetry(fresh, print);
    expect(print).not.toHaveBeenCalled();
    expect(readTelemetryChoice()).toBe('off');
    expect(bodies).toEqual([]);
  });

  it.each([
    ['DO_NOT_TRACK', '1'],
    ['NODE9_NO_TELEMETRY', '1'],
    ['CI', 'true'],
  ])('records and sends nothing under %s=%s', async (k, v) => {
    vi.stubEnv(k, v);
    const print = vi.fn();
    await startLoginTelemetry(fresh, print);
    expect(print).not.toHaveBeenCalled();
    expect(readTelemetryChoice()).toBeNull();
    expect(bodies).toEqual([]);
  });
});
