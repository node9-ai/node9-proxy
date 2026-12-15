// fw#503 B3: the browser login counts its start and how it ended, from the
// CLI side, through the same opt-out switch as every other usage count.
// loginViaBrowser is the one function `node9 login` and the wizard's
// "Connect to dashboard" both call, so the pings are sent from there.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';

vi.mock('../auth/device-login', () => ({ runDeviceLogin: vi.fn() }));
vi.mock('../onboarding', () => ({ onboardMachine: vi.fn() }));
import { runDeviceLogin } from '../auth/device-login';
import { onboardMachine } from '../onboarding';
import { loginViaBrowser } from '../auth/browser-login';
import { writeTelemetryChoice } from '../telemetry';
import { getMachineId } from '../machine-id';

let home = '';
let bodies: Array<Record<string, unknown>> = [];
let server: http.Server;

beforeEach(async () => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-login-pings-'));
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  vi.spyOn(os, 'homedir').mockReturnValue(home);
  fs.mkdirSync(path.join(home, '.node9'));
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
      bodies.push(JSON.parse(body) as Record<string, unknown>);
      res.end('{"ok":true}');
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  vi.stubEnv('NODE9_TELEMETRY_URL', `http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  vi.mocked(runDeviceLogin).mockReset();
  vi.mocked(onboardMachine).mockReset();
});
afterEach(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  fs.rmSync(home, { recursive: true, force: true });
});

const delivered = {
  ok: true as const,
  apiKey: 'attempt',
  workspaceName: 'Demo',
  machineName: 'test',
};

/** The pings arrive after the login returns: they are never awaited. */
async function pings(n: number): Promise<Array<Record<string, unknown>>> {
  await vi.waitFor(() => expect(bodies.length).toBeGreaterThanOrEqual(n), { timeout: 3000 });
  // Give a wrong extra ping the chance to show up.
  await new Promise((r) => setTimeout(r, 100));
  // Sorted by event: the pings travel on separate sockets, so the order they
  // reach the server in is not the order they were sent in.
  return [...bodies].sort((x, y) => String(x.event).localeCompare(String(y.event)));
}

describe('browser login pings', () => {
  it('counts the start, then connected', async () => {
    writeTelemetryChoice('on');
    vi.mocked(runDeviceLogin).mockResolvedValue(delivered);
    vi.mocked(onboardMachine).mockResolvedValue({ ok: true, steps: [], wired: [] });
    expect((await loginViaBrowser({ cliVersion: 'test' })).kind).toBe('connected');
    const got = await pings(2);
    expect(got.map((b) => [b.event, b.result])).toEqual([
      ['login_finished', 'connected'],
      ['login_started', undefined],
    ]);
    expect(got[0]).toMatchObject({ machine_id: getMachineId(home) });
    // Nothing about the account or the workspace travels with it.
    expect(JSON.stringify(got)).not.toContain('Demo');
    expect(JSON.stringify(got)).not.toContain('attempt');
  });

  it.each([
    ['cancelled', { ok: false as const, reason: 'Denied', cancelled: true }],
    ['failed', { ok: false as const, reason: 'Offline' }],
  ])('counts a %s login', async (result, res) => {
    writeTelemetryChoice('on');
    vi.mocked(runDeviceLogin).mockResolvedValue(res);
    expect((await loginViaBrowser({ cliVersion: 'test' })).kind).toBe(result);
    const got = await pings(2);
    expect(got.map((b) => [b.event, b.result])).toEqual([
      ['login_finished', result],
      ['login_started', undefined],
    ]);
  });

  it('counts a partial login once, and a retry sends nothing more', async () => {
    writeTelemetryChoice('on');
    vi.mocked(runDeviceLogin).mockResolvedValue(delivered);
    vi.mocked(onboardMachine)
      .mockImplementationOnce(async (key) => {
        fs.writeFileSync(
          path.join(home, '.node9/credentials.json'),
          JSON.stringify({ default: { apiKey: key } })
        );
        return { ok: false, steps: [{ name: 'policy-sync', ok: false, detail: 'x' }], wired: [] };
      })
      .mockResolvedValueOnce({ ok: true, steps: [], wired: [] });
    const first = await loginViaBrowser({ cliVersion: 'test' });
    expect(first.kind).toBe('partial');
    if (first.kind !== 'partial') throw new Error('Expected partial');
    expect((await first.retry()).kind).toBe('connected');
    const got = await pings(2);
    expect(got.map((b) => [b.event, b.result])).toEqual([
      ['login_finished', 'partial'],
      ['login_started', undefined],
    ]);
  });

  it('counts a login that throws as failed, and the error still reaches the caller', async () => {
    writeTelemetryChoice('on');
    vi.mocked(runDeviceLogin).mockRejectedValue(new Error('not an allowed node9 host'));
    await expect(loginViaBrowser({ cliVersion: 'test' })).rejects.toThrow('not an allowed');
    const got = await pings(2);
    expect(got.map((b) => [b.event, b.result])).toEqual([
      ['login_finished', 'failed'],
      ['login_started', undefined],
    ]);
  });

  it.each([
    ['telemetry turned off', () => writeTelemetryChoice('off')],
    ['no recorded choice', () => {}],
    [
      'NODE9_NO_TELEMETRY=1',
      () => (writeTelemetryChoice('on'), vi.stubEnv('NODE9_NO_TELEMETRY', '1')),
    ],
  ])('sends nothing with %s', async (_label, arrange) => {
    arrange();
    vi.mocked(runDeviceLogin).mockResolvedValue({ ok: false, reason: 'Offline' });
    expect((await loginViaBrowser({ cliVersion: 'test' })).kind).toBe('failed');
    await new Promise((r) => setTimeout(r, 300));
    expect(bodies).toEqual([]);
  });
});
