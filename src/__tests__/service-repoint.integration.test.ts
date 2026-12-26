/**
 * After `brew upgrade node9` the login service still names the old version's
 * folder, which the upgrade deleted, so the old daemon was never replaced:
 * `node9 daemon refresh` read the service as "another install" and left it.
 *
 * The real CLI against a stand-in launchctl / systemctl
 * (helpers/service-machine.ts); what it cannot show is how a real launchd
 * answers.
 *
 * Requires `npm run build`.
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import fs from 'fs';
import path from 'path';
import {
  OLD,
  VERSION,
  machine,
  removeMachines,
  requireBuild,
  stable,
  upgraded,
} from './helpers/service-machine';

beforeAll(requireBuild);
afterEach(removeMachines);

// launchd and systemd paths, a sh stand-in, POSIX signals.
describe.skipIf(process.platform === 'win32')('the login service after brew upgrade', () => {
  it('macOS: the refresh moves the service to the new version, once, and replaces the daemon', async () => {
    const { m, newCli, oldPid } = await upgraded('darwin');
    // Two tool calls can each start a helper.
    const both = await Promise.all([m.refresh(newCli), m.refresh(newCli)]);
    expect(
      both.map((r) => r.status),
      m.log()
    ).toEqual([0, 0]);

    const now = await m.serving();
    expect(now?.version).toBe(VERSION);
    expect(now?.pid).not.toBe(oldPid);
    // The daemon is the service's own, started from the path that will
    // survive the next upgrade.
    expect(m.job()?.pid).toBe(now?.pid);
    expect(m.job()?.command).toEqual([process.execPath, stable(m), 'daemon']);
    expect(fs.readFileSync(m.unit, 'utf-8')).toContain(`<string>${stable(m)}</string>`);
    expect(m.calls()).toEqual([`unload ${m.unit}`, `load ${m.unit}`]);

    // The next upgrade needs no repair: the service manager restarts it.
    const next = '999.0.0';
    const nextCli = m.pour(next);
    m.cleanup(VERSION);
    expect((await m.refresh(nextCli)).status, m.log()).toBe(0);
    expect((await m.serving())?.version).toBe(next);
    expect(m.calls().slice(2)).toEqual([expect.stringMatching(/^kickstart -k /)]);
  }, 90_000);

  it('macOS: the old version is still there, waiting for brew cleanup: moved as well', async () => {
    const { m, newCli } = await upgraded('darwin', false);
    expect((await m.refresh(newCli)).status, m.log()).toBe(0);
    expect((await m.serving())?.version).toBe(VERSION);
    expect(m.job()?.command[1]).toBe(stable(m));
  }, 60_000);

  it('macOS: the rewritten file keeps the permissions the user gave it', async () => {
    const { m, newCli } = await upgraded('darwin');
    fs.chmodSync(m.unit, 0o600);
    expect((await m.refresh(newCli)).status, m.log()).toBe(0);
    expect(fs.readFileSync(m.unit, 'utf-8')).toContain(`<string>${stable(m)}</string>`);
    expect(fs.statSync(m.unit).mode & 0o777).toBe(0o600);
  }, 60_000);

  it('macOS: launchd refuses the new job: a daemon runs anyway, and the next login is repaired', async () => {
    const { m, newCli, oldPid } = await upgraded('darwin');
    m.breakVerb('fail-load');
    const r = await m.refresh(newCli);
    expect(r.status, m.log()).toBe(0);
    const now = await m.serving();
    expect(now?.version).toBe(VERSION);
    expect(now?.pid).not.toBe(oldPid);
    expect(m.job()).toBeNull();
    expect(fs.readFileSync(m.unit, 'utf-8')).toContain(stable(m));
    expect(m.log()).toContain('launchctl did not load the updated login service');
  }, 60_000);

  it('macOS: launchd does not let the old job go: nothing changes, and it says so', async () => {
    const { m, newCli, oldPid } = await upgraded('darwin');
    const unit = fs.readFileSync(m.unit, 'utf-8');
    m.breakVerb('fail-unload');
    const r = await m.refresh(newCli);
    expect(r.status).toBe(1);
    expect(r.out).toContain('launchctl did not unload the old login service');
    expect(await m.serving()).toEqual({ version: OLD, pid: oldPid });
    // File and job still agree: a later restart must not start from a mismatch.
    expect(fs.readFileSync(m.unit, 'utf-8')).toBe(unit);
  }, 60_000);

  it('macOS: the old daemon takes a while to exit: waited for, not read as a refusal', async () => {
    const { m, newCli } = await upgraded('darwin');
    m.breakVerb('slow-unload');
    expect((await m.refresh(newCli)).status, m.log()).toBe(0);
    const now = await m.serving();
    expect(now?.version).toBe(VERSION);
    expect(m.job()).toEqual({ command: [process.execPath, stable(m), 'daemon'], pid: now?.pid });
  }, 60_000);

  it('macOS: the new job loads but brings nothing up: a daemon is started directly', async () => {
    const { m, newCli } = await upgraded('darwin');
    m.breakVerb('dead-job');
    expect((await m.refresh(newCli)).status, m.log()).toBe(0);
    expect((await m.serving())?.version).toBe(VERSION);
    // Not next to a job launchd would keep restarting.
    expect(m.job()).toBeNull();
    expect(fs.readFileSync(m.unit, 'utf-8')).toContain(stable(m));
  }, 60_000);

  it('macOS: a service of another install that is still there is left alone', async () => {
    const m = await machine('darwin');
    const npm = m.install(path.join(m.prefix, 'lib/node_modules/@node9/proxy'), OLD);
    await m.login(npm);
    const before = await m.serving();
    const unit = fs.readFileSync(m.unit, 'utf-8');
    const r = await m.refresh(m.pour(VERSION));
    expect(r.status).toBe(1);
    expect(r.out).toContain('the login service starts another node9 install');
    expect(await m.serving()).toEqual(before);
    expect(fs.readFileSync(m.unit, 'utf-8')).toBe(unit);
    expect(m.calls()).toEqual([]);
  }, 60_000);

  it('macOS: a copy run by npx does not become the target of the service', async () => {
    const { m, oldPid } = await upgraded('darwin');
    const unit = fs.readFileSync(m.unit, 'utf-8');
    const npx = m.install(path.join(m.prefix, '_npx/0a1b/node_modules/@node9/proxy'), VERSION);
    const r = await m.refresh(npx);
    expect(r.status).toBe(1);
    expect(r.out).toContain('is not an installed one');
    expect((await m.serving())?.pid).toBe(oldPid);
    expect(fs.readFileSync(m.unit, 'utf-8')).toBe(unit);
    expect(m.calls()).toEqual([]);
  }, 60_000);

  it('Linux: the systemd unit is moved the same way', async () => {
    const { m, newCli, oldPid } = await upgraded('linux');
    expect((await m.refresh(newCli)).status, m.log()).toBe(0);
    const now = await m.serving();
    expect(now?.version).toBe(VERSION);
    expect(now?.pid).not.toBe(oldPid);
    expect(m.job()?.pid).toBe(now?.pid);
    expect(fs.readFileSync(m.unit, 'utf-8')).toContain(
      `ExecStart=${process.execPath} ${stable(m)} daemon\n`
    );
    expect(m.calls()).toEqual(['--user daemon-reload', '--user restart node9-daemon']);
  }, 60_000);
});
