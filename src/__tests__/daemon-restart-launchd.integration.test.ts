/**
 * `node9 daemon restart` on a Mac with the login service loaded. The command
 * stopped the daemon first, and launchd (KeepAlive) started another at once;
 * the kickstart that followed did not go through and the command started a
 * plain daemon next to it. From then on launchd started its own every 10 s,
 * and each one found the port held and left. Seen on a real Mac.
 *
 * The real CLI against a stand-in launchctl (helpers/service-machine.ts).
 *
 * Requires `npm run build`.
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  OLD,
  VERSION,
  type Machine,
  machine,
  removeMachines,
  requireBuild,
  stable,
  upgraded,
  waitFor,
} from './helpers/service-machine';

beforeAll(requireBuild);
afterEach(removeMachines);

/** The daemon that serves is the service's own, and no other start follows. */
async function expectOneDaemonOfTheService(m: Machine): Promise<void> {
  const serving = await m.serving();
  expect(serving, m.log()).not.toBeNull();
  expect(m.job()?.pid).toBe(serving!.pid);
  const before = m.log();
  // Longer than the stand-in's pause between two starts of a job (2 s).
  await new Promise((r) => setTimeout(r, 3000));
  expect(m.log()).toBe(before);
  expect(await m.serving()).toEqual(serving);
}

describe.skipIf(process.platform === 'win32')('node9 daemon restart under launchd', () => {
  async function running() {
    const m = await machine('darwin');
    const cli = m.pour(VERSION);
    await m.login(cli);
    return { m, cli, pid: (await m.serving())!.pid };
  }

  it('leaves one daemon, the one launchd runs', async () => {
    const { m, cli, pid } = await running();
    // What a kickstart meets while launchd is starting the job by itself.
    m.breakVerb('busy-kickstart');
    const r = await m.restart(cli);
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain('Daemon restarted by the background service');
    expect((await m.serving())?.pid).not.toBe(pid);
    await expectOneDaemonOfTheService(m);
  }, 60_000);

  it('a plain daemon next to the service is replaced by the service', async () => {
    const m = await machine('darwin');
    const cli = m.pour(VERSION);
    await m.plainDaemon(cli);
    const plain = (await m.serving())!.pid;
    await m.login(cli);
    // launchd's own daemon keeps finding the port held.
    expect(await waitFor(() => m.log().includes('port-in-use'), 10_000)).toBe(true);
    const r = await m.restart(cli);
    expect(r.status, r.out).toBe(0);
    expect((await m.serving())?.pid).not.toBe(plain);
    await expectOneDaemonOfTheService(m);
  }, 60_000);

  it('a hook starts a daemon in the middle: the one launchd runs still takes over', async () => {
    const { m, cli } = await running();
    m.breakVerb('steal-port');
    const r = await m.restart(cli);
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain('Daemon restarted by the background service');
    await expectOneDaemonOfTheService(m);
  }, 60_000);

  it('Ctrl-C while launchd takes the job down: the job is loaded again', async () => {
    const { m, cli } = await running();
    m.breakVerb('slow-unload'); // 7 s
    await m.restart(cli, { interruptAfterMs: 3000 });
    expect(m.calls().map((c) => c.split(' ')[0])).toContain('load');
    expect(await waitFor(async () => (await m.serving()) !== null, 15_000)).toBe(true);
    expect(m.job()?.pid).toBe((await m.serving())?.pid);
  }, 60_000);

  it('a service of a node9 too old for /health is not judged dead', async () => {
    const m = await machine('darwin');
    const cli = m.pour(VERSION);
    const old = path.join(m.prefix, 'other/cli.js');
    fs.mkdirSync(path.dirname(old));
    fs.writeFileSync(
      old,
      `require('http').createServer((q, s) => { s.writeHead(q.url === '/settings' ? 200 : 404); s.end('{}'); }).listen(${m.port}, '127.0.0.1');`
    );
    const answers = async () =>
      (await fetch(`http://127.0.0.1:${m.port}/settings`).catch(() => null))?.ok === true;
    await m.login(old, answers);
    const pid = m.job()?.pid;
    const r = await m.restart(cli);
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain('Daemon restarted by the background service');
    expect(m.job()?.pid).not.toBe(pid);
    expect(await answers()).toBe(true);
    process.kill(m.job()!.pid!, 0); // still the job's own process
  }, 60_000);

  it('under test, without a stand-in, launchd is not asked to let anything go', async () => {
    const { m, cli } = await running();
    await m.restart(cli, { env: { NODE9_TEST_SERVICE_MANAGER: '' } });
    expect(m.calls().filter((c) => /^(un)?load/.test(c))).toEqual([]);
  }, 60_000);

  it('launchd does not let the job go: its own daemon serves, no plain one is added', async () => {
    const { m, cli, pid } = await running();
    m.breakVerb('fail-unload');
    const r = await m.restart(cli);
    expect(r.status, r.out).toBe(0);
    expect((await m.serving())?.pid).not.toBe(pid);
    await expectOneDaemonOfTheService(m);
  }, 60_000);

  it('launchd neither lets the job go nor starts it: an error, not a second daemon', async () => {
    const { m, cli } = await running();
    m.breakVerb('fail-unload');
    m.breakVerb('dead-job');
    const r = await m.restart(cli);
    expect(r.status).toBe(1);
    expect(r.out).toContain('node9 daemon install');
    expect(await m.serving()).toBeNull();
  }, 60_000);

  it('launchd refuses to load the job again: a daemon is started directly', async () => {
    const { m, cli, pid } = await running();
    m.breakVerb('fail-load');
    const r = await m.restart(cli);
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain('at the next login');
    expect(await waitFor(async () => (await m.serving()) !== null, 15_000)).toBe(true);
    expect((await m.serving())?.pid).not.toBe(pid);
    expect(m.job()).toBeNull();
    expect(fs.existsSync(m.unit)).toBe(true);
  }, 60_000);

  it('the job loads but brings nothing up: a daemon is started directly, without the job', async () => {
    const { m, cli } = await running();
    m.breakVerb('dead-job');
    const r = await m.restart(cli);
    expect(r.status, r.out).toBe(0);
    expect(await waitFor(async () => (await m.serving()) !== null, 15_000)).toBe(true);
    expect(m.job()).toBeNull();
  }, 60_000);

  it('a service that names a deleted node9 is pointed at this one', async () => {
    const { m, newCli } = await upgraded('darwin');
    expect((await m.serving())?.version).toBe(OLD);
    const r = await m.restart(newCli);
    expect(r.status, r.out).toBe(0);
    expect((await m.serving())?.version).toBe(VERSION);
    expect(m.job()?.command[1]).toBe(stable(m));
    expect(fs.readFileSync(m.unit, 'utf-8')).toContain(`<string>${stable(m)}</string>`);
    await expectOneDaemonOfTheService(m);
  }, 60_000);

  it('launchd keeps a job whose node9 is gone, and this copy may not repair it: a daemon runs', async () => {
    const { m } = await upgraded('darwin');
    m.breakVerb('fail-unload');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-copy-'));
    try {
      const copy = m.install(path.join(dir, 'node_modules/@node9/proxy'), VERSION);
      const before = fs.readFileSync(m.unit, 'utf-8');
      const r = await m.restart(copy);
      expect(r.status, r.out).toBe(0);
      expect(await waitFor(async () => (await m.serving()) !== null, 15_000)).toBe(true);
      expect((await m.serving())?.version).toBe(VERSION);
      expect(fs.readFileSync(m.unit, 'utf-8')).toBe(before);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);

  it('Linux: restarted through systemd as before', async () => {
    const m = await machine('linux');
    const cli = m.pour(VERSION);
    await m.login(cli);
    const pid = (await m.serving())!.pid;
    const r = await m.restart(cli);
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain('Daemon restarted by the background service');
    expect(m.calls()).toEqual(['--user restart node9-daemon']);
    const now = await m.serving();
    expect(now?.pid).not.toBe(pid);
    expect(m.job()?.pid).toBe(now?.pid);
  }, 60_000);
});
