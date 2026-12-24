/**
 * After `brew upgrade node9` the login service still names the old version's
 * folder, which the upgrade deleted, so the old daemon was never replaced:
 * `node9 daemon refresh` read the service as "another install" and left it.
 *
 * The real CLI, copied into the folders a Homebrew install has, against a
 * stand-in launchctl / systemctl that is first on PATH and starts, stops and
 * lists real daemon processes. The refresh runs with process.platform set to
 * darwin; what it cannot show is how a real launchd answers.
 *
 * Nothing here can reach the developer's own daemon or login service: HOME
 * and the port are the test's own, and only processes the test (or its
 * stand-in) started are signalled.
 *
 * Requires `npm run build`.
 */
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { spawn, spawnSync } from 'child_process';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import { keySafeEnv } from './helpers/env';
import { launchdPlist, systemdUnit, withServiceCommand } from '../daemon/service';

const REPO = path.resolve(__dirname, '../..');
const VERSION = (
  JSON.parse(fs.readFileSync(path.join(REPO, 'package.json'), 'utf-8')) as { version: string }
).version;
const OLD = '1.0.0';
const IN_KEG = 'libexec/lib/node_modules/@node9/proxy';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function waitFor(pred: () => Promise<boolean> | boolean, ms: number): Promise<boolean> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (await pred()) return true;
    await sleep(100);
  }
  return false;
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      server.close(() => resolve(typeof addr === 'object' && addr ? addr.port : 0));
    });
  });
}

// One job. state.json: the command it was LOADED with (launchd keeps that, it
// does not read the file again) and the pid it started. A file named
// `fail-<verb>` makes that verb fail the way launchctl does: a message, exit
// 0. `dead-job` loads the job but its daemon never starts.
const STAND_IN = String.raw`
const fs = require('fs'), path = require('path'), { spawn } = require('child_process');
const dir = __dirname, stateFile = path.join(dir, 'state.json');
const args = process.argv.slice(2);
fs.appendFileSync(path.join(dir, 'calls.log'), args.join(' ') + '\n');
const has = (n) => fs.existsSync(path.join(dir, n));
const read = () => { try { return JSON.parse(fs.readFileSync(stateFile, 'utf8')); } catch { return null; } };
const write = (s) => fs.writeFileSync(stateFile, JSON.stringify(s));
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
function start(command) {
  if (has('dead-job') || !command.every((p, i) => i === 2 || fs.existsSync(p))) return null;
  const child = spawn(command[0], command.slice(1), {
    detached: true, stdio: 'ignore', env: { ...process.env, NODE9_AUTO_STARTED: '1' },
  });
  child.unref();
  return child.pid;
}
function stop(state) {
  if (!state || !state.pid || !alive(state.pid)) return;
  process.kill(state.pid, 'SIGTERM');
  for (let i = 0; i < 50 && alive(state.pid); i++) nap(100);
}
const plistCommand = (file) =>
  [...fs.readFileSync(file, 'utf8').split('ProgramArguments')[1].split('</array>')[0]
    .matchAll(/<string>(.*?)<\/string>/g)].map((m) => m[1]);
const unitCommand = () =>
  /^ExecStart=(.*)$/m.exec(fs.readFileSync(
    path.join(process.env.HOME, '.config/systemd/user/node9-daemon.service'), 'utf8'))[1].split(' ');
const verb = args[0] === '--user' ? args[1] : args[0];
const state = read();
if (has('slow-unload') && verb === 'unload') {
  // Accepted; the job leaves the list only once its daemon has exited.
  fs.rmSync(path.join(dir, 'slow-unload'));
  spawn(process.execPath, ['-e', 'setTimeout(() => { require("child_process").spawnSync(process.argv[1], process.argv.slice(2)) }, 7000)', process.execPath, __filename, ...args], { detached: true, stdio: 'ignore' }).unref();
  process.exit(0);
}
if (has('fail-' + verb)) { console.error(verb + ' failed: 5: Input/output error'); process.exit(0); }
switch (verb) {
  case 'list': process.exit(state ? 0 : 113);
  case 'unload': stop(state); fs.rmSync(stateFile, { force: true }); break;
  case 'load': { const c = plistCommand(args[args.length - 1]); write({ command: c, pid: start(c) }); break; }
  case 'kickstart': stop(state); write({ command: state.command, pid: start(state.command) }); break;
  case 'is-enabled': console.log('enabled'); break;
  case 'daemon-reload': write({ ...state, command: unitCommand() }); break;
  case 'restart': stop(state); write({ command: state.command, pid: start(state.command) }); break;
}
`;

interface Machine {
  prefix: string;
  /** Where the login service file is. */
  unit: string;
  /** Pour a version into the Cellar and make it the current one. */
  pour(version: string): string;
  /** What `brew cleanup` does at the end of an upgrade. */
  cleanup(version: string): void;
  /** Copy the CLI to `dir`, as `version`. Returns its cli.js. */
  install(dir: string, version: string): string;
  /** Make a verb of the stand-in fail. */
  breakVerb(name: string): void;
  calls(): string[];
  job(): { command: string[]; pid: number | null } | null;
  /** Write the service with a versioned path, as 2.101.0 did, and load it. */
  login(script: string): Promise<void>;
  serving(): Promise<{ version: string; pid: number } | null>;
  refresh(script: string): Promise<{ status: number | null; out: string }>;
  log(): string;
}

const cleanups: Array<() => Promise<void>> = [];

async function machine(platform: 'darwin' | 'linux'): Promise<Machine> {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-repoint-home-'));
  // Not under the temp dir: a node9 there must never become the service's
  // target, which is what one of the rows below checks.
  const cache = path.join(REPO, 'node_modules', '.cache');
  fs.mkdirSync(cache, { recursive: true });
  const prefix = fs.realpathSync(fs.mkdtempSync(path.join(cache, 'n9-brew-')));
  const bin = path.join(prefix, 'stand-in');
  fs.mkdirSync(bin);
  fs.mkdirSync(path.join(prefix, 'opt'));
  fs.mkdirSync(path.join(home, '.node9'));
  fs.writeFileSync(
    path.join(home, '.node9', 'config.json'),
    JSON.stringify({ settings: { mode: 'audit', autoStartDaemon: true } })
  );
  fs.writeFileSync(path.join(bin, 'stand-in.js'), STAND_IN);
  const manager = platform === 'darwin' ? 'launchctl' : 'systemctl';
  fs.writeFileSync(
    path.join(bin, manager),
    `#!/bin/sh\nexec "${process.execPath}" "${path.join(bin, 'stand-in.js')}" "$@"\n`,
    { mode: 0o755 }
  );
  const asPlatform = path.join(bin, 'platform.js');
  fs.writeFileSync(
    asPlatform,
    `Object.defineProperty(process, 'platform', { value: '${platform}' });\n`
  );
  const port = await freePort();
  const env = keySafeEnv({
    HOME: home,
    USERPROFILE: home,
    PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
    NODE9_TESTING: '1',
    NODE9_TEST_SERVICE_MANAGER: '1',
    NODE9_DAEMON_PORT: String(port),
    NO_COLOR: '1',
  });
  delete env.NODE9_BUILD_ID_OVERRIDE;
  delete env.NODE9_AUTO_STARTED;
  delete env.NODE9_API_HOST_ALLOW;
  const unit =
    platform === 'darwin'
      ? path.join(home, 'Library/LaunchAgents/ai.node9.daemon.plist')
      : path.join(home, '.config/systemd/user/node9-daemon.service');
  const read = (file: string) => {
    try {
      return fs.readFileSync(file, 'utf-8');
    } catch {
      return '';
    }
  };

  const m: Machine = {
    prefix,
    unit,
    install(dir, version) {
      const dist = path.join(dir, 'dist');
      fs.mkdirSync(dist, { recursive: true });
      for (const f of ['cli.js', 'cli-main.js', 'hook.js']) {
        fs.copyFileSync(path.join(REPO, 'dist', f), path.join(dist, f));
      }
      fs.writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({ name: '@node9/proxy', version })
      );
      fs.symlinkSync(path.join(REPO, 'node_modules'), path.join(dir, 'node_modules'));
      return path.join(dist, 'cli.js');
    },
    pour(version) {
      const keg = path.join(prefix, 'Cellar/node9', version);
      const cli = m.install(path.join(keg, IN_KEG), version);
      fs.mkdirSync(path.join(keg, 'libexec/bin'), { recursive: true });
      fs.symlinkSync(
        '../lib/node_modules/@node9/proxy/dist/cli.js',
        path.join(keg, 'libexec/bin/node9')
      );
      fs.mkdirSync(path.join(keg, 'bin'));
      fs.symlinkSync('../libexec/bin/node9', path.join(keg, 'bin/node9'));
      fs.mkdirSync(path.join(prefix, 'bin'), { recursive: true });
      for (const [link, to] of [
        ['opt/node9', `../Cellar/node9/${version}`],
        ['bin/node9', `../Cellar/node9/${version}/bin/node9`],
      ]) {
        fs.rmSync(path.join(prefix, link), { force: true });
        fs.symlinkSync(to, path.join(prefix, link));
      }
      return cli;
    },
    cleanup: (version) =>
      fs.rmSync(path.join(prefix, 'Cellar/node9', version), { recursive: true }),
    breakVerb: (name) => fs.writeFileSync(path.join(bin, name), ''),
    calls: () =>
      read(path.join(bin, 'calls.log'))
        .split('\n')
        .filter((l) => l && !l.startsWith('list') && !l.includes('is-enabled')),
    job: () =>
      JSON.parse(read(path.join(bin, 'state.json')) || 'null') as ReturnType<Machine['job']>,
    async login(script) {
      const template = platform === 'darwin' ? launchdPlist('/x') : systemdUnit('/x');
      fs.mkdirSync(path.dirname(unit), { recursive: true });
      fs.writeFileSync(
        unit,
        withServiceCommand(template, platform, { node: process.execPath, script })!
      );
      const steps =
        platform === 'darwin'
          ? [['load', unit]]
          : [
              ['--user', 'daemon-reload'],
              ['--user', 'restart', 'node9-daemon'],
            ];
      for (const args of steps) {
        const r = spawnSync(path.join(bin, manager), args, { env, encoding: 'utf-8' });
        expect(r.error).toBeUndefined();
        expect(r.status, r.stderr).toBe(0);
      }
      fs.rmSync(path.join(bin, 'calls.log'));
      const up = await waitFor(async () => (await m.serving()) !== null, 20_000);
      if (!up) throw new Error('the first daemon did not serve /health in 20s');
    },
    async serving() {
      // Twice: the first request can pick a socket of a daemon that just left.
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const res = await fetch(`http://127.0.0.1:${port}/health`, {
            signal: AbortSignal.timeout(1000),
          });
          const h = (await res.json()) as { version: string; pid: number };
          return { version: h.version, pid: h.pid };
        } catch {
          /* try once more */
        }
      }
      return null;
    },
    refresh: (script) =>
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ['-r', asPlatform, script, 'daemon', 'refresh'], {
          env,
          cwd: home,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let out = '';
        child.stdout.on('data', (d: Buffer) => (out += d.toString()));
        child.stderr.on('data', (d: Buffer) => (out += d.toString()));
        child.on('error', reject);
        child.on('close', (status) => resolve({ status, out }));
      }),
    log: () => read(path.join(home, '.node9', 'daemon-startup.log')),
  };

  cleanups.push(async () => {
    const pids = new Set([m.job()?.pid, (await m.serving())?.pid]);
    for (const pid of pids) {
      if (typeof pid !== 'number') continue;
      try {
        process.kill(pid, 'SIGTERM');
      } catch {
        /* gone */
      }
    }
    await waitFor(async () => (await m.serving()) === null, 5000);
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(prefix, { recursive: true, force: true });
  });
  return m;
}

beforeAll(() => {
  if (!fs.existsSync(path.join(REPO, 'dist/cli.js'))) {
    throw new Error('dist/cli.js not found: run "npm run build" first');
  }
});
afterEach(async () => {
  for (const clean of cleanups.splice(0)) await clean();
});

/** An old daemon under the login service, then the upgrade. */
async function upgraded(platform: 'darwin' | 'linux', clean = true) {
  const m = await machine(platform);
  const oldCli = m.pour(OLD);
  await m.login(oldCli);
  const before = await m.serving();
  expect(before?.version).toBe(OLD);
  const newCli = m.pour(VERSION);
  if (clean) m.cleanup(OLD);
  return { m, oldCli, newCli, oldPid: before!.pid };
}
const stable = (m: Machine) => path.join(m.prefix, 'opt/node9', IN_KEG, 'dist/cli.js');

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
