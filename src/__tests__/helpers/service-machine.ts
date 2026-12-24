/**
 * A machine with node9 as its login service, for tests of what the refresh and
 * restart commands do to it: the real CLI, copied into the folders a Homebrew
 * install has, and a stand-in launchctl / systemctl that is first on PATH and
 * starts, stops and lists real daemon processes. A command runs with
 * process.platform set to the platform under test.
 *
 * Nothing here can reach the developer's own daemon or login service: HOME and
 * the port are the test's own, and only processes the test (or its stand-in)
 * started are signalled.
 *
 * Requires `npm run build`.
 */
import { expect } from 'vitest';
import { spawn, spawnSync } from 'child_process';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import { keySafeEnv } from './env';
import { launchdPlist, systemdUnit, withServiceCommand } from '../../daemon/service';

const REPO = path.resolve(__dirname, '../../..');
export const VERSION = (
  JSON.parse(fs.readFileSync(path.join(REPO, 'package.json'), 'utf-8')) as { version: string }
).version;
export const OLD = '1.0.0';
const IN_KEG = 'libexec/lib/node_modules/@node9/proxy';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
export async function waitFor(
  pred: () => Promise<boolean> | boolean,
  ms: number
): Promise<boolean> {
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
//
// launchctl's job has a supervisor process, because the plist has KeepAlive:
// a daemon that exits, for any reason, is started again. launchd leaves 10 s
// between two starts; here it is 2 s.
const STAND_IN = String.raw`
const fs = require('fs'), path = require('path'), { spawn } = require('child_process');
const dir = __dirname, stateFile = path.join(dir, 'state.json');
const args = process.argv.slice(2);
if (args[0] !== 'supervise') fs.appendFileSync(path.join(dir, 'calls.log'), args.join(' ') + '\n');
const has = (n) => fs.existsSync(path.join(dir, n));
const read = () => { try { return JSON.parse(fs.readFileSync(stateFile, 'utf8')); } catch { return null; } };
const write = (s) => fs.writeFileSync(stateFile, JSON.stringify(s));
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
function start(command, onExit) {
  if (has('dead-job') || !command.every((p, i) => i === 2 || fs.existsSync(p))) return null;
  const child = spawn(command[0], command.slice(1), {
    detached: true, stdio: 'ignore', env: { ...process.env, NODE9_AUTO_STARTED: '1' },
  });
  if (onExit) child.on('exit', onExit); else child.unref();
  return child.pid;
}
function stop(state) {
  const pid = jobPid(state);
  if (!pid || !alive(pid)) return;
  process.kill(pid, 'SIGTERM');
  for (let i = 0; i < 50 && alive(pid); i++) nap(100);
}
const pidFile = (token) => path.join(dir, 'pid-' + token);
const jobPid = (state) => {
  if (!state || !state.token) return state && state.pid;
  try { return Number(fs.readFileSync(pidFile(state.token), 'utf8')) || null; } catch { return null; }
};
function supervise(token) {
  const mine = () => { const s = read(); return s && s.token === token ? s : null; };
  const next = (ms) => setTimeout(turn, Math.max(ms, 0));
  function turn() {
    const s = mine();
    if (!s) { fs.rmSync(pidFile(token), { force: true }); return; }
    const at = Date.now(), pid = start(s.command, () => {
      try { fs.writeFileSync(pidFile(token), ''); } catch { /* removed */ }
      next(at + 2000 - Date.now());
    });
    if (pid === null) return next(300);
    fs.writeFileSync(pidFile(token), String(pid));
  }
  turn();
}
function loadJob(command) {
  const token = String(process.pid);
  write({ command, token });
  spawn(process.execPath, [__filename, 'supervise', token], { detached: true, stdio: 'ignore' }).unref();
}
const plistCommand = (file) =>
  [...fs.readFileSync(file, 'utf8').split('ProgramArguments')[1].split('</array>')[0]
    .matchAll(/<string>(.*?)<\/string>/g)].map((m) => m[1]);
const unitCommand = () =>
  /^ExecStart=(.*)$/m.exec(fs.readFileSync(
    path.join(process.env.HOME, '.config/systemd/user/node9-daemon.service'), 'utf8'))[1].split(' ');
const verb = args[0] === '--user' ? args[1] : args[0];
const state = read();
if (verb === 'supervise') { supervise(args[1]); return; }
if (has('slow-unload') && verb === 'unload') {
  // Accepted; the job leaves the list only once its daemon has exited.
  fs.rmSync(path.join(dir, 'slow-unload'));
  spawn(process.execPath, ['-e', 'setTimeout(() => { require("child_process").spawnSync(process.argv[1], process.argv.slice(2)) }, 7000)', process.execPath, __filename, ...args], { detached: true, stdio: 'ignore' }).unref();
  process.exit(0);
}
if (has('busy-kickstart') && verb === 'kickstart') { console.error('Could not kickstart service: 37: Operation already in progress'); process.exit(37); }
if (has('fail-' + verb)) { console.error(verb + ' failed: 5: Input/output error'); process.exit(0); }
switch (verb) {
  case 'list': {
    if (!state) process.exit(113);
    const pid = jobPid(state);
    console.log('{\n' + (pid ? '\t"PID" = ' + pid + ';\n' : '') + '\t"Label" = "ai.node9.daemon";\n};');
    break;
  }
  // The job first, or its supervisor starts the daemon again.
  case 'unload': fs.rmSync(stateFile, { force: true }); stop(state); break;
  case 'load':
    if (has('steal-port')) {
      // A hook found no daemon and started one before launchd did.
      fs.rmSync(path.join(dir, 'steal-port'));
      start(plistCommand(args[args.length - 1]));
      const held = path.join(process.env.HOME, '.node9', 'daemon.pid');
      for (let i = 0; i < 100 && !fs.existsSync(held); i++) nap(50);
    }
    loadJob(plistCommand(args[args.length - 1])); break;
  case 'kickstart': stop(state); break; // the supervisor starts it again
  case 'is-enabled': console.log('enabled'); break;
  case 'daemon-reload': write({ ...state, command: unitCommand() }); break;
  case 'restart': stop(state); write({ command: state.command, pid: start(state.command) }); break;
}
`;

export interface RunOptions {
  env?: Record<string, string>;
  /** Ctrl-C after this long. */
  interruptAfterMs?: number;
}

export interface Machine {
  port: number;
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
  login(script: string, ready?: () => Promise<boolean>): Promise<void>;
  serving(): Promise<{ version: string; pid: number } | null>;
  refresh(script: string): Promise<{ status: number | null; out: string }>;
  restart(script: string, opts?: RunOptions): Promise<{ status: number | null; out: string }>;
  /** A daemon the login service knows nothing about. */
  plainDaemon(script: string): Promise<void>;
  log(): string;
}

const cleanups: Array<() => Promise<void>> = [];

export async function machine(platform: 'darwin' | 'linux'): Promise<Machine> {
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

  const run = (script: string, action: string, opts: RunOptions = {}) =>
    new Promise<{ status: number | null; out: string }>((resolve, reject) => {
      const child = spawn(process.execPath, ['-r', asPlatform, script, 'daemon', action], {
        env: { ...env, ...opts.env },
        cwd: home,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      if (opts.interruptAfterMs !== undefined) {
        setTimeout(() => child.kill('SIGINT'), opts.interruptAfterMs);
      }
      let out = '';
      child.stdout.on('data', (d: Buffer) => (out += d.toString()));
      child.stderr.on('data', (d: Buffer) => (out += d.toString()));
      child.on('error', reject);
      child.on('exit', (status) => resolve({ status, out }));
    });

  const m: Machine = {
    port,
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
    job() {
      const s = JSON.parse(read(path.join(bin, 'state.json')) || 'null') as {
        command: string[];
        pid?: number | null;
        token?: string;
      } | null;
      if (!s) return null;
      const pid = s.token ? Number(read(path.join(bin, `pid-${s.token}`))) || null : s.pid;
      return { command: s.command, pid: pid ?? null };
    },
    async login(script, ready = async () => (await m.serving()) !== null) {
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
      const up = await waitFor(ready, 20_000);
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
    refresh: (script) => run(script, 'refresh'),
    restart: (script, opts) => run(script, 'restart', opts),
    async plainDaemon(script) {
      spawn(process.execPath, [script, 'daemon'], { env, cwd: home, stdio: 'ignore' }).unref();
      const up = await waitFor(async () => (await m.serving()) !== null, 20_000);
      if (!up) throw new Error('the plain daemon did not serve /health in 20s');
    },
    log: () => read(path.join(home, '.node9', 'daemon-startup.log')),
  };

  cleanups.push(async () => {
    const pids = new Set([m.job()?.pid, (await m.serving())?.pid]);
    // Without its job the supervisor starts nothing more and leaves.
    fs.rmSync(path.join(bin, 'state.json'), { force: true });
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

export function requireBuild(): void {
  if (!fs.existsSync(path.join(REPO, 'dist/cli.js'))) {
    throw new Error('dist/cli.js not found: run "npm run build" first');
  }
}
export async function removeMachines(): Promise<void> {
  for (const clean of cleanups.splice(0)) await clean();
}

/** An old daemon under the login service, then the upgrade. */
export async function upgraded(platform: 'darwin' | 'linux', clean = true) {
  const m = await machine(platform);
  const oldCli = m.pour(OLD);
  await m.login(oldCli);
  const before = await m.serving();
  expect(before?.version).toBe(OLD);
  const newCli = m.pour(VERSION);
  if (clean) m.cleanup(OLD);
  return { m, oldCli, newCli, oldPid: before!.pid };
}
export const stable = (m: Machine) => path.join(m.prefix, 'opt/node9', IN_KEG, 'dist/cli.js');
