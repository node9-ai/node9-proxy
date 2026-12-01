// The setup wizard's service step records the autostart choice. On a fresh
// machine `node9 init` writes a v2 config.json, where `settings` is not a key.
// The step used to write `settings.autoStartDaemon` into the raw file, so every
// later command, every `node9 check` hook call included, printed
// "settings: not a v2 config key; ignored" on stderr, and the choice itself was
// dropped. It now goes through the config writer and lands in
// `device.autoStartDaemon`.
//
// Linux only: the service step runs the systemd path, with stub `systemctl`
// and `loginctl` first in PATH so nothing reaches the real user session.
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import { pathToFileURL } from 'url';

const root = path.resolve(__dirname, '../..');
const CLI = path.join(root, 'dist/cli.js');
const TSX = path.join(root, 'node_modules/tsx/dist/cli.mjs');
const linux = it.skipIf(process.platform !== 'linux');

const rooms: string[] = [];

beforeAll(() => {
  if (process.platform !== 'linux') return;
  if (!fs.existsSync(CLI))
    throw new Error(`dist/cli.js not found. Run "npm run build" first. Expected: ${CLI}`);
});

afterEach(() => {
  for (const r of rooms.splice(0)) fs.rmSync(r, { recursive: true, force: true });
});

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as net.AddressInfo).port;
      srv.close(() => resolve(port));
    });
  });
}

interface Sandbox {
  home: string;
  stubLog: string;
  env: NodeJS.ProcessEnv;
}

async function sandbox(): Promise<Sandbox> {
  const room = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-autostart-'));
  rooms.push(room);
  const home = path.join(room, 'home');
  const bin = path.join(room, 'bin');
  const tmp = path.join(room, 'tmp');
  const xdg = path.join(room, 'xdg');
  for (const d of [home, bin, tmp]) fs.mkdirSync(d, { recursive: true });
  fs.mkdirSync(xdg, { mode: 0o700 });
  const stubLog = path.join(room, 'stub.log');
  for (const name of ['systemctl', 'loginctl']) {
    const stub = path.join(bin, name);
    fs.writeFileSync(stub, `#!/bin/sh\necho "${name} $*" >> "${stubLog}"\nexit 0\n`);
    fs.chmodSync(stub, 0o755);
  }
  return {
    home,
    stubLog,
    env: {
      PATH: [bin, path.dirname(process.execPath), '/usr/bin', '/bin'].join(path.delimiter),
      HOME: home,
      USER: os.userInfo().username,
      TMPDIR: tmp,
      XDG_RUNTIME_DIR: xdg,
      NODE_DISABLE_COMPILE_CACHE: '1',
      NODE9_NO_AUTO_DAEMON: '1',
      NODE9_DAEMON_PORT: String(await freePort()),
    },
  };
}

function run(
  sb: Sandbox,
  args: string[],
  opts: { testing: boolean; input?: string } = { testing: true }
) {
  const env = { ...sb.env };
  if (opts.testing) env.NODE9_TESTING = '1';
  const r = spawnSync(process.execPath, args, {
    cwd: sb.home,
    env,
    input: opts.input ?? '',
    encoding: 'utf8',
    timeout: 30000,
  });
  expect(r.error).toBeUndefined();
  return r;
}

/** The wizard's service step, outside testing mode (which skips it). */
function applyService(sb: Sandbox, to: boolean) {
  const script = path.join(sb.home, 'apply-service.mts');
  const mod = pathToFileURL(path.join(root, 'src/cli/local-setup.ts')).href;
  fs.writeFileSync(
    script,
    `import { applyChanges } from ${JSON.stringify(mod)};\n` +
      `await applyChanges([{ key: 'service', from: ${JSON.stringify(to ? 'off' : 'on')}, to: ${to} }]);\n`
  );
  const r = run(sb, [TSX, script], { testing: false });
  expect(r.status, r.stderr).toBe(0);
}

function readBackAutostart(sb: Sandbox): unknown {
  const script = path.join(sb.home, 'read-autostart.mts');
  const mod = pathToFileURL(path.join(root, 'src/config/index.ts')).href;
  fs.writeFileSync(
    script,
    `import { getConfig } from ${JSON.stringify(mod)};\n` +
      `console.log(JSON.stringify(getConfig().settings.autoStartDaemon));\n`
  );
  const r = run(sb, [TSX, script]);
  expect(r.status, r.stderr).toBe(0);
  expect(r.stderr).toBe('');
  return JSON.parse(r.stdout.trim());
}

function check(sb: Sandbox) {
  return run(sb, [
    CLI,
    'check',
    JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'ls' } }),
  ]);
}

describe('setup autostart choice on a v2 config', () => {
  linux(
    'records the choice as device.autoStartDaemon and check stays quiet on stderr',
    async () => {
      const sb = await sandbox();
      const init = run(sb, [CLI, 'init']);
      expect(init.status, init.stderr).toBe(0);
      const configFile = path.join(sb.home, '.node9', 'config.json');
      expect(JSON.parse(fs.readFileSync(configFile, 'utf8')).version).toBe('2');

      // Turn the service on: true is the default, so v2 states nothing.
      applyService(sb, true);
      expect(fs.readFileSync(sb.stubLog, 'utf8')).toContain('systemctl --user enable');
      let written = JSON.parse(fs.readFileSync(configFile, 'utf8'));
      expect(written.version).toBe('2');
      expect(written.settings).toBeUndefined();
      expect(written.device?.autoStartDaemon).toBeUndefined();
      expect(readBackAutostart(sb)).toBe(true);

      let c = check(sb);
      expect(c.status, c.stderr).toBe(0);
      expect(c.stderr).toBe('');

      // And off again: the non-default value must be persisted.
      applyService(sb, false);
      written = JSON.parse(fs.readFileSync(configFile, 'utf8'));
      expect(written.version).toBe('2');
      expect(written.settings).toBeUndefined();
      expect(written.device).toEqual({ autoStartDaemon: false });
      expect(readBackAutostart(sb)).toBe(false);

      c = check(sb);
      expect(c.status, c.stderr).toBe(0);
      expect(c.stderr).toBe('');
    },
    60000
  );
});
