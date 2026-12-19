// Integration: the built CLI, started from a real npm-style global install,
// holds a command that removes the files it is installed in
// (node9Firewall#568). On 2.97.2 `rm -rf <prefix>/lib/node_modules/@node9/proxy`
// was allowed: allow-rm-safe-paths reads node_modules as a safe path.
//
// The install is a copy of dist/ under <tmp>/lib/node_modules/@node9/proxy
// with the bin link npm writes, so the process finds itself the way an
// installed node9 does. Requires build.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { keySafeEnv } from './helpers/env';

const REPO = path.resolve(__dirname, '../..');
const posix = process.platform !== 'win32';

let tmp: string;
let home: string;
let prefix: string;
let root: string;
let bin: string;

function explain(command: string, mode = 'standard'): { decision: string; reason: string } {
  fs.writeFileSync(path.join(home, '.node9/config.json'), JSON.stringify({ settings: { mode } }));
  const r = spawnSync(process.execPath, [bin, 'explain', 'bash', command, '--json'], {
    encoding: 'utf-8',
    timeout: 60000,
    cwd: tmp,
    env: keySafeEnv({
      NODE9_NO_AUTO_DAEMON: '1',
      NODE9_TESTING: '1',
      NODE9_NO_TELEMETRY: '1',
      NO_COLOR: '1',
      HOME: home,
      USERPROFILE: home,
      TMPDIR: path.join(tmp, 'tmp'),
      // No node9 on PATH: only the running install is read.
      PATH: path.dirname(process.execPath),
    }),
  });
  expect(r.error).toBeUndefined();
  expect(r.status, r.stderr).toBe(0);
  const parsed = JSON.parse(r.stdout) as { decision: string; reason?: string };
  return { decision: parsed.decision, reason: parsed.reason ?? '' };
}

describe.runIf(posix)('node9 run from a global install protects that install', () => {
  beforeAll(() => {
    expect(fs.existsSync(path.join(REPO, 'dist/cli.js')), 'run npm run build').toBe(true);
    tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'n9-global-')));
    home = path.join(tmp, 'home');
    prefix = path.join(tmp, 'prefix');
    root = path.join(prefix, 'lib/node_modules/@node9/proxy');
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'tmp'), { recursive: true });
    fs.mkdirSync(root, { recursive: true });
    fs.cpSync(path.join(REPO, 'dist'), path.join(root, 'dist'), { recursive: true });
    fs.copyFileSync(path.join(REPO, 'package.json'), path.join(root, 'package.json'));
    // The copy resolves its dependencies from the checkout's modules.
    fs.symlinkSync(path.join(REPO, 'node_modules'), path.join(root, 'node_modules'));
    fs.mkdirSync(path.join(prefix, 'lib/node_modules/typescript'), { recursive: true });
    fs.mkdirSync(path.join(prefix, 'bin'), { recursive: true });
    bin = path.join(prefix, 'bin/node9');
    fs.symlinkSync('../lib/node_modules/@node9/proxy/dist/cli.js', bin);
  });
  afterAll(() => {
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('removing the package or its bin link is a review at Standard', () => {
    for (const command of [
      `rm -rf ${root}`,
      `rm -rf ${prefix}/lib/node_modules`,
      `rm ${bin}`,
      `chmod -x ${root}/dist/cli.js`,
    ]) {
      const r = explain(command);
      expect(r.decision, command).toBe('review');
      expect(r.reason, command).toContain('the files node9 is installed in');
    }
  });

  it('and a block at Strict', () => {
    const r = explain(`rm -rf ${root}`, 'strict');
    expect(r.decision).toBe('block');
    expect(r.reason).toContain('the files node9 is installed in');
  });

  it('another package in the same prefix is not held by this check', () => {
    const r = explain(`rm -rf ${prefix}/lib/node_modules/typescript`);
    expect(r.reason).not.toContain('node9');
    expect(r.decision).toBe('allow');
  });

  it('uninstall ends with the command for this install, not always the npm wrapper', () => {
    // An isolated HOME with no agents and no service: only the ending is read.
    const r = spawnSync(process.execPath, [bin, 'uninstall'], {
      encoding: 'utf-8',
      timeout: 60000,
      cwd: tmp,
      env: keySafeEnv({
        NODE9_NO_AUTO_DAEMON: '1',
        NODE9_TESTING: '1',
        NODE9_NO_TELEMETRY: '1',
        NO_COLOR: '1',
        HOME: home,
        USERPROFILE: home,
        XDG_CONFIG_HOME: undefined,
        TMPDIR: path.join(tmp, 'tmp'),
        PATH: path.dirname(process.execPath),
      }),
    });
    expect(r.error).toBeUndefined();
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain('Node9 removed. Run: npm uninstall -g @node9/proxy');
    expect(r.stdout).not.toContain('node9-ai');
    // The program itself is untouched: removing it is the person's step.
    expect(fs.existsSync(path.join(root, 'dist/cli.js'))).toBe(true);
  });

  it('chmod of the hook file under ~/.node9 is held', () => {
    fs.mkdirSync(path.join(home, '.node9/bin'), { recursive: true });
    fs.writeFileSync(path.join(home, '.node9/bin/hook'), '#!/bin/sh\n');
    const r = explain('chmod -x ~/.node9/bin/hook');
    expect(r.decision).toBe('review');
    expect(r.reason).toContain("node9's own files");
  });
});
