// Integration: the hook shim when node9 itself is gone (node9Firewall#568).
//
// A package manager does not run node9's uninstall, so after
// `npm uninstall -g node9-ai` every agent still calls ~/.node9/bin/hook.
// Measured 2026-12-13 in Claude Code, Gemini CLI and Codex: the shim ended in
// Node's "Cannot find module", the agent read a hook error and the call ran,
// on a machine set to stop unchecked calls too.
//
// The real shim file, written by ensureShim, run by /bin/sh.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { ensureShim, readShimTargets, shimBody, shimPath } from '../node9-shim';
import { readHookErrorPolicy } from '../hook-error';

const posix = process.platform !== 'win32';

let home: string;
let cli: string;

function writeJson(name: string, value: unknown): void {
  fs.writeFileSync(path.join(home, '.node9', name), JSON.stringify(value));
}

function runHook(env: Record<string, string> = {}, shim = shimPath('hook', home)) {
  const r = spawnSync(shim, ['check', '{"tool_name":"Bash"}'], {
    encoding: 'utf-8',
    timeout: 30000,
    env: { PATH: process.env.PATH ?? '', HOME: home, ...env },
  });
  expect(r.error).toBeUndefined();
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

describe.runIf(posix)('the hook shim when node9 is gone', () => {
  beforeEach(() => {
    home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'n9-shim-')));
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
    cli = path.join(home, 'prefix', 'lib', 'node_modules', '@node9', 'proxy', 'dist', 'cli.js');
    fs.mkdirSync(path.dirname(cli), { recursive: true });
    // Stands in for node9: prints what it was given and exits with a code of its own.
    fs.writeFileSync(cli, 'console.log(process.argv.slice(2).join(" ")); process.exit(7);\n');
    ensureShim('hook', home, process.execPath, cli);
  });
  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('runs node9 when it is there: arguments and exit code pass through', () => {
    const r = runHook();
    expect(r.status).toBe(7);
    expect(r.stdout).toBe('check {"tool_name":"Bash"}\n');
    expect(r.stderr).toBe('');
  });

  it('says what happened and how to fix it, on stderr only', () => {
    fs.rmSync(cli);
    const r = runHook();
    expect(r.status).toBe(1);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain('node9 cannot run');
    expect(r.stderr).toContain('this call was not checked');
    expect(r.stderr).toContain('Reinstall: npm install -g node9-ai.');
    expect(r.stderr).toContain('npx node9-ai uninstall');
    expect(r.stderr).not.toContain('Cannot find module');
  });

  it('stops the call where the machine stops unchecked calls: config, workspace, environment', () => {
    fs.rmSync(cli);
    writeJson('config.json', { settings: { mode: 'standard', onHookError: 'block' } });
    expect(runHook().status).toBe(2);

    fs.rmSync(path.join(home, '.node9', 'config.json'));
    writeJson('rules-cache.json', { managedConfig: { onHookError: 'block' }, rules: [] });
    expect(runHook().status).toBe(2);

    fs.rmSync(path.join(home, '.node9', 'rules-cache.json'));
    expect(runHook({ NODE9_ON_HOOK_ERROR: 'block' }).status).toBe(2);
    expect(runHook().status).toBe(1);
  });

  it('a setting changed after the shim was written holds without a rewrite', () => {
    fs.rmSync(cli);
    const before = fs.readFileSync(shimPath('hook', home), 'utf-8');
    expect(runHook().status).toBe(1);
    fs.writeFileSync(
      path.join(home, '.node9', 'config.json'),
      '{\n  "settings": {\n    "onHookError" : "block"\n  }\n}\n'
    );
    expect(runHook().status).toBe(2);
    expect(fs.readFileSync(shimPath('hook', home), 'utf-8')).toBe(before);
  });

  it.each([
    ['allow', { settings: { onHookError: 'allow' } }],
    ['a near miss', { settings: { onHookError: 'Block' } }],
    ['another key', { settings: { onHookErrorNote: 'block' } }],
    ['no setting', { settings: { mode: 'strict' } }],
  ])('does not stop the call for %s, as the hook itself would not', (_name, config) => {
    fs.rmSync(cli);
    writeJson('config.json', config);
    expect(readHookErrorPolicy(home, {}).policy).toBe('allow');
    expect(runHook().status).toBe(1);
  });

  it('a dangling bin link counts as gone', () => {
    const link = path.join(home, 'prefix', 'bin', 'node9');
    fs.mkdirSync(path.dirname(link), { recursive: true });
    fs.symlinkSync(cli, link);
    ensureShim('hook', home, process.execPath, link);
    expect(runHook().status).toBe(7);
    fs.rmSync(cli);
    const r = runHook();
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('node9 cannot run');
  });

  it('the Node gone, with none on PATH, is the same case', () => {
    // A PATH that holds grep and nothing else: no `node` to fall back to.
    const bin = path.join(home, 'only-grep');
    fs.mkdirSync(bin);
    const grep = ['/usr/bin/grep', '/bin/grep'].find((p) => fs.existsSync(p));
    expect(grep).toBeDefined();
    fs.symlinkSync(grep as string, path.join(bin, 'grep'));
    ensureShim('hook', home, path.join(home, 'gone', 'node'), cli);
    const r = runHook({ PATH: bin });
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('node9 cannot run');
    writeJson('config.json', { settings: { onHookError: 'block' } });
    expect(runHook({ PATH: bin }).status).toBe(2);
  });

  it('an install by the one-line installer is told to use it again', () => {
    const runtimeCli = path.join(home, '.node9', 'runtime', 'pkg', 'dist', 'cli.js');
    ensureShim('hook', home, process.execPath, runtimeCli);
    const r = runHook();
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('Reinstall: curl -fsSL https://node9.ai/install.sh | sh.');
  });

  it('the body still names its node and cli the way every reader parses them', () => {
    for (const name of ['hook', 'node9'] as const) {
      const body = shimBody(name, '/opt/node/bin/node', '/opt/node9/dist/cli.js');
      const file = path.join(home, `body-${name}`);
      fs.writeFileSync(file, body);
      expect(readShimTargets(file)).toEqual({
        node: '/opt/node/bin/node',
        cli: '/opt/node9/dist/cli.js',
      });
      // The lines a daemon from an older release reads.
      expect(body).toMatch(/^node="\/opt\/node\/bin\/node"$/m);
      expect(body).toMatch(/^exec "\$node" "\/opt\/node9\/dist\/cli\.js" "\$@"$/m);
    }
  });
});
