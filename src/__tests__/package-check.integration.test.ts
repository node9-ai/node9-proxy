/**
 * The package check on the shipped binary: `node9 check` with a Claude Code
 * PreToolUse payload for a Bash install, against a local OSV index written
 * into a temp HOME. NODE9_TESTING=1 with no URL overrides means the registry
 * and OSV online are never contacted, so these rows exercise the index path
 * and the fail-open path exactly.
 *
 * Package names and advisory ids are canaries, not real packages.
 * Requirements: `npm run build` first (dist/cli.js).
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { createHash } from 'crypto';
import { keySafeEnv } from './helpers/env';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const itCli = it.skipIf(!fs.existsSync(CLI));

let home: string;

function writeIndex(eco: string, name: string, entries: object[]): void {
  const dir = path.join(home, '.node9', 'osv', eco);
  const shard = createHash('sha1').update(name).digest('hex').slice(0, 2);
  fs.mkdirSync(path.join(dir, 'shards'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'shards', `${shard}.json`), JSON.stringify({ [name]: entries }));
  fs.writeFileSync(
    path.join(dir, 'meta.json'),
    JSON.stringify({
      syncedAt: new Date().toISOString(),
      lastModifiedMs: 0,
      records: 1,
      mode: 'full',
    })
  );
}

function check(command: string, config: object = {}, cwd: string = home) {
  fs.writeFileSync(path.join(home, '.node9', 'config.json'), JSON.stringify(config));
  const payload = {
    hook_event_name: 'PreToolUse',
    session_id: 'pkg-check-it',
    cwd,
    tool_name: 'Bash',
    tool_input: { command },
  };
  const r = spawnSync(process.execPath, [CLI, 'check', JSON.stringify(payload)], {
    encoding: 'utf-8',
    timeout: 60000,
    cwd: home,
    env: keySafeEnv({
      HOME: home,
      USERPROFILE: home,
      NODE9_TESTING: '1',
      NODE9_NO_AUTO_DAEMON: '1',
      NODE9_NPM_REGISTRY_URL: undefined,
      NODE9_PYPI_URL: undefined,
      NODE9_OSV_API_URL: undefined,
    }),
  });
  expect(r.error).toBeUndefined();
  return r;
}

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgcheck-it-'));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('node9 check — package check before install', () => {
  itCli('blocks a known malicious npm package, advisory id in the agent-facing reason', () => {
    writeIndex('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', versions: ['1.0.0'] }]);
    const r = check('cd app && npm install node9-canary-mal@1.0.0');
    expect(r.status).toBe(2);
    const out = JSON.parse(r.stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('MAL-0000-0001');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('node9-canary-mal@1.0.0');
    const audit = fs.readFileSync(path.join(home, '.node9', 'audit.log'), 'utf8');
    expect(audit).toContain('package-malicious');
  });

  itCli('blocks a malicious PyPI package under its normalised name', () => {
    writeIndex('PyPI', 'node9-canary-py', [{ id: 'MAL-0000-0002', all: true }]);
    const r = check('python3 -m pip install Node9_Canary.Py');
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('MAL-0000-0002');
  });

  itCli('asks for review when the record covers other versions and the version is unknown', () => {
    writeIndex('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', versions: ['9.9.9'] }]);
    const r = check('npx node9-canary-mal');
    expect(r.status).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('MAL-0000-0001');
  });

  itCli('a -p after the npx command is its argument: the fetched package is still checked', () => {
    // `npx X -p Y` fetches and runs X; Y is X's argument. Reading Y as the package let X through.
    writeIndex('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', all: true }]);
    for (const cmd of [
      'npx node9-canary-mal -p node9-canary-clean',
      'npx node9-canary-mal --package=node9-canary-clean',
      // npm, unlike npx, parses --package after the command: that is the fetched package
      'npm exec node9-canary-clean --package=node9-canary-mal',
    ]) {
      const r = check(cmd);
      expect(r.status).toBe(2);
      expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision).toBe('deny');
      expect(r.stdout).toContain('MAL-0000-0001');
    }
  });

  itCli('uvx: --from after the tool is the tool argument: the tool is still checked', () => {
    writeIndex('PyPI', 'node9-canary-py', [{ id: 'MAL-0000-0002', all: true }]);
    const r = check('uvx node9-canary-py --from node9-canary-clean');
    expect(r.status).toBe(2);
    expect(r.stdout).toContain('MAL-0000-0002');
  });

  itCli('reads a PyPI version pinned with @, as uv and Poetry write it', () => {
    writeIndex('PyPI', 'node9-canary-py', [{ id: 'MAL-0000-0002', versions: ['1.0.0'] }]);
    for (const cmd of [
      'uvx node9-canary-py@1.0.0 serve',
      'uv tool run node9-canary-py@1.0.0',
      'uvx --from node9-canary-py@1.0.0 canary',
      'uv tool install node9-canary-py@1.0.0',
      'poetry add node9-canary-py@1.0.0',
      'uvx node9-canary-py==1.0.0',
    ]) {
      const r = check(cmd);
      expect(r.status, cmd).toBe(2);
      const out = JSON.parse(r.stdout);
      expect(out.hookSpecificOutput.permissionDecision, cmd).toBe('deny');
      expect(out.hookSpecificOutput.permissionDecisionReason, cmd).toContain('MAL-0000-0002');
      expect(out.hookSpecificOutput.permissionDecisionReason, cmd).toContain(
        'node9-canary-py@1.0.0'
      );
    }
    // The pinned version is the one judged: one the record does not list runs.
    const clean = check('uvx node9-canary-py@2.0.0 serve');
    expect(clean.status).toBe(0);
    expect(clean.stdout).not.toContain('MAL-0000-0002');
  });

  itCli('allows a package the fresh index does not list', () => {
    writeIndex('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', all: true }]);
    const r = check('npm install node9-canary-clean@1.0.0');
    expect(r.status).toBe(0);
    expect(r.stdout).not.toContain('deny');
  });

  itCli('fails open with no index and no network, and records the miss', () => {
    const r = check('npm install node9-canary-mal@1.0.0');
    expect(r.status).toBe(0);
    expect(r.stdout).not.toContain('deny');
    const debug = fs.readFileSync(path.join(home, '.node9', 'hook-debug.log'), 'utf8');
    expect(debug).toContain('package-check-miss');
    expect(debug).toContain('node9-canary-mal');
  });

  itCli('policy.packageCheck.enabled=false turns the check off', () => {
    writeIndex('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', all: true }]);
    const r = check('npm install node9-canary-mal', {
      policy: { packageCheck: { enabled: false } },
    });
    expect(r.status).toBe(0);
    expect(r.stdout).not.toContain('MAL-0000-0001');
  });

  itCli('policy.packageCheck.allow exempts a package by glob', () => {
    writeIndex('npm', 'node9-canary-mal', [{ id: 'MAL-0000-0001', all: true }]);
    const r = check('npm install node9-canary-mal', {
      policy: { packageCheck: { allow: ['node9-canary-*'] } },
    });
    expect(r.status).toBe(0);
  });
});

// Design 2.2 (T11): `npx <pkg>` with the package already in node_modules runs
// the installed copy. No network is reachable here (NODE9_TESTING, no URL
// overrides), so an allow proves the registry was never needed.
describe('node9 check — npx with an installed copy', () => {
  function project(version: string): string {
    const dir = path.join(home, 'project', 'node_modules', 'eslint');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'eslint', version }));
    return path.join(home, 'project');
  }

  itCli('allows npx of an installed package without any lookup', () => {
    writeIndex('npm', 'node9-canary-other', [{ id: 'MAL-0000-0001', all: true }]);
    const r = check('npx eslint src/', {}, project('9.1.0'));
    expect(r.status).toBe(0);
    expect(r.stdout).not.toContain('deny');
    expect(r.stdout).not.toContain('ask');
    const debug = fs.existsSync(path.join(home, '.node9', 'hook-debug.log'))
      ? fs.readFileSync(path.join(home, '.node9', 'hook-debug.log'), 'utf8')
      : '';
    expect(debug).not.toContain('package-check-miss');
  });

  itCli('blocks npx when the installed version is in the index', () => {
    writeIndex('npm', 'eslint', [{ id: 'MAL-0000-0009', versions: ['9.1.0'] }]);
    const r = check('npx eslint .', {}, project('9.1.0'));
    expect(r.status).toBe(2);
    const out = JSON.parse(r.stdout);
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('MAL-0000-0009');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('installed');
  });

  // fw#398 fix 6: the lookup holds in a statement list too.
  itCli('`npx prettier --write a.ts; npx eslint a.ts` judges the installed eslint', () => {
    writeIndex('npm', 'eslint', [{ id: 'MAL-0000-0009', versions: ['9.1.0'] }]);
    const proj = project('9.1.0');
    const prettier = path.join(proj, 'node_modules', 'prettier');
    fs.mkdirSync(prettier, { recursive: true });
    fs.writeFileSync(
      path.join(prettier, 'package.json'),
      JSON.stringify({ name: 'prettier', version: '3.3.3' })
    );
    const r = check('npx prettier --write a.ts; npx eslint a.ts', {}, proj);
    expect(r.status).toBe(2);
    const out = JSON.parse(r.stdout);
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('MAL-0000-0009');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('installed');
  });

  itCli('a different installed version is not the flagged one', () => {
    writeIndex('npm', 'eslint', [{ id: 'MAL-0000-0009', versions: ['9.1.0'] }]);
    const r = check('npx eslint .', {}, project('9.2.0'));
    expect(r.status).toBe(0);
  });
});

describe('node9 check package resolution regressions', () => {
  itCli('checks the actual local copy after changing directory', () => {
    for (const [folder, version] of [
      ['project', '1.0.0'],
      ['project/app', '2.0.0'],
    ]) {
      const dir = path.join(home, folder, 'node_modules', 'node9-canary-local');
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({ name: 'node9-canary-local', version })
      );
    }
    writeIndex('npm', 'node9-canary-local', [{ id: 'MAL-TEST-CWD', versions: ['2.0.0'] }]);
    const r = check('cd app && npx node9-canary-local', {}, path.join(home, 'project'));
    expect(r.status).toBe(2);
    expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason).toContain(
      'MAL-TEST-CWD'
    );
  });

  itCli('a local run never hides a later unpinned installation', () => {
    const dir = path.join(home, 'node_modules', 'node9-canary-local');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'node9-canary-local', version: '1.0.0' })
    );
    writeIndex('npm', 'node9-canary-local', [{ id: 'MAL-TEST-DOWNLOAD', versions: ['2.0.0'] }]);
    const r = check('npx node9-canary-local && npm install node9-canary-local');
    expect(r.status).toBe(0);
    expect(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision).toBe('ask');
  });

  itCli(
    'blocks a malicious RubyGems version and a malicious VS Code extension from the local index',
    () => {
      writeIndex('RubyGems', 'node9-canary-gem', [{ id: 'MAL-0000-0011', versions: ['1.0.0'] }]);
      const gem = check('gem install node9-canary-gem -v 1.0.0');
      expect(gem.status).toBe(2);
      const g = JSON.parse(gem.stdout).hookSpecificOutput;
      expect(g.permissionDecision).toBe('deny');
      expect(g.permissionDecisionReason).toContain('RubyGems package "node9-canary-gem@1.0.0"');
      expect(g.permissionDecisionReason).toContain('MAL-0000-0011');

      writeIndex('VSCode', 'node9-canary.ext', [{ id: 'MAL-0000-0012', all: true }]);
      const ext = check('codium --install-extension Node9-Canary.Ext');
      expect(ext.status).toBe(2);
      expect(JSON.parse(ext.stdout).hookSpecificOutput.permissionDecisionReason).toContain(
        'MAL-0000-0012'
      );
    }
  );

  itCli('a gem the index does not list is allowed, and nothing asks a registry', () => {
    writeIndex('RubyGems', 'node9-canary-other', [{ id: 'MAL-0000-0013', all: true }]);
    const r = check('gem install node9-canary-clean -v 2.0.0');
    expect(r.status).toBe(0);
    const debug = path.join(home, '.node9', 'hook-debug.log');
    const log = fs.existsSync(debug) ? fs.readFileSync(debug, 'utf8') : '';
    expect(log).not.toContain('registry metadata unavailable');
  });
});
