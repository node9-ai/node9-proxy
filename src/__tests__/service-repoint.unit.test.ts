/**
 * Which node9 the login service starts, and how its unit is pointed at
 * another one. The folders are laid out as Homebrew lays them out:
 *
 *   <prefix>/Cellar/node9/<version>/libexec/lib/node_modules/@node9/proxy/dist/cli.js
 *   <prefix>/opt/node9 -> ../Cellar/node9/<version>      (the current version)
 *
 * The refresh as a whole, with a stand-in launchctl, is in
 * service-repoint.integration.test.ts.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  launchdPlist,
  readServiceCommand,
  repointDaemonService,
  serviceTarget,
  serviceUnitNamesBinary,
  stableServicePath,
  systemdUnit,
  withServiceCommand,
} from '../daemon/service';
import { isLastingInstall, isTemporaryPath } from '../install-method';

const IN_KEG = 'libexec/lib/node_modules/@node9/proxy/dist/cli.js';

// Symlinks and `/`-separated unit files: launchd and systemd only.
describe.skipIf(process.platform === 'win32')('the login service of a Homebrew install', () => {
  let root: string;
  let files: { systemd: string; launchd: string };
  const cli = (version: string) => path.join(root, 'Cellar/node9', version, IN_KEG);
  const viaOpt = () => path.join(root, 'opt/node9', IN_KEG);

  function pour(version: string): string {
    fs.mkdirSync(path.dirname(cli(version)), { recursive: true });
    fs.writeFileSync(cli(version), '');
    fs.mkdirSync(path.join(root, 'opt'), { recursive: true });
    fs.rmSync(path.join(root, 'opt/node9'), { force: true });
    fs.symlinkSync(`../Cellar/node9/${version}`, path.join(root, 'opt/node9'));
    return cli(version);
  }
  const cleanup = (version: string) =>
    fs.rmSync(path.join(root, 'Cellar/node9', version), { recursive: true });

  beforeEach(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'n9-keg-')));
    files = { systemd: path.join(root, 'unit.service'), launchd: path.join(root, 'unit.plist') };
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    fs.rmSync(root, { recursive: true, force: true });
  });

  /** The unit as releases up to 2.101.0 wrote it: the versioned path. */
  const write = (platform: 'darwin' | 'linux', script: string, node = process.execPath) => {
    const text = platform === 'darwin' ? launchdPlist('/x') : systemdUnit('/x');
    fs.writeFileSync(
      platform === 'darwin' ? files.launchd : files.systemd,
      withServiceCommand(text, platform, { node, script })!
    );
  };

  it('a new unit names the path that survives the next upgrade', () => {
    const v1 = pour('2.94.0');
    expect(stableServicePath(v1)).toBe(viaOpt());
    expect(readServiceCommand(launchdPlist(v1), 'darwin')?.script).toBe(viaOpt());
    expect(readServiceCommand(systemdUnit(v1), 'linux')?.script).toBe(viaOpt());
    pour('2.101.0');
    // `opt` leads to another version now, so it is not a name for this one.
    expect(stableServicePath(v1)).toBe(v1);
    expect(stableServicePath('/usr/local/lib/node_modules/node9-ai/dist/cli.js')).toBe(
      '/usr/local/lib/node_modules/node9-ai/dist/cli.js'
    );
  });

  describe.each(['darwin', 'linux'] as const)('%s', (platform) => {
    const target = (binary: string) => serviceTarget(binary, platform, files);

    it('the old version was deleted by the upgrade: stale', () => {
      const v1 = pour('2.94.0');
      write(platform, v1);
      expect(target(v1)).toBe('this');
      const v2 = pour('2.101.0');
      cleanup('2.94.0');
      expect(target(v2)).toBe('stale');
      expect(serviceUnitNamesBinary(v2, platform, files)).toBe(false);
    });

    it('the old version of the same formula still waits for its clean-up: stale', () => {
      const v1 = pour('2.94.0');
      write(platform, v1);
      expect(target(pour('2.101.0'))).toBe('stale');
    });

    it('the unversioned path names whichever version is current', () => {
      pour('2.94.0');
      write(platform, viaOpt());
      const v2 = pour('2.101.0');
      expect(target(v2)).toBe('this');
      expect(serviceUnitNamesBinary(v2, platform, files)).toBe(true);
    });

    it('another install that is still there: other', () => {
      const npm = path.join(root, 'lib/node_modules/node9-ai/dist/cli.js');
      fs.mkdirSync(path.dirname(npm), { recursive: true });
      fs.writeFileSync(npm, '');
      write(platform, npm);
      expect(target(pour('2.101.0'))).toBe('other');
      // Also when only its node is gone: it is not ours to move.
      write(platform, npm, path.join(root, 'Cellar/node/25.1.0/bin/node'));
      expect(target(cli('2.101.0'))).toBe('other');
    });

    it('this install on a node that is gone: stale', () => {
      const v2 = pour('2.101.0');
      write(platform, v2, path.join(root, 'Cellar/node/25.1.0/bin/node'));
      expect(target(v2)).toBe('stale');
    });

    it('no unit, and a unit edited by hand', () => {
      const v2 = pour('2.101.0');
      expect(target(v2)).toBe('none');
      write(platform, '/gone/dist/cli.js');
      const file = platform === 'darwin' ? files.launchd : files.systemd;
      const edited = fs
        .readFileSync(file, 'utf-8')
        .replace('<string>daemon</string>', '<string>daemon</string>\n<string>--watch</string>')
        .replace('cli.js daemon', 'cli.js daemon --watch');
      fs.writeFileSync(file, edited);
      expect(target(v2)).toBe('other');
      // Edited, but it does start this install: the service manager can
      // restart it, and node9 must not rewrite it.
      for (const mine of [v2, viaOpt()]) {
        fs.writeFileSync(file, edited.replace('/gone/dist/cli.js', mine));
        expect(target(v2), mine).toBe('this');
      }
      expect(withServiceCommand(edited, platform, { node: '/n', script: '/s' })).toBeNull();
    });

    it('repointing changes the two paths and nothing else', () => {
      // The self-hosted host list came from the shell that installed the
      // service; the hook that repoints it may not have the variable.
      vi.stubEnv('NODE9_API_HOST_ALLOW', 'corp.example');
      const render = platform === 'darwin' ? launchdPlist : systemdUnit;
      const before = render('/old/node_modules/node9-ai/dist/cli.js');
      vi.stubEnv('NODE9_API_HOST_ALLOW', '');
      // `$&` is a replacement pattern, `&` and `<` are XML.
      const command = { node: '/opt/$&/node', script: "/Users/a&b<c>'d/$1/cli.js" };
      const after = withServiceCommand(before, platform, command)!;
      expect(readServiceCommand(after, platform)).toEqual(command);
      expect(after).toContain('corp.example');
      const original = readServiceCommand(before, platform)!;
      expect(withServiceCommand(after, platform, original)).toBe(before);
    });
  });
});

// The unit's real path, under the empty HOME every test file gets.
describe.skipIf(process.platform === 'win32')('an upgrade that is still in progress', () => {
  const darwin = process.platform === 'darwin';
  const unit = path.join(
    os.homedir(),
    darwin
      ? 'Library/LaunchAgents/ai.node9.daemon.plist'
      : '.config/systemd/user/node9-daemon.service'
  );
  let dir: string;
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-half-'));
  });
  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(unit, { force: true });
  });

  it.each([
    ['cannot load one of its files', `require('./not-unpacked-yet')`],
    ['is another version than the one asking', `console.log('2.100.0')`],
  ])('an install that %s is not written into the service', (_name, source) => {
    const script = path.join(dir, 'cli.js');
    fs.writeFileSync(script, source);
    const text = (darwin ? launchdPlist : systemdUnit)('/gone/node_modules/node9-ai/dist/cli.js');
    fs.mkdirSync(path.dirname(unit), { recursive: true });
    fs.writeFileSync(unit, text);
    expect(serviceTarget(script)).toBe('stale');
    expect(repointDaemonService(script, '2.101.0')).toEqual({
      ok: false,
      serviceStopped: false,
      reason: expect.stringContaining('does not start yet'),
    });
    expect(fs.readFileSync(unit, 'utf-8')).toBe(text);
  });
});

describe('isLastingInstall', () => {
  it.each([
    '/opt/homebrew/Cellar/node9/2.101.0/libexec/lib/node_modules/@node9/proxy/dist/cli.js',
    '/home/u/.nvm/versions/node/v25.9.0/lib/node_modules/node9-ai/dist/cli.js',
    '/home/u/.node9/runtime/pkg/lib/node_modules/@node9/proxy/dist/cli.js',
    '/home/u/.local/share/pnpm/global/5/.pnpm/node9-ai@2.1.0/node_modules/node9-ai/dist/cli.js',
  ])('stays: %s', (script) => {
    expect(isLastingInstall(script, '/var/tmp-of-this-test')).toBe(true);
  });

  it.each([
    ['/opt/homebrew/Cellar/node/25.2.0/bin/node', false],
    ['/home/u/.nvm/versions/node/v25.9.0/bin/node', false],
    ['/home/u/.npm/_npx/0a1b/node_modules/node/bin/node', true],
    ['/private/tmp/node-v22/bin/node', true],
  ])('a temporary node: %s -> %s', (node, temporary) => {
    expect(isTemporaryPath(node, '/scratch/me')).toBe(temporary);
  });

  it.each([
    ['npx', '/Users/u/.npm/_npx/0a1b/node_modules/node9-ai/dist/cli.js'],
    ['pnpm dlx', '/Users/u/Library/Caches/pnpm/dlx/ab/node_modules/node9-ai/dist/cli.js'],
    ['pnpm dlx, older', '/home/u/.cache/pnpm/dlx-4711/node_modules/node9-ai/dist/cli.js'],
    ['bunx', '/private/tmp/bunx-501-node9-ai@latest/node_modules/node9-ai/dist/cli.js'],
    ['/tmp on macOS', '/private/tmp/try/node_modules/node9-ai/dist/cli.js'],
    ['the macOS temp dir', '/private/var/folders/x/T/try/node_modules/node9-ai/dist/cli.js'],
    ['this TMPDIR', '/scratch/me/try/node_modules/node9-ai/dist/cli.js'],
    ['a checkout', '/home/u/src/node9-proxy/dist/cli.js'],
  ])('does not stay: %s', (_name, script) => {
    expect(isLastingInstall(script, '/scratch/me')).toBe(false);
  });
});
