// The one-line installer (fw#572 phase 3): how node9 tells a script install
// from a package install, what it removes on uninstall, and that the
// installer scripts write exactly the markers this module reads.
import { describe, it, expect, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  INSTALLER_MARK,
  INSTALL_LINE_POSIX,
  INSTALL_LINE_WINDOWS,
  LAUNCHER_MARK,
  installCommand,
  installMethod,
  isScriptInstall,
  launcherPaths,
  removeDirWithRunningNode,
  removeInstallerFiles,
  runtimeDir,
} from '../install-method';

const repo = path.resolve(__dirname, '..', '..');
const installSh = fs.readFileSync(path.join(repo, 'install', 'install.sh'), 'utf8');
const installPs1 = fs.readFileSync(path.join(repo, 'install', 'install.ps1'), 'utf8');

let tmp = '';
function freshHome(): string {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-install-method-'));
  return tmp;
}
afterEach(() => {
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
  tmp = '';
});

describe('isScriptInstall / installMethod', () => {
  it('reads a cli.js under ~/.node9/runtime as a script install (POSIX)', () => {
    const home = '/home/u';
    const cli = '/home/u/.node9/runtime/pkg/lib/node_modules/@node9/proxy/dist/cli.js';
    expect(isScriptInstall(cli, home, 'linux')).toBe(true);
    expect(installMethod(cli, home, 'linux')).toBe('script');
  });

  it('reads npm, nvm and Homebrew installs as package installs', () => {
    const home = '/home/u';
    for (const cli of [
      '/usr/local/lib/node_modules/node9-ai/bin/node9.js',
      '/home/u/.nvm/versions/node/v22.12.0/bin/node9',
      '/opt/homebrew/bin/node9',
      // A sibling folder whose name only starts with "runtime".
      '/home/u/.node9/runtime-old/cli.js',
    ]) {
      expect(installMethod(cli, home, 'linux')).toBe('package');
    }
    expect(isScriptInstall(undefined, home, 'linux')).toBe(false);
  });

  it('compares Windows paths without regard to case or slash direction', () => {
    const cli = 'c:/users/Nadav/.NODE9/runtime/pkg/node_modules/@node9/proxy/dist/cli.js';
    expect(isScriptInstall(cli, 'C:\\Users\\Nadav', 'win32')).toBe(true);
    // Case matters on Linux.
    expect(isScriptInstall('/home/U/.node9/runtime/pkg/cli.js', '/home/u', 'linux')).toBe(false);
  });

  it('follows a symlinked home to the real runtime folder', () => {
    const real = freshHome();
    fs.mkdirSync(path.join(real, '.node9', 'runtime', 'pkg'), { recursive: true });
    const cli = path.join(real, '.node9', 'runtime', 'pkg', 'cli.js');
    fs.writeFileSync(cli, '');
    const link = `${real}-link`;
    fs.symlinkSync(real, link);
    try {
      expect(isScriptInstall(cli, link, 'linux')).toBe(true);
    } finally {
      fs.unlinkSync(link);
    }
  });
});

describe('installCommand', () => {
  it('names the installer line for a script install and npm otherwise', () => {
    expect(installCommand('script', 'darwin')).toBe(INSTALL_LINE_POSIX);
    expect(installCommand('script', 'win32')).toBe(INSTALL_LINE_WINDOWS);
    expect(installCommand('package', 'linux')).toBe('npm install -g node9-ai');
  });
});

describe('removeInstallerFiles', () => {
  it('removes only launchers the installer wrote', () => {
    const home = freshHome();
    const bin = path.join(home, '.local', 'bin');
    fs.mkdirSync(bin, { recursive: true });
    fs.writeFileSync(path.join(bin, 'node9'), `#!/bin/sh\n# ${LAUNCHER_MARK}. Do not edit:\n`);
    const r = removeInstallerFiles(home, 'linux');
    expect(r).toEqual({ removed: [path.join(bin, 'node9')], failed: [] });
    expect(fs.existsSync(path.join(bin, 'node9'))).toBe(false);
  });

  it('leaves a node9 in ~/.local/bin that someone else wrote', () => {
    const home = freshHome();
    const bin = path.join(home, '.local', 'bin');
    fs.mkdirSync(bin, { recursive: true });
    fs.writeFileSync(path.join(bin, 'node9'), '#!/bin/sh\nexec my-own-node9 "$@"\n');
    expect(removeInstallerFiles(home, 'linux')).toEqual({ removed: [], failed: [] });
    expect(fs.existsSync(path.join(bin, 'node9'))).toBe(true);
  });

  it('removes both Windows launchers (cmd and Git Bash)', () => {
    const home = freshHome();
    const files = launcherPaths(home, 'win32');
    fs.mkdirSync(path.dirname(files[0]), { recursive: true });
    for (const f of files) fs.writeFileSync(f, `rem ${LAUNCHER_MARK}. Do not edit:\r\n`);
    expect(removeInstallerFiles(home, 'win32').removed.sort()).toEqual([...files].sort());
  });
});

describe('removeDirWithRunningNode', () => {
  it('deletes the folder now on POSIX', () => {
    const home = freshHome();
    const dir = runtimeDir(home);
    fs.mkdirSync(path.join(dir, 'node', 'bin'), { recursive: true });
    expect(removeDirWithRunningNode(dir, 'linux')).toBe('removed');
    expect(fs.existsSync(dir)).toBe(false);
  });

  it('on Windows leaves the deletion to a detached cmd that waits for this process', () => {
    const calls: Array<{ cmd: string; args: string[] }> = [];
    const r = removeDirWithRunningNode('C:\\Users\\u\\.node9\\runtime', 'win32', (cmd, args) =>
      calls.push({ cmd, args })
    );
    expect(r).toBe('scheduled');
    expect(calls).toHaveLength(1);
    expect(calls[0].cmd).toBe('cmd.exe');
    expect(calls[0].args.at(-1)).toBe(
      'ping -n 4 127.0.0.1 >nul & rmdir /s /q "C:\\Users\\u\\.node9\\runtime"'
    );
  });

  it('reports a failed spawn', () => {
    const r = removeDirWithRunningNode('C:\\x', 'win32', () => {
      throw new Error('spawn failed');
    });
    expect(r).toBe('failed');
  });
});

describe('the installer scripts agree with this module', () => {
  it('write the launcher and PATH markers node9 reads', () => {
    expect(installSh).toContain(`LAUNCHER_MARK='${LAUNCHER_MARK}'`);
    expect(installSh).toContain(`MARK='${INSTALLER_MARK}'`);
    expect(installPs1).toContain(`$Mark = '${LAUNCHER_MARK}'`);
  });

  it('install into the runtime folder isScriptInstall recognises', () => {
    expect(installSh).toContain('RUNTIME="$HOME/.node9/runtime"');
    expect(installSh).toContain('CLI="$PKG_DIR/lib/node_modules/@node9/proxy/dist/cli.js"');
    expect(installPs1).toContain("$Runtime = Join-Path $UserHome '.node9\\runtime'");
    expect(installPs1).toContain("'node_modules\\@node9\\proxy\\dist\\cli.js'");
  });

  it('install.sh parses under sh -n', () => {
    const r = spawnSync('sh', ['-n', path.join(repo, 'install', 'install.sh')], {
      encoding: 'utf8',
    });
    expect(r.error).toBeUndefined();
    expect(r.status).toBe(0);
  });

  it('install.ps1 never calls exit (it would close the window under irm | iex)', () => {
    const code = installPs1
      .split('\n')
      .filter((l) => !l.trim().startsWith('#'))
      .join('\n');
    expect(code).not.toMatch(/\bexit\b/i);
  });
});
