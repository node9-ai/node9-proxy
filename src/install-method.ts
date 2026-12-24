// src/install-method.ts
// How this copy of node9 was installed, and what that means for the commands
// node9 prints and for its own removal (fw#572 phase 3).
//
// The one-line installer (install/install.sh, install/install.ps1) puts a
// private Node and @node9/proxy under ~/.node9/runtime, and a launcher named
// node9 in ~/.local/bin, which it adds to PATH once (lines that end in
// INSTALLER_MARK). Everything else is an npm-style global install.
import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

export type InstallMethod = 'script' | 'package';

/** The line suffix the installer writes on every PATH line it adds. */
export const INSTALLER_MARK = '# added by the node9 installer';

/** The text that marks a launcher the installer wrote. */
export const LAUNCHER_MARK = 'node9 launcher, written by the node9 installer';

export const INSTALL_LINE_POSIX = 'curl -fsSL https://node9.ai/install.sh | sh';
export const INSTALL_LINE_WINDOWS = 'powershell -c "irm https://node9.ai/install.ps1 | iex"';

/** ~/.node9/runtime: the private Node (node/) and node9 itself (pkg/). */
export function runtimeDir(home: string = os.homedir()): string {
  return path.join(home, '.node9', 'runtime');
}

function normalise(p: string, platform: NodeJS.Platform): string {
  const s = p.replace(/\\/g, '/');
  return platform === 'win32' ? s.toLowerCase() : s;
}

/**
 * True when `cliScript` (process.argv[1] of a running node9) lives under the
 * installer's runtime directory. Compared on the plain path and on its real
 * path, so a symlinked home still matches.
 */
export function isScriptInstall(
  cliScript: string | undefined = process.argv[1],
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform
): boolean {
  if (!cliScript) return false;
  const root = normalise(runtimeDir(home), platform) + '/';
  const candidates = [cliScript];
  try {
    candidates.push(fs.realpathSync(cliScript));
  } catch {
    /* a missing path is compared as written */
  }
  try {
    const realRoot = normalise(fs.realpathSync(runtimeDir(home)), platform) + '/';
    return candidates.some((c) => {
      const n = normalise(c, platform);
      return n.startsWith(root) || n.startsWith(realRoot);
    });
  } catch {
    return candidates.some((c) => normalise(c, platform).startsWith(root));
  }
}

export function installMethod(
  cliScript: string | undefined = process.argv[1],
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform
): InstallMethod {
  return isScriptInstall(cliScript, home, platform) ? 'script' : 'package';
}

/** The command that installs or upgrades node9 the way this copy was installed. */
export function installCommand(
  method: InstallMethod = installMethod(),
  platform: NodeJS.Platform = process.platform
): string {
  if (method === 'package') return 'npm install -g node9-ai';
  return platform === 'win32' ? INSTALL_LINE_WINDOWS : INSTALL_LINE_POSIX;
}

/**
 * The command that removes the node9 program, for the way this copy was
 * installed (node9Firewall#568). `node9 uninstall` takes the hooks out and
 * prints this as the last step; it used to print the npm line to everyone.
 *
 * `paths`: where the running node9 lives (its package directory, and the
 * resolved path of the script that started it). The manager is read from the
 * directories each one keeps its global packages in; the name is `node9-ai`
 * when that wrapper package is what was installed.
 *
 * null when there is no program to remove: node9 was started by `npx` from
 * its cache, which is how the hooks are taken out after the program is gone.
 */
export function removalCommand(paths: Array<string | null | undefined>): string | null {
  const all = paths.filter((p): p is string => !!p).map((p) => p.replace(/\\/g, '/'));
  const has = (re: RegExp): boolean => all.some((p) => re.test(p));
  if (has(/\/_npx\//)) return null;
  const name = has(/\/node_modules\/node9-ai(?:\/|$)/) ? 'node9-ai' : '@node9/proxy';
  if (has(/\/Cellar\/node9\//)) return 'brew uninstall node9';
  if (has(/\/\.bun\/install\/global\//)) return `bun remove -g ${name}`;
  if (has(/\/pnpm\/global\//)) return `pnpm remove -g ${name}`;
  if (has(/\/\.volta\//)) return `volta uninstall ${name}`;
  if (has(/\/yarn\/global\//)) return `yarn global remove ${name}`;
  return `npm uninstall -g ${name}`;
}

/** Where programs put copies they expect to lose. macOS reaches the last two
 *  through /private as well; `script` is a resolved path. */
const TEMP_ROOTS = ['/tmp', '/var/tmp', '/var/folders'];

/** Is `p` (resolved) in a place that is cleaned away: the cache of `npx`,
 *  `pnpm dlx` or `bunx`, or a temporary directory? */
export function isTemporaryPath(p: string, tmpDir: string = os.tmpdir()): boolean {
  const s = p.replace(/\\/g, '/');
  if (/\/(?:_npx|dlx|dlx-[^/]*|bunx-[^/]*)\//.test(s)) return true;
  let tmp = tmpDir;
  try {
    tmp = fs.realpathSync(tmpDir);
  } catch {
    /* no such directory: compare the name as given */
  }
  return [tmpDir, tmp, ...TEMP_ROOTS, ...TEMP_ROOTS.map((r) => `/private${r}`)].some((root) =>
    s.startsWith(`${root.replace(/\\/g, '/').replace(/\/+$/, '')}/`)
  );
}

/**
 * Is `script` (resolved) a node9 a package manager installed to stay? False
 * for a one-off copy and for a working checkout. Only a copy that stays may
 * become the login service's target without the user asking: the service would
 * lose a one-off copy at the next cache clean.
 */
export function isLastingInstall(script: string, tmpDir: string = os.tmpdir()): boolean {
  return script.replace(/\\/g, '/').includes('/node_modules/') && !isTemporaryPath(script, tmpDir);
}

/** The launcher files the installer writes. */
export function launcherPaths(
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform
): string[] {
  const dir = path.join(home, '.local', 'bin');
  // Windows: node9.cmd for cmd and PowerShell, and an extensionless sh script
  // for Git Bash, which is where Claude Code runs hooks.
  return platform === 'win32'
    ? [path.join(dir, 'node9.cmd'), path.join(dir, 'node9')]
    : [path.join(dir, 'node9')];
}

export interface RemovalReport {
  removed: string[];
  failed: string[];
}

/**
 * Remove the launchers the installer wrote (only files carrying LAUNCHER_MARK).
 * The PATH line for ~/.local/bin stays: that directory is shared (Claude
 * Code, uv and pipx install there too), and an installer that later found it
 * on PATH did not add its own line. Never throws; failures are reported.
 */
export function removeInstallerFiles(
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform
): RemovalReport {
  const report: RemovalReport = { removed: [], failed: [] };
  for (const file of launcherPaths(home, platform)) {
    try {
      if (!fs.existsSync(file)) continue;
      if (!fs.readFileSync(file, 'utf8').includes(LAUNCHER_MARK)) continue;
      fs.unlinkSync(file);
      report.removed.push(file);
    } catch {
      report.failed.push(file);
    }
  }
  return report;
}

/** Starts a process that outlives this one. */
export type SpawnDetached = (
  cmd: string,
  args: string[],
  opts: { windowsVerbatimArguments?: boolean; cwd?: string }
) => void;

/**
 * The cmd.exe arguments that wait a few seconds (until this process has
 * exited) and then delete `dir`. Passed verbatim: Node's own quoting would
 * escape the inner quotes as \", which cmd does not understand, and the
 * rmdir would get a path with quotes in it. `/s` strips the outer pair.
 */
export function delayedRmdirArgs(dir: string): string[] {
  const safe = dir.replace(/"/g, '');
  return ['/d', '/s', '/c', `"ping -n 4 127.0.0.1 >nul & rmdir /s /q "${safe}""`];
}

/**
 * Delete `dir`, which holds the Node that runs this process on a script
 * install. POSIX removes it now: a running binary survives its unlink. On
 * Windows a running node.exe cannot be deleted, so a detached cmd waits a few
 * seconds, until this process has exited, and removes it then.
 */
export function removeDirWithRunningNode(
  dir: string,
  platform: NodeJS.Platform = process.platform,
  spawnDetached: SpawnDetached = defaultSpawnDetached
): 'removed' | 'scheduled' | 'failed' {
  if (platform === 'win32') {
    try {
      // cwd outside the folder: a process cannot remove its own cwd.
      spawnDetached('cmd.exe', delayedRmdirArgs(dir), {
        windowsVerbatimArguments: true,
        cwd: os.tmpdir(),
      });
      return 'scheduled';
    } catch {
      return 'failed';
    }
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    /* checked below */
  }
  return fs.existsSync(dir) ? 'failed' : 'removed';
}

function defaultSpawnDetached(
  cmd: string,
  args: string[],
  opts: { windowsVerbatimArguments?: boolean; cwd?: string }
): void {
  const child = spawn(cmd, args, { ...opts, detached: true, stdio: 'ignore', windowsHide: true });
  child.on('error', () => {});
  child.unref();
}

/**
 * The end of `node9 uninstall` on a script install: remove the program too,
 * so no second command is needed. `node9DirGone` is true when the purge
 * already removed (or scheduled) all of ~/.node9, the runtime included. The
 * PATH line for ~/.local/bin stays (that folder is shared with other tools).
 * Returns the lines to print as warnings.
 */
export function removeScriptInstall(opts: {
  node9DirGone: boolean;
  home?: string;
  platform?: NodeJS.Platform;
  spawnDetached?: SpawnDetached;
}): string[] {
  const home = opts.home ?? os.homedir();
  const platform = opts.platform ?? process.platform;
  const warnings: string[] = [];
  for (const f of removeInstallerFiles(home, platform).failed) {
    warnings.push(`Could not remove ${f}`);
  }
  if (!opts.node9DirGone) {
    const dir = runtimeDir(home);
    const r = removeDirWithRunningNode(dir, platform, opts.spawnDetached);
    if (r === 'failed') warnings.push(`Could not remove ${dir}. Delete it manually.`);
  }
  return warnings;
}
