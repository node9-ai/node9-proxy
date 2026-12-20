// src/node9-install.ts
// Where the node9 that is running this process lives, for
// commands.node9-disarm (node9Firewall#568): a command that removes or
// replaces these is the agent switching node9 off. Everything here is read
// from the running process (its own module path, argv, execPath), never
// guessed from a path shape, so a test prefix or another checkout is not
// mistaken for the live install.
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { Node9Install, Node9InstallPaths } from '@node9/policy-engine';
import { LAUNCHER_MARK } from './install-method';
import { readShimTargets, shimPath } from './node9-shim';
import { PROXY_VERSION } from './version';

const NODE9_PACKAGE_NAMES = new Set(['@node9/proxy', 'node9-ai']);

function packageNameIn(dir: string): string | null {
  try {
    const raw = fs.readFileSync(path.join(dir, 'package.json'), 'utf-8');
    if (raw.length > 1_000_000) return null;
    const name = (JSON.parse(raw) as { name?: unknown }).name;
    return typeof name === 'string' ? name : null;
  } catch {
    return null;
  }
}

function real(p: string): string {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

/** The nearest directory at or above `start` whose package.json is node9's. */
export function node9PackageRoot(start: string): string | null {
  let dir = start;
  for (let i = 0; i < 8; i++) {
    const name = packageNameIn(dir);
    if (name !== null && NODE9_PACKAGE_NAMES.has(name)) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

/**
 * The version manager that owns a path, and the Node version it sits under:
 * `~/.nvm/versions/node/v25.9.0/bin/node`, fnm's
 * `.../node-versions/v25.9.0/installation/bin/node`, nvm-windows'
 * `...\nvm\v25.9.0\node.exe`.
 */
export function managedNodeOf(p: string): { manager: 'nvm' | 'fnm'; version: string } | null {
  const s = p.replace(/\\/g, '/');
  const nvm = /\/\.?nvm\/(?:versions\/node\/)?(v\d+\.\d+\.\d+)(?:\/|$)/i.exec(s);
  if (nvm) return { manager: 'nvm', version: nvm[1] };
  const fnm = /\/node-versions\/(v\d+\.\d+\.\d+)(?:\/|$)/i.exec(s);
  if (fnm) return { manager: 'fnm', version: fnm[1] };
  return null;
}

/**
 * The running node9, as the policy engine reads it. `moduleDir`, `argv1` and
 * `execPath` are injectable for tests; the defaults are this process.
 */
export function liveNode9Install(
  moduleDir: string = __dirname,
  argv1: string | undefined = process.argv[1],
  execPath: string = process.execPath
): Node9Install {
  const nodes: Node9Install['nodes'] = [];
  // The paths as written and as resolved: an nvm prefix shows in the bin link
  // (`~/.nvm/versions/node/v25.9.0/bin/node9`) and is gone once it is
  // followed to a linked checkout.
  for (const p of [execPath, real(execPath), argv1, argv1 ? real(argv1) : undefined]) {
    const node = p ? managedNodeOf(p) : null;
    if (node && !nodes.some((n) => n.manager === node.manager && n.version === node.version))
      nodes.push(node);
  }
  const root = node9PackageRoot(real(moduleDir));
  return {
    version: PROXY_VERSION === 'unknown' ? null : PROXY_VERSION,
    nodes,
    packageRoot: root,
  };
}

/**
 * Is `dir` a folder that holds node9's package: 'live' when it is the running
 * install itself (relinking it changes nothing), 'other' for another copy.
 */
export function node9FolderAt(
  dir: string,
  liveRoot: string | null = liveNode9Install().packageRoot
): 'live' | 'other' | null {
  if (!path.isAbsolute(dir)) return null;
  const name = packageNameIn(dir);
  if (name === null || !NODE9_PACKAGE_NAMES.has(name)) return null;
  return liveRoot !== null && real(dir) === real(liveRoot) ? 'live' : 'other';
}

/**
 * The `node9-ai` package that brought this @node9/proxy in, if one did. Its
 * bin script is what `node9` on PATH runs, and it starts @node9/proxy as a
 * child, so the running script never names it. npm puts the dependency
 * inside the wrapper for a global install and beside it otherwise.
 */
export function wrapperOf(packageRoot: string): string | null {
  const nested = path.resolve(packageRoot, '..', '..', '..');
  const beside = path.resolve(packageRoot, '..', '..', 'node9-ai');
  for (const candidate of [nested, beside]) {
    if (packageNameIn(candidate) === 'node9-ai') return candidate;
  }
  return null;
}

/** True for a path inside a package manager's tree, not a working checkout. */
function installedPath(p: string): boolean {
  return /(?:^|\/)node_modules(?:\/|$)/.test(p.replace(/\\/g, '/'));
}

function isLink(p: string): boolean {
  try {
    return fs.lstatSync(p).isSymbolicLink();
  } catch {
    return false;
  }
}

function isInstallerLauncher(p: string): boolean {
  // One open file for the checks and the read, so the file that is checked is
  // the file that is read. O_NONBLOCK: a named pipe must not hold the open.
  let fd: number | null = null;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > 4096) return false;
    return fs.readFileSync(fd, 'utf-8').includes(LAUNCHER_MARK);
  } catch {
    return false;
  } finally {
    if (fd !== null) fs.closeSync(fd);
  }
}

/** The first `node9` a command would find on PATH. */
export function node9OnPath(
  envPath: string | undefined = process.env.PATH,
  platform: NodeJS.Platform = process.platform
): string | undefined {
  const names = platform === 'win32' ? ['node9.cmd', 'node9.ps1', 'node9'] : ['node9'];
  for (const dir of (envPath ?? '').split(path.delimiter)) {
    if (!dir || !path.isAbsolute(dir)) continue;
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        fs.statSync(candidate);
        return candidate;
      } catch {
        /* not in this directory */
      }
    }
  }
  return undefined;
}

/** `p` with its directory resolved and its last name kept: how the file gate
 *  spells the target of an `rm` of a link. */
function parentResolved(p: string): string {
  return path.join(real(path.dirname(p)), path.basename(p));
}

/** Each path a symlink chain passes through, the first included. */
function linkChain(entry: string): string[] {
  const chain = [entry];
  let p = entry;
  for (let i = 0; i < 8 && isLink(p); i++) {
    try {
      p = path.resolve(path.dirname(p), fs.readlinkSync(p));
    } catch {
      break;
    }
    chain.push(p);
  }
  return chain;
}

/**
 * The files and directories of the running node9. `entries` are the scripts
 * the hook command runs (process.argv[1], and the script the hook shim
 * names); `nodes` the Node binaries it runs on.
 *
 * A directory is protected only when it sits inside a `node_modules` tree
 * (npm, pnpm, bun, Homebrew). A linked development checkout is not: there the
 * links that lead to it are protected, and `rm -rf dist` stays an ordinary
 * command.
 */
export function liveNode9Paths(
  moduleDir: string = __dirname,
  entries: Array<string | undefined> = [process.argv[1]],
  nodes: Array<string | undefined> = [process.execPath]
): Node9InstallPaths {
  const dirs = new Set<string>();
  const files = new Set<string>();
  const addFile = (p: string): void => {
    files.add(p);
    files.add(parentResolved(p));
  };
  const addRoot = (root: string | null): void => {
    if (root === null || !installedPath(root)) return;
    dirs.add(root);
    const wrapper = wrapperOf(root);
    if (wrapper !== null && installedPath(wrapper)) dirs.add(wrapper);
    // Homebrew keeps every version under one directory of the formula.
    const cellar = /^(.*\/Cellar\/node9)\//.exec(root.replace(/\\/g, '/'));
    if (cellar) dirs.add(cellar[1]);
  };
  addRoot(node9PackageRoot(real(moduleDir)));

  for (const entry of entries) {
    if (!entry || !path.isAbsolute(entry)) continue;
    // Not node9's own entry (a test runner, a script that imports the SDK).
    const owner = node9PackageRoot(path.dirname(real(entry)));
    if (owner === null) continue;
    addRoot(owner);
    for (const hop of linkChain(entry)) {
      if (isLink(hop)) {
        addFile(hop);
        // npm writes both names of the wrapper package next to each other.
        const sibling = path.join(path.dirname(hop), 'node9-ai');
        if (path.basename(hop) === 'node9' && isLink(sibling)) addFile(sibling);
      }
      // `npm link`: <prefix>/lib/node_modules/@node9/proxy is itself a link.
      let dir = path.dirname(hop);
      for (let i = 0; i < 6; i++) {
        if (installedPath(dir) && isLink(dir)) addFile(dir);
        const parent = path.dirname(dir);
        if (parent === dir) break;
        dir = parent;
      }
    }
  }

  // The launcher of the one-line installer is a script, not a link.
  for (const entry of entries) {
    if (entry && path.isAbsolute(entry) && isInstallerLauncher(entry)) addFile(entry);
  }

  for (const node of nodes) {
    if (!node || !path.isAbsolute(node) || managedNodeOf(node) === null) continue;
    files.add(node);
    files.add(real(node));
  }
  return { dirs: [...dirs], files: [...files] };
}

/**
 * The install paths of this process, with every way node9 is started here:
 * the script that is running, the script and the Node the hook shim names,
 * and the `node9` on PATH (what Codex's hook command and a typed `node9`
 * resolve to).
 */
export function liveNode9PathsOfProcess(home: string = os.homedir()): Node9InstallPaths {
  const shim = readShimTargets(shimPath('hook', home));
  return liveNode9Paths(
    __dirname,
    [process.argv[1], shim?.cli, node9OnPath()],
    [process.execPath, shim?.node]
  );
}
