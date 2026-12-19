// src/node9-install.ts
// Where the node9 that is running this process lives, for
// commands.node9-disarm (node9Firewall#568): a command that removes or
// replaces these is the agent switching node9 off. Everything here is read
// from the running process (its own module path, argv, execPath), never
// guessed from a path shape, so a test prefix or another checkout is not
// mistaken for the live install.
import fs from 'fs';
import path from 'path';
import type { Node9Install } from '@node9/policy-engine';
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
