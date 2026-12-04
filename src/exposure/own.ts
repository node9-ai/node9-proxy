// src/exposure/own.ts
// One definition of "the user's own" for the exposure gate (fw#536, design
// exposure-own-things-design.md). After a session read outside content, a
// call that only touches what is already the user's is logged, not held:
//
//   O1  a file inside the session root: the folder the agent was started in,
//       as the agent host reports it to the hook. The hook's own folder
//       follows every `cd`; the root does not.
//   O2  a repository the user had checked out under that root when the
//       session first read outside content. The list is taken once, then,
//       and kept with the exposure record: a repository cloned or re-pointed
//       afterwards is not on it.
//
// Both the write rule (writes.ts) and the send rule (orchestrator.ts) ask
// here. Nothing in this file runs git; it reads `.git/config` as a file.
import fs from 'fs';
import os from 'os';
import path from 'path';
import { gitRepoPath, isInside, normalizeFilePath } from '@node9/policy-engine';
import { readGitConfig } from '../utils/git-remotes';

/** Repositories read for one list: one small file each. */
export const MAX_OWN_FOLDERS = 50;
/** Child folders looked at for one list. */
const MAX_CHILDREN = 500;
/** Repositories kept on one list. */
export const MAX_OWN_REPOS = 200;

/**
 * The session root the agent host reports to this hook process, or undefined.
 * Claude Code sets `CLAUDE_PROJECT_DIR` for every hook it runs (terminal and
 * desktop, verified on 2.1.92): the folder the session was started in, which
 * stays the same after a `cd`. Agents that report nothing keep the hook's
 * folder as the only project.
 */
export function sessionRootFromEnv(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const dir = env.CLAUDE_PROJECT_DIR;
  return typeof dir === 'string' && path.isAbsolute(dir) ? dir : undefined;
}

/**
 * The session root as a folder that may widen "the project", or null: not
 * absolute, `/`, the home folder or a folder above it. A session started in
 * `~` keeps the hook's folder as the only project.
 */
export function safeSessionRoot(root: string | undefined, home: string): string | null {
  if (!root || !path.isAbsolute(root)) return null;
  const r = normalizeFilePath(root, '', home);
  if (r === '/' || isInside(r, normalizeFilePath(home))) return null;
  return r;
}

/**
 * The repositories (`host/owner/name`) the user has checked out for this
 * session: the remotes of the repository that contains the hook's folder,
 * of the one that contains the session root, and of every repository
 * directly inside the root. Linked worktrees share their repository's
 * config, so they name the same remotes. Never throws.
 */
export function listOwnRepos(
  sessionRoot: string | undefined,
  cwd: string | undefined,
  home: string = os.homedir()
): string[] {
  const repos = new Set<string>();
  let read = 0;
  const add = (dir: string, walkUp: boolean): void => {
    const cfg = readGitConfig(dir, { walkUp });
    if (!cfg.found) return;
    read++;
    for (const r of cfg.remotes) for (const repo of r.repos) repos.add(repo);
  };
  try {
    if (cwd && path.isAbsolute(cwd)) add(cwd, true);
    const root = safeSessionRoot(sessionRoot, home);
    if (root !== null && !sessionRootIsHome(root, home)) {
      add(root, true);
      const children = fs
        .readdirSync(root, { withFileTypes: true })
        .filter((d) => d.isDirectory() && d.name !== 'node_modules')
        .map((d) => d.name)
        .sort()
        .slice(0, MAX_CHILDREN);
      for (const name of children) {
        if (read >= MAX_OWN_FOLDERS) break;
        add(path.join(root, name), false);
      }
    }
  } catch {
    /* an unreadable root lists what was read so far */
  }
  return [...repos].slice(0, MAX_OWN_REPOS);
}

/**
 * Is the session root, as the disk has it, the home folder or a folder
 * above it? safeSessionRoot compares the paths as written; where HOME is a
 * symbolic link the agent host may report the folder behind it. Two path
 * look-ups, so asked only when a root is about to widen something.
 */
export function sessionRootIsHome(root: string, home: string): boolean {
  try {
    const r = fs.realpathSync.native(root);
    return r === '/' || isInside(r, fs.realpathSync.native(home));
  } catch {
    // A root or a home that cannot be read widens nothing.
    return true;
  }
}

/**
 * The folder a command runs in after its literal `cd`s and `git -C`s
 * (`dirs`, as written: absolute, `~/...`, or starting with `./` or `../`,
 * each against the one before), or null when it cannot be told: a step that is
 * not an existing folder, a relative step with no starting folder, or a
 * path through a symbolic link where the shell's reading (`cd link/..`
 * stays beside the link) and the file system's (`git -C link/..` leaves the
 * link's target) part ways. Paths go to the file system as written, so a
 * `..` after a link is resolved as the kernel resolves it.
 */
export function resolveRunDir(
  cwd: string | undefined,
  dirs: readonly string[],
  home: string = os.homedir()
): string | null {
  try {
    const real = fs.realpathSync.native;
    let logical = cwd && path.isAbsolute(cwd) ? path.resolve(cwd) : null;
    let physical = logical !== null ? real(logical) : null;
    for (const spelled of dirs) {
      // `~` and `~/x`: the shell reads HOME, which the hook shares with it.
      const d =
        spelled === '~' || spelled.startsWith('~/') ? path.join(home, spelled.slice(1)) : spelled;
      if (path.isAbsolute(d)) {
        logical = path.resolve(d);
        physical = real(d);
      } else {
        if (logical === null || physical === null) return null;
        logical = path.resolve(logical, d);
        physical = real(`${physical}${path.sep}${d}`);
      }
      if (!fs.statSync(physical).isDirectory()) return null;
      if (real(logical) !== physical) return null;
    }
    return physical;
  } catch {
    return null;
  }
}

/**
 * The repositories a send from `dir` reaches through `remote` ('' is the
 * folder's default: every remote counts, since a branch setting picks one),
 * or null when the folder's config does not say: no repository there, no
 * such remote, a url rewrite or an include in the config, or a remote url
 * that names no repository this reader understands. A remote that is a
 * local path stays on the machine and reaches nothing.
 */
export function reposReachedFrom(dir: string, remote: string): string[] | null {
  const cfg = readGitConfig(dir);
  if (!cfg.found || cfg.rewrites) return null;
  const picked = remote === '' ? cfg.remotes : cfg.remotes.filter((r) => r.name === remote);
  if (picked.length === 0) return null;
  const repos = new Set<string>();
  for (const r of picked) {
    if (r.urls.length === 0) return null;
    for (const url of r.urls) {
      // A local path stays on the machine. An ssh alias (`work:owner/x`)
      // is not one: it names a host this reader cannot see.
      if (/^(?:\/|\.\.?\/|~|file:\/\/)/i.test(url)) continue;
      const repo = gitRepoPath(url);
      if (repo === null) return null;
      repos.add(repo);
    }
  }
  return [...repos];
}

/**
 * The remote hosts (`host:x`) of the repository at `dir`, when every
 * repository its remotes name is the user's own; else none. A command that
 * moves into one of the user's checkouts talks to that checkout's git host
 * (`cd /repo && curl https://its-git-host/...`) as the project talks to its
 * own (fw#398 fix 1, with the list in place of the config's age).
 */
export function ownFolderHosts(dir: string, ownRepos: ReadonlySet<string>): string[] {
  // Every url of every remote must name a repository, and each the user's
  // own: a remote that names only a host would vouch for that host.
  const repos = reposReachedFrom(dir, '');
  if (repos === null || repos.length === 0 || !repos.every((r) => ownRepos.has(r))) return [];
  return [...new Set(repos.map((r) => `host:${r.split('/')[0]}`))];
}

/** Hosts whose every repository is someone's: the host is never the
 *  destination there, the repository is (O3). */
export const PUBLIC_GIT_HOSTS: ReadonlySet<string> = new Set([
  'github.com',
  'api.github.com',
  'gist.github.com',
  'uploads.github.com',
  'gitlab.com',
  'bitbucket.org',
  'codeberg.org',
]);
