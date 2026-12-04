// src/utils/git-remotes.ts
// The repository's own remotes, read from .git/config without running git
// (fw#318 P3, design 5.3). A `git push origin` after the session read outside
// content goes to a host the project already talks to: known, logged, not
// held. Worktrees are followed through `.git` pointer files and `commondir`,
// the same walk ci-check uses for the GitHub owner. Never throws; a missing
// or unreadable config is an empty list.
import fs from 'fs';
import path from 'path';
import { gitRepoPath } from '@node9/policy-engine';

export interface GitRemote {
  name: string;
  urls: string[];
  /** Lower-cased hosts of the urls, `host:` prefixed as the exposure gate compares them. */
  hosts: string[];
  /** The repositories the urls name, `host/owner/name` (gitRepoPath). */
  repos: string[];
}

function readSmallFile(p: string, max: number): string | null {
  let fd: number | undefined;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > max) return null;
    const buf = Buffer.alloc(st.size);
    const n = fs.readSync(fd, buf, 0, st.size, 0);
    return buf.subarray(0, n).toString('utf8');
  } catch {
    return null;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

/** The host of a git remote url: https, ssh://, scp-like `git@host:path`, or none (a path). */
export function gitRemoteHost(url: string): string | null {
  const u = url.trim();
  if (!u) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) {
    try {
      const h = new URL(u).hostname.toLowerCase();
      return h || null;
    } catch {
      return null;
    }
  }
  const scp = /^(?:[^@/\s]+@)?([A-Za-z0-9.-]+):(?!\/\/)/.exec(u);
  if (scp && scp[1].includes('.')) return scp[1].toLowerCase();
  return null;
}

/**
 * The config of the repository at or above `dir`: walk up to the nearest
 * `.git` (a directory or a worktree pointer); with `walkUp: false`, only
 * `dir` itself. `own` is the folder of this checkout's own git files (where
 * `config.worktree` lives): `.git` itself, or the worktree's folder under
 * the main repository's `.git/worktrees/`.
 */
function findGitConfig(dir: string, walkUp = true): { text: string; own: string } | null {
  let cur = path.resolve(dir);
  for (let i = 0; i < (walkUp ? 64 : 1); i++) {
    const dotGit = path.join(cur, '.git');
    const direct = readSmallFile(path.join(dotGit, 'config'), 1_000_000);
    if (direct !== null) return { text: direct, own: dotGit };
    const pointer = readSmallFile(dotGit, 4096);
    const m = pointer && /^gitdir:\s*(.+?)\s*$/m.exec(pointer);
    if (m) {
      const own = path.resolve(cur, m[1]);
      let gitDir = own;
      const common = readSmallFile(path.join(gitDir, 'commondir'), 4096);
      if (common !== null) gitDir = path.resolve(gitDir, common.trim());
      const text = readSmallFile(path.join(gitDir, 'config'), 1_000_000);
      return text === null ? null : { text, own };
    }
    const parent = path.dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
  return null;
}

export interface GitConfigRead {
  /** A repository config was found and read. */
  found: boolean;
  remotes: GitRemote[];
  /**
   * The `[remote]` urls do not say where a push from this repository goes:
   * a `[url]` rewrite (insteadOf), an include of another file, a
   * per-worktree config that cannot be read, a `pushRemote`, `pushDefault` or
   * branch `remote` that is not the name of a remote here (git takes a url
   * there too), a remote with its own proxy or helper, or a transport
   * setting (`core.sshCommand`, `http.proxy`).
   */
  rewrites: boolean;
}

const cache = new Map<string, GitConfigRead>();

/** Sections whose presence alone means the remotes are not the whole story. */
const OPAQUE_SECTIONS = new Set(['url', 'include', 'includeif']);
/** `section.key` settings that route a push elsewhere than the remote's url. */
const OPAQUE_KEYS = new Set([
  'core.sshcommand',
  'core.gitproxy',
  'core.worktree',
  'http.proxy',
  'http.sslverify',
  'https.proxy',
  'remote.proxy',
  'remote.vcs',
  'remote.receivepack',
]);

/** The remotes of the repository that contains `dir` (or, with
 *  `walkUp: false`, whose root is `dir`), and whether its config rewrites
 *  where a push goes. Cached per process. Never throws. */
export function readGitConfig(
  dir: string | undefined,
  opts: { walkUp?: boolean } = {}
): GitConfigRead {
  if (!dir) return { found: false, remotes: [], rewrites: false };
  const walkUp = opts.walkUp !== false;
  const key = `${walkUp ? 'up' : 'at'}:${path.resolve(dir)}`;
  const hit = cache.get(key);
  if (hit) return hit;
  const out: GitConfigRead = { found: false, remotes: [], rewrites: false };
  try {
    const found = findGitConfig(path.resolve(dir), walkUp);
    let cfg = found?.text ?? null;
    // `extensions.worktreeConfig`: this checkout's own `config.worktree`
    // counts too, read the same way. Git turns it on for linked worktrees.
    if (found && /^\s*worktreeconfig\s*=\s*(true|yes|on|1)\s*$/im.test(found.text)) {
      const wt = path.join(found.own, 'config.worktree');
      const more = readSmallFile(wt, 1_000_000);
      if (more !== null) cfg = `${found.text}\n${more}`;
      else if (fs.existsSync(wt)) out.rewrites = true; // there, but not readable as a file
    }
    if (cfg !== null) {
      out.found = true;
      let section = '';
      let current: GitRemote | null = null;
      // Remote names a push setting points at, checked once all are read.
      const pointed: string[] = [];
      for (const line of cfg.split(/\r?\n/)) {
        // `[remote "origin"]`, and the older `[remote.origin]`.
        const sec = /^\s*\[\s*([^\]\s."]+)(?:\.([^\]\s"]+)|\s+"([^"]*)")?\s*\]/.exec(line);
        if (sec) {
          section = sec[1].toLowerCase();
          const sub = sec[3] ?? sec[2];
          if (OPAQUE_SECTIONS.has(section)) out.rewrites = true;
          current =
            section === 'remote' && sub ? { name: sub, urls: [], hosts: [], repos: [] } : null;
          if (current) out.remotes.push(current);
          continue;
        }
        if (/^\s*\[/.test(line)) {
          // A section header this reader does not understand.
          out.rewrites = true;
          section = '';
          current = null;
          continue;
        }
        const kv = /^\s*([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*?))?\s*$/.exec(line);
        if (!kv) continue;
        const k = kv[1].toLowerCase();
        const v = (kv[2] ?? '').replace(/^"(.*)"$/, '$1');
        if (OPAQUE_KEYS.has(`${section}.${k}`)) out.rewrites = true;
        if (k === 'pushremote' || k === 'pushdefault' || (section === 'branch' && k === 'remote'))
          pointed.push(v);
        if (current && (k === 'url' || k === 'pushurl') && v) {
          current.urls.push(v);
          const h = gitRemoteHost(v);
          if (h && !current.hosts.includes(`host:${h}`)) current.hosts.push(`host:${h}`);
          const repo = gitRepoPath(v);
          if (repo && !current.repos.includes(repo)) current.repos.push(repo);
        }
      }
      // git reads a url where a remote name is expected; `.` is the
      // repository itself.
      const names = new Set(out.remotes.map((r) => r.name));
      if (pointed.some((v) => v !== '.' && !names.has(v))) out.rewrites = true;
    }
  } catch {
    /* an unreadable repository is no repository */
  }
  cache.set(key, out);
  return out;
}

/** Every remote of the repository that contains `dir` (or, with
 *  `walkUp: false`, whose root is `dir`). Cached per process. */
export function readGitRemotes(
  dir: string | undefined,
  opts: { walkUp?: boolean } = {}
): GitRemote[] {
  return readGitConfig(dir, opts).remotes;
}

/** The `host:` destinations of every remote, for the "known" set. */
export function ownRemoteHosts(dir: string | undefined): Set<string> {
  const s = new Set<string>();
  for (const r of readGitRemotes(dir)) for (const h of r.hosts) s.add(h);
  return s;
}

export function _resetGitRemotesCache(): void {
  cache.clear();
}
