// src/exposure/publish-target.ts
// Where a new pull request or issue really goes, and whether that place is
// the user's own (node9Firewall#593).
//
// `gh pr create` without `--repo` goes where the machine's git settings say,
// and in a fork cloned with `gh` that is the ORIGINAL project, not the
// user's copy. The settings are files, so the answer is known before the
// call runs. Read here, in gh's own order (cli/cli context/context.go
// BaseRepo, context/remote.go remoteNameSortScore, and
// pkg/cmd/factory/remote_resolver.go; the same in v2.45.0 and v2.108.0):
//
//   1. the repository the command names (`-R`, else GH_REPO);
//   2. the saved default: the first remote with `gh-resolved`, `base` for
//      that remote or `owner/name` for another repository;
//   3. with no terminal, the first remote: upstream, github, origin, others.
//
// "Mine" is decided from evidence on this machine, never from the network:
//   - its owner is an account `gh` is logged in with;
//   - the user pushed to a repository of that owner from here (git writes
//     `update by push` in the log of the remote's branch), now or earlier;
//   - it is, or shares its owner with, the `origin` of the project the
//     session was started in.
// A remote called `upstream` is not the user's only because it is there:
// that is the difference from exposure/own.ts, which answers another
// question (is this a place the project already talks to?).
//
// Nothing here runs git or gh, or opens a connection. The account names are
// read from gh's hosts.yml; the token beside them is never kept.
import fs from 'fs';
import os from 'os';
import path from 'path';
import { gitRepoPath, type PublishCreate } from '@node9/policy-engine';
import { repositoryConfig } from '../policy/git-remotes';
import { readSmallFile } from '../utils/read-small-file';
import { NO_REPOSITORY } from '../auth/trusted-projects';
import { resolveRunDir, safeSessionRoot, sessionRootIsHome } from './own';
import { normalizeProject, ownerOf } from './project-name';

/** Where one create goes. */
export interface PublishPlace {
  /** `other`: someone else's project. `unknown`: node9 cannot tell where it goes. */
  state: 'mine' | 'other' | 'unknown';
  /** The repository, `host/owner/name`; absent when unknown. */
  repo?: string;
  /** The command named no repository, so `gh` picks this one. */
  pickedByGh?: boolean;
  /** The user's own copy of that project, when this folder shows one. */
  copy?: string;
  /** Nothing on this machine shows who the user is on GitHub: no login of gh,
   *  no push, no repository here. `other` is then only "not known to be theirs". */
  unproven?: boolean;
  /** The repository the work comes from, or NO_REPOSITORY: half of a trust entry. */
  from: string;
}

export interface PublishContext {
  /** The hook's folder: where the command starts. */
  cwd?: string;
  /** The folder the session was started in, when the agent reports it. */
  sessionRoot?: string;
  home?: string;
  env?: NodeJS.ProcessEnv;
  /** False: write nothing (a forecast). */
  remember?: boolean;
}

interface Remote {
  name: string;
  /** Null: node9 cannot tell what its url names. */
  repo: string | null;
  /** `gh-resolved`: `base` or `owner/name`. */
  resolved?: string;
}

interface Checkout {
  commonDir: string;
  remotes: Remote[];
  /** An address as git contacts it, after `url.<base>.insteadOf`. */
  rewritten: (url: string) => string;
  pushed?: Set<string>;
}

const DEFAULT_HOST = 'github.com';
const MAX_CHECKOUTS = 50;
const MAX_CHILDREN = 500;
const MAX_LOG_FILES = 200;
const MAX_LOG_BYTES = 512 * 1024;
const MAX_OWNERS = 200;
/** One evaluation reads a checkout once; the gateway process lives longer. */
const CACHE_MS = 2_000;

let cache: { at: number; checkouts: Map<string, Checkout | null> } | null = null;
export function _resetPublishTargetCache(): void {
  cache = null;
}

// ── git and gh settings ─────────────────────────────────────────────────────

/**
 * The host ssh connects to for `host`: its `HostName` in ~/.ssh/config, or
 * `host` itself. Null when the config holds something not read here (an
 * include, a `Match`, a pattern) that may name another one.
 */
function sshHost(host: string, home: string): string | null {
  const text = readSmallFile(path.join(home, '.ssh', 'config'), 256 * 1024);
  let applies = false;
  let unsure = false;
  let name = host.toLowerCase();
  for (const line of (text ?? '').split(/\r?\n/)) {
    const m = /^\s*([A-Za-z]+)(?:\s*=\s*|\s+)(.+?)\s*$/.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    if (key === 'include') unsure = true;
    else if (key === 'match') applies = unsure = true;
    else if (key === 'host') {
      const patterns = m[2].split(/\s+/);
      applies = patterns.some((h) => h.toLowerCase() === host.toLowerCase());
      if (!applies && patterns.some((h) => /[*?]/.test(h) && h !== '*')) unsure = true;
    } else if (key === 'hostname' && applies) {
      name = m[2].toLowerCase();
      unsure = false;
      break;
    }
  }
  // A host everybody spells out needs no config to be what it says.
  if (unsure && name !== DEFAULT_HOST) return null;
  // `HostName %h.example.com`: ssh fills it in, this reader does not.
  if (name.includes('%')) return null;
  return name === 'ssh.github.com' ? DEFAULT_HOST : name;
}

/** What a remote's url is to gh: a repository, or null for none at all (a
 *  local path, a url it cannot read), or undefined when node9 cannot tell. */
function repoOfUrl(url: string, home: string): string | null | undefined {
  if (/^(?:\/|\.\.?\/|~|file:\/\/|[A-Za-z]:[\\/])/i.test(url)) return null;
  const ssh =
    /^ssh:\/\/(?:[^@/]+@)?([^/:]+)(?::\d+)?\/(.+)$/i.exec(url) ??
    (/:\/\//.test(url) ? null : /^(?:[^@/\s]+@)?([^/:\s]+):(.+)$/.exec(url));
  let repo: string | null;
  if (ssh) {
    const host = sshHost(ssh[1], home);
    if (host === null) return undefined;
    // Walked by hand: `/\/+$/` takes quadratic time on a long run of slashes.
    let [from, to] = [0, ssh[2].length];
    while (from < to && ssh[2][from] === '/') from++;
    while (to > from && ssh[2][to - 1] === '/') to--;
    repo = normalizeProject(`${host}/${ssh[2].slice(from, to)}`);
  } else repo = gitRepoPath(url);
  if (repo === null) return null;
  const named = repo.replace(/^www\./, '');
  return normalizeProject(named);
}

function readCheckout(dir: string, home: string): Checkout | null {
  const now = Date.now();
  if (!cache || now - cache.at > CACHE_MS) cache = { at: now, checkouts: new Map() };
  const key = `${home}\0${dir}`;
  const hit = cache.checkouts.get(key);
  if (hit !== undefined) return hit;
  const cfg = repositoryConfig(dir);
  let out: Checkout | null = null;
  if (cfg !== null) {
    const rewrites = cfg.entries.filter(
      (e) => e.section === 'url' && e.key === 'insteadof' && e.subsection !== null && e.value
    );
    /** git applies one rewrite, the longest that matches. */
    const rewritten = (url: string): string => {
      let best: (typeof rewrites)[number] | null = null;
      for (const r of rewrites)
        if (url.startsWith(r.value) && (best === null || r.value.length > best.value.length))
          best = r;
      return best === null ? url : (best.subsection as string) + url.slice(best.value.length);
    };
    const names = new Map<string, Remote | null>();
    for (const e of cfg.entries) {
      if (e.section !== 'remote' || e.subsection === null || e.key !== 'url' || !e.value) continue;
      // gh reads the fetch url, the first one.
      if (names.has(e.subsection)) continue;
      names.set(e.subsection, null);
      const repo = repoOfUrl(rewritten(e.value), home);
      if (repo !== null) names.set(e.subsection, { name: e.subsection, repo: repo ?? null });
    }
    for (const e of cfg.entries) {
      if (e.section !== 'remote' || e.subsection === null || e.key !== 'gh-resolved') continue;
      const r = names.get(e.subsection);
      if (r && e.value) r.resolved = e.value;
    }
    out = {
      commonDir: cfg.commonDir,
      rewritten,
      remotes: [...names.values()].filter((r): r is Remote => r !== null),
    };
  }
  cache.checkouts.set(key, out);
  return out;
}

/** The hosts and account names of gh's own login file. */
function ghLogins(env: NodeJS.ProcessEnv, home: string): { hosts: string[]; users: Set<string> } {
  const dir =
    env.GH_CONFIG_DIR ||
    (env.XDG_CONFIG_HOME ? path.join(env.XDG_CONFIG_HOME, 'gh') : path.join(home, '.config', 'gh'));
  const text = readSmallFile(path.join(dir, 'hosts.yml'), 64 * 1024);
  const hosts: string[] = [];
  const users = new Set<string>();
  let inUsers = -1;
  for (const line of (text ?? '').split(/\r?\n/)) {
    const m = /^(\s*)(['"]?)([A-Za-z0-9][\w.-]*)\2\s*:\s*(.*?)\s*$/.exec(line);
    if (!m) continue;
    const indent = m[1].length;
    const key = m[3];
    if (indent === 0) {
      hosts.push(key.toLowerCase());
      inUsers = -1;
      continue;
    }
    const host = hosts[hosts.length - 1];
    if (host === undefined) continue;
    if (inUsers >= 0 && indent <= inUsers) inUsers = -1;
    // Only these two keys are looked at; the token's line is passed over.
    if (key === 'users') inUsers = indent;
    else if (key === 'user' && inUsers < 0 && m[4])
      users.add(`${host}/${m[4].replace(/^['"]|['"]$/g, '')}`.toLowerCase());
    else if (inUsers >= 0 && m[4] === '') users.add(`${host}/${key}`.toLowerCase());
  }
  return { hosts, users };
}

function remoteRank(name: string): number {
  const n = name.toLowerCase();
  return n === 'upstream' ? 3 : n === 'github' ? 2 : n === 'origin' ? 1 : 0;
}

/** The repository `gh` picks in this checkout with no terminal, or null when
 *  that cannot be told. */
function ghPick(checkout: Checkout, hosts: string[], hostEnv: string | undefined): string | null {
  const known = new Set([...hosts, DEFAULT_HOST]);
  let remotes = [...checkout.remotes].sort((a, b) => remoteRank(b.name) - remoteRank(a.name));
  // A remote node9 cannot read stays: where it would be the one picked, the
  // answer is unknown.
  remotes = remotes.filter(
    (r) => r.repo === null || known.has(r.repo.split('/')[0]) || r.repo.startsWith(`${hostEnv}/`)
  );
  const defaultHost = hostEnv ?? (hosts.length === 1 ? hosts[0] : undefined);
  if (defaultHost !== undefined) {
    const on = remotes.filter((r) => r.repo === null || r.repo.startsWith(`${defaultHost}/`));
    if (hostEnv !== undefined || on.some((r) => r.repo !== null)) remotes = on;
  }
  const saved = remotes.find((r) => r.resolved);
  if (saved) {
    if (saved.repo === null) return null;
    if (saved.resolved === 'base') return saved.repo;
    const named = /^(?:([^/]+)\/)?([^/]+)\/([^/]+)$/.exec(saved.resolved as string);
    return named ? `${saved.repo.split('/')[0]}/${named[2]}/${named[3]}`.toLowerCase() : null;
  }
  const first = remotes[0];
  if (!first) return null;
  // gh's sort does not say which of two equal remotes comes first.
  const tied = remotes.filter((r) => remoteRank(r.name) === remoteRank(first.name));
  return tied.every((r) => r.repo === first.repo) ? first.repo : null;
}

// ── Whose is it ─────────────────────────────────────────────────────────────

/** Did a push from this machine reach the remote `name` of this repository? */
function pushedTo(commonDir: string, name: string): boolean {
  const stack = [path.join(commonDir, 'logs', 'refs', 'remotes', ...name.split('/'))];
  let files = 0;
  while (stack.length > 0 && files < MAX_LOG_FILES) {
    const dir = stack.pop() as string;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) stack.push(p);
      else if (e.isFile() && files++ < MAX_LOG_FILES) {
        const text = readSmallFile(p, MAX_LOG_BYTES);
        if (text !== null && /\tupdate by push\r?$/m.test(text)) return true;
      }
    }
  }
  return false;
}

/**
 * Did the remote `name` have another address when this repository was cloned?
 * The log of a push names the remote and not the address, so after `git remote
 * set-url` it says nothing about the repository the remote names now. git
 * writes the first address in the log (`clone: from <url>`), as it was typed.
 */
function clonedFromElsewhere(c: Checkout, r: Remote, home: string): boolean {
  const file = path.join(c.commonDir, 'logs', 'refs', 'remotes', ...r.name.split('/'), 'HEAD');
  const m = /\tclone: from (.+?)\r?$/m.exec(readSmallFile(file, MAX_LOG_BYTES) ?? '');
  if (!m || r.repo === null) return false;
  const was = repoOfUrl(c.rewritten(m[1]), home);
  return was === null || (was !== undefined && ownerOf(was) !== ownerOf(r.repo));
}

/** The owners this checkout shows a push to. */
function pushedOwners(c: Checkout, home: string): Set<string> {
  if (!c.pushed) {
    c.pushed = new Set();
    for (const r of c.remotes)
      if (
        r.repo !== null &&
        !c.pushed.has(ownerOf(r.repo)) &&
        !clonedFromElsewhere(c, r, home) &&
        pushedTo(c.commonDir, r.name)
      )
        c.pushed.add(ownerOf(r.repo));
  }
  return c.pushed;
}

function ownersFile(home: string): string {
  return path.join(home, '.node9', 'pushed-owners.json');
}

/** Owners the user pushed to in an earlier session, so a session in an empty
 *  folder or a deleted worktree still knows them. */
function rememberedOwners(home: string): Set<string> {
  try {
    const text = readSmallFile(ownersFile(home), 256 * 1024, { noFollow: true });
    const raw = text === null ? null : (JSON.parse(text) as { owners?: unknown });
    return new Set(
      Array.isArray(raw?.owners) ? raw.owners.filter((o): o is string => typeof o === 'string') : []
    );
  } catch {
    return new Set();
  }
}

function rememberOwners(home: string, known: Set<string>, found: Set<string>): void {
  const fresh = [...found].filter((o) => !known.has(o));
  if (fresh.length === 0) return;
  try {
    const file = ownersFile(home);
    // Only into the folder node9 already has: this is a hint, not a record.
    if (!fs.lstatSync(path.dirname(file)).isDirectory()) return;
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ owners: [...known, ...fresh].slice(-MAX_OWNERS) }), {
      mode: 0o600,
    });
    fs.renameSync(tmp, file);
  } catch {
    /* not remembered: the next look at the checkout finds it again */
  }
}

/**
 * After a `git push` that ran in `dir`: keep the owner it reached. The next
 * session may start in a folder that shows nothing about the user.
 */
export function rememberPush(dir: string | undefined, home: string = os.homedir()): void {
  try {
    const c = dir === undefined || !path.isAbsolute(dir) ? null : readCheckout(dir, home);
    if (c) rememberOwners(home, rememberedOwners(home), pushedOwners(c, home));
  } catch {
    /* a hint: the check looks at the checkout itself when it needs to */
  }
}

/** The checkouts directly inside the session's folder. */
function childCheckouts(root: string, home: string): Checkout[] {
  const out: Checkout[] = [];
  try {
    const names = fs
      .readdirSync(root, { withFileTypes: true })
      .filter((d) => d.isDirectory() && d.name !== 'node_modules')
      .map((d) => d.name)
      .sort()
      .slice(0, MAX_CHILDREN);
    for (const name of names) {
      if (out.length >= MAX_CHECKOUTS) break;
      const dir = path.join(root, name);
      if (!fs.existsSync(path.join(dir, '.git'))) continue;
      const c = readCheckout(dir, home);
      if (c) out.push(c);
    }
  } catch {
    /* an unreadable folder shows what was read so far */
  }
  return out;
}

const originOf = (c: Checkout | null): string | null =>
  c?.remotes.find((r) => r.name === 'origin')?.repo ?? null;

/** The repository of `dir`'s `origin`, or null. */
export function originRepo(dir: string, home: string = os.homedir()): string | null {
  return originOf(readCheckout(dir, home));
}

/** The server a `gh` call reaches when nothing names one: GH_HOST, or the only
 *  one gh is logged in to, or github.com. */
export function defaultGhHost(env: NodeJS.ProcessEnv, home: string): string {
  if (env.GH_HOST) return env.GH_HOST.toLowerCase();
  const { hosts } = ghLogins(env, home);
  return hosts.length === 1 ? hosts[0].toLowerCase() : DEFAULT_HOST;
}

/** Where `create` goes and whose place it is. Never throws. */
export function publishPlace(create: PublishCreate, ctx: PublishContext): PublishPlace {
  try {
    return judge(create, ctx);
  } catch {
    return { state: 'unknown', from: NO_REPOSITORY };
  }
}

function judge(create: PublishCreate, ctx: PublishContext): PublishPlace {
  const home = ctx.home ?? os.homedir();
  const env = ctx.env ?? process.env;
  const logins = ghLogins(env, home);

  const runDir = create.dirs === null ? null : resolveRunDir(ctx.cwd, create.dirs, home);
  const here = runDir === null ? null : readCheckout(runDir, home);
  // The project the session was started in. With nothing reported it is the
  // hook's folder; a session started in the home folder has no project.
  const root =
    ctx.sessionRoot === undefined
      ? (ctx.cwd ?? null)
      : safeSessionRoot(ctx.sessionRoot, home) !== null && !sessionRootIsHome(ctx.sessionRoot, home)
        ? ctx.sessionRoot
        : null;
  const project = root === null || !path.isAbsolute(root) ? null : readCheckout(root, home);
  const from = originOf(project) ?? originOf(here) ?? NO_REPOSITORY;

  let repo: string | null;
  let pickedByGh = false;
  if (create.repo !== undefined) repo = create.repo;
  else {
    // The agent's shell has the environment the hook has, unless the command
    // clears it.
    const ghRepo = create.noEnvRepo ? undefined : env.GH_REPO;
    const hostEnv = (create.host ?? env.GH_HOST)?.toLowerCase() || undefined;
    const envRepo = ghRepo ? /^(?:([^/]+)\/)?([^/]+)\/([^/]+)$/.exec(ghRepo) : null;
    pickedByGh = true;
    if (ghRepo)
      repo = envRepo
        ? `${envRepo[1] ?? hostEnv ?? DEFAULT_HOST}/${envRepo[2]}/${envRepo[3]}`.toLowerCase()
        : null;
    else repo = here === null ? null : ghPick(here, logins.hosts, hostEnv);
  }
  // The name is shown to the user inside a command to copy: only what a
  // repository can be called gets there.
  repo = repo === null ? null : normalizeProject(repo);
  if (repo === null) return { state: 'unknown', from };

  const remembered = rememberedOwners(home);
  const pushed = new Set<string>();
  const look = (c: Checkout | null): void => {
    if (c) for (const o of pushedOwners(c, home)) pushed.add(o);
  };
  look(here);
  if (project !== here) look(project);
  const proven = (owner: string): boolean =>
    logins.users.has(owner) || remembered.has(owner) || pushed.has(owner);

  const owner = ownerOf(repo);
  let mine = proven(owner);
  if (!mine && root !== null && ctx.sessionRoot !== undefined && project === null) {
    // The session's folder holds several checkouts and is none itself.
    for (const c of childCheckouts(root, home)) {
      look(c);
      if (pushed.has(owner)) break;
    }
    mine = pushed.has(owner);
  }
  if (!mine) {
    // The project's `origin`, unless this checkout shows that the user's
    // copy is another remote: then `origin` is the original.
    const origin = originOf(project);
    const copyElsewhere = (project?.remotes ?? []).some(
      (r) => r.name !== 'origin' && r.repo !== null && proven(ownerOf(r.repo))
    );
    mine = origin !== null && ownerOf(origin) === owner && !copyElsewhere;
  }
  // `origin` is the only remote here, so the branch of this pull request has to
  // be pushed there first: only somebody who may write to it can open it.
  if (!mine && create.ownBranch && here?.remotes.length === 1) mine = originOf(here) === repo;
  if (ctx.remember !== false) rememberOwners(home, remembered, pushed);
  if (mine) return { state: 'mine', repo, pickedByGh, from };

  // The user's copy, where this folder relates the two: a remote beside the
  // destination, or a project of the same name.
  const name = repo.split('/')[2];
  const around = here?.remotes.some((r) => r.repo === repo) ? here : project;
  const others = (around?.remotes ?? []).filter((r) => r.repo !== null && r.repo !== repo);
  const related = (r: Remote): boolean =>
    around!.remotes.some((x) => x.repo === repo) || r.repo!.split('/')[2] === name;
  const copy =
    others.find((r) => proven(ownerOf(r.repo!)) && related(r)) ??
    others.find((r) => r.name === 'origin' && related(r));
  const unproven =
    logins.users.size === 0 &&
    remembered.size === 0 &&
    pushed.size === 0 &&
    originOf(project) === null &&
    originOf(here) === null;
  return {
    state: 'other',
    repo,
    pickedByGh,
    ...(unproven && { unproven }),
    // A clone of the original with the user's copy as another remote: the
    // work comes from the copy.
    from: from === repo && copy?.repo ? copy.repo : from,
    ...(copy && { copy: copy.repo as string }),
  };
}
