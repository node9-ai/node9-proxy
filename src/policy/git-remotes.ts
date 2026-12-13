// src/policy/git-remotes.ts
// The URLs a git call contacts, read from the repository's configuration
// text, for the egress policy (PolicyHostHooks.gitRemoteUrls).
//
// `git push backup --all` names no host: the URL is `remote.backup.url` in
// the repository's config, perhaps rewritten by `url.<base>.insteadOf`. The
// engine hands over what the call names (remote names, every remote, the
// branch's remote, URL operands) and where it runs; this module answers.
//
// It READS TEXT ONLY. It never runs git or anything else from the
// repository: a hook that ran `git config` in an agent's repository would run
// whatever that repository's config tells git to run. Every file is read
// through one descriptor, capped, and only when it is a regular file.
//
// Where git would pick one value and this reader cannot be sure which, it
// answers with all of them (every url and pushurl of a remote, every
// matching insteadOf rewrite and the URL as written, a conditional include
// followed without evaluating its condition). A URL too many is judged by the
// same allowlist the right one is; a URL too few is a host never judged.

import fs from 'fs';
import os from 'os';
import path from 'path';
import type { GitRemoteQuery } from '@node9/policy-engine';
import { isGitUrlShaped } from '@node9/policy-engine';
import { readSmallFile } from '../utils/read-small-file';
import { forecastRun } from '../auth/forecast-context';

/** The most one config file is read for; a real one is a few kB. */
const MAX_CONFIG_BYTES = 1024 * 1024;
/** The most config files one answer reads, includes counted. */
const MAX_CONFIG_FILES = 32;
/** How deep `include.path` is followed (git's own limit is 10). */
const MAX_INCLUDE_DEPTH = 10;
/** The most directories walked up looking for the repository. */
const MAX_WALK_UP = 64;

/** One `key = value` of a config file, names as git compares them. */
export interface ConfigEntry {
  /** Lowercased section (`remote`, `url`, `branch`). */
  section: string;
  /** The subsection as written (`backup`, `https://host/`), or null. */
  subsection: string | null;
  /** Lowercased key (`url`, `pushurl`, `insteadof`). */
  key: string;
  /** The value, unquoted and unescaped; 'true' for a bare key. */
  value: string;
}

/**
 * Parse git config text (git-config(1), "CONFIGURATION FILE"): sections
 * `[section]`, `[section "subsection"]` and the old `[section.subsection]`,
 * `key = value` with quotes, escapes, comments and line continuations, a
 * bare key as true. Lines that do not parse are skipped.
 */
export function parseGitConfig(text: string): ConfigEntry[] {
  const out: ConfigEntry[] = [];
  let section: string | null = null;
  let subsection: string | null = null;
  const src = text.replace(/^﻿/, '');
  let i = 0;
  const n = src.length;
  const skipBlank = (): void => {
    while (i < n && (src[i] === ' ' || src[i] === '\t' || src[i] === '\r')) i++;
  };
  const skipLine = (): void => {
    while (i < n && src[i] !== '\n') i++;
    i++;
  };
  while (i < n) {
    skipBlank();
    if (i >= n) break;
    const c = src[i];
    if (c === '\n') {
      i++;
      continue;
    }
    if (c === '#' || c === ';') {
      skipLine();
      continue;
    }
    if (c === '[') {
      const close = src.indexOf(']', i);
      const eol = src.indexOf('\n', i);
      if (close < 0 || (eol >= 0 && eol < close)) {
        section = null;
        skipLine();
        continue;
      }
      // A quoted subsection may hold `]`: read it char by char.
      const header = readHeader(src, i + 1);
      if (!header) {
        section = null;
        skipLine();
        continue;
      }
      section = header.section;
      subsection = header.subsection;
      i = header.end;
      continue; // a key may follow on the same line
    }
    // key [= value]
    const km = /^[A-Za-z][A-Za-z0-9-]*/.exec(src.slice(i, i + 256));
    if (!km || section === null) {
      skipLine();
      continue;
    }
    const key = km[0].toLowerCase();
    i += km[0].length;
    skipBlank();
    if (i >= n || src[i] === '\n' || src[i] === '#' || src[i] === ';') {
      out.push({ section, subsection, key, value: 'true' });
      skipLine();
      continue;
    }
    if (src[i] !== '=') {
      skipLine();
      continue;
    }
    i++;
    const { value, end } = readValue(src, i);
    i = end;
    out.push({ section, subsection, key, value });
  }
  return out;
}

function readHeader(
  src: string,
  start: number
): { section: string; subsection: string | null; end: number } | null {
  let i = start;
  let name = '';
  while (i < src.length && /[A-Za-z0-9.-]/.test(src[i])) name += src[i++];
  if (!name) return null;
  while (src[i] === ' ' || src[i] === '\t') i++;
  if (src[i] === ']') {
    const dot = name.indexOf('.');
    // `[section.subsection]`: the old form, subsection lowercased.
    if (dot > 0) {
      return {
        section: name.slice(0, dot).toLowerCase(),
        subsection: name.slice(dot + 1).toLowerCase(),
        end: i + 1,
      };
    }
    return { section: name.toLowerCase(), subsection: null, end: i + 1 };
  }
  if (src[i] !== '"') return null;
  i++;
  let sub = '';
  while (i < src.length && src[i] !== '"') {
    if (src[i] === '\n') return null;
    if (src[i] === '\\' && i + 1 < src.length) i++;
    sub += src[i++];
  }
  if (src[i] !== '"') return null;
  i++;
  while (src[i] === ' ' || src[i] === '\t') i++;
  if (src[i] !== ']') return null;
  return { section: name.toLowerCase(), subsection: sub, end: i + 1 };
}

function readValue(src: string, start: number): { value: string; end: number } {
  let i = start;
  let out = '';
  let pendingSpace = '';
  let quoted = false;
  let begun = false;
  while (i < src.length) {
    const c = src[i];
    if (c === '\n') {
      if (!quoted) break;
      break; // an unterminated quote ends at the line, as git rejects it
    }
    if (!quoted && (c === '#' || c === ';')) {
      while (i < src.length && src[i] !== '\n') i++;
      break;
    }
    if (c === '\\') {
      const d = src[i + 1];
      if (d === '\n') {
        i += 2; // continuation
        continue;
      }
      if (d === '\r' && src[i + 2] === '\n') {
        i += 3;
        continue;
      }
      const esc: Record<string, string> = { n: '\n', t: '\t', b: '\b', '"': '"', '\\': '\\' };
      out += pendingSpace + (d !== undefined && d in esc ? esc[d] : (d ?? ''));
      pendingSpace = '';
      begun = true;
      i += 2;
      continue;
    }
    if (c === '"') {
      quoted = !quoted;
      out += pendingSpace;
      pendingSpace = '';
      begun = true;
      i++;
      continue;
    }
    if (!quoted && (c === ' ' || c === '\t' || c === '\r')) {
      if (begun) pendingSpace += c === '\r' ? '' : c;
      i++;
      continue;
    }
    out += pendingSpace + c;
    pendingSpace = '';
    begun = true;
    i++;
  }
  if (src[i] === '\n') i++;
  return { value: out, end: i };
}

function expandHome(p: string): string {
  if (p === '~') return os.homedir();
  if (p.startsWith('~/')) return path.join(os.homedir(), p.slice(2));
  return p;
}

/** The directory the call runs in: the host's cwd, then each entered directory. */
function callDirectory(cwd: string, dirs: readonly string[]): string {
  let dir = cwd;
  for (const d of dirs) {
    const e = expandHome(d);
    dir = path.isAbsolute(e) ? e : path.resolve(dir, e);
  }
  return dir;
}

function isDir(p: string): boolean {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
}

/** `gitdir: <path>` of a `.git` file (a linked worktree or a submodule). */
function gitFileTarget(file: string): string | null {
  const text = readSmallFile(file, 4096);
  if (text === null) return null;
  const m = /^gitdir:\s*(.+?)\s*$/m.exec(text);
  if (!m) return null;
  return path.resolve(path.dirname(file), m[1]);
}

/** The git directory of the repository `dir` is in, as git discovers it, or null. */
export function findGitDir(dir: string): string | null {
  let p = dir;
  for (let k = 0; k < MAX_WALK_UP; k++) {
    const dotGit = path.join(p, '.git');
    let st: fs.Stats | null = null;
    try {
      st = fs.statSync(dotGit);
    } catch {
      st = null;
    }
    if (st?.isDirectory()) return dotGit;
    if (st?.isFile()) return gitFileTarget(dotGit);
    // A bare repository: the directory itself.
    if (
      isDir(path.join(p, 'objects')) &&
      isDir(path.join(p, 'refs')) &&
      fs.existsSync(path.join(p, 'HEAD'))
    )
      return p;
    const up = path.dirname(p);
    if (up === p) return null;
    p = up;
  }
  return null;
}

/** The shared directory of a linked worktree (`commondir`), else the git dir itself. */
function commonDir(gitDir: string): string {
  const text = readSmallFile(path.join(gitDir, 'commondir'), 4096);
  const rel = text?.trim();
  return rel ? path.resolve(gitDir, rel) : gitDir;
}

const isIncludePath = (e: ConfigEntry): boolean =>
  e.key === 'path' && (e.section === 'include' || e.section === 'includeif');

/**
 * Every entry of the config files git reads for this call, includes
 * followed, then the call's own pairs. The files the hook's environment
 * names AND the ones the call's own variables name (`HOME=/tmp/h git ...`,
 * `GIT_CONFIG_GLOBAL=...`) are both read: which one git uses depends on the
 * call, and reading both cannot miss either.
 */
function readConfigEntries(gitDir: string | null, dir: string, q: GitRemoteQuery): ConfigEntry[] {
  const entries: ConfigEntry[] = [];
  const seen = new Set<string>();
  let files = 0;
  const resolveFrom = (base: string, p: string): string => {
    const target = expandHome(p);
    return path.isAbsolute(target) ? target : path.resolve(base, target);
  };
  const readFile = (file: string, depth: number): void => {
    if (files >= MAX_CONFIG_FILES || depth > MAX_INCLUDE_DEPTH || seen.has(file)) return;
    seen.add(file);
    const text = readSmallFile(file, MAX_CONFIG_BYTES);
    if (text === null) return;
    files++;
    for (const e of parseGitConfig(text)) {
      entries.push(e);
      // `include.path` and `includeIf.<condition>.path`: the condition is not
      // evaluated, so a conditional include is read as if it applied.
      if (isIncludePath(e)) readFile(resolveFrom(path.dirname(file), e.value), depth + 1);
    }
  };
  const env = q.configEnv ?? {};
  const homes = [os.homedir(), env.HOME].filter((h): h is string => !!h && path.isAbsolute(h));
  const xdgs = [process.env.XDG_CONFIG_HOME, env.XDG_CONFIG_HOME].filter(
    (x): x is string => !!x && path.isAbsolute(x)
  );
  readFile('/etc/gitconfig', 0);
  if (env.GIT_CONFIG_SYSTEM) readFile(resolveFrom(dir, env.GIT_CONFIG_SYSTEM), 0);
  for (const x of xdgs) readFile(path.join(x, 'git', 'config'), 0);
  for (const h of homes) {
    readFile(path.join(h, '.config', 'git', 'config'), 0);
    readFile(path.join(h, '.gitconfig'), 0);
  }
  if (env.GIT_CONFIG_GLOBAL) readFile(resolveFrom(dir, env.GIT_CONFIG_GLOBAL), 0);
  if (gitDir) {
    const common = commonDir(gitDir);
    readFile(path.join(common, 'config'), 0);
    readFile(path.join(gitDir, 'config.worktree'), 0);
  }
  // The call's own pairs come last; `-c include.path=<file>` is followed,
  // relative to where the call runs.
  for (const [k, v] of q.config) {
    const e = entryFromPair(k, v);
    if (!e) continue;
    entries.push(e);
    if (isIncludePath(e)) readFile(resolveFrom(dir, e.value), 1);
  }
  return entries;
}

/** A `-c key=value` pair as a config entry: section and key lowercased, the middle kept. */
function entryFromPair(key: string, value: string): ConfigEntry | null {
  const first = key.indexOf('.');
  const last = key.lastIndexOf('.');
  if (first <= 0 || last === key.length - 1) return null;
  return {
    section: key.slice(0, first).toLowerCase(),
    subsection: last > first ? key.slice(first + 1, last) : null,
    key: key.slice(last + 1).toLowerCase(),
    value,
  };
}

/** The current branch, from HEAD (`ref: refs/heads/<b>`), or null when detached. */
function currentBranch(gitDir: string | null): string | null {
  if (!gitDir) return null;
  const head = readSmallFile(path.join(gitDir, 'HEAD'), 4096);
  const m = head ? /^ref:\s*refs\/heads\/(.+?)\s*$/m.exec(head) : null;
  return m ? m[1] : null;
}

/**
 * Answer an egress query: the URLs the call contacts. `cwd` is the host's
 * working directory for the call (the hook payload's, validated absolute).
 * Null when nothing can be read (a forecast, a relative cwd): the engine then
 * judges the URLs written in the command alone.
 */
export function gitRemoteUrls(q: GitRemoteQuery, cwd: string): string[] | null {
  if (forecastRun()) return null;
  if (!path.isAbsolute(cwd)) return null;
  // No catch here: every read below already answers null on failure, and a
  // throw from a fault reaches the hook's own error handling instead of
  // quietly leaving the remote unjudged.
  const dir = callDirectory(cwd, q.dirs);
  // Looked up for a URL operand too: a repository's own
  // `url.<base>.insteadOf` rewrites `git push <url>` run inside it.
  const gitDir = q.gitDir ? path.resolve(dir, expandHome(q.gitDir)) : findGitDir(dir);
  const entries = readConfigEntries(gitDir, dir, q);

  const same = (a: string | null, b: string): boolean =>
    a !== null && a.toLowerCase() === b.toLowerCase();
  const remoteNames = (): string[] => [
    ...new Set(
      entries
        .filter(
          (e) =>
            e.section === 'remote' &&
            e.subsection !== null &&
            (e.key === 'url' || e.key === 'pushurl')
        )
        .map((e) => e.subsection as string)
    ),
  ];
  const valuesOf = (section: string, sub: string | null, key: string): string[] =>
    entries
      .filter(
        (e) =>
          e.section === section &&
          e.key === key &&
          (sub === null ? e.subsection === null : same(e.subsection, sub))
      )
      .map((e) => e.value);
  const lastOf = (section: string, sub: string | null, key: string): string | undefined => {
    const v = valuesOf(section, sub, key);
    return v.length > 0 ? v[v.length - 1] : undefined;
  };

  /** The URL as written plus every insteadOf rewrite that matches it. */
  const rewrites = (url: string): string[] => {
    const out = [url];
    for (const e of entries) {
      if (e.section !== 'url' || e.subsection === null) continue;
      if (e.key !== 'insteadof' && !(q.push && e.key === 'pushinsteadof')) continue;
      if (e.value && url.startsWith(e.value)) out.push(e.subsection + url.slice(e.value.length));
    }
    return out;
  };

  const urls: string[] = [];
  const addRemote = (name: string): void => {
    const keys = q.push ? ['url', 'pushurl'] : ['url'];
    const found = keys.flatMap((k) => valuesOf('remote', name, k));
    if (found.length > 0) {
      for (const u of found) urls.push(...rewrites(u));
      return;
    }
    // `remotes.<group>`: a named group of remotes (`git fetch <group>`).
    const group = valuesOf('remotes', null, name.toLowerCase());
    for (const g of group) {
      for (const member of g.split(/\s+/).filter(Boolean)) {
        for (const k of keys)
          for (const u of valuesOf('remote', member, k)) urls.push(...rewrites(u));
      }
    }
  };

  for (const u of q.urls) urls.push(...rewrites(u));
  for (const name of q.names) addRemote(name);
  if (q.all) for (const name of remoteNames()) addRemote(name);
  if (q.upstream) {
    const branch = currentBranch(gitDir);
    const chosen =
      (branch !== null && q.push ? lastOf('branch', branch, 'pushremote') : undefined) ??
      (q.push ? lastOf('remote', null, 'pushdefault') : undefined) ??
      (branch !== null ? lastOf('branch', branch, 'remote') : undefined) ??
      'origin';
    if (chosen !== '.') {
      if (isGitUrlShaped(chosen)) urls.push(...rewrites(chosen));
      else {
        const before = urls.length;
        addRemote(chosen);
        // No such remote: with exactly one remote configured, that is the one
        // a bare `git push` / `git fetch` may reach.
        const names = remoteNames();
        if (urls.length === before && names.length === 1) addRemote(names[0]);
      }
    }
  }
  return [...new Set(urls)];
}
