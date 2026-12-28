// src/ci-check/fetch.ts
// Fetch the agent-surface files of a repo — either a GitHub URL (via the
// Contents API, no clone) or a local path. CONFIG ONLY: we fetch a fixed set of
// config files, never source, and never execute anything. Every network failure
// degrades to a note (fail-open) so a rate-limit or missing dir never throws.

import fs from 'fs';
import path from 'path';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createGunzip } from 'node:zlib';
import { Writable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { request } from 'undici';
import { trimTrailingSlashes } from '@node9/policy-engine';
import { TarReader, TarError } from './tar';
import { INCOMPLETE, NETWORK_NOTE, RATE_LIMIT_NOTE } from './incomplete';
import type { RepoTree, RepoFile, UnfollowedLink } from './types';
import { routeOf, type Route, ISSUE_FORM_RE } from './route';
import {
  CURSOR_RULE_RE,
  GEMINI_SETTINGS_RE,
  isStartupScript,
  LARGE_STARTUP_SCRIPT,
  triggerScriptsOf,
} from './startup';
import {
  isPluginHooksFile,
  isPluginManifest,
  pluginHookScriptsOf,
  pluginRootsOf,
} from './plugin-hooks';
import {
  isInstructionFile,
  isSkillManifest,
  isSkillSupportFile,
  skillDirsOf,
  appSkillDirsOf,
  isHookScript,
  isSkillScript,
  isAppDoc,
  namedScripts,
  SCRIPT_EXT_RE,
  skillDirAbove,
  skillMdDir,
} from './instructions';
import { readGitRemotes } from '../utils/git-remotes';
import { agentJobEnvironmentNames, promptFilePathsOf } from './workflows';

// gh-CLI token is resolved at most once per process (spawning gh is expensive).
let cachedGhToken: string | null | undefined;

/** A GitHub token to lift the 60/hr unauthenticated limit to 5000/hr. Prefers an
 *  explicit env var; otherwise falls back to the `gh` CLI's stored credentials so
 *  a developer with `gh auth login` gets working scans with zero setup. The token
 *  is read via execFileSync (args array, NO shell) and is NEVER logged or put in
 *  an error/command string. */
export function resolveGitHubToken(): string | undefined {
  const env = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (env) return env;
  if (cachedGhToken === undefined) {
    try {
      cachedGhToken =
        execFileSync('gh', ['auth', 'token'], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
          timeout: 3000,
        }).trim() || null;
    } catch {
      cachedGhToken = null; // gh missing / not authed → stay unauthenticated
    }
  }
  return cachedGhToken ?? undefined;
}

/** The committed files that make up the agent-security surface. Fixed list —
 *  we never fetch arbitrary repo content. Workflows are enumerated separately. */
export const SURFACE_FILES = [
  // The team's suppressions. Root only; parsed by scanTree, never routed to an analyzer.
  '.node9-ignore.json',
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.mcp.json',
  '.cursor/mcp.json',
  '.vscode/mcp.json',
  // A9: tasks that run when the folder is opened (the worm's VS Code trigger).
  '.vscode/tasks.json',
  '.kiro/settings/mcp.json',
  '.gemini/settings.json',
  'opencode.json',
  '.opencode/config.json',
  '.codex/config.toml',
  // CI-6: agent instruction files (auto-loaded into the agent's system prompt).
  'CLAUDE.md',
  'AGENTS.md',
  'GEMINI.md',
  '.cursorrules',
  '.github/copilot-instructions.md',
  '.windsurfrules',
  '.clinerules',
];

const WORKFLOW_DIR = '.github/workflows';

// 1c-B: the instruction-file + config surface, matchable at ANY depth (a monorepo keeps its
// agent surface in sub-packages: `packages/api/CLAUDE.md`, `apps/web/.claude/settings.json`).
// Workflows are NOT here — `.github/workflows` is only valid at the repo root (enumerated
// separately). Mirrors the dispatch regexes in index.ts so anything discovered is analyzed.
// Instruction files come from the ONE definition in instructions.ts; only the config shapes
// are spelled here. Adding a surface type means one edit, and the dispatcher sees it too.
const CONFIG_FILE_RE =
  /(^|\/)\.claude\/settings(\.local)?\.json$|(^|\/)\.mcp\.json$|(^|\/)\.cursor\/mcp\.json$|(^|\/)\.codex\/config\.toml$|(^|\/)\.vscode\/mcp\.json$|(^|\/)\.vscode\/tasks\.json$|(^|\/)\.kiro\/settings\/mcp\.json$|(^|\/)\.gemini\/settings\.json$|(^|\/)opencode\.json$|(^|\/)\.opencode\/config\.json$/;
/** Every agent-surface path in a tree, entry points and configs first and a skill's
 *  supporting files last, so a cap never drops a SKILL.md to make room for its own
 *  reference docs. The ONE selector: the GitHub Trees path, the local walk and the git-ref
 *  reader all call it, so a head scan and a base scan see the same shapes and a CI-5 diff
 *  never reports an old supporting file as new. Callers pass paths already filtered for
 *  ignored directories. */
export function selectSurface(paths: string[]): string[] {
  const skillDirs = skillDirsOf(paths);
  // An application that carries a SKILL.md at its root contributes only its skill layout.
  const appDirs = appSkillDirsOf(paths, skillDirs);
  const isSupport = (p: string) => isSkillSupportFile(p, skillDirs, appDirs);
  // Scripts sort with the supporting files: a cap must never drop a SKILL.md for its own
  // helper, and a hook's settings.json before the hook it names.
  const isLate = (p: string) =>
    isSupport(p) || isHookScript(p) || isSkillScript(p, skillDirs) || isStartupScript(p);
  // An app's other docs come last of all (§N): they are graded only if its SKILL.md names them,
  // so under a cap they must never displace a file that is always graded.
  // A plugin's hook file, only beside its manifest: other tools use the same file name. What it
  // yields is listed, never counted, so under a cap it goes last with the app docs and never
  // displaces a file that is always graded.
  const pluginRoots = pluginRootsOf(paths);
  const isPluginFile = (p: string) => isPluginHooksFile(p, pluginRoots) || isPluginManifest(p);
  // A skill's dependency list yields listed items only (a known malicious name aside): last too.
  // A Cursor rule yields a finding only beside a worm trigger (A9 part 2): last too.
  const rank = (p: string) =>
    isAppDoc(p, skillDirs, appDirs) ||
    isPluginFile(p) ||
    isSkillManifest(p, skillDirs) ||
    CURSOR_RULE_RE.test(p)
      ? 2
      : Number(isLate(p));
  return paths
    .filter(
      (p) =>
        isInstructionFile(p, skillDirs, appDirs) ||
        CONFIG_FILE_RE.test(p) ||
        CURSOR_RULE_RE.test(p) ||
        isPluginFile(p) ||
        isSkillManifest(p, skillDirs) ||
        isHookScript(p) ||
        isSkillScript(p, skillDirs) ||
        isStartupScript(p) ||
        isAppDoc(p, skillDirs, appDirs)
    )
    .sort((a, b) => rank(a) - rank(b));
}
// Dependency / framework-output dirs that are NEVER a repo's own agent surface — a vendored
// `node_modules/**/CLAUDE.md` is noise. Skipped SILENTLY.
const HARD_DIR = /^(node_modules|vendor|\.next|\.venv|site-packages)$/;
// Build-output dirs — USUALLY generated, occasionally a real source package. Skipped from
// findings (avoid stale-generated-copy noise), but a surface file found here is NOTED (not
// silently dropped) so a genuinely-committed config isn't invisible. ([7])
const SOFT_DIR = /^(dist|build|out|target)$/;
/** A directory of `p` matching `dirRe`, unless it is a skill folder that happens to carry the
 *  name (`.claude/skills/vendor/SKILL.md` is a skill named "vendor"; 2.24.2 dropped it). A
 *  dependency tree inside an agent folder (`.claude/hooks/node_modules`) is still a dependency
 *  tree. A path ending in `/` is a directory itself. */
function underDir(p: string, dirRe: RegExp): boolean {
  const dirs = p.split('/');
  dirs.pop();
  return dirs.some((c, i) => dirRe.test(c) && dirs[i - 1] !== 'skills');
}
/** Folders where agent configuration lives. A link that is not followed anywhere under one of
 *  them is a finding (K.4). */
const AGENT_FOLDERS = new Set([
  '.claude',
  '.github',
  '.cursor',
  '.codex',
  '.agents',
  '.gemini',
  '.windsurf',
  '.roo',
  '.clinerules',
  'skills',
  'commands',
  'agents',
  'hooks',
]);
/** Dependency dirs are not listed by their own name by any reader, and `.git` never is. A
 *  check must treat a path there as unknown, never as "missing". */
export const isUnwalked = (p: string): boolean =>
  underDir(p, HARD_DIR) || p.split('/').slice(0, -1).includes('.git');
const isBuildOutput = (p: string): boolean => underDir(p, SOFT_DIR);
/** How many NESTED surface files one reader may take. Only the GitHub API reader is capped: it
 *  pays one rate-limited request per file. The local and git readers are not — there is no
 *  total budget any more (§K, 2026-09-27): a 32 MiB budget cut real repositories (one
 *  commits 48.7 MB of workflows) and let padding crowd out the workflows. Memory is bounded per
 *  file instead, by MAX_FILE_BYTES and by reading content only when it is analyzed. */
export interface SurfaceCaps {
  files: number;
}
export const API_CAPS: SurfaceCaps = { files: 200 };

/** A single surface file larger than this is not read, and the scan says so. The largest real
 *  surface file across 118 repositories was 1.05 MB (2026-09-27). */
export const MAX_FILE_BYTES = 4 * 1024 * 1024;
/** The OS resolves at most ~40 symlink hops; an agent loading a file gets the same answer. */
const MAX_LINK_HOPS = 40;

/** Pure: from a flat list of repo file paths, pick the agent-surface files at any depth,
 *  skipping dependency/build dirs, capped at MAX_SURFACE_FILES. Pushes a note (marked
 *  INCOMPLETE so `scanTree` flips `incomplete`) if the tree was truncated or the cap was hit —
 *  a large monorepo must never be silently under-scanned. A surface file under a build-output
 *  dir is excluded but NOTED (not silently dropped). Shared by the GitHub Trees path and local
 *  recursion. */
export function pickSurfacePaths(
  paths: string[],
  truncated: boolean,
  notes: string[],
  caps: SurfaceCaps = API_CAPS
): string[] {
  const surface = selectSurface(paths.filter((p) => !isUnwalked(p)));
  const matched = surface.filter((p) => !isBuildOutput(p));
  // An app's own docs are graded only when named (§N); one under build output is not news.
  const skillDirs = skillDirsOf(surface);
  const appDirs = appSkillDirsOf(paths, skillDirs);
  const softSkipped = surface.filter((p) => isBuildOutput(p) && !isAppDoc(p, skillDirs, appDirs));
  const capped = matched.slice(0, caps.files);
  // AT the cap, not past it: a scan that stops exactly at the limit cannot be told apart
  // from one that had more to read, so it is not reported as whole.
  if (truncated || matched.length >= caps.files) {
    notes.push(
      `repo tree is large/truncated: some agent-surface files may be INCOMPLETE (scanned ${capped.length} of ${matched.length}${truncated ? '+' : ''}).`
    );
  }
  if (softSkipped.length) {
    // NB: deliberately NO "INCOMPLETE" marker — skipping build output is intentional, not a
    // partial scan; we just surface it so a real committed config there isn't invisible.
    notes.push(
      `skipped ${softSkipped.length} agent-surface file(s) under a build-output dir (dist/build/out/target), e.g. ${softSkipped.slice(0, 3).join(', ')}: if any is a real committed config, move it out of the build dir to have it scanned.`
    );
  }
  return capped;
}

export interface ParsedRepo {
  owner: string;
  repo: string;
}

/** Progress callback — best-effort UX only (a spinner in the CLI). */
export type OnProgress = (p: { phase: string; done: number; total: number }) => void;

/** Run async tasks with a small concurrency cap so a many-workflow repo fetches
 *  in parallel (not one serial round-trip at a time) without hammering the API. */
async function pooled<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      out[i] = await fn(items[i]);
    }
  });
  await Promise.all(workers);
  return out;
}

/** Accept github.com/owner/repo, https://…, owner/repo, with optional .git /
 *  /tree/<ref>. Returns null if it doesn't look like a GitHub ref. */
export function parseRepoUrl(input: string): ParsedRepo | null {
  let s = input.trim();
  s = s.replace(/^https?:\/\//, '').replace(/^github\.com\//, '');
  s = s.replace(/\.git$/, '').replace(/\/(tree|blob)\/.*$/, '');
  const parts = s.split('/').filter(Boolean);
  if (parts.length < 2) return null;
  const [owner, repo] = parts;
  if (!/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) return null;
  return { owner, repo };
}

/** True when the input points at something on disk rather than a GitHub ref. */
export function isLocalPath(input: string): boolean {
  if (input.startsWith('.') || input.startsWith('/') || input.startsWith('~')) return true;
  try {
    return fs.existsSync(input) && fs.statSync(input).isDirectory();
  } catch {
    return false;
  }
}

function ghHeaders(): Record<string, string> {
  const h: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'node9-scan-repo',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  // Token (env or gh CLI) lifts the 60/hr unauthenticated limit to 5000/hr.
  const tok = resolveGitHubToken();
  if (tok) h.Authorization = `Bearer ${tok}`;
  return h;
}

interface ContentsFile {
  type: string;
  name: string;
  path: string;
  content?: string;
  encoding?: string;
}

async function ghGet(url: string): Promise<{ status: number; json: unknown }> {
  // Bound each request so a hung connection can't hang the command (or spin the
  // spinner) forever — critical in CI. status 0 = network error/timeout; callers
  // treat it as "couldn't fetch" (a note), so one slow file never aborts the batch.
  let res;
  try {
    res = await request(url, {
      headers: ghHeaders(),
      headersTimeout: 10_000,
      bodyTimeout: 10_000,
    });
  } catch {
    return { status: 0, json: null };
  }
  const body = await res.body.text().catch(() => '');
  let json: unknown = null;
  try {
    json = JSON.parse(body);
  } catch {
    /* non-JSON (e.g. rate-limit HTML) → leave null */
  }
  return { status: res.statusCode, json };
}

/** Fetch one file's decoded content, or null if absent. On a 403 (rate limit)
 *  we can't distinguish absent from unread, so we record a note so a partial
 *  scan is never mistaken for a clean one. */
async function fetchOne(
  owner: string,
  repo: string,
  filePath: string,
  notes: string[]
): Promise<RepoFile | null> {
  const url = `https://api.github.com/repos/${owner}/${repo}/contents/${filePath}`;
  const { status, json } = await ghGet(url);
  if (status === 403 || status === 429) {
    if (!notes.includes(RATE_LIMIT_NOTE)) notes.push(RATE_LIMIT_NOTE);
    return null;
  }
  if (status === 0) {
    if (!notes.includes(NETWORK_NOTE)) notes.push(NETWORK_NOTE);
    return null;
  }
  if (status !== 200 || !json || typeof json !== 'object') return null;
  const f = json as ContentsFile;
  if (f.type !== 'file' || typeof f.content !== 'string') return null;
  const content = Buffer.from(f.content, (f.encoding as BufferEncoding) || 'base64').toString(
    'utf8'
  );
  return { path: filePath, content };
}

async function listWorkflowPaths(owner: string, repo: string, notes: string[]): Promise<string[]> {
  const url = `https://api.github.com/repos/${owner}/${repo}/contents/${WORKFLOW_DIR}`;
  const { status, json } = await ghGet(url);
  if (status === 403 || status === 429) {
    if (!notes.includes(RATE_LIMIT_NOTE)) notes.push(RATE_LIMIT_NOTE);
    return [];
  }
  if (status !== 200 || !Array.isArray(json)) return [];
  return (json as ContentsFile[])
    .filter((e) => e.type === 'file' && /\.ya?ml$/.test(e.name))
    .map((e) => e.path);
}

// ─────────────────────────────────────────────────────────────────────────────
// ONE reading layer (§K). Every reader produces the same listing shape, hands it to the same
// plan, applies the same symlink rule and the same per-file limit. They differ only in HOW a
// listing and a byte are obtained: the working tree, a git object, or the GitHub API. A CI-5
// diff compares a head read one way with a base read another, so any other difference between
// the readers becomes a false "introduced" finding.
// ─────────────────────────────────────────────────────────────────────────────

// ROOT-only workflow yaml (GitHub ignores nested `.github/workflows`).
const ROOT_WORKFLOW_RE = /^\.github\/workflows\/[^/]+\.ya?ml$/;
// T.6.9: issue forms are read for the labels they apply (a label a form puts on every new issue
// is not a gate). Root only, small, and bounded so a repository cannot pad the read with them.
const MAX_ISSUE_FORMS = 40;

// ─────────────────────────────────────────────────────────────────────────────
// ONE reading layer (§K; corrected in §K.2–K.4). The truth is what the AGENT sees from the
// repository root, and a file's meaning comes from the path the agent opens it by. Every reader
// produces the same raw listing (nothing followed); ONE resolver, ONE expansion of directory
// links and ONE plan run over it. The readers differ only in HOW a listing and a byte are
// obtained: the disk, a git object, or the GitHub API. A CI-5 diff compares a head read one way
// with a base read another, so any other difference becomes a false "introduced" finding.
//
// Links (K.4). Three review rounds each found a new way to make an OS emulation disagree with
// the OS (ancestor links, /proc, out-and-back through the checkout name, dependency dirs). Real
// repositories use none of it: of 770 links across 118 repositories, every link that leads
// anywhere is a PLAIN in-repo link (AGENTS.md -> CLAUDE.md, .claude/skills/X -> ../../.agents/…).
// So the scan follows plain links only, and every other link where agent configuration can live
// is itself a finding — the trick becomes the evidence.
// ─────────────────────────────────────────────────────────────────────────────

type Kind = 'file' | 'link' | 'dir' | 'other';

/** Kind from a git mode (`git ls-tree`, the Trees API). */
function kindOfMode(mode: string): Kind {
  if (mode === '120000') return 'link';
  if (/^100[0-7]{3}$/.test(mode)) return 'file';
  // 040000 a tree; 160000 a submodule: a directory whose content is another repository.
  if (mode === '040000' || mode === '160000') return 'dir';
  return 'other';
}

/** One text form for every reader: a checkout written with `eol=crlf` has CRLF where the blob
 *  has LF (a committed install.ps1), and every check reads line by line. Without this, the
 *  local and git readers disagree on content that is the same file. Content only — a link's
 *  text is used exactly as stored. */
const lf = (t: string): string => t.replace(/\r\n/g, '\n');
const tooLargeNote = (rel: string) =>
  `${rel} is larger than ${MAX_FILE_BYTES / (1024 * 1024)} MiB: not read; results ${INCOMPLETE}.`;
const unreadNote = (rel: string, why: string) =>
  `${rel} could not be read (${why}): results ${INCOMPLETE}.`;

/** A path where agent configuration can live: under a surface anchor (`.claude`, `skills`, …). */
const inAgentArea = (p: string) => p.split('/').some((c) => AGENT_FOLDERS.has(c));

/** A reader's raw listing: every entry as stored, no link followed. */
interface Listing {
  /** Non-directory entries listed by their own name, sorted. */
  paths: string[];
  kind(p: string): Kind | undefined;
  /** A link's exact text; `undefined` = not fetched yet (the API), `null` = unreadable. */
  linkText(p: string): string | null | undefined;
  /** Non-directory entries anywhere under `dir`. */
  under(dir: string): string[];
  /** Inside a directory that is not this repository's own content: a dependency dir, `.git`,
   *  a nested repository or submodule. Decided by name where possible, so a dependency dir
   *  that exists only after an install step gets the same verdict in the head and the base. */
  sealed(p: string): boolean;
  /** `parts` (a path grown one component at a time) has just entered a nested repository or
   *  submodule — O(depth of the deepest one), so a long link text stays linear (§P2). */
  sealedPrefix(parts: string[]): boolean;
}

function prefixes(p: string): string[] {
  const out: string[] = [];
  for (let i = p.indexOf('/'); i > 0; i = p.indexOf('/', i + 1)) out.push(p.slice(0, i));
  return out;
}

function makeListing(
  kinds: Map<string, Kind>,
  linkText: (p: string) => string | null | undefined,
  sealedDirs: Set<string>
): Listing {
  const paths = [...kinds.keys()].filter((p) => kinds.get(p) !== 'dir').sort();
  let sealedDepth = 0;
  for (const d of sealedDirs) sealedDepth = Math.max(sealedDepth, d.split('/').length);
  const dirs = new Set<string>();
  for (const [p, k] of kinds) if (k === 'dir') dirs.add(p);
  for (const p of paths) for (const d of prefixes(p)) dirs.add(d);
  return {
    paths,
    kind: (p) => kinds.get(p) ?? (dirs.has(p) ? 'dir' : undefined),
    linkText,
    under: (dir) => {
      const prefix = `${dir}/`;
      let lo = 0;
      let hi = paths.length;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (paths[mid] < prefix) lo = mid + 1;
        else hi = mid;
      }
      const out: string[] = [];
      for (let i = lo; i < paths.length && paths[i].startsWith(prefix); i++) out.push(paths[i]);
      return out;
    },
    sealed: (p) => isUnwalked(`${p}/`) || [...prefixes(p), p].some((d) => sealedDirs.has(d)),
    // Called once per component as a path grows, so the shorter prefixes were already checked.
    sealedPrefix: (parts) => parts.length <= sealedDepth && sealedDirs.has(parts.join('/')),
  };
}

/** Steps (path components) all resolution in one scan may take. Real repositories take a few
 *  thousand; past it the scan says INCOMPLETE. */
const MAX_RESOLVE_STEPS = 2_000_000;

type Resolved =
  | { real: string; kind: Kind }
  | { skip: 'dangling' | 'budget' }
  | { skip: 'unfollowed'; link: string; text: string; why: string }
  | { need: string };

const parentOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
const within = (inner: string, outer: string) =>
  outer === '' || inner === outer || inner.startsWith(`${outer}/`);

/** The ONE resolver. Follows PLAIN links only: relative text (used exactly as stored), never
 *  above the repository root at any step, never into a sealed directory, never to a folder that
 *  contains the link, at most MAX_LINK_HOPS links in one lookup (the OS limit). Anything else is
 *  `unfollowed`, with the link and why. Each link's resolution is memoized with the number of
 *  links it followed — it depends only on where the link is — and all resolution in a scan
 *  shares one step budget. `need` = a link text the caller has not fetched yet (the API). */
class Resolver {
  budgetHit = false;
  private steps = 0;
  private readonly memo = new Map<string, { r: Resolved; hops: number }>();
  private readonly active = new Set<string>();
  constructor(private readonly l: Listing) {}

  resolve(p: string): Resolved {
    return this.walk('', p.split('/')).r;
  }

  private walk(start: string, comps: string[]): { r: Resolved; hops: number } {
    let real = start;
    let hops = 0;
    const done = (r: Resolved) => ({ r, hops });
    for (let i = 0; i < comps.length; i++) {
      if (++this.steps > MAX_RESOLVE_STEPS) {
        this.budgetHit = true;
        return done({ skip: 'budget' });
      }
      const c = comps[i];
      const last = i === comps.length - 1;
      if (c === '' || c === '.') continue;
      if (c === '..') {
        // `..` after a link can climb from a shallower real dir than the text suggests
        if (real === '')
          return done({
            skip: 'unfollowed',
            link: '',
            text: '',
            why: 'it climbs above the repository root',
          });
        real = parentOf(real);
        continue;
      }
      const cand = real ? `${real}/${c}` : c;
      const k = this.l.kind(cand);
      if (k === 'link') {
        const lr = this.link(cand);
        hops += lr.hops;
        if (hops > MAX_LINK_HOPS) return done({ skip: 'dangling' }); // ELOOP
        if (!('real' in lr.r)) return done(lr.r);
        if (lr.r.kind !== 'dir' && !last) return done({ skip: 'dangling' }); // ENOTDIR
        real = lr.r.real;
        continue;
      }
      if (k === undefined) return done({ skip: 'dangling' });
      if (k !== 'dir' && !last) return done({ skip: 'dangling' }); // ENOTDIR
      real = cand;
    }
    return done({ real, kind: real === '' ? 'dir' : this.l.kind(real)! });
  }

  private link(cand: string): { r: Resolved; hops: number } {
    const hit = this.memo.get(cand);
    if (hit) return hit;
    if (this.active.has(cand)) return { r: { skip: 'dangling' }, hops: Infinity }; // a cycle
    const text = this.l.linkText(cand);
    if (text === undefined) return { r: { need: cand }, hops: 0 };
    const unfollowed = (why: string) => ({
      r: { skip: 'unfollowed' as const, link: cand, text: text ?? '', why },
      hops: 1,
    });
    let out: { r: Resolved; hops: number };
    if (text === null || text === '') out = { r: { skip: 'dangling' }, hops: 1 };
    else if (text.startsWith('/') || /^[A-Za-z]:[\\/]/.test(text))
      out = unfollowed('it is an absolute path');
    else {
      // Where the text leads, component by component, before anything is looked up: it must
      // never climb above the root and never enter a dependency dir or `.git` by name. O(1) per
      // component and counted against the step budget (§P2: a `x/`×2,040 text used to cost
      // quadratic time outside it). Nested repositories are checked on the final target.
      const dir = parentOf(cand);
      const parts = dir ? dir.split('/') : [];
      let bad: string | null = null;
      for (const c of text.split('/')) {
        if (++this.steps > MAX_RESOLVE_STEPS) {
          this.budgetHit = true;
          return { r: { skip: 'budget' }, hops: 0 };
        }
        if (c === '' || c === '.') continue;
        if (c === '..') {
          if (!parts.length) {
            bad = 'it climbs above the repository root';
            break;
          }
          parts.pop();
          continue;
        }
        parts.push(c);
        if (
          c === '.git' ||
          (HARD_DIR.test(c) && parts[parts.length - 2] !== 'skills') ||
          this.l.sealedPrefix(parts)
        ) {
          bad = 'it leads into a dependency directory or another repository';
          break;
        }
      }
      if (bad) out = unfollowed(bad);
      else {
        this.active.add(cand);
        const inner = this.walk(dir, text.split('/'));
        this.active.delete(cand);
        out = { r: inner.r, hops: inner.hops + 1 };
        if ('skip' in out.r && out.r.skip === 'unfollowed' && out.r.link === '')
          out = unfollowed(out.r.why);
        else if (out.hops > MAX_LINK_HOPS) out = { r: { skip: 'dangling' }, hops: out.hops };
        else if ('real' in out.r && out.r.kind === 'dir' && within(dir, out.r.real))
          out = unfollowed('it points at a folder that contains it');
        else if ('real' in out.r && this.l.sealed(out.r.real))
          out = unfollowed('it leads into a dependency directory or another repository');
      }
    }
    const r = out.r;
    if (!('need' in r) && !('skip' in r && r.skip === 'budget')) this.memo.set(cand, out);
    return out;
  }
}

/** Directory links bring their target's entries under the link's own path: an agent opening
 *  `.claude/settings.json` through `.claude -> cfg` gets `cfg/settings.json`. 109 of the 122
 *  directory links across 118 repositories sit in agent-surface positions. A plain link back
 *  into a directory already on its own chain is a loop and is not expanded again; past
 *  MAX_EXPANDED entries the scan says INCOMPLETE. */
const MAX_EXPANDED = 20_000; // measured maximum across 118 repositories: 173

function visiblePaths(
  l: Listing,
  R: Resolver,
  notes: string[],
  unfollowed: UnfollowedLink[]
): { paths: string[]; complete: boolean } | { need: string[] } {
  const out = [...l.paths.filter((p) => !isUnwalked(p))];
  const needs = new Set<string>();
  const elsewhere: string[] = [];
  const queue = out.filter((p) => l.kind(p) === 'link').map((v) => ({ v, chain: [parentOf(v)] }));
  let expanded = 0;
  let complete = true;
  for (let i = 0; i < queue.length && complete; i++) {
    const { v, chain } = queue[i];
    const r = R.resolve(v);
    if ('need' in r) {
      needs.add(r.need);
      continue;
    }
    if ('skip' in r) {
      if (r.skip === 'unfollowed') {
        // Judged at the path the agent opens, whichever link on the way is not followed.
        if (inAgentArea(v) || selectSurface([v]).length)
          unfollowed.push({ path: v, link: r.link, text: r.text, why: r.why });
        else if (r.link === v) elsewhere.push(v);
      }
      continue;
    }
    if (r.kind !== 'dir') continue;
    if (chain.some((c) => within(c, r.real))) continue; // back into its own chain: a loop
    for (const q of l.under(r.real)) {
      if (expanded >= MAX_EXPANDED) {
        complete = false;
        break;
      }
      const vq = v + q.slice(r.real.length);
      out.push(vq);
      expanded++;
      if (l.kind(q) === 'link') queue.push({ v: vq, chain: [...chain, parentOf(q)] });
    }
  }
  if (needs.size) return { need: [...needs] };
  if (!complete)
    notes.push(
      `directory symlinks expand past ${MAX_EXPANDED} entries: some agent-surface files ${INCOMPLETE}.`
    );
  // NB: deliberately NO "INCOMPLETE" marker (founder, 2026-12-28). Such a link leads out of the
  // repository, into a dependency dir (never read by its own path either) or to a folder that
  // contains it, and sits where no agent configuration is loaded from. One that does is a finding.
  if (elsewhere.length)
    notes.push(
      `${elsewhere.length} symlink(s) outside the agent folders are not followed (e.g. ${elsewhere.slice(0, 3).join(', ')}): what they lead to was not checked.`
    );
  return { paths: out, complete };
}

/** The ONE plan: which paths are read, in order. The fixed root surface files and the root
 *  workflows always come first; nested surface files follow, through the one selector. */
function planSurface(paths: string[], notes: string[], truncated: boolean): string[] {
  const present = new Set(paths);
  const root = SURFACE_FILES.filter((p) => present.has(p));
  const workflows = paths.filter((p) => ROOT_WORKFLOW_RE.test(p));
  const allForms = paths.filter((p) => ISSUE_FORM_RE.test(p));
  const forms = allForms.slice(0, MAX_ISSUE_FORMS);
  if (allForms.length > MAX_ISSUE_FORMS)
    notes.push(
      `${allForms.length} issue forms; read the first ${MAX_ISSUE_FORMS} (a label an unread form applies is not known): results ${INCOMPLETE}.`
    );
  // T.3: the root manifests name the package the repository publishes.
  forms.push(...['package.json', 'pyproject.toml'].filter((p) => present.has(p)));
  const nested = pickSurfacePaths(paths, truncated, notes, { files: Number.POSITIVE_INFINITY });
  return [...new Set([...root, ...workflows, ...forms, ...nested])];
}

interface PlannedRead {
  /** The path the agent opens (a link's own path when read through a link). */
  rel: string;
  /** The listing entry that holds the bytes. */
  real: string;
  /** The check this path goes to, decided over the whole plan. */
  route: Route | null;
}

interface Plan {
  reads: PlannedRead[];
  /** Visible paths that resolve to a file — what the hook check calls "committed". */
  paths: string[];
  complete: boolean;
  notes: string[];
  unfollowed: UnfollowedLink[];
}

/** Listing → visible paths → plan → reads. Every planned path is read under its own path and
 *  routed by it. A path is dropped as a duplicate only when the same real file goes to the SAME
 *  check under another path — the path under the file's own name first. `nestedCap` (the API)
 *  caps nested reads after duplicates are dropped, so duplicates never use up the cap. */
function planReads(
  l: Listing,
  R: Resolver,
  opts: { nestedCap?: number; truncated?: boolean } = {}
): Plan | { need: string[] } {
  const notes: string[] = [];
  const unfollowed: UnfollowedLink[] = [];
  const v = visiblePaths(l, R, notes, unfollowed);
  if ('need' in v) return v;
  const planned = planSurface(v.paths, notes, !!opts.truncated);
  const skillDirs = skillDirsOf(planned);
  const appDirs = appSkillDirsOf(v.paths, skillDirs);
  const pluginRoots = pluginRootsOf(v.paths);
  const resolved: (PlannedRead & { key: string })[] = [];
  const dangling: string[] = [];
  const needs = new Set<string>();
  for (const rel of planned) {
    // A file listed by its own name has no link above it (listings hold real paths): it is
    // itself, and never waits on the link budget — junk links cannot starve ordinary files
    // (the final pre-release review, §P1).
    const r: Resolved = l.kind(rel) === 'file' ? { real: rel, kind: 'file' } : R.resolve(rel);
    if ('need' in r) {
      needs.add(r.need);
      continue;
    }
    if ('skip' in r) {
      if (r.skip === 'unfollowed')
        unfollowed.push({ path: rel, link: r.link, text: r.text, why: r.why });
      else if (r.skip === 'dangling') dangling.push(rel);
      continue; // 'budget' is noted once, below
    }
    if (r.kind !== 'file') continue; // a directory or a submodule named like a surface file
    const route = routeOf(rel, skillDirs, appDirs, pluginRoots);
    resolved.push({ rel, real: r.real, route, key: `${r.real}\0${route}` });
  }
  const own = new Set(resolved.filter((x) => x.rel === x.real).map((x) => x.key));
  const seen = new Set<string>();
  const reads: PlannedRead[] = [];
  for (const x of resolved) {
    if (x.rel !== x.real && (own.has(x.key) || seen.has(x.key))) continue;
    seen.add(x.key);
    reads.push({ rel: x.rel, real: x.real, route: x.route });
  }
  // What the hook check may call committed: a path that resolves to a file. A dangling link is
  // listed but opens nothing, so a hook naming it is "missing".
  const files: string[] = [];
  for (const p of v.paths) {
    if (l.kind(p) === 'file') files.push(p);
    else {
      const r = R.resolve(p);
      if ('need' in r) needs.add(r.need);
      else if ('real' in r && r.kind === 'file') files.push(p);
    }
  }
  if (needs.size) return { need: [...needs] };
  // one finding per path, however many ways it was reached
  const byPath = new Map(unfollowed.map((u) => [u.path, u]));
  const capped = capNested(reads, opts.nestedCap, notes);
  if (R.budgetHit)
    notes.push(`symlink resolution stopped at its step budget: results ${INCOMPLETE}.`);
  if (dangling.length)
    notes.push(
      `${dangling.length} agent-surface symlink(s) point at nothing in the repository (e.g. ${dangling.slice(0, 3).join(', ')}): not read.`
    );
  return {
    reads: capped,
    paths: files,
    complete: v.complete && !R.budgetHit,
    notes,
    unfollowed: [...byPath.values()],
  };
}

/** Root surface files and root workflows are never capped; nested reads are, where each costs
 *  a request. */
const ROOT_SET = new Set<string>(SURFACE_FILES);
/** A path the cap never counts: root surface files, root workflows, issue forms, manifests. */
const isRootRead = (rel: string): boolean =>
  ROOT_SET.has(rel) ||
  ROOT_WORKFLOW_RE.test(rel) ||
  ISSUE_FORM_RE.test(rel) ||
  rel === 'package.json' ||
  rel === 'pyproject.toml';

/** A9 part 2: Cursor rules read where each costs a request. They matter only beside a worm
 *  trigger, so they have their own allowance and never count toward the cap. */
export const MAX_CURSOR_RULES = 40;

function capNested(reads: PlannedRead[], cap: number | undefined, notes: string[]): PlannedRead[] {
  if (cap === undefined) return reads;
  const isRoot = (r: PlannedRead) => isRootRead(r.rel);
  const isRule = (r: PlannedRead) => r.route === 'cursor-rule';
  const rules = reads.filter(isRule);
  const keptRules = new Set(rules.slice(0, MAX_CURSOR_RULES));
  if (rules.length > MAX_CURSOR_RULES)
    notes.push(
      `${rules.length} Cursor rules; read the first ${MAX_CURSOR_RULES} for a command they tell the agent to run.`
    );
  reads = reads.filter((r) => !isRule(r) || keptRules.has(r));
  const nested = reads.filter((r) => !isRoot(r) && !isRule(r));
  if (nested.length < cap) return reads;
  const keep = new Set(nested.slice(0, cap));
  // AT the cap, not past it: a scan that stops exactly at the limit cannot be told apart
  // from one that had more to read, so it is not reported as whole.
  notes.push(
    `repo tree is large: some agent-surface files ${INCOMPLETE} (scanned ${keep.size} of ${nested.length} nested files).`
  );
  return reads.filter((r) => isRoot(r) || isRule(r) || keep.has(r));
}

/** Compare the limit on the text every reader produces (after CRLF → LF), so a checkout written
 *  with `eol=crlf` is not over the limit where its blob is under it. */
const overLimit = (text: string) => Buffer.byteLength(text, 'utf8') > MAX_FILE_BYTES;
/** Raw bytes above this are over the limit whatever their line endings. */
const RAW_LIMIT = 2 * MAX_FILE_BYTES;

/** A11: how many scripts named by start-up triggers one scan reads beyond the planned surface.
 *  Real repositories name one or two. */
export const MAX_TRIGGER_SCRIPTS = 25;
/** How many scripts named by plugin hooks one scan reads. A catalog ships many plugins: the
 *  largest of 48 repositories with plugin hooks named 30 (2026-12-11). */
export const MAX_PLUGIN_HOOK_SCRIPTS = 60;
/** How many scripts named by SKILL.md files one scan reads beyond the planned surface. Of 864
 *  repositories with skills, 70 name at least one and two name more than this (156 and 115,
 *  catalogs that carry each skill in several folders; 2026-12-11). */
export const MAX_NAMED_SKILL_SCRIPTS = 100;

/** A11: the scripts that committed start-up triggers (Claude Code hooks, VS Code folder-open
 *  tasks) run, that the plan did not read. Only the trigger's text names them, so they are
 *  picked after the first read. Plain committed files only: a link stays "not read", and the
 *  hook check says so. */
function triggerScriptReads(
  files: RepoFile[],
  isFile: (p: string) => boolean,
  notes: string[],
  /** Every path the reader listed, so a SKILL.md is read again only where its folder holds a
   *  script the plan did not take. */
  listed: Iterable<string> = [],
  /** A9 part 2: a project trigger script's size from the listing. One over
   *  LARGE_STARTUP_SCRIPT is recorded in `large` and never read or downloaded. */
  sizeOf?: (p: string) => number | undefined,
  large?: Record<string, number>
): string[] {
  const have = new Set(files.map((f) => f.path));
  // Project triggers first: under the cap a plugin's scripts never displace the scripts that
  // run for everyone who opens the repository.
  const project = new Set<string>();
  const plugins = new Set<string>();
  for (const f of files) {
    const plugin = f.route === 'plugin-hooks' || f.route === 'plugin-manifest';
    const gemini = f.route === 'mcp' && GEMINI_SETTINGS_RE.test(f.path);
    if (f.route !== 'agent-config' && f.route !== 'vscode-tasks' && !gemini && !plugin) continue;
    let text: string;
    try {
      text = f.content;
    } catch {
      continue; // unreadable: scanTree reports it
    }
    // A plugin's hook commands name their scripts through the plugin root (node9Firewall#481).
    const named = plugin ? pluginHookScriptsOf(f.path, text) : triggerScriptsOf(f.path, text);
    for (const p of named)
      if (!have.has(p) && !isUnwalked(p) && isFile(p)) (plugin ? plugins : project).add(p);
  }
  const own: string[] = [];
  for (const p of project) {
    const bytes = sizeOf?.(p);
    if (large && bytes !== undefined && bytes > LARGE_STARTUP_SCRIPT) large[p] = bytes;
    else own.push(p);
  }
  if (own.length > MAX_TRIGGER_SCRIPTS)
    notes.push(
      `${own.length} scripts are run by start-up hooks or tasks; read the first ${MAX_TRIGGER_SCRIPTS}: results ${INCOMPLETE}.`
    );
  // A plugin's scripts have their own allowance and never make the scan incomplete: what is
  // found in a plugin is listed, not counted, and each script left unread is listed as not read.
  const shipped = [...plugins].filter((p) => !project.has(p));
  if (shipped.length > MAX_PLUGIN_HOOK_SCRIPTS)
    notes.push(
      `${shipped.length} scripts are run by plugin hooks; read the first ${MAX_PLUGIN_HOOK_SCRIPTS}, the rest are listed as not read.`
    );
  // node9Firewall#481: scripts a SKILL.md names by path outside the folders read by name. Their
  // own allowance, and never INCOMPLETE: a skill's scripts are listed, not counted.
  const taken = new Set([...own, ...shipped]);
  const named = namedSkillScriptReads(files, isFile, have, listed).filter((p) => !taken.has(p));
  if (named.length > MAX_NAMED_SKILL_SCRIPTS)
    notes.push(
      `${named.length} scripts are named by a SKILL.md outside its scripts folder; read the first ${MAX_NAMED_SKILL_SCRIPTS}.`
    );
  return [
    ...own.slice(0, MAX_TRIGGER_SCRIPTS),
    ...shipped.slice(0, MAX_PLUGIN_HOOK_SCRIPTS),
    ...named.slice(0, MAX_NAMED_SKILL_SCRIPTS),
  ];
}

/** Team items: how many text files named by agent workflows one scan reads beyond the planned
 *  surface, and the size up to which one is read. A job names one or two. */
export const MAX_PROMPT_FILES = 24;
export const MAX_PROMPT_FILE_BYTES = 400_000;

/** The text files the steps of agent jobs name by path (a prompt file a step loads, a command or
 *  skill file a prompt starts) that the plan did not read. Plain committed files only. Read for
 *  one thing, a comment fetch the agent is told to run, and never graded themselves, so one left
 *  out by the allowance does not make the scan incomplete. */
function promptFileReads(
  files: RepoFile[],
  isFile: (p: string) => boolean,
  sizeOf: (p: string) => number | undefined,
  taken: readonly string[]
): string[] {
  const have = new Set([...files.map((f) => f.path), ...taken]);
  const out: string[] = [];
  for (const f of files) {
    if (f.route !== 'workflow') continue;
    let named: string[];
    try {
      named = promptFilePathsOf(f.content);
    } catch {
      continue; // unreadable: scanTree reports it
    }
    for (const p of named) {
      if (out.length >= MAX_PROMPT_FILES) return out;
      if (have.has(p) || isUnwalked(p) || !isFile(p)) continue;
      if ((sizeOf(p) ?? 0) > MAX_PROMPT_FILE_BYTES) continue;
      have.add(p);
      out.push(p);
    }
  }
  return out;
}

/** The scripts SKILL.md files name by path that the plan did not read. A SKILL.md is read only
 *  when its folder holds such a script, and a script belongs to the deepest skill above it. */
function namedSkillScriptReads(
  files: RepoFile[],
  isFile: (p: string) => boolean,
  have: ReadonlySet<string>,
  listed: Iterable<string>
): string[] {
  const skills = new Map<string, RepoFile>();
  for (const f of files) {
    const dir = f.route === 'instruction' ? skillMdDir(f.path) : null;
    if (dir !== null) skills.set(dir, f);
  }
  if (!skills.size) return [];
  const wanted = new Set<string>();
  for (const p of listed) {
    if (!SCRIPT_EXT_RE.test(p) || have.has(p) || isUnwalked(p)) continue;
    const dir = skillDirAbove(p, skills);
    if (dir !== null) wanted.add(dir);
  }
  const out: string[] = [];
  for (const dir of wanted) {
    let text: string;
    try {
      text = skills.get(dir)!.content;
    } catch {
      continue; // unreadable: scanTree reports it
    }
    for (const p of namedScripts(dir, text))
      if (!have.has(p) && !isUnwalked(p) && isFile(p) && skillDirAbove(p, skills) === dir)
        out.push(p);
  }
  return out;
}

// ── local working tree ───────────────────────────────────────────────────────

// O_NONBLOCK: a FIFO swapped in after the walk must not hang the scan on open.
const OPEN_READ =
  fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
/** Entry budget for the disk walk: the largest of 118 repositories had 123,492 (12,530 dirs,
 *  335 ms). Past it, the scan says INCOMPLETE rather than crawling on. */
const MAX_WALK_ENTRIES = 1_000_000;

const direntKind = (e: fs.Dirent | fs.Stats): Kind =>
  e.isSymbolicLink() ? 'link' : e.isDirectory() ? 'dir' : e.isFile() ? 'file' : 'other';

/** Walk the directory as it is on disk, nothing followed. Dependency dirs and nested git
 *  repositories (submodule checkouts) are not entered — they are sealed: a link into them is
 *  not followed. No git process: the scanned folder's own `.git/config` can run commands
 *  (`core.fsmonitor`), and a folder is scanned precisely because it is not trusted. */
function walkDisk(
  root: string,
  notes: string[]
): { kinds: Map<string, Kind>; sealed: Set<string>; complete: boolean } {
  const kinds = new Map<string, Kind>();
  const sealed = new Set<string>();
  const nestedRepos: string[] = [];
  const unlistable: string[] = [];
  const stack: string[] = [''];
  let count = 0;
  let complete = true;
  while (stack.length && complete) {
    const relDir = stack.pop()!;
    let dirents: fs.Dirent[];
    try {
      dirents = fs.readdirSync(path.join(root, relDir), { withFileTypes: true });
    } catch (e) {
      unlistable.push(`${relDir || '.'} (${(e as NodeJS.ErrnoException)?.code ?? 'error'})`);
      continue;
    }
    for (const e of dirents) {
      if (++count > MAX_WALK_ENTRIES) {
        complete = false;
        break;
      }
      const rel = relDir ? `${relDir}/${e.name}` : e.name;
      const k = direntKind(e);
      kinds.set(rel, k);
      if (k !== 'dir' || isUnwalked(`${rel}/`)) continue;
      if (fs.existsSync(path.join(root, rel, '.git'))) {
        sealed.add(rel);
        nestedRepos.push(rel);
      } else stack.push(rel);
    }
  }
  // A submodule that was not checked out (a clone without --recursive, actions/checkout's
  // default) is an empty folder on disk; git lists it as a gitlink, which the base seals.
  for (const sub of gitmodulePaths(root)) sealed.add(sub);
  if (!complete)
    notes.push(
      `repo is large: some agent-surface files ${INCOMPLETE} (stopped after ${MAX_WALK_ENTRIES} entries).`
    );
  if (unlistable.length)
    notes.push(
      `${unlistable.length} director${unlistable.length === 1 ? 'y' : 'ies'} could not be listed (e.g. ${unlistable.slice(0, 3).join(', ')}): results ${INCOMPLETE}.`
    );
  if (nestedRepos.length)
    notes.push(
      `skipped ${nestedRepos.length} nested git repositor${nestedRepos.length === 1 ? 'y' : 'ies'} (e.g. ${nestedRepos.slice(0, 3).join(', ')}): scan ${nestedRepos.length === 1 ? 'it' : 'each'} on its own.`
    );
  return { kinds, sealed, complete };
}

/** The `path = <dir>` values of a `.gitmodules` text, without trailing slashes.
 *  Read line by line with no pattern that can backtrack: the text is the
 *  scanned repository's, and a long run of spaces or slashes in it must not
 *  stall the scan. */
export function gitmodulePathsIn(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split('\n')) {
    const entry = line.trim();
    if (!entry.startsWith('path')) continue;
    const rest = entry.slice(4).trimStart();
    if (!rest.startsWith('=')) continue;
    const value = rest.slice(1).trim();
    if (value !== '') out.push(trimTrailingSlashes(value));
  }
  return out;
}

/** Submodule paths from the root `.gitmodules`, read as data (never through a link). */
function gitmodulePaths(root: string): string[] {
  try {
    return gitmodulePathsIn(readLocalFile(path.join(root, '.gitmodules'), '.gitmodules'));
  } catch {
    return [];
  }
}

/** A link's text as the host OS reads it. On Windows the OS takes `\` as a separator and a
 *  drive path as absolute; the resolver speaks POSIX, so translate there and nowhere else. */
function localLinkText(root: string, rel: string): string | null {
  try {
    const t = fs.readlinkSync(path.join(root, rel));
    if (process.platform !== 'win32') return t;
    return path.win32.isAbsolute(t) ? `/${t.replace(/\\/g, '/')}` : t.replace(/\\/g, '/');
  } catch {
    return null;
  }
}

/** Read one regular file through one O_NOFOLLOW handle. Throws a note-shaped error (carrying
 *  "may be INCOMPLETE") when the file cannot be read or is over the limit — the content getter
 *  runs inside scanTree's per-file guard, which records it. */
function readLocalFile(abs: string, rel: string): string {
  let fd: number | undefined;
  try {
    fd = fs.openSync(abs, OPEN_READ);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error(unreadNote(rel, 'no longer a regular file'));
    if (st.size > RAW_LIMIT) throw new Error(tooLargeNote(rel));
    const text = lf(fs.readFileSync(fd, 'utf8'));
    if (overLimit(text)) throw new Error(tooLargeNote(rel));
    return text;
  } catch (e) {
    const msg = (e as Error)?.message ?? '';
    if (msg.includes(INCOMPLETE)) throw e;
    throw new Error(unreadNote(rel, (e as NodeJS.ErrnoException)?.code ?? 'error'));
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function localGitHubRepo(root: string): { owner?: string; repo?: string } {
  // The one .git/config reader (worktrees and commondir followed), shared
  // with the exposure gate's known remotes.
  const origin = readGitRemotes(root, { walkUp: false }).find((r) => r.name === 'origin');
  for (const url of origin?.urls ?? []) {
    const m = /github\.com[:/]([\w.-]{1,100})\/([\w.-]{1,100})/i.exec(url);
    if (m) return { owner: m[1], repo: m[2].replace(/\.git$/i, '') };
  }
  return {};
}

export function readLocalTree(dir: string): RepoTree {
  const root = dir.replace(/^~/, process.env.HOME ?? '~');
  const notes: string[] = [];
  const walked = walkDisk(root, notes);
  const listing = makeListing(walked.kinds, (p) => localLinkText(root, p), walked.sealed);
  const plan = planReads(listing, new Resolver(listing));
  if ('need' in plan) throw new Error('unreachable: local link texts are always known');
  notes.push(...plan.notes);
  const files: RepoFile[] = [];
  for (const { rel, real, route } of plan.reads) {
    const abs = path.join(root, real);
    let size = 0;
    try {
      size = fs.lstatSync(abs).size;
    } catch {
      /* gone since the walk: the getter reports it */
    }
    if (size > RAW_LIMIT) {
      notes.push(tooLargeNote(rel));
      continue;
    }
    files.push({
      path: rel,
      route,
      // Read on demand, not held: scanTree reads each file once, analyzes it, and moves on.
      get content(): string {
        return readLocalFile(abs, rel);
      },
    });
  }
  const largeScripts: Record<string, number> = {};
  const localSize = (p: string): number | undefined => {
    try {
      return fs.lstatSync(path.join(root, p)).size;
    } catch {
      return undefined;
    }
  };
  const scripts = triggerScriptReads(
    files,
    (p) => walked.kinds.get(p) === 'file',
    notes,
    walked.kinds.keys(),
    localSize,
    largeScripts
  );
  // Team items: the text files agent workflows name.
  const prompts = new Set(
    promptFileReads(files, (p) => walked.kinds.get(p) === 'file', localSize, scripts)
  );
  for (const rel of [...scripts, ...prompts]) {
    const abs = path.join(root, rel);
    let size = 0;
    try {
      size = fs.lstatSync(abs).size;
    } catch {
      /* gone since the walk: the getter reports it */
    }
    if (size > RAW_LIMIT) {
      notes.push(tooLargeNote(rel));
      continue;
    }
    files.push({
      path: rel,
      route: prompts.has(rel) ? 'prompt-file' : 'hook-script',
      get content(): string {
        return readLocalFile(abs, rel);
      },
    });
  }
  const { owner, repo } = localGitHubRepo(root);
  return {
    source: root,
    ...(owner ? { owner } : {}),
    ...(repo ? { repo } : {}),
    files,
    notes,
    paths: plan.paths,
    pathsComplete: walked.complete && plan.complete,
    unfollowed: plan.unfollowed,
    ...(Object.keys(largeScripts).length ? { largeScripts } : {}),
  };
}

// ── a git ref (the PR base) ──────────────────────────────────────────────────

/** git reads the repository's own config. The commands used here (rev-parse, ls-tree,
 *  cat-file) were tested not to run `core.fsmonitor` (git 2.43); these switch off the settings
 *  that run programs anyway, as a second wall. */
export const GIT_SAFE = ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null'];
export const gitEnv = (): NodeJS.ProcessEnv => ({
  ...process.env,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_OPTIONAL_LOCKS: '0',
  GIT_TERMINAL_PROMPT: '0',
  // A partial clone fetches a missing object from its configured remote, and the scanned
  // folder's own .git/config can point that remote at a command (§P5). The base reader reads
  // what is already here, never the network.
  GIT_NO_LAZY_FETCH: '1',
  GIT_ALLOW_PROTOCOL: 'none',
});

/** Many blobs through ONE `git cat-file --batch` process (a process per file took 9.7 s on
 *  a 1,577-file base; one batch takes 0.12 s). Returns sha → raw text; missing objects are
 *  absent. Throws when the batch cannot be run — the caller turns that into "did not run". */
export function catFileBatch(root: string, shas: string[]): Map<string, string> {
  const out = new Map<string, string>();
  if (shas.length === 0) return out;
  const buf = execFileSync('git', [...GIT_SAFE, '-C', root, 'cat-file', '--batch'], {
    input: shas.join('\n') + '\n',
    stdio: ['pipe', 'pipe', 'ignore'],
    env: gitEnv(),
    maxBuffer: 512 * 1024 * 1024,
    timeout: 120_000,
  });
  let i = 0;
  while (i < buf.length) {
    const nl = buf.indexOf(0x0a, i);
    if (nl < 0) break;
    const header = buf.toString('utf8', i, nl).split(' ');
    i = nl + 1;
    if (header[1] === 'missing' || header[1] === 'ambiguous' || header.length < 3) continue;
    const size = Number(header[2]);
    out.set(header[0], buf.toString('utf8', i, i + size));
    i += size + 1; // the content is followed by a newline
  }
  return out;
}

/** A listing over a full entry list (git, the API). Dependency dirs are dropped by name; a
 *  submodule (a directory with no entries of its own) is sealed. */
function entriesListing(
  kinds: Map<string, Kind>,
  linkText: (p: string) => string | null | undefined
): Listing {
  const own = new Map([...kinds].filter(([p]) => !isUnwalked(p)));
  const withEntries = new Set<string>();
  for (const p of own.keys()) for (const d of prefixes(p)) withEntries.add(d);
  const submodules = new Set(
    [...own].filter(([p, k]) => k === 'dir' && !withEntries.has(p)).map(([p]) => p)
  );
  return makeListing(own, linkText, submodules);
}

/** Read the agent surface as it exists at a git REF, without touching the working tree.
 *
 *  CI-5's base side: `git ls-tree -r -l` for the listing and ONE `git cat-file --batch` for the
 *  bytes — read-only plumbing, no checkout, no network. The base is the target branch, not the
 *  PR, so its size is the maintainers' own; it is read eagerly.
 *
 *  Returns `null` when the ref cannot be resolved or read (not a git repo, unknown ref, a
 *  shallow clone without the base commit). A null base is the "did-not-run" state — the caller
 *  MUST NOT treat it as an empty/clean base, which would report the whole repo as introduced. */
export function readGitRefTree(dir: string, ref: string): RepoTree | null {
  const root = dir.replace(/^~/, process.env.HOME ?? '~');
  // A ref beginning with "-" would be read by git as a flag. Reject rather than sanitize.
  if (!ref || ref.startsWith('-')) return null;
  const git = (args: string[]): string | null => {
    try {
      return execFileSync('git', [...GIT_SAFE, '-C', root, ...args], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        env: gitEnv(),
        maxBuffer: 256 * 1024 * 1024,
        timeout: 60_000,
      });
    } catch {
      return null;
    }
  };
  // Resolve first: this is what separates "the base could not be read" from "the base
  // genuinely had no agent surface". Only the former is did-not-run.
  const sha = git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])?.trim();
  if (!sha) return null;
  const listing = git(['ls-tree', '-r', '-l', '-z', sha]);
  if (listing === null) return null;

  const entries = new Map<string, { kind: Kind; sha: string; size: number }>();
  for (const line of listing.split('\0')) {
    const tab = line.indexOf('\t');
    if (tab < 0) continue;
    const [mode, , objSha, size] = line.slice(0, tab).split(/\s+/);
    entries.set(line.slice(tab + 1), {
      kind: kindOfMode(mode),
      sha: objSha,
      size: Number(size) || 0,
    });
  }
  try {
    // Every link's text in one batch (links are small), so resolution needs no more processes.
    const linkShas = [...entries]
      .filter(([p, e]) => e.kind === 'link' && !isUnwalked(p))
      .map(([, e]) => e.sha);
    const linkText = catFileBatch(root, [...new Set(linkShas)]);
    const l = entriesListing(new Map([...entries].map(([p, e]) => [p, e.kind] as const)), (p) => {
      const e = entries.get(p);
      return e && e.kind === 'link' ? (linkText.get(e.sha) ?? null) : null;
    });
    const plan = planReads(l, new Resolver(l));
    if ('need' in plan) return null; // unreachable: every link text was fetched above
    const notes = plan.notes;
    const reads = plan.reads.filter(({ rel, real }) => {
      if (entries.get(real)!.size <= RAW_LIMIT) return true;
      notes.push(tooLargeNote(rel));
      return false;
    });
    const bytes = catFileBatch(root, [...new Set(reads.map((r) => entries.get(r.real)!.sha))]);
    const files: RepoFile[] = [];
    for (const { rel, real, route } of reads) {
      const raw = bytes.get(entries.get(real)!.sha);
      if (raw === undefined) {
        notes.push(unreadNote(rel, 'object missing from this clone'));
        continue;
      }
      const content = lf(raw);
      if (overLimit(content)) {
        notes.push(tooLargeNote(rel));
        continue;
      }
      files.push({ path: rel, content, route });
    }
    // A11: the scripts start-up triggers run, wherever they are committed.
    const largeScripts: Record<string, number> = {};
    const extra = triggerScriptReads(
      files,
      (p) => entries.get(p)?.kind === 'file',
      notes,
      entries.keys(),
      (p) => entries.get(p)?.size,
      largeScripts
    ).filter((rel) => {
      if (entries.get(rel)!.size <= RAW_LIMIT) return true;
      notes.push(tooLargeNote(rel));
      return false;
    });
    // Team items: the text files agent workflows name.
    const prompts = new Set(
      promptFileReads(
        files,
        (p) => entries.get(p)?.kind === 'file',
        (p) => entries.get(p)?.size,
        extra
      )
    );
    extra.push(...prompts);
    const extraBytes = catFileBatch(root, [...new Set(extra.map((r) => entries.get(r)!.sha))]);
    for (const rel of extra) {
      const raw = extraBytes.get(entries.get(rel)!.sha);
      if (raw === undefined) {
        notes.push(unreadNote(rel, 'object missing from this clone'));
        continue;
      }
      const content = lf(raw);
      if (overLimit(content)) {
        notes.push(tooLargeNote(rel));
        continue;
      }
      files.push({ path: rel, content, route: prompts.has(rel) ? 'prompt-file' : 'hook-script' });
    }
    // The same owner as the head read (review, round 2): without it, a same-owner plugin
    // marketplace was exempt on the head and flagged on the base, a false "fixed" in every PR.
    const { owner, repo } = localGitHubRepo(root);
    return {
      source: `${root}@${ref}`,
      ...(owner ? { owner } : {}),
      ...(repo ? { repo } : {}),
      files,
      notes,
      paths: plan.paths,
      pathsComplete: plan.complete,
      unfollowed: plan.unfollowed,
      ...(Object.keys(largeScripts).length ? { largeScripts } : {}),
    };
  } catch {
    return null; // the base could not be read: did-not-run, never "clean"
  }
}

// ── the GitHub API ───────────────────────────────────────────────────────────

interface TreeEntry {
  path: string;
  mode: string;
  type: string;
  sha: string;
  size?: number;
}

/** The whole repository listing in ONE recursive Trees call (`HEAD` resolves directly).
 *  null on a fetch failure, so the caller falls back to the fixed root list. Never throws. */
async function listTree(
  owner: string,
  repo: string,
  notes: string[]
): Promise<{ entries: TreeEntry[]; truncated: boolean } | null> {
  const url = `https://api.github.com/repos/${owner}/${repo}/git/trees/HEAD?recursive=1`;
  const { status, json } = await ghGet(url);
  if (status === 403 || status === 429) {
    if (!notes.includes(RATE_LIMIT_NOTE)) notes.push(RATE_LIMIT_NOTE);
    return null;
  }
  if (status === 0) {
    if (!notes.includes(NETWORK_NOTE)) notes.push(NETWORK_NOTE);
    return null;
  }
  if (status !== 200 || !json || typeof json !== 'object') return null;
  const tree = json as { tree?: Partial<TreeEntry>[]; truncated?: boolean };
  if (!Array.isArray(tree.tree)) return null;
  const entries = tree.tree.filter(
    (e): e is TreeEntry =>
      (e.type === 'blob' || e.type === 'commit') &&
      typeof e.path === 'string' &&
      typeof e.sha === 'string' &&
      typeof e.mode === 'string'
  );
  return { entries, truncated: !!tree.truncated };
}

/** One scan's spend on the API. The hosted scan shares one token across every user, and a repo
 *  is free to be hostile: 2,000 workflows sharing one 4 MiB blob cost the attacker 4 MiB. So
 *  blobs are fetched once per sha, and the scan stops at a request and byte budget — above the
 *  largest real surface measured (772 workflows, 48.7 MB) — and says so. */
export const API_BUDGET = { requests: 1000, bytes: 64 * 1024 * 1024 };

type BlobResult = { text: string } | { error: string };

class ApiSession {
  requests = 1; // the Trees call
  bytes = 0;
  budgetHit = false;
  readonly failed: string[] = [];
  private readonly cache = new Map<string, Promise<BlobResult>>();
  constructor(
    private readonly owner: string,
    private readonly repo: string,
    private readonly notes: string[]
  ) {}

  /** Blobs read from the repository archive, each already proven by its git hash. */
  private archive = new Map<string, string>();
  /** Distinct archive blobs a read actually used. */
  readonly archiveUsed = new Set<string>();

  /** With the archive in use: how many files it lacked may still be read one by one. The
   *  archive lifts the 200-file cap only for files it proves; a repository whose archive
   *  omits its files (export-ignore) must not turn into a thousand API reads. */
  private fallbackLeft: number | null = null;
  /** Files the archive lacked that were not read because the fallback ran out. */
  archiveMissed = 0;

  useArchive(blobs: Map<string, string>, fallbackLimit: number): void {
    this.archive = blobs;
    this.fallbackLeft = fallbackLimit;
  }

  /** `named`: a script read because a file already read names it (a trigger, a plugin hook, a
   *  SKILL.md). The archive was never asked for it, so it is not "missing from the archive" and
   *  does not use the fallback that bounds those; its own allowances bound it (at most 185 a
   *  scan), under the same request and byte budget as every read. */
  blob(sha: string, size: number, named = false): Promise<BlobResult> {
    const text = this.archive.get(sha);
    if (text !== undefined) {
      this.archiveUsed.add(sha);
      return Promise.resolve({ text });
    }
    const hit = this.cache.get(sha);
    if (hit) return hit;
    if (this.fallbackLeft !== null && !named) {
      if (this.fallbackLeft <= 0) {
        this.archiveMissed++;
        return Promise.resolve({ error: 'budget' });
      }
      this.fallbackLeft--;
    }
    if (this.requests >= API_BUDGET.requests || this.bytes + size > API_BUDGET.bytes) {
      this.budgetHit = true;
      return Promise.resolve({ error: 'budget' });
    }
    this.requests++;
    this.bytes += size;
    const p = fetchBlob(this.owner, this.repo, sha, this.notes);
    this.cache.set(sha, p);
    return p;
  }

  /** One plain API request within the budget (C6-c); false when the budget is spent. */
  take(): boolean {
    if (this.requests >= API_BUDGET.requests) return false;
    this.requests++;
    return true;
  }

  /** The notes that make a partial API read visible. */
  closingNotes(): string[] {
    const out: string[] = [];
    if (this.archiveMissed)
      out.push(
        `${this.archiveMissed} file(s) missing from the repository archive were not read (at most ${API_CAPS.files} are read one by one): results ${INCOMPLETE}.`
      );
    if (this.failed.length)
      out.push(
        `${this.failed.length} file(s) could not be fetched from GitHub (e.g. ${this.failed.slice(0, 3).join(', ')}): results ${INCOMPLETE}.`
      );
    if (this.budgetHit)
      out.push(
        `the scan stopped at its GitHub budget (${API_BUDGET.requests} requests, ${API_BUDGET.bytes / (1024 * 1024)} MiB): results ${INCOMPLETE}.`
      );
    return out;
  }
}

/** One blob by sha — the Git Blobs API, not Contents: Contents returns a file over 1 MB with an
 *  EMPTY body (a 1,077,327-byte llms-full.md read as nothing) and a symlink with
 *  no content at all. Blobs returns both. Raw text: a link's text is used exactly as stored. */
async function fetchBlob(
  owner: string,
  repo: string,
  sha: string,
  notes: string[]
): Promise<BlobResult> {
  const { status, json } = await ghGet(
    `https://api.github.com/repos/${owner}/${repo}/git/blobs/${sha}`
  );
  if (status === 403 || status === 429) {
    if (!notes.includes(RATE_LIMIT_NOTE)) notes.push(RATE_LIMIT_NOTE);
    return { error: 'rate limit' };
  }
  if (status === 0) {
    if (!notes.includes(NETWORK_NOTE)) notes.push(NETWORK_NOTE);
    return { error: 'network' };
  }
  if (status !== 200 || !json || typeof json !== 'object') return { error: `HTTP ${status}` };
  const b = json as { content?: unknown; encoding?: unknown };
  if (typeof b.content !== 'string') return { error: 'malformed blob' };
  return {
    text: b.encoding === 'base64' ? Buffer.from(b.content, 'base64').toString('utf8') : b.content,
  };
}

// ── the repository archive (design: scan-big-repos-tarball-design.md §3) ───────────────────

/** A repository with this many nested surface files is read from its archive (one request)
 *  instead of file by file, which would stop at API_CAPS. */
export const ARCHIVE_LIMITS = {
  compressedBytes: 300 * 1024 * 1024,
  decompressedBytes: 1024 * 1024 * 1024,
  /** Bytes kept in memory: above the largest real surface measured (48.7 MB of workflows). */
  keptBytes: 128 * 1024 * 1024,
  ms: 90_000,
};
const ARCHIVE_HOST = 'codeload.github.com';

/** Git's object id of a blob: what the Trees API lists as `sha`. Equal ids = equal bytes. */
export function gitBlobSha(data: Buffer): string {
  return createHash('sha1').update(`blob ${data.length}\0`).update(data).digest('hex');
}

/** Why an archive was dropped, when a retry could succeed: the scan then carries the same
 *  note a rate limit or a network failure gives, so the hosted refresh scans it again. */
type Transient = 'rate' | 'network';
type ArchiveResult = { blobs: Map<string, string> } | { error: string; transient?: Transient };

/** A size limit of the archive reader: not transient, the same archive hits it again. */
class ArchiveLimit extends Error {}

/** Stream the default branch's archive and keep the bytes of `wanted` paths (path -> listed
 *  sha) whose git hash matches the listing. Nothing is written to disk and no path is used as
 *  a filesystem path. Never throws: any failure or limit drops the whole archive. */
async function loadArchive(
  owner: string,
  repo: string,
  wanted: Map<string, string>,
  limits = ARCHIVE_LIMITS
): Promise<ArchiveResult> {
  const signal = AbortSignal.timeout(limits.ms);
  try {
    // The API answers with a redirect to codeload; the token is sent to api.github.com only.
    const first = await request(`https://api.github.com/repos/${owner}/${repo}/tarball`, {
      headers: ghHeaders(),
      headersTimeout: 10_000,
      bodyTimeout: 10_000,
      signal,
    });
    await first.body.dump();
    if (first.statusCode === 403 || first.statusCode === 429)
      return { error: 'rate limit', transient: 'rate' };
    if (first.statusCode >= 500) return { error: `HTTP ${first.statusCode}`, transient: 'network' };
    const location = first.headers.location;
    if (first.statusCode < 300 || first.statusCode >= 400 || typeof location !== 'string')
      return { error: `HTTP ${first.statusCode}` };
    let target: URL;
    try {
      target = new URL(location);
    } catch {
      return { error: 'malformed redirect' };
    }
    if (target.protocol !== 'https:' || target.hostname !== ARCHIVE_HOST)
      return { error: `redirect to ${target.hostname} refused` };

    const res = await request(target, {
      headers: { 'User-Agent': 'node9-scan-repo' },
      headersTimeout: 10_000,
      bodyTimeout: 30_000,
      signal,
    });
    if (res.statusCode !== 200) {
      await res.body.dump();
      return {
        error: `archive HTTP ${res.statusCode}`,
        ...(res.statusCode >= 500 || res.statusCode === 429
          ? { transient: 'network' as const }
          : {}),
      };
    }
    const declared = Number(res.headers['content-length']);
    if (Number.isFinite(declared) && declared > limits.compressedBytes) {
      res.body.destroy();
      return { error: 'archive over the size limit' };
    }

    const blobs = new Map<string, string>();
    let kept = 0;
    let top: string | null = null;
    const relOf = (p: string): string | null => {
      const cut = p.indexOf('/');
      if (cut <= 0) return null;
      const head = p.slice(0, cut);
      top ??= head;
      if (head !== top) return null;
      const rel = p.slice(cut + 1);
      return wanted.has(rel) ? rel : null;
    };
    const tar = new TarReader(
      (e) => {
        const rel = relOf(e.path);
        if (rel === null || e.size > RAW_LIMIT) return false;
        kept += e.size;
        if (kept > limits.keptBytes)
          throw new ArchiveLimit('archive keeps more than the memory limit');
        return true;
      },
      (e, data) => {
        const rel = relOf(e.path);
        if (rel === null) return;
        const bytes = e.kind === 'link' ? Buffer.from(e.linkname, 'utf8') : data;
        const sha = gitBlobSha(bytes);
        if (wanted.get(rel) === sha) blobs.set(sha, bytes.toString('utf8'));
      }
    );
    let compressed = 0;
    let decompressed = 0;
    await pipeline(
      res.body,
      new Transform({
        transform(chunk: Buffer, _enc, cb) {
          compressed += chunk.length;
          if (compressed > limits.compressedBytes)
            cb(new ArchiveLimit('archive over the size limit'));
          else cb(null, chunk);
        },
      }),
      createGunzip(),
      new Writable({
        write(chunk: Buffer, _enc, cb) {
          decompressed += chunk.length;
          if (decompressed > limits.decompressedBytes)
            return cb(new ArchiveLimit('archive unpacks past the size limit'));
          try {
            tar.push(chunk);
            cb();
          } catch (e) {
            cb(e as Error);
          }
        },
        final(cb) {
          try {
            tar.end();
            cb();
          } catch (e) {
            cb(e as Error);
          }
        },
      }),
      { signal }
    );
    return { blobs };
  } catch (e) {
    if (signal.aborted)
      return { error: 'archive took longer than the time limit', transient: 'network' };
    const message = (e as Error)?.message || 'archive could not be read';
    // A limit, a malformed tar or a corrupt gzip stream is the archive itself: the same bytes
    // fail the same way. Anything else (a reset, a socket timeout) may pass on a retry.
    const code = (e as { code?: unknown })?.code;
    const corrupt = typeof code === 'string' && code.startsWith('Z_');
    if (e instanceof ArchiveLimit || e instanceof TarError || corrupt) return { error: message };
    return { error: message, transient: 'network' };
  }
}

/** D1: only a repository the cap would cut is read from its archive. The decision counts the
 *  nested surface candidates in the listing, before any link is resolved. */
function archiveWanted(entries: TreeEntry[], truncated: boolean): Map<string, string> | null {
  if (process.env.NODE9_SCAN_TARBALL === '0') return null;
  const blobs = entries.filter((e) => e.type === 'blob');
  const candidates = planSurface(
    blobs.map((e) => e.path).filter((p) => !isUnwalked(p)),
    [],
    truncated
  );
  // Cursor rules never count toward the cap (capNested), so they never call for the archive.
  if (candidates.filter((p) => !isRootRead(p) && !CURSOR_RULE_RE.test(p)).length < API_CAPS.files)
    return null;
  const want = new Set(candidates);
  const wanted = new Map<string, string>();
  for (const e of blobs) if (want.has(e.path) || e.mode === '120000') wanted.set(e.path, e.sha);
  return wanted;
}

const FETCH_CONCURRENCY = 8;

/** Fetch the agent-surface of a GitHub repo. Never throws — network/absence failures become
 *  notes; the checks run over whatever we got. The same resolver, expansion, plan and per-file
 *  limit as the local and git readers; nested files capped at API_CAPS and the whole scan at
 *  API_BUDGET, because each file costs a request. */
export async function fetchGitHubTree(
  owner: string,
  repo: string,
  onProgress?: OnProgress
): Promise<RepoTree> {
  const notes: string[] = [];
  try {
    onProgress?.({ phase: 'discovering agent surface', done: 0, total: 1 });
    const listed = await listTree(owner, repo, notes);
    if (!listed) {
      // Trees failed: fall back to the fixed root list + the workflows directory (Contents
      // API), so a scan can never look at LESS than the old root-only baseline.
      const workflowPaths = await listWorkflowPaths(owner, repo, notes);
      // The root manifests too: without them the own-package exemption (T.3) disappears.
      const allPaths = [
        ...new Set([...SURFACE_FILES, ...workflowPaths, 'package.json', 'pyproject.toml']),
      ];
      if (!notes.includes(RATE_LIMIT_NOTE) && !notes.includes(NETWORK_NOTE))
        notes.push(
          `the repository tree could not be listed; only the root files and the workflows were read: nested agent files ${INCOMPLETE}.`
        );
      const fetched = await pooled(allPaths, FETCH_CONCURRENCY, (p) =>
        fetchOne(owner, repo, p, notes)
      );
      return {
        source: `${owner}/${repo}`,
        owner,
        repo,
        files: fetched.filter((f): f is RepoFile => !!f),
        notes,
      };
    }
    // Every entry is kept for lookup (a link may lead into a dependency dir); the plan decides
    // what is visible. A submodule (type "commit") is a directory with no content here.
    const entries = new Map(listed.entries.map((e) => [e.path, e]));
    const kinds = new Map(
      [...entries].map(([p, e]) => [p, e.type === 'blob' ? kindOfMode(e.mode) : 'dir'] as const)
    );
    const session = new ApiSession(owner, repo, notes);
    // A repository the cap would cut is read from its archive; every blob it gives is proven
    // by its git hash, and whatever it lacks is still read file by file below.
    let nestedCap: number | undefined = API_CAPS.files;
    let archiveNote: string | null = null;
    const wanted = archiveWanted(listed.entries, listed.truncated);
    if (wanted) {
      onProgress?.({ phase: 'reading the repository archive', done: 0, total: 1 });
      session.requests++;
      const archive = await loadArchive(owner, repo, wanted);
      if ('blobs' in archive) {
        session.useArchive(archive.blobs, API_CAPS.files);
        nestedCap = undefined;
      } else {
        archiveNote = `the repository archive could not be used (${archive.error}); files were read one by one.`;
        const transientNote =
          archive.transient === 'rate'
            ? RATE_LIMIT_NOTE
            : archive.transient === 'network'
              ? NETWORK_NOTE
              : null;
        if (transientNote && !notes.includes(transientNote)) notes.push(transientNote);
      }
    }
    // Link texts are fetched as the resolver asks for them, a round per link depth.
    const linkText = new Map<string, string | null>();
    const listing = entriesListing(kinds, (p) => (linkText.has(p) ? linkText.get(p)! : undefined));
    const R = new Resolver(listing);
    const opts = { nestedCap, truncated: listed.truncated };
    let plan = planReads(listing, R, opts);
    while ('need' in plan) {
      await pooled(plan.need, FETCH_CONCURRENCY, async (p) => {
        const e = entries.get(p)!;
        const r = await session.blob(e.sha, e.size ?? 0);
        if ('text' in r) linkText.set(p, r.text);
        else {
          linkText.set(p, null);
          if (r.error !== 'budget') session.failed.push(`${p}: ${r.error}`);
        }
      });
      plan = planReads(listing, R, opts);
    }
    notes.push(...plan.notes);

    const reads = plan.reads.filter(({ rel, real }) => {
      if ((entries.get(real)!.size ?? 0) <= RAW_LIMIT) return true;
      notes.push(tooLargeNote(rel));
      return false;
    });
    let done = 0;
    const fetched = await pooled(
      reads,
      FETCH_CONCURRENCY,
      async ({ rel, real, route }): Promise<RepoFile | null> => {
        const e = entries.get(real)!;
        const r = await session.blob(e.sha, e.size ?? 0);
        onProgress?.({ phase: 'fetching agent surface', done: ++done, total: reads.length });
        if ('error' in r) {
          if (r.error !== 'budget') session.failed.push(`${rel}: ${r.error}`);
          return null;
        }
        const content = lf(r.text);
        if (overLimit(content)) {
          notes.push(tooLargeNote(rel));
          return null;
        }
        return { path: rel, content, route };
      }
    );
    if (archiveNote) notes.push(archiveNote);
    else if (wanted)
      notes.push(
        `read ${session.archiveUsed.size} file(s) from the repository archive, each checked against GitHub's tree by its git hash.`
      );
    const files = fetched.filter((f): f is RepoFile => !!f);
    // A11: the scripts start-up triggers run, wherever they are committed. Same session, same
    // budget, same hash check as every other read.
    const largeScripts: Record<string, number> = {};
    const extra = triggerScriptReads(
      files,
      (p) => kinds.get(p) === 'file',
      notes,
      kinds.keys(),
      (p) => entries.get(p)?.size,
      largeScripts
    ).filter((rel) => {
      if ((entries.get(rel)!.size ?? 0) <= RAW_LIMIT) return true;
      notes.push(tooLargeNote(rel));
      return false;
    });
    // Team items: the text files agent workflows name. Same session, budget and hash check.
    const prompts = new Set(
      promptFileReads(
        files,
        (p) => kinds.get(p) === 'file',
        (p) => entries.get(p)?.size,
        extra
      )
    );
    extra.push(...prompts);
    const extraFiles = await pooled(
      extra,
      FETCH_CONCURRENCY,
      async (rel): Promise<RepoFile | null> => {
        const e = entries.get(rel)!;
        const r = await session.blob(e.sha, e.size ?? 0, true);
        if ('error' in r) {
          if (r.error !== 'budget') session.failed.push(`${rel}: ${r.error}`);
          return null;
        }
        const content = lf(r.text);
        if (overLimit(content)) {
          notes.push(tooLargeNote(rel));
          return null;
        }
        return { path: rel, content, route: prompts.has(rel) ? 'prompt-file' : 'hook-script' };
      }
    );
    for (const f of extraFiles) if (f) files.push(f);
    notes.push(...session.closingNotes());
    const environments = await readEnvironments(owner, repo, files, () => session.take());
    return {
      source: `${owner}/${repo}`,
      owner,
      repo,
      files,
      environments,
      notes,
      paths: plan.paths,
      pathsComplete: !listed.truncated && plan.complete,
      unfollowed: plan.unfollowed,
      ...(Object.keys(largeScripts).length ? { largeScripts } : {}),
    };
  } catch (err) {
    // "may be INCOMPLETE" is load-bearing — index.ts keys `incomplete` off it, so a total
    // fetch failure is never rendered as a clean bill of health.
    notes.push(
      `fetch degraded (${(err as Error)?.message ?? 'network error'}): results ${INCOMPLETE} (the repo could not be fetched).`
    );
    return { source: `${owner}/${repo}`, owner, repo, files: [], notes };
  }
}

/** C6-c: environment reads per scan. Real workflows name one or two. */
const MAX_ENVIRONMENT_READS = 10;

/** C6-c: does a `GET /repos/{o}/{r}/environments/{name}` answer require a reviewer? */
function requiresReviewer(json: unknown): boolean {
  const rules = (json as { protection_rules?: unknown }).protection_rules;
  return (
    Array.isArray(rules) &&
    rules.some((r) => {
      const rule = r as { type?: unknown; reviewers?: unknown };
      return (
        !!r &&
        rule.type === 'required_reviewers' &&
        Array.isArray(rule.reviewers) &&
        rule.reviewers.length > 0
      );
    })
  );
}

/** C6-c: ask GitHub which environments of the agent jobs require a reviewer. GitHub answers this
 *  for a public repository without special rights. One request per name, within `take` (the
 *  scan's request budget). undefined when any answer is unclear: nothing is credited then.
 *  A 404 is an environment that does not exist yet; GitHub creates it unprotected on first use. */
export async function readEnvironments(
  owner: string,
  repo: string,
  files: RepoFile[],
  take: () => boolean = () => true
): Promise<{ protected: string[] } | undefined> {
  const names = [
    ...new Set(
      files
        .filter((f) => (f.route ?? routeOf(f.path, new Set())) === 'workflow')
        .flatMap((f) => agentJobEnvironmentNames(f.content))
    ),
  ];
  const out: string[] = [];
  for (const name of names.slice(0, MAX_ENVIRONMENT_READS)) {
    if (!take()) return undefined;
    const { status, json } = await ghGet(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/environments/${encodeURIComponent(name)}`
    );
    if (status === 404) continue;
    if (status !== 200 || !json || typeof json !== 'object') return undefined;
    if (requiresReviewer(json)) out.push(name);
  }
  return { protected: out };
}

/** Resolve any input (URL | owner/repo | local path) to a RepoTree. */
export async function fetchTree(input: string, onProgress?: OnProgress): Promise<RepoTree> {
  if (isLocalPath(input)) {
    const tree = readLocalTree(input);
    // C6-c: the Action scans its checkout; it may ask GitHub about environments. A plain local
    // scan stays offline.
    if (process.env.NODE9_USAGE_SOURCE === 'action' && tree.owner && tree.repo)
      tree.environments = await readEnvironments(tree.owner, tree.repo, tree.files);
    return tree;
  }
  const parsed = parseRepoUrl(input);
  if (!parsed) {
    return {
      source: input,
      files: [],
      notes: [`Could not parse "${input}" as a GitHub repo or local path.`],
    };
  }
  return fetchGitHubTree(parsed.owner, parsed.repo, onProgress);
}
