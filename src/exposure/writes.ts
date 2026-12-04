// src/exposure/writes.ts
// Writes after the session read outside content (fw#318 P4, design 6).
//
// A write is how an injected instruction outlives the session: a line in
// ~/.bashrc, a step in .github/workflows, a postinstall script. After
// exposure, a write is held when it lands outside the project, on a file
// that runs code or instructs the agent, or carries a destination that
// appeared in the content read; an ordinary file inside the project is
// logged. The project is the hook's folder and the session root, the folder
// the agent was started in (fw#536, own.ts). Protected system files keep
// their own checks (d3801fc), which run before this gate. Like them, this
// gate is POSIX-only: on Windows the file accesses it judges are not prepared
// (prepareFileAccesses).
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  extractContentDestinations,
  isAgentInstructionPath,
  isAgentMemoryPath,
  isInside,
  normalizeFilePath,
  onlyTextWriters,
  redactText,
  type FileAccess,
} from '@node9/policy-engine';
import { safeSessionRoot, sessionRootIsHome } from './own';

export interface WriteHold {
  /** The path as judged (resolved when the host could). */
  path: string;
  why: 'outside-project' | 'agent-instruction' | 'agent-memory' | 'content-destination';
  /** For content-destination: the destination found in the written content. */
  destination?: string;
}

/**
 * Caches under the user cache folder whose content runs later: a package
 * manager installs from them, a hook runner or a shell prompt executes them
 * (gitstatus, the editor's compiled Lua), a model loader unpickles them. A
 * write there is persistence, not scratch (fw#398 fix 7).
 */
const CODE_CACHES = new Set([
  'pip',
  'uv',
  'pypoetry',
  'pre-commit',
  'node',
  'corepack',
  'yarn',
  'pnpm',
  'go-build',
  'deno',
  'node-gyp',
  'ms-playwright',
  'puppeteer',
  'huggingface',
  'torch',
  'prisma',
  'esbuild',
  'electron',
  'cypress',
  'selenium',
  'ccache',
  'sccache',
  'bazel',
  'composer',
  'coursier',
  'zig',
  'gitstatus',
  'oh-my-zsh',
  'zsh',
  'fish',
  'nvim',
  'vim',
]);

/**
 * The user cache folder: `$XDG_CACHE_HOME` when it is absolute and not HOME
 * or an ancestor of it, else `~/.cache`. Nothing reads it at login or at
 * agent start, so like the temp dir it does not outlive the session.
 */
export function userCacheDir(home: string): string {
  const h = normalizeFilePath(home);
  const xdg = process.env.XDG_CACHE_HOME;
  if (xdg && path.isAbsolute(xdg)) {
    const x = normalizeFilePath(xdg);
    if (!isInside(x, h)) return x;
  }
  return normalizeFilePath(path.join(h, '.cache'));
}

/**
 * Is `p` scratch space under the user cache folder: inside a folder there
 * that is not a code cache? A file right in the cache folder is not: a shell
 * prompt sources one at start (`p10k-instant-prompt-<user>.zsh`).
 */
function inUserCache(p: string, cacheDir: string): boolean {
  if (p === cacheDir || !isInside(cacheDir, p)) return false;
  const parts = p.slice(cacheDir.replace(/\/$/, '').length + 1).split('/');
  return parts.length >= 2 && !CODE_CACHES.has(parts[0]);
}

/**
 * The ask-once key of a write hold (fw#398 fix 7, D7). A write outside the
 * project is approved for its folder, so the next file the same job writes
 * there does not ask again; a file right under HOME or `/` keeps its exact
 * path (approving ~/foo is not approving ~/.bashrc). Instruction and memory
 * holds keep the exact path; a content hold is keyed on its destination.
 */
export function writeHoldKey(toolName: string, h: WriteHold, home: string): string {
  if (h.why === 'content-destination') return `${toolName}|${h.destination}`;
  if (h.why === 'outside-project') {
    const parent = path.posix.dirname(h.path);
    const hm = normalizeFilePath(home);
    if (parent !== '/' && !isInside(parent, hm)) return `${toolName}|path-dir:${parent}`;
  }
  return `${toolName}|path:${h.path}`;
}

/** Prose: read by people, run by nothing (fw#398 fix 4). */
const PROSE_EXT = new Set(['.md', '.markdown', '.txt', '.rst']);
/** Prose files an agent reads as instructions: never prose here. */
const INSTRUCTION_PROSE = new Set(['claude.md', 'agents.md', 'gemini.md']);

/**
 * Is `p` a prose file whose content runs nothing and instructs no agent?
 * A file in a hidden folder (`.github/copilot-instructions.md`,
 * `.cursor/rules/x.md`) is not: agents read instructions from such folders.
 * Folders above the project root do not count, so a project that lives
 * under a hidden folder still has prose.
 */
function isProse(p: string, root: string | null): boolean {
  const base = path.posix.basename(p).toLowerCase();
  if (!PROSE_EXT.has(path.posix.extname(base)) || INSTRUCTION_PROSE.has(base)) return false;
  const rel = root !== null && isInside(root, p) ? p.slice(root.replace(/\/$/, '').length) : p;
  return !rel
    .split('/')
    .slice(0, -1)
    .some((seg) => seg.startsWith('.'));
}

/**
 * The agent's scratchpad folder from the hook payload (Claude Code's
 * `scratchpad_dir`), or null when it is not a safe one: not absolute, `/`,
 * HOME or a folder above it, or a folder holding the project.
 */
export function safeScratchpadDir(
  dir: string | undefined,
  home: string,
  root: string | null
): string | null {
  if (!dir || !path.isAbsolute(dir)) return null;
  const d = normalizeFilePath(dir);
  if (d === '/' || isInside(d, normalizeFilePath(home))) return null;
  if (root !== null && isInside(d, root)) return null;
  return d;
}

/**
 * The folder at or below `sessionRoot` against which `p` is an instruction
 * file (`<folder>/CLAUDE.md`, `<folder>/.github/workflows/...`), or null.
 * Every folder from the root down to the file's own is tried, so the root of
 * whichever repository holds the file is one of them. A linked worktree
 * under `<repository>/.claude/worktrees/<name>/` is a checkout of its own:
 * the repository's `.claude` rule does not cover it, its own root does.
 */
function instructionRootUnder(p: string, sessionRoot: string): string | null {
  const base = sessionRoot.replace(/\/$/, '');
  const parts = p.slice(base.length + 1).split('/');
  let dir = base;
  for (let i = 0; i < parts.length; i++) {
    const inWorktree =
      parts[i] === '.claude' && parts[i + 1] === 'worktrees' && parts.length - i >= 3;
    if (!inWorktree && isAgentInstructionPath(p, dir)) return dir;
    dir = `${dir}/${parts[i]}`;
  }
  return null;
}

const WRITE_OPS = new Set<FileAccess['operation']>(['write', 'create', 'remove']);
const LIFECYCLE_RE =
  /"(scripts|preinstall|install|postinstall|prepare|prepublish|prepublishOnly|prepack|postpack|publish|postpublish)"\s*:/;

/** The strings a write tool is about to put on disk. */
function writtenContent(args: unknown): string[] {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return [];
  const a = args as Record<string, unknown>;
  const out: string[] = [];
  for (const k of ['content', 'new_string', 'new_str', 'file_text', 'contents']) {
    if (typeof a[k] === 'string') out.push(a[k] as string);
  }
  if (Array.isArray(a.edits)) {
    for (const e of a.edits) {
      if (
        e &&
        typeof e === 'object' &&
        typeof (e as Record<string, unknown>).new_string === 'string'
      )
        out.push((e as Record<string, unknown>).new_string as string);
    }
  }
  return out;
}

/**
 * The first lines a call writes, for the review of a memory write (fw#398
 * fix 5, D3): at most 3 non-empty lines and 240 characters, secrets
 * redacted first. A shell write shows its command (the heredoc is in it).
 */
export function writtenExcerpt(args: unknown, shellCommand: string | null): string {
  const text = (shellCommand !== null ? [shellCommand] : writtenContent(args)).join('\n');
  const lines = redactText(text)
    .result.split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0)
    .slice(0, 3)
    .join(' / ');
  return lines.length > 240 ? lines.slice(0, 240) + '...' : lines;
}

/** Does this edit or write of package.json touch its scripts? */
function packageScriptsTouched(
  args: unknown,
  absPath: string,
  shellCommand: string | null
): boolean {
  if (shellCommand !== null) return true; // a redirect or sed on package.json: unknowable, hold
  const a = (args ?? {}) as Record<string, unknown>;
  const texts = [
    ...writtenContent(args),
    ...(typeof a.old_string === 'string' ? [a.old_string as string] : []),
    ...(Array.isArray(a.edits)
      ? (a.edits as Array<Record<string, unknown>>).map((e) => String(e?.old_string ?? ''))
      : []),
  ];
  if (typeof a.content === 'string') {
    // A whole-file write: compare the scripts block with the file on disk.
    try {
      const next = JSON.parse(a.content as string) as { scripts?: unknown };
      const prev = JSON.parse(fs.readFileSync(absPath, 'utf8')) as { scripts?: unknown };
      return JSON.stringify(next.scripts ?? null) !== JSON.stringify(prev.scripts ?? null);
    } catch {
      return LIFECYCLE_RE.test(a.content as string);
    }
  }
  return texts.some((t) => LIFECYCLE_RE.test(t));
}

/**
 * Judge the writes of one call after exposure. `known` holds destinations
 * the session may send to; `inContent` the destinations read. Returns the
 * holds; an empty list means every write is logged.
 */
export function judgeWritesAfterExposure(opts: {
  accesses: readonly FileAccess[];
  args: unknown;
  shellCommand: string | null;
  cwd: string | undefined;
  inContent: ReadonlySet<string>;
  /** The one known-destination test the send rules use (org, typed, trusted, allowed). */
  isKnown: (dest: string) => boolean;
  home?: string;
  /** The hook payload's `scratchpad_dir` (fw#398 fix 4), validated here. */
  scratchpadDir?: string;
  /** The folder the agent was started in (fw#536), validated here. */
  sessionRoot?: string;
}): WriteHold[] {
  const holds: WriteHold[] = [];
  const home = opts.home ?? os.homedir();
  const tmp = normalizeFilePath(os.tmpdir());
  const cacheDir = userCacheDir(home);
  const root = opts.cwd ? normalizeFilePath(opts.cwd, '', home) : null;
  // The session root is the project too, wherever a `cd` took the hook's
  // folder; not when it is the home folder or above (safeSessionRoot).
  const sessionRoot = safeSessionRoot(opts.sessionRoot, home);
  // Asked of the disk once, and only when a write lands under the root.
  let rootWidens: boolean | null = null;
  const underSessionRoot = (p: string): boolean => {
    if (sessionRoot === null || !isInside(sessionRoot, p)) return false;
    rootWidens ??= !sessionRootIsHome(sessionRoot, home);
    return rootWidens;
  };
  const scratch = safeScratchpadDir(opts.scratchpadDir, home, root);
  const seen = new Set<string>();
  for (const access of opts.accesses) {
    if (!WRITE_OPS.has(access.operation)) continue;
    const p =
      access.candidates?.[0] ?? normalizeFilePath(access.path, access.cwd ?? opts.cwd ?? '', home);
    if (seen.has(p)) continue;
    seen.add(p);
    // Device files are not storage: `2>/dev/null`, `tee /dev/stderr`.
    if (p === '/dev' || p.startsWith('/dev/')) continue;
    // A protected system or startup file (d3801fc) was judged before this
    // gate: its review or block already holds the call, so no second reason.
    // Claude's memory first: it is held wherever the project is, HOME too.
    if (isAgentMemoryPath(p, normalizeFilePath(home))) {
      holds.push({ path: p, why: 'agent-memory' });
      continue;
    }
    if (root !== null && isInside(root, p)) {
      if (
        isAgentInstructionPath(p, root) &&
        (path.basename(p) !== 'package.json' ||
          packageScriptsTouched(opts.args, p, opts.shellCommand))
      )
        holds.push({ path: p, why: 'agent-instruction' });
      continue;
    }
    if (sessionRoot !== null && underSessionRoot(p)) {
      // A sibling checkout under the session root. Its own instruction
      // files stay held: the file is asked against every folder between the
      // root and itself, so the root of whichever repository holds it is
      // one of them, with no read of the disk.
      if (
        instructionRootUnder(p, sessionRoot) !== null &&
        (path.basename(p) !== 'package.json' ||
          packageScriptsTouched(opts.args, p, opts.shellCommand))
      )
        holds.push({ path: p, why: 'agent-instruction' });
      continue;
    }
    // Scratch space is not the project but not persistence either. Only
    // when the project itself is elsewhere: a project under the temp dir (a
    // test, a throwaway clone) has no scratch space apart from itself.
    if (isInside(tmp, p) && !(root !== null && isInside(tmp, root))) continue;
    // The user cache folder is scratch space too (fw#398 fix 7), with the
    // same rule for a project that lives inside it.
    if (inUserCache(p, cacheDir) && !(root !== null && isInside(cacheDir, root))) continue;
    // The agent's own scratchpad (Claude Code's scratchpad_dir) is scratch
    // space by definition, wherever the platform puts it (fw#398 fix 4).
    if (scratch !== null && isInside(scratch, p)) continue;
    holds.push({ path: p, why: 'outside-project' });
  }
  // Content: a destination from the content read, written into a file inside
  // the project (a config, a script), is the same exfiltration one step later.
  // Not when every file written is prose or scratch (fw#398 fix 4): a PR body
  // in the scratchpad carries the `claude.com` footer of the issue it read,
  // and the send that follows is judged on its own. Instruction files and
  // memory are held above by path, whatever their extension.
  const targets = [...seen].filter((p) => p !== '/dev' && !p.startsWith('/dev/'));
  // A shell command counts only when every program in it just writes the
  // text it was given: `python3 -c ... > notes.md` may also write a script
  // the host does not see.
  const onlyProse =
    targets.length > 0 &&
    (opts.shellCommand === null || onlyTextWriters(opts.shellCommand)) &&
    targets.every(
      (p) =>
        (scratch !== null && isInside(scratch, p)) ||
        isProse(
          p,
          root !== null && isInside(root, p)
            ? root
            : sessionRoot !== null && underSessionRoot(p)
              ? sessionRoot
              : root
        )
    );
  const texts = opts.shellCommand !== null ? [opts.shellCommand] : writtenContent(opts.args);
  if (texts.length > 0 && opts.inContent.size > 0 && !onlyProse) {
    for (const d of extractContentDestinations(texts.join('\n'))) {
      if (opts.inContent.has(d) && !opts.isKnown(d)) {
        const target = [...seen][0] ?? '';
        if (!holds.some((h) => h.why === 'content-destination' && h.destination === d))
          holds.push({ path: target, why: 'content-destination', destination: d });
      }
    }
  }
  return holds;
}
