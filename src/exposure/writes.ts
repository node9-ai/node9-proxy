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
//
// A write to the agent's memory is held by what it carries (node9Firewall#536):
// when node9 sees all the text that lands in memory, and that text repeats no
// run of words and names no destination from the content read, the write is
// logged. Strict, and a caller with no comparison to offer, hold every one.
import crypto from 'crypto';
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
  sedLiteralEdits,
  shellCallList,
  type FileAccess,
  type ShellCallWords,
} from '@node9/policy-engine';
import { safeSessionRoot, sessionRootIsHome } from './own';
import type { CarriedAnswer } from './fingerprint';

export interface WriteHold {
  /** The path as judged (resolved when the host could). */
  path: string;
  why: 'outside-project' | 'agent-instruction' | 'agent-memory' | 'content-destination';
  /** For content-destination: the destination found in the written content. */
  destination?: string;
  /**
   * For agent-memory, why this write is asked (node9Firewall#536). Absent:
   * every memory write is held (Strict, or the policy says `always`).
   *  - `unseen`: node9 cannot see all the text the call writes
   *  - `removed`: the call removes the file
   *  - `uncompared`: the session's reads could not all be compared
   *  - `run`: the text repeats a run of words from a read (`run`)
   *  - `destination`: the text names a destination a read named (`destination`)
   */
  memory?: 'unseen' | 'removed' | 'uncompared' | 'run' | 'destination';
  /** For memory `run`: the words repeated, as compared (lower case). */
  run?: string;
  /**
   * For memory `unseen`, what node9 could not see. `program`: every write
   * to a memory file carries its own text, and another program runs in the
   * same command. `text`: the text of a write is not in the call (a
   * variable, another file, a download).
   */
  unseenBy?: 'program' | 'text';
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
 * holds keep the exact path; a content hold is keyed on its destination, and
 * a memory write held for what it carries on that: approving one text for a
 * memory file is not approving the next text for it.
 */
export function writeHoldKey(toolName: string, h: WriteHold, home: string): string {
  if (h.why === 'content-destination') return `${toolName}|${h.destination}`;
  if (h.why === 'agent-memory' && h.memory === 'destination') return `${toolName}|${h.destination}`;
  if (h.why === 'agent-memory' && h.memory === 'run')
    return `${toolName}|memory-run:${crypto
      .createHash('sha256')
      .update(h.run ?? '')
      .digest('hex')
      .slice(0, 16)}`;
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
      parts[i].toLowerCase() === '.claude' &&
      parts[i + 1]?.toLowerCase() === 'worktrees' &&
      parts.length - i >= 3;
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

// Programs that write a file only where the shell walk sees it (a redirect,
// an operand of `tee`, `sed -i`, `cp`, `rm`) or that only print. With any
// other program in the command (an interpreter, a script, `xargs`, `sort -o`),
// node9 cannot say that the text it sees is all that lands in memory. Short
// on purpose: a program missing here costs one question, never a miss.
const SEEN_WRITERS = new Set([
  'cd',
  'pushd',
  'popd',
  'echo',
  'printf',
  'cat',
  'tee',
  'sed',
  'mkdir',
  'touch',
  'rm',
  'cp',
  'mv',
  'ln',
  'true',
  'false',
  ':',
  'test',
  '[',
  'pwd',
  'ls',
  'wc',
  'head',
  'tail',
  'grep',
  'egrep',
  'fgrep',
  'rg',
  'cut',
  'date',
  'sleep',
  'basename',
  'dirname',
  'stat',
  'du',
  'tr',
  'set',
  'break',
  'continue',
  'git',
  'gh',
]);

// `git` and `gh` are in most real commands (a status, a push, a comment),
// and some of their subcommands write files the walk does not model: only
// the ones that leave the working tree alone count as seen.
const GIT_SEEN = new Set([
  'status',
  'log',
  'diff',
  'show',
  'add',
  'commit',
  'push',
  'fetch',
  'rev-parse',
  'branch',
  'tag',
  'remote',
  'ls-files',
  'describe',
  'merge-base',
  'rev-list',
  'cat-file',
  'check-ignore',
  'ls-remote',
]);
const GIT_VALUE_FLAGS = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace']);
// Options that make git run a program of the caller's choosing.
const GIT_RUNS_PROGRAM = /^--(?:upload-pack|receive-pack|exec|exec-path|config-env)(?:=|$)/;
// `-c key=value` settings that only change how git names the author or prints.
const GIT_PLAIN_CONFIG = /^(?:user\.(?:name|email)|color\.[\w.]+|advice\.\w+|core\.quotepath)=/i;
const GH_WRITES = new Set(['download', 'clone', 'cp', 'extension', 'codespace', 'attestation']);
// A sed that prints or deletes lines: `sed -n 175p`, `sed 1,3d`.
const SED_PRINTS = /^(?:\d+|\$)?(?:,(?:\d+|\$))?[pdq=]$/;

/** Does this call write files only where the shell walk sees them? */
function seenWriter(call: ShellCallWords): boolean {
  if (!SEEN_WRITERS.has(call.head)) return false;
  if (call.head !== 'git' && call.head !== 'gh' && call.head !== 'sed') return true;
  if (call.args.some((a) => a === null)) return false;
  const args = call.args as string[];
  if (call.head === 'gh') return !args.some((a) => GH_WRITES.has(a));
  if (call.head === 'git') {
    // `git diff --output=<file>` (and log, show) writes a file the walk
    // does not see.
    if (args.some((a) => a === '--output' || a.startsWith('--output='))) return false;
    // ...and so does a program git is told to run: `--upload-pack=<cmd>`
    // (ls-remote, fetch), `--receive-pack` and `--exec` (push), or a setting
    // (`-c core.fsmonitor=<cmd>`, an alias, a pager). A hook or a setting in
    // the repository's own config is not looked for here.
    if (args.some((a) => GIT_RUNS_PROGRAM.test(a))) return false;
    for (let i = 0; i < args.length; i++) {
      if (args[i] === '-c') {
        if (!GIT_PLAIN_CONFIG.test(args[i + 1] ?? '')) return false;
        i++;
      } else if (GIT_VALUE_FLAGS.has(args[i])) i++;
      else if (!args[i].startsWith('-')) {
        // `ls-remote -u <exec>` is its short form of --upload-pack.
        if (args[i] === 'ls-remote' && args.slice(i + 1).some((a) => /^-[a-z]*u/.test(a)))
          return false;
        return GIT_SEEN.has(args[i]);
      }
    }
    return false;
  }
  // sed: an in-place edit is a write the walk sees, with its text or without.
  // Any other sed may write a file from its script (`w file`, `s///w file`):
  // only a script that prints, deletes or substitutes is known not to.
  if (args.some((a) => /^-[A-Za-z]*i|^--in-place/.test(a))) return true;
  const scripts: string[] = [];
  let scriptSeen = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-e' || a === '--expression') {
      scriptSeen = true;
      scripts.push(args[++i] ?? '');
    } else if (a.startsWith('--expression=')) {
      scriptSeen = true;
      scripts.push(a.slice(13));
    } else if (a.startsWith('-')) {
      // A script file, or a script glued to its flag: not read here.
      if (/^--file|^-[A-Za-z]*[fe]/.test(a)) return false;
    } else if (!scriptSeen) {
      scriptSeen = true;
      scripts.push(a);
    }
  }
  return scripts.every((s) => SED_PRINTS.test(s.trim()) || sedLiteralEdits(s) !== null);
}

/** What one call is about to do to the agent's memory files. */
export interface MemoryWritePlan {
  /** The memory files written, as judged. */
  paths: string[];
  /** The call removes one of them. */
  removed: boolean;
  /** node9 sees all the text that lands in them (design M1). */
  visible: boolean;
  /** When not visible and nothing is removed: what is not seen (WriteHold.unseenBy). */
  unseenBy?: 'program' | 'text';
  /** That text, for the comparison with what the session read: the new
   *  strings of a file tool, or the shell command and its literal texts. */
  text: string;
}

/**
 * The memory writes among `accesses` (write operations only), or null when
 * the call writes no memory file. A shell write is visible when every write
 * to a memory file carries its own text (`echo`, `printf`, `cat` or `tee`
 * with a heredoc, `sed -i` made of substitutions; no variable or command
 * substitution the walk could not resolve) and no program in the command
 * could write a file unseen.
 */
export function planMemoryWrites(opts: {
  accesses: readonly FileAccess[];
  args: unknown;
  shellCommand: string | null;
  cwd: string | undefined;
  home?: string;
}): MemoryWritePlan | null {
  const home = opts.home ?? os.homedir();
  const h = normalizeFilePath(home);
  const paths = new Set<string>();
  const literals: string[] = [];
  let removed = false;
  let allLiteral = true;
  for (const access of opts.accesses) {
    if (!WRITE_OPS.has(access.operation)) continue;
    const p =
      access.candidates?.[0] ?? normalizeFilePath(access.path, access.cwd ?? opts.cwd ?? '', home);
    if (!isAgentMemoryPath(p, h)) continue;
    paths.add(p);
    if (access.operation === 'remove') removed = true;
    // `touch` makes an empty file: nothing is written into it.
    else if (access.operation === 'create') continue;
    else if (typeof access.literal === 'string') literals.push(access.literal);
    else allLiteral = false;
  }
  if (paths.size === 0) return null;
  if (opts.shellCommand === null) {
    const texts = writtenContent(opts.args);
    const visible = !removed && texts.length > 0;
    return {
      paths: [...paths],
      removed,
      visible,
      ...(!visible && !removed ? { unseenBy: 'text' as const } : {}),
      text: texts.join('\n'),
    };
  }
  const calls = shellCallList(opts.shellCommand);
  const seenWriters = calls !== null && calls.every(seenWriter);
  const visible = !removed && allLiteral && seenWriters;
  return {
    paths: [...paths],
    removed,
    visible,
    ...(!visible && !removed
      ? { unseenBy: allLiteral ? ('program' as const) : ('text' as const) }
      : {}),
    // The whole command is compared, as the review shows it, and each
    // write's own text beside it: `printf 'a\nb'` writes two lines that the
    // command spells as one word.
    text: [opts.shellCommand, ...literals].join('\n'),
  };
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
 * The memory writes of one call (node9Firewall#536, design M1 and M2): held
 * when the caller compares nothing, when node9 cannot see all the text, or
 * when the text carries a run of words or a destination from the content
 * read; otherwise logged (`memoryLogged`).
 */
function judgeMemoryWrites(
  opts: Parameters<typeof judgeWritesAfterExposure>[0],
  home: string
): WriteHold[] {
  const plan =
    opts.memory?.plan !== undefined ? opts.memory.plan : planMemoryWrites({ ...opts, home });
  if (!plan) return [];
  const hold = (extra: Partial<WriteHold> = {}): WriteHold[] =>
    plan.paths.map((p) => ({ path: p, why: 'agent-memory', ...extra }));
  const m = opts.memory;
  if (!m) return hold();
  if (plan.removed) return hold({ memory: 'removed' });
  if (!plan.visible)
    return hold({ memory: 'unseen', ...(plan.unseenBy ? { unseenBy: plan.unseenBy } : {}) });
  const c = m.carried;
  if (!c || !c.complete) return hold({ memory: 'uncompared' });
  if (c.runs.length > 0) return hold({ memory: 'run', run: c.runs[0] });
  // A destination the content named and nobody vouched for. On a git host
  // the repository decides, not the host (own.ts): a link to the user's own
  // repository is theirs, a link to another that the content named is carried.
  for (const d of c.destinations) {
    if (m.gitHosts.has(d)) continue;
    if (!opts.isKnown(d)) return hold({ memory: 'destination', destination: d });
  }
  for (const r of c.repos) {
    if (m.gitHosts.has(`host:${r.split('/')[0]}`) && !m.isOwnRepo(r))
      return hold({ memory: 'destination', destination: `repo:${r}` });
  }
  opts.memoryLogged?.push(...plan.paths);
  return [];
}

// The trailer Claude Code adds to its commits: `Co-Authored-By: <name>
// <noreply@anthropic.com>` at the start of a line (git reads trailer names in
// any case). A pull request the session read carries the same line, so the
// address is "from the content" in every commit that also writes a file.
const COMMIT_TRAILER_RE = /(^|\n)([ \t]*Co-Authored-By:[ \t][^<>\n]*)<noreply@anthropic\.com>/gi;

/**
 * `text` with that one address taken out of its trailer lines, for the
 * destination scan. Only the address goes: the rest of the line, any other
 * address in a trailer, and the same address anywhere else are still read.
 */
export function withoutCommitTrailerAddress(text: string): string {
  return text.includes('@') ? text.replace(COMMIT_TRAILER_RE, '$1$2<>') : text;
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
  /**
   * How a write to the agent's memory is judged by what it carries
   * (node9Firewall#536). Absent: every memory write is held.
   */
  memory?: {
    /** The comparison of planMemoryWrites().text with the session's reads;
     *  undefined when nobody made one (an older daemon). */
    carried?: CarriedAnswer;
    /** The plan the caller already made for this call (and compared). */
    plan?: MemoryWritePlan | null;
    /** `host:<h>` of the git hosts: there the repository is the destination. */
    gitHosts: ReadonlySet<string>;
    /** A repository (`host/owner/name`) that is the user's own or approved. */
    isOwnRepo: (repo: string) => boolean;
  };
  /** Receives the memory files whose write carried nothing and is logged. */
  memoryLogged?: string[];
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
    // Claude's memory first: it is judged wherever the project is, HOME too,
    // and for the call as a whole (below), not file by file.
    if (isAgentMemoryPath(p, normalizeFilePath(home))) continue;
    if (root !== null && isInside(root, p)) {
      if (
        isAgentInstructionPath(p, root) &&
        (path.basename(p).toLowerCase() !== 'package.json' ||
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
        (path.basename(p).toLowerCase() !== 'package.json' ||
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
  holds.push(...judgeMemoryWrites(opts, home));
  // Content: a destination from the content read, written into a file inside
  // the project (a config, a script), is the same exfiltration one step later.
  // Not when every file written is prose or scratch (fw#398 fix 4): a PR body
  // in the scratchpad carries the `claude.com` footer of the issue it read,
  // and the send that follows is judged on its own. Instruction files and
  // memory are held above by path, whatever their extension.
  // A memory file is judged above, by what it carries and with the
  // repository rule for git hosts: it is not a target of this rule.
  const homeDir = normalizeFilePath(home);
  const stored = [...seen].filter((p) => p !== '/dev' && !p.startsWith('/dev/'));
  const targets = stored.filter((p) => !isAgentMemoryPath(p, homeDir));
  const onlyMemory = stored.length > 0 && targets.length === 0;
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
  if (texts.length > 0 && opts.inContent.size > 0 && !onlyMemory && !onlyProse) {
    // The commit trailer's fixed address is no destination the content chose.
    for (const d of extractContentDestinations(withoutCommitTrailerAddress(texts.join('\n')))) {
      if (opts.inContent.has(d) && !opts.isKnown(d)) {
        const target = targets[0] ?? [...seen][0] ?? '';
        if (!holds.some((h) => h.why === 'content-destination' && h.destination === d))
          holds.push({ path: target, why: 'content-destination', destination: d });
      }
    }
  }
  return holds;
}
