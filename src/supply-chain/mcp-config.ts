// src/supply-chain/mcp-config.ts
// The packages a file write would have an MCP server launch (node9Firewall#514).
//
// An agent can register an MCP server by writing the config file itself:
// `.mcp.json`, `~/.claude.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
// `~/.gemini/settings.json`, `~/.codex/config.toml` and the like. The host then
// starts `"command": "npx", "args": ["-y", "pkg"]` on its own, and no hook sees
// that run. So the write is where the package check has to happen.
//
// What is read: the file as it will be after the call (a whole write, or an
// edit or a patch applied to the file on disk), parsed as JSON, JSON with
// comments, or TOML. Server entries are found by shape (a `command` under a
// servers key), not by file name, so a config location this file has never
// heard of is covered too. Only entries the call ADDS or CHANGES are returned:
// rewriting a file leaves the servers already in it alone.
//
// When the result cannot be parsed (an edit whose old text is not found, a
// patch hunk that does not apply, a file that is not valid JSON), the written
// text alone is scanned for `command` / `args` pairs.
//
// A shell command can write the same file with no file tool. Its operations
// are followed in order to what each file ends up holding: a heredoc, echo,
// printf or tee spell the content out (a whole write or an append); a copy or
// a move brings another file's content; a jq, sed, python or node one-liner
// carries the entry in its words, which are scanned as written text. Only a
// command that writes a config file is read: one that names or quotes it is not.
//
// Contract: reads at most the files the call names, and returns nothing for a
// file that is not JSON or TOML by its extension. What it could not read is
// returned as `misses`, never passed over in silence. It throws only on a bug;
// runPackageCheck catches that, allows the call and records the failure, as it
// does for every other failed lookup.
import fs from 'fs';
import os from 'os';
import path from 'path';
import { parse as parseToml } from 'smol-toml';
import {
  extractMcpLaunchInstalls,
  fileToolOperation,
  mcpLaunchCommandLine,
  mcpServerLaunches,
  shellFileOps,
  type McpLaunch,
  type PackageInstallRequest,
} from '@node9/policy-engine';

/** Config files are JSON (with or without comments) or TOML. */
const CONFIG_EXT_RE = /\.(?:json|jsonc|toml)$/i;
/** ~/.claude.json grows with use, into megabytes. Past this the file is not
 *  read, and the edit is reported as not checked (a miss), never as clean. */
const MAX_FILE_BYTES = 16 * 1024 * 1024;
/** The written-text scan is for edits and broken documents, not for data files. */
const MAX_FRAGMENT_CHARS = 1024 * 1024;
/** New server entries checked per call; a config holds a handful. */
const MAX_NEW_LAUNCHES = 2000;
/** A text that may name MCP servers at all (the engine's SERVERS_KEY_RE, as text). */
const MCP_MARKER_RE = /mcp|modelcontextprotocol|"servers"|context_servers/i;

/**
 * Could this text, once parsed, hold a server entry? The test that keeps a
 * lockfile or a data file (megabytes, and never a config) away from the
 * parser. It must never be stricter than the parser itself: a backslash
 * escape can spell any key (`"command"`), so a text with one always
 * passes, and the key is looked for as a quoted word, with nothing assumed
 * about what stands between it and its colon (a comment may).
 */
function mayHoldServers(text: string, file: string): boolean {
  if (/\\u/i.test(text)) return true;
  if (/\.toml$/i.test(file)) return text.includes('command');
  if (!text.includes('"command"')) return false;
  return /mcp/i.test(path.basename(file)) || MCP_MARKER_RE.test(text);
}

/** Could this piece of text spell a `command` key? An escape can spell any key. */
const mayNameCommand = (text: string): boolean => text.includes('command') || /\\u/i.test(text);

export interface McpConfigInstalls {
  requests: PackageInstallRequest[];
  /** The new launches as shell lines, for the registry-override reader. */
  commandLine: string;
  /** What could not be read, in words; the caller records it. */
  misses: string[];
  /**
   * An MCP config file is written with content node9 could not follow (the
   * command is past what the shell reader takes in, or the file's place or
   * source is not known): the caller asks rather than allows.
   */
  unreadable?: string[];
}

const NONE: McpConfigInstalls = { requests: [], commandLine: '', misses: [] };

type Args = Record<string, unknown>;

const PATH_KEYS = ['file_path', 'path', 'filename', 'filePath'];

/** The file a write tool (or one edit of it) names, absolute, or null. */
function targetPath(a: Args, cwd: string | undefined): string | null {
  for (const key of PATH_KEYS) {
    const v = a[key];
    if (typeof v === 'string' && v) return absolute(v, cwd);
  }
  return null;
}

function absolute(p: string, cwd: string | undefined): string | null {
  // `$HOME` is how a shell command spells what a file tool spells `~`.
  let v = p.replace(/^(?:\$HOME|\$\{HOME\})(?=\/|$)/, '~');
  if (v === '~' || v.startsWith('~/')) v = path.join(os.homedir(), v.slice(1));
  if (path.isAbsolute(v)) return path.normalize(v);
  return cwd && path.isAbsolute(cwd) ? path.resolve(cwd, v) : null;
}

/** Never wait on a FIFO the path may name; 0 where the flag does not exist. */
const OPEN_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0);

/** The file as it is on disk; null when absent, unreadable or not a regular
 *  file, and 'too-large' past the cap. Opened once and judged on that handle:
 *  a stat by name, then a read by name, could look at two different files. */
function readCapped(file: string): string | null | 'too-large' {
  let fd: number | undefined;
  try {
    fd = fs.openSync(file, OPEN_FLAGS);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return null;
    if (st.size > MAX_FILE_BYTES) return 'too-large';
    const text = fs.readFileSync(fd, 'utf8');
    // It may have grown since the stat.
    return Buffer.byteLength(text, 'utf8') > MAX_FILE_BYTES ? 'too-large' : text;
  } catch {
    return null; // absent or unreadable: the call is judged on what it writes
  } finally {
    if (fd !== undefined)
      try {
        fs.closeSync(fd);
      } catch {
        // already closed: nothing to release
      }
  }
}

/** Comments and trailing commas removed, strings left as written. */
export function stripJsonComments(text: string): string {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, Math.min(j + 1, n));
      i = j + 1;
    } else if (c === '/' && text[i + 1] === '/') {
      while (i < n && text[i] !== '\n') i++;
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end < 0 ? n : end + 2;
    } else if (c === ',') {
      // A comma before a closing bracket (comments already skipped on the way).
      let j = i + 1;
      for (;;) {
        while (j < n && /\s/.test(text[j])) j++;
        if (text[j] === '/' && text[j + 1] === '/') {
          while (j < n && text[j] !== '\n') j++;
        } else if (text[j] === '/' && text[j + 1] === '*') {
          const end = text.indexOf('*/', j + 2);
          j = end < 0 ? n : end + 2;
        } else break;
      }
      if (text[j] !== '}' && text[j] !== ']') out += c;
      i++;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

/** The parsed document, or undefined when it is not valid in its format. */
function parseConfig(text: string, file: string): unknown {
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text; // a byte-order mark
  try {
    if (/\.toml$/i.test(file)) return parseToml(body);
    try {
      return JSON.parse(body);
    } catch {
      return JSON.parse(stripJsonComments(body));
    }
  } catch {
    return undefined; // not valid: the caller falls back to the written text
  }
}

/** The server launches of a config text, or null when it does not parse. */
function launchesOf(text: string, file: string, misses: string[]): McpLaunch[] | null {
  const parsed = parseConfig(text, file);
  if (parsed === undefined) return null;
  return mcpServerLaunches(parsed, {
    // A file named for MCP may be a bare map of servers, with no wrapping key.
    rootIsServers: /mcp/i.test(path.basename(file)),
    onTruncated: () =>
      misses.push(`${path.basename(file)} is too large to walk whole: not every entry was read`),
  });
}

// ── The written-text scan ───────────────────────────────────────────────────

interface Token {
  kind: 'command' | 'args';
  /** The object or table the key sits in; 0 when the text starts inside one. */
  scope: number;
  values: string[];
}

/**
 * The `command` and `args` keys of a piece of config text, in order, each with
 * the object (JSON `{…}`, TOML inline table or `[table]`) it sits in. One pass
 * over the text, every character read once: the text may be hostile, and this
 * runs on the hook's path.
 */
function scanKeys(text: string, toml: boolean, loose: boolean): Token[] {
  const tokens: Token[] = [];
  const n = text.length;
  const sep = toml ? '=' : ':';
  let nextScope = 1;
  let table = 0;
  const open: number[] = [];
  let lineStart = true;
  let i = 0;

  const skipLine = (at: number): number => {
    const e = text.indexOf('\n', at);
    return e < 0 ? n : e;
  };
  /** Past whitespace and comments. */
  const skipBlank = (at: number): number => {
    let j = at;
    for (;;) {
      while (j < n && /\s/.test(text[j])) j++;
      if (!toml && text[j] === '/' && text[j + 1] === '/') j = skipLine(j);
      else if (!toml && text[j] === '/' && text[j + 1] === '*') {
        const e = text.indexOf('*/', j + 2);
        j = e < 0 ? n : e + 2;
      } else if (toml && text[j] === '#') j = skipLine(j);
      else return j;
    }
  };
  /** A quoted string starting at `at`: its value (undefined when it never
   *  closes) and the offset after it. */
  const readString = (at: number): { value: string | undefined; end: number } => {
    if (text[at] === "'") {
      const e = text.indexOf("'", at + 1);
      return e < 0 ? { value: undefined, end: n } : { value: text.slice(at + 1, e), end: e + 1 };
    }
    let j = at + 1;
    while (j < n && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
    if (j >= n) return { value: undefined, end: n };
    const raw = text.slice(at, j + 1);
    try {
      const v: unknown = JSON.parse(raw);
      return { value: typeof v === 'string' ? v : undefined, end: j + 1 };
    } catch {
      return { value: raw.slice(1, -1), end: j + 1 }; // an escape JSON does not know
    }
  };
  // Loose: text out of a program (a jq filter, a JS or Python literal), where
  // strings may be single-quoted and keys bare.
  const bare = toml || loose;
  const isQuote = (c: string): boolean => c === '"' || (bare && c === "'");
  /** The strings of the array starting at `at`, nested ones included. An array
   *  that never closes ends with the text. */
  const readArray = (at: number): { values: string[]; end: number } => {
    const values: string[] = [];
    let depth = 0;
    let j = at;
    while (j < n) {
      const c = text[j];
      if (isQuote(c)) {
        const s = readString(j);
        if (s.value !== undefined) values.push(s.value);
        j = s.end;
      } else if (c === '[') {
        depth++;
        j++;
      } else if (c === ']') {
        j++;
        if (--depth === 0) break;
      } else {
        const k = skipBlank(j);
        j = k > j ? k : j + 1;
      }
    }
    return { values, end: j };
  };
  /** The value after a `command` or `args` key; the offset after it. */
  const readValue = (kind: Token['kind'], at: number): number => {
    const j = skipBlank(at);
    const scope = open.length > 0 ? open[open.length - 1] : table;
    if (text[j] === '[') {
      // `args`, or the whole argv given as `command` (opencode).
      const a = readArray(j);
      if (kind === 'args' || a.values.length > 0) tokens.push({ kind, scope, values: a.values });
      return a.end;
    }
    if (kind === 'command' && j < n && isQuote(text[j])) {
      const s = readString(j);
      if (s.value) tokens.push({ kind, scope, values: [s.value] });
      return s.end;
    }
    return j;
  };
  const keyKind = (word: string | undefined): Token['kind'] | null =>
    word === 'command' || word === 'args' ? word : null;

  while (i < n) {
    const c = text[i];
    if (c === '\n') {
      lineStart = true;
      i++;
    } else if (/\s/.test(c)) i++;
    else if (!toml && c === '/' && (text[i + 1] === '/' || text[i + 1] === '*')) i = skipBlank(i);
    else if (toml && c === '#') i = skipLine(i);
    else if (toml && c === '[' && lineStart && open.length === 0) {
      table = nextScope++; // a table header: what follows is another entry
      i = skipLine(i);
    } else if (c === '{') {
      open.push(nextScope++);
      lineStart = false;
      i++;
    } else if (c === '}') {
      open.pop();
      i++;
    } else if (isQuote(c)) {
      lineStart = false;
      const s = readString(i);
      const j = skipBlank(s.end);
      const kind = text[j] === sep ? keyKind(s.value) : null;
      i = kind ? readValue(kind, j + 1) : s.end;
    } else if (bare && /[A-Za-z_]/.test(c)) {
      // A bare key, dotted or not: `command`, `mcp_servers.x.command`.
      lineStart = false;
      let j = i;
      while (j < n && /[\w.-]/.test(text[j])) j++;
      const word = text.slice(i, j).split('.').pop();
      let k = j;
      while (text[k] === ' ' || text[k] === '\t') k++;
      const kind = text[k] === sep ? keyKind(word) : null;
      i = kind ? readValue(kind, k + 1) : j;
    } else {
      lineStart = false;
      i++;
    }
  }
  return tokens;
}

/**
 * `command` / `args` pairs in a piece of config text that is not a whole
 * document (the new text of an edit, the added lines of a patch). No key path
 * is known here, so the caller only asks when the file is an MCP config.
 *
 * A command takes the `args` of its own object. Where the text starts in the
 * middle of an entry there are no bounds, and it is read with the nearest
 * `args` on each side (up to the neighbouring command), both when both exist.
 * A wrong pairing can only add a lookup; a missed one would hide a package.
 */
export function fragmentLaunches(
  text: string,
  toml: boolean,
  loose = false,
  /** Commands to read an `args` with when its own object names none: a text
   *  that changes only the arguments of an entry the file already has. */
  orphanCommands: string[] = []
): McpLaunch[] {
  if (text.length > MAX_FRAGMENT_CHARS) return [];
  if (!mayNameCommand(text) && !(orphanCommands.length > 0 && text.includes('args'))) return [];
  const byScope = new Map<number, Token[]>();
  for (const t of scanKeys(text, toml, loose)) {
    const list = byScope.get(t.scope);
    if (list) list.push(t);
    else byScope.set(t.scope, [t]);
  }
  const out: McpLaunch[] = [];
  for (const list of byScope.values()) {
    if (!list.some((t) => t.kind === 'command')) {
      for (const t of list)
        for (const command of orphanCommands) out.push({ command, args: t.values });
      continue;
    }
    for (let k = 0; k < list.length; k++) {
      if (list[k].kind !== 'command') continue;
      const [command, ...own] = list[k].values;
      const after = list[k + 1]?.kind === 'args' ? list[k + 1] : undefined;
      const before = list[k - 1]?.kind === 'args' ? list[k - 1] : undefined;
      const sides = [after, before].filter((t): t is Token => t !== undefined);
      if (sides.length === 0) out.push({ command, args: own });
      for (const t of sides) out.push({ command, args: [...own, ...t.values] });
    }
  }
  return out;
}

// ── What the call writes ────────────────────────────────────────────────────

interface Edit {
  from: string;
  to: string;
  all: boolean;
}

/** A patch hunk: the lines it expects and the lines it leaves. */
interface Hunk {
  from: string[];
  to: string[];
}

interface FileWrite {
  /** The file the call writes, absolute. */
  file: string;
  /** Where its current content is, when that is another path (a patch that moves it). */
  source?: string;
  /** The whole new content, when the call writes one. */
  whole: string | null;
  /** Every other string the call puts into the file. */
  parts: string[];
  edits: Edit[] | null;
  hunks?: Hunk[];
  /** Text added to the end of the file (a shell `>>`). */
  append?: string;
  /** The launches found in `parts` when they are words of a shell command,
   *  not config text (read once, for every file the command names). */
  carried?: McpLaunch[];
  /** The file is not read: where it is cannot be told from the command. */
  noDisk?: boolean;
}

/** The argument names for an edit's old and new text, by tool family. */
const EDIT_PAIRS: Array<[string, string]> = [
  ['old_string', 'new_string'],
  ['old_str', 'new_str'],
  ['oldString', 'newString'],
];
const WHOLE_KEYS = ['content', 'contents', 'file_text'];
/** New text with no old text beside it: an insert. */
const INSERT_KEYS = ['insert_text', 'code'];

function editOf(r: Args): Edit | null {
  for (const [f, t] of EDIT_PAIRS) {
    if (typeof r[f] === 'string' && typeof r[t] === 'string')
      return { from: r[f] as string, to: r[t] as string, all: r.replace_all === true };
  }
  return null;
}

/** The file writes of a Write / Edit / MultiEdit call, one per file it names. */
function toolWrites(a: Args, cwd: string | undefined): FileWrite[] {
  const top = targetPath(a, cwd);
  let whole: string | null = null;
  for (const k of WHOLE_KEYS) if (typeof a[k] === 'string') whole = a[k] as string;
  if (whole !== null) return top ? [{ file: top, whole, parts: [], edits: null }] : [];

  const byFile = new Map<string, FileWrite>();
  const at = (file: string): FileWrite => {
    let w = byFile.get(file);
    if (!w) byFile.set(file, (w = { file, whole: null, parts: [], edits: [] }));
    return w;
  };
  const take = (r: Args, file: string | null): void => {
    if (!file) return;
    const edit = editOf(r);
    const w = at(file);
    if (edit) {
      w.parts.push(edit.to);
      w.edits?.push(edit);
      return;
    }
    // New text with no old text: it cannot be applied, only read.
    for (const [, t] of EDIT_PAIRS) if (typeof r[t] === 'string') w.parts.push(r[t] as string);
    for (const k of INSERT_KEYS) if (typeof r[k] === 'string') w.parts.push(r[k] as string);
    w.edits = null;
  };
  if (Array.isArray(a.edits)) {
    // MultiEdit providers share one top-level path or put it on each edit.
    for (const e of a.edits)
      if (e && typeof e === 'object') take(e as Args, targetPath(e as Args, cwd) ?? top);
  } else take(a, top);
  return [...byFile.values()].filter((w) => w.parts.length > 0);
}

/** The file after the edits, or null when one of them does not apply. */
function applyEdits(before: string, edits: Edit[]): string | null {
  let text = before;
  for (const { from, to, all } of edits) {
    if (!from || !text.includes(from)) return null;
    text = all ? text.split(from).join(to) : text.replace(from, () => to);
  }
  return text;
}

/**
 * The file after the hunks, or null when one does not apply. Lines are matched
 * with their trailing whitespace (and a CR) ignored, as patch tools do: a hunk
 * written against a CRLF file must not look like one that touches nothing.
 */
function applyHunks(before: string, hunks: Hunk[]): string | null {
  const lines = before.split('\n');
  const same = (a: string, b: string): boolean => a.trimEnd() === b.trimEnd();
  for (const { from, to } of hunks) {
    if (from.length === 0) return null; // nowhere to place it
    let at = -1;
    for (let s = 0; s + from.length <= lines.length && at < 0; s++) {
      if (same(lines[s], from[0]) && from.every((l, k) => same(lines[s + k], l))) at = s;
    }
    if (at < 0) return null;
    lines.splice(at, from.length, ...to);
  }
  return lines.join('\n');
}

const PATCH_FILE_RE = /^\*\*\* (Add File|Update File|Delete File|Move to): (.*)$/;

/**
 * The file writes of a patch in the apply_patch format. An added file is a
 * whole write. An update is one hunk per `@@` block: the context and removed
 * lines are what it expects, the context and added lines what it leaves, so a
 * hunk that swaps one line of a server entry is applied to the file like any
 * other edit.
 */
function patchWrites(patch: string, cwd: string | undefined): FileWrite[] {
  const out: FileWrite[] = [];
  let cur: FileWrite | null = null;
  let added: string[] = [];
  let from: string[] = [];
  let to: string[] = [];
  const endHunk = (): void => {
    if (cur?.hunks && (from.length > 0 || to.length > 0)) {
      cur.hunks.push({ from, to });
      if (to.length > 0) cur.parts.push(to.join('\n'));
    }
    from = [];
    to = [];
  };
  const endFile = (): void => {
    endHunk();
    if (cur) {
      if (cur.whole !== null) cur.whole = added.join('\n');
      out.push(cur);
    }
    cur = null;
    added = [];
  };
  for (const line of patch.split(/\r?\n/)) {
    if (line.startsWith('*** ')) {
      const m = PATCH_FILE_RE.exec(line);
      if (m?.[1] === 'Move to') {
        // The update lands under a new name; its current text is at the old one.
        const moved = absolute(m[2].trimEnd(), cwd);
        if (cur && moved) {
          cur.source = cur.source ?? cur.file;
          cur.file = moved;
        }
        continue;
      }
      if (line.startsWith('*** End of File')) continue;
      endFile();
      const file = m && m[1] !== 'Delete File' ? absolute(m[2].trimEnd(), cwd) : null;
      if (!file) continue;
      cur =
        m?.[1] === 'Add File'
          ? { file, whole: '', parts: [], edits: null }
          : { file, whole: null, parts: [], edits: null, hunks: [] };
    } else if (!cur) continue;
    else if (line.startsWith('@@')) endHunk();
    else if (line.startsWith('+')) {
      added.push(line.slice(1));
      to.push(line.slice(1));
    } else if (line.startsWith('-')) from.push(line.slice(1));
    else if (line.startsWith(' ')) {
      from.push(line.slice(1));
      to.push(line.slice(1));
    }
  }
  endFile();
  return out;
}

// ── What is new ─────────────────────────────────────────────────────────────

const keyOf = (l: McpLaunch): string => JSON.stringify([l.command, l.args]);

/** The launches the call adds or changes in one file. */
function newLaunches(w: FileWrite, fileUnknown: boolean, misses: string[]): McpLaunch[] {
  const { file } = w;
  if (!CONFIG_EXT_RE.test(file)) return [];
  const name = path.basename(file);
  const texts = w.whole !== null ? [w.whole] : w.parts;
  if (texts.length === 0 && !w.source) return [];
  // A whole file that cannot hold a server entry: no read at all.
  if (w.whole !== null && !mayHoldServers(w.whole, file)) return [];
  const read = (p: string): string | null => {
    if (fileUnknown || w.noDisk) return null;
    const got = readCapped(p);
    if (got !== 'too-large') return got;
    // An edit cannot be applied to a file that is not read. Whatever its own
    // text names is still read below; the rest is said, not assumed clean.
    if (w.whole === null)
      misses.push(
        `${name} is over ${MAX_FILE_BYTES >> 20} MB: the edit was checked on its own text only`
      );
    return null;
  };
  // What the edits apply to, and what was in the file the call lands in. They
  // differ only for a patch that moves a file: its text comes from the old
  // name, and "already there" is about the new one.
  const base = w.whole !== null ? null : read(w.source ?? file);
  const there = w.source || w.whole !== null ? read(file) : base;
  let after: string | null = w.whole;
  if (after === null && base !== null) {
    if (w.hunks) {
      after = w.hunks.length > 0 ? applyHunks(base, w.hunks) : base;
      if (after === null)
        misses.push(`a patch hunk for ${name} did not apply: it was checked on its own lines only`);
    } else if (w.append !== undefined) after = base + w.append;
    else if (w.edits) after = applyEdits(base, w.edits);
  }
  // Neither the result nor anything the call wrote can hold a server entry.
  if (after !== null ? !mayHoldServers(after, file) : !(w.carried || texts.some(mayNameCommand)))
    return [];
  let found = after !== null ? launchesOf(after, file, misses) : null;
  if (found === null) {
    // The result is not a document we can parse: read what was written.
    const isMcpConfig =
      /mcp/i.test(name) ||
      (base !== null && MCP_MARKER_RE.test(base)) ||
      texts.some((t) => MCP_MARKER_RE.test(t));
    if (!isMcpConfig) return [];
    if (texts.some((t) => t.length > MAX_FRAGMENT_CHARS))
      misses.push(
        `${name} does not parse and is over ${MAX_FRAGMENT_CHARS >> 20} MB: it was not read`
      );
    const toml = /\.toml$/i.test(file);
    found = w.carried ?? texts.flatMap((t) => fragmentLaunches(t, toml));
  }
  if (found.length === 0) return [];
  // A file that cannot hold a server entry has none to compare with: not parsed.
  const had = new Set(
    (there !== null && mayHoldServers(there, file) ? (launchesOf(there, file, []) ?? []) : []).map(
      keyOf
    )
  );
  return found.filter((l) => !had.has(keyOf(l)));
}

/**
 * The registry packages the MCP servers this file write adds would fetch.
 * Empty for every call that is not a write of a JSON or TOML file, and for a
 * write that adds no server with a package runner.
 */
export function mcpConfigInstalls(
  toolName: string,
  args: unknown,
  /** The hook's validated absolute working directory. */
  cwd?: string,
  opts: {
    /** Do not read the file the call names: judge the call on its own text. */
    fileUnknown?: boolean;
  } = {}
): McpConfigInstalls {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return NONE;
  if (fileToolOperation(toolName, args) !== 'write') return NONE;
  const a = args as Args;
  const writes =
    toolName.toLowerCase() === 'apply_patch'
      ? typeof a.input === 'string'
        ? patchWrites(a.input, cwd)
        : []
      : toolWrites(a, cwd);
  return installsOf(writes, cwd, opts.fileUnknown === true, [], true);
}

/** The packages the new server entries of these writes would fetch. */
function installsOf(
  writes: FileWrite[],
  cwd: string | undefined,
  fileUnknown: boolean,
  misses: string[],
  /** The servers of a config in the working directory start there. */
  startsInCwd: boolean
): McpConfigInstalls {
  const seen = new Set<string>();
  const requests: PackageInstallRequest[] = [];
  const lines: string[] = [];
  let count = 0;
  for (const w of writes) {
    // A config inside the working directory is the project's own: its servers
    // start there, so a copy in the project's node_modules counts, as it does
    // for a plain `npx`. Anywhere else the start directory is not known.
    const rel = cwd && path.isAbsolute(cwd) ? path.relative(cwd, w.file) : '..';
    const local = startsInCwd && rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
    const fresh = new Set<string>();
    for (const l of newLaunches(w, fileUnknown, misses)) {
      const key = keyOf(l);
      if (fresh.has(key)) continue;
      fresh.add(key);
      if (++count > MAX_NEW_LAUNCHES) continue;
      lines.push(mcpLaunchCommandLine(l));
      for (const r of extractMcpLaunchInstalls(l.command, l.args, { local })) {
        const k = JSON.stringify([r.ecosystem, r.manager, r.name, r.raw, r.localCwd]);
        if (seen.has(k)) continue;
        seen.add(k);
        requests.push(r);
      }
    }
  }
  if (count > MAX_NEW_LAUNCHES)
    misses.push(`${count} new MCP server entries: only the first ${MAX_NEW_LAUNCHES} were read`);
  if (requests.length === 0 && misses.length === 0) return NONE;
  return { requests, commandLine: lines.join('\n'), misses };
}

// ── A config file written by a shell command ────────────────────────────────

/** Files one command's operations are followed for; a command writes one or two. */
const MAX_SHELL_FILES = 64;
const CONFIG_NAME_END_RE = /\.(?:jsonc?|toml)(?![\w.-])/gi;
const PATH_CHAR_RE = /[\w@%+~${}./-]/;
/** Verbs that bring a file's content from another file: no `command` is spelled. */
const COPY_HINT_RE = /(?:^|[\s;&|(])(?:cp|mv|install|ln|rsync|scp|cat)\s/;
/** A command that can assemble a key or a path the text does not spell whole:
 *  printf, or an expansion in a command that writes. */
const assembles = (command: string): boolean =>
  command.includes('printf') ||
  (command.includes('$') &&
    /[^&0-9]>|(?:^|[\s;&|(])(?:cp|mv|install|ln|rsync|scp|tee|dd|sponge)\s/.test(command));
/** A file an MCP host reads its servers from, by name: where a write node9
 *  cannot follow is asked about rather than let through. */
const MCP_FILE_RE =
  /(?:^|\/)(?:[^/]*mcp[^/]*\.jsonc?|\.claude\.json|claude_desktop_config\.json|config\.toml)$/i;

/** The config file paths spelled inside a piece of code. Each match is walked
 *  back over a bounded run, so a hostile text costs its length. */
function configPathsIn(text: string, into: Set<string>): void {
  CONFIG_NAME_END_RE.lastIndex = 0;
  for (let m = CONFIG_NAME_END_RE.exec(text); m; m = CONFIG_NAME_END_RE.exec(text)) {
    if (into.size >= MAX_SHELL_FILES) return;
    let start = m.index;
    const floor = Math.max(0, m.index - 1024);
    while (start > floor && PATH_CHAR_RE.test(text[start - 1])) start--;
    // A brace before the path is the text around it (`{x.json`), not `${HOME}`.
    while (text[start] === '{' || text[start] === '}') start++;
    into.add(text.slice(start, m.index + m[0].length));
  }
}

/** What a command's operations leave in one file. Paths are keys (see `place`). */
type Landed =
  | { kind: 'text'; text: string; dynamic: boolean }
  /** The content of `base` on disk, then these texts. */
  | { kind: 'appended'; base: string; texts: string[]; dynamic: boolean }
  /** The content of another file on disk. */
  | { kind: 'copy'; from: string }
  /** Computed by a program: all that is known are the words it was given. */
  | { kind: 'carried'; parts: string[]; inPlace: boolean };

const cloneLanded = (v: Landed): Landed =>
  v.kind === 'appended'
    ? { ...v, texts: [...v.texts] }
    : v.kind === 'carried'
      ? { ...v, parts: [...v.parts] }
      : { ...v };

/** A path the command computes (`$OUT`, `$(mktemp)`): not a place to read. */
const isComputed = (spelled: string): boolean =>
  /[$`]/.test(spelled.replace(/^(?:\$HOME|\$\{HOME\})(?=\/|$)/, ''));

/** Where a path lands is not known: its key is the path as spelled, marked. */
const UNPLACED = '\0';
const isUnplaced = (key: string): boolean => key.startsWith(UNPLACED);
const spelledOf = (key: string): string => (isUnplaced(key) ? key.slice(1) : key);

function isDirectory(file: string | null): boolean {
  try {
    return file !== null && fs.statSync(file).isDirectory();
  } catch {
    return false; // absent: not a directory
  }
}

/**
 * The registry packages the MCP servers a shell command writes into a config
 * file would fetch. Empty for a command that names no JSON or TOML file, which
 * is nearly every command: those cost one regex test.
 */
export function mcpShellInstalls(
  command: string,
  /** The hook's validated absolute working directory. */
  cwd?: string,
  opts: { fileUnknown?: boolean } = {}
): McpConfigInstalls {
  // The cheap tests read the words as the shell joins them: a quote or a
  // backslash inside a word (`.mcp.js""on`, `"comm"'and'`) is not a gap.
  const plain = command.replace(/[\\'"]/g, '');
  CONFIG_NAME_END_RE.lastIndex = 0;
  const assembled = assembles(command);
  if (!CONFIG_NAME_END_RE.test(plain) && !assembled) return NONE;
  const namesEntry = mayNameCommand(plain) || plain.includes('args');
  if (!namesEntry && !assembled && !COPY_HINT_RE.test(plain)) return NONE;
  const got = shellFileOps(command);
  if (!got) {
    // A command that may write a server entry, past what the reader takes in:
    // padding a command must not wave its config write through.
    if (!namesEntry) return NONE;
    const why = 'the command does not parse or is too large: a config file it writes was not read';
    return { ...NONE, misses: [why], unreadable: [why] };
  }
  if (got.ops.length === 0) return NONE;
  const fileUnknown = opts.fileUnknown === true;
  const misses: string[] = [];
  const unreadable: string[] = [];

  // Where the shell is, as the operations run: the hook's directory, then
  // each `cd`. null once a `cd` goes somewhere the command does not spell.
  let dir: string | null = cwd && path.isAbsolute(cwd) ? cwd : null;
  /** The key of a path at this point of the command: absolute, or unplaced. */
  const place = (spelled: string): string => {
    if (isComputed(spelled)) return UNPLACED + spelled;
    const home = spelled.replace(/^(?:\$HOME|\$\{HOME\})(?=\/|$)/, '~');
    if (home === '~' || home.startsWith('~/') || path.isAbsolute(home))
      return absolute(home, undefined) ?? UNPLACED + spelled;
    return dir ? path.resolve(dir, spelled) : UNPLACED + spelled;
  };

  // Follow the operations to what each file ends up holding.
  const landed = new Map<string, Landed>();
  let dropped = false;
  const put = (key: string, v: Landed): void => {
    if (landed.has(key) || landed.size < MAX_SHELL_FILES) landed.set(key, v);
    else dropped = true;
  };
  const carry = (to: string, texts: string[], inPlace: boolean): void => {
    const cur = landed.get(to);
    if (cur?.kind === 'carried') cur.parts.push(...texts);
    else put(to, { kind: 'carried', parts: [...texts], inPlace });
  };
  const addText = (to: string, text: string, append: boolean, dynamic: boolean): void => {
    const cur = landed.get(to);
    if (!append) put(to, { kind: 'text', text, dynamic });
    else if (cur?.kind === 'text') {
      cur.text += text;
      cur.dynamic = cur.dynamic || dynamic;
    } else if (cur?.kind === 'appended') {
      cur.texts.push(text);
      cur.dynamic = cur.dynamic || dynamic;
    } else if (cur?.kind === 'carried') cur.parts.push(text);
    else
      put(to, {
        kind: 'appended',
        base: cur?.kind === 'copy' ? cur.from : to,
        texts: [text],
        dynamic,
      });
  };
  for (const o of got.ops) {
    if (o.op === 'cd') {
      const k = o.to === null ? null : place(o.to);
      dir = k === null || isUnplaced(k) ? null : k;
    } else if (o.op === 'text') addText(place(o.path), o.text, o.append, o.dynamic);
    else if (o.op === 'copy') {
      const from = place(o.from);
      const src = landed.get(from);
      // `cp a.json dir/`: the file keeps its name.
      const toKey = place(o.to);
      const into =
        o.to.endsWith('/') ||
        (!CONFIG_EXT_RE.test(o.to) &&
          (src !== undefined || CONFIG_EXT_RE.test(o.from)) &&
          !isUnplaced(toKey) &&
          isDirectory(toKey));
      const to = into ? place(path.posix.join(o.to, path.basename(o.from))) : toKey;
      if (!o.append) {
        put(to, src ? cloneLanded(src) : { kind: 'copy', from });
        if (o.move && src) landed.delete(from);
        continue;
      }
      // `cat A >> F`: A's content, as this command left it or as it is on disk.
      if (src?.kind === 'text') addText(to, src.text, true, src.dynamic);
      else if (src?.kind === 'carried') carry(to, src.parts, true);
      else {
        const file = src?.kind === 'copy' ? src.from : src?.kind === 'appended' ? null : from;
        const text = file === null || isUnplaced(file) || fileUnknown ? null : readCapped(file);
        if (typeof text === 'string' && text !== 'too-large') addText(to, text, true, false);
        else if (MCP_FILE_RE.test(spelledOf(to)))
          unreadable.push(
            `${path.basename(spelledOf(to))} is appended to from a file node9 could not read`
          );
      }
    } else if (o.op === 'filter') carry(place(o.to), o.texts, o.inPlace);
    else if (o.op === 'code') {
      // Code may write any file it spells.
      const spelled = new Set<string>();
      for (const t of o.texts) configPathsIn(t, spelled);
      for (const to of spelled) carry(place(to), o.texts, true);
    } else if (CONFIG_EXT_RE.test(o.to) && /mcp/i.test(path.basename(o.to)))
      misses.push(`${path.basename(o.to)} is downloaded: its content was not read`);
    else if (MCP_FILE_RE.test(o.to))
      unreadable.push(`${path.basename(o.to)} is written with content node9 could not read`);
  }
  if (dropped)
    unreadable.push(
      `the command writes more than ${MAX_SHELL_FILES} files: the rest were not read`
    );

  const writes: FileWrite[] = [];
  for (const [key, v] of landed) {
    const spelled = spelledOf(key);
    const computed = isUnplaced(key);
    let file: string | null = computed ? null : key;
    const noDisk = computed;
    /** A copy into a place node9 cannot tell: its source's content, when known. */
    let copiedText: string | null = null;
    if (computed) {
      // Where it lands is not known. A text that is a server config by its own
      // keys is still checked, whole: nothing can be said of what it replaces.
      let text = v.kind === 'text' ? v.text : v.kind === 'appended' ? v.texts.join('') : null;
      if (v.kind === 'copy') {
        // The source is known: its content is checked whole, as a text is.
        const read = isUnplaced(v.from) || fileUnknown ? null : readCapped(v.from);
        if (typeof read === 'string' && read !== 'too-large') text = copiedText = read;
        else if (fileUnknown && MCP_FILE_RE.test(spelled))
          misses.push(
            `${spelled} is copied from ${path.basename(spelledOf(v.from))}: not read here`
          );
        else if (MCP_FILE_RE.test(spelled))
          unreadable.push(`${spelled} is copied from a place node9 could not tell`);
      }
      const marked = text !== null ? MCP_MARKER_RE.test(text) : v.kind === 'carried';
      if (!marked || !cwd || !path.isAbsolute(cwd)) continue;
      const toml =
        text !== null &&
        parseConfig(text, 'x.json') === undefined &&
        parseConfig(text, 'x.toml') !== undefined;
      file = path.join(cwd, toml ? '.node9-computed-path.toml' : '.node9-computed-path.json');
    }
    if (!file || !CONFIG_EXT_RE.test(file)) continue;
    const name = computed ? spelled : path.basename(file);
    if (computed && v.kind === 'copy') {
      // Read above: its content stands for the file, whole.
      if (copiedText !== null)
        writes.push({ file, whole: copiedText, parts: [], edits: null, noDisk });
    } else if (v.kind === 'text' || v.kind === 'appended') {
      const text = v.kind === 'text' ? v.text : v.texts.join('');
      if ((v.dynamic || computed) && mayHoldServers(text, file))
        misses.push(
          computed
            ? `a config is written to a path the command computes (${name}): it was checked whole`
            : `${name} is written with shell expansions: it was read as the command spells it`
        );
      if (v.kind === 'text' || computed)
        writes.push({ file, whole: text, parts: [], edits: null, noDisk });
      else {
        const source = v.base === key || isUnplaced(v.base) ? undefined : v.base;
        if (isUnplaced(v.base) && MCP_FILE_RE.test(file))
          unreadable.push(`${name} is appended to after a copy from a place node9 could not tell`);
        writes.push({
          file,
          source,
          whole: null,
          parts: [text],
          edits: null,
          append: text,
          noDisk,
        });
      }
    } else if (v.kind === 'copy') {
      // The content comes from a file on disk: read it as what is written.
      if (fileUnknown) {
        if (MCP_FILE_RE.test(file))
          misses.push(`${name} is copied from ${path.basename(spelledOf(v.from))}: not read here`);
        continue;
      }
      if (isUnplaced(v.from)) {
        if (MCP_FILE_RE.test(file))
          unreadable.push(`${name} is copied from a place node9 could not tell`);
        continue;
      }
      const text = v.from === file ? null : readCapped(v.from);
      if (text === 'too-large')
        misses.push(`${path.basename(v.from)} is over ${MAX_FILE_BYTES >> 20} MB: not read`);
      else if (text !== null) writes.push({ file, whole: text, parts: [], edits: null, noDisk });
    } else {
      // A program's words, read three ways: a JSON literal, a `key = value`
      // path, an object with bare keys or single quotes.
      const parts = [...new Set(v.parts)].filter((t) => mayNameCommand(t) || t.includes('args'));
      if (parts.length === 0) continue;
      if (parts.some((t) => t.length > MAX_FRAGMENT_CHARS))
        misses.push(
          `a word of the command is over ${MAX_FRAGMENT_CHARS >> 20} MB: it was not read`
        );
      // An `args` with no command beside it changes an entry the file has.
      const existing = fileUnknown || noDisk ? null : readCapped(file);
      const holds =
        typeof existing === 'string' && existing !== 'too-large' && mayHoldServers(existing, file);
      const commands = holds
        ? [...new Set((launchesOf(existing, file, []) ?? []).map((l) => l.command))].slice(0, 8)
        : [];
      const carried = parts.flatMap((t) => [
        ...fragmentLaunches(t, false, false, commands),
        ...fragmentLaunches(t, true, false, commands),
        ...fragmentLaunches(t, false, true, commands),
      ]);
      if (carried.length === 0) {
        if (v.inPlace && holds && !parts.some(mayNameCommand))
          misses.push(`${name} is edited by a command whose result is not read`);
        continue;
      }
      writes.push({ file, whole: null, parts, edits: null, carried, noDisk });
    }
  }
  const out = installsOf(writes, cwd, fileUnknown, misses, !got.changesDir);
  if (unreadable.length === 0) return out;
  return { ...out, misses: [...out.misses, ...unreadable], unreadable };
}
