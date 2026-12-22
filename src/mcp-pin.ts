// src/mcp-pin.ts
// MCP tool pinning — rug pull defense.
// Records SHA-256 hashes of MCP server tool definitions on first use.
// On subsequent connections, compares hashes and blocks if tools changed.
//
// Two pin forms live in the same file (node9Firewall#598):
//   legacy  `toolsHash`: one hash over the list as the server served it. The
//           order of the keys inside a tool is part of it.
//   v2      `tools`: one hash per tool over its canonical JSON, so key order
//           is not part of it; plus `instructionsHash` for the text of the
//           `initialize` result. A v2 entry keeps `toolsHash`, so a node9
//           from before v2 still reads the file.
// A legacy entry that still matches is rewritten as v2 without a word.
//
// Storage: ~/.node9/mcp-pins.json (atomic writes, mode 0o600)
// Pattern: follows shields.ts for file I/O conventions.

import fs from 'fs';
import path from 'path';
import os from 'os';
import crypto from 'crypto';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface PinEntry {
  /** Human-readable label (the upstream command that was pinned) */
  label: string;
  /** SHA-256 hex hash of the canonicalized tool definitions */
  toolsHash: string;
  /** Tool names at the time of pinning (for display purposes) */
  toolNames: string[];
  /** Number of tools at the time of pinning */
  toolCount: number;
  /** ISO 8601 timestamp of when the pin was created */
  pinnedAt: string;
  /** ISO 8601 timestamp of when the reconciler last saw this server in agent configs */
  lastSeen?: string;
  /** Set on an entry that carries `tools`. Absent: a legacy entry. */
  v?: 2;
  /** Tool name -> SHA-256 hex of the tool's canonical JSON (`hashTools`). */
  tools?: Record<string, string>;
  /** SHA-256 hex of the server's `initialize` instructions; '' when it gave
   *  none. Absent: no instructions were seen when the pin was made. */
  instructionsHash?: string;
}

export interface PinsFile {
  servers: Record<string, PinEntry>;
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/** Home pin file — always `~/.node9/mcp-pins.json`. The fallback / personal source. */
function getHomePinsFilePath(): string {
  return path.join(os.homedir(), '.node9', 'mcp-pins.json');
}

/** Backward-compat alias for callers that don't care about repo-local lookup. */
function getPinsFilePath(): string {
  return getHomePinsFilePath();
}

/**
 * Find the pin file to read from, given a starting cwd (#179 part 2).
 * Walks up from `cwd` looking for a `.node9/mcp-pins.json` in any ancestor,
 * stopping at the user's home dir (so we never escape into `/` and never
 * treat `~` itself as a repo root). If nothing is found, returns the home
 * pin file path.
 *
 * Returns `{ path, source }` so callers can render hints like `[repo]` /
 * `[home]` in CLI output without re-deriving the source.
 */
export function findPinsFilePath(cwd?: string): { path: string; source: 'repo' | 'home' } {
  const homeDir = os.homedir();
  const homePath = getHomePinsFilePath();
  let current = path.resolve(cwd ?? process.cwd());

  while (true) {
    if (current === homeDir) break; // don't escape past or into ~
    const candidate = path.join(current, '.node9', 'mcp-pins.json');
    if (fs.existsSync(candidate)) {
      return { path: candidate, source: 'repo' };
    }
    const next = path.dirname(current);
    if (next === current) break; // filesystem root
    current = next;
  }
  return { path: homePath, source: 'home' };
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/**
 * The legacy hash: one SHA-256 over the list, tools sorted by name, each tool
 * as the server served it. Kept unchanged so a pin made before v2 can still
 * be checked, and written to `toolsHash` so an older node9 can check ours.
 * Throws on a tool whose name is not a string.
 */
export function hashToolDefinitions(tools: unknown[]): string {
  const sorted = [...tools].sort((a, b) => {
    const nameA = (a as { name?: string }).name ?? '';
    const nameB = (b as { name?: string }).name ?? '';
    return nameA.localeCompare(nameB);
  });
  const canonical = JSON.stringify(sorted);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

/** Past this depth a value is serialized in served order (see canonicalJson). */
const MAX_CANONICAL_DEPTH = 64;

/**
 * JSON with the keys of every object sorted by code unit and no whitespace.
 * Built as a string, never as an object, so a `__proto__` key is a key like
 * any other. The input is parsed JSON: objects, arrays and primitives.
 *
 * A value nested deeper than MAX_CANONICAL_DEPTH is serialized as served: a
 * change in it still changes the output, only a reorder of its keys does too.
 * That is what the legacy hash did for the whole definition.
 */
export function canonicalJson(value: unknown, depth = 0): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (depth >= MAX_CANONICAL_DEPTH) return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalJson(v, depth + 1)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const parts: string[] = [];
  for (const key of Object.keys(obj).sort()) {
    if (obj[key] === undefined) continue;
    parts.push(JSON.stringify(key) + ':' + canonicalJson(obj[key], depth + 1));
  }
  return '{' + parts.join(',') + '}';
}

const sha256 = (text: string): string => crypto.createHash('sha256').update(text).digest('hex');

/**
 * One hash per tool name, over the tool's canonical JSON: every field of the
 * definition, in no particular key order. A tool without a string name is
 * filed under ''. Tools that share a name are hashed together, so adding,
 * dropping or changing one of them changes the name's hash.
 */
export function hashTools(tools: unknown[]): Record<string, string> {
  const byName = new Map<string, string[]>();
  for (const tool of tools) {
    const name = (tool as { name?: unknown } | null)?.name;
    const key = typeof name === 'string' ? name : '';
    const list = byName.get(key);
    if (list) list.push(canonicalJson(tool));
    else byName.set(key, [canonicalJson(tool)]);
  }
  // A canonical form holds no raw newline, so the join cannot be forged.
  return Object.fromEntries(
    [...byName.keys()].sort().map((key) => [key, sha256(byName.get(key)!.sort().join('\n'))])
  );
}

/**
 * What the server's `initialize` result says to the model, as one string:
 * '' when it says nothing. Anything but a string is not valid MCP; it is
 * kept in canonical form so a change in it is still a change.
 */
export function instructionsText(instructions: unknown): string {
  if (instructions === undefined || instructions === null) return '';
  return typeof instructions === 'string' ? instructions : canonicalJson(instructions);
}

/** The pinned form of `instructionsText`: '' for none, else SHA-256 hex. */
export function hashInstructions(text: string): string {
  return text ? sha256(text) : '';
}

/** The legacy hash, or '' for a catalog it cannot take (a non-string name). */
function legacyHash(tools: unknown[]): string {
  try {
    return hashToolDefinitions(tools);
  } catch {
    return '';
  }
}

function sameTools(a: Record<string, string>, b: Record<string, string>): boolean {
  const keysA = Object.keys(a).sort();
  const keysB = Object.keys(b).sort();
  if (keysA.length !== keysB.length) return false;
  return keysA.every((key, i) => key === keysB[i] && a[key] === b[key]);
}

/**
 * Derive a short server key from the upstream command string.
 * Returns the first 16 hex chars of the SHA-256 hash.
 */
export function getServerKey(upstreamCommand: string): string {
  return crypto.createHash('sha256').update(upstreamCommand).digest('hex').slice(0, 16);
}

// ---------------------------------------------------------------------------
// File I/O
// ---------------------------------------------------------------------------

export type PinsReadResult =
  | { ok: true; pins: PinsFile }
  | { ok: false; reason: 'missing' }
  | { ok: false; reason: 'corrupt'; detail: string };

/** Read a single pin file at `filePath`. Pure / path-agnostic. */
function readPinsFile(filePath: string): PinsReadResult {
  try {
    const raw = fs.readFileSync(filePath, 'utf-8');
    if (!raw.trim()) {
      return { ok: false, reason: 'corrupt', detail: 'empty file' };
    }
    const parsed = JSON.parse(raw) as Partial<PinsFile>;
    if (!parsed.servers || typeof parsed.servers !== 'object' || Array.isArray(parsed.servers)) {
      return { ok: false, reason: 'corrupt', detail: 'invalid structure: missing servers object' };
    }
    return { ok: true, pins: { servers: parsed.servers } };
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return { ok: false, reason: 'missing' };
    }
    return { ok: false, reason: 'corrupt', detail: String(err) };
  }
}

/**
 * Read the home pin file with explicit error reporting.
 * - File missing (ENOENT): returns `{ ok: false, reason: 'missing' }`.
 * - File corrupt / unreadable: returns `{ ok: false, reason: 'corrupt' }`.
 * - File valid: returns `{ ok: true, pins }`.
 *
 * Note: this reads ONLY the home file. For repo-aware reads (#179), use
 * `findPinsFilePath` + `readPinsFile`, or `checkPin(... , cwd)`.
 */
export function readMcpPinsSafe(): PinsReadResult {
  return readPinsFile(getHomePinsFilePath());
}

/** Read the home pin registry. Returns empty servers on missing file. Throws on corrupt. */
export function readMcpPins(): PinsFile {
  const result = readMcpPinsSafe();
  if (result.ok) return result.pins;
  if (result.reason === 'missing') return { servers: {} };
  throw new Error(`[node9] MCP pin file is corrupt: ${result.detail}`);
}

/** Atomic write to an arbitrary pin file path. Used by both home writes and `promotePin`. */
function writePinsFile(filePath: string, data: PinsFile): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  // Home file holds personal trust state — chmod 0600. Repo files are
  // committed to git and don't need exclusive permissions; let the user's
  // umask govern.
  const isHome = filePath === getHomePinsFilePath();
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), isHome ? { mode: 0o600 } : {});
  fs.renameSync(tmp, filePath);
}

/** Atomic write of the home pin registry. */
export function writeMcpPins(data: PinsFile): void {
  writePinsFile(getHomePinsFilePath(), data);
}

/**
 * Seed an empty pin registry at ~/.node9/mcp-pins.json if it doesn't exist.
 * Called from agent setup paths (#179) so a fresh install distinguishes
 * "never installed" from "installed but no pins yet" — tooling that asserts
 * pin presence can now treat a missing file as "node9 install was never
 * run", separate from "no MCP server has been pinned yet".
 *
 * Idempotent: no-op when the file already exists.
 */
export function seedMcpPinsIfMissing(): void {
  const filePath = getPinsFilePath();
  if (fs.existsSync(filePath)) return;
  writeMcpPins({ servers: {} });
}

// ---------------------------------------------------------------------------
// Pin operations
// ---------------------------------------------------------------------------

/**
 * Check whether a server's tool definitions match the pinned hash.
 *
 * When `cwd` is provided and the call resolves a repo-local pin file via
 * `findPinsFilePath`, both files are consulted with **per-server merge**
 * semantics (#179):
 *   - if the repo file has an entry for `serverKey`, that wins
 *   - otherwise, the home file's entry is used
 *   - if neither has it, returns 'new'
 *
 * Returns:
 *   'new'      — no pin exists for this server in either file
 *   'match'    — winning entry's hash matches the current hash
 *   'mismatch' — winning entry's hash differs (possible rug pull)
 *   'corrupt'  — the resolved file (or repo file, when present) is unreadable
 */
export function checkPin(
  serverKey: string,
  currentHash: string,
  cwd?: string
): 'match' | 'mismatch' | 'new' | 'corrupt' {
  const found = resolvePinEntry(serverKey, cwd);
  if (found.state !== 'pinned') return found.state;
  return found.entry.toolsHash === currentHash ? 'match' : 'mismatch';
}

export type ResolvedPin =
  { state: 'pinned'; entry: PinEntry; source: 'repo' | 'home' } | { state: 'new' | 'corrupt' };

/** The entry that decides for `serverKey`: the repo file's when it has one,
 *  else the home file's (#179). */
export function resolvePinEntry(serverKey: string, cwd?: string): ResolvedPin {
  const found = findPinsFilePath(cwd);

  // Repo entry (if a repo file is in play).
  if (found.source === 'repo') {
    const repoResult = readPinsFile(found.path);
    if (!repoResult.ok) {
      // Repo file present-then-gone is suspicious — could be a benign
      // concurrent `rm`, could be an attacker racing the existsSync ↔
      // readFileSync window to slip past the pin check. Either way we
      // refuse to evaluate rather than silently fall back to home
      // (which may be more permissive). Fail closed on both 'corrupt'
      // and 'missing'.
      return { state: 'corrupt' };
    }
    const repoEntry = repoResult.pins.servers[serverKey];
    if (repoEntry) return { state: 'pinned', entry: repoEntry, source: 'repo' };
  }

  // Fall back to home for servers the repo file doesn't pin.
  const homeResult = readPinsFile(getHomePinsFilePath());
  if (!homeResult.ok) {
    return { state: homeResult.reason === 'missing' ? 'new' : 'corrupt' };
  }
  const homeEntry = homeResult.pins.servers[serverKey];
  return homeEntry ? { state: 'pinned', entry: homeEntry, source: 'home' } : { state: 'new' };
}

const isV2 = (entry: PinEntry): entry is PinEntry & { tools: Record<string, string> } =>
  entry.v === 2 && !!entry.tools && typeof entry.tools === 'object' && !Array.isArray(entry.tools);

/**
 * Check a complete tool catalog against the server's pin.
 *
 * A v2 entry is compared tool by tool on canonical hashes. A legacy entry is
 * compared with the legacy hash; when that matches and the entry is in the
 * home file, it is rewritten as v2 on the spot, with nothing said: the fix
 * for key order must not turn a good pin into a mismatch. A repo entry is
 * never written here (the file is committed; `promote` writes it).
 *
 * `instructions` is the session's `instructionsText`, or undefined when the
 * gateway saw no `initialize` result. A home entry without `instructionsHash`
 * takes it on a match. A CHANGE of instructions is not judged here: it is
 * known at the handshake, before any catalog (`checkPinnedInstructions`).
 */
export function checkPinnedCatalog(
  serverKey: string,
  tools: unknown[],
  cwd?: string,
  instructions?: string
): 'match' | 'mismatch' | 'new' | 'corrupt' {
  const judged = judgePinnedCatalog(serverKey, tools, cwd, instructions);
  if (judged.state !== 'pinned') return judged.state;
  return sameTools(judged.pinned, hashTools(tools)) ? 'match' : 'mismatch';
}

export type CatalogJudgment =
  | { state: 'new' | 'corrupt' | 'mismatch' }
  | {
      state: 'pinned';
      /** The file the deciding entry is in. */
      source: 'repo' | 'home';
      /** Tool name -> the hash that was approved. */
      pinned: Record<string, string>;
    };

/**
 * The per-tool form of `checkPinnedCatalog` (node9Firewall#598, phase 4):
 * the approved hashes come back, and the caller holds the tools that differ.
 *   'pinned'    a v2 entry: `pinned` is what it approved, tool by tool. Also
 *               a legacy entry that still matches (then `pinned` is the
 *               catalog itself, and a home entry was rewritten as v2).
 *   'mismatch'  a legacy entry that no longer matches. It has one hash for
 *               the whole list, so it cannot say which tool changed.
 */
export function judgePinnedCatalog(
  serverKey: string,
  tools: unknown[],
  cwd?: string,
  instructions?: string
): CatalogJudgment {
  const found = resolvePinEntry(serverKey, cwd);
  if (found.state !== 'pinned') return found;
  const { entry, source } = found;
  const current = hashTools(tools);
  const v2 = isV2(entry);
  // An empty hash is no hash: `legacyHash` gives '' for a catalog it cannot
  // take, and '' must never equal the '' of a damaged entry.
  const matches = v2
    ? sameTools(entry.tools, current)
    : typeof entry.toolsHash === 'string' &&
      entry.toolsHash !== '' &&
      entry.toolsHash === legacyHash(tools);
  if (!matches)
    return v2 ? { state: 'pinned', source, pinned: entry.tools } : { state: 'mismatch' };

  const takeInstructions = instructions !== undefined && entry.instructionsHash === undefined;
  if (source === 'home' && (!v2 || takeInstructions)) {
    try {
      // Re-read under the write: another gateway may have written since.
      const pins = readMcpPins();
      const fresh = pins.servers[serverKey];
      if (fresh && fresh.toolsHash === entry.toolsHash) {
        fresh.v = 2;
        fresh.tools = current;
        if (instructions !== undefined && fresh.instructionsHash === undefined)
          fresh.instructionsHash = hashInstructions(instructions);
        writeMcpPins(pins);
      }
    } catch {
      // The pin matched; a failed rewrite only leaves it in the old form.
    }
  }
  return { state: 'pinned', source, pinned: current };
}

/**
 * Check the server's instructions against its pin, at the handshake.
 *   'unpinned'  no entry yet, or one made before instructions were pinned:
 *               nothing to compare; the catalog check records them
 *   'corrupt'   the pin file cannot be read; the catalog check refuses the
 *               session for it
 */
export function checkPinnedInstructions(
  serverKey: string,
  instructions: string,
  cwd?: string
): 'match' | 'mismatch' | 'unpinned' | 'corrupt' {
  const found = resolvePinEntry(serverKey, cwd);
  if (found.state === 'corrupt') return 'corrupt';
  if (found.state !== 'pinned' || typeof found.entry.instructionsHash !== 'string')
    return 'unpinned';
  return found.entry.instructionsHash === hashInstructions(instructions) ? 'match' : 'mismatch';
}

/** Save or overwrite a legacy pin for a server (one hash, no per-tool part). */
export function updatePin(
  serverKey: string,
  label: string,
  toolsHash: string,
  toolNames: string[]
): void {
  const pins = readMcpPins();
  pins.servers[serverKey] = {
    label,
    toolsHash,
    toolNames,
    toolCount: toolNames.length,
    pinnedAt: new Date().toISOString(),
  };
  writeMcpPins(pins);
}

/**
 * Pin a complete tool catalog (v2). `instructions` as in `checkPinnedCatalog`:
 * undefined leaves the instructions unpinned.
 */
export function pinCatalog(
  serverKey: string,
  label: string,
  tools: unknown[],
  instructions?: string
): void {
  const toolNames = tools
    .map((t) => (t as { name?: unknown } | null)?.name)
    .map((name) => (typeof name === 'string' ? name : 'unknown'))
    .sort();
  const pins = readMcpPins();
  pins.servers[serverKey] = {
    label,
    toolsHash: legacyHash(tools),
    toolNames,
    toolCount: toolNames.length,
    pinnedAt: new Date().toISOString(),
    v: 2,
    tools: hashTools(tools),
    ...(instructions !== undefined && { instructionsHash: hashInstructions(instructions) }),
  };
  writeMcpPins(pins);
}

/** Remove a single server's pin. */
export function removePin(serverKey: string): void {
  const pins = readMcpPins();
  delete pins.servers[serverKey];
  writeMcpPins(pins);
}

/** Clear all pins (fresh start). */
export function clearAllPins(): void {
  writeMcpPins({ servers: {} });
}

/**
 * Promote a pin from `~/.node9/mcp-pins.json` into the repo-local pin file
 * at `<cwd-ancestor>/.node9/mcp-pins.json` (#179 part 2).
 *
 * - If a repo pin file exists in any ancestor of `cwd`, write into that one.
 * - If no repo pin file is found, create `<cwd>/.node9/mcp-pins.json` with
 *   just this entry (auto-create on first promote).
 * - Throws if the server isn't pinned in home.
 * - Throws if the resolved repo file is corrupt.
 *
 * Does NOT auto-commit the result to git; the user is expected to review +
 * commit the change as part of their normal workflow.
 */
export function promotePin(
  serverKey: string,
  cwd?: string
): { repoPath: string; created: boolean } {
  const homePins = readMcpPins(); // throws if home is corrupt
  const homeEntry = homePins.servers[serverKey];
  if (!homeEntry) {
    throw new Error(
      `[node9] Server "${serverKey}" is not pinned in ~/.node9/mcp-pins.json. ` +
        `Run \`node9 mcp pin list\` to see what's pinned.`
    );
  }

  const found = findPinsFilePath(cwd);
  let repoPath: string;
  let repoPins: PinsFile;
  let created = false;

  if (found.source === 'repo') {
    repoPath = found.path;
    const result = readPinsFile(repoPath);
    if (!result.ok) {
      const detail = result.reason === 'corrupt' ? result.detail : 'missing';
      throw new Error(`[node9] Repo pin file at ${repoPath} is unreadable: ${detail}`);
    }
    repoPins = result.pins;
  } else {
    // No repo file in any ancestor — auto-create at the supplied cwd.
    repoPath = path.join(cwd ?? process.cwd(), '.node9', 'mcp-pins.json');
    repoPins = { servers: {} };
    created = true;
  }

  repoPins.servers[serverKey] = { ...homeEntry };
  writePinsFile(repoPath, repoPins);
  return { repoPath, created };
}
