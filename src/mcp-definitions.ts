// src/mcp-definitions.ts
// The tool definitions node9 approved, per MCP server (node9Firewall#598,
// phase 4). The pin file keeps hashes; this store keeps the text, so that:
//   - a tool the server changed is served to the agent as it was approved,
//     and only that tool is held, not the whole server;
//   - the change waits here, as served, until a person reviews it. Approving
//     accepts this stored snapshot, never a fresh fetch from the server.
//
// Storage: ~/.node9/mcp-pin-definitions/<serverKey>.json, mode 0600, home
// only. (~/.node9/mcp-definitions holds the findings of the definition scan.)
// Definition text never goes into a repository or to the cloud.
//
// The store is never trusted by itself: an approved definition is served only
// when its hash equals the hash in the pin file.

import fs from 'fs';
import path from 'path';
import os from 'os';
import {
  hashInstructions,
  hashToolDefinitions,
  hashTools,
  readMcpPins,
  resolvePinEntry,
  writeMcpPins,
  type PinEntry,
} from './mcp-pin';
import { showText } from './mcp-definition-diff';
import { atomicWriteSync } from './utils/atomic-write';

export interface PendingDefinition {
  /** `hashTools` of the definitions that wait. */
  hash: string;
  /** The tool objects as served; null when they are over the storage bound. */
  definitions: unknown[] | null;
  /** ISO 8601: when this exact change was first seen. */
  firstSeen: string;
}

export interface PendingInstructions {
  /** `hashInstructions` of the text that waits ('' when the server now gives
   *  no instructions). */
  hash: string;
  /** The text as served; null when it is over the storage bound. */
  text: string | null;
  firstSeen: string;
}

export interface DefinitionStore {
  /** Tool name -> the tool objects as served when they were approved. A name
   *  maps to a list because a server may serve several tools under one name. */
  approved: Record<string, unknown[]>;
  /** Tool name -> the change that waits for a review. */
  pending: Record<string, PendingDefinition>;
  /** The instructions of the server's `initialize` result: the text that was
   *  approved, and a change that waits. */
  instructions?: { approved?: string; pending?: PendingInstructions };
}

/** Definitions of one name above this many characters are kept as a hash
 *  only: the tool can still be held and approved, without a text to show. */
const MAX_NAME_CHARS = 64_000;
/** The whole store of one server. Far above any real catalog. */
const MAX_STORE_CHARS = 4_000_000;

const KEY_RE = /^[0-9a-f]{16}$/;

function definitionsDir(): string {
  return path.join(os.homedir(), '.node9', 'mcp-pin-definitions');
}

/** The store file of a server. Throws on a key that is not a server key: the
 *  key becomes a file name. */
export function definitionsPath(serverKey: string): string {
  if (!KEY_RE.test(serverKey)) throw new Error(`[node9] not an MCP server key: ${serverKey}`);
  return path.join(definitionsDir(), `${serverKey}.json`);
}

/** An object without a prototype: a tool may be named `__proto__`. */
function bare<T>(entries: Iterable<[string, T]> = []): Record<string, T> {
  const out = Object.create(null) as Record<string, T>;
  for (const [key, value] of entries) out[key] = value;
  return out;
}

const own = <T>(obj: Record<string, T>, key: string): T | undefined =>
  Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;

/** Read a server's store. A missing or unreadable file is an empty store:
 *  nothing approved is on record, so a changed tool is hidden, not served. */
export function readDefinitions(serverKey: string): DefinitionStore {
  const empty = (): DefinitionStore => ({ approved: bare(), pending: bare() });
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(definitionsPath(serverKey), 'utf-8'));
  } catch {
    return empty();
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return empty();
  const raw = parsed as { approved?: unknown; pending?: unknown };
  const store = empty();
  if (raw.approved && typeof raw.approved === 'object' && !Array.isArray(raw.approved))
    for (const [name, list] of Object.entries(raw.approved))
      if (Array.isArray(list)) store.approved[name] = list;
  if (raw.pending && typeof raw.pending === 'object' && !Array.isArray(raw.pending))
    for (const [name, value] of Object.entries(raw.pending)) {
      const p = value as Partial<PendingDefinition> | null;
      if (!p || typeof p !== 'object' || typeof p.hash !== 'string' || !p.hash) continue;
      store.pending[name] = {
        hash: p.hash,
        definitions: Array.isArray(p.definitions) ? p.definitions : null,
        firstSeen: typeof p.firstSeen === 'string' ? p.firstSeen : '',
      };
    }
  const ins = (raw as { instructions?: unknown }).instructions;
  if (ins && typeof ins === 'object' && !Array.isArray(ins)) {
    const { approved, pending } = ins as { approved?: unknown; pending?: unknown };
    store.instructions = {};
    if (typeof approved === 'string') store.instructions.approved = approved;
    const p = pending as Partial<PendingInstructions> | null | undefined;
    if (p && typeof p === 'object' && typeof p.hash === 'string')
      store.instructions.pending = {
        hash: p.hash,
        text: typeof p.text === 'string' ? p.text : null,
        firstSeen: typeof p.firstSeen === 'string' ? p.firstSeen : '',
      };
  }
  return store;
}

/** Atomic write of a server's store (tmp + rename), private to the user. */
export function writeDefinitions(serverKey: string, store: DefinitionStore): void {
  const file = definitionsPath(serverKey);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  atomicWriteSync(file, JSON.stringify(store, null, 2), { mode: 0o600 });
}

/** Forget a server's stored definitions (its pin was removed). */
export function removeDefinitions(serverKey: string): void {
  try {
    fs.rmSync(definitionsPath(serverKey), { force: true });
    fs.rmSync(reviewedPath(serverKey), { force: true });
  } catch {
    /* a bad key has no file */
  }
}

/** What `node9 mcp pin review` last showed a person for a server, by hash. */
export interface Reviewed {
  tools: Record<string, string>;
  instructions?: string;
}

// A file of its own, written by the CLI alone: a gateway rewrites the store
// from the copy it read, and would drop a mark made in between.
const reviewedPath = (serverKey: string): string =>
  definitionsPath(serverKey).replace(/\.json$/, '.reviewed.json');

/** Remember what is on the screen: `approvePending` takes only that. */
export function recordReviewed(serverKey: string, store: DefinitionStore): void {
  const reviewed: Reviewed = {
    tools: Object.fromEntries(
      Object.entries(store.pending).map(([name, waiting]) => [name, waiting.hash])
    ),
    ...(store.instructions?.pending && { instructions: store.instructions.pending.hash }),
  };
  atomicWriteSync(reviewedPath(serverKey), JSON.stringify(reviewed, null, 2), { mode: 0o600 });
}

/** The last review of a server; undefined when there was none. A record that
 *  cannot be read is a review of nothing: the person is asked for a new one. */
export function readReviewed(serverKey: string): Reviewed | undefined {
  let raw: string;
  try {
    raw = fs.readFileSync(reviewedPath(serverKey), 'utf-8');
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? undefined : { tools: bare() };
  }
  try {
    const parsed = JSON.parse(raw) as { tools?: unknown; instructions?: unknown } | null;
    const tools = parsed?.tools;
    return {
      tools: bare(
        tools && typeof tools === 'object' && !Array.isArray(tools)
          ? Object.entries(tools).filter((e): e is [string, string] => typeof e[1] === 'string')
          : []
      ),
      ...(typeof parsed?.instructions === 'string' && { instructions: parsed.instructions }),
    };
  } catch {
    return { tools: bare() };
  }
}

/** Forget every stored definition (the pins were reset). */
export function clearAllDefinitions(): void {
  fs.rmSync(definitionsDir(), { recursive: true, force: true });
}

/** The served tools, grouped under the name `hashTools` files them under. */
function groupByName(tools: unknown[]): Map<string, unknown[]> {
  const groups = new Map<string, unknown[]>();
  for (const tool of tools) {
    const name = (tool as { name?: unknown } | null)?.name;
    const key = typeof name === 'string' ? name : '';
    const list = groups.get(key);
    if (list) list.push(tool);
    else groups.set(key, [tool]);
  }
  return groups;
}

/** The hash of a stored list under `name`, or undefined when the list is not
 *  a list of tools of that name. */
function storedHash(name: string, definitions: unknown[] | undefined): string | undefined {
  if (!definitions || definitions.length === 0) return undefined;
  const hashes = hashTools(definitions);
  return Object.keys(hashes).length === 1 ? own(hashes, name) : undefined;
}

/** Write the store; a failure is logged and never thrown: what is held is
 *  held in the session either way, only without a text to review. */
function writeQuietly(serverKey: string, store: DefinitionStore): void {
  try {
    writeDefinitions(serverKey, store);
  } catch (err) {
    try {
      fs.appendFileSync(
        path.join(os.homedir(), '.node9', 'hook-debug.log'),
        `[${new Date().toISOString()}] mcp-definitions: store not written for ${serverKey}: ${String(err)}\n`
      );
    } catch {
      /* nowhere to say it */
    }
  }
}

export interface HeldTool {
  /** changed: the name is pinned and its definition differs.
   *  new: the name was never approved. */
  kind: 'changed' | 'new';
  /** `hashTools` of what the server serves now. */
  hash: string;
  /** What the server serves now: the snapshot an approval in this session
   *  accepts. null when it is over the storage bound. */
  definitions: unknown[] | null;
}

export interface CatalogDecision {
  /** What the agent is served: every approved tool as the server sent it, a
   *  changed tool as it was approved, a new tool not at all. */
  deliver: unknown[];
  /** The tools that are held in this session, by name. */
  held: Map<string, HeldTool>;
}

/**
 * Judge a complete catalog tool by tool against the pinned hashes, and keep
 * the store in step: what matches its pin is recorded as approved, what does
 * not waits as pending. Never throws: a store that cannot be written holds
 * the same tools, only without a text to review.
 */
export function applyPinnedCatalog(
  serverKey: string,
  tools: unknown[],
  pinned: Record<string, string>
): CatalogDecision {
  const current = hashTools(tools);
  const groups = groupByName(tools);
  const store = readDefinitions(serverKey);
  const held = new Map<string, HeldTool>();
  const pending = bare<PendingDefinition>();
  let dirty = false;
  let budget = MAX_STORE_CHARS;
  // Every definition the store keeps after this listing is charged, so the
  // file of one server stays bounded.
  const fits = (definitions: unknown[]): boolean => {
    const size = JSON.stringify(definitions).length;
    if (size > MAX_NAME_CHARS || size > budget) return false;
    budget -= size;
    return true;
  };

  for (const [name, group] of groups) {
    const hash = current[name];
    const pinnedHash = own(pinned, name);
    if (pinnedHash === hash) {
      const kept = storedHash(name, own(store.approved, name)) === hash;
      if (fits(group)) {
        if (!kept) {
          store.approved[name] = group;
          dirty = true;
        }
      } else if (own(store.approved, name)) {
        delete store.approved[name];
        dirty = true;
      }
      continue;
    }
    const before = own(store.pending, name);
    const text = fits(group) ? group : null;
    held.set(name, {
      kind: pinnedHash === undefined ? 'new' : 'changed',
      hash,
      definitions: text,
    });
    // Kept as it is only when its text is the one its hash names: a damaged
    // entry is written again.
    pending[name] =
      before &&
      before.hash === hash &&
      (text === null
        ? before.definitions === null
        : storedHash(name, before.definitions ?? undefined) === hash)
        ? before
        : {
            hash,
            definitions: text,
            firstSeen: before?.hash === hash ? before.firstSeen : new Date().toISOString(),
          };
  }
  // Pending is exactly what this listing holds: a change the server took
  // back is gone, a tool it changed again waits in its latest form only.
  if (JSON.stringify(pending) !== JSON.stringify(store.pending)) {
    store.pending = pending;
    dirty = true;
  }
  if (dirty) writeQuietly(serverKey, store);

  // Nothing held: the agent gets the catalog exactly as it was judged.
  if (held.size === 0) return { deliver: tools, held };
  const deliver: unknown[] = [];
  const served = new Set<string>();
  for (const tool of tools) {
    const raw = (tool as { name?: unknown } | null)?.name;
    const name = typeof raw === 'string' ? raw : '';
    const hold = held.get(name);
    if (!hold) {
      deliver.push(tool);
      continue;
    }
    if (hold.kind !== 'changed' || served.has(name)) continue;
    served.add(name);
    const approved = own(store.approved, name);
    // Served only when it is the definition the pin names.
    if (storedHash(name, approved) === own(pinned, name)) deliver.push(...approved!);
  }
  return { deliver, held };
}

/** Put a catalog that was just pinned on record as the approved text, with
 *  the instructions that were pinned with it. The pin is new, so whatever an
 *  earlier pin left in the store goes. */
export function recordApprovedCatalog(
  serverKey: string,
  tools: unknown[],
  instructions?: string
): void {
  removeDefinitions(serverKey);
  applyPinnedCatalog(serverKey, tools, hashTools(tools));
  if (instructions === undefined || instructions.length > MAX_NAME_CHARS) return;
  const store = readDefinitions(serverKey);
  store.instructions = { approved: instructions };
  writeQuietly(serverKey, store);
}

export type InstructionsJudgment =
  | { state: 'match' | 'unpinned' | 'corrupt' }
  | {
      state: 'changed';
      /** The file the deciding entry is in. */
      source: 'repo' | 'home';
      /** `hashInstructions` of what the server gives now. */
      hash: string;
      /** The text that was approved, when it is on record and is the one the
       *  pin names ('' for a server that was pinned with none). */
      approved: string | undefined;
    };

/**
 * Judge the instructions of a handshake against the pin, and keep the store
 * in step: instructions that match are recorded as the approved text, a
 * change waits as pending. Never throws.
 *   'unpinned'  no entry yet, or one made before instructions were pinned
 *   'corrupt'   the pin file cannot be read (the catalog check refuses the
 *               session for it)
 */
export function applyPinnedInstructions(
  serverKey: string,
  text: string,
  cwd?: string
): InstructionsJudgment {
  const found = resolvePinEntry(serverKey, cwd);
  if (found.state === 'corrupt') return { state: 'corrupt' };
  if (found.state !== 'pinned' || typeof found.entry.instructionsHash !== 'string')
    return { state: 'unpinned' };
  const pinned = found.entry.instructionsHash;
  const hash = hashInstructions(text);
  const store = readDefinitions(serverKey);
  const ins = (store.instructions ??= {});
  const fits = text.length <= MAX_NAME_CHARS;
  if (pinned === hash) {
    let dirty = false;
    if (ins.approved !== text) {
      if (fits) ins.approved = text;
      else delete ins.approved;
      dirty = true;
    }
    if (ins.pending) {
      delete ins.pending;
      dirty = true;
    }
    if (dirty) writeQuietly(serverKey, store);
    return { state: 'match' };
  }
  const kept = fits ? text : null;
  if (ins.pending?.hash !== hash || ins.pending.text !== kept) {
    ins.pending = { hash, text: kept, firstSeen: new Date().toISOString() };
    writeQuietly(serverKey, store);
  }
  const approved =
    pinned === ''
      ? ''
      : ins.approved !== undefined && hashInstructions(ins.approved) === pinned
        ? ins.approved
        : undefined;
  return { state: 'changed', source: found.source, hash, approved };
}

const isV2 = (entry: PinEntry): entry is PinEntry & { tools: Record<string, string> } =>
  entry.v === 2 && !!entry.tools && typeof entry.tools === 'object' && !Array.isArray(entry.tools);

/** A tool's name in a sentence for the person: the server chose it, and the
 *  sentence is printed to a terminal. */
const quoted = (name: string): string => `"${showText(name, 80)}"`;

/** The pin has one hash for the whole list, so no single tool can be approved. */
export class OldPinError extends Error {}

interface Snapshot {
  tools: { name: string; hash: string; definitions: unknown[] | null }[];
  instructions?: { hash: string; text: string | null };
}

/**
 * Put a snapshot into the home pin and the store as what is approved. An
 * entry that waits is settled only when it is this snapshot: a change another
 * session saw keeps waiting. Throws with a sentence for the person when the
 * pin cannot take it.
 *
 * A server pinned only in a repository gets a home entry copied from the
 * repository's first: `node9 mcp pin promote` then carries the approval back.
 */
function acceptSnapshot(
  serverKey: string,
  store: DefinitionStore,
  snapshot: Snapshot,
  cwd?: string
): void {
  const pins = readMcpPins(); // throws on a corrupt file
  let entry = own(pins.servers, serverKey);
  if (!entry) {
    const found = resolvePinEntry(serverKey, cwd);
    if (found.state !== 'pinned') throw new Error(`No pin found for server key "${serverKey}".`);
    entry = { ...found.entry };
  }

  if (snapshot.tools.length > 0) {
    if (!isV2(entry))
      throw new OldPinError(
        'This pin was made before tools were pinned one by one. ' +
          `Run: node9 mcp pin update ${serverKey}`
      );
    const tools = bare(Object.entries(entry.tools));
    for (const { name, hash, definitions } of snapshot.tools) {
      // The text a person can read is what gets approved: a stored text that
      // is not the one its hash names is a damaged store.
      if (definitions && storedHash(name, definitions) !== hash)
        throw new Error(
          `The stored change of the tool ${quoted(name)} does not match its hash. ` +
            'Connect to the server again, then review the change again.'
        );
      tools[name] = hash;
      if (definitions) store.approved[name] = definitions;
      else delete store.approved[name];
      if (own(store.pending, name)?.hash === hash) delete store.pending[name];
    }
    const sortedNames = Object.keys(tools).sort();
    entry.tools = Object.fromEntries(sortedNames.map((name) => [name, tools[name]]));
    entry.toolNames = sortedNames.map((name) => name || 'unknown');
    entry.toolCount = sortedNames.length;
    // The one-hash form an older node9 reads: recomputed when every approved
    // text is on record, else left empty (an older node9 then reads a change).
    const all: unknown[] = [];
    let complete = true;
    for (const name of sortedNames) {
      const approved = own(store.approved, name);
      if (storedHash(name, approved) === tools[name]) all.push(...approved!);
      else complete = false;
    }
    entry.toolsHash = '';
    if (complete) {
      try {
        entry.toolsHash = hashToolDefinitions(all);
      } catch {
        /* a nameless tool: no legacy hash */
      }
    }
  }
  if (snapshot.instructions) {
    const { hash, text } = snapshot.instructions;
    if (text !== null && hashInstructions(text) !== hash)
      throw new Error(
        'The stored change of the instructions does not match its hash. ' +
          'Connect to the server again, then review the change again.'
      );
    entry.instructionsHash = hash;
    const ins = (store.instructions ??= {});
    if (text !== null) ins.approved = text;
    else delete ins.approved;
    if (ins.pending?.hash === hash) delete ins.pending;
  }
  // The pin first: with the pin written and the store not, the next
  // connection matches the pin and fills the store. The other order would
  // leave a text the pin does not name.
  pins.servers[serverKey] = entry;
  writeMcpPins(pins);
  writeDefinitions(serverKey, store);
}

/**
 * Approve what a session put on a card: its own snapshot, not what waits in
 * the store. The store has one place per tool and per server, and another
 * session that was served something else may have taken it meanwhile.
 */
export function approveSnapshot(
  serverKey: string,
  what: {
    tool?: { name: string; hash: string; definitions: unknown[] | null };
    instructions?: { hash: string; text: string };
  },
  cwd?: string
): void {
  const { tool, instructions } = what;
  acceptSnapshot(
    serverKey,
    readDefinitions(serverKey),
    {
      tools: tool ? [tool] : [],
      ...(instructions && {
        instructions: {
          hash: instructions.hash,
          text: instructions.text.length <= MAX_NAME_CHARS ? instructions.text : null,
        },
      }),
    },
    cwd
  );
}

/**
 * Approve what waits for a server: one tool, the instructions, or everything.
 * When a person has reviewed the server (`readReviewed`), only what was shown
 * is accepted: a change that came after it is refused, and nothing is
 * approved. Throws with a sentence for the person when there is nothing to
 * approve or the pin cannot take it.
 */
export function approvePending(
  serverKey: string,
  opts: {
    /** Only this tool. */
    tool?: string;
    /** Only the instructions. */
    instructions?: boolean;
    cwd?: string;
  } = {}
): { approved: string[]; instructions: boolean } {
  const store = readDefinitions(serverKey);
  const waitingText = store.instructions?.pending;
  const names = opts.instructions
    ? []
    : opts.tool === undefined
      ? Object.keys(store.pending).sort()
      : [opts.tool];
  const withInstructions = opts.instructions === true || (opts.tool === undefined && !!waitingText);
  if (opts.instructions && !waitingText)
    throw new Error('Nothing is waiting for the instructions of this server.');
  if (names.length === 0 && !withInstructions)
    throw new Error('Nothing is waiting for review on this server.');
  for (const name of names)
    if (!own(store.pending, name))
      throw new Error(`Nothing is waiting for the tool ${quoted(name)}.`);

  const reviewed = readReviewed(serverKey);
  if (reviewed) {
    const again = `Run: node9 mcp pin review ${serverKey}`;
    for (const name of names)
      if (own(reviewed.tools, name) !== store.pending[name].hash)
        throw new Error(
          `The tool ${quoted(name)} changed, or was added, since it was reviewed. Nothing was approved. ${again}`
        );
    if (withInstructions && reviewed.instructions !== waitingText?.hash)
      throw new Error(
        `The instructions changed since they were reviewed. Nothing was approved. ${again}`
      );
  }

  acceptSnapshot(
    serverKey,
    store,
    {
      tools: names.map((name) => ({ name, ...store.pending[name] })),
      ...(withInstructions && waitingText && { instructions: waitingText }),
    },
    opts.cwd
  );
  return { approved: names, instructions: withInstructions && !!waitingText };
}

/** How many things wait for a review on a server: its changed and new tools,
 *  and its instructions when they changed. */
export function pendingCount(serverKey: string): number {
  try {
    const store = readDefinitions(serverKey);
    return Object.keys(store.pending).length + (store.instructions?.pending ? 1 : 0);
  } catch {
    return 0;
  }
}

/** The server keys that have something waiting. */
export function serversWithPending(): string[] {
  let files: string[];
  try {
    files = fs.readdirSync(definitionsDir());
  } catch {
    return [];
  }
  return files
    .map((f) => f.replace(/\.json$/, ''))
    .filter((key) => KEY_RE.test(key) && pendingCount(key) > 0)
    .sort();
}
