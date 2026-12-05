// src/daemon/hook-baseline.ts
// Persistence for agent-hook self-heal (P1). Pure fs — imports nothing from
// setup/agent-wiring/config, so setup.ts and cli.ts can record/clear the baseline
// without an import cycle (agent-wiring imports setup). The one import, the
// pending chat line of notices/unwired-agent-notice.ts, is pure fs as well.
//
//  - hooks-baseline.json     — node9's INTENDED governance (which agents it wired).
//                              Written by setupAgent, cleared by `node9 uninstall`.
//  - hook-heal-notified.json — which governed-but-now-unwired agents the daemon has
//                              already nudged about (dedup; re-armed on re-wire).
//  - hooks-declined.json     — agents the user removed with `node9 agents remove`:
//                              their choice, so the daemon never nudges about them.
//  - unwired-agents-nudged.json — installed agents node9 never wired that the
//                              daemon already told the user about, once each
//                              (node9-proxy#522).
//  - agent-auto-wire.json    — agents the daemon tried to add node9 to by itself
//                              (settings.agentAutoWire), with the outcome. One
//                              attempt per agent, so node9 never fights a person
//                              or another tool over an agent's config.
//  - agent-hook-readds.json  — when the daemon put node9's lost hooks back on an
//                              agent by itself (same switch): at most 3 times
//                              in 7 days per agent, then it stops and says so.
import fs from 'fs';
import path from 'path';
import os from 'os';
import { atomicWriteSync } from '../utils/atomic-write';
import {
  clearPendingUnwiredNotice,
  dropPendingUnwiredNotice,
} from '../notices/unwired-agent-notice';

const BASELINE_FILE = path.join(os.homedir(), '.node9', 'hooks-baseline.json');
const NOTIFIED_FILE = path.join(os.homedir(), '.node9', 'hook-heal-notified.json');
const DECLINED_FILE = path.join(os.homedir(), '.node9', 'hooks-declined.json');
const UNWIRED_NUDGED_FILE = path.join(os.homedir(), '.node9', 'unwired-agents-nudged.json');
const AUTO_WIRE_FILE = path.join(os.homedir(), '.node9', 'agent-auto-wire.json');
const READD_FILE = path.join(os.homedir(), '.node9', 'agent-hook-readds.json');

export type HookBaseline = Record<string, { wiredAt: number }>;

export function loadHookBaseline(): HookBaseline {
  try {
    const raw = JSON.parse(fs.readFileSync(BASELINE_FILE, 'utf-8')) as unknown;
    return raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as HookBaseline) : {};
  } catch {
    return {};
  }
}

function saveHookBaseline(b: HookBaseline): void {
  try {
    const dir = path.dirname(BASELINE_FILE);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(BASELINE_FILE, JSON.stringify(b, null, 2), { mode: 0o600 });
  } catch {
    /* never crash setup/daemon on a baseline write */
  }
}

/**
 * Record that node9 intends to govern `agentId`. Called from setupAgent after a
 * successful wire; `now` is injected so the caller owns the clock. Idempotent.
 */
export function recordHookBaseline(agentId: string, now: number): void {
  const b = loadHookBaseline();
  if (!b[agentId]) {
    b[agentId] = { wiredAt: now };
    saveHookBaseline(b);
  }
}

/**
 * First-run bootstrap: if there's NO baseline yet (fresh install, or right after
 * an uninstall), seed intent from the agents node9 governs RIGHT NOW so existing
 * installs get heal coverage without having to re-run `node9 init`. Returns true
 * when it seeded (the caller then skips detection this pass — there's no prior
 * intent to diff against). Safe post-uninstall: teardown leaves nothing wired, so
 * `governedNow` is empty and nothing is seeded.
 */
export function seedHookBaselineIfEmpty(governedNow: string[], now: number): boolean {
  if (Object.keys(loadHookBaseline()).length > 0) return false;
  if (governedNow.length === 0) return false;
  const seeded: HookBaseline = {};
  for (const id of governedNow) seeded[id] = { wiredAt: now };
  saveHookBaseline(seeded);
  return true;
}

/**
 * The user removed node9 from one agent (`node9 agents remove`): stop intending
 * to govern it, so the daemon does not report its hooks as lost an hour later.
 */
export function forgetHookBaseline(agentId: string): void {
  const b = loadHookBaseline();
  if (b[agentId]) {
    delete b[agentId];
    saveHookBaseline(b);
  }
  const notified = loadNotified();
  if (notified.delete(agentId)) saveNotified(notified);
  forgetHookReadds(agentId);
}

/** Forget ALL intended governance — called from `node9 uninstall` (all-agent teardown). */
export function clearHookBaseline(): void {
  for (const f of [
    BASELINE_FILE,
    NOTIFIED_FILE,
    DECLINED_FILE,
    UNWIRED_NUDGED_FILE,
    AUTO_WIRE_FILE,
    READD_FILE,
  ]) {
    try {
      fs.rmSync(f, { force: true });
    } catch {
      /* ignore */
    }
  }
  clearPendingUnwiredNotice();
}

// ── Dedup set: governed agents already nudged while unwired ───────────────────
// Persisted so a daemon restart doesn't re-nudge; an agent is removed when it
// becomes wired again, so a FUTURE wipe re-nudges (re-arm on heal).
export function loadNotified(): Set<string> {
  return loadIdSet(NOTIFIED_FILE);
}

export function saveNotified(s: Set<string>): void {
  saveIdSet(NOTIFIED_FILE, s);
}

// ── Agents node9 never wired (node9-proxy#522) ────────────────────────────────
// Two small id sets. `declined`: the user removed node9 from the agent, so no
// nudge. `nudged`: the user was told once that the agent is installed and not
// checked; never again. Both are cleared for an agent when node9 is wired into
// it, where the baseline takes over.

/** A set of agent ids kept as a JSON array; anything else reads as empty. */
function loadIdSet(file: string): Set<string> {
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf-8')) as unknown;
    return new Set(Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : []);
  } catch {
    return new Set();
  }
}

function saveIdSet(file: string, s: Set<string>): void {
  try {
    const dir = path.dirname(file);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(file, JSON.stringify([...s]), { mode: 0o600 });
  } catch {
    /* never crash setup/daemon on a bookkeeping write */
  }
}

export function loadDeclined(): Set<string> {
  return loadIdSet(DECLINED_FILE);
}

/**
 * Can the declined list be trusted to be complete? Absent is yes (nobody
 * declined). A file that is there and is not the list is no: it reads as
 * empty, and node9 must not add itself to an agent on the strength of that.
 */
export function declinedIsReadable(): boolean {
  let text: string;
  try {
    text = fs.readFileSync(DECLINED_FILE, 'utf-8');
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT';
  }
  try {
    return Array.isArray(JSON.parse(text));
  } catch {
    return false;
  }
}

/** `node9 agents remove <id>`: the user chose not to have node9 on this agent. */
export function recordDeclined(agentId: string): void {
  const s = loadDeclined();
  if (!s.has(agentId)) {
    s.add(agentId);
    saveIdSet(DECLINED_FILE, s);
  }
  dropPendingUnwiredNotice(agentId);
}

export function loadUnwiredNudged(): Set<string> {
  return loadIdSet(UNWIRED_NUDGED_FILE);
}

export function saveUnwiredNudged(s: Set<string>): void {
  saveIdSet(UNWIRED_NUDGED_FILE, s);
}

/** node9 was wired into the agent: it is neither declined nor "never wired" now. */
export function clearUnwiredMarks(agentId: string): void {
  for (const file of [DECLINED_FILE, UNWIRED_NUDGED_FILE]) {
    if (!fs.existsSync(file)) continue;
    const s = loadIdSet(file);
    if (s.delete(agentId)) saveIdSet(file, s);
  }
  dropPendingUnwiredNotice(agentId);
}

// ── Auto-wire attempts (node9-proxy#522 phase 4) ──────────────────────────────
// `started` is written before the setup runs: a daemon that dies in the middle
// has still made its one attempt, and does not start over on every restart.
// `mcp-only`: node9 reached the agent's MCP servers and not its hooks. The
// agent is protected and in the baseline, and it never had hooks to lose.
export type AutoWireOutcome = 'started' | 'wired' | 'mcp-only' | 'failed' | 'timeout';
export type AutoWireAttempts = Record<string, { at: number; outcome: AutoWireOutcome }>;

const AUTO_WIRE_OUTCOMES: ReadonlySet<string> = new Set([
  'started',
  'wired',
  'mcp-only',
  'failed',
  'timeout',
]);

/** The attempts made so far; a file that is not this shape reads as none. */
export function loadAutoWireAttempts(): AutoWireAttempts {
  const out: AutoWireAttempts = {};
  try {
    const raw = JSON.parse(fs.readFileSync(AUTO_WIRE_FILE, 'utf-8')) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
    for (const [id, v] of Object.entries(raw as Record<string, unknown>)) {
      const rec = v as { at?: unknown; outcome?: unknown } | null;
      if (!rec || typeof rec !== 'object') continue;
      if (typeof rec.at !== 'number' || typeof rec.outcome !== 'string') continue;
      if (!AUTO_WIRE_OUTCOMES.has(rec.outcome)) continue;
      out[id] = { at: rec.at, outcome: rec.outcome as AutoWireOutcome };
    }
  } catch {
    /* absent or unreadable: no attempts */
  }
  return out;
}

/**
 * Can the attempts be trusted to be complete? Absent is yes (none was made). A
 * file that is there and is not the record is no: it reads as no attempts, and
 * node9 would add itself again to every agent it already tried.
 */
export function autoWireAttemptsAreReadable(): boolean {
  let text: string;
  try {
    text = fs.readFileSync(AUTO_WIRE_FILE, 'utf-8');
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT';
  }
  try {
    const raw = JSON.parse(text) as unknown;
    return !!raw && typeof raw === 'object' && !Array.isArray(raw);
  } catch {
    return false;
  }
}

/**
 * Record the attempt for `agentId`. Returns false when it could not be written:
 * the caller then makes no attempt, since one it cannot remember could repeat.
 */
export function recordAutoWireAttempt(
  agentId: string,
  outcome: AutoWireOutcome,
  now: number
): boolean {
  try {
    const all = loadAutoWireAttempts();
    all[agentId] = { at: now, outcome };
    // Never half a file: this record is what makes "one attempt per agent,
    // ever" true, and what keeps a second `agents remove` a removal under the
    // workspace switch.
    atomicWriteSync(AUTO_WIRE_FILE, JSON.stringify(all, null, 2), { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

// ── Lost hooks put back by the daemon (node9-proxy#522 phase 4c) ──────────────
// A wipe by an agent update and a deletion by hand look the same, so the daemon
// keeps count. `at`: when it started a re-add, the last 7 days only.
// `startedAt`: one is running (or the daemon died while it ran). `failedAt`:
// the last one did not bring the hooks back; no other is started until they
// are seen back. `gaveUpAt`: the limit was reached and the user was told; it
// stays until a person adds node9 to the agent again.
export interface HookReadds {
  at: number[];
  startedAt?: number;
  failedAt?: number;
  gaveUpAt?: number;
}

/** The re-adds on record; a file or an entry that is not this shape reads as none. */
export function loadHookReadds(): Record<string, HookReadds> {
  const out: Record<string, HookReadds> = {};
  try {
    const raw = JSON.parse(fs.readFileSync(READD_FILE, 'utf-8')) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
    for (const [id, v] of Object.entries(raw as Record<string, unknown>)) {
      const rec = v as Record<string, unknown> | null;
      if (!rec || typeof rec !== 'object' || !Array.isArray(rec.at)) continue;
      const entry: HookReadds = { at: rec.at.filter((t): t is number => typeof t === 'number') };
      for (const key of ['startedAt', 'failedAt', 'gaveUpAt'] as const) {
        const value = rec[key];
        if (typeof value === 'number') entry[key] = value;
      }
      out[id] = entry;
    }
  } catch {
    /* absent or unreadable: none */
  }
  return out;
}

/** Can the record be trusted? Absent is yes. A file that is there and is not
 *  the record is no: it reads as empty, and the count would start over. */
export function hookReaddsAreReadable(): boolean {
  let text: string;
  try {
    text = fs.readFileSync(READD_FILE, 'utf-8');
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT';
  }
  try {
    const raw = JSON.parse(text) as unknown;
    return !!raw && typeof raw === 'object' && !Array.isArray(raw);
  } catch {
    return false;
  }
}

function writeHookReadds(all: Record<string, HookReadds>): boolean {
  try {
    // Never half a file: one that does not parse turns the re-adds off
    // (hookReaddsAreReadable) until someone deletes it.
    atomicWriteSync(READD_FILE, JSON.stringify(all, null, 2), { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

/**
 * Replace the record of `agentId`. Returns false when it could not be written:
 * the caller then starts nothing, since a re-add it cannot count has no limit.
 */
export function saveHookReadds(agentId: string, rec: HookReadds): boolean {
  const all = loadHookReadds();
  all[agentId] = rec;
  return writeHookReadds(all);
}

/** A person added node9 to the agent, or removed it: the count starts over. */
export function forgetHookReadds(agentId: string): void {
  if (!fs.existsSync(READD_FILE)) return;
  const all = loadHookReadds();
  if (!(agentId in all)) return;
  delete all[agentId];
  writeHookReadds(all);
}
