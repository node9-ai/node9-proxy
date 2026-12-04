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
import fs from 'fs';
import path from 'path';
import os from 'os';
import {
  clearPendingUnwiredNotice,
  dropPendingUnwiredNotice,
} from '../notices/unwired-agent-notice';

const BASELINE_FILE = path.join(os.homedir(), '.node9', 'hooks-baseline.json');
const NOTIFIED_FILE = path.join(os.homedir(), '.node9', 'hook-heal-notified.json');
const DECLINED_FILE = path.join(os.homedir(), '.node9', 'hooks-declined.json');
const UNWIRED_NUDGED_FILE = path.join(os.homedir(), '.node9', 'unwired-agents-nudged.json');
const AUTO_WIRE_FILE = path.join(os.homedir(), '.node9', 'agent-auto-wire.json');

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
}

/** Forget ALL intended governance — called from `node9 uninstall` (all-agent teardown). */
export function clearHookBaseline(): void {
  for (const f of [
    BASELINE_FILE,
    NOTIFIED_FILE,
    DECLINED_FILE,
    UNWIRED_NUDGED_FILE,
    AUTO_WIRE_FILE,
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
export type AutoWireOutcome = 'started' | 'wired' | 'failed' | 'timeout';
export type AutoWireAttempts = Record<string, { at: number; outcome: AutoWireOutcome }>;

const AUTO_WIRE_OUTCOMES: ReadonlySet<string> = new Set(['started', 'wired', 'failed', 'timeout']);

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
    const dir = path.dirname(AUTO_WIRE_FILE);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(AUTO_WIRE_FILE, JSON.stringify(all, null, 2), { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}
