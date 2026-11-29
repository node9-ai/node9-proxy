// src/loop-detector.ts
// Agent Loop / Runaway Detection — host wrapper around @node9/policy-engine's
// pure window math. This file owns the loop-state file: read on entry, write
// on exit. Threshold/window math + arg hashing live in the engine.
//
// The rule is the engine's evaluateStuckLoop: a call repeated in one session
// with nothing new in between. The state file holds every session's window,
// each record tagged with its session.

import fs from 'fs';
import path from 'path';
import os from 'os';
import { evaluateStuckLoop, type ToolCallRecord } from '@node9/policy-engine';
import { forecastRun } from './auth/forecast-context';
import { atomicWriteSync } from './utils/atomic-write';
import { withFileLock } from './utils/file-lock';

export { computeArgsHash } from '@node9/policy-engine';

/** Evaluated lazily so tests can override HOME/USERPROFILE between calls. */
function loopStateFile(): string {
  return path.join(os.homedir(), '.node9', 'loop-state.json');
}

/** A record as the evaluator needs it: anything else in the file is dropped. */
function isRecord(r: unknown): r is ToolCallRecord {
  if (!r || typeof r !== 'object') return false;
  const { t, h, ts, s, n } = r as Record<string, unknown>;
  return (
    typeof t === 'string' &&
    typeof h === 'string' &&
    typeof ts === 'number' &&
    Number.isFinite(ts) &&
    (s === undefined || typeof s === 'string') &&
    (n === undefined || n === true)
  );
}

function readState(): ToolCallRecord[] {
  try {
    if (!fs.existsSync(loopStateFile())) return [];
    const raw = fs.readFileSync(loopStateFile(), 'utf-8');
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    // Entry by entry: one bad entry (`null`, a string) used to make the
    // evaluator throw on every call, and the fail-open catch below never
    // rewrote the file, so loop detection stayed off until someone deleted it.
    return parsed.filter(isRecord);
  } catch {
    // Corrupt file — start fresh (lesson from PR #81)
    return [];
  }
}

function writeState(records: ToolCallRecord[]): void {
  atomicWriteSync(loopStateFile(), JSON.stringify(records));
}

// Every hook on the machine reads, extends and rewrites the one state file.
// Unserialised, two hooks finishing in the same instant each wrote back what
// they had read and one call's record was lost: a missing repeat hides a
// loop, a missing new call brings another agent one step closer to a block.
// The section is about a millisecond, so the wait is short; a hook that still
// cannot get the lock runs without it rather than hold up the agent.
const LOCK_WAIT_MS = 250;
const LOCK_STALE_MS = 2_000;
const LOCK_POLL_MS = 2;

/** Longest scope kept on a record (a session UUID is 36, a subagent id about 20). */
const SCOPE_MAX = 128;

/**
 * Whose window a call belongs to: the session, and inside it the subagent.
 * Both ids come from the agent's hook payload, so anything that is not a
 * string counts as absent.
 */
function loopScope(sessionId: unknown, subagentId: unknown): string {
  const session = typeof sessionId === 'string' ? sessionId : '';
  const sub = typeof subagentId === 'string' ? subagentId : '';
  return (sub ? `${session}/${sub}` : session).slice(0, SCOPE_MAX);
}

export interface LoopCheckResult {
  looping: boolean;
  count: number;
}

/**
 * Record one tool call and say whether its agent is stuck on it: the same
 * tool + args `threshold` times with no new call in between, inside the window.
 * The window belongs to the session and, inside it, to the subagent; a call
 * with neither joins the shared bucket.
 */
export function recordAndCheck(
  tool: string,
  args: unknown,
  threshold = 3,
  windowMs = 120_000,
  sessionId?: string,
  subagentId?: string
): LoopCheckResult {
  try {
    const scope = loopScope(sessionId, subagentId);
    // A forecast keeps the window in the replayed session, at the call's clock.
    const forecast = forecastRun();
    if (forecast) {
      const r = evaluateStuckLoop(
        forecast.session.loopRecords,
        tool,
        args,
        threshold,
        windowMs,
        forecast.now,
        scope
      );
      forecast.session.loopRecords = r.nextRecords;
      return { looping: r.looping, count: r.count };
    }
    return withFileLock(
      loopStateFile(),
      () => {
        const r = evaluateStuckLoop(
          readState(),
          tool,
          args,
          threshold,
          windowMs,
          Date.now(),
          scope
        );
        writeState(r.nextRecords);
        return { looping: r.looping, count: r.count };
      },
      { waitMs: LOCK_WAIT_MS, staleMs: LOCK_STALE_MS, pollMs: LOCK_POLL_MS, whenBusy: 'run' }
    );
  } catch {
    // Fail-open: if we can't read/write loop state (mocked fs, permissions,
    // missing directory), skip loop detection rather than blocking the tool call.
    return { looping: false, count: 0 };
  }
}

/** Deletes the loop state file. Exported for testing. */
// ── Fan-out: subagents spawned per session (behavior.fanout, node9Firewall#427)
// The same shape as the loop window, keyed by session: timestamps of the
// spawns in the last window. A forecast keeps them in the replayed session.

const FANOUT_MAX_RECORDS = 200;

function fanoutStateFile(): string {
  return path.join(os.homedir(), '.node9', 'fanout-state.json');
}

function readFanoutState(): Record<string, number[]> {
  try {
    if (!fs.existsSync(fanoutStateFile())) return {};
    const parsed: unknown = JSON.parse(fs.readFileSync(fanoutStateFile(), 'utf-8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, number[]>)
      : {};
  } catch {
    return {};
  }
}

function writeFanoutState(state: Record<string, number[]>): void {
  const dir = path.dirname(fanoutStateFile());
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${fanoutStateFile()}.${os.hostname()}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(state));
  fs.renameSync(tmpPath, fanoutStateFile());
}

export interface FanoutCheckResult {
  /** Spawns in the window, this one included. */
  count: number;
  /** More than `threshold` spawns in the window. */
  over: boolean;
}

/** Record a spawn in `sessionId` and say whether the window now holds more than `threshold`. */
export function recordSpawnAndCheck(
  sessionId: string,
  threshold: number,
  windowMs: number
): FanoutCheckResult {
  const forecast = forecastRun();
  const now = forecast ? forecast.now : Date.now();
  const cutoff = now - windowMs;
  if (forecast) {
    const fresh = forecast.session.spawnRecords.filter((ts) => ts >= cutoff);
    fresh.push(now);
    forecast.session.spawnRecords = fresh.slice(-FANOUT_MAX_RECORDS);
    return { count: fresh.length, over: fresh.length > threshold };
  }
  try {
    const state = readFanoutState();
    const key = sessionId || 'no-session';
    const fresh = (Array.isArray(state[key]) ? state[key] : []).filter(
      (ts) => typeof ts === 'number' && ts >= cutoff
    );
    fresh.push(now);
    // Other sessions' records older than the window are dropped too, so the file stays small.
    const next: Record<string, number[]> = {};
    for (const [k, v] of Object.entries(state)) {
      if (k === key || !Array.isArray(v)) continue;
      const kept = v.filter((ts) => typeof ts === 'number' && ts >= cutoff);
      if (kept.length > 0) next[k] = kept;
    }
    next[key] = fresh.slice(-FANOUT_MAX_RECORDS);
    writeFanoutState(next);
    return { count: fresh.length, over: fresh.length > threshold };
  } catch {
    return { count: 1, over: false };
  }
}

export function resetLoopState(): void {
  try {
    fs.unlinkSync(loopStateFile());
  } catch {
    // File may not exist — that's fine
  }
}
