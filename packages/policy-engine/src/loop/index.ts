// Pure window math for agent-loop / runaway detection.
//
// The host owns persistence (reading/writing the loop-state file). This
// module owns: hashing args, expiring records past the window cutoff,
// counting recurrence of (tool + args hash), and capping the record
// buffer so it never grows unbounded.
//
// Two questions, two functions:
//   evaluateStuckLoop   the LIVE gate: is this session repeating a call
//                       with nothing new in between?
//   evaluateLoopWindow  the history scan: how many times did a call recur
//                       inside the window, whatever happened in between?
//
// `crypto` is a pure Node stdlib (no I/O, no env), so importing it
// keeps the engine platform-agnostic.

import crypto from 'crypto';

export interface ToolCallRecord {
  /** tool name */
  t: string;
  /** args hash (16 hex chars) */
  h: string;
  /** timestamp ms */
  ts: number;
  /** session id (evaluateStuckLoop); absent = the shared bucket */
  s?: string;
  /** true when the call was new to its session's window (evaluateStuckLoop) */
  n?: true;
}

/** Hard cap on how many records we keep around — prevents unbounded growth. */
export const LOOP_MAX_RECORDS = 500;

/** Stable hash of the tool args. Same input → same 16-char hex string. */
export function computeArgsHash(args: unknown): string {
  const str = JSON.stringify(args ?? '');
  return crypto.createHash('sha256').update(str).digest('hex').slice(0, 16);
}

export interface LoopWindowEvaluation {
  /** Records to persist next: existing within-window entries + the new call, capped. */
  nextRecords: ToolCallRecord[];
  /** Number of matching (tool + hash) entries inside the window after this call. */
  count: number;
  /** True when count meets or exceeds the threshold — caller should treat as a loop. */
  looping: boolean;
}

/**
 * Pure evaluation of one tool call against the current sliding-window state.
 *
 * Steps:
 *   1. Drop records older than (now - windowMs).
 *   2. Append the new call.
 *   3. Count entries matching (tool, computeArgsHash(args)).
 *   4. Return the next state (capped) plus loop verdict.
 *
 * The host wraps this with disk read/write — see node9-proxy/src/loop-detector.ts.
 */
export function evaluateLoopWindow(
  records: ToolCallRecord[],
  tool: string,
  args: unknown,
  threshold: number,
  windowMs: number,
  now: number
): LoopWindowEvaluation {
  const hash = computeArgsHash(args);
  const cutoff = now - windowMs;
  const fresh = records.filter((r) => r.ts >= cutoff);
  fresh.push({ t: tool, h: hash, ts: now });

  const count = fresh.filter((r) => r.t === tool && r.h === hash).length;
  const nextRecords = fresh.slice(-LOOP_MAX_RECORDS);
  return { nextRecords, count, looping: count >= threshold };
}

export interface StuckLoopEvaluation {
  /** Records to persist next: every session's within-window entries + the new call, capped. */
  nextRecords: ToolCallRecord[];
  /** Repeats of this (tool + hash) in the session since its latest new call, this one included. */
  count: number;
  /** True when count meets or exceeds the threshold. */
  looping: boolean;
}

/**
 * The live gate's rule: a session is stuck when it repeats a call and does
 * nothing new in between.
 *
 * A call is NEW when its (tool, args hash) is not in the session's window.
 * The count is the number of times this call ran since the session's latest
 * new call. So `test, test, test, test, test` and the cycle
 * `edit X, test, edit X, test, ...` both reach the threshold (no call in them
 * is new after the first round), while `navigate A, snapshot, click B,
 * snapshot, click C, snapshot, ...` never does: every navigate and click is
 * new, and a new call is progress.
 *
 * Counting every recurrence in the window instead (evaluateLoopWindow) blocked
 * ordinary work: a tool with no arguments (a browser snapshot, a status read)
 * always has the same hash, so the fifth one inside two minutes was denied no
 * matter what ran between them.
 *
 * The window is per session. One machine runs several agents at once; with a
 * shared window a busy session's new calls would hide a stuck one, and two
 * sessions running the same command would count as one loop. Records with no
 * session id (older state files, callers without one) share one bucket.
 *
 * A record that predates the `n` flag reads as not new, so the count over it
 * is the plain recurrence count: the old rule, for at most one window.
 */
export function evaluateStuckLoop(
  records: ToolCallRecord[],
  tool: string,
  args: unknown,
  threshold: number,
  windowMs: number,
  now: number,
  sessionId = ''
): StuckLoopEvaluation {
  const hash = computeArgsHash(args);
  const cutoff = now - windowMs;
  const fresh = records.filter((r) => r.ts >= cutoff);
  const inSession = (r: ToolCallRecord): boolean => (r.s ?? '') === sessionId;
  const same = (r: ToolCallRecord): boolean => r.t === tool && r.h === hash;

  const isNew = !fresh.some((r) => inSession(r) && same(r));
  const record: ToolCallRecord = { t: tool, h: hash, ts: now };
  if (sessionId) record.s = sessionId;
  if (isNew) record.n = true;
  fresh.push(record);

  // Walk the session's calls newest first, up to and including its latest new call.
  let count = 0;
  for (let i = fresh.length - 1; i >= 0; i--) {
    const r = fresh[i];
    if (!inSession(r)) continue;
    if (same(r)) count++;
    if (r.n === true) break;
  }

  const nextRecords = fresh.slice(-LOOP_MAX_RECORDS);
  return { nextRecords, count, looping: count >= threshold };
}
