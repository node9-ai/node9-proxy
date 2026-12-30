// src/evidence/store.ts
// Evidence for flagged calls. The owner of a workspace can turn it on
// (Settings, off by default); the policy sync then tells the machine. While it
// is on, a call node9 stopped, would have stopped, or held for a person sends
// the workspace two things the audit row does not hold: the last prompts of
// the session and the call's own arguments. Secrets and personal data are
// masked before anything is written.
//
// With the setting off, or on a machine that sends nothing to a workspace,
// nothing here writes a byte, and what was kept is removed.
//
// Files, all under ~/.node9 and 0600:
//   session-prompts/<hash>       the last prompts of one session
//   session-prompts/<hash>.sent  the newest turn already put in the outbox
//   session-prompts/<hash>.told  the user of that session was told
//   evidence-outbox.jsonl        records waiting for the daemon to send them
//   evidence-outbox.1.jsonl      the older part of it
//
// Best effort throughout: a failure here never changes a decision and never
// costs an audit row.
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { forecastRun } from '../auth/forecast-context';
import { getConfig, getCredentials } from '../config';
import { atomicWriteSync } from '../utils/atomic-write';
import { ensureOwnDir } from '../utils/own-dir';

/** A turn's own prompt and the two before it. */
export const KEEP_PROMPTS = 3;
export const MAX_PROMPT_CHARS = 8_000;
export const MAX_ARGS_CHARS = 16_000;
/** The server refuses a longer session id. */
const MAX_SESSION_ID = 128;
/** Each of the two outbox files; past it the older one is dropped. */
const OUTBOX_PART_BYTES = 2.5 * 1024 * 1024;
const KEEP_MS = 30 * 24 * 60 * 60 * 1000;

export type EvidenceRecord =
  | { k: 'prompt'; sessionId: string; turn: number; text: string; cut?: true }
  | { k: 'call'; eid: string; args: string; cut?: true };

interface KeptPrompt {
  turn: number;
  text: string;
  cut?: true;
}

const node9Dir = (home = os.homedir()) => path.join(home, '.node9');
const promptsDir = (home?: string) => path.join(node9Dir(home), 'session-prompts');
export const outboxFile = (home?: string) => path.join(node9Dir(home), 'evidence-outbox.jsonl');
export const olderOutboxFile = (home?: string) =>
  path.join(node9Dir(home), 'evidence-outbox.1.jsonl');
const droppedFile = (home?: string) => path.join(node9Dir(home), 'evidence-dropped.json');

function sessionFile(sessionId: string): string {
  const id = crypto.createHash('sha256').update(sessionId).digest('hex').slice(0, 32);
  return path.join(promptsDir(), id);
}

/** The workspace's setting as the last policy sync wrote it. */
function workspaceCollects(): boolean {
  let text: string;
  try {
    text = fs.readFileSync(path.join(node9Dir(), 'rules-cache.json'), 'utf-8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw err;
  }
  const cache = JSON.parse(text) as { evidence?: { mode?: unknown } } | null;
  return cache?.evidence?.mode === 'flagged';
}

/**
 * Whether this machine collects evidence now. Three answers, because 'off'
 * removes what is kept: a cache or a config that cannot be read says nothing.
 *
 * A machine that ships no audit rows (cloud off, shipper off, `login --local`)
 * collects none either.
 */
export function evidenceState(): 'on' | 'off' | 'unknown' {
  try {
    if (!workspaceCollects()) return 'off';
    const creds = getCredentials();
    if (!creds?.apiKey || creds.localOnly === true) return 'off';
    const { settings } = getConfig();
    return settings.approvers.cloud && settings.shipper.enabled !== false ? 'on' : 'off';
  } catch {
    return 'unknown';
  }
}

export function evidenceOn(): boolean {
  return evidenceState() === 'on';
}

/** Removes every prompt and record kept on this machine. */
export function clearEvidence(home?: string): void {
  for (const target of [promptsDir(home), outboxFile(home), olderOutboxFile(home)]) {
    try {
      fs.rmSync(target, { recursive: true, force: true });
    } catch {
      /* the daemon's next pass tries again */
    }
  }
}

/** Cut to `max` UTF-16 units without splitting a surrogate pair. */
function cutText(text: string, max: number): { text: string; cut?: true } {
  if (text.length <= max) return { text };
  return { text: text.slice(0, max).replace(/[\uD800-\uDBFF]$/, ''), cut: true };
}

function readPrompts(f: string): KeptPrompt[] {
  try {
    const raw = JSON.parse(fs.readFileSync(f, 'utf-8')) as unknown;
    if (!Array.isArray(raw)) return [];
    return raw.filter(
      (p): p is KeptPrompt =>
        !!p &&
        typeof p === 'object' &&
        Number.isInteger((p as KeptPrompt).turn) &&
        (p as KeptPrompt).turn > 0 &&
        typeof (p as KeptPrompt).text === 'string' &&
        (p as KeptPrompt).text.length > 0
    );
  } catch {
    return [];
  }
}

/**
 * Keep a prompt that node9's credential check let through. `mask` is the
 * audit log's own masking, handed in because the audit module imports this
 * one. Masked before it is cut: a value severed by the cut would no longer
 * look like one.
 */
export function keepPrompt(
  sessionId: string,
  turn: number | undefined,
  prompt: string,
  mask: (text: string) => string
): void {
  if (!sessionId || sessionId.length > MAX_SESSION_ID || !turn || !prompt.trim()) return;
  if (forecastRun() || !evidenceOn()) return;
  try {
    if (ensureOwnDir(promptsDir()) === null) return;
    const f = sessionFile(sessionId);
    const kept = readPrompts(f).filter((p) => p.turn < turn);
    kept.push({ turn, ...cutText(mask(prompt), MAX_PROMPT_CHARS) });
    atomicWriteSync(f, JSON.stringify(kept.slice(-KEEP_PROMPTS)), { mode: 0o600 });
    if (Math.random() < 0.02) removeOldFiles();
  } catch {
    /* the flagged call then has no prompt to show */
  }
}

function removeOldFiles(): void {
  const cutoff = Date.now() - KEEP_MS;
  for (const name of fs.readdirSync(promptsDir())) {
    try {
      const p = path.join(promptsDir(), name);
      if (fs.statSync(p).mtimeMs < cutoff) fs.unlinkSync(p);
    } catch {
      /* raced with another hook */
    }
  }
}

export interface FlaggedCall {
  eid: string;
  decision: 'allow' | 'deny';
  checkedBy: string;
  decidedBy?: string;
  sessionId?: string;
  turn?: number;
  /** The arguments, already masked; undefined when they may not leave the
   *  machine (a secret, personal data, a decoy, a call that was not scanned)
   *  or when there are none. */
  maskedArgs: () => string | undefined;
}

/**
 * The calls evidence is kept for: the ones the Cases page shows (stopped, or
 * would have been) and the ones a review held. An approval inside the agent
 * is its own row, 'inline-review', and names no decider. A memory note handed
 * back to the agent is not a stop and its row is not sent.
 */
export function wantsEvidence(call: {
  decision: string;
  checkedBy: string;
  decidedBy?: string;
}): boolean {
  if (call.checkedBy === 'memory-redirect') return false;
  return (
    call.decision === 'deny' ||
    call.checkedBy.includes('would-block') ||
    call.checkedBy === 'inline-review' ||
    Boolean(call.decidedBy)
  );
}

/**
 * Queue the evidence of one audit row. True when the workspace will have
 * something to show for it; the row then says `evidence: true`.
 */
export function collectEvidence(call: FlaggedCall): boolean {
  if (!wantsEvidence(call) || forecastRun() || !evidenceOn()) return false;
  try {
    const records: EvidenceRecord[] = [];
    let covered = false;
    let sentFile: string | null = null;
    let newest = 0;
    if (call.sessionId && call.sessionId.length <= MAX_SESSION_ID && call.turn) {
      const { sessionId, turn } = call;
      const f = sessionFile(sessionId);
      const prompts = readPrompts(f).filter((p) => p.turn <= turn && p.turn > turn - KEEP_PROMPTS);
      if (prompts.length > 0) {
        covered = true;
        newest = prompts[prompts.length - 1].turn;
        sentFile = `${f}.sent`;
        const sent = readNumber(sentFile);
        // A mark ahead of every prompt belongs to a count that was reset.
        for (const p of prompts)
          if (p.turn > sent || sent > newest)
            records.push({
              k: 'prompt',
              sessionId,
              turn: p.turn,
              text: p.text,
              ...(p.cut === true && { cut: true as const }),
            });
      }
    }
    const args = call.maskedArgs();
    if (args) {
      const { text, cut } = cutText(args, MAX_ARGS_CHARS);
      records.push({ k: 'call', eid: call.eid, args: text, ...(cut && { cut }) });
      covered = true;
    }
    if (records.length > 0) appendOutbox(records);
    // After the append: a record queued twice is stored once by the server,
    // and one marked and never queued would be lost.
    if (sentFile && records.some((r) => r.k === 'prompt'))
      atomicWriteSync(sentFile, String(newest), { mode: 0o600 });
    return covered;
  } catch {
    return false;
  }
}

function readNumber(f: string): number {
  try {
    const n = Number(fs.readFileSync(f, 'utf-8'));
    return Number.isInteger(n) && n > 0 ? n : 0;
  } catch {
    return 0;
  }
}

function appendOutbox(records: EvidenceRecord[]): void {
  const file = outboxFile();
  let size = 0;
  try {
    size = fs.statSync(file).size;
  } catch {
    /* the first record */
  }
  if (size > OUTBOX_PART_BYTES) {
    const lost = countLines(olderOutboxFile());
    fs.renameSync(file, olderOutboxFile());
    if (lost > 0) noteDropped(lost);
  }
  fs.appendFileSync(file, records.map((r) => JSON.stringify(r) + '\n').join(''), { mode: 0o600 });
}

function countLines(f: string): number {
  try {
    return fs.readFileSync(f, 'utf-8').split('\n').filter(Boolean).length;
  } catch {
    return 0;
  }
}

export interface DroppedEvidence {
  count: number;
  at: string;
}

function noteDropped(count: number): void {
  const before = droppedEvidence()?.count ?? 0;
  atomicWriteSync(
    droppedFile(),
    JSON.stringify({ count: before + count, at: new Date().toISOString() }),
    { mode: 0o600 }
  );
}

/** Records lost because the outbox was full, for `node9 doctor`. */
export function droppedEvidence(): DroppedEvidence | null {
  try {
    const raw = JSON.parse(fs.readFileSync(droppedFile(), 'utf-8')) as DroppedEvidence;
    return Number.isInteger(raw.count) && raw.count > 0 && typeof raw.at === 'string' ? raw : null;
  } catch {
    return null;
  }
}

/** Records not sent yet, for `node9 doctor`. */
export function pendingEvidence(): number {
  return countLines(olderOutboxFile()) + countLines(outboxFile());
}

/** The line the user of a session reads, once per session. */
export const EVIDENCE_LINE =
  '\u{1F6E1}\uFE0F Node9: your workspace collects evidence for flagged calls. When node9 flags a call, ' +
  'the last three prompts of this session and the full command are sent to it, with secrets and ' +
  'personal data masked.';

/** EVIDENCE_LINE when this session's user was not told yet, else null. */
export function claimEvidenceLine(sessionId: string | undefined): string | null {
  if (!sessionId) return null;
  try {
    // Every allowed call asks: the file that answers most of them comes first.
    const told = `${sessionFile(sessionId)}.told`;
    if (fs.existsSync(told) || !evidenceOn() || ensureOwnDir(promptsDir()) === null) return null;
    fs.writeFileSync(told, '', { flag: 'wx', mode: 0o600 });
    return EVIDENCE_LINE;
  } catch {
    return null;
  }
}
