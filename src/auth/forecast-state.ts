// Replayed session state for a forecast run.
//
// The live gate asks the daemon what it knows about a session: tainted files,
// a tainted session (a secret surfaced in an earlier tool output), exposure to
// outside content, files the session wrote, the loop window. In a forecast the
// daemon is never consulted (design 4.2: never consult today's daemon as
// yesterday's state). The caller that walks a transcript feeds this object in
// event order, and the daemon client answers from it.

import type { ToolCallRecord } from '@node9/policy-engine';
import type { TaintRecord, SessionTaintRecord } from '../daemon/taint-store';
import type { ExposureSource, SessionExposureRecord } from '../daemon/exposure-store';
import { RedirectLedger } from '../daemon/exposure-store';
import { listOwnRepos } from '../exposure/own';
import {
  SessionFingerprints,
  newFingerprintKey,
  type CarriedAnswer,
  type FingerprintKey,
} from '../exposure/fingerprint';

// One key for every replayed session of this process, as the daemon has one.
let replayKey: FingerprintKey | null = null;

const TAINT_TTL_MS = 60 * 60 * 1000;
const SESSION_TAINT_TTL_MS = 30 * 60 * 1000;
const EXPOSURE_TTL_MS = 4 * 60 * 60 * 1000;

export class ForecastSessionState {
  readonly sessionId: string;
  readonly taintedPaths = new Map<string, TaintRecord>();
  sessionTaint: SessionTaintRecord | null = null;
  exposure: SessionExposureRecord | null = null;
  private redirects = new RedirectLedger();
  readonly writtenFiles = new Set<string>();
  loopRecords: ToolCallRecord[] = [];
  /** What the session read and its user typed, as fingerprints: the same
   *  comparison the daemon makes for a memory write (node9Firewall#536). */
  private prints: SessionFingerprints | null = null;
  private unseenRead = false;
  /** Other people's projects a person approved in this session (the live hook
   *  keeps them in a file per session, addons/session-approvals.ts). */
  readonly approvedForSession = new Set<string>();
  /** Timestamps of the session's subagent spawns (behavior.fanout). */
  spawnRecords: number[] = [];
  /** True when the caller cannot feed this state (a transcript without tool
   *  results): every state-dependent layer then reports `session-state`. */
  readonly blind: boolean;

  constructor(sessionId: string, opts: { blind?: boolean } = {}) {
    this.sessionId = sessionId;
    this.blind = opts.blind === true;
  }

  // ── Feeders (what the PostToolUse hook and the daemon do on the live path) ──

  /** A secret surfaced in a tool output: the session is tainted (log.ts). */
  noteOutputSecret(patternName: string, at: number): void {
    this.sessionTaint = {
      sessionId: this.sessionId,
      source: `output-secret:${patternName}`,
      createdAt: at,
      expiresAt: at + SESSION_TAINT_TTL_MS,
    };
  }

  /** A file holds a flagged value (the DLP block on a write, `notifyTaint`). */
  taintPath(filePath: string, source: string, at: number, fromEid?: string): void {
    this.taintedPaths.set(filePath, {
      path: filePath,
      source,
      createdAt: at,
      expiresAt: at + TAINT_TTL_MS,
      ...(fromEid && { fromEid }),
    });
  }

  /**
   * The session read outside content through `source` (log.ts exposure).
   * At the first read the user's own repositories are listed from `folders`,
   * as the hook does (fw#536). A replay lists them as they are NOW: it cannot
   * know the remotes a checkout had when the session ran.
   */
  noteOutsideContent(
    source: ExposureSource,
    destinations: string[] = [],
    folders?: { cwd?: string; sessionRoot?: string },
    seen?: { text: string; cut?: boolean }
  ): void {
    const at = source.at;
    if (seen === undefined) this.unseenRead = true;
    else this.fingerprints().noteRead(seen.text, seen.cut === true, destinations);
    const record = this.exposureAt(at);
    if (record.sources.length === 0 && folders)
      record.ownRepos = listOwnRepos(folders.sessionRoot, folders.cwd);
    record.sources.push(source);
    for (const d of destinations) if (!record.destinations.includes(d)) record.destinations.push(d);
    record.expiresAt = at + EXPOSURE_TTL_MS;
  }

  /** The live record, or a new one: an expired record is gone with its
   *  approvals, as in the daemon. */
  private exposureAt(at: number): SessionExposureRecord {
    if (!this.exposure || this.exposure.expiresAt <= at)
      this.exposure = {
        sessionId: this.sessionId,
        sources: [],
        destinations: [],
        userMentioned: [],
        approved: [],
        createdAt: at,
        expiresAt: at + EXPOSURE_TTL_MS,
      };
    return this.exposure;
  }

  /** Destinations the user typed (the UserPromptSubmit hook on the live
   *  path). No exposure by itself: a later read finds them known. */
  noteMentions(destinations: readonly string[], at: number): void {
    if (destinations.length === 0) return;
    const { userMentioned } = this.exposureAt(at);
    for (const d of destinations) if (!userMentioned.includes(d)) userMentioned.push(d);
  }

  private fingerprints(): SessionFingerprints {
    replayKey ??= newFingerprintKey();
    this.prints ??= new SessionFingerprints(replayKey);
    return this.prints;
  }

  /** A prompt the user typed (the UserPromptSubmit hook on the live path). */
  notePrompt(text: string): void {
    this.fingerprints().notePrompt(text);
  }

  /** What of `written` the session read: the daemon's answer on the live path. */
  carried(written: string): CarriedAnswer {
    if (!this.prints) return { complete: false, runs: [], repos: [], destinations: [] };
    const answer = this.prints.carried(written);
    return this.unseenRead ? { ...answer, complete: false } : answer;
  }

  noteWritten(paths: readonly string[]): void {
    for (const p of paths) this.writtenFiles.add(p);
  }

  // ── Answers (what the daemon would have said at `now`) ─────────────────────

  checkTaint(paths: readonly string[], now: number): TaintRecord | null {
    for (const p of paths) {
      const r = this.taintedPaths.get(p);
      if (r && r.expiresAt > now) return r;
    }
    return null;
  }

  checkSessionTaint(now: number): SessionTaintRecord | null {
    const r = this.sessionTaint;
    return r && r.expiresAt > now ? r : null;
  }

  checkExposure(now: number): SessionExposureRecord | null {
    const r = this.exposure;
    return r && r.sources.length > 0 && r.expiresAt > now ? r : null;
  }

  approveExposure(keys: readonly string[]): void {
    if (!this.exposure) return;
    for (const k of keys) if (!this.exposure.approved.includes(k)) this.exposure.approved.push(k);
  }

  /**
   * The daemon's claimRedirect, for a replayed session: the same ledger, so
   * a replay answers as the hook would have for the same calls. A replay
   * cannot follow what the agent does after it is told to use Edit (the
   * next call in the transcript is the one it made without that hint), so
   * history from before the redirect shows one redirect per file and then
   * the asks of an agent that kept writing through a program.
   */
  claimRedirect(paths: readonly string[]): 'redirect' | 'ask' {
    if (!this.exposure || this.exposure.sources.length === 0) return 'ask';
    return this.redirects.claim(paths);
  }

  written(paths: readonly string[]): string[] {
    return paths.filter((p) => this.writtenFiles.has(p));
  }
}
