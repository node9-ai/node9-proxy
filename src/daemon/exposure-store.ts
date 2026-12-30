// src/daemon/exposure-store.ts
// Session exposure: the session READ outside content (an email, a web page,
// an issue), whether or not anything in it looked hostile. A sibling of the
// session taint in taint-store.ts, which records a DETECTION; this records
// the fact of reading. The next call that sends is judged against it: a
// destination that appeared in the content read is the strongest signal.
//
// Per agent session, in memory, like taint: lost on a daemon restart, which
// is acceptable for "this session just read something". Refreshed on every
// read; the daemon never sees a session end, so the TTL is the only clock.
// Design: docs/roadmap/active/untrusted-content-proxy-code-design.md, 4.1.
//
// A record also keeps fingerprints of what was read and of what the user
// typed (exposure/fingerprint.ts), so a write to the agent's memory is held
// only when its text repeats a run of the content read (node9Firewall#536).
// Fingerprints only, in memory only: this store never holds the text, and
// nothing in it is written to disk, to the audit log or shipped.

import {
  SessionFingerprints,
  newFingerprintKey,
  type CarriedAnswer,
  type FingerprintKey,
} from '../exposure/fingerprint';

export interface ExposureSource {
  /** The tool as the hook saw it: 'WebFetch', 'mcp__gmail__get_message', 'Bash'. */
  tool: string;
  /** The MCP server's config name, when the tool is namespaced. */
  server?: string;
  /** What was read, as the prompt names it: 'email', 'web page', 'issue', 'repository'. */
  word?: string;
  /** fw#318 2b: the eid of the audit row that recorded the read, so a send
   *  held after it can name it (the session graph's edge). */
  eid?: string;
  at: number;
}

export interface SessionExposureRecord {
  sessionId: string;
  sources: ExposureSource[];
  /** Normalised destinations seen in content read: 'email:a@b.c', 'host:x.y', 'iban:..'. */
  destinations: string[];
  /** Destinations the user typed in a prompt this session. */
  userMentioned: string[];
  /** '<tool>|<destination>' keys an approval cleared (ask-once). */
  approved: string[];
  /**
   * The repositories (`host/owner/name`) the user had checked out when the
   * session first read outside content (fw#536, exposure/own.ts). Reported
   * once by the hook that marked the first read; absent when no hook did
   * (the gateway, an older hook). A send to one of them is logged.
   */
  ownRepos?: string[];
  /** Memory files whose not-visible write was handed back to the agent
   *  once (node9Firewall#536, redirect design). */
  redirected?: string[];
  createdAt: number;
  expiresAt: number;
}

/** The text of a read or a prompt, as its hook saw it. */
export interface SeenText {
  text: string;
  /** The hook shortened it (its scan bound): the rest was never compared. */
  cut?: boolean;
  /** The destinations the hook's own scan of this text found, when it sent
   *  them: used in place of a second scan. Absent: the text is scanned here. */
  destinations?: readonly string[];
}

interface Entry {
  sessionId: string;
  sources: ExposureSource[];
  destinations: Set<string>;
  userMentioned: Set<string>;
  approved: Set<string>;
  ownRepos?: string[];
  /** What was read and typed, as fingerprints; made at the first text. */
  prints?: SessionFingerprints;
  /** A read arrived with no text (an older hook): nothing to compare it with. */
  unseenRead?: boolean;
  /** The fingerprints were dropped to keep the daemon's memory bounded. */
  printsDropped?: boolean;
  /** Memory writes handed back to the agent; made at the first claim. */
  redirects?: RedirectLedger;
  createdAt: number;
  expiresAt: number;
}

/** Four hours, refreshed on every read: a long session keeps its guard; a
 *  reused id after a day does not inherit a stale record. Design 8.5. */
export const SESSION_EXPOSURE_TTL_MS = 4 * 60 * 60 * 1000;
export const MAX_SOURCES = 20;
export const MAX_VALUES = 200;
/** Memory files one session is redirected for; past it the person is asked. */
export const MAX_REDIRECTS = 50;
/** Sessions kept at once; the oldest record goes when a new one would exceed it. */
export const MAX_SESSIONS = 1000;
const MAX_SESSION_ID = 256;
/** Bytes all sessions' fingerprints may hold; past it the largest are dropped
 *  and their sessions ask about memory writes as they did before the rule. */
export const MAX_FINGERPRINT_BYTES = 96 * 1024 * 1024;

/**
 * Which memory files of one session were handed back to the agent
 * (node9Firewall#536, redirect design R2). Each file is redirected once. A
 * later call that returns to one of them with a write node9 still cannot see
 * has turned the hint down, or has a change the edit tools cannot make: the
 * person is asked, and the session is not redirected again. The same call
 * asking twice (two hook processes for one tool call) gets the same answer.
 * One implementation for the daemon and the forecast's replay.
 */
export class RedirectLedger {
  private claimed = new Map<string, string | undefined>();
  private off = false;

  claim(paths: readonly string[], callId?: string): 'redirect' | 'ask' {
    const keys = [...new Set(paths)];
    if (
      keys.length === 0 ||
      keys.some((p) => typeof p !== 'string' || p.length === 0 || p.length > 512)
    )
      return 'ask';
    const id = typeof callId === 'string' && callId.length > 0 ? callId.slice(0, 128) : undefined;
    if (id !== undefined && keys.every((k) => this.claimed.has(k) && this.claimed.get(k) === id))
      return 'redirect';
    if (this.off) return 'ask';
    if (keys.some((k) => this.claimed.has(k))) {
      this.off = true;
      return 'ask';
    }
    if (this.claimed.size + keys.length > MAX_REDIRECTS) return 'ask';
    for (const k of keys) this.claimed.set(k, id);
    return 'redirect';
  }

  files(): string[] {
    return [...this.claimed.keys()];
  }
}

function addCapped(set: Set<string>, values: readonly string[], cap: number): void {
  for (const v of values) {
    if (set.size >= cap) return;
    if (typeof v === 'string' && v.length > 0 && v.length <= 512) set.add(v);
  }
}

export class SessionExposureStore {
  private records = new Map<string, Entry>();
  // Lives and dies with this process: a filter cannot be tested against
  // guessed text by anything that does not hold it.
  private readonly key: FingerprintKey = newFingerprintKey();
  private readonly maxFingerprintBytes: number;

  constructor(opts: { maxFingerprintBytes?: number } = {}) {
    this.maxFingerprintBytes = opts.maxFingerprintBytes ?? MAX_FINGERPRINT_BYTES;
  }

  private prints(e: Entry): SessionFingerprints | null {
    if (e.printsDropped) return null;
    e.prints ??= new SessionFingerprints(this.key);
    return e.prints;
  }

  /** Keep the fingerprints of all sessions under the bound: the largest go
   *  first, and a session without them is asked as before this rule. */
  private trimFingerprints(): void {
    let total = 0;
    for (const e of this.records.values()) total += e.prints?.bytes ?? 0;
    while (total > this.maxFingerprintBytes) {
      let largest: Entry | null = null;
      for (const e of this.records.values())
        if (e.prints && (!largest || e.prints.bytes > largest.prints!.bytes)) largest = e;
      if (!largest) return;
      total -= largest.prints!.bytes;
      largest.prints = undefined;
      largest.printsDropped = true;
    }
  }

  private live(sessionId: string): Entry | null {
    if (!sessionId) return null;
    const e = this.records.get(sessionId);
    if (!e) return null;
    if (Date.now() > e.expiresAt) {
      this.records.delete(sessionId);
      return null;
    }
    return e;
  }

  private ensure(sessionId: string, ttlMs: number): Entry {
    const now = Date.now();
    let e = this.live(sessionId);
    if (!e) {
      if (this.records.size >= MAX_SESSIONS) {
        this.prune();
        if (this.records.size >= MAX_SESSIONS) {
          const oldest = this.records.keys().next().value;
          if (oldest !== undefined) this.records.delete(oldest);
        }
      }
      e = {
        sessionId,
        sources: [],
        destinations: new Set(),
        userMentioned: new Set(),
        approved: new Set(),
        createdAt: now,
        expiresAt: now + ttlMs,
      };
      this.records.set(sessionId, e);
    }
    return e;
  }

  /** The session read outside content. Merges destinations, refreshes the
   *  TTL. True when this is the record's first read: the caller then reports
   *  the user's own repositories (setOwnRepos). */
  mark(
    sessionId: string,
    source: ExposureSource,
    destinations: readonly string[] = [],
    ttlMs = SESSION_EXPOSURE_TTL_MS,
    seen?: SeenText
  ): boolean {
    if (!sessionId || sessionId.length > MAX_SESSION_ID) return false;
    const e = this.ensure(sessionId, ttlMs);
    const first = e.sources.length === 0;
    // The text of the read, as fingerprints. A read that comes with none
    // (an older hook) leaves the session with something nobody compared.
    if (seen === undefined) e.unseenRead = true;
    else {
      this.prints(e)?.noteRead(seen.text, seen.cut === true, seen.destinations);
      this.trimFingerprints();
    }
    e.sources.push({
      tool: source.tool,
      server: source.server,
      ...(source.word ? { word: source.word } : {}),
      ...(source.eid ? { eid: source.eid } : {}),
      at: source.at || Date.now(),
    });
    if (e.sources.length > MAX_SOURCES) e.sources.splice(0, e.sources.length - MAX_SOURCES);
    addCapped(e.destinations, destinations, MAX_VALUES);
    e.expiresAt = Date.now() + ttlMs;
    return first;
  }

  /**
   * The user's own repositories as they were at the session's first outside
   * read. Kept once: a later list would name what was cloned or re-pointed
   * after the read, which is what the list exists to leave out. False when
   * the session is not exposed or already has a list.
   */
  setOwnRepos(sessionId: string, repos: readonly string[]): boolean {
    const e = this.live(sessionId);
    if (!e || e.sources.length === 0 || e.ownRepos !== undefined) return false;
    const kept = new Set<string>();
    addCapped(kept, repos, MAX_VALUES);
    e.ownRepos = [...kept];
    return true;
  }

  /** The user named these destinations in a prompt. Does not create exposure
   *  by itself: a record is made so a later read finds the mentions, but it
   *  reports `exposed` only once a source was read. */
  mention(
    sessionId: string,
    destinations: readonly string[],
    ttlMs = SESSION_EXPOSURE_TTL_MS,
    prompt?: string
  ): void {
    if (!sessionId || sessionId.length > MAX_SESSION_ID) return;
    if (destinations.length === 0 && !prompt) return;
    const e = this.ensure(sessionId, ttlMs);
    addCapped(e.userMentioned, destinations, MAX_VALUES);
    // The user's own words: a run they typed is not carried from a read.
    if (prompt) {
      this.prints(e)?.notePrompt(prompt);
      this.trimFingerprints();
    }
  }

  /**
   * Does `text`, about to be written to the agent's memory, repeat a run of
   * what the session read? Null when the session read nothing. `complete` is
   * false when the answer cannot say "nothing carried": the caller asks then.
   */
  carried(sessionId: string, text: string): CarriedAnswer | null {
    const e = this.live(sessionId);
    if (!e || e.sources.length === 0) return null;
    if (!e.prints || e.printsDropped)
      return { complete: false, runs: [], repos: [], destinations: [] };
    const answer = e.prints.carried(text);
    return e.unseenRead ? { ...answer, complete: false } : answer;
  }

  /** An approval cleared these '<tool>|<destination>' keys (ask-once). */
  approve(sessionId: string, keys: readonly string[]): boolean {
    const e = this.live(sessionId);
    if (!e) return false;
    addCapped(e.approved, keys, MAX_VALUES);
    return true;
  }

  /**
   * A write to these memory files is held only because a program runs
   * beside it (node9Firewall#536, redirect design R1 and R2): is the agent
   * told to redo it ('redirect') or the person asked ('ask')? See
   * RedirectLedger. No record, no redirect.
   */
  claimRedirect(sessionId: string, paths: readonly string[], callId?: string): 'redirect' | 'ask' {
    const e = this.live(sessionId);
    if (!e || e.sources.length === 0) return 'ask';
    return (e.redirects ??= new RedirectLedger()).claim(paths, callId);
  }

  /** The record when the session read at least one source, else null. */
  check(sessionId: string): SessionExposureRecord | null {
    const e = this.live(sessionId);
    if (!e || e.sources.length === 0) return null;
    return toRecord(e);
  }

  clearSession(sessionId: string): boolean {
    return this.records.delete(sessionId);
  }

  list(): SessionExposureRecord[] {
    this.prune();
    return [...this.records.values()].filter((e) => e.sources.length > 0).map(toRecord);
  }

  prune(): void {
    const now = Date.now();
    for (const [key, e] of this.records) if (now > e.expiresAt) this.records.delete(key);
  }

  clear(): void {
    this.records.clear();
  }
}

function toRecord(e: Entry): SessionExposureRecord {
  return {
    sessionId: e.sessionId,
    sources: [...e.sources],
    destinations: [...e.destinations],
    userMentioned: [...e.userMentioned],
    approved: [...e.approved],
    ...(e.ownRepos !== undefined ? { ownRepos: [...e.ownRepos] } : {}),
    ...(e.redirects && e.redirects.files().length > 0 ? { redirected: e.redirects.files() } : {}),
    createdAt: e.createdAt,
    expiresAt: e.expiresAt,
  };
}
