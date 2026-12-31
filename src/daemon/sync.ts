// src/daemon/sync.ts
// Periodic sync of cloud policy rules to ~/.node9/rules-cache.json
// The daemon calls startCloudSync() once on startup; it reads the configured
// interval from ~/.node9/config.json (cloudSyncIntervalSeconds, else
// cloudSyncIntervalHours, else the 5h default — see resolveSyncIntervalMs).
// The proxy reads rules-cache.json via getConfig() to enforce cloud-defined rules
// even when offline.
import { parseAddonPolicy, type AddonPolicy } from '../addons/policy';
import { sanitizeSpendBudget, type SpendBudgetStatus } from '../auth/spend-budget';
import { readAppsFile } from '../apps/state.js';
import { collectAddons, collectAddonsAndMcpIndex } from '../addons/collect.js';
import { writeMcpIndex } from '../addons/index-file';
import fs from 'fs';
import { isVerdict, configurableValues, trustedEntryOf, type Verdict } from '@node9/policy-engine';
import https from 'https';
import os from 'os';
import path from 'path';
import { getConfig, getCredentials, readOwnLocalRules } from '../config/index.js';
import { runBlast } from '../cli/commands/blast.js';
import { runPosture } from '../posture/index.js';
import { shipPosture } from '../posture/ship.js';
import { buildPolicySnapshot, snapshotApps } from '../policy-snapshot/build.js';
import { readMcpToolsConfig } from './mcp-tools.js';
import { readTrustedRecipients } from '../auth/trusted-recipients.js';
import { atomicWriteSync } from './state.js';
import { CURRENT_BUILD } from './build-id';
import { resolveMcpStatus } from '../mcp-status.js';
import {
  shipPolicySnapshot,
  shipPolicySnapshotWithAnswer,
  type LocalRulesAnswer,
} from '../policy-snapshot/ship.js';
import { readActiveShields, readShieldOverrides } from '../shields.js';
import {
  summarizeBlast,
  summarizeScan,
  CANONICAL_EXTRACTOR_VERSION,
  type ScanFinding,
  type ScanSignals,
} from '@node9/policy-engine';
import { tickScanWatcher, commitTotalsUpload, tickForensicBroadcast } from './scan-watermark.js';
import { broadcastForensic } from './state.js';
import { appendToLog, HOOK_DEBUG_LOG } from '../audit/index.js';
import { getMachineId } from '../machine-id.js';
import { createSyncTrigger } from './sync-trigger';
import { createPushSoon } from './push-soon';
import { policyChangeLines, recordPolicyChange } from './policy-change';
import { clearEvidence } from '../evidence/store';
import { recordSoleMemberChange } from '../local-policy-notice';

// One row per session delta sent on /scan/report. The BE stores
// these in ScanSessionSignals using INSERT-ON-CONFLICT INCREMENT, so
// these counts are *deltas* from this tick, not cumulative totals.
interface SessionDelta {
  runId: string;
  totalToolCalls: number;
  signals: ScanSignals;
}

// Local mapping from finding type → ScanSignals key. Mirrors the engine's
// FINDING_TO_SIGNAL but kept in the proxy because the engine doesn't
// export it (and re-vendoring the engine tarball just for one constant
// is more friction than this 10-line duplicate).
const FINDING_TO_SIGNAL: Record<ScanFinding['type'], keyof ScanSignals> = {
  dlp: 'dlpFindings',
  pii: 'piiFindings',
  'sensitive-file-read': 'sensitiveFileReads',
  'privilege-escalation': 'privilegeEscalation',
  'network-exfil': 'networkExfil',
  'pipe-to-shell': 'pipeToShell',
  'eval-of-remote': 'evalOfRemote',
  'destructive-op': 'destructiveOps',
  loop: 'loops',
  'long-output-redacted': 'longOutputRedactions',
};

function emptySignals(): ScanSignals {
  return {
    dlpFindings: 0,
    piiFindings: 0,
    sensitiveFileReads: 0,
    privilegeEscalation: 0,
    networkExfil: 0,
    pipeToShell: 0,
    evalOfRemote: 0,
    destructiveOps: 0,
    loops: 0,
    longOutputRedactions: 0,
  };
}

/**
 * Group findings by sessionId into per-session deltas. Each delta also
 * carries the count of new tool-call lines parsed for that session in
 * this tick (passed in from the watermark).
 *
 * Sessions with zero findings AND zero tool calls are excluded — the BE
 * has nothing useful to write for them.
 *
 * Exported for unit tests.
 */
export function buildSessionDeltas(
  findings: ScanFinding[],
  toolCallsBySession: Record<string, number>
): SessionDelta[] {
  const bySession = new Map<string, ScanSignals>();
  for (const f of findings) {
    const signals = bySession.get(f.sessionId) ?? emptySignals();
    const key = FINDING_TO_SIGNAL[f.type];
    signals[key]++;
    bySession.set(f.sessionId, signals);
  }
  // Include sessions that had tool calls but no findings — the dashboard
  // still wants to attribute "47 tool calls" to that session.
  for (const sid of Object.keys(toolCallsBySession)) {
    if (!bySession.has(sid)) bySession.set(sid, emptySignals());
  }
  return [...bySession.entries()].map(([runId, signals]) => ({
    runId,
    totalToolCalls: toolCallsBySession[runId] ?? 0,
    signals,
  }));
}

// Computed lazily so tests can mock os.homedir() before any call
const rulesCacheFile = () => path.join(os.homedir(), '.node9', 'rules-cache.json');
// Last-known-good sibling — the reader falls back to it when the primary is
// present but unparseable (external corruption). Kept in sync by writeCache.
const rulesCacheBackupFile = () => path.join(os.homedir(), '.node9', 'rules-cache.last-good.json');
const DEFAULT_INTERVAL_HOURS = 5;
// Floor + ceiling for the resolved sync interval. The 15s floor keeps a
// misconfigured/aggressive value from hammering the API (the ETag/304 path
// makes empty polls cheap, but not free); the 24h ceiling is a sane upper bound.
const MIN_INTERVAL_SECONDS = 15;
const MAX_INTERVAL_SECONDS = 24 * 60 * 60;

/**
 * Resolve the cloud-sync interval (ms) from config. Precedence:
 *   cloudSyncIntervalSeconds  →  cloudSyncIntervalHours * 3600  →  default 5h.
 * Clamped to [MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS]. Pure (no I/O) so it's
 * unit-testable without timers.
 */
export function resolveSyncIntervalMs(settings: {
  cloudSyncIntervalSeconds?: number;
  cloudSyncIntervalHours?: number;
}): number {
  const rawSeconds =
    settings.cloudSyncIntervalSeconds ??
    (settings.cloudSyncIntervalHours ?? DEFAULT_INTERVAL_HOURS) * 3600;
  const clamped = Math.min(Math.max(rawSeconds, MIN_INTERVAL_SECONDS), MAX_INTERVAL_SECONDS);
  return clamped * 1000;
}

/**
 * Local cache file shape — kept backward-compatible (`rules` field name
 * preserved for the existing config-waterfall reader in `config/index.ts`).
 *
 * The `etag`, `panicMode`, `shadowMode`, `syncIntervalHours`, and
 * `workspaceId` fields are populated from the SaaS sync endpoint response.
 * `etag` is sent back as `If-None-Match` on the next sync to enable
 * cheap 304 polling. `panicMode` and `shadowMode` are stored here so
 * the policy engine can apply them when evaluating tool calls.
 */
export interface RulesCache {
  fetchedAt: string; // ISO-8601
  rules: unknown[];
  etag?: string;
  /** The node9 version that wrote this cache. What a version keeps of a sync
   *  body is that version's (extractManagedConfig knows only its own fields),
   *  so its ETag vouches for nothing a later version reads. */
  writtenBy?: string;
  panicMode?: boolean;
  shadowMode?: boolean;
  syncIntervalHours?: number;
  workspaceId?: string;
  /** Cloud-managed active-shield names (Managed Config M1). */
  shields?: string[];
  /** Cloud-managed settings (Managed Config M2, baseline+lock). */
  managedConfig?: ManagedConfigCache;
  /** The workspace config in the catalog's language (phase 3a): what the
   *  server derived from the same columns as `managedConfig`. Absent from an
   *  older server. */
  config?: WorkspaceConfigCache;
  /** fw#550 phase 0: the server says this machine's owner is the workspace's
   *  only member, so the local policy stays in force (config/index.ts). */
  soleMember?: true;
  /** The workspace collects evidence for flagged calls (evidence/store.ts).
   *  Absent is off. */
  evidence?: { mode: 'flagged' };
}

export interface WorkspaceConfigCache {
  /** Catalog id -> value, validated against the catalog on the way in. */
  checks: Record<string, Verdict>;
}

/** Cloud-managed settings persisted in the cache (M2: mode + egress + dlp). */
export interface ManagedConfigCache {
  mode?: string;
  egress?: {
    enabled?: boolean;
    mode?: string;
    allow?: string[];
    deny?: string[];
    allowPrivate?: boolean;
    ssrfStrict?: boolean;
    ssrfAllow?: string[];
  };
  dlp?: { enabled?: boolean; pii?: string; reviewAction?: string };
  commandChecks?: Record<string, string>;
  approvers?: { native?: boolean; browser?: boolean; cloud?: boolean; terminal?: boolean };
  reviewChannel?: string;
  /** What a hook does when node9 itself fails on a call (hook-error.ts reads
   *  this file raw). Only `block` is ever stored: `allow` is the default. */
  onHookError?: 'block';
  approvalTimeoutMs?: number;
  injectionScan?: { enabled: boolean; minConfidence: string; allow: string[] };
  loopDetection?: { enabled: boolean; threshold: number; windowSeconds: number };
  costBudget?: { sessionUSD?: number; dayUSD?: number };
  /** The owner's monthly budget status (node9Firewall#427). */
  spendBudget?: SpendBudgetStatus;
  skillPinning?: { enabled: boolean; mode: string; roots: string[] };
  untrustedContent?: {
    enabled?: boolean;
    spotlight?: boolean;
    afterExposure?: 'ask-once' | 'ask-every-time' | 'log-only';
    memoryWrites?: 'carried' | 'always';
    orgDomains?: string[];
    roles?: Record<string, Record<string, 'source' | 'action' | 'read'>>;
    /** fw#318 2b: the workspace's trusted recipients, exact values. */
    trustedRecipients?: string[];
  };
  packageCheck?: {
    enabled?: boolean;
    onMalicious?: 'block' | 'review';
    newPackage?: 'review' | 'off';
    installScript?: 'review' | 'off';
    lookalike?: 'review' | 'off';
    establishedAge?: 'review' | 'off';
    maxAgeHours?: number;
    onlineFallback?: boolean;
    allow?: string[];
    internal?: string[];
  };
  jailPaths?: { path: string; verdict: string }[];
  trustedHosts?: string[];
  appPermissions?: Record<string, Record<string, string>>;
  /** node9Firewall#390: { serverKey: appSlug }, a server an admin linked. */
  appLinks?: Record<string, string>;
  /** node9Firewall#376 item 6 phase 3: the approved list of add-ons. */
  addons?: AddonPolicy;
  /** node9-proxy#522 phase 4b: the workspace has machines add node9 to new
   *  agents by themselves. Only ever `true`: the workspace never turns a
   *  machine's own switch off. */
  agentAutoWire?: true;
  locked: string[];
}

/**
 * Result of a single fetch — either a fresh policy snapshot or a 304
 * indicating the server's policy hasn't changed since the last sync.
 */
type FetchResult = { kind: 'fresh'; body: CloudPolicyBody; etag?: string } | { kind: 'unchanged' };

export interface CloudPolicyBody {
  /** fw#550 phase 0. Only a literal `true` is kept. */
  soleMember?: unknown;
  /** Only the literal mode 'flagged' is kept. */
  evidence?: unknown;
  policies?: unknown[];
  rules?: unknown[]; // legacy field name from older /api/v1/policy responses
  panicMode?: boolean;
  shadowMode?: boolean;
  syncIntervalHours?: number;
  workspaceId?: string;
  shields?: unknown[]; // cloud-managed shield names (Managed Config M1)
  managedConfig?: {
    mode?: unknown;
    egress?: {
      enabled?: unknown;
      mode?: unknown;
      allow?: unknown;
      deny?: unknown;
      allowPrivate?: unknown;
      ssrfStrict?: unknown;
      ssrfAllow?: unknown;
    };
    dlp?: { enabled?: unknown; pii?: unknown; reviewAction?: unknown };
    commandChecks?: Record<string, unknown>;
    approvers?: { native?: unknown; browser?: unknown; cloud?: unknown; terminal?: unknown };
    reviewChannel?: unknown;
    onHookError?: unknown;
    approvalTimeoutMs?: unknown;
    injectionScan?: { enabled?: unknown; minConfidence?: unknown; allow?: unknown };
    loopDetection?: { enabled?: unknown; threshold?: unknown; windowSeconds?: unknown };
    costBudget?: { sessionUSD?: unknown; dayUSD?: unknown };
    spendBudget?: unknown;
    skillPinning?: { enabled?: unknown; mode?: unknown; roots?: unknown };
    untrustedContent?: {
      enabled?: unknown;
      spotlight?: unknown;
      afterExposure?: unknown;
      memoryWrites?: unknown;
      orgDomains?: unknown;
      roles?: unknown;
      trustedRecipients?: unknown;
    };
    packageCheck?: {
      enabled?: unknown;
      onMalicious?: unknown;
      registrySignals?: unknown;
      newPackage?: unknown;
      installScript?: unknown;
      lookalike?: unknown;
      establishedAge?: unknown;
      maxAgeHours?: unknown;
      onlineFallback?: unknown;
      allow?: unknown;
      internal?: unknown;
    };
    jailPaths?: { path?: unknown; verdict?: unknown }[];
    trustedHosts?: unknown;
    appPermissions?: unknown;
    appLinks?: unknown;
    addons?: unknown;
    agentAutoWire?: unknown;
    locked?: unknown;
  }; // M2 settings
  /** Phase 3a: `{ version: "2", checks, tuning, packs, approvals }`. */
  config?: unknown;
}

/**
 * The machine's credentials, with apiUrl rewritten to the sync route.
 *
 * ONE reader. getCredentials (config/index.ts) parses the file and the env
 * and pins apiUrl to the node9 API (auth/api-url). This function never sees
 * the file. It used to: a second parser lived here, "same pattern as
 * getCredentials()", and #335 pinned only the original, so policy sync, policy
 * push, the audit shipper and posture all followed whatever host an agent
 * wrote into credentials.json (measured 2026-09-19, and policy sync WRITES
 * what that host returns into rules-cache.json). Do not add a parser here.
 *
 * Credentials store the intercept base (`…/api/v1/intercept`) so existing
 * CLI calls keep working; sync lives at `…/intercept/policies/sync`, so the
 * suffix is appended when the stored URL ends in `/intercept`. Anything else
 * (a full sync URL, a self-hosted route under NODE9_API_HOST_ALLOW) is taken
 * as-is.
 */
export function readCredentials(): { apiKey: string; apiUrl: string } | null {
  const creds = getCredentials();
  if (!creds) return null;
  // A trailing slash is the shape the CLI tolerates elsewhere (cloud-endpoints
  // strips it too). Without this, `…/intercept/` skipped the rewrite, policy
  // sync GET the bare base, and every push that keys on `/policies/sync`
  // returned null with no log line.
  const base = creds.apiUrl.replace(/\/+$/, '');
  return {
    apiKey: creds.apiKey,
    apiUrl: /\/intercept$/.test(base) ? base + '/policies/sync' : base,
  };
}

/**
 * Read the existing cache file to extract the last-known ETag. Used to
 * send `If-None-Match` on the next sync so the server can short-circuit
 * with 304 when nothing has changed. Silent fallback on any error —
 * a missing or corrupt cache simply means "no cached etag, send 200".
 */
export function readCachedEtag(): string | undefined {
  try {
    const raw = JSON.parse(fs.readFileSync(rulesCacheFile(), 'utf-8')) as Record<string, unknown>;
    return typeof raw.etag === 'string' ? raw.etag : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The ETag to send as `If-None-Match`: the cached one, unless another node9
 * version wrote the cache. A version stores only the fields of the body it
 * knows, under the ETag of the whole body. After an upgrade a 304 would keep
 * that thinner cache for good: a setting the old version dropped (the
 * workspace's agentAutoWire, node9-proxy#522) would never arrive until some
 * other policy change moved the ETag. So the first sync of a new version is a
 * full one.
 */
export function etagForNextSync(
  version: string | undefined = safeNode9Version()
): string | undefined {
  try {
    const raw = JSON.parse(fs.readFileSync(rulesCacheFile(), 'utf-8')) as Record<string, unknown>;
    if (typeof raw.etag !== 'string') return undefined;
    const writtenBy = typeof raw.writtenBy === 'string' ? raw.writtenBy : undefined;
    return writtenBy === version ? raw.etag : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The cloud-pushed sync cadence (hours) from the last sync, if any. Silent
 * fallback on a missing/corrupt cache. Used so the dashboard's admin-set
 * interval — not just the local config — controls how often this device polls.
 */
function readCachedSyncIntervalHours(): number | undefined {
  try {
    const raw = JSON.parse(fs.readFileSync(rulesCacheFile(), 'utf-8')) as Record<string, unknown>;
    return typeof raw.syncIntervalHours === 'number' ? raw.syncIntervalHours : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Pick the sync interval (ms): the cloud-pushed cadence wins (the dashboard
 * decides), else the local config. Both routed through resolveSyncIntervalMs so
 * the [15s, 24h] clamp always applies. Pure — no I/O — so it's unit-testable.
 */
export function pickSyncIntervalMs(
  cloudHours: number | undefined,
  localSettings: {
    cloudSyncIntervalSeconds?: number;
    cloudSyncIntervalHours?: number;
  }
): number {
  if (typeof cloudHours === 'number' && Number.isFinite(cloudHours)) {
    return resolveSyncIntervalMs({ cloudSyncIntervalHours: cloudHours });
  }
  return resolveSyncIntervalMs(localSettings);
}

/** The effective interval now: cloud-cached cadence over local config. */
export function effectiveSyncIntervalMs(): number {
  return pickSyncIntervalMs(readCachedSyncIntervalHours(), getConfig().settings);
}

// ─── Sync health (fix spec D3: policy-sync-fix-spec.md) ───────────────────────
// Persisted in a SIBLING file (not rules-cache.json) so we don't rewrite the
// policy cache on every tick. The key distinction: `lastCheckedAt` = last time a
// request COMPLETED (200 OR 304) — the health signal; `lastChangedAt` = last time
// content actually changed (mirrors rules-cache `fetchedAt`). A healthy daemon
// getting 304s advances lastCheckedAt but not lastChangedAt, so "healthy but
// unchanged" is finally distinguishable from "broken for days".
export interface SyncHealth {
  /** Last COMPLETED request (200 or 304). Absent = never successfully synced. */
  lastCheckedAt?: string;
  /** Last content change (200 with new body). */
  lastChangedAt?: string;
  lastError?: string;
  lastErrorAt?: string;
  consecutiveFailures: number;
}

const syncHealthFile = () => path.join(os.homedir(), '.node9', 'sync-health.json');

/** Read the health record; defaults to zero-failures when absent/corrupt. */
export function readSyncHealth(): SyncHealth {
  try {
    const raw = JSON.parse(fs.readFileSync(syncHealthFile(), 'utf-8')) as Partial<SyncHealth>;
    return {
      lastCheckedAt: typeof raw.lastCheckedAt === 'string' ? raw.lastCheckedAt : undefined,
      lastChangedAt: typeof raw.lastChangedAt === 'string' ? raw.lastChangedAt : undefined,
      lastError: typeof raw.lastError === 'string' ? raw.lastError : undefined,
      lastErrorAt: typeof raw.lastErrorAt === 'string' ? raw.lastErrorAt : undefined,
      consecutiveFailures:
        typeof raw.consecutiveFailures === 'number' && raw.consecutiveFailures >= 0
          ? raw.consecutiveFailures
          : 0,
    };
  } catch {
    return { consecutiveFailures: 0 };
  }
}

function writeSyncHealth(h: SyncHealth): void {
  try {
    const file = syncHealthFile();
    const dir = path.dirname(file);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    // Atomic write: a concurrent reader (status/doctor while the daemon writes)
    // must see either the old or the new complete file, never a truncated one —
    // a torn read would parse-fail and flash a false "never synced / STALE".
    // pid in the temp name so daemon + CLI writers don't collide on the temp file.
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(h, null, 2) + '\n', 'utf-8');
    fs.renameSync(tmp, file); // atomic on the same filesystem
  } catch {
    /* health is best-effort telemetry — never let it break the sync loop.
       (Residual: two writers doing read-modify-write can still lose an update —
       acceptable here because the next sync tick re-records the true state.) */
  }
}

/** The cache's own fetchedAt — a fallback "last known good" for machines that
 *  synced before sync-health existed (upgrade) or whose health file is briefly
 *  unreadable. Never throws. */
function readCacheFetchedAt(): string | undefined {
  try {
    const raw = JSON.parse(fs.readFileSync(rulesCacheFile(), 'utf-8')) as Record<string, unknown>;
    return typeof raw.fetchedAt === 'string' ? raw.fetchedAt : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Record the outcome of one sync attempt.
 *  - `{ ok: true }`        → 304: stamp lastCheckedAt, reset failures, clear error.
 *  - `{ ok: true, changed }`→ 200: also stamp lastChangedAt.
 *  - `{ ok: false, error }` → failure: ++consecutiveFailures, set lastError.
 *    Deliberately does NOT touch lastCheckedAt — health (did we reach the server)
 *    is a different question from freshness (did content change).
 */
export function recordSyncHealth(
  result: { ok: true; changed?: boolean } | { ok: false; error: string }
): void {
  const h = readSyncHealth();
  const now = new Date().toISOString();
  if (result.ok) {
    h.lastCheckedAt = now;
    if (result.changed) h.lastChangedAt = now;
    h.consecutiveFailures = 0;
    h.lastError = undefined;
    h.lastErrorAt = undefined;
  } else {
    h.consecutiveFailures += 1;
    h.lastError = result.error;
    h.lastErrorAt = now;
  }
  writeSyncHealth(h);
}

const STALE_MIN_MS = 3 * 60 * 60 * 1000; // never flag before 3h
const STALE_MAX_MS = 24 * 60 * 60 * 1000; // always flag by 24h
const STALE_FACTOR = 3;

/** Staleness threshold: 3× the sync interval, clamped to [3h, 24h]. Pure. */
export function stalenessThresholdMs(intervalMs: number): number {
  return Math.min(STALE_MAX_MS, Math.max(STALE_MIN_MS, intervalMs * STALE_FACTOR));
}

/**
 * Is the cached policy stale — i.e. we HAD a cloud policy and it has gone old?
 * "Stale" requires a last-known-good reference: the last successful contact
 * (`lastCheckedAt`), falling back to the cache's `fetchedAt` for machines that
 * synced before sync-health existed. With NEITHER (a truly uninitialised /
 * first-run machine), there is nothing to be stale about → false, so a freshly
 * logged-in machine doesn't flash STALE before its first sync tick.
 * `health`/`nowMs` are injectable so callers that already read the record don't
 * re-read it. Never throws.
 */
export function isPolicyStale(nowMs: number = Date.now(), health?: SyncHealth): boolean {
  const h = health ?? readSyncHealth();
  const lastKnownGood = h.lastCheckedAt ?? readCacheFetchedAt();
  if (!lastKnownGood) return false; // never synced + no cached policy — not stale, uninitialised
  const last = Date.parse(lastKnownGood);
  if (Number.isNaN(last)) return false;
  return nowMs - last > stalenessThresholdMs(effectiveSyncIntervalMs());
}

/**
 * The version of the code this process RUNS, for the heartbeat, the
 * X-Node9-Version header and the cache's `writtenBy`.
 *
 * Captured at start (CURRENT_BUILD), never read again: a daemon outlives the
 * upgrade that replaced it. Homebrew deletes the old folder, and a read at
 * that point found nothing (the machine showed as 0.0.0); npm upgrades in
 * place, and a read there found the NEW version while the old code was still
 * running. Never throws. An unresolved version is undefined and the header is
 * dropped, because a telemetry field must not be able to stop a policy pull.
 */
export function safeNode9Version(): string | undefined {
  return CURRENT_BUILD.version === '0.0.0' ? undefined : CURRENT_BUILD.version;
}

/**
 * Headers for the policy pull. Exported so the wire shape can be asserted
 * directly: fetchCloudPolicy itself opens a socket, so a test that went
 * through it would be proving the header exists by mocking the thing that
 * carries it.
 *
 * X-Node9-Version is how the SaaS learns which CLI a machine runs. It has to
 * be a header because this is a GET with no body, and turning it into a POST
 * would break every client already in the field. A CLI too old to send it
 * simply omits it, and the server leaves the stored value untouched.
 *
 * An unresolved version drops the header rather than sending a placeholder:
 * a machine must never fail to pull its security policy over a telemetry
 * field, and 'unknown' stored as a version is worse than a null.
 */
export function buildPolicyPullHeaders(
  apiKey: string,
  ifNoneMatch?: string,
  proxyVersion?: string
): Record<string, string> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${apiKey}`,
    'Content-Type': 'application/json',
  };
  if (ifNoneMatch) headers['If-None-Match'] = `"${ifNoneMatch}"`;
  if (proxyVersion && proxyVersion !== 'unknown') {
    headers['X-Node9-Version'] = proxyVersion;
  }
  return headers;
}

function fetchCloudPolicy(
  apiKey: string,
  apiUrl: string,
  ifNoneMatch?: string
): Promise<FetchResult> {
  const parsed = new URL(apiUrl);
  const headers = buildPolicyPullHeaders(apiKey, ifNoneMatch, safeNode9Version());

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: parsed.hostname,
        port: parsed.port ? parseInt(parsed.port, 10) : undefined,
        path: parsed.pathname + parsed.search,
        method: 'GET',
        headers,
        timeout: 10_000,
      },
      (res) => {
        // 304 Not Modified — server confirms our cache is still valid.
        // No body to parse; the caller keeps the existing cache as-is.
        if (res.statusCode === 304) {
          // Drain the stream so the connection can be reused / closed cleanly.
          res.resume();
          resolve({ kind: 'unchanged' });
          return;
        }

        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          if (res.statusCode !== 200) {
            reject(new Error(`API returned ${res.statusCode ?? 'unknown'}`));
            return;
          }
          try {
            const body = JSON.parse(Buffer.concat(chunks).toString('utf-8')) as
              CloudPolicyBody | unknown[];
            const normalized: CloudPolicyBody = Array.isArray(body) ? { policies: body } : body;
            // Strip surrounding quotes from the ETag header per RFC 7232 §
            // 2.3 — entity tags are quoted on the wire but compared as opaque
            // strings.
            const rawEtag = res.headers.etag;
            const etag = typeof rawEtag === 'string' ? rawEtag.replace(/^"|"$/g, '') : undefined;
            resolve({ kind: 'fresh', body: normalized, etag });
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(new Error('Cloud policy fetch timed out'));
    });
    req.end();
  });
}

/**
 * Pulls the rules array out of a server response, accommodating three
 * historical shapes:
 *   - new endpoint:  `{ policies: [...] }`
 *   - legacy field:  `{ rules: [...] }`
 *   - oldest:        bare array
 *
 * Returns an empty array on any unrecognised shape. Exported for unit tests.
 */
export function extractRules(body: CloudPolicyBody): unknown[] {
  if (Array.isArray(body.policies)) return body.policies;
  if (Array.isArray(body.rules)) return body.rules;
  return [];
}

/** Cloud-managed shield names from the sync body (Managed Config M1). */
export function extractShields(body: CloudPolicyBody): string[] {
  return Array.isArray(body.shields)
    ? body.shields.filter((s): s is string => typeof s === 'string')
    : [];
}

/** Clamp to a positive int in [min,max]; default when unusable (mirrors the service). */
function coerceInt(v: unknown, min: number, max: number, dflt: number): number {
  return typeof v === 'number' && Number.isFinite(v)
    ? Math.min(Math.max(Math.round(v), min), max)
    : dflt;
}

/**
 * Cloud-managed settings from the sync body (Managed Config M2). Returns
 * undefined when nothing is managed so the cache stays minimal. Defensive
 * filtering keeps junk out of the cache the proxy applies.
 */

/**
 * The workspace config in the catalog's language. Only `checks` is read in
 * phase 3a; every entry is validated against the catalog, and an id a
 * workspace cannot set yet (no detector reads it) is dropped, so the cache
 * never claims a value that is not in force.
 */
export function extractWorkspaceConfig(body: CloudPolicyBody): WorkspaceConfigCache | undefined {
  const c = body.config;
  if (!c || typeof c !== 'object' || Array.isArray(c)) return undefined;
  const raw = (c as { checks?: unknown }).checks;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const checks: Record<string, Verdict> = {};
  for (const [id, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!isVerdict(value)) continue;
    if (!configurableValues(id).includes(value)) continue;
    checks[id] = value;
  }
  return Object.keys(checks).length ? { checks } : undefined;
}

export function extractManagedConfig(body: CloudPolicyBody): ManagedConfigCache | undefined {
  const mc = body.managedConfig;
  if (!mc || typeof mc !== 'object') return undefined;
  const out: ManagedConfigCache = {
    locked: Array.isArray(mc.locked)
      ? mc.locked.filter((f): f is string => typeof f === 'string')
      : [],
  };
  if (typeof mc.mode === 'string') out.mode = mc.mode;
  // M2b + Step 2: egress.enabled (bool) + mode (string) + allow/deny (string[])
  // + allowPrivate (bool) + the SSRF floor knobs (ssrfStrict bool, ssrfAllow
  // string[]).
  if (mc.egress && typeof mc.egress === 'object') {
    const e: ManagedConfigCache['egress'] = {};
    if (typeof mc.egress.enabled === 'boolean') e.enabled = mc.egress.enabled;
    if (typeof mc.egress.mode === 'string') e.mode = mc.egress.mode;
    const cleanHosts = (v: unknown): string[] =>
      Array.isArray(v) ? v.filter((h): h is string => typeof h === 'string') : [];
    const allow = cleanHosts(mc.egress.allow);
    const deny = cleanHosts(mc.egress.deny);
    if (allow.length) e.allow = allow;
    if (deny.length) e.deny = deny;
    if (typeof mc.egress.allowPrivate === 'boolean') {
      e.allowPrivate = mc.egress.allowPrivate;
    }
    // SSRF floor knobs. Dropping them here would kill the dashboard control
    // one seam before the merge that honours it.
    if (typeof mc.egress.ssrfStrict === 'boolean') {
      e.ssrfStrict = mc.egress.ssrfStrict;
    }
    // An EMPTY list must survive this seam: it is the org revoking every
    // exemption, and dropping it made "cleared in the dashboard"
    // indistinguishable from "never set", which left the hole open forever.
    // Absent stays absent, so silence is still silence.
    if (mc.egress.ssrfAllow !== undefined) {
      e.ssrfAllow = cleanHosts(mc.egress.ssrfAllow);
    }
    if (
      e.enabled !== undefined ||
      e.mode !== undefined ||
      e.allow !== undefined ||
      e.deny !== undefined ||
      e.allowPrivate !== undefined ||
      e.ssrfStrict !== undefined ||
      e.ssrfAllow !== undefined
    ) {
      out.egress = e;
    }
  }
  // M2c: dlp.enabled (bool) + dlp.pii (string) + dlp.reviewAction (enum,
  // inline-ask v2 — validated to the two legal values, junk dropped).
  if (mc.dlp && typeof mc.dlp === 'object') {
    const d: { enabled?: boolean; pii?: string; reviewAction?: string } = {};
    if (typeof mc.dlp.enabled === 'boolean') d.enabled = mc.dlp.enabled;
    if (typeof mc.dlp.pii === 'string') d.pii = mc.dlp.pii;
    if (mc.dlp.reviewAction === 'review' || mc.dlp.reviewAction === 'block')
      d.reviewAction = mc.dlp.reviewAction;
    if (d.enabled !== undefined || d.pii !== undefined || d.reviewAction !== undefined) out.dlp = d;
  }
  // Command-checks governance — per-key enum validation, junk dropped. Class-B
  // keys (evalDynamic, pipeChainHigh) reject 'off' at the wire.
  if (mc.commandChecks && typeof mc.commandChecks === 'object') {
    const cc: Record<string, string> = {};
    for (const k of ['inlineExec', 'rmAdvisory', 'chmod', 'sqlDdl']) {
      const v = (mc.commandChecks as Record<string, unknown>)[k];
      if (v === 'off' || v === 'review' || v === 'block') cc[k] = v;
    }
    for (const k of ['evalDynamic', 'pipeChainHigh']) {
      const v = (mc.commandChecks as Record<string, unknown>)[k];
      if (v === 'review' || v === 'block') cc[k] = v;
    }
    if (Object.keys(cc).length > 0) out.commandChecks = cc;
  }
  // Preferences: approvers (4 bools — where approvals may happen).
  if (mc.approvers && typeof mc.approvers === 'object') {
    const a: NonNullable<ManagedConfigCache['approvers']> = {};
    for (const k of ['native', 'browser', 'cloud', 'terminal'] as const) {
      if (typeof mc.approvers[k] === 'boolean') a[k] = mc.approvers[k] as boolean;
    }
    if (Object.keys(a).length > 0) out.approvers = a;
  }
  // Preferences v2: reviewChannel ('ask'|'approver') + approvalTimeoutMs (number).
  if (mc.reviewChannel === 'ask' || mc.reviewChannel === 'approver') {
    out.reviewChannel = mc.reviewChannel;
  }
  // node9Firewall#383: the workspace can only tighten the fail policy, so only
  // `block` crosses this seam; `allow` and junk are the same as silence.
  if (mc.onHookError === 'block') out.onHookError = 'block';
  // Positive only — a stored 0 would auto-deny every daemon-held card instantly
  // (daemon timer: 0 ?? DEFAULT === 0). Unset falls back to the default timeout.
  if (typeof mc.approvalTimeoutMs === 'number' && mc.approvalTimeoutMs > 0) {
    out.approvalTimeoutMs = mc.approvalTimeoutMs;
  }
  // Detection: injectionScan { enabled, minConfidence, allow } — coerced.
  if (mc.injectionScan && typeof mc.injectionScan === 'object') {
    const i = mc.injectionScan;
    out.injectionScan = {
      enabled: i.enabled === true,
      minConfidence: i.minConfidence === 'high' ? 'high' : 'medium',
      allow: Array.isArray(i.allow)
        ? i.allow.filter((x): x is string => typeof x === 'string')
        : [],
    };
  }
  // Detection: loopDetection + skillPinning — coerced.
  if (mc.loopDetection && typeof mc.loopDetection === 'object') {
    const l = mc.loopDetection;
    out.loopDetection = {
      enabled: l.enabled === true,
      threshold: coerceInt(l.threshold, 1, 1000, 5),
      windowSeconds: coerceInt(l.windowSeconds, 1, 3600, 120),
    };
  }
  // behavior.cost-budget (node9Firewall#427): the ceilings, non-negative USD.
  if (mc.costBudget && typeof mc.costBudget === 'object') {
    const c = mc.costBudget;
    const usd = (v: unknown): number | undefined =>
      typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.min(v, 1_000_000) : undefined;
    const budget: NonNullable<ManagedConfigCache['costBudget']> = {};
    const s = usd(c.sessionUSD);
    const d = usd(c.dayUSD);
    if (s !== undefined) budget.sessionUSD = s;
    if (d !== undefined) budget.dayUSD = d;
    if (Object.keys(budget).length > 0) out.costBudget = budget;
  }
  // Usage & budgets (node9Firewall#427): the owner's status, server-computed.
  const spend = sanitizeSpendBudget(mc.spendBudget);
  if (spend) out.spendBudget = spend;
  if (mc.skillPinning && typeof mc.skillPinning === 'object') {
    const sk = mc.skillPinning;
    out.skillPinning = {
      enabled: sk.enabled === true,
      mode: sk.mode === 'block' ? 'block' : 'warn',
      roots: Array.isArray(sk.roots)
        ? sk.roots.filter((x): x is string => typeof x === 'string')
        : [],
    };
  }
  // fw#318: untrustedContent — per field, only what the row states.
  if (mc.untrustedContent && typeof mc.untrustedContent === 'object') {
    const u = mc.untrustedContent;
    const out3: NonNullable<ManagedConfigCache['untrustedContent']> = {};
    if (typeof u.enabled === 'boolean') out3.enabled = u.enabled;
    if (typeof u.spotlight === 'boolean') out3.spotlight = u.spotlight;
    if (
      u.afterExposure === 'ask-once' ||
      u.afterExposure === 'ask-every-time' ||
      u.afterExposure === 'log-only'
    )
      out3.afterExposure = u.afterExposure;
    if (u.memoryWrites === 'carried' || u.memoryWrites === 'always')
      out3.memoryWrites = u.memoryWrites;
    if (Array.isArray(u.orgDomains))
      out3.orgDomains = u.orgDomains.filter((x): x is string => typeof x === 'string');
    // Cache even an empty list: present-but-empty is a REPLACE that clears
    // the managed trust (the trustedHosts rule).
    if (Array.isArray(u.trustedRecipients))
      out3.trustedRecipients = u.trustedRecipients.filter(
        (x): x is string => typeof x === 'string'
      );
    if (u.roles && typeof u.roles === 'object' && !Array.isArray(u.roles)) {
      const roles: NonNullable<typeof out3.roles> = {};
      for (const [server, tools] of Object.entries(u.roles as Record<string, unknown>)) {
        if (!tools || typeof tools !== 'object' || Array.isArray(tools)) continue;
        const m: Record<string, 'source' | 'action' | 'read'> = {};
        for (const [tool, role] of Object.entries(tools as Record<string, unknown>))
          if (role === 'source' || role === 'action' || role === 'read') m[tool] = role;
        if (Object.keys(m).length) roles[server] = m;
      }
      out3.roles = roles;
    }
    if (Object.keys(out3).length) out.untrustedContent = out3;
  }
  // Detection: packageCheck — per field, only what the row states (the
  // config merge replaces per field, so an absent key keeps the local value).
  // The 2.27.0 boolean `registrySignals: false` is carried as both new keys.
  if (mc.packageCheck && typeof mc.packageCheck === 'object') {
    const pc = mc.packageCheck;
    const out2: NonNullable<ManagedConfigCache['packageCheck']> = {};
    if (typeof pc.enabled === 'boolean') out2.enabled = pc.enabled;
    if (pc.onMalicious === 'block' || pc.onMalicious === 'review')
      out2.onMalicious = pc.onMalicious;
    const legacyOff = pc.registrySignals === false;
    if (pc.newPackage === 'review' || pc.newPackage === 'off') out2.newPackage = pc.newPackage;
    else if (legacyOff) out2.newPackage = 'off';
    if (pc.installScript === 'review' || pc.installScript === 'off')
      out2.installScript = pc.installScript;
    else if (legacyOff) out2.installScript = 'off';
    if (pc.lookalike === 'review' || pc.lookalike === 'off') out2.lookalike = pc.lookalike;
    else if (legacyOff) out2.lookalike = 'off';
    if (pc.establishedAge === 'review' || pc.establishedAge === 'off')
      out2.establishedAge = pc.establishedAge;
    if (
      typeof pc.maxAgeHours === 'number' &&
      Number.isFinite(pc.maxAgeHours) &&
      pc.maxAgeHours >= 0
    )
      out2.maxAgeHours = pc.maxAgeHours;
    if (typeof pc.onlineFallback === 'boolean') out2.onlineFallback = pc.onlineFallback;
    if (Array.isArray(pc.allow))
      out2.allow = pc.allow.filter((x): x is string => typeof x === 'string' && x.length > 0);
    if (Array.isArray(pc.internal))
      out2.internal = pc.internal.filter((x): x is string => typeof x === 'string' && x.length > 0);
    if (Object.keys(out2).length > 0) out.packageCheck = out2;
  }
  if (Array.isArray(mc.jailPaths)) {
    const jail = mc.jailPaths
      .map((jp) => ({
        path: typeof jp?.path === 'string' ? jp.path.trim() : '',
        verdict: jp?.verdict === 'review' ? 'review' : 'block',
      }))
      .filter((jp) => jp.path);
    if (jail.length) out.jailPaths = jail;
  }
  if (Array.isArray(mc.trustedHosts)) {
    // Drop broad single-label wildcards (*.com) — matches the BE + local
    // addTrustedHost guard so a hand-edited/legacy list can't neuter exfil
    // detection fleet-wide.
    const hosts = mc.trustedHosts.filter(
      (h): h is string => typeof h === 'string' && (!h.startsWith('*.') || h.slice(2).includes('.'))
    );
    // Cache even an EMPTY managed list — a present-but-empty list is a valid
    // REPLACE that CLEARS local host trust; dropping it here would make "clear"
    // silently no-op (the array presence is the signal, not its length).
    out.trustedHosts = hosts;
  }
  if (
    mc.appPermissions &&
    typeof mc.appPermissions === 'object' &&
    !Array.isArray(mc.appPermissions)
  ) {
    const ap: Record<string, Record<string, string>> = {};
    for (const [srv, tools] of Object.entries(mc.appPermissions)) {
      if (!tools || typeof tools !== 'object' || Array.isArray(tools)) continue;
      const m: Record<string, string> = {};
      for (const [t, d] of Object.entries(tools as Record<string, unknown>)) {
        if (d === 'allow' || d === 'review' || d === 'block') m[t] = d;
      }
      if (Object.keys(m).length) ap[srv] = m;
    }
    if (Object.keys(ap).length) out.appPermissions = ap;
  }
  if (mc.appLinks && typeof mc.appLinks === 'object' && !Array.isArray(mc.appLinks)) {
    const links: Record<string, string> = {};
    for (const [key, slug] of Object.entries(mc.appLinks as Record<string, unknown>)) {
      if (typeof slug === 'string' && /^[a-z0-9-]{1,40}$/.test(slug)) links[key] = slug;
    }
    // A present-but-empty map is a valid REPLACE that clears old links.
    out.appLinks = links;
  }
  // The approved list of add-ons. Absent from the body means the workspace
  // has none (or its plan lost it): the cache then holds none either.
  const addons = parseAddonPolicy(mc.addons);
  if (addons) out.addons = addons;
  // node9-proxy#522 phase 4b. Absent from the body means off (or a plan
  // without it): the cache then holds nothing, and the machine's own switch
  // decides again at this sync.
  if (mc.agentAutoWire === true) out.agentAutoWire = true;
  // Nothing actually managed → omit entirely.
  return out.mode !== undefined ||
    out.egress !== undefined ||
    out.dlp !== undefined ||
    out.commandChecks !== undefined ||
    out.approvers !== undefined ||
    out.reviewChannel !== undefined ||
    out.onHookError !== undefined ||
    out.approvalTimeoutMs !== undefined ||
    out.injectionScan !== undefined ||
    out.loopDetection !== undefined ||
    out.costBudget !== undefined ||
    out.spendBudget !== undefined ||
    out.skillPinning !== undefined ||
    out.untrustedContent !== undefined ||
    out.packageCheck !== undefined ||
    out.jailPaths !== undefined ||
    out.trustedHosts !== undefined ||
    out.appPermissions !== undefined ||
    out.appLinks !== undefined ||
    out.addons !== undefined ||
    out.agentAutoWire !== undefined
    ? out
    : undefined;
}

/**
 * Write the policy cache atomically (temp file + rename).
 *
 * This MUST be atomic. The previous plain `fs.writeFileSync` truncated
 * rules-cache.json in place, so a hook process reading it via getConfig()
 * mid-write got a partial file → JSON.parse threw → the reader's fail-open
 * catch dropped ALL cloud enforcement (shields, managed mode) for that call,
 * silently allowing a command a shield should have blocked. Non-deterministic
 * (depended on read/write overlap) and fail-open. `atomicWriteSync` writes to
 * a sibling `.tmp` and renames — a POSIX-atomic swap, so a concurrent reader
 * always sees either the complete old file or the complete new one.
 *
 * Best-effort: creation/write failures fall through silently — the proxy
 * falls back to local config and surfaces the issue via `node9 sync`.
 */
/** Round-2 F5: a SIGKILL/power-loss between atomicWriteSync's write and rename
 *  orphans a `rules-cache.json.<uuid>.tmp` sibling with no cleanup path.
 *  Sweep stale ones (>5 min — never a write in flight) on each cache write.
 *  Best-effort: readers never parse `.tmp` names, this is hygiene only. */
function sweepStaleTmp(target: string): void {
  try {
    const dir = path.dirname(target);
    const prefix = `${path.basename(target)}.`;
    for (const name of fs.readdirSync(dir)) {
      if (!name.startsWith(prefix) || !name.endsWith('.tmp')) continue;
      const full = path.join(dir, name);
      try {
        if (Date.now() - fs.statSync(full).mtimeMs > 5 * 60 * 1000) fs.unlinkSync(full);
      } catch {
        /* raced away / unreadable — skip */
      }
    }
  } catch {
    /* best-effort */
  }
}

function writeCache(cache: RulesCache): string[] {
  const data = JSON.stringify(cache, null, 2) + '\n';
  sweepStaleTmp(rulesCacheFile());
  // What this sync changes, read before the old cache is replaced
  // (policy-change.ts). Never fails the write.
  let changes: string[] = [];
  let previous: Record<string, unknown> | null = null;
  try {
    previous = readPolicyCacheRaw();
    changes = policyChangeLines(previous, cache as unknown as Record<string, unknown>);
  } catch {
    /* an unreadable old cache has nothing to compare with */
  }
  atomicWriteSync(rulesCacheFile(), data, 'utf-8');
  recordPolicyChange(changes);
  // fw#550 phase 0: the local policy just stopped (or started) applying.
  recordSoleMemberChange(previous, cache.soleMember === true, cache.workspaceId);
  // Evidence is off: what was kept for it goes now, not at its age limit.
  if (!cache.evidence) clearEvidence();
  // Keep a last-known-good copy alongside the primary. If the primary is later
  // corrupted by anything OTHER than our (atomic) writer — a disk fault, a crash
  // during an external edit — getConfig falls back to this instead of silently
  // dropping ALL cloud enforcement (shields, managed mode) for the call.
  // Best-effort: the primary is the source of truth; a backup-write failure
  // never blocks the sync.
  try {
    atomicWriteSync(rulesCacheBackupFile(), data, 'utf-8');
  } catch {
    /* best-effort */
  }
  return changes;
}

/** The policy cache as it is on disk, or null. For the change lines and the
 *  state line of `node9 policy sync`; the engine reads it through getConfig. */
export function readPolicyCacheRaw(): Record<string, unknown> | null {
  try {
    const raw = JSON.parse(fs.readFileSync(rulesCacheFile(), 'utf-8')) as unknown;
    return raw && typeof raw === 'object' && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** Exported for the atomic-write regression test. */
export const __writeCacheForTest = writeCache;

/**
 * The cache record for a sync response body. One mapping for the daemon's
 * two sync paths and for `node9 forecast-cases --policy`, so a simulation the
 * server runs over a workspace's policy reads it exactly as a device would.
 */
export function cacheFromSyncBody(body: CloudPolicyBody, etag?: string): RulesCache {
  return {
    fetchedAt: new Date().toISOString(),
    rules: extractRules(body),
    etag,
    writtenBy: safeNode9Version(),
    panicMode: body.panicMode,
    shadowMode: body.shadowMode,
    syncIntervalHours: body.syncIntervalHours,
    workspaceId: body.workspaceId,
    shields: extractShields(body),
    managedConfig: extractManagedConfig(body),
    config: extractWorkspaceConfig(body),
    ...(body.soleMember === true ? { soleMember: true as const } : {}),
    ...((body.evidence as { mode?: unknown } | null | undefined)?.mode === 'flagged'
      ? { evidence: { mode: 'flagged' as const } }
      : {}),
  };
}

/** Write `~/.node9/rules-cache.json` under this HOME from a sync response body. */
export function writePolicyCache(body: CloudPolicyBody, etag?: string): void {
  writeCache(cacheFromSyncBody(body, etag));
}

async function syncOnce(): Promise<void> {
  const creds = readCredentials();
  if (!creds) return; // No API key configured — silent no-op

  try {
    const result = await fetchCloudPolicy(creds.apiKey, creds.apiUrl, etagForNextSync());
    if (result.kind === 'unchanged') {
      // 304 — keep existing cache as-is. Server confirmed nothing changed.
      recordSyncHealth({ ok: true });
    } else {
      writeCache(cacheFromSyncBody(result.body, result.etag));
      recordSyncHealth({ ok: true, changed: true });
    }
  } catch (err) {
    // Stale cache continues to enforce (NEVER fail open) — but the failure must
    // leave a trace. A silent catch here is exactly what let this machine enforce
    // a 7-day-stale policy unnoticed (fix spec D3). Record + log it.
    const msg = err instanceof Error ? err.message : String(err);
    recordSyncHealth({ ok: false, error: msg });
    try {
      appendToLog(HOOK_DEBUG_LOG, {
        ts: new Date().toISOString(),
        kind: 'policy-sync-error',
        error: msg,
      });
    } catch {
      /* logging is best-effort — never break the sync loop */
    }
  }

  // After the policy fetch (success or 304), push a fresh blast snapshot
  // so the SaaS can render workspace-wide disk-exposure aggregates. This
  // is fire-and-forget — never blocks policy sync, never throws to the
  // caller. Opt-out via NODE9_BLAST_DISABLE=1 for paranoid devs who don't
  // want any path-shaped data on the wire.
  if (process.env.NODE9_BLAST_DISABLE !== '1') {
    void pushBlastSnapshot(creds);
  }

  // Same pattern for the forward-only scan: walk JSONL deltas, summarise,
  // POST to /intercept/scan/report. Watermark module is the source of
  // truth for "what's new since last tick"; it never reads historical
  // content. Opt-out via NODE9_SCAN_DISABLE=1.
  if (process.env.NODE9_SCAN_DISABLE !== '1') {
    void pushScanSnapshot(creds);
  }

  // Same pattern for posture: run the secrets/egress/gate scorecard and POST
  // it so the SaaS Posture tab stays fresh without a manual `node9 posture
  // --ship`. Fire-and-forget. Opt-out via NODE9_POSTURE_DISABLE=1.
  if (process.env.NODE9_POSTURE_DISABLE !== '1') {
    void pushPostureSnapshot(creds);
  }

  // Config mirror: ship the effective local policy so the dashboard can show
  // what this machine enforces. Opt-out via NODE9_POLICY_MIRROR_DISABLE=1.
  void pushPolicySnapshotIfKeyed();
}

/**
 * Build the network-safe blast summary and POST it to the SaaS. Fire-and-
 * forget — every error path is silent. Failure here must never break the
 * policy-sync loop.
 *
 * Endpoint shape: POST /intercept/blast/report (sibling of /policies/sync,
 * derived from the same credentials apiUrl).
 */
async function pushBlastSnapshot(creds: { apiKey: string; apiUrl: string }): Promise<void> {
  try {
    const result = runBlast();
    const summary = summarizeBlast(result);

    // Derive the blast endpoint from the policy-sync URL the credentials
    // use. The sync URL ends in `/policies/sync`; replace the last two
    // segments with `/blast/report` so we hit the sibling endpoint.
    // If the URL doesn't match the expected shape, skip the push — better
    // silent no-op than guessing at the host.
    const blastUrl = creds.apiUrl.endsWith('/policies/sync')
      ? creds.apiUrl.replace(/\/policies\/sync$/, '/blast/report')
      : null;
    if (!blastUrl) return;

    const parsed = new URL(blastUrl);
    await new Promise<void>((resolve) => {
      const req = https.request(
        {
          hostname: parsed.hostname,
          port: parsed.port ? parseInt(parsed.port, 10) : undefined,
          path: parsed.pathname + parsed.search,
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${creds.apiKey}`,
          },
          timeout: 10_000,
        },
        (res) => {
          // Drain & discard — we don't need the body, but we do need to
          // let the connection close cleanly.
          res.resume();
          res.on('end', resolve);
          res.on('error', () => resolve());
        }
      );
      req.on('error', () => resolve());
      req.on('timeout', () => {
        req.destroy();
        resolve();
      });
      req.write(JSON.stringify(summary));
      req.end();
    });
  } catch {
    // Silent — never break sync over a blast push.
  }
}

/**
 * Run the posture scorecard and POST the redacted snapshot to the SaaS.
 * Fire-and-forget — mirrors pushBlastSnapshot's failure mode (never throws,
 * never blocks sync). Reuses shipPosture, which derives `/posture/report`
 * from the same `/policies/sync` creds URL — so there is no network code here.
 *
 * cwd is pinned to $HOME: the daemon has no project cwd, and the home-level
 * credential checks (SSH/AWS/etc.) are the meaningful signal for a per-machine
 * snapshot. Same redacted body as the on-demand `node9 posture --ship`.
 */
async function pushPostureSnapshot(creds: { apiKey: string; apiUrl: string }): Promise<void> {
  try {
    const home = os.homedir();
    // env: {} — the daemon's environment is not the shell the agent runs
    // from, so the shipped score carries no env-var secrets finding; the CLI
    // run on the user's shell does (fw#421 P3).
    const result = await runPosture({ home, cwd: home, env: {} });
    await shipPosture(result, creds);
  } catch {
    // Silent — never break sync over a posture push.
  }
}

// Config mirror (Phase 1b): ship this machine's EFFECTIVE local policy so the
// dashboard's Machines view shows what it enforces. Fire-and-forget like the
// other pushes; opt-out via NODE9_POLICY_MIRROR_DISABLE=1.
/** fw#318 2b: the local trusted-recipients file in the snapshot's shape.
 *  Exported for its test. */
export function personalTrustedRecipients(): Array<{
  value: string;
  addedBy: 'user' | 'approval';
  addedAt?: string;
}> {
  try {
    // fw#318 review F4: the full value stays in the local file; the
    // dashboard gets the masked entry with the hash it matches by.
    return readTrustedRecipients().map((e) => ({
      value: trustedEntryOf(e.value),
      addedBy: e.addedBy === 'approval' ? 'approval' : 'user',
      ...(Number.isFinite(e.addedAt) ? { addedAt: new Date(e.addedAt).toISOString() } : {}),
    }));
  } catch {
    return [];
  }
}

async function pushPolicySnapshot(creds: { apiKey: string; apiUrl: string }): Promise<void> {
  try {
    const cfg = getConfig();
    const body = buildPolicySnapshot(
      // PR-2 §0.5: ship what the CONFIG APPLIED (appliedShields), not the
      // local enable store — a keyed machine ignores shields.json, and
      // shipping the file made every keyed machine show permanent false
      // "not-applied" drift in Devices. cfg is built once and reused so the
      // snapshot and the shipped list can never disagree.
      cfg,
      cfg.policy.appliedShields ?? readActiveShields(),
      readShieldOverrides(),
      readMcpToolsConfig(),
      // Merged config-vs-connected status. resolveMcpStatus reads process.env to
      // resolve ${VAR} placeholders — so this push reflects THIS process's env
      // (daemon here, user shell in runPolicyPush); see the P2 design's two-env note.
      resolveMcpStatus(),
      // fleet-ship Step 2: ship this machine's sync health so the dashboard can
      // show "sync failing" badges. readSyncHealth is local (same module, no circular).
      readSyncHealth(),
      // Machine identity — heals legacy machineId-less keys on the SaaS side
      // (login-v2 duplicate-key fix). getMachineId mints on first need.
      { machineId: getMachineId(), platform: process.platform },
      // fw#318 2b: the developer's personal trusted recipients.
      personalTrustedRecipients()
    );
    // fw#390: what node9 found on this machine, names only.
    body.apps = snapshotApps(readAppsFile());
    // fw#376 item 6: skills, plugins and MCP servers, names and hashes only.
    body.addons = await collectAddonsAndIndex();
    // fw#550 step B: the person's own rules, for an admin to import.
    body.localRules = readOwnLocalRules();
    await shipPolicySnapshot(body, creds);
  } catch {
    // Silent — never break sync over a policy-mirror push.
  }
}

/** The policy snapshot the sync sends, when this machine has a key and the
 *  mirror is on (opt-out: NODE9_POLICY_MIRROR_DISABLE=1). Resolves whether a
 *  push was attempted. Exported for its test. */
export async function pushPolicySnapshotIfKeyed(): Promise<boolean> {
  if (process.env.NODE9_POLICY_MIRROR_DISABLE === '1') return false;
  const creds = readCredentials();
  if (!creds) return false;
  await pushPolicySnapshot(creds);
  return true;
}

/** The same push, a short time after the MCP servers seen in calls changed,
 *  not at the next policy sync (push-soon.ts). The sync schedule is as it was. */
export const pushPolicySnapshotSoon = createPushSoon(pushPolicySnapshotIfKeyed);

/** The add-ons report for the snapshot, and the MCP index the agent hook
 *  reads to judge a server outside the gateway (addons/index-file.ts). */
async function collectAddonsAndIndex(): Promise<ReturnType<typeof collectAddons>> {
  // The host check asks DNS about the domains skills name (cached for a
  // day); the package check's switch turns node9's own lookups off.
  const { report, mcpIndex } = await collectAddonsAndMcpIndex(undefined, undefined, {
    lookupsAllowed: getConfig().policy.packageCheck?.enabled !== false,
  });
  // The index list, not the report's: the report also names the servers of
  // Claude Code's projects, which the hook must read from the call's own
  // folder (a project's server in the index would be judged for every folder).
  writeMcpIndex(mcpIndex);
  return report;
}

/** `node9 policy push` — mirror this machine's policy to the dashboard now. */
export async function runPolicyPush(): Promise<
  { ok: true; localRules?: LocalRulesAnswer } | { ok: false; reason: string }
> {
  const creds = readCredentials();
  if (!creds) {
    return {
      ok: false,
      reason: 'No API key configured. Add credentials with: node9 login',
    };
  }
  try {
    const cfg = getConfig();
    const body = buildPolicySnapshot(
      // PR-2 §0.5: ship what the CONFIG APPLIED (appliedShields), not the
      // local enable store — a keyed machine ignores shields.json, and
      // shipping the file made every keyed machine show permanent false
      // "not-applied" drift in Devices. cfg is built once and reused so the
      // snapshot and the shipped list can never disagree.
      cfg,
      cfg.policy.appliedShields ?? readActiveShields(),
      readShieldOverrides(),
      readMcpToolsConfig(),
      // Merged config-vs-connected status. resolveMcpStatus reads process.env to
      // resolve ${VAR} placeholders — so this push reflects THIS process's env
      // (daemon here, user shell in runPolicyPush); see the P2 design's two-env note.
      resolveMcpStatus(),
      readSyncHealth(),
      { machineId: getMachineId(), platform: process.platform },
      // fw#318 2b: the developer's personal trusted recipients.
      personalTrustedRecipients()
    );
    // fw#390: what node9 found on this machine, names only.
    body.apps = snapshotApps(readAppsFile());
    // fw#376 item 6: skills, plugins and MCP servers, names and hashes only.
    body.addons = await collectAddonsAndIndex();
    // fw#550 step B: the person's own rules, for an admin to import.
    body.localRules = readOwnLocalRules();
    const sent = await shipPolicySnapshotWithAnswer(body, creds);
    if (!sent.ok) return { ok: false, reason: 'Push failed (network or server error)' };
    return sent.localRules ? { ok: true, localRules: sent.localRules } : { ok: true };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Run the forward-only scan watermark and POST the summary to the SaaS.
 * Fire-and-forget. Mirrors pushBlastSnapshot one-for-one, including URL
 * derivation (replace `/policies/sync` → `/scan/report`) and silent
 * failure mode.
 *
 * Privacy: the watermark module produces ScanFinding objects that contain
 * pattern names + counts only; summarizeScan reduces them to a per-tier
 * aggregate. Nothing in this payload contains prompt text, tool args, or
 * file paths.
 */
// Exported for tests. Internal — called from syncOnce on the policy-sync
// timer in production. The exported surface lets sync.test.ts assert the
// POST builder dispatches on tick.uploadAs ('totals' vs 'deltas') without
// driving the full timer loop.
export async function pushScanSnapshot(creds: { apiKey: string; apiUrl: string }): Promise<void> {
  try {
    const tick = await tickScanWatcher();
    // Refuse to POST when the watermark file is from a newer daemon —
    // we don't trust our own state machine for that case (see
    // scan-watermark.ts WatermarkState 'schema-future').
    if (tick.schemaFuture) return;
    // Skip the network round-trip when there's nothing new to report —
    // empty summaries waste an API call and inflate the SaaS rate limit.
    if (tick.findings.length === 0 && tick.totalToolCalls === 0) {
      // An empty totals tick (every JSONL is empty) has nothing to send
      // but must still commit, or the reset flag never clears and every
      // subsequent tick re-runs the reset.
      if (tick.uploadAs === 'totals' && tick.pendingWatermark) {
        commitTotalsUpload(tick.pendingWatermark);
      }
      return;
    }
    const summary = summarizeScan(tick.findings, {
      totalToolCalls: tick.totalToolCalls,
    });
    // Per-session breakdown — sibling to the workspace-level summary.
    // Powers the Sessions tab. New on the wire; BE writes to the new
    // ScanSessionSignals table independently of ScanSnapshot.
    //
    // Wire-field choice depends on tick.uploadAs:
    //   'deltas' (normal flow) → sessionDeltas, BE atomic-increments.
    //   'totals' (first tick after extractor-stale reset) → sessionTotals,
    //     BE replaces the whole row. Avoids double-counting on top of any
    //     prior `node9 scan --upload-history` baseline. See
    //     scan-watermark.ts WatermarkState 'extractor-stale' for the
    //     reset trigger.
    const perSession = buildSessionDeltas(tick.findings, tick.toolCallsBySession);

    const scanUrl = creds.apiUrl.endsWith('/policies/sync')
      ? creds.apiUrl.replace(/\/policies\/sync$/, '/scan/report')
      : null;
    if (!scanUrl) return;

    const body =
      tick.uploadAs === 'totals'
        ? { ...summary, sessionTotals: perSession, extractorVersion: CANONICAL_EXTRACTOR_VERSION }
        : { ...summary, sessionDeltas: perSession, extractorVersion: CANONICAL_EXTRACTOR_VERSION };

    const parsed = new URL(scanUrl);
    let posted = false;
    await new Promise<void>((resolve) => {
      const req = https.request(
        {
          hostname: parsed.hostname,
          port: parsed.port ? parseInt(parsed.port, 10) : undefined,
          path: parsed.pathname + parsed.search,
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${creds.apiKey}`,
          },
          timeout: 10_000,
        },
        (res) => {
          // Treat 2xx as success; other status codes leave pendingResetUploadAs
          // set so the next tick retries with sessionTotals (idempotent on the BE).
          if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
            posted = true;
          }
          res.resume();
          res.on('end', resolve);
          res.on('error', () => resolve());
        }
      );
      req.on('error', () => resolve());
      req.on('timeout', () => {
        req.destroy();
        resolve();
      });
      req.write(JSON.stringify(body));
      req.end();
    });

    // Commit the totals tick only after the overwrite POST landed. Until
    // then the watermark on disk is untouched and still names the OLD
    // extractor version, so a failed POST (non-2xx, socket error, timeout)
    // or a crash in this window makes the next tick re-run the full
    // re-scan and resend complete totals. The BE overwrite is idempotent
    // only when the retry payload equals the original; deferring the
    // commit is what makes that true.
    if (posted && tick.uploadAs === 'totals' && tick.pendingWatermark) {
      commitTotalsUpload(tick.pendingWatermark);
    }
  } catch {
    // Silent — never break sync over a scan push.
  }
}

/**
 * Run a single cloud policy sync and return a result summary. Fetches the
 * rules and writes the cache, nothing else. Exported for `node9 policy sync`
 * and onboarding.
 */
export async function runCloudSync(): Promise<
  | { ok: true; rules: number; fetchedAt: string; unchanged?: boolean; changes?: string[] }
  | { ok: false; reason: string }
> {
  const creds = readCredentials();
  if (!creds) {
    return { ok: false, reason: 'No API key configured. Add credentials with: node9 login' };
  }
  // Rules only. The blast, scan, posture and policy-mirror pushes belong to
  // the daemon loop (syncOnce): a manual sync that also walked the agent
  // history could stall for minutes after a detector upgrade.
  try {
    const result = await fetchCloudPolicy(creds.apiKey, creds.apiUrl, etagForNextSync());
    if (result.kind === 'unchanged') {
      // 304 — keep existing cache. Report success against the cached
      // counts so the CLI still tells the user how many rules are active.
      const status = getCloudSyncStatus();
      recordSyncHealth({ ok: true });
      return status.cached
        ? { ok: true, rules: status.rules, fetchedAt: status.fetchedAt, unchanged: true }
        : { ok: true, rules: 0, fetchedAt: new Date().toISOString(), unchanged: true };
    }
    const cache = cacheFromSyncBody(result.body, result.etag);
    const changes = writeCache(cache);
    recordSyncHealth({ ok: true, changed: true });
    return { ok: true, rules: cache.rules.length, fetchedAt: cache.fetchedAt, changes };
  } catch (err) {
    // Record the failure so a manual sync that can't reach the server counts
    // toward consecutiveFailures too (the CLI surfaces the reason to the user,
    // so no extra hook-debug log here). Never fail open — cache is untouched.
    const msg = err instanceof Error ? err.message : String(err);
    recordSyncHealth({ ok: false, error: msg });
    return { ok: false, reason: msg };
  }
}

/**
 * Return info about the current rules cache (last fetch time, rule count,
 * cloud-pushed runtime flags). Used by `node9 policy status` and the daemon
 * HUD to show admins/users whether their workspace has any active policy
 * overrides in effect.
 */
export function getCloudSyncStatus():
  | { cached: false }
  | {
      cached: true;
      rules: number;
      fetchedAt: string;
      panicMode?: boolean;
      shadowMode?: boolean;
      workspaceId?: string;
      syncIntervalHours?: number;
    } {
  try {
    const raw = JSON.parse(fs.readFileSync(rulesCacheFile(), 'utf-8')) as Record<string, unknown>;
    if (!Array.isArray(raw.rules) || typeof raw.fetchedAt !== 'string') return { cached: false };
    return {
      cached: true,
      rules: (raw.rules as unknown[]).length,
      fetchedAt: raw.fetchedAt,
      panicMode: typeof raw.panicMode === 'boolean' ? raw.panicMode : undefined,
      shadowMode: typeof raw.shadowMode === 'boolean' ? raw.shadowMode : undefined,
      workspaceId: typeof raw.workspaceId === 'string' ? raw.workspaceId : undefined,
      syncIntervalHours:
        typeof raw.syncIntervalHours === 'number' ? raw.syncIntervalHours : undefined,
    };
  } catch {
    return { cached: false };
  }
}

/**
 * Return the raw rules array from the cache, or null if not available.
 */
export function getCloudRules(): unknown[] | null {
  try {
    const raw = JSON.parse(fs.readFileSync(rulesCacheFile(), 'utf-8')) as Record<string, unknown>;
    return Array.isArray(raw.rules) ? (raw.rules as unknown[]) : null;
  } catch {
    return null;
  }
}

/**
 * Start the background cloud-policy sync loop.
 * Called once by startDaemon(). Timer is unref'd so it doesn't prevent process exit.
 */
export const triggerSyncNow = createSyncTrigger(syncOnce);

export function startCloudSync(): void {
  // Self-rescheduling: re-resolve the interval after every sync so a changed
  // cloud cadence (pushed on the last sync) takes effect on the next cycle, not
  // only on daemon restart. The cloud value wins over local config.
  const scheduleNext = (ms: number): void => {
    const t = setTimeout(() => {
      // syncOnce handles its own errors; reschedule regardless so the loop
      // never dies on a transient failure.
      void triggerSyncNow(false)
        .catch(() => {})
        .finally(() => scheduleNext(effectiveSyncIntervalMs()));
    }, ms);
    t.unref();
  };

  // First sync 30 s after boot (avoids slowing daemon boot), then on the interval.
  scheduleNext(30_000);
}

// Local-broadcast cadence for forensic findings. Decoupled from the SaaS
// sync interval (hourly) so the monitor's RISK panel updates within ~30 s
// of a finding instead of waiting a full hour. The two paths use separate
// state: this timer maintains in-memory file offsets via tickForensicBroadcast,
// while the SaaS path advances the persistent watermark via tickScanWatcher.
const FORENSIC_BROADCAST_INTERVAL_MS = 30_000;
const FORENSIC_INITIAL_DELAY_MS = 5_000;

// Per-process in-memory offsets, keyed by JSONL file path. Reset on daemon
// restart — first tick after start initializes each file's offset to its
// current EOF, so historical findings are not re-broadcast.
const forensicBroadcastOffsets = new Map<string, number>();

/**
 * Start the local-broadcast loop for forensic findings.
 * Called once by startDaemon(). Timer is unref'd so it doesn't prevent
 * process exit. Errors inside the tick never propagate — the timer must
 * keep firing even if a single tick fails.
 */
export function startForensicBroadcast(): void {
  const tick = async () => {
    try {
      const findings = await tickForensicBroadcast(forensicBroadcastOffsets);
      for (const f of findings) broadcastForensic(f);
    } catch (err) {
      // Never break the timer loop — the next tick re-attempts. But do
      // record the failure in hook-debug.log so pathological JSONL parse
      // errors / fs problems are diagnosable. Mirrors the pattern in
      // src/cli/commands/log.ts.
      const msg = err instanceof Error ? err.message : String(err);
      appendToLog(HOOK_DEBUG_LOG, {
        ts: new Date().toISOString(),
        kind: 'forensic-broadcast-error',
        error: msg,
      });
    }
  };

  const initial = setTimeout(() => void tick(), FORENSIC_INITIAL_DELAY_MS);
  initial.unref();

  const recurring = setInterval(() => void tick(), FORENSIC_BROADCAST_INTERVAL_MS);
  recurring.unref();
}
