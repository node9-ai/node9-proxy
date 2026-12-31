// src/daemon/audit-shipper.ts
//
// The outbox shipper ("the mailman"). The local audit.log is the durable
// outbox — every decision row is written there first (fast, offline-safe).
// This module delivers those rows to the SaaS in batches, advancing an
// acknowledged watermark only after a 200. The batch endpoint dedups on each
// row's `eid`, so delivery is at-least-once + idempotent = exactly-once
// effect: re-sending any chunk is always safe.
//
// This replaces the old decision-time POSTs (fire-and-forget on block paths
// — killed by process.exit before the fetch completed — and an awaited POST
// on the allow path that taxed every tool call with a network round-trip).
//
// Modeled on daemon/scan-watermark.ts: tick → read after watermark → push →
// persist position.
import fs from 'fs';
import path from 'path';
import os from 'os';
import crypto from 'crypto';
import {
  LOCAL_AUDIT_LOG,
  HOOK_DEBUG_LOG,
  appendToLog,
  truncateAuditPreview,
} from '../audit/index.js';
import { CHANNELS, type Channel, type DecidedBy } from '../auth/decision-record.js';
import type { CanaryKind } from '../canary/registry.js';

const DECIDED_BY_VALUES: ReadonlySet<string> = new Set<DecidedBy>([
  'person',
  'timer',
  'cloud',
  'policy',
  'abandoned',
]);
import { getConfig } from '../config/index.js';
import { MAX_TURN } from '../audit/session-turn.js';
import { RAN_AFTER_FLAG, validRefEids } from '../blocked-calls.js';
import { readCredentials } from './sync.js';
import { shipEvidenceOnce } from './evidence-shipper.js';
import { noteReadOutside } from './reads-outside.js';
import { cloudDlpSample } from '../audit/cloud-sample.js';
import { MAX_PROJECT_ROOT } from '../audit/read-outside.js';
import { maskArgsForCloud, validateApiUrl } from '../auth/cloud.js';
import {
  maskPersonalData,
  MAX_FACT_TEXT,
  MAX_OUT_FACTS,
  MAX_RISK_FACTS,
  OUT_KINDS,
  RISK_CATEGORIES,
  type OutFact,
  type OutKind,
  type RiskCategory,
  type RiskFact,
} from '@node9/policy-engine';

export const AUDIT_SHIP_WATERMARK = path.join(os.homedir(), '.node9', 'audit-ship.json');

const DEFAULT_INTERVAL_MS = 20_000;
const MAX_BATCH = 500; // mirror of the SaaS Zod cap
const MAX_CHUNK_BYTES = 4 * 1024 * 1024; // bound per-tick memory on big backlogs
const MAX_CHUNKS_PER_TICK = 10;
const FETCH_TIMEOUT_MS = 10_000;

/**
 * Rows the SaaS must NOT receive:
 * - 'ignored' — read/grep/glob noise; deliberately never synced (pre-shipper
 *   behavior, keeps cloud volume sane).
 *
 * Rows whose decision had a pending /intercept entry need linkage, not a
 * blanket skip: the SaaS already holds a BE-origin AuditLog row for that
 * request — true whichever racer decided it (cloud, native popup, terminal).
 * The linkage key is cloudRequestId:
 * - row HAS cloudRequestId  → ship it; the BE ENRICHES its origin row (sets
 *   clientEventId) instead of inserting — exact count, no duplicate.
 * - 'cloud' row WITHOUT it  → legacy/pre-wire row; unlinkable, skip to avoid
 *   double-counting the BE-origin row.
 */
// - 'memory-redirect' (node9Firewall#536, redirect design R5): a memory write
//   handed back to the agent. The call did not run and its row says `deny`,
//   so the dashboard, which counts every stop as a block, would count one
//   block per note. It stays in the local log (`node9 report` lists it)
//   until the dashboard has a count of its own for it.
//
// 'exposure-source' (a read of outside content, beside the call's own allow
// row) IS sent: a call held after it names it by eid, and the dashboard says
// where the text came from. The server keeps these rows out of its counts.
const SKIP_CHECKED_BY = new Set(['ignored', 'memory-redirect']);

/** A catalog check id as the SaaS schema accepts it (`group.name`). */
const CHECK_ID_RE =
  /^(commands|data|network|files|behavior|loading|actions|packs)\.[a-z0-9][a-z0-9.-]*$/;
const CANARY_KINDS: ReadonlySet<string> = new Set<CanaryKind>([
  'aws-profile',
  'env-file',
  'ssh-key',
]);

/**
 * Fields a server may predate, newest group first. The SaaS schema is strict:
 * an unknown key answers 400 to the whole batch. On a 400 the shipper strips
 * one group and resends, newest first, so a server that knows the OWASP
 * fields and not the facts loses the facts alone, and no server ever loses
 * the rows.
 */
const STRIPPABLE_FIELD_GROUPS = [
  // The repository the call ran in (cases-session-stage2 design, change 7).
  ['projectRoot'],
  // The outcome of a flagged call (cases-session-stage2 design, change 5).
  ['refEids', 'tracksRun'],
  // The turn a call belongs to (cases-session-stage2 design, change 3).
  ['turn'],
  // The call's facts (cases-session-stage2 design, change 1).
  ['facts', 'out', 'risk'],
  // The OWASP report fields (node9Firewall#320).
  ['checkId', 'canary', 'canaryKind'],
] as const;

/** Per group: when a server last answered 400 to it and took the batch
 *  without it. The shipper leaves the group out for OWASP_FIELDS_RETRY_MS,
 *  then tries again, so a daemon that keeps running past the server deploy
 *  starts sending it within the hour instead of at its next restart. */
const groupRejectedAt: Array<number | null> = STRIPPABLE_FIELD_GROUPS.map(() => null);
export const OWASP_FIELDS_RETRY_MS = 60 * 60 * 1000;

/** Test seam. */
export function _resetOwaspWireFields(): void {
  groupRejectedAt.fill(null);
}

/** Fields a row cannot lose and stay true: a `ran-after-flag` record without
 *  its `refEids` would land as one more allowed call. Such a row leaves the
 *  batch with the field. */
const ROW_DEFINING_FIELDS: ReadonlySet<string> = new Set(['refEids']);

function withoutFields(rows: WireRow[], fields: readonly string[]): WireRow[] {
  const drop = fields.filter((k) => ROW_DEFINING_FIELDS.has(k));
  if (drop.length > 0)
    rows = rows.filter((r) => !drop.some((k) => k in (r as unknown as Record<string, unknown>)));
  return rows.map((r) => {
    const out = { ...r } as Record<string, unknown>;
    for (const k of fields) delete out[k];
    return out as unknown as WireRow;
  });
}

function hasFields(rows: WireRow[], fields: readonly string[]): boolean {
  return rows.some((r) => fields.some((k) => k in r));
}

const OUT_KIND_SET: ReadonlySet<string> = new Set(OUT_KINDS);
const RISK_CATEGORY_SET: ReadonlySet<string> = new Set(RISK_CATEGORIES);

/** The `out` facts as written, bounded; null when none is well formed. */
function outFactsOf(v: unknown): WireRow['out'] | null {
  if (!Array.isArray(v)) return null;
  const out: NonNullable<WireRow['out']> = [];
  for (const o of v.slice(0, MAX_OUT_FACTS)) {
    const k = (o as { k?: unknown })?.k;
    const t = (o as { t?: unknown })?.t;
    if (typeof k !== 'string' || !OUT_KIND_SET.has(k)) continue;
    if (typeof t !== 'string' || !t || t.length > MAX_FACT_TEXT) continue;
    out.push({ k: k as OutKind, t });
  }
  return out.length > 0 ? out : null;
}

/** The `risk` facts as written, bounded; null when none is well formed. */
function riskFactsOf(v: unknown): WireRow['risk'] | null {
  if (!Array.isArray(v)) return null;
  const out: NonNullable<WireRow['risk']> = [];
  for (const o of v.slice(0, MAX_RISK_FACTS)) {
    const c = (o as { c?: unknown })?.c;
    const r = (o as { r?: unknown })?.r;
    if (typeof c !== 'string' || !RISK_CATEGORY_SET.has(c)) continue;
    const resource = typeof r === 'string' && r && r.length <= MAX_FACT_TEXT ? r : undefined;
    out.push({ c: c as RiskCategory, ...(resource && { r: resource }) });
  }
  return out.length > 0 ? out : null;
}

/** The facts of a row that carries the marker: the marker, then only the
 *  well-formed entries of the closed vocabulary. */
function factWireFields(parsed: Record<string, unknown>): Pick<WireRow, 'facts' | 'out' | 'risk'> {
  if (parsed.facts !== 1) return {};
  const out = outFactsOf(parsed.out);
  const risk = riskFactsOf(parsed.risk);
  return { facts: 1, ...(out && { out }), ...(risk && { risk }) };
}

/** The row's repository root when it is its working folder or an ancestor
 *  of it, segment by segment; anything else never leaves the machine. */
function projectRootOf(parsed: Record<string, unknown>): string | null {
  const root = parsed.projectRoot;
  const dir = parsed.workingDir;
  if (typeof root !== 'string' || typeof dir !== 'string') return null;
  if (!root || root.length > MAX_PROJECT_ROOT) return null;
  const segs = (p: string) => p.split(/[\\/]+/).filter(Boolean);
  const r = segs(root);
  const d = segs(dir);
  return r.length > 0 && r.length <= d.length && r.every((x, i) => x === d[i]) ? root : null;
}

/** fw#318 2b: the exposure counts as written, or null when malformed. */
function exposureOf(v: unknown): WireRow['exposure'] | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as { kind?: unknown; destinations?: unknown };
  if (o.kind !== 'source' && o.kind !== 'logged') return null;
  const n =
    typeof o.destinations === 'number' && Number.isFinite(o.destinations) ? o.destinations : 0;
  return { kind: o.kind, destinations: Math.max(0, Math.min(1000, Math.floor(n))) };
}

export interface Watermark {
  /** Identity of the log file the offset belongs to — guards rotation. */
  fileSig: string;
  /** Byte offset of the first UNSHIPPED byte. */
  offset: number;
  lastEid?: string;
  updatedAt: string;
}

/** Wire row for POST /audit/batch — field names mirror the local logbook. */
export interface WireRow {
  eid: string;
  ts: string;
  tool: string;
  args?: Record<string, unknown>;
  argsHash?: string;
  /** Redacted display string for hash-mode rows (see buildArgsPreview). */
  argsPreview?: string;
  decision: 'allow' | 'deny';
  checkedBy?: string;
  ruleName?: string;
  agent?: string;
  mcpServer?: string;
  sessionId?: string;
  dlpPattern?: string;
  dlpSample?: string;
  /** OWASP report (node9Firewall#320): the catalog check the row counts
   *  against. A decoy hit ships as `canary` + `canaryKind` only; the decoy's
   *  id, path, hash and view never leave the machine. The SaaS schema is
   *  `.strict()`, so these three are stripped and resent once on a 400 from
   *  an older server (see shipOnce) instead of wedging the shipper. Parity:
   *  src/__tests__/wire-schema-parity.spec.ts. */
  checkId?: string;
  canary?: true;
  canaryKind?: CanaryKind;
  /** Linkage to the BE-origin AuditLog row written at /intercept time —
   *  the BE enriches that row instead of inserting a duplicate. */
  cloudRequestId?: string;
  /** Context — where the action ran (event-detail Context block). */
  workingDir?: string;
  platform?: string;
  shellType?: string;
  /** Phase B — rich per-event detail for batch-only rows: touched file path,
   *  loop magnitude, and the session transcript pointer. */
  editFilePath?: string;
  loopCount?: number;
  transcriptPath?: string;
  /** Phase D2 — taint provenance on taint-based block rows (causal edge). */
  taintFromEid?: string;
  taintSource?: string;
  /** fw#318 2b — exposure rows (counts only) and the read-to-send edge. */
  exposure?: { kind: 'source' | 'logged'; destinations: number };
  exposureFromEid?: string;
  /** Approval cards: who decided an approval, and where (DecisionRecord). */
  decidedBy?: DecidedBy;
  channel?: Channel;
  /** The call's facts, computed at the gate (policy-engine facts.ts): `facts`
   *  marks a row whose facts were computed, `out` is what the call sends off
   *  the machine, `risk` its risky shape. Stripped and resent once on a 400
   *  from an older server (STRIPPABLE_FIELD_GROUPS). */
  facts?: 1;
  out?: OutFact[];
  risk?: RiskFact[];
  /** How many prompts the session had received when the call was made
   *  (audit/session-turn.ts). A number only; no prompt text is recorded. */
  turn?: number;
  /** On a `ran-after-flag` record (blocked-calls.ts): the flagged rows of the
   *  call that ran. The cloud merges the record into them and stores no row
   *  of its own; a server that predates the field never receives the record. */
  refEids?: string[];
  /** On a flagged row: the hook tracks the call to its run, so a missing
   *  `ran-after-flag` record means it did not complete. */
  tracksRun?: 1;
  /** The git repository the call ran in (audit/read-outside.ts
   *  findProjectRoot): workingDir or one of its ancestors. */
  projectRoot?: string;
}

/** Identity of the log file, so a rotated/recreated log resets the offset
 *  (re-shipping is safe: the SaaS dedups on eid). Hashes the FIRST LINE
 *  only — appends never change it, a new file's first row always does.
 *  (Hashing a fixed byte-count would be unstable while the first line is
 *  shorter than the window: the next append would shift the hash.) */
export function fileSignature(filePath: string): string {
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(512);
    const read = fs.readSync(fd, buf, 0, 512, 0);
    const slice = buf.subarray(0, read);
    const nl = slice.indexOf(0x0a);
    const firstLine = nl === -1 ? slice : slice.subarray(0, nl);
    return crypto.createHash('sha256').update(firstLine).digest('hex').slice(0, 16);
  } finally {
    fs.closeSync(fd);
  }
}

export function readWatermark(watermarkPath: string): Watermark | null {
  try {
    const raw = JSON.parse(fs.readFileSync(watermarkPath, 'utf-8')) as Watermark;
    if (typeof raw.fileSig === 'string' && typeof raw.offset === 'number' && raw.offset >= 0)
      return raw;
  } catch {}
  return null;
}

export function writeWatermark(watermarkPath: string, wm: Watermark): void {
  // tmp + rename: a crash mid-write must never corrupt the position.
  const tmp = `${watermarkPath}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(wm));
  fs.renameSync(tmp, watermarkPath);
}

/**
 * Parse a chunk of the logbook into wire rows.
 * - Complete lines only — a partially-written tail line stays for next tick.
 * - Skips rows without an eid (pre-shipper history), testRun rows, and the
 *   SKIP_CHECKED_BY families.
 * Returns the rows plus the byte length actually consumed (offset delta).
 */
export function buildWireRows(chunk: Buffer): { rows: WireRow[]; consumed: number } {
  const lastNl = chunk.lastIndexOf(0x0a); // '\n'
  if (lastNl === -1) return { rows: [], consumed: 0 };
  const complete = chunk.subarray(0, lastNl + 1);
  const rows: WireRow[] = [];
  for (const line of complete.toString('utf-8').split('\n')) {
    if (!line.trim()) continue;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(line) as Record<string, unknown>;
    } catch {
      continue; // torn/corrupt line — skip, never wedge the shipper
    }
    // A read outside the project (stage 2, change 6) rides the heartbeat,
    // never the batch: the post-hook row that carries it has no eid and is
    // skipped just below.
    if (typeof parsed.readOutside === 'string')
      noteReadOutside(parsed.sessionId, parsed.readOutside);
    if (typeof parsed.eid !== 'string' || parsed.eid.length < 8) continue;
    if (typeof parsed.tool !== 'string' || !parsed.tool) continue;
    if (parsed.decision !== 'allow' && parsed.decision !== 'deny') continue;
    // No ts = malformed row; skipping beats fabricating an event time.
    if (typeof parsed.ts !== 'string') continue;
    if (parsed.testRun === true) continue;
    const checkedBy = typeof parsed.checkedBy === 'string' ? parsed.checkedBy : undefined;
    if (checkedBy && SKIP_CHECKED_BY.has(checkedBy)) continue;
    const cloudRequestId =
      typeof parsed.cloudRequestId === 'string' ? parsed.cloudRequestId : undefined;
    // Cloud-resolved row without a linkage key: the BE-origin row is the
    // record; shipping an unlinkable copy would double-count it.
    if (checkedBy === 'cloud' && !cloudRequestId) continue;
    // A flagged call's outcome names its flagged rows or is not shipped: on
    // its own it would read as one more allowed call.
    const refEids = validRefEids(parsed.refEids);
    if (checkedBy === RAN_AFTER_FLAG && refEids.length === 0) continue;
    const projectRoot = projectRootOf(parsed);
    // A sensitive path goes out shortened; rows queued by older versions too.
    const dlpSample = cloudDlpSample(
      typeof parsed.dlpPattern === 'string' ? parsed.dlpPattern : undefined,
      typeof parsed.dlpSample === 'string' ? parsed.dlpSample : undefined
    );
    rows.push({
      eid: parsed.eid,
      ts: parsed.ts,
      tool: parsed.tool,
      // Masked again on the way out (fw#318 review P1): rows written before
      // the audit writer masked personal data are still in the log.
      ...(parsed.args && typeof parsed.args === 'object'
        ? { args: maskArgsForCloud(parsed.args) as Record<string, unknown> }
        : {}),
      ...(typeof parsed.argsHash === 'string' ? { argsHash: parsed.argsHash } : {}),
      // Repair previews already queued by versions that counted code points.
      ...(typeof parsed.argsPreview === 'string'
        ? { argsPreview: truncateAuditPreview(maskPersonalData(parsed.argsPreview)) }
        : {}),
      decision: parsed.decision,
      ...(checkedBy ? { checkedBy } : {}),
      ...(typeof parsed.ruleName === 'string' ? { ruleName: parsed.ruleName } : {}),
      ...(typeof parsed.agent === 'string' ? { agent: parsed.agent } : {}),
      ...(typeof parsed.mcpServer === 'string' ? { mcpServer: parsed.mcpServer } : {}),
      ...(typeof parsed.sessionId === 'string' ? { sessionId: parsed.sessionId } : {}),
      ...(typeof parsed.dlpPattern === 'string' ? { dlpPattern: parsed.dlpPattern } : {}),
      ...(dlpSample ? { dlpSample } : {}),
      // The facts: the marker, then only well-formed entries of the closed
      // vocabulary (the ingest rejects the whole batch for anything else).
      ...factWireFields(parsed),
      ...(typeof parsed.turn === 'number' &&
      Number.isInteger(parsed.turn) &&
      parsed.turn >= 1 &&
      parsed.turn <= MAX_TURN
        ? { turn: parsed.turn }
        : {}),
      ...(cloudRequestId ? { cloudRequestId } : {}),
      ...(checkedBy === RAN_AFTER_FLAG ? { refEids } : {}),
      ...(parsed.tracksRun === 1 && checkedBy !== RAN_AFTER_FLAG ? { tracksRun: 1 as const } : {}),
      ...(typeof parsed.workingDir === 'string' ? { workingDir: parsed.workingDir } : {}),
      ...(projectRoot ? { projectRoot } : {}),
      ...(typeof parsed.platform === 'string' ? { platform: parsed.platform } : {}),
      ...(typeof parsed.shellType === 'string' ? { shellType: parsed.shellType } : {}),
      // Phase B — rich detail; forwarded only when the writer recorded it
      // (older audit.log rows simply omit them).
      ...(typeof parsed.editFilePath === 'string' ? { editFilePath: parsed.editFilePath } : {}),
      ...(typeof parsed.loopCount === 'number' ? { loopCount: parsed.loopCount } : {}),
      ...(typeof parsed.transcriptPath === 'string'
        ? { transcriptPath: parsed.transcriptPath }
        : {}),
      ...(typeof parsed.taintFromEid === 'string' ? { taintFromEid: parsed.taintFromEid } : {}),
      ...(typeof parsed.taintSource === 'string' ? { taintSource: parsed.taintSource } : {}),
      ...(exposureOf(parsed.exposure) ? { exposure: exposureOf(parsed.exposure)! } : {}),
      ...(typeof parsed.exposureFromEid === 'string'
        ? { exposureFromEid: parsed.exposureFromEid }
        : {}),
      // Approval cards. Only the known values: the ingest's schema is a
      // closed vocabulary and rejects the whole batch for anything else.
      ...(typeof parsed.decidedBy === 'string' && DECIDED_BY_VALUES.has(parsed.decidedBy)
        ? { decidedBy: parsed.decidedBy as DecidedBy }
        : {}),
      ...(typeof parsed.channel === 'string' &&
      (CHANNELS as readonly string[]).includes(parsed.channel)
        ? { channel: parsed.channel as Channel }
        : {}),
      // OWASP report: the check id, only when it is a catalog id the strict
      // schema accepts; a decoy hit as flag and kind, nothing that locates it.
      ...(typeof parsed.checkId === 'string' &&
      parsed.checkId.length <= 64 &&
      CHECK_ID_RE.test(parsed.checkId)
        ? { checkId: parsed.checkId }
        : {}),
      ...(typeof parsed.canaryId === 'string' && parsed.canaryId
        ? {
            canary: true as const,
            ...(typeof parsed.canaryKind === 'string' && CANARY_KINDS.has(parsed.canaryKind)
              ? { canaryKind: parsed.canaryKind as CanaryKind }
              : {}),
          }
        : {}),
    });
  }
  return { rows, consumed: lastNl + 1 };
}

/**
 * Resolve the batch-ingest endpoint from a credentials apiUrl.
 *
 * REGRESSION GUARD: the shipper gets creds from sync.ts readCredentials(),
 * which rewrites the stored base URL to its OWN route (`…/intercept` →
 * `…/intercept/policies/sync`). The first release naively appended
 * `/audit/batch` to that and 404'd on every tick — silently, forever
 * (found live, not by tests: every unit test injected deps.creds).
 * Normalize here so the endpoint is correct from EITHER URL shape.
 */
export function buildBatchEndpoint(rawApiUrl: string): string | null {
  const validated = validateApiUrl(rawApiUrl);
  if (!validated) return null;
  const base = validated
    .toString()
    .replace(/\/$/, '')
    .replace(/\/policies\/sync$/, '');
  return `${base}/audit/batch`;
}

export interface ShipDeps {
  auditLogPath?: string;
  watermarkPath?: string;
  fetchImpl?: typeof fetch;
  /** Injected for tests; production reads the merged config. */
  cloudEnabled?: boolean;
  creds?: { apiKey: string; apiUrl: string } | null;
  /** Injected for tests: the clock the OWASP-field retry window reads. */
  now?: () => number;
}

export interface ShipResult {
  status: 'shipped' | 'idle' | 'disabled' | 'no-creds' | 'error';
  shipped: number;
}

/** One shipping pass: drain up to MAX_CHUNKS_PER_TICK chunks of the backlog. */
export async function shipOnce(deps: ShipDeps = {}): Promise<ShipResult> {
  const auditLogPath = deps.auditLogPath ?? LOCAL_AUDIT_LOG;
  const watermarkPath = deps.watermarkPath ?? AUDIT_SHIP_WATERMARK;
  const fetchImpl = deps.fetchImpl ?? fetch;
  const now = deps.now ?? Date.now;

  let cloudEnabled = deps.cloudEnabled;
  if (cloudEnabled === undefined) {
    try {
      const settings = getConfig().settings;
      // One rule, no surprises: ship everything when logged in + cloud
      // enabled (+ shipper not explicitly disabled), nothing otherwise.
      cloudEnabled = settings.shipper.enabled !== false && settings.approvers.cloud;
    } catch {
      cloudEnabled = false;
    }
  }
  if (!cloudEnabled) return { status: 'disabled', shipped: 0 };

  const creds = deps.creds !== undefined ? deps.creds : readCredentials();
  if (!creds?.apiKey) return { status: 'no-creds', shipped: 0 };
  const endpoint = buildBatchEndpoint(creds.apiUrl);
  if (!endpoint) return { status: 'no-creds', shipped: 0 };

  if (!fs.existsSync(auditLogPath)) return { status: 'idle', shipped: 0 };

  let shipped = 0;
  try {
    for (let chunkN = 0; chunkN < MAX_CHUNKS_PER_TICK; chunkN++) {
      const size = fs.statSync(auditLogPath).size;
      if (size === 0) break;
      const sig = fileSignature(auditLogPath);
      const wm = readWatermark(watermarkPath);
      // Rotation / truncation / first run → start from 0. Re-shipping old
      // rows is safe (eid dedup); losing position is not.
      const offset = wm && wm.fileSig === sig && wm.offset <= size ? wm.offset : 0;
      if (offset >= size) break; // caught up

      const toRead = Math.min(size - offset, MAX_CHUNK_BYTES);
      const buf = Buffer.alloc(toRead);
      const fd = fs.openSync(auditLogPath, 'r');
      let read: number;
      try {
        read = fs.readSync(fd, buf, 0, toRead, offset);
      } finally {
        fs.closeSync(fd);
      }
      const { rows, consumed } = buildWireRows(buf.subarray(0, read));
      if (consumed === 0) break; // partial line only — wait for the writer

      // Ship in <=MAX_BATCH sub-batches. Any failure aborts the tick WITHOUT
      // advancing the watermark — the whole chunk re-ships next tick and the
      // SaaS dedups what already landed.
      for (let i = 0; i < rows.length; i += MAX_BATCH) {
        const slice = rows.slice(i, i + MAX_BATCH);
        let batch = slice;
        STRIPPABLE_FIELD_GROUPS.forEach((fields, g) => {
          const at = groupRejectedAt[g];
          if (at !== null && now() - at < OWASP_FIELDS_RETRY_MS)
            batch = withoutFields(batch, fields);
        });
        const post = async (body: WireRow[]): Promise<Response> => {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
          try {
            return await fetchImpl(endpoint, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${creds.apiKey}`,
              },
              body: JSON.stringify({ rows: body }),
              signal: controller.signal,
            });
          } finally {
            clearTimeout(timer);
          }
        };
        let res = await post(batch);
        // A strict server that predates a field group answers 400 to the
        // whole batch. Resend once per group without it, newest group first;
        // when a resend lands, the server predates every group stripped to
        // get there, so those are left out for the retry window.
        const stripped: number[] = [];
        for (let g = 0; g < STRIPPABLE_FIELD_GROUPS.length && res.status === 400; g++) {
          const fields = STRIPPABLE_FIELD_GROUPS[g];
          if (!hasFields(batch, fields)) continue;
          batch = withoutFields(batch, fields);
          stripped.push(g);
          res = await post(batch);
        }
        if (res.ok) for (const g of stripped) groupRejectedAt[g] = now();
        if (!res.ok) throw new Error(`audit/batch HTTP ${res.status}`);
        shipped += batch.length;
      }

      writeWatermark(watermarkPath, {
        fileSig: sig,
        offset: offset + consumed,
        lastEid: rows.length > 0 ? rows[rows.length - 1].eid : wm?.lastEid,
        updatedAt: new Date().toISOString(),
      });

      if (consumed < toRead) break; // partial tail line — wait for the writer
      // consumed === toRead with zero rows = a full chunk of filtered noise
      // (e.g. an 'ignored' backlog) — keep draining within this tick rather
      // than degrading to one chunk per 20s. Bounded by MAX_CHUNKS_PER_TICK.
    }
  } catch (err) {
    // Network/SaaS failures are normal (offline, deploys) — log quietly and
    // retry next tick. The watermark guarantees nothing is skipped.
    try {
      appendToLog(HOOK_DEBUG_LOG, {
        ts: new Date().toISOString(),
        shipper: 'error',
        message: (err as Error).message,
      });
    } catch {}
    return { status: 'error', shipped };
  }

  return { status: shipped > 0 ? 'shipped' : 'idle', shipped };
}

/** Shipping lag for `node9 doctor` / `status`: bytes not yet acknowledged. */
export function shipLagBytes(
  auditLogPath: string = LOCAL_AUDIT_LOG,
  watermarkPath: string = AUDIT_SHIP_WATERMARK
): number | null {
  try {
    if (!fs.existsSync(auditLogPath)) return 0;
    const size = fs.statSync(auditLogPath).size;
    const wm = readWatermark(watermarkPath);
    if (!wm) return size;
    if (wm.fileSig !== fileSignature(auditLogPath)) return size; // rotated
    return Math.max(0, size - wm.offset);
  } catch {
    return null;
  }
}

let shipperStarted = false;

/** Start the periodic shipper inside the daemon (idempotent). */
export function startAuditShipper(): void {
  if (shipperStarted) return;
  shipperStarted = true;
  const intervalMs = (() => {
    try {
      const sec = getConfig().settings.shipper.intervalSeconds;
      return sec >= 5 ? sec * 1000 : DEFAULT_INTERVAL_MS;
    } catch {
      return DEFAULT_INTERVAL_MS;
    }
  })();
  // First pass shortly after boot (catch up a backlog), then steady ticks.
  // Evidence goes after the rows it belongs to.
  const pass = () => void shipOnce().then(() => shipEvidenceOnce());
  setTimeout(pass, 3_000);
  setInterval(pass, intervalMs);
}

/** Bounded, read-only sample of events eligible for the actual shipper. */
export function outboxBacklog(
  auditLogPath: string = LOCAL_AUDIT_LOG,
  watermarkPath: string = AUDIT_SHIP_WATERMARK,
  maxBytes = MAX_CHUNK_BYTES
): { outboxPending: number | null; outboxOldestAt: string | null; outboxTruncated: boolean } {
  try {
    // Open first and size the OPEN file (fstat), so the size and the bytes read come from the
    // same file even if the path is replaced in between (CodeQL js/file-system-race).
    const fd = fs.openSync(auditLogPath, 'r');
    let chunk: Buffer;
    let truncated: boolean;
    try {
      const size = fs.fstatSync(fd).size;
      const wm = readWatermark(watermarkPath);
      const offset =
        wm && wm.fileSig === fileSignature(auditLogPath) && wm.offset <= size ? wm.offset : 0;
      const length = Math.min(size - offset, maxBytes);
      const buffer = Buffer.alloc(length);
      const read = fs.readSync(fd, buffer, 0, length, offset);
      chunk = buffer.subarray(0, read);
      truncated = size - offset > length;
    } finally {
      fs.closeSync(fd);
    }
    const { rows } = buildWireRows(chunk);
    const oldest = rows.reduce((old, row) => {
      const time = Date.parse(row.ts);
      return Number.isFinite(time) ? Math.min(old, time) : old;
    }, Infinity);
    return {
      outboxPending: rows.length,
      outboxOldestAt: Number.isFinite(oldest) ? new Date(oldest).toISOString() : null,
      outboxTruncated: truncated,
    };
  } catch (error) {
    return {
      outboxPending: (error as NodeJS.ErrnoException).code === 'ENOENT' ? 0 : null,
      outboxOldestAt: null,
      outboxTruncated: false,
    };
  }
}
