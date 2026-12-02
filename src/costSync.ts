// src/costSync.ts
// Background cost sync: reads Claude Code session data and posts daily cost
// summaries to the Node9 backend every 10 minutes.
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { buildCostLedger, writeCostLedger } from './cost-ledger';
import { getCredentials } from './config';
import { HOOK_DEBUG_LOG } from './audit';

const SYNC_INTERVAL_MS = 10 * 60 * 1000;
/** The first run waits until the daemon has bound its port and answered the
 *  takeover handshake: a full-history parse is synchronous (tens of seconds on
 *  a heavy machine) and, run at startup, it blocked the event loop long enough
 *  that a refresh after an upgrade gave up and left the old daemon running. */
export const FIRST_RUN_DELAY_MS = 60 * 1000;
/** Files written while a sync was collecting are read again next time. */
const SINCE_OVERLAP_MS = 5 * 60 * 1000;

// Pricing now lives in src/pricing/litellm.ts — fetched from the
// LiteLLM community-maintained JSON with a bundled fallback. Stops the
// "your numbers are wrong" complaints when Anthropic / OpenAI / Google
// ship a new model.
import { ensurePricingLoaded, pricingFor, normalizeModel } from './pricing/litellm.js';
// Codex + Gemini cost sources. Import only types back from this module, so
// there is no runtime circular dependency. See doc/cost-multi-agent-sources.md.
import { codexSource } from './cost-codex.js';
import { geminiSource } from './cost-gemini.js';
import { copilotSource } from './cost-copilot.js';
import { cursorSource } from './cost-cursor.js';
import { listSessionFiles } from './session-files.js';
import { safeMessage } from './utils/safe-text';

type DailyEntry = {
  date: string;
  model: string;
  /** Project working directory the session ran in. Optional for back-compat with older BE. */
  workingDir?: string;
  /** Agent session id (the JSONL filename stem). Empty for older BE / unknown. */
  runId?: string;
  costUSD: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
};

/**
 * Claude Code stores per-project sessions under
 * `~/.claude/projects/<encoded-cwd>/<session>.jsonl`, where `<encoded-cwd>`
 * is the absolute path with `/` replaced by `-` (e.g. `/home/nadav/node9` →
 * `-home-nadav-node9`). The decoding is lossy when a real path component
 * contains `-`, so we treat this as a hint only — the per-row `cwd` field
 * inside the JSONL (when present) is the authoritative source.
 */
export function decodeProjectDirName(dirName: string): string {
  return dirName.replace(/-/g, '/');
}

export function parseJSONLFile(
  filePath: string,
  fallbackWorkingDir: string
): Map<string, DailyEntry> {
  // Claude Code's JSONL filename IS the session_id (UUID). Stamp every
  // emitted DailyEntry with it so the BE can produce per-session
  // tokens + cost via `WHERE runId = X`.
  const runId = path.basename(filePath, '.jsonl');
  let content: string;
  try {
    content = fs.readFileSync(filePath, 'utf8');
  } catch {
    return new Map();
  }

  const daily = new Map<string, DailyEntry>();

  for (const line of content.split('\n')) {
    if (!line.trim()) continue;
    let row: Record<string, unknown>;
    try {
      row = JSON.parse(line) as Record<string, unknown>;
    } catch {
      continue;
    }

    if (row['type'] !== 'assistant') continue;
    const msg = row['message'] as Record<string, unknown> | undefined;
    if (!msg?.['usage'] || typeof msg['model'] !== 'string') continue;

    const usage = msg['usage'] as Record<string, unknown>;
    const model = msg['model'] as string;
    const timestamp = row['timestamp'];
    if (typeof timestamp !== 'string' || timestamp.length < 10) continue;

    const date = timestamp.slice(0, 10);
    const p = pricingFor(model);
    if (!p) continue;

    const inp = Number(usage['input_tokens'] ?? 0);
    const out = Number(usage['output_tokens'] ?? 0);
    const cw = Number(usage['cache_creation_input_tokens'] ?? 0);
    const cr = Number(usage['cache_read_input_tokens'] ?? 0);
    const cost = inp * p[0] + out * p[1] + cw * p[2] + cr * p[3];

    // Authoritative: per-row `cwd` if present; otherwise the decoded dir name.
    const rowCwd = typeof row['cwd'] === 'string' ? (row['cwd'] as string) : null;
    const workingDir = rowCwd && rowCwd.startsWith('/') ? rowCwd : fallbackWorkingDir;

    const norm = normalizeModel(model);
    // Aggregate by date::model::workingDir::runId so each session gets
    // its own row. Daily totals still recover via SUM(...) GROUP BY date
    // on the BE; per-session totals via WHERE runId = X.
    const key = `${date}::${norm}::${workingDir}::${runId}`;
    const prev = daily.get(key);
    if (prev) {
      prev.costUSD += cost;
      prev.inputTokens += inp;
      prev.outputTokens += out;
      prev.cacheWriteTokens += cw;
      prev.cacheReadTokens += cr;
    } else {
      daily.set(key, {
        date,
        model: norm,
        workingDir,
        runId,
        costUSD: cost,
        inputTokens: inp,
        outputTokens: out,
        cacheWriteTokens: cw,
        cacheReadTokens: cr,
      });
    }
  }

  return daily;
}

export type { DailyEntry };

/**
 * Walk every Claude Code session JSONL under ~/.claude/projects, parse
 * cost+tokens via parseJSONLFile, and combine into DailyEntry[] keyed
 * by (date, model, workingDir, runId). Pure (read-only fs walk); no
 * network. Used by the periodic cost-sync POST and by the Ink
 * dashboard's HIGH LEVEL strip.
 *
 * Cost: O(total JSONL bytes). On a heavy 90-day install this can take
 * 1-5s. Callers should run async + cache the result.
 */
/**
 * Collect cost entries from ~/.claude/projects.
 *
 * @param sinceMs Optional epoch-ms cutoff. Files whose mtime is older are
 *   skipped entirely (cheap fs.statSync; saves the JSON.parse over hundreds
 *   of thousands of lines from years-old sessions). The dashboard passes
 *   `Date.now() - 60 days` so HIGH LEVEL's "since open" delta still has the
 *   recent-history baseline it needs without re-parsing the user's entire
 *   life on every mount. The cost-sync uploader path leaves it undefined to
 *   preserve "all history" semantics.
 */
// ── Cost sources (GAP-3) ────────────────────────────────────────────────────
// A CostSource yields normalized DailyEntry[] for one agent. Each source owns
// its own I/O (Claude walks a dir of JSONL; a future Codex source queries
// SQLite — see gap3-codex-cost-adapter.md), so the abstraction can't assume a
// "dir of .jsonl" shape. collectEntries() merges across all available sources.
export interface CostSource {
  id: string;
  /** True when this agent's data is present on disk (and any deps are usable). */
  available(): boolean;
  /** Normalized cost rows. `sinceMs` is an optional epoch-ms mtime cutoff. */
  collect(sinceMs?: number): DailyEntry[];
}

/** Stable per-entry key — must match parseJSONLFile's aggregation key. */
function entryKey(e: DailyEntry): string {
  return `${e.date}::${e.model}::${e.workingDir ?? ''}::${e.runId ?? ''}`;
}

// Claude Code source: walk ~/.claude/projects/<enc-cwd>/<session>.jsonl.
// This is the original collectEntries body, unchanged — behaviour-preserving.
export const claudeSource: CostSource = {
  id: 'claude',
  available(): boolean {
    return fs.existsSync(path.join(os.homedir(), '.claude', 'projects'));
  },
  collect(sinceMs?: number): DailyEntry[] {
    const projectsDir = path.join(os.homedir(), '.claude', 'projects');
    if (!fs.existsSync(projectsDir)) return [];

    const combined = new Map<string, DailyEntry>();

    let dirs: string[];
    try {
      dirs = fs.readdirSync(projectsDir);
    } catch {
      return [];
    }

    for (const dir of dirs) {
      const dirPath = path.join(projectsDir, dir);
      try {
        if (!fs.statSync(dirPath).isDirectory()) continue;
      } catch {
        continue;
      }

      let files: string[];
      try {
        // Recursive: sub-agent and workflow transcripts live below the top
        // level and were never counted. See src/session-files.ts.
        files = listSessionFiles(dirPath);
      } catch {
        continue;
      }

      const fallbackWorkingDir = decodeProjectDirName(dir);
      for (const file of files) {
        const filePath = path.join(dirPath, file);
        // mtime cutoff — skip files that are entirely older than the window.
        // Saves the read+JSON.parse cost on years-old session files. Even on
        // the SaaS-sync (full-history) path the cost is one stat per file,
        // negligible compared to the parse it skips.
        if (sinceMs !== undefined) {
          try {
            if (fs.statSync(filePath).mtimeMs < sinceMs) continue;
          } catch {
            continue;
          }
        }
        const entries = parseJSONLFile(filePath, fallbackWorkingDir);
        for (const [key, e] of entries) {
          const prev = combined.get(key);
          if (prev) {
            prev.costUSD += e.costUSD;
            prev.inputTokens += e.inputTokens;
            prev.outputTokens += e.outputTokens;
            prev.cacheWriteTokens += e.cacheWriteTokens;
            prev.cacheReadTokens += e.cacheReadTokens;
          } else {
            combined.set(key, { ...e });
          }
        }
      }
    }

    return [...combined.values()];
  },
};

// Registry of all cost sources. Each is consulted by collectEntries() when
// available(). Codex reads ~/.codex/log/codex-tui.log (see cost-codex.ts).
// The single upload registry. Must stay in parity with the agents the local
// dashboard reads (tui/dashboard/data.ts: claude, codex, gemini) plus copilot —
// a parity tripwire test guards against silent drift (the exact regression that
// hid Codex/Gemini/Copilot cost from the cloud Report). See
// doc/cost-multi-agent-sources.md Phase 4.
export const COST_SOURCES: CostSource[] = [
  claudeSource,
  codexSource,
  geminiSource,
  copilotSource,
  // Grok Build (Cursor): turns recorded by its `stop` hook (cost-cursor.ts).
  cursorSource,
];

/**
 * Collect cost entries across all available agents. Merges by
 * (date, model, workingDir, runId) so a future source can't accidentally
 * collide with another. For Claude-only this is byte-identical to the previous
 * single-source implementation. A throwing source is skipped, never fatal.
 */
export function collectEntries(sinceMs?: number): DailyEntry[] {
  const combined = new Map<string, DailyEntry>();
  for (const src of COST_SOURCES) {
    let rows: DailyEntry[];
    try {
      if (!src.available()) continue;
      rows = src.collect(sinceMs);
    } catch {
      continue; // one bad source must not sink the whole sync
    }
    for (const e of rows) {
      const key = entryKey(e);
      const prev = combined.get(key);
      if (prev) {
        prev.costUSD += e.costUSD;
        prev.inputTokens += e.inputTokens;
        prev.outputTokens += e.outputTokens;
        prev.cacheWriteTokens += e.cacheWriteTokens;
        prev.cacheReadTokens += e.cacheReadTokens;
      } else {
        combined.set(key, { ...e });
      }
    }
  }
  return [...combined.values()];
}

// The SaaS /cost-sync ingest caps each POST at 200 rows (abuse guard). A single
// machine's ALL-HISTORY cost across 4 agents easily exceeds that (Claude alone
// 200+), and collectEntries() returns Claude first — so one oversized POST
// silently drops every non-Claude agent past row 200, and they never land in
// CostEntry. Batch under the cap so every row is ingested across multiple
// POSTs (the SaaS upserts per row, so batches accumulate). Keep it < the cap.
// See doc/cost-multi-agent-sources.md.
export const COST_BATCH_SIZE = 200;

/** Split into chunks of at most `size`, preserving order, covering every item. */
export function chunk<T>(arr: T[], size: number): T[][] {
  if (size <= 0) return arr.length ? [arr] : [];
  const out: T[][] = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}

/**
 * POST cost entries to /cost-sync in batches of <= COST_BATCH_SIZE so none are
 * dropped by the SaaS's per-request cap. A failing batch is logged and does not
 * abort the rest. Exported for unit tests.
 */
export async function postCostBatches(
  apiUrl: string,
  apiKey: string,
  machineId: string,
  entries: DailyEntry[]
): Promise<number> {
  let failed = 0;
  for (const batch of chunk(entries, COST_BATCH_SIZE)) {
    try {
      const res = await fetch(`${apiUrl}/cost-sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
        body: JSON.stringify({ machineId, entries: batch }),
        signal: AbortSignal.timeout(15000),
      });
      if (!res.ok) {
        failed++;
        fs.appendFileSync(HOOK_DEBUG_LOG, `[cost-sync] HTTP ${res.status}\n`);
      } else {
        // Guard 2: the SaaS reports { received, stored }. If it stored fewer
        // rows than we sent, rows were dropped at ingest (e.g. a future cap) —
        // make that LOUD instead of silent. Tolerates an old SaaS with no
        // json()/stored field (treated as no shortfall). See
        // doc/cost-ingestion-fidelity.md.
        let stored: unknown;
        try {
          const respBody =
            typeof res.json === 'function'
              ? ((await res.json()) as { stored?: unknown } | null)
              : null;
          stored = respBody?.stored;
        } catch {
          // non-JSON / old SaaS — no shortfall info, nothing to log
        }
        if (typeof stored === 'number' && stored < batch.length) {
          failed++;
          debugLog(`[cost-sync] dropped ${batch.length - stored} of ${batch.length} rows\n`);
        }
      }
    } catch (err) {
      failed++;
      debugLog(`[cost-sync] ${safeMessage(err)}\n`);
    }
  }
  return failed;
}

/** Append to hook-debug.log, creating ~/.node9 first. A failed write must not abort the
 *  remaining batches: on a machine with no ~/.node9 the bare append threw ENOENT out of the
 *  batch loop's catch block. */
function debugLog(line: string): void {
  try {
    fs.mkdirSync(path.dirname(HOOK_DEBUG_LOG), { recursive: true });
    fs.appendFileSync(HOOK_DEBUG_LOG, line);
  } catch (err) {
    console.error(`[cost-sync] could not write ${HOOK_DEBUG_LOG}: ${safeMessage(err)}`);
  }
}

/**
 * The cost sync's state (`~/.node9/cost-sync-state.json`):
 *
 * - `watchFrom`: the start of the UTC day the daemon's cost sync first ran.
 *   Nothing dated before it is uploaded: the daemon reads forward only, the
 *   rule the watermark scanner follows (src/daemon/scan-watermark.ts). A day,
 *   not an instant: a cost row is an absolute total per (date, model, working
 *   dir, session), so a cut inside a day would overwrite an uploaded total
 *   with a partial one. History is uploaded only on request
 *   (`node9 scan --upload-history`).
 * - `account` / `syncedAt`: where the last complete upload stands. The next
 *   run reads only the session files written since (each such file whole; the
 *   cloud upserts each row, so its totals stay complete). Another account
 *   starts again from `watchFrom`.
 */
interface CostSyncState {
  watchFrom?: number;
  account?: string;
  syncedAt?: number;
}

function costSyncStatePath(): string {
  return path.join(os.homedir(), '.node9', 'cost-sync-state.json');
}

function accountOf(apiUrl: string, apiKey: string): string {
  return crypto.createHash('sha256').update(`${apiUrl}\n${apiKey}`).digest('hex').slice(0, 16);
}

function readCostSyncState(): CostSyncState {
  try {
    const raw = JSON.parse(fs.readFileSync(costSyncStatePath(), 'utf-8')) as Record<
      string,
      unknown
    >;
    // A time in the future (a clock set back) would skip files forever.
    const past = (v: unknown): number | undefined =>
      typeof v === 'number' && Number.isFinite(v) && v <= Date.now() ? v : undefined;
    return {
      watchFrom: past(raw.watchFrom),
      account: typeof raw.account === 'string' ? raw.account : undefined,
      syncedAt: past(raw.syncedAt),
    };
  } catch {
    return {};
  }
}

function writeCostSyncState(state: CostSyncState): void {
  try {
    fs.mkdirSync(path.dirname(costSyncStatePath()), { recursive: true });
    fs.writeFileSync(costSyncStatePath(), JSON.stringify(state) + '\n', { mode: 0o600 });
  } catch (err) {
    debugLog(`[cost-sync] could not record the sync: ${safeMessage(err)}\n`);
  }
}

/** The start of the UTC day of `ms`. */
function utcDayStart(ms: number): number {
  const d = new Date(ms);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
}

export async function syncCost(): Promise<void> {
  // Recorded on the first run, signed in or not: the day the daemon started
  // watching.
  const state = readCostSyncState();
  if (state.watchFrom === undefined) {
    state.watchFrom = utcDayStart(Date.now());
    writeCostSyncState(state);
  }
  const watchFrom = state.watchFrom;

  const creds = getCredentials();
  if (!creds?.apiKey || !creds?.apiUrl) return;

  // Make sure LiteLLM pricing is loaded before parsing entries —
  // pricingFor() falls back to bundled defaults if this fails, so
  // we never block cost-sync on a network hiccup.
  await ensurePricingLoaded();

  const account = accountOf(creds.apiUrl, creds.apiKey);
  const since =
    state.account === account && state.syncedAt !== undefined
      ? Math.max(watchFrom, state.syncedAt - SINCE_OVERLAP_MS)
      : watchFrom;
  const watchDay = new Date(watchFrom).toISOString().slice(0, 10);

  const startedAt = Date.now();
  const entries = collectEntries(since).filter((e) => e.date >= watchDay);
  const done = (): void => writeCostSyncState({ watchFrom, account, syncedAt: startedAt });
  if (entries.length === 0) {
    done();
    return;
  }

  let username = 'unknown';
  try {
    username = os.userInfo().username;
  } catch {}
  const machineId = `${os.hostname()}:${username}`;

  const failed = await postCostBatches(creds.apiUrl, creds.apiKey, machineId, entries);
  // A batch that did not land in full is sent again next time: the cutoff
  // only moves after a complete upload.
  if (failed === 0) done();
}

/** Today's spend per session, for behavior.cost-budget (node9Firewall#427).
 *  Written whether or not a dashboard is connected: a budget is local. */
export function writeLedgerOnce(now = new Date()): void {
  try {
    // UTC midnight: the entries' day is the transcript's UTC date.
    const start = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    writeCostLedger(buildCostLedger(collectEntries(start), now));
  } catch {
    /* best effort: the check reads nothing and judges nothing */
  }
}

export function startCostSync(): void {
  const tick = (): void => {
    writeLedgerOnce();
    syncCost().catch(() => {});
  };
  setTimeout(tick, FIRST_RUN_DELAY_MS).unref();
  setInterval(tick, SYNC_INTERVAL_MS).unref();
}
