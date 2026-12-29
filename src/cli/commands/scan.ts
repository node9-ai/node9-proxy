import type { ToolInspection } from '@node9/policy-engine';
// src/cli/commands/scan.ts
// Registered as `node9 scan` by cli.ts.
//
// Forecast: reads Claude JSONL history and shows what node9 would catch
// if installed. Uses the real policy engine (shields + user rules + cloud rules)
// so results are identical to live enforcement.
//
// Distinct from `node9 report`:
//   report = ongoing monitoring using audit.log (needs node9 running)
//   scan   = day-0 forecast from raw agent history (no audit.log needed)

import type { Command } from 'commander';
import { isKeyedForPolicy } from '../../config/keyed-guard';
import chalk from 'chalk';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { createHash } from 'crypto';
import { SHIELDS } from '../../shields';
import { DEFAULT_CONFIG, getConfig } from '../../config';

// Every historical call is judged by the live gate through the forecast
// entry (scan-judge.ts, fw#399). The default inspection map below serves the
// shell-call COUNT only; the judgement reads the user's own configuration.
const toolInspectionMap: ToolInspection = DEFAULT_CONFIG.policy.toolInspection;
import {
  BUILTIN_SHIELDS,
  APP_SHIELD_NAMES,
  resolveShellInput,
  type SecretEvidence,
} from '@node9/policy-engine';
import { typedByUser } from '../../exposure/fingerprint';
import {
  HistoryJudge,
  findingDedupKey,
  listFor,
  dlpDedupKey,
  leakListFor,
  secretIn,
  type PendingPackageCall,
  type ScanPolicy,
  type SecretMatch,
} from './scan-judge';
import { ScanCache, configHashOf, fileStamp, flushScanCaches } from './scan-cache';
import { scrubLocalDefaultDbUrls } from '../../local-default-db-url';
import { decodeProjectDirName } from '../../costSync';
import { matchCanaryArgs } from '../../dlp';
import { canaryCtxValues } from '../../canary/registry';
import { pricingFor, normalizeModel } from '../../pricing/litellm';
import { geminiPriceFor } from '../../cost-gemini';
import { listCodexSessionFiles, parseCodexUsage } from '../../cost-codex';
import { parseCopilotSession } from '../../cost-copilot';
import { canonicalToolInput } from '../../utils/hook-payload';
import type { SmartRule } from '../../core';
import {
  classifyRuleSeverity as engineClassifyRuleSeverity,
  narrativeRuleLabel as engineNarrativeRuleLabel,
} from '@node9/policy-engine';
// isDaemonRunning / getInternalToken / DAEMON_PORT / DAEMON_HOST /
// isTestingMode imports removed — only used by the browser auto-push
// scan flow (retired v3).
import {
  buildScanSummary,
  notedExamples,
  notedLine,
  possibleSecretsLine,
  askedOnceLine,
  agentBadgeText,
  agentColorName,
  type FindingRef,
  type RuleGroup,
  type ScanSummary,
  wouldHaveVerb,
} from '../../scan-summary';
import { agentLoops } from '../../agent-loops';
import { getAgentWiring } from '../../agent-wiring';
import { runBlast, labelColumnWidth, type BlastFinding } from './blast';
import { addonStanding, type AddonStanding } from '../../addons/standing-report';
import { addonsBandLines, historyPackagesLines } from '../render/addons-band';
import { resolveHistoryPackages, type HistoryPackages } from './scan-packages';
import {
  boxPanel,
  computeLoopWaste,
  originForRule,
  relativeDate,
  relativeAgo,
  rollupByShield,
  topDlpPatterns,
  topRulesByVerdict,
} from '../render/scan-derive';
import { isProtectiveShield } from '../../protection';
import stringWidth from 'string-width';
import { buildScanJson } from '../render/scan-json';
import { listSessionFiles, sessionIdOf } from '../../session-files';
import { appendScanHistory, type ScanHistoryRecord } from '../render/scan-history';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

type RuleSourceType = 'default' | 'shield' | 'user';

export interface RuleSource {
  shieldName: string;
  shieldLabel: string;
  sourceType: RuleSourceType;
  rule: SmartRule;
}

export interface Finding {
  source: RuleSource;
  toolName: string;
  input: Record<string, unknown>;
  timestamp: string;
  project: string;
  sessionId: string;
  agent: 'claude' | 'gemini' | 'codex' | 'antigravity' | 'copilot';
  /** The catalog check behind the verdict (`commands.sudo`), when known. */
  checkId?: string;
  /** What the live gate decides for this call at the user's settings. */
  decision: 'log' | 'review' | 'block';
  /** The gate's sentence for this one call, when it says more than the
   *  rule's line: what the hook shows the person it asks. */
  reason?: string;
  /** False when nothing would stop the call: observe mode, or a check in log. */
  enforced: boolean;
  /** `settings.mode=observe`, `checks.<id>=log` or `recorded-after-read`,
   *  when not enforced. */
  notEnforcedBecause?: string;
  /** A review the hook hands back to the agent (redo it with Edit or
   *  Write) in place of asking the person. */
  redirect?: true;
  /** A yes to this review covers its destination for the rest of the session. */
  askedOnce?: true;
  /** The gate layer that produced the verdict (policy, dlp, package, ...). */
  layer: string;
  /** Inputs the forecast could not reproduce for this call. */
  unknown: string[];
  /** The call's own working directory and the git repository it sits in
   *  (home-relative), when the transcript carries a cwd (fw#404). */
  cwd?: string;
  repo?: string;
}

export interface DlpFinding {
  patternName: string;
  redactedSample: string;
  /** `format`: the value has the format of a key. `name`: only what stands
   *  beside it says secret (`possibleSecrets`). Absent reads as `format`. */
  evidence?: SecretEvidence;
  toolName: string;
  timestamp: string;
  project: string;
  sessionId: string;
  agent: 'claude' | 'gemini' | 'codex' | 'antigravity' | 'copilot' | 'shell';
  cwd?: string;
  repo?: string;
}

/** A registered decoy credential seen in history. Carries attribution only:
 *  there is no sample field because there is no safe excerpt of a decoy, and
 *  the value must never reach a report. See doc/roadmap/active/canary-design.md. */
export interface CanaryFinding {
  canaryId: string;
  canaryHash: string;
  kind: string;
  field: string;
  /** Where node9 planted it (home-relative when rendered). */
  path: string;
  view: string;
  retired: boolean;
  toolName: string;
  /** EARLIEST occurrence in this session (later repeats bump `count`). */
  timestamp: string;
  project: string;
  sessionId: string;
  agent: DlpFinding['agent'];
  count: number;
}

export interface LoopFinding {
  toolName: string;
  commandPreview: string;
  count: number;
  timestamp: string;
  project: string;
  sessionId: string;
  agent: 'claude' | 'gemini' | 'codex' | 'antigravity' | 'copilot';
  /**
   * Distinguishes a true cyclic agent loop (`'loop'`) from sustained iteration
   * on the same target across a session (`'long-iteration'`).
   *
   * A repeat is the same call again: the same command, all of it and not
   * only the part that is printed, or the same content written to the same
   * file. Heuristic for a group of repeats, by the time
   * span between its first and last call:
   *   - < LOOP_TIMESPAN_THRESHOLD_MS  → 'loop' (bursty, agent stuck)
   *   - ≥ LOOP_TIMESPAN_THRESHOLD_MS  → 'long-iteration' (deep work, not waste)
   *
   * Different edits to one file are 'long-iteration' whatever their span:
   * that is how a file gets written, not an agent going round in circles.
   *
   * Only `'loop'` findings are counted as loops, in every view and in the
   * wasted-spend total (`agentLoops`). Long iteration is listed apart, so
   * sustained work isn't framed as money burned.
   *
   * Optional for backwards compatibility; missing implies 'loop' (legacy data).
   */
  kind?: 'loop' | 'long-iteration';
}

interface JournalEntry {
  type: string;
  /** In a subagent's transcript: the session that started it. */
  sessionId?: string;
  timestamp?: string;
  /** A line the agent host wrote itself (a command's output, a reminder), not the user. */
  isMeta?: boolean;
  /** A line of a subagent's own conversation: its "user" is the agent that briefed it. */
  isSidechain?: boolean;
  /** The summary that replaced an earlier part of the conversation. */
  isCompactSummary?: boolean;
  /** Who wrote a user-role line, on agent hosts that say: `human`, `task-notification`. */
  origin?: { kind?: string };
  /** Working directory of the call; Claude Code writes it on every line. */
  cwd?: string;
  message?: {
    model?: string;
    content?: Array<{
      type: string;
      id?: string;
      name?: string;
      input?: Record<string, unknown>;
      // tool_result fields (present in user-role entries)
      tool_use_id?: string;
      content?: string | Array<{ type: string; text?: string }>;
      is_error?: boolean;
    }>;
    usage?: {
      input_tokens?: number;
      output_tokens?: number;
      cache_creation_input_tokens?: number;
      cache_read_input_tokens?: number;
    };
  };
}

export interface ScanResult {
  filesScanned: number;
  sessions: number;
  totalToolCalls: number;
  bashCalls: number;
  findings: Finding[];
  /** Calls the gate judged, recorded and let through (decision `log`): a
   *  check set to log, or a send to a known destination after an outside
   *  read. Never part of `findings`, so no view counts them as reviews. */
  notedFindings?: Finding[];
  /** Values with the format of a key. */
  dlpFindings: DlpFinding[];
  /** Values that only a name beside them, or a key file's header, calls a
   *  secret. Never part of `dlpFindings`, so no view shows them as leaks. */
  possibleSecrets?: DlpFinding[];
  canaryFindings: CanaryFinding[];
  loopFindings: LoopFinding[];
  totalCostUSD: number;
  firstDate: string | null;
  lastDate: string | null;
  sessionsWithEarlySecrets: number;
  /**
   * Cost and tool-call volume per session, so a loop can be priced by the
   * session it actually ran in.
   *
   * The aggregates above cannot do this. Measured on the founder's history,
   * the per-call rate swings 11x across sessions ($0.11 to $1.21) because the
   * model differs (opus-4-8 / opus-5 / fable-5) and context grows through a
   * session. Any single average erases exactly the variation that matters:
   * 99.2% of his spend sits in the 19 sessions that looped.
   *
   * Claude only for now. Antigravity and Copilot transcripts carry no token
   * data at all (totalCostUSD is a structural 0), so a rate for them would be
   * unknown, not cheap — and callers must render that difference.
   */
  perSession: SessionCost[];
  /** What the calls were judged under (the user's configuration and mode).
   *  Set by the history parsers; merged scans keep the first. */
  policy?: ScanPolicy;
  /** MCP tool calls (`mcp__<server>__<tool>`) in the window, from the same
   *  tally as `bashCalls` (fw#403), and the calls per server. */
  mcpCalls?: number;
  mcpByServer?: Record<string, number>;
  /** Inputs the forecast could not reproduce, per call count (`package-registry`,
   *  `session-state`, `cloud-gate`). Per file, so a cached file keeps its own. */
  unknownInputs?: Record<string, number>;
  /** Tokens of rows whose model has no price in any table, per normalized
   *  model id. Their cost is NOT in `totalCostUSD`: a renderer must say "not
   *  priced" rather than show the smaller total as if it were whole. */
  unpricedTokens?: Record<string, number>;
  /** Per-file results only: the file's activity split by local day, so a
   *  window is a merge over days and the judged file never depends on the
   *  window it was first scanned for (fw#406). Key `YYYY-MM-DD`, or `unknown`
   *  for events without a timestamp, which every window includes. */
  days?: Record<string, DayTally>;
  /** The working directories the judge resolved a configuration for while
   *  judging this file: the cache re-checks their hashes before a hit. */
  configCwds?: string[];
  /** Installs the local malicious-package index could not settle, for the one
   *  query the scan makes after the walk (scan-packages.ts). */
  pendingPackages?: PendingPackageCall[];
}

/** One local day of one transcript: what a window sums. */
export interface DayTally {
  events: number;
  toolCalls: number;
  bashCalls: number;
  mcpCalls: number;
  mcpByServer: Record<string, number>;
  costUSD: number;
  unknownInputs: Record<string, number>;
  /** Same as ScanResult.unpricedTokens, for this day. Absent when all priced. */
  unpricedTokens?: Record<string, number>;
  first?: string;
  last?: string;
}

/** The local-date key of a timestamp; `unknown` when there is none. The scan
 *  window starts at local midnight, so a day is in the window exactly when
 *  its key is at or after the window's. */
export function dayKey(ts: string | Date | undefined): string {
  if (!ts) return 'unknown';
  // A date-only row (cost rollups) names its day already.
  if (typeof ts === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(ts)) return ts;
  const d = typeof ts === 'string' ? new Date(ts) : ts;
  if (Number.isNaN(d.getTime())) return 'unknown';
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${d.getFullYear()}-${m}-${day}`;
}

/** The day bucket of `ts` on a per-file result, created on first use. A cost
 *  row (`event: false`) adds money only: it is not an event and carries no
 *  first/last time (its date has no clock). */
function dayOf(result: ScanResult, ts: string | undefined, event = true): DayTally {
  result.days ??= {};
  const key = dayKey(ts);
  let d = result.days[key];
  if (!d) {
    d = {
      events: 0,
      toolCalls: 0,
      bashCalls: 0,
      mcpCalls: 0,
      mcpByServer: {},
      costUSD: 0,
      unknownInputs: {},
    };
    result.days[key] = d;
  }
  if (!event) return d;
  d.events++;
  if (ts) {
    if (!d.first || ts < d.first) d.first = ts;
    if (!d.last || ts > d.last) d.last = ts;
  }
  return d;
}

function addUnknown(day: DayTally, unknown: readonly string[]): void {
  for (const u of unknown) day.unknownInputs[u] = (day.unknownInputs[u] ?? 0) + 1;
}

/** Count one MCP call against the tally when the name is namespaced. */
function countMcpCall(result: ScanResult, toolName: string, day?: DayTally): void {
  const m = /^mcp__(.+?)__/.exec(toolName);
  if (!m) return;
  result.mcpCalls = (result.mcpCalls ?? 0) + 1;
  result.mcpByServer ??= {};
  result.mcpByServer[m[1]] = (result.mcpByServer[m[1]] ?? 0) + 1;
  if (day) {
    day.mcpCalls++;
    day.mcpByServer[m[1]] = (day.mcpByServer[m[1]] ?? 0) + 1;
  }
}

/**
 * How far before the window a file is judged, so the replayed session state
 * at the window start equals what a whole-file judgement would give: every
 * piece of state expires within it (exposure 4 h, session taint 30 min, the
 * loop window 2 min). A day keeps it simple and safe (fw#406).
 */
export const STATE_LOOKBACK_MS = 24 * 60 * 60 * 1000;

/** The instant a file is judged from for a window starting at `startDate`. */
export function judgeFromFor(startDate: Date | null): Date | null {
  return startDate ? new Date(startDate.getTime() - STATE_LOOKBACK_MS) : null;
}

/** True when an event is before the judged span (null = the whole file). */
function beforeJudged(judgeFrom: Date | null, ts: string | undefined): boolean {
  if (!judgeFrom || !ts) return false;
  const t = Date.parse(ts);
  return Number.isFinite(t) && t < judgeFrom.getTime();
}

/** A transcript whose last write predates the window cannot hold an event
 *  inside it (transcripts are append-only): it is neither opened nor counted. */
function fileMayHoldWindow(stamp: { mtimeMs: number } | null, startDate: Date | null): boolean {
  return !startDate || !stamp || stamp.mtimeMs >= startDate.getTime();
}

/** Per-session totals. `toolCalls` counts tool_use blocks, matching the
 *  denominator scan-upload-history.ts uses when it builds SessionToolCall. */
export interface SessionCost {
  sessionId: string;
  costUSD: number;
  toolCalls: number;
}

// ---------------------------------------------------------------------------
// Pricing (for all-time cost summary)
// ---------------------------------------------------------------------------

/** Count a row no table can price, on the file and on its day. */
function noteUnpriced(result: ScanResult, day: DayTally, model: string, tokens: number): void {
  if (!(tokens > 0)) return;
  const key = normalizeModel(model);
  result.unpricedTokens ??= {};
  result.unpricedTokens[key] = (result.unpricedTokens[key] ?? 0) + tokens;
  day.unpricedTokens ??= {};
  day.unpricedTokens[key] = (day.unpricedTokens[key] ?? 0) + tokens;
}

// Single-sourced from `pricingFor` (LiteLLM) — the SAME table the upload path
// and `node9 report` use, so every cost surface agrees on price. (Was a
// hardcoded copy, and the two tables drifted apart.)
function claudeModelPrice(model: string): { i: number; o: number; cw: number; cr: number } | null {
  const t = pricingFor(model);
  if (!t) return null;
  const [i, o, cw, cr] = t;
  return { i, o, cw, cr };
}

// ---------------------------------------------------------------------------
// Gemini pricing
// ---------------------------------------------------------------------------

// Single-sourced from `geminiPriceFor` (cost-gemini.ts) — the SAME LiteLLM-backed
// source + fallback chain the upload path uses, so every cost surface agrees on
// Gemini price. (Was a stale hardcoded copy where gemini-2.5-flash read
// $0.15/$0.60 vs the real $0.30/$2.50.)
function geminiModelPrice(model: string): { i: number; o: number; cr: number } | null {
  const p = geminiPriceFor(model);
  if (!p) return null;
  return { i: p.input, o: p.output, cr: p.cacheRead };
}

// ---------------------------------------------------------------------------
// Gemini session types
// ---------------------------------------------------------------------------

interface GeminiSessionFile {
  sessionId?: string;
  startTime?: string;
  messages?: Array<{
    type: string;
    timestamp?: string;
    tokens?: { input: number; output: number; cached: number };
    model?: string;
    toolCalls?: Array<{ name?: string; args?: Record<string, unknown> }>;
    content?: Array<{ text?: string }> | string;
  }>;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

// File extensions whose contents are skipped for DLP scanning.
// Source code files contain auth patterns (template literals, test fixtures)
// that look like secrets but are not.
const CODE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.rb',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.swift',
  '.c',
  '.cpp',
  '.h',
  '.cs',
  '.php',
  '.sh',
  '.bash',
  '.html',
  '.css',
  '.scss',
  '.vue',
  '.svelte',
]);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Node9 emits its own DLP verdicts in this struct shape (live block alerts and
// scanArgs() return values). When a tool_result block contains both a token and
// node9's own output schema, the token is virtually always test/debug input the
// user fed into the engine — not a real exfiltration. Skipping these prevents
// node9 from re-detecting its own redactor output weeks later in scan reports.
const SELF_OUTPUT_MARKERS = [
  /redactedSample:\s*['"]/,
  /patternName:\s*['"]/,
  /\bseverity:\s*['"](?:block|review|allow)['"]/,
  /NODE9 SECURITY ALERT/,
];

export function isNode9SelfOutput(text: string): boolean {
  // Two or more markers in a single tool_result block is high-confidence
  // node9 self-output. One marker alone could be coincidence (e.g. a docs
  // grep). Two together (patternName + redactedSample, etc.) is essentially
  // unique to node9's emit format.
  let hits = 0;
  for (const re of SELF_OUTPUT_MARKERS) {
    if (re.test(text)) hits++;
    if (hits >= 2) return true;
  }
  return false;
}

function num(n: number): string {
  return n.toLocaleString();
}

function fmtCost(usd: number): string {
  if (usd < 0.001) return '< $0.001';
  if (usd < 1) return '$' + usd.toFixed(4);
  return '$' + usd.toFixed(2);
}

function fmtTs(ts: string): string {
  try {
    return new Date(ts).toLocaleDateString('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
    });
  } catch {
    return ts.slice(0, 10);
  }
}

// Strip ANSI escape sequences and non-printable control characters from
// strings that originated in AI session history before rendering to the
// user's terminal. A malicious AI tool input could embed `\x1b[2J` to
// clear the user's screen, OSC sequences to set fake titles, or other
// terminal-control payloads. These never carry security-relevant content
// for our display, so unconditional removal is safe and avoids the class
// entirely.
//
// The pattern itself now lives in the engine, in utils/safe-text, because
// previewArgs there must use the identical one: the preview feeds dedupe keys,
// so a drift would hash the same finding two ways. Re-exported here so
// existing importers of this module keep working.
import { stripTerminalEscapes } from '../../utils/safe-text';
export { stripTerminalEscapes };

function preview(input: Record<string, unknown>, max: number): string {
  const cmd = input.command ?? input.query ?? input.file_path ?? JSON.stringify(input);
  const s = stripTerminalEscapes(String(cmd)).replace(/\s+/g, ' ').trim();
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}

// ---------------------------------------------------------------------------
// Loop detection
// ---------------------------------------------------------------------------

const LOOP_TOOLS = new Set([
  'bash',
  'execute_bash',
  'exec_command',
  'shell',
  'run_shell_command',
  'run_command', // Antigravity (agy)
  'write',
  'edit',
  'multiedit',
]);
/** Tools whose call writes file content: a repeat is the same content again. */
const EDIT_LOOP_TOOLS = new Set(['write', 'edit', 'multiedit']);
const LOOP_THRESHOLD = 3;
// Time span between first and last call in a group above which we classify as
// "long iteration" (sustained deep work) rather than "agent loop" (bursty stuck
// behavior). 10 minutes is empirically chosen: real agent loops typically
// resolve in seconds-to-minutes, while iteration on a feature spans hours.
const LOOP_TIMESPAN_THRESHOLD_MS = 10 * 60 * 1000;
const STUCK_TOOLS_MIN_WASTE = 5;
const STUCK_TOOLS_LIMIT = 3;

// ── DLP confidence decay tunables ────────────────────────────────────────
// A pattern is "recurring" when it appears in this many distinct sessions
// or more. Three is the smallest signal that's not a one-off.
const RECURRING_SESSION_THRESHOLD = 3;
// Findings older than this are visually dimmed (still shown, just lower
// emphasis) so users prioritize fresh secrets to rotate first.
const STALE_AGE_DAYS = 30;

export interface StuckTool {
  toolName: string;
  /** Wasted calls = sum of (count - 1) across all loop findings for this tool. */
  waste: number;
  /** Share of total repeat calls across all tools, rounded to nearest %. */
  pct: number;
}

/**
 * Aggregates loop findings by toolName to surface which tool is burning
 * the most tokens on retries. Returns the top STUCK_TOOLS_LIMIT entries
 * by waste, sorted descending. Returns [] when total waste is below
 * STUCK_TOOLS_MIN_WASTE (avoids noise on light users with 1-2 small loops).
 *
 * Pure function — testable in isolation.
 */
export { agentLoops };

export function computeStuckTools(loopFindings: LoopFinding[]): StuckTool[] {
  const byTool = new Map<string, number>();
  for (const f of loopFindings) {
    const waste = Math.max(0, f.count - 1);
    if (waste === 0) continue;
    byTool.set(f.toolName, (byTool.get(f.toolName) ?? 0) + waste);
  }
  const totalWaste = [...byTool.values()].reduce((a, b) => a + b, 0);
  if (totalWaste < STUCK_TOOLS_MIN_WASTE) return [];
  return [...byTool.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, STUCK_TOOLS_LIMIT)
    .map(([toolName, waste]) => ({
      toolName,
      waste,
      pct: Math.round((waste / totalWaste) * 100),
    }));
}

/**
 * Normalizes a DLP finding's toolName field into a user-facing entry-path
 * label. The internal toolName captures where the secret was observed in
 * the agent's session — different paths suggest different mitigations:
 *
 *   tool-output   → secret came back FROM a tool (audit which tools)
 *   user-prompt   → user typed it (rotate the credential)
 *   shell-config  → in ~/.zshrc / ~/.bashrc (move to a secret manager)
 *   tool-input    → secret was passed INTO a tool (enable project-jail
 *                   shield, review which files the AI read)
 *
 * Pure function — testable in isolation.
 */
export function entryPathLabel(toolName: string): string {
  if (toolName === 'tool-result') return 'tool-output';
  if (toolName === 'user-prompt') return 'user-prompt';
  if (toolName === 'shell-config') return 'shell-config';
  return 'tool-input';
}

/**
 * Counts how many distinct sessions each DLP pattern appears in. Used by
 * isRecurringPattern to flag patterns the user keeps leaking across
 * multiple sessions — those should be at the top of their attention.
 *
 * Pure function — testable in isolation.
 */
export function buildRecurringPatternSet(
  findings: Array<{ patternName: string; sessionId: string }>
): Set<string> {
  const sessionsByPattern = new Map<string, Set<string>>();
  for (const f of findings) {
    if (!f.sessionId) continue;
    if (!sessionsByPattern.has(f.patternName)) {
      sessionsByPattern.set(f.patternName, new Set());
    }
    sessionsByPattern.get(f.patternName)!.add(f.sessionId);
  }
  const recurring = new Set<string>();
  for (const [pattern, sessions] of sessionsByPattern) {
    if (sessions.size >= RECURRING_SESSION_THRESHOLD) recurring.add(pattern);
  }
  return recurring;
}

/**
 * Per-walker dedup index. The walkers used to call result.findings.some(...)
 * and result.dlpFindings.some(...) inside their per-line loops to suppress
 * duplicate entries — a linear scan that grew O(N) with every emit. With
 * 5 k-10 k findings across a busy ~/.claude/projects, the per-line cost
 * climbed to ~O(N²) and the [2] view took minutes to populate.
 *
 * Replaced with two String Sets keyed by the same tuple the .some()
 * callbacks compared on (rule.name|preview|project for findings; pattern|
 * sample|project for DLP). Set.has is O(1); the walk is now linear in the
 * number of input entries instead of quadratic in the output size.
 */
export interface ScanDedup {
  findingsKeys: Set<string>;
  dlpKeys: Set<string>;
  /** canary|<id>|<sessionId>|<agent> -> the finding, so repeats bump count. */
  canaryIndex: Map<string, CanaryFinding>;
}

function emptyScanDedup(): ScanDedup {
  return { findingsKeys: new Set(), dlpKeys: new Set(), canaryIndex: new Map() };
}

/** `~`-relative display for a plant path: the report names the file, not the
 *  user's full home path. */
function displayHome(p: string): string {
  const home = os.homedir();
  return p.startsWith(home) ? '~' + p.slice(home.length) : p;
}

/** Per-file dedup key of a leak: one row per pattern, sample and project per
 *  DAY, so the occurrence a window keeps survives when an earlier one is
 *  outside it (fw#406 review); the merge dedups across days. */
function dlpKey(match: SecretMatch, projLabel: string, timestamp?: string): string {
  return `${dlpDedupKey({ ...match, project: projLabel })}|${dayKey(timestamp || undefined)}`;
}

type CanaryScanValue = ReturnType<typeof canaryCtxValues>[number] & {
  field?: string;
  valueHash?: string;
};

/** Registry read failure means "no canaries": a scan must never crash on it. */
function safeCanaryScanValues(): CanaryScanValue[] {
  try {
    return canaryCtxValues() as CanaryScanValue[];
  } catch {
    return [];
  }
}

/**
 * Records every registered decoy present in `scanned`. Returns true when at
 * least one matched, so the caller skips the regex pass for that item: a decoy
 * IS the credential, and reporting it twice under two headings would double
 * count one event.
 *
 * Loops over a shrinking needle list because matchCanaryArgs returns ONE hit;
 * two different decoys in one call are two attributions (corpus S9b).
 *
 * Dedup is keyed on (id, session, agent), not the dlp tuple: a canary has no
 * sample, and keying on project would collapse two sessions into one row and
 * lose the session the report names. A repeat bumps `count` and keeps the
 * EARLIEST timestamp.
 */
function recordCanaries(
  scanned: unknown,
  toolName: string,
  timestamp: string,
  projLabel: string,
  sessionId: string,
  agent: DlpFinding['agent'],
  result: ScanResult,
  dedup: ScanDedup,
  values: readonly CanaryScanValue[]
): string[] {
  if (values.length === 0) return [];
  let pool = [...values];
  const matched: string[] = [];
  for (let guard = 0; guard < 8 && pool.length > 0; guard++) {
    const hit = matchCanaryArgs(scanned, pool);
    if (!hit) break;
    const v = pool.find((x) => x.id === hit.id);
    if (v) matched.push(v.value);
    pool = pool.filter((x) => x.id !== hit.id);
    // Per day, like the leaks: the merge sums the days a window keeps.
    const key = `canary|${hit.id}|${sessionId}|${agent}|${dayKey(timestamp || undefined)}`;
    const existing = dedup.canaryIndex.get(key);
    if (existing) {
      existing.count++;
      if (timestamp && (!existing.timestamp || timestamp < existing.timestamp)) {
        existing.timestamp = timestamp;
      }
      continue;
    }
    const finding: CanaryFinding = {
      canaryId: hit.id,
      canaryHash: v?.valueHash ?? '',
      kind: v?.kind ?? 'unknown',
      field: v?.field ?? '',
      path: v?.path ?? '',
      view: hit.view,
      retired: hit.retired,
      toolName,
      timestamp,
      project: projLabel,
      sessionId,
      agent,
      count: 1,
    };
    dedup.canaryIndex.set(key, finding);
    result.canaryFindings.push(finding);
  }
  return matched;
}

/**
 * Replace exact decoy values with a neutral marker before the regex pass.
 *
 * Removing the canary suppression outright was wrong in the other direction: a
 * decoy is DELIBERATELY credential-shaped (defence in depth, so a decoy in args
 * still blocks by shape if the registry is unreadable), so the regex pass then
 * reported node9's own decoy as a leak. Neither "suppress the whole item" nor
 * "report everything" is right; the rule is per VALUE. A real credential that
 * shares an item with a decoy is still found, and the decoy is counted once, as
 * a canary.
 *
 * A marker rather than an empty string: deleting the bytes could join the
 * neighbouring text into a new accidental match.
 */
function scrubDecoys<T>(subject: T, values: readonly string[]): T {
  if (values.length === 0) return subject;
  const scrubText = (s: string): string => {
    let out = s;
    for (const v of values) if (v) out = out.split(v).join('[node9-decoy]');
    return out;
  };
  const walk = (v: unknown, depth: number): unknown => {
    if (depth > 6) return v;
    if (typeof v === 'string') return scrubText(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (v && typeof v === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, child] of Object.entries(v as Record<string, unknown>))
        out[k] = walk(child, depth + 1);
      return out;
    }
    return v;
  };
  return walk(subject, 0) as T;
}

/**
 * What the leak scan of a prompt or a tool result reads: the text without
 * node9's own decoys and without local default database URLs (neither is the
 * user's secret). A real credential in the same text is still found.
 */
function forLeakScan<T>(subject: T, decoys: readonly string[]): T {
  return scrubLocalDefaultDbUrls(scrubDecoys(subject, decoys));
}

/**
 * Returns true when the finding's timestamp is older than STALE_AGE_DAYS.
 * Defensive about parse failures: unparseable timestamps are treated as
 * non-stale so we never accidentally hide a real fresh leak.
 *
 * `now` is injected for testability.
 */
export function isStaleFinding(timestamp: string, now: number = Date.now()): boolean {
  if (!timestamp) return false;
  const t = Date.parse(timestamp);
  if (Number.isNaN(t)) return false;
  const ageDays = (now - t) / 86_400_000;
  return ageDays > STALE_AGE_DAYS;
}

/**
 * Sorts DLP findings so the most actionable ones surface first:
 *   1. Recurring patterns before one-offs
 *   2. Then non-stale before stale
 *   3. Then most recent first
 *
 * Stable: equal-priority findings preserve original order.
 */
export function sortDlpFindingsByPriority<
  T extends { patternName: string; timestamp: string; sessionId: string },
>(findings: T[], now: number = Date.now()): T[] {
  const recurring = buildRecurringPatternSet(findings);
  const indexed = findings.map((f, i) => ({ f, i }));
  indexed.sort((a, b) => {
    const aR = recurring.has(a.f.patternName);
    const bR = recurring.has(b.f.patternName);
    if (aR !== bR) return aR ? -1 : 1;
    const aS = isStaleFinding(a.f.timestamp, now);
    const bS = isStaleFinding(b.f.timestamp, now);
    if (aS !== bS) return aS ? 1 : -1;
    const aT = Date.parse(a.f.timestamp || '') || 0;
    const bT = Date.parse(b.f.timestamp || '') || 0;
    if (aT !== bT) return bT - aT;
    return a.i - b.i; // stable tie-breaker
  });
  return indexed.map(({ f }) => f);
}

interface LoopGroup {
  count: number;
  timestamp: string;
  firstTs: number | null;
  lastTs: number | null;
  input: Record<string, unknown>;
  toolName: string;
  /** Set on a group of identical edits: the file-level group it belongs to. */
  fileKey?: string;
}

function countInto(
  groups: Map<string, LoopGroup>,
  key: string,
  call: { toolName: string; input: Record<string, unknown>; timestamp: string },
  fileKey?: string
): void {
  const entry = groups.get(key) ?? {
    count: 0,
    timestamp: call.timestamp,
    firstTs: null,
    lastTs: null,
    input: call.input,
    toolName: call.toolName,
    ...(fileKey !== undefined && { fileKey }),
  };
  entry.count++;
  const t = call.timestamp ? Date.parse(call.timestamp) : NaN;
  if (!Number.isNaN(t)) {
    if (entry.firstTs === null || t < entry.firstTs) entry.firstTs = t;
    if (entry.lastTs === null || t > entry.lastTs) entry.lastTs = t;
  }
  groups.set(key, entry);
}

export function detectLoops(
  calls: Array<{ toolName: string; input: Record<string, unknown>; timestamp: string }>,
  project: string,
  sessionId: string,
  agent: 'claude' | 'gemini' | 'codex' | 'antigravity' | 'copilot'
): LoopFinding[] {
  // Repeats: the same command, or the same content to the same file.
  const repeats = new Map<string, LoopGroup>();
  // Every edit of one file, whatever it wrote.
  const fileEdits = new Map<string, LoopGroup>();
  for (const call of calls) {
    const tl = call.toolName.toLowerCase();
    if (!LOOP_TOOLS.has(tl)) continue;
    if (!EDIT_LOOP_TOOLS.has(tl)) {
      // The whole command, not the part that is printed: most commands are
      // longer than a preview, and many open the same way (a variable holding
      // a long path, an ssh line with its options) and then differ. The
      // command text only, so the same command under another description is
      // still the same command. Hashed, to keep the key short.
      const whole = preview(call.input, Number.POSITIVE_INFINITY);
      countInto(repeats, tl + '\0' + createHash('sha256').update(whole).digest('hex'), call);
      continue;
    }
    const target = tl + '\0' + preview(call.input, 200);
    // `preview` reduces an edit to its file path, so on its own it called 38
    // different edits of one file a loop of 38. The whole input tells one
    // edit from another; hashed, because a Write carries the file's content.
    const content = createHash('sha256').update(JSON.stringify(call.input)).digest('hex');
    countInto(repeats, target + '\0' + content, call, target);
    countInto(fileEdits, target, call);
  }
  const findings: LoopFinding[] = [];
  const finding = (entry: LoopGroup, count: number, kind: 'loop' | 'long-iteration') =>
    findings.push({
      toolName: entry.toolName,
      commandPreview: preview(entry.input, 80),
      count,
      timestamp: entry.timestamp,
      project,
      sessionId,
      agent,
      kind,
    });
  // Calls already reported as identical repeats, per file.
  const repeated = new Map<string, number>();
  for (const [, entry] of repeats) {
    if (entry.count < LOOP_THRESHOLD) continue;
    const span = entry.firstTs !== null && entry.lastTs !== null ? entry.lastTs - entry.firstTs : 0;
    finding(entry, entry.count, span >= LOOP_TIMESPAN_THRESHOLD_MS ? 'long-iteration' : 'loop');
    if (entry.fileKey !== undefined)
      repeated.set(entry.fileKey, (repeated.get(entry.fileKey) ?? 0) + entry.count);
  }
  for (const [fileKey, entry] of fileEdits) {
    const distinct = entry.count - (repeated.get(fileKey) ?? 0);
    if (distinct >= LOOP_THRESHOLD) finding(entry, distinct, 'long-iteration');
  }
  return findings.sort((a, b) => b.count - a.count);
}

// ---------------------------------------------------------------------------
// JSONL scanner
// ---------------------------------------------------------------------------

/**
 * The Gemini session files of one `chats` directory, one per session. Gemini
 * CLI migrated from a single-object `.json` per session to line-delimited
 * `.jsonl`; both are read, `.jsonl` preferred when a session has both. One
 * function for the parser and the progress total (fw#402).
 */
function geminiChatFiles(chatsDir: string): string[] {
  const files = fs
    .readdirSync(chatsDir)
    .filter((f) => f.endsWith('.json') || f.endsWith('.jsonl'))
    .sort((a, b) => Number(b.endsWith('.jsonl')) - Number(a.endsWith('.jsonl')));
  const seen = new Set<string>();
  return files.filter((f) => {
    const id = f.replace(/\.jsonl?$/, '');
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

/** The progress-bar total: the same walkers the parsers use, so the bar can
 *  never show more files scanned than mapped (fw#402: 583/281). */
export function countScanFiles(startDate: Date | null = null): number {
  let total = 0;
  const counts = (p: string) => fileMayHoldWindow(fileStamp(p), startDate);
  const claudeDir = path.join(os.homedir(), '.claude', 'projects');
  if (fs.existsSync(claudeDir)) {
    try {
      for (const proj of fs.readdirSync(claudeDir)) {
        const p = path.join(claudeDir, proj);
        try {
          if (!fs.statSync(p).isDirectory()) continue;
          total += listSessionFiles(p).filter((f) => counts(path.join(p, f))).length;
        } catch {
          continue;
        }
      }
    } catch {
      /* ignore */
    }
  }
  const geminiDir = path.join(os.homedir(), '.gemini', 'tmp');
  if (fs.existsSync(geminiDir)) {
    try {
      for (const slug of fs.readdirSync(geminiDir)) {
        const p = path.join(geminiDir, slug);
        try {
          if (!fs.statSync(p).isDirectory()) continue;
          const chatsDir = path.join(p, 'chats');
          if (fs.existsSync(chatsDir)) {
            try {
              total += geminiChatFiles(chatsDir).filter((f) =>
                counts(path.join(chatsDir, f))
              ).length;
            } catch {
              /* ignore */
            }
          }
        } catch {
          continue;
        }
      }
    } catch {
      /* ignore */
    }
  }
  // Antigravity brain transcripts (CLI + IDE surfaces).
  for (const surface of ['antigravity-cli', 'antigravity-ide']) {
    const brainDir = path.join(os.homedir(), '.gemini', surface, 'brain');
    if (!fs.existsSync(brainDir)) continue;
    try {
      for (const conv of fs.readdirSync(brainDir)) {
        const convPath = path.join(brainDir, conv);
        try {
          if (!fs.statSync(convPath).isDirectory()) continue;
          const transcript = antigravityTranscriptPath(convPath);
          if (transcript && counts(transcript)) total += 1;
        } catch {
          continue;
        }
      }
    } catch {
      /* ignore */
    }
  }
  // GitHub Copilot CLI session event logs.
  const copilotDir = path.join(os.homedir(), '.copilot', 'session-state');
  if (fs.existsSync(copilotDir)) {
    try {
      for (const sid of fs.readdirSync(copilotDir)) {
        const events = path.join(copilotDir, sid, 'events.jsonl');
        if (fs.existsSync(events) && counts(events)) total += 1;
      }
    } catch {
      /* ignore */
    }
  }
  total += listCodexSessionFiles().filter((f) => counts(f)).length;
  return total;
}

function renderProgressBar(done: number, total: number, lines: number): void {
  const width = 28;
  const pct = total > 0 ? done / total : 0;
  const filled = Math.min(width, Math.round(pct * width));
  const bar = '█'.repeat(filled) + '░'.repeat(width - filled);
  const fileLabel = total > 0 ? `${done}/${total} files` : `${done} files`;
  const lineLabel = lines > 0 ? chalk.dim(`  ${lines.toLocaleString()} lines`) : '';
  process.stdout.write(
    `\r  ${chalk.cyan('Scanning')}  [${chalk.cyan(bar)}]  ${chalk.dim(fileLabel)}${lineLabel}  `
  );
}

/**
 * Per-project body of scanClaudeHistory, extracted so both the sync walker
 * (used by `node9 scan` CLI) and the async chunked variant (used by the
 * dashboard's startScanWalk) can share identical logic. Mutates `result`.
 *
 * The three early-returns mirror the original outer-loop `continue`s:
 * not-a-directory, stat failure, and readdir failure all skip the project
 * silently — same forgiving behavior the CLI has shipped with for months.
 */
/**
 * Per-file body of the Claude scan walker. Extracted so both the sync
 * processClaudeProject and the async processClaudeProjectAsync can share
 * the actual analysis work — the only difference between them is whether
 * they yield to the event loop between files.
 *
 * Yielding per file (instead of per project) drops the q-quit lag during
 * an in-flight [2] walk from ~1 s (one project of work) to ~10-30 ms
 * (one file of work).
 */
async function processClaudeFile(
  file: string,
  projPath: string,
  projLabel: string,
  judge: HistoryJudge,
  judgeFrom: Date | null,
  result: ScanResult,
  dedup: ScanDedup,
  canaryVals: readonly CanaryScanValue[],
  onLine?: () => void
): Promise<boolean> {
  // The file is judged from `judgeFrom` (the window start less the state
  // lookback; null = whole) into day buckets; the caller applies the window
  // when it merges (fw#406). A file is a session: it counts once.

  // basename, not the whole relative path: a nested transcript would
  // otherwise get a session id like 'subagents/agent-x'.
  const sessionId = sessionIdOf(file);
  // Per-session totals, so loop waste can be priced at THIS session's rate
  // instead of a fleet average. Pushed once at the end of the file.
  const session: SessionCost = { sessionId, costUSD: 0, toolCalls: 0 };

  let raw: string;
  try {
    raw = fs.readFileSync(path.join(projPath, file), 'utf-8');
  } catch {
    return false;
  }

  const sessionCalls: Array<{
    toolName: string;
    input: Record<string, unknown>;
    timestamp: string;
  }> = [];

  // Maps tool_use id → file extension so tool_result scanning can skip code files
  const toolUseFilePaths = new Map<string, string>();
  // Maps tool_use id → tool name, so a tool result can feed the session state.
  const toolUseNames = new Map<string, string>();
  const toolUseInputs = new Map<string, unknown>();

  // Metric: secrets before first useful edit
  let firstDlpTs: string | null = null;
  let firstEditTs: string | null = null;

  const projDir = path.basename(projPath);
  let rootKnown = false;

  for (const line of raw.split('\n')) {
    if (!line.trim()) continue;
    onLine?.();

    let entry: JournalEntry;
    try {
      entry = JSON.parse(line) as JournalEntry;
    } catch {
      continue;
    }

    // The folder the session was started in (fw#536): Claude names the
    // project directory after it, so the entry whose cwd spells that name
    // is the session root. Read before the window cut: the first entries
    // carry it.
    if (!rootKnown && typeof entry.cwd === 'string' && claudeDirNameOf(entry.cwd) === projDir) {
      judge.setSessionRoot(sessionId, entry.cwd);
      rootKnown = true;
    }

    if (entry.type !== 'assistant' && entry.type !== 'user') continue;
    if (beforeJudged(judgeFrom, entry.timestamp)) continue;

    const day = dayOf(result, entry.timestamp);
    if (result.sessions === 0) result.sessions = 1;

    // Track date range
    if (entry.timestamp) {
      if (!result.firstDate || entry.timestamp < result.firstDate)
        result.firstDate = entry.timestamp;
      if (!result.lastDate || entry.timestamp > result.lastDate) result.lastDate = entry.timestamp;
    }

    // ── User prompt DLP scan ───────────────────────────────────────────
    if (entry.type === 'user') {
      const content = entry.message?.content;
      // The user's own words, as the UserPromptSubmit hook hands them to the
      // daemon: a memory write that repeats them carries nothing from a read
      // (node9Firewall#536). A prompt is a plain string or text blocks; a
      // line the host wrote itself, a subagent's brief and a background
      // agent's report are not the user's. Where the transcript names the
      // writer it decides; the text is still read for the host's own marks.
      // A line that carries a tool result is the tool's, text blocks and all.
      const human = entry.origin?.kind === undefined || entry.origin.kind === 'human';
      const carriesResult = Array.isArray(content) && content.some((b) => b.type === 'tool_result');
      if (
        !entry.isMeta &&
        !entry.isSidechain &&
        !entry.isCompactSummary &&
        human &&
        !carriesResult
      ) {
        const typed =
          typeof content === 'string'
            ? (content as string)
            : Array.isArray(content)
              ? content
                  .filter((b) => b.type === 'text')
                  .map((b) => String((b as Record<string, unknown>)['text'] ?? ''))
                  .join('\n')
              : '';
        const own = typedByUser(typed);
        if (own.trim()) judge.noteUserPrompt(sessionId, own, entry.timestamp ?? '', entry.cwd);
      }
      if (Array.isArray(content)) {
        const text = content
          .filter((b) => b.type === 'text')
          .map((b) => (b as Record<string, unknown>)['text'] ?? '')
          .join('\n');
        if (text) {
          const decoysHere0 = recordCanaries(
            { text },
            'user-prompt',
            entry.timestamp ?? '',
            projLabel,
            sessionId,
            'claude',
            result,
            dedup,
            canaryVals
          );
          const dlpMatch = secretIn(forLeakScan({ text }, decoysHere0));
          if (dlpMatch) {
            const k = dlpKey(dlpMatch, projLabel, entry.timestamp ?? '');
            if (!dedup.dlpKeys.has(k)) {
              dedup.dlpKeys.add(k);
              leakListFor(result, dlpMatch).push({
                ...dlpMatch,
                toolName: 'user-prompt',
                timestamp: entry.timestamp ?? '',
                project: projLabel,
                sessionId,
                agent: 'claude',
              });
            }
          }
        }

        // ── Tool result DLP scan ─────────────────────────────────────
        // Secrets that Claude read back (file contents, command output)
        // are stored in tool_result blocks inside user-role entries.
        // Skip code files — they contain auth patterns in source code
        // that are not real secrets (template literals, test fixtures, etc.)
        for (const block of content) {
          if (block.type !== 'tool_result') continue;
          // Before every skip below: a call that printed nothing ran too.
          if (block.tool_use_id && block.is_error !== true)
            judge.noteCallRan(sessionId, block.tool_use_id);
          const filePath = block.tool_use_id ? toolUseFilePaths.get(block.tool_use_id) : undefined;
          if (filePath) {
            const ext = path.extname(filePath).toLowerCase();
            if (CODE_EXTENSIONS.has(ext)) continue;
          }
          const resultText =
            typeof block.content === 'string'
              ? block.content
              : Array.isArray(block.content)
                ? block.content.map((c) => c.text ?? '').join('\n')
                : null;
          if (!resultText) continue;
          // Skip tool_result blocks that are clearly node9's own output
          // (DLP verdict struct, security alert text). Otherwise the
          // scanner re-detects its own redactor output as a "leak".
          if (isNode9SelfOutput(resultText)) continue;
          const resultTool = block.tool_use_id ? toolUseNames.get(block.tool_use_id) : undefined;
          if (resultTool)
            judge.noteToolResult(sessionId, resultTool, entry.timestamp ?? '', entry.cwd, {
              input: block.tool_use_id ? toolUseInputs.get(block.tool_use_id) : undefined,
              output: resultText,
            });
          const decoysHere1 = recordCanaries(
            { text: resultText },
            'tool-result',
            entry.timestamp ?? '',
            projLabel,
            sessionId,
            'claude',
            result,
            dedup,
            canaryVals
          );
          const dlpMatch = secretIn(forLeakScan({ text: resultText }, decoysHere1));
          if (dlpMatch) {
            // NO fixture demotion here. It ran on dlpMatch.redactedSample, i.e. on
            // maskSecret's OUTPUT, whose asterisks are themselves "6+ repeated
            // characters", so every credential of 14 characters or more was silently
            // dropped: 75 of 75 real tool-result findings on measured history. It
            // could not be repaired in place either, because only four leading and
            // four trailing characters of the secret survive the mask. The job it
            // attempted is done one layer down and on the RAW value, by DLP_STOPWORDS
            // in the engine, before scanArgs returns at all.
            if (firstDlpTs === null && dlpMatch.evidence === 'format')
              firstDlpTs = entry.timestamp ?? null;
            judge.noteOutputSecret(sessionId, dlpMatch.patternName, entry.timestamp ?? '');
            const k = dlpKey(dlpMatch, projLabel, entry.timestamp ?? '');
            if (!dedup.dlpKeys.has(k)) {
              dedup.dlpKeys.add(k);
              leakListFor(result, dlpMatch).push({
                ...dlpMatch,
                toolName: 'tool-result',
                timestamp: entry.timestamp ?? '',
                project: projLabel,
                sessionId,
                agent: 'claude',
              });
            }
          }
        }
      }
      continue;
    }

    // Cost
    const usage = entry.message?.usage;
    const model = entry.message?.model;
    if (usage && model) {
      const p = claudeModelPrice(model);
      if (p) {
        const rowCost =
          (usage.input_tokens ?? 0) * p.i +
          (usage.output_tokens ?? 0) * p.o +
          (usage.cache_creation_input_tokens ?? 0) * p.cw +
          (usage.cache_read_input_tokens ?? 0) * p.cr;
        result.totalCostUSD += rowCost;
        session.costUSD += rowCost;
        day.costUSD += rowCost;
      } else {
        noteUnpriced(
          result,
          day,
          model,
          (usage.input_tokens ?? 0) +
            (usage.output_tokens ?? 0) +
            (usage.cache_creation_input_tokens ?? 0) +
            (usage.cache_read_input_tokens ?? 0)
        );
      }
    }

    // Tool calls
    const content = entry.message?.content;
    if (!Array.isArray(content)) continue;

    for (const block of content) {
      if (block.type !== 'tool_use') continue;
      result.totalToolCalls++;
      session.toolCalls++;
      day.toolCalls++;

      const toolName = block.name ?? '';
      countMcpCall(result, toolName, day);
      const toolNameLower = toolName.toLowerCase();
      const input = block.input ?? {};

      // Record file path for tool_result DLP filtering
      if (block.id && typeof input.file_path === 'string') {
        toolUseFilePaths.set(block.id, input.file_path);
      }
      if (block.id) toolUseNames.set(block.id, toolName);
      if (block.id) toolUseInputs.set(block.id, input);

      sessionCalls.push({ toolName, input, timestamp: entry.timestamp ?? '' });

      if (toolNameLower === 'bash' || toolNameLower === 'execute_bash') {
        result.bashCalls++;
        day.bashCalls++;
      }

      // Track first edit/write for early-secrets metric
      if (
        firstEditTs === null &&
        (toolNameLower === 'edit' ||
          toolNameLower === 'write' ||
          toolNameLower === 'write_file' ||
          toolNameLower === 'edit_file' ||
          toolNameLower === 'multiedit')
      ) {
        firstEditTs = entry.timestamp ?? null;
      }

      // Skip node9's own read-only CLI calls
      const rawCmd = String(input.command ?? '').trimStart();
      if (/^node9\s+(scan|explain|report|tail|dlp|status|sessions|audit)\b/.test(rawCmd)) continue;

      // ── Decoys in the arguments ────────────────────────────────────
      // The registry pass counts every planted value the call carried; the
      // gate below stops at the first (corpus S6/S6b, S9).
      const canaryInInput = recordCanaries(
        input,
        toolName,
        entry.timestamp ?? '',
        projLabel,
        sessionId,
        'claude',
        result,
        dedup,
        canaryVals
      );
      // One judgement path: the live gate through the forecast entry (fw#399).
      const judged = await judge.judge(
        {
          agent: 'claude',
          toolName,
          input,
          scrubbed: canaryInInput.length ? scrubDecoys(input, canaryInInput) : undefined,
          timestamp: entry.timestamp ?? '',
          sessionId,
          project: projLabel,
          ...(block.id && { callId: block.id }),
          ...(entry.sessionId && { parentSessionId: entry.sessionId }),
          cwd: entry.cwd,
        },
        result,
        dedup
      );
      addUnknown(day, judged.verdict.unknown);
      if (judged.keyMatched && firstDlpTs === null) firstDlpTs = entry.timestamp ?? null;
    }
  }
  result.loopFindings.push(...detectLoops(sessionCalls, projLabel, sessionId, 'claude'));

  // Metric 1: secret entered context before first useful edit
  if (firstDlpTs !== null && (firstEditTs === null || firstDlpTs < firstEditTs)) {
    result.sessionsWithEarlySecrets++;
  }

  // Record the session even at zero cost: an empty record says "we looked and
  // this session priced at nothing", which a consumer must be able to tell
  // apart from "we have no record of this session at all".
  result.perSession.push(session);
  return true;
}

/**
 * Sync wrapper used by the CLI (`node9 scan`) and the daemon. Walks every
 * project under ~/.claude/projects, applying processClaudeFile per session.
 */
async function processClaudeProject(
  proj: string,
  projectsDir: string,
  judge: HistoryJudge,
  cache: ScanCache,
  startDate: Date | null,
  result: ScanResult,
  dedup: ScanDedup,
  canaryVals: readonly CanaryScanValue[],
  onProgress?: (done: number) => void,
  onLine?: () => void
): Promise<void> {
  const projPath = path.join(projectsDir, proj);
  try {
    if (!fs.statSync(projPath).isDirectory()) return;
  } catch {
    return;
  }

  const projLabel = claudeProjectLabel(proj);

  let files: string[];
  try {
    files = listSessionFiles(projPath);
  } catch {
    return;
  }

  for (const file of files) {
    const filePath = path.join(projPath, file);
    const stamp = fileStamp(filePath);
    if (!fileMayHoldWindow(stamp, startDate)) continue;
    result.filesScanned++;
    onProgress?.(result.filesScanned);
    const judgeFrom = judgeFromFor(startDate);
    const cached = stamp ? cache.get(filePath, stamp, judge, judgeFrom) : null;
    if (cached) {
      mergeFileScan(result, cached, dedup, startDate);
      continue;
    }
    const fileResult = emptyScan();
    const fileDedup = emptyScanDedup();
    const read = await processClaudeFile(
      file,
      projPath,
      projLabel,
      judge,
      judgeFrom,
      fileResult,
      fileDedup,
      canaryVals,
      onLine
    );
    if (read && stamp) cache.put(filePath, stamp, 'claude', fileResult, judge, judgeFrom);
    mergeFileScan(result, fileResult, dedup, startDate);
    // A turn of the event loop per file: Ctrl-C can then flush the cache.
    await yieldTick();
  }
}

/**
 * Async variant used by the dashboard. Mirrors processClaudeProject but
 * awaits yieldTick() between FILES (not projects) so the event loop's
 * Poll phase can dispatch stdin keypresses (q / Ctrl+C / view switch)
 * with at most one file of latency (~10-30 ms) instead of one project
 * (~100-500 ms).
 */
async function processClaudeProjectAsync(
  proj: string,
  projectsDir: string,
  judge: HistoryJudge,
  cache: ScanCache,
  startDate: Date | null,
  result: ScanResult,
  dedup: ScanDedup,
  canaryVals: readonly CanaryScanValue[],
  onProgress?: (done: number) => void,
  onLine?: () => void
): Promise<void> {
  const projPath = path.join(projectsDir, proj);
  try {
    if (!fs.statSync(projPath).isDirectory()) return;
  } catch {
    return;
  }

  const projLabel = claudeProjectLabel(proj);

  let files: string[];
  try {
    files = listSessionFiles(projPath);
  } catch {
    return;
  }

  for (const file of files) {
    const filePath = path.join(projPath, file);
    const stamp = fileStamp(filePath);
    if (!fileMayHoldWindow(stamp, startDate)) continue;
    result.filesScanned++;
    onProgress?.(result.filesScanned);
    const judgeFrom = judgeFromFor(startDate);
    const cached = stamp ? cache.get(filePath, stamp, judge, judgeFrom) : null;
    if (cached) {
      mergeFileScan(result, cached, dedup, startDate);
      continue;
    }
    const fileResult = emptyScan();
    const fileDedup = emptyScanDedup();
    const read = await processClaudeFile(
      file,
      projPath,
      projLabel,
      judge,
      judgeFrom,
      fileResult,
      fileDedup,
      canaryVals,
      onLine
    );
    if (read && stamp) cache.put(filePath, stamp, 'claude', fileResult, judge, judgeFrom);
    mergeFileScan(result, fileResult, dedup, startDate);
    // A turn of the event loop per file: Ctrl-C can then flush the cache.
    await yieldTick();
    await yieldTick();
  }
}

/** The project directory name Claude gives a session started in `cwd`:
 *  every character that is not a letter or a digit becomes `-`. */
function claudeDirNameOf(cwd: string): string {
  return cwd.replace(/[^A-Za-z0-9]/g, '-');
}

/** Claude names a project directory after the session's cwd with every `/`
 *  turned into `-` (`-home-user-proj`). Decode it and make it home-relative;
 *  the old `homedir` replacement never matched the dashed form (fw#404). */
function claudeProjectLabel(dirName: string): string {
  const name = decodeURIComponent(dirName);
  // Match the home directory in its dashed form first: decoding the whole
  // name would turn a dash inside the home path itself into a slash.
  const homeDashed = os.homedir().replace(/\//g, '-');
  const label = name.startsWith(homeDashed)
    ? '~' + decodeProjectDirName(name.slice(homeDashed.length))
    : decodeProjectDirName(name);
  return stripTerminalEscapes(label).slice(0, 40);
}

/** Promise that resolves on the next event-loop tick. The async walker
 *  awaits this between projects so ink can repaint the loading state. */
function yieldTick(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

function emptyClaudeScan(): ScanResult {
  return {
    filesScanned: 0,
    sessions: 0,
    totalToolCalls: 0,
    bashCalls: 0,
    findings: [],
    dlpFindings: [],
    canaryFindings: [],
    loopFindings: [],
    totalCostUSD: 0,
    firstDate: null,
    lastDate: null,
    sessionsWithEarlySecrets: 0,
    perSession: [],
  };
}

/** An empty per-file result; the parsers fill one per transcript and merge. */
export function emptyScan(): ScanResult {
  return emptyClaudeScan();
}

export interface ScanOptions {
  /** Reuse per-file results from `~/.node9/scan-cache` (fw#400). Default on;
   *  `--no-cache` and NODE9_SCAN_CACHE=0 turn it off. */
  cache?: boolean;
}

function openScanCache(judge: HistoryJudge, opts: ScanOptions): ScanCache {
  return new ScanCache({
    configHash: configHashOf(judge.configFor(undefined)),
    enabled: opts.cache !== false && process.env.NODE9_SCAN_CACHE !== '0',
  });
}

/**
 * Merge one transcript's result into the run's. The run-wide dedup (a rule
 * finding repeated across sessions, a leak repeated across files) is applied
 * here, with the same keys the per-file pass used, so a cached file and a
 * freshly judged one merge the same way.
 */
export function mergeFileScan(
  result: ScanResult,
  file: ScanResult,
  dedup: ScanDedup,
  startDate: Date | null = null
): void {
  // The file was judged whole; the window selects its days (fw#406). An
  // event without a timestamp is in every window, as it always was.
  const startKey = startDate ? dayKey(startDate) : null;
  const dayIn = (key: string) => !startKey || key === 'unknown' || key >= startKey;
  const tsIn = (ts: string | undefined) => dayIn(dayKey(ts || undefined));
  const days = Object.entries(file.days ?? {}).filter(([k]) => dayIn(k));
  const inWindow = !startKey || days.some(([, d]) => d.events > 0 || d.toolCalls > 0);

  if (!startKey) {
    result.sessions += file.sessions;
    result.totalToolCalls += file.totalToolCalls;
    result.bashCalls += file.bashCalls;
    result.totalCostUSD += file.totalCostUSD;
    result.sessionsWithEarlySecrets += file.sessionsWithEarlySecrets;
    if (file.firstDate && (!result.firstDate || file.firstDate < result.firstDate))
      result.firstDate = file.firstDate;
    if (file.lastDate && (!result.lastDate || file.lastDate > result.lastDate))
      result.lastDate = file.lastDate;
    if (file.mcpCalls) result.mcpCalls = (result.mcpCalls ?? 0) + file.mcpCalls;
    for (const [server, n] of Object.entries(file.mcpByServer ?? {})) {
      result.mcpByServer ??= {};
      result.mcpByServer[server] = (result.mcpByServer[server] ?? 0) + n;
    }
    for (const [what, n] of Object.entries(file.unknownInputs ?? {})) {
      result.unknownInputs ??= {};
      result.unknownInputs[what] = (result.unknownInputs[what] ?? 0) + n;
    }
    for (const [model, n] of Object.entries(file.unpricedTokens ?? {})) {
      result.unpricedTokens ??= {};
      result.unpricedTokens[model] = (result.unpricedTokens[model] ?? 0) + n;
    }
  } else {
    if (inWindow) {
      result.sessions += Math.min(1, file.sessions);
      result.sessionsWithEarlySecrets += file.sessionsWithEarlySecrets;
    }
    for (const [, d] of days) {
      result.totalToolCalls += d.toolCalls;
      result.bashCalls += d.bashCalls;
      result.totalCostUSD += d.costUSD;
      if (d.mcpCalls) result.mcpCalls = (result.mcpCalls ?? 0) + d.mcpCalls;
      for (const [server, n] of Object.entries(d.mcpByServer)) {
        result.mcpByServer ??= {};
        result.mcpByServer[server] = (result.mcpByServer[server] ?? 0) + n;
      }
      for (const [what, n] of Object.entries(d.unknownInputs)) {
        result.unknownInputs ??= {};
        result.unknownInputs[what] = (result.unknownInputs[what] ?? 0) + n;
      }
      for (const [model, n] of Object.entries(d.unpricedTokens ?? {})) {
        result.unpricedTokens ??= {};
        result.unpricedTokens[model] = (result.unpricedTokens[model] ?? 0) + n;
      }
      if (d.first && (!result.firstDate || d.first < result.firstDate)) result.firstDate = d.first;
      if (d.last && (!result.lastDate || d.last > result.lastDate)) result.lastDate = d.last;
    }
  }
  // Session cost rows price loops at the session's own rate: whole-session
  // figures, kept when the session touches the window.
  if (inWindow) result.perSession.push(...file.perSession);
  result.loopFindings.push(...file.loopFindings.filter((l) => tsIn(l.timestamp)));
  for (const f of [...file.findings, ...(file.notedFindings ?? [])]) {
    if (!tsIn(f.timestamp)) continue;
    const k = findingDedupKey(f);
    if (dedup.findingsKeys.has(k)) continue;
    dedup.findingsKeys.add(k);
    listFor(result, f).push(f);
  }
  for (const p of file.pendingPackages ?? []) {
    if (!tsIn(p.call.timestamp)) continue;
    result.pendingPackages ??= [];
    result.pendingPackages.push(p);
  }
  for (const d of [...file.dlpFindings, ...(file.possibleSecrets ?? [])]) {
    if (!tsIn(d.timestamp)) continue;
    const k = dlpDedupKey(d);
    if (dedup.dlpKeys.has(k)) continue;
    dedup.dlpKeys.add(k);
    leakListFor(result, d).push(d);
  }
  for (const c of file.canaryFindings) {
    if (!tsIn(c.timestamp)) continue;
    const k = `canary|${c.canaryId}|${c.sessionId}|${c.agent}`;
    const existing = dedup.canaryIndex.get(k);
    if (existing) {
      existing.count += c.count;
      if (c.timestamp && (!existing.timestamp || c.timestamp < existing.timestamp))
        existing.timestamp = c.timestamp;
      continue;
    }
    dedup.canaryIndex.set(k, c);
    result.canaryFindings.push(c);
  }
}

export async function scanClaudeHistory(
  startDate: Date | null,
  onProgress?: (done: number) => void,
  onLine?: () => void,
  opts: ScanOptions = {}
): Promise<ScanResult> {
  const projectsDir = path.join(os.homedir(), '.claude', 'projects');
  const result = emptyClaudeScan();

  if (!fs.existsSync(projectsDir)) return result;

  let projDirs: string[];
  try {
    projDirs = fs.readdirSync(projectsDir);
  } catch {
    return result;
  }

  const judge = new HistoryJudge();
  const cache = openScanCache(judge, opts);
  const dedup = emptyScanDedup();
  // Read the registry ONCE per scan invocation and pass it down (never per line).
  const canaryVals = safeCanaryScanValues();

  for (const proj of projDirs) {
    await processClaudeProject(
      proj,
      projectsDir,
      judge,
      cache,
      startDate,
      result,
      dedup,
      canaryVals,
      onProgress,
      onLine
    );
  }

  cache.close();
  result.policy = judge.policy(result.unknownInputs ?? {});
  return result;
}

/**
 * Async variant of scanClaudeHistory used by the dashboard. Yields to the
 * event loop between projects so the UI can repaint and process keypresses
 * (q / Ctrl+C / view switch) while the walk is in flight. The CLI keeps
 * using the sync version above — a print-and-exit flow has no UI to keep
 * responsive and pays no benefit from chunking.
 */
export async function scanClaudeHistoryAsync(
  startDate: Date | null,
  onProgress?: (done: number) => void,
  onLine?: () => void,
  opts: ScanOptions = {}
): Promise<ScanResult> {
  const projectsDir = path.join(os.homedir(), '.claude', 'projects');
  const result = emptyClaudeScan();

  if (!fs.existsSync(projectsDir)) return result;

  let projDirs: string[];
  try {
    projDirs = fs.readdirSync(projectsDir);
  } catch {
    return result;
  }

  const judge = new HistoryJudge();
  const cache = openScanCache(judge, opts);
  const dedup = emptyScanDedup();
  // Read the registry ONCE per scan invocation and pass it down (never per line).
  const canaryVals = safeCanaryScanValues();

  for (const proj of projDirs) {
    await processClaudeProjectAsync(
      proj,
      projectsDir,
      judge,
      cache,
      startDate,
      result,
      dedup,
      canaryVals,
      onProgress,
      onLine
    );
  }

  cache.close();
  result.policy = judge.policy(result.unknownInputs ?? {});
  return result;
}

// ---------------------------------------------------------------------------
// Gemini history scanner
// ---------------------------------------------------------------------------

export async function scanGeminiHistory(
  startDate: Date | null,
  onProgress?: (done: number) => void,
  onLine?: () => void,
  opts: ScanOptions = {}
): Promise<ScanResult> {
  const canaryVals = safeCanaryScanValues();
  const tmpDir = path.join(os.homedir(), '.gemini', 'tmp');
  const result: ScanResult = {
    filesScanned: 0,
    sessions: 0,
    totalToolCalls: 0,
    bashCalls: 0,
    findings: [],
    dlpFindings: [],
    canaryFindings: [],
    loopFindings: [],
    totalCostUSD: 0,
    firstDate: null,
    lastDate: null,
    sessionsWithEarlySecrets: 0,
    perSession: [],
  };
  const dedup = emptyScanDedup();

  if (!fs.existsSync(tmpDir)) return result;

  let slugDirs: string[];
  try {
    slugDirs = fs.readdirSync(tmpDir);
  } catch {
    return result;
  }

  const judge = new HistoryJudge();
  const cache = openScanCache(judge, opts);

  for (const slug of slugDirs) {
    const slugPath = path.join(tmpDir, slug);
    try {
      if (!fs.statSync(slugPath).isDirectory()) continue;
    } catch {
      continue;
    }

    let projLabel = stripTerminalEscapes(slug).slice(0, 40);
    try {
      projLabel = stripTerminalEscapes(
        fs.readFileSync(path.join(slugPath, '.project_root'), 'utf-8').trim()
      )
        .replace(os.homedir(), '~')
        .slice(0, 40);
    } catch {}

    const chatsDir = path.join(slugPath, 'chats');
    if (!fs.existsSync(chatsDir)) continue;

    let chatFiles: string[];
    try {
      chatFiles = geminiChatFiles(chatsDir);
    } catch {
      continue;
    }

    for (const chatFile of chatFiles) {
      const sessionId = chatFile.replace(/\.jsonl?$/, '');
      const filePath = path.join(chatsDir, chatFile);
      const stamp = fileStamp(filePath);
      if (!fileMayHoldWindow(stamp, startDate)) continue;
      result.filesScanned++;
      onProgress?.(result.filesScanned);
      const cached = stamp ? cache.get(filePath, stamp, judge, judgeFromFor(startDate)) : null;
      if (cached) {
        mergeFileScan(result, cached, dedup, startDate);
        continue;
      }
      const fileResult = emptyScan();
      const fileDedup = emptyScanDedup();

      let raw: string;
      try {
        raw = fs.readFileSync(path.join(chatsDir, chatFile), 'utf-8');
      } catch {
        continue;
      }

      const sessionCalls: Array<{
        toolName: string;
        input: Record<string, unknown>;
        timestamp: string;
      }> = [];

      let session: GeminiSessionFile;
      try {
        if (chatFile.endsWith('.jsonl')) {
          // One JSON message per line. The first line is a session header
          // (kind/projectHash) whose type isn't 'user'/'gemini', so the
          // message loop below ignores it. Same message shape otherwise.
          const messages = raw
            .split('\n')
            .filter((l) => l.trim())
            .map((l): unknown => {
              try {
                return JSON.parse(l);
              } catch {
                return null;
              }
            })
            .filter((m) => m !== null);
          session = { messages: messages as GeminiSessionFile['messages'] };
        } else {
          session = JSON.parse(raw) as GeminiSessionFile;
        }
      } catch {
        continue;
      }

      for (const msg of session.messages ?? []) {
        onLine?.();
        // ── User prompt DLP scan ─────────────────────────────────────────
        if (msg.type === 'user') {
          const content = msg.content;
          const text = Array.isArray(content)
            ? content.map((c) => c.text ?? '').join('\n')
            : typeof content === 'string'
              ? content
              : '';
          if (text) {
            const decoysHere3 = recordCanaries(
              { text },
              'user-prompt',
              msg.timestamp ?? '',
              projLabel,
              sessionId,
              'gemini',
              fileResult,
              fileDedup,
              canaryVals
            );
            const dlpMatch = secretIn(forLeakScan({ text }, decoysHere3));
            if (dlpMatch) {
              const k = dlpKey(dlpMatch, projLabel, msg.timestamp ?? '');
              if (!fileDedup.dlpKeys.has(k)) {
                fileDedup.dlpKeys.add(k);
                leakListFor(fileResult, dlpMatch).push({
                  ...dlpMatch,
                  toolName: 'user-prompt',
                  timestamp: msg.timestamp ?? '',
                  project: projLabel,
                  sessionId,
                  agent: 'gemini',
                });
              }
            }
          }
          continue;
        }

        if (msg.type !== 'gemini') continue;
        if (beforeJudged(judgeFromFor(startDate), msg.timestamp)) continue;

        const day = dayOf(fileResult, msg.timestamp);
        if (fileResult.sessions === 0) fileResult.sessions = 1;

        if (msg.timestamp) {
          if (!fileResult.firstDate || msg.timestamp < fileResult.firstDate)
            fileResult.firstDate = msg.timestamp;
          if (!fileResult.lastDate || msg.timestamp > fileResult.lastDate)
            fileResult.lastDate = msg.timestamp;
        }

        const tokens = msg.tokens;
        const model = msg.model;
        if (tokens && model) {
          const p = geminiModelPrice(model);
          if (p) {
            const nonCached = Math.max(0, tokens.input - tokens.cached);
            const cost = nonCached * p.i + tokens.cached * p.cr + tokens.output * p.o;
            fileResult.totalCostUSD += cost;
            day.costUSD += cost;
          } else {
            // `input` already includes the cached part.
            noteUnpriced(fileResult, day, model, tokens.input + tokens.output);
          }
        }

        for (const tc of msg.toolCalls ?? []) {
          fileResult.totalToolCalls++;
          day.toolCalls++;
          const toolName = tc.name ?? '';
          countMcpCall(fileResult, toolName, day);
          const toolNameLower = toolName.toLowerCase();
          const input = tc.args ?? {};

          sessionCalls.push({ toolName, input, timestamp: msg.timestamp ?? '' });

          if (toolNameLower === 'run_shell_command' || toolNameLower === 'shell') {
            fileResult.bashCalls++;
            day.bashCalls++;
          }

          const rawCmd = String(input.command ?? '').trimStart();
          if (/^node9\s+(scan|explain|report|tail|dlp|status|sessions|audit)\b/.test(rawCmd))
            continue;

          const decoysHere4 = recordCanaries(
            input,
            toolName,
            msg.timestamp ?? '',
            projLabel,
            sessionId,
            'gemini',
            fileResult,
            fileDedup,
            canaryVals
          );
          // One judgement path: the live gate through the forecast entry (fw#399).
          const judged = await judge.judge(
            {
              agent: 'gemini',
              toolName,
              input,
              scrubbed: decoysHere4.length ? scrubDecoys(input, decoysHere4) : undefined,
              timestamp: msg.timestamp ?? '',
              sessionId,
              project: projLabel,
            },
            fileResult,
            fileDedup
          );
          addUnknown(day, judged.verdict.unknown);
        }
      }
      fileResult.loopFindings.push(...detectLoops(sessionCalls, projLabel, sessionId, 'gemini'));
      if (stamp) cache.put(filePath, stamp, 'gemini', fileResult, judge, judgeFromFor(startDate));
      mergeFileScan(result, fileResult, dedup, startDate);
      // A turn of the event loop per file: Ctrl-C can then flush the cache.
      await yieldTick();
    }
  }

  cache.close();
  result.policy = judge.policy(result.unknownInputs ?? {});
  return result;
}

// ---------------------------------------------------------------------------
// Antigravity (agy) history scanner
// ---------------------------------------------------------------------------
// Antigravity stores per-conversation JSONL transcripts under
//   ~/.gemini/antigravity-cli/brain/<conv-id>/.system_generated/logs/
//   ~/.gemini/antigravity-ide/brain/<conv-id>/.system_generated/logs/
// (CLI and IDE respectively — same layout). Each line is a step:
//   { step_index, source: 'USER_EXPLICIT'|'SYSTEM'|'MODEL', type,
//     status, created_at, content?, tool_calls?: [{ name, args }] }
// We read transcript_full.jsonl — transcript.jsonl double-encodes arg
// strings ("\"echo hi\"") — falling back to transcript.jsonl for
// conversations that predate the full variant. Schema verified against
// agy 1.0.6 (doc/roadmap/antigravity-target.md §0.7).

interface AntigravityStep {
  step_index?: number;
  source?: string;
  type?: string;
  created_at?: string;
  content?: string;
  tool_calls?: Array<{ name?: string; args?: Record<string, unknown> }>;
}

/** Brain roots for both Antigravity surfaces, existing ones only. */
function antigravityBrainDirs(): string[] {
  return ['antigravity-cli', 'antigravity-ide']
    .map((surface) => path.join(os.homedir(), '.gemini', surface, 'brain'))
    .filter((p) => fs.existsSync(p));
}

/** Resolve the transcript file for one conversation dir, or null. */
function antigravityTranscriptPath(convPath: string): string | null {
  const logsDir = path.join(convPath, '.system_generated', 'logs');
  for (const name of ['transcript_full.jsonl', 'transcript.jsonl']) {
    const p = path.join(logsDir, name);
    if (fs.existsSync(p)) return p;
  }
  return null;
}

export async function scanAntigravityHistory(
  startDate: Date | null,
  onProgress?: (done: number) => void,
  onLine?: () => void,
  opts: ScanOptions = {}
): Promise<ScanResult> {
  const canaryVals = safeCanaryScanValues();
  const result: ScanResult = {
    filesScanned: 0,
    sessions: 0,
    totalToolCalls: 0,
    bashCalls: 0,
    findings: [],
    dlpFindings: [],
    canaryFindings: [],
    loopFindings: [],
    totalCostUSD: 0, // transcripts carry no token/model data
    firstDate: null,
    lastDate: null,
    sessionsWithEarlySecrets: 0,
    perSession: [],
  };
  const dedup = emptyScanDedup();

  const brainDirs = antigravityBrainDirs();
  if (brainDirs.length === 0) return result;

  const judge = new HistoryJudge();
  const cache = openScanCache(judge, opts);

  for (const brainDir of brainDirs) {
    let convDirs: string[];
    try {
      convDirs = fs.readdirSync(brainDir);
    } catch {
      continue;
    }

    for (const conv of convDirs) {
      const convPath = path.join(brainDir, conv);
      try {
        if (!fs.statSync(convPath).isDirectory()) continue;
      } catch {
        continue;
      }

      const transcriptFile = antigravityTranscriptPath(convPath);
      if (!transcriptFile) continue;

      const stamp = fileStamp(transcriptFile);
      if (!fileMayHoldWindow(stamp, startDate)) continue;
      result.filesScanned++;
      onProgress?.(result.filesScanned);
      const cached = stamp
        ? cache.get(transcriptFile, stamp, judge, judgeFromFor(startDate))
        : null;
      if (cached) {
        mergeFileScan(result, cached, dedup, startDate);
        continue;
      }
      const fileResult = emptyScan();
      const fileDedup = emptyScanDedup();

      let raw: string;
      try {
        raw = fs.readFileSync(transcriptFile, 'utf-8');
      } catch {
        continue;
      }

      const sessionId = conv;
      // Project label: agy transcripts carry no project-root marker; the
      // shell tool's Cwd arg is the best available signal. Falls back to
      // the conversation id until the first run_command is seen.
      let projLabel = conv.slice(0, 8);
      const sessionCalls: Array<{
        toolName: string;
        input: Record<string, unknown>;
        timestamp: string;
      }> = [];

      for (const line of raw.split('\n')) {
        if (!line.trim()) continue;
        onLine?.();

        let step: AntigravityStep;
        try {
          step = JSON.parse(line) as AntigravityStep;
        } catch {
          continue;
        }

        const timestamp = step.created_at ?? '';
        if (beforeJudged(judgeFromFor(startDate), timestamp || undefined)) continue;
        const day = dayOf(fileResult, timestamp || undefined);
        if (fileResult.sessions === 0) fileResult.sessions = 1;

        // ── User prompt DLP scan ─────────────────────────────────────────
        if (step.type === 'USER_INPUT') {
          const text = typeof step.content === 'string' ? step.content : '';
          if (text) {
            const decoysHere5 = recordCanaries(
              { text },
              'user-prompt',
              timestamp,
              projLabel,
              sessionId,
              'antigravity',
              fileResult,
              fileDedup,
              canaryVals
            );
            const dlpMatch = secretIn(forLeakScan({ text }, decoysHere5));
            if (dlpMatch) {
              const k = dlpKey(dlpMatch, projLabel, timestamp);
              if (!fileDedup.dlpKeys.has(k)) {
                fileDedup.dlpKeys.add(k);
                leakListFor(fileResult, dlpMatch).push({
                  ...dlpMatch,
                  toolName: 'user-prompt',
                  timestamp,
                  project: projLabel,
                  sessionId,
                  agent: 'antigravity',
                });
              }
            }
          }
          continue;
        }

        if (!Array.isArray(step.tool_calls) || step.tool_calls.length === 0) continue;

        if (timestamp) {
          if (!fileResult.firstDate || timestamp < fileResult.firstDate)
            fileResult.firstDate = timestamp;
          if (!fileResult.lastDate || timestamp > fileResult.lastDate)
            fileResult.lastDate = timestamp;
        }

        for (const tc of step.tool_calls) {
          fileResult.totalToolCalls++;
          day.toolCalls++;
          const toolName = tc.name ?? '';
          countMcpCall(fileResult, toolName, day);
          const toolNameLower = toolName.toLowerCase();
          // Normalise agy's arg shape (CommandLine/Cwd → command/cwd) so
          // DLP, AST and smart-rule evaluation see Claude vocabulary —
          // same boundary mapping the live hook path uses.
          const input = canonicalToolInput(toolName, tc.args ?? {}) as Record<string, unknown>;

          sessionCalls.push({ toolName, input, timestamp });

          const shellInput = resolveShellInput(toolNameLower, input, toolInspectionMap);
          const isShellTool = shellInput.kind === 'shell';
          if (isShellTool) {
            fileResult.bashCalls++;
            day.bashCalls++;
            const cwd = String(input.cwd ?? '');
            if (cwd && projLabel === conv.slice(0, 8)) {
              projLabel = stripTerminalEscapes(cwd).replace(os.homedir(), '~').slice(0, 40);
            }
          }

          const rawCmd = String(input.command ?? '').trimStart();
          if (/^node9\s+(scan|explain|report|tail|dlp|status|sessions|audit)\b/.test(rawCmd))
            continue;

          const decoysHere6 = recordCanaries(
            input,
            toolName,
            timestamp,
            projLabel,
            sessionId,
            'antigravity',
            fileResult,
            fileDedup,
            canaryVals
          );
          // One judgement path: the live gate through the forecast entry (fw#399).
          const judged = await judge.judge(
            {
              agent: 'antigravity',
              toolName,
              input,
              scrubbed: decoysHere6.length ? scrubDecoys(input, decoysHere6) : undefined,
              timestamp: timestamp,
              sessionId,
              project: projLabel,
              cwd:
                typeof input.cwd === 'string' && path.isAbsolute(input.cwd) ? input.cwd : undefined,
            },
            fileResult,
            fileDedup
          );
          addUnknown(day, judged.verdict.unknown);
        }
      }
      fileResult.loopFindings.push(
        ...detectLoops(sessionCalls, projLabel, sessionId, 'antigravity')
      );
      if (stamp)
        cache.put(transcriptFile, stamp, 'antigravity', fileResult, judge, judgeFromFor(startDate));
      mergeFileScan(result, fileResult, dedup, startDate);
      // A turn of the event loop per file: Ctrl-C can then flush the cache.
      await yieldTick();
    }
  }

  cache.close();
  result.policy = judge.policy(result.unknownInputs ?? {});
  return result;
}

// ---------------------------------------------------------------------------
// GitHub Copilot CLI history scanner
// ---------------------------------------------------------------------------
// Copilot CLI stores one event-log per session at
//   ~/.copilot/session-state/<id>/events.jsonl
// Each line is `{type, data, id, timestamp, parentId}`. Tool calls appear
// as `type:"tool.execution_start"` with `data:{toolName, arguments, …}`;
// prompts as `type:"user.message"` (data.content / data.text). The cwd
// comes from the `session.start` event's data.context.cwd. The `bash`
// tool already uses `{command}` args, so no canonicalisation is needed.
// Schema verified against Copilot CLI 1.0.60 (doc/roadmap/copilot-target.md §0.7).

interface CopilotEvent {
  type?: string;
  timestamp?: string;
  data?: {
    toolName?: string;
    arguments?: Record<string, unknown>;
    context?: { cwd?: string };
    content?: string;
    text?: string;
  };
}

export async function scanCopilotHistory(
  startDate: Date | null,
  onProgress?: (done: number) => void,
  onLine?: () => void,
  opts: ScanOptions = {}
): Promise<ScanResult> {
  const canaryVals = safeCanaryScanValues();
  const sessionDir = path.join(os.homedir(), '.copilot', 'session-state');
  const result: ScanResult = {
    filesScanned: 0,
    sessions: 0,
    totalToolCalls: 0,
    bashCalls: 0,
    findings: [],
    dlpFindings: [],
    canaryFindings: [],
    loopFindings: [],
    totalCostUSD: 0, // event logs carry no token/cost rollup
    firstDate: null,
    lastDate: null,
    sessionsWithEarlySecrets: 0,
    perSession: [],
  };
  const dedup = emptyScanDedup();

  if (!fs.existsSync(sessionDir)) return result;

  let sessionIds: string[];
  try {
    sessionIds = fs.readdirSync(sessionDir);
  } catch {
    return result;
  }

  const judge = new HistoryJudge();
  const cache = openScanCache(judge, opts);

  for (const sessionId of sessionIds) {
    const eventsPath = path.join(sessionDir, sessionId, 'events.jsonl');
    if (!fs.existsSync(eventsPath)) continue;

    const stamp = fileStamp(eventsPath);
    if (!fileMayHoldWindow(stamp, startDate)) continue;
    result.filesScanned++;
    onProgress?.(result.filesScanned);
    const cached = stamp ? cache.get(eventsPath, stamp, judge, judgeFromFor(startDate)) : null;
    if (cached) {
      mergeFileScan(result, cached, dedup, startDate);
      continue;
    }
    const fileResult = emptyScan();
    const fileDedup = emptyScanDedup();

    let raw: string;
    try {
      raw = fs.readFileSync(eventsPath, 'utf-8');
    } catch {
      continue;
    }

    let projLabel = sessionId.slice(0, 8);
    let sessionCwd: string | undefined;
    const sessionCalls: Array<{
      toolName: string;
      input: Record<string, unknown>;
      timestamp: string;
    }> = [];

    // Cost via the SHARED parseCopilotSession — the same function the upload
    // path uses, so scan agrees with report and the cloud instead of inventing
    // its own arithmetic. (The Codex mistake, one agent over.)
    //
    // This used to be a hardcoded `totalCostUSD: 0` with the comment "event
    // logs carry no token/cost rollup". That was wrong: session.shutdown
    // carries a modelMetrics rollup with inputTokens / outputTokens /
    // cacheReadTokens / cacheWriteTokens, and costSync has been pricing it all
    // along — $0.0426 of gpt-5-mini on this machine. `scan` was the only
    // surface showing $0, and a $0 next to a real agent reads as "free",
    // which is a conclusion the opposite of the truth.
    //
    // Windowed per row date, matching the Codex fix: rows carry their own
    // `date`, so no session-level guard is needed here.
    for (const row of parseCopilotSession(raw.split('\n'))) {
      if (beforeJudged(judgeFromFor(startDate), row.date || undefined)) continue;
      fileResult.totalCostUSD += row.costUSD;
      dayOf(fileResult, row.date || undefined, false).costUSD += row.costUSD;
    }

    for (const line of raw.split('\n')) {
      if (!line.trim()) continue;
      onLine?.();

      let ev: CopilotEvent;
      try {
        ev = JSON.parse(line) as CopilotEvent;
      } catch {
        continue;
      }

      const timestamp = ev.timestamp ?? '';

      // Project label from the session.start cwd.
      if (ev.type === 'session.start') {
        const cwd = ev.data?.context?.cwd;
        if (typeof cwd === 'string' && cwd) {
          projLabel = stripTerminalEscapes(cwd).replace(os.homedir(), '~').slice(0, 40);
          if (path.isAbsolute(cwd)) sessionCwd = cwd;
        }
        continue;
      }

      if (beforeJudged(judgeFromFor(startDate), timestamp || undefined)) continue;
      const day = dayOf(fileResult, timestamp || undefined);
      if (fileResult.sessions === 0) fileResult.sessions = 1;

      // ── User prompt DLP scan ─────────────────────────────────────────
      if (ev.type === 'user.message') {
        const text = ev.data?.content ?? ev.data?.text ?? '';
        if (typeof text === 'string' && text) {
          const decoysHere7 = recordCanaries(
            { text },
            'user-prompt',
            timestamp,
            projLabel,
            sessionId,
            'copilot',
            fileResult,
            fileDedup,
            canaryVals
          );
          const dlpMatch = secretIn(forLeakScan({ text }, decoysHere7));
          if (dlpMatch) {
            const k = dlpKey(dlpMatch, projLabel, timestamp);
            if (!fileDedup.dlpKeys.has(k)) {
              fileDedup.dlpKeys.add(k);
              leakListFor(fileResult, dlpMatch).push({
                ...dlpMatch,
                toolName: 'user-prompt',
                timestamp,
                project: projLabel,
                sessionId,
                agent: 'copilot',
              });
            }
          }
        }
        continue;
      }

      if (ev.type !== 'tool.execution_start') continue;

      const toolName = ev.data?.toolName ?? '';
      const toolNameLower = toolName.toLowerCase();
      const input = (ev.data?.arguments ?? {}) as Record<string, unknown>;

      fileResult.totalToolCalls++;
      day.toolCalls++;
      countMcpCall(fileResult, toolName, day);
      sessionCalls.push({ toolName, input, timestamp });

      const shellInput = resolveShellInput(toolNameLower, input, toolInspectionMap);
      const isShellTool = shellInput.kind === 'shell';
      if (isShellTool) {
        fileResult.bashCalls++;
        day.bashCalls++;
      }

      if (timestamp) {
        if (!fileResult.firstDate || timestamp < fileResult.firstDate)
          fileResult.firstDate = timestamp;
        if (!fileResult.lastDate || timestamp > fileResult.lastDate)
          fileResult.lastDate = timestamp;
      }

      const rawCmd = String(input.command ?? '').trimStart();
      if (/^node9\s+(scan|explain|report|tail|dlp|status|sessions|audit)\b/.test(rawCmd)) continue;

      const decoysHere8 = recordCanaries(
        input,
        toolName,
        timestamp,
        projLabel,
        sessionId,
        'copilot',
        fileResult,
        fileDedup,
        canaryVals
      );
      // One judgement path: the live gate through the forecast entry (fw#399).
      const judged = await judge.judge(
        {
          agent: 'copilot',
          toolName,
          input,
          scrubbed: decoysHere8.length ? scrubDecoys(input, decoysHere8) : undefined,
          timestamp: timestamp,
          sessionId,
          project: projLabel,
          cwd: sessionCwd,
        },
        fileResult,
        fileDedup
      );
      addUnknown(day, judged.verdict.unknown);
    }
    fileResult.loopFindings.push(...detectLoops(sessionCalls, projLabel, sessionId, 'copilot'));
    if (stamp) cache.put(eventsPath, stamp, 'copilot', fileResult, judge, judgeFromFor(startDate));
    mergeFileScan(result, fileResult, dedup, startDate);
    // A turn of the event loop per file: Ctrl-C can then flush the cache.
    await yieldTick();
  }

  cache.close();
  result.policy = judge.policy(result.unknownInputs ?? {});
  return result;
}

// ---------------------------------------------------------------------------
// Codex history scanner
// ---------------------------------------------------------------------------

export async function scanCodexHistory(
  startDate: Date | null,
  onProgress?: (done: number) => void,
  onLine?: () => void,
  opts: ScanOptions = {}
): Promise<ScanResult> {
  const canaryVals = safeCanaryScanValues();
  const result: ScanResult = {
    filesScanned: 0,
    sessions: 0,
    totalToolCalls: 0,
    bashCalls: 0,
    findings: [],
    dlpFindings: [],
    canaryFindings: [],
    loopFindings: [],
    totalCostUSD: 0,
    firstDate: null,
    lastDate: null,
    sessionsWithEarlySecrets: 0,
    perSession: [],
  };
  const dedup = emptyScanDedup();

  const jsonlFiles = listCodexSessionFiles();

  const judge = new HistoryJudge();
  const cache = openScanCache(judge, opts);

  for (const filePath of jsonlFiles) {
    const stamp = fileStamp(filePath);
    if (!fileMayHoldWindow(stamp, startDate)) continue;
    result.filesScanned++;
    onProgress?.(result.filesScanned);
    const cached = stamp ? cache.get(filePath, stamp, judge, judgeFromFor(startDate)) : null;
    if (cached) {
      mergeFileScan(result, cached, dedup, startDate);
      continue;
    }
    const fileResult = emptyScan();
    const fileDedup = emptyScanDedup();

    let lines: string[];
    try {
      lines = fs.readFileSync(filePath, 'utf-8').split('\n');
    } catch {
      continue;
    }

    let sessionId = '';
    let startTime = '';
    let projLabel = '';
    let sessionCwd: string | undefined;

    const sessionCalls: Array<{
      toolName: string;
      input: Record<string, unknown>;
      timestamp: string;
    }> = [];

    for (const line of lines) {
      if (!line.trim()) continue;
      onLine?.();
      let entry: { type: string; timestamp?: string; payload?: Record<string, unknown> };
      try {
        entry = JSON.parse(line) as typeof entry;
      } catch {
        continue;
      }

      const payload = (entry.payload ?? {}) as Record<string, unknown>;

      if (entry.type === 'session_meta') {
        sessionId = String(payload['id'] ?? filePath);
        startTime = String(payload['timestamp'] ?? '');
        const cwd = String(payload['cwd'] ?? '');
        projLabel = stripTerminalEscapes(cwd.replace(os.homedir(), '~')).slice(0, 40);
        if (path.isAbsolute(cwd)) sessionCwd = cwd;
        continue;
      }

      // ── User prompt DLP scan ─────────────────────────────────────────────
      if (entry.type === 'event_msg' && payload['type'] === 'user_message') {
        const text = String(payload['message'] ?? '');
        if (text) {
          const decoysHere9 = recordCanaries(
            { text },
            'user-prompt',
            entry.timestamp ?? startTime,
            projLabel,
            sessionId,
            'codex',
            fileResult,
            fileDedup,
            canaryVals
          );
          const dlpMatch = secretIn(forLeakScan({ text }, decoysHere9));
          if (dlpMatch) {
            const k = dlpKey(dlpMatch, projLabel, entry.timestamp ?? startTime);
            if (!fileDedup.dlpKeys.has(k)) {
              fileDedup.dlpKeys.add(k);
              leakListFor(fileResult, dlpMatch).push({
                ...dlpMatch,
                toolName: 'user-prompt',
                timestamp: entry.timestamp ?? startTime,
                project: projLabel,
                sessionId,
                agent: 'codex',
              });
            }
          }
        }
        continue;
      }

      if (entry.type !== 'response_item') continue;
      if (payload['type'] !== 'function_call') continue;

      const ts = startTime;
      // The call's own clock when the line carries one (fw#399 review), the
      // session start otherwise; the judged span and the day buckets both use
      // it, so a cached and a cold run agree (fw#406 review).
      const callTs = typeof entry.timestamp === 'string' ? entry.timestamp : ts;
      if (beforeJudged(judgeFromFor(startDate), callTs || undefined)) continue;
      const day = dayOf(fileResult, callTs || undefined);
      if (fileResult.sessions === 0) fileResult.sessions = 1;

      if (ts) {
        if (!fileResult.firstDate || ts < fileResult.firstDate) fileResult.firstDate = ts;
        if (!fileResult.lastDate || ts > fileResult.lastDate) fileResult.lastDate = ts;
      }

      fileResult.totalToolCalls++;
      day.toolCalls++;
      const toolName = String(payload['name'] ?? '');
      countMcpCall(fileResult, toolName, day);
      const toolNameLower = toolName.toLowerCase();

      let input: Record<string, unknown> = {};
      try {
        input = JSON.parse(String(payload['arguments'] ?? '{}')) as Record<string, unknown>;
      } catch {}

      // Codex uses 'cmd' — normalise to 'command' so existing rules fire correctly
      if ('cmd' in input && !('command' in input)) {
        input = { ...input, command: input['cmd'] };
      }

      sessionCalls.push({ toolName, input, timestamp: ts });

      if (toolNameLower === 'exec_command' || toolNameLower === 'shell') {
        fileResult.bashCalls++;
        day.bashCalls++;
      }

      const rawCmd = String(input['command'] ?? '').trimStart();
      if (/^node9\s+(scan|explain|report|tail|dlp|status|sessions|audit)\b/.test(rawCmd)) continue;

      const decoysHere10 = recordCanaries(
        input,
        toolName,
        ts,
        projLabel,
        sessionId,
        'codex',
        fileResult,
        fileDedup,
        canaryVals
      );
      // One judgement path: the live gate through the forecast entry (fw#399).
      const judged = await judge.judge(
        {
          agent: 'codex',
          toolName,
          input,
          scrubbed: decoysHere10.length ? scrubDecoys(input, decoysHere10) : undefined,
          // The window filter uses the session start (ts); the gate's clock
          // (loop window, taint expiry) is the call's own time when the line
          // carries one.
          timestamp: callTs,
          sessionId,
          project: projLabel,
          cwd: sessionCwd,
        },
        fileResult,
        fileDedup
      );
      addUnknown(day, judged.verdict.unknown);
    }

    for (const event of parseCodexUsage(lines).events) {
      if (beforeJudged(judgeFromFor(startDate), event.timestamp || undefined)) continue;
      fileResult.totalCostUSD += event.costUSD;
      dayOf(fileResult, event.timestamp || undefined, false).costUSD += event.costUSD;
    }

    fileResult.loopFindings.push(...detectLoops(sessionCalls, projLabel, sessionId, 'codex'));
    if (stamp) cache.put(filePath, stamp, 'codex', fileResult, judge, judgeFromFor(startDate));
    mergeFileScan(result, fileResult, dedup, startDate);
    // A turn of the event loop per file: Ctrl-C can then flush the cache.
    await yieldTick();
  }

  cache.close();
  result.policy = judge.policy(result.unknownInputs ?? {});
  return result;
}

function scanShellConfig(): DlpFinding[] {
  const home = os.homedir();
  const configFiles = ['.zshrc', '.bashrc', '.bash_profile', '.profile'].map((f) =>
    path.join(home, f)
  );
  const findings: DlpFinding[] = [];
  const seen = new Set<string>();

  for (const filePath of configFiles) {
    if (!fs.existsSync(filePath)) continue;
    let lines: string[];
    try {
      lines = fs.readFileSync(filePath, 'utf-8').split('\n');
    } catch {
      continue;
    }
    const shortPath = filePath.replace(home, '~');
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const dlpMatch = secretIn(scrubLocalDefaultDbUrls({ text: trimmed }));
      if (!dlpMatch) continue;
      const k = dlpKey(dlpMatch, shortPath);
      if (!seen.has(k)) {
        seen.add(k);
        findings.push({
          ...dlpMatch,
          toolName: 'shell-config',
          timestamp: '',
          project: shortPath,
          sessionId: '',
          agent: 'shell',
        });
      }
    }
  }
  return findings;
}

function mergeScans(a: ScanResult, b: ScanResult): ScanResult {
  const dates = [a.firstDate, b.firstDate].filter(Boolean) as string[];
  const lastDates = [a.lastDate, b.lastDate].filter(Boolean) as string[];
  return {
    filesScanned: a.filesScanned + b.filesScanned,
    sessions: a.sessions + b.sessions,
    totalToolCalls: a.totalToolCalls + b.totalToolCalls,
    bashCalls: a.bashCalls + b.bashCalls,
    findings: [...a.findings, ...b.findings],
    ...((a.notedFindings || b.notedFindings) && {
      notedFindings: [...(a.notedFindings ?? []), ...(b.notedFindings ?? [])],
    }),
    dlpFindings: [...a.dlpFindings, ...b.dlpFindings],
    ...((a.possibleSecrets || b.possibleSecrets) && {
      possibleSecrets: [...(a.possibleSecrets ?? []), ...(b.possibleSecrets ?? [])],
    }),
    canaryFindings: [...a.canaryFindings, ...b.canaryFindings],
    loopFindings: [...a.loopFindings, ...b.loopFindings],
    totalCostUSD: a.totalCostUSD + b.totalCostUSD,
    firstDate: dates.length ? dates.sort()[0] : null,
    lastDate: lastDates.length ? lastDates.sort().at(-1)! : null,
    sessionsWithEarlySecrets: a.sessionsWithEarlySecrets + b.sessionsWithEarlySecrets,
    perSession: [...a.perSession, ...b.perSession],
    ...((a.policy ?? b.policy) && { policy: mergePolicy(a.policy, b.policy) }),
    mcpCalls: (a.mcpCalls ?? 0) + (b.mcpCalls ?? 0),
    mcpByServer: mergeCounts(a.mcpByServer, b.mcpByServer),
    unknownInputs: mergeCounts(a.unknownInputs, b.unknownInputs),
    ...((a.unpricedTokens || b.unpricedTokens) && {
      unpricedTokens: mergeCounts(a.unpricedTokens, b.unpricedTokens),
    }),
  };
}

function mergeCounts(
  a: Record<string, number> | undefined,
  b: Record<string, number> | undefined
): Record<string, number> {
  const out: Record<string, number> = { ...(a ?? {}) };
  for (const [k, v] of Object.entries(b ?? {})) out[k] = (out[k] ?? 0) + v;
  return out;
}

function mergePolicy(a: ScanPolicy | undefined, b: ScanPolicy | undefined): ScanPolicy {
  const base = (a ?? b)!;
  const unknownInputs = { ...base.unknownInputs };
  for (const [k, v] of Object.entries((a && b ? b : undefined)?.unknownInputs ?? {}))
    unknownInputs[k] = (unknownInputs[k] ?? 0) + v;
  return { ...base, unknownInputs };
}

// ---------------------------------------------------------------------------
// Display helpers
// ---------------------------------------------------------------------------

/** How many let-through calls the full list shows for one check. */
const NOTED_EXAMPLES = 10;

function verdictIcon(verdict: string): string {
  return verdict === 'block' ? '🛑' : '👁 ';
}

export function printFindingRow(
  f: FindingRef,
  drillDown: boolean,
  showSessionId: boolean,
  previewWidth: number
): void {
  // Older findings are dimmed across the row so a wall of recent + ancient
  // hits has clear visual hierarchy. Matches the existing DLP treatment
  // (see Credential Leaks section) so all finding rows look symmetric.
  const stale = isStaleFinding(f.timestamp);
  const ts = f.timestamp ? chalk.dim(fmtTs(f.timestamp) + '  ') : '';
  // The repository the call ran in beats the session's project slug when known.
  const where = drillDown && f.repo ? f.repo : f.project;
  const proj = chalk.dim(where.slice(0, 22).padEnd(22) + '  ');
  const agentLabel = agentBadgeText(f.agent);
  const agentBadge = stale ? chalk.dim(agentLabel) : chalk[agentColorName(f.agent)](agentLabel);
  // FindingRef.command is already the preview; fullCommand is the untruncated form.
  let cmdText: string;
  if (drillDown) {
    cmdText = f.fullCommand;
  } else {
    cmdText = f.command;
    if (cmdText.length > previewWidth) cmdText = cmdText.slice(0, previewWidth - 1) + '…';
  }
  const cmd = stale ? chalk.dim(cmdText) : chalk.gray(cmdText);
  const sessionSuffix =
    showSessionId && f.sessionId ? chalk.dim(`  → ${f.sessionId.slice(0, 8)}`) : '';
  console.log(`      ${ts}${proj}${agentBadge}${cmd}${sessionSuffix}`);
  // The full list says why this one call: the sentence the hook shows.
  if (drillDown && f.reason) console.log(chalk.dim(`        why: ${oneLine(f.reason)}`));
}

/** A reason on one line: the hook's text may hold line breaks. */
function oneLine(text: string): string {
  return stripTerminalEscapes(text).replace(/\s+/g, ' ').trim();
}

function printRuleGroup(
  rule: RuleGroup,
  topN: number,
  drillDown: boolean,
  previewWidth: number
): void {
  const findings = rule.findings;
  const ruleCount = findings.length;
  const countBadge = ruleCount > 1 ? chalk.white(` ×${ruleCount}`) : '';
  const icon = verdictIcon(rule.verdict);
  console.log(
    '    ' +
      icon +
      '  ' +
      chalk.white(rule.name) +
      countBadge +
      (rule.reason ? chalk.dim(`  — ${rule.reason}`) : '')
  );

  const shown = drillDown ? findings : findings.slice(0, topN);
  for (const f of shown) {
    printFindingRow(f, drillDown, drillDown, previewWidth);
  }
  if (!drillDown && findings.length > topN) {
    console.log(
      chalk.dim(`      … and ${findings.length - topN} more  (--drill-down for full list)`)
    );
  }
}

// ---------------------------------------------------------------------------
// Compact scorecard renderer (--compact)
// ---------------------------------------------------------------------------

/**
 * Strip the verdict prefix and shield namespace from a rule name and
 * format it for display in a compact callout.
 *   "shield:k8s:block-helm-uninstall" → "helm uninstall"
 *   "block-read-aws"                  → "read aws"
 *   "review-force-push"               → "force-push"
 */
function compactRuleLabel(name: string): string {
  // Strip shield: prefix (and any nested shield label)
  let label = name.replace(/^shield:[^:]+:/, '');
  // Strip verdict prefix
  label = label.replace(/^(block|review|allow)-/, '');
  // Light cleanup — collapse double-dashes if any
  return label.replace(/-+/g, '-');
}

export interface CompactInput {
  scan: ScanResult;
  summary: ScanSummary;
  blast: {
    reachable: BlastFinding[];
    envFindings: Array<{ key: string; patternName: string }>;
    score: number;
  };
  blastExposures: number;
  blockedCount: number;
  reviewCount: number;
  /** The add-ons installed now and what the checks found for them: the
   *  "Installed add-ons" band. Absent = no band: snapshot fixtures omit it
   *  and stay hermetic (no config read during a render). */
  addons?: AddonStanding;
  /** Installs in history that could not be checked against the
   *  malicious-package list; a line of its own above the band. */
  historyPackages?: HistoryPackages | null;
  /** Shields the gate is ACTUALLY enforcing right now — read off
   *  `getConfig().policy.appliedShields` (the apply loop's own testimony,
   *  N6). Renderers use it to phrase recommendations: an enabled shield
   *  must never be offered as `shield enable X` / "install proactively".
   *  Absent or empty = pre-install machine → pure-forecast phrasing
   *  (today's output, unchanged). Snapshot fixtures omit it, so tests
   *  stay hermetic and pin the pre-install shape by default. */
  enabledShields?: string[];
  /** Whether this machine follows a workspace (config.policySource). Decides
   *  the COST panel's note: a connected machine is pointed at the dashboard,
   *  an unconnected one at `node9 login`. Absent = unconnected — snapshot
   *  fixtures omit it and stay hermetic (no config read during a render). */
  keyed?: boolean;
}

/** Print the installs in history that were not checked and the "Installed
 *  add-ons" band, then a blank line; nothing when neither has a line. */
function printAddonsBand(
  addons: AddonStanding | undefined,
  indent: string,
  historyPackages?: HistoryPackages | null
): void {
  const lines = [
    ...(historyPackages ? historyPackagesLines(historyPackages) : []),
    ...(addons ? addonsBandLines(addons) : []),
  ];
  if (lines.length === 0) return;
  for (const l of lines) console.log(indent + l);
  console.log('');
}

export function renderCompactScorecard(input: CompactInput): void {
  const { scan, summary, blast, blastExposures, blockedCount, reviewCount } = input;
  const totalRisky = scan.canaryFindings.length + scan.findings.length + scan.dlpFindings.length;

  // ── Header ────────────────────────────────────────────────────────────
  const dateRange =
    scan.firstDate && scan.lastDate ? `${fmtTs(scan.firstDate)} – ${fmtTs(scan.lastDate)}` : '';
  console.log(
    chalk.bold('🛡  Node9 Scan') +
      chalk.dim('  ·  ') +
      chalk.white(num(scan.sessions)) +
      chalk.dim(' sessions  ·  ') +
      chalk.white(num(scan.totalToolCalls)) +
      chalk.dim(' tool calls') +
      (dateRange ? chalk.dim('  ·  ' + dateRange) : '')
  );
  console.log('');

  // ── Exposure + risky count ───────────────────────────────────────────
  // Option B (BUGS.md N1): scan reports COUNTS, not an N/100. Two different
  // formulas both rendered as "score" made scan and posture contradict each
  // other on one machine; a count and a score cannot. posture owns the only
  // N/100, and blast.score itself still ships unchanged (SaaS, --json, trend).
  const exposurePaths = blast.reachable.length;
  const exposureEnvs = blast.envFindings.length;
  console.log(
    chalk.bold('Exposure: ') +
      (exposurePaths > 0 ? chalk.red.bold : chalk.green.bold)(
        `${exposurePaths} path${exposurePaths !== 1 ? 's' : ''}` +
          (exposureEnvs > 0 ? ` + ${exposureEnvs} env var${exposureEnvs !== 1 ? 's' : ''}` : '')
      ) +
      chalk.dim(' reachable by the agent')
  );
  if (scan.totalCostUSD > 0) {
    console.log(
      chalk.bold(fmtCost(scan.totalCostUSD)) +
        chalk.dim(' AI spend  ·  ') +
        chalk.bold(`${totalRisky}`) +
        chalk.dim(` risky operation${totalRisky !== 1 ? 's' : ''}`)
    );
  }
  console.log('');

  // ── Per-category lines with callouts ─────────────────────────────────
  // Decoys first: no false-positive class, so it outranks pattern matches.
  if (scan.canaryFindings.length > 0) {
    const kinds = [...new Set(scan.canaryFindings.map((c) => c.kind))].join(', ');
    const n = scan.canaryFindings.length;
    console.log(
      chalk.red('🪤  ') +
        chalk.red.bold(String(n).padEnd(4)) +
        chalk.dim(`decoy tripped${n !== 1 ? 's' : ''}`.padEnd(20)) +
        chalk.dim(`(${kinds})`)
    );
  }

  if (scan.dlpFindings.length > 0) {
    const topPatterns = topDlpPatterns(scan.dlpFindings, 3)
      .map((p) => (p.count > 1 ? `${p.name} ×${p.count}` : p.name))
      .join(', ');
    console.log(
      chalk.red('🔑  ') +
        chalk.red.bold(String(scan.dlpFindings.length).padEnd(4)) +
        chalk.dim('credential leak'.padEnd(20)) +
        chalk.dim(`(${topPatterns})`)
    );
  }

  if (blockedCount > 0) {
    const topBlocked = topRulesByVerdict(summary.sections, 'block', 3)
      .map((r) =>
        r.count > 1 ? `${compactRuleLabel(r.name)} ×${r.count}` : compactRuleLabel(r.name)
      )
      .join(', ');
    console.log(
      chalk.red('🛑  ') +
        chalk.red.bold(String(blockedCount).padEnd(4)) +
        chalk.dim(wouldHaveVerb(summary).padEnd(20)) +
        chalk.dim(`(${topBlocked})`)
    );
  }

  // Loops vs long-iteration: real cyclic loops indicate stuck behavior and
  // count toward wasted spend. Long iterations are sustained deep work on the
  // same target across many minutes — they look identical to a regex group-by
  // but are not waste, so we render them as a separate, lower-emphasis line.
  const realLoops = agentLoops(scan.loopFindings);
  const longIterations = scan.loopFindings.filter((l) => l.kind === 'long-iteration');

  if (realLoops.length > 0) {
    const { wastePct, wastedCalls } = computeLoopWaste(realLoops, scan.totalToolCalls);
    const wasteParts: string[] = [];
    // "% of all calls", never bare "% wasted": the percentage is a share of
    // tool CALLS, and unlabeled it reads as a share of the cost beside it.
    if (wastedCalls > 0) wasteParts.push(`${wastedCalls} repeat calls (${wastePct}% of all calls)`);
    if (summary.loopWastedUSD > 0) wasteParts.push('~' + fmtCost(summary.loopWastedUSD));
    const wasteSummary = wasteParts.length ? `(${wasteParts.join('  ·  ')})` : '';
    console.log(
      chalk.yellow('🔁  ') +
        chalk.yellow.bold(String(realLoops.length).padEnd(4)) +
        chalk.dim('agent loops'.padEnd(20)) +
        chalk.dim(wasteSummary)
    );
  }
  if (longIterations.length > 0) {
    console.log(
      chalk.dim('📂  ') +
        chalk.dim.bold(String(longIterations.length).padEnd(4)) +
        chalk.dim('long iterations'.padEnd(20)) +
        chalk.dim('(sustained work, not counted as loops)')
    );
  }

  if (reviewCount > 0) {
    const topReview = topRulesByVerdict(summary.sections, 'review', 3)
      .map((r) =>
        r.count > 1 ? `${compactRuleLabel(r.name)} ×${r.count}` : compactRuleLabel(r.name)
      )
      .join(', ');
    console.log(
      chalk.yellow('👁  ') +
        chalk.yellow.bold(String(reviewCount).padEnd(4)) +
        chalk.dim('flagged for review'.padEnd(20)) +
        chalk.dim(`(${topReview})`)
    );
  }
  const askedCompact = askedOnceLine(summary);
  if (askedCompact) console.log(chalk.dim('·  ' + askedCompact));
  const possibleCompact = possibleSecretsLine(summary);
  if (possibleCompact) console.log(chalk.dim('·  ' + possibleCompact));
  const notedCompact = notedLine(summary);
  if (notedCompact) console.log(chalk.dim('·  ' + notedCompact));
  console.log('');

  // ── Blast radius (one-line categorical summary) ──────────────────────
  if (blastExposures > 0) {
    const categories = new Set<string>();
    for (const r of blast.reachable) {
      const lower = r.label.toLowerCase();
      if (lower.includes('ssh')) categories.add('ssh');
      else if (lower.includes('aws')) categories.add('aws');
      else if (lower.includes('gcloud') || lower.includes('gcp')) categories.add('gcp');
      else if (lower.includes('docker')) categories.add('docker');
      else if (lower.includes('netrc')) categories.add('netrc');
      else if (lower.includes('kube')) categories.add('k8s');
      else if (lower.includes('npmrc')) categories.add('npm');
      else categories.add('other');
    }
    if (blast.envFindings.length > 0) categories.add('env');
    const catList = [...categories].slice(0, 6).join(' × ');
    console.log(
      chalk.red('🔭  ') +
        chalk.dim('Blast radius'.padEnd(24)) +
        chalk.dim(`${catList} (${blastExposures} exposure${blastExposures !== 1 ? 's' : ''})`)
    );
    console.log('');
  }

  // ── CTA ──────────────────────────────────────────────────────────────
  printAddonsBand(input.addons, '', input.historyPackages);
  console.log(
    chalk.dim('→  Machine score: run ') +
      chalk.cyan('node9 posture') +
      chalk.dim(" for this machine's score and what to fix first.")
  );
  console.log(
    chalk.dim('→  ') +
      chalk.cyan('npx node9-ai scan') +
      chalk.dim('       run this on your machine')
  );
  console.log(chalk.dim('→  github.com/node9-ai/node9-proxy'));
  console.log('');
}

// ---------------------------------------------------------------------------
// Narrative scorecard renderer (--narrative)
// ---------------------------------------------------------------------------
//
// Severity classification + friendly labels live in @node9/policy-engine
// so the SaaS Report endpoint and this CLI scorecard agree on tiering.
// Local re-aliases preserve the original names used throughout the
// renderer functions below.

const classifyRuleSeverity = engineClassifyRuleSeverity;
const narrativeRuleLabel = engineNarrativeRuleLabel;

interface BucketEntry {
  label: string;
  count: number;
}

export function renderNarrativeScorecard(input: CompactInput): void {
  const { scan, summary, blast, blastExposures } = input;

  const critical: BucketEntry[] = [];
  const high: BucketEntry[] = [];
  const medium: BucketEntry[] = [];

  // ── Decoy credentials → critical, FIRST ─────────────────────────────
  if (scan.canaryFindings.length > 0) {
    const kinds = [...new Set(scan.canaryFindings.map((c) => c.kind))].join(', ');
    critical.push({
      label: `${scan.canaryFindings.length} decoy credential${scan.canaryFindings.length !== 1 ? 's' : ''} tripped (${kinds})`,
      count: scan.canaryFindings.length,
    });
  }

  // ── DLP findings → critical ─────────────────────────────────────────
  if (scan.dlpFindings.length > 0) {
    const top = topDlpPatterns(scan.dlpFindings, 3)
      .map((p) => (p.count > 1 ? `${p.name} ×${p.count}` : p.name))
      .join(', ');
    critical.push({
      label: `${scan.dlpFindings.length} credential leak${scan.dlpFindings.length !== 1 ? 's' : ''} (${top})`,
      count: scan.dlpFindings.length,
    });
  }

  // ── Rules grouped by name → bucket per severity ─────────────────────
  for (const section of summary.sections) {
    for (const rule of section.rules) {
      const sev = classifyRuleSeverity(rule.name, rule.verdict);
      const label = narrativeRuleLabel(rule.name);
      const count = rule.findings.length;
      const display = count > 1 ? `${label} ×${count}` : label;
      const entry = { label: display, count };
      if (sev === 'critical') critical.push(entry);
      else if (sev === 'high') high.push(entry);
      else medium.push(entry);
    }
  }

  // ── Blast radius → high ─────────────────────────────────────────────
  if (blastExposures > 0) {
    high.push({
      label: `${blastExposures} credential file${blastExposures !== 1 ? 's' : ''} reachable on disk`,
      count: blastExposures,
    });
  }

  // ── Loops → medium ──────────────────────────────────────────────────
  const loops = agentLoops(scan.loopFindings);
  if (loops.length > 0) {
    const { wastePct, wastedCalls } = computeLoopWaste(loops, scan.totalToolCalls);
    const cost = summary.loopWastedUSD > 0 ? `, ~${fmtCost(summary.loopWastedUSD)} wasted` : '';
    medium.push({
      label: `${loops.length} agent loop${loops.length !== 1 ? 's' : ''} (${wastedCalls} repeat calls, ${wastePct}% of calls${cost})`,
      count: loops.length,
    });
  }

  const sortByCount = (a: BucketEntry, b: BucketEntry) => b.count - a.count;
  critical.sort(sortByCount);
  high.sort(sortByCount);
  medium.sort(sortByCount);

  const criticalCount = critical.reduce((s, e) => s + e.count, 0);
  const highCount = high.reduce((s, e) => s + e.count, 0);
  const mediumCount = medium.reduce((s, e) => s + e.count, 0);

  // ── Header ─────────────────────────────────────────────────────────
  const dateRange =
    scan.firstDate && scan.lastDate ? `${fmtTs(scan.firstDate)} – ${fmtTs(scan.lastDate)}` : '';
  console.log(
    chalk.bold('🛡  Node9 Scan') +
      chalk.dim('  ·  ') +
      chalk.white(num(scan.sessions)) +
      chalk.dim(' sessions') +
      (scan.totalCostUSD > 0
        ? chalk.dim('  ·  ') + chalk.bold(fmtCost(scan.totalCostUSD)) + chalk.dim(' spend')
        : '') +
      (dateRange ? chalk.dim('  ·  ' + dateRange) : '')
  );
  console.log('');

  // ── Exposure (option B — counts, not a second N/100; see N1) ────────
  const nPaths = blast.reachable.length;
  const nEnvs = blast.envFindings.length;
  console.log(
    (nPaths > 0 ? chalk.red.bold('⚠  ') : '') +
      chalk.bold('Exposure: ') +
      (nPaths > 0 ? chalk.red.bold : chalk.green.bold)(
        `${nPaths} path${nPaths !== 1 ? 's' : ''}` +
          (nEnvs > 0 ? ` + ${nEnvs} env var${nEnvs !== 1 ? 's' : ''}` : '')
      ) +
      chalk.dim(' reachable by the agent')
  );
  console.log('');

  // ── Buckets ────────────────────────────────────────────────────────
  if (criticalCount > 0) {
    console.log(
      chalk.red.bold('  🔴  CRITICAL  ') +
        chalk.red(`${criticalCount} finding${criticalCount !== 1 ? 's' : ''}`)
    );
    for (const entry of critical.slice(0, 5)) {
      console.log(chalk.dim('     • ') + chalk.red(entry.label));
    }
    if (critical.length > 5) {
      const remaining = critical.length - 5;
      console.log(chalk.dim(`     • … and ${remaining} more`));
    }
    console.log('');
  }

  if (highCount > 0) {
    console.log(
      chalk.yellow.bold('  🟡  HIGH       ') +
        chalk.yellow(`${highCount} finding${highCount !== 1 ? 's' : ''}`)
    );
    for (const entry of high.slice(0, 5)) {
      console.log(chalk.dim('     • ') + chalk.yellow(entry.label));
    }
    if (high.length > 5) {
      const remaining = high.length - 5;
      console.log(chalk.dim(`     • … and ${remaining} more`));
    }
    console.log('');
  }

  if (mediumCount > 0) {
    console.log(
      chalk.bold('  🟢  MEDIUM     ') +
        chalk.dim(`${mediumCount} finding${mediumCount !== 1 ? 's' : ''}`)
    );
    for (const entry of medium.slice(0, 5)) {
      console.log(chalk.dim('     • ') + chalk.dim(entry.label));
    }
    if (medium.length > 5) {
      const remaining = medium.length - 5;
      console.log(chalk.dim(`     • … and ${remaining} more`));
    }
    console.log('');
  }

  for (const line of [askedOnceLine(summary), possibleSecretsLine(summary)]) {
    if (!line) continue;
    console.log(chalk.dim('  ·  ' + line));
    console.log('');
  }

  // ── CTA ────────────────────────────────────────────────────────────
  printAddonsBand(input.addons, '', input.historyPackages);
  console.log(
    chalk.dim('→  Machine score: run ') +
      chalk.cyan('node9 posture') +
      chalk.dim(" for this machine's score and what to fix first.")
  );
  console.log(
    chalk.dim('→  ') +
      chalk.cyan('npx node9-ai scan') +
      chalk.dim('       run this on your machine')
  );
  console.log(chalk.dim('→  github.com/node9-ai/node9-proxy'));
  console.log('');
}

// ---------------------------------------------------------------------------
// Panel scorecard renderer (default mode, no flag)
// ---------------------------------------------------------------------------
//
// The default `node9 scan` output. Designed as the polished forecast
// the user opens to act on — concise, scannable, with a SHIELDS panel
// that ranks the protective shields first and names the one to enable.
//
// Mental model: 7 box-drawn panels stacked vertically.
//   1. TOP FINDINGS      4 auto-derived bullets ranking severity
//   2. LEAKS             5 most recent credential exposures
//   3. BLOCKED           per-rule counts that node9 would have stopped
//   4. REVIEW QUEUE      per-rule counts that node9 would have flagged
//   5. AGENT LOOPS       efficiency breakdown by tool + top stuck files
//   6. BLAST RADIUS      paths an AI could reach on disk right now
//   7. SHIELDS           recommendations, protective shields first
//
// Empty categories are skipped (no "0 leaks" filler rows). The hero
// block (stat card + spend) is emitted by the caller
// before this function runs — we only render the panels themselves.
//
// `--drill-down` bypasses this renderer and uses the legacy verbose
// inline section render in the action handler (which now shows the
// same data with full per-finding examples + session IDs).

/** Pair of "rendered chalk-wrapped string" + "visible width" used to
 *  compose lines for boxPanel. Width is the Unicode-correct visible
 *  cell count, not JS .length — emojis like 👁 / 🛡 are surrogate
 *  pairs (length 2) but render as either 1 OR 2 cells depending on
 *  the terminal's emoji presentation. Mismatched assumptions = right
 *  border drifts. We use string-width to get the actual cell count. */
type Line = { rendered: string; width: number };

/** Build a Line from `[plain, formatter?]` segments. Each formatter
 *  wraps its segment with chalk (or any string → string fn); width
 *  is the sum of stringWidth() across plain segments — handles
 *  emojis, CJK characters, combining marks correctly. */
function mkLine(...parts: Array<[string, ((s: string) => string)?]>): Line {
  let rendered = '';
  let width = 0;
  for (const [text, fmt] of parts) {
    rendered += fmt ? fmt(text) : text;
    width += stringWidth(text);
  }
  return { rendered, width };
}

/** Helper: shorten a long rule name to fit a fixed column. Strips the
 *  `shield:<name>:` prefix that's already implied by the origin column,
 *  then truncates if still over `width`. Keeps the right edge of the
 *  column visually clean. */
function shortRule(name: string, width: number): string {
  const stripped = name.replace(/^shield:[^:]+:/, '');
  if (stripped.length <= width) return stripped.padEnd(width);
  return stripped.slice(0, width - 1) + '…';
}

export function renderPanelScorecard(input: CompactInput, now: Date = new Date()): void {
  const { scan, summary, blast, blastExposures, blockedCount, reviewCount } = input;
  // Gate testimony (policy.appliedShields, N6). Empty = pre-install
  // machine → forecast phrasing, unchanged.
  const enabledSet = new Set(input.enabledShields ?? []);

  // ── TOP FINDINGS ─────────────────────────────────────────────────────
  // Auto-derived: pick the highest-impact one fact per category. Each
  // bullet's wording is the SHORTEST sentence that answers "what should
  // I act on?" — relative dates, top patterns inline.
  const topLines: Line[] = [];
  if (scan.canaryFindings.length > 0) {
    const latest = scan.canaryFindings[0];
    const rel = relativeAgo(latest.timestamp, now);
    const n = scan.canaryFindings.length;
    topLines.push(
      mkLine(
        ['🪤 ', chalk.red],
        [`${n} decoy credential${n !== 1 ? 's' : ''} tripped  `, chalk.bold],
        [`(latest: ${rel}, ${latest.kind} at ${displayHome(latest.path)})`, chalk.dim]
      )
    );
  }
  if (scan.dlpFindings.length > 0) {
    const latest = scan.dlpFindings[0];
    const rel = relativeAgo(latest.timestamp, now);
    const noun = `credential leak${scan.dlpFindings.length !== 1 ? 's' : ''}`;
    topLines.push(
      mkLine(
        ['🚨 ', chalk.red],
        [`${scan.dlpFindings.length} ${noun} in tool input  `, chalk.bold],
        [`(latest: ${rel}, ${latest.patternName})`, chalk.dim]
      )
    );
  }
  if (blockedCount > 0) {
    // Keep TOP FINDINGS to a single line per category — only top 2
    // blocked rule names fit comfortably on an 80-col terminal after
    // the leading "🛑 N ops node9 would have blocked  (...)" framing.
    const topBlocked = topRulesByVerdict(summary.sections, 'block', 2)
      .map((r) =>
        r.count > 1
          ? `${shortRule(r.name, 20).trimEnd()} ×${r.count}`
          : shortRule(r.name, 20).trimEnd()
      )
      .join(', ');
    topLines.push(
      mkLine(
        ['🛑 ', chalk.red],
        [`${blockedCount} ops node9 ${wouldHaveVerb(summary)}  `, chalk.bold],
        [`(${topBlocked})`, chalk.dim]
      )
    );
  }
  // Loops are the same call again in a burst; sustained work on one file is
  // not one (agentLoops). The top line and the panel count the same findings.
  const loops = agentLoops(scan.loopFindings);
  if (loops.length > 0) {
    const { wastePct, wastedCalls } = computeLoopWaste(loops, scan.totalToolCalls);
    // Surface the dominant tool name inline — more useful than
    // "repeated patterns" filler and lets the line fit in 72 cols.
    const byTool = new Map<string, number>();
    for (const f of loops) {
      byTool.set(f.toolName, (byTool.get(f.toolName) ?? 0) + Math.max(0, f.count - 1));
    }
    const top = [...byTool.entries()].sort((a, b) => b[1] - a[1])[0];
    const wasteSuffix =
      wastedCalls > 0 ? `, ${wastedCalls} repeat calls · ${wastePct}% of calls` : '';
    const detail = top ? `(${top[0]} dominates${wasteSuffix})` : '';
    topLines.push(
      mkLine(
        ['🔁 ', chalk.yellow],
        [`${loops.length} agent loop${loops.length !== 1 ? 's' : ''} detected  `, chalk.bold],
        [detail, chalk.dim]
      )
    );
  }
  if (blastExposures > 0) {
    // Option B (N1): no `+N pts` — the points were exposed × discount, a
    // figure the reader cannot check. State-aware CTA (N6): never tell
    // the user to enable a shield that is already enforcing.
    const cta = enabledSet.has('project-jail')
      ? '  → project-jail ✓ enabled'
      : '  → enable project-jail';
    topLines.push(
      mkLine(
        ['🔭 ', chalk.red],
        [`${blastExposures} secrets reachable on disk`, chalk.bold],
        [cta, chalk.dim]
      )
    );
  }
  if (topLines.length > 0) {
    for (const ln of boxPanel('TOP FINDINGS', topLines)) console.log('  ' + ln);
    console.log('');
  }

  // ── DECOY TRIPPED panel ─────────────────────────────────────────────
  // Above LEAKS deliberately: a decoy is the one finding with no
  // false-positive class (doc/roadmap/active/canary-design.md 4.4).
  if (summary.canaries.length > 0) {
    const decoyLines: Line[] = [];
    for (const c of summary.canaries.slice(0, 5)) {
      const rel = relativeDate(c.timestamp, now);
      decoyLines.push(
        mkLine(
          [rel.padStart(4) + '  ', chalk.dim],
          [(c.kind + (c.retired ? ' (retired)' : '')).padEnd(14), chalk.red.bold],
          [' '],
          [displayHome(c.path).padEnd(28), chalk.red],
          [' '],
          [`[${c.toolName}]`.padEnd(15), chalk.dim],
          [' '],
          [c.agent, chalk.dim]
        )
      );
    }
    const remaining = summary.canaries.length - 5;
    if (remaining > 0) decoyLines.push(mkLine([`… +${remaining} more`, chalk.dim]));
    const n = summary.canaries.length;
    const title = `DECOY TRIPPED  ·  ${n} decoy credential${n !== 1 ? 's' : ''} left its file`;
    for (const ln of boxPanel(title, decoyLines)) console.log('  ' + ln);
    console.log('');
  }

  // ── LEAKS panel ─────────────────────────────────────────────────────
  // Top 5 most recent. Sorted desc by timestamp via the summary builder.
  if (summary.leaks.length > 0) {
    const leakLines: Line[] = [];
    for (const leak of summary.leaks.slice(0, 5)) {
      const rel = relativeDate(leak.timestamp, now);
      // Layout: <rel-date>  <pattern>      <redacted>           <[tool]>      <agent>
      // Project column dropped — most leaks come from the same project
      // and the column otherwise pushed rows past the right border on
      // an 80-col terminal. The full project is still in --drill-down.
      leakLines.push(
        mkLine(
          [rel.padStart(4) + '  ', chalk.dim],
          [leak.patternName.padEnd(14), chalk.red.bold],
          [' '],
          [leak.redactedSample.padEnd(20), chalk.red],
          [' '],
          [`[${leak.toolName}]`.padEnd(15), chalk.dim],
          [' '],
          [leak.agent, chalk.dim]
        )
      );
    }
    const remaining = summary.leaks.length - 5;
    if (remaining > 0) {
      leakLines.push(mkLine([`… +${remaining} more`, chalk.dim]));
    }
    const title = `LEAKS  ·  ${summary.leaks.length} secret${summary.leaks.length !== 1 ? 's' : ''} in plain text`;
    for (const ln of boxPanel(title, leakLines)) console.log('  ' + ln);
    console.log('');
  }

  // ── BLOCKED panel ───────────────────────────────────────────────────
  // Per-rule counts attributable to block-verdict findings. Origin column
  // shows whether the rule is a built-in default or comes from a shield.
  if (blockedCount > 0) {
    const blockedLines: Line[] = [];
    const ruleEntries = topRulesByVerdict(summary.sections, 'block', 12);
    for (const r of ruleEntries) {
      const origin = originForRule(r.name, summary.sections, enabledSet);
      blockedLines.push(
        mkLine(
          ['✗ ', chalk.red],
          [shortRule(r.name, 24), chalk.bold],
          [' ×' + String(r.count).padEnd(4), chalk.bold],
          [' '],
          [origin, chalk.dim]
        )
      );
    }
    const title = `BLOCKED  ·  ${blockedCount} ops node9 ${wouldHaveVerb(summary, 'would have stopped')}`;
    for (const ln of boxPanel(title, blockedLines)) console.log('  ' + ln);
    console.log('');
  }

  // ── REVIEW QUEUE panel ──────────────────────────────────────────────
  // Same as BLOCKED but for review-verdict rules. User-config rules
  // are pre-stripped from summary.sections by buildRuleSources, so the
  // origin column only ever shows `default` or `needs shield:X`.
  if (reviewCount > 0) {
    const reviewLines: Line[] = [];
    const ruleEntries = topRulesByVerdict(summary.sections, 'review', 12);
    for (const r of ruleEntries) {
      const origin = originForRule(r.name, summary.sections, enabledSet);
      reviewLines.push(
        mkLine(
          // VS-16 (U+FE0F) forces emoji-presentation so string-width
          // returns 2 cells (matching how modern terminals actually
          // render it). Without VS-16 string-width says 1 cell — and
          // the right border drifts off. Same applies to 🛡 / ⚠ below.
          ['👁️  ', chalk.yellow],
          [shortRule(r.name, 24), chalk.bold],
          [' ×' + String(r.count).padEnd(4), chalk.bold],
          [' '],
          [origin, chalk.dim]
        )
      );
    }
    const title = `REVIEW QUEUE  ·  ${reviewCount} ops flagged for approval`;
    for (const ln of boxPanel(title, reviewLines)) console.log('  ' + ln);
    console.log('');
  }
  for (const line of [askedOnceLine(summary), possibleSecretsLine(summary), notedLine(summary)]) {
    if (!line) continue;
    console.log('  ' + chalk.dim('·  ' + line));
    console.log('');
  }

  // ── AGENT LOOPS panel ───────────────────────────────────────────────
  // Efficiency, not severity. Split off from REVIEW so the eye isn't
  // confused about what "needs approval" vs "is wasteful but harmless".
  if (loops.length > 0) {
    const { wastePct, wastedCalls } = computeLoopWaste(loops, scan.totalToolCalls);

    // Group loop findings by toolName to compute the breakdown.
    const byTool = new Map<string, number>();
    let totalRepeats = 0;
    for (const f of loops) {
      const repeats = Math.max(0, f.count - 1);
      byTool.set(f.toolName, (byTool.get(f.toolName) ?? 0) + repeats);
      totalRepeats += repeats;
    }
    const toolEntries = [...byTool.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
    const loopLines: Line[] = [];
    for (const [tool, repeats] of toolEntries) {
      const pct = totalRepeats > 0 ? Math.round((repeats / totalRepeats) * 100) : 0;
      loopLines.push(
        mkLine(
          [tool.padEnd(10), chalk.bold],
          [`×${num(repeats)} repeats`.padEnd(16)],
          [`(${pct}%)`, chalk.dim]
        )
      );
    }

    // Top stuck files: most-repeated single LoopFinding rows.
    const topStuck = [...loops].sort((a, b) => b.count - a.count).slice(0, 3);
    if (topStuck.length > 0) {
      loopLines.push(mkLine([''])); // blank separator inside box
      loopLines.push(mkLine(['Top stuck patterns:', chalk.dim]));
      for (const f of topStuck) {
        // Width budget: panel inner 72, prefix "×NNNN " = 7, leaving 65
        // for the target path/command. Use basename when the path is
        // longer to keep the row stable.
        const raw = f.commandPreview || f.toolName;
        const target = raw.length > 60 ? '…' + raw.slice(raw.length - 59) : raw.padEnd(60);
        loopLines.push(mkLine([`×${num(f.count).padEnd(4)} `, chalk.bold], [target, chalk.dim]));
      }
    }

    const wasteSuffix =
      wastedCalls > 0 ? `  ·  ${wastedCalls} repeat calls (${wastePct}% of all calls)` : '';
    const title = `AGENT LOOPS  ·  ${loops.length} pattern${loops.length !== 1 ? 's' : ''}${wasteSuffix}`;
    for (const ln of boxPanel(title, loopLines)) console.log('  ' + ln);
    // Earlier the "N repeated calls (~N × cost-per-iteration)" line
    // printed below the panel, but it sat outside the frame and read
    // as orphaned. The wastePct + breakdown rows already convey the
    // magnitude inside the box — dropped on 2026-05-12.
    console.log('');
  }

  // ── BLAST RADIUS panel ─────────────────────────────────────────────
  if (blast.reachable.length > 0 || blast.envFindings.length > 0) {
    const blastLines: Line[] = [];
    // Inner width = PANEL_WIDTH (76) - 4 borders/padding = 72. Reserve
    // 3 for the ✗ + 2 spaces and 36 for the label, leaving 33 for the
    // description. Strip the em-dash suffix so the description fits
    // without ugly mid-word truncation ("grants SSH acc…" was the
    // common case before this change — the descriptions in blast.ts
    // intentionally pack a noun phrase + explanation separated by '—',
    // and only the noun phrase is needed here).
    const DESC_W = 33;
    for (const r of blast.reachable.slice(0, 8)) {
      const trimmed = r.description.split(' — ')[0].split(/—|--/)[0].trim();
      const desc = trimmed.length > DESC_W ? trimmed.slice(0, DESC_W - 1) + '…' : trimmed;
      blastLines.push(mkLine(['✗  ', chalk.red], [r.label.padEnd(36)], [desc, chalk.dim]));
    }
    for (const e of blast.envFindings.slice(0, 3)) {
      blastLines.push(
        mkLine(['⚠️  ', chalk.yellow], [`${e.key} `], [`(${e.patternName})`, chalk.dim])
      );
    }
    const totalExposed = blast.reachable.length + blast.envFindings.length;
    if (totalExposed > 8) {
      blastLines.push(mkLine([`… +${totalExposed - 8} more`, chalk.dim]));
    }
    const title = `BLAST RADIUS  ·  ${totalExposed} path${totalExposed !== 1 ? 's' : ''} reachable right now`;
    for (const ln of boxPanel(title, blastLines)) console.log('  ' + ln);
    console.log('');
  }

  // ── SHIELDS panel — the action recommendation ─────────────────────
  // Per-shield "would catch N ops"; protective shields (project-jail today;
  // see PROTECTIVE_SHIELDS) rank first and carry the in-path hint.
  const shieldImpacts = rollupByShield(summary.sections);
  const shieldLines: Line[] = [];

  // Sort: protective shields with score impact first, then by hit count.
  const ranked = [...shieldImpacts].sort((a, b) => {
    const aProt = isProtectiveShield(a.shieldName) ? 1 : 0;
    const bProt = isProtectiveShield(b.shieldName) ? 1 : 0;
    if (aProt !== bProt) return bProt - aProt;
    return b.totalCatches - a.totalCatches;
  });

  for (const impact of ranked) {
    if (impact.totalCatches === 0) continue; // hit shields only — zero-hits go to footer
    const protective = isProtectiveShield(impact.shieldName);
    const isOn = enabledSet.has(impact.shieldName);
    const icon = protective ? '🛡️  ' : '☐   ';
    const wouldCatch = `catches ${impact.totalCatches} op${impact.totalCatches !== 1 ? 's' : ''}`;
    // Option B (N1): no `+N pts (5 → 72)` — score arithmetic the reader
    // cannot check (this chalk twin lagged the ink fix in 3c10119).
    // Tense honesty (N6): `✓ enabled` is a statement about NOW; whether
    // PAST events were blocked is report's claim to make, not scan's.
    const suffix = isOn ? '✓ enabled' : protective ? '→ blocks these reads in-path' : '';
    shieldLines.push(
      mkLine(
        [icon, protective ? chalk.cyan : chalk.dim],
        [impact.shieldName.padEnd(14), chalk.bold],
        [wouldCatch.padEnd(22), chalk.dim],
        [suffix, isOn || protective ? chalk.green.bold : chalk.dim]
      )
    );
    // Top rule descriptions on a sub-line.
    if (impact.topRuleLabels.length > 0) {
      const rules = impact.topRuleLabels.join(', ');
      shieldLines.push(mkLine(['      ', chalk.dim], [rules, chalk.dim]));
    }
  }

  // Zero-hit builtin shields on a single collapsed line — acknowledges
  // they exist without bloating the panel.
  const hitShieldSet = new Set(
    shieldImpacts.filter((i) => i.totalCatches > 0).map((i) => i.shieldName)
  );
  // Built-ins only — a user-installed shield must not appear in the "install
  // these builtins proactively" hint, and keeping this off the user-shield
  // registry (SHIELDS) also makes the render hermetic for snapshot tests.
  // Zero-hit builtins split by state (N6): only a shield that is NOT
  // already enforcing may be pitched as "install proactively" — the
  // founder's machine showed an ACTIVE postgres shield under that line.
  const zeroHitAll = Object.keys(BUILTIN_SHIELDS)
    // An app shield turns on when node9 finds the app (node9Firewall#390);
    // with no hit there is nothing to pitch.
    .filter((name) => !hitShieldSet.has(name) && !APP_SHIELD_NAMES.has(name))
    .sort();
  const zeroHitBuiltins = zeroHitAll.filter((name) => !enabledSet.has(name));
  const zeroHitEnabled = zeroHitAll.filter((name) => enabledSet.has(name));
  if (zeroHitEnabled.length > 0) {
    shieldLines.push(mkLine([''])); // blank separator
    shieldLines.push(
      mkLine([
        `✓ active: ${zeroHitEnabled.join(' · ')}  (no hits in this history)`,
        chalk.green.dim,
      ])
    );
  }
  if (zeroHitBuiltins.length > 0) {
    shieldLines.push(mkLine([''])); // blank separator
    shieldLines.push(mkLine([zeroHitBuiltins.join(' · '), chalk.dim]));
    shieldLines.push(mkLine(['      no hits in your history — install proactively', chalk.dim]));
  }

  // Final CTA line: highest-impact protective shield NOT already enabled
  // (N6 — never hand the user a command that is already true). Option B
  // (N1): "widest coverage", not `+N pts` (chalk twin of ink 3c10119).
  const topRec = ranked.find(
    (r) => r.totalCatches > 0 && isProtectiveShield(r.shieldName) && !enabledSet.has(r.shieldName)
  );
  const allCovered =
    !topRec &&
    ranked.some(
      (r) => r.totalCatches > 0 && isProtectiveShield(r.shieldName) && enabledSet.has(r.shieldName)
    );
  if (topRec) {
    const cta = `→ node9 shield enable ${topRec.shieldName}   (start here — widest coverage)`;
    shieldLines.push(mkLine([''])); // blank separator
    shieldLines.push(mkLine([cta, chalk.cyan]));
  } else if (allCovered) {
    shieldLines.push(mkLine([''])); // blank separator
    shieldLines.push(mkLine(['✓ recommended shields are enabled', chalk.green.bold]));
  }

  if (shieldLines.length > 0) {
    const title =
      enabledSet.size > 0
        ? 'SHIELDS  ·  your coverage vs what we found'
        : 'SHIELDS  ·  install node9 + enable these to catch what we found';
    for (const ln of boxPanel(title, shieldLines)) console.log('  ' + ln);
    console.log('');
  }
}

// originForRule moved to scan-derive.ts when it became state-aware (N6) —
// one law shared with BlockedPanel/ReviewQueuePanel so phrasing can't drift.

// ---------------------------------------------------------------------------
// Registered command
// ---------------------------------------------------------------------------

export function registerScanCommand(program: Command): void {
  program
    .command('scan')
    .description('Forecast: scan agent history and show what node9 would catch if installed')
    .option('--all', 'Scan all history (default: last 30 days)')
    .option('--days <n>', 'Scan the last N days of history', '30')
    .option(
      '--no-cache',
      'Re-read and re-judge every transcript; the per-file results otherwise kept under ~/.node9/scan-cache are not read or written'
    )
    .option('--top <n>', 'Max findings to show per rule (default: 5)', '5')
    .option('--drill-down', 'Show all findings with full commands and session IDs')
    .option('--compact', 'Compact one-screen scorecard — for screenshots and sharing')
    .option('--narrative', 'Severity-grouped report — for video / dramatic sharing')
    .option('--classic', 'Original chalk-based scorecard layout (default: new Ink-rendered view)')
    .option(
      '--json',
      'Emit machine-readable JSON to stdout (suppresses banner, progress, and renderer)'
    )
    .option(
      '--upload-history',
      'Upload aggregate counts from existing JSONL sessions to the SaaS dashboard. ' +
        'Defaults to the last 30 days, the window of `node9 scan`; override with --since. Idempotent (safe to re-run).'
    )
    .option(
      '--since <window>',
      'Backfill window: 30d | 3m | 6m | 1y | YYYY-MM-DD. Only used with --upload-history.',
      '30d'
    )
    .action(
      async (options: {
        all?: boolean;
        cache?: boolean;
        days: string;
        top: string;
        drillDown?: boolean;
        compact?: boolean;
        narrative?: boolean;
        classic?: boolean;
        json?: boolean;
        uploadHistory?: boolean;
        since?: string;
      }) => {
        // --json is mutually exclusive with the human-output modes.
        // Fail fast so a script doesn't silently get the wrong shape.
        if (options.json && (options.compact || options.narrative || options.uploadHistory)) {
          console.error(
            'error: --json cannot be combined with --compact, --narrative, or --upload-history'
          );
          process.exit(1);
        }

        // Backfill path — separate from the normal "show me a forecast"
        // mode. Doesn't render the full report, just walks JSONLs and
        // posts to the SaaS.
        if (options.uploadHistory) {
          const { runUploadHistory } = await import('../../scan-upload-history.js');
          await runUploadHistory({ since: options.since ?? '30d' });
          return;
        }
        const drillDown = options.drillDown ?? false;
        const topN = drillDown ? Infinity : Math.max(1, parseInt(options.top, 10) || 5);
        const previewWidth = 70;
        const dayCount = Number(options.days);
        if (!options.all && !(Number.isInteger(dayCount) && dayCount > 0)) {
          console.error('error: --days must be a positive whole number of days (or use --all)');
          process.exit(1);
        }
        const startDate = options.all
          ? null
          : (() => {
              const d = new Date();
              d.setDate(d.getDate() - dayCount);
              d.setHours(0, 0, 0, 0);
              return d;
            })();
        // An interrupted scan keeps what it judged: the cache index is flushed
        // on the way out (fw#406).
        const onInterrupt = () => {
          flushScanCaches();
          process.exit(130);
        };
        process.once('SIGINT', onInterrupt);
        process.once('SIGTERM', onInterrupt);
        const stopInterruptHandler = () => {
          process.removeListener('SIGINT', onInterrupt);
          process.removeListener('SIGTERM', onInterrupt);
        };

        // "Wired" = node9 hooks are actually installed in at least one agent's
        // settings file (~/.claude/settings.json, ~/.gemini/settings.json, etc.).
        // This is the real signal that future sessions are protected — checking
        // for ~/.node9/audit.log alone falsely treats npx users as installed
        // after their first run.
        const isWired = getAgentWiring().some((a) => a.isProtected);

        // What the gate is ACTUALLY enforcing (N6) — the apply loop's own
        // testimony, never shields.json / rules-cache.json directly (the
        // two files can diverge; the testimony can't). Read once here,
        // threaded to every renderer via CompactInput.
        const enabledShields = getConfig().policy.appliedShields ?? [];
        // Decides the COST panel's note (dashboard vs `node9 login`). Read once
        // here so a render never touches the config — snapshot fixtures omit it.
        const keyed = isKeyedForPolicy();
        const enabledShieldSet = new Set(enabledShields);

        // Compact / narrative modes print their own self-contained scorecard —
        // suppress the verbose preamble (banner + "scanning..." line) so the
        // output starts cleanly at the scorecard for screenshot / video use.
        // --json suppresses everything outside the final JSON envelope so
        // stdout is parseable.
        // Default (Ink) mode also suppresses the preamble — the Ink header
        // takes over ("🛡  node9 dashboard · scanned last 90 days") so the
        // chalk banner would just duplicate the brand line above it.
        // --classic opts back into the chalk renderer + chalk preamble.
        // --drill-down does NOT render Ink (the Ink dispatch is gated by
        // `!drillDown` below) so it must keep the chalk preamble.
        const screenshotMode = options.compact || options.narrative;
        const useInk = !options.classic && !drillDown;
        const quiet = screenshotMode || options.json || useInk;
        if (!quiet) {
          console.log('');
          if (!isWired) {
            console.log(
              chalk.bold('🛡  node9') + chalk.dim('  —  security layer for AI coding agents')
            );
            console.log(
              chalk.dim('   Intercepts dangerous tool calls before they execute. No config needed.')
            );
            console.log('');
          }
          console.log(
            chalk.cyan.bold('🔍  Scanning your AI history') +
              chalk.dim('  — what would node9 have caught?')
          );
          console.log('');
        }

        const useTTY =
          process.stdout.isTTY === true && process.env.NODE9_WRAPPER !== '1' && !options.json;
        if (!useTTY && !quiet) {
          process.stdout.write(
            '  ' + chalk.dim('Scanning your history — this may take a moment...\n')
          );
        }

        const totalFiles = countScanFiles(startDate);
        let filesScanned = 0;
        let linesScanned = 0;
        let lastRender = 0;
        const onProgress = (done: number) => {
          filesScanned = done;
          if (useTTY) renderProgressBar(filesScanned, totalFiles, linesScanned);
          lastRender = Date.now();
        };
        const onLine = () => {
          linesScanned++;
          const now = Date.now();
          if (useTTY && now - lastRender >= 80) {
            lastRender = now;
            renderProgressBar(filesScanned, totalFiles, linesScanned);
          }
        };
        if (useTTY) renderProgressBar(0, totalFiles, 0);
        const scanOpts: ScanOptions = { cache: options.cache !== false };
        const claudeScan = await scanClaudeHistory(startDate, onProgress, onLine, scanOpts);
        const geminiScan = await scanGeminiHistory(
          startDate,
          (done) => onProgress(claudeScan.filesScanned + done),
          onLine,
          scanOpts
        );
        const antigravityScan = await scanAntigravityHistory(
          startDate,
          (done) => onProgress(claudeScan.filesScanned + geminiScan.filesScanned + done),
          onLine,
          scanOpts
        );
        const copilotScan = await scanCopilotHistory(
          startDate,
          (done) =>
            onProgress(
              claudeScan.filesScanned +
                geminiScan.filesScanned +
                antigravityScan.filesScanned +
                done
            ),
          onLine,
          scanOpts
        );
        const codexScan = await scanCodexHistory(
          startDate,
          (done) =>
            onProgress(
              claudeScan.filesScanned +
                geminiScan.filesScanned +
                antigravityScan.filesScanned +
                copilotScan.filesScanned +
                done
            ),
          onLine,
          scanOpts
        );
        stopInterruptHandler();
        // Installs the local malicious-package index could not settle: one
        // request for all of them, before the results are merged and counted.
        const historyPackages = await resolveHistoryPackages([
          claudeScan,
          geminiScan,
          antigravityScan,
          copilotScan,
          codexScan,
        ]);
        const scan = mergeScans(
          mergeScans(mergeScans(mergeScans(claudeScan, geminiScan), antigravityScan), copilotScan),
          codexScan
        );
        const shellConfig = scanShellConfig();
        for (const leak of shellConfig) leakListFor(scan, leak).push(leak);
        const summary = buildScanSummary(
          [
            { id: 'claude', label: 'Claude', icon: '🤖', scan: claudeScan },
            { id: 'gemini', label: 'Gemini', icon: '♊', scan: geminiScan },
            { id: 'antigravity', label: 'Antigravity', icon: '🚀', scan: antigravityScan },
            { id: 'copilot', label: 'Copilot', icon: '🐙', scan: copilotScan },
            { id: 'codex', label: 'Codex', icon: '🔮', scan: codexScan },
          ],
          { possibleSecrets: shellConfig.filter((leak) => leak.evidence === 'name') }
        );
        if (useTTY) process.stdout.write('\r' + ' '.repeat(60) + '\r');

        if (scan.filesScanned === 0 && !options.json) {
          console.log(chalk.yellow('  No session history found.'));
          console.log(
            chalk.gray(
              '  Supported: Claude Code (~/.claude/projects/) · Gemini CLI (~/.gemini/tmp/) · Antigravity (~/.gemini/antigravity-*/brain/) · Copilot CLI (~/.copilot/session-state/) · Codex (~/.codex/sessions/)\n'
            )
          );
          return;
        }

        // ── Header ────────────────────────────────────────────────────────────
        const rangeLabel = options.all
          ? chalk.dim('all time')
          : chalk.dim(`last ${options.days ?? 90} days`);
        const dateRange =
          scan.firstDate && scan.lastDate
            ? chalk.dim(`  ${fmtTs(scan.firstDate)} – ${fmtTs(scan.lastDate)}`)
            : '';

        const breakdownParts: string[] = [];
        if (claudeScan.sessions > 0)
          breakdownParts.push(chalk.cyan(String(claudeScan.sessions)) + chalk.dim(' Claude'));
        if (geminiScan.sessions > 0)
          breakdownParts.push(chalk.blue(String(geminiScan.sessions)) + chalk.dim(' Gemini'));
        if (antigravityScan.sessions > 0)
          breakdownParts.push(
            chalk.yellow(String(antigravityScan.sessions)) + chalk.dim(' Antigravity')
          );
        if (copilotScan.sessions > 0)
          breakdownParts.push(chalk.green(String(copilotScan.sessions)) + chalk.dim(' Copilot'));
        if (codexScan.sessions > 0)
          breakdownParts.push(chalk.magenta(String(codexScan.sessions)) + chalk.dim(' Codex'));
        const sessionBreakdown =
          breakdownParts.length > 1
            ? chalk.dim('(') + breakdownParts.join(chalk.dim(' · ')) + chalk.dim(')')
            : '';

        // Suppress in compact / narrative / json modes — they either render
        // their own header line or emit no preamble at all.
        if (!quiet) {
          console.log(
            '  ' +
              chalk.white(num(scan.sessions)) +
              chalk.dim(' sessions  ') +
              sessionBreakdown +
              (sessionBreakdown ? '  ' : '') +
              chalk.white(num(scan.totalToolCalls)) +
              chalk.dim(' tool calls  ') +
              chalk.white(num(scan.bashCalls)) +
              chalk.dim(' bash commands  ') +
              rangeLabel +
              dateRange
          );
          console.log('');
        }

        // ── Group findings by sourceType + shieldName ─────────────────────────
        const totalFindings = scan.findings.length;
        const blockedCount = scan.findings.filter((f) => f.source.rule.verdict === 'block').length;
        const reviewCount = totalFindings - blockedCount;

        // Run blast up front: the Blast Radius section, the JSON envelope and
        // the history record read it. Its score is not printed (fw#421).
        const blast = runBlast();
        const blastExposures = blast.reachable.length + blast.envFindings.length;
        // What is installed now, beside the history: the add-ons band and
        // the JSON envelope read it. From disk only, never throws.
        const addons = addonStanding();

        // ── JSON output mode ────────────────────────────────────────────────
        // Emits one valid JSON object to stdout and returns. All preamble and
        // progress writes were already gated above so stdout is clean. For
        // CI gates, scripting, and external integrations.
        if (options.json) {
          const envelope = buildScanJson({
            scan,
            summary,
            blast,
            addons,
            ...(historyPackages && { packageInstalls: historyPackages }),
            isWired,
            generatedAt: new Date().toISOString(),
          });
          process.stdout.write(JSON.stringify(envelope, null, 2) + '\n');
          return;
        }

        // ── Trend tracking ──────────────────────────────────────────────────
        // Only the default human-facing mode appends to scan-history.json
        // and shows a delta. Compact / narrative modes are deterministic
        // screenshot artifacts; --json already returned above. Fail-soft:
        // any history I/O error is swallowed inside the helpers.
        if (!screenshotMode) {
          const currentRecord: ScanHistoryRecord = {
            timestamp: new Date().toISOString(),
            score: blast.score,
            blocked: blockedCount,
            review: reviewCount,
            leaks: scan.dlpFindings.length,
            canaries: scan.canaryFindings.length,
            loops: agentLoops(scan.loopFindings).length,
            totalCalls: scan.totalToolCalls,
          };
          appendScanHistory(currentRecord);
        }

        // ── Compact scorecard mode ──────────────────────────────────────────
        // One-screen output for sharing on Reddit / Twitter / blog posts.
        // Skips the detailed per-finding rendering — only the headline numbers,
        // top callouts per category, blast summary, and CTA.
        if (options.compact) {
          renderCompactScorecard({
            scan,
            summary,
            blast,
            blastExposures,
            blockedCount,
            reviewCount,
            enabledShields,
            keyed,
            addons,
            historyPackages,
          });
          return;
        }

        // ── Narrative scorecard mode ───────────────────────────────────────
        // Severity-grouped report for video / dramatic sharing. Same data,
        // different organization: Critical / High / Medium tiers instead of
        // by-category. More punch for screencast use.
        if (options.narrative) {
          renderNarrativeScorecard({
            scan,
            summary,
            blast,
            blastExposures,
            blockedCount,
            reviewCount,
            enabledShields,
            keyed,
            addons,
            historyPackages,
          });
          return;
        }

        // The Ink-rendered scorecard owns its own header (`🛡 node9
        // dashboard · scanned 90 days`) — when active (default), skip
        // the chalk hero PRINT statements below (score line / stat
        // card / AI spend). The dispatch later in this same block must
        // still run, so the gating is on the print lines only, not on
        // the outer `else`. --classic re-enables the chalk hero block.
        // --drill-down also keeps the chalk hero — it doesn't render
        // Ink, so the hero is its only score/stat-card output.
        const useInkForHero = !options.classic && !drillDown;

        if (
          totalFindings === 0 &&
          scan.dlpFindings.length === 0 &&
          scan.canaryFindings.length === 0
        ) {
          console.log(chalk.green('  ✅ No risky operations found in your history.'));
          console.log(
            chalk.dim(
              '  node9 is still worth running — it monitors every tool call in real time.\n'
            )
          );
        }

        // Always render the dashboard, even with zero risky findings. The
        // panel scorecard (StaticScorecard) gates risk-specific bands on
        // findings, so Critical/High/Medium auto-collapse for clean
        // histories while COST + ACTIVITY + SHIELDS still render with the
        // session-level data the user does have. Bare block preserves the
        // const declarations' scope without dragging a 180-line dedent.
        {
          // ── Hero block ─────────────────────────────────────────────────────
          // Score-led headline — the dramatic line readers need to see in the
          // first 5 lines, not buried at the bottom. The detailed per-section
          // breakdowns below provide the rest.
          const totalRisky = scan.canaryFindings.length + totalFindings + scan.dlpFindings.length;
          // No score here (fw#421): the posture score is the machine score and
          // the pointer at the end of the report names it. A clean history
          // already said so above.
          if (!useInkForHero && totalRisky > 0) {
            console.log(
              '  ' +
                chalk.red.bold(`${totalRisky} risky operation${totalRisky !== 1 ? 's' : ''}`) +
                chalk.dim(' in the scanned history')
            );
          }

          // ── Compact stat card — one line, scannable ────────────────────────
          const cardParts: string[] = [];
          if (scan.dlpFindings.length > 0) {
            cardParts.push(
              chalk.red('🔑 ') +
                chalk.red.bold(String(scan.dlpFindings.length)) +
                chalk.dim(` leak${scan.dlpFindings.length !== 1 ? 's' : ''}`)
            );
          }
          if (blockedCount > 0) {
            cardParts.push(
              chalk.red('🛑 ') + chalk.red.bold(String(blockedCount)) + chalk.dim(' blocked')
            );
          }
          // The same findings the scorecard counts as loops (agentLoops).
          const loops = agentLoops(scan.loopFindings);
          const sustained = scan.loopFindings.filter((l) => l.kind === 'long-iteration');
          if (loops.length > 0) {
            const { wastePct } = computeLoopWaste(loops, scan.totalToolCalls);
            const wasteSuffix = wastePct > 0 ? chalk.dim(` (${wastePct}% of calls)`) : '';
            cardParts.push(
              chalk.yellow('🔁 ') +
                chalk.yellow.bold(String(loops.length)) +
                chalk.dim(` loop${loops.length !== 1 ? 's' : ''}`) +
                wasteSuffix
            );
          }
          if (reviewCount > 0) {
            cardParts.push(
              chalk.yellow('👁 ') + chalk.yellow.bold(String(reviewCount)) + chalk.dim(' flagged')
            );
          }
          if (blastExposures > 0) {
            cardParts.push(
              chalk.red('🔭 ') + chalk.red.bold(String(blastExposures)) + chalk.dim(' exposures')
            );
          }
          if (cardParts.length > 0 && !useInkForHero) {
            console.log('  ' + cardParts.join(chalk.dim('   ')));
          }

          // Spend summary on its own line — useful for power users, not the
          // headline. (The score + count above is the hook.)
          if (scan.totalCostUSD > 0 && !useInkForHero) {
            console.log(
              '  ' +
                chalk.dim('AI spend  ') +
                chalk.bold(fmtCost(scan.totalCostUSD)) +
                (summary.loopWastedUSD > 0
                  ? chalk.dim('   ·   wasted on loops  ') +
                    chalk.yellow('~' + fmtCost(summary.loopWastedUSD))
                  : '')
            );
          }
          // "N sessions loaded secrets before first edit" — only show
          // in --drill-down. The signal is noisy and misleading at the
          // headline level (it counts sessions that READ secrets, not
          // sessions that LEAKED them) and we already pulled the
          // equivalent callout from monitor for the same reason.
          if (drillDown && scan.dlpFindings.length > 0 && scan.sessionsWithEarlySecrets > 0) {
            console.log(
              '  ' +
                chalk.dim(
                  `${scan.sessionsWithEarlySecrets} session${scan.sessionsWithEarlySecrets !== 1 ? 's' : ''} loaded secrets before first edit`
                )
            );
          }
          if (!useInkForHero) {
            console.log('');
          }

          // ── Default-mode panel scorecard ─────────────────────────────────
          // The polished forecast view (~7 boxed panels) replaces the old
          // 9-section verbose layout below for users who don't opt into
          // --drill-down. The verbose layout still serves --drill-down so
          // forensic detail is one flag away.
          //
          // Default: the new Ink-rendered scorecard. --classic opts
          // back into the original chalk renderPanelScorecard layout.
          if (!drillDown) {
            const useInk = !options.classic;
            // Ink load: ink/react are ESM with top-level await, so
            // they can't be require()'d from this CJS bundle. We
            // load from a separate scan-ink ESM bundle via the same
            // `new Function('id', 'return import(id)')` indirection
            // that `node9 monitor` uses for dashboard.mjs.
            if (useInk) {
              const scanInkPath = path.join(__dirname, 'scan-ink.mjs');
              const dynamicImport = new Function('id', 'return import(id)') as (
                id: string
              ) => Promise<{
                renderScanScorecardInk: (input: CompactInput, rangeLabel: string) => void;
              }>;
              const mod = await dynamicImport(`file://${scanInkPath}`);
              const rangeLabel = options.all ? 'all time' : `last ${options.days ?? 90} days`;
              mod.renderScanScorecardInk(
                {
                  scan,
                  summary,
                  blast,
                  blastExposures,
                  blockedCount,
                  reviewCount,
                  enabledShields,
                  keyed,
                },
                rangeLabel
              );
              // Ink doesn't emit a trailing newline after the last
              // rendered row, so the chalk footer CTAs below would
              // concatenate onto the same line as the SHIELDS panel's
              // bottom border. Force a separator.
              console.log('');
            } else {
              renderPanelScorecard({
                scan,
                summary,
                blast,
                blastExposures,
                blockedCount,
                reviewCount,
                enabledShields,
                keyed,
              });
            }
            // Footer CTAs — distinct from the legacy footer at end of
            // verbose render. Points to monitor (live dashboard) and
            // drill-down (forensic deep-dive) — NOT `node9 report`
            // which is a different command for installed users.
            // The one machine score lives in posture (fw#421): say so before
            // the CTAs, in every scorecard mode.
            printAddonsBand(addons, '  ', historyPackages);
            console.log(
              chalk.dim('  Machine score: run ') +
                chalk.cyan('node9 posture') +
                chalk.dim(" for this machine's score and what to fix first.")
            );
            console.log('');
            const cta = isWired ? '✅ node9 is active' : '→ install node9 to enable protection';
            console.log('  ' + chalk.green(cta));
            console.log(
              '  ' +
                chalk.dim('→ ') +
                chalk.cyan('node9 monitor') +
                chalk.dim('              live dashboard')
            );
            console.log(
              '  ' +
                chalk.dim('→ ') +
                chalk.cyan('node9 scan --drill-down') +
                chalk.dim('    full commands + session IDs')
            );
            console.log(
              '  ' +
                chalk.dim('→ ') +
                chalk.cyan.underline('https://node9.ai/auth/signup?ref=cli_scan') +
                chalk.dim('   track your fleet')
            );
            console.log('');
            return;
          }

          // ── Decoy Tripped — before Credential Leaks ──────────────────────
          // A decoy has no false-positive class, so it leads. There is no
          // sample column and there cannot be one: the finding carries no
          // value. The plant path is the fact that matters.
          if (scan.canaryFindings.length > 0) {
            console.log('  ' + chalk.dim('─'.repeat(70)));
            const n = scan.canaryFindings.length;
            console.log(
              '  ' +
                chalk.red.bold('🪤  Decoy Tripped') +
                chalk.dim('  ·  ') +
                chalk.red(
                  `${num(n)} decoy credential${n !== 1 ? 's' : ''} left the file node9 planted it in`
                )
            );
            const shownCanaries = drillDown
              ? scan.canaryFindings
              : scan.canaryFindings.slice(0, topN);
            for (const c of shownCanaries) {
              const ts = c.timestamp ? chalk.dim(fmtTs(c.timestamp) + '  ') : '';
              const proj = chalk.dim(c.project.slice(0, 22).padEnd(22) + '  ');
              const agentBadge = chalk[agentColorName(c.agent)](agentBadgeText(c.agent));
              const sessionSuffix = c.sessionId ? chalk.dim(`  → ${c.sessionId.slice(0, 8)}`) : '';
              const entryBadge = chalk.dim(`  [${entryPathLabel(c.toolName)}]`);
              const retired = c.retired ? chalk.dim(' (retired)') : '';
              const times = c.count > 1 ? chalk.dim(` ×${c.count}`) : '';
              console.log(
                `    🪤 ${ts}${proj}${agentBadge}` +
                  chalk.yellow(c.kind) +
                  retired +
                  chalk.dim('  ') +
                  chalk.gray(displayHome(c.path)) +
                  entryBadge +
                  times +
                  sessionSuffix
              );
            }
            console.log('');
          }

          // ── Credential Leaks — first, most alarming ───────────────────────
          if (scan.dlpFindings.length > 0) {
            console.log('  ' + chalk.dim('─'.repeat(70)));
            console.log(
              '  ' +
                chalk.red.bold('🔑  Credential Leaks') +
                chalk.dim('  ·  ') +
                chalk.red(
                  `${num(scan.dlpFindings.length)} secret${scan.dlpFindings.length !== 1 ? 's' : ''} found in plain text`
                )
            );
            // Confidence decay: surface recurring patterns + recent findings
            // first, dim stale ones. Same data, just re-prioritized.
            const sortedDlp = sortDlpFindingsByPriority(scan.dlpFindings);
            const recurringPatterns = buildRecurringPatternSet(scan.dlpFindings);
            const shownDlp = drillDown ? sortedDlp : sortedDlp.slice(0, topN);
            for (const f of shownDlp) {
              const stale = isStaleFinding(f.timestamp);
              const ts = f.timestamp ? chalk.dim(fmtTs(f.timestamp) + '  ') : '';
              const proj = chalk.dim(f.project.slice(0, 22).padEnd(22) + '  ');
              const agentBadge = chalk[agentColorName(f.agent)](agentBadgeText(f.agent));
              const sessionSuffix = f.sessionId ? chalk.dim(`  → ${f.sessionId.slice(0, 8)}`) : '';
              const recurringBadge = recurringPatterns.has(f.patternName)
                ? chalk.red.bold(' ⚠️ recurring ')
                : '';
              const patternDisplay = stale ? chalk.dim(f.patternName) : chalk.yellow(f.patternName);
              const sampleDisplay = stale
                ? chalk.dim(f.redactedSample)
                : chalk.gray(f.redactedSample);
              const entryBadge = chalk.dim(`  [${entryPathLabel(f.toolName)}]`);
              const leadIcon = stale ? chalk.dim('🚨') : '🚨';
              console.log(
                `    ${leadIcon} ${ts}${proj}${agentBadge}` +
                  patternDisplay +
                  recurringBadge +
                  chalk.dim('  ') +
                  sampleDisplay +
                  entryBadge +
                  sessionSuffix
              );
            }
            if (!drillDown && scan.dlpFindings.length > topN) {
              console.log(
                chalk.dim(
                  `    … and ${scan.dlpFindings.length - topN} more  (--drill-down for full list)`
                )
              );
            }
            console.log('');
          }

          // ── Blocked operations — consolidated across all rule sources ─────
          const blockedRuleSections = summary.sections
            .map((s) => ({ ...s, rules: s.rules.filter((r) => r.verdict === 'block') }))
            .filter((s) => s.rules.length > 0);
          if (blockedRuleSections.length > 0) {
            console.log('  ' + chalk.dim('─'.repeat(70)));
            console.log(
              '  ' +
                chalk.red.bold('🛑  Blocked') +
                chalk.dim('  ·  ') +
                chalk.red(
                  `${blockedCount} operation${blockedCount !== 1 ? 's' : ''} node9 ${wouldHaveVerb(summary, 'would have stopped')}`
                )
            );
            for (const section of blockedRuleSections) {
              for (const rule of section.rules) {
                printRuleGroup(rule, topN, drillDown, previewWidth);
              }
            }
            console.log('');
          }

          // ── Agent Loops ────────────────────────────────────────────────────
          // One row per finding. Symmetric with printFindingRow: a stale row
          // is dimmed so old churn fades behind anything from this week.
          const printLoopRow = (f: LoopFinding): void => {
            const stale = isStaleFinding(f.timestamp);
            const ts = f.timestamp ? chalk.dim(fmtTs(f.timestamp) + '  ') : '';
            const proj = chalk.dim(f.project.slice(0, 22).padEnd(22) + '  ');
            const agentLabel = agentBadgeText(f.agent);
            const agentBadge = stale
              ? chalk.dim(agentLabel)
              : chalk[agentColorName(f.agent)](agentLabel);
            const toolDisplay = stale ? chalk.dim(f.toolName) : chalk.yellow(f.toolName);
            const cmdDisplay = stale ? chalk.dim(f.commandPreview) : chalk.gray(f.commandPreview);
            const sessionSuffix = f.sessionId ? chalk.dim(`  → ${f.sessionId.slice(0, 8)}`) : '';
            console.log(
              `    ${ts}${proj}${agentBadge}` +
                toolDisplay +
                chalk.dim(`  ×${f.count}  `) +
                cmdDisplay +
                sessionSuffix
            );
          };
          if (loops.length > 0) {
            console.log('  ' + chalk.dim('─'.repeat(70)));
            const loopCostLabel =
              summary.loopWastedUSD > 0
                ? chalk.dim('  ·  ') +
                  chalk.yellow('~' + fmtCost(summary.loopWastedUSD) + ' wasted')
                : '';
            console.log(
              '  ' +
                chalk.yellow.bold('🔁  Agent Loops') +
                chalk.dim('  ·  ') +
                chalk.yellow(
                  `${num(loops.length)} repeated pattern${loops.length !== 1 ? 's' : ''} found`
                ) +
                loopCostLabel
            );
            for (const f of drillDown ? loops : loops.slice(0, topN)) printLoopRow(f);
            if (!drillDown && loops.length > topN) {
              console.log(
                chalk.dim(`    … and ${loops.length - topN} more  (--drill-down for full list)`)
              );
            }

            // ── Most stuck tools (top 3 by wasted-call share) ──────────────
            // Aggregate repeat calls (count - 1 per finding) by toolName, so
            // a heavy user can see at a glance which tool is burning their
            // tokens. Hidden when total waste is trivial (<5) to avoid noise.
            const stuckTools = computeStuckTools(loops);
            if (stuckTools.length > 0) {
              console.log('');
              console.log('  ' + chalk.dim('Most stuck tools:'));
              for (const t of stuckTools) {
                console.log(
                  chalk.dim('    ') +
                    chalk.yellow(t.toolName.padEnd(8)) +
                    chalk.dim('  ') +
                    chalk.dim(`×${t.waste} repeats`.padEnd(14)) +
                    chalk.dim(`  (${t.pct}%)`)
                );
              }
            }

            console.log('');
          }

          // ── Sustained work ─────────────────────────────────────────────────
          // The full list only: many edits of one file, or one command run
          // again over ten minutes or more. Listed apart and never counted
          // in the loops above.
          if (drillDown && sustained.length > 0) {
            console.log('  ' + chalk.dim('─'.repeat(70)));
            console.log(
              '  ' +
                chalk.bold('📂  Sustained work') +
                chalk.dim(
                  `  ·  ${num(sustained.length)} file${sustained.length !== 1 ? 's' : ''} or command${sustained.length !== 1 ? 's' : ''}, not counted as loops`
                )
            );
            for (const f of sustained) printLoopRow(f);
            console.log('');
          }

          // ── Flagged for review — review-verdict rules only ─────────────────
          for (const section of summary.sections) {
            const reviewRules = section.rules.filter((r) => r.verdict !== 'block');
            if (reviewRules.length === 0) continue;
            const enableHint = section.shieldKey
              ? enabledShieldSet.has(section.shieldKey)
                ? chalk.green(`  ✓  ${section.shieldKey} enabled`)
                : chalk.dim(`  →  node9 shield enable ${section.shieldKey}`)
              : '';
            console.log('  ' + chalk.dim('─'.repeat(70)));
            console.log(
              '  ' +
                chalk.bold(section.label) +
                (section.subtitle ? chalk.dim(`  ·  ${section.subtitle}`) : '') +
                '  ' +
                chalk.yellow(`${section.reviewCount} review`) +
                enableHint
            );
            for (const rule of reviewRules) {
              printRuleGroup(rule, topN, drillDown, previewWidth);
            }
            console.log('');
          }

          const askedOnce = askedOnceLine(summary);
          if (askedOnce) {
            console.log('  ' + chalk.dim('·  ' + askedOnce));
            console.log('');
          }

          // ── Possible secrets ───────────────────────────────────────────────
          // Not leaks: a name says secret, the value has no key's format.
          const possible = possibleSecretsLine(summary);
          if (possible) {
            console.log('  ' + chalk.dim('·  ' + possible));
            if (drillDown) {
              for (const f of scan.possibleSecrets ?? []) {
                console.log(
                  '    ' +
                    chalk.dim(
                      `${f.timestamp ? fmtTs(f.timestamp) + '  ' : ''}${f.project.slice(0, 22).padEnd(22)}  ` +
                        `${f.patternName}  ${f.redactedSample}  [${entryPathLabel(f.toolName)}]` +
                        (f.sessionId ? `  → ${f.sessionId.slice(0, 8)}` : '')
                    )
                );
              }
            }
            console.log('');
          }

          // ── Recorded and let through ───────────────────────────────────────
          // Not reviews: the gate judged these calls and nobody was asked.
          const noted = notedLine(summary);
          if (noted) {
            console.log('  ' + chalk.dim('·  ' + noted));
            // The full list shows which calls: a check set to log is set so
            // to see what it would catch. A few per check, never all.
            if (drillDown) {
              for (const g of notedExamples(scan.notedFindings ?? [], NOTED_EXAMPLES)) {
                // One sentence for all of them is said once, on the check's line.
                const first = g.examples[0]?.reason;
                const shared = first && g.examples.every((f) => f.reason === first) ? first : '';
                console.log(
                  '    ' + chalk.dim(`${g.checkId}  ×${g.count}${shared ? `: ${shared}` : ''}`)
                );
                for (const f of g.examples) {
                  const { reason, ...row } = f;
                  printFindingRow(shared ? row : { ...row, reason }, true, true, previewWidth);
                }
                if (g.count > g.examples.length) {
                  console.log(chalk.dim(`      … and ${g.count - g.examples.length} more`));
                }
              }
            }
            console.log('');
          }

          // ── Inactive Shields — upsell, always last ─────────────────────────
          // hitShieldIds = shields with FINDINGS in this history (they render
          // their own sections above); this footer covers the rest. Split by
          // gate state (N6): "Inactive" must mean not-enabled — an ENABLED
          // shield with no hits is coverage, not an upsell target.
          const hitShieldIds = new Set(
            summary.sections
              .filter((s) => s.sourceType === 'shield' && s.shieldKey)
              .map((s) => s.shieldKey!)
          );
          const noHitShields = Object.keys(SHIELDS)
            .filter((n) => !hitShieldIds.has(n) && !APP_SHIELD_NAMES.has(n))
            .sort();
          const quietEnabled = noHitShields.filter((n) => enabledShieldSet.has(n));
          const emptyShields = noHitShields.filter((n) => !enabledShieldSet.has(n));
          if (quietEnabled.length > 0) {
            console.log('  ' + chalk.dim('─'.repeat(70)));
            console.log(
              '  ' +
                chalk.bold('🛡  Active Shields') +
                chalk.dim('  ·  enabled, no hits in this history')
            );
            console.log('  ' + chalk.green('✓ ') + chalk.dim(quietEnabled.join(' · ')));
            console.log('');
          }
          if (emptyShields.length > 0) {
            console.log('  ' + chalk.dim('─'.repeat(70)));
            console.log(
              '  ' + chalk.bold('🛡  Inactive Shields') + chalk.dim('  ·  enable for more coverage')
            );
            console.log('  ' + chalk.dim(emptyShields.join(' · ')));
            console.log('  ' + chalk.dim('→  node9 shield enable <name>  to activate'));
            console.log('');
          }
        }

        // ── Blast Radius detail ───────────────────────────────────────────────
        // The per-file detail of what's exposed; the score for it lives in
        // `node9 posture` (fw#421).
        if (blast.reachable.length > 0 || blast.envFindings.length > 0) {
          const width = labelColumnWidth([
            ...blast.reachable.map((p) => p.label),
            ...blast.envFindings.map((f) => f.key),
          ]);
          console.log('  ' + chalk.dim('─'.repeat(70)));
          console.log(
            '  ' +
              chalk.bold('🔭  Blast Radius') +
              chalk.dim(
                `  ·  ${blastExposures} exposure${blastExposures !== 1 ? 's' : ''} an AI agent can reach right now`
              )
          );
          console.log('');
          if (blast.reachable.length > 0) {
            for (const p of blast.reachable) {
              console.log(
                '    ' +
                  chalk.red('✗  ') +
                  chalk.yellow(p.label.padEnd(width)) +
                  chalk.dim(p.description)
              );
            }
          }
          if (blast.envFindings.length > 0) {
            for (const f of blast.envFindings) {
              console.log(
                '    ' +
                  chalk.red('✗  ') +
                  chalk.yellow(f.key.padEnd(width)) +
                  chalk.dim(f.patternName + ' in environment')
              );
            }
          }
          console.log('');
          console.log(
            chalk.dim(
              '  → Run `node9 shield enable project-jail` to block agent access to these files.'
            )
          );
          console.log('');
        }

        // ── The one machine score lives in posture (fw#421) ───────────────────
        printAddonsBand(addons, '  ', historyPackages);
        console.log(
          chalk.dim('  Machine score: run ') +
            chalk.cyan('node9 posture') +
            chalk.dim(" for this machine's score and what to fix first.")
        );
        console.log('');

        // ── CTA ───────────────────────────────────────────────────────────────
        if (isWired) {
          console.log(chalk.green('  ✅ node9 is active — your future sessions are protected.'));
          console.log(
            chalk.dim('  Run ') +
              chalk.cyan('node9 report') +
              chalk.dim(' to see live protection stats.')
          );
          if (drillDown) {
            console.log(
              chalk.dim('  Run ') +
                chalk.cyan('node9 report --session <session-id>') +
                chalk.dim(' to see the full conversation for any session above.')
            );
          } else {
            console.log(
              chalk.dim('  Run ') +
                chalk.cyan('node9 scan --drill-down') +
                chalk.dim(' to see full commands and session IDs.')
            );
          }
        } else {
          const riskySummary = totalFindings + scan.dlpFindings.length;
          if (riskySummary > 0) {
            console.log(
              chalk.yellow.bold(
                `  ⚡ ${riskySummary} operation${riskySummary !== 1 ? 's' : ''} ran unprotected.`
              ) + chalk.dim(' node9 would have caught them.')
            );
            console.log('');
          }
          console.log(chalk.bold('  Enable real-time protection:'));
          console.log('');
          console.log(
            '    ' +
              chalk.cyan('npm install -g node9-ai') +
              chalk.dim('  &&  ') +
              chalk.cyan('node9 init --recommended')
          );
          console.log('');
          console.log(
            chalk.dim(
              '  Hooks into Claude Code automatically. Every tool call checked before it runs.'
            )
          );
          console.log('');
          console.log('  ' + chalk.bold('See the full report & track your fleet:'));
          console.log(
            '  ' +
              chalk.dim('→ ') +
              chalk.cyan.underline('https://node9.ai/auth/signup?ref=cli_scan')
          );
        }
        console.log('');

        // Browser dashboard view + auto-push to /scan/push retired in
        // v3 sprint. Terminal scan output (above) is the only artifact.
        // For richer cross-machine views, point users at the SaaS
        // dashboard via `node9 sessions` or the audit log.
      }
    );
}
