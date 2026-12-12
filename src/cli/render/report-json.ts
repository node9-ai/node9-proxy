// src/cli/render/report-json.ts
//
// Machine-readable output for `node9 report --json`.
//
// Mirrors the envelope shape of scan-json.ts (schemaVersion 1, generatedAt,
// totals block hoisted) so consumers see a consistent shape across both
// commands. The inner data is different — scan reads raw agent history,
// report reads ~/.node9/audit.log — but the wrapping is the same.
//
// Pure: no I/O. Takes the aggregated state already computed in the report
// action handler and produces a JSON-friendly envelope. Maps become arrays
// of {key, value} objects sorted by frequency, untruncated.

// ---------------------------------------------------------------------------
// Input — the aggregated state collected by the action handler
// ---------------------------------------------------------------------------

export type ReportPeriod = 'today' | '7d' | '30d' | '90d' | 'month';

/**
 * "What happened" per governed dimension (Report UI v2 · P0). Mirrors the
 * PolicyStudio taxonomy so report ≈ policy. Every count comes from audit
 * rows the aggregation already reads — this is surfacing, not new capture.
 */
export interface ReportDimensions {
  /** Egress blocks (checkedBy contains `egress`, e.g. taint-egress-block). */
  network: { blocked: number };
  /** DLP/PII. `blocked` = hard DLP blocks; `observed` = would-block (DLP or
   *  PII) that was allowed but flagged. */
  data: { blocked: number; observed: number };
  /** Report v3 canon — the Detection policy area: loop-detection hits, MCP
   *  pin mismatches, and injection detections. These report HERE (where the
   *  user configures them), not under Tool Rules. */
  detection: { loops: number; pinMismatches: number; injections: number };
  /** Human-in-the-loop decisions. Timed-out = auto-denied. */
  approvals: { approved: number; denied: number; timedOut: number };
  /** Credential-jail path reads blocked/reviewed (ruleName shield:project-jail:*). */
  files: { blocked: number };
  /** Shields / smart rules, excluding jail (files), MCP (apps), and loops
   *  (detection). */
  toolRules: { blocked: number };
  /** MCP app-permission governance events (block AND review). Was `toolRules.mcp`. */
  apps: { blocked: number };
  /** Period spend across agents (from the cost journals). */
  cost: { totalUSD: number };
}

export interface BuildReportJsonInput {
  period: ReportPeriod;
  start: Date;
  end: Date;
  /** Number of test-runner entries excluded by --no-tests, 0 if not set. */
  excludedTests: number;

  // Top-line counters (computed from PreToolUse audit entries in range)
  total: number;
  userApproved: number;
  userDenied: number;
  timedOut: number;
  hardBlocked: number;
  dlpBlocked: number;
  observeDlp: number;
  /** Memory writes node9 could not read and handed back to the agent
   *  (node9Firewall#536). Absent when there were none. */
  memoryRedirects?: number;
  loopHits: number;
  testPasses: number;
  testFails: number;
  unackedDlp: number;

  /** Block rate of the prior equal-length window. null if no prior data. */
  priorBlockRate: number | null;

  cost: {
    claudeUSD: number;
    codexUSD: number;
    /** Gemini cost — totaled by walking ~/.gemini/tmp/<proj>/chats/
     *  session JSONLs and pricing each turn via LiteLLM. Preview-model
     *  rates fall back to gemini-2.5-flash (see report-audit.ts header
     *  comment for the Gemini section). */
    geminiUSD: number;
    inputTokens: number;
    outputTokens: number;
    cacheWriteTokens: number;
    cacheReadTokens: number;
    byDay: Map<string, number>; // ISO day (YYYY-MM-DD) → USD
    byModel: Map<string, number>; // Claude model id → USD
    /** Project (decoded cwd) → cost + token rollup. Drives the
     *  [2] TOP PROJECTS panel. */
    byProject: Map<string, { cost: number; inputTokens: number; outputTokens: number }>;
  };

  toolMap: Map<string, { calls: number; blocked: number }>;
  blockMap: Map<string, number>;
  /** Per-specific-rule fire count (e.g. `shield:project-jail:block-read-ssh`
   *  → N). Distinct from blockMap which groups by the generic
   *  checkedBy tag. Drives the [2] Report SHIELDS panel's per-shield
   *  attribution. */
  ruleMap: Map<string, number>;
  /** Report UI v2 · P0 — "what happened" per governed dimension, derived
   *  from the SAME audit rows (checkedBy/ruleName). Not a strict partition:
   *  each field counts events matching that dimension's markers; a jail hit
   *  lands ONLY in files (never re-counted in toolRules). Cost is the period
   *  spend (from the cost journals), the one dimension with no audit rows. */
  dimensions: ReportDimensions;
  agentMap: Map<string, number>;
  mcpMap: Map<string, number>;
  dailyMap: Map<string, { calls: number; blocked: number }>;
  hourMap: Map<number, number>;

  /** ISO 8601, injected for testability. */
  generatedAt: string;
}

// ---------------------------------------------------------------------------
// Output — the wire shape
// ---------------------------------------------------------------------------

export interface ReportJsonOutput {
  schemaVersion: 1;
  generatedAt: string;
  period: ReportPeriod;
  range: { start: string; end: string };
  excludedTests: number;

  /** Convenience block — derived counts hoisted for jq one-liners. */
  totals: {
    events: number;
    blocked: number; // sum of all block paths (timedOut + hardBlocked + dlpBlocked + loopHits + userDenied)
    blockRate: number; // 0..1
    userApproved: number;
    userDenied: number;
    timedOut: number;
    hardBlocked: number;
    dlpBlocked: number;
    observeDlp: number;
    memoryRedirects?: number;
    loopHits: number;
    unackedDlp: number;
  };

  tests: {
    passes: number;
    fails: number;
  };

  cost: {
    totalUSD: number;
    claudeUSD: number;
    codexUSD: number;
    geminiUSD: number;
    inputTokens: number;
    outputTokens: number;
    cacheWriteTokens: number;
    cacheReadTokens: number;
    byDay: Array<{ day: string; usd: number }>;
    byModel: Array<{ model: string; usd: number }>;
  };

  /** Report UI v2 · P0 — "what happened" per governed dimension. */
  dimensions: ReportDimensions;

  byTool: Array<{ tool: string; calls: number; blocked: number }>;
  byBlock: Array<{ rule: string; count: number }>;
  byAgent: Array<{ agent: string; calls: number }>;
  byMcp: Array<{ server: string; calls: number }>;
  byDay: Array<{ day: string; calls: number; blocked: number }>;
  byHour: Array<{ hour: number; calls: number }>;

  trend: {
    priorBlockRate: number | null;
    /** Whole-percent delta vs prior. null if no prior data. */
    deltaPct: number | null;
  };
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

export function buildReportJson(input: BuildReportJsonInput): ReportJsonOutput {
  const totalBlocked =
    input.timedOut + input.hardBlocked + input.dlpBlocked + input.loopHits + input.userDenied;
  const blockRate = input.total > 0 ? totalBlocked / input.total : 0;

  const deltaPct =
    input.priorBlockRate === null ? null : Math.round((blockRate - input.priorBlockRate) * 100);

  return {
    schemaVersion: 1,
    generatedAt: input.generatedAt,
    period: input.period,
    range: { start: input.start.toISOString(), end: input.end.toISOString() },
    excludedTests: input.excludedTests,

    totals: {
      events: input.total,
      blocked: totalBlocked,
      blockRate,
      userApproved: input.userApproved,
      userDenied: input.userDenied,
      timedOut: input.timedOut,
      hardBlocked: input.hardBlocked,
      dlpBlocked: input.dlpBlocked,
      observeDlp: input.observeDlp,
      ...(input.memoryRedirects ? { memoryRedirects: input.memoryRedirects } : {}),
      loopHits: input.loopHits,
      unackedDlp: input.unackedDlp,
    },

    tests: {
      passes: input.testPasses,
      fails: input.testFails,
    },

    dimensions: input.dimensions,

    cost: {
      totalUSD: input.cost.claudeUSD + input.cost.codexUSD + input.cost.geminiUSD,
      claudeUSD: input.cost.claudeUSD,
      codexUSD: input.cost.codexUSD,
      geminiUSD: input.cost.geminiUSD,
      inputTokens: input.cost.inputTokens,
      outputTokens: input.cost.outputTokens,
      cacheWriteTokens: input.cost.cacheWriteTokens,
      cacheReadTokens: input.cost.cacheReadTokens,
      byDay: [...input.cost.byDay.entries()]
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([day, usd]) => ({ day, usd })),
      byModel: [...input.cost.byModel.entries()]
        .sort((a, b) => b[1] - a[1])
        .map(([model, usd]) => ({ model, usd })),
    },

    byTool: [...input.toolMap.entries()]
      .sort((a, b) => b[1].calls - a[1].calls)
      .map(([tool, v]) => ({ tool, calls: v.calls, blocked: v.blocked })),
    byBlock: [...input.blockMap.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([rule, count]) => ({ rule, count })),
    byAgent: [...input.agentMap.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([agent, calls]) => ({ agent, calls })),
    byMcp: [...input.mcpMap.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([server, calls]) => ({ server, calls })),
    byDay: [...input.dailyMap.entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([day, v]) => ({ day, calls: v.calls, blocked: v.blocked })),
    byHour: [...input.hourMap.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([hour, calls]) => ({ hour, calls })),

    trend: {
      priorBlockRate: input.priorBlockRate,
      deltaPct,
    },
  };
}
