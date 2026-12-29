// src/scan-summary.ts
//
// Single source of truth for scan-result categorization.
// Both the terminal renderer (cli/commands/scan.ts) and the browser
// (via daemon /scan endpoint → ui.html) consume the same ScanSummary
// so the numbers and groupings stay aligned.
//
// Mental model:
//   - Top stats group by VERDICT (what Node9 would do: block/supervise).
//   - Sections group by SOURCE (who defined the rule: default/shield/user).
//   - Each rule inside a section displays its verdict badge.
//
// That separation matches the terminal's existing layout and removes the
// mixed verdict+source filters the browser was using.
//
// This module is PURE: no fs, no network. Any I/O (scanning JSONL) lives
// in cli/commands/scan.ts; this module only consumes ScanResult instances.
import { plainCheckName } from './cli/render/plain-checks';
import type { ScanResult, SessionCost } from './cli/commands/scan';
import type { ScanPolicy } from './cli/commands/scan-judge';
import { SHIELDS } from './shields';

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

export type AgentId = 'claude' | 'gemini' | 'codex' | 'antigravity' | 'copilot' | 'shell';

// ── Agent display helpers ──────────────────────────────────────────────────
// Single source of truth for how each agent renders in scan/sessions output.
// Before this, every badge/label site inlined `agent === 'gemini' ? … :
// 'codex' ? … : Claude`, so any agent that wasn't gemini/codex (antigravity,
// copilot, shell) silently rendered as "[Claude]" — misattributing findings
// in the security report. Add a case here, not a 6th ternary at each site.

const AGENT_SHORT: Record<string, string> = {
  claude: 'Claude',
  gemini: 'Gemini',
  codex: 'Codex',
  antigravity: 'Agy',
  copilot: 'Copilot',
  shell: 'Shell',
};

const AGENT_LONG: Record<string, string> = {
  claude: 'Claude Code',
  gemini: 'Gemini CLI',
  codex: 'Codex',
  antigravity: 'Antigravity',
  copilot: 'GitHub Copilot',
  shell: 'Shell',
};

/** Full agent name for detail views (e.g. "GitHub Copilot"). */
export function agentDisplayName(agent: string): string {
  return AGENT_LONG[agent] ?? 'Claude Code';
}

/** Bracketed agent tag, padded to a fixed column width (default 10). */
export function agentBadgeText(agent: string, width = 10): string {
  return `[${AGENT_SHORT[agent] ?? 'Claude'}]`.padEnd(width);
}

/** chalk colour-function name for an agent's badge. */
export function agentColorName(agent: string): 'cyan' | 'blue' | 'magenta' | 'yellow' | 'green' {
  switch (agent) {
    case 'gemini':
      return 'blue';
    case 'codex':
      return 'magenta';
    case 'antigravity':
      return 'yellow';
    case 'copilot':
      return 'green';
    case 'shell':
      return 'yellow';
    default:
      return 'cyan';
  }
}

export interface AgentScanInput {
  id: AgentId;
  label: string;
  icon: string;
  scan: ScanResult;
}

// ---------------------------------------------------------------------------
// Output — the shared shape that both renderers read
// ---------------------------------------------------------------------------

export interface ScanSummary {
  stats: {
    sessions: number;
    totalToolCalls: number;
    bashCalls: number;
    totalCostUSD: number;
    firstDate: string | null;
    lastDate: string | null;
    /** MCP tool calls in the window and the calls per server, from the same
     *  tally as `bashCalls` (fw#403). */
    mcpCalls: number;
    mcpByServer: Record<string, number>;
    /** Tokens no price table covers, per model id. Their cost is not in
     *  `totalCostUSD`. Absent when every row was priced. */
    unpricedTokens?: Record<string, number>;
  };
  byVerdict: {
    blocked: number; // any verdict === 'block' (regardless of source)
    supervised: number; // any verdict === 'review' (regardless of source)
    leaks: number;
    /** Values that only a name beside them, or a key file's header, calls a
     *  secret. Not part of `leaks`. Absent on an older summary: read as 0. */
    possibleSecrets?: number;
    /** Decoys tripped. Deliberately NOT folded into `leaks`: a decoy is a
     *  different claim (something read the file) and folding it in would
     *  inflate the leak count and the scan-history delta. */
    canaries: number;
    loops: number;
    /** Reviews and blocks the gate would record without stopping (observe
     *  mode). Counted inside `blocked` / `supervised` too; this says how
     *  many of those nothing enforces (fw#399). */
    loggedOnly: number;
    /** Calls the gate judged, recorded and let through (decision `log`).
     *  Not a review and not part of `supervised`. Absent on a summary
     *  built before the count existed: read as 0. */
    noted?: number;
    /** Reviews of a destination (a site, a repository, a folder) that one yes
     *  clears for the rest of the session. Part of `supervised`; a later call
     *  to the same destination is not a review and is not counted. */
    askedOnce?: number;
  };
  /** The noted calls per check, most first. Empty when there are none. */
  noted?: NotedGroup[];
  /** What the calls were judged under: the user's mode and policy source.
   *  Absent on a summary built from scans that carried none. */
  policy?: ScanPolicy;
  byAgent: AgentSummary[];
  sections: Section[];
  leaks: LeakRef[];
  /** The rows behind `byVerdict.possibleSecrets`. */
  possibleSecrets?: LeakRef[];
  canaries: CanaryRef[];
  loops: LoopRef[];
  loopWastedUSD: number;
  /** Coverage behind loopWastedUSD — see LoopWaste. Absent dollars are not
   *  zero dollars, and a renderer needs to be able to say so. */
  loopWaste: LoopWaste;
}

export interface AgentSummary {
  id: AgentId;
  label: string;
  icon: string;
  sessions: number;
  findings: number; // findings + leaks + loops (what a user calls "issues")
  costUSD: number;
  /** Tokens of this agent no price table covers (not in `costUSD`). */
  unpricedTokens?: number;
}

/** How many calls one check recorded and let through. */
export interface NotedGroup {
  checkId: string;
  count: number;
}

export type SectionSourceType = 'default' | 'shield' | 'user' | 'cloud';

export interface Section {
  id: string; // stable: 'default' | `shield:${name}` | 'user' | 'cloud'
  label: string; // display: 'Default Rules' | <shield name> | 'Your Rules' | 'Cloud Policy'
  subtitle: string;
  sourceType: SectionSourceType;
  shieldKey?: string; // shield name, for `node9 shield enable <x>` hints
  blockedCount: number;
  reviewCount: number;
  rules: RuleGroup[];
}

export interface RuleGroup {
  name: string; // post-prefix-strip display name
  verdict: 'block' | 'review';
  reason: string;
  findings: FindingRef[];
}

export interface FindingRef {
  timestamp: string;
  command: string; // preview (normalized whitespace, ready for display)
  fullCommand: string; // untruncated command for drill-down
  project: string;
  sessionId: string;
  agent: AgentId;
  toolName: string;
  /** The call's working directory and its git repository, when known (fw#404). */
  cwd?: string;
  repo?: string;
  /** The hook hands this call back to the agent (redo it with Edit or
   *  Write) in place of asking the person (node9Firewall#536). */
  redirect?: true;
  /** The gate's sentence for this call, when it says more than the group's
   *  line. Absent when every call of the group carries the same sentence:
   *  the group's `reason` is then that sentence. */
  reason?: string;
}

export interface LeakRef {
  cwd?: string;
  repo?: string;
  patternName: string;
  redactedSample: string;
  toolName: string;
  timestamp: string;
  project: string;
  sessionId: string;
  agent: AgentId;
}

/** A registered decoy credential seen in history. No sample field: there is no
 *  safe excerpt of a decoy, and the value must never reach a report. */
export interface CanaryRef {
  canaryId: string;
  kind: string;
  field: string;
  path: string;
  view: string;
  retired: boolean;
  toolName: string;
  timestamp: string;
  project: string;
  sessionId: string;
  agent: AgentId;
  count: number;
}

export interface LoopRef {
  toolName: string;
  commandPreview: string;
  count: number;
  timestamp: string;
  project: string;
  sessionId: string;
  agent: AgentId;
  /** See LoopFinding.kind. Optional for backwards compat (legacy data). */
  kind?: 'loop' | 'long-iteration';
}

// ---------------------------------------------------------------------------
// Constants — re-exported from @node9/policy-engine so the SaaS Report can
// compute the same loop-waste figure without copying values across packages.
// ---------------------------------------------------------------------------

// COST_PER_LOOP_ITER_USD is deliberately NOT imported or re-exported here any
// more. Loop dollars come from computeLoopWaste and the session that produced
// them; a reachable constant is how six competing loop-waste formulas grew in
// the first place — whoever needed a price multiplied by the nearest one.
export { LOOP_THRESHOLD_FOR_WASTE } from '@node9/policy-engine';
import { LOOP_THRESHOLD_FOR_WASTE, levelOf } from '@node9/policy-engine';
import { agentLoops } from './agent-loops';

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

/**
 * Highest believable price for one tool call, in USD.
 *
 * Real rates measured across live sessions span $0.11 to $1.21. A basis above
 * this ceiling means the denominator is wrong (a session whose tool calls were
 * not counted), not that a call truly cost that much — and 40 iterations times
 * a bad basis renders a six-figure "finding". Reject instead: unknown is
 * recoverable, a fabricated headline number is not.
 */
export const MAX_PLAUSIBLE_RATE_USD = 50;

export interface LoopWaste {
  /** Dollars for the iterations we could price. Never includes a guess. */
  usd: number;
  /** Iterations priced from their own session's real cost. */
  pricedIterations: number;
  /**
   * Iterations we could not price. NOT zero dollars — the session carried no
   * usable cost (Antigravity and Copilot transcripts have no token data at
   * all). Renderers must show `usd` as a floor when this is > 0.
   */
  unpricedIterations: number;
}

/**
 * Price loop waste at the rate of the session each loop actually ran in.
 *
 * Per session, never blended. With a single average over a mixed set the
 * arithmetic is not merely imprecise, it inverts: 10 iterations at $1.015 plus
 * 10,000 at $0.001 is $20.15, while the same iterations against a blended
 * $0.504 basis reads $5,049.
 *
 * Exported for its unit test — this is the one place a count becomes money.
 */
export function computeLoopWaste(
  loops: ReadonlyArray<LoopRef>,
  perSession: ReadonlyArray<SessionCost>
): LoopWaste {
  const rate = new Map<string, number>();
  for (const s of perSession) {
    // Every rejection below must land on "unknown", never on 0. A zero basis
    // is a finite number, so it survives an isFinite guard and then prices
    // real waste at $0.00 — which reads as "nothing to see here".
    if (!(s.toolCalls > 0) || !(s.costUSD > 0)) continue;
    const r = s.costUSD / s.toolCalls;
    if (!Number.isFinite(r) || r <= 0 || r > MAX_PLAUSIBLE_RATE_USD) continue;
    rate.set(s.sessionId, r);
  }

  let usd = 0;
  let pricedIterations = 0;
  let unpricedIterations = 0;
  for (const l of loops) {
    // Long iterations are sustained work on one target, not a stuck loop.
    if (l.kind === 'long-iteration') continue;
    const wasted = Math.max(0, l.count - LOOP_THRESHOLD_FOR_WASTE);
    if (!Number.isFinite(wasted) || wasted === 0) continue;
    const r = rate.get(l.sessionId);
    if (r === undefined) {
      unpricedIterations += wasted;
      continue;
    }
    usd += wasted * r;
    pricedIterations += wasted;
  }
  return { usd, pricedIterations, unpricedIterations };
}

function sumCounts(counts: Record<string, number> | undefined): number {
  return Object.values(counts ?? {}).reduce((s, n) => s + n, 0);
}

/** @param machine what was found outside any agent's history (the shell's own
 *  config files). */
export function buildScanSummary(
  agents: AgentScanInput[],
  machine: Pick<ScanResult, 'possibleSecrets'> = {}
): ScanSummary {
  // Aggregate stats across all agents
  const stats: ScanSummary['stats'] = {
    sessions: 0,
    totalToolCalls: 0,
    bashCalls: 0,
    totalCostUSD: 0,
    firstDate: null as string | null,
    lastDate: null as string | null,
    mcpCalls: 0,
    mcpByServer: {} as Record<string, number>,
  };
  for (const a of agents) {
    for (const [model, n] of Object.entries(a.scan.unpricedTokens ?? {})) {
      stats.unpricedTokens ??= {};
      stats.unpricedTokens[model] = (stats.unpricedTokens[model] ?? 0) + n;
    }
    stats.sessions += a.scan.sessions;
    stats.totalToolCalls += a.scan.totalToolCalls;
    stats.bashCalls += a.scan.bashCalls;
    stats.mcpCalls += a.scan.mcpCalls ?? 0;
    for (const [server, n] of Object.entries(a.scan.mcpByServer ?? {}))
      stats.mcpByServer[server] = (stats.mcpByServer[server] ?? 0) + n;
    stats.totalCostUSD += a.scan.totalCostUSD;
    if (a.scan.firstDate && (!stats.firstDate || a.scan.firstDate < stats.firstDate)) {
      stats.firstDate = a.scan.firstDate;
    }
    if (a.scan.lastDate && (!stats.lastDate || a.scan.lastDate > stats.lastDate)) {
      stats.lastDate = a.scan.lastDate;
    }
  }

  // Flatten findings/leaks/loops across agents, preserving agent attribution
  const allFindings = agents.flatMap((a) => a.scan.findings);
  const leakRef = (f: ScanResult['dlpFindings'][number]): LeakRef => ({
    patternName: f.patternName,
    redactedSample: f.redactedSample,
    toolName: f.toolName,
    timestamp: f.timestamp,
    project: f.project,
    sessionId: f.sessionId,
    agent: f.agent,
    ...(f.cwd && { cwd: f.cwd }),
    ...(f.repo && { repo: f.repo }),
  });
  const allLeaks: LeakRef[] = agents.flatMap((a) => a.scan.dlpFindings.map(leakRef));
  const possibleSecrets: LeakRef[] = [...agents.map((a) => a.scan), machine].flatMap((s) =>
    (s.possibleSecrets ?? []).map(leakRef)
  );
  const allCanaries: CanaryRef[] = agents.flatMap((a) =>
    a.scan.canaryFindings.map((f) => ({
      canaryId: f.canaryId,
      kind: f.kind,
      field: f.field,
      path: f.path,
      view: f.view,
      retired: f.retired,
      toolName: f.toolName,
      timestamp: f.timestamp,
      project: f.project,
      sessionId: f.sessionId,
      agent: f.agent,
      count: f.count,
    }))
  );
  const allLoops: LoopRef[] = agents.flatMap((a) =>
    a.scan.loopFindings.map((f) => ({
      toolName: f.toolName,
      commandPreview: f.commandPreview,
      count: f.count,
      timestamp: f.timestamp,
      project: f.project,
      sessionId: f.sessionId,
      agent: f.agent,
      kind: f.kind,
    }))
  );

  // Top-line verdict counts (matches terminal's categorization)
  const byVerdict = {
    blocked: allFindings.filter((f) => f.source.rule.verdict === 'block').length,
    supervised: allFindings.filter((f) => f.source.rule.verdict === 'review').length,
    leaks: allLeaks.length,
    possibleSecrets: possibleSecrets.length,
    canaries: allCanaries.length,
    loops: agentLoops(allLoops).length,
    loggedOnly: allFindings.filter((f) => f.enforced === false).length,
    noted: 0,
    askedOnce: allFindings.filter((f) => f.askedOnce === true).length,
  };
  const notedByCheck = new Map<string, number>();
  for (const f of agents.flatMap((a) => a.scan.notedFindings ?? [])) {
    const id = f.checkId ?? f.source.rule.name ?? f.layer;
    notedByCheck.set(id, (notedByCheck.get(id) ?? 0) + 1);
  }
  byVerdict.noted = [...notedByCheck.values()].reduce((sum, n) => sum + n, 0);
  const noted: NotedGroup[] = [...notedByCheck]
    .map(([checkId, count]) => ({ checkId, count }))
    .sort((a, b) => b.count - a.count || a.checkId.localeCompare(b.checkId));
  const policy = agents.map((a) => a.scan.policy).find((p) => p !== undefined);

  // Per-agent summary
  const byAgent: AgentSummary[] = agents
    .map((a) => ({
      id: a.id,
      label: a.label,
      icon: a.icon,
      sessions: a.scan.sessions,
      findings:
        a.scan.findings.length + a.scan.dlpFindings.length + agentLoops(a.scan.loopFindings).length,
      costUSD: a.scan.totalCostUSD,
      ...(sumCounts(a.scan.unpricedTokens) > 0 && {
        unpricedTokens: sumCounts(a.scan.unpricedTokens),
      }),
    }))
    .filter((s) => s.sessions > 0 || s.findings > 0);

  // Build sections — group findings by (sourceType, shieldName)
  const sections = buildSections(allFindings);

  // Loop waste, priced per session. The flat COST_PER_LOOP_ITER_USD it
  // replaced assumed ~2K Sonnet tokens for every iteration; against measured
  // rates that is 100x to 200x low, and it reported $0.24 where the same
  // iterations priced at their own sessions come to roughly $35.
  const loopWaste = computeLoopWaste(
    allLoops,
    agents.flatMap((a) => a.scan.perSession)
  );
  const loopWastedUSD = loopWaste.usd;

  return {
    stats,
    byVerdict,
    noted,
    ...(policy && { policy }),
    byAgent,
    sections,
    leaks: allLeaks,
    possibleSecrets,
    canaries: allCanaries,
    loops: allLoops,
    loopWastedUSD,
    loopWaste,
  };
}

/**
 * The verb for the block column. A machine in observe / audit mode enforces
 * nothing, and `node9 posture` says so; the scan must say the same (fw#399).
 */
export function wouldHaveVerb(summary: ScanSummary, past = 'would have blocked'): string {
  return summary.policy?.recordOnly
    ? `logged only (${levelOf(summary.policy.mode)} mode, nothing enforced)`
    : past;
}

/**
 * One quiet line for the calls the gate judged, recorded and let through, or
 * null when there are none. They are not reviews: nobody would have been
 * asked. The checks behind them are named, most calls first.
 */
export function notedLine(summary: ScanSummary): string | null {
  const n = summary.byVerdict.noted ?? 0;
  if (n === 0) return null;
  const checks = (summary.noted ?? [])
    .slice(0, 3)
    .map((g) => {
      const name = plainCheckName(g.checkId);
      return g.count === n ? name : `${name} ×${g.count}`;
    })
    .join(', ');
  const calls = n === 1 ? '1 more action was' : `${n} more actions were`;
  return `${calls} checked and let through, nobody asked${checks ? ` (${checks})` : ''}`;
}

/**
 * What the review count means for a destination node9 asks about, or null
 * when no review is one. The replay takes a call that ran as a yes.
 */
export function askedOnceLine(summary: ScanSummary): string | null {
  if ((summary.byVerdict.askedOnce ?? 0) === 0) return null;
  return (
    'A site, repository or folder is counted once per session: ' +
    'once you approve it, node9 does not ask about it again'
  );
}

/**
 * One quiet line for the values that may be a secret, or null when there are
 * none. They stand apart from the leaks: nothing in the value itself says key.
 */
export function possibleSecretsLine(summary: ScanSummary): string | null {
  const n = summary.byVerdict.possibleSecrets ?? 0;
  if (n === 0) return null;
  return (
    `${n} possible secret${n === 1 ? '' : 's'}, worth a look: something beside the value says secret ` +
    '(a name like token=, a key file header), the value itself does not look like a key'
  );
}

/**
 * The first screen's one quiet line: what stands beside the panels and asks
 * for nothing. The full sentences are in the other views.
 */
export function quietLine(summary: ScanSummary): string | null {
  const possible = summary.byVerdict.possibleSecrets ?? 0;
  const noted = summary.byVerdict.noted ?? 0;
  const parts: string[] = [];
  if (possible > 0)
    parts.push(`${possible} possible secret${possible === 1 ? '' : 's'}, worth a look`);
  if (noted > 0)
    parts.push(`${noted} more action${noted === 1 ? '' : 's'} checked and let through`);
  return parts.length > 0 ? parts.join(' · ') : null;
}

/** One call as a report row. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function findingRef(f: any, command: string, fullCommand: string): FindingRef {
  return {
    timestamp: f.timestamp ?? '',
    command,
    fullCommand,
    project: f.project,
    sessionId: f.sessionId,
    agent: f.agent,
    toolName: f.toolName,
    ...(f.cwd && { cwd: f.cwd }),
    ...(f.repo && { repo: f.repo }),
    ...(f.redirect === true && { redirect: true as const }),
    ...(f.reason && { reason: f.reason }),
  };
}

/** The noted calls of one check, with a few of them as rows. */
export interface NotedExamples extends NotedGroup {
  examples: FindingRef[];
}

/**
 * The calls the gate recorded and let through, per check, most first, with
 * up to `perCheck` of each as rows (one per command and project). For the
 * full list only: the summary and the JSON carry the counts.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function notedExamples(notedFindings: any[], perCheck: number): NotedExamples[] {
  const groups = new Map<string, NotedExamples>();
  for (const f of notedFindings) {
    const checkId: string = f.checkId ?? f.source?.rule?.name ?? f.layer ?? 'unknown';
    let g = groups.get(checkId);
    if (!g) groups.set(checkId, (g = { checkId, count: 0, examples: [] }));
    g.count++;
    if (g.examples.length >= perCheck) continue;
    const command = previewCommand(f.input, 120);
    if (g.examples.some((x) => x.project === f.project && x.command === command)) continue;
    g.examples.push(findingRef(f, command, fullCommandOf(f.input)));
  }
  return [...groups.values()].sort(
    (a, b) => b.count - a.count || a.checkId.localeCompare(b.checkId)
  );
}

// ---------------------------------------------------------------------------
// Section grouping
// ---------------------------------------------------------------------------

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function buildSections(findings: any[]): Section[] {
  // Map keyed by stable section id → Section draft
  const sectionMap = new Map<string, Section>();

  function ensureSection(
    id: string,
    label: string,
    subtitle: string,
    sourceType: SectionSourceType,
    shieldKey?: string
  ): Section {
    let s = sectionMap.get(id);
    if (!s) {
      s = {
        id,
        label,
        subtitle,
        sourceType,
        shieldKey,
        blockedCount: 0,
        reviewCount: 0,
        rules: [],
      };
      sectionMap.set(id, s);
    }
    return s;
  }

  // Rule grouping inside a section
  const ruleMap = new Map<string, RuleGroup>(); // sectionId + '::' + rulename → group

  for (const f of findings) {
    const src = f.source;
    const sourceType: SectionSourceType = src.sourceType;
    const shieldName: string = src.shieldName;
    const verdict = src.rule.verdict === 'block' ? 'block' : 'review';

    // Resolve section id + display label
    let sectionId: string;
    let sectionLabel: string;
    let sectionSubtitle: string;
    let shieldKey: string | undefined;

    if (sourceType === 'default') {
      sectionId = 'default';
      sectionLabel = 'Default Rules';
      sectionSubtitle = 'built-in, always on';
    } else if (sourceType === 'shield') {
      sectionId = `shield:${shieldName}`;
      sectionLabel = shieldName;
      sectionSubtitle = SHIELDS[shieldName]?.description ?? '';
      shieldKey = shieldName;
    } else if (shieldName === 'cloud') {
      sectionId = 'cloud';
      sectionLabel = 'Cloud Policy';
      sectionSubtitle = 'synced from node9 cloud';
    } else {
      sectionId = 'user';
      sectionLabel = 'Your Rules';
      sectionSubtitle = 'added in node9.config.json';
    }

    const section = ensureSection(sectionId, sectionLabel, sectionSubtitle, sourceType, shieldKey);

    // Get or create rule group
    const ruleDisplayName = (src.rule.name ?? 'unnamed').replace(/^shield:[^:]+:/, '');
    const ruleKey = sectionId + '::' + ruleDisplayName;
    let rule = ruleMap.get(ruleKey);
    if (!rule) {
      rule = {
        name: ruleDisplayName,
        verdict,
        reason: src.rule.reason ?? '',
        findings: [],
      };
      ruleMap.set(ruleKey, rule);
      section.rules.push(rule);
    }

    // Deduplicate findings within a rule group (same project + same command preview)
    const cmdPreview = previewCommand(f.input, 120);
    const fullCmd = fullCommandOf(f.input);
    const isDupe = rule.findings.some((x) => x.project === f.project && x.command === cmdPreview);
    if (!isDupe) rule.findings.push(findingRef(f, cmdPreview, fullCmd));

    // Update section counts (by verdict)
    if (verdict === 'block') section.blockedCount++;
    else section.reviewCount++;
  }

  // A group whose calls all carry one sentence says that sentence on its own
  // line, once: a single blocked install names its package in every view,
  // not only in the full list.
  for (const rule of ruleMap.values()) {
    const first = rule.findings[0]?.reason;
    if (!first || rule.findings.some((f) => f.reason !== first)) continue;
    rule.reason = first;
    for (const f of rule.findings) delete f.reason;
  }

  // Sort: sections by (blocked desc, total findings desc); rules within by (block first, count desc)
  const sections = [...sectionMap.values()];
  sections.sort((a, b) => {
    const aTotal = a.blockedCount + a.reviewCount;
    const bTotal = b.blockedCount + b.reviewCount;
    if (b.blockedCount !== a.blockedCount) return b.blockedCount - a.blockedCount;
    return bTotal - aTotal;
  });
  for (const s of sections) {
    s.rules.sort((a, b) => {
      const aBlock = a.verdict === 'block' ? 1 : 0;
      const bBlock = b.verdict === 'block' ? 1 : 0;
      if (bBlock !== aBlock) return bBlock - aBlock;
      return b.findings.length - a.findings.length;
    });
  }

  return sections;
}

// ---------------------------------------------------------------------------
// Command preview helpers (kept here so both renderers compute identically)
// ---------------------------------------------------------------------------

function previewCommand(input: Record<string, unknown>, max: number): string {
  const raw = input.command ?? input.query ?? input.file_path ?? JSON.stringify(input);
  const s = String(raw).replace(/\s+/g, ' ').trim();
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}

function fullCommandOf(input: Record<string, unknown>): string {
  const raw = input.command ?? input.query ?? input.file_path ?? JSON.stringify(input);
  return String(raw).replace(/\s+/g, ' ').trim();
}
