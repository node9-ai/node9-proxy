// The forecast entry: what the live gate would decide for a tool call, with no
// consequences. `node9 scan` judges every historical call through it, so the
// scan and the hook give one answer (fw#399, Part A of #320).
//
// The core (`_authorizeHeadlessCore`) runs unchanged inside the forecast
// context (forecast-context.ts): audit rows land in memory, daemon queries are
// answered from the replayed session state, nothing reaches a socket, a file,
// a popup or the cloud. The verdict reports what the gate decides at the
// caller's settings and says separately whether that decision is enforced:
// observe mode and a check set to `log` record and let the call through.

import {
  checkIdForCheckedBy,
  checkIdForRule,
  isRecordOnly,
  type Verdict,
} from '@node9/policy-engine';
import type { Config } from '../config';
import { getConfig } from '../config';
import { _authorizeHeadlessCore, type AuthResult } from './orchestrator';
import {
  runForecast,
  type ForecastRow,
  type ForecastRun,
  type UnansweredPackage,
} from './forecast-context';
import type { OnlineQuery } from '../supply-chain/osv-online';
import { ForecastSessionState } from './forecast-state';
import { EXPOSURE_LABEL } from '../exposure/roles';

export type ForecastDecision = 'allow' | 'log' | 'review' | 'block';

export type ForecastLayer =
  | 'file-protection'
  | 'taint-egress'
  | 'session-taint'
  | 'exposure'
  | 'handoff'
  | 'fanout'
  | 'outside-project'
  | 'made-public'
  | 'cost-budget'
  | 'canary'
  | 'ssrf'
  | 'dlp'
  | 'pii'
  | 'package'
  | 'app-permission'
  | 'loop'
  | 'policy'
  | 'persistent'
  | 'ignored'
  | 'none';

export interface ForecastVerdict {
  /** The gate's decision at the caller's settings, before any human. */
  decision: ForecastDecision;
  /** False when nothing stops the call: `allow`, `log`, or observe mode. */
  enforced: boolean;
  /** Why a review or block is not enforced: `settings.mode=observe`,
   *  `checks.<id>=log` for a logged finding, or `recorded-after-read` for a
   *  call the untrusted-content check judged and let through. */
  notEnforcedBecause?: string;
  /** A review the hook answers by telling the agent to redo the call with a
   *  tool node9 can read (a memory write through a program), not by asking
   *  the person (node9Firewall#536, redirect design). */
  redirect?: true;
  checkId?: string;
  ruleName?: string;
  layer: ForecastLayer;
  label?: string;
  reason?: string;
  /** The sentence the gate gives for this call (`ruleDescription`): what the
   *  hook shows the person. `reason` may hold only the check's label. */
  detail?: string;
  /** What a yes to this review clears for the rest of the session. A caller
   *  that knows the call ran hands it to `replayApproval`. */
  approval?: { exposure: string[]; session: string[] };
  /** `settings.mode` the call was judged under. */
  mode: string;
  policySource: 'local' | 'workspace';
  /** The audit rows the live hook would have written, in order. */
  rows: ForecastRow[];
  /** Inputs the forecast could not reproduce; a verdict with entries here is
   *  still a verdict, with a caveat. */
  unknown: string[];
  /** Packages the call installs or runs that the local malicious-package
   *  index could not settle. The forecast asks nobody: the caller may. */
  unansweredPackages?: UnansweredPackage[];
}

export interface ForecastMeta {
  agent?: string;
  mcpServer?: string;
  serverKey?: string;
  sessionId?: string;
  transcriptPath?: string;
}

export interface ForecastOptions {
  cwd?: string;
  /** The folder the session was started in, when the caller knows it
   *  (fw#536): what the agent host reports to the live hook. */
  sessionRoot?: string;
  /** The agent's scratch folder, which the live hook gets from the agent
   *  host (`scratchpad_dir`). */
  scratchpadDir?: string;
  /** The configuration to judge under; `getConfig(cwd)` when absent. A
   *  caller that judges many calls resolves it once per project. */
  config?: Config;
  /** Replayed session state. Absent: an empty state that reports
   *  `session-state` as unknown on the layers that need one. */
  session?: ForecastSessionState;
  /** The call's own clock (a historical timestamp). Default: now. */
  at?: number;
  sessionTaintGated?: boolean;
  /** Let the package check go online, as the hook does (ForecastRun). */
  onlinePackages?: boolean;
  /** Advisory ids the caller already holds (ForecastRun.packageAnswers). */
  packageAnswers?: (query: OnlineQuery) => string[] | undefined;
  /** A session replayed from its start has spent nothing (ForecastRun). */
  freshSpend?: boolean;
}

/** Audit tag → the layer that produced it. Tags are matched by prefix after
 *  the `observe-mode-` prefix and `-would-block` suffix are stripped. */
const LAYER_BY_TAG: ReadonlyArray<readonly [string, ForecastLayer]> = [
  ['file-protection', 'file-protection'],
  ['taint-egress', 'taint-egress'],
  ['dlp-canary', 'canary'],
  ['ssrf-destination', 'ssrf'],
  ['dlp', 'dlp'],
  ['pii', 'pii'],
  ['package', 'package'],
  ['app-permission', 'app-permission'],
  ['loop-detected', 'loop'],
  ['agent-handoff', 'handoff'],
  ['fanout', 'fanout'],
  ['outside-project', 'outside-project'],
  ['made-public', 'made-public'],
  ['cost-budget', 'cost-budget'],
  ['smart-rule', 'policy'],
  ['local-policy', 'policy'],
  ['persistent', 'persistent'],
  ['ignored', 'ignored'],
  ['trust', 'persistent'],
];

function layerOfTag(tag: string): ForecastLayer {
  const t = tag.replace(/^observe-mode-/, '').replace(/-would-block$/, '');
  for (const [prefix, layer] of LAYER_BY_TAG) if (t.startsWith(prefix)) return layer;
  return 'none';
}

/** Tags of an allow row that still records a finding (a check in `log`). */
const LOGGED_TAGS = new Set([
  'file-protection-log',
  'dlp-review-flagged',
  'package-review-flagged',
]);

/** An allow row that records a finding: the engine's `logged` flag, a log
 *  tag, or an exposure the untrusted-content check only logged. A matched
 *  allow rule also names its rule on the row and is NOT a finding. */
function loggedRow(row: ForecastRow): boolean {
  if (row.decision !== 'allow') return false;
  return row.logged === true || LOGGED_TAGS.has(row.checkedBy) || row.exposure?.kind === 'logged';
}

/** The layer behind a soft review the core expresses only through its label. */
function layerOfReview(result: AuthResult, rows: ForecastRow[]): ForecastLayer {
  const label = `${result.blockedByLabel ?? ''} ${result.reason ?? ''}`;
  if (/taint service|was flagged by|flagged this session/i.test(label)) return 'session-taint';
  if (/outside content|exposure|after reading/i.test(label)) return 'exposure';
  if (/package check/i.test(label)) return 'package';
  if (/Agent Handoff|handed to the subagent/i.test(label)) return 'handoff';
  if (/Fan-out|subagents spawned/i.test(label)) return 'fanout';
  if (/Outside Project/i.test(label)) return 'outside-project';
  if (/Made Public/i.test(label)) return 'made-public';
  if (/Cost Budget|its \$[\d.]+ (session|day) budget/i.test(label)) return 'cost-budget';
  if (/DLP/i.test(label)) return 'dlp';
  if (/file|path/i.test(label) && rows.some((r) => r.checkedBy.startsWith('file-protection')))
    return 'file-protection';
  if (/app permission/i.test(label)) return 'app-permission';
  return 'policy';
}

/** A row whose only finding is that the untrusted-content check judged the
 *  call after an outside read and let it through: every destination was a
 *  known one, a write carried nothing from the read, or the check is set to
 *  record only. The row does not say which, so the sentence does not either.
 *  The rule and check the row names belong to whatever allowed the call. */
function exposureLoggedOnly(row: ForecastRow): boolean {
  return row.exposure?.kind === 'logged' && row.logged !== true && !LOGGED_TAGS.has(row.checkedBy);
}

const EXPOSURE_CHECK = 'behavior.untrusted-content';
const EXPOSURE_LOGGED_REASON =
  'Checked after this session read outside content, recorded and let through. Nobody was asked.';

function modeOfCheck(config: Config, checkId: string | undefined): Verdict | undefined {
  if (!checkId) return undefined;
  return config.policy.checks?.[checkId];
}

export async function forecastDecision(
  toolName: string,
  args: unknown,
  meta?: ForecastMeta,
  opts: ForecastOptions = {}
): Promise<ForecastVerdict> {
  const config = opts.config ?? getConfig(opts.cwd);
  const session = opts.session ?? new ForecastSessionState(meta?.sessionId ?? '', { blind: true });
  const run: ForecastRun = {
    rows: [],
    session,
    config,
    unknown: new Set(),
    now: opts.at ?? Date.now(),
    ...(opts.onlinePackages && { onlinePackages: true }),
    ...(opts.packageAnswers && { packageAnswers: opts.packageAnswers }),
    ...(opts.freshSpend && { freshSpend: true }),
  };
  const result = await runForecast(run, () =>
    _authorizeHeadlessCore(toolName, args, meta, {
      cwd: opts.cwd,
      ...(opts.sessionRoot && { sessionRoot: opts.sessionRoot }),
      ...(opts.scratchpadDir && { scratchpadDir: opts.scratchpadDir }),
      deferReview: true,
      ...(opts.sessionTaintGated !== undefined && { sessionTaintGated: opts.sessionTaintGated }),
    })
  );
  return toVerdict(toolName, result, run, config, session);
}

/**
 * What the after-run hook would remember when this review's call ran
 * (log.ts): the exposure keys when the review was the exposure's own, and the
 * other people's projects it named. A memory redirect is an answer to the
 * agent, not a question to the person: nothing was approved.
 */
function approvalOf(result: AuthResult): ForecastVerdict['approval'] {
  if (result.approved || !result.review || result.blockKind === 'memory-redirect') return undefined;
  const exposure = result.blockedByLabel === EXPOSURE_LABEL ? [...(result.exposureKeys ?? [])] : [];
  const session = [...(result.outsideProjectKeys ?? [])];
  return exposure.length > 0 || session.length > 0 ? { exposure, session } : undefined;
}

/** The person said yes to a replayed review and the call ran. */
export function replayApproval(
  session: ForecastSessionState,
  approval: NonNullable<ForecastVerdict['approval']>
): void {
  session.approveExposure(approval.exposure);
  for (const key of approval.session) session.approvedForSession.add(key);
}

function toVerdict(
  toolName: string,
  result: AuthResult,
  run: ForecastRun,
  config: Config,
  session: ForecastSessionState
): ForecastVerdict {
  const rows = run.rows;
  const mode = config.settings.mode ?? 'standard';
  const recordOnly = isRecordOnly(mode);
  const denyRow = [...rows].reverse().find((r) => r.decision === 'deny');
  const logRow = rows.find(loggedRow);

  let decision: ForecastDecision;
  let layer: ForecastLayer;
  if (!result.approved && result.review) {
    decision = 'review';
    layer = denyRow ? layerOfTag(denyRow.checkedBy) : layerOfReview(result, rows);
  } else if (!result.approved) {
    decision = 'block';
    layer = denyRow ? layerOfTag(denyRow.checkedBy) : 'policy';
  } else if (logRow) {
    decision = 'log';
    layer = layerOfTag(logRow.checkedBy);
  } else {
    decision = 'allow';
    layer = 'none';
  }

  const decidingRow = decision === 'log' ? logRow : denyRow;
  // Recorded by the untrusted-content check alone: the finding is that
  // check's, not the allow rule's that the row also names.
  const exposureLogged = decision === 'log' && !!logRow && exposureLoggedOnly(logRow);
  if (exposureLogged) layer = 'exposure';
  const ruleName = exposureLogged ? undefined : (result.ruleHit ?? decidingRow?.ruleName);
  // The audit's own derivation (src/audit): the result's check, the rule's,
  // then the row's. A deferred review may carry only its label (the exposure
  // hold: "Node9 Exposure", a legacy name of behavior.untrusted-content), and
  // a row only its tag; both name the check the hook's audit row names.
  const checkId = exposureLogged
    ? EXPOSURE_CHECK
    : (result.checkId ??
      checkIdForRule(ruleName) ??
      checkIdForRule(result.blockedByLabel) ??
      decidingRow?.checkId ??
      checkIdForCheckedBy(decidingRow?.checkedBy));

  const approval = approvalOf(result);
  const stops = decision === 'review' || decision === 'block';
  const enforced = stops && !recordOnly;
  let notEnforcedBecause: string | undefined;
  if (stops && recordOnly) notEnforcedBecause = `settings.mode=${mode}`;
  else if (exposureLogged) notEnforcedBecause = 'recorded-after-read';
  else if (decision === 'log') {
    const value = modeOfCheck(config, checkId);
    notEnforcedBecause = checkId
      ? `checks.${checkId}=${value ?? 'log'}`
      : `rule ${ruleName ?? 'unnamed'} records only`;
  }

  // State-dependent layers judged with a state nobody could feed: say so on
  // the calls they apply to (network, write, MCP), never on a plain read.
  if (session.blind && /^mcp__|^bash$|^write|^edit|^notebook/i.test(toolName))
    run.unknown.add('session-state');

  return {
    decision,
    enforced,
    ...(notEnforcedBecause && { notEnforcedBecause }),
    ...(decision === 'review' &&
      result.blockKind === 'memory-redirect' && { redirect: true as const }),
    ...(approval && { approval }),
    ...(checkId && { checkId }),
    ...(ruleName && { ruleName }),
    layer,
    ...(result.blockedByLabel && { label: result.blockedByLabel }),
    ...(exposureLogged
      ? { reason: EXPOSURE_LOGGED_REASON }
      : result.reason && { reason: result.reason }),
    ...(result.ruleDescription && { detail: result.ruleDescription }),
    mode,
    policySource: config.policySource,
    rows,
    unknown: [...run.unknown].sort(),
    ...(run.unansweredPackages?.length && { unansweredPackages: run.unansweredPackages }),
  };
}
