// src/audit/index.ts
// Audit-trail helpers: secret redaction + structured log writers.
// These are kept separate from policy logic so they can be called early in
// every hook path (audit writes must happen before config loads — see CLAUDE.md).
import fs from 'fs';
import path from 'path';
import os from 'os';
import crypto from 'crypto';
import { hashArgs } from './hasher.js';
import { forecastRun } from '../auth/forecast-context';
import { sessionTurn } from './session-turn';
import { collectEvidence } from '../evidence/store';
import { findProjectRoot, MAX_PROJECT_ROOT } from './read-outside';
import { MAX_REF_EIDS, RAN_AFTER_FLAG } from '../blocked-calls';
import { HOOK_ERROR_CHECKED_BY } from '../hook-error';
import {
  checkIdForRule,
  checkIdForCheckedBy,
  maskPersonalData,
  maskPersonalValue,
  redactText,
  scanText,
  MAX_OUT_FACTS,
  MAX_RISK_FACTS,
  UNKNOWN_HOST,
  type CallFacts,
  type OutFact,
} from '@node9/policy-engine';

export const LOCAL_AUDIT_LOG = path.join(os.homedir(), '.node9', 'audit.log');
export const HOOK_DEBUG_LOG = path.join(os.homedir(), '.node9', 'hook-debug.log');

/**
 * Client event id (outbox shipper). Stamped on every audit row at write
 * time; the SaaS batch-ingest endpoint dedups on it, which is what makes
 * shipping idempotent (safe to re-send any batch). Time-prefixed so ids
 * sort roughly chronologically when debugging.
 */
export function generateEventId(): string {
  return `${Date.now().toString(36)}-${crypto.randomBytes(6).toString('hex')}`;
}

const TEST_COMMAND_RE =
  /(?:^|\s)(npm\s+(?:run\s+)?test|npx\s+(?:vitest|jest|mocha)|yarn\s+(?:run\s+)?test|pnpm\s+(?:run\s+)?test|vitest|jest|mocha|pytest|py\.test|cargo\s+test|go\s+test|bundle\s+exec\s+rspec|rspec|phpunit|dotnet\s+test)\b/i;

export function isTestCall(toolName: string, args: unknown): boolean {
  if (toolName !== 'Bash' && toolName !== 'bash') return false;
  const cmd = (args as Record<string, unknown> | null)?.command;
  return typeof cmd === 'string' && TEST_COMMAND_RE.test(cmd);
}

export function redactSecrets(text: string): string {
  if (!text) return text;
  let redacted = text;

  // Refined Patterns: Only redact when attached to a known label to avoid masking hashes/paths
  // NOTE: no backslash in the token class. This runs on JSON-STRINGIFIED text
  // (log.ts wraps rawInput), where a trailing `\"` is an escape sequence — a
  // class with `\\` consumed the escaping backslash and produced unparseable
  // JSON, silently skipping the ENTIRE audit row for any executed call whose
  // args contained an Authorization header (pre-existing audit gap, found by
  // the inline-ask v2 /code-review). Real tokens never contain backslashes.
  redacted = redacted.replace(
    /(authorization:\s*(?:bearer|basic)\s+)[a-zA-Z0-9._\-\/=]+/gi,
    '$1********'
  );
  redacted = redacted.replace(
    /(api[_-]?key|secret|password|token)([:=]\s*['"]?)[a-zA-Z0-9._\-]{8,}/gi,
    '$1$2********'
  );

  return redacted;
}

/**
 * What an audit row may hold of a call's arguments: secrets redacted, and
 * personal data (IBANs, card and account numbers, email addresses) masked
 * the way the dashboard shows destinations (fw#318 review P1). Applies to
 * the local audit.log and so to everything the shipper sends. Runs on the
 * JSON text and keeps it parseable.
 */
export function redactAuditText(text: string): string {
  return maskPersonalData(redactSecrets(text));
}

/**
 * The same for a call's arguments as a value: secrets redacted on the JSON
 * text, then personal data masked leaf by leaf (maskPersonalValue), so a card
 * passed as a number cannot leave invalid JSON behind and throw here.
 */
export function redactAuditArgs(args: unknown): unknown {
  return maskPersonalValue(JSON.parse(redactSecrets(JSON.stringify(args))) as unknown);
}

/**
 * Text that leaves the machine as evidence (evidence/store.ts): the audit
 * log's masking, then every credential pattern the engine knows, not only a
 * value behind a label.
 */
export function maskEvidenceText(text: string): string {
  return redactText(redactAuditText(text)).result;
}

/** A flagged call's arguments as evidence, or undefined when there are none
 *  or a credential is still recognizable in them. */
function evidenceArgs(args: unknown): string | undefined {
  if (args === undefined || args === null) return undefined;
  const text = redactText(JSON.stringify(redactAuditArgs(args))).result;
  return text === '{}' || scanText(text) !== null ? undefined : text;
}

/**
 * Short, redacted, human-readable preview stored ALONGSIDE argsHash so the
 * dashboard's Action column stays readable in hash mode (the default). The
 * legacy decision-time POST used to send raw redacted args; the shipper
 * ships the local row, so the row itself must carry the display string.
 *
 * Never built for DLP rows — the matched secret may not be covered by
 * redactSecrets' patterns, and dlpSample already carries the safe display.
 */
export function buildArgsPreview(args: unknown): string | undefined {
  try {
    const o = args && typeof args === 'object' ? (args as Record<string, unknown>) : null;
    const primary = o && (o.command ?? o.file_path ?? o.path ?? o.url ?? o.query);
    const text = typeof primary === 'string' ? primary : args ? JSON.stringify(args) : '';
    if (!text) return undefined;
    return truncateAuditPreview(redactAuditText(text));
  } catch {
    return undefined;
  }
}

/** Keep the API's UTF-16 length budget without splitting a surrogate pair. */
export function truncateAuditPreview(text: string): string {
  return text.slice(0, 120).replace(/[\uD800-\uDBFF]$/, '');
}

export function appendToLog(logPath: string, entry: object): void {
  // A forecast run writes nothing; its rows are recorded in appendLocalAudit.
  if (forecastRun()) return;
  try {
    const dir = path.dirname(logPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.appendFileSync(logPath, JSON.stringify(entry) + '\n');
  } catch {}
}

export function appendHookDebug(
  toolName: string,
  args: unknown,
  meta?: { agent?: string; mcpServer?: string; sessionId?: string },
  auditHashArgsEnabled?: boolean
): void {
  const argsField = auditHashArgsEnabled
    ? { argsHash: hashArgs(args) }
    : { args: args ? redactAuditArgs(args) : {} };
  appendToLog(HOOK_DEBUG_LOG, {
    ts: new Date().toISOString(),
    tool: toolName,
    ...argsField,
    agent: meta?.agent,
    mcpServer: meta?.mcpServer,
    sessionId: meta?.sessionId,
    hostname: os.hostname(),
    cwd: process.cwd(),
  });
}

/**
 * Phase B — extract a touched file path from tool args (Edit/Write/Read/
 * notebook), handling Gemini-style stringified-JSON args. Deliberately BROADER
 * than the sniper's editFilePath (which is Edit-only): the file-risk badge
 * wants any touched path. A path is not a secret — it's the same class of data
 * BlastSnapshot already ships — so it rides the batch row. Returns undefined
 * when no path key is present.
 */
export function filePathFromArgs(args: unknown): string | undefined {
  let obj = args;
  if (typeof obj === 'string') {
    const t = obj.trim();
    if (!t.startsWith('{') || !t.endsWith('}')) return undefined;
    // Hot path: skip parsing large stringified args (e.g. a Gemini Write's
    // full content) when there is no path key to extract anyway.
    if (!t.includes('file_path') && !t.includes('notebook_path')) return undefined;
    try {
      obj = JSON.parse(t);
    } catch {
      return undefined;
    }
  }
  if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
    const o = obj as Record<string, unknown>;
    const v = o.file_path ?? o.notebook_path;
    if (typeof v === 'string' && v) return v.slice(0, 1024);
  }
  return undefined;
}

/** Written in place of a fact's text that may not leave the machine. */
const WITHHELD_FACT = 'withheld';

/**
 * A fact's text may be written: no secret detector matches it, as written or
 * uppercased (hosts arrive lowercased, and a key known by its uppercase shape
 * would pass), and it holds no personal data (an email address in a file
 * name). A host or a path is where neither should be; this is what holds one
 * back if it is.
 */
function factTextIsSafe(text: string): boolean {
  return (
    redactAuditText(text) === text &&
    scanText(text) === null &&
    scanText(text.toUpperCase()) === null
  );
}

/**
 * The call's facts as row fields. `facts: 1` says the gate computed them, so
 * a row with no `out` sent nothing the gate could see (the cloud then does not
 * fall back to reading the preview). A fact holds a host, a command shape or a
 * cut path. One whose text is not safe to write keeps what happened and loses
 * the text: an `out` fact stays with its kind against an unknown host (dropping
 * it would make the row say nothing left the machine), a `risk` fact stays
 * with its category alone.
 */
export function factFields(facts: CallFacts | undefined): Record<string, unknown> {
  if (!facts) return {};
  const seen = new Set<string>();
  const out: OutFact[] = [];
  for (const o of facts.out) {
    const t = factTextIsSafe(o.t)
      ? o.t
      : o.k === 'net' || o.k === 'upload'
        ? UNKNOWN_HOST
        : WITHHELD_FACT;
    const key = `${o.k}|${t}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ k: o.k, t });
    if (out.length >= MAX_OUT_FACTS) break;
  }
  const risk = facts.risk
    .map((r) => (!r.r || factTextIsSafe(r.r) ? r : { c: r.c }))
    .slice(0, MAX_RISK_FACTS);
  return {
    facts: 1,
    ...(out.length > 0 && { out }),
    ...(risk.length > 0 && { risk }),
  };
}

/** The turn the session is in (session-turn.ts): how many prompts it had
 *  received when this row was written. Absent for a session whose agent has
 *  no prompt hook. */
function turnField(sessionId: string | undefined): { turn?: number } {
  const turn = sessionTurn(sessionId);
  return turn === undefined ? {} : { turn };
}

/** What the last `deny` row this process wrote recorded: its check and rule.
 *  The before-run hook reads it when it notes a blocked call
 *  (blocked-calls.ts). Null when the block wrote no stop row here. */
export interface LastDenyAudit {
  eid: string;
  checkedBy: string;
  checkId?: string;
  ruleName?: string;
}
let lastDeny: LastDenyAudit | null = null;
export function lastDenyAudit(): LastDenyAudit | null {
  return lastDeny;
}

/** The rows this process wrote for a call node9 flagged and let through:
 *  an audit-mode would-block, a DLP review, a send logged after exposure.
 *  The before-run hook reads them when it allows the call, so the after-run
 *  hook can record that the call ran (blocked-calls.ts, `ran-after-flag`). */
const flaggedEids: string[] = [];
/** The flagged rows written since the last take, and clears them: a reader
 *  never gets the rows of an earlier call. */
export function takeFlaggedAuditEids(): string[] {
  return flaggedEids.splice(0);
}

/** A row that says node9 would have stopped, or wanted a look at, a call it
 *  did not stop. A block row is not one: a blocked call does not run. */
function isFlaggedRow(checkedBy: string, exposure: { kind: string } | undefined): boolean {
  if (checkedBy === 'dlp-review-flagged') return true;
  if (exposure?.kind === 'logged') return true;
  return (
    checkedBy.startsWith('observe-mode-') &&
    (checkedBy.endsWith('would-block') || checkedBy === 'observe-mode-file-protection')
  );
}

// The outcome record of a flagged call that ran (blocked-calls.ts). It names
// the flagged rows and is not a call: its `source` puts it with the other
// execution records every local counter drops (decision.ts).
export { RAN_AFTER_FLAG };

export function appendLocalAudit(
  toolName: string,
  args: unknown,
  decision: 'allow' | 'deny',
  checkedBy: string,
  meta?: {
    agent?: string;
    mcpServer?: string;
    sessionId?: string;
    /** Specific smart-rule that fired (e.g.
     *  `shield:project-jail:block-read-ssh`). Optional — included
     *  alongside `checkedBy` (which stays as the generic tag like
     *  `smart-rule-block`) so `[2]` Report can attribute fires to
     *  specific shields without having to redefine the existing
     *  checkedBy taxonomy. */
    ruleName?: string;
    /** The catalog check behind the verdict (`commands.sudo`), when the
     *  caller had it on the verdict. Absent, the row still gets one when
     *  `ruleName` or `checkedBy` translates (catalog.ts). */
    checkId?: string;
    /** An allow that records a finding: the check is set to `log`. */
    logged?: boolean;
    /** Agent-native tool name when canonicalisation rewrote it (e.g.
     *  Hermes `terminal` → canonical `Bash`). Audit row's `tool` field
     *  stays canonical so report aggregation works; this field lets
     *  grep against the name the user actually sees in their agent. */
    agentToolName?: string;
    /** DLP attribution — pattern name + redacted sample. Stored on the
     *  local row so the outbox shipper can carry the finding to the SaaS
     *  (the raw args are redacted/hashed; these two fields are the
     *  signal). */
    dlpPattern?: string;
    dlpSample?: string;
    /** The call's facts, computed at the gate from the full arguments
     *  (policy-engine facts.ts): what it sends off the machine and its risky
     *  shape. Hosts, command shapes and cut paths only. */
    facts?: CallFacts;
    /** PII attribution — the high-signal PII pattern names that fired
     *  (e.g. "SSN,Credit Card"). The raw args are hashed on PII rows, so
     *  this is the only signal carried; the value itself is never logged. */
    piiPatterns?: string;
    /** Canary (decoy credential) attribution: registry id, sha256 of the value,
     *  kind, plant path, the view that matched, and whether the value was
     *  retired. The value itself never reaches a row (design canary-design.md
     *  4.2; the DLP-2 lesson applied before the bug exists). */
    canaryId?: string;
    canaryHash?: string;
    canaryKind?: string;
    canaryPath?: string;
    canaryView?: string;
    canaryRetired?: boolean;
    /** SaaS request id when this decision had a pending cloud entry
     *  (/intercept). The BE already holds an origin AuditLog row for that
     *  request; the shipper hands this id over so the BE ENRICHES that row
     *  (sets clientEventId) instead of inserting a duplicate — regardless
     *  of which racer (cloud / native / terminal) decided. */
    cloudRequestId?: string;
    /** Project directory the action ran in (orchestrator's options.cwd).
     *  Carried to the SaaS so the event-detail Context block can show WHERE
     *  an agent acted (blast-radius context) — and the Report's By-Project
     *  chart attributes shipped traffic. See shipper-context-fields.md. */
    workingDir?: string;
    /** Phase B — loop magnitude, passed only at the loop-detected call site so
     *  the SaaS can show "looped Nx" instead of just the flag. */
    loopCount?: number;
    /** Phase B — pointer to the agent's session transcript. Flows from the
     *  authorizeHeadless meta; relinks a batch row to its session for forensics. */
    transcriptPath?: string;
    /** Phase D2 — taint provenance. On a taint-based block, the eid of the
     *  audit row that CREATED the taint (the causal edge source) + its redacted
     *  source label. The SaaS draws a taint edge from taintFromEid → this row. */
    taintFromEid?: string;
    taintSource?: string;
    /** fw#318 2b: a read of outside content (an informational row beside
     *  the call's own allow row) or a send let through after one; counts
     *  only, never a value. */
    exposure?: {
      kind: 'source' | 'logged';
      destinations: number;
      /** Why a judged call was let through, when that is worth a line: a
       *  memory write that carried nothing from the content read
       *  (node9Firewall#536). Local row only; the shipper sends the counts. */
      note?: string;
    };
    /** fw#318 2b: on a send held after exposure, the eid of the read it
     *  followed (the session graph's edge, like taintFromEid). */
    exposureFromEid?: string;
    /** Who decided an approval and where (src/auth/decision-record.ts), and
     *  the daemon card it was decided on: the report counts a card once. */
    decidedBy?: string;
    channel?: string;
    cardId?: string;
    /** The row belongs to a test call although its own arguments do not say
     *  so: the `ran-after-block` row carries none, and follows its stop row. */
    testRun?: boolean;
    /** On a `ran-after-flag` record: the flagged rows of the call that ran. */
    refEids?: string[];
    /** The hook tracks the call to its run: a flagged row says so. */
    tracksRun?: boolean;
  },
  auditHashArgsEnabled?: boolean
): string {
  // NEVER build a preview for DLP rows: the matched secret is in the args
  // and redactSecrets' label-based patterns don't cover every credential
  // shape (a bare AWS key leaked through in testing). Gate on checkedBy —
  // intrinsic to every call site — not just the optional dlpPattern meta.
  // ruleName is checked too (inline-ask v2): an 'inline-review' outcome row
  // carries the review label as ruleName — a DLP/taint-flagged review means
  // the args may contain the very credential that triggered it.
  //
  // PII rows are the same case and were missed (DLP-2): the PII gate emits
  // checkedBy 'pii-block' / 'observe-mode-pii-would-block' with
  // meta.piiPatterns, neither of which matched below, so the SSN / card
  // landed in argsPreview and the shipper forwarded it. Both a checkedBy
  // substring and the meta flag are checked, combined by strictness, so a
  // renamed checkedBy or a caller that forgets the meta is still covered.
  const isDlpRow =
    checkedBy.toLowerCase().includes('dlp') ||
    checkedBy.toLowerCase().includes('pii') ||
    Boolean(meta?.dlpPattern) ||
    Boolean(meta?.piiPatterns) ||
    Boolean(meta?.canaryId) ||
    /dlp|taint/i.test(String(meta?.ruleName ?? ''));
  // A check that was not performed (node9Firewall#383): the secret scan never
  // ran on these arguments, so nothing vouches that a preview is clean.
  const unscanned = checkedBy === HOOK_ERROR_CHECKED_BY;
  const preview =
    auditHashArgsEnabled && !isDlpRow && !unscanned ? buildArgsPreview(args) : undefined;
  const argsField = auditHashArgsEnabled
    ? { argsHash: hashArgs(args), ...(preview ? { argsPreview: preview } : {}) }
    : { args: args ? redactAuditArgs(args) : {} };
  const testRun =
    isTestCall(toolName, args) || meta?.testRun === true || process.env.NODE9_TESTING === '1'
      ? { testRun: true }
      : {};
  const ruleNameField = meta?.ruleName ? { ruleName: meta.ruleName } : {};
  // The catalog check this row counts against. Lets the dashboard show, per
  // check, how often it fired and how often a human approved, without a
  // second taxonomy beside checkedBy and ruleName.
  const checkId = meta?.checkId ?? checkIdForRule(meta?.ruleName) ?? checkIdForCheckedBy(checkedBy);
  const checkIdField = checkId ? { checkId } : {};
  // A forecast run keeps the row in memory: same attribution, no file.
  const forecast = forecastRun();
  if (forecast) {
    forecast.rows.push({
      decision,
      checkedBy,
      ...(meta?.ruleName && { ruleName: meta.ruleName }),
      ...checkIdField,
      ...(meta?.dlpPattern && { dlpPattern: meta.dlpPattern, dlpSample: meta.dlpSample }),
      ...(meta?.piiPatterns && { piiPatterns: meta.piiPatterns }),
      ...(meta?.canaryId && {
        canaryId: meta.canaryId,
        canaryKind: meta.canaryKind,
        canaryPath: meta.canaryPath,
        canaryView: meta.canaryView,
      }),
      ...(typeof meta?.loopCount === 'number' && { loopCount: meta.loopCount }),
      ...(meta?.exposure && { exposure: meta.exposure }),
      ...(meta?.logged && { logged: true }),
    });
    return generateEventId();
  }
  const agentToolNameField = meta?.agentToolName ? { agentToolName: meta.agentToolName } : {};
  const dlpFields = meta?.dlpPattern
    ? { dlpPattern: meta.dlpPattern, dlpSample: meta.dlpSample }
    : {};
  const canaryFields = meta?.canaryId
    ? {
        canaryId: meta.canaryId,
        ...(meta.canaryHash && { canaryHash: meta.canaryHash }),
        ...(meta.canaryKind && { canaryKind: meta.canaryKind }),
        ...(meta.canaryPath && { canaryPath: meta.canaryPath }),
        ...(meta.canaryView && { canaryView: meta.canaryView }),
        ...(meta.canaryRetired && { canaryRetired: true }),
      }
    : {};
  const cloudLinkField = meta?.cloudRequestId ? { cloudRequestId: meta.cloudRequestId } : {};
  // Context fields — where the action ran. platform is always known;
  // workingDir rides from the orchestrator's cwd; shellType is best-effort
  // from $SHELL. The SaaS event-detail Context block reads these.
  const workingDirField = meta?.workingDir ? { workingDir: meta.workingDir } : {};
  // The repository the call ran in (cases-session stage 2, change 7): the
  // cloud names the project by it and measures "outside" against it. A
  // failure leaves the field out, never the row.
  let projectRootField: { projectRoot?: string } = {};
  try {
    const root =
      meta?.workingDir && path.isAbsolute(meta.workingDir)
        ? findProjectRoot(meta.workingDir)
        : null;
    if (root && root.length <= MAX_PROJECT_ROOT) projectRootField = { projectRoot: root };
  } catch {
    /* the row is written without the field */
  }
  const shell = process.env.SHELL ? path.basename(process.env.SHELL) : undefined;
  const shellTypeField = shell ? { shellType: shell } : {};
  // Phase B — rich per-event detail for batch-only rows. editFilePath is
  // extracted here (universal, no call-site changes); loopCount/transcriptPath
  // ride the meta. A file path is not a secret, so it ships even on DLP rows.
  const editFilePath = filePathFromArgs(args);
  const editFilePathField = editFilePath ? { editFilePath } : {};
  const loopCountField = typeof meta?.loopCount === 'number' ? { loopCount: meta.loopCount } : {};
  const transcriptPathField = meta?.transcriptPath ? { transcriptPath: meta.transcriptPath } : {};
  // Phase D2 — taint provenance fields (only set on taint-based block rows).
  const taintFields = meta?.taintFromEid
    ? {
        taintFromEid: meta.taintFromEid,
        ...(meta.taintSource && { taintSource: meta.taintSource }),
      }
    : {};
  const exposureFields = {
    ...(meta?.exposure ? { exposure: meta.exposure } : {}),
    ...(meta?.exposureFromEid ? { exposureFromEid: meta.exposureFromEid } : {}),
  };
  // eid is captured here (not generated inline) so the caller can use it as the
  // SOURCE of a taint edge — see notifyTaint(path, source, eid) at the DLP block.
  const eid = generateEventId();
  const flagged = isFlaggedRow(checkedBy, meta?.exposure);
  if (flagged && flaggedEids.length < MAX_REF_EIDS) flaggedEids.push(eid);
  if (decision === 'deny') {
    // A hook process judges one call. When a later deny row carries no check
    // (the person denying a review: 'local-decision'), the check that raised
    // the review is still the reason for the stop, so it is kept.
    const carry = !checkId && lastDeny?.checkId ? lastDeny : null;
    lastDeny = {
      eid,
      checkedBy,
      ...(checkId
        ? { checkId, ...(meta?.ruleName && { ruleName: meta.ruleName }) }
        : carry
          ? {
              checkId: carry.checkId,
              ...(carry.ruleName && { ruleName: carry.ruleName }),
            }
          : meta?.ruleName
            ? { ruleName: meta.ruleName }
            : {}),
    };
  }
  const turn = turnField(meta?.sessionId);
  // The workspace may collect evidence for flagged calls (off by default).
  // What withholds the preview above withholds the arguments here too.
  const evidence =
    // A test call leaves none. The second variable lets the tests see one.
    (!('testRun' in testRun) ||
      (process.env.NODE9_TESTING === '1' && process.env.NODE9_TEST_EVIDENCE === '1')) &&
    collectEvidence({
      eid,
      decision,
      checkedBy,
      decidedBy: meta?.decidedBy,
      sessionId: meta?.sessionId,
      turn: turn.turn,
      maskedArgs: () => (isDlpRow || unscanned ? undefined : evidenceArgs(args)),
    });
  appendToLog(LOCAL_AUDIT_LOG, {
    // eid first: the outbox shipper dedups on it, and a fixed leading field
    // makes the JSONL easy to eyeball.
    eid,
    ts: new Date().toISOString(),
    tool: toolName,
    ...agentToolNameField,
    ...argsField,
    decision,
    checkedBy,
    ...ruleNameField,
    ...checkIdField,
    ...dlpFields,
    ...canaryFields,
    ...cloudLinkField,
    ...workingDirField,
    ...projectRootField,
    ...shellTypeField,
    ...editFilePathField,
    ...loopCountField,
    ...transcriptPathField,
    ...taintFields,
    ...exposureFields,
    ...factFields(meta?.facts),
    ...turn,
    // Local only, so the user can see which calls had evidence sent.
    ...(evidence && { evidence: true }),
    ...(meta?.decidedBy && { decidedBy: meta.decidedBy }),
    ...(meta?.channel && { channel: meta.channel }),
    ...(meta?.cardId && { cardId: meta.cardId }),
    ...(meta?.refEids &&
      meta.refEids.length > 0 && { refEids: meta.refEids, source: RAN_AFTER_FLAG }),
    // A flagged row whose run the hook tracks: with no `ran-after-flag`
    // record after it, the call did not complete.
    ...(flagged && meta?.tracksRun === true && { tracksRun: 1 }),
    ...testRun,
    agent: meta?.agent,
    mcpServer: meta?.mcpServer,
    sessionId: meta?.sessionId,
    hostname: os.hostname(),
    platform: os.platform(),
  });
  return eid;
}

/**
 * Appends a config-change event to the local audit log.
 * Used for security-relevant CLI mutations (e.g. allow overrides) that happen
 * outside the normal tool-call flow and would otherwise be invisible in audit.
 * Intentionally no eid: config events aren't tool calls, and the outbox
 * shipper only ships tool-decision rows (tool + decision + eid).
 */
export function appendConfigAudit(entry: Record<string, unknown>): void {
  appendToLog(LOCAL_AUDIT_LOG, {
    ts: new Date().toISOString(),
    ...entry,
    hostname: os.hostname(),
  });
}
