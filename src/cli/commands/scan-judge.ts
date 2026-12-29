// One judgement path for `node9 scan` (fw#399, Part A of #320).
//
// Every historical tool call is judged by the live gate through the forecast
// entry (src/auth/forecast.ts), under the caller's real configuration, with
// the catalog modes and the mode of the machine. The five history parsers
// share this one class; the verdict is mapped back onto the scan's finding
// shapes so the renderers, the summary and `--json` keep working.
//
// What stays outside this path, on purpose: DLP and canary scans of prompts,
// tool results and shell configuration files (observations, not gate
// decisions), and the whole-session churn analytics (`detectLoops`).

import { DEFAULT_CONFIG, getConfig, type Config } from '../../config';
import {
  getCheck,
  secretEvidence,
  withoutKeyWrappers,
  type SecretEvidence,
  type SmartRule,
} from '@node9/policy-engine';
import { SHIELDS } from '../../shields';
import { forecastDecision, replayApproval, type ForecastVerdict } from '../../auth/forecast';
import type { OnlineQuery } from '../../supply-chain/osv-online';
import { ForecastSessionState } from '../../auth/forecast-state';
import { toolRole } from '../../exposure/roles';
import { shellFetch } from '../../exposure/shell-fetch';
import { extractContentDestinations } from '@node9/policy-engine';
import { configHashOf } from './scan-cache';
import { scanArgs, DLP_SCAN_LIMITS } from '../../dlp';
import { scrubLocalDefaultDbUrls } from '../../local-default-db-url';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  dayKey,
  type DlpFinding,
  type Finding,
  type RuleSource,
  type ScanDedup,
  type ScanResult,
} from './scan';

export type ScanAgent = Finding['agent'];

export interface HistoricalCall {
  agent: ScanAgent;
  toolName: string;
  input: Record<string, unknown>;
  /** ISO timestamp of the call; empty when the transcript has none. */
  timestamp: string;
  sessionId: string;
  project: string;
  /** The transcript's id of this call, which its result names. */
  callId?: string;
  /** The session a subagent's transcript belongs to. */
  parentSessionId?: string;
  /** The call's working directory when the transcript carries one. Selects
   *  the project configuration the hook would have read. */
  cwd?: string;
  /** The input with every planted decoy value replaced, when the call carried
   *  one. The gate stops at the decoy; the leaks list still names a real
   *  credential beside it (tool-result-dlp T6). */
  scrubbed?: Record<string, unknown>;
}

/**
 * An install in history the local malicious-package index could not settle.
 * Kept on the per-file result (and so in the scan cache) for the one query
 * the scan makes after the walk (scan-packages.ts), and judged again with the
 * answer. A call whose content the scan does not store (a file write, a call
 * that carried a credential) has no `input`: it is counted, never re-read.
 */
export interface PendingPackageCall {
  queries: OnlineQuery[];
  /** No name of the call may belong to a private registry. */
  publicOnly: boolean;
  /** The names that may (`heldKey`), so the others can still be asked about.
   *  Absent on an entry cached before names were told apart: with
   *  `publicOnly` false, nothing of that call is sent. */
  heldBack?: string[];
  /** The folder the session was started in, when the transcript said. */
  sessionRoot?: string;
  call: Pick<
    HistoricalCall,
    'agent' | 'toolName' | 'timestamp' | 'sessionId' | 'project' | 'cwd'
  > & { input?: Record<string, unknown> };
}

/** A package name as `heldBack` lists it. */
export const heldKey = (q: Pick<OnlineQuery, 'ecosystem' | 'name'>): string =>
  `${q.ecosystem}\0${q.name}`;

export interface JudgedCall {
  verdict: ForecastVerdict;
  /** A credential was found in the call's arguments (the DLP gate). */
  dlpMatched: boolean;
  /** Its value had the format of a key. */
  keyMatched: boolean;
}

/** What the scan judged under; one per run, shown beside the findings. */
export interface ScanPolicy {
  basis: 'current';
  mode: string;
  /** Observe / audit: nothing is enforced on this machine. */
  recordOnly: boolean;
  policySource: 'local' | 'workspace';
  /** Inputs the forecast could not reproduce, with how many calls each touched. */
  unknownInputs: Record<string, number>;
}

const PREVIEW_LEN = 120;

export class HistoryJudge {
  private readonly configs = new Map<string, Config>();
  private readonly sessions = new Map<string, ForecastSessionState>();
  private readonly repos = new Map<string, string | undefined>();
  private readonly hashes = new Map<string, string>();
  /** Session id -> the folder the session was started in (fw#536). */
  private readonly roots = new Map<string, string>();
  /** Session id -> the agent's scratch folder, as its own paths show it. */
  private readonly scratch = new Map<string, string>();
  /** `<session>\0<call id>` -> what a yes to that call clears. */
  private readonly asked = new Map<string, NonNullable<ForecastVerdict['approval']>>();

  /** The folder a session was started in, when its transcript says. The
   *  live hook gets it from the agent host; a replay from the transcript. */
  setSessionRoot(sessionId: string, root: string): void {
    if (path.isAbsolute(root) && !this.roots.has(sessionId)) this.roots.set(sessionId, root);
  }

  /**
   * The agent's scratch folder for a session. The live hook gets it from the
   * agent host; a transcript does not record it, so it is read off the paths
   * the session itself used. The folder of another session is not scratch.
   */
  private scratchOf(call: HistoricalCall): string | undefined {
    const known = this.scratch.get(call.sessionId);
    if (known || call.agent !== 'claude') return known;
    const found = scratchFolderIn(call.input, [call.sessionId, call.parentSessionId]);
    if (found) this.scratch.set(call.sessionId, found);
    return found;
  }

  /**
   * A call ran and succeeded. When the gate would have asked about it, the
   * person said yes: its destinations are clear for the rest of the session,
   * as the after-run hook clears them (log.ts). That hook does not fire for
   * a call that failed, so neither is this called for one.
   */
  noteCallRan(sessionId: string, callId: string): void {
    const key = `${sessionId}\0${callId}`;
    const approval = this.asked.get(key);
    if (!approval) return;
    this.asked.delete(key);
    replayApproval(this.session(sessionId), approval);
  }

  /** The cache key of the configuration a call in `cwd` is judged under. */
  configHashFor(cwd: string | undefined): string {
    const key = cwd ?? '';
    let h = this.hashes.get(key);
    if (!h) {
      h = configHashOf(this.configFor(cwd));
      this.hashes.set(key, h);
    }
    return h;
  }

  /** The nearest git repository at or above `cwd` (a `.git` directory or
   *  file, so worktrees count), home-relative; undefined when none. Cached per
   *  directory: history repeats the same few cwds thousands of times. */
  repoOf(cwd: string | undefined): string | undefined {
    if (!cwd || !path.isAbsolute(cwd)) return undefined;
    if (this.repos.has(cwd)) return this.repos.get(cwd);
    let dir = cwd;
    let found: string | undefined;
    for (;;) {
      try {
        if (fs.existsSync(path.join(dir, '.git'))) {
          found = dir;
          break;
        }
      } catch {
        break;
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
    const home = os.homedir();
    const label = found && found.startsWith(home) ? '~' + found.slice(home.length) : found;
    this.repos.set(cwd, label);
    return label;
  }

  /** The configuration the hook would have read for a call in `cwd`,
   *  resolved once per distinct directory. */
  configFor(cwd: string | undefined): Config {
    const key = cwd ?? '';
    let c = this.configs.get(key);
    if (!c) {
      c = cwd ? getConfig(cwd) : getConfig();
      this.configs.set(key, c);
    }
    return c;
  }

  /** The replayed state of one session, created on first use. `blind` marks
   *  a transcript that carries no tool results, so the state cannot be fed. */
  session(sessionId: string, opts: { blind?: boolean } = {}): ForecastSessionState {
    let s = this.sessions.get(sessionId);
    if (!s) {
      s = new ForecastSessionState(sessionId, opts);
      this.sessions.set(sessionId, s);
    }
    return s;
  }

  /** A tool result held a secret: the session is tainted from here on. */
  noteOutputSecret(sessionId: string, patternName: string, timestamp: string): void {
    this.session(sessionId).noteOutputSecret(patternName, clockOf(timestamp));
  }

  /** A tool that brings outside content returned something. */
  /**
   * A tool result reached the session. A source read marks it exposed, as the
   * PostToolUse hook does (log.ts): a source tool, or a shell command that
   * fetches outside content (`gh issue view`). `read.output` is the result's
   * text: the destinations it names are recorded as the hook records them.
   */
  noteToolResult(
    sessionId: string,
    toolName: string,
    timestamp: string,
    cwd?: string,
    read: { input?: unknown; output?: string } = {}
  ): void {
    const policy = this.configFor(cwd).policy.untrustedContent;
    if (!policy?.enabled) return;
    const shell = shellFetch(toolName, read.input);
    if (!toolRole(toolName, policy).source && !shell?.fetches) return;
    const mcp = /^mcp__([^_]+(?:_[^_]+)*)__/.exec(toolName);
    this.session(sessionId).noteOutsideContent(
      {
        tool: toolName,
        ...(mcp && { server: mcp[1] }),
        at: clockOf(timestamp),
      },
      read.output ? extractContentDestinations(read.output) : [],
      { cwd, sessionRoot: this.roots.get(sessionId) },
      // The text read, fingerprinted as the daemon does it, with the hook's
      // own bound: a longer result is cut there, and the session is partial.
      read.output === undefined
        ? undefined
        : read.output.length > DLP_SCAN_LIMITS.maxStringBytes
          ? { text: read.output.slice(0, DLP_SCAN_LIMITS.maxStringBytes), cut: true }
          : { text: read.output }
    );
  }

  /** A prompt the user typed: its words are the user's own, and an address or
   *  a host in it is one the session knows (the prompt hook). */
  noteUserPrompt(sessionId: string, text: string, timestamp: string, cwd?: string): void {
    if (!this.configFor(cwd).policy.untrustedContent?.enabled) return;
    const session = this.session(sessionId);
    session.noteMentions(extractContentDestinations(text), clockOf(timestamp));
    session.notePrompt(text);
  }

  async judge(call: HistoricalCall, result: ScanResult, dedup: ScanDedup): Promise<JudgedCall> {
    const config = this.configFor(call.cwd);
    // Only Claude transcripts carry tool results, so only their session state
    // can be fed; the other agents' state-dependent layers run blind and the
    // verdict says so (`session-state` in `unknown`).
    const session = this.session(call.sessionId, { blind: call.agent !== 'claude' });
    // A database URL for this machine with a default password is not counted
    // as a secret in the history report (local-default-db-url.ts). The call is
    // judged without it, so the rest of it is still read: a real credential
    // beside the URL is a leak, and a rule the command meets is a finding.
    const judged = scrubLocalDefaultDbUrls(call.input);
    const verdict = await forecastDecision(
      call.toolName,
      judged,
      { agent: call.agent, sessionId: call.sessionId },
      {
        cwd: call.cwd,
        sessionRoot: this.roots.get(call.sessionId),
        scratchpadDir: this.scratchOf(call),
        config,
        session,
        at: clockOf(call.timestamp),
      }
    );
    if (verdict.approval && call.callId)
      this.asked.set(`${call.sessionId}\0${call.callId}`, verdict.approval);
    for (const u of verdict.unknown) {
      result.unknownInputs ??= {};
      result.unknownInputs[u] = (result.unknownInputs[u] ?? 0) + 1;
    }
    if (call.cwd) {
      result.configCwds ??= [];
      if (!result.configCwds.includes(call.cwd)) result.configCwds.push(call.cwd);
    }
    const repo = this.repoOf(call.cwd);
    const where = call.cwd ? { cwd: call.cwd, ...(repo && { repo }) } : {};

    // Credentials in the arguments: the leaks list, as before.
    let dlpMatched = false;
    let keyMatched = false;
    for (const row of verdict.rows) {
      if (!row.dlpPattern || !/dlp/.test(row.checkedBy) || /canary/.test(row.checkedBy)) continue;
      dlpMatched = true;
      const match = withEvidence(
        { patternName: row.dlpPattern, redactedSample: row.dlpSample ?? '' },
        judged
      );
      if (match.evidence === 'format') keyMatched = true;
      const finding: DlpFinding = {
        ...match,
        toolName: call.toolName,
        timestamp: call.timestamp,
        project: call.project,
        sessionId: call.sessionId,
        agent: call.agent,
        ...where,
      };
      const k = `${dlpDedupKey(finding)}|${dayKey(call.timestamp || undefined)}`;
      if (!dedup.dlpKeys.has(k)) {
        dedup.dlpKeys.add(k);
        leakListFor(result, finding).push(finding);
      }
    }

    // The decoy gate ran first and the DLP gate never saw the arguments: a
    // real credential beside the decoy is still a leak (an observation, not a
    // second verdict; design 4.1).
    if (verdict.layer === 'canary' && call.scrubbed) {
      const m = secretIn(scrubLocalDefaultDbUrls(call.scrubbed));
      if (m) {
        dlpMatched = true;
        if (m.evidence === 'format') keyMatched = true;
        const k = `${dlpDedupKey({ ...m, project: call.project })}|${dayKey(call.timestamp || undefined)}`;
        if (!dedup.dlpKeys.has(k)) {
          dedup.dlpKeys.add(k);
          leakListFor(result, m).push({
            ...m,
            toolName: call.toolName,
            timestamp: call.timestamp,
            project: call.project,
            sessionId: call.sessionId,
            agent: call.agent,
            ...where,
          });
        }
      }
    }

    // Everything the gate would have stopped or recorded, except the leaks
    // and decoys above, which have their own lists.
    const { decision } = verdict;
    if (decision !== 'allow' && verdict.layer !== 'dlp' && verdict.layer !== 'canary') {
      const finding = findingOf({ ...verdict, decision }, call, config, where);
      // The same command in two repositories is two findings (fw#404).
      // Per day per file: the merge dedups across days, after the window
      // has picked the days it keeps (fw#406 review).
      const k = `${listKey(finding)}${finding.source.rule.name ?? '<unnamed>'}|${preview(call.input)}|${call.project}|${repo ?? ''}|${dayKey(call.timestamp || undefined)}`;
      if (!dedup.findingsKeys.has(k)) {
        dedup.findingsKeys.add(k);
        listFor(result, finding).push(finding);
      }
    }

    // An install the local index could not settle: kept for the one query the
    // scan makes after the walk. The input is left out of a call that carried
    // a credential (its command is not stored a second time) and of a file
    // write (its content is not kept): those are only counted as not checked.
    if (verdict.unansweredPackages?.length) {
      const storable =
        !dlpMatched &&
        verdict.layer !== 'dlp' &&
        verdict.layer !== 'canary' &&
        Object.keys(judged).every((k) => !CONTENT_FIELDS.has(k));
      const heldBack = verdict.unansweredPackages
        .filter((u) => !u.publicOnly)
        .flatMap((u) => u.queries.map(heldKey));
      result.pendingPackages ??= [];
      result.pendingPackages.push({
        queries: verdict.unansweredPackages.flatMap((u) => u.queries),
        publicOnly: heldBack.length === 0,
        ...(heldBack.length > 0 && { heldBack }),
        ...(this.roots.get(call.sessionId) && { sessionRoot: this.roots.get(call.sessionId) }),
        call: {
          agent: call.agent,
          toolName: call.toolName,
          ...(storable && { input: judged }),
          timestamp: call.timestamp,
          sessionId: call.sessionId,
          project: call.project,
          ...(call.cwd && { cwd: call.cwd }),
        },
      });
    }
    return { verdict, dlpMatched, keyMatched };
  }

  /**
   * Judge a pending install again, now that the advisory service was asked
   * (or the local index arrived since the file was cached). Only the package
   * check's own verdict is taken: every other layer already had its say on
   * the first reading, with the session state of that moment.
   *
   * One call is one row: a package verdict takes the place of the row the
   * first reading gave the call, as it does when the index is there from the
   * start. A row that blocked is not replaced by one that only asks.
   *
   * `seen`: the run-wide keys of the findings `result` already holds.
   */
  async rejudgePackages(
    pending: PendingPackageCall,
    answers: (query: OnlineQuery) => string[] | undefined,
    result: ScanResult,
    seen: Set<string>
  ): Promise<{ found: boolean; unknown: boolean }> {
    const { call } = pending;
    if (!call.input) return { found: false, unknown: true };
    const input = call.input;
    const config = this.configFor(call.cwd);
    const verdict = await forecastDecision(
      call.toolName,
      input,
      { agent: call.agent, sessionId: call.sessionId },
      {
        cwd: call.cwd,
        sessionRoot: pending.sessionRoot,
        config,
        // A state of its own: the replayed session has moved on, and a second
        // reading must not count as a second call (loops, taint).
        session: new ForecastSessionState(call.sessionId, { blind: true }),
        at: clockOf(call.timestamp),
        packageAnswers: answers,
      }
    );
    let found = false;
    const { decision } = verdict;
    if (verdict.layer === 'package' && decision !== 'allow') {
      const repo = this.repoOf(call.cwd);
      const finding = findingOf(
        // The blind state of this reading is not a caveat of the finding.
        { ...verdict, decision, unknown: verdict.unknown.filter((u) => u !== 'session-state') },
        { ...call, input },
        config,
        call.cwd ? { cwd: call.cwd, ...(repo && { repo }) } : {}
      );
      // The first reading's rows of this call, or of the same command in the
      // same place (one row stands for its repeats).
      const text = JSON.stringify(finding.input);
      const isSame = (f: Finding): boolean =>
        f.layer !== 'package' &&
        f.toolName === finding.toolName &&
        f.project === finding.project &&
        f.repo === finding.repo &&
        ((f.sessionId === finding.sessionId &&
          !!f.timestamp &&
          f.timestamp === finding.timestamp &&
          preview(f.input) === preview(finding.input)) ||
          JSON.stringify(f.input) === text);
      const stronger =
        decision !== 'block' && result.findings.some((f) => isSame(f) && f.decision === 'block');
      if (!stronger) {
        result.findings = result.findings.filter((f) => !isSame(f));
        if (result.notedFindings)
          result.notedFindings = result.notedFindings.filter((f) => !isSame(f));
        const k = findingDedupKey(finding);
        if (!seen.has(k)) {
          seen.add(k);
          listFor(result, finding).push(finding);
        }
      }
      found = true;
    }
    return { found, unknown: verdict.unknown.includes('package-registry') };
  }

  policy(unknownInputs: Record<string, number> = {}): ScanPolicy {
    const home = this.configFor(undefined);
    const mode = home.settings.mode ?? 'standard';
    return {
      basis: 'current',
      mode,
      recordOnly: mode === 'observe' || mode === 'audit',
      policySource: home.policySource,
      unknownInputs: { ...unknownInputs },
    };
  }
}

// Claude Code's scratch folder: `<temp>/claude-<uid>/<project>/<session id>/scratchpad`,
// and since late 2026 `<temp>/claude-<uid>/s/<number>/scratchpad`. The runs are
// bounded: the text may be a whole file with no space in it.
const SCRATCH_RE =
  /(?:[A-Za-z]:)?[\\/](?:[^\s"'`$;|&<>()]{0,200}?[\\/])?claude(?:-\d+)?[\\/](?:s[\\/]\d+|[^\s"'`$;|&<>()\\/]{1,255}[\\/]([0-9a-f-]{36}))[\\/]scratchpad(?![\w.-])/g;

/** The scratch folder named in a call's arguments, when it is this session's
 *  own (the second form does not say whose it is). */
export function scratchFolderIn(
  input: Record<string, unknown>,
  sessionIds: readonly (string | undefined)[]
): string | undefined {
  for (const v of Object.values(input)) {
    if (typeof v !== 'string' || !v.includes('scratchpad')) continue;
    for (const m of v.matchAll(SCRATCH_RE))
      if (m[1] === undefined || sessionIds.includes(m[1])) return m[0];
  }
  return undefined;
}

/** Where a finding is kept: a call the gate recorded and let through (`log`)
 *  is not a review, so it never joins the findings the report counts. */
export function listFor(result: ScanResult, finding: Finding): Finding[] {
  if (finding.decision !== 'log') return result.findings;
  return (result.notedFindings ??= []);
}

/** The sentence for this one call. The verdict's `reason` holds only the
 *  check's label when the gate put its sentence in `ruleDescription`. */
function callReason(verdict: ForecastVerdict): string | undefined {
  const reason =
    verdict.reason && verdict.reason !== verdict.label ? verdict.reason : verdict.detail;
  return reason ? withoutWrittenText(reason) : undefined;
}

// The hook's sentence for a memory write quotes what the call writes, for the
// person answering at the keyboard. A finding keeps no file content (see
// `findingOf`), and the per-file cache persists findings: the quote and what
// follows it are cut.
const WRITTEN_TEXT_RE =
  /(\. It writes|\. It repeats text this session read in outside content): "[\s\S]*$/;

/** `reason` without the text of the write it quotes. */
export function withoutWrittenText(reason: string): string {
  return reason.replace(WRITTEN_TEXT_RE, '$1 (the text is not kept in this report).');
}

/** The report row of a call the gate would have stopped or recorded. */
function findingOf(
  verdict: ForecastVerdict & { decision: Exclude<ForecastVerdict['decision'], 'allow'> },
  call: Pick<
    HistoricalCall,
    'agent' | 'toolName' | 'input' | 'timestamp' | 'sessionId' | 'project'
  >,
  config: Config,
  where: { cwd?: string; repo?: string }
): Finding {
  const source = ruleSourceFor(verdict, call.toolName, config);
  const reason = callReason(verdict);
  return {
    source,
    toolName: call.toolName,
    // The report shows the command, the query or the path; file contents
    // and edit bodies are not kept (the per-file cache persists findings).
    input: reportInput(call.input),
    timestamp: call.timestamp,
    project: call.project,
    sessionId: call.sessionId,
    agent: call.agent,
    checkId: verdict.checkId,
    decision: verdict.decision,
    // Kept when it says more than the rule's own line does.
    ...(reason && reason !== source.rule.reason && { reason }),
    enforced: verdict.enforced,
    ...(verdict.notEnforcedBecause && { notEnforcedBecause: verdict.notEnforcedBecause }),
    ...(verdict.redirect && { redirect: true as const }),
    ...(verdict.approval && { askedOnce: true as const }),
    layer: verdict.layer,
    unknown: verdict.unknown,
    ...where,
  };
}

/** The run-wide key of a rule finding: the same command in the same project
 *  and repository is one row (fw#404 made the repository part of it). */
export function findingDedupKey(f: Finding): string {
  return `${listKey(f)}${f.source.rule.name ?? '<unnamed>'}|${preview(f.input)}|${f.project}|${f.repo ?? ''}`;
}

/** A call that was let through and the same call when it is asked about are
 *  two rows, in two lists (`listFor`): one check can decide both ways, and
 *  the first must never stand in for the second. */
function listKey(f: Finding): string {
  return f.decision === 'log' ? 'noted|' : '';
}

/** The run-wide key of a leak: one row per pattern, sample and project. A
 *  possible secret and a key are two rows: the header of a key file masks to
 *  the same sample with a key behind it and without one. */
export function dlpDedupKey(
  d: Pick<DlpFinding, 'patternName' | 'redactedSample' | 'project' | 'evidence'>
): string {
  return `${d.evidence === 'name' ? 'possible|' : ''}${d.patternName}|${d.redactedSample}|${d.project}`;
}

/** A credential match and what it rests on. */
export interface SecretMatch {
  patternName: string;
  redactedSample: string;
  evidence: SecretEvidence;
}

/** `match` with what it rests on. The scanners name one pattern per text: when
 *  that is only a sign of a secret, a key standing beside it is named instead. */
function withEvidence(
  match: { patternName: string; redactedSample: string },
  scanned: unknown
): SecretMatch {
  const { patternName, redactedSample } = match;
  const evidence = secretEvidence(patternName, scanned);
  if (evidence === 'name') {
    const beside = scanArgs(withoutKeyWrappers(scanned));
    if (beside && secretEvidence(beside.patternName, scanned) === 'format')
      return {
        patternName: beside.patternName,
        redactedSample: beside.redactedSample,
        evidence: 'format',
      };
  }
  return { patternName, redactedSample, evidence };
}

/** The credential in a text or a call's arguments, for the history report. */
export function secretIn(scanned: unknown): SecretMatch | null {
  const match = scanArgs(scanned);
  return match ? withEvidence(match, scanned) : null;
}

/** Where a credential match is kept: a value nobody recognised as a key is
 *  not a leak, so it never joins the list the report shows in red. */
export function leakListFor(
  result: Pick<ScanResult, 'dlpFindings' | 'possibleSecrets'>,
  leak: Pick<DlpFinding, 'evidence'>
): DlpFinding[] {
  if (leak.evidence !== 'name') return result.dlpFindings;
  return (result.possibleSecrets ??= []);
}

/** The content fields a Write / Edit / notebook call carries are not part of
 *  a finding's report row and are not kept. */
const CONTENT_FIELDS = new Set(['content', 'new_string', 'old_string', 'new_source', 'text']);

export function reportInput(input: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input)) if (!CONTENT_FIELDS.has(k)) out[k] = v;
  return out;
}

function clockOf(timestamp: string): number {
  const t = Date.parse(timestamp);
  return Number.isFinite(t) ? t : Date.now();
}

function preview(input: Record<string, unknown>): string {
  const s = typeof input.command === 'string' ? input.command : JSON.stringify(input);
  return s.replace(/\s+/g, ' ').slice(0, PREVIEW_LEN);
}

/**
 * The scan's rule source for a verdict: the shield and rule behind a
 * `shield:<name>:<rule>` name, the user's or the default rule behind a plain
 * name, or a synthetic rule named after the catalog check for the gates that
 * have no rule (PII, loops, taint-egress, the SSRF floor, ...).
 */
export function ruleSourceFor(
  verdict: ForecastVerdict,
  toolName: string,
  config: Config
): RuleSource {
  const name = verdict.ruleName;
  const ruleVerdict: SmartRule['verdict'] = verdict.decision === 'block' ? 'block' : 'review';
  // A check without a rule holds many calls, each with its own sentence
  // (Finding.reason). The group's line is the check's title, never the
  // sentence of whichever call came first.
  const title = verdict.checkId ? getCheck(verdict.checkId)?.title : undefined;
  const synthetic = (ruleName: string): SmartRule => ({
    name: ruleName,
    tool: toolName.toLowerCase(),
    conditions: [],
    verdict: ruleVerdict,
    reason: title ?? verdict.label ?? verdict.reason ?? '',
  });

  if (name?.startsWith('shield:')) {
    const shieldName = name.split(':')[1] ?? 'shield';
    const rule = SHIELDS[shieldName]?.smartRules.find((r) => r.name === name);
    return {
      shieldName,
      shieldLabel: shieldName,
      sourceType: 'shield',
      rule: rule ?? synthetic(name),
    };
  }
  if (name) {
    const own = config.policy.smartRules.find((r) => r.name === name);
    if (own) {
      const isDefault = DEFAULT_CONFIG.policy.smartRules.some((r) => r.name === name);
      if (isDefault)
        return {
          shieldName: 'default',
          shieldLabel: 'Default Rules',
          sourceType: 'default',
          rule: own,
        };
      const cloud = config.policySource === 'workspace';
      return {
        shieldName: cloud ? 'cloud' : 'user',
        shieldLabel: cloud ? 'Cloud Policy' : 'Your Rules',
        sourceType: 'user',
        rule: own,
      };
    }
  }
  return {
    shieldName: 'default',
    shieldLabel: 'Default Rules',
    sourceType: 'default',
    rule: synthetic(name ?? verdict.checkId ?? verdict.layer),
  };
}
