// src/cli/commands/check.ts
// PreToolUse hook handler — evaluates a tool call before execution.
// Registered as `node9 check` by cli.ts.
import type { Command } from 'commander';
import chalk from 'chalk';
import fs from 'fs';
import { spawn } from 'child_process';
import path from 'path';
import os from 'os';
import { authorizeHeadless } from '../../auth/orchestrator';
import { checkPause } from '../../auth/state';
import { maybeSendDailyActive } from '../../telemetry-switch';
import { isDaemonRunning, notifyUserMentions } from '../../auth/daemon';
import { typedByUser } from '../../exposure/fingerprint';
import {
  beginAnalysisBudget,
  endAnalysisBudget,
  extractContentDestinations,
  levelOf,
  isRecordOnly,
  catalogSettingsFromConfig,
  checkValue,
} from '@node9/policy-engine';
import { budgetNoticeLine, claimBudgetNotice, judgeSpendBudget } from '../../auth/spend-budget';
import { openStartupLogFd, recordStartupState } from '../../daemon/startup-log';
import { getConfig, type Config } from '../../config';
import {
  buildCheckFailedMessage,
  buildNegotiationMessage,
  buildReviewMessage,
  userLineOf,
  isHumanDecision,
} from '../../policy/negotiation';
import {
  agentFromRawPayload,
  callIdsFromRawPayload,
  eventFromRawPayload,
  HOOK_ERROR_CHECKED_BY,
  hookErrorText,
  readHookErrorPolicy,
  recordHookError,
  type HookErrorStage,
} from '../../hook-error';
import {
  autoStartDaemonAndWait,
  isTestingMode,
  logAutostartSkipThrottled,
  logCheckSkippedThrottled,
  refreshStaleDaemon,
} from '../daemon-starter';
import {
  defaultSkillRootEntries,
  pathRoot,
  resolveUserSkillRoot,
  verifyAndPinRoots,
} from '../../skill-pin';
import { addonVerdictForHookCall } from '../../addons/resolve';
import { addonApprovedForSession, approveAddonForSession } from '../../addons/session-approvals';
import { scanArgs, matchCanaryArgs } from '../../dlp';
import { canaryValues, loadCanaries } from '../../canary/registry';
import {
  appendLocalAudit,
  appendToLog,
  HOOK_DEBUG_LOG,
  isTestCall,
  lastDenyAudit,
  maskEvidenceText,
  takeFlaggedAuditEids,
} from '../../audit';
import { noteSessionPrompt, sessionTurn } from '../../audit/session-turn';
import { claimEvidenceLine, keepPrompt } from '../../evidence/store';
import { isKeyedForPolicy } from '../../config/keyed-guard';
import {
  reviewCorrelationKey,
  recordPendingReview,
  discardPendingReview,
} from '../../review-pending';
import { blockedCallKey, canTrackRun, noteBlockedCall } from '../../blocked-calls';
import { checkedCallKey, noteCheckedCall } from '../../checked-calls';
import {
  extractToolName,
  extractToolInput,
  canonicalToolName,
  canonicalToolInput,
  agentLabelFromFlag,
  inspectablePayload,
} from '../../utils/hook-payload';
import { stripControlChars } from '../../utils/safe-text';
import {
  CURSOR_AGENT,
  CURSOR_NON_CALL_EVENTS,
  CURSOR_PERMISSION_EVENTS,
  cursorWorkspaceDir,
  isCursorPayload,
  isKnownCursorEvent,
  normalizeCursorPayload,
  type CursorKind,
} from '../../utils/cursor-payload';
import {
  cursorImportRouteYields,
  noteNativeCursorSession,
  resolveCursorMcpTool,
  type CursorMcpServer,
} from '../../cursor-hooks';
import { atomicWriteSync } from '../../utils/atomic-write';
import { sessionRootFromEnv } from '../../exposure/own';
import {
  ensureOwnDir,
  isSameOwnDir,
  removeOldFlag,
  SESSION_FLAG_SUFFIX,
} from '../../utils/own-dir';
import { claimProjectFileLines } from '../../notices/project-file-notice';
import {
  claimSessionNotice,
  closeSessionNotice,
  sessionNoticeEnabled,
  sessionNoticeClosedOutput,
  sessionNoticeOutput,
  budgetNoticeOutput,
  NO_DAEMON_SUFFIX,
} from '../../notices/session-notice';
import { claimUnwiredAgentLine } from '../../notices/unwired-agent-notice';

/**
 * Identify the AI agent running this tool call. Source of truth for the
 * SaaS Report's "AI Agents" breakdown — the value flows: detected here →
 * passed in `meta.agent` → backend stores as the row's hostname column.
 *
 * Detection layers, ordered by signal strength:
 *
 *   1. Hook payload fingerprint — most reliable. Claude Code's hook
 *      sends `PreToolUse` event names + `tool_use_id`; Gemini CLI sends
 *      `BeforeTool` + `timestamp`. These are deterministic.
 *
 *   2. Environment variables — a process running under an AI host often
 *      sets identifying env vars even when the call doesn't come through
 *      the hook (e.g. user runs `node9 check` directly inside a Claude
 *      Code subshell). These are softer but useful when the payload is
 *      absent.
 *
 *   3. Final fallback — "Terminal" for bare-shell calls, "Unknown Agent"
 *      when there's a tool-name signal but no AI hint at all.
 *
 * Exported for unit testing — pure function over (payload, process.env).
 */
export function detectAiAgent(payload: Record<string, unknown>): string {
  // Layer 0: explicit meta.agent tag set by a node9-authored plugin
  // shim (Opencode, Pi, and any future agent we wire up by dropping a
  // plugin file). The shim controls both ends — it shapes the payload
  // and sets meta.agent — so we trust the tag absolutely when present
  // and well-formed. Must precede Layer 1 because these shims still
  // include hook_event_name: "PreToolUse" in the payload to match the
  // shape `node9 check` already understands.
  const meta = payload.meta;
  if (meta && typeof meta === 'object') {
    const tagged = (meta as { agent?: unknown }).agent;
    if (typeof tagged === 'string' && tagged.length > 0) return tagged;
  }

  // Grok Build (formerly Cursor): every payload carries `cursor_version`, and
  // its preToolUse also carries `tool_use_id`, so this precedes the Claude
  // branch below. The app sends this dialect to the Claude Code hooks it
  // imports as well, so a Cursor call through ~/.claude/settings.json is
  // still a Cursor call.
  if (isCursorPayload(payload)) return CURSOR_AGENT;

  // Layer 1: payload fingerprint (existing, most reliable).
  // Codex's payload is Claude-compatible (same hook_event_name, tool_use_id,
  // permission_mode) PLUS a Codex-specific `turn_id` field per
  // openai/codex pre-tool-use.command.input.schema.json ("Codex extension:
  // expose the active turn id"). Must run before the Claude branch or every
  // Codex tool call gets misattributed.
  if (payload.turn_id !== undefined) {
    return 'Codex';
  }
  // Antigravity (agy) — third dialect, verified against agy 1.0.6
  // spy-hook captures: tool name/args nest under `toolCall`, the
  // conversation id is `conversationId`, and there is NO
  // hook_event_name field at all — so no overlap with the Claude
  // branch below. `toolCall !== undefined` also matches the
  // `toolCall: null` non-tool PostToolUse payloads.
  if (payload.toolCall !== undefined || payload.conversationId !== undefined) {
    return 'Antigravity';
  }
  if (
    payload.hook_event_name === 'PreToolUse' ||
    payload.hook_event_name === 'PostToolUse' ||
    payload.tool_use_id !== undefined ||
    payload.permission_mode !== undefined
  ) {
    return 'Claude Code';
  }
  if (
    payload.hook_event_name === 'BeforeTool' ||
    payload.hook_event_name === 'AfterTool' ||
    payload.timestamp !== undefined
  ) {
    return 'Gemini CLI';
  }
  // Hermes Agent uses lowercase snake_case hook event names per
  // agent/shell_hooks.py:_serialize_payload — distinct from Claude's
  // PascalCase and Gemini's BeforeTool/AfterTool so no overlap.
  if (payload.hook_event_name === 'pre_tool_call' || payload.hook_event_name === 'post_tool_call') {
    return 'Hermes';
  }

  // Layer 2: env-var fallback. Order matters — most specific first.
  // CLAUDECODE is set by the Claude Code CLI on session start. Gemini's
  // CLI sets GEMINI_API_KEY (often present) or GEMINI_CLI_VERSION (newer
  // versions). Cursor sets CURSOR_TRACE_ID for tool-call attribution.
  // Aider sets AIDER_VERSION when running under aider. Hermes sets
  // HERMES_SESSION_ID on every session before tool dispatch
  // (run_agent.py:1913).
  if (process.env.CLAUDECODE === '1' || process.env.CLAUDE_CODE_SESSION_ID) {
    return 'Claude Code';
  }
  if (process.env.HERMES_SESSION_ID || process.env.HERMES_HOME || process.env.HERMES_INTERACTIVE) {
    return 'Hermes';
  }
  // agy sets ANTIGRAVITY_CONVERSATION_ID in every hook's environment
  // (verified, agy 1.0.6). Must precede the Gemini check — a machine
  // with a leftover GEMINI_API_KEY in the shell profile would otherwise
  // misattribute agy calls to the (EOL'd) Gemini CLI.
  if (process.env.ANTIGRAVITY_CONVERSATION_ID) {
    return 'Antigravity';
  }
  if (process.env.GEMINI_CLI_VERSION || process.env.GEMINI_API_KEY) {
    return 'Gemini CLI';
  }
  // Grok Build sets CURSOR_VERSION for every hook it runs (verified 3.32.24).
  if (process.env.CURSOR_VERSION || process.env.CURSOR_TRACE_ID || process.env.CURSOR_SESSION_ID) {
    return CURSOR_AGENT;
  }
  if (process.env.AIDER_VERSION) {
    return 'Aider';
  }

  // Layer 3: payload has a tool name but no AI fingerprint — call came
  // from somewhere we don't recognise yet.
  if (payload.tool_name !== undefined || payload.name !== undefined) {
    return 'Unknown Agent';
  }
  return 'Terminal';
}

// Agents whose PreToolUse hook contract can render an inline approve/deny prompt
// from a `permissionDecision:"ask"` verdict. EMPIRICALLY VERIFIED (2026-06-23):
// Claude Code (nested envelope) and GitHub Copilot CLI (flat envelope; see copilotPermissionAnswer). Codex errors
// on "ask", Antigravity/Gemini/Hermes fail open or have no ask verdict — they must
// NEVER receive an ask (it would silently bypass the review); they fall back to the
// routed approver. See doc/roadmap/active/review-ask-inline-v1-spec.md §8.
function agentSupportsAsk(agent: string): boolean {
  return agent === 'Claude Code' || agent === 'GitHub Copilot';
}

/**
 * The PreToolUse answer for the Copilot hook file (~/.copilot/hooks/node9.json),
 * which two hosts run and each reads differently:
 *  - Copilot CLI reads the flat `permissionDecision` (verified live against
 *    1.0.60; in 1.0.64 its PascalCase-event mode reads the nested one first
 *    and falls back to the flat one).
 *  - VS Code's Copilot agent reads ONLY `hookSpecificOutput.permissionDecision`
 *    and drops it unless `hookEventName` matches the event (read in the
 *    1.139 bundle, executePreToolUseHook). A flat-only answer is "no decision"
 *    there: on 2026-12-03 VS Code ran a `cat .env` node9 had denied.
 * So the same verdict is written in both places. Never let them differ.
 */
function copilotPermissionAnswer(decision: 'deny' | 'ask', reason: string): string {
  return (
    JSON.stringify({
      permissionDecision: decision,
      permissionDecisionReason: reason,
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: decision,
        permissionDecisionReason: reason,
      },
    }) + '\n'
  );
}

// node9Firewall#473: Codex reads a hook's exit 2 as a block only when stderr
// carries the reason; it ignores stdout on exit 2, and with an empty stderr it
// marks the hook failed and runs the tool. Verified in openai/codex
// rust-v0.154.0 (hooks/src/events/pre_tool_use.rs and user_prompt_submit.rs,
// parse_completed); the same rule since at least rust-v0.120.0. The reason is
// written synchronously so process.exit cannot cut it off (pipes are
// asynchronous on macOS), in a loop because a pipe write can be partial.
function exitCodexBlock(reason: string): never {
  try {
    writeFdSync(2, reason + '\n');
  } catch {
    // Exit 2 regardless: an unread reason makes Codex mark the hook failed, but
    // node9 must never turn its own block into an allow.
  }
  process.exit(2);
}

/**
 * VS Code's Copilot agent takes a prompt hook's reason from stderr when the
 * hook exits 2 and never reads stdout then (1.139: ChatHookService
 * _toHookResult), so a blocked prompt showed only "A hook prevented chat from
 * continuing". Copilot CLI runs the same hook file. Write the person's line on
 * stderr as well; the exit code, and so the block, is unchanged.
 */
function copilotPromptReasonOnStderr(agent: string, line: string): void {
  if (agent !== 'GitHub Copilot') return;
  try {
    writeFdSync(2, line + '\n');
  } catch {
    // The reason is lost, the block is not: the caller still exits 2.
  }
}

/** Write all of `text` to a file descriptor before the process exits:
 *  synchronous, in a loop because a pipe write can be partial. */
function writeFdSync(fd: number, text: string): void {
  const buf = Buffer.from(text, 'utf-8');
  let off = 0;
  while (off < buf.length) {
    const n = fs.writeSync(fd, buf, off, buf.length - off);
    if (n <= 0) break;
    off += n;
  }
}

function writeStdoutSync(text: string): void {
  writeFdSync(1, text);
}

/**
 * Grok Build (formerly Cursor): set when the call came through node9's own
 * entry in ~/.cursor/hooks.json (`--agent cursor`), which speaks the app's
 * native output. Unset for the Claude Code hooks the app imports from
 * ~/.claude/settings.json: those answer in Claude's shape, which the app maps.
 */
let cursorNativeRoute = false;
/** The Cursor event of the call being checked, before normalisation. */
let currentCursorEvent: string | undefined;

/**
 * Let a Cursor call or prompt through and exit. On a native permission event
 * the app reads no output as a malformed answer, which blocks, so the allow is
 * said out loud. Through the import route nothing is printed: Claude's allow.
 */
function exitCursorAllow(event: string | undefined): never {
  if (cursorNativeRoute) {
    // A known non-permission event gets an empty answer; a permission event,
    // and an event node9 cannot name, an explicit allow (an unknown event may
    // be a permission hook, where no answer blocks).
    let out = JSON.stringify({ permission: 'allow' });
    if (event === 'beforeSubmitPrompt') out = JSON.stringify({ continue: true });
    else if (event && isKnownCursorEvent(event) && !CURSOR_PERMISSION_EVENTS.has(event)) out = '{}';
    try {
      writeStdoutSync(out + '\n');
    } catch {
      /* a lost allow reads as a block on a permission event, never the reverse */
    }
  }
  process.exit(0);
}

/**
 * Tell the agent a tool call is stopped, in the one shape that agent honours,
 * and exit. `sendBlock` ends here; so does the hook's error path, which is why
 * this needs nothing but the agent's name: no config, no payload, no engine.
 */
function deliverBlock(agent: string, message: string): never {
  if (agent === 'Antigravity') {
    // Antigravity honours ONLY `decision: "deny"` — verified live
    // against agy 1.0.6: the Claude shape below (`decision:
    // "block"` + exit 2) is silently ignored and the tool RUNS
    // (fail-open). The reason string is surfaced to the model as
    // "Tool call denied with reason: …", so the negotiation
    // message still works. Exit code is ignored by agy; exit 0
    // matches the verified capture exactly.
    process.stdout.write(JSON.stringify({ decision: 'deny', reason: message }) + '\n');
    process.exit(0);
  }
  if (agent === 'GitHub Copilot') {
    // Exit 0: both hosts read stdout only then. Copilot CLI surfaces the
    // reason to the model as "Denied by preToolUse hook: ...".
    process.stdout.write(copilotPermissionAnswer('deny', message));
    process.exit(0);
  }
  // Codex: the reason on stderr, exit 2, nothing on stdout (#473).
  if (agent === 'Codex') exitCodexBlock(message);
  if (agent === CURSOR_AGENT && cursorNativeRoute) {
    // Grok Build's native permission answer (hooks docs). Exit 0: the app
    // reads the JSON then, and on a permission event an answer it cannot read
    // blocks too, so nothing here can turn into an allow. The person sees
    // node9's own line; the model gets the whole reason.
    writeStdoutSync(
      JSON.stringify({
        permission: 'deny',
        user_message: userLineOf(message) ?? message,
        agent_message: message,
      }) + '\n'
    );
    process.exit(0);
  }
  // Through the import route the Claude shape below is mapped by the app
  // (permissionDecision -> permission) and exit 2 blocks on its own.
  // fw#420: the CLI shows systemMessage to the user directly, so a
  // Claude Code user sees node9's own line even if the agent does not
  // quote it. Claude Code only: other agents' schemas are unverified,
  // and an unknown field must never put a block at risk.
  const userLine = userLineOf(message);
  process.stdout.write(
    JSON.stringify({
      decision: 'block',
      reason: message, // This is the core instruction
      ...(agent === 'Claude Code' && userLine ? { systemMessage: userLine } : {}),
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: message,
      },
    }) + '\n'
  );
  // Exit code 2 signals a block to Claude Code. Exit 0 = allow, non-zero = block.
  process.exit(2);
}

/** The hook payload fields `check` reads, across the agent dialects. A type
 *  alias, not an interface: it is passed where a plain record is expected. */
type CheckPayload = {
  tool_name?: string;
  tool_input?: unknown;
  name?: string;
  args?: unknown;
  cwd?: string;
  session_id?: string;
  // Path to the agent's session JSONL/transcript file. Both Claude
  // Code and Gemini CLI populate this in the hook payload. Forwarded
  // to the SaaS so the dashboard can correlate audit rows to the
  // session content — essential for Gemini, where session_id can
  // drift across resumes but transcript_path is stable.
  transcript_path?: string;
  hook_event_name?: string; // Claude: "PreToolUse" | Gemini: "BeforeTool"
  tool_use_id?: string; // Claude-only
  permission_mode?: string; // Claude-only
  timestamp?: string; // Gemini-only
  turn_id?: string; // Codex-only (#178 fingerprint)
  prompt?: string; // UserPromptSubmit payload body
  // Antigravity (agy) dialect — verified against agy 1.0.6:
  toolCall?: { name?: string; args?: unknown } | null;
  conversationId?: string; // agy's session_id equivalent
  transcriptPath?: string; // agy's transcript_path equivalent
  workspacePaths?: string[]; // agy has no top-level cwd; [0] is the workspace root
};

/**
 * node9 failed while checking a call (node9Firewall#383). Never silent: one
 * line in hook-debug.log and one audit row say the check was not performed,
 * whatever happens next. Then the machine's fail policy decides: `allow` lets
 * the call run, as node9 always has; `block` stops it.
 *
 * A tool call and a prompt are stopped under `block`: the prompt check is the
 * one that keeps a pasted credential from reaching the model, so an org that
 * asked for unchecked things to stop gets that for prompts too, and the
 * person is told why. A session start is never stopped: it carries nothing
 * to check, and stopping it would end the session.
 *
 * Nothing here loads the config or the engine (either may be what failed),
 * and every step is on its own: a failed log or audit write still ends in
 * the policy's exit.
 */
function failHook(
  stage: HookErrorStage,
  err: unknown,
  ctx: { raw: string; payload: CheckPayload; agentOverride?: string },
  // The call is let through whatever the fail policy says: the machine is in
  // Audit mode, which promises that nothing is blocked (the payload node9
  // could not read is still recorded as not checked).
  opts: { neverStop?: boolean } = {}
): never {
  // A second failure while the first is being handled (this function threw,
  // and a last-resort handler called it again): no second record, and the
  // exit the first pass decided on. Exit 2 stops the call on every agent that
  // reads an exit code.
  if (failHookExit !== null) process.exit(failHookExit);
  failHookExit = 0;
  let agent = ctx.agentOverride;
  let tool = '';
  let event: unknown;
  try {
    agent ??=
      stage === 'parse'
        ? (agentFromRawPayload(ctx.raw) ?? detectAiAgent({}))
        : detectAiAgent(ctx.payload as Record<string, unknown>);
    tool = canonicalToolName(stripControlChars(extractToolName(ctx.payload)));
    event = stage === 'parse' ? eventFromRawPayload(ctx.raw) : ctx.payload.hook_event_name;
  } catch {
    /* an unknown agent gets the default block shape below */
  }
  const isPrompt = event === 'UserPromptSubmit' || event === 'beforeSubmitPrompt';
  // A Grok Build event known to carry no call (session start, stop, the app's
  // own per-kind events) is never stopped. An unknown or missing event is a
  // call: a payload cut off before its event name must still be stopped
  // under the block policy (review finding F1).
  // beforeReadFile is a gate since R4 (a credential in the content stops the
  // read): a failure there is stopped like a tool call's.
  const cursorNonCall =
    agent === CURSOR_AGENT &&
    typeof event === 'string' &&
    CURSOR_NON_CALL_EVENTS.has(event) &&
    event !== 'beforeReadFile';
  const isToolCall = !isPrompt && event !== 'SessionStart' && !cursorNonCall;
  const reading = readHookErrorPolicy();
  // A paused node9 checks nothing, so it has nothing to stop either.
  let paused = process.env.NODE9_PAUSED === '1';
  try {
    paused ||= checkPause().paused;
  } catch {
    /* an unreadable pause file is not a pause */
  }
  const stop = !opts.neverStop && reading.policy === 'block' && (isToolCall || isPrompt) && !paused;
  if (stop) failHookExit = 2;
  // A payload that did not parse still names its call in its text: noting it
  // says this hook finished, so the after-run hook does not report the same
  // call a second time as one whose check never ran.
  let callPayload: Record<string, unknown> = ctx.payload as Record<string, unknown>;
  if (stage === 'parse' && isToolCall) {
    try {
      const ids = callIdsFromRawPayload(ctx.raw);
      if (ids) callPayload = ids;
      if (ids && agent) noteThisCallOnExit(ids, agent);
    } catch {
      /* a second row for this call is the worst case */
    }
  }
  const decision = stop ? 'deny' : 'allow';

  recordHookError(stage, err, {
    agent,
    tool,
    decision,
    policySource:
      !isToolCall && !isPrompt
        ? 'session-start'
        : paused
          ? 'paused'
          : opts.neverStop
            ? 'audit-mode'
            : reading.source,
  });

  // The row is shipped, so it names the stage and the error's class only: a
  // parse error's message can quote the payload. It carries the arguments'
  // hash and no preview (audit/index.ts): no scan vouched for them.
  const sessionId =
    typeof ctx.payload.session_id === 'string'
      ? ctx.payload.session_id
      : typeof ctx.payload.conversationId === 'string'
        ? ctx.payload.conversationId
        : undefined;
  const auditMeta = {
    agent,
    sessionId,
    ruleName: `${HOOK_ERROR_CHECKED_BY}:${stage}:${err instanceof Error ? err.name : 'thrown'}`,
  };
  const auditTool = tool || (isPrompt ? 'UserPromptSubmit' : 'unknown');
  try {
    appendLocalAudit(
      auditTool,
      isToolCall ? extractToolInput(ctx.payload) : {},
      decision,
      HOOK_ERROR_CHECKED_BY,
      auditMeta,
      true
    );
  } catch {
    // The arguments themselves may be what cannot be handled: keep the row.
    try {
      appendLocalAudit(auditTool, {}, decision, HOOK_ERROR_CHECKED_BY, auditMeta, true);
    } catch (auditErr) {
      recordHookError('engine', auditErr, {
        agent,
        tool,
        decision,
        policySource: 'audit-row-not-written',
      });
    }
  }

  // Proof that the stop held (blocked-calls.ts), as for any other block: if
  // the agent runs the call anyway, its after-run hook records that.
  if (stop) {
    try {
      const key = blockedCallKey(callPayload, agent ?? 'Unknown Agent');
      if (key) {
        noteBlockedCall({
          key,
          tool: tool || 'unknown',
          agent: agent ?? 'Unknown Agent',
          ...(sessionId && { sessionId }),
          ruleName: auditMeta.ruleName,
          ts: Date.now(),
        });
      }
    } catch {
      /* the proof is best-effort; the stop is not */
    }
  }

  // The person at the terminal. Never stderr: Claude Code reads any stderr
  // from a hook as a hook error, and Codex reads it as the block reason.
  if (isToolCall) {
    try {
      const ttyFd = fs.openSync('/dev/tty', 'w');
      try {
        fs.writeSync(
          ttyFd,
          chalk.yellow(
            `\n⚠️  Node9 could not check ${tool ? `"${tool}"` : 'a tool call'} (internal error: ${hookErrorText(err)}).\n`
          ) +
            chalk.gray(
              `   The call was ${stop ? 'stopped' : 'not checked and ran'}. Details: ~/.node9/hook-debug.log, or run: node9 doctor\n\n`
            )
        );
      } finally {
        fs.closeSync(ttyFd);
      }
    } catch {
      // /dev/tty unavailable (CI, non-interactive) — skip visual output.
    }
  }

  if (stop) {
    // The stop must not depend on anything that can fail: the message has a
    // fixed fallback, and a block that cannot be delivered still exits 2.
    let message = 'NODE9: Not checked. node9 hit an internal error and stopped this call.';
    try {
      message = buildCheckFailedMessage(tool, isPrompt ? 'prompt' : 'call');
    } catch {
      /* the fixed message */
    }
    try {
      // A Grok Build event node9 cannot name (a payload cut off before it, or
      // a new one) may be a prompt hook, which ignores a `permission` answer:
      // exit 2 stops the action on every event.
      const cursorEvent = currentCursorEvent ?? (typeof event === 'string' ? event : undefined);
      if (agent === CURSOR_AGENT && !(cursorEvent && isKnownCursorEvent(cursorEvent)))
        exitCursorPromptBlock(message);
      if (isPrompt) deliverPromptBlock(agent ?? 'Unknown Agent', message);
      deliverBlock(agent ?? 'Unknown Agent', message);
    } catch {
      /* stdout is gone: the exit code still says stop */
    }
    process.exit(2);
  }
  if (agent === CURSOR_AGENT)
    exitCursorAllow(currentCursorEvent ?? (typeof event === 'string' ? event : undefined));
  process.exit(0);
}

/**
 * Stop a prompt the person typed, in the shape the prompt hook honours: the
 * same contract the paste-DLP gate below speaks (Codex: the reason on stderr;
 * everyone else: a `UserPromptSubmit` block and exit 2). The person sees why
 * in `systemMessage`; the prompt never reaches the model.
 */
function deliverPromptBlock(agent: string, message: string): never {
  if (agent === 'Codex') exitCodexBlock(message);
  if (agent === CURSOR_AGENT) exitCursorPromptBlock(message);
  const userLine = userLineOf(message) ?? message;
  copilotPromptReasonOnStderr(agent, userLine);
  process.stdout.write(
    JSON.stringify({
      decision: 'block',
      reason: message,
      systemMessage: userLine,
      hookSpecificOutput: {
        hookEventName: 'UserPromptSubmit',
        permissionDecision: 'deny',
        permissionDecisionReason: message,
      },
    }) + '\n'
  );
  process.exit(2);
}

/**
 * R4: Grok Build's beforeReadFile hands the hook the file's content before
 * the model sees it, and accepts allow or deny. A credential in the content
 * stops the read in Standard and up and is recorded in Audit (decision D3).
 * The row names the file and the pattern, never the content. Returns when
 * the read may go on; exits on a deny.
 */
function cursorReadContentGate(payload: Record<string, unknown>, workspace?: string): void {
  // Test seam, honoured only under NODE9_TESTING: fail where a real fault
  // would, so the hook's fail policy is exercised on this gate too.
  if (isTestingMode() && process.env.NODE9_TEST_HOOK_FAULT === 'read-content')
    throw new Error('test fault: read-content');
  const content = typeof payload.content === 'string' ? payload.content : '';
  if (!content) return;
  const hit = scanArgs({ content });
  if (!hit) return;
  let paused = process.env.NODE9_PAUSED === '1';
  try {
    paused ||= checkPause().paused;
  } catch {
    /* an unreadable pause file is not a pause */
  }
  if (paused) return;
  const config = getConfig(workspace);
  if (config.policy.dlp?.enabled === false) return;
  const observe = isRecordOnly(config.settings.mode);
  const filePath = typeof payload.file_path === 'string' ? payload.file_path : '';
  const sessionId = typeof payload.session_id === 'string' ? payload.session_id : undefined;
  appendLocalAudit(
    'Read',
    { file_path: filePath },
    observe ? 'allow' : 'deny',
    observe ? 'observe-mode-dlp-would-block' : 'dlp-block',
    { agent: CURSOR_AGENT, sessionId, ruleName: 'read-content-credential' },
    true
  );
  if (observe) return;
  const shown = stripControlChars(filePath).slice(0, 300);
  deliverBlock(
    CURSOR_AGENT,
    `🛡️ Node9 blocked reading \`${shown}\`: it holds a ${hit.patternName} (${hit.redactedSample})\n` +
      'The file was not read, so nothing in it was exposed.\n' +
      'INSTRUCTIONS:\n' +
      '- Do NOT retry, and do NOT reach the file another way (cat, grep, a copy, a script).\n' +
      '- Tell the user node9 kept this file from you, and ask how to proceed.'
  );
}

/**
 * Stop a Grok Build prompt (or an event node9 cannot name), on both routes:
 * node9's line as plain text and exit 2. Verified live on Grok Build 3.32.24: exit 2 stops the prompt, and
 * the app then shows the hook's stdout as it is, for its native hooks and the
 * imported Claude Code ones alike, so a JSON answer (Claude's, or the
 * documented `continue: false`) reached the person as raw JSON.
 */
function exitCursorPromptBlock(message: string): never {
  try {
    writeStdoutSync((userLineOf(message) ?? message) + '\n');
  } catch {
    /* exit 2 still stops the prompt */
  }
  process.exit(2);
}

/** Set once failHook has started: the exit code it decided on (see failHook). */
let failHookExit: number | null = null;

/**
 * How long the policy engine may read one call before it stops and asks
 * (node9Firewall#383). The agent's host gives the whole hook 600 s, and that
 * time must also cover a person's answer; real commands take milliseconds
 * (fw#410: 13 ms on average). `NODE9_TEST_ANALYSIS_BUDGET_MS` sets it in tests.
 */
const ANALYSIS_BUDGET_MS = 20_000;
function analysisBudgetMs(): number {
  const raw = isTestingMode() ? Number(process.env.NODE9_TEST_ANALYSIS_BUDGET_MS) : NaN;
  return Number.isFinite(raw) && raw > 0 ? raw : ANALYSIS_BUDGET_MS;
}

/** The call this process is checking, for the last-resort handlers below. */
let currentCheck: { raw: string; payload: CheckPayload; agentOverride?: string } | null = null;

/**
 * Proof that this hook finished (checked-calls.ts): on an orderly exit, with
 * any verdict, the call is noted in the journal. A hook the agent's host
 * kills at its timeout never gets here, and the after-run hook of a call
 * with no note reports that it ran unchecked. Registered once per process.
 */
/** Just under the timeout node9 registers its hooks with (setup.ts: 600 s). */
const CHECKED_NOTE_MAX_UPTIME_S = 590;
let checkedCallNote: string | null = null;
let exitNoteRegistered = false;
function noteThisCallOnExit(payload: CheckPayload, agent: string): void {
  try {
    checkedCallNote = checkedCallKey(payload as Record<string, unknown>, agent);
  } catch {
    checkedCallNote = null;
  }
  if (exitNoteRegistered) return;
  exitNoteRegistered = true;
  process.on('exit', () => {
    // A hook that ran this long was given up on: node9 registers its hooks
    // with a 600 s timeout, and a host that stops waiting without killing the
    // process has already run the call. Its late exit proves nothing.
    if (checkedCallNote && process.uptime() < CHECKED_NOTE_MAX_UPTIME_S)
      noteCheckedCall(checkedCallNote);
  });
}

/**
 * The last-resort path for `node9 check`: an error no `try` caught (an
 * unhandled rejection, an exception in an event handler). The same record and
 * the same fail policy as any other failed check, instead of a silent exit 0
 * or Node's own exit 1, which an agent reads as "the hook broke, run the call".
 */
export function failCurrentCheck(err: unknown): never {
  failHook('engine', err, currentCheck ?? { raw: '', payload: {} });
}

// Whether a `review` verdict for this call is deferred to the agent's inline
// prompt (true) vs. node9's own approver (false). Precedence (v2 — the cloud
// carve-out is deleted, see review-ask-inline-v2-spec.md: cloud is the record,
// not a gate; admins force routed approval via managed reviewChannel):
//   1. agent not ask-capable            → approver (false)
//   2. ADMIN-SET (managed) reviewChannel → wins — the org's routing lever (and
//      the documented v2 rollback) must not be defeatable by a --ask flag in a
//      per-machine hook registration (/code-review fix)
//   3. --ask / --no-ask flag             → wins (local/debug override)
//   4. local settings.reviewChannel      → 'ask' | 'approver'
//   5. default                           → ASK
function resolveAskMode(agent: string, opts: { ask?: boolean }, config: Config): boolean {
  if (!agentSupportsAsk(agent)) return false;
  if (config.settings.reviewChannelManaged === true) {
    if (config.settings.reviewChannel === 'ask') return true;
    if (config.settings.reviewChannel === 'approver') return false;
  }
  if (opts.ask === true) return true;
  if (opts.ask === false) return false;
  if (config.settings.reviewChannel === 'ask') return true;
  if (config.settings.reviewChannel === 'approver') return false;
  return true;
}

export function registerCheckCommand(program: Command): void {
  program
    .command('check', { hidden: true })
    .description('Hook handler — evaluates a tool call before execution')
    .argument('[data]', 'JSON string of the tool call')
    .option(
      '--agent <name>',
      'Agent identity override, set by node9-authored hook registrations (e.g. antigravity)'
    )
    .option(
      '--ask',
      'Route review verdicts to the agent’s native inline approve/deny prompt (Claude Code / GitHub Copilot only)'
    )
    .option('--no-ask', 'Force node9’s own approver for review verdicts (override default-on)')
    .action(async (data, opts: { agent?: string; ask?: boolean }) => {
      const agentOverride = agentLabelFromFlag(opts?.agent);
      cursorNativeRoute = agentOverride === CURSOR_AGENT;
      const processPayload = async (raw: string) => {
        // Outside the try: the error path names the agent and the tool from it.
        let payload: CheckPayload = {};
        currentCheck = { raw, payload, agentOverride };
        try {
          if (!raw || raw.trim() === '') process.exit(0);

          let parsed: unknown;
          try {
            parsed = JSON.parse(raw);
          } catch (err) {
            // A payload that is not JSON (half-sent on a timeout, for one) is
            // a call node9 cannot check: the same path as any other failure.
            failHook('parse', err, { raw, payload, agentOverride });
          }
          // What node9 inspects from here on: safe to walk and to coerce,
          // with nothing dropped (hook-payload.ts).
          payload = inspectablePayload(parsed) as CheckPayload;
          currentCheck = { raw, payload, agentOverride };

          // Grok Build (formerly Cursor): its dialect read in node9's own
          // vocabulary before anything else looks at it (cursor-payload.ts).
          let cursorKind: CursorKind | undefined;
          if (agentOverride === CURSOR_AGENT || isCursorPayload(payload)) {
            let mcpServer: CursorMcpServer | undefined;
            const cursorWorkspace = cursorWorkspaceDir(payload, process.env);
            const cursor = normalizeCursorPayload(payload, process.env, (tool) => {
              mcpServer = resolveCursorMcpTool(tool, cursorWorkspace);
              return mcpServer?.name;
            });
            payload = cursor.payload as CheckPayload;
            cursorKind = cursor.kind;
            currentCursorEvent = cursor.event;
            currentCheck = { raw, payload, agentOverride: CURSOR_AGENT };
            // One verdict per call. The app runs node9's native entry AND the
            // Claude Code hooks it imports, and lets any deny win: when a
            // working native entry covers this event, the imported call steps
            // aside (no row, no second approval prompt). Only once the native
            // hook has run in this session (cursor-hooks.ts): an entry the app
            // has not loaded yet, or a stale one, never leaves a call unchecked.
            if (cursorNativeRoute) {
              noteNativeCursorSession(payload.session_id, cursor.event);
            } else if (
              cursorKind !== 'pass' &&
              cursorImportRouteYields(cursor.event, payload.session_id)
            ) {
              process.exit(0);
            }
            // An MCP call to a server node9's gateway wraps: the gateway gives
            // that call its verdict and scans what it returns (D5), so the
            // hook lets it through with no second row.
            if (cursorKind === 'tool' && mcpServer?.wrapped) exitCursorAllow(cursor.event);
            // R4: the app hands node9 the file's content before the model
            // sees it. A credential in it: Standard and up deny the read, Audit
            // records it (decision D3). Only the path is recorded, never the
            // content.
            if (cursor.event === 'beforeReadFile' && cursorNativeRoute) {
              cursorReadContentGate(payload as Record<string, unknown>, cursorWorkspace);
            }
            // An event node9 neither checks nor records here (session start,
            // stop, the app's per-kind duplicates of preToolUse, a postToolUse
            // sent to `check`): let it through, never as "unrecognised".
            if (cursorKind === 'pass' || cursorKind === 'after') {
              // An event name node9 does not know is always noted: an app
              // update that renames an event shows up here, not in silence.
              if (process.env.NODE9_DEBUG === '1' || !isKnownCursorEvent(cursor.event)) {
                try {
                  appendToLog(HOOK_DEBUG_LOG, {
                    ts: new Date().toISOString(),
                    event: 'cursor-event-passed',
                    cursorEvent: stripControlChars(cursor.event).slice(0, 40),
                  });
                } catch {
                  /* debug only */
                }
              }
              exitCursorAllow(cursor.event);
            }
          }
          noteThisCallOnExit(payload, agentOverride ?? detectAiAgent(payload));

          // Test seam, honoured only under NODE9_TESTING: fail where a real
          // fault would, so the error path is exercised end to end.
          const testFault = isTestingMode() ? process.env.NODE9_TEST_HOOK_FAULT : undefined;

          // A Codex session starts: tell the user, once per session, that node9
          // is on and at which level, before the first prompt (Claude Code gets
          // the same line on its first allowed call). The payload has no
          // turn_id, so the hook is registered with --agent codex. UX only:
          // always exit 0, nothing on stderr, never `continue` (Codex would
          // stop the session).
          if (payload.hook_event_name === 'SessionStart') {
            try {
              const start = payload as Record<string, unknown>;
              const isSubagent = typeof start.agent_id === 'string' && start.agent_id !== '';
              if (
                (agentOverride ?? detectAiAgent(payload)) === 'Codex' &&
                start.source !== 'compact' &&
                !isSubagent &&
                sessionNoticeEnabled() &&
                process.env.NODE9_PAUSED !== '1' &&
                !checkPause().paused
              ) {
                const startCwd =
                  typeof payload.cwd === 'string' && path.isAbsolute(payload.cwd)
                    ? payload.cwd
                    : undefined;
                const config = getConfig(startCwd);
                const daemonStaysDown =
                  !isDaemonRunning() && config.settings.autoStartDaemon === false;
                const kind = claimSessionNotice(
                  typeof payload.session_id === 'string' ? payload.session_id : undefined,
                  os.homedir(),
                  levelOf(config.settings.mode) + (daemonStaysDown ? NO_DAEMON_SUFFIX : ''),
                  true
                );
                if (kind) {
                  fs.writeSync(
                    1,
                    sessionNoticeOutput(
                      config.settings.mode,
                      kind,
                      daemonStaysDown,
                      claimEvidenceLine(
                        typeof payload.session_id === 'string' ? payload.session_id : undefined
                      ),
                      'SessionStart',
                      // node9-proxy#522: an agent on this machine that node9
                      // does not check is named once, with a session's notice.
                      claimUnwiredAgentLine()
                    ) + '\n'
                  );
                }
              }
            } catch {
              /* UX only */
            }
            process.exit(0);
          }

          // UserPromptSubmit — paste-into-prompt DLP. The payload has `prompt`
          // but no tool_name / tool_input, so the tool-call codepath below
          // would reach the "tool name missing" sendBlock. Handle it here:
          // scan the prompt for credentials and block before the prompt ever
          // reaches the model. No tool-call config/orchestrator path needed —
          // DLP is enabled by default for these patterns.
          if (payload.hook_event_name === 'UserPromptSubmit') {
            if (testFault === 'prompt') throw new Error('test fault: prompt');
            const prompt = typeof payload.prompt === 'string' ? payload.prompt : '';

            // Debug logging — sanitize the prompt before persisting so a
            // pasted secret never lands on disk via hook-debug.log. We early-
            // exit before the generic debug log at line ~212, so this is the
            // only place that records UserPromptSubmit telemetry.
            if (process.env.NODE9_DEBUG === '1') {
              try {
                const logPath = path.join(os.homedir(), '.node9', 'hook-debug.log');
                if (!fs.existsSync(path.dirname(logPath)))
                  fs.mkdirSync(path.dirname(logPath), { recursive: true });
                const sanitized = JSON.stringify({
                  ...payload,
                  prompt: `<redacted, ${prompt.length} bytes>`,
                });
                fs.appendFileSync(logPath, `[${new Date().toISOString()}] STDIN: ${sanitized}\n`);
              } catch {
                // Non-fatal — debug logging is best-effort.
              }
            }

            // A prompt starts a turn: every audit row of the calls that follow
            // carries its number, so the dashboard can show a long session one
            // prompt at a time. Only the count.
            const promptSession =
              typeof payload.session_id === 'string'
                ? payload.session_id
                : typeof payload.conversationId === 'string'
                  ? payload.conversationId
                  : undefined;
            noteSessionPrompt(promptSession);

            // node9Firewall#442: a session notice asked the agent to open its
            // reply with node9's line; the user's next prompt tells it the line
            // was shown, before the next reply is written. On every exit that
            // lets the prompt through (a paused node9 included: the ask is
            // already in the conversation), never on a blocked prompt, which
            // the agent does not see.
            const allowPrompt = (): never => {
              // Cursor never gets a notice to close (the notice is Claude Code's
              // and Codex's), and its answer must be one JSON object.
              if (
                !cursorKind &&
                sessionNoticeEnabled() &&
                closeSessionNotice(
                  typeof payload.session_id === 'string' ? payload.session_id : undefined,
                  os.homedir()
                )
              ) {
                try {
                  fs.writeSync(1, sessionNoticeClosedOutput() + '\n');
                } catch {
                  /* UX only */
                }
              }
              if (cursorKind) exitCursorAllow(currentCursorEvent);
              process.exit(0);
            };

            if (!prompt) allowPrompt();

            // `node9 pause` must silence this gate too — the tool-call path
            // honors it in authorizeHeadless (orchestrator.ts:273); without
            // this, prompts stayed BLOCKED while everything else was paused
            // (dogfound 2026-07-05). Same guard pair as the orchestrator.
            if (process.env.NODE9_PAUSED === '1' || checkPause().paused) allowPrompt();

            // node9Firewall#376 item 6: a skill the user starts by typing its
            // slash command (`/deploy ...`) loads without a Skill tool call, so
            // the approved list is applied here. Only a block stops it: the
            // person typing is the one a review would ask. A name with no skill
            // folder (a built-in or a custom command) is not an add-on.
            // Claude Code only: the folders searched are its skill folders, and
            // another agent's slash commands are its own built-ins.
            const slash = /^\/([A-Za-z0-9][\w.:-]{0,200})(?:\s|$)/.exec(prompt.trimStart());
            if (slash && (agentOverride ?? detectAiAgent(payload)) === 'Claude Code') {
              try {
                const promptCwd =
                  typeof payload.cwd === 'string' && path.isAbsolute(payload.cwd)
                    ? payload.cwd
                    : undefined;
                const promptAgent = agentOverride ?? detectAiAgent(payload);
                const verdict = await addonVerdictForHookCall(getConfig(promptCwd).policy.addons, {
                  toolName: 'Skill',
                  toolInput: { skill: slash[1] },
                  agent: promptAgent,
                  cwd: promptCwd,
                });
                if (verdict.action === 'block') {
                  appendLocalAudit(
                    'UserPromptSubmit',
                    { skill: slash[1] },
                    'deny',
                    'addon-block',
                    {
                      agent: promptAgent,
                      sessionId:
                        typeof payload.session_id === 'string' ? payload.session_id : undefined,
                      ruleName: verdict.ruleName,
                    },
                    true
                  );
                  const reason = `🛡️ Node9 blocked: ${verdict.reason}`;
                  process.stdout.write(
                    JSON.stringify({
                      decision: 'block',
                      reason,
                      systemMessage: reason,
                      hookSpecificOutput: {
                        hookEventName: 'UserPromptSubmit',
                        permissionDecision: 'deny',
                        permissionDecisionReason: reason,
                      },
                    }) + '\n'
                  );
                  process.exit(2);
                }
              } catch (err) {
                // The add-on gate never stops a prompt on its own failure,
                // and never fails unseen.
                logCheckSkippedThrottled('addon-slash-command', hookErrorText(err));
              }
            }

            const dlpMatch = scanArgs({ prompt });
            // Decoy credentials: a planted value pasted into a prompt is the same
            // value on the same path as one in a reply (canary-design.md H10).
            // Registry read failure means "no canaries"; never crash the gate.
            let canaryVals: ReturnType<typeof canaryValues> = [];
            try {
              canaryVals = canaryValues();
            } catch {
              canaryVals = [];
            }
            const canaryHit =
              canaryVals.length > 0 ? matchCanaryArgs({ prompt }, canaryVals) : null;
            if (!dlpMatch && !canaryHit) {
              // fw#318 (design 5.3): an address, host or IBAN the user typed is
              // known for this session, so a later send to it is not held.
              // Best-effort and awaited: the process exits right after.
              try {
                const sid =
                  typeof payload.session_id === 'string'
                    ? payload.session_id
                    : typeof payload.conversationId === 'string'
                      ? payload.conversationId
                      : '';
                const promptCwd =
                  typeof payload.cwd === 'string' && path.isAbsolute(payload.cwd)
                    ? payload.cwd
                    : undefined;
                if (sid && getConfig(promptCwd).policy.untrustedContent?.enabled) {
                  // The prompt's own words too (node9Firewall#536): a run the
                  // user typed is theirs, not carried from what was read.
                  // Not what the agent host wrote into the prompt (a
                  // background agent's report): that is left out.
                  await notifyUserMentions(
                    sid,
                    extractContentDestinations(prompt),
                    typedByUser(prompt)
                  );
                }
              } catch {
                /* never block the prompt on this */
              }
              // The workspace may collect evidence for flagged calls (off by
              // default): keep this prompt until a call is flagged. Only here,
              // after both credential checks let it through.
              keepPrompt(promptSession ?? '', sessionTurn(promptSession), prompt, maskEvidenceText);
              allowPrompt();
            }
            let canaryRec: ReturnType<typeof loadCanaries>[number] | null = null;
            if (canaryHit) {
              try {
                canaryRec = loadCanaries().find((r) => r.id === canaryHit.id) ?? null;
              } catch {
                canaryRec = null;
              }
            }
            const shownPattern = canaryHit
              ? 'Decoy credential (planted by node9)'
              : dlpMatch!.patternName;
            const shownSample = canaryHit
              ? (canaryRec?.path ?? 'decoy file')
              : dlpMatch!.redactedSample;

            // Audit FIRST — the block record must survive any downstream error.
            // Force argsHash so the secret value never lands in the audit log.
            // Honour the --agent flag (agentOverride) before fingerprinting —
            // mirrors the tool-call sendBlock path. Without this, a blocked
            // Copilot prompt is mis-attributed to "Claude Code" (its payload
            // is byte-identical to Claude), under-counting prompt-DLP blocks
            // in the SaaS breakdown. Affects any flag-registered agent whose
            // payload collides with another's.
            const agent = agentOverride ?? detectAiAgent(payload);
            const sessionId =
              typeof payload.session_id === 'string' ? payload.session_id : undefined;
            appendLocalAudit(
              'UserPromptSubmit',
              { prompt },
              'deny',
              canaryHit ? 'dlp-canary-block' : 'dlp-block',
              {
                agent,
                sessionId,
                ...(canaryHit
                  ? {
                      canaryId: canaryHit.id,
                      canaryHash: canaryRec?.valueHash,
                      canaryKind: canaryRec?.kind,
                      canaryPath: canaryRec?.path,
                      canaryView: canaryHit.view,
                      canaryRetired: canaryHit.retired,
                    }
                  : {}),
              },
              true
            );

            const reason =
              `🚨 Node9 DLP: ${shownPattern} detected in prompt ` +
              `(${shownSample}). Prompt was not submitted: ` +
              `remove the credential and try again.`;

            // /dev/tty banner for the human, mirroring sendBlock's UX. Never
            // stderr (Codex parses stderr for the block reason and would echo
            // the entire banner back as the LLM-visible message).
            try {
              const ttyFd = fs.openSync('/dev/tty', 'w');
              fs.writeSync(
                ttyFd,
                chalk.bgRed.white.bold(`\n 🚨 NODE9 DLP — PROMPT BLOCKED \n`) +
                  chalk.red(`   ${shownPattern} detected in your prompt.\n`) +
                  chalk.gray(`   Match: ${shownSample}\n`) +
                  chalk.cyan(`   Edit the prompt to remove the credential and resubmit.\n\n`)
              );
              fs.closeSync(ttyFd);
            } catch {
              // /dev/tty unavailable (CI, non-interactive) — skip visual output.
            }

            // Codex ignores stdout on exit 2 and reads the reason from stderr
            // only; the prompt is not submitted (#473).
            if (agent === 'Codex') exitCodexBlock(reason);
            if (agent === CURSOR_AGENT) exitCursorPromptBlock(reason);
            copilotPromptReasonOnStderr(agent, reason);
            process.stdout.write(
              JSON.stringify({
                decision: 'block',
                reason,
                systemMessage: reason,
                hookSpecificOutput: {
                  hookEventName: 'UserPromptSubmit',
                  permissionDecision: 'deny',
                  permissionDecisionReason: reason,
                },
              }) + '\n'
            );
            // Exit 2 signals a block to Claude Code.
            process.exit(2);
          }

          // Antigravity payloads carry no top-level cwd; the workspace root
          // in workspacePaths[0] is the correct base for per-project config
          // resolution (verified payload shape, agy 1.0.6).
          const payloadCwd =
            typeof payload.cwd === 'string'
              ? payload.cwd
              : Array.isArray(payload.workspacePaths) &&
                  typeof payload.workspacePaths[0] === 'string'
                ? payload.workspacePaths[0]
                : undefined;

          // Pass payload.cwd directly to getConfig() instead of mutating process.chdir —
          // process.chdir is process-global and would race with concurrent hook invocations.
          // CLAUDE.md: validate with path.isAbsolute() before passing to getConfig() to
          // prevent a hook payload from steering config resolution at a traversal path.
          // Matches the pattern already used at the other payload.cwd sites in this file.
          const safeCwdForConfig =
            typeof payloadCwd === 'string' && path.isAbsolute(payloadCwd) ? payloadCwd : undefined;
          const config = getConfig(safeCwdForConfig);
          if (testFault === 'engine') throw new Error('test fault: engine');
          // Stays in the check until the test kills it, as a host does at its timeout.
          if (testFault === 'hang') await new Promise((resolve) => setTimeout(resolve, 60000));
          if (testFault === 'unhandled') {
            void Promise.reject(new Error('test fault: unhandled'));
            await new Promise((resolve) => setTimeout(resolve, 5000));
          }

          // Eagerly start the daemon for activity logging (fire-and-forget).
          // Without this, tool events never reach `node9 tail` if the daemon
          // wasn't already running when the Claude Code session started.
          // Probe once — isDaemonRunning() reads the pid file + process.kill and
          // self-cleans a stale pid, so avoid calling it twice per tool call.
          const daemonDown = !isDaemonRunning();
          if (config.settings.autoStartDaemon && daemonDown && !process.env.NODE9_NO_AUTO_DAEMON) {
            try {
              const scriptPath = process.argv[1];
              if (typeof scriptPath !== 'string' || !path.isAbsolute(scriptPath))
                throw new Error('node9: argv[1] is not an absolute path');

              // Security: verify argv[1] lives inside this package's own dist/
              // directory — prevents spawn from executing an attacker-controlled
              // script if the process is invoked via a malicious wrapper.
              // We check directory prefix (not exact path equality) so the check
              // survives different install roots: nvm, global npm, local installs,
              // and symlinked bin entries all resolve to the same dist/ tree.
              const resolvedScript = fs.realpathSync(scriptPath);
              const packageDist = fs.realpathSync(path.resolve(__dirname, '../..'));
              if (
                !resolvedScript.startsWith(packageDist + path.sep) &&
                resolvedScript !== packageDist
              )
                throw new Error(
                  `node9: daemon spawn aborted — argv[1] (${resolvedScript}) is outside package dist (${packageDist})`
                );

              // Strip env vars that can inject code into the spawned Node.js process.
              const safeEnv = { ...process.env };
              for (const key of [
                'NODE_OPTIONS',
                'LD_PRELOAD',
                'LD_LIBRARY_PATH',
                'DYLD_INSERT_LIBRARIES',
                'NODE_PATH',
                'ELECTRON_RUN_AS_NODE',
              ]) {
                delete safeEnv[key];
              }
              // A4b (policy-sync-commit2-liveness): capture the child's STDERR to
              // daemon-startup.log instead of 'ignore'. A daemon that dies during
              // startup — e.g. an ERR_REQUIRE_ESM at module-load, before any in-daemon
              // try/catch — prints its stack to stderr before exiting; routing that fd
              // here is the only way it leaves a trace. openStartupLogFd caps the file
              // so a crash loop can't grow it without bound. SAFE to close in the parent
              // right after spawn(): spawn() does fork/exec + fd-dup synchronously, so the
              // child already holds its own copy. Close in finally so a spawn() throw
              // (→ outer catch) can't leak the fd.
              const startupFd = openStartupLogFd();
              // Mark the attempt BEFORE spawning. If the child dies at module load
              // (the ERR_REQUIRE_ESM class), it never runs a line of our code and
              // cannot report anything itself — this marker plus "daemon still
              // down" is the only evidence that a start was even attempted.
              recordStartupState('starting');
              try {
                const d = spawn(process.execPath, [scriptPath, 'daemon'], {
                  detached: true,
                  stdio: ['ignore', 'ignore', startupFd ?? 'ignore'],
                  env: { ...safeEnv, NODE9_AUTO_STARTED: '1' },
                });
                // MANDATORY, and not merely for diagnostics: spawn() reports exec
                // failures (EMFILE/EAGAIN under load) on this event, and an 'error'
                // event with NO listener is an uncaught exception. That would print a
                // stack to stderr — and this file's own comments (:515, :634) record
                // that Claude Code treats ANY stderr from the hook as a hook error and
                // FAILS OPEN, letting the tool call through unenforced. Without this
                // listener a transient resource failure becomes an enforcement bypass.
                d.on('error', (err: Error) => {
                  // Best-effort: the hook may exit before this runs, which is why the
                  // 'starting' marker remains the real backstop on this path.
                  recordStartupState('failed', 'spawn-failed', err.message);
                });
                d.unref();
              } finally {
                if (startupFd !== undefined) {
                  try {
                    fs.closeSync(startupFd);
                  } catch {
                    /* non-fatal */
                  }
                }
              }
            } catch (spawnErr) {
              // Log spawn failures so they're visible in hook-debug.log instead
              // of silently swallowed — makes install-path mismatches diagnosable.
              const logPath = path.join(os.homedir(), '.node9', 'hook-debug.log');
              const msg = spawnErr instanceof Error ? spawnErr.message : String(spawnErr);
              // The validation throws above (argv[1] not absolute, or resolving
              // outside the package dist — a real install-path mismatch) happen
              // BEFORE the 'starting' marker is written, so without this an aborted
              // start leaves no state at all and doctor says nothing. Record it as
              // the conclusive failure it is; 'starting' would be a lie, since no
              // spawn was ever attempted.
              recordStartupState('failed', 'spawn-aborted', msg);
              // NOTE: deliberately no recordStartupState() for the SPAWN itself here.
              // spawn() reports exec
              // failures on the child's 'error' event, not by throwing, so this catch
              // only sees synchronous TypeErrors — a recording here looked like a
              // safety net while being unreachable for every failure it named. An
              // 'error' listener is no better on this path: the target is
              // process.execPath (so ENOENT is near-impossible) and the hook exits
              // abruptly at several points, so the listener may never run. The
              // 'starting' marker is the backstop — nothing resolves it, and doctor
              // reports the start did not come up once the grace window passes.
              try {
                fs.appendFileSync(
                  logPath,
                  `[${new Date().toISOString()}] daemon-autostart-failed: ${msg}\n`
                );
              } catch {
                /* non-fatal */
              }
            }
          } else if (daemonDown && !isTestingMode()) {
            // A4a: daemon is down but we will NOT auto-start it — record WHY
            // (throttled), so "why didn't the daemon come up?" is answerable.
            logAutostartSkipThrottled(
              !config.settings.autoStartDaemon
                ? 'autoStartDaemon=false'
                : process.env.NODE9_NO_AUTO_DAEMON
                  ? 'NODE9_NO_AUTO_DAEMON'
                  : 'unknown'
            );
          } else if (!daemonDown) {
            // A daemon is running. If it is an older build than this hook (node9
            // was upgraded and nothing restarted the daemon), ask for a refresh:
            // a detached `node9 daemon refresh`, never waited for. The same two
            // switches that stop the auto-start above stop this too.
            refreshStaleDaemon(
              !config.settings.autoStartDaemon
                ? 'autoStartDaemon=false'
                : process.env.NODE9_NO_AUTO_DAEMON
                  ? 'NODE9_NO_AUTO_DAEMON'
                  : null
            );
          }

          // The anonymous once-a-day usage ping (fw#503). One read of a day
          // stamp; on a new day a detached `node9 telemetry ping`, never
          // waited for, with no output. Off with NODE9_NO_TELEMETRY,
          // DO_NOT_TRACK, `node9 telemetry off`, in CI and in tests.
          maybeSendDailyActive();

          // Debug logging — controlled by Env Var OR new Settings config
          if (process.env.NODE9_DEBUG === '1' || config.settings.enableHookLogDebug) {
            const logPath = path.join(os.homedir(), '.node9', 'hook-debug.log');
            if (!fs.existsSync(path.dirname(logPath)))
              fs.mkdirSync(path.dirname(logPath), { recursive: true });
            // JSON-encode: `raw` is agent-supplied and a literal newline in it
            // would forge a second journal line. Matches the sibling at :277.
            fs.appendFileSync(
              logPath,
              `[${new Date().toISOString()}] STDIN: ${JSON.stringify(raw)}\n`
            );
          }
          const rawToolName = stripControlChars(extractToolName(payload));
          // Normalise agent-native arg shapes (agy run_command:
          // CommandLine/Cwd → command/cwd) before shields, DLP and
          // snapshot inspect them.
          const toolInput = canonicalToolInput(rawToolName, extractToolInput(payload));
          const toolName = canonicalToolName(rawToolName, toolInput);

          const agent = agentOverride ?? detectAiAgent(payload);
          const mcpMatch = toolName.match(/^mcp__([^_](?:[^_]|_(?!_))*?)__/i);
          const mcpServer = mcpMatch?.[1];

          // ── THE NEGOTIATION LOOP (TALKING BACK TO THE AI) ───────────────
          const sendBlock = (
            msg: string,
            result?: {
              blockedBy?: string;
              changeHint?: string;
              blockedByLabel?: string;
              recoveryCommand?: string;
              ruleDescription?: string;
              blockKind?: 'protected-path' | 'memory-redirect' | 'outside-project' | 'made-public';
              blockedPath?: string;
              /** Who decided (DecisionRecord): only 'person' is a human decision. */
              decidedBy?: string;
              /** A person's instruction to the agent instead of the call. */
              redirect?: string;
              /** The gate's own naming of the block, when it wrote no stop row. */
              checkId?: string;
              ruleHit?: string;
            }
          ) => {
            // Proof that the block held (blocked-calls.ts): note this call, so
            // its after-run hook, should one ever fire, records that the agent
            // ran it anyway. Before any output; never able to change the block.
            // The marker holds the block's check and rule, never an argument.
            try {
              const blockedKey = blockedCallKey(payload as Record<string, unknown>, agent);
              if (blockedKey) {
                const stop = lastDenyAudit();
                const sid = (payload as Record<string, unknown>).session_id;
                const checkId = stop?.checkId ?? result?.checkId;
                const ruleName = stop?.ruleName ?? result?.ruleHit;
                noteBlockedCall({
                  key: blockedKey,
                  tool: toolName || 'unknown',
                  agent,
                  ...(typeof sid === 'string' && sid && { sessionId: sid }),
                  ...(checkId && { checkId }),
                  ...(ruleName && { ruleName }),
                  ...(isTestCall(toolName, toolInput) && { testRun: true }),
                  ts: Date.now(),
                });
              }
            } catch {
              /* the proof is best-effort; the block is not */
            }

            // 1. Determine the context (User vs Policy). I6: the fallback
            // names where the verdict came from — on a workspace-governed
            // machine that is the workspace policy, not a local one.
            const blockedByContext =
              result?.blockedByLabel ||
              result?.blockedBy ||
              (isKeyedForPolicy() ? 'Workspace Policy' : 'Local Security Policy');

            // 2. Identify if it was a human decision or an automated rule
            const humanDecision = isHumanDecision(
              blockedByContext,
              result?.blockedBy,
              result?.decidedBy
            );

            // 3. Print to the human terminal for visibility.
            // MUST NOT use stderr (console.error) — Claude Code treats any stderr
            // output as a hook error and fails open, allowing the tool to proceed
            // regardless of the JSON block payload. Write directly to /dev/tty so
            // the message appears on the developer's screen without touching the
            // Claude Code pipe. (Codex is the one agent that reads its block
            // reason from stderr; step 5 writes only that reason there.)
            let ttyFd: number | null = null;
            try {
              ttyFd = fs.openSync('/dev/tty', 'w');
              const writeTty = (line: string) => fs.writeSync(ttyFd!, line + '\n');
              if (result?.blockKind === 'memory-redirect') {
                // Not a block the person has to act on: one quiet line.
                writeTty(
                  chalk.gray(
                    `\n↪ node9 asked the agent to write memory with Edit or Write (${result.blockedPath ?? 'a memory file'})`
                  )
                );
              } else if (result?.blockKind === 'protected-path') {
                // MSG-1: the credential banner below said "A sensitive secret was
                // found in the tool arguments!" for a protected file, on the
                // developer's own screen.
                writeTty(
                  chalk.red.bold(
                    `\n🛑 node9 protected ${result.blockedPath ?? 'a file'} from "${toolName}"`
                  )
                );
                writeTty(chalk.white(`   Protected files stay out of the agent's reach.`));
              } else if (
                blockedByContext.includes('DLP') ||
                blockedByContext.includes('Secret Detected') ||
                blockedByContext.includes('Credential Review')
              ) {
                writeTty(chalk.bgRed.white.bold(`\n 🚨 NODE9 DLP ALERT — CREDENTIAL DETECTED `));
                writeTty(chalk.red.bold(`   A sensitive secret was found in the tool arguments!`));
              } else {
                writeTty(chalk.red(`\n🛑 Node9 blocked "${toolName}"`));
              }
              if (result?.blockKind !== 'memory-redirect') {
                if (result?.ruleDescription) writeTty(chalk.white(`   ${result.ruleDescription}`));
                writeTty(chalk.gray(`   Triggered by: ${blockedByContext}`));
                if (result?.changeHint) writeTty(chalk.cyan(`   To change:  ${result.changeHint}`));
                if (result?.recoveryCommand)
                  writeTty(chalk.green(`   💡 Run:      ${result.recoveryCommand}`));
              }
              writeTty('');
            } catch {
              // /dev/tty unavailable (CI, non-interactive) — skip visual output
            } finally {
              if (ttyFd !== null)
                try {
                  fs.closeSync(ttyFd);
                } catch {
                  /* ignore */
                }
            }

            // 4. THE NEGOTIATION PROMPT: Context-specific instruction for the AI
            const aiFeedbackMessage = buildNegotiationMessage(
              blockedByContext,
              humanDecision,
              msg,
              result?.recoveryCommand,
              {
                kind: result?.blockKind,
                path: result?.blockedPath,
                redirect: !!result?.redirect,
                ruleDescription: result?.ruleDescription,
              }
            );

            // 5. Send the structured JSON back to the LLM agent
            deliverBlock(agent, aiFeedbackMessage);
          };

          // A call node9 flagged and is letting through, or handing to the
          // agent's own prompt (blocked-calls.ts): note it, so its after-run
          // hook, when it fires, records that the call ran. No hook fires for
          // a call the person refused or that failed, so the cloud can say
          // "ran" or "no completion seen" instead of guessing. The marker
          // names the flagged rows, never an argument. Best-effort.
          const noteFlaggedRun = (): void => {
            try {
              const refEids = takeFlaggedAuditEids();
              if (refEids.length === 0) return;
              const key = blockedCallKey(payload as Record<string, unknown>, agent);
              if (!key) return;
              const sid = (payload as Record<string, unknown>).session_id;
              const noted = noteBlockedCall({
                key,
                tool: toolName || 'unknown',
                agent,
                ...(typeof sid === 'string' && sid && { sessionId: sid }),
                ...(isTestCall(toolName, toolInput) && { testRun: true }),
                refEids,
                ts: Date.now(),
              });
              if (!noted) throw new Error('the marker could not be written');
            } catch (err) {
              // The outcome is best-effort; the decision is not. Never silent:
              // a lost marker reads in the cloud as a call that did not run.
              try {
                appendToLog(HOOK_DEBUG_LOG, {
                  ts: new Date().toISOString(),
                  event: 'flag-marker-fail',
                  tool: toolName,
                  error: err instanceof Error ? err.message : String(err),
                });
              } catch {
                /* the debug log itself is unwritable */
              }
            }
          };

          // Inline-ask: route a `review` verdict to the agent's native approve/deny
          // prompt instead of node9's own approver. Only reached for ask-capable
          // agents (Claude Code / GitHub Copilot) — see resolveAskMode/agentSupportsAsk.
          const sendAsk = (result: {
            blockedByLabel?: string;
            ruleDescription?: string;
            reason?: string;
            exposureKeys?: string[];
            exposureFromEid?: string;
            outsideProjectKeys?: string[];
          }) => {
            noteFlaggedRun();
            const msg = buildReviewMessage(
              result.blockedByLabel,
              result.ruleDescription,
              result.reason
            );
            // Phase 4: record a pending-review marker so the matching PostToolUse can
            // capture the approve outcome. Best-effort — never block the ask emit.
            try {
              const key = reviewCorrelationKey(payload as Record<string, unknown>);
              if (key) {
                const sid =
                  typeof payload.session_id === 'string'
                    ? payload.session_id
                    : typeof payload.conversationId === 'string'
                      ? payload.conversationId
                      : undefined;
                recordPendingReview({
                  key,
                  agent,
                  tool: toolName,
                  sessionId: sid,
                  ts: Date.now(),
                  label: result.blockedByLabel,
                  ...(result.exposureKeys?.length ? { exposureKeys: result.exposureKeys } : {}),
                  ...(result.exposureFromEid ? { exposureFromEid: result.exposureFromEid } : {}),
                  ...(addon.action === 'review' ? { addonRule: addon.ruleName } : {}),
                  ...(result.outsideProjectKeys?.length
                    ? { outsideProjectKeys: result.outsideProjectKeys }
                    : {}),
                });
              }
            } catch {
              /* outcome capture is best-effort */
            }
            // Human-terminal breadcrumb (parity with sendBlock). Never stderr —
            // Claude Code treats any stderr output as a hook error and fails open.
            try {
              const ttyFd = fs.openSync('/dev/tty', 'w');
              fs.writeSync(
                ttyFd,
                chalk.yellow(
                  `\n⚠️  Node9: review requested for "${toolName}" — answer in the prompt.\n`
                )
              );
              fs.closeSync(ttyFd);
            } catch {
              // /dev/tty unavailable (CI, non-interactive) — skip visual output.
            }
            if (agent === 'GitHub Copilot') {
              process.stdout.write(copilotPermissionAnswer('ask', msg));
            } else {
              // Claude Code: nested hookSpecificOutput (verified live, incl. bypass mode).
              process.stdout.write(
                JSON.stringify({
                  hookSpecificOutput: {
                    hookEventName: 'PreToolUse',
                    permissionDecision: 'ask',
                    permissionDecisionReason: msg,
                  },
                }) + '\n'
              );
            }
            // Exit 0 = hand the prompt to the agent (NOT a block).
            process.exit(0);
          };
          if (!toolName) {
            // A payload node9 cannot read is a call it cannot check. Audit
            // mode promises that nothing is blocked, and a paused node9 checks
            // nothing: there it is recorded as not checked and let through
            // (the hook's own fail path, without its stop). Every other level
            // stops it, as before.
            let paused = process.env.NODE9_PAUSED === '1';
            try {
              paused ||= checkPause().paused;
            } catch {
              /* an unreadable pause file is not a pause */
            }
            if (isRecordOnly(config.settings.mode) || paused) {
              failHook(
                'parse',
                new Error('unrecognised hook payload: tool name missing'),
                { raw, payload, agentOverride: agent },
                { neverStop: true }
              );
            }
            sendBlock('Node9: unrecognised hook payload — tool name missing.');
            return;
          }

          // Antigravity aliases: conversationId ≙ session_id,
          // transcriptPath ≙ transcript_path.
          const sessionId =
            typeof payload.session_id === 'string'
              ? payload.session_id
              : typeof payload.conversationId === 'string'
                ? payload.conversationId
                : undefined;
          const transcriptPath =
            typeof payload.transcript_path === 'string'
              ? payload.transcript_path
              : typeof payload.transcriptPath === 'string'
                ? payload.transcriptPath
                : undefined;
          // A call the after-run hook can vouch for (blocked-calls.ts): its
          // flagged rows say so, so the cloud reads a missing run as one.
          const tracksRun = canTrackRun(payload as Record<string, unknown>, agent);
          // The workspace's approved list of add-ons (node9Firewall#376 item 6,
          // phase 3): the MCP server or Claude Code skill this call uses, and
          // its verdict. Allow when nothing is enforced; never throws.
          let addon = await addonVerdictForHookCall(
            config.policy.addons,
            {
              toolName,
              toolInput,
              mcpServer,
              agent,
              cwd:
                typeof payloadCwd === 'string' && path.isAbsolute(payloadCwd)
                  ? payloadCwd
                  : undefined,
            },
            undefined,
            // A server whose package is on the malicious-package list is
            // stopped with the setting the install gate has, list or no list.
            config.policy.packageCheck?.enabled === false
              ? undefined
              : config.policy.packageCheck?.onMalicious
          );
          // A person already approved this add-on in this session: one ask
          // per add-on per session, as the MCP gateway does per connection.
          if (addon.action === 'review' && addonApprovedForSession(sessionId, addon.ruleName))
            addon = { action: 'allow' };
          const meta = {
            agent,
            mcpServer,
            sessionId,
            transcriptPath,
            ...(tracksRun && { tracksRun: true }),
            ...(addon.action !== 'allow' && { addon }),
          };

          // ── Skill pinning — supply chain & update drift defense (AST 02 + AST 07) ──
          // Off by default; opt-in via config.policy.skillPinning.enabled.
          // mode 'warn': /dev/tty notification on drift, tool call allowed (exit 0).
          // mode 'block': hard quarantine on drift, tool call blocked (exit 2).
          // Per-session memoisation in ~/.node9/skill-sessions/ so hashing
          // runs at most once per Claude/Gemini session id.
          const skillPinCfg = config.policy.skillPinning;
          const rawSessionId = sessionId ?? '';
          const safeSessionId = /^[A-Za-z0-9_\-]{1,128}$/.test(rawSessionId) ? rawSessionId : '';
          if (skillPinCfg.enabled && safeSessionId) {
            try {
              const sessionsDir = path.join(os.homedir(), '.node9', 'skill-sessions');
              const flagPath = path.join(sessionsDir, `${safeSessionId}${SESSION_FLAG_SUFFIX}`);
              // The memo is used only in a real directory of this user: a link
              // planted under ~/.node9 must not supply a "verified" flag, receive
              // writes or steer the clean-up. Without it the check runs every call.
              const memo = ensureOwnDir(sessionsDir);
              let flag: { state?: string; detail?: string } | null = null;
              try {
                // One name only: a hard link or a moved file is not node9's flag.
                const st = memo ? fs.lstatSync(flagPath) : null;
                if (st && st.isFile() && st.nlink === 1)
                  flag = JSON.parse(fs.readFileSync(flagPath, 'utf-8'));
              } catch {
                /* missing/unreadable — treat as fresh */
              }

              // Temp file + rename: a link planted at the flag path is replaced,
              // never written through.
              const writeFlag = (data: { state: string; detail?: string }) => {
                if (!memo || !isSameOwnDir(sessionsDir, memo)) return;
                try {
                  atomicWriteSync(
                    flagPath,
                    JSON.stringify({ ...data, timestamp: new Date().toISOString() }, null, 2),
                    { mode: 0o600 }
                  );
                } catch {
                  /* best effort */
                }
              };

              // /dev/tty notification — non-blocking (warn mode only).
              const sendSkillWarn = (detail: string, recoveryCmd?: string) => {
                let ttyFd: number | null = null;
                try {
                  ttyFd = fs.openSync('/dev/tty', 'w');
                  const w = (line: string) => fs.writeSync(ttyFd!, line + '\n');
                  w(chalk.yellow(`\n⚠️  Node9: installed skill drift detected`));
                  w(chalk.gray(`   ${detail}`));
                  w(
                    chalk.gray(
                      `   If you updated a plugin, acknowledge the change to clear this warning.`
                    )
                  );
                  if (recoveryCmd) w(chalk.green(`   💡 Run:  ${recoveryCmd}`));
                  w('');
                } catch {
                  /* /dev/tty unavailable in CI — skip */
                } finally {
                  if (ttyFd !== null)
                    try {
                      fs.closeSync(ttyFd);
                    } catch {
                      /* ignore */
                    }
                }
              };

              // Memoised states: 'verified' / 'warned' → skip.
              // 'quarantined' → only block in block mode; in warn mode, re-verify.
              if (flag && flag.state === 'quarantined' && skillPinCfg.mode === 'block') {
                sendBlock(
                  `Node9: session quarantined — installed skill changed. Open a separate terminal and run: node9 skill pin list (to see what changed) then: node9 skill pin update <rootKey> (to acknowledge). If you updated a plugin intentionally, this is expected.`,
                  {
                    blockedByLabel: 'Skill Pin Quarantine',
                    recoveryCommand: 'node9 skill pin list',
                  }
                );
                return;
              }

              if (!flag || (flag.state !== 'verified' && flag.state !== 'warned')) {
                const absoluteCwd =
                  typeof payloadCwd === 'string' && path.isAbsolute(payloadCwd)
                    ? payloadCwd
                    : undefined;
                const extraRoots = skillPinCfg.roots;
                const resolvedExtra = extraRoots
                  .map((r) => resolveUserSkillRoot(r, absoluteCwd))
                  .filter((r): r is string => typeof r === 'string')
                  .map(pathRoot);
                const roots = [...defaultSkillRootEntries(), ...resolvedExtra];

                // A plugin version the workspace approved on its Add-ons page
                // is a change someone already reviewed: pin it, no quarantine.
                const approvedPlugins = config.policy.addons?.plugins ?? {};
                const result = verifyAndPinRoots(roots, (root, hash) => {
                  const d = root.plugin ? approvedPlugins[root.plugin] : undefined;
                  return d?.decision === 'approved' && (d.hashes ?? []).includes(hash);
                });

                if (result.kind === 'corrupt') {
                  if (skillPinCfg.mode === 'block') {
                    writeFlag({
                      state: 'quarantined',
                      detail: `pin file corrupt: ${result.detail}`,
                    });
                    sendBlock('Node9: skill pin file is corrupt — fail-closed.', {
                      blockedByLabel: 'Skill Pin Quarantine',
                      recoveryCommand: 'node9 skill pin reset',
                    });
                    return;
                  }
                  // warn mode: notify, allow
                  writeFlag({ state: 'warned', detail: `pin file corrupt: ${result.detail}` });
                  sendSkillWarn(
                    `Skill pin file is corrupt: ${result.detail}`,
                    'node9 skill pin reset'
                  );
                } else if (result.kind === 'drift') {
                  if (skillPinCfg.mode === 'block') {
                    writeFlag({ state: 'quarantined', detail: result.summary });
                    sendBlock(
                      `Node9: installed skill changed — ${result.summary}. If you updated a plugin, open a separate terminal and run: node9 skill pin update ${result.changedRootKey}`,
                      {
                        blockedByLabel: 'Skill Pin Quarantine',
                        recoveryCommand: `node9 skill pin update ${result.changedRootKey}`,
                      }
                    );
                    return;
                  }
                  // warn mode: notify, allow
                  writeFlag({ state: 'warned', detail: result.summary });
                  sendSkillWarn(result.summary, `node9 skill pin update ${result.changedRootKey}`);
                } else {
                  writeFlag({ state: 'verified' });
                }

                // Best-effort GC of session flags older than 7 days: only regular
                // files named <id>.node9-flag, and only while the directory is
                // still the one checked above (a swap mid-call stops it).
                if (memo)
                  try {
                    const cutoff = Date.now() - 7 * 24 * 60 * 60 * 1000;
                    for (const name of fs.readdirSync(sessionsDir))
                      removeOldFlag(sessionsDir, memo, name, cutoff);
                  } catch {
                    /* ignore */
                  }
              }
            } catch (err) {
              // The skill check did not run for this call; the rest of the
              // gate still does. Logged without NODE9_DEBUG (a check that
              // silently stops running is the gap node9Firewall#383 closes),
              // once an hour: a failure that holds would write on every call.
              logCheckSkippedThrottled('skill-pin', hookErrorText(err));
            }
          }

          const safeCwdForAuth =
            typeof payloadCwd === 'string' && path.isAbsolute(payloadCwd) ? payloadCwd : undefined;
          const askMode = resolveAskMode(agent, opts, config);
          // A subagent's call carries the parent's session id plus its own
          // agent_id: the loop window is kept per agent.
          const subagentId =
            typeof (payload as { agent_id?: unknown }).agent_id === 'string'
              ? (payload as { agent_id: string }).agent_id
              : undefined;
          // One budget per judged call: this process judges one call.
          beginAnalysisBudget(analysisBudgetMs());
          const scratchpadDir = (payload as { scratchpad_dir?: unknown }).scratchpad_dir;
          // The folder the agent was started in, as its host reports it to
          // this hook process (fw#536): the project for the exposure gate
          // even after the session moved with `cd`.
          const sessionRoot = sessionRootFromEnv();
          // Codex runs its hooks in the session's folder and sends the folder
          // of the command itself in the payload.
          const startDir = agent === 'Codex' ? process.cwd() : undefined;
          const callId = (payload as { tool_use_id?: unknown }).tool_use_id;
          const result = await authorizeHeadless(toolName, toolInput, meta, {
            cwd: safeCwdForAuth,
            deferReview: askMode,
            ...(typeof callId === 'string' && callId ? { callId } : {}),
            ...(sessionRoot && { sessionRoot }),
            ...(startDir && { startDir }),
            ...(typeof scratchpadDir === 'string' && path.isAbsolute(scratchpadDir)
              ? { scratchpadDir }
              : {}),
            ...(subagentId && { subagentId }),
          });
          // Whatever path the judgement took, nothing after it is analysis.
          endAnalysisBudget();

          // A decision by any channel OTHER than an inline defer supersedes any
          // stale pending-ask marker for this correlation key (/code-review
          // fix): without this, a Copilot command denied at an earlier inline
          // ask and later allowed on the ordinary path (taint expired, rule
          // changed) resolves the old marker in PostToolUse and ships a
          // fabricated "dev approved inline" row. Claude Code's tuid keys are
          // per-call unique, so this is a no-op there. Best-effort.
          if (!result.review) {
            try {
              const key = reviewCorrelationKey(payload as Record<string, unknown>);
              if (key) discardPendingReview(key);
            } catch {
              /* marker hygiene must never affect the decision */
            }
          }

          // fw#420: once per Claude Code or Codex session, the first ALLOWED call tells
          // the user node9 is on and at which level (Audit says nothing is
          // blocked). Never on a block or a review, never with a decision, and a
          // failure here only drops the notice.
          // A subagent's call (payload agent_id) shares the session id, but its
          // reply goes to the parent agent, not the user: it must not spend the
          // flag. The write is synchronous so exit cannot cut it off (pipes are
          // asynchronous on macOS) after the flag is already claimed.
          const isSubagentCall =
            typeof (payload as { agent_id?: unknown }).agent_id === 'string' &&
            (payload as { agent_id: string }).agent_id !== '';
          // Codex accepts this output on an allowed PreToolUse (systemMessage and
          // additionalContext are in its schema); after its SessionStart notice
          // this says nothing unless the level changes.
          const noticeAgent = agent === 'Claude Code' || agent === 'Codex';
          // A paused node9 checks nothing: no "is on" notice, and the flag stays
          // free for the first checked call after the pause.
          const allowExit = (checkedBy?: string): never => {
            if (checkedBy !== 'paused') noteFlaggedRun();
            // Once per session, and once more when the level changes mid-session
            // or the daemon stays down (automatic start off: with it on, this
            // call already started the daemon; node9Firewall#445 follow-up).
            const daemonStaysDown = daemonDown && config.settings.autoStartDaemon === false;
            const notice =
              checkedBy !== 'paused' && noticeAgent && !isSubagentCall && sessionNoticeEnabled()
                ? claimSessionNotice(
                    safeSessionId,
                    os.homedir(),
                    levelOf(config.settings.mode) + (daemonStaysDown ? NO_DAEMON_SUFFIX : '')
                  )
                : null;
            // node9Firewall#427: past 75%, 90% or 100% of the person's monthly
            // budget, one line per session and level on an allowed call (a
            // stop at 100% is the orchestrator's). Same audience as the
            // notice above: the user of a Claude Code or Codex session, not a subagent.
            let budgetLine: string | null = null;
            if (
              checkedBy !== 'paused' &&
              noticeAgent &&
              !isSubagentCall &&
              sessionNoticeEnabled()
            ) {
              try {
                const spend = judgeSpendBudget(
                  config.policy.spendBudget,
                  checkValue(
                    catalogSettingsFromConfig(config.settings, config.policy),
                    'behavior.spend-budget'
                  ),
                  agent,
                  Date.now()
                );
                if (spend && claimBudgetNotice(safeSessionId, `${spend.month}:${spend.level}`))
                  budgetLine = budgetNoticeLine(spend);
              } catch {
                /* UX only */
              }
            }
            // node9Firewall#445 item 2: what the folder's node9.config.json
            // did here, once per session and again when that changes. It rides
            // in the budget line's place: told with a notice, or alone.
            if (
              checkedBy !== 'paused' &&
              noticeAgent &&
              !isSubagentCall &&
              sessionNoticeEnabled()
            ) {
              try {
                const lines = claimProjectFileLines(safeSessionId, config.projectFile);
                if (lines.length > 0)
                  budgetLine = [budgetLine, ...lines].filter(Boolean).join('\n');
              } catch {
                /* UX only */
              }
              // Evidence collection is told once per session, the same way.
              const evidenceLine = claimEvidenceLine(safeSessionId);
              if (evidenceLine) budgetLine = [budgetLine, evidenceLine].filter(Boolean).join('\n');
            }
            if (notice || budgetLine) {
              try {
                fs.writeSync(
                  1,
                  (notice
                    ? sessionNoticeOutput(
                        config.settings.mode,
                        notice,
                        daemonStaysDown,
                        budgetLine,
                        'PreToolUse',
                        // node9-proxy#522: an agent on this machine that node9
                        // does not check is named once, with a session's notice.
                        claimUnwiredAgentLine()
                      )
                    : budgetNoticeOutput(budgetLine!)) + '\n'
                );
              } catch {
                /* UX only */
              }
            }
            if (agent === CURSOR_AGENT) exitCursorAllow(currentCursorEvent);
            process.exit(0);
          };

          if (result.approved) {
            // A person answered the add-on's review (a card, not the agent's
            // own prompt): it holds for the rest of the session.
            // Only a person's answer: an approval by a mode (observe, a shadow
            // rollout) answered nobody, and must not outlive it.
            if (addon.action === 'review' && result.decidedBy === 'person')
              approveAddonForSession(sessionId, addon.ruleName);
            // Only write to stderr in debug mode — Claude Code treats any stderr
            // output as a hook error regardless of exit code (see GitHub issue).
            if (result.checkedBy && process.env.NODE9_DEBUG === '1')
              process.stderr.write(`✓ node9 [${result.checkedBy}]: "${toolName}" allowed\n`);
            allowExit(result.checkedBy);
          }

          // Inline-ask: a deferred review → hand the approve/deny prompt to the
          // agent (only set when askMode + ask-capable agent; v2 defers every
          // review verdict except a downgraded hard block — see the orchestrator
          // defer guard). Must precede the block path below.
          if (result.review) {
            sendAsk(result);
            return;
          }

          // Auto-start daemon if allowed
          if (
            result.noApprovalMechanism &&
            !isDaemonRunning() &&
            !process.env.NODE9_NO_AUTO_DAEMON &&
            !process.stdout.isTTY &&
            config.settings.autoStartDaemon
          ) {
            try {
              const tty = fs.openSync('/dev/tty', 'w');
              fs.writeSync(
                tty,
                chalk.cyan('\n🛡️  Node9: Starting approval daemon automatically...\n')
              );
              fs.closeSync(tty);
            } catch {
              /* non-interactive env */
            }
            const daemonReady = await autoStartDaemonAndWait();
            if (daemonReady) {
              // A fresh budget: the first judgement's included the wait.
              beginAnalysisBudget(analysisBudgetMs());
              const retry = await authorizeHeadless(toolName, toolInput, meta, {
                cwd: safeCwdForAuth,
                ...(sessionRoot && { sessionRoot }),
                ...(startDir && { startDir }),
                ...(typeof scratchpadDir === 'string' && path.isAbsolute(scratchpadDir)
                  ? { scratchpadDir }
                  : {}),
                ...(subagentId && { subagentId }),
                rejudged: true,
              });
              endAnalysisBudget();
              if (retry.approved) {
                if (retry.checkedBy && process.env.NODE9_DEBUG === '1')
                  process.stderr.write(`✓ node9 [${retry.checkedBy}]: "${toolName}" allowed\n`);
                allowExit(retry.checkedBy);
              }
              // sendBlock speaks each agent's block contract (Codex: stderr).
              sendBlock(retry.reason ?? `Node9 blocked "${toolName}".`, {
                ...retry,
                blockedByLabel: retry.blockedByLabel,
              });
              return;
            }
          }

          // sendBlock speaks each agent's block contract (Codex: stderr).
          sendBlock(result.reason ?? `Node9 blocked "${toolName}".`, {
            ...result,
            blockedByLabel: result.blockedByLabel,
          });
        } catch (err: unknown) {
          // node9 itself failed: record it, then the machine's fail policy
          // decides whether the call runs (node9Firewall#383).
          failHook('engine', err, { raw, payload, agentOverride });
        }
      };

      if (data) {
        await processPayload(data);
      } else {
        let raw = '';
        let processed = false;
        let inactivityTimer: NodeJS.Timeout | null = null;

        const done = async () => {
          // Atomic check: prevents double-processing if 'end' and 'timeout' fire together
          if (processed) return;
          processed = true;

          // Kill the timer so it doesn't fire while we are waiting for human approval
          if (inactivityTimer) clearTimeout(inactivityTimer);

          if (!raw.trim()) return process.exit(0);

          await processPayload(raw);
        };

        process.stdin.setEncoding('utf-8');

        process.stdin.on('data', (chunk) => {
          raw += chunk;

          // Sliding window: reset timer every time data arrives
          if (inactivityTimer) clearTimeout(inactivityTimer);
          inactivityTimer = setTimeout(() => void done(), 2000);
        });

        process.stdin.on('end', () => {
          void done();
        });

        // Initial safety: if no data arrives at all within 5s, exit.
        inactivityTimer = setTimeout(() => void done(), 5000);
      }
    });
}
