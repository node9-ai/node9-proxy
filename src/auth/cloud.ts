// src/auth/cloud.ts
// Node9 SaaS cloud channel: handshake, polling, resolution, and local-allow audit reporting.
import fs from 'fs';
import os from 'os';
import path from 'path';
import { type RiskMetadata } from '../context-sniper';
import { HOOK_DEBUG_LOG } from '../audit';
import { safeMessage } from '../utils/safe-text';
import { readCappedText } from '../utils/read-capped';
import { cloudDlpSample } from '../audit/cloud-sample';
import {
  destinationValue,
  hashDestination,
  isMaskedKind,
  maskDestination,
  maskPersonalData,
  maskPersonalValue,
} from '@node9/policy-engine';

export interface CloudApprovalResult {
  approved: boolean;
  reason?: string;
  remoteApprovalOnly?: boolean;
}

// Cap on the DLP redacted sample length forwarded to the SaaS — defends
// against partially-redacted secret material being persisted in audit logs
// when upstream redaction is incomplete.
const DLP_SAMPLE_MAX_LEN = 200;
const DLP_PATTERN_MAX_LEN = 100;
// The riskMetadata arrays the SaaS schema declares (fw#318 2b, review F4).
const CLOUD_ARRAY_KEYS = new Set(['exposureDestinations', 'exposureDestinationHashes']);

// Known checkedBy values emitted by the orchestrator. Anything outside this
// set is normalized to 'unknown' before transmission — defends against log
// injection and prevents free-form caller strings from polluting the audit
// stream (e.g. JSON-shaped values that confuse downstream log consumers).
const KNOWN_CHECKED_BY = new Set([
  'dlp-block',
  'observe-mode-dlp-would-block',
  // Decoy credentials (canary): a planted value appeared in tool args, a
  // prompt, or (response variant) an assistant reply. See canary-design.md H1.
  'dlp-canary-block',
  'observe-mode-dlp-canary-would-block',
  'dlp-canary-response',
  'dlp-review-flagged',
  'loop-detected',
  'audit-mode',
  'local-policy',
  'smart-rule-block',
  // Smart-rule block was downgraded to review because the daemon was
  // running and we're not in CI. The block attempt is still recorded;
  // the user got a popup. Distinct from 'smart-rule-block' so the
  // dashboard can show "block rule overridden" separately from a hard
  // block that fired with no human in the loop.
  'smart-rule-block-override',
  'persistent',
  'trust',
  'observe-mode',
  'observe-mode-would-block',
  // MCP supply-chain: the gateway pinned a server's tool definitions and they
  // changed since (possible tool poisoning / rug pull). Emitted as a synthetic
  // audit row so the SaaS surfaces it as a blocked event. The firewall maps
  // this checkedBy to AUTO_BLOCKED. See doc/roadmap/active/saas-value-first.md
  // (workstream B-Tier2).
  'mcp-pin-mismatch',
  // MCP visibility (B-Tier2, informational — NOT blocks): the gateway
  // discovered a server's tool inventory (mcp-discovered) or saw an oversized
  // tool response that bloats the context window (mcp-large-response). Stored
  // AUTO_ALLOWED; carries mcpToolCount / mcpResponseBytes in riskMetadata.
  'mcp-discovered',
  'mcp-large-response',
  // node9-proxy#522 phase 4: what the daemon did to an agent's config by
  // itself (daemon/hook-heal.ts). Informational, like the two above: node9
  // added itself to a new agent, put its lost hooks back, or stopped putting
  // them back after they kept being removed.
  'agent-auto-wired',
  'agent-hooks-restored',
  'agent-hooks-keep-removed',
]);

/**
 * fw#318 review P1/F4: personal data never reaches the SaaS in full. A call's
 * arguments are masked like an audit row; every string in riskMetadata (the
 * review sentence names where the call sends) has each held destination
 * replaced by its masked form, then the free-text masks applied; the
 * destinations travel masked, with a SHA-256 per masked kind ('' for a host)
 * so "Approve and trust" can match them later.
 */
export function maskArgsForCloud(args: unknown): unknown {
  if (args === undefined || args === null) return args;
  try {
    // The JSON round trip keeps what the wire would carry (no undefined, a
    // toJSON applied); a circular value throws and ships as redacted.
    return maskPersonalValue(JSON.parse(JSON.stringify(args)) as unknown);
  } catch {
    return { redacted: true };
  }
}

export function maskRiskMetadataForCloud<T extends object>(rm: T): T {
  const r = rm as Record<string, unknown>;
  const dests = Array.isArray(r.exposureDestinations)
    ? (r.exposureDestinations as unknown[]).filter((d): d is string => typeof d === 'string')
    : [];
  // Longest first, so a value that contains another is replaced whole.
  const swaps = dests
    .filter(isMaskedKind)
    .map((d) => [destinationValue(d), destinationValue(maskDestination(d))] as const)
    .filter(([full]) => full.length > 0)
    .sort((a, b) => b[0].length - a[0].length);
  const maskText = (text: string): string => {
    let out = text;
    for (const [full, masked] of swaps) out = out.split(full).join(masked);
    return maskPersonalData(out);
  };
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(r)) out[k] = typeof v === 'string' ? maskText(v) : v;
  if (dests.length > 0) {
    out.exposureDestinations = dests.map(maskDestination);
    out.exposureDestinationHashes = dests.map((d) => (isMaskedKind(d) ? hashDestination(d) : ''));
  }
  return out as T;
}

/**
 * The apiUrl pin, re-exported so existing importers keep working.
 *
 * This file used to define its own validateApiUrl: scheme and userinfo only,
 * any https host accepted. It predated the host pin in auth/api-url (#335),
 * shared its name, and the audit shipper imported it, so the shipper had a
 * guard that let `https://evil.example.com` through. One function, one
 * strength: the real pin lives in auth/api-url and nowhere else.
 */
import { validateApiUrl } from './api-url';
export { validateApiUrl };

/**
 * Send an audit record to the SaaS backend for a locally fast-pathed call.
 * Returns a Promise so callers that precede process.exit(0) can await it.
 * Failures are silently ignored — never blocks the agent.
 *
 * `containsSensitiveArgs` is the explicit security decision controlled by
 * the call site: when true, raw args are stripped before transmission.
 * The previous substring-match-on-checkedBy heuristic was fragile because
 * it both (a) trusted a free-form caller-controlled string for a security
 * decision and (b) silently sent raw args for any code path whose tag
 * happened not to contain "dlp" (e.g. loop-detected following a DLP match).
 */
export function auditLocalAllow(
  toolName: string,
  args: unknown,
  checkedBy: string,
  creds: { apiKey: string; apiUrl: string },
  meta?: { agent?: string; mcpServer?: string; sessionId?: string; transcriptPath?: string },
  dlpInfo?: { pattern: string; redactedSample: string },
  containsSensitiveArgs: boolean = false,
  // Optional rule attribution. Forwarded into the audit-log row's
  // riskMetadata column so the SaaS /report endpoint can classify the
  // event by rule name (engine's classifyAuditEntry uses ruleName as
  // the highest-priority signal). Without this, every local
  // smart-rule-block falls back to "high — Bash block" in the Report.
  riskMetadata?: {
    ruleName?: string;
    ruleDescription?: string;
    blockedByLabel?: string;
    matchedField?: string;
    matchedWord?: string;
    // Numeric MCP-visibility fields (B-Tier2). Validated by the firewall's
    // RiskMetadataSchema; kept through the number-aware cleaner below.
    mcpToolCount?: number;
    mcpResponseBytes?: number;
  }
): Promise<void> {
  // SSRF / key-leak guard: refuse to send the bearer token to anything that
  // isn't HTTPS (loopback excepted for tests/dev). Silent skip — we never
  // want the audit path to break the agent.
  const validated = validateApiUrl(creds.apiUrl);
  if (!validated) {
    try {
      fs.appendFileSync(
        HOOK_DEBUG_LOG,
        `[audit] refused to send: invalid apiUrl scheme/host (got "${String(creds.apiUrl).slice(0, 200)}")\n`
      );
    } catch {}
    return Promise.resolve();
  }

  const safeArgs = containsSensitiveArgs
    ? { tool: toolName, redacted: true }
    : maskArgsForCloud(args);
  const dlpSample =
    dlpInfo && typeof dlpInfo.redactedSample === 'string'
      ? cloudDlpSample(dlpInfo.pattern, dlpInfo.redactedSample)?.slice(0, DLP_SAMPLE_MAX_LEN)
      : undefined;
  const dlpPattern =
    dlpInfo && typeof dlpInfo.pattern === 'string'
      ? dlpInfo.pattern.slice(0, DLP_PATTERN_MAX_LEN)
      : undefined;
  const safeCheckedBy = KNOWN_CHECKED_BY.has(checkedBy) ? checkedBy : 'unknown';

  // Strip empty / undefined fields so the backend Zod schema (.strict())
  // doesn't reject the payload. Only forward keys that have a real value.
  const cleanedRiskMetadata = riskMetadata
    ? Object.fromEntries(
        Object.entries(maskRiskMetadataForCloud(riskMetadata)).filter(
          ([k, v]) =>
            (typeof v === 'string' && v.length > 0) ||
            (typeof v === 'number' && Number.isFinite(v)) ||
            // fw#318 2b: the arrays the SaaS schema declares.
            (CLOUD_ARRAY_KEYS.has(k) && Array.isArray(v) && v.length > 0)
        )
      )
    : undefined;
  const hasRiskMetadata = cleanedRiskMetadata && Object.keys(cleanedRiskMetadata).length > 0;

  return fetch(`${validated.toString().replace(/\/$/, '')}/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${creds.apiKey}` },
    body: JSON.stringify({
      toolName,
      args: safeArgs,
      checkedBy: safeCheckedBy,
      ...(dlpInfo && { dlpPattern, dlpSample }),
      ...(hasRiskMetadata && { riskMetadata: cleanedRiskMetadata }),
      // session_id (Claude Code + Gemini CLI) groups all audit rows from one
      // agent run; transcript_path is the authoritative pointer to the
      // session log (survives Gemini resume drift). Both optional —
      // unsupported agents (MCP-mediated) leave them undefined.
      ...(meta?.sessionId && { runId: meta.sessionId }),
      ...(meta?.transcriptPath && { transcriptPath: meta.transcriptPath }),
      context: {
        agent: meta?.agent,
        mcpServer: meta?.mcpServer,
        hostname: os.hostname(),
        cwd: process.cwd(),
        platform: os.platform(),
      },
    }),
    signal: AbortSignal.timeout(5000),
  })
    .then(() => {})
    .catch(() => {});
}

/**
 * STEP 1: The Handshake. Runs BEFORE the local UI is spawned to check for locks.
 */
export async function initNode9SaaS(
  toolName: string,
  args: unknown,
  creds: { apiKey: string; apiUrl: string },
  meta?: { agent?: string; mcpServer?: string; sessionId?: string; transcriptPath?: string },
  riskMetadata?: RiskMetadata,
  agentPolicy?: 'require_approval' | 'block_on_rules',
  forceReview?: boolean
): Promise<{
  pending: boolean;
  requestId?: string;
  approved?: boolean;
  reason?: string;
  remoteApprovalOnly?: boolean;
  shadowMode?: boolean;
  shadowReason?: string;
}> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);

  if (!creds.apiKey) throw new Error('Node9 API Key is missing');

  // Read CI context written by the agent before the git push gate
  let ciContext: Record<string, unknown> | undefined;
  if (process.env.CI) {
    try {
      const ciContextPath = path.join(os.homedir(), '.node9', 'ci-context.json');
      // Cap enforced by the read, not by a prior stat: the agent writes this
      // file, so a swap between the two would defeat the 10 KB limit.
      const ci = readCappedText(ciContextPath, 10_000);
      if (!ci) throw new Error('ci-context.json unreadable');
      if (ci.truncated) throw new Error('ci-context.json exceeds 10 KB');
      const raw = ci.text;
      const parsed = JSON.parse(raw) as unknown;
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new Error('ci-context.json is not a plain object');
      }
      // Allowlist: only forward known safe keys — never tokens or credentials
      const p = parsed as Record<string, unknown>;
      ciContext = {
        tests_after: p['tests_after'],
        files_changed: p['files_changed'],
        issues_found: p['issues_found'],
        issues_fixed: p['issues_fixed'],
        github_repository: p['github_repository'],
        github_head_ref: p['github_head_ref'],
        iteration: p['iteration'],
        draft_pr_number: p['draft_pr_number'],
        draft_pr_url: p['draft_pr_url'],
      };
    } catch {
      // not present — not a CI push gate
    }
  }

  try {
    const response = await fetch(creds.apiUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${creds.apiKey}` },
      body: JSON.stringify({
        toolName,
        // Masked (fw#318 review P1). The SaaS runs the workspace's cloud
        // rules on these args too: a condition on a full address, IBAN or
        // account no longer matches there; one on a domain still does. The
        // same rules sync to this machine and are enforced locally on the
        // full values, so the local verdict is unchanged (founder, 2026-10-18).
        args: maskArgsForCloud(args),
        // See auditLocalAllow above for the rationale on these two fields.
        ...(meta?.sessionId && { runId: meta.sessionId }),
        ...(meta?.transcriptPath && { transcriptPath: meta.transcriptPath }),
        context: {
          agent: meta?.agent,
          mcpServer: meta?.mcpServer,
          hostname: os.hostname(),
          cwd: process.cwd(),
          platform: os.platform(),
        },
        // The SaaS validates riskMetadata strictly and would drop it whole on
        // an unknown key, so only fields its schema declares go on the wire.
        // exposureDestinations ships since the dashboard's 2b contract
        // (fw#318): "Approve and trust" needs them, masked with their hashes.
        ...(riskMetadata && {
          riskMetadata: Object.fromEntries(
            Object.entries(maskRiskMetadataForCloud(riskMetadata)).filter(
              ([k, v]) => !Array.isArray(v) || CLOUD_ARRAY_KEYS.has(k)
            )
          ),
        }),
        ...(ciContext && { ciContext }),
        ...(agentPolicy && { policy: agentPolicy }),
        ...(forceReview && { forceReview: true }),
      }),
      signal: controller.signal,
    });

    if (!response.ok) throw new Error(`HTTP ${response.status}`);

    return (await response.json()) as {
      pending: boolean;
      requestId?: string;
      approved?: boolean;
      reason?: string;
      remoteApprovalOnly?: boolean;
      shadowMode?: boolean;
      shadowReason?: string;
    };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * STEP 2: The Poller. Runs INSIDE the Race Engine.
 */
export async function pollNode9SaaS(
  requestId: string,
  creds: { apiKey: string; apiUrl: string },
  signal: AbortSignal
): Promise<CloudApprovalResult> {
  const statusUrl = `${creds.apiUrl}/status/${requestId}`;
  const POLL_INTERVAL_MS = 1000;
  const POLL_DEADLINE = Date.now() + 10 * 60 * 1000;

  while (Date.now() < POLL_DEADLINE) {
    if (signal.aborted) throw new Error('Aborted');
    await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));

    try {
      const pollCtrl = new AbortController();
      const pollTimer = setTimeout(() => pollCtrl.abort(), 5000);
      const statusRes = await fetch(statusUrl, {
        headers: { Authorization: `Bearer ${creds.apiKey}` },
        signal: pollCtrl.signal,
      });
      clearTimeout(pollTimer);

      if (!statusRes.ok) continue;

      const statusBody = (await statusRes.json()) as {
        status: string;
        reason?: string;
        feedbackText?: string;
      };
      const { status } = statusBody;

      if (status === 'APPROVED') {
        return { approved: true, reason: statusBody.reason };
      }
      if (status === 'DENIED' || status === 'AUTO_BLOCKED' || status === 'TIMED_OUT') {
        return { approved: false, reason: statusBody.reason };
      }
      if (status === 'FIX') {
        const feedbackText =
          statusBody.feedbackText ?? statusBody.reason ?? 'Run again with feedback.';
        return { approved: false, reason: feedbackText };
      }
    } catch {
      /* transient network error */
    }
  }
  return { approved: false, reason: 'Cloud approval timed out after 10 minutes.' };
}

/**
 * Reports a locally-made decision (native/browser/terminal) back to the SaaS
 * so the pending request doesn't stay stuck in Mission Control.
 */
export async function resolveNode9SaaS(
  requestId: string,
  creds: { apiKey: string; apiUrl: string },
  approved: boolean,
  decidedBy?: string
): Promise<void> {
  try {
    const resolveUrl = `${creds.apiUrl}/requests/${requestId}`;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    const res = await fetch(resolveUrl, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${creds.apiKey}` },
      body: JSON.stringify({
        decision: approved ? 'APPROVED' : 'DENIED',
        ...(decidedBy && { decidedBy }),
      }),
      signal: ctrl.signal,
    });
    clearTimeout(timer);
    if (!res.ok) {
      fs.appendFileSync(
        HOOK_DEBUG_LOG,
        `[resolve-cloud] PATCH ${safeMessage(resolveUrl, 200)} → HTTP ${res.status}\n`
      );
    }
  } catch (err) {
    fs.appendFileSync(
      HOOK_DEBUG_LOG,
      `[resolve-cloud] PATCH failed for ${safeMessage(requestId, 64)}: ${safeMessage(err)}\n`
    );
  }
}
