// src/daemon/server.ts
// HTTP server for the Node9 localhost approval daemon.
// All route handlers live here; shared state is in daemon/state.ts.
import {
  ensureAutostartHealthy,
  isDashboardMachine,
  isLoginServiceOptedOut,
  scheduleAutostartSelfHeal,
  shouldInstallMissingAutostart,
} from './service';
import { onIdleTimeout, spawnDaemonRefresh } from './idle';
import { startAppDetection } from '../apps/daemon';
import { startAddonsIndexRefresh } from './addons-index';
import http from 'http';
import { autoMigrateLocalConfig } from '../config/migrate';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { randomUUID } from 'crypto';
import { addTrustedRecipient } from '../auth/trusted-recipients';
import { addTrustedProject } from '../auth/trusted-projects';
import {
  CARD_PROTOCOL,
  CHANNELS,
  channelFromDecisionSource,
  legacyWaitFields,
  parseDecisionRecord,
  personRecord,
  recordFromLegacyResolve,
  recordFromVerdict,
  type Channel,
} from '../auth/decision-record';
import type { Card, CardKind, CardRequest } from './cards';
import chalk from 'chalk';
import {
  authorizeHeadless,
  getGlobalSettings,
  getConfig,
  getCredentials,
  _resetConfigCache,
} from '../core';
import { isKeyedForPolicy } from '../config/keyed-guard';
// SHIELDS / readActiveShields no longer used in server.ts after the
// /shields route was removed (v3 browser-removal). CLI shield commands
// import these directly.
// UI_HTML_TEMPLATE import removed — local browser dashboard retired (v3).
import {
  scanClaudeHistory,
  scanGeminiHistory,
  scanCodexHistory,
  type ScanResult,
} from '../cli/commands/scan';
import { buildScanSummary } from '../scan-summary';
import { CURRENT_BUILD, buildIdString, parseBuildId, compareBuild } from './build-id';
import {
  loadDaemonKey,
  healthProof,
  HEALTH_NONCE,
  probePortHolder,
  isUnverifiedHolder,
} from './daemon-key';
import {
  DAEMON_PORT,
  DAEMON_HOST,
  DAEMON_PID_FILE,
  AUTO_DENY_MS,
  TRUST_DURATIONS,
  autoStarted,
  activityRing,
  cards,
  sseClients,
  setDaemonServer,
  getAbandonTimer,
  setAbandonTimer,
  getHadBrowserClient,
  setHadBrowserClient,
  hasInteractiveClient,
  daemonRejectionHandlerRegistered,
  markRejectionHandlerRegistered,
  daemonSignalHandlersRegistered,
  markSignalHandlersRegistered,
  atomicWriteSync,
  redactArgs,
  appendAuditLog,
  getAuditHistory,
  getOrgName,
  writeGlobalSetting,
  writeTrustEntry,
  writePersistentDecision,
  readBody,
  broadcast,
  abandonPending,
  startActivitySocket,
  getActivitySocketPath,
  onActivitySocketPathChange,
  type SseClient,
  taintStore,
  sessionTaintStore,
  sessionWriteStore,
  sessionExposureStore,
  insightCounts,
  loadInsightCounts,
  sessionCounters,
  sessionHistory,
  type HudStatus,
  largeResponseRing,
  LARGE_RESPONSE_RING_SIZE,
  type LargeResponseEvent,
  cachedScanResult,
  cachedScanTs,
  SCAN_CACHE_TTL_MS,
} from './state';
import { extractCommandPattern } from '../auth/state.js';
import { startCostSync } from '../costSync.js';
import { startCloudSync, startForensicBroadcast } from './sync.js';
import { startAuditShipper } from './audit-shipper.js';
import { classifyDecision, NON_DECISION_SOURCES } from '../audit/decision.js';
import { startDlpScanner } from './dlp-scanner.js';
import { startMcpReconciler } from './mcp-reconciler.js';
import { startHookHeal } from './hook-heal.js';
import { logDaemonStartup, recordStartupState } from './startup-log.js';
import { writeFileIfAbsentSync } from '../utils/atomic-write';
import {
  readMcpToolsConfig,
  updateServerDiscovery,
  approveServer,
  sanitizeToolAnnotations,
} from './mcp-tools.js';
import { startOsvSync } from '../supply-chain/osv-sync';
import { startHeartbeat } from './heartbeat';

export type DaemonReportPeriod = 'today' | '7d' | '30d' | 'month';

export interface DaemonReportBody {
  summary: { total: number; allowed: number; blocked: number; dlp: number; loops: number };
  daily: Array<{ date: string; calls: number; blocked: number }>;
  topTools: Array<{ name: string; value: number }>;
  topBlockedTools: Array<{ name: string; value: number }>;
  byAgent: Array<{ agent: string; total: number; blocked: number; dlp: number }>;
}

/**
 * Aggregate GET /report from raw audit rows.
 *
 * Extracted from the route handler so the one invariant that matters here can
 * be tested: EVERY blocked count in the response comes from the same mapper.
 * When this lived inline, `summary.blocked` was converged onto
 * `classifyDecision` while `topBlockedTools` and `byAgent.blocked` kept their
 * own `startsWith('allow')` rule twelve lines below — so a single response
 * disagreed with itself by 950 rows on a real log, and there was no seam to
 * write a test against.
 */
export function buildDaemonReport(
  allEntries: Array<Record<string, unknown>>,
  period: DaemonReportPeriod,
  now: Date
): DaemonReportBody {
  const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  let start = new Date(todayStart);
  if (period === '7d') start.setDate(start.getDate() - 6);
  else if (period === '30d') start.setDate(start.getDate() - 29);
  else if (period === 'month') start = new Date(now.getFullYear(), now.getMonth(), 1);

  const entries = allEntries.filter((e) => {
    if (typeof e.source === 'string' && NON_DECISION_SOURCES.has(e.source)) return false;
    return new Date(e.ts as string) >= start;
  });

  // THE rule for this endpoint. Every blocked count below calls this and
  // nothing else — that is the whole point of the extraction.
  const isBlocked = (e: Record<string, unknown>) => classifyDecision(e).outcome === 'deny';
  const checkedBy = (e: Record<string, unknown>) =>
    typeof e.checkedBy === 'string' ? e.checkedBy : undefined;

  const summary = {
    total: entries.length,
    // The inline `startsWith('allow')` this replaces counted every non-allow
    // row as "blocked" — so DLP findings, MCP-discovery events and, worst, all
    // the observe-mode "would have blocked" rows inflated the blocked count
    // with things that were never refusals.
    allowed: entries.filter((e) => classifyDecision(e).outcome === 'allow').length,
    blocked: entries.filter(isBlocked).length,
    dlp: entries.filter((e) => checkedBy(e)?.includes('dlp')).length,
    loops: entries.filter((e) => checkedBy(e) === 'loop-detected').length,
  };

  // For "today" we group by hour (00-23) so the chart has real shape.
  // Other periods group by calendar day.
  const dailyMap = new Map<string, { date: string; calls: number; blocked: number }>();
  if (period === 'today') {
    // Pre-populate 24 hour buckets so the chart always shows a full day
    for (let h = 0; h < 24; h++) {
      const key = String(h).padStart(2, '0') + ':00';
      dailyMap.set(key, { date: key, calls: 0, blocked: 0 });
    }
    for (const e of entries) {
      const hour = new Date(e.ts as string).getHours();
      const key = String(hour).padStart(2, '0') + ':00';
      const d = dailyMap.get(key)!;
      d.calls++;
      if (isBlocked(e)) d.blocked++;
    }
  } else {
    for (const e of entries) {
      const date = (e.ts as string).slice(0, 10);
      const d = dailyMap.get(date) || { date, calls: 0, blocked: 0 };
      d.calls++;
      if (isBlocked(e)) d.blocked++;
      dailyMap.set(date, d);
    }
  }

  const topToolsMap = new Map<string, number>();
  const topBlockedMap = new Map<string, number>();
  for (const e of entries) {
    const tool = String(e.tool ?? '');
    topToolsMap.set(tool, (topToolsMap.get(tool) || 0) + 1);
    if (isBlocked(e)) topBlockedMap.set(tool, (topBlockedMap.get(tool) || 0) + 1);
  }
  const top5 = (m: Map<string, number>) =>
    [...m.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([name, value]) => ({ name, value }));

  const agentMap = new Map<
    string,
    { agent: string; total: number; blocked: number; dlp: number }
  >();
  for (const e of entries) {
    const key = (e.agent as string) || 'unknown';
    const a = agentMap.get(key) ?? { agent: key, total: 0, blocked: 0, dlp: 0 };
    a.total++;
    if (isBlocked(e)) a.blocked++;
    if (checkedBy(e)?.includes('dlp')) a.dlp++;
    agentMap.set(key, a);
  }

  return {
    summary,
    daily: [...dailyMap.values()].sort((a, b) => a.date.localeCompare(b.date)),
    topTools: top5(topToolsMap),
    topBlockedTools: top5(topBlockedMap),
    byAgent: [...agentMap.values()].sort((a, b) => b.total - a.total),
  };
}

/** The approval timeout for a card whose caller sent none (an older hook,
 *  the Python SDK), from the caller's project config. 0 means no timer; unset
 *  takes the default. */
function configTimeoutMs(config: ReturnType<typeof getConfig>): number {
  const ms = config.settings.approvalTimeoutMs;
  return ms ?? AUTO_DENY_MS;
}

/** The channels a /check request names, or null when it names none. */
function parseChannels(v: unknown): Channel[] | null {
  if (!Array.isArray(v)) return null;
  const out = v.filter((c): c is Channel => (CHANNELS as readonly unknown[]).includes(c));
  return out.length > 0 ? [...new Set(out)] : null;
}

/** Channels for a request that names none (older callers). A review card of
 *  an older hook may also be answered by its native popup or its cloud poller,
 *  which the daemon cannot see; listing them keeps such a card from being
 *  abandoned when node9 tail closes. */
function inferChannels(kind: CardKind, slackDelegated: boolean): Channel[] {
  if (kind === 'evaluate') return ['terminal', 'monitor'];
  return slackDelegated
    ? ['terminal', 'monitor', 'cloud']
    : ['terminal', 'monitor', 'native', 'cloud'];
}

/** A card as node9 tail and node9 monitor see it (SSE init and add). */
function cardView(card: Card): Record<string, unknown> {
  const r = card.request;
  return {
    id: card.id,
    toolName: r.toolName,
    args: r.args,
    riskMetadata: r.riskMetadata,
    ...(r.recoveryCommand && { recoveryCommand: r.recoveryCommand }),
    ...(r.viewOnly && { viewOnly: true }),
    slackDelegated: card.channels.includes('cloud') && !card.channels.includes('native'),
    timestamp: card.createdAt,
    deadline: card.deadline,
    agent: r.agent,
    mcpServer: r.mcpServer,
    ...(card.kind === 'discovery' && {
      type: 'mcp-discovery',
      serverKey: r.serverKey,
      mcpTools: r.mcpTools,
    }),
    allowCount: (insightCounts.get(r.toolName) ?? 0) + 1,
  };
}

export function startDaemon(): void {
  // A4c: a synchronous throw in these inits used to exit the process silently
  // (stdio:'ignore' on the auto-start path). Record it so a startup death is
  // diagnosable. NOTE: this does NOT catch a module-LOAD crash (e.g. ERR_REQUIRE_ESM)
  // — that throws at import time, before this runs; A4b (child stderr → the same log)
  // is what captures those.
  try {
    // Once after an upgrade: the config file moves to the v2 shape here, not
    // in the hooks (see config/migrate.ts).
    autoMigrateLocalConfig();
    startCostSync();
    startCloudSync();
    startForensicBroadcast();
    startAuditShipper();
    startHeartbeat();
    startDlpScanner();
    startOsvSync();
    startMcpReconciler();
    startAddonsIndexRefresh(); // fw#376: the hook judges MCP servers from it
    startHookHeal();
    startAppDetection(); // fw#390: found = protected
    loadInsightCounts(); // restore persisted nudge counters across restarts
    // fw#409: keep the autostart unit enabled while the daemon runs. fw#572: on a
    // dashboard machine, also install a missing unit for the next login, so an
    // upgrade fixes a machine that never got one.
    scheduleAutostartSelfHeal(
      () => getConfig().settings.autoStartDaemon !== false,
      (autoStartDaemon) =>
        ensureAutostartHealthy(autoStartDaemon, {
          installMissing: shouldInstallMissingAutostart({
            env: process.env,
            credentials: getCredentials(),
            optedOut: isLoginServiceOptedOut(),
          }),
        })
    );
  } catch (err) {
    // Preserve the FULL stack: to stderr (captured by the auto-start path's fd
    // redirect → daemon-startup.log, and shown for a foreground `node9 daemon`),
    // and a one-line breadcrumb to the structured log.
    const stack = err instanceof Error ? (err.stack ?? err.message) : String(err);
    console.error('\n🛑 Node9 daemon startup failed:\n' + stack);
    logDaemonStartup('startup-throw', err instanceof Error ? err.message : String(err));
    recordStartupState('failed', 'startup-throw', err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
  // Single per-process token. Stored in ~/.node9/daemon.pid (mode 0600)
  // and read by every local CLI client (`node9 tail`, mcp-gateway,
  // orchestrator) via auth/daemon.ts:getInternalToken.
  //
  // Two header names accepted for back-compat:
  //   - 'x-node9-internal'  — preferred, used by all current consumers
  //   - 'x-node9-token'     — older CSRF-style header from when the
  //                           browser dashboard issued a separate token.
  //                           Browser is gone (v3 sprint); the alias is
  //                           kept so any in-flight client requests
  //                           landing across the upgrade still work.
  const internalToken = randomUUID();

  /** The "Allow + trust" half of a decision on an exposure card (fw#318 P5). */
  const applyTrustRecipients = (entry: CardRequest): void => {
    const dests = entry.riskMetadata?.exposureDestinations ?? [];
    const project = entry.riskMetadata?.trustProject;
    if (dests.length === 0 && !project) return;
    let policySource: string | undefined;
    try {
      policySource = getConfig().policySource;
    } catch {
      policySource = undefined;
    }
    if (policySource !== 'workspace') {
      for (const d of dests) {
        try {
          addTrustedRecipient(d, 'approval');
        } catch {
          /* a bad value is skipped; the allow still stands */
        }
      }
      if (project) {
        try {
          addTrustedProject(project[0], project[1], 'approval');
        } catch {
          /* not stored: the person is asked again */
        }
      }
    }
    if (entry.sessionId && dests.length > 0) {
      sessionExposureStore.approve(
        entry.sessionId,
        dests.map((d) => `${entry.toolName}|${d}`)
      );
    }
  };
  const validToken = (req: http.IncomingMessage) =>
    req.headers['x-node9-internal'] === internalToken ||
    req.headers['x-node9-token'] === internalToken;

  // Build identity (task #18): captured HERE, once, at daemon start — never
  // re-stat'd. CURRENT_BUILD is a module-load constant, so /health reports the
  // code this process LOADED even after a rebuild overwrites dist on disk.
  const startedAt = new Date().toISOString();
  // The launcher this daemon runs from, links resolved. A hook reads it from
  // the pid file to tell a REBUILD of this install from another checkout that
  // happens to hold a newer file of the same version (refresh-stamp.ts).
  let entry: string | undefined;
  try {
    if (process.argv[1]) entry = fs.realpathSync(process.argv[1]);
  } catch {
    /* unknown entry: a same-version rebuild then waits for a restart */
  }

  // This HOME's daemon key (fw#445): /health proves with it, and a start that
  // finds the port held checks the holder's proof against it. Null when it
  // cannot be kept safely; this daemon then proves nothing and adopts no one.
  const daemonKey = loadDaemonKey();

  // ── Graceful Idle Timeout ────────────────────────────────────────────────
  const IDLE_TIMEOUT_MS = 12 * 60 * 60 * 1000; // 12 hours
  const watchMode = process.env.NODE9_WATCH_MODE === '1';
  let idleTimer: NodeJS.Timeout | undefined;
  function resetIdleTimer() {
    if (watchMode) return; // Watch mode — never idle-timeout
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      onIdleTimeout({
        dashboard: () => isDashboardMachine(process.env, getCredentials()),
        refresh: () => spawnDaemonRefresh(),
        keepRunning: resetIdleTimer,
        exit: () => {
          if (autoStarted) {
            try {
              fs.unlinkSync(DAEMON_PID_FILE);
            } catch {}
          }
          process.exit(0);
        },
      });
    }, IDLE_TIMEOUT_MS);
    idleTimer.unref(); // Don't hold the process open just for the timer
  }
  resetIdleTimer(); // Start the clock

  // Approval cards: drop decided cards nobody read, withdraw cards whose asker
  // never waited (src/daemon/cards.ts sweep).
  setInterval(() => cards.sweep(), 10_000).unref();

  // Allowed Host header values — DNS rebinding guard.
  // A malicious website that DNS-rebinds attacker.com → 127.0.0.1 would send
  // Host: attacker.com, which won't match. Only 127.0.0.1 and localhost are valid.
  const allowedHosts = new Set([`127.0.0.1:${DAEMON_PORT}`, `localhost:${DAEMON_PORT}`]);

  const server = http.createServer(async (req, res) => {
    const host = req.headers.host ?? '';
    if (!allowedHosts.has(host)) {
      res.writeHead(421, { 'Content-Type': 'text/plain' });
      return res.end('Misdirected Request');
    }

    const reqUrl = new URL(req.url || '/', `http://${host}`);
    const { pathname } = reqUrl;

    // GET / (HTML browser dashboard) — removed in v3 browser-removal sprint.
    // The local HTTP server now exists only for: SSE stream consumed by
    // node9 tail, /decision/* approval writes, and /check from the proxy
    // hook. No HTML surface.

    if (req.method === 'GET' && pathname === '/events') {
      // SSE stream — gated on the per-process token. Closes the
      // pre-v3-sprint hole where any local process could subscribe
      // and harvest pending tool-call args. CLI clients read the
      // token from the PID file via getInternalToken() and pass it
      // as the X-Node9-Internal header.
      if (!validToken(req)) {
        return res.writeHead(403).end();
      }
      const capParam = reqUrl.searchParams.get('capabilities') ?? '';
      const capabilities = capParam
        ? capParam
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : [];

      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      const at = getAbandonTimer();
      if (at) {
        clearTimeout(at);
        setAbandonTimer(null);
      }
      setHadBrowserClient(true);
      const sseClient: SseClient = { res, capabilities };
      sseClients.add(sseClient);
      res.write(
        `event: init\ndata: ${JSON.stringify({
          requests: cards.open().map(cardView),
          orgName: getOrgName(),
        })}\n\n`
      );
      // event: decisions / shields-status / csrf removed in v3 sprint.
      // Pre-v3, the daemon emitted the CSRF token on every SSE connect
      // so any subscriber could harvest it and forge /decision posts.
      // Now: clients read the per-process token from ~/.node9/daemon.pid
      // (mode 0600) directly, and they had to send it just to subscribe
      // here — no need to re-broadcast.
      // Replay large-response history so late-joining browsers see past events
      if (largeResponseRing.length > 0) {
        res.write(
          `event: mcp-large-response-history\ndata: ${JSON.stringify({ events: largeResponseRing })}\n\n`
        );
      }
      // Replay recent activity history so late-joining browsers see the feed
      for (const item of activityRing) {
        res.write(`event: ${item.event}\ndata: ${JSON.stringify(item.data)}\n\n`);
      }
      return req.on('close', () => {
        sseClients.delete(sseClient);
        if (sseClients.size === 0 && cards.open().length > 0) {
          // Give 10s if browser was already open (page reload / brief disconnect),
          // 15s on cold-start (browser needs time to open and connect SSE).
          setAbandonTimer(setTimeout(abandonPending, getHadBrowserClient() ? 10_000 : 15_000));
        }
      });
    }

    if (req.method === 'POST' && pathname === '/check') {
      try {
        resetIdleTimer(); // Agent is active, reset the shutdown clock
        _resetConfigCache(); // Always read fresh config — catches login/manual edits without restart

        const body = await readBody(req);
        if (body.length > 65_536) return res.writeHead(413).end();
        const parsed = JSON.parse(body) as Record<string, unknown>;
        const { toolName, args, agent, mcpServer, riskMetadata, recoveryCommand, activityId, cwd } =
          parsed;
        if (typeof toolName !== 'string' || !toolName) return res.writeHead(400).end();
        const fromCLI = parsed.fromCLI === true;
        // review: node9's own callers, which already decided this call needs a
        // person; the daemon never checks it again (it used to, with the wrong
        // config, and allowed project rules: approval-card design, defect 1).
        // Every hook, gateway and proxy sends the fromCLI key. evaluate: an
        // external caller (the Python SDK sends neither), which the daemon checks.
        const kind: CardKind =
          parsed.kind === 'review' || parsed.kind === 'evaluate'
            ? parsed.kind
            : 'fromCLI' in parsed
              ? 'review'
              : 'evaluate';
        const projectCwd = typeof cwd === 'string' && path.isAbsolute(cwd) ? cwd : undefined;
        const projectConfig = getConfig(projectCwd);
        const timeoutMs =
          typeof parsed.timeoutMs === 'number' &&
          Number.isFinite(parsed.timeoutMs) &&
          parsed.timeoutMs >= 0
            ? parsed.timeoutMs
            : configTimeoutMs(projectConfig);
        const sessionId = parsed.sessionId;
        const request: CardRequest = {
          toolName,
          args,
          ...(riskMetadata && typeof riskMetadata === 'object'
            ? { riskMetadata: riskMetadata as CardRequest['riskMetadata'] }
            : {}),
          ...(typeof recoveryCommand === 'string' && recoveryCommand && { recoveryCommand }),
          ...(parsed.viewOnly === true && { viewOnly: true }),
          ...(typeof agent === 'string' && { agent }),
          ...(typeof mcpServer === 'string' && { mcpServer }),
          ...(typeof sessionId === 'string' && sessionId.length <= 256 && { sessionId }),
          ...(projectCwd && { cwd: projectCwd }),
          ...(parsed.protocol === CARD_PROTOCOL && { protocol: CARD_PROTOCOL }),
        };
        // When fromCLI is true the CLI already sent an 'activity' event with
        // activityId via the Unix socket. Reuse that ID so the daemon's
        // 'activity-result' broadcast matches what tail.ts has in its pending map.
        const card = cards.register(request, {
          id: fromCLI && typeof activityId === 'string' && activityId ? activityId : undefined,
          kind,
          channels:
            parseChannels(parsed.channels) ?? inferChannels(kind, parsed.slackDelegated === true),
          timeoutMs,
        });

        // Flight recorder: CLI callers already sent 'activity' via the Unix socket
        // (notifyActivity), so skip it here to avoid duplicate entries. External
        // callers (non-CLI integrations) set fromCLI=false and need the broadcast.
        if (!fromCLI) {
          broadcast('activity', {
            id: card.id,
            ts: card.createdAt,
            tool: toolName,
            args: redactArgs(args),
            status: 'pending',
            agent: request.agent,
            mcpServer: request.mcpServer,
          });
        }

        const browserEnabled = projectConfig.settings.approvers?.browser !== false;
        const terminalEnabled = projectConfig.settings.approvers?.terminal !== false;
        // Broadcast 'add' when the browser dashboard is on OR terminal approver is
        // enabled. Tail may connect after the event fires and will see pending entries
        // via the SSE stream's initial state — don't gate on hasInteractiveClient().
        if (browserEnabled || terminalEnabled) {
          broadcast('add', { ...cardView(card), interactive: terminalEnabled });
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            id: card.id,
            allowCount: (insightCounts.get(toolName) ?? 0) + 1,
            protocol: CARD_PROTOCOL,
            deadline: card.deadline,
          })
        );

        if (kind !== 'evaluate') return;
        // The external caller's check, with ITS working directory. A rule
        // verdict decides the card; a review leaves it for a person, the timer
        // or the cloud; a crash leaves it open (no invented deny).
        authorizeHeadless(
          toolName,
          args,
          { agent: request.agent, mcpServer: request.mcpServer },
          {
            calledFromDaemon: true,
            ...(projectCwd && { cwd: projectCwd }),
            localSmartRuleMatched: parsed.localSmartRuleMatched === true,
          }
        )
          .then((result) => {
            if (cards.get(card.id)?.state !== 'open') return;
            if (result.noApprovalMechanism || result.checkedBy === 'audit') return;
            broadcast('activity-result', {
              id: card.id,
              status: result.approved
                ? 'allow'
                : result.blockedByLabel?.includes('DLP')
                  ? 'dlp'
                  : 'block',
              label: result.blockedByLabel,
              agent: request.agent,
              mcpServer: request.mcpServer,
            });
            cards.decide(card.id, recordFromVerdict(result));
          })
          .catch((err: unknown) => {
            console.error(chalk.red('[node9 daemon] check of an evaluate card failed:'), err);
          });
        return;
      } catch {
        res.writeHead(400).end();
      }
    }

    if (req.method === 'GET' && pathname.startsWith('/wait/')) {
      const id = pathname.split('/').pop()!;
      const card = cards.get(id);
      if (!card) return res.writeHead(404).end();
      // A protocol-2 caller registered this card with the internal token; a
      // card from an older caller (or the Python SDK) is read without one.
      if (card.request.protocol === CARD_PROTOCOL && !validToken(req))
        return res.writeHead(403).end();
      const ctrl = new AbortController();
      let answered = false;
      // The asker closed its long-poll: if it was the last one, the store
      // withdraws the open card (no timing guess, no early delete).
      res.on('close', () => {
        if (!answered) ctrl.abort();
      });
      void cards.wait(id, ctrl.signal).then((outcome) => {
        answered = true;
        if (res.writableEnded || res.destroyed) return;
        if (outcome.kind === 'decided') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              protocol: CARD_PROTOCOL,
              record: outcome.record,
              ...legacyWaitFields(outcome.record),
            })
          );
        } else if (outcome.kind === 'withdrawn') {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ protocol: CARD_PROTOCOL, withdrawn: true }));
        } else {
          res.writeHead(404).end();
        }
      });
      return;
    }

    if (req.method === 'POST' && pathname.startsWith('/decision/')) {
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const id = pathname.split('/').pop()!;
        const card = cards.get(id);
        if (!card) return res.writeHead(404).end();
        // Idempotency: first write wins. The loser learns what won.
        if (card.state === 'decided') {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          return res.end(
            JSON.stringify({ conflict: true, decision: card.record!.decision, record: card.record })
          );
        }
        if (card.request.viewOnly) return res.writeHead(409).end();
        const { decision, persist, trustDuration, reason, source, trustRecipients } = JSON.parse(
          await readBody(req)
        ) as {
          decision?: unknown;
          persist?: unknown;
          trustDuration?: unknown;
          reason?: unknown;
          source?: unknown;
          trustRecipients?: unknown;
        };

        // One schema. A request the daemon cannot read exactly is refused:
        // node9 monitor's trust key used to omit the duration and fall
        // through to a PERMANENT deny of the whole tool (defect 2).
        const via = channelFromDecisionSource(source);
        if (!via) return res.writeHead(400).end();
        const isTrust = decision === 'trust';
        if (decision !== 'allow' && decision !== 'deny' && !isTrust)
          return res.writeHead(400).end();
        if (isTrust && (typeof trustDuration !== 'string' || !(trustDuration in TRUST_DURATIONS)))
          return res.writeHead(400).end();
        if (persist === true && isTrust) return res.writeHead(400).end();
        const verdict: 'allow' | 'deny' = isTrust ? 'allow' : (decision as 'allow' | 'deny');
        const redirect =
          via.redirect && typeof reason === 'string' && reason ? reason.slice(0, 2000) : undefined;
        const record = personRecord(via.channel, verdict, {
          ...(redirect && { redirect }),
          ...(isTrust
            ? { standing: 'trust' as const, trustDuration: trustDuration as string }
            : persist === true
              ? {
                  standing:
                    verdict === 'allow' ? ('always-allow' as const) : ('always-deny' as const),
                }
              : verdict === 'allow' && trustRecipients === true
                ? { standing: 'trust-recipients' as const }
                : {}),
        });

        const outcome = cards.decide(id, record);
        if (!outcome) return res.writeHead(404).end();
        if (!outcome.won) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          return res.end(
            JSON.stringify({
              conflict: true,
              decision: outcome.record.decision,
              record: outcome.record,
            })
          );
        }

        // Standing decisions only once this answer won the card.
        if (isTrust) {
          const ms = TRUST_DURATIONS[trustDuration as string];
          writeTrustEntry(
            card.request.toolName,
            ms,
            extractCommandPattern(card.request.toolName, card.request.args)
          );
        } else if (persist === true) {
          writePersistentDecision(card.request.toolName, verdict, card.request.args);
        } else if (verdict === 'allow' && trustRecipients === true) {
          // fw#318 P5: "Allow + trust this address". Only an exposure card
          // carries destinations; the list is written locally unless the
          // workspace owns the policy, and the session's exposure is cleared for
          // those destinations either way.
          applyTrustRecipients(card.request);
        }
        if (card.kind === 'discovery' && verdict === 'allow' && card.request.serverKey) {
          approveServer(card.request.serverKey, []);
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, record: outcome.record }));
      } catch {
        res.writeHead(400).end();
      }
    }

    if (req.method === 'GET' && pathname === '/settings') {
      try {
        const s = getGlobalSettings();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ ...s, autoStarted }));
      } catch (err) {
        console.error(chalk.red('[node9 daemon] GET /settings failed:'), err);
        res.writeHead(500, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'internal' }));
      }
    }

    if (req.method === 'GET' && pathname === '/status') {
      try {
        const counters = sessionCounters.get();
        // PR-2 §0.6: the HUD's mode is the EFFECTIVE mode from the full
        // merge — getGlobalSettings reads the raw local file, which on a
        // keyed machine is exactly the value the machine ignores.
        const mode = getConfig().settings.mode as HudStatus['mode'];
        const status: HudStatus = {
          mode,
          session: {
            allowed: counters.allowed,
            blocked: counters.blocked,
            dlpHits: counters.dlpHits,
            wouldBlock: counters.wouldBlock,
            estimatedCost: counters.estimatedCost,
          },
          taintedCount: taintStore.list().length,
          lastRuleHit: counters.lastRuleHit,
          lastBlockedTool: counters.lastBlockedTool,
        };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(status));
      } catch (err) {
        console.error(chalk.red('[node9 daemon] GET /status failed:'), err);
        res.writeHead(500, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'internal' }));
      }
    }

    // Is a genuine human approver reachable RIGHT NOW — i.e. is a `node9 tail`
    // (or other input-capable client) connected to the daemon? The orchestrator
    // uses this to decide whether a shield hard-block may be downgraded to a
    // review: with no reachable human it must stay a hard block (fail closed),
    // never a review the cloud racer can auto-allow in a non-interactive context.
    if (req.method === 'GET' && pathname === '/approver') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ interactive: hasInteractiveClient() }));
    }

    // Cooperative takeover (task #18): a STRICTLY newer build asks this daemon
    // to yield the port. internalToken-gated — the token lives in the 0600
    // pidfile, so only the same-uid owner can trigger it; a random local
    // process cannot shut the enforcement daemon down. Responds BEFORE exiting
    // so the caller sees the ack, then closes on the next tick.
    if (req.method === 'POST' && pathname === '/shutdown') {
      if (!validToken(req)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'unauthorized' }));
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      logDaemonStartup('shutdown', 'yielding on authenticated /shutdown (takeover or restart)');
      setImmediate(() => {
        try {
          server.close();
        } catch {
          /* already closing */
        }
        process.exit(0);
      });
      return;
    }

    // Which BUILD is serving this port (task #18). Unauthenticated read, same
    // trust class as /status and /approver (localhost metadata only). Serves
    // the module-load CURRENT_BUILD — a fresh stat here would read a rebuilt
    // dist and misreport the running code as current, making same-version
    // takeover impossible (G3 in rogue-daemon-code-design.md).
    if (req.method === 'GET' && pathname === '/health') {
      const nonce = reqUrl.searchParams.get('nonce') ?? '';
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(
        JSON.stringify({
          version: CURRENT_BUILD.version,
          buildId: buildIdString(CURRENT_BUILD),
          pid: process.pid,
          startedAt,
          autoStarted,
          // Cards a person has not decided yet: `node9 daemon refresh` waits
          // for them before it replaces this process.
          openCards: cards.open().length,
          // fw#445: the key proof, for a start that finds this port held.
          ...(daemonKey &&
            HEALTH_NONCE.test(nonce) && { proof: healthProof(daemonKey, nonce, process.pid) }),
        })
      );
    }

    if (req.method === 'GET' && pathname === '/state/check') {
      const predicatesParam = reqUrl.searchParams.get('predicates') ?? '';
      const predicates = predicatesParam.split(',').filter(Boolean);
      // Null prototype: the predicate names come straight off the query string,
      // and on a plain `{}` a predicate called `__proto__` would hit the
      // inherited setter instead of becoming an own property, dropping it from
      // the response rather than answering it.
      const results: Record<string, boolean> = Object.create(null) as Record<string, boolean>;
      for (const p of predicates) {
        results[p] = sessionHistory.checkPredicate(p);
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(results));
    }

    if (req.method === 'POST' && pathname === '/settings') {
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const body = await readBody(req);
        const data = JSON.parse(body);
        if (data.autoStartDaemon !== undefined)
          writeGlobalSetting('autoStartDaemon', data.autoStartDaemon);
        if (data.slackEnabled !== undefined) writeGlobalSetting('slackEnabled', data.slackEnabled);
        if (data.enableTrustSessions !== undefined)
          writeGlobalSetting('enableTrustSessions', data.enableTrustSessions);
        // enableUndo is deliberately NOT accepted: the undo feature was removed
        // and the flag is pinned false at read time. Persisting it here would
        // write `"enableUndo": true` into the user's config.json, answer
        // {ok:true}, and then be ignored — a lie on disk, acknowledged as
        // success. Dropping the key makes the write a no-op instead.
        if (data.enableHookLogDebug !== undefined)
          writeGlobalSetting('enableHookLogDebug', data.enableHookLogDebug);
        // F7 (adversarial review): `approvers` is POLICY. On a
        // workspace-governed machine getConfig rebuilds it from the workspace
        // (plus the forced cloud:true) and never reads the local value, so
        // writing it here is the same "lie on disk, acknowledged as success"
        // the enableUndo comment above describes. Drop it rather than
        // pretending — the MCP twin (node9_approver_set) is already guarded.
        if (data.approvers !== undefined && !isKeyedForPolicy())
          writeGlobalSetting('approvers', data.approvers);
        res.writeHead(200);
        return res.end(JSON.stringify({ ok: true }));
      } catch {
        res.writeHead(400).end();
      }
    }

    // GET /slack-status, POST /slack-key, DELETE /decisions/<toolName>
    // — all removed in v3 browser-removal sprint. Slack-local approvals
    // are dropped (SaaS handles Slack); persistent-decision management
    // moves to the new `node9 decisions list / clear` CLI in step 7.

    if (req.method === 'POST' && pathname.startsWith('/resolve/')) {
      // The hook reports the winner of its own racers (native popup, cloud
      // poller). First decision wins at the card; the reply carries the
      // winning record, which the hook adopts when it lost.
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const id = pathname.split('/').pop()!;
        if (!cards.get(id)) return res.writeHead(404).end();
        const body = JSON.parse(await readBody(req)) as {
          decision?: unknown;
          source?: unknown;
          record?: unknown;
        };
        const record =
          parseDecisionRecord(body.record) ??
          recordFromLegacyResolve(body.decision === 'allow' ? 'allow' : 'deny', body.source);
        const outcome = cards.decide(id, record);
        if (!outcome) return res.writeHead(404).end();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(
          JSON.stringify({ protocol: CARD_PROTOCOL, won: outcome.won, record: outcome.record })
        );
      } catch {
        res.writeHead(400).end();
      }
    }

    if (req.method === 'POST' && pathname === '/events/clear') {
      activityRing.length = 0;
      sessionCounters.reset();
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true }));
    }

    if (req.method === 'GET' && pathname === '/audit') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(getAuditHistory()));
    }

    // GET /shields removed (browser-only read). Shield management moves
    // to CLI: `node9 shield list` / `node9 shield enable <name>` /
    // `node9 shield disable <name>` (already exist).

    if (req.method === 'GET' && pathname === '/report') {
      if (!validToken(req)) return res.writeHead(403).end();
      const periodParam = reqUrl.searchParams.get('period') || '7d';
      const period = (['today', '7d', '30d', 'month'] as const).includes(periodParam as any)
        ? (periodParam as 'today' | '7d' | '30d' | 'month')
        : '7d';

      const logPath = path.join(os.homedir(), '.node9', 'audit.log');
      if (!fs.existsSync(logPath)) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(
          JSON.stringify({
            summary: { total: 0, allowed: 0, blocked: 0, dlp: 0, loops: 0 },
            daily: [],
            topTools: [],
            topBlockedTools: [],
            byAgent: [],
          })
        );
      }

      try {
        const raw = fs.readFileSync(logPath, 'utf-8');
        const allEntries = raw.split('\n').flatMap((line) => {
          if (!line.trim()) return [];
          try {
            return [JSON.parse(line)];
          } catch {
            return [];
          }
        });

        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(buildDaemonReport(allEntries, period, new Date())));
      } catch {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Failed to parse report' }));
      }
    }

    // POST /scan/push removed — was used to push scan results to the
    // browser dashboard. CLI scan output is now the only surface.
    // GET /scan stays — used by the daemon's HUD / status endpoints.

    if (req.method === 'GET' && pathname === '/scan') {
      if (!validToken(req)) return res.writeHead(403).end();

      // Return pushed scan result if it's fresh (avoids re-scanning after `node9 scan`)
      if (cachedScanResult !== null && Date.now() - cachedScanTs < SCAN_CACHE_TTL_MS) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(cachedScanResult));
      }

      try {
        const d = new Date();
        d.setDate(d.getDate() - 30);
        d.setHours(0, 0, 0, 0);

        const EMPTY_SCAN: ScanResult = {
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
        let claude: ScanResult = EMPTY_SCAN;
        let gemini: ScanResult = EMPTY_SCAN;
        let codex: ScanResult = EMPTY_SCAN;

        try {
          claude = await scanClaudeHistory(d);
        } catch (e) {
          console.error('Claude scan failed:', e);
        }
        try {
          gemini = await scanGeminiHistory(d);
        } catch (e) {
          console.error('Gemini scan failed:', e);
        }
        try {
          codex = await scanCodexHistory(d);
        } catch (e) {
          console.error('Codex scan failed:', e);
        }

        const summary = buildScanSummary([
          { id: 'claude', label: 'Claude', icon: '🤖', scan: claude },
          { id: 'gemini', label: 'Gemini', icon: '♊', scan: gemini },
          { id: 'codex', label: 'Codex', icon: '🔮', scan: codex },
        ]);

        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ status: 'complete', summary }));
      } catch (err) {
        console.error('Scan failed:', err);
        res.writeHead(500, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'History scan failed' }));
      }
    }

    // POST /shields removed — shield toggling moves to CLI
    // (`node9 shield enable/disable`) which writes the same shields.json.

    // ── Suggestions routes — removed (browser-only) ──────────────────────────

    // GET /suggestions, POST /suggestions/<id>/apply, POST /suggestions/<id>/dismiss
    // — all removed in v3 browser-removal sprint. The suggestion engine
    // (smart-rule recommendations after N consecutive allows) had its
    // user-facing surface only in the browser dashboard. Tracker is kept
    // in memory but no longer surfaced; step 3 will drop the tracker if
    // it has no other consumer.

    // ── Taint — record a tainted file path ───────────────────────────────────
    // Called by the hook process after a DLP write-block to persist the taint
    // in the long-running daemon so later tool calls can check it.
    // The taint decides whether an upload is held, so only a holder of the
    // internal token may write, read or move it, as for the session-taint
    // routes: another local process must not be able to plant or move a taint.
    if (req.method === 'POST' && pathname === '/taint') {
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const body = JSON.parse(await readBody(req)) as {
          path?: unknown;
          source?: unknown;
          ttlMs?: unknown;
          fromEid?: unknown;
        };
        if (typeof body.path !== 'string' || typeof body.source !== 'string') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'path and source are required strings' }));
        }
        const ttlMs = typeof body.ttlMs === 'number' ? body.ttlMs : undefined;
        // Phase D2 — store the edge source; /taint/check returns the whole
        // record, so fromEid rides back to the block site automatically.
        const fromEid = typeof body.fromEid === 'string' ? body.fromEid : undefined;
        taintStore.taint(body.path, body.source, ttlMs, fromEid);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ ok: true }));
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    // ── Taint check — query whether any paths are tainted ────────────────────
    // Called by the hook process before approving a network/upload operation.
    if (req.method === 'POST' && pathname === '/taint/check') {
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const body = JSON.parse(await readBody(req)) as { paths?: unknown };
        if (!Array.isArray(body.paths)) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'paths must be an array' }));
        }
        // Reject upfront if any element is not a string — silently skipping
        // non-strings would allow a mixed array to sneak through the check.
        if ((body.paths as unknown[]).some((p) => typeof p !== 'string')) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'all paths must be strings' }));
        }
        for (const p of body.paths as string[]) {
          const record = taintStore.check(p);
          if (record) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ tainted: true, record }));
          }
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ tainted: false }));
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    // ── Session writes (fw#372 A3) — files an agent wrote, and the question
    // whether a script about to run is one of them. Local hook subprocesses
    // only, like /taint; bodies carry paths, never content.
    if (req.method === 'POST' && (pathname === '/written' || pathname === '/written/check')) {
      // Whether a script is judged from its content depends on this record, so
      // only a holder of the internal token may write or read it, as for the
      // session-taint routes: a local process must not be able to flush it.
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const body = JSON.parse(await readBody(req)) as { paths?: unknown };
        if (
          !Array.isArray(body.paths) ||
          body.paths.length > 64 ||
          (body.paths as unknown[]).some((p) => typeof p !== 'string')
        ) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'paths must be an array of up to 64 strings' }));
        }
        const paths = body.paths as string[];
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (pathname === '/written') {
          sessionWriteStore.record(paths);
          return res.end(JSON.stringify({ ok: true }));
        }
        return res.end(JSON.stringify({ written: sessionWriteStore.check(paths) }));
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    // ── Taint propagate — copy/move taint from source to destination path ────
    // Called by the hook process after a file copy (cp) or move (mv) involving
    // a tainted source. clearSource=true implements mv semantics.
    if (req.method === 'POST' && pathname === '/taint/propagate') {
      // clearSource moves a taint off a file: token holders only, like /taint.
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const body = JSON.parse(await readBody(req)) as {
          src?: unknown;
          dest?: unknown;
          clearSource?: unknown;
        };
        if (typeof body.src !== 'string' || typeof body.dest !== 'string') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'src and dest are required strings' }));
        }
        const clearSource = body.clearSource === true;
        taintStore.propagate(body.src, body.dest, clearSource);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ ok: true }));
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    // ── Session taint (gap1) — flag a session that consumed poisoned tool
    // output, so its next high-risk call is routed to review. Set by the
    // PostToolUse `log` hook; queried by the next PreToolUse `check`.
    if (req.method === 'POST' && pathname === '/session-taint') {
      // fw#318 decision 6: the taint decides whether a call is held, so only a
      // holder of the internal token may write, read or clear it.
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const body = JSON.parse(await readBody(req)) as {
          sessionId?: unknown;
          source?: unknown;
          ttlMs?: unknown;
        };
        if (typeof body.sessionId !== 'string' || typeof body.source !== 'string') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'sessionId and source are required strings' }));
        }
        const ttlMs = typeof body.ttlMs === 'number' ? body.ttlMs : undefined;
        sessionTaintStore.taint(body.sessionId, body.source, ttlMs);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ ok: true }));
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    if (req.method === 'POST' && pathname === '/session-taint/check') {
      // fw#318 decision 6: the taint decides whether a call is held, so only a
      // holder of the internal token may write, read or clear it.
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const body = JSON.parse(await readBody(req)) as { sessionId?: unknown };
        if (typeof body.sessionId !== 'string') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'sessionId must be a string' }));
        }
        const record = sessionTaintStore.check(body.sessionId);
        // fw#318: the same round trip says whether the session is exposed, so
        // a deleted marker file cannot hide it from the calls that ask here.
        const exposed = sessionExposureStore.check(body.sessionId) !== null;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(
          JSON.stringify(record ? { tainted: true, record, exposed } : { tainted: false, exposed })
        );
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    if (req.method === 'GET' && pathname === '/session-taint/list') {
      // fw#318 decision 6: the taint decides whether a call is held, so only a
      // holder of the internal token may write, read or clear it.
      if (!validToken(req)) return res.writeHead(403).end();
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ records: sessionTaintStore.list() }));
    }

    if (req.method === 'POST' && pathname === '/session-taint/clear') {
      // fw#318 decision 6: the taint decides whether a call is held, so only a
      // holder of the internal token may write, read or clear it.
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const body = JSON.parse(await readBody(req)) as { sessionId?: unknown; all?: unknown };
        if (body.all === true) {
          const cleared = sessionTaintStore.list().length;
          sessionTaintStore.clear();
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ ok: true, cleared }));
        }
        if (typeof body.sessionId !== 'string' || body.sessionId.length === 0) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(
            JSON.stringify({ error: 'sessionId (non-empty) or all:true is required' })
          );
        }
        const cleared = sessionTaintStore.clearSession(body.sessionId) ? 1 : 0;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, cleared }));
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    // ── MCP Tools — list and configure disabled tools ────────────────────────
    if (req.method === 'GET' && pathname === '/mcp/tools') {
      if (!validToken(req)) return res.writeHead(403).end();
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(readMcpToolsConfig()));
    }

    if (req.method === 'POST' && pathname === '/mcp/tools') {
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const { serverKey, disabledTools } = JSON.parse(await readBody(req));
        if (
          typeof serverKey !== 'string' ||
          serverKey.length < 1 ||
          serverKey.length > 256 ||
          !/^[\w.-]+$/.test(serverKey) ||
          !Array.isArray(disabledTools)
        ) {
          res.writeHead(400).end();
          return;
        }
        approveServer(serverKey, disabledTools);
        appendAuditLog({
          toolName: `mcp-server:${serverKey}`,
          args: { disabledTools },
          decision: 'allow',
        });
        // broadcast('mcp-tools-updated') removed — browser-only listener.
        // The route itself + the mcp-tool-gating flow goes in step 6.
        res.writeHead(200).end();
        return;
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    // ── Session exposure (fw#318) — the session READ outside content. Set by
    // the PostToolUse `log` hook and the gateway; the user's own mentions by
    // the UserPromptSubmit hook; queried by the next PreToolUse `check`.
    // Every route takes the internal token: the record decides whether a
    // send is held, so no other local process may write or clear it.
    if (pathname.startsWith('/session-exposure')) {
      if (!validToken(req)) return res.writeHead(403).end();
      const json = (code: number, body: unknown) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(body));
      };
      const strings = (v: unknown): string[] =>
        Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
      try {
        if (req.method === 'POST' && pathname === '/session-exposure') {
          const body = JSON.parse(await readBody(req)) as {
            sessionId?: unknown;
            source?: { tool?: unknown; server?: unknown; word?: unknown; eid?: unknown };
            destinations?: unknown;
            text?: unknown;
            cut?: unknown;
          };
          if (typeof body.sessionId !== 'string' || typeof body.source?.tool !== 'string')
            return json(400, { error: 'sessionId and source.tool are required strings' });
          const first = sessionExposureStore.mark(
            body.sessionId,
            {
              tool: body.source.tool.slice(0, 200),
              server:
                typeof body.source.server === 'string'
                  ? body.source.server.slice(0, 80)
                  : undefined,
              word:
                typeof body.source.word === 'string' ? body.source.word.slice(0, 40) : undefined,
              eid: typeof body.source.eid === 'string' ? body.source.eid.slice(0, 64) : undefined,
              at: Date.now(),
            },
            strings(body.destinations),
            undefined,
            // The text read, fingerprinted and dropped (node9Firewall#536): a
            // hook that sends none leaves the session's memory writes held.
            typeof body.text === 'string'
              ? {
                  text: body.text,
                  cut: body.cut === true,
                  ...(Array.isArray(body.destinations)
                    ? { destinations: strings(body.destinations) }
                    : {}),
                }
              : undefined
          );
          // `first`: the hook then reports the user's own repositories.
          return json(200, { ok: true, first });
        }
        if (req.method === 'POST' && pathname === '/session-exposure/own') {
          const body = JSON.parse(await readBody(req)) as { sessionId?: unknown; repos?: unknown };
          if (typeof body.sessionId !== 'string')
            return json(400, { error: 'sessionId must be a string' });
          return json(200, {
            ok: sessionExposureStore.setOwnRepos(body.sessionId, strings(body.repos)),
          });
        }
        if (req.method === 'POST' && pathname === '/session-exposure/user-mentioned') {
          const body = JSON.parse(await readBody(req)) as {
            sessionId?: unknown;
            destinations?: unknown;
            text?: unknown;
          };
          if (typeof body.sessionId !== 'string')
            return json(400, { error: 'sessionId must be a string' });
          sessionExposureStore.mention(
            body.sessionId,
            strings(body.destinations),
            undefined,
            typeof body.text === 'string' ? body.text : undefined
          );
          return json(200, { ok: true });
        }
        if (req.method === 'POST' && pathname === '/session-exposure/check') {
          const body = JSON.parse(await readBody(req)) as {
            sessionId?: unknown;
            written?: unknown;
          };
          if (typeof body.sessionId !== 'string')
            return json(400, { error: 'sessionId must be a string' });
          const record = sessionExposureStore.check(body.sessionId);
          if (!record) return json(200, { exposed: false });
          // `written`: the text of a memory write, compared with what the
          // session read. The answer names runs of the caller's own text.
          const carried =
            typeof body.written === 'string'
              ? sessionExposureStore.carried(body.sessionId, body.written)
              : null;
          return json(200, { exposed: true, record, ...(carried ? { carried } : {}) });
        }
        if (req.method === 'POST' && pathname === '/session-exposure/approve') {
          const body = JSON.parse(await readBody(req)) as { sessionId?: unknown; keys?: unknown };
          if (typeof body.sessionId !== 'string')
            return json(400, { error: 'sessionId must be a string' });
          return json(200, {
            ok: sessionExposureStore.approve(body.sessionId, strings(body.keys)),
          });
        }
        if (req.method === 'POST' && pathname === '/session-exposure/redirect') {
          const body = JSON.parse(await readBody(req)) as {
            sessionId?: unknown;
            paths?: unknown;
            callId?: unknown;
          };
          if (typeof body.sessionId !== 'string')
            return json(400, { error: 'sessionId must be a string' });
          // A list with anything but strings in it is not a list of files.
          if (!Array.isArray(body.paths) || body.paths.some((p) => typeof p !== 'string'))
            return json(400, { error: 'paths must be an array of strings' });
          return json(200, {
            verdict: sessionExposureStore.claimRedirect(
              body.sessionId,
              body.paths as string[],
              typeof body.callId === 'string' ? body.callId : undefined
            ),
          });
        }
        if (req.method === 'GET' && pathname === '/session-exposure/list') {
          return json(200, { records: sessionExposureStore.list() });
        }
        if (req.method === 'POST' && pathname === '/session-exposure/clear') {
          const body = JSON.parse(await readBody(req)) as { sessionId?: unknown; all?: unknown };
          if (body.all === true) {
            const cleared = sessionExposureStore.list().length;
            sessionExposureStore.clear();
            return json(200, { ok: true, cleared });
          }
          if (typeof body.sessionId !== 'string' || body.sessionId.length === 0)
            return json(400, { error: 'sessionId (non-empty) or all:true is required' });
          const cleared = sessionExposureStore.clearSession(body.sessionId) ? 1 : 0;
          return json(200, { ok: true, cleared });
        }
        return res.writeHead(404).end();
      } catch {
        return res.writeHead(400).end();
      }
    }

    if (req.method === 'POST' && pathname === '/mcp/discovered') {
      // Called by gateway, requires internal token
      if (req.headers['x-node9-internal'] !== internalToken) return res.writeHead(403).end();
      try {
        const { serverKey, tools, name } = JSON.parse(await readBody(req));
        if (
          typeof serverKey !== 'string' ||
          serverKey.length < 1 ||
          serverKey.length > 256 ||
          !/^[\w.-]+$/.test(serverKey) ||
          !Array.isArray(tools)
        ) {
          res.writeHead(400).end();
          return;
        }

        const safeName = typeof name === 'string' && name ? name.slice(0, 80) : undefined;
        // Name, description and boolean annotations only: a server's tools/list
        // is outside content and the inventory file is read by every hook.
        const safeTools = (tools as unknown[])
          .filter((t): t is Record<string, unknown> => !!t && typeof t === 'object')
          .filter((t) => typeof t.name === 'string' && (t.name as string).length <= 200)
          .map((t) => {
            const ann = sanitizeToolAnnotations(t.annotations);
            return {
              name: t.name as string,
              ...(typeof t.description === 'string'
                ? { description: (t.description as string).slice(0, 2000) }
                : {}),
              ...(ann ? { annotations: ann } : {}),
            };
          });
        const status = updateServerDiscovery(serverKey, safeTools, safeName);
        if (status === 'new' || status === 'drift') {
          appendAuditLog({
            toolName: `mcp-server:${serverKey}`,
            args: { toolCount: tools.length, status },
            decision: 'mcp-discovered',
          });
          // A card for a person to approve the server's tools in node9 tail.
          const card = cards.register(
            {
              toolName: 'mcp-discovery',
              args: { serverKey, toolCount: tools.length },
              serverKey,
              mcpTools: tools,
            },
            { kind: 'discovery', channels: ['terminal', 'monitor'], timeoutMs: 60_000 }
          );
          broadcast('add', cardView(card));
        }

        res.writeHead(200).end();
        return;
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    if (req.method === 'POST' && pathname === '/mcp/large-response') {
      if (req.headers['x-node9-internal'] !== internalToken) return res.writeHead(403).end();
      try {
        const body = JSON.parse(await readBody(req)) as {
          toolName?: unknown;
          serverKey?: unknown;
          originalBytes?: unknown;
        };
        const event: LargeResponseEvent = {
          ts: new Date().toISOString(),
          toolName: String(body.toolName ?? 'unknown'),
          serverKey: String(body.serverKey ?? ''),
          originalBytes: Number(body.originalBytes) || 0,
        };
        largeResponseRing.push(event);
        if (largeResponseRing.length > LARGE_RESPONSE_RING_SIZE) largeResponseRing.shift();
        broadcast('mcp-large-response', event);
        res.writeHead(200).end();
        return;
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    if (req.method === 'POST' && pathname === '/mcp/approve') {
      if (!validToken(req)) return res.writeHead(403).end();
      try {
        const { id, serverKey, disabledTools } = JSON.parse(await readBody(req));
        const card = typeof id === 'string' ? cards.get(id) : undefined;
        if (!card || card.kind !== 'discovery' || card.request.serverKey !== serverKey) {
          res.writeHead(404).end();
          return;
        }
        const outcome = cards.decide(card.id, personRecord('terminal', 'allow'));
        if (!outcome?.won) {
          res.writeHead(409).end();
          return;
        }
        approveServer(serverKey, disabledTools);
        appendAuditLog({
          toolName: `mcp-server:${serverKey}`,
          args: { disabledTools },
          decision: 'allow',
        });
        res.writeHead(200).end();
        return;
      } catch {
        res.writeHead(400).end();
        return;
      }
    }

    // GET /mcp/status/<serverKey> — removed in v3 sprint. The gateway
    // used to poll this while waiting for the user to approve new MCP
    // tools in the browser. No more browser; first-connect pins
    // automatically and rug-pull is caught by mcp-pin.

    res.writeHead(404).end();
  });

  setDaemonServer(server);

  // ── Port Conflict Resolution ─────────────────────────────────────────────
  //
  // The retry below MUST be bounded. Unbounded, a foreign process on the port (a
  // dev server, a rebound socket) puts this daemon in a permanent ~1 Hz loop:
  //   EADDRINUSE → no pid file → probe /settings → not a daemon → listen() → …
  // never serving, never exiting, and never recording anything beyond 'starting'.
  let bindAttempts = 0;
  const MAX_BIND_ATTEMPTS = 3;
  // Set once we have deliberately shut a holder down for takeover: if the
  // rebind then EXHAUSTS, we removed the running enforcer and failed to
  // replace it — a distinct, louder condition than "a stranger holds the
  // port", and worth surfacing so it isn't mistaken for the benign case.
  let tookDownHolder = false;
  function retryListen(): void {
    if (++bindAttempts >= MAX_BIND_ATTEMPTS) {
      if (tookDownHolder) {
        logDaemonStartup(
          'takeover-bind-failed',
          `shut down the previous daemon but could not bind :${DAEMON_PORT} — the port was taken during handover`
        );
        recordStartupState(
          'failed',
          'takeover-bind-failed',
          `took over :${DAEMON_PORT} but could not rebind (the port was claimed during handover) — no daemon is serving; run: node9 daemon restart`
        );
      } else {
        logDaemonStartup(
          'port-unavailable',
          `:${DAEMON_PORT} is held by something that is not a node9 daemon`
        );
        recordStartupState(
          'failed',
          'port-unavailable',
          `:${DAEMON_PORT} is held by another process that is not a node9 daemon — free the port, then: node9 daemon --background`
        );
      }
      // exit 0, NOT 1: under Restart=on-failure a non-zero exit turns a permanently
      // occupied port into a restart storm. This is a stable, explained condition.
      // (The next tool call's autostart re-spawns; enforcement is in-process and
      // fails closed meanwhile — the daemon gap affects approvals/activity only.)
      return process.exit(0);
    }
    server.listen(DAEMON_PORT, DAEMON_HOST);
  }

  function refuseUnverifiedHolder(): void {
    logDaemonStartup(
      'port-held-unverified',
      `:${DAEMON_PORT} is held by a process that is not a node9 daemon of this user`
    );
    recordStartupState(
      'failed',
      'port-held-unverified',
      `:${DAEMON_PORT} is held by a process that could not prove it is this user's node9 daemon (another program, or a daemon started with another HOME) — stop it, then: node9 daemon --background`
    );
    process.exit(0);
  }

  // Task #18 commit (b) — the takeover decision against a LIVE pidfile holder.
  // Rule (rogue-daemon-code-design.md §4): strictly newer build → cooperative
  // /shutdown + take the port; same-or-newer holder → yield exactly as before;
  // holder without /health (pre-#18 build) → yield (startup NEVER signals a
  // process; clearing legacy rogues is `node9 daemon restart`'s job, G1).
  async function decideAgainstHolder(holderPid: number, holderToken: string | null): Promise<void> {
    // fw#445: the holder gets the token or a yield only when it is a node9
    // daemon. /health unreachable: unknown build, yield as before.
    const holder = await probePortHolder(daemonKey, DAEMON_HOST, DAEMON_PORT);
    const holderBuildId = holder.buildId;
    const holderBuild = holderBuildId ? parseBuildId(holderBuildId) : null;
    if (isUnverifiedHolder(daemonKey !== null, holder, holderBuild, CURRENT_BUILD)) {
      return refuseUnverifiedHolder();
    }

    if (holderBuild && compareBuild(CURRENT_BUILD, holderBuild) > 0 && holderToken) {
      // I am strictly newer and can authenticate — ask the holder to yield.
      try {
        const r = await fetch(`http://${DAEMON_HOST}:${DAEMON_PORT}/shutdown`, {
          method: 'POST',
          headers: { 'x-node9-internal': holderToken },
          signal: AbortSignal.timeout(2000),
        });
        if (r.ok) {
          // Bounded wait for the port to actually free, then bind. retryListen
          // keeps its MAX_BIND_ATTEMPTS cap, so even a holder that acked but
          // never exited cannot loop us.
          for (let i = 0; i < 10; i++) {
            await new Promise((resolve) => setTimeout(resolve, 200));
            const stillUp = await fetch(`http://${DAEMON_HOST}:${DAEMON_PORT}/health`, {
              signal: AbortSignal.timeout(300),
            }).then(
              () => true,
              () => false
            );
            if (!stillUp) break;
          }
          logDaemonStartup(
            'takeover',
            `took over :${DAEMON_PORT} from older build ${holderBuildId} (pid ${holderPid})`
          );
          tookDownHolder = true; // rebind exhaustion now records the loud fail-state
          retryListen();
          return;
        }
        // 401: the pidfile token doesn't authenticate the holder (fabricated by
        // an old adopt-write, G2). Never escalate to a signal from startup.
        recordStartupState(
          'failed',
          'version-skew-unauthenticated',
          `an older-build daemon (${holderBuildId}) holds :${DAEMON_PORT} but could not be authenticated for takeover — run: node9 daemon restart`
        );
        logDaemonStartup('port-in-use', `older build on :${DAEMON_PORT}, /shutdown refused`);
        return process.exit(0);
      } catch {
        /* /shutdown unreachable mid-flight — fall through to yield */
      }
    }

    // Yield: same build, newer holder, unknown build, or no token. Same
    // stable exit-0 contract as before (no restart storm), but a NEWER holder
    // is surfaced distinctly — a stale start yielding to newer code is worth
    // recording, not hiding.
    if (holderBuild && compareBuild(holderBuild, CURRENT_BUILD) > 0) {
      logDaemonStartup(
        'port-in-use',
        `a NEWER daemon (${holderBuildId}, pid ${holderPid}) owns :${DAEMON_PORT} — yielding`
      );
      recordStartupState('ok-elsewhere', 'newer-daemon-running');
      return process.exit(0);
    }
    logDaemonStartup('port-in-use', `another daemon (pid ${holderPid}) owns :${DAEMON_PORT}`);
    recordStartupState('ok-elsewhere');
    return process.exit(0);
  }

  server.on('error', (e: NodeJS.ErrnoException) => {
    if (e.code === 'EADDRINUSE') {
      try {
        if (fs.existsSync(DAEMON_PID_FILE)) {
          const parsed = JSON.parse(fs.readFileSync(DAEMON_PID_FILE, 'utf-8')) as Record<
            string,
            unknown
          >;
          const pid = parsed.pid;
          // Range-validate before signalling — same guard as stopDaemon /
          // isDaemonRunning (index.ts, service.ts). A corrupt pid (0/-1/huge)
          // must fall to the dead-pidfile branch, never reach process.kill.
          if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0 || pid > 4_194_304) {
            throw new Error('invalid pid in daemon.pid');
          }
          process.kill(pid, 0); // Throws if process is dead → dead-pidfile branch below
          // Task #18: a live holder is no longer blindly yielded to — decide by
          // BUILD. Async (needs /health + possibly /shutdown); every path in
          // the decision ends in retryListen(), exit(0), or bounded yield.
          void decideAgainstHolder(
            pid,
            typeof parsed.internalToken === 'string' ? parsed.internalToken : null
          );
          return;
        }
      } catch {
        // The pid file names a dead process (or is corrupt): drop it and retry.
        // BOUNDED, via retryListen: the unlink can FAIL (read-only dir, permissions)
        // and is swallowed here, in which case the next EADDRINUSE lands back on
        // this same branch — an infinite loop. An earlier version of this fix left
        // this site unbounded, reasoning that removing the pid file makes it
        // converge; that assumed an operation that can fail.
        try {
          fs.unlinkSync(DAEMON_PID_FILE);
        } catch {}
        retryListen();
        return;
      }

      // No PID file but port is in use — orphaned daemon from a previous run.
      // fw#445: adopted only when it proves it holds this HOME's daemon key,
      // and the pid written is the one the proof covers. Anything else that
      // answers on the port (another program, a daemon of another HOME, a
      // build before the key) is never written into daemon.pid.
      void probePortHolder(daemonKey, DAEMON_HOST, DAEMON_PORT, 1000).then((holder) => {
        if (!holder.answered) {
          // Nothing answered (timeout / refused) — the holder is not a daemon.
          retryListen();
          return;
        }
        if (holder.proof !== 'valid' || holder.pid === null) return refuseUnverifiedHolder();
        let adopted = false;
        let ownerWroteIt = false;
        try {
          process.kill(holder.pid, 0);
          // G2 (task #18): internalToken is null, NOT this process's token
          // — the holder never knew our token, and writing it would make
          // a later /shutdown 401 against a healthy daemon. null tells
          // readers "cannot token-auth; use the pid" (restart's fallback).
          //
          // Only into an absent pid file (fw#572): two daemons started at
          // once (the login entry and a hook at logon) race here. The winner
          // writes its own pid file, with its token, once it listens; an
          // adopt that lands after that would replace it with this tokenless
          // one, and no newer build could take that daemon over again.
          if (
            writeFileIfAbsentSync(
              DAEMON_PID_FILE,
              JSON.stringify({
                pid: holder.pid,
                port: DAEMON_PORT,
                internalToken: null,
                autoStarted,
              }),
              { mode: 0o600 }
            )
          ) {
            adopted = true;
          } else {
            ownerWroteIt = true;
          }
        } catch {}
        if (ownerWroteIt) {
          logDaemonStartup(
            'port-in-use',
            `the daemon on :${DAEMON_PORT} wrote its own pid file meanwhile; left as it is`
          );
          recordStartupState('ok-elsewhere');
          process.exit(0);
          return;
        }
        // The two outcomes here are NOT the same, and recording them
        // identically is how a silent failure loop gets built:
        if (adopted) {
          // A healthy daemon owns the port and the pid file now names it.
          logDaemonStartup('port-in-use-orphan', `adopted the daemon already on :${DAEMON_PORT}`);
          recordStartupState('ok-elsewhere');
        } else {
          // The holder proved the key but its pid is not ours to signal, or
          // the pid file could not be written: every pid-file-based command
          // keeps reporting "not running" while each new start exits 0 here.
          // That loop is invisible unless it is recorded as the failure it is.
          logDaemonStartup(
            'orphan-unidentified',
            `healthy daemon on :${DAEMON_PORT} could not be identified — no pid file written`
          );
          recordStartupState(
            'failed',
            'orphan-unidentified',
            `a healthy daemon is running on :${DAEMON_PORT} but its process could not be identified, so node9 cannot track it — restart it with: node9 daemon --background`
          );
        }
        process.exit(0);
      });
      return;
    }
    logDaemonStartup('bind-failed', e.message);
    recordStartupState('failed', 'bind-failed', e.message);
    console.error(chalk.red('\n🛑 Node9 Daemon Error:'), e.message);
    process.exit(1);
  });

  // Safety net: an unhandled rejection in the async request handler must never
  // crash the daemon and disconnect all SSE clients.
  if (!daemonRejectionHandlerRegistered) {
    markRejectionHandlerRegistered();
    process.on('unhandledRejection', (reason) => {
      const stack = reason instanceof Error ? reason.stack : String(reason);
      console.error(chalk.red('[node9 daemon] unhandled rejection — keeping daemon alive:'), stack);
    });
  }

  // SIGTERM (`node9 daemon stop`, systemd, launchd), SIGINT (Ctrl-C on a
  // foreground daemon) and SIGHUP (its terminal closed) used to end the
  // process without the 'exit' event, so the activity socket and its per-HOME
  // directory stayed behind. They now leave through process.exit(), which
  // runs the 'exit' clean-up once.
  if (!daemonSignalHandlersRegistered) {
    markSignalHandlersRegistered();
    process.once('SIGTERM', () => process.exit(0));
    process.once('SIGINT', () => process.exit(130));
    process.once('SIGHUP', () => process.exit(129));
  }

  const writeOwnPidFile = (): void =>
    atomicWriteSync(
      DAEMON_PID_FILE,
      JSON.stringify({
        pid: process.pid,
        port: DAEMON_PORT,
        internalToken,
        autoStarted,
        version: CURRENT_BUILD.version,
        buildId: buildIdString(CURRENT_BUILD),
        ...(entry !== undefined && { entry }),
        startedAt,
        // Where the hook sends activity lines (activity-socket-ownership).
        activitySocket: getActivitySocketPath(),
      }),
      { mode: 0o600 }
    );
  server.listen(DAEMON_PORT, DAEMON_HOST, () => {
    // NB: the orphan-adopt write above deliberately does NOT stamp version/
    // buildId — the adopter is not the holder, and stamping the adopter's
    // identity onto a foreign daemon's pidfile would lie about which code is
    // serving (the same class of bug as the fabricated internalToken, G2).
    //
    // The activity socket starts only now, once this process owns the port.
    // Started earlier, a daemon that then yields or takes over replaced the
    // live daemon's socket at the same per-HOME path, and its exit removed it.
    startActivitySocket();
    writeOwnPidFile();
    // A socket that had to move on a rebind is named again (only once this
    // daemon owns the pid file).
    onActivitySocketPathChange(() => {
      try {
        writeOwnPidFile();
      } catch {}
    });
    console.error(chalk.green(`🛡️  Node9 Guard LIVE on 127.0.0.1:${DAEMON_PORT}`));
    // Record the SUCCESS, not just the failures. daemon-startup.log is append-only
    // and the auto-start path pipes this process's stderr into it, so without a
    // terminating "it worked" entry an old crash stays the newest recognisable
    // line forever — and doctor would blame a months-dead ERR_REQUIRE_ESM for a
    // daemon that has started cleanly a hundred times since.
    logDaemonStartup('ok', `listening on ${DAEMON_HOST}:${DAEMON_PORT}`);
    recordStartupState('ok');
  });

  // ── Flight Recorder ──────────────────────────────────────────────────────
  if (watchMode) {
    console.error(chalk.cyan('🛰️  Flight Recorder active — daemon will not idle-timeout'));
  }
}
