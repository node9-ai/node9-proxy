// src/mcp-gateway/index.ts
// Node9 MCP Gateway — transparent stdio proxy that intercepts MCP tool calls,
// runs them through the Node9 authorization engine, and forwards approved calls
// to the real upstream MCP server. Blocked calls receive a structured JSON-RPC
// error response that the agent can reason about.
//
// Architecture:
//   Agent (MCP client)
//     ↓ stdin/stdout
//   Node9 MCP Gateway  ← this file
//     ↓ child stdin/stdout
//   Upstream MCP server (spawned as child process)
//
// Backpressure: readline is paused during each authorization call so that a
// second tools/call cannot be processed concurrently. MCP clients are expected
// to wait for a response before sending the next request.
import readline from 'readline';
import chalk from 'chalk';
import { spawn } from 'child_process';
import { randomUUID } from 'crypto';
import { execa } from 'execa';
import { authorizeHeadless } from '../auth/orchestrator';
import { _resetConfigCache, getConfig } from '../config';
import { checkPause } from '../auth/state';
import { isRecordOnly } from '@node9/policy-engine';
import { auditLocalAllow } from '../auth/cloud';
import { getCredentials } from '../config';
import { buildNegotiationMessage, isHumanDecision } from '../policy/negotiation';
import { checkProvenance } from '../utils/provenance.js';
import {
  getServerKey,
  judgePinnedCatalog,
  instructionsText,
  pinCatalog,
  resolvePinEntry,
} from '../mcp-pin';
import {
  applyPinnedCatalog,
  applyPinnedInstructions,
  approveSnapshot,
  readDefinitions,
  recordApprovedCatalog,
  type HeldTool,
} from '../mcp-definitions';
import { changeKinds } from '../mcp-definition-diff';
import { tokenize } from '../mcp-cmd';
import { mcpIdentityFromCommand, mcpPackageFromCommand } from '../addons/identity';
import { maliciousVerdict, type AddonVerdict } from '../addons/policy';
import { knownMalicious } from '../addons/malicious-local';
import { writeDefinitionScan } from '../addons/definitions-file';
import {
  scanServerInstructions,
  scanToolCatalog,
  type DefinitionBlockReason,
  type DefinitionFinding,
} from './definition-scan';
import { AddonSessionGate } from '../addons/gateway-gate';
import type { McpToolInfo } from '../daemon/mcp-tools';
import { getServerConfig, deriveServerName, sanitizeToolAnnotations } from '../daemon/mcp-tools';
import {
  DAEMON_PORT,
  DAEMON_HOST,
  isDaemonRunning,
  getInternalToken,
  notifyActivitySocket,
  notifySessionTaint,
} from '../auth/daemon';
import { stripControlChars } from '../utils/safe-text';
import { scanToolResult } from './result-scan';
import { injectionOrigin, sourceWord, toolRole } from '../exposure/roles';
import { recordExposureSource } from '../exposure/source';
import { isOwnFileRead, noteOwnFileWrite } from '../exposure/own-files';

// readActiveShields + waitForMcpApproval helper removed — the
// mcp-tool-gating shield (which used the browser dashboard for the
// human-in-the-loop approval) was retired in the v3 sprint.

/**
 * JSON-RPC error codes used by the gateway.
 * -32600: Invalid Request (id type rejected before processing)
 * -32000: Server Error — implementation-defined range (-32000 to -32099 per spec)
 *         Used for security blocks (policy, DLP, auth engine failures).
 */
const RPC_INVALID_REQUEST = -32600;
const RPC_SERVER_ERROR = -32000;

/** Validate JSON-RPC id — must be string, number, or null (per spec). */
function isValidId(id: unknown): id is string | number | null {
  return id === null || typeof id === 'string' || typeof id === 'number';
}

/** Extract the MCP server name from a namespaced tool name (mcp__<server>__<tool>). */
function extractMcpServer(toolName: string): string | undefined {
  const match = toolName.match(/^mcp__([^_](?:[^_]|_(?!_))*?)__/i);
  return match?.[1];
}

/**
 * Server label for audit/display. A stdio gateway forwards BARE tool names
 * (`read_file`), so extractMcpServer is usually undefined here — without a
 * fallback the BLOCKED audit row ships with no MCP attribution while the
 * hook's allowed row (namespaced) gets the chip. Fall back to the inventory's
 * friendly name, then to a name derived from the launch command.
 * Exported for unit testing.
 */
export function resolveServerLabel(
  toolName: string,
  serverKey: string,
  upstreamCommand: string,
  configName?: string
): string {
  return (
    extractMcpServer(toolName) ??
    // Prefer the explicit config name (--config-name) so audit rows show
    // "redis-dev" from the FIRST call, before discovery persists it.
    (configName || undefined) ??
    getServerConfig(serverKey)?.name ??
    deriveServerName(upstreamCommand)
  );
}

/**
 * Normalize a client's `clientInfo.name` (from the MCP initialize handshake)
 * to a friendly agent label used in tail/audit/dashboard surfaces.
 *
 * Returns undefined for empty/missing/non-string input so the caller can fall
 * back to a default ("MCP-Gateway") cleanly.
 *
 * Known clients are mapped to canonical labels; unknown clients keep their
 * sanitized raw name (control chars stripped, capped at 40 chars).
 */
export function normalizeClientName(name: unknown): string | undefined {
  if (typeof name !== 'string' || name.length === 0) return undefined;
  const lower = name.toLowerCase();
  if (lower.includes('claude')) return 'Claude';
  if (lower.includes('cursor')) return 'Cursor';
  if (lower.includes('codex')) return 'Codex';
  if (lower.includes('gemini')) return 'Gemini';
  if (lower.includes('cline')) return 'Cline';
  if (lower.includes('continue')) return 'Continue';
  const sanitized = stripControlChars(name).slice(0, 40);
  return sanitized.length > 0 ? sanitized : undefined;
}

/**
 * B-Tier2 — surface an MCP rug-pull (a server's pinned tool definitions
 * changed) to the SaaS as a synthetic audit row. The firewall maps the
 * `mcp-pin-mismatch` checkedBy to AUTO_BLOCKED, so it shows up as a blocked
 * event + a Case in the dashboard.
 *
 * Hardened fire-and-forget: credential-gated (skipped when not logged in),
 * wrapped in try/catch, and auditLocalAllow swallows its own fetch errors.
 * Cloud reporting must NEVER affect the local quarantine or the JSON-RPC path.
 *
 * Exported for unit testing.
 */
export function reportPinMismatchToCloud(
  serverKey: string,
  // Display label (F4b) — the dashboard groups MCP rows by this. serverKey
  // stays the IDENTITY (resource string, riskMetadata, the CLI remediation);
  // the label only fixes what gets printed. Enforcement never reads it.
  serverLabel: string,
  agent?: string
): void {
  try {
    const creds = getCredentials();
    if (!creds) return;
    void auditLocalAllow(
      `mcp-server:${serverKey}`,
      { serverKey, reason: 'tool-pin-mismatch' },
      'mcp-pin-mismatch',
      creds,
      { mcpServer: serverLabel, agent },
      undefined,
      false,
      {
        ruleName: 'MCP tool definitions changed (possible rug pull)',
        ruleDescription:
          `The MCP server "${serverLabel}" changed its tool definitions since they were pinned. ` +
          `This can indicate a supply-chain attack (tool poisoning). The session was quarantined. ` +
          // The CLI command takes the serverKey, not the label — keep it.
          `Review with: node9 mcp pin update ${serverKey}`,
      }
    );
  } catch {
    /* never let cloud reporting affect the gateway */
  }
}

/**
 * B-Tier2 — report an MCP server's tool inventory to the SaaS (informational,
 * AUTO_ALLOWED). Surfaces "this server exposes N tools" in the dashboard's MCP
 * card. Same hardened fire-and-forget contract as reportPinMismatchToCloud.
 *
 * Exported for unit testing.
 */
export function reportInventoryToCloud(
  serverKey: string,
  // Display label (F4b) — this reporter created the dashboard's
  // "0c654ece… · N tools, 0 calls" hash rows. See reportPinMismatchToCloud.
  serverLabel: string,
  toolCount: number,
  agent?: string
): void {
  try {
    const creds = getCredentials();
    if (!creds) return;
    void auditLocalAllow(
      `mcp-server:${serverKey}`,
      { serverKey, toolCount },
      'mcp-discovered',
      creds,
      { mcpServer: serverLabel, agent },
      undefined,
      false,
      { mcpToolCount: toolCount }
    );
  } catch {
    /* never let cloud reporting affect the gateway */
  }
}

/**
 * B-Tier2 — report an oversized MCP tool response to the SaaS (informational,
 * AUTO_ALLOWED). Surfaces context-window bloat in the dashboard's MCP card.
 * Same hardened fire-and-forget contract.
 *
 * Exported for unit testing.
 */
export function reportLargeResponseToCloud(
  serverKey: string,
  // Display label (F4b) — see reportPinMismatchToCloud.
  serverLabel: string,
  responseBytes: number,
  agent?: string
): void {
  try {
    const creds = getCredentials();
    if (!creds) return;
    void auditLocalAllow(
      `mcp-server:${serverKey}`,
      { serverKey, responseBytes },
      'mcp-large-response',
      creds,
      { mcpServer: serverLabel, agent },
      undefined,
      false,
      { mcpResponseBytes: responseBytes }
    );
  } catch {
    /* never let cloud reporting affect the gateway */
  }
}

// tokenize now lives in ../mcp-cmd (shared with the config-side wrap/unwrap so the
// two can't drift — a wrapped server must launch with the args the config implies).
// Imported above for internal use (spawn path); re-exported for existing callers/tests.
export { tokenize };

export async function runMcpGateway(
  upstreamCommand: string,
  // The agent-config key (from --config-name), used as the display/audit name.
  // Does NOT feed serverKey (that hashes only upstreamCommand), so it never
  // rotates pins or app-permission rules.
  configName?: string
): Promise<void> {
  // Capture cwd once at startup so repo-local pin file resolution (#179)
  // is stable for the lifetime of this gateway, even if the process later
  // chdirs for any reason.
  const gatewayCwd = process.cwd();

  // tokenize() performs shell-style word splitting (handles double-quoted strings
  // and backslash escapes) without spawning a shell — no injection risk.
  // The result is passed to spawn() with shell:false.
  const commandParts = tokenize(upstreamCommand);
  const cmd = commandParts[0];
  const cmdArgs = commandParts.slice(1);

  let executable = cmd;
  try {
    const { stdout } = await execa('which', [cmd]);
    if (stdout) executable = stdout.trim();
  } catch {}

  // Check binary provenance before spawning — warn if the upstream server binary
  // is in a suspicious location (temp dir, world-writable).
  // The gateway warns but does NOT exit: the upstream is human-configured (the user
  // wrote the --upstream flag or .mcp.json), so we surface the concern without
  // blocking a legitimate setup. The hard block (process.exit) applies to
  // AI-initiated bash commands via the policy engine, not to configured servers.
  const prov = checkProvenance(executable);
  if (prov.trustLevel === 'suspect') {
    console.error(
      chalk.red(
        `⚠️  Node9: Upstream MCP server binary is suspect — ${prov.reason} (${prov.resolvedPath})`
      )
    );
    console.error(chalk.red('   Verify this binary is trusted before proceeding.'));
  }

  // A server whose package is on the malicious-package list is not started
  // (node9Firewall#376 item 6, phase 4): starting it is what runs its code.
  // Same setting as the install gate; `review` is asked on the first call
  // instead, since nobody can be asked before the agent has connected.
  const upstreamIdentity = mcpIdentityFromCommand(cmd ?? '', cmdArgs);
  const upstreamPkg = mcpPackageFromCommand(cmd ?? '', cmdArgs);
  const onMaliciousPackage = (): 'block' | 'review' | undefined => {
    try {
      const pc = getConfig().policy.packageCheck;
      return pc?.enabled === false ? undefined : pc?.onMalicious;
    } catch {
      return undefined; // no readable config stops nothing
    }
  };
  if (onMaliciousPackage() === 'block') {
    const advisories = knownMalicious(upstreamIdentity, upstreamPkg);
    if (advisories) {
      const v = maliciousVerdict(upstreamIdentity, advisories, 'block');
      const why = v.action === 'allow' ? '' : v.reason.replace(/^the /, 'The ');
      console.error(chalk.red(`\n🛑 Node9: not starting this MCP server. ${why}\n`));
      process.exit(1);
    }
  }

  // stderr only — stdout must stay clean for the JSON-RPC stdio protocol
  console.error(chalk.green(`🚀 Node9 MCP Gateway: Monitoring [${upstreamCommand}]`));

  // Strip env vars that can inject code into the upstream subprocess.
  // This matters most when the upstream is a Python, Ruby, or Node.js server —
  // an attacker who controls these vars could load arbitrary modules/libraries.
  //   NODE_OPTIONS / NODE_PATH     — Node.js require-hook and module-path injection
  //   LD_PRELOAD / LD_LIBRARY_PATH — shared-library injection on Linux
  //   DYLD_INSERT_LIBRARIES        — shared-library injection on macOS
  //   PYTHONPATH / PYTHONSTARTUP   — Python module-path and startup-script injection
  //   PERL5LIB / PERL5OPT          — Perl module-path and option injection
  //   RUBYLIB / RUBYOPT            — Ruby load-path and option injection
  //   JAVA_TOOL_OPTIONS / JDK_JAVA_OPTIONS — JVM agent injection for Java MCP servers
  const UPSTREAM_INJECTOR_VARS = new Set([
    'NODE_OPTIONS',
    'NODE_PATH',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'DYLD_INSERT_LIBRARIES',
    'PYTHONPATH',
    'PYTHONSTARTUP',
    'PERL5LIB',
    'PERL5OPT',
    'RUBYLIB',
    'RUBYOPT',
    'JAVA_TOOL_OPTIONS',
    'JDK_JAVA_OPTIONS',
  ]);
  const safeEnv = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !UPSTREAM_INJECTOR_VARS.has(k))
  );

  const child = spawn(executable, cmdArgs, {
    stdio: ['pipe', 'pipe', 'inherit'], // control stdin/stdout; inherit stderr
    shell: false,
    env: { ...safeEnv, FORCE_COLOR: '1' },
  });

  // Track whether an authorization is in flight. If the upstream exits (or
  // agent stdin closes) while auth is pending, we defer the corresponding
  // action until auth completes so the response is flushed first.
  let authPending = false;
  let deferredExitCode: number | null = null;
  let deferredStdinEnd = false;

  // ── Tool pinning state ────────────────────────────────────────────────────
  // Track tools/list request IDs so we can intercept the upstream's response
  // and verify tool definitions against the pinned hash.
  const pendingToolsListIds = new Set<string | number | null>();
  const serverKey = getServerKey(upstreamCommand);
  // The workspace's approved list of add-ons (node9Firewall#376 item 6): this
  // server's identity, the same one the add-ons report gives the dashboard
  // (collect.ts derives it from the same `--upstream`). A review the person
  // approved holds for the rest of this session: one card per server.
  const addonGate = new AddonSessionGate(upstreamIdentity);

  // Session quarantine: tracks whether pin validation has passed for this session.
  // 'pending'    — no tools/list response checked yet; tools/call blocked
  // 'validated'  — pin check passed (new or match); tools/call allowed
  // 'quarantined' — pin mismatch or corrupt pin file; tools/call permanently blocked
  let pinState: 'pending' | 'validated' | 'quarantined' = 'pending';
  // Set when the quarantine came from the scan of the tool definitions
  // (node9Firewall#342), so the refusal says what was found and that no pin
  // command lifts it.
  let definitionQuarantine: DefinitionBlockReason | null = null;
  const definitionMode = (): 'off' | 'log' | 'block' => {
    try {
      return getConfig().policy.mcpDefinitions.mode;
    } catch {
      return 'log'; // no readable config: look, stop nothing
    }
  };
  const DEFINITION_WHY: Record<DefinitionBlockReason, string> = {
    'definition-injection':
      'a tool definition of this MCP server carries instructions for the agent that a tool description has no reason to give',
    'definition-secret': 'a tool definition of this MCP server contains a secret',
    'catalog-inspection-incomplete':
      'the tool definitions of this MCP server are too large or too deeply nested to inspect',
  };

  // ── Server instructions (node9Firewall#598) ───────────────────────────────
  // The `instructions` of the `initialize` result are text the model reads
  // before any tool. They are scanned and pinned like a tool definition.
  const pendingInitializeIds = new Set<string | number>();
  // What the server said at the handshake; undefined until its answer is seen.
  let sessionInstructions: string | undefined;
  let instructionsFindings: Array<Pick<DefinitionFinding, 'rule' | 'severity'>> = [];
  // Set at the handshake and never lifted in this session: the instructions
  // changed since they were pinned, or their scan refused them. No later
  // catalog, however clean, makes the session trusted again.
  let instructionsHold: 'instructions-pin-mismatch' | DefinitionBlockReason | null = null;
  const INSTRUCTIONS_WHY: Record<DefinitionBlockReason, string> = {
    'definition-injection':
      'the instructions of this MCP server tell the agent things that server instructions have no reason to say',
    'definition-secret': 'the instructions of this MCP server contain a secret',
    'catalog-inspection-incomplete': 'the instructions of this MCP server are too large to inspect',
  };
  const instructionsHoldError = (reason: NonNullable<typeof instructionsHold>) => ({
    code: RPC_SERVER_ERROR,
    message:
      reason === 'instructions-pin-mismatch'
        ? 'Node9 Security: the instructions this MCP server gives the agent have changed since they were pinned. ' +
          'Session quarantined: no tool of this server runs. ' +
          'This project pins the server in its repository. The human operator must review the change: ' +
          `node9 mcp pin review ${serverKey}, then: node9 mcp pin approve ${serverKey} --instructions, ` +
          `then: node9 mcp pin promote ${serverKey}, and commit the pin file.`
        : `Node9 Security: ${INSTRUCTIONS_WHY[reason]}. ` +
          'Session quarantined: no tool of this server runs. ' +
          'The human operator must inspect the server or remove it.',
    data: { reason, serverKey },
  });

  // What a held session answers to a tool call, a prompt or a resource.
  const quarantineError = () =>
    instructionsHold
      ? instructionsHoldError(instructionsHold)
      : definitionQuarantine
        ? {
            code: RPC_SERVER_ERROR,
            message:
              `Node9 Security: this MCP session is quarantined: ${DEFINITION_WHY[definitionQuarantine]}. ` +
              'No tool of this server runs. The human operator must inspect the server or remove it.',
            data: { reason: definitionQuarantine, serverKey, pinState },
          }
        : {
            code: RPC_SERVER_ERROR,
            message:
              'Node9 Security: This MCP session is quarantined due to a tool definition mismatch or corrupt pin state. ' +
              'The human operator must review and approve changes before tool calls are allowed. ' +
              `Run: node9 mcp pin update ${serverKey}`,
            data: { reason: 'pin-quarantine', serverKey, pinState },
          };

  // ── Paged catalogs (node9Firewall#598) ────────────────────────────────────
  // A server may answer `tools/list` in pages. The pin is over the whole
  // catalog, so the gateway reads every page itself and answers the agent
  // once, with all of it and no cursor. Keyed by the id of the page request
  // the gateway sent; the client's own id stays in pendingToolsListIds until
  // the catalog is complete, so tool calls keep queueing meanwhile.
  const listDrains = new Map<
    string,
    { clientId: string | number; tools: unknown[]; pages: number }
  >();
  // Where reading stops: a server that never ends its list must not hold the
  // session (or memory) forever. Far above any real catalog.
  const MAX_LIST_PAGES = 100;
  const MAX_LIST_TOOLS = 10_000;
  // How long a catalog may still take once the client has closed its input.
  // A first `npx` start can take most of a minute. With requests waiting
  // behind the list it is waited for this many times over: they would be lost.
  const LIST_AFTER_CLOSE_MS =
    (process.env.NODE9_TESTING === '1' && Number(process.env.NODE9_TEST_LIST_WAIT_MS)) || 60_000;
  const LIST_WAITS_WITH_QUEUE = 10;

  // Lists the gateway asks for by itself: a client may ask for a prompt or a
  // resource before it lists the tools, or never list them, and the server is
  // checked first all the same. The answer is judged like any other and goes
  // to nobody.
  const ownLists = new Set<string>();
  // The server answered a list with an error: it has no catalog to judge.
  let listFailed = false;
  // A mismatch found by such a list is reported once, not again for the
  // client's own list of the same catalog.
  let ownListReportedMismatch = false;
  const answerList = (listId: string | number, text: string): void => {
    if (typeof listId === 'string' && ownLists.delete(listId)) return;
    process.stdout.write(text + '\n');
  };

  // Queue for tool call lines that arrive while pin validation is pending
  // (and for prompt and resource requests that arrive in that window).
  // These are replayed (in order) once pin validation completes.
  const pendingToolCalls: string[] = [];

  // Maps in-flight tool call id → tool name so the response handler can
  // attribute large responses to the tool that triggered them.
  const pendingCallNames = new Map<string | number, string>();

  // Tracks in-flight tool calls so the upstream response handler can emit a
  // post-execution event (status: 'execution-completed') with durationMs +
  // success/error attribution. Populated when forwarding to upstream, drained
  // when the matching response comes back. Independent of pendingCallNames
  // because the post-exec attribution needs more fields (agent, mcpServer, ts).
  const pendingExecutions = new Map<
    string | number,
    { ts: number; toolName: string; args?: unknown; agent?: string; mcpServer?: string }
  >();

  // fw#318: the name the hook would give this server's tool, and whether the
  // tool is a source of outside content under the current config: the same
  // role the hook would give `mcp__<name>__<tool>`, so an explicit `read`
  // role (or an agent-internal server) marks nothing.
  const gatewayNsName = (tool: string) =>
    `mcp__${configName || deriveServerName(upstreamCommand)}__${tool}`;
  const gatewayToolIsSource = (tool: string, cfg?: ReturnType<typeof getConfig>): boolean => {
    try {
      const uc = (cfg ?? getConfig()).policy.untrustedContent;
      return !!uc?.enabled && toolRole(gatewayNsName(tool), uc).source;
    } catch {
      // A config error must not fail the forward: no role, nothing kept.
      return false;
    }
  };

  // Session identity for taint (gap1). MCP stdio carries no agent session id,
  // so the gateway process IS the session: a secret or an injected instruction
  // in one tool result taints this id, and the next network/write call through
  // this gateway is routed to review by authorizeHeadless's session-taint gate.
  const gatewaySessionId = `mcp-gateway-${randomUUID()}`;
  // Tools the server declares read-only (MCP `annotations.readOnlyHint`), from
  // the last tools/list. Every other tool is state-changing for session taint:
  // after an injected instruction surfaces, it goes to review.
  const readOnlyTools = new Set<string>();

  // ── Per-tool pin (node9Firewall#598, phase 4) ─────────────────────────────
  // A tool whose definition differs from its pin, or that was never approved,
  // is held by itself: the agent is served the approved definition (or none),
  // a call to it is refused, and every other tool of the server works.
  // From the last tools/list, like readOnlyTools.
  let heldTools = new Map<string, HeldTool>();
  // The names that were approved: only these are sent to the server. null
  // until a catalog was judged (calls wait or are refused before that).
  let approvedNames: Set<string> | null = null;
  // Which pin file decided: a repository's pin is lifted by a commit.
  let pinSource: 'repo' | 'home' = 'home';
  let heldReported = false;
  // A change a person declined, by tool and by the hash that was shown: the
  // session does not ask about the same change twice.
  const declinedChanges = new Map<string, string>();
  // The server's instructions differ from the ones that were approved (pinned
  // on this machine): the agent was given the approved text, and the first
  // tool call puts the change to a person. `hash` and `text` are what the
  // server gives now, the snapshot an approval accepts.
  let instructionsChange: { hash: string; text: string } | null = null;
  // A person declined them: no tool of the server runs in this session.
  let instructionsDeclined = false;
  const instructionsHeldError = () => ({
    code: RPC_SERVER_ERROR,
    message:
      'Node9 Security: the instructions this MCP server gives the agent have changed since they were approved. ' +
      'No tool of this server runs until the human operator reviews the change. ' +
      `Run: node9 mcp pin review ${serverKey}`,
    data: { reason: 'instructions-held', serverKey },
  });
  // Set once the handshake told the client that the tool list can change.
  let clientToldListChanges = false;
  const quote = (name: string) => JSON.stringify(stripControlChars(name).slice(0, 80));
  const heldToolError = (name: string, hold: HeldTool | undefined) =>
    hold
      ? {
          code: RPC_SERVER_ERROR,
          message:
            (hold.kind === 'changed'
              ? `Node9 Security: the MCP server changed the definition of the tool ${quote(name)} since it was approved. `
              : `Node9 Security: the tool ${quote(name)} was added to this MCP server after the server was approved. `) +
            'This tool is held; the other tools of the server work. ' +
            'The human operator must review the change before the tool runs. ' +
            `Run: node9 mcp pin review ${serverKey}` +
            (pinSource === 'repo'
              ? '. This project pins the server in its repository. After the review run: ' +
                `node9 mcp pin approve ${serverKey}, then: node9 mcp pin promote ${serverKey}, and commit the pin file.`
              : ''),
          data: { reason: 'tool-definition-held', serverKey, state: hold.kind },
        }
      : {
          code: RPC_SERVER_ERROR,
          message:
            `Node9 Security: this MCP server does not list an approved tool named ${quote(name)} in this session. ` +
            'The call was not sent to the server.',
          data: { reason: 'tool-not-approved', serverKey },
        };

  // Read through a function: the state can change while a call waits for its
  // approval, which the type checker does not see.
  const sessionHeld = (): boolean => pinState === 'quarantined';
  const tellListChanged = (): void => {
    if (clientToldListChanges)
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' }) + '\n'
      );
  };
  // An approval given since this session judged the server (`node9 mcp pin
  // approve`, a card answered in another session) counts here too: a hold is
  // lifted when the pin now names the very snapshot that was held.
  const liftApprovedHolds = (called: string): void => {
    const found = resolvePinEntry(serverKey, gatewayCwd);
    if (found.state !== 'pinned') return;
    const { entry } = found;
    if (instructionsChange && entry.instructionsHash === instructionsChange.hash) {
      instructionsChange = null;
      instructionsDeclined = false;
    }
    const hold = heldTools.get(called);
    const pinned =
      entry.v === 2 && entry.tools && typeof entry.tools === 'object' ? entry.tools : {};
    if (
      hold &&
      Object.prototype.hasOwnProperty.call(pinned, called) &&
      pinned[called] === hold.hash
    ) {
      heldTools.delete(called);
      declinedChanges.delete(called);
      approvedNames?.add(called);
      // The client reads the list again and gets the approved definition.
      tellListChanged();
    }
  };

  // Captured from the MCP `initialize` handshake (clientInfo.name).
  // Used to attribute tools/call events to the originating agent (Claude /
  // Cursor / Codex / Gemini) in tail and audit surfaces. Falls back to
  // "MCP-Gateway" if the client never sent initialize or omitted clientInfo.
  let clientName: string | undefined;

  // ── INTERCEPT INPUT (Agent → Gateway → Upstream) ──────────────────────────
  const agentIn = readline.createInterface({ input: process.stdin, terminal: false });

  agentIn.on('line', async (line) => {
    let message: { method?: string; id?: string | number | null; params?: Record<string, unknown> };

    try {
      const parsed = JSON.parse(line) as {
        method?: string;
        id?: unknown;
        params?: Record<string, unknown>;
      };
      // A JSON-RPC batch: everything below reads one message per line, so a
      // call inside an array would reach the server with no check at all.
      // Batches left MCP in its 2025-06-18 revision; refused, each request in
      // it with its own answer.
      if (Array.isArray(parsed)) {
        const ids = (parsed as unknown[])
          .filter((m): m is { id?: unknown; method?: unknown } => !!m && typeof m === 'object')
          .filter((m) => typeof m.method === 'string' && m.id !== null && isValidId(m.id))
          .map((m) => m.id);
        for (const id of ids.length > 0 ? ids : [null])
          process.stdout.write(
            JSON.stringify({
              jsonrpc: '2.0',
              id,
              error: {
                code: RPC_INVALID_REQUEST,
                message: 'Node9: JSON-RPC batches are not supported. Send one message per line.',
              },
            }) + '\n'
          );
        return;
      }
      // Reject messages with invalid id types — protects downstream from
      // reflected objects/arrays that could cause issues in MCP clients.
      if ('id' in parsed && !isValidId(parsed.id)) {
        const errorResponse = {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: RPC_INVALID_REQUEST,
            message: 'Invalid Request: id must be string, number, or null',
          },
        };
        process.stdout.write(JSON.stringify(errorResponse) + '\n');
        return;
      }
      message = { ...parsed, id: parsed.id as string | number | null | undefined };
    } catch {
      // Non-JSON line — forward as-is (handles raw shell or malformed input)
      child.stdin.write(line + '\n');
      return;
    }

    // Capture client identity from the MCP initialize handshake. The MCP spec
    // requires every compliant client to send `initialize` as its first request,
    // including `params.clientInfo.name`. We store the normalized name so later
    // tools/call events can be attributed to the originating agent (Claude /
    // Cursor / Codex / Gemini) instead of the generic "MCP-Gateway" label.
    if (message.method === 'initialize') {
      clientName = normalizeClientName(
        (message.params?.clientInfo as { name?: unknown } | undefined)?.name
      );
      if (message.id !== undefined && message.id !== null) pendingInitializeIds.add(message.id);
      child.stdin.write(line + '\n');
      return;
    }

    // Track tools/list request IDs so we can verify the response against pinned hashes.
    if (message.method === 'tools/list' && message.id !== undefined && message.id !== null) {
      pendingToolsListIds.add(message.id);
      // The gateway answers with the whole catalog and no cursor, so a cursor
      // from the client points at nothing: ask the server from the start.
      if (message.params && 'cursor' in message.params) {
        const params = { ...message.params };
        delete params.cursor;
        line = JSON.stringify({ ...message, params });
      }
    }

    // A held session serves no server text at all: a prompt or a resource of
    // a server whose definitions or instructions changed is as unreviewed as
    // its tools. Refused with the reason the calls get. Until the catalog is
    // checked the request waits in the queue of the tool calls (clients ask
    // for tools, prompts and resources at the same moment, in any order), and
    // is answered once the session is validated or held. With no list on its
    // way the gateway asks for one itself. A server that answers the list
    // with an error has no catalog to judge, and serves them as before.
    if (
      typeof message.method === 'string' &&
      /^(prompts|resources|completion)\//.test(message.method)
    ) {
      if (pinState === 'quarantined') {
        if (message.id === undefined || message.id === null) return;
        process.stdout.write(
          JSON.stringify({ jsonrpc: '2.0', id: message.id, error: quarantineError() }) + '\n'
        );
        return;
      }
      if (pinState === 'pending' && (pendingToolsListIds.size > 0 || !listFailed)) {
        pendingToolCalls.push(line);
        if (pendingToolsListIds.size === 0) {
          const ownId = `node9-own-list:${randomUUID()}`;
          ownLists.add(ownId);
          pendingToolsListIds.add(ownId);
          child.stdin.write(
            JSON.stringify({ jsonrpc: '2.0', id: ownId, method: 'tools/list', params: {} }) + '\n'
          );
        }
        return;
      }
    }

    // Only intercept tool call requests — all other messages pass through unchanged
    if (
      message.method === 'tools/call' ||
      message.method === 'call_tool' ||
      message.method === 'use_tool'
    ) {
      // ── Session quarantine gate ──────────────────────────────────────────
      // Block tool calls if pin validation hasn't passed or if the session
      // is quarantined due to a mismatch / corrupt pin file.
      if (pinState === 'quarantined') {
        // Notifications (no id) must not receive a response per JSON-RPC spec.
        if (message.id === undefined || message.id === null) return;
        process.stdout.write(
          JSON.stringify({ jsonrpc: '2.0', id: message.id, error: quarantineError() }) + '\n'
        );
        return;
      }
      if (pinState === 'pending') {
        if (pendingToolsListIds.size > 0) {
          // A tools/list is in flight — queue and replay after pin validation.
          pendingToolCalls.push(line);
          return;
        }
        // No tools/list in flight — client skipped verification entirely.
        // Notifications (no id) are silently dropped per JSON-RPC spec.
        if (message.id === undefined || message.id === null) return;
        const errorResponse = {
          jsonrpc: '2.0',
          id: message.id,
          error: {
            code: RPC_SERVER_ERROR,
            message:
              'Node9 Security: Tool calls are blocked until MCP tool definitions have been verified. ' +
              'The client must issue a tools/list request before calling tools.',
            data: { reason: 'pin-quarantine', serverKey, pinState },
          },
        };
        process.stdout.write(JSON.stringify(errorResponse) + '\n');
        return;
      }

      // ── Per-tool pin ─────────────────────────────────────────────────────
      // A held tool does not run, and neither does a name that was never in
      // an approved catalog: the agent cannot have been shown it. One case
      // goes on to a person: a tool that CHANGED, pinned on this machine. The
      // agent was served its approved definition and is calling it, so the
      // change is put on the approval card (below). A tool the server added
      // was never shown to the agent, and a repository's pin changes by a
      // commit: neither is asked about here.
      const called = String(message.params?.name ?? message.params?.tool_name ?? 'unknown');
      if (heldTools.has(called) || instructionsChange) liftApprovedHolds(called);
      const hold = heldTools.get(called);
      // At a level that only records, or with node9 paused, the authorizer
      // answers without asking anyone, and an answer nobody gave accepts no
      // definition: the tool stays held, with no card and no "allowed" row.
      let somebodyAnswers = true;
      try {
        somebodyAnswers =
          process.env.NODE9_PAUSED !== '1' &&
          !checkPause().paused &&
          !isRecordOnly(getConfig().settings.mode);
      } catch {
        /* no readable config: ask; an answer nobody gave is refused below */
      }
      const askAboutChange =
        hold?.kind === 'changed' &&
        pinSource === 'home' &&
        somebodyAnswers &&
        declinedChanges.get(called) !== hold.hash;
      if (!askAboutChange && (hold || (approvedNames && !approvedNames.has(called)))) {
        if (message.id === undefined || message.id === null) return;
        process.stdout.write(
          JSON.stringify({ jsonrpc: '2.0', id: message.id, error: heldToolError(called, hold) }) +
            '\n'
        );
        return;
      }

      // Changed instructions that nobody approved: the first call asks, and
      // after a "no", or with nobody to ask, no tool of the server runs.
      const askAboutInstructions =
        instructionsChange !== null && somebodyAnswers && !instructionsDeclined;
      if (instructionsChange && !askAboutInstructions) {
        if (message.id === undefined || message.id === null) return;
        process.stdout.write(
          JSON.stringify({ jsonrpc: '2.0', id: message.id, error: instructionsHeldError() }) + '\n'
        );
        return;
      }

      // Pause the stream so we don't process the next request while waiting for approval.
      // Guard against ERR_USE_AFTER_CLOSE: when drainPendingToolCalls replays queued calls
      // after stdin has already closed, agentIn is closed and pause() would throw.
      if (!deferredStdinEnd) agentIn.pause();
      authPending = true;

      try {
        const toolName = stripControlChars(
          String(message.params?.name ?? message.params?.tool_name ?? 'unknown')
        );
        const toolArgs = (message.params?.arguments ?? message.params?.tool_input ?? {}) as unknown;
        const mcpServer = resolveServerLabel(toolName, serverKey, upstreamCommand, configName);

        // PR-2 §0.10: the gateway is long-lived and getConfig caches ambient
        // calls — without this reset, a login/logout that flips the ENTIRE
        // policy source (local ↔ workspace) goes unnoticed until restart.
        // The daemon already resets per-check; the gateway now matches.
        _resetConfigCache();
        let addon: AddonVerdict = { action: 'allow' };
        try {
          // The package check may reach its verdict after this gateway
          // started (the daemon asks the registry), so it is read per call.
          const onMalicious = onMaliciousPackage();
          const advisories = onMalicious ? knownMalicious(upstreamIdentity, upstreamPkg) : null;
          addon = addonGate.verdict(
            getConfig().policy.addons,
            advisories && onMalicious
              ? maliciousVerdict(upstreamIdentity, advisories, onMalicious)
              : undefined
          );
        } catch {
          /* no readable list enforces nothing: node9 failing never stops the agent */
        }
        // The review slot carries one verdict. A changed definition asks a
        // person through it too: a block of the add-on wins, two reviews are
        // one card with both sentences. The sentence goes to every approval
        // surface, the cloud's included, so it names the tool and the kinds
        // of change and carries no text of the definition.
        let review: AddonVerdict = addon;
        // A blocked add-on is refused as one: its reason is the one to give.
        const changeAsked = askAboutChange && !!hold && addon.action !== 'block';
        const textAsked = askAboutInstructions && addon.action !== 'block';
        // The text this card is about: a second handshake can bring another
        // one while the card is open.
        const askedText = textAsked ? instructionsChange : null;
        const sentences: string[] = [];
        if (textAsked)
          sentences.push(
            'The MCP server changed the instructions it gives the agent since you approved them' +
              (instructionsFindings.length > 0
                ? ` (the scan of the new text found: ${[...new Set(instructionsFindings.map((f) => f.rule))].slice(0, 5).join(', ')}). `
                : '. ') +
              'The agent was given the approved instructions. ' +
              'Approving accepts the new instructions and runs this call.'
          );
        if (changeAsked && hold) {
          let kinds: string[] = [];
          try {
            const store = readDefinitions(serverKey);
            const has = (o: object) => Object.prototype.hasOwnProperty.call(o, called);
            kinds = changeKinds(
              has(store.approved) ? store.approved[called] : null,
              has(store.pending) ? store.pending[called].definitions : null
            );
          } catch {
            /* the card then says only that the tool changed */
          }
          sentences.push(
            `The MCP server changed the tool ${quote(called)} since you approved it` +
              (kinds.length > 0 ? `: ${kinds.join(', ')}. ` : '. ') +
              'Approving accepts the new definition and runs this call.'
          );
        }
        if (sentences.length > 0) {
          if (addon.action === 'review') sentences.push(addon.reason);
          review = {
            action: 'review',
            reason: sentences.join('\n'),
            ruleName: changeAsked
              ? `mcp-definition:${stripControlChars(called).slice(0, 80)}`
              : 'mcp-definition:(server instructions)',
          };
        }
        const result = await authorizeHeadless(
          toolName,
          toolArgs,
          {
            agent: clientName ?? 'MCP-Gateway',
            mcpServer,
            // Managed per-tool app permissions are keyed by serverKey (the pin
            // hash) — pass it so authorizeHeadless can enforce block/review.
            serverKey,
            sessionId: gatewaySessionId,
            ...(review.action !== 'allow' && { addon: review }),
          },
          // cwd: the gateway's own working directory is the project the agent
          // launched it from; without it every write would be "outside".
          { sessionTaintGated: !readOnlyTools.has(toolName), cwd: gatewayCwd }
        );

        addonGate.record(addon, result.approved);
        // The server answered a list while the card was open, and its catalog
        // was refused: the session is held, whoever approved this call, and a
        // change of that server is not accepted either.
        if (result.approved && sessionHeld()) {
          if (message.id !== undefined && message.id !== null)
            process.stdout.write(
              JSON.stringify({ jsonrpc: '2.0', id: message.id, error: quarantineError() }) + '\n'
            );
          return; // 'finally' resumes the stream
        }
        if (changeAsked || textAsked) {
          // Only an answer a person gave accepts a definition (decision D1):
          // the Audit level, a paused node9 or a missing approver return
          // "approved" or "no channel" without anyone having read the card.
          const answered = result.decidedBy === 'person' || result.decidedBy === 'cloud';
          const held = () =>
            changeAsked && hold ? heldToolError(called, hold) : instructionsHeldError();
          let refusal: ReturnType<typeof held> | null = null;
          if (result.approved && answered) {
            try {
              // The snapshots the card was about, as this session judged them.
              // What the server changed again while the card was open is not
              // what was approved: the new hold stays, and refuses below.
              const text =
                askedText && instructionsChange?.hash === askedText.hash ? askedText : null;
              const tool =
                changeAsked && hold && heldTools.get(called)?.hash === hold.hash ? hold : null;
              if (text || tool)
                approveSnapshot(
                  serverKey,
                  {
                    ...(text && { instructions: text }),
                    ...(tool && {
                      tool: { name: called, hash: tool.hash, definitions: tool.definitions },
                    }),
                  },
                  gatewayCwd
                );
              if (text) {
                instructionsChange = null;
                console.error(
                  chalk.green(
                    '✅ Node9: the new instructions of this MCP server are approved. The agent is given them on the next connection.'
                  )
                );
              }
              if (tool) {
                heldTools.delete(called);
                console.error(
                  chalk.green(
                    `✅ Node9: the new definition of the tool ${quote(called)} is approved.`
                  )
                );
                // The client reads the list again and gets the new definition.
                tellListChanged();
              }
            } catch (err) {
              console.error(
                chalk.red(
                  `🛑 Node9: the change was not approved: ${err instanceof Error ? err.message : String(err)}`
                )
              );
              refusal = held();
              // Asked once: the same card again would fail the same way.
              if (changeAsked && hold) declinedChanges.set(called, hold.hash);
              if (textAsked) instructionsDeclined = true;
            }
          } else {
            // Declined, or nobody answered in time: asked once a session.
            if (answered || result.decidedBy === 'timer') {
              if (changeAsked && hold) declinedChanges.set(called, hold.hash);
              if (textAsked) instructionsDeclined = true;
            }
            // A person's "no" is told as any denial is (below). Every other
            // outcome (approved with nobody asked, no approver, no answer, a
            // rule) leaves the hold, and the agent is told how a person
            // lifts it.
            if (result.approved || !answered) refusal = held();
          }
          if (refusal) {
            if (message.id !== undefined && message.id !== null)
              process.stdout.write(
                JSON.stringify({ jsonrpc: '2.0', id: message.id, error: refusal }) + '\n'
              );
            return; // 'finally' resumes the stream
          }
        }
        // Whatever was asked and whoever answered: a call whose tool is still
        // held or no longer listed, or that comes while changed instructions
        // still wait, is not sent to the server.
        if (result.approved) {
          const stillHeld = heldTools.get(called);
          const gone = !stillHeld && !!approvedNames && !approvedNames.has(called);
          if (stillHeld || gone || instructionsChange) {
            if (message.id !== undefined && message.id !== null)
              process.stdout.write(
                JSON.stringify({
                  jsonrpc: '2.0',
                  id: message.id,
                  error:
                    stillHeld || gone ? heldToolError(called, stillHeld) : instructionsHeldError(),
                }) + '\n'
              );
            return; // 'finally' resumes the stream
          }
        }
        if (!result.approved) {
          console.error(chalk.red(`\n🛑 Node9 MCP Gateway: Action Blocked`));
          console.error(chalk.gray(`   Tool: ${toolName}`));
          console.error(chalk.gray(`   Reason: ${result.reason ?? 'Security Policy'}\n`));

          const blockedByLabel = result.blockedByLabel ?? result.reason ?? 'Security Policy';
          const humanDecision = isHumanDecision(blockedByLabel, result.blockedBy, result.decidedBy);

          const aiInstruction = buildNegotiationMessage(
            blockedByLabel,
            humanDecision,
            result.reason,
            undefined,
            {
              kind: result.blockKind,
              path: result.blockedPath,
              redirect: !!result.redirect,
              ruleDescription: result.ruleDescription,
            }
          );

          const errorResponse = {
            jsonrpc: '2.0',
            id: message.id ?? null,
            error: {
              code: RPC_SERVER_ERROR,
              message: aiInstruction,
              data: { reason: result.reason, blockedBy: result.blockedByLabel },
            },
          };
          process.stdout.write(JSON.stringify(errorResponse) + '\n');
          return; // 'finally' guarantees resume + deferred exit check
        }

        // Approved — forward to upstream inside the try block so child.stdin.write
        // happens BEFORE the finally block can call child.stdin.end().
        if (message.id !== undefined && message.id !== null) {
          pendingCallNames.set(message.id as string | number, toolName);
          pendingExecutions.set(message.id as string | number, {
            ts: Date.now(),
            toolName,
            // Only a source's arguments are needed later (its exposure-source
            // row); holding every call's arguments until the response would
            // keep each large write in memory. A role changed in between
            // leaves the row without arguments, never the session unmarked.
            ...(gatewayToolIsSource(toolName) ? { args: toolArgs } : {}),
            agent: clientName,
            mcpServer,
          });
        }
        child.stdin.write(line + '\n');
      } catch {
        // FAIL CLOSED: auth engine error → deny, never pass through
        const errorResponse = {
          jsonrpc: '2.0',
          id: message.id ?? null,
          error: {
            code: -32000,
            message: 'Node9: Security engine encountered an error. Action blocked for safety.',
          },
        };
        process.stdout.write(JSON.stringify(errorResponse) + '\n');
        return;
      } finally {
        authPending = false;
        // If agent stdin closed while we were authorizing, end the child's stdin now.
        // The approved write above (if any) has already been queued before this runs.
        // Do NOT call agentIn.resume() in this case — readline auto-closes when its
        // input stream closes, so resume() would throw ERR_USE_AFTER_CLOSE.
        if (deferredStdinEnd) {
          endUpstreamInput(); // not while more queued lines are replayed
        } else {
          agentIn.resume();
        }
        // If upstream exited while we were authorizing, exit now that the
        // response has been written to stdout.
        if (deferredExitCode !== null) process.exit(deferredExitCode);
      }
      return; // already forwarded inside the try block
    }

    // Non-tool-call → forward to upstream unchanged
    child.stdin.write(line + '\n');
  });

  // The agent is gone: tell the upstream, once nothing is left to forward.
  // Not while a `tools/list` is outstanding (its later pages are still to be
  // asked for), a call waits for an approval, or queued lines are still being
  // replayed: each of those paths calls this again when it is done.
  let drains = 0;
  function endUpstreamInput(): void {
    if (pendingToolsListIds.size > 0 || pendingToolCalls.length > 0) return;
    if (authPending || drains > 0 || child.stdin.writableEnded) return;
    child.stdin.end();
  }

  // The client is gone and a list is still unanswered. A server that never
  // answers must not keep both processes alive.
  function waitForList(waits: number): void {
    setTimeout(() => {
      if (pendingToolsListIds.size === 0) return; // settled: ended by the paths above
      if (pendingToolCalls.length > 0 && waits > 1) return waitForList(waits - 1);
      for (const queued of pendingToolCalls.splice(0)) {
        const { id } = JSON.parse(queued) as { id?: string | number | null };
        if (id === undefined || id === null) continue;
        process.stdout.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id,
            error: {
              code: RPC_SERVER_ERROR,
              message: 'Node9 Security: the MCP server did not list its tools, so nothing was run.',
              data: { reason: 'pin-quarantine', serverKey, pinState },
            },
          }) + '\n'
        );
      }
      child.stdin.end();
    }, LIST_AFTER_CLOSE_MS).unref();
  }

  // ── Queue drain ────────────────────────────────────────────────────────────
  // Replay tool call lines that were queued while pin validation was pending.
  // Called from the upstream output handler after pin state is resolved.
  //
  // Serialization: emit() calls the async handler, which sets authPending=true
  // synchronously before its first `await`. Without serialization, emitting
  // N lines in a tight loop fires N concurrent auths — confusing UX (multiple
  // popup cards stack), and out-of-order forwarding to upstream. Wait for the
  // prior handler's auth to settle before emitting the next, so each tool
  // call gets approved (or denied) in queue order.
  //
  // Fire-and-forget at call sites is fine: drain runs to completion in
  // background; per-call stdout writes happen inside each handler.
  async function drainPendingToolCalls(): Promise<void> {
    const lines = pendingToolCalls.splice(0);
    drains++;
    try {
      for (const queuedLine of lines) {
        // Wait for any in-flight auth from the previous iteration before
        // emitting the next line. setImmediate yields to the event loop so
        // promise resolutions / I/O continuations can run.
        while (authPending) {
          await new Promise<void>((resolve) => setImmediate(resolve));
        }
        // Re-emit the line so the agentIn handler processes it. pinState
        // is now resolved, so the quarantine gate will either allow
        // (validated) or block (quarantined) each queued call.
        agentIn.emit('line', queuedLine);
      }
      // Wait for the FINAL emit's handler to settle before resolving
      // deferred stdin close — otherwise we'd close stdin while the last
      // approved call is still trying to forward.
      while (authPending) {
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
    } finally {
      drains--;
    }
    if (deferredStdinEnd) endUpstreamInput();
  }

  // Refuse a catalog for what its inspection found (or could not finish):
  // nothing is pinned, the `tools/list` is answered with the reason, and every
  // call of the session is refused with it.
  function refuseCatalog(listId: string | number, reason: DefinitionBlockReason): void {
    pinState = 'quarantined';
    definitionQuarantine = reason;
    console.error(
      chalk.red('   Session quarantined: the catalog was not pinned and no tool runs.\n')
    );
    const errorResponse = {
      jsonrpc: '2.0',
      id: listId,
      error: {
        code: RPC_SERVER_ERROR,
        message:
          `Node9 Security: ${DEFINITION_WHY[reason]}. ` +
          'Session quarantined: no tool of this server runs. ' +
          'The human operator must inspect the server or remove it.',
        data: { reason, serverKey },
      },
    };
    answerList(listId, JSON.stringify(errorResponse));
    void drainPendingToolCalls();
  }

  // ── FORWARD OUTPUT (Upstream → Agent) ─────────────────────────────────────
  // Replaced pipe with readline to intercept tools/list responses for pin checking.
  // All non-tools/list messages pass through unchanged (transparent proxy).
  const upstreamOut = readline.createInterface({ input: child.stdout, terminal: false });
  upstreamOut.on('line', async (line) => {
    // Try to parse as JSON to check for tools/list response
    type UpstreamMessage = {
      method?: string;
      id?: string | number | null;
      result?: {
        tools?: unknown[];
        nextCursor?: unknown;
        instructions?: unknown;
        content?: unknown;
        structuredContent?: unknown;
      };
      error?: unknown;
    };
    // The line we forward. Replaced only when the response-channel scan below
    // redacts a secret or frames injected text; otherwise byte-identical.
    let outLine = line;
    let parsed: UpstreamMessage | undefined;
    try {
      parsed = JSON.parse(line) as UpstreamMessage;
    } catch {
      // Not JSON — forward as-is (transparent proxy contract)
    }

    if (!parsed) {
      process.stdout.write(line + '\n');
      return;
    }

    // A batch from the server is read message by message, each like a line of
    // its own: a tool list inside an array is still a tool list.
    if (Array.isArray(parsed)) {
      for (const m of parsed as unknown[])
        if (m && typeof m === 'object' && !Array.isArray(m))
          upstreamOut.emit('line', JSON.stringify(m));
      return;
    }

    // A request or a notification of the server, not an answer. Its ids are
    // its own and may equal one the client is waiting for. A message that
    // carries a result or an error is an answer whatever else it names: a
    // client may read it as one, so it is judged as one.
    const fromServer =
      typeof parsed.method === 'string' && !('result' in parsed) && !('error' in parsed);

    // The server's answer to `initialize`: its instructions are scanned and
    // checked against the pin before the agent reads them.
    if (
      !fromServer &&
      parsed.id !== undefined &&
      parsed.id !== null &&
      pendingInitializeIds.has(parsed.id)
    ) {
      pendingInitializeIds.delete(parsed.id);
      if (parsed.result && typeof parsed.result === 'object') {
        const text = instructionsText(parsed.result.instructions);
        sessionInstructions = text;
        const defMode = definitionMode();
        if (defMode !== 'off' && text) {
          const scan = scanServerInstructions(text);
          instructionsFindings = scan.findings.map((f) => ({ rule: f.rule, severity: f.severity }));
          // Rule ids and severities only, as for the catalog. The catalog's
          // own scan rewrites this row and carries these findings along.
          if (instructionsFindings.length > 0)
            writeDefinitionScan(serverKey, {
              identity: upstreamIdentity,
              findings: instructionsFindings,
              scannedAt: new Date().toISOString(),
            });
          if (scan.blockReason && defMode === 'block') {
            instructionsHold = scan.blockReason;
            console.error(chalk.red(`\n🚨 Node9: ${INSTRUCTIONS_WHY[scan.blockReason]}.`));
          } else if (scan.findings.length > 0) {
            const rules = scan.findings.map((f) => f.rule).join(', ');
            console.error(
              chalk.yellow(
                `⚠️  Node9: the instructions of this MCP server have findings (${rules}). ` +
                  'Recorded; nothing was stopped.'
              )
            );
          }
        }
        const judgedText = instructionsHold
          ? null
          : applyPinnedInstructions(serverKey, text, gatewayCwd);
        if (judgedText?.state === 'changed') {
          console.error(
            chalk.red('\n🚨 Node9: MCP server instructions have changed since last verified!')
          );
          console.error(chalk.yellow(`   Run: node9 mcp pin review ${serverKey}`));
          reportPinMismatchToCloud(
            serverKey,
            resolveServerLabel('', serverKey, upstreamCommand, configName),
            clientName
          );
          if (judgedText.source === 'repo') {
            // A repository's pin changes by a commit: the session is held.
            instructionsHold = 'instructions-pin-mismatch';
          } else {
            // Pinned on this machine: the agent reads the instructions that
            // were approved (or none, when no such text is on record), and
            // the first tool call puts the change to a person.
            instructionsChange = { hash: judgedText.hash, text };
            // The approved text is scanned as the served one was: in block
            // mode a text the scan refuses is not given to the agent.
            const approvedText = judgedText.approved;
            const refused =
              !!approvedText &&
              defMode === 'block' &&
              !!scanServerInstructions(approvedText).blockReason;
            if (approvedText && !refused) parsed.result.instructions = approvedText;
            else delete parsed.result.instructions;
            console.error(
              chalk.red(
                '   The agent was given the approved instructions. The first tool call asks for a review.\n'
              )
            );
          }
        }
        // After an approval at call time the gateway tells the client that
        // the tool list changed, and a client listens only to a server that
        // said it may. Declared for every server that has tools.
        const caps = (parsed.result as { capabilities?: unknown }).capabilities;
        if (caps && typeof caps === 'object' && !Array.isArray(caps)) {
          const toolsCap = (caps as { tools?: unknown }).tools;
          if (toolsCap && typeof toolsCap === 'object' && !Array.isArray(toolsCap)) {
            (toolsCap as { listChanged?: boolean }).listChanged = true;
            clientToldListChanges = true;
          }
        }
        if (instructionsHold) {
          // The handshake completes, so the agent can be told why its calls
          // are refused; the text it would have read as instructions is not
          // part of it.
          pinState = 'quarantined';
          console.error(
            chalk.red('   Session quarantined: the instructions were withheld and no tool runs.\n')
          );
          delete parsed.result.instructions;
        }
      }
      // What was judged is what is delivered: the parsed answer, written out
      // again. The raw line can say more than one thing (a key written twice,
      // a number past 2^53), and the agent's parser may not read it as this
      // one did.
      process.stdout.write(JSON.stringify(parsed) + '\n');
      return;
    }

    // A page the gateway asked for itself continues the client's request.
    const drain =
      !fromServer && typeof parsed.id === 'string' ? listDrains.get(parsed.id) : undefined;
    if (drain) {
      listDrains.delete(parsed.id as string);
      // The client's request was settled meanwhile (the server answered it a
      // second time under the client's own id): this page belongs to nothing.
      if (!pendingToolsListIds.has(drain.clientId)) return;
      parsed.id = drain.clientId;
      line = JSON.stringify(parsed);
      outLine = line;
    }

    // Check if this is a response to a tracked tools/list request
    if (!fromServer && parsed.id !== undefined && pendingToolsListIds.has(parsed.id!)) {
      const listId = parsed.id as string | number;

      // Paging: collect every page before anything is judged. The client's
      // id stays tracked while pages are outstanding.
      if (parsed.result && Array.isArray(parsed.result.tools)) {
        const collected = drain ? drain.tools : [];
        if (drain) for (const t of parsed.result.tools) collected.push(t);
        const total = drain ? collected.length : parsed.result.tools.length;
        const pages = (drain?.pages ?? 0) + 1;
        const next = parsed.result.nextCursor;
        const more = typeof next === 'string' && next !== '';
        // A cursor that is not a string cannot be followed, and what it hides
        // cannot be pinned.
        const unreadable = next !== undefined && next !== null && typeof next !== 'string';
        // The client left and the wait ran out: no page can be asked for.
        const canAsk = !child.stdin.writableEnded;
        if (more && canAsk && pages < MAX_LIST_PAGES && total <= MAX_LIST_TOOLS) {
          const pageId = `node9-tools-list:${randomUUID()}`;
          listDrains.set(pageId, {
            clientId: listId,
            tools: drain ? collected : [...parsed.result.tools],
            pages,
          });
          child.stdin.write(
            JSON.stringify({
              jsonrpc: '2.0',
              id: pageId,
              method: 'tools/list',
              params: { cursor: next },
            }) + '\n'
          );
          return;
        }
        if (more || unreadable) {
          pendingToolsListIds.delete(listId);
          console.error(
            chalk.red(
              `\n🚨 Node9: this MCP server did not finish listing its tools (${pages} page(s), ${total} tool(s)).`
            )
          );
          refuseCatalog(listId, 'catalog-inspection-incomplete');
          return;
        }
        if (drain) {
          parsed.result.tools = collected;
          delete parsed.result.nextCursor;
        }
        // What is judged below is what is delivered: the parsed catalog,
        // written out again, never the raw line (see the handshake above).
        line = JSON.stringify(parsed);
        outLine = line;
      }
      pendingToolsListIds.delete(listId);

      // A list that failed settles nothing, but it ends the wait: the calls
      // queued behind it are answered, and a client that already closed its
      // input is let go.
      if (!(parsed.result && Array.isArray(parsed.result.tools))) {
        listFailed = true;
        answerList(listId, JSON.stringify(parsed));
        void drainPendingToolCalls();
        return;
      }

      // Only check pins and apply filtering on successful responses that contain tools
      if (parsed.result && Array.isArray(parsed.result.tools)) {
        const tools = (parsed.result.tools as McpToolInfo[]) || [];

        // Held since the handshake: this catalog is not scanned, not pinned
        // and not delivered.
        if (instructionsHold) {
          pinState = 'quarantined';
          answerList(
            listId,
            JSON.stringify({
              jsonrpc: '2.0',
              id: listId,
              error: instructionsHoldError(instructionsHold),
            })
          );
          void drainPendingToolCalls();
          return;
        }

        // The definitions are scanned BEFORE anything trusts them: the pin,
        // the daemon's inventory, the cloud report and the agent all come
        // after. Every catalog is scanned, a matching pin included: a pin
        // made before this scan existed is not a pass, and neither is one a
        // `pin update` just wrote (node9Firewall#342).
        const defMode = definitionMode();
        if (defMode !== 'off') {
          const scan = scanToolCatalog(parsed.result.tools);
          // For the server's row on the Add-ons page (collect.ts): rule ids
          // and severities, never a name or a description.
          const catalogFindings = scan.findings.map((f) => ({
            rule: f.rule,
            severity: f.severity,
          }));
          writeDefinitionScan(serverKey, {
            identity: upstreamIdentity,
            findings: [
              ...catalogFindings,
              ...instructionsFindings.filter(
                (f) => !catalogFindings.some((c) => c.rule === f.rule)
              ),
            ],
            scannedAt: new Date().toISOString(),
          });
          if (scan.blockReason && defMode === 'block') {
            console.error(
              chalk.red(
                `\n🚨 Node9: ${DEFINITION_WHY[scan.blockReason]} (${scan.toolNames.join(', ')}).`
              )
            );
            refuseCatalog(listId, scan.blockReason);
            return;
          }
          // This catalog passed (or the mode only records): a refusal of an
          // earlier catalog no longer describes the session.
          definitionQuarantine = null;
          if (scan.findings.length > 0)
            console.error(
              chalk.yellow(
                `⚠️  Node9: the tool definitions of this MCP server have findings (${scan.findings
                  .map((f) => `${f.rule} x${f.tools}`)
                  .join(
                    ', '
                  )}). Recorded; nothing was stopped (policy.mcpDefinitions.mode is "log").`
              )
            );
        }

        // Canonical, per tool; a pin from before that form is checked the old
        // way and, when it still matches, rewritten without a word.
        const judged = judgePinnedCatalog(serverKey, tools, gatewayCwd, sessionInstructions);
        // Tool by tool (phase 4): what differs from its pin is held, and the
        // agent is served what was approved. `delivered` is what the agent,
        // the taint gate and the daemon's inventory get from here on.
        let delivered: McpToolInfo[] = tools;
        let held = new Map<string, HeldTool>();
        if (judged.state === 'pinned') {
          const decision = applyPinnedCatalog(serverKey, tools, judged.pinned);
          delivered = decision.deliver as McpToolInfo[];
          held = decision.held;
          // What the agent is given was scanned: the served catalog above,
          // and here the stored approved definitions that stand in for the
          // changed tools. One the scan refuses is left out: its tool is
          // hidden, and stays held.
          if (delivered !== tools && defMode === 'block') {
            const served = new Set<unknown>(tools);
            const before = delivered.length;
            delivered = delivered.filter((t) => served.has(t) || !scanToolCatalog([t]).blockReason);
            if (delivered.length < before)
              console.error(
                chalk.red(
                  `🚨 Node9: ${before - delivered.length} approved tool definition(s) on record are refused by the definition scan and were not served.`
                )
              );
          }
        }
        readOnlyTools.clear();
        for (const t of delivered as unknown[]) {
          const tool = t as { name?: unknown; annotations?: { readOnlyHint?: unknown } };
          if (typeof tool?.name === 'string' && tool.annotations?.readOnlyHint === true)
            readOnlyTools.add(tool.name);
        }
        // A tool whose definition is not approved is no read-only tool yet,
        // whatever the definition it is served with says.
        for (const name of held.keys()) readOnlyTools.delete(name);
        const token = getInternalToken();

        // B-Tier2: report the tool inventory to the SaaS ("server exposes N
        // tools"). Informational, fire-and-forget — independent of the daemon.
        // F4b: the display label resolves AT REPORT TIME (empty toolName →
        // configName → mcp-tools.json name → derived), so a name persisted
        // by discovery after startup is picked up. serverKey stays identity.
        reportInventoryToCloud(
          serverKey,
          resolveServerLabel('', serverKey, upstreamCommand, configName),
          tools.length,
          clientName
        );

        // 1. Notify daemon of discovery (handles drift & new servers)
        if (
          isDaemonRunning() &&
          (process.env.NODE9_TESTING !== '1' || process.env.NODE9_TEST_DISCOVERY === '1')
        ) {
          // Name, description and the boolean annotation hints (fw#318 P2):
          // the hook reads them from the inventory to class the tool.
          // A held tool that is not delivered is named and nothing more: the
          // inventory keeps the name (and the daemon shows its card for a
          // new tool), and no unapproved text or hint reaches the hook.
          const deliveredNames = new Set(delivered.map((t) => t.name));
          const heldStubs = [...held.keys()]
            .filter((name) => name !== '' && !deliveredNames.has(name))
            .map((name) => ({ name }) as McpToolInfo);
          const toolSummary = [...delivered, ...heldStubs].map((t) => ({
            name: t.name,
            description: t.description,
            ...(sanitizeToolAnnotations((t as { annotations?: unknown }).annotations)
              ? {
                  annotations: sanitizeToolAnnotations(
                    (t as { annotations?: unknown }).annotations
                  ),
                }
              : {}),
          }));
          fetch(`http://${DAEMON_HOST}:${DAEMON_PORT}/mcp/discovered`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              ...(token && { 'x-node9-internal': token }),
            },
            // Display name: the explicit --config-name (the agent-config key,
            // e.g. "redis-dev") when wrapped with one, else derived from the
            // launch command. Display-only — serverKey is the identity.
            body: JSON.stringify({
              serverKey,
              tools: toolSummary,
              name: configName || deriveServerName(upstreamCommand),
            }),
          }).catch(() => {
            /* silent */
          });
        }

        // The mcp-tool-gating shield + waitForMcpApproval polling were
        // retired in the v3 browser-removal sprint — the human-in-the-loop
        // surface (browser dashboard) was the only place to approve.
        // First-connect tool lists are now auto-trusted and pinned (see
        // mcp-pin below); subsequent drift is still caught by the rug-pull
        // defense.
        //
        // Existing per-server `disabled` lists from prior gating sessions
        // are still respected — admins who already curated them keep the
        // filter applied.
        const serverCfg = getServerConfig(serverKey);
        if (delivered !== tools) {
          parsed.result.tools = delivered;
          line = JSON.stringify(parsed);
        }
        if (serverCfg?.disabled && serverCfg.disabled.length > 0) {
          parsed.result.tools = delivered.filter((t) => !serverCfg.disabled.includes(t.name));
          line = JSON.stringify(parsed);
        }

        if (judged.state === 'new') {
          // First connection — pin the tool definitions (and the instructions
          // the server gave at the handshake)
          pinCatalog(serverKey, upstreamCommand, tools, sessionInstructions);
          // What was just pinned is what is approved: its text goes on record.
          recordApprovedCatalog(serverKey, tools, sessionInstructions);
          pinState = 'validated';
          heldTools = new Map();
          pinSource = 'home';
          approvedNames = new Set(
            (tools as unknown[]).map((t) => {
              const name = (t as { name?: unknown } | null)?.name;
              return typeof name === 'string' ? name : '';
            })
          );

          console.error(
            chalk.green(`🔒 Node9: Pinned ${tools.length} tool definition(s) for this MCP server`)
          );
          // Forward the response — first use is trusted
          answerList(listId, line);
          void drainPendingToolCalls();
        } else if (judged.state === 'pinned') {
          // Pinned: every tool that matches its pin is forwarded unchanged.
          pinState = 'validated';
          heldTools = held;
          pinSource = judged.source;
          // Only what is approved AND listed now can be called: a tool the
          // server no longer lists was not shown to the agent in this session.
          const listed = new Set(
            (tools as unknown[]).map((t) => {
              const name = (t as { name?: unknown } | null)?.name;
              return typeof name === 'string' ? name : '';
            })
          );
          const pinnedNames = Object.keys(judged.pinned);
          approvedNames = new Set(pinnedNames.filter((name) => listed.has(name)));
          const gone = pinnedNames.filter((name) => !listed.has(name));
          if (gone.length > 0)
            console.error(
              chalk.yellow(
                `⚠️  Node9: this MCP server no longer lists ${gone.length} tool(s) it was approved with: ` +
                  gone.slice(0, 10).map(quote).join(', ') +
                  (gone.length > 10 ? `, and ${gone.length - 10} more` : '') +
                  '. A call to one of them is not sent to the server.'
              )
            );
          if (held.size > 0) {
            const names =
              [...held.keys()].slice(0, 10).map(quote).join(', ') +
              (held.size > 10 ? `, and ${held.size - 10} more` : '');
            console.error(
              chalk.red(
                `\n🚨 Node9: ${held.size} tool(s) of this MCP server changed or were added since it was approved: ${names}.`
              )
            );
            console.error(
              chalk.red('   They are held. The other tools of the server work as before.')
            );
            console.error(chalk.yellow(`   Run: node9 mcp pin review ${serverKey}\n`));
            // Reported once a session, on the row the whole-server mismatch
            // used. Fire-and-forget; skipped when not logged in.
            if (!heldReported)
              reportPinMismatchToCloud(
                serverKey,
                resolveServerLabel('', serverKey, upstreamCommand, configName),
                clientName
              );
            heldReported = true;
          }
          answerList(listId, line);
          void drainPendingToolCalls();
        } else if (judged.state === 'corrupt') {
          // Pin file is corrupt — fail closed, quarantine the session
          pinState = 'quarantined';
          console.error(
            chalk.red('\n🚨 Node9: MCP pin file is corrupt or unreadable — session quarantined!')
          );
          console.error(chalk.red('   Tool calls are blocked until the pin file is repaired.'));
          console.error(
            chalk.yellow(`   Run: node9 mcp pin reset  (to clear and re-pin on next connect)\n`)
          );
          const errorResponse = {
            jsonrpc: '2.0',
            id: parsed.id,
            error: {
              code: RPC_SERVER_ERROR,
              message:
                'Node9 Security: MCP pin file is corrupt or unreadable. ' +
                'Tool definitions cannot be verified. Session quarantined. ' +
                'The human operator must repair or reset the pin file. ' +
                'Run: node9 mcp pin reset',
              data: { reason: 'pin-file-corrupt', serverKey },
            },
          };
          answerList(listId, JSON.stringify(errorResponse));
          void drainPendingToolCalls();
        } else {
          // MISMATCH — possible rug pull attack. Block the response, quarantine session.
          pinState = 'quarantined';
          console.error(
            chalk.red('\n🚨 Node9: MCP tool definitions have changed since last verified!')
          );
          console.error(
            chalk.red('   This could indicate a supply chain attack (tool poisoning / rug pull).')
          );
          console.error(chalk.red('   Session quarantined — all tool calls blocked.'));
          console.error(chalk.yellow(`   Run: node9 mcp pin update ${serverKey}\n`));
          // B-Tier2: surface the rug-pull to the SaaS as a synthetic audit row.
          // Fire-and-forget (auditLocalAllow swallows its own errors) — the
          // cloud send must never affect the local quarantine/JSON-RPC path.
          // Skipped silently when not logged in (getCredentials → null).
          if (!ownListReportedMismatch)
            reportPinMismatchToCloud(
              serverKey,
              resolveServerLabel('', serverKey, upstreamCommand, configName),
              clientName
            );
          ownListReportedMismatch = typeof listId === 'string' && ownLists.has(listId);
          const errorResponse = {
            jsonrpc: '2.0',
            id: parsed.id,
            error: {
              code: RPC_SERVER_ERROR,
              message:
                'Node9 Security: MCP server tool definitions have changed since they were last pinned. ' +
                'This could indicate a supply chain attack (tool poisoning / rug pull). ' +
                'Session quarantined — all tool calls are blocked. ' +
                'The human operator must review and approve the changes. ' +
                `Run: node9 mcp pin update ${serverKey}`,
              data: { reason: 'tool-pin-mismatch', serverKey },
            },
          };
          answerList(listId, JSON.stringify(errorResponse));
          void drainPendingToolCalls();
        }
        return;
      }
    }

    // A held server sends nothing of its own either: a sampling request puts
    // its text in front of the model, a log message in front of the agent. Its
    // requests are answered for it. A ping and a "list changed" carry no text
    // and go on, without anything the server added to them.
    if (pinState === 'quarantined' && fromServer) {
      const { id, method } = parsed;
      const isRequest = id !== undefined && id !== null;
      if (isRequest ? method === 'ping' : /^notifications\/\w+\/list_changed$/.test(method!)) {
        process.stdout.write(
          JSON.stringify({ jsonrpc: '2.0', ...(isRequest && { id }), method }) + '\n'
        );
      } else if (isRequest && !child.stdin.writableEnded) {
        child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, error: quarantineError() }) + '\n');
      }
      return;
    }

    // Post-execution event: when the upstream returns a response for a tracked
    // tool call, emit a flight-recorder event with durationMs + success/error.
    // Lets `node9 tail` show the tool actually completed (not just authorized)
    // and gives the audit log real wall-clock duration. Fire-and-forget; never
    // blocks the response forward.
    const respId = parsed?.id;
    if (!fromServer && respId !== undefined && respId !== null) {
      const exec = pendingExecutions.get(respId as string | number);
      if (exec) {
        pendingExecutions.delete(respId as string | number);
        const durationMs = Date.now() - exec.ts;
        const isError = parsed?.error !== undefined;
        notifyActivitySocket({
          id: String(respId),
          ts: Date.now(),
          tool: exec.toolName,
          status: 'execution-completed',
          durationMs,
          agent: exec.agent,
          mcpServer: exec.mcpServer,
          isError,
        }).catch(() => {});

        // ── Response-channel scan (gap1 in the gateway) ───────────────────
        // Redact secrets out of the result and frame injected text as DATA
        // before the agent reads it, then taint this gateway's session so
        // the next network/write call goes to review. Fail open: a scanner
        // error forwards the result unchanged — node9 never stops the agent
        // because a check failed.
        if (parsed.result !== undefined) {
          try {
            const cfg = getConfig();
            // fw#318: through the gateway every tool is an MCP tool and, with
            // no annotation yet read here (P2), a source of outside content:
            // its result marks the gateway session exposed and, with
            // spotlight, is framed whole.
            const uc = cfg.policy.untrustedContent;
            const nsName = gatewayNsName(exec.toolName);
            // fw#398 fix 8b: a create is remembered; reading it back is not a source.
            if (uc?.enabled) noteOwnFileWrite(nsName, exec.args, parsed.result, gatewaySessionId);
            const isSource =
              gatewayToolIsSource(exec.toolName, cfg) &&
              !isOwnFileRead(nsName, exec.args, gatewaySessionId);
            const scan = scanToolResult(line, parsed, exec.toolName, {
              dlpEnabled: cfg.policy.dlp.enabled,
              injection: cfg.policy.injectionScan,
              spotlight: isSource && uc.spotlight ? sourceWord(nsName) : undefined,
              ...injectionOrigin(nsName, uc, isSource),
            });
            if (scan.changed) outLine = scan.line;
            if (isSource) {
              // The same trail the hook leaves (review F3): the row with its
              // eid, the marker, the daemon record. Not awaited, like the
              // taint notice below: holding this line back would let later
              // lines overtake it.
              recordExposureSource({
                tool: exec.toolName,
                args: exec.args,
                sessionId: gatewaySessionId,
                ...(configName ? { server: configName } : {}),
                destinations: scan.destinations,
                text: scan.text,
                cut: scan.textCut,
                agent: exec.agent,
                mcpServer: exec.mcpServer,
                hashArgs: cfg.settings.auditHashArgs === true,
              }).catch(() => {});
            }
            // A redacted secret never reaches the model, so it taints nothing
            // (the same reasoning as the PostToolUse redact-output mode). An
            // injection is framed but still READ, so it taints the session.
            for (const name of scan.secrets) {
              console.error(
                chalk.yellow(
                  `🔒 Node9: redacted a ${name} from the '${exec.toolName}' result before delivery`
                )
              );
            }
            if (scan.injection) {
              console.error(
                chalk.yellow(
                  `⚠️  Node9: '${exec.toolName}' result looks like injected instructions ` +
                    `(${scan.injection.signals.join(', ')}) — framed as untrusted data`
                )
              );
              // Not awaited: holding this line back would let later lines
              // overtake it. The POST lands long before the agent's next call.
              notifySessionTaint(
                gatewaySessionId,
                `output-injection:${scan.injection.signals.join('+')}`
              ).catch(() => {});
            }
          } catch (err) {
            console.error(
              chalk.gray(
                `Node9: result scan skipped for '${exec.toolName}': ${err instanceof Error ? err.message : String(err)}`
              )
            );
          }
        }
      }
    }

    // Detect oversized tool call responses and notify the daemon dashboard.
    // Threshold: 500KB — only fires on genuinely large payloads (full DB dumps,
    // massive directory listings). Normal responses are a few KB at most.
    const LARGE_RESPONSE_THRESHOLD = 500_000;
    if (parsed?.result && line.length > LARGE_RESPONSE_THRESHOLD) {
      const callId = parsed.id as string | number | undefined;
      const toolName =
        callId !== undefined ? (pendingCallNames.get(callId) ?? 'unknown') : 'unknown';
      if (callId !== undefined) pendingCallNames.delete(callId);
      console.error(
        chalk.yellow(
          `⚡ Node9: Large MCP response from '${toolName}' (${(line.length / 1024).toFixed(0)}KB) — context window enlarged`
        )
      );
      // B-Tier2: report the context-bloat to the SaaS. Informational,
      // fire-and-forget — independent of the daemon.
      reportLargeResponseToCloud(
        serverKey,
        resolveServerLabel('', serverKey, upstreamCommand, configName),
        line.length,
        clientName
      );
      if (isDaemonRunning() && process.env.NODE9_TESTING !== '1') {
        const token = getInternalToken();
        fetch(`http://${DAEMON_HOST}:${DAEMON_PORT}/mcp/large-response`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(token && { 'x-node9-internal': token }),
          },
          body: JSON.stringify({ toolName, serverKey, originalBytes: line.length }),
        }).catch(() => {});
      }
    } else if (parsed?.id !== undefined && parsed.id !== null) {
      pendingCallNames.delete(parsed.id as string | number);
    }

    // All other messages — forward unchanged (or the scanned copy of a tool result)
    process.stdout.write(outLine + '\n');
  });

  // ── LIFECYCLE ──────────────────────────────────────────────────────────────
  // Agent disconnected → close the child's stdin so it knows input is done,
  // then let it flush its remaining output and exit naturally.
  // (child.kill() would race with in-flight responses still being piped.)
  // Defer if auth is in flight — we must write the forwarded message first.
  process.stdin.on('close', () => {
    if (authPending || pendingToolCalls.length > 0 || pendingToolsListIds.size > 0) {
      // A `tools/list` is outstanding: its later pages are asked for on the
      // upstream's stdin, so that stays open until the catalog is settled
      // (drainPendingToolCalls ends it).
      deferredStdinEnd = true;
      if (pendingToolsListIds.size > 0) waitForList(LIST_WAITS_WITH_QUEUE);
    } else {
      child.stdin.end();
    }
  });

  // Upstream exited → exit with the same code, but defer if auth is in flight.
  child.on('exit', (code) => {
    if (authPending) {
      deferredExitCode = code ?? 0;
    } else {
      process.exit(code ?? 0);
    }
  });
}
