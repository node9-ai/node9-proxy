// One verdict per agent: is node9 really checking it on this machine?
//
// `node9 doctor` prints it and the add-ons report sends it to the dashboard
// (docs roadmap/active/agents-on-machines-design.md, 3.1.1). Both call this
// function, so the dashboard can never call an agent protected where doctor
// does not. A wired hook is not always a running hook: Codex skips hooks it
// was never asked to trust, and OpenCode 2 refuses a 1.x plugin file.
import fs from 'fs';
import type { AgentWiringRow, McpServer } from './agent-wiring';
import { assessCodexTrust, type CodexTrustAssessment } from './codex-trust';
import { classifyMcp } from './mcp-wrap';

/** `nothing-to-check`: a chat app with no MCP server set up. node9 checks
 *  only the MCP tools such an app is given, and it has none: not a gap. */
export type AgentProtection = 'protected' | 'partly' | 'not-protected' | 'nothing-to-check';

/** Why an agent is not plainly protected. Fixed codes; the page words them. */
export type AgentGapReason =
  | 'codex-trust-unconfirmed'
  | 'codex-hooks-disabled'
  | 'codex-never-trusted'
  | 'opencode-plugin-outdated'
  | 'settings-invalid'
  | 'hook-missing'
  | 'not-set-up'
  | 'no-mcp-servers'
  // An agent node9 reaches only through its MCP servers, with a server the
  // app starts directly: that server's calls are not checked.
  | 'mcp-server-unwrapped';

export interface AgentVerdict {
  protection: AgentProtection;
  reason?: AgentGapReason;
  /** Some hook (or plugin file) of the agent is wired. */
  anyHookWired: boolean;
  /** Codex only, when its hooks are wired: what its trust looks like. */
  codexTrust?: CodexTrustAssessment;
}

export function agentVerdict(row: AgentWiringRow, home: string): AgentVerdict {
  const anyHookWired = row.hooks.some((h) => h.wired);
  if (row.isProtected && row.id === 'codex' && anyHookWired) {
    // Codex runs a hook only after the user trusts it, trust is keyed to the
    // file's content, and node9 rewrites that file on every init/add/heal.
    const codexTrust = assessCodexTrust(home);
    const base = { anyHookWired, codexTrust };
    if (codexTrust.state === 'observed') return { ...base, protection: 'protected' };
    if (codexTrust.state === 'disabled')
      return { ...base, protection: 'not-protected', reason: 'codex-hooks-disabled' };
    if (codexTrust.state === 'never-trusted')
      return { ...base, protection: 'not-protected', reason: 'codex-never-trusted' };
    // Stale trust and "Codex not used since" look identical from here.
    return { ...base, protection: 'partly', reason: 'codex-trust-unconfirmed' };
  }
  if (row.id === 'opencode' && !anyHookWired && fs.existsSync(row.settingsPath)) {
    // The file exists but is the 1.x shape: OpenCode 1 runs it, 2 refuses it.
    return { anyHookWired, protection: 'partly', reason: 'opencode-plugin-outdated' };
  }
  // Before "protected": for an agent node9 reaches only through its MCP
  // servers, a node9 entry in the file is not the answer (node9-proxy#534).
  const counts = mcpOnlyCounts(row);
  if (hasNoServers(row, counts)) {
    // The Claude desktop chat runs no commands of its own; node9 can check
    // only the MCP servers it is given, and none is set up. node9's own tools
    // entry is not one.
    return { anyHookWired, protection: 'nothing-to-check', reason: 'no-mcp-servers' };
  }
  if (row.isProtected && counts && counts.unwrapped > 0) {
    // A server the app starts directly: its calls never reach node9.
    return {
      anyHookWired,
      protection: counts.checked > 0 ? 'partly' : 'not-protected',
      reason: 'mcp-server-unwrapped',
    };
  }
  if (row.isProtected) return { anyHookWired, protection: 'protected' };
  if (row.wireState === 'invalid')
    return { anyHookWired, protection: 'not-protected', reason: 'settings-invalid' };
  if (row.wireState === 'unwired')
    return { anyHookWired, protection: 'not-protected', reason: 'hook-missing' };
  return { anyHookWired, protection: 'not-protected', reason: 'not-set-up' };
}

/** How every screen words the `nothing-to-check` state. */
export const NOTHING_TO_CHECK_LABEL = 'nothing to check, no MCP servers';

/** How every screen words servers that run without node9 on an agent node9 is on. */
export const uncheckedLabel = (n: number): string => `${n} MCP server(s) not checked`;

/** The servers in one MCP file, as the inventory reads each (`classifyMcp`). */
interface ServerCounts {
  /** Every entry that is not node9's own tools entry. */
  own: number;
  /** Started through `node9 mcp-gateway`. */
  checked: number;
  /** Started by the app directly, and node9 could wrap it. A remote (URL)
   *  server is in neither count: node9 cannot stand in front of it. */
  unwrapped: number;
}

/**
 * The server counts of an agent node9 reaches only through its MCP servers
 * (Windsurf, Claude Desktop). Null for an agent with hooks, where the hook
 * sees every call, and for a file that cannot be read or parsed (then nothing
 * is assumed). An absent file is zero servers.
 */
function mcpOnlyCounts(row: AgentWiringRow): ServerCounts | null {
  if (row.protection !== 'mcp' || !row.settingsPath) return null;
  let text: string;
  try {
    text = fs.readFileSync(row.settingsPath, 'utf-8');
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT'
      ? { own: 0, checked: 0, unwrapped: 0 }
      : null;
  }
  let servers: unknown;
  try {
    servers = (JSON.parse(text) as { mcpServers?: unknown } | null)?.mcpServers;
  } catch {
    return null;
  }
  const counts: ServerCounts = { own: 0, checked: 0, unwrapped: 0 };
  if (servers === undefined || servers === null) return counts;
  if (typeof servers !== 'object' || Array.isArray(servers)) return null;
  for (const entry of Object.values(servers as Record<string, unknown>)) {
    // An entry that is not an object is one of the app's own, and nothing
    // more is assumed about it.
    const state =
      entry !== null && typeof entry === 'object' ? classifyMcp(entry as McpServer) : null;
    if (state === 'node9-self') continue;
    counts.own++;
    if (state === 'gatewayed') counts.checked++;
    else if (state === 'ungoverned') counts.unwrapped++;
  }
  return counts;
}

/** The Claude desktop chat with no MCP server of its own. */
function hasNoServers(row: AgentWiringRow, counts: ServerCounts | null): boolean {
  return row.id === 'claudeDesktop' && (row.installed || row.present) && counts?.own === 0;
}

/**
 * What a screen shows for one agent. One rule for `agents list`, the line
 * under `node9` help, the `node9_status` tool and the setup summary; it gives
 * the answer `agentVerdict` gives for the same files, without the Codex trust
 * read the full verdict can do.
 *
 * - `nothing-to-check`: Claude Desktop with no MCP server of its own, with or
 *   without node9's tools entry. Not a gap: no `agents add`, no "protected".
 * - `wired`: node9 is on the agent (and, on an agent with no hooks, on every
 *   server the app starts).
 * - `partly` / `unwired` with `unchecked > 0`: node9 is on the agent and
 *   `unchecked` of its servers still run without it (some / none wrapped).
 * - `unwired` with `unchecked === 0`: node9 was never added.
 */
export type WiringState = 'not-installed' | 'nothing-to-check' | 'wired' | 'partly' | 'unwired';
export function wiringView(row: AgentWiringRow): { state: WiringState; unchecked: number } {
  if (!row.installed) return { state: 'not-installed', unchecked: 0 };
  const counts = mcpOnlyCounts(row);
  if (hasNoServers(row, counts)) return { state: 'nothing-to-check', unchecked: 0 };
  if (!row.isProtected) return { state: 'unwired', unchecked: 0 };
  if (!counts || counts.unwrapped === 0) return { state: 'wired', unchecked: 0 };
  return { state: counts.checked > 0 ? 'partly' : 'unwired', unchecked: counts.unwrapped };
}

/** The agents a screen tells the user to run `agents add` for. */
export function isUnwired(row: AgentWiringRow): boolean {
  const { state } = wiringView(row);
  return state === 'unwired' || state === 'partly';
}
