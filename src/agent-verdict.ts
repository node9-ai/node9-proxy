// One verdict per agent: is node9 really checking it on this machine?
//
// `node9 doctor` prints it and the add-ons report sends it to the dashboard
// (docs roadmap/active/agents-on-machines-design.md, 3.1.1). Both call this
// function, so the dashboard can never call an agent protected where doctor
// does not. A wired hook is not always a running hook: Codex skips hooks it
// was never asked to trust, and OpenCode 2 refuses a 1.x plugin file.
import fs from 'fs';
import type { AgentWiringRow } from './agent-wiring';
import { assessCodexTrust, type CodexTrustAssessment } from './codex-trust';

/** `nothing-to-check`: an agent with no hooks and no MCP server set up. node9
 *  checks only the MCP tools such an agent is given, and it has none: not a gap. */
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
  /** `mcp-server-unwrapped` only: how many servers run without node9. */
  unchecked?: number;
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
  const mcpOnly = mcpOnlyState(row);
  if (mcpOnly?.kind === 'no-servers') {
    // node9 can check only the MCP servers such an agent is given, and none
    // is set up. node9's own tools entry is not one.
    return { anyHookWired, protection: 'nothing-to-check', reason: 'no-mcp-servers' };
  }
  if (mcpOnly?.kind === 'unwrapped') {
    // A server the agent starts directly: its calls never reach node9.
    return {
      anyHookWired,
      protection: mcpOnly.someChecked ? 'partly' : 'not-protected',
      reason: 'mcp-server-unwrapped',
      unchecked: mcpOnly.unchecked,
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

/**
 * The one rule for an agent node9 reaches only through its MCP servers
 * (Windsurf, Claude Desktop), read from the counts on its wiring row. Null for
 * an agent with hooks (the hook sees every call), for a file that could not be
 * read (nothing is assumed), and when the rule has nothing to say.
 *
 * - `no-servers`: the agent names no MCP server of its own, with or without
 *   node9's tools entry. Nothing for node9 to check: not a gap, not protected.
 * - `unwrapped`: node9 is on the agent and `unchecked` of the servers it
 *   starts still run without node9.
 *
 * Both `agentVerdict` (doctor, the dashboard) and `wiringView` (every other
 * screen) read it, so they cannot disagree about these agents.
 */
type McpOnlyState =
  { kind: 'no-servers' } | { kind: 'unwrapped'; someChecked: boolean; unchecked: number } | null;
function mcpOnlyState(row: AgentWiringRow): McpOnlyState {
  if (row.protection !== 'mcp' || !row.mcpCounts) return null;
  const { own, checked, unwrapped } = row.mcpCounts;
  if (own === 0) return row.installed || row.present ? { kind: 'no-servers' } : null;
  if (row.isProtected && unwrapped > 0)
    return { kind: 'unwrapped', someChecked: checked > 0, unchecked: unwrapped };
  return null;
}

/**
 * What a screen shows for one agent: `agents list`, the line under `node9`
 * help, the `node9_status` tool and the setup summary. It answers "is node9
 * on this agent", from the wiring row alone.
 *
 * It is NOT the full verdict: `agentVerdict` also knows a wired hook that
 * does not run (Codex hooks never trusted, an outdated OpenCode plugin), which
 * these screens show as wired, as they did before. For the agents with no
 * hooks the two share one rule (`mcpOnlyState`).
 *
 * - `nothing-to-check`: no MCP server of its own on an agent with no hooks.
 * - `wired`: node9 is on the agent (and, with no hooks, on every server it
 *   starts).
 * - `partly` / `unwired` with `unchecked > 0`: node9 is on the agent and
 *   `unchecked` of its servers still run without it (some / none wrapped).
 * - `unwired` with `unchecked === 0`: node9 was never added.
 */
export type WiringState = 'not-installed' | 'nothing-to-check' | 'wired' | 'partly' | 'unwired';
export function wiringView(row: AgentWiringRow): { state: WiringState; unchecked: number } {
  if (!row.installed) return { state: 'not-installed', unchecked: 0 };
  const mcpOnly = mcpOnlyState(row);
  if (mcpOnly?.kind === 'no-servers') return { state: 'nothing-to-check', unchecked: 0 };
  if (!row.isProtected) return { state: 'unwired', unchecked: 0 };
  if (mcpOnly?.kind === 'unwrapped')
    return { state: mcpOnly.someChecked ? 'partly' : 'unwired', unchecked: mcpOnly.unchecked };
  return { state: 'wired', unchecked: 0 };
}

/** The agents a screen tells the user to run `agents add` for. */
export function isUnwired(row: AgentWiringRow): boolean {
  const { state } = wiringView(row);
  return state === 'unwired' || state === 'partly';
}
