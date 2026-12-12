// src/agent-wiring.ts
// Single source of truth for "is node9 wired into agent X?" — used by
// `node9 doctor` (and intended for `node9 status` to adopt, replacing its
// hand-rolled per-agent checks). Previously doctor checked only 3 agents and
// status checked a different 6; this registry stops them drifting.
//
// Each agent has a genuinely different wiring contract (matcher vs flat hook
// arrays, JSON vs YAML, settings path) and most also expose an MCP surface
// node9 can wrap. The registry encodes the contract per agent and exposes one
// uniform result shape covering BOTH hooks and MCP.
import fs from 'fs';
import path from 'path';
import os from 'os';
import * as yaml from 'yaml';
import { parse as parseToml } from 'smol-toml';
import {
  isNode9Hook,
  isStaleHookCommand,
  hermesConfigPath,
  detectAgents,
  opencodeConfigDir,
  claudeDesktopConfigPath,
} from './setup';
import { opencodeShimHasCurrentShape } from './setup-opencode-shim';
import { classifyMcp, parseNode9Launch } from './mcp-entry';

// ── Low-level detectors (this module is now the shared home for them) ─────────

function readJson<T>(filePath: string): T | null | 'invalid' {
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf-8')) as T;
  } catch {
    return 'invalid';
  }
}

type HookEntry = { command?: string };
type HookMatcher = { hooks?: HookEntry[] };

// True if any matcher in the list carries a node9 hook. Guards against
// hand-edited/foreign files where `hooks` is missing or not an array.
// A node9 hook whose binary or cli.js no longer exists is not wiring: the agent
// runs it, it fails, and nothing is checked (#480: a bun install replaced by an
// npm one left only dead paths, and status/doctor/heal all read it as wired).
function liveNode9Hook(command: string | undefined): boolean {
  return isNode9Hook(command) && !isStaleHookCommand(command ?? '');
}

function matchersHaveNode9Hook(matchers: HookMatcher[] | undefined): boolean {
  return (matchers ?? []).some((m) => (m.hooks ?? []).some((h) => liveNode9Hook(h.command)));
}

// Flat-array variant for agents (Copilot, Cursor, Hermes) whose hooks have no
// matcher level. Array.isArray guards a config where the event key is a non-array.
function flatHaveNode9Hook(entries: HookEntry[] | undefined): boolean {
  return (Array.isArray(entries) ? entries : []).some((h) => liveNode9Hook(h.command));
}

// ── Hook-file model ───────────────────────────────────────────────────────────

type HookFormat = 'matcher' | 'flat' | 'yaml';
type HookRoot = Record<string, unknown> | 'absent' | 'invalid';

interface HookEvent {
  key: string; // the settings key, e.g. 'PreToolUse' / 'pre_tool_call'
  kind: 'check' | 'log'; // guards (check) vs records (log) the tool call
}

// Read an agent's hook file and return its `hooks` root, or a sentinel.
function readHookRoot(filePath: string, format: HookFormat): HookRoot {
  if (!fs.existsSync(filePath)) return 'absent';
  let raw: string;
  try {
    raw = fs.readFileSync(filePath, 'utf-8');
  } catch {
    return 'absent'; // unreadable (perms) — treat as not present
  }
  try {
    const parsed = (format === 'yaml' ? yaml.parse(raw) : JSON.parse(raw)) as {
      hooks?: Record<string, unknown>;
    } | null;
    return (parsed?.hooks ?? {}) as Record<string, unknown>;
  } catch {
    return 'invalid';
  }
}

// Is node9 wired into a specific event within an already-read hook root?
function eventWired(root: Record<string, unknown>, ev: HookEvent, format: HookFormat): boolean {
  const arr = root[ev.key];
  if (format === 'matcher') return matchersHaveNode9Hook(arr as HookMatcher[] | undefined);
  return flatHaveNode9Hook(arr as HookEntry[] | undefined); // flat + yaml are both flat-of-{command}
}

// ── MCP-surface model ─────────────────────────────────────────────────────────

export interface McpServer {
  command?: string;
  args?: string[];
}

/** `vscode`: JSON keyed under `servers` (VSCode's own shape), read-only here. */
export type McpFormat = 'json' | 'toml' | 'vscode';

// node9 wraps an upstream server as `node9 mcp-gateway …` and also installs a
// standalone `node9 mcp-server` entry. Both start node9, and parseNode9Launch
// is what says so: the bare name, a path, or a form that pins the Node in
// front of it. `present` = any node9-owned entry; `wrapped` = the
// human-readable list ("name → node9's arguments") shown by status.
function detectMcp(servers: Record<string, McpServer> | undefined): McpRead {
  // Anything but a map of entries (a list, a string): nothing is assumed.
  if (servers !== undefined && servers !== null && typeof servers !== 'object')
    return { wrapped: [], present: false, counts: null };
  if (Array.isArray(servers)) return { wrapped: [], present: false, counts: null };
  const launches = Object.entries(servers ?? {}).flatMap(([name, s]) => {
    const launch = s && typeof s === 'object' ? parseNode9Launch(s) : null;
    return launch ? [{ name, launch }] : [];
  });
  const wrapped = launches
    .filter(({ launch }) => launch.subcommand !== '')
    .map(({ name, launch }) => `${name} → ${[launch.subcommand, ...launch.rest].join(' ')}`);
  const counts: McpServerCounts = { own: 0, checked: 0, unwrapped: 0 };
  for (const entry of Object.values(servers ?? {}) as unknown[]) {
    // An entry that is not an object is one of the agent's own, and nothing
    // more is assumed about it.
    const state = entry !== null && typeof entry === 'object' ? classifyMcp(entry) : null;
    if (state === 'node9-self') continue;
    counts.own++;
    if (state === 'gatewayed') counts.checked++;
    else if (state === 'ungoverned') counts.unwrapped++;
  }
  return { wrapped, present: launches.length > 0, counts };
}

/** The servers in one agent's MCP file, as `classifyMcp` reads each. */
export interface McpServerCounts {
  /** Every entry that is not node9's own tools entry. */
  own: number;
  /** Started through `node9 mcp-gateway`. */
  checked: number;
  /** Started by the agent directly, and node9 could wrap it. A remote (URL)
   *  server is in neither count: node9 cannot stand in front of it. */
  unwrapped: number;
}

interface McpRead {
  wrapped: string[];
  present: boolean;
  /** Null when the file cannot be read or parsed: then nothing is assumed.
   *  An absent file is zero servers. */
  counts: McpServerCounts | null;
}
// Functions, not shared objects: `wrapped` becomes a row's `mcpServers`.
const NO_SERVERS = (): McpRead => ({
  wrapped: [],
  present: false,
  counts: { own: 0, checked: 0, unwrapped: 0 },
});
const UNREADABLE = (): McpRead => ({ wrapped: [], present: false, counts: null });

// Raw MCP server map for the reconciler (name → {command,args,...}), across both
// formats. Malformed/absent → {}. The reconciler classifies + wraps these.
export function readMcpServers(filePath: string, format: McpFormat): Record<string, McpServer> {
  if (!fs.existsSync(filePath)) return {};
  try {
    if (format === 'toml') {
      const parsed = parseToml(fs.readFileSync(filePath, 'utf-8')) as {
        mcp_servers?: Record<string, McpServer>;
      };
      return parsed?.mcp_servers ?? {};
    }
    const parsed = readJson<{
      mcpServers?: Record<string, McpServer>;
      servers?: Record<string, McpServer>;
    }>(filePath);
    if (parsed === null || parsed === 'invalid') return {};
    return (format === 'vscode' ? parsed.servers : parsed.mcpServers) ?? {};
  } catch {
    return {};
  }
}

// Reads an agent's MCP config. JSON agents key it under `mcpServers`; Codex
// uses TOML (`config.toml`) keyed under `mcp_servers`. Malformed/absent → none.
function readMcp(filePath: string, format: McpFormat): McpRead {
  if (!fs.existsSync(filePath)) return NO_SERVERS();
  try {
    if (format === 'toml') {
      const parsed = parseToml(fs.readFileSync(filePath, 'utf-8')) as {
        mcp_servers?: Record<string, McpServer>;
      };
      return detectMcp(parsed?.mcp_servers);
    }
    const parsed = readJson<{
      mcpServers?: Record<string, McpServer>;
      servers?: Record<string, McpServer>;
    }>(filePath);
    if (parsed === null) return NO_SERVERS();
    if (parsed === 'invalid') return UNREADABLE();
    return detectMcp(format === 'vscode' ? parsed?.servers : parsed?.mcpServers);
  } catch {
    return UNREADABLE();
  }
}

// ── Registry ──────────────────────────────────────────────────────────────────

interface AgentSpec {
  id: keyof ReturnType<typeof detectAgents>;
  label: string;
  setupCommand: string;
  // Absent for MCP-only agents (Windsurf) that node9 protects via MCP, not hooks.
  hookFile?: (home: string) => string;
  hookFormat: HookFormat;
  hookEvents: HookEvent[];
  // Present → the agent has an MCP surface node9 can wrap (path to its config).
  mcpFile?: (home: string) => string;
  mcpFormat?: McpFormat; // defaults to 'json'; Codex is 'toml'; VSCode is 'vscode'
  // False: the MCP file is read for wiring and the posture secrets scan only.
  // The server inventory (status, pins, the daemon's gateway reconciler, the
  // supply-chain check) skips it: node9 does not wrap these agents' servers yet.
  mcpInventory?: boolean;
  // Plugin-shim agents (OpenCode, Pi) — node9 protects them via a node9-authored
  // plugin/extension file rather than hooks or MCP. Presence of this file = wired.
  shimFile?: (home: string) => string;
  /**
   * Is the shim text on disk one the agent will actually load? Absent: any
   * node9-authored file counts. OpenCode 2 refuses a shim without the 2.x
   * shape, so an outdated file is not wiring (#480).
   */
  shimCurrent?: (text: string) => boolean;
  // Deterministic "this agent has a footprint on the machine" — a config file
  // or install dir, NOT a $PATH probe. Drives whether `status` shows the agent.
  present: (home: string) => boolean;
  // Column width the event keys are padded to so the "(node9 …)" suffixes align
  // in status. Defaults to DEFAULT_LABEL_PAD; Hermes' longer keys need more.
  labelPad?: number;
}

const exists = (p: string): boolean => {
  try {
    return fs.existsSync(p);
  } catch {
    return false;
  }
};

const ck = (key: string): HookEvent => ({ key, kind: 'check' });
const lg = (key: string): HookEvent => ({ key, kind: 'log' });

// Hook-row labels are computed (key padded to labelPad, then the suffix) rather
// than stored with literal trailing spaces — robust against formatters.
const DEFAULT_LABEL_PAD = 11; // width of 'PostToolUse'
const hookLabelOf = (ev: HookEvent, pad: number): string =>
  `${ev.key.padEnd(pad)} (node9 ${ev.kind})`;

// All twelve supported agents (the `AgentName` set). Most are hook-wired;
// Windsurf, VSCode and Claude Desktop are MCP-only; OpenCode and Pi
// are plugin-shim agents (wired = a node9-authored file exists).
//
export const AGENT_SPECS: AgentSpec[] = [
  {
    id: 'claude',
    label: 'Claude Code',
    setupCommand: 'node9 agents add claude',
    hookFile: (h) => path.join(h, '.claude', 'settings.json'),
    hookFormat: 'matcher',
    // UserPromptSubmit is prompt DLP. setup.ts has written it for Claude since
    // that shipped; the spec must name it too, or status/doctor never show the
    // row and heal (which repairs via setupAgent) has no signal it is missing.
    hookEvents: [ck('PreToolUse'), lg('PostToolUse'), ck('UserPromptSubmit')],
    mcpFile: (h) => path.join(h, '.claude.json'),
    present: (h) =>
      exists(path.join(h, '.claude', 'settings.json')) || exists(path.join(h, '.claude.json')),
  },
  {
    id: 'gemini',
    label: 'Gemini CLI',
    setupCommand: 'node9 agents add gemini',
    hookFile: (h) => path.join(h, '.gemini', 'settings.json'),
    hookFormat: 'matcher',
    hookEvents: [ck('BeforeTool'), lg('AfterTool')],
    mcpFile: (h) => path.join(h, '.gemini', 'settings.json'),
    present: (h) => exists(path.join(h, '.gemini', 'settings.json')),
  },
  {
    id: 'codex',
    label: 'Codex',
    setupCommand: 'node9 agents add codex',
    hookFile: (h) => path.join(h, '.codex', 'hooks.json'),
    hookFormat: 'matcher',
    // PostToolUse (`node9 log`, matcher `.*`) is written by setup.ts; listed
    // here so status and doctor see it and a broken one is noticed. Same for
    // SessionStart (`node9 check --agent codex`, the session notice).
    hookEvents: [ck('PreToolUse'), lg('PostToolUse'), ck('UserPromptSubmit'), ck('SessionStart')],
    mcpFile: (h) => path.join(h, '.codex', 'config.toml'),
    mcpFormat: 'toml',
    present: (h) => exists(path.join(h, '.codex')),
  },
  {
    id: 'antigravity',
    label: 'Antigravity',
    setupCommand: 'node9 agents add antigravity',
    hookFile: (h) => path.join(h, '.gemini', 'config', 'hooks.json'),
    hookFormat: 'matcher',
    hookEvents: [ck('PreToolUse'), lg('PostToolUse')],
    mcpFile: (h) => path.join(h, '.gemini', 'config', 'mcp_config.json'),
    present: (h) =>
      exists(path.join(h, '.gemini', 'config', 'hooks.json')) ||
      exists(path.join(h, '.gemini', 'antigravity-cli')) ||
      exists(path.join(h, '.gemini', 'antigravity-ide')),
  },
  {
    id: 'copilot',
    label: 'GitHub Copilot',
    setupCommand: 'node9 agents add copilot',
    hookFile: (h) => path.join(h, '.copilot', 'hooks', 'node9.json'),
    hookFormat: 'flat',
    hookEvents: [ck('PreToolUse'), lg('PostToolUse'), ck('UserPromptSubmit')],
    mcpFile: (h) => path.join(h, '.copilot', 'mcp-config.json'),
    present: (h) => exists(path.join(h, '.copilot')),
  },
  {
    id: 'cursor',
    label: 'Cursor',
    setupCommand: 'node9 agents add cursor',
    // Grok Build (formerly Cursor): native hooks in ~/.cursor/hooks.json,
    // the same three events node9 wires for Claude Code (setup.ts
    // wireCursorHooks), plus the MCP wrap.
    hookFile: (h) => path.join(h, '.cursor', 'hooks.json'),
    hookFormat: 'flat',
    hookEvents: [
      ck('preToolUse'),
      ck('beforeSubmitPrompt'),
      lg('postToolUse'),
      lg('stop'),
      ck('beforeReadFile'),
    ],
    labelPad: 18, // width of 'beforeSubmitPrompt'
    mcpFile: (h) => path.join(h, '.cursor', 'mcp.json'),
    present: (h) => exists(path.join(h, '.cursor')),
  },
  // The three MCP-only agents below came over from `getAgentsStatus` (fw#421
  // P3), so one registry answers every "is it wired" question.
  {
    id: 'windsurf',
    label: 'Windsurf',
    setupCommand: 'node9 agents add windsurf',
    hookFormat: 'flat',
    hookEvents: [],
    mcpFile: (h) => path.join(h, '.codeium', 'windsurf', 'mcp_config.json'),
    mcpInventory: false,
    present: (h) => exists(path.join(h, '.codeium', 'windsurf')),
  },
  {
    id: 'vscode',
    label: 'VSCode',
    setupCommand: 'node9 agents add vscode',
    // VS Code's Copilot agent reads the hooks Copilot CLI uses (verified live
    // 2026-12-03): with them every tool call reaches node9; without them only
    // the MCP servers below do.
    hookFile: (h) => path.join(h, '.copilot', 'hooks', 'node9.json'),
    hookFormat: 'flat',
    hookEvents: [ck('PreToolUse'), lg('PostToolUse'), ck('UserPromptSubmit')],
    mcpFile: (h) => path.join(h, '.vscode', 'mcp.json'),
    mcpFormat: 'vscode',
    mcpInventory: false,
    present: (h) => exists(path.join(h, '.vscode')),
  },
  {
    id: 'claudeDesktop',
    label: 'Claude Desktop',
    setupCommand: 'node9 agents add claudeDesktop',
    hookFormat: 'flat',
    hookEvents: [],
    // The per-platform config path; its parent directory is the footprint.
    mcpFile: (h) =>
      claudeDesktopConfigPath(h) ?? path.join(h, '.config', 'Claude', 'claude_desktop_config.json'),
    mcpInventory: false,
    present: (h) => {
      const p = claudeDesktopConfigPath(h);
      return p !== null && exists(path.dirname(p));
    },
  },
  {
    id: 'hermes',
    label: 'Hermes Agent',
    setupCommand: 'node9 agents add hermes',
    hookFile: (h) => hermesConfigPath(h),
    hookFormat: 'yaml',
    hookEvents: [ck('pre_tool_call'), lg('post_tool_call')],
    labelPad: 14, // 'post_tool_call' is wider than the default
    present: (h) => exists(hermesConfigPath(h)),
  },
  {
    // Plugin-shim agents — protected by a node9-authored plugin/extension file
    // (no hooks, no MCP). hookFormat is unused for these (shimFile drives it).
    id: 'opencode',
    label: 'OpenCode',
    setupCommand: 'node9 agents add opencode',
    hookFormat: 'flat',
    hookEvents: [],
    shimFile: (h) => path.join(opencodeConfigDir(h), 'plugins', 'node9.js'),
    shimCurrent: opencodeShimHasCurrentShape,
    present: (h) =>
      exists(opencodeConfigDir(h)) ||
      exists(path.join(opencodeConfigDir(h), 'plugins', 'node9.js')),
  },
  {
    id: 'pi',
    label: 'Pi',
    setupCommand: 'node9 agents add pi',
    hookFormat: 'flat',
    hookEvents: [],
    shimFile: (h) => path.join(h, '.pi', 'agent', 'extensions', 'node9.js'),
    present: (h) =>
      exists(path.join(h, '.pi', 'agent')) ||
      exists(path.join(h, '.pi', 'agent', 'extensions', 'node9.js')),
  },
];

export type WireState = 'wired' | 'unwired' | 'invalid' | 'absent';

export interface AgentWiringRow {
  id: string;
  label: string;
  setupCommand: string;
  installed: boolean;
  /** Deterministic footprint (config file / install dir). Drives status display. */
  present: boolean;
  // ── Hooks ──
  /** Per-event wiring. Empty when the hook file is absent/invalid. */
  hooks: Array<{ label: string; wired: boolean }>;
  /** Legacy single-state (primary hook), kept for the current doctor + tests. */
  wireState: WireState;
  hookLabel: string; // e.g. 'PreToolUse hook'
  settingsPath: string; // the hook file
  /** Format of the hook config — for "not valid JSON/YAML" messages. */
  configFormat: 'JSON' | 'YAML';
  // ── MCP ──
  /** node9-wrapped servers ("name → args"); null when the agent has no MCP surface. */
  mcpServers: string[] | null;
  /** A node9 MCP entry is present (wrapped server or the standalone mcp-server). */
  mcpProtected: boolean;
  /** How many servers the agent's MCP file names, and how many of them run
   *  through node9. Null: no MCP file for this agent, or one that cannot be
   *  read or parsed. agent-verdict.ts turns it into what the screens say. */
  mcpCounts: McpServerCounts | null;
  // ── Rollup ──
  /** node9 is protecting this agent: any hook wired OR an MCP entry present. */
  isProtected: boolean;
  /** How node9 attaches to this agent: a hook file, or its MCP servers. */
  protection: 'hooks' | 'mcp';
}

function shimIsCurrent(file: string, check: ((text: string) => boolean) | undefined): boolean {
  if (!check) return true;
  try {
    return check(fs.readFileSync(file, 'utf-8'));
  } catch {
    return false;
  }
}

/**
 * The agents that load the same hooks file as `agentId`, itself included and
 * in registry order (Copilot CLI and VS Code both read
 * ~/.copilot/hooks/node9.json). Writing that file for one writes it for all.
 */
export function hooksFileGroup(agentId: string, home: string = os.homedir()): string[] {
  const file = AGENT_SPECS.find((s) => s.id === agentId)?.hookFile?.(home);
  if (!file) return [agentId];
  return AGENT_SPECS.filter((s) => s.hookFile?.(home) === file).map((s) => s.id);
}

/**
 * Resolve, for every agent in the registry, its install + hook + MCP wiring.
 * One `detectAgents()` call; pure (fs reads only). Deterministic given `home`.
 */
export function getAgentWiring(home: string = os.homedir()): AgentWiringRow[] {
  const detected = detectAgents(home);
  return AGENT_SPECS.map((spec) => {
    const present = spec.present(home);
    const pad = spec.labelPad ?? DEFAULT_LABEL_PAD;

    let hooks: Array<{ label: string; wired: boolean }>;
    let wireState: WireState;
    let hookLabel: string;
    let settingsPath: string;

    if (spec.shimFile) {
      // Plugin-shim agent — presence of the node9-authored file is the wiring.
      const shimPath = spec.shimFile(home);
      const shimWired = exists(shimPath) && shimIsCurrent(shimPath, spec.shimCurrent);
      hooks = [{ label: 'node9 plugin (node9 check)', wired: shimWired }];
      wireState = shimWired ? 'wired' : present ? 'unwired' : 'absent';
      hookLabel = 'node9 plugin';
      settingsPath = shimPath;
    } else {
      const root: HookRoot = spec.hookFile
        ? readHookRoot(spec.hookFile(home), spec.hookFormat)
        : 'absent';
      const primary = spec.hookEvents[0];
      const rootPresent = root !== 'absent' && root !== 'invalid';
      // Always list every event (wired:false when absent/invalid) so a
      // present-but-unwired agent still renders ✗ rows in status.
      hooks = spec.hookEvents.map((ev) => ({
        label: hookLabelOf(ev, pad),
        wired: rootPresent && eventWired(root as Record<string, unknown>, ev, spec.hookFormat),
      }));
      if (root === 'absent') wireState = 'absent';
      else if (root === 'invalid') wireState = 'invalid';
      else wireState = primary && eventWired(root, primary, spec.hookFormat) ? 'wired' : 'unwired';
      hookLabel = primary ? `${primary.key} hook` : 'MCP proxy';
      settingsPath = spec.hookFile ? spec.hookFile(home) : spec.mcpFile ? spec.mcpFile(home) : '';
    }

    const mcp = spec.mcpFile ? readMcp(spec.mcpFile(home), spec.mcpFormat ?? 'json') : null;
    const anyHookWired = hooks.some((h) => h.wired);

    return {
      id: spec.id,
      label: spec.label,
      setupCommand: spec.setupCommand,
      installed: detected[spec.id],
      present,
      hooks,
      wireState,
      hookLabel,
      settingsPath,
      configFormat: spec.hookFormat === 'yaml' ? 'YAML' : 'JSON',
      mcpServers: mcp ? mcp.wrapped : null,
      mcpProtected: mcp ? mcp.present : false,
      mcpCounts: mcp ? mcp.counts : null,
      isProtected: anyHookWired || (mcp?.present ?? false),
      protection: spec.hookEvents.length > 0 || spec.shimFile ? 'hooks' : 'mcp',
    };
  });
}
