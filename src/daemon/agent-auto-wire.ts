// src/daemon/agent-auto-wire.ts
// node9-proxy#522 phase 4: with `settings.agentAutoWire` on, the daemon adds
// node9 to an agent that was installed after node9, where it would otherwise
// only tell the user. Design: docs roadmap/active/agent-auto-wire-design.md.
//
// The work is `node9 agents add <id>`, run as a child process with a deadline
// and NODE9_UNATTENDED=1. Never in this process: the setup code prints, may
// prompt, and for Codex starts Codex's own app-server, and a hang there would
// be a hang in the process that answers every hook.
//
// One attempt per agent, ever (hook-baseline.ts keeps the record), so node9
// does not fight a person or another tool over an agent's config. What comes
// back is read from the agent's config after the run, never from the child's
// exit code alone.
//
// Phase 4c, same switch: the same child puts node9's hooks back on an agent
// node9 already protects when they go missing (reAddLostHooks). A wipe by an
// update and a deletion by hand look the same, so that is counted: at most
// READD_LIMIT times per agent in READD_WINDOW_MS, then the daemon stops.
//
// The child is the node9 the user set up with, not the one this daemon runs:
// the node and cli.js the hook shim names. Setup rewrites ~/.node9/bin to
// whichever node9 runs it, and a daemon may be another install or another Node
// (node9-shim.ts: there is one writer of the pinned Node, and it is never the
// daemon).
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawn, type ChildProcess } from 'child_process';
import { parse as parseToml } from 'smol-toml';
import * as yaml from 'yaml';
import { AGENT_SPECS, getAgentWiring, hooksFileGroup, type AgentWiringRow } from '../agent-wiring';
import { agentVerdict, type AgentGapReason } from '../agent-verdict';
import { appendToLog, HOOK_DEBUG_LOG } from '../audit/index.js';
import { checkPause } from '../auth/state';
import { listWords } from '../notices/unwired-agent-notice';
import { readShimTargets, shimPath } from '../node9-shim';
import {
  clearUnwiredMarks,
  declinedIsReadable,
  loadAutoWireAttempts,
  loadDeclined,
  loadHookBaseline,
  loadHookReadds,
  recordAutoWireAttempt,
  recordHookBaseline,
  saveHookReadds,
} from './hook-baseline';

/**
 * The agents the daemon may wire by itself. Left out on purpose:
 *   - windsurf, claudeDesktop: node9 has no hook there, so wiring is a rewrite
 *     of the user's own MCP entries, which is `mcpAutoWrap`'s switch. Claude
 *     Desktop also rewrites its config while it runs.
 *   - hermes: a YAML rewrite plus a write to Hermes's own allowlist.
 * Those stay on the notification. Codex is in, hooks only: unattended setup
 * does not write its config.toml (setup.ts, setupCodex).
 */
export const AUTO_WIRE_AGENTS: ReadonlySet<string> = new Set([
  'claude',
  'gemini',
  'antigravity',
  'copilot',
  'vscode',
  'cursor',
  'codex',
  'opencode',
  'pi',
]);

const DEFAULT_TIMEOUT_MS = 60_000;
/** After the deadline's SIGTERM, how long before the child is killed outright. */
const KILL_GRACE_MS = 2_000;
const STDERR_TAIL = 600;

export interface AutoWireOptions {
  /** The node9 CLI script the child runs. Default: the one the hook shim names. */
  cliScript?: string;
  /** Deadline for one `agents add`. */
  timeoutMs?: number;
}

/**
 * What is left when node9 is in the agent's config and does not check it yet:
 * the verdict's reason, or `mcp-only` when node9 reached the agent's MCP
 * servers and not its hooks.
 */
export type AutoWireStep = AgentGapReason | 'mcp-only';

export type AutoWireResult =
  /** node9 is in the agent's config now. `step`: and one thing is still open. */
  | { outcome: 'wired'; row: AgentWiringRow; step?: AutoWireStep }
  /** A config file of the agent cannot be used: nothing was run or written. */
  | { outcome: 'unparseable'; row: AgentWiringRow; file: string; format: 'JSON' | 'TOML' | 'YAML' }
  /** The setup ran and the agent is still not wired, or it could not be run. */
  | { outcome: 'failed' | 'timeout' | 'not-run'; row: AgentWiringRow };

/**
 * A config file of this agent that is on disk and does not parse, or null.
 * Unattended setup refuses such a file too (setup.ts), but only once it is
 * running: finding it here means no attempt is spent, and the agent is wired
 * on the pass after the file is fixed.
 */
export function unparseableConfig(
  agentId: string,
  home: string
): { file: string; format: 'JSON' | 'TOML' | 'YAML' } | null {
  const spec = AGENT_SPECS.find((s) => s.id === agentId);
  if (!spec) return null;
  const files: Array<{ file: string; format: 'JSON' | 'TOML' | 'YAML' }> = [];
  if (spec.hookFile)
    files.push({ file: spec.hookFile(home), format: spec.hookFormat === 'yaml' ? 'YAML' : 'JSON' });
  if (spec.mcpFile)
    files.push({ file: spec.mcpFile(home), format: spec.mcpFormat === 'toml' ? 'TOML' : 'JSON' });
  for (const f of files) {
    let text: string;
    try {
      text = fs.readFileSync(f.file, 'utf-8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') continue;
      return f; // there and unreadable: not something to write over unasked
    }
    // An empty file holds nothing to lose, and setup reads it as no config
    // (Antigravity creates its mcp_config.json as a 0-byte file).
    if (text.trim() === '') continue;
    try {
      if (f.format === 'TOML') parseToml(text);
      else if (f.format === 'YAML') yaml.parse(text);
      else JSON.parse(text);
    } catch {
      return f;
    }
  }
  return null;
}

/** End the child this module started, and whatever it started (Codex's app-server). */
function endChild(child: ChildProcess, signal: NodeJS.Signals): void {
  try {
    if (process.platform !== 'win32' && child.pid !== undefined) {
      process.kill(-child.pid, signal); // its own process group (detached below)
    } else {
      child.kill(signal);
    }
  } catch {
    /* already gone */
  }
}

/**
 * Run `node9 agents add <id>` unattended. Resolves, never rejects, and only
 * once the child is gone: what the caller reads next is what the child left.
 */
function runAgentsAdd(
  agentId: string,
  command: { node: string; cli: string },
  home: string,
  timeoutMs: number,
  restore: boolean
): Promise<{ exit: 'ok' | 'failed' | 'timeout'; detail: string }> {
  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let stderrTail = '';
    const timers: NodeJS.Timeout[] = [];
    const finish = (exit: 'ok' | 'failed' | 'timeout', detail: string): void => {
      if (settled) return;
      settled = true;
      for (const t of timers) clearTimeout(t);
      resolve({ exit, detail });
    };

    let child: ChildProcess;
    try {
      child = spawn(command.node, [command.cli, 'agents', 'add', agentId], {
        // HOME, never the folder this daemon was started in: setup reads
        // `node9.config.json` from its working directory.
        cwd: home,
        stdio: ['ignore', 'ignore', 'pipe'],
        detached: process.platform !== 'win32',
        env: {
          ...process.env,
          NODE9_NONINTERACTIVE: '1',
          NODE9_UNATTENDED: '1',
          // Lost hooks put back: none of the user's own entries is changed.
          NODE9_UNATTENDED_RESTORE: restore ? '1' : '',
        },
      });
    } catch (err) {
      finish('failed', err instanceof Error ? err.message : String(err));
      return;
    }
    // An 'error' event with no listener is an uncaught exception in the daemon.
    child.on('error', (err: Error) => finish('failed', err.message));
    child.stderr?.on('data', (chunk: Buffer) => {
      stderrTail = (stderrTail + chunk.toString('utf-8')).slice(-STDERR_TAIL);
    });
    child.on('close', (code, signal) => {
      if (timedOut) finish('timeout', `no result after ${timeoutMs} ms`);
      else if (code === 0) finish('ok', '');
      else finish('failed', `exit ${code ?? signal ?? 'unknown'}: ${stderrTail.trim()}`);
    });
    timers.push(
      setTimeout(() => {
        timedOut = true;
        endChild(child, 'SIGTERM');
        timers.push(setTimeout(() => endChild(child, 'SIGKILL'), KILL_GRACE_MS));
        // 'close' is what resolves. Should it never come, the pass still goes on.
        timers.push(
          setTimeout(
            () => finish('timeout', `no result after ${timeoutMs} ms`),
            KILL_GRACE_MS + 1_000
          )
        );
      }, timeoutMs)
    );
  });
}

/**
 * The node and CLI script the child runs. On POSIX the ones the hook shim
 * names: the node9 an attended setup chose. Null when there is none to trust
 * (no shim, or it names a node or a cli.js that is gone): then nothing is run.
 */
function setupCommand(opts: AutoWireOptions, home: string): { node: string; cli: string } | null {
  let command: { node: string; cli: string } | null;
  if (opts.cliScript !== undefined) {
    command = { node: process.execPath, cli: opts.cliScript };
  } else if (process.platform === 'win32') {
    // No shims on Windows: a hook there is `node "<cli.js>"`, with node from PATH.
    command = { node: process.execPath, cli: process.argv[1] ?? '' };
  } else {
    command = readShimTargets(shimPath('hook', home));
  }
  if (!command || !path.isAbsolute(command.cli)) return null;
  return fs.existsSync(command.cli) && fs.existsSync(command.node) ? command : null;
}

/** Is node9 really in the agent now: its hooks for a hook agent, else its MCP entry. */
function hooksOrMcpWired(row: AgentWiringRow): boolean {
  return row.protection === 'hooks' ? row.wireState === 'wired' : row.isProtected;
}

/**
 * Run the setup for one agent and read back, from the agent's own config, what
 * is true after it. `gap`: node9 is in the config and does not check the agent
 * yet, with the verdict's reason. `after` is undefined when it cannot be read.
 */
async function runSetupAndReadBack(
  agentId: string,
  command: { node: string; cli: string },
  home: string,
  timeoutMs: number,
  restore = false
): Promise<{
  run: { exit: 'ok' | 'failed' | 'timeout'; detail: string };
  after: AgentWiringRow | undefined;
  gap: AgentGapReason | undefined;
}> {
  const run = await runAgentsAdd(agentId, command, home, timeoutMs, restore);
  let after: AgentWiringRow | undefined;
  let gap: AgentGapReason | undefined;
  try {
    after = getAgentWiring(home).find((a) => a.id === agentId);
    if (after?.isProtected) {
      const verdict = agentVerdict(after, home);
      if (verdict.protection === 'not-protected') gap = verdict.reason;
    }
  } catch {
    after = undefined;
    gap = undefined;
  }
  return { run, after, gap };
}

/**
 * Add node9 to each agent, one at a time. The caller has already left out an
 * agent that is not in AUTO_WIRE_AGENTS, that the user removed node9 from, or
 * that has an attempt on record. A pass can take minutes, so each of those is
 * asked again right before its own run: an agent the user removed, a
 * `node9 pause`, or an attempt another daemon made in the meantime counts.
 */
export async function autoWireAgents(
  rows: AgentWiringRow[],
  home: string = os.homedir(),
  opts: AutoWireOptions = {},
  /** Agents the user removed node9 from that the workspace switch adds it to
   *  all the same, once (decision D1): their removal is not asked again here. */
  overDeclined: ReadonlySet<string> = new Set()
): Promise<AutoWireResult[]> {
  const results: AutoWireResult[] = [];
  const command = setupCommand(opts, home);
  for (const row of rows) {
    if (!AUTO_WIRE_AGENTS.has(row.id)) {
      results.push({ outcome: 'not-run', row });
      continue;
    }
    if (checkPause().paused) break; // the rest stay open for a later pass
    if (!declinedIsReadable()) continue;
    if (loadDeclined().has(row.id) && !overDeclined.has(row.id)) continue;
    if (loadAutoWireAttempts()[row.id]) continue;

    const broken = unparseableConfig(row.id, home);
    if (broken) {
      results.push({ outcome: 'unparseable', row, ...broken });
      continue;
    }
    // The attempt is on record before anything runs. If it cannot be recorded
    // there is no attempt: one the daemon cannot remember could repeat hourly.
    if (!command || !recordAutoWireAttempt(row.id, 'started', Date.now())) {
      appendToLog(HOOK_DEBUG_LOG, {
        event: 'agent-auto-wire',
        agent: row.id,
        outcome: 'not-run',
        error: command ? 'attempt could not be recorded' : 'no node9 to run the setup with',
      });
      results.push({ outcome: 'not-run', row });
      continue;
    }

    const { run, after, gap } = await runSetupAndReadBack(
      row.id,
      command,
      home,
      opts.timeoutMs ?? DEFAULT_TIMEOUT_MS
    );
    const wired = after?.isProtected === true;
    const step: AutoWireStep | undefined =
      wired && after ? (hooksOrMcpWired(after) ? gap : 'mcp-only') : undefined;
    const outcome = wired ? 'wired' : run.exit === 'timeout' ? 'timeout' : 'failed';
    // `mcp-only` on record: this agent never had hooks, so the lost-hooks pass
    // does not take their absence for hooks an update removed.
    recordAutoWireAttempt(row.id, step === 'mcp-only' ? 'mcp-only' : outcome, Date.now());
    appendToLog(HOOK_DEBUG_LOG, {
      event: 'agent-auto-wire',
      agent: row.id,
      outcome,
      ...(step ? { step } : {}),
      ...(run.detail ? { error: run.detail } : {}),
    });

    if (wired && after) {
      // `agents add` does this bookkeeping itself, at its very end. A setup that
      // wired the hooks and then stopped (a second file it refused to touch)
      // never got there.
      recordHookBaseline(row.id, Date.now());
      clearUnwiredMarks(row.id);
      results.push({ outcome: 'wired', row: after, ...(step ? { step } : {}) });
    } else {
      results.push({ outcome, row });
    }
  }
  return results;
}

// ── Lost hooks (phase 4c) ─────────────────────────────────────────────────────

/** How often the daemon puts node9's hooks back on one agent by itself. */
export const READD_LIMIT = 3;
export const READD_WINDOW_MS = 7 * 24 * 3600_000;

export type ReAddResult =
  /** The hooks are back. `step`: and one thing is still open (Codex trust). */
  | { outcome: 'restored'; row: AgentWiringRow; step?: AgentGapReason }
  /** A config file of the agent cannot be used: nothing was run or written. */
  | { outcome: 'unparseable'; row: AgentWiringRow; file: string; format: 'JSON' | 'TOML' | 'YAML' }
  /** The limit was reached just now: nothing was run, and the daemon stops. */
  | { outcome: 'gave-up'; row: AgentWiringRow }
  /** The setup ran and the hooks are still gone, or it could not be run. */
  | { outcome: 'failed' | 'timeout' | 'not-run'; row: AgentWiringRow };

/**
 * Put node9's hooks back on each agent, one at a time: agents node9 protects
 * (in the baseline) whose hooks are gone. The caller has already left out an
 * agent outside AUTO_WIRE_AGENTS and one whose record says stop. Each is asked
 * again right before its own run, as in autoWireAgents: `node9 pause`, a
 * `node9 agents remove`, or a re-add another daemon started in the meantime.
 */
export async function reAddLostHooks(
  rows: AgentWiringRow[],
  home: string = os.homedir(),
  opts: AutoWireOptions = {}
): Promise<ReAddResult[]> {
  const results: ReAddResult[] = [];
  const command = setupCommand(opts, home);
  for (const row of rows) {
    if (!AUTO_WIRE_AGENTS.has(row.id)) {
      results.push({ outcome: 'not-run', row });
      continue;
    }
    if (checkPause().paused) break; // the rest stay lost for a later pass
    // `node9 agents remove` since the pass began: no longer node9's to restore.
    if (!loadHookBaseline()[row.id]) continue;
    // The user's "no", for this agent or for one that loads the same hooks
    // file: writing the file would put node9 back there too.
    const group = hooksFileGroup(row.id, home);
    if (!declinedIsReadable()) continue;
    const declined = loadDeclined();
    if (group.some((id) => declined.has(id))) continue;
    // Back already: the user did it, or an agent that shares the file was
    // restored a moment ago in this same pass.
    try {
      if (getAgentWiring(home).find((a) => a.id === row.id)?.wireState === 'wired') continue;
    } catch {
      continue;
    }

    // One count per hooks file: the limit is on writes to the file, whichever
    // of the agents that load it the write was made for.
    const now = Date.now();
    const all = loadHookReadds();
    const records = group.flatMap((id) => (all[id] ? [all[id]] : []));
    if (
      records.some(
        (r) => r.startedAt !== undefined || r.failedAt !== undefined || r.gaveUpAt !== undefined
      )
    ) {
      continue;
    }
    const recent = [...new Set(records.flatMap((r) => r.at))]
      .filter((t) => now - t < READD_WINDOW_MS)
      .sort((x, y) => x - y);
    if (recent.length >= READD_LIMIT) {
      // "Stopped" is said only if it can be remembered: otherwise it would be
      // said every hour. Then the user gets the plain report instead.
      if (saveHookReadds(row.id, { at: recent, gaveUpAt: now })) {
        appendToLog(HOOK_DEBUG_LOG, {
          event: 'agent-hook-readd',
          agent: row.id,
          outcome: 'gave-up',
        });
        results.push({ outcome: 'gave-up', row });
      } else {
        results.push({ outcome: 'not-run', row });
      }
      continue;
    }

    const broken = unparseableConfig(row.id, home);
    if (broken) {
      results.push({ outcome: 'unparseable', row, ...broken });
      continue;
    }
    // On record before anything runs: a re-add that is not counted has no limit.
    const at = [...recent, now];
    if (!command || !saveHookReadds(row.id, { at, startedAt: now })) {
      appendToLog(HOOK_DEBUG_LOG, {
        event: 'agent-hook-readd',
        agent: row.id,
        outcome: 'not-run',
        error: command ? 're-add could not be recorded' : 'no node9 to run the setup with',
      });
      results.push({ outcome: 'not-run', row });
      continue;
    }

    const { run, after, gap } = await runSetupAndReadBack(
      row.id,
      command,
      home,
      opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      true
    );
    // Its hooks, not just any trace of node9: that is what was lost.
    const restored = after?.wireState === 'wired' ? after : undefined;
    const notRestored = run.exit === 'timeout' ? 'timeout' : 'failed';
    saveHookReadds(row.id, restored ? { at } : { at, failedAt: Date.now() });
    appendToLog(HOOK_DEBUG_LOG, {
      event: 'agent-hook-readd',
      agent: row.id,
      outcome: restored ? 'restored' : notRestored,
      ...(gap ? { step: gap } : {}),
      ...(run.detail ? { error: run.detail } : {}),
    });
    if (restored)
      results.push({ outcome: 'restored', row: restored, ...(gap ? { step: gap } : {}) });
    else results.push({ outcome: notRestored, row });
  }
  return results;
}

// ── What the user is told ─────────────────────────────────────────────────────

/** Said after what was done, when the switch is the workspace's and not the user's. */
const FROM_WORKSPACE = ' Your workspace turns this on for new agents.';

/**
 * node9 was added, and a restart of the agent turns it on. `managed`: the
 * switch came from the workspace, so the user did not ask for this themselves.
 */
export function autoWiredNotification(
  rows: Array<{ id: string; label: string }>,
  managed = false
): {
  title: string;
  body: string;
} {
  const one = rows.length === 1;
  const names = listWords(rows.map((r) => r.label));
  return {
    title: one ? `node9: added to ${names}` : `node9: added to ${rows.length} agents`,
    body:
      `node9 was added to ${names} on this machine. ` +
      `Restart ${one ? names : 'them'} to turn it on. ` +
      `To undo: ${rows.map((r) => `node9 agents remove ${r.id}`).join(', ')}` +
      (managed ? `.${FROM_WORKSPACE}` : ''),
  };
}

/** node9's lost hooks were put back, and a restart of the agent turns them on. */
export function hooksRestoredNotification(rows: Array<{ id: string; label: string }>): {
  title: string;
  body: string;
} {
  const one = rows.length === 1;
  const names = listWords(rows.map((r) => r.label));
  return {
    title: one ? `node9: back on ${names}` : `node9: back on ${rows.length} agents`,
    body:
      `${names} had lost node9's hooks (likely an update${one ? ` of ${names}` : ''}), ` +
      `and node9 put them back. Restart ${one ? names : 'them'} to turn it on. ` +
      `To stop this: ${rows.map((r) => `node9 agents remove ${r.id}`).join(', ')}`,
  };
}

/** The limit was reached: node9 stops putting its hooks back on this agent. */
export function hooksKeepBeingRemovedNotification(row: { label: string }): {
  title: string;
  body: string;
} {
  return {
    title: `⚠️ node9: keeps being removed from ${row.label}`,
    body:
      `node9 tried ${READD_LIMIT} times in 7 days to put its hooks back on ${row.label} ` +
      `and they are gone again. Something on this machine removes them, so node9 stopped. ` +
      `Run: node9 doctor`,
  };
}

/**
 * node9 is in the agent's config and does not run yet: the one thing left, by
 * reason. `restored`: its hooks were put back, where the default is a first add.
 */
export function autoWireStepNotification(
  row: { label: string },
  reason: AutoWireStep,
  restored = false
): { title: string; body: string } {
  const title = `node9: one step left for ${row.label}`;
  const did = restored
    ? `node9 put its hooks back on ${row.label}`
    : `node9 was added to ${row.label}`;
  if (reason === 'mcp-only')
    return {
      title,
      body:
        `node9 was added to the MCP servers of ${row.label} only: its hooks file could not ` +
        `be changed, so its own commands are not checked. Run: node9 doctor`,
    };
  if (reason === 'codex-hooks-disabled')
    return {
      title,
      body:
        `${did}, but hooks are turned off in ~/.codex/config.toml ` +
        `([features].hooks = false), so node9 does not run there.`,
    };
  if (reason === 'codex-never-trusted')
    return {
      title,
      body:
        `${did}. Open ${row.label} and trust node9's hooks: ` +
        `until then node9 does not run there.`,
    };
  return {
    title,
    body: `${did} and does not run there yet. Run: node9 doctor`,
  };
}

/**
 * A config file does not parse, so node9 changed nothing. `restoring`: it was
 * about to put its lost hooks back, where the default is a first add.
 */
export function autoWireLeftAloneNotification(
  row: { label: string },
  file: string,
  format: string,
  home: string,
  restoring = false
): { title: string; body: string } {
  const shown = file.startsWith(home + path.sep) ? `~${file.slice(home.length)}` : file;
  return {
    title: restoring
      ? `⚠️ node9: could not put its hooks back on ${row.label}`
      : `⚠️ node9: could not add itself to ${row.label}`,
    body:
      `${shown} could not be read as ${format}, so node9 left ${row.label} as it is. ` +
      `Fix the file and node9 ${restoring ? 'puts its hooks back' : 'adds itself'} on its next check.`,
  };
}
