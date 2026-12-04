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
import { AGENT_SPECS, getAgentWiring, type AgentWiringRow } from '../agent-wiring';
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
  recordAutoWireAttempt,
  recordHookBaseline,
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
  timeoutMs: number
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
        env: { ...process.env, NODE9_NONINTERACTIVE: '1', NODE9_UNATTENDED: '1' },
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
 * Add node9 to each agent, one at a time. The caller has already left out an
 * agent that is not in AUTO_WIRE_AGENTS, that the user removed node9 from, or
 * that has an attempt on record. A pass can take minutes, so each of those is
 * asked again right before its own run: an agent the user removed, a
 * `node9 pause`, or an attempt another daemon made in the meantime counts.
 */
export async function autoWireAgents(
  rows: AgentWiringRow[],
  home: string = os.homedir(),
  opts: AutoWireOptions = {}
): Promise<AutoWireResult[]> {
  const results: AutoWireResult[] = [];
  const command = setupCommand(opts, home);
  for (const row of rows) {
    if (!AUTO_WIRE_AGENTS.has(row.id)) {
      results.push({ outcome: 'not-run', row });
      continue;
    }
    if (checkPause().paused) break; // the rest stay open for a later pass
    if (!declinedIsReadable() || loadDeclined().has(row.id)) continue;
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

    const run = await runAgentsAdd(row.id, command, home, opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);

    // What is true now, read from the agent's own config.
    let after: AgentWiringRow | undefined;
    let step: AutoWireStep | undefined;
    try {
      after = getAgentWiring(home).find((a) => a.id === row.id);
      if (after?.isProtected) {
        const verdict = agentVerdict(after, home);
        if (!hooksOrMcpWired(after)) step = 'mcp-only';
        else if (verdict.protection === 'not-protected') step = verdict.reason;
      }
    } catch {
      after = undefined;
    }
    const wired = after?.isProtected === true;
    const outcome = wired ? 'wired' : run.exit === 'timeout' ? 'timeout' : 'failed';
    recordAutoWireAttempt(row.id, outcome, Date.now());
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

// ── What the user is told ─────────────────────────────────────────────────────

/** node9 was added, and a restart of the agent turns it on. */
export function autoWiredNotification(rows: Array<{ id: string; label: string }>): {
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
      `To undo: ${rows.map((r) => `node9 agents remove ${r.id}`).join(', ')}`,
  };
}

/** node9 was added and does not run yet: the one thing left, by reason. */
export function autoWireStepNotification(
  row: { label: string },
  reason: AutoWireStep
): { title: string; body: string } {
  const title = `node9: one step left for ${row.label}`;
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
        `node9 was added to ${row.label}, but hooks are turned off in ~/.codex/config.toml ` +
        `([features].hooks = false), so node9 does not run there.`,
    };
  if (reason === 'codex-never-trusted')
    return {
      title,
      body:
        `node9 was added to ${row.label}. Open ${row.label} and trust node9's hooks: ` +
        `until then node9 does not run there.`,
    };
  return {
    title,
    body: `node9 was added to ${row.label} and does not run there yet. Run: node9 doctor`,
  };
}

/** A config file does not parse, so node9 changed nothing. */
export function autoWireLeftAloneNotification(
  row: { label: string },
  file: string,
  format: string,
  home: string
): { title: string; body: string } {
  const shown = file.startsWith(home + path.sep) ? `~${file.slice(home.length)}` : file;
  return {
    title: `⚠️ node9: could not add itself to ${row.label}`,
    body:
      `${shown} could not be read as ${format}, so node9 left ${row.label} as it is. ` +
      `Fix the file and node9 adds itself on its next check.`,
  };
}
