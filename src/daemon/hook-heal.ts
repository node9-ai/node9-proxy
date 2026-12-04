// src/daemon/hook-heal.ts
// Agent-hook self-heal, P1 — detect + NUDGE (no config mutation).
//
// node9 governs an agent by installing hooks into that agent's own config. An
// agent's own update can silently rewrite that config and drop node9's hooks,
// leaving it ungoverned with no signal. `setupClaude()` already re-adds a missing
// hook on `node9 init` — this is the CONTINUOUS, passive version: on the daemon
// loop, watch for a node9-governed agent whose hooks went missing/stale and fire a
// ONE-shot nudge ("run node9 init"). No writes to agent configs in P1 — the
// mutating `node9 heal` / opt-in auto-heal are later phases.
//
// The same pass also covers an agent node9 was never wired into (installed after
// `node9 init`): the user is told once, with the command that adds node9 to it
// (node9-proxy#522). Still no writes to agent configs.
//
// Mirrors mcp-reconciler.ts (same loop shape + notification channel). Persistence
// lives in hook-baseline.ts (pure fs) to avoid an import cycle with setup.
import os from 'os';
import { getAgentWiring, type AgentWiringRow } from '../agent-wiring';
import { agentVerdict } from '../agent-verdict';
import { sendDesktopNotification } from '../ui/native';
import { getConfig } from '../config';
import { checkPause } from '../auth/state';
import { addPendingUnwiredNotice, keepPendingUnwiredNotice } from '../notices/unwired-agent-notice';
import {
  loadDeclined,
  loadHookBaseline,
  loadNotified,
  loadUnwiredNudged,
  saveNotified,
  saveUnwiredNudged,
  seedHookBaselineIfEmpty,
} from './hook-baseline';

const DEFAULT_INTERVAL_MIN = 60;

/** One detection pass. Exported for tests. NEVER mutates an agent config (P1). */
export function runHookHeal(home: string = os.homedir()): void {
  if (checkPause().paused) return; // respect `node9 pause`

  const wiring = getAgentWiring(home);

  // First run: seed intent from what's governed now (existing installs get coverage
  // without a re-init). A seeding pass has no prior intent to diff against, so it
  // skips the lost-hooks check; the never-wired check below still runs.
  const wiredNow = wiring.filter((a) => a.wireState === 'wired').map((a) => a.id);
  const seeded = seedHookBaselineIfEmpty(wiredNow, Date.now());

  const baseline = loadHookBaseline();
  if (!seeded) nudgeLostHooks(wiring, baseline);
  nudgeNeverWired(wiring, baseline, home);
}

/** A governed agent whose node9 hooks went missing: one nudge per episode. */
function nudgeLostHooks(wiring: AgentWiringRow[], baseline: Record<string, unknown>): void {
  const notified = loadNotified();

  const newlyWiped: string[] = [];
  let changed = false;

  for (const a of wiring) {
    const governed = !!baseline[a.id]; // node9 intends to govern it
    const wired = a.wireState === 'wired';
    // A restorable hook/shim surface. Excludes MCP-only agents (Windsurf): they
    // have no hooks, so wireState is never 'wired' — without this they'd be a
    // perpetual false candidate.
    const hookSurface = a.hooks.length > 0;

    if (governed && a.installed && hookSurface && !wired) {
      // Should be governed, the agent is present, but its node9 hooks are gone/
      // stale/invalid. Nudge ONCE per unwired episode.
      if (!notified.has(a.id)) {
        notified.add(a.id);
        newlyWiped.push(a.label);
        changed = true;
      }
    } else if (wired && notified.has(a.id)) {
      // Re-wired (user ran init) → clear so a future wipe nudges again.
      notified.delete(a.id);
      changed = true;
    }
  }

  if (newlyWiped.length > 0) {
    sendDesktopNotification(
      '⚠️ node9: protection removed',
      `${newlyWiped.join(', ')} lost node9's hooks (likely an agent update). ` +
        `Run: node9 heal  to restore protection.`
    );
  }
  if (changed) saveNotified(notified);
}

/** "A", "A and B", "A, B and C". */
function listWords(items: string[]): string {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

/** The notification for agents that are installed and were never wired. */
export function neverWiredNotification(agents: Array<{ label: string; setupCommand: string }>): {
  title: string;
  body: string;
} {
  const one = agents.length === 1;
  return {
    title: one
      ? '⚠️ node9: an agent is not checked'
      : `⚠️ node9: ${agents.length} agents are not checked`,
    body:
      `${listWords(agents.map((a) => a.label))} ${one ? 'is' : 'are'} installed and node9 ` +
      `does not check ${one ? 'it' : 'them'}. Run: ${agents.map((a) => a.setupCommand).join(', ')}`,
  };
}

/**
 * An agent that is installed, that node9 does not check, and that node9 was
 * never wired into (not in the baseline): typically installed after
 * `node9 init`. One notification per agent, ever, naming the command. The
 * verdict is the one `node9 doctor` prints and the dashboard shows, so an app
 * with nothing to check (Claude Desktop with no MCP server) is left out, and an
 * MCP-only agent with unwrapped servers (Windsurf) is in.
 */
function nudgeNeverWired(
  wiring: AgentWiringRow[],
  baseline: Record<string, unknown>,
  home: string
): void {
  // node9 protects no agent on this machine (`init --skip-setup`, or right
  // after `node9 uninstall`): nothing was "left out", so nothing to say.
  if (Object.keys(baseline).length === 0) return;

  const declined = loadDeclined();
  const nudged = loadUnwiredNudged();
  /** Installed, never wired, not declined, and `agents add` is the fix. */
  const open: AgentWiringRow[] = [];

  for (const a of wiring) {
    if (!a.installed || baseline[a.id] || declined.has(a.id)) continue;
    let verdict;
    try {
      verdict = agentVerdict(a, home);
    } catch {
      continue; // one unreadable agent must not hide the others
    }
    // Only where `agents add` is the fix: node9 was never added, or its hook
    // is absent. A broken settings file or an untrusted Codex hook needs
    // something else, and `node9 doctor` says what.
    if (verdict.protection !== 'not-protected') continue;
    if (verdict.reason !== 'not-set-up' && verdict.reason !== 'hook-missing') continue;
    open.push(a);
  }

  // The chat line still waiting for a session names only agents it is still
  // true for: one that was wired by hand or removed from the machine is dropped.
  keepPendingUnwiredNotice((id) => open.some((a) => a.id === id), home);

  const found = open.filter((a) => !nudged.has(a.id));
  if (found.length === 0) return;

  const { title, body } = neverWiredNotification(found);
  sendDesktopNotification(title, body);
  // The same agents, once, in the next Claude Code or Codex session.
  addPendingUnwiredNotice(
    found.map((a) => a.id),
    home
  );
  for (const a of found) nudged.add(a.id);
  saveUnwiredNudged(nudged);
}

/** Start the heal loop: once at daemon start, then on the reconcile interval. */
export function startHookHeal(): void {
  setImmediate(() => {
    try {
      runHookHeal();
    } catch {
      /* never crash daemon startup */
    }
  });
  const schedule = (): void => {
    // Reuse the MCP reconcile cadence — hooks change rarely, no separate knob.
    const mins = getConfig().settings.mcpReconcileIntervalMinutes ?? DEFAULT_INTERVAL_MIN;
    const clamped = Math.min(Math.max(Math.round(mins), 5), 1440);
    const t = setTimeout(() => {
      try {
        runHookHeal();
      } catch {
        /* swallow */
      }
      schedule();
    }, clamped * 60_000);
    t.unref();
  };
  schedule();
}
