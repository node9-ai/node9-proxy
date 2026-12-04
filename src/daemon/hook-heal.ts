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
// (node9-proxy#522). Still no writes to agent configs, unless the user turned
// `settings.agentAutoWire` on: then node9 is added to such an agent, once, by
// agent-auto-wire.ts, and the user is told what was done.
//
// Mirrors mcp-reconciler.ts (same loop shape + notification channel). Persistence
// lives in hook-baseline.ts (pure fs) to avoid an import cycle with setup.
import os from 'os';
import { AGENT_SPECS, getAgentWiring, type AgentWiringRow } from '../agent-wiring';
import { agentVerdict } from '../agent-verdict';
import { sendDesktopNotification } from '../ui/native';
import { getConfig } from '../config';
import { checkPause } from '../auth/state';
import {
  addPendingUnwiredNotice,
  keepPendingUnwiredNotice,
  listWords,
} from '../notices/unwired-agent-notice';
import {
  AUTO_WIRE_AGENTS,
  autoWireAgents,
  autoWiredNotification,
  autoWireLeftAloneNotification,
  autoWireStepNotification,
  type AutoWireOptions,
} from './agent-auto-wire';
import {
  declinedIsReadable,
  loadAutoWireAttempts,
  loadDeclined,
  recordAutoWireAttempt,
  loadHookBaseline,
  loadNotified,
  loadUnwiredNudged,
  saveNotified,
  saveUnwiredNudged,
  seedHookBaselineIfEmpty,
} from './hook-baseline';

const DEFAULT_INTERVAL_MIN = 60;

/** True while a pass is still adding node9 to agents (a child process each). */
let autoWireRunning = false;

/**
 * One detection pass. Exported for tests. Everything it tells the user about is
 * found and said before it returns; the promise is the auto-wire part
 * (`settings.agentAutoWire`), the only part that changes an agent config, and
 * it resolves at once when that is off. It never rejects.
 */
export function runHookHeal(
  home: string = os.homedir(),
  autoWire: AutoWireOptions = {}
): Promise<void> {
  if (checkPause().paused) return Promise.resolve(); // respect `node9 pause`

  const wiring = getAgentWiring(home);

  // First run: seed intent from what's governed now (existing installs get coverage
  // without a re-init). A seeding pass has no prior intent to diff against, so it
  // skips the lost-hooks check; the never-wired check below still runs.
  const wiredNow = wiring.filter((a) => a.wireState === 'wired').map((a) => a.id);
  const seeded = seedHookBaselineIfEmpty(wiredNow, Date.now());

  const baseline = loadHookBaseline();
  if (!seeded) nudgeLostHooks(wiring, baseline);
  return handleNeverWired(wiring, baseline, home, autoWire);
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
 * `node9 init`. The verdict is the one `node9 doctor` prints and the dashboard
 * shows, so an app with nothing to check (Claude Desktop with no MCP server) is
 * left out, and an MCP-only agent with unwrapped servers (Windsurf) is in.
 *
 * Default: one notification per agent, ever, naming the command. With
 * `settings.agentAutoWire` on, node9 is added to the agent instead (one
 * attempt per agent, ever), and the notification says what was done.
 */
function handleNeverWired(
  wiring: AgentWiringRow[],
  baseline: Record<string, unknown>,
  home: string,
  autoWire: AutoWireOptions
): Promise<void> {
  // node9 protects no agent on this machine (`init --skip-setup`, or right
  // after `node9 uninstall`): nothing was "left out", so nothing to say or do.
  if (Object.keys(baseline).length === 0) return Promise.resolve();
  // The previous pass is still adding node9 to agents: what is open is moving
  // under it, and this pass would report an agent that is being wired.
  if (autoWireRunning) return Promise.resolve();

  const declined = loadDeclined();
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

  // Which of them node9 adds itself to, when the user asked for that.
  let toWire: AgentWiringRow[] = [];
  if (autoWireIsOn()) {
    settleInterruptedAttempts(wiring);
    const attempts = loadAutoWireAttempts();
    toWire = open.filter(
      (a) =>
        AUTO_WIRE_AGENTS.has(a.id) && !attempts[a.id] && !sharesHooksWithDeclined(a, declined, home)
    );
  }

  nudgeNeverWired(
    open.filter((a) => !toWire.includes(a)),
    home
  );
  if (toWire.length === 0) return Promise.resolve();

  autoWireRunning = true;
  return wireAndTell(toWire, home, autoWire)
    .catch(() => {
      /* the pass never fails the daemon; the next one reports what is open */
    })
    .finally(() => {
      autoWireRunning = false;
    });
}

/**
 * The user's switch. Off when it cannot be read: a config that fails to load
 * must not stop the pass from reporting, which is all it did before the switch.
 * Off as well when the list of agents the user removed node9 from cannot be
 * trusted: it would read as empty, and node9 would add itself to one of them.
 */
function autoWireIsOn(): boolean {
  try {
    return getConfig().settings.agentAutoWire === true && declinedIsReadable();
  } catch {
    return false;
  }
}

/**
 * Two agents can load one hooks file (Copilot CLI and VS Code both read
 * ~/.copilot/hooks/node9.json). Wiring one of them writes that file, which
 * would put node9 back on the other after the user removed it there.
 */
function sharesHooksWithDeclined(a: AgentWiringRow, declined: Set<string>, home: string): boolean {
  const file = AGENT_SPECS.find((s) => s.id === a.id)?.hookFile?.(home);
  if (!file) return false;
  return AGENT_SPECS.some(
    (other) => other.id !== a.id && declined.has(other.id) && other.hookFile?.(home) === file
  );
}

/** Longer than any setup run can last (60 s deadline plus the time to end it). */
const INTERRUPTED_AFTER_MS = 5 * 60_000;

/**
 * An attempt still marked `started` long after it began: the daemon stopped
 * while the setup ran. The setup is its own process and may have finished, so
 * the user is told now what it did; without this, node9 would be in an agent's
 * config and nobody would have been told.
 */
function settleInterruptedAttempts(wiring: AgentWiringRow[]): void {
  const now = Date.now();
  const added: AgentWiringRow[] = [];
  for (const [id, attempt] of Object.entries(loadAutoWireAttempts())) {
    if (attempt.outcome !== 'started' || now - attempt.at < INTERRUPTED_AFTER_MS) continue;
    const row = wiring.find((a) => a.id === id);
    const wired = row?.isProtected === true;
    recordAutoWireAttempt(id, wired ? 'wired' : 'failed', now);
    if (wired && row) added.push(row);
  }
  if (added.length > 0) {
    const { title, body } = autoWiredNotification(added);
    sendDesktopNotification(title, body);
  }
}

/** One notification, once per agent, for agents that are installed and unwired. */
function nudgeNeverWired(open: AgentWiringRow[], home: string): void {
  const nudged = loadUnwiredNudged();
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

/** Add node9 to the agents, then say what happened to each. */
async function wireAndTell(
  toWire: AgentWiringRow[],
  home: string,
  autoWire: AutoWireOptions
): Promise<void> {
  const results = await autoWireAgents(toWire, home, autoWire);

  const added = results.flatMap((r) => (r.outcome === 'wired' && !r.step ? [r.row] : []));
  if (added.length > 0) {
    const { title, body } = autoWiredNotification(added);
    sendDesktopNotification(title, body);
  }
  const notified = loadNotified();
  let notifiedChanged = false;
  for (const r of results) {
    if (r.outcome !== 'wired' || !r.step) continue;
    const { title, body } = autoWireStepNotification(r.row, r.step);
    sendDesktopNotification(title, body);
    // node9 reached the MCP servers and not the hooks: the agent is in the
    // baseline with no hook, which the next pass would report as hooks an
    // update removed. The user has just been told what really happened.
    if (r.step === 'mcp-only' && !notified.has(r.row.id)) {
      notified.add(r.row.id);
      notifiedChanged = true;
    }
  }
  if (notifiedChanged) saveNotified(notified);

  // A config file that does not parse: told once. The agent stays open, and is
  // wired on the pass after the file is fixed (no attempt was spent on it).
  const nudged = loadUnwiredNudged();
  let nudgedChanged = false;
  for (const r of results) {
    if (r.outcome !== 'unparseable' || nudged.has(r.row.id)) continue;
    const { title, body } = autoWireLeftAloneNotification(r.row, r.file, r.format, home);
    sendDesktopNotification(title, body);
    nudged.add(r.row.id);
    nudgedChanged = true;
  }
  if (nudgedChanged) saveUnwiredNudged(nudged);

  // The setup ran and the agent is still not wired, or it could not run: the
  // user gets what they would have got with the switch off, the command.
  nudgeNeverWired(
    results.flatMap((r) =>
      r.outcome === 'failed' || r.outcome === 'timeout' || r.outcome === 'not-run' ? [r.row] : []
    ),
    home
  );
}

/** Start the heal loop: once at daemon start, then on the reconcile interval. */
export function startHookHeal(): void {
  const pass = (): void => {
    try {
      // The promise is the auto-wire part; it handles its own failures.
      void runHookHeal();
    } catch {
      /* never crash the daemon */
    }
  };
  setImmediate(pass);
  const schedule = (): void => {
    // Reuse the MCP reconcile cadence — hooks change rarely, no separate knob.
    const mins = getConfig().settings.mcpReconcileIntervalMinutes ?? DEFAULT_INTERVAL_MIN;
    const clamped = Math.min(Math.max(Math.round(mins), 5), 1440);
    const t = setTimeout(() => {
      pass();
      schedule();
    }, clamped * 60_000);
    t.unref();
  };
  schedule();
}
