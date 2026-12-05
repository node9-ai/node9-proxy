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
// agent-auto-wire.ts, and the user is told what was done. The same switch has
// the daemon put lost hooks back itself (at most 3 times per agent in 7 days),
// where the default is the nudge.
//
// Mirrors mcp-reconciler.ts (same loop shape + notification channel). Persistence
// lives in hook-baseline.ts (pure fs) to avoid an import cycle with setup.
import os from 'os';
import { AGENT_SPECS, getAgentWiring, hooksFileGroup, type AgentWiringRow } from '../agent-wiring';
import { agentVerdict } from '../agent-verdict';
import { sendDesktopNotification } from '../ui/native';
import { getConfig, getCredentials } from '../config';
import { auditLocalAllow } from '../auth/cloud';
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
  hooksKeepBeingRemovedNotification,
  hooksRestoredNotification,
  reAddLostHooks,
  type AutoWireOptions,
} from './agent-auto-wire';
import {
  autoWireAttemptsAreReadable,
  declinedIsReadable,
  hookReaddsAreReadable,
  loadAutoWireAttempts,
  loadDeclined,
  loadHookReadds,
  recordAutoWireAttempt,
  loadHookBaseline,
  loadNotified,
  loadUnwiredNudged,
  saveHookReadds,
  saveNotified,
  saveUnwiredNudged,
  seedHookBaselineIfEmpty,
} from './hook-baseline';

const DEFAULT_INTERVAL_MIN = 60;

/** True while a pass is still changing agent configs (a child process each). */
let autoWireRunning = false;

/**
 * One detection pass. Exported for tests. Everything it tells the user about is
 * found and said before it returns; the promise is the part that changes an
 * agent config (`settings.agentAutoWire`: lost hooks put back, node9 added to a
 * new agent), and it resolves at once when that is off. It never rejects.
 */
export function runHookHeal(
  home: string = os.homedir(),
  autoWire: AutoWireOptions = {}
): Promise<void> {
  if (checkPause().paused) return Promise.resolve(); // respect `node9 pause`
  // The previous pass is still changing agent configs: what is lost or open is
  // moving under it, and this pass would report an agent that is being handled.
  if (autoWireRunning) return Promise.resolve();

  const wiring = getAgentWiring(home);

  // First run: seed intent from what's governed now (existing installs get coverage
  // without a re-init). A seeding pass has no prior intent to diff against, so it
  // skips the lost-hooks check; the never-wired check below still runs.
  const wiredNow = wiring.filter((a) => a.wireState === 'wired').map((a) => a.id);
  const seeded = seedHookBaselineIfEmpty(wiredNow, Date.now());

  const baseline = loadHookBaseline();
  const { on, managed } = autoWireSwitch();
  const declined = loadDeclined();
  const toReAdd = seeded ? [] : handleLostHooks(wiring, baseline, declined, home, on);
  const toWire = handleNeverWired(wiring, baseline, declined, home, on, managed);
  if (toReAdd.length === 0 && toWire.rows.length === 0) return Promise.resolve();

  autoWireRunning = true;
  const work = async (): Promise<void> => {
    // Each on its own: a failure in one must not skip the other. The pass never
    // fails the daemon; the next one reports what is still lost or open.
    if (toReAdd.length > 0) await reAddAndTell(toReAdd, home, autoWire).catch(() => {});
    if (toWire.rows.length > 0) await wireAndTell(toWire, home, autoWire, managed).catch(() => {});
  };
  return work().finally(() => {
    autoWireRunning = false;
  });
}

/** A lost agent the daemon restores, and those that get their hooks back with
 *  it because they load the same hooks file (Copilot CLI and VS Code). */
interface LostAgent {
  row: AgentWiringRow;
  also: AgentWiringRow[];
}

/** The nudge for agents node9 protects whose hooks are gone. */
function lostHooksNotification(labels: string[]): { title: string; body: string } {
  return {
    title: '⚠️ node9: protection removed',
    body:
      `${labels.join(', ')} lost node9's hooks (likely an agent update). ` +
      `Run: node9 heal  to restore protection.`,
  };
}

/**
 * A governed agent whose node9 hooks went missing. Default: one nudge per
 * episode, naming `node9 heal`. With `settings.agentAutoWire` on, the agents
 * returned are the ones the daemon puts the hooks back on itself (the caller
 * runs that); the nudge is for the rest.
 */
function handleLostHooks(
  wiring: AgentWiringRow[],
  baseline: Record<string, unknown>,
  declined: Set<string>,
  home: string,
  autoWireOn: boolean
): LostAgent[] {
  // A record that cannot be read counts nothing: no re-add on the strength of it.
  const mayReAdd = autoWireOn && hookReaddsAreReadable();
  if (mayReAdd) settleInterruptedReadds(wiring);
  const readds = loadHookReadds();
  const attempts = loadAutoWireAttempts();
  const notified = loadNotified();

  const toReAdd: LostAgent[] = [];
  /** One setup run per hooks file, by the ids that load it. */
  const byHooksFile = new Map<string, LostAgent>();
  const newlyWiped: string[] = [];
  let changed = false;

  for (const a of wiring) {
    const governed = !!baseline[a.id]; // node9 intends to govern it
    const wired = a.wireState === 'wired';
    // A restorable hook/shim surface. Excludes MCP-only agents (Windsurf): they
    // have no hooks, so wireState is never 'wired' — without this they'd be a
    // perpetual false candidate.
    const hookSurface = a.hooks.length > 0;
    const rec = readds[a.id];

    if (governed && a.installed && hookSurface && !wired) {
      // Should be governed, the agent is present, but its node9 hooks are gone/
      // stale/invalid.
      // `mcp-only`: node9 itself added this agent and never got to its hooks.
      // They are not lost, and the user was told what is open back then.
      if (mayReAdd && AUTO_WIRE_AGENTS.has(a.id) && attempts[a.id]?.outcome !== 'mcp-only') {
        // The count, the stop and the user's "no" are per hooks file: what is
        // on record for any agent that loads the file holds for all of them.
        const group = hooksFileGroup(a.id, home);
        const records = group.flatMap((id) => (readds[id] ? [readds[id]] : []));
        // A re-add of the file is running right now (another daemon): not ours
        // to start again, and not lost for good yet.
        if (records.some((r) => r.startedAt !== undefined)) continue;
        const stopped = records.some((r) => r.failedAt !== undefined || r.gaveUpAt !== undefined);
        // `node9 agents remove`, for this agent or one that shares the file.
        // (A removed agent can be back in the baseline: the first pass on an
        // empty baseline seeds whatever reads as wired.)
        const refused = group.some((id) => declined.has(id));
        if (!stopped && !refused) {
          const key = group.join(' ');
          const first = byHooksFile.get(key);
          if (first) {
            first.also.push(a);
          } else {
            const entry: LostAgent = { row: a, also: [] };
            byHooksFile.set(key, entry);
            toReAdd.push(entry);
          }
          continue;
        }
      }
      // Nudge ONCE per unwired episode.
      if (!notified.has(a.id)) {
        notified.add(a.id);
        newlyWiped.push(a.label);
        changed = true;
      }
    } else if (wired) {
      if (notified.has(a.id)) {
        // Re-wired (user ran init) → clear so a future wipe nudges again.
        notified.delete(a.id);
        changed = true;
      }
      // The hooks are back, however that happened: if they are lost again it is
      // a new episode, and one failed re-add no longer stands in its way.
      if (rec?.failedAt !== undefined) {
        saveHookReadds(a.id, {
          at: rec.at,
          ...(rec.startedAt !== undefined ? { startedAt: rec.startedAt } : {}),
          ...(rec.gaveUpAt !== undefined ? { gaveUpAt: rec.gaveUpAt } : {}),
        });
      }
      // Its hooks are there now (someone added them): from here on, hooks that
      // go missing on this agent are lost hooks like any other.
      const attempt = attempts[a.id];
      if (attempt?.outcome === 'mcp-only') recordAutoWireAttempt(a.id, 'wired', attempt.at);
    }
  }

  if (newlyWiped.length > 0) {
    const { title, body } = lostHooksNotification(newlyWiped);
    sendDesktopNotification(title, body);
  }
  if (changed) saveNotified(notified);
  return toReAdd;
}

/**
 * A re-add still marked as started long after it began: the daemon stopped
 * while the setup ran. The setup is its own process and may have finished, so
 * the user is told now what it did. One that did not bring the hooks back is a
 * failed re-add, and the pass reports the agent like any other.
 */
function settleInterruptedReadds(wiring: AgentWiringRow[]): void {
  const now = Date.now();
  const restored: AgentWiringRow[] = [];
  for (const [id, rec] of Object.entries(loadHookReadds())) {
    if (rec.startedAt === undefined || now - rec.startedAt < INTERRUPTED_AFTER_MS) continue;
    const row = wiring.find((a) => a.id === id);
    const back = row?.wireState === 'wired';
    const kept = rec.gaveUpAt !== undefined ? { gaveUpAt: rec.gaveUpAt } : {};
    saveHookReadds(id, back ? { at: rec.at, ...kept } : { at: rec.at, ...kept, failedAt: now });
    if (back && row) restored.push(row);
  }
  if (restored.length > 0) {
    const { title, body } = hooksRestoredNotification(restored);
    sendDesktopNotification(title, body);
  }
}

/** Put the lost hooks back, then say what happened to each agent. */
async function reAddAndTell(
  toReAdd: LostAgent[],
  home: string,
  autoWire: AutoWireOptions
): Promise<void> {
  const results = await reAddLostHooks(
    toReAdd.map((t) => t.row),
    home,
    autoWire
  );
  // What is true now for the agents that share a restored file.
  let wiredNow = new Set<string>();
  try {
    wiredNow = new Set(
      getAgentWiring(home)
        .filter((a) => a.wireState === 'wired')
        .map((a) => a.id)
    );
  } catch {
    /* only the agent the setup ran for is named */
  }

  const notified = loadNotified();
  let changed = false;
  /** Told once per episode, like the nudge: the same set keeps count. */
  const firstTime = (rows: AgentWiringRow[]): AgentWiringRow[] => {
    const fresh = rows.filter((r) => !notified.has(r.id));
    for (const r of fresh) notified.add(r.id);
    if (fresh.length > 0) changed = true;
    return fresh;
  };

  const back: AgentWiringRow[] = [];
  const stillLost: AgentWiringRow[] = [];
  for (const r of results) {
    const also = toReAdd.find((t) => t.row.id === r.row.id)?.also ?? [];
    if (r.outcome === 'restored') {
      const restored = [r.row, ...also.filter((a) => wiredNow.has(a.id))];
      for (const a of restored) reportAgentChange(a.id, 'agent-hooks-restored');
      if (r.step) {
        const { title, body } = autoWireStepNotification(r.row, r.step, true);
        sendDesktopNotification(title, body);
      } else {
        back.push(...restored);
      }
      // An earlier nudge about this episode is over: the next wipe is a new one.
      for (const a of restored) if (notified.delete(a.id)) changed = true;
    } else if (r.outcome === 'gave-up') {
      const all = [r.row, ...also];
      for (const a of all) reportAgentChange(a.id, 'agent-hooks-keep-removed');
      const { title, body } = hooksKeepBeingRemovedNotification({
        label: listWords(all.map((a) => a.label)),
      });
      sendDesktopNotification(title, body);
      firstTime(all); // said just now: not also as "protection removed" next pass
    } else if (r.outcome === 'unparseable') {
      // Nothing was spent on it: put back on the pass after the file is fixed.
      if (firstTime([r.row, ...also]).some((a) => a.id === r.row.id)) {
        const { title, body } = autoWireLeftAloneNotification(r.row, r.file, r.format, home, true);
        sendDesktopNotification(title, body);
      }
    } else {
      // The setup ran and the hooks are still gone, or it could not run: the
      // user gets what they would have got with the switch off.
      stillLost.push(...firstTime([r.row, ...also]));
    }
  }
  if (back.length > 0) {
    const { title, body } = hooksRestoredNotification(back);
    sendDesktopNotification(title, body);
  }
  if (stillLost.length > 0) {
    const { title, body } = lostHooksNotification(stillLost.map((a) => a.label));
    sendDesktopNotification(title, body);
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
 * `settings.agentAutoWire` on, the agents returned are the ones node9 is added
 * to instead (one attempt per agent, ever; the caller runs that and says what
 * was done), and the notification is for the rest.
 */
function handleNeverWired(
  wiring: AgentWiringRow[],
  baseline: Record<string, unknown>,
  declined: Set<string>,
  home: string,
  autoWireOn: boolean,
  managed: boolean
): NewAgents {
  // node9 protects no agent on this machine (`init --skip-setup`, or right
  // after `node9 uninstall`): nothing was "left out", so nothing to say or do.
  if (Object.keys(baseline).length === 0) return { rows: [], overDeclined: new Set() };

  const attempts = autoWireOn ? loadAutoWireAttempts() : {};
  /** Installed, never wired, not declined, and `agents add` is the fix. */
  const open: AgentWiringRow[] = [];
  /**
   * Decision D1: the workspace switch wins over an earlier `agents remove`,
   * once. An agent the user removed node9 from is added to all the same when
   * the switch is the workspace's and no attempt was ever made for it. The
   * attempt is then on record, so a second removal stays a removal.
   */
  const overDeclined: AgentWiringRow[] = [];

  for (const a of wiring) {
    if (!a.installed || baseline[a.id]) continue;
    const removed = declined.has(a.id);
    if (removed && !(managed && AUTO_WIRE_AGENTS.has(a.id) && !attempts[a.id])) continue;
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
    (removed ? overDeclined : open).push(a);
  }

  // The chat line still waiting for a session names only agents it is still
  // true for: one that was wired by hand or removed from the machine is dropped.
  keepPendingUnwiredNotice((id) => open.some((a) => a.id === id), home);

  // Which of them node9 adds itself to, when the user or the workspace asked.
  let toWire: AgentWiringRow[] = [];
  if (autoWireOn) {
    settleInterruptedAttempts(wiring, managed);
    const settled = loadAutoWireAttempts();
    // A removal the workspace is about to override no longer protects the
    // agent that shares its hooks file; every other removal still does.
    const stillDeclined = new Set(
      [...declined].filter((id) => !overDeclined.some((a) => a.id === id))
    );
    toWire = [...open, ...overDeclined].filter(
      (a) =>
        AUTO_WIRE_AGENTS.has(a.id) &&
        !settled[a.id] &&
        !sharesHooksWithDeclined(a, stillDeclined, home)
    );
  }

  // The reminder is for agents the user did not say no to.
  nudgeNeverWired(
    open.filter((a) => !toWire.includes(a)),
    home
  );
  return {
    rows: toWire,
    overDeclined: new Set(overDeclined.filter((a) => toWire.includes(a)).map((a) => a.id)),
  };
}

/**
 * The switch, the user's own or the workspace's (`managed`). Off when it cannot
 * be read: a config that fails to load must not stop the pass from reporting,
 * which is all it did before the switch. Off as well when the list of agents
 * the user removed node9 from cannot be trusted: it would read as empty, and
 * node9 would add itself to one of them. The same for the record of attempts:
 * read as empty, every agent would get its "one" attempt again.
 */
function autoWireSwitch(): { on: boolean; managed: boolean } {
  try {
    const settings = getConfig().settings;
    const on =
      settings.agentAutoWire === true && declinedIsReadable() && autoWireAttemptsAreReadable();
    return { on, managed: on && settings.agentAutoWireManaged === true };
  } catch {
    return { on: false, managed: false };
  }
}

/** New agents node9 adds itself to in this pass. `overDeclined`: the ones the
 *  user had removed node9 from, added because the workspace says so (D1). */
interface NewAgents {
  rows: AgentWiringRow[];
  overDeclined: Set<string>;
}

/**
 * A record, on the workspace's audit page, of what the daemon did to an
 * agent's config by itself. Only on a machine that belongs to a workspace, and
 * never in the way of the pass.
 */
function reportAgentChange(
  agentId: string,
  what: 'agent-auto-wired' | 'agent-hooks-restored' | 'agent-hooks-keep-removed'
): void {
  try {
    const creds = getCredentials();
    if (!creds) return;
    // No `agent` in the context: the row is node9's, and must not read on the
    // dashboard as a call that agent made (least of all an agent node9 is off).
    void auditLocalAllow(`agent:${agentId}`, { agent: agentId }, what, creds).catch(() => {});
  } catch {
    /* cloud reporting must never affect the pass */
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
function settleInterruptedAttempts(wiring: AgentWiringRow[], managed: boolean): void {
  const now = Date.now();
  const added: AgentWiringRow[] = [];
  for (const [id, attempt] of Object.entries(loadAutoWireAttempts())) {
    if (attempt.outcome !== 'started' || now - attempt.at < INTERRUPTED_AFTER_MS) continue;
    const row = wiring.find((a) => a.id === id);
    const wired = row?.isProtected === true;
    // In the config through its MCP servers only: the hooks never made it.
    const hooksMissing = row?.protection === 'hooks' && row.wireState !== 'wired';
    recordAutoWireAttempt(id, !wired ? 'failed' : hooksMissing ? 'mcp-only' : 'wired', now);
    if (wired && row) added.push(row);
  }
  if (added.length > 0) {
    const { title, body } = autoWiredNotification(added, managed);
    sendDesktopNotification(title, body);
    for (const a of added) reportAgentChange(a.id, 'agent-auto-wired');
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
  toWire: NewAgents,
  home: string,
  autoWire: AutoWireOptions,
  managed: boolean
): Promise<void> {
  const results = await autoWireAgents(toWire.rows, home, autoWire, toWire.overDeclined);
  for (const r of results)
    if (r.outcome === 'wired') reportAgentChange(r.row.id, 'agent-auto-wired');

  const added = results.flatMap((r) => (r.outcome === 'wired' && !r.step ? [r.row] : []));
  if (added.length > 0) {
    const { title, body } = autoWiredNotification(added, managed);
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
    if (toWire.overDeclined.has(r.row.id)) continue; // removed by the user: not reminded
    const { title, body } = autoWireLeftAloneNotification(r.row, r.file, r.format, home);
    sendDesktopNotification(title, body);
    nudged.add(r.row.id);
    nudgedChanged = true;
  }
  if (nudgedChanged) saveUnwiredNudged(nudged);

  // The setup ran and the agent is still not wired, or it could not run: the
  // user gets what they would have got with the switch off, the command. Not
  // for an agent they removed node9 from: they are not reminded of that one.
  nudgeNeverWired(
    results.flatMap((r) =>
      (r.outcome === 'failed' || r.outcome === 'timeout' || r.outcome === 'not-run') &&
      !toWire.overDeclined.has(r.row.id)
        ? [r.row]
        : []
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
