// src/local-policy-notice.ts
// fw#550 phase 0: tell the person once when their local policy stops applying.
//
// A machine whose owner is the workspace's only member keeps its local policy
// (config/index.ts). When a second member joins, the next sync drops the
// server's `soleMember` flag and the local rules go inert. That must not
// happen silently (the reported user lost 97 rules without a word and logged
// out): the sync records the moment here, and the next CLI command a person
// runs at a terminal prints one notice. `node9 status` keeps saying it after.
//
// Daemon and CLI only: the hooks never load this file. Nothing here throws.

import fs from 'fs';
import os from 'os';
import path from 'path';

export function localPolicyNoticePath(home: string = os.homedir()): string {
  return path.join(home, '.node9', 'local-policy-off.json');
}

/** Text for the notice. No em dash: it is product copy. */
export function localPolicyOffNotice(ownRules: number): string {
  return `node9: your workspace now has another member, so the workspace policy governs this machine. Your ${rulesWord(ownRules)} no longer ${ownRules === 1 ? 'applies' : 'apply'}. ${ownRules === 1 ? 'It comes' : 'They come'} back after node9 logout.`;
}

function rulesWord(n: number): string {
  return n === 1 ? '1 local rule' : `${n} local rules`;
}

/** What `getConfig().localPolicy` says (config/index.ts). */
export interface LocalPolicyState {
  connected: boolean;
  kept: boolean;
  ownRules: number;
}

/**
 * The line printed after a login or setup connects the machine, or null.
 * Kept: the owner is the workspace's only member. Not kept: say plainly that
 * the person's own rules stop applying (the reported user was never told).
 */
export function localPolicyLoginLine(lp: LocalPolicyState | undefined): string | null {
  if (!lp?.connected || lp.ownRules <= 0) return null;
  const n = lp.ownRules;
  if (lp.kept)
    return `Your local policy stays on: ${n === 1 ? '1 rule' : `${n} rules`} from ~/.node9/config.json still ${n === 1 ? 'applies' : 'apply'}, because you are the only member of this workspace. Workspace rules apply too.`;
  return `Your ${rulesWord(n)} ${n === 1 ? 'does' : 'do'} not apply while this machine is in the workspace: the workspace policy governs it. ${n === 1 ? 'It comes' : 'They come'} back after node9 logout.`;
}

/** fw#550 step B: what the dashboard said about the person's own rules
 *  (policy-snapshot/ship.ts LocalRulesAnswer; kept structural here so the
 *  notice has no network import). */
export interface PendingLocalRules {
  pending: number;
  canImport: boolean;
  reviewUrl: string;
}

/**
 * The line after a login or `node9 policy push` when some of the person's own
 * rules are not in the workspace, or null. An admin gets the link to the page
 * that adds them; a member is told only an admin can, since the page would
 * refuse them. No em dash: it is product copy.
 */
export function localRulesPendingLine(a: PendingLocalRules | undefined): string | null {
  if (!a || a.pending <= 0) return null;
  const n = a.pending;
  const them = n === 1 ? 'it' : 'them';
  if (a.canImport)
    return `${n === 1 ? '1 local rule is' : `${n} local rules are`} not in the dashboard. Review and add ${them}: ${a.reviewUrl}`;
  return `Your ${rulesWord(n)} ${n === 1 ? 'does' : 'do'} not apply in this workspace. Only a workspace admin can add ${them}, from Machines in the dashboard.`;
}

/** For `node9 status` / `node9 doctor`: own rules that are not in force, or null. */
export function localRulesInertLine(lp: LocalPolicyState | undefined): string | null {
  if (!lp?.connected || lp.kept || lp.ownRules <= 0) return null;
  return `${lp.ownRules === 1 ? '1 local rule is' : `${lp.ownRules} local rules are`} not in force while this machine is in the workspace (back after node9 logout)`;
}

/**
 * Called by the sync after every cache write. The flag went from on to off:
 * record the moment for the notice. It is on: nothing is pending any more.
 */
export function recordSoleMemberChange(
  previous: Record<string, unknown> | null,
  soleMemberNow: boolean,
  workspaceNow: string | undefined,
  home: string = os.homedir()
): void {
  try {
    const file = localPolicyNoticePath(home);
    // On, or a different workspace than the one that set the flag (a login
    // elsewhere is not "your workspace has another member"): nothing pending.
    const otherWorkspace =
      typeof previous?.workspaceId === 'string' &&
      typeof workspaceNow === 'string' &&
      previous.workspaceId !== workspaceNow;
    if (soleMemberNow || otherWorkspace) {
      fs.rmSync(file, { force: true });
      return;
    }
    if (previous?.soleMember !== true) return;
    fs.writeFileSync(file, JSON.stringify({ at: new Date().toISOString() }) + '\n', {
      mode: 0o600,
    });
  } catch {
    /* a notice must never fail a sync */
  }
}

/**
 * Called before CLI commands (not the hooks). Prints the notice once, to
 * stderr, when a person is at the terminal and a change is pending (the rule
 * count is read only then: it loads the config). The pending record is
 * removed FIRST: a machine that cannot remove it is never told again on every
 * command. Nothing to say when the person wrote no rules.
 */
export function showLocalPolicyOffNotice(
  person: boolean,
  ownRules: () => number,
  print: (line: string) => void = (line) => console.error(line),
  home: string = os.homedir()
): void {
  try {
    if (!person) return;
    const file = localPolicyNoticePath(home);
    if (!fs.existsSync(file)) return;
    fs.rmSync(file);
    const n = ownRules();
    if (n > 0) print(localPolicyOffNotice(n));
  } catch {
    /* a notice must never stop a command */
  }
}
