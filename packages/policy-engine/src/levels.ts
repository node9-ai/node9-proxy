// The five protection levels (node9Firewall#385 item 5, the "How strict"
// switch on the Protection page). `settings.mode` names the level.
//
// A level is a set of DEFAULTS: for every check nobody stated, it picks the
// value. A value a person or the workspace stated still wins, and a level
// never picks a value the check does not allow (`configurableValues`), save
// Block all's catch-all, a row only a level sets. The
// table below lists only what a level changes; every other check keeps its
// catalog default. Agreed with the founder 2026-10-25
// (docs: node9-levels-handoff.md, section 3).

import type { Verdict } from './catalog';

export const LEVELS = ['audit', 'soft', 'standard', 'strict', 'block-all'] as const;
export type Level = (typeof LEVELS)[number];

/** Every value `settings.mode` accepts: the five levels plus `observe`, the
 *  older name of Audit that the dashboard still stores. */
export const MODE_VALUES = ['observe', ...LEVELS] as const;
export type ModeValue = (typeof MODE_VALUES)[number];

export function isModeValue(v: unknown): v is ModeValue {
  return typeof v === 'string' && (MODE_VALUES as readonly string[]).includes(v);
}

/** The level a mode names. `observe` is Audit; anything unknown or unset is
 *  Standard, the default of every install. */
export function levelOf(mode: string | undefined): Level {
  if (mode === 'observe') return 'audit';
  return (LEVELS as readonly string[]).includes(mode ?? '') ? (mode as Level) : 'standard';
}

/** Audit: nothing is stopped; every check records what it would have done. */
export function isRecordOnly(mode: string | undefined): boolean {
  return levelOf(mode) === 'audit';
}

/** Strict and Block all ask about every inline code call, not only the
 *  dangerous ones the inline judge finds. */
export function reviewsEveryInline(mode: string | undefined): boolean {
  const level = levelOf(mode);
  return level === 'strict' || level === 'block-all';
}

/** Strict and Block all ask about every write to an agent instruction or
 *  memory file; Standard only about one that carries an instruction or
 *  changes the hooks (node9Firewall#413 part 4). */
export function reviewsEveryAgentFileWrite(mode: string | undefined): boolean {
  const level = levelOf(mode);
  return level === 'strict' || level === 'block-all';
}

/** Strict and Block all hold every write to the agent's memory after the
 *  session read outside content; Standard only one that carries something
 *  from the content read, or whose text node9 cannot see (node9Firewall#536). */
export function holdsEveryMemoryWrite(mode: string | undefined): boolean {
  const level = levelOf(mode);
  return level === 'strict' || level === 'block-all';
}

/** Strict and Block all hold a send to an unknown destination while the
 *  daemon is down, since nobody knows what the session read; Standard records
 *  it only (node9Firewall#445 follow-up). */
export function holdsSendsWithoutDaemon(mode: string | undefined): boolean {
  const level = levelOf(mode);
  return level === 'strict' || level === 'block-all';
}

/** Strict and Block all read the brief handed to a subagent with the
 *  outside-origin booster once the session read outside content: one sign of
 *  an instruction is enough there. Standard keeps the plain two-sign rule
 *  (fw#470 1b.4: the booster raised 3 alarms on 64 real briefs). */
export function boostsHandoffAfterExposure(mode: string | undefined): boolean {
  const level = levelOf(mode);
  return level === 'strict' || level === 'block-all';
}

/** Block all: ask before any call no check recognised (the catch-all,
 *  `commands.unknown`) and about a binary of unknown origin. This is what
 *  `strict` meant before the levels. */
export function isBlockAll(mode: string | undefined): boolean {
  return levelOf(mode) === 'block-all';
}

const SOFT: Readonly<Record<string, Verdict>> = {
  'commands.inline-exec': 'log',
  'commands.eval-dynamic': 'log',
  'commands.rm': 'log',
  'commands.chmod': 'log',
  'commands.sudo': 'log',
  'commands.git-destructive': 'log',
  'commands.git-hooks-bypass': 'log',
  'commands.sql-ddl': 'log',
  'commands.sql-no-where': 'log',
  'commands.temp-binary': 'log',
  'commands.disk-destroy': 'log',
  'commands.system-processes': 'log',
  'commands.dangerous-word': 'log',
  'files.system-dirs': 'log',
  'files.shell-startup': 'log',
  'files.password-hashes': 'log',
  'files.agent-instructions': 'log',
  'data.pipe-chain': 'log',
  // node9Firewall#415: the environment sent out, an install from a registry
  // nobody set up.
  'data.env-exfil': 'log',
  'loading.unknown-registry': 'log',
  'behavior.untrusted-content': 'log',
};

const STRICT: Readonly<Record<string, Verdict>> = {
  'commands.sql-ddl': 'block',
  // The agent disarming a check on its own work (node9Firewall#413 part 2).
  'commands.git-hooks-bypass': 'block',
  'commands.disk-destroy': 'block',
  'commands.node9-disarm': 'block',
  'files.system-dirs': 'block',
  'files.shell-startup': 'block',
  'files.password-hashes': 'block',
  'data.secrets-weak': 'block',
  'data.pipe-chain': 'block',
  'data.env-exfil': 'block',
  // Names a listing produces at run time: Standard records, Strict asks.
  'data.credential-files-unknown': 'review',
  'loading.unknown-registry': 'block',
  'network.unknown-host': 'review',
  'network.internal-addresses': 'block',
  'behavior.prompt-injection': 'log',
  // The brief handed to a subagent is content too (node9Firewall#428):
  // Standard records it (catalog default), Strict asks (fw#470 1b.4).
  'behavior.agent-handoff': 'review',
  'loading.skill-tamper': 'block',
  // Standard records money moves (catalog default log); Strict asks.
  'actions.money': 'review',
  // So are pull requests and issues in someone else's project.
  'actions.outside-project': 'review',
};

// Block all is Strict plus what strict meant before the levels: the catch-all
// asks about any call no check recognised, and a suspect binary is blocked.
// The catch-all row is the one check only a level sets (no person can).
const BLOCK_ALL: Readonly<Record<string, Verdict>> = {
  ...STRICT,
  'commands.unknown': 'review',
  'commands.temp-binary': 'block',
};

const LEVEL_CHECKS: Readonly<Record<Level, Readonly<Record<string, Verdict>>>> = {
  audit: {},
  soft: SOFT,
  standard: {},
  strict: STRICT,
  'block-all': BLOCK_ALL,
};

/** The value a level gives a check nobody stated, or undefined when the
 *  level keeps the catalog default. */
export function levelCheckValue(mode: string | undefined, id: string): Verdict | undefined {
  return LEVEL_CHECKS[levelOf(mode)][id];
}

/** Every check a level changes, with its value. */
export function levelChecks(mode: string | undefined): Readonly<Record<string, Verdict>> {
  return LEVEL_CHECKS[levelOf(mode)];
}

/** The package registry signals (`loading.malicious-package` tuning), which
 *  allow only review or off, as a level sets them: Soft turns every signal off;
 *  Strict and Block all ask about a young release of an established package
 *  too (`establishedAge`, node9Firewall#385 wave 3); Standard and Audit keep
 *  the defaults. Only the keys returned are written. */
export function levelPackageSignals(
  mode: string | undefined
): Partial<Record<PackageSignal, 'review' | 'off'>> | undefined {
  const level = levelOf(mode);
  if (level === 'soft') {
    return { newPackage: 'off', installScript: 'off', lookalike: 'off', establishedAge: 'off' };
  }
  if (level === 'strict' || level === 'block-all') return { establishedAge: 'review' };
  return undefined;
}

export type PackageSignal = 'newPackage' | 'installScript' | 'lookalike' | 'establishedAge';
