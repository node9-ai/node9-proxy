// src/posture/first-run.ts
// The report for a machine where node9 was never set up.
//
// Before this, such a machine scored 0 to 7 whatever was on it: "node9 is not
// in-path" is critical, "egress is open" is high, and together they take the
// whole score. A clean machine and one with a live key in a file read the
// same, and the first advice was always to install node9.
//
// Here the rows are split in two. Machine rows are true with or without
// node9 (a secret in a file, an agent that runs without asking). Guard rows
// describe node9's own settings or presence and cannot apply before it is
// installed. Only machine rows are scored and shown; the guard rows become
// one unscored line, and no fix line needs node9 installed.
//
// A machine that WAS set up and lost its hooks keeps the full report: for
// that reader "node9 is not in-path" is the alarm. It also means nothing in
// this view is ever shipped: shipping needs a credentials file or an API key
// in the environment, and either one selects the full report.

import fs from 'fs';
import path from 'path';
import { getAgentWiring } from '../agent-wiring';
import type { Finding, Unguarded } from './types';

/** Categories whose every row describes node9's settings or presence. */
export const GUARD_CATEGORIES: ReadonlySet<string> = new Set([
  'Coverage',
  'Egress',
  'Approval gate',
  'Data',
  'Approvals',
  'Tool governance',
  'Files',
  'Cost',
  'Agent-to-agent',
]);

export function isGuardRow(f: Finding): boolean {
  return GUARD_CATEGORIES.has(f.category) || f.needsGuard === true;
}

/** node9 left a configuration or a login in this home at some point. */
export function everSetUp(home: string): boolean {
  return ['config.json', 'credentials.json'].some((name) => {
    try {
      return fs.statSync(path.join(home, '.node9', name)).isFile();
    } catch {
      return false;
    }
  });
}

/**
 * No agent is wired to node9 and node9 was never set up here. A run that
 * carries a node9 API key (a CI job that ships its report) belongs to a
 * node9 user: it keeps the full report.
 */
export function isUnguarded(
  findings: Finding[],
  home: string,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  const notWired = findings.some((f) => f.category === 'Coverage' && f.severity === 'critical');
  return notWired && !everSetUp(home) && !env.NODE9_API_KEY;
}

/** A fix that can only be done with node9 installed, or on its dashboard. */
function needsNode9(text: string): boolean {
  return /node9|dashboard/i.test(text);
}

/** The row as a reader with no node9 can act on it. */
function withoutNode9(f: Finding): Finding {
  const alt = f.withoutNode9;
  const step = alt?.fix ?? (f.fix && !needsNode9(f.fix) ? f.fix : undefined);
  const row: Finding = {
    ...f,
    ...(alt?.why && { why: alt.why }),
    // Nobody but the reader can act on it here.
    owner: 'os',
  };
  // The fix, and the gain and cost lines that describe a node9 step, go;
  // the step that needs no node9 comes in.
  delete row.fix;
  delete row.gain;
  delete row.cost;
  delete row.node9Reduces;
  delete row.withoutNode9;
  if (step) row.fix = step;
  return row;
}

export interface MachineView {
  findings: Finding[];
  passedCategories: string[];
  unguarded: Unguarded;
}

/**
 * The rows that are true without node9, and the names of the checks that need
 * it. `checkCategories` is the full list of checks that ran, in order.
 */
export function machineView(
  findings: Finding[],
  passedCategories: string[],
  checkCategories: string[],
  home: string
): MachineView {
  const machine = findings.filter((f) => !isGuardRow(f));
  const withRows = new Set(machine.map((f) => f.category));
  const hadRows = new Set(findings.map((f) => f.category));
  // A category that passed, or whose only rows needed a guard: its machine
  // rows found nothing. In the order the checks ran.
  const passed = checkCategories.filter(
    (c) =>
      !GUARD_CATEGORIES.has(c) &&
      (passedCategories.includes(c) || (hadRows.has(c) && !withRows.has(c)))
  );
  return {
    findings: machine.map(withoutNode9),
    passedCategories: [
      ...passed,
      // A category no check of the list reports (a caller's own): kept.
      ...passedCategories.filter((c) => !GUARD_CATEGORIES.has(c) && !checkCategories.includes(c)),
    ],
    unguarded: {
      agentsFound: getAgentWiring(home)
        .filter((r) => r.present || r.installed)
        .map((r) => r.label.trim()),
      notScored: checkCategories.filter((c) => GUARD_CATEGORIES.has(c)),
    },
  };
}
