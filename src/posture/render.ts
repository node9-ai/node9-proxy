// src/posture/render.ts
// Doctor-style chalk rendering of a PostureResult — the shareable scorecard.

import chalk from 'chalk';
import { postureCategoryOwasp } from '@node9/policy-engine';
import type { Finding, PostureResult, Severity } from './types';
import { openHeadroom } from './score';
import { WORKSPACE_NOTE } from './remedy';

const ICON: Record<Severity, string> = {
  critical: chalk.red('❌'),
  high: chalk.red('❌'),
  medium: chalk.yellow('⚠️ '),
  advisory: chalk.gray('⚠️ '),
};

const TIER_LABEL: Record<PostureResult['tier'], string> = {
  good: chalk.green('Good'),
  'at-risk': chalk.yellow('At risk'),
  critical: chalk.red('Critical'),
};

/** Greedy word-wrap for the headline narrative (plain text, no ANSI). */
function wrap(text: string, width: number): string[] {
  const out: string[] = [];
  let cur = '';
  for (const word of text.split(' ')) {
    if (cur && (cur + ' ' + word).length > width) {
      out.push(cur);
      cur = word;
    } else {
      cur = cur ? cur + ' ' + word : word;
    }
  }
  if (cur) out.push(cur);
  return out;
}

/** Pad a category label to a fixed column so detail lines align. */
const LABEL_WIDTH = 14;
function label(category: string): string {
  // Pad to the column, but always leave ≥1 space so a category wider than the
  // column (e.g. 'Network exposure') doesn't butt up against the title.
  return chalk.bold(category.padEnd(Math.max(LABEL_WIDTH, category.length + 1)));
}

/** The OWASP risk id at the end of a row (node9Firewall#320), dimmed; empty
 *  when the row has none (a finding built outside runPosture). */
function asiTag(id: string | undefined): string {
  return id ? '  ' + chalk.dim(id) : '';
}

/** What a covered row is guarding, from the finding's own detail — data-first,
 *  first entry + a count (the P1 cap rule). 'this' when it has no specifics. */
function guardedWhat(f: Finding): string {
  if (f.detail.length === 0) return 'this';
  const reads = f.coverageProbe?.kind === 'fileRead' ? 'reads of ' : '';
  const more = f.detail.length > 1 ? ` and ${f.detail.length - 1} more` : '';
  return `${reads}${f.detail[0]}${more}`;
}

function renderFinding(
  f: Finding,
  showWeight = false,
  displayLabel: string = f.category
): string[] {
  const lines: string[] = [];
  // In the AVAILABLE tier, lead with the score gain (+N) so the value of turning
  // the layer on is the first thing read.
  const wt = showWeight && f.scoreWeight ? chalk.cyan.bold(`+${f.scoreWeight} `) : '';
  lines.push(`  ${ICON[f.severity]} ${label(displayLabel)}${wt}${f.title}${asiTag(f.owasp)}`);
  const indent = ' '.repeat(2 + 3 + LABEL_WIDTH);
  // Plain-language explanation first (what / why / who), wrapped so that
  // indent + text stays under ~80 columns.
  const width = 80 - indent.length;
  for (const s of [f.what, f.why, f.who]) {
    if (s) for (const l of wrap(s, width)) lines.push(indent + chalk.gray(l));
  }
  // Then hard specifics (file lists, ports) — kept on one line each — then the
  // fix prose, wrapped with its continuation aligned under the text.
  for (const d of f.detail) lines.push(indent + chalk.gray(d));
  if (f.fix) {
    // Preserve intentional line breaks (the fix may carry a bulleted option
    // list); wrap each segment, and only the first physical line gets the arrow.
    let first = true;
    for (const seg of f.fix.split('\n')) {
      for (const l of wrap(seg, width - 2)) {
        lines.push(indent + chalk.cyan(first ? '→ ' + l : '  ' + l));
        first = false;
      }
    }
  }
  // The security↔flexibility tradeoff, made explicit on both axes. Only the
  // first wrapped line carries the label; continuations align under the text.
  const tradeoff: Array<[string | undefined, string, (s: string) => string]> = [
    [f.gain, 'gain: ', chalk.green],
    [f.cost, 'cost: ', chalk.yellow],
  ];
  for (const [text, lbl, color] of tradeoff) {
    if (!text) continue;
    wrap(text, width - 6).forEach((l, i) => {
      lines.push(indent + (i === 0 ? color(lbl) : '      ') + chalk.gray(l));
    });
  }
  return lines;
}

/**
 * One category's rows, without the score or the headline: what `node9 blast`
 * prints as an alias of posture's Secrets section (fw#421 P3). Covered rows
 * keep their ✅ line, open rows render as in the full scorecard, a clean
 * category says so.
 */
export function renderPostureSection(result: PostureResult, category: string): string {
  const lines: string[] = [''];
  const rows = result.findings.filter((f) => f.category === category);
  const covered = rows.filter((f) => f.coverage?.state === 'covered');
  const open = rows.filter((f) => f.coverage?.state !== 'covered');
  // Same qualifiers as the full scorecard when both sides are present.
  const both = covered.length > 0 && open.length > 0;
  for (const f of covered) {
    const gated = f.coverage?.level === 'review' ? 'approval-gating' : 'blocking';
    const via = f.coverage?.via ?? 'node9';
    const lbl = both ? `${category} (guarded)` : category;
    lines.push(
      `  ${chalk.green('✅')} ${label(lbl)}${chalk.gray(`${via} is ${gated} ${guardedWhat(f)}`)}${asiTag(f.owasp)}`
    );
  }
  for (const f of open) {
    // The +N weight shows where the full scorecard shows it: node9's own
    // levers and the hardening it offers, not OS-only rows.
    const showWeight = f.owner === 'node9' || !!f.node9Reduces;
    lines.push(...renderFinding(f, showWeight, both ? `${category} (exposed)` : category));
  }
  if (rows.length === 0) {
    if (result.erroredCategories.includes(category)) {
      lines.push(`  ${chalk.gray('•')}  ${label(category)}${chalk.gray('could not be checked')}`);
    } else {
      lines.push(`  ${chalk.green('✅')} ${label(category)}${chalk.gray('no issues found')}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

export interface RenderPostureOptions {
  /** posture ran through npx: node9 is not installed on this machine. */
  viaNpx?: boolean;
}

/** npx sets npm_command=exec; its cache folder is named _npx. */
export function ranViaNpx(
  env: NodeJS.ProcessEnv = process.env,
  argv1 = process.argv[1] ?? ''
): boolean {
  return env.npm_command === 'exec' || /[\\/]_npx[\\/]/.test(argv1);
}

const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, advisory: 3 };

/**
 * The report for a machine where node9 was never set up (first-run.ts): the
 * rows that are true without it, each with a step that needs no node9, then
 * one unscored line for the checks that need a runtime guard. node9 is named
 * once, at the end.
 */
function renderFirstRun(result: PostureResult, opts: RenderPostureOptions): string {
  const lines: string[] = [];
  const un = result.unguarded!;
  lines.push('');
  lines.push(
    chalk.cyan.bold(`🛡️  Node9 Posture`) +
      chalk.gray(` · ${result.agent}`) +
      `        ${chalk.bold(`Score: ${result.score}/100`)}  (${TIER_LABEL[result.tier]})`
  );
  const intro =
    'Scored on what is on this machine today. ' +
    (un.agentsFound.length === 0
      ? 'No coding agent was found on it.'
      : `Agents found: ${un.agentsFound.join(', ')}.`);
  for (const l of wrap(intro, 76)) lines.push('  ' + chalk.gray(l));
  lines.push('');

  if (result.headline) {
    const indent = '     ';
    lines.push(`  ${chalk.red.bold('🔥 Biggest risk')}`);
    for (const l of wrap(result.headline.risk, 74)) lines.push(indent + chalk.white(l));
    const action = wrap(`Do this first: ${result.headline.action}`, 72);
    action.forEach((l, i) => lines.push(indent + chalk.cyan(i === 0 ? '→ ' + l : '  ' + l)));
  } else {
    lines.push(`  ${chalk.green('✅')} ${chalk.bold('Nothing urgent found on this machine.')}`);
  }
  lines.push('');

  const rows = [...result.findings].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
  );
  // A weighted row shows the points it gives back when closed.
  for (const f of rows) lines.push(...renderFinding(f, true));
  for (const cat of result.passedCategories) {
    lines.push(
      `  ${chalk.green('✅')} ${label(cat)}${chalk.gray('no issues found')}${asiTag(postureCategoryOwasp(cat))}`
    );
  }
  for (const cat of result.erroredCategories) {
    lines.push(`  ${chalk.gray('•')}  ${label(cat)}${chalk.gray('could not be checked')}`);
  }
  lines.push('');

  const count = (sev: Severity) => rows.filter((f) => f.severity === sev).length;
  const parts: string[] = [];
  if (count('critical')) parts.push(chalk.red(`${count('critical')} critical`));
  if (count('high')) parts.push(chalk.red(`${count('high')} high`));
  if (count('medium')) parts.push(chalk.yellow(`${count('medium')} medium`));
  if (count('advisory')) parts.push(chalk.gray(`${count('advisory')} advisory`));
  lines.push(`  ${parts.length ? parts.join(' · ') : chalk.green('no findings')}`);
  lines.push('');

  const n = un.notScored.length;
  lines.push('  ' + chalk.bold('No runtime guard found on this machine'));
  const guard =
    'Nothing checks a tool call before it runs. ' +
    `${n} check${n === 1 ? '' : 's'} of this report need${n === 1 ? 's' : ''} such a guard ` +
    `and ${n === 1 ? 'was' : 'were'} left out of the score.`;
  for (const l of wrap(guard, 76)) lines.push('  ' + chalk.gray(l));
  // Through npx nothing is installed; otherwise the command is already here.
  lines.push(
    '  ' +
      chalk.gray('node9 is one: ') +
      (opts.viaNpx
        ? chalk.cyan('npm install -g node9-ai') + chalk.gray(', then run ') + chalk.cyan('node9')
        : chalk.gray('run ') + chalk.cyan('node9') + chalk.gray(' to set it up'))
  );
  lines.push('');
  return lines.join('\n');
}

export function renderPosture(result: PostureResult, opts: RenderPostureOptions = {}): string {
  if (result.unguarded) return renderFirstRun(result, opts);
  const lines: string[] = [];
  const tier = TIER_LABEL[result.tier];
  lines.push('');
  lines.push(
    chalk.cyan.bold(`🛡️  Node9 Posture`) +
      chalk.gray(` — ${result.agent}`) +
      `        ${chalk.bold(`Score: ${result.score}/100`)}  (${tier})`
  );
  // The headroom line: a sub-100 score isn't a failure — it's hardening you
  // can choose to turn on. When genuine exposures are ALSO open, name both
  // buckets — otherwise the reader computes score+headroom≠100 and mistrusts
  // the number. Advisories never deduct (score.ts), so they don't count as
  // the "rest".
  const headroom = openHeadroom(result.findings);
  if (headroom > 0) {
    const openExposures = result.findings.filter(
      (f) =>
        f.coverage?.state !== 'covered' &&
        f.coverage?.state !== 'cant-fix' &&
        !f.scoreWeight &&
        f.severity !== 'advisory'
    ).length;
    const note =
      openExposures > 0
        ? `Of the gap to 100: ${headroom} pts is optional hardening you can choose ` +
          'to turn on (the 🔒 tier below, each at some cost to flexibility); the ' +
          'rest is the open findings — the flagged rows below. Fix those first.'
        : `${headroom} pts of headroom — optional hardening you can choose to ` +
          'turn on (the 🔒 tier below), each at some cost to flexibility.';
    for (const l of wrap(note, 76)) lines.push('  ' + chalk.gray(l));
  }
  lines.push('');

  if (result.headline) {
    const indent = '     ';
    lines.push(`  ${chalk.red.bold('🔥 Biggest risk')}`);
    for (const l of wrap(result.headline.risk, 74)) lines.push(indent + chalk.white(l));
    const action = wrap(`Do this first: ${result.headline.action}`, 72);
    action.forEach((l, i) => lines.push(indent + chalk.cyan(i === 0 ? '→ ' + l : '  ' + l)));
    lines.push('');
  }

  // 🟢 What node9 is already enforcing — shown first as reassurance, never as
  // a risk. (Covered findings are excluded from the open-findings render below.)
  const covered = result.findings.filter((f) => f.coverage?.state === 'covered');
  const open = result.findings.filter((f) => f.coverage?.state !== 'covered');
  // A category present in BOTH lists reads as a contradiction (✅ Secrets six
  // lines above ❌ Secrets) — qualify the labels ONLY then; a category on one
  // side keeps its bare name.
  const collision = new Set(
    covered.map((f) => f.category).filter((c) => open.some((o) => o.category === c))
  );
  const openLabel = (f: Finding) =>
    collision.has(f.category) ? `${f.category} (exposed)` : f.category;
  if (covered.length > 0) {
    lines.push('  ' + chalk.green('🟢 ON NOW — node9 is enforcing these (your floor)'));
    for (const f of covered) {
      const gated = f.coverage?.level === 'review' ? 'approval-gating' : 'blocking';
      const via = f.coverage?.via ?? 'node9';
      const lbl = collision.has(f.category) ? `${f.category} (guarded)` : f.category;
      lines.push(
        `  ${chalk.green('✅')} ${label(lbl)}${chalk.gray(`${via} is ${gated} ${guardedWhat(f)}`)}${asiTag(f.owasp)}`
      );
    }
    lines.push('');
  }

  // Group OPEN findings by WHOSE JOB it is: node9 has a lever (run a command),
  // vs only-you (OS/infra — node9 can detect but not fix). Unset owner → 'os'
  // (don't falsely claim node9 can fix it).
  // 🔒 middle tier: optional hardening. Either the owner is still the user and
  // node9 has an adjacent lever that reduces the risk, or the row carries a
  // score weight (the points the header calls "the 🔒 tier below"): a weighted
  // row shown in the first section made that header line false (Cost, +4).
  const hardening = (f: Finding) => !!f.scoreWeight || (f.owner !== 'node9' && !!f.node9Reduces);
  const node9Open = open.filter((f) => f.owner === 'node9' && !hardening(f));
  const reduceOpen = open.filter(hardening);
  const osOpen = open.filter((f) => f.owner !== 'node9' && !hardening(f));

  // On a workspace-governed machine no fix is a local command (remedy.ts), and
  // the report says why once instead of in every row.
  const governed = result.policySource === 'workspace';
  if (node9Open.length > 0) {
    lines.push(
      '  ' +
        chalk.cyan.bold(
          governed
            ? '🔧 node9 can fix these — change it on the dashboard'
            : '🔧 node9 can fix these — run the command'
        )
    );
    if (governed) for (const l of wrap(WORKSPACE_NOTE, 76)) lines.push('  ' + chalk.gray(l));
    for (const f of node9Open) lines.push(...renderFinding(f, true, openLabel(f)));
  }
  if (reduceOpen.length > 0) {
    if (node9Open.length > 0) lines.push('');
    lines.push('  ' + chalk.yellow.bold('🔒 AVAILABLE — turn on to harden (each has a tradeoff)'));
    for (const f of reduceOpen) lines.push(...renderFinding(f, true, openLabel(f)));
  }
  if (osOpen.length > 0) {
    if (node9Open.length > 0 || reduceOpen.length > 0) lines.push('');
    lines.push('  ' + chalk.bold("🧱 YOUR PART — node9 can't fix these"));
    for (const f of osOpen) lines.push(...renderFinding(f, false, openLabel(f)));
  }

  for (const cat of result.passedCategories) {
    lines.push(
      `  ${chalk.green('✅')} ${label(cat)}${chalk.gray('no issues found')}${asiTag(postureCategoryOwasp(cat))}`
    );
  }
  for (const cat of result.erroredCategories) {
    lines.push(`  ${chalk.gray('•')}  ${label(cat)}${chalk.gray('could not be checked')}`);
  }

  lines.push('');
  // Footer counts reflect what's still OPEN, not what node9 already covers.
  const crit = open.filter((f) => f.severity === 'critical').length;
  const high = open.filter((f) => f.severity === 'high').length;
  const med = open.filter((f) => f.severity === 'medium').length;
  const adv = open.filter((f) => f.severity === 'advisory').length;
  const parts: string[] = [];
  if (crit) parts.push(chalk.red(`${crit} critical`));
  if (high) parts.push(chalk.red(`${high} high`));
  if (med) parts.push(chalk.yellow(`${med} medium`));
  if (adv) parts.push(chalk.gray(`${adv} advisory`));
  const summary = parts.length ? parts.join(' · ') : chalk.green('no findings');
  lines.push(`  ${summary}`);
  lines.push('');
  // Only for a reader who does not have node9: a machine where node9 is wired
  // into an agent ran this through npx by choice, and was told to install what
  // it has (founder's machine, 2.66.2). Same signal as the headline's install
  // advice: the Coverage row "node9 is not in-path for any agent".
  const notWired = result.findings.some(
    (f) => f.category === 'Coverage' && f.severity === 'critical'
  );
  if (opts.viaNpx && notWired) {
    // A reader who ran the one-off check is usually one developer on one
    // machine: the next step that fits is a local install, before a team sign-up.
    lines.push(
      '  ' +
        chalk.bold('Keep this checked: ') +
        chalk.cyan('npm install -g node9-ai') +
        ', then run ' +
        chalk.cyan('node9')
    );
    lines.push('');
  }
  lines.push('  ' + chalk.bold('Track this across your fleet & keep it green:'));
  lines.push(
    '  ' + chalk.dim('→ ') + chalk.cyan.underline('https://node9.ai/auth/signup?ref=cli_posture')
  );
  lines.push('');
  return lines.join('\n');
}
