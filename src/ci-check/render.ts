// src/ci-check/render.ts
// Renderers for a ScanResult — a terminal scorecard (chalk) and a Markdown
// version (for a PR comment later). Attack-story-first, never overclaims: every
// finding shows the signals that fired AND the mitigations seen.

import chalk from 'chalk';
import { incompleteCauses } from './incomplete';
import { safeText } from './suppress';
import {
  groupReview,
  isAlert,
  isPackageNameRule,
  isReviewItem,
  reviewQuestion,
  REVIEW_FILES,
  REVIEW_NAMES_LISTED,
  packageNamesLeftOut,
  REVIEW_LINES_PER_FILE,
} from './tier';
import type { ScanResult, CiFinding, Explain, ScanDiff, Severity } from './types';

/** What the report lists as findings: alerts and notes. Review items go to "Worth a look" (§Q). */
const listed = (fs: CiFinding[]): CiFinding[] => fs.filter((f) => f.tier !== 'review');

/** The quoted text of a finding: its first code span, else its title. */
function excerpt(f: CiFinding): string {
  const m = /`([^`]+)`/.exec(f.signals[0] ?? '');
  return safeText(m ? m[1] : f.title, 120).replace(/`/g, "'");
}

/** The package names this change adds that need a look (comment.js shows the same block): a fact
 *  about the registry, so it is shown open and not under "usually harmless". Never counted. */
function addedPackages(diff: ScanDiff | undefined): CiFinding[] {
  if (diff?.base !== 'ok') return [];
  return diff.added.filter((f) => isReviewItem(f) && isPackageNameRule(f.rule));
}
const PACKAGE_NAMES_OPEN = 10;
const PACKAGE_NAMES_LISTED = 100;
const names = (n: number): string => `${n} package name${n === 1 ? '' : 's'}`;

/** The package name of a finding, from its locator (`PyPI:name`). */
const packageName = (f: CiFinding): string => {
  const l = f.locator ?? '';
  return safeText(l.slice(l.indexOf(':') + 1) || f.title, 200).replace(/`/g, "'");
};
/** What the registry says about the name, then the fix. */
const packageFactsMd = (f: CiFinding): string[] => [
  ...f.signals.slice(1).map((s) => mdLine(s)),
  `**Fix:** ${mdLine(f.fix)}`,
];
const notChecked = (res: ScanResult): string[] => [
  ...new Set([...(res.packages?.unanswered ?? []), ...(res.unansweredDeps ?? [])]),
];
/** "a, b and 3 more", the first ten. */
const nameList = (all: string[], q = ''): string =>
  all
    .slice(0, 10)
    .map((n) => `${q}${n}${q}`)
    .join(', ') + (all.length > 10 ? ` and ${all.length - 10} more` : '');

function addedPackagesMd(res: ScanResult, items: CiFinding[]): string[] {
  const L: string[] = [];
  if (items.length) {
    const one = items.length === 1;
    L.push(
      `**This change adds ${names(items.length)} that ${one ? 'needs' : 'need'} a look before merging.** ${one ? 'It does' : 'They do'} not fail the check.`,
      ''
    );
    for (const f of items.slice(0, PACKAGE_NAMES_OPEN)) {
      const name = packageName(f);
      const title = f.title.endsWith(`: ${name}`)
        ? `${mdLine(f.title.slice(0, -name.length))}\`${name}\``
        : mdLine(f.title);
      L.push(`- **${title}** in \`${safeText(f.file, 300)}${f.line ? ':' + Number(f.line) : ''}\``);
      L.push(`  - \`${excerpt(f)}\``);
      for (const x of packageFactsMd(f)) L.push(`  - ${x}`);
    }
    const rest = items.slice(PACKAGE_NAMES_OPEN);
    if (rest.length) {
      const shown = rest.slice(0, PACKAGE_NAMES_LISTED).map((f) => `\`${packageName(f)}\``);
      const more = rest.length - shown.length;
      L.push(`- and ${rest.length} more: ${shown.join(', ')}${more ? ` and ${more} more` : ''}`);
    }
    L.push('');
  }
  const failed = notChecked(res);
  if (failed.length)
    L.push(
      `**⚠️ Not checked:** there is no answer from npm or PyPI for ${nameList(failed, '`')}, so nothing is known about ${failed.length === 1 ? 'this name' : 'these names'}. Run the scan again.`,
      ''
    );
  return L;
}

/** The "Worth a look" block, as Markdown. Empty when there is nothing to review. */
function reviewMd(findings: CiFinding[]): string[] {
  const { byFile, grants } = groupReview(findings);
  if (!byFile.size && !grants) return [];
  const L = ['<details><summary><b>🔍 Worth a look (not counted in the result)</b></summary>', ''];
  if (byFile.size) {
    L.push(
      "node9 found text that matches a risky pattern, but in its context it is usually harmless: an install note, a quoted example, documentation. We can't be sure, so we are pointing you at it rather than raising an alert. Please open each place and confirm it is not an instruction to the agent. Where node9 could not read a script, it says so. These items do not change the result."
    );
    L.push('');
    const files = [...byFile.keys()];
    for (const file of files.slice(0, REVIEW_FILES)) {
      const fs = byFile.get(file)!;
      L.push(`- \`${safeText(file, 300)}\``);
      for (const f of fs.slice(0, REVIEW_LINES_PER_FILE))
        L.push(
          `  - ${f.line ? `line ${Number(f.line)}: ` : ''}\`${excerpt(f)}\`. ` +
            (isPackageNameRule(f.rule)
              ? packageFactsMd(f).join('. ')
              : `Check: ${reviewQuestion(f.rule)}`)
        );
      if (fs.length > REVIEW_LINES_PER_FILE)
        L.push(`  - and ${fs.length - REVIEW_LINES_PER_FILE} similar lines in this file`);
    }
    const more = files.length - REVIEW_FILES;
    if (more > 0) L.push(`- and ${more} more file${more === 1 ? '' : 's'}`);
    const left = packageNamesLeftOut(byFile);
    if (left.length) {
      L.push('- Package names not shown above:');
      for (const f of left.slice(0, REVIEW_NAMES_LISTED))
        L.push(`  - ${mdLine(f.title)} in \`${placeOf(f)}\``);
      if (left.length > REVIEW_NAMES_LISTED)
        L.push(`  - and ${left.length - REVIEW_NAMES_LISTED} more`);
    }
  }
  if (grants) {
    L.push('');
    L.push(
      `${grants} skill${grants === 1 ? ' is' : 's are'} granted broad tools (Bash, Write or Edit). For most skills that matches what the skill does; check the ones that should only read.`
    );
  }
  L.push('', '</details>', '');
  return L;
}

const placeOf = (f: CiFinding): string =>
  safeText(f.file, 300).replace(/`/g, "'") + (f.line ? `:${Number(f.line)}` : '');

/** The registry's answer and the fix, for the terminal. */
const packageTerminal = (f: CiFinding, pad: string): string[] => [
  ...f.signals.slice(1).map((s) => chalk.gray(`${pad}${safeText(s, 600)}`)),
  chalk.cyan(`${pad}→ ${safeText(f.fix, 400)}`),
];

/** The "Worth a look" block for the terminal: one counted line, then the places. */
function reviewTerminal(findings: CiFinding[]): string[] {
  const { byFile, grants } = groupReview(findings);
  const items = [...byFile.values()].reduce((a, fs) => a + fs.length, 0);
  if (!items && !grants) return [];
  const L: string[] = [];
  if (items) {
    L.push(
      chalk.bold(`🔍 ${items} ${items === 1 ? 'item' : 'items'} worth a look (not counted)`) +
        chalk.gray(': risky-looking text in a context that is usually harmless. Please confirm.')
    );
    const files = [...byFile.keys()];
    for (const file of files.slice(0, REVIEW_FILES)) {
      const fs = byFile.get(file)!;
      L.push(chalk.gray(`   ${file}`));
      for (const f of fs.slice(0, REVIEW_LINES_PER_FILE)) {
        L.push(`     • ${f.line ? `line ${f.line}: ` : ''}${excerpt(f)}`);
        if (isPackageNameRule(f.rule)) L.push(...packageTerminal(f, '       '));
      }
      if (fs.length > REVIEW_LINES_PER_FILE)
        L.push(chalk.gray(`     and ${fs.length - REVIEW_LINES_PER_FILE} similar lines`));
    }
    const more = files.length - REVIEW_FILES;
    if (more > 0) L.push(chalk.gray(`   and ${more} more file${more === 1 ? '' : 's'}`));
    const left = packageNamesLeftOut(byFile);
    if (left.length) {
      L.push(chalk.gray('   Package names not shown above:'));
      for (const f of left.slice(0, REVIEW_NAMES_LISTED))
        L.push(`     • ${safeText(f.title, 300)} ${chalk.gray(`in ${placeOf(f)}`)}`);
      if (left.length > REVIEW_NAMES_LISTED)
        L.push(chalk.gray(`     and ${left.length - REVIEW_NAMES_LISTED} more`));
    }
  }
  if (grants)
    L.push(
      chalk.gray(
        `   ${grants} skill${grants === 1 ? ' is' : 's are'} granted broad tools (Bash, Write or Edit); usually what the skill needs.`
      )
    );
  L.push('');
  return L;
}

const ICON: Record<Severity, string> = {
  critical: '🔴',
  high: '🔴',
  medium: '🟡',
  advisory: '🟢',
};

const COLOR: Record<Severity, (s: string) => string> = {
  critical: chalk.red.bold,
  high: chalk.red,
  medium: chalk.yellow,
  advisory: chalk.gray,
};

// The one continuous-coverage CTA for a repo scan: the GitHub Action runs this
// same check on every PR. node9-proxy (runtime) is intentionally NOT offered
// here — it's a live-agent tool, off-topic for a CI scan, and posture proves a
// single loud CTA converts better than two. ?ref lets us attribute installs.
// The listing is node9-agent-security, which installs node9-ai/node9-proxy@v2. It
// used to be node9-agent-security-check, which went dead with the archived
// agent-security-action repo; README.md states the same address, and a test
// keeps the two from drifting apart again.
export const ACTION_URL =
  'https://github.com/marketplace/actions/node9-agent-security?ref=cli_scan_repo';

/**
 * Closing call-to-action: turn a one-time scan into continuous coverage.
 * Mirrors posture's single-link close, but the verdict line flexes with the
 * result — and an incomplete scan must NOT be dressed up as "clean/green".
 * Presentation only: reads res.worst/res.incomplete, changes no scan logic.
 */
function renderCta(res: ScanResult): string[] {
  const L: string[] = [];
  L.push(chalk.dim('   ' + '─'.repeat(63)));

  // Precedence mirrors the headline ordering above: a real worst-severity wins
  // over `incomplete` (a HIGH we DID read still leads), and only a truly clean,
  // complete scan gets the "green" line.
  if (res.worst === 'critical' || res.worst === 'high') {
    const n = res.findings.filter(
      (f) => isAlert(f) && !f.suppressed && (f.severity === 'critical' || f.severity === 'high')
    ).length;
    L.push(
      '   ' +
        chalk.red.bold(
          `🔴 ${n} ${n === 1 ? 'issue' : 'issues'} to fix, then stop the next at the PR.`
        )
    );
    L.push('');
    L.push('   ' + chalk.bold('Catch this class of issue on every PR, automatically:'));
  } else if (res.worst) {
    L.push('   ' + chalk.yellow('🟡 Review the findings above, then keep it covered:'));
    L.push('');
    L.push('   ' + chalk.bold('Check every PR for agent-CI risk:'));
  } else if (res.incomplete) {
    // The Action scans the checked-out tree, so it is the honest fix for what the GitHub API
    // cut short, and for nothing else: an oversized file is skipped there too.
    const remoteOnly = incompleteCauses(res.notes).every((c) => c.remote);
    L.push('   ' + chalk.yellow.bold('⚠️  Incomplete: not a clean bill of health.'));
    L.push('');
    L.push(
      '   ' +
        chalk.bold(
          remoteOnly
            ? 'Get a complete check on every PR (CI reads the tree directly):'
            : 'Check every PR for agent-CI risk:'
        )
    );
  } else if (packagesNotAsked(res)) {
    L.push(
      '   ' +
        chalk.yellow(
          `No alerts in what was checked; ${packagesNotAsked(res)} package names were not asked of npm or PyPI.`
        )
    );
    L.push('');
    L.push('   ' + chalk.bold('Check every PR for agent-CI risk:'));
  } else {
    L.push(
      '   ' +
        chalk.green(
          groupReview(res.findings).byFile.size
            ? '✅ No alerts. Check the items worth a look above.'
            : '✅ Agent CI is well-configured: 0 unmitigated issues.'
        )
    );
    L.push('');
    L.push('   ' + chalk.bold('Keep it green as you add agent workflows. Check every PR:'));
  }

  L.push('   ' + chalk.dim('→ ') + chalk.cyan.underline(ACTION_URL));
  L.push('   ' + chalk.gray('  zero setup · no token · runs in your CI'));
  return L;
}

function ownedHint(source: string): boolean {
  // Heuristic: a local path is "yours"; a github owner/repo we can't know — so
  // we always show the disclosure reminder for HIGH+ on a remote scan.
  return source.startsWith('/') || source.startsWith('.') || source.startsWith('~');
}

/** One finding, as Markdown. Shared by the absolute and the diff renderers so the two can
 *  never drift in how a finding reads. */
/** One line of markdown built partly from repo text (§P3; the same rule as comment.js): no
 *  line breaks; outside code spans, no HTML start and no @-mention. Code spans are left as they
 *  are, so a command in one copies exactly. */
export function mdLine(v: unknown): string {
  return String(v)
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/(`[^`]*`)|([^`]+)/g, (_m, code: string | undefined, text: string | undefined) =>
      code
        ? code
        : (text ?? '')
            .replace(/<(?=[!/?A-Za-z])/g, '<\u200b')
            .replace(/(^|[^A-Za-z0-9_])@(?=[A-Za-z0-9])/g, '$1@\u200b')
    );
}

/** The block to paste, as a fenced block. Its text comes from the repository: inside a
 *  fence nothing in it is markdown, and without a backtick no line can close the fence. */
function fixCodeMd(block: NonNullable<Explain['fixCode']>): string[] {
  const code = block.code.replace(/`/g, "'");
  return [
    '',
    mdLine(block.title),
    '',
    '```json',
    code,
    '```',
    ...(block.note ? ['', `_${mdLine(block.note)}_`] : []),
  ];
}

function findingMd(f: CiFinding, L: string[]): void {
  const ex = f.explain;
  L.push(
    `**${ICON[f.severity]} ${f.severity.toUpperCase()}: ${mdLine(ex ? ex.headline : f.title)}**` +
      (f.suppressed ? ` _(suppressed: \`${safeText(f.suppressed.reason, 200)}\`)_` : '')
  );
  L.push(
    `\`${safeText(f.file, 300)}${f.line ? ':' + Number(f.line) : ''}\`  ·  ${f.family ? `${mdLine(f.family)}  ·  ` : ''}${f.rule}`
  );
  L.push('');
  if (ex) {
    // Plain words first (design R); the check's own record follows, collapsed.
    L.push(mdLine(ex.happens), '', '**What we saw:**');
    for (const s of ex.saw) L.push(`- ${mdLine(s)}`);
    if (ex.applies) L.push('', `**Who it applies to:** ${mdLine(ex.applies)}`);
    if (ex.severity) L.push('', `**Why this severity:** ${mdLine(ex.severity)}`);
    L.push('', '**✅ How to fix:**');
    ex.fix.forEach((x, i) => L.push(`${i + 1}. ${mdLine(x)}`));
    if (ex.fixCode) L.push(...fixCodeMd(ex.fixCode));
    L.push('', '<details><summary>Technical details</summary>', '');
  }
  for (const s of f.signals) L.push(`- ${mdLine(s)}`);
  if (f.mitigations?.length) L.push(`- _mitigated:_ ${mdLine(f.mitigations.join('; '))}`);
  L.push('');
  L.push(`→ **Fix:** ${f.fix}`);
  L.push('');
  if (ex) L.push('</details>', '');
}

/** Why a diff could not be trusted, in the reviewer's words. Never rendered as "clean". */
function baseWarning(base: ScanDiff['base']): string {
  return base === 'did-not-run'
    ? '⚠️ **Could not read the base commit**, so nothing below can be called "new". Every finding in this repo is listed. (A shallow clone is the usual cause: fetch the base ref.)'
    : '⚠️ **The base scan could not read every file**, so a finding missing from it would look new. Every finding in this repo is listed instead.';
}

/** The base scan's own causes; none when the head's list, printed as well, already has them all. */
function baseUnread(res: ScanResult, diff: ScanDiff): string[] {
  const notes = diff.baseUnread ?? [];
  return notes.every((n) => res.notes.includes(n)) ? [] : notes;
}

/** Base findings the head does not have. A head that was not read whole may just not have seen
 *  them, so only a complete one may call them fixed. */
const goneText = (res: ScanResult, n: number): string =>
  res.incomplete ? `${n} earlier finding(s) not seen in this scan` : `and fixed ${n}`;

const causesTerminal = (notes: string[]): string[] =>
  incompleteCauses(notes).map((c) =>
    chalk.yellow(`      • ${safeText(c.text, 400)}${c.advice ? `. ${c.advice}` : ''}`)
  );

/** File names in a cause are the scanned repository's, so each is an inert code span. */
const causesMd = (notes: string[]): string[] =>
  incompleteCauses(notes).map(
    (c) => `- \`${safeText(c.text, 400)}\`${c.advice ? `. ${c.advice}` : ''}`
  );

/** How many package names the scan meant to ask of a registry and did not; 0 when it asked
 *  them all. Such a scan found no alert in what it checked, which is not "clean". */
export function packagesNotAsked(res: ScanResult): number {
  return res.packages?.stopped ? res.packages.capped : 0;
}

/** A1: one line on the packages the agent surfaces name, or null when the step did not run. */
export function packagesLine(res: ScanResult): string | null {
  const p = res.packages;
  if (!p || p.names === 0) return null;
  const count = (rule: string) =>
    res.findings.filter((f) => f.rule === rule && !f.suppressed).length;
  const parts = [`${p.names} package(s) named, ${p.checked} checked against npm/PyPI and OSV`];
  // Names the scan meant to ask and did not (time, a registry that stopped answering, the
  // ceiling). An offline run has no `stopped`: it asked nothing by choice.
  if (p.stopped && p.capped > 0) parts.push(`${p.capped} not asked`);
  const absent = count('CI-3.package-absent');
  const removed = count('CI-3.package-removed');
  const malicious = count('CI-3.package-malicious');
  const alike = count('CI-3.package-lookalike');
  const empty = count('CI-3.package-placeholder');
  if (malicious) parts.push(`${malicious} malicious`);
  if (absent) parts.push(`${absent} not on the registry`);
  if (removed) parts.push(`${removed} removed as malicious`);
  if (empty) parts.push(`${empty} empty placeholder${empty === 1 ? '' : 's'}`);
  if (alike) parts.push(`${alike} look-alike`);
  return `packages: ${parts.join(', ')}`;
}

export function renderScan(res: ScanResult, diff?: ScanDiff): string {
  const L: string[] = [];
  const shown = listed(res.findings);
  const n = shown.length;
  // An incomplete scan can never be "clean" — it didn't look at everything. Say so loudly
  // instead of implying a clean bill of health.
  const head =
    res.worst === 'critical' || res.worst === 'high'
      ? chalk.red.bold('⚠️  agent-security risk found')
      : res.worst
        ? chalk.yellow('agent-security notes')
        : res.incomplete
          ? chalk.yellow.bold('⚠️  INCOMPLETE: not everything was checked')
          : packagesNotAsked(res)
            ? chalk.yellow(
                `agent-security: no alerts in what was checked (${packagesNotAsked(res)} package names not asked)`
              )
            : groupReview(res.findings).byFile.size
              ? chalk.green('✅ agent-security: no alerts (items worth a look below)')
              : chalk.green('✅ agent-security: clean');
  L.push(`🛡️  ${chalk.bold('node9 scan-repo')}  ·  ${res.source}  ·  ${head}`);
  L.push(
    chalk.gray(
      `   inspected ${res.inspected.length} config file(s), ${n} finding(s)` +
        (res.suppressedCount ? ` · ${res.suppressedCount} suppressed by .node9-ignore.json` : '')
    )
  );
  const pkgLine = packagesLine(res);
  if (pkgLine) L.push(chalk.gray(`   ${pkgLine}`));
  if (diff) {
    const introduced = listed(diff.added).length + diff.escalated.length;
    const toCheck = addedPackages(diff).length;
    const unknown = diff.base === 'ok' ? notChecked(res) : [];
    L.push(
      diff.base !== 'ok'
        ? chalk.yellow.bold(
            `   ⚠️  base ${diff.base === 'did-not-run' ? 'could not be read' : 'scan was incomplete'}, so it cannot say what is new; showing everything`
          )
        : introduced > 0
          ? chalk.red.bold(
              `   ⚠️  this change introduced ${introduced} finding(s)` +
                (diff.escalated.length
                  ? ` (${diff.escalated.length} by widening an existing one)`
                  : '')
            )
          : (res.incomplete || toCheck || unknown.length ? chalk.yellow : chalk.green)(
              (toCheck
                ? `   ⚠️  this change adds ${names(toCheck)} to check (below, not counted)`
                : res.incomplete || unknown.length
                  ? `   nothing new in what was read`
                  : `   ✅ this change introduced nothing`) +
                (diff.unchanged.length ? ` (${diff.unchanged.length} pre-existing)` : '') +
                (diff.removed.length ? `, ${goneText(res, diff.removed.length)}` : '')
            )
    );
    if (introduced > 0 && toCheck && diff.base === 'ok')
      L.push(chalk.yellow(`   ⚠️  it also adds ${names(toCheck)} to check (below, not counted)`));
    if (unknown.length)
      L.push(
        chalk.yellow(
          `   ⚠️  no answer from npm or PyPI for ${nameList(unknown)}: nothing is known about ${unknown.length === 1 ? 'this name' : 'these names'}`
        )
      );
    L.push(...causesTerminal(baseUnread(res, diff)));
  }
  if (res.incomplete) {
    // State EVERY actual cause: each needs its own advice, and most need no re-run.
    L.push(chalk.yellow.bold('   ⚠️  NOT a clean bill of health. Not checked:'));
    L.push(...causesTerminal(res.notes));
  }
  L.push('');

  for (const f of shown) {
    const ex = f.explain;
    L.push(
      `${ICON[f.severity]} ${COLOR[f.severity](f.severity.toUpperCase())}  ${chalk.bold(ex ? ex.headline : f.title)}`
    );
    L.push(
      chalk.gray(
        `   ${f.file}${f.line ? ':' + f.line : ''}  ·  ${f.family ? `${f.family} (${f.rule})` : f.check}`
      )
    );
    if (ex) {
      // Plain words (design R): what can happen, what was seen, how to fix.
      L.push(`     ${ex.happens}`);
      for (const s of ex.saw) L.push(`     • ${s}`);
      if (ex.applies) L.push(`     Who it applies to: ${ex.applies}`);
      if (ex.severity) L.push(`     Why this severity: ${ex.severity}`);
      ex.fix.forEach((x, i) => L.push(chalk.cyan(`     ${i + 1}. ${x}`)));
      if (ex.fixCode) {
        L.push(chalk.cyan(`     ${ex.fixCode.title}`));
        for (const line of ex.fixCode.code.split('\n')) L.push(`       ${line}`);
        if (ex.fixCode.note) L.push(chalk.gray(`     ${ex.fixCode.note}`));
      }
    } else {
      for (const s of f.signals) L.push(`     • ${s}`);
      if (f.mitigations?.length)
        L.push(chalk.gray(`     ✓ mitigated: ${f.mitigations.join('; ')}`));
      L.push(chalk.cyan(`     → ${f.fix}`));
    }
    L.push('');
  }

  if (n === 0 && !res.incomplete) {
    L.push(chalk.gray('   No counted alerts in agent hooks, workflows or MCP servers.'));
    L.push('');
  }

  // The names this change adds come first and are not listed twice.
  const fresh = addedPackages(diff);
  if (fresh.length) {
    L.push(chalk.bold(`📦 ${names(fresh.length)} this change adds, to check (not counted)`));
    for (const f of fresh) {
      L.push(`   ${chalk.bold(safeText(f.title, 300))}`);
      L.push(chalk.gray(`     ${f.file}${f.line ? ':' + f.line : ''}  ·  ${excerpt(f)}`));
      L.push(...packageTerminal(f, '     '));
    }
    L.push('');
  }
  L.push(...reviewTerminal(res.findings.filter((f) => !fresh.includes(f))));

  for (const note of res.notes) L.push(chalk.gray(`   note: ${note}`));

  // Responsible-use reminder on a remote HIGH+ finding.
  const hasHigh = shown.some(
    (f) => isAlert(f) && !f.suppressed && (f.severity === 'critical' || f.severity === 'high')
  );
  if (hasHigh && !ownedHint(res.source)) {
    L.push('');
    L.push(
      chalk.yellow(
        '   ⚠️  This looks like a live issue on a repo you may not own. Disclose it privately\n' +
          '       to the maintainers; do not publish it. (node9 never weaponizes findings.)'
      )
    );
  }

  // Closing CTA — a one-time scan → continuous coverage on every PR.
  L.push('');
  L.push(...renderCta(res));
  return L.join('\n');
}

export function renderScanMarkdown(res: ScanResult, diff?: ScanDiff): string {
  const L: string[] = [];
  const fresh = addedPackages(diff);
  const packages = diff?.base === 'ok' ? addedPackagesMd(res, fresh) : [];
  const status =
    res.worst === 'critical' || res.worst === 'high'
      ? '⚠️'
      : res.worst || packages.length
        ? '🟡'
        : res.incomplete
          ? '⚠️'
          : '✅';
  L.push(`### 🛡️ node9 agent-security · \`${res.source}\` · ${status}`);
  L.push('');
  const shown = listed(res.findings);
  L.push(
    `Inspected ${res.inspected.length} config file(s) · **${shown.length} finding(s)**` +
      (res.suppressedCount ? ` · ${res.suppressedCount} suppressed by \`.node9-ignore.json\`` : '')
  );
  const pkgMd = packagesLine(res);
  if (pkgMd) L.push('', pkgMd.replace(/^packages:/, 'Packages:'));
  L.push('');
  if (res.incomplete) {
    L.push('**⚠️ NOT a clean bill of health.** Not checked:', '', ...causesMd(res.notes));
    L.push('');
  }
  // CI-5: lead with what THIS change is answerable for. A reviewer cannot act on a repo's
  // accumulated history, and burying the one new finding under twelve old ones is how a
  // gate gets muted. Pre-existing findings stay in the comment — collapsed, not deleted.
  if (diff && diff.base === 'ok') {
    const introduced = [...listed(diff.added), ...diff.escalated.map((e) => e.finding)];
    L.push(...packages);
    if (introduced.length === 0) {
      L.push(
        (res.incomplete
          ? '**Nothing new in what was read.**'
          : packages.length
            ? 'No other agent-security finding in this change.'
            : `✅ **This change introduces no agent-security findings.**`) +
          (diff.removed.length && !res.incomplete ? ` It also fixes ${diff.removed.length}.` : '')
      );
      L.push('');
    } else {
      L.push(`#### ⚠️ Introduced by this change: ${introduced.length} finding(s)`);
      L.push('');
      for (const f of listed(diff.added)) findingMd(f, L);
      for (const e of diff.escalated) {
        L.push(
          e.from === e.to
            ? `> _Guardrail erosion: this finding already existed and this change removes a guardrail from it (still **${e.to}**)._`
            : `> _Guardrail erosion: this finding already existed at **${e.from}** and this change widens it to **${e.to}**._`
        );
        L.push('');
        findingMd(e.finding, L);
      }
    }
    if (diff.removed.length) {
      L.push(
        res.incomplete
          ? `${goneText(res, diff.removed.length)}.`
          : `✅ Fixed by this change: ${diff.removed.length} finding(s).`
      );
      L.push('');
    }
    if (listed(diff.unchanged).length) {
      L.push(
        `<details><summary>${listed(diff.unchanged).length} pre-existing finding(s), not introduced by this change</summary>`
      );
      L.push('');
      for (const f of listed(diff.unchanged)) findingMd(f, L);
      L.push('</details>');
      L.push('');
    }
    // What this change adds; old review items are not news.
    L.push(...reviewMd(diff.added.filter((f) => !fresh.includes(f))));
    return L.join('\n');
  }

  if (diff) {
    L.push(baseWarning(diff.base));
    L.push('');
    const why = causesMd(baseUnread(res, diff));
    if (why.length) L.push('Not read in the base:', '', ...why, '');
  }
  for (const f of shown) findingMd(f, L);
  if (shown.length === 0)
    L.push(
      res.incomplete
        ? 'No agent-security issues in what was read.'
        : 'No committed agent-security issues found.'
    );
  L.push(...reviewMd(res.findings));
  // NOTE: intentionally NO Action CTA here. This renders the PR comment posted
  // BY the Action itself — if it's commenting, the Action is already installed,
  // so a "go install the Action" CTA would be redundant and spammy in-PR.
  return L.join('\n');
}

/** The CLI's one exit-code law, in terms of a severity + whether the scan finished.
 *  Shared by the absolute gate and the `--fail-on-introduced` gate so the same severity
 *  can never block on one and pass on the other. */
export function exitCodeForSeverity(worst: Severity | null, incomplete: boolean): number {
  if (worst === 'critical' || worst === 'high') return 2;
  if (worst === 'medium') return 1;
  if (incomplete) return 3; // couldn't read every file — not a clean pass
  return 0;
}

/** Shared by the CLI: pick a picked finding's exit code weight. */
export function exitCodeFor(res: ScanResult): number {
  return exitCodeForSeverity(res.worst, res.incomplete);
}

export function pickFinding(findings: CiFinding[]): CiFinding | undefined {
  return findings[0];
}
