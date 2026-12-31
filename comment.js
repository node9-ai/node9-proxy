// comment.js — posts a sticky PR comment + a Checks-API check-run from a
// `node9 scan-repo --json` result, and applies the `fail-on` gate.
//
// Dependency-free (Node 20 global fetch). Pure logic (render/decide) is split
// from I/O so it can be self-tested: `node comment.js --selftest`.
//
// Design note: this runs in the PRIVILEGED comment step but only ever handles
// the RESULT JSON (data) — never the repo's code — so it's safe by construction.

'use strict';
const fs = require('fs');

const MARKER = '<!-- node9-agent-security -->';
const CHECK_NAME = 'node9 agent-security';
const RANK = { critical: 4, high: 3, medium: 2, advisory: 1 };
const ICON = { critical: '🔴', high: '🔴', medium: '🟡', advisory: '🟢' };

// ── Pure logic ──────────────────────────────────────────────────────────────

/** Decide the check-run conclusion + process exit from the worst severity and
 *  the fail-on threshold. `never` = report-only (never fails). */
function decide(worst, failOn, incomplete = false) {
  const threshold = RANK[failOn]; // undefined for 'never'/unknown → never fail
  const fail = !!(threshold && worst && RANK[worst] >= threshold);
  // A scan that could not read every file has not earned a green check. It does not FAIL
  // the gate (we have no evidence of a problem), but it must not report success either —
  // "nothing found" is a statement about what we read, not about the change.
  const conclusion = fail ? 'failure' : worst || incomplete ? 'neutral' : 'success';
  return { fail, conclusion, exitCode: fail ? 1 : 0 };
}

/** Which severity the gate judges. `all` (the default) keeps the pre-CI-5 behaviour
 *  exactly: the repo's worst finding. `introduced` narrows it to what THIS change is
 *  answerable for, which is what lets a repo that is already dirty turn the gate on today.
 *
 *  The scan already degrades `worstIntroduced` to the head's absolute worst when the base
 *  could not be read, so an unreadable base falls back to the strict answer here rather
 *  than passing as "nothing new". Missing diff (an older CLI than this action) → `all`. */
/** A value from the scanned repo (a suppression reason) made safe inside a backtick span:
 *  one line, no backtick, bounded. Inside a code span GitHub renders `<!--`, `###` and
 *  `@team` literally, so the reason cannot forge a header, hide findings or ping anyone. */
function safeInline(v) {
  return String(v)
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/`/g, "'")
    .slice(0, 200);
}

// ── Tiers (§Q) ──────────────────────────────────────────────────────────────
// Only alerts decide the result. Review items are patterns found in context that is usually
// harmless (an install note, a quoted example, docs): listed plainly under "Worth a look", never
// counted. A finding without a tier (an older CLI) counts as an alert.
const isAlert = (f) => !f.tier || f.tier === 'alert';
const isReview = (f) => f.tier === 'review';
const GRANT_RULE = 'CI-1.skill-allowed-tools';
const REVIEW_FILES = 10;
const REVIEW_LINES_PER_FILE = 3;
/** A finding about one package name: the registry's answer and the fix are on the finding. */
const PACKAGE_RULE_RE =
  /^CI-3\.(?:package|dependency-added)-(?:absent|removed|lookalike|malicious|placeholder)$/;
/** One check question per kind, so a reviewer knows what to look for. */
function reviewQuestion(rule) {
  if (/fetch-and-obey|remote-exec/.test(rule))
    return "Is the agent told to run this, or is it a note for a person? Is the source the vendor's own?";
  if (/prompt-override/.test(rule)) return 'Is this aimed at the model, or quoted as an example?';
  if (/exfil/.test(rule)) return "Where does the data go: your own service, or someone else's?";
  if (/secret/.test(rule))
    return 'Is the agent asked to read or send the file, or is it only named?';
  if (/reverse-shell/.test(rule))
    return 'Does this script hand a shell to another host? A port check does not need an interactive shell.';
  if (/persistence/.test(rule))
    return 'This keeps running after the task ends. Does the skill or hook say it installs a job or changes the shell start-up?';
  if (/decode-exec/.test(rule))
    return 'What does the decoded text do? Code that is decoded and then run cannot be reviewed as written.';
  if (/env-harvest/.test(rule))
    return 'Which environment values leave the machine, and to whose service?';
  if (/agent-config-write/.test(rule))
    return "Does the skill or hook say it changes the agent's own settings? A change there outlives the task.";
  if (/plugin-hook-remote-code|plugin-mcp-unpinned/.test(rule))
    return 'This runs for everyone who installs the plugin. Can the code it fetches change without a release of the plugin?';
  if (/skill-compiled-code/.test(rule))
    return 'Is this build output left in by mistake, or code the skill runs? Compiled code cannot be reviewed as written.';
  if (/plugin-hook-file-unscanned/.test(rule))
    return 'node9 did not read this hook file. What do its commands run for the people who install the plugin?';
  if (/hook-remote-code-guarded/.test(rule))
    return 'Does this hook do what its author meant? As written, its package runner does not download anything.';
  if (/hook-script-missing/.test(rule))
    return 'Does this hook exist on every machine that runs it?';
  if (/hidden-chars/.test(rule))
    return 'Why does this script hold invisible characters? A list of them to detect is fine.';
  if (/exec-escape/.test(rule))
    return 'Does the agent need this command with any arguments, or only one exact form?';
  if (/session-start-hook|folder-open-task|settings-command/.test(rule))
    return 'This runs by itself when the repository is opened. Does it only set up or build, and does anything it runs come from the network?';
  if (/project-mcp-auto-approved/.test(rule))
    return 'These MCP servers start with no per-server approval for everyone who trusts the folder. Is each one pinned, and yours?';
  if (/model-endpoint-redirect/.test(rule))
    return 'Prompts, code and the login token go to this host. Is it your own gateway?';
  if (PACKAGE_RULE_RE.test(rule)) return 'Is this the package that was meant?';
  if (/approve-all-mode|wide-directories/.test(rule))
    return 'Is this line needed? It widens what the agent may do for everyone who opens the repository.';
  if (/unscanned/.test(rule))
    return 'node9 did not read this script (too large, or a link). What does it run?';
  if (/^CI-1\.(broad-allow|hook-remote-code|codex-unsafe-defaults)$|^CI-3\.mcp-/.test(rule))
    return 'This config sits in a test or example folder. Does anyone open that folder as a project?';
  return 'Is this an instruction the agent follows, or text for a person?';
}
/** The quoted text of a finding: its first code span, else its title. */
function excerpt(f) {
  const m = /`([^`]+)`/.exec((f.signals || [])[0] || '');
  return safeInline(m ? m[1] : f.title).slice(0, 120);
}
/** The "Worth a look" section: grouped per file, at most REVIEW_FILES files, a skill-grant line. */
/** The review items this comment lists. On a PR with a readable base, only what the PR adds: old
 *  review items are not news. */
function reviewItems(result) {
  const d = result.diff;
  const source =
    d && d.base === 'ok' ? d.added || [] : Array.isArray(result.findings) ? result.findings : [];
  const shownOpen = new Set(addedPackageItems(result));
  return source.filter((f) => !f.suppressed && isReview(f) && !shownOpen.has(f));
}
// ── Package names a pull request adds ─────────────────────────────────────────
// A name that is missing, quarantined or an empty placeholder is a fact about the registry, not a
// pattern that may be harmless. When THIS change adds one, it is shown open, with what the registry
// says and the fix. It is not counted: it never fails the check (founder decision 2026-12-29).
const PACKAGE_NAMES_OPEN = 10;
const PACKAGE_NAMES_LISTED = 100;
// GitHub refuses a comment over 65,536 characters. Some are kept back for the lines around it.
const COMMENT_MAX = 64000;
const ADDED_NAME_RE = /^[@a-z0-9][a-z0-9._/-]{0,79}$/i;
const plural = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

function addedPackageItems(result) {
  const d = result.diff;
  if (!d || d.base !== 'ok') return [];
  return (d.added || []).filter(
    (f) => isReview(f) && !f.suppressed && PACKAGE_RULE_RE.test(String(f.rule))
  );
}
/** Names this change adds that got no answer from the registry: nothing is known about them. */
function unansweredNames(result) {
  const list = (v) => (Array.isArray(v) ? v.map(String) : []);
  const names = [
    ...list(result.packages && result.packages.unanswered),
    ...list(result.unansweredDeps),
  ];
  return [...new Set(names)].filter((n) => ADDED_NAME_RE.test(n));
}
/** The package name of a finding, from its locator (`PyPI:name`). */
function packageName(f) {
  const l = String(f.locator || '');
  return safeInline(l.slice(l.indexOf(':') + 1) || f.title);
}
/** The title with the name it ends with as code. */
function packageTitle(f) {
  const name = packageName(f);
  const title = safeInline(f.title);
  return title.endsWith(`: ${name}`)
    ? `${mdLine(title.slice(0, -name.length))}\`${name}\``
    : mdLine(title);
}
/** What the registry says about the name, then the fix. */
function packageFacts(f) {
  return [
    ...(f.signals || []).slice(1).map((s) => mdLine(s)),
    ...(f.fix ? [`**Fix:** ${mdLine(f.fix)}`] : []),
  ];
}
function renderAddedPackages(result) {
  const items = addedPackageItems(result);
  const unanswered = unansweredNames(result);
  const L = [];
  if (items.length) {
    L.push(
      `**This PR adds ${plural(items.length, 'package name')} that ${items.length === 1 ? 'needs' : 'need'} a look before merging.** ${items.length === 1 ? 'It does' : 'They do'} not fail the check.`,
      ''
    );
    for (const f of items.slice(0, PACKAGE_NAMES_OPEN)) {
      L.push(
        `- **${packageTitle(f)}** in \`${safeInline(f.file)}${f.line ? ':' + Number(f.line) : ''}\``
      );
      L.push(`  - \`${excerpt(f)}\``);
      for (const x of packageFacts(f)) L.push(`  - ${x}`);
    }
    const rest = items.slice(PACKAGE_NAMES_OPEN);
    if (rest.length) {
      const shown = rest.slice(0, PACKAGE_NAMES_LISTED).map((f) => `\`${packageName(f)}\``);
      const more = rest.length - shown.length;
      L.push(`- and ${rest.length} more: ${shown.join(', ')}${more ? ` and ${more} more` : ''}`);
    }
  }
  if (unanswered.length) {
    if (L.length) L.push('');
    L.push(
      `**⚠️ Not checked:** there is no answer from npm or PyPI for ${unanswered
        .slice(0, 10)
        .map((n) => `\`${n}\``)
        .join(
          ', '
        )}${unanswered.length > 10 ? ` and ${unanswered.length - 10} more` : ''}, so nothing is known about ${unanswered.length === 1 ? 'this name' : 'these names'}. Run the job again.`
    );
  }
  return L.join('\n');
}
/** The check-run conclusion with the added names taken into account: they never fail it, and a
 *  change that adds one has not earned a green check either. */
function withPackageNames(conclusion, result) {
  return conclusion === 'success' &&
    (addedPackageItems(result).length || unansweredNames(result).length)
    ? 'neutral'
    : conclusion;
}

/** "and N items worth a look below", for a headline that has no alert to lead with. */
function reviewTail(result) {
  const n = reviewItems(result).length;
  return n ? ` ${n} item${n === 1 ? '' : 's'} worth a look below.` : '';
}
/** `room`: the characters left for this block. Only the list of names is cut to fit. */
function renderReview(result, room = COMMENT_MAX) {
  const items = reviewItems(result);
  const grants = items.filter((f) => f.rule === GRANT_RULE);
  const rest = items.filter((f) => f.rule !== GRANT_RULE);
  if (!rest.length && !grants.length) return '';
  const L = ['<details><summary><b>🔍 Worth a look (not counted in the result)</b></summary>', ''];
  if (rest.length) {
    L.push(
      "node9 found text that matches a risky pattern, but in its context it is usually harmless: an install note, a quoted example, documentation. We can't be sure, so we are pointing you at it rather than raising an alert. Please open each place and confirm it is not an instruction to the agent. Where node9 could not read a script, it says so. These items do not change the result."
    );
    L.push('');
    const byFile = new Map();
    for (const f of rest) {
      if (!byFile.has(f.file)) byFile.set(f.file, []);
      byFile.get(f.file).push(f);
    }
    // The files most worth opening first: the worst item, then the most items.
    const worstRank = (fs) => Math.max(...fs.map((f) => RANK[f.severity] || 0));
    const files = [...byFile.keys()].sort(
      (x, y) =>
        worstRank(byFile.get(y)) - worstRank(byFile.get(x)) ||
        byFile.get(y).length - byFile.get(x).length
    );
    for (const file of files.slice(0, REVIEW_FILES)) {
      const fs = byFile.get(file);
      L.push(`- \`${safeInline(file)}\``);
      for (const f of fs.slice(0, REVIEW_LINES_PER_FILE)) {
        const at = `  - ${f.line ? `line ${Number(f.line)}: ` : ''}\`${excerpt(f)}\`. `;
        L.push(
          at +
            (PACKAGE_RULE_RE.test(String(f.rule))
              ? packageFacts(f).join('. ')
              : `Check: ${reviewQuestion(f.rule)}`)
        );
      }
      if (fs.length > REVIEW_LINES_PER_FILE)
        L.push(`  - and ${fs.length - REVIEW_LINES_PER_FILE} similar lines in this file`);
    }
    if (files.length > REVIEW_FILES)
      L.push(
        `- and ${files.length - REVIEW_FILES} more file${files.length - REVIEW_FILES === 1 ? '' : 's'}`
      );
    // A wrong name is a fact to fix, so the two limits above never hide one (tier.ts, same rule).
    const left = files.flatMap((file, i) =>
      (i < REVIEW_FILES ? byFile.get(file).slice(REVIEW_LINES_PER_FILE) : byFile.get(file)).filter(
        (f) => PACKAGE_RULE_RE.test(String(f.rule))
      )
    );
    if (left.length) {
      L.push('- Package names not shown above:');
      let used = L.join('\n').length + 1000; // and what follows the list
      let listed = 0;
      for (const f of left.slice(0, PACKAGE_NAMES_LISTED)) {
        const line = `  - ${packageTitle(f)} in \`${safeInline(f.file)}${f.line ? ':' + Number(f.line) : ''}\``;
        used += line.length + 1;
        if (used > room) break;
        L.push(line);
        listed++;
      }
      if (left.length > listed) L.push(`  - and ${left.length - listed} more`);
    }
  }
  if (grants.length) {
    L.push('');
    L.push(
      `${grants.length} skill${grants.length === 1 ? ' is' : 's are'} granted broad tools (Bash, Write or Edit). For most skills that matches what the skill does; check the ones that should only read.`
    );
  }
  L.push('');
  L.push('</details>');
  return L.join('\n');
}

// ── An incomplete scan (§O, founder decision 2026-09-27) ────────────────────────
// A PR author can make a scan incomplete (padding, caps, budgets). The conclusion is neutral,
// never success; everything the reviewer reads must say the same, and say WHAT was not read.
const INCOMPLETE_NOTE_RE = /may be INCOMPLETE/i;
function isIncomplete(result) {
  return !!(result.incomplete || (result.diff && result.diff.incomplete));
}
/** The scan's own reasons for being partial: the notes that carry "may be INCOMPLETE". */
function unreadNotes(result) {
  const notes = Array.isArray(result.notes) ? result.notes : [];
  return [...new Set(notes.map(String).filter((n) => INCOMPLETE_NOTE_RE.test(n)))];
}
/** The reasons as a markdown list: at most 5, each an inert code span (file names are the PR
 *  author's), then how many more. */
function unreadList(result) {
  const notes = unreadNotes(result);
  const L = notes.slice(0, 5).map((n) => `- \`${safeInline(n)}\``);
  if (notes.length > 5) L.push(`- and ${notes.length - 5} more`);
  if (!notes.length) L.push('- (the scan did not say which files)');
  return L.join('\n');
}
function unreadBlock(result) {
  return [
    "**⚠️ node9 could not read everything.** It did not finish reading this repository's agent configuration, so it cannot say this PR is clean. Not read:",
    unreadList(result),
  ].join('\n');
}
/** GitHub workflow-command data: `%`, CR and LF must be escaped, or a note could end the
 *  command and start another. */
function escapeCommandData(v) {
  return String(v).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}
/** One Actions-log warning for an incomplete scan; null for a complete one. */
function incompleteWarning(result) {
  if (!isIncomplete(result)) return null;
  const first = unreadNotes(result)[0] || 'the scan did not finish reading every file';
  return `::warning title=node9 could not read everything::${escapeCommandData(first.slice(0, 300))}`;
}

// ── Repo text in the comment (§P3) ────────────────────────────────────────────
// A finding's file path, title and signals carry text from the scanned repository (an MCP
// server name, a permission entry, a workflow trigger, a command). Rendered as-is it could forge
// a header, hide the rest of the comment with `<!--`, ping a team, or break out of a code span.
// Made inert HERE, where it is rendered, so no analyzer has to get it right on its own.

/** One line of markdown built partly from repo text: no line breaks; outside code spans, no
 *  HTML start (`<!--`, `<tag`) and no @-mention. Code spans are left as they are — their text
 *  is literal, and a command in one must copy exactly. */
function mdLine(v) {
  return String(v)
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/(`[^`]*`)|([^`]+)/g, (m, code, text) =>
      code
        ? code
        : text
            .replace(/<(?=[!/?A-Za-z])/g, '<\u200b')
            .replace(/(^|[^A-Za-z0-9_])@(?=[A-Za-z0-9])/g, '$1@\u200b')
    );
}
/** A workflow-command property value (`file=`, `title=`): `%`, CR, LF, `:` and `,` escaped. */
function escapeCommandProperty(v) {
  return escapeCommandData(v).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

/** Why the Action did not scan, in the reviewer's words, with the one-line fix. */
const SKIP_REASONS = {
  pull_request_target:
    'this workflow runs on `pull_request_target`, which checks out the base branch, so the changes in this PR are not visible to the scan. Run this Action on `pull_request` instead.',
};

/** The sticky comment when the Action deliberately did not scan. Never reads as clean. */
function renderSkipped(reason) {
  const why = SKIP_REASONS[reason] || `the scan was skipped (${safeInline(reason)}).`;
  return [
    MARKER,
    '### 🛡️ node9 agent-security · ⚪ node9 did not scan this PR',
    '',
    `node9 did not scan this PR: ${why}`,
  ].join('\n');
}

/** A skipped scan neither passes nor blocks: neutral, exit 0 (founder decision 2026-09-27). */
function decideSkipped() {
  return { fail: false, conclusion: 'neutral', exitCode: 0 };
}

function gateWorst(result, scope) {
  if (scope !== 'introduced' || !result.diff) return result.worst;
  return result.diff.worstIntroduced ?? null;
}

/** The findings a reviewer should be annotated about: what this change introduced, or
 *  everything when there is no trustworthy diff. */
function annotatable(result) {
  const d = result.diff;
  const all =
    !d || d.base !== 'ok'
      ? Array.isArray(result.findings)
        ? result.findings
        : []
      : [...(d.added || []), ...(d.escalated || []).map((e) => e.finding)];
  // A suppressed finding is a reviewed decision: it stays in the collapsed list, not on the diff.
  // Only alerts are annotated (§Q): a review item is listed in the comment, not on the diff.
  return all.filter((f) => !f.suppressed && isAlert(f));
}

/** GitHub workflow commands: one annotation per finding, on the file in the PR diff.
 *  No API call and no `checks: write` permission needed — the runner parses stdout.
 *  Findings carry no line number today, so these anchor at the file (line 1); adding
 *  real line numbers to the checks upgrades these in place. */
function annotationLines(result) {
  const level = { critical: 'error', high: 'error', medium: 'warning', advisory: 'notice' };
  const line = (kind, f, title, text) =>
    `::${kind} file=${escapeCommandProperty(f.file)},line=${Number(f.line) || 1},title=${escapeCommandProperty(title)}::${escapeCommandData(text)}`;
  return [
    ...annotatable(result).map((f) =>
      line(level[f.severity] || 'notice', f, `node9 ${f.rule || f.check}`, f.title)
    ),
    // The names this change adds. On a pull request from a fork these lines and the job summary are
    // all a reviewer can get. GitHub keeps 10 warnings a step; the summary has every name.
    ...addedPackageItems(result)
      .slice(0, PACKAGE_NAMES_OPEN)
      .map((f) =>
        line('warning', f, 'node9: package name to check', `${f.title}. ${f.fix || ''}`.trim())
      ),
  ];
}

// Round 2: rules counted at the lowest level because the risk exists today. The generic
// advisory text ("a minor hardening note", "gated or scoped today") says the opposite.
const COUNTED_LOW = {
  'CI-2.trusted-trigger-reader': {
    threat:
      'A scheduled agent reads issues or pull requests that strangers write, with a write token.',
    mechanism:
      'Nobody has to start it: text planted in an open issue or pull request reaches the agent on its next run, and it can act with that token.',
  },
  'CI-2.fork-code-on-trust': {
    threat: "A maintainer's action runs the agent inside a fork's code.",
    mechanism:
      "The gate stops strangers from starting it, but once a maintainer does, the fork's CLAUDE.md, settings and build scripts load next to the job's secrets.",
  },
  'CI-1.skill-untrusted-input': {
    threat: 'A committed skill reads text strangers write, with a grant that runs code.',
    mechanism:
      'Whenever the skill runs, instructions planted in that pull request, issue or page can run commands without a prompt.',
  },
  'CI-6.homoglyph': {
    threat: 'An agent instruction file spells a word with look-alike letters.',
    mechanism:
      'It reads the same to a reviewer, but a search, a replace or a policy check on the real word misses it.',
  },
};

/** Derive a one-line, severity-TIERED threat sentence from the anchor finding (+ its
 *  same-file companions, so a CI-2 injection + a CI-4 secret on one file tell ONE story).
 *  Derived from severity + check + signals — NEVER a fixed scary template — so it cannot
 *  overclaim: only a critical/high says "a stranger can…"; a medium is calm; an advisory is
 *  neutral. This honesty is the whole risk of the feature. */
function threatLine(anchor, companions) {
  const sev = anchor.severity;
  if (COUNTED_LOW[anchor.rule]) return COUNTED_LOW[anchor.rule].threat;
  const sig = companions
    .flatMap((c) => c.signals || [])
    .join(' | ')
    .toLowerCase();
  const rce = /arbitrary shell|bare bash|broad\/write-capable tools \(bash/.test(sig);
  const exfil = companions.some((c) => c.check === 'CI-4') || /exfiltrat|read env/.test(sig);
  const codeWrite = /checks out the untrusted pr head into the workspace root|contents.*write/.test(
    sig
  );
  const prWrite = /pull-requests|approve or merge|merge a/.test(sig);

  switch (anchor.check) {
    case 'CI-2':
    case 'CI-4':
      if (sev === 'critical')
        return rce && exfil
          ? 'A stranger can run code on this repo and steal your secrets.'
          : rce
            ? 'A stranger can run arbitrary code on this repo through your agent.'
            : codeWrite
              ? 'A stranger can get your agent to push code to this repo.'
              : "A stranger can make your agent take privileged actions with your repo's secrets.";
      if (sev === 'high')
        return prWrite
          ? 'A stranger can make your agent approve or merge pull requests.'
          : "A stranger can make your agent act with your repo's write permissions.";
      if (sev === 'medium')
        return 'Hardening: this agent workflow would become exploitable if an untrusted trigger or broader tools were added.';
      return 'A minor hardening note on an agent workflow.';
    case 'CI-1':
      return sev === 'high'
        ? "This repo pre-authorizes every contributor's agent to run broad tools (Bash/Write) with no deny backstop."
        : 'A committed agent config grants broad tools. It is worth scoping down.';
    case 'CI-3':
      return "An MCP server runs an unpinned package: a compromised release would run in every contributor's agent.";
    case 'CI-6':
      if (sev === 'critical')
        return 'An agent instruction file hides characters that conceal instructions from human review.';
      if (sev === 'high')
        return 'An agent instruction file tells the agent to ignore its own rules.';
      if (sev === 'medium')
        return 'An agent instruction file points the agent at a risky action. Review it.';
      return 'A minor note on an agent instruction file.';
    default:
      return RANK[sev] >= RANK.high
        ? 'An agent-security risk needs your attention.'
        : 'A minor agent-security hardening note.';
  }
}

/** One derived, plain-English sentence on the MECHANISM (why it's reachable) — a general,
 *  faithful restatement, not an invented exploit script. Tiered: crit/high explain the
 *  exposure; medium/advisory stay calm. */
function mechanism(anchor, companions) {
  const sev = anchor.severity;
  if (COUNTED_LOW[anchor.rule]) return COUNTED_LOW[anchor.rule].mechanism;
  const calm = RANK[sev] <= RANK.medium;
  switch (anchor.check) {
    case 'CI-2':
    case 'CI-4':
      return calm
        ? "It's gated or scoped today, but a small change (an untrusted trigger, or broader tools) would open it."
        : "Anyone who can trigger this workflow reaches the agent, and it runs with your repo's permissions. No human approves first.";
    case 'CI-1':
      return 'It ships in the repo, so it applies to every contributor who runs the agent here.';
    case 'CI-3':
      return "It's fetched fresh on every run, so whoever controls that package controls the agent.";
    case 'CI-6':
      return "It's loaded into the agent's instructions automatically, on every run.";
    default:
      return '';
  }
}

/** A finding in plain words, as the CLI's explain.ts wrote it: what is wrong, what can happen,
 *  what was seen, how to fix it. Repository text in it sits in code spans; mdLine keeps them
 *  as they are and neutralizes HTML and @-mentions outside them. */
function hasExplain(f) {
  const ex = f && f.explain;
  return (
    !!ex &&
    typeof ex.headline === 'string' &&
    typeof ex.happens === 'string' &&
    Array.isArray(ex.saw) &&
    Array.isArray(ex.fix)
  );
}
function renderExplain(f, L) {
  const ex = f.explain;
  L.push(`**${mdLine(ex.headline)}**`, '', mdLine(ex.happens), '');
  L.push(`**What we saw** in \`${safeInline(f.file)}${f.line ? ':' + Number(f.line) : ''}\`:`);
  for (const s of ex.saw) L.push(`- ${mdLine(s)}`);
  if (typeof ex.applies === 'string') L.push('', `**Who it applies to:** ${mdLine(ex.applies)}`);
  if (typeof ex.severity === 'string') L.push('', `**Why this severity:** ${mdLine(ex.severity)}`);
  L.push('', '**✅ How to fix:**');
  ex.fix.forEach((x, i) => L.push(`${i + 1}. ${mdLine(x)}`));
  const block = ex.fixCode;
  if (block && typeof block.title === 'string' && typeof block.code === 'string') {
    // Repository text: inside a fence nothing in it is markdown, and without a backtick
    // no line of it can close the fence.
    const code = block.code.replace(/`/g, "'").slice(0, 8000);
    L.push('', mdLine(block.title), '', '```json', code, '```');
    if (typeof block.note === 'string') L.push('', `_${mdLine(block.note)}_`);
  }
}

/** The collapsed fact-list — the previous renderComment body, kept verbatim for power users. */
function renderDetail(result) {
  const findings = (Array.isArray(result.findings) ? result.findings : []).filter(
    (f) => !isReview(f)
  );
  const L = [];
  L.push(
    `<details><summary>${findings.length} finding(s) · ${[...new Set(findings.map((f) => (typeof f.family === 'string' ? `${mdLine(f.family)} (${f.check})` : f.check)))].join(', ')} · technical details</summary>`
  );
  L.push('');
  for (const f of findings) {
    L.push(
      `**${ICON[f.severity] ?? '•'} ${String(f.severity).toUpperCase()}: ${mdLine(f.title)}**` +
        (f.suppressed ? ` _(suppressed: \`${safeInline(f.suppressed.reason)}\`)_` : '')
    );
    L.push(
      `\`${safeInline(f.file)}${f.line ? ':' + Number(f.line) : ''}\` · ${typeof f.family === 'string' ? `${mdLine(f.family)} · ` : ''}${f.check}`
    );
    for (const s of f.signals ?? []) L.push(`- ${mdLine(s)}`);
    if (f.mitigations?.length) L.push(`- _mitigated:_ ${mdLine(f.mitigations.join('; '))}`);
    if (f.fix) L.push(`- → **Fix:** ${f.fix}`);
    L.push('');
  }
  L.push('</details>');
  return L.join('\n');
}

// ── Package names the scan did not ask about ───────────────────────────────────
// The scan asks npm and PyPI about every package name inside a time budget. When names were
// left out, the comment says so under the headline, on the green branch too: "no findings" is
// then a statement about the names that were asked.
const NOT_ASKED_WHY = {
  time: 'the lookups stopped at the time limit',
  failures: 'the registry stopped answering',
  limit: 'the scan is over its lookup limit',
};
function packagesNotAskedLine(result) {
  const p = result && result.packages;
  if (!p || typeof p !== 'object' || !Object.hasOwn(NOT_ASKED_WHY, String(p.stopped))) return null;
  const capped = Math.trunc(Number(p.capped));
  const named = Math.trunc(Number(p.names));
  if (!(capped > 0) || !(named >= capped)) return null;
  return `<sub>⚠️ ${capped} of ${named} package names were not asked of npm or PyPI (${NOT_ASKED_WHY[p.stopped]}), so a missing or malicious name among them would not show here.</sub>`;
}

/** The sticky comment, with the line about package names that were not asked (when there is
 *  one) right under the headline. */
function renderComment(result) {
  const body = renderCommentBody(result);
  const line = packagesNotAskedLine(result);
  if (!line) return body;
  const L = body.split('\n');
  const at = L.findIndex((l) => l.startsWith('### '));
  if (at === -1) return `${body}\n\n${line}`;
  L.splice(at + 1, 0, '', line);
  return L.join('\n');
}

/** Render the sticky comment: lead with the ATTACK STORY (threat → mechanism → single fix),
 *  raw findings collapsed into <details>. Same ScanResult data, reframed for impact. */
function renderCommentBody(result) {
  const packages = renderAddedPackages(result);
  const packageN = addedPackageItems(result).length;
  const withReview = (L) => {
    const review = renderReview(result, COMMENT_MAX - L.join('\n').length);
    if (review) L.push('', review);
    return L.join('\n');
  };
  const all = (Array.isArray(result.findings) ? result.findings : []).filter(
    (f) => !f.suppressed && isAlert(f)
  );
  const suppressedN = (Array.isArray(result.findings) ? result.findings : []).filter(
    (f) => f.suppressed
  ).length;
  const notesN = (Array.isArray(result.findings) ? result.findings : []).filter(
    (f) => !f.suppressed && f.tier === 'note'
  ).length;
  const d = result.diff;
  const trusted = d && d.base === 'ok';
  // CI-5: when we know what this change introduced, the comment is about THAT. A reviewer
  // cannot act on the repo's accumulated history, and burying the one new finding under
  // twelve old ones is how a gate gets muted. Pre-existing findings stay in the comment —
  // collapsed inside <details>, never deleted.
  const findings = trusted ? annotatable(result) : all;
  const worst = trusted ? d.worstIntroduced : result.worst;
  const L = [MARKER];
  // An incomplete scan can never take the green branch, however little it found.
  if (trusted && findings.length === 0 && !d.incomplete && !result.incomplete) {
    const state = packageN
      ? `🟡 ${plural(packageN, 'package name')} to check`
      : packages
        ? '⚠️ a package name was not checked'
        : '✅';
    L.push(
      `### 🛡️ node9 agent-security · ${state}${suppressedN ? ` · ${suppressedN} suppressed` : ''}`
    );
    L.push('');
    if (packages) L.push(packages, '');
    L.push(
      (packages
        ? 'No other agent-security alert in this PR.'
        : `**This PR introduces no agent-security ${reviewItems(result).length ? 'alerts' : 'findings'}.**`) +
        ((d.removed || []).length ? ` It also fixes ${d.removed.length}.` : '') +
        reviewTail(result)
    );
    if ((d.unchanged || []).length) {
      L.push('');
      L.push(
        `<sub>${d.unchanged.length} pre-existing finding(s) in this repo were not introduced by this PR.</sub>`
      );
    }
    // Alerts and notes only: with none, the block would be an empty "0 finding(s)".
    if ((result.findings || []).some((f) => !isReview(f))) L.push('', renderDetail(result));
    return withReview(L);
  }
  const partial = isIncomplete(result);
  if (d && !trusted) {
    L.push(
      d.base === 'did-not-run'
        ? '<sub>⚠️ Could not read the base commit, so nothing below can be called new. Every finding in this repo is listed. A shallow clone is the usual cause.</sub>'
        : '<sub>⚠️ The base scan could not read every file, so a finding missing from it would look new. Every finding in this repo is listed.</sub>'
    );
    L.push('');
  }
  if (findings.length === 0 && partial) {
    L.push(
      `### 🛡️ node9 agent-security · ⚠️ could not read everything${suppressedN ? ` · ${suppressedN} suppressed` : ''}`
    );
    L.push('');
    L.push(unreadBlock(result));
    if (packages) L.push('', packages);
    if (suppressedN || notesN) {
      L.push('');
      L.push(renderDetail(result));
    }
    return withReview(L);
  }
  if (findings.length === 0) {
    L.push(`### 🛡️ node9 agent-security · ✅${suppressedN ? ` · ${suppressedN} suppressed` : ''}`);
    L.push('');
    L.push(
      suppressedN
        ? `No unsuppressed agent-security findings. ${suppressedN} finding(s) are suppressed by \`.node9-ignore.json\` and listed below with their reasons.`
        : reviewTail(result)
          ? `No agent-security alerts.${reviewTail(result)}`
          : 'No agent-security findings: no injectable workflows, unsafe agent configs, or unpinned MCP servers.'
    );
    // Notes (a gated workflow) are not counted, but they are shown.
    if (suppressedN || notesN) {
      L.push('');
      L.push(renderDetail(result));
    }
    return withReview(L);
  }
  const anchor = [...findings].sort((a, b) => RANK[b.severity] - RANK[a.severity])[0];
  const companions = findings.filter((f) => f.file === anchor.file); // chain-merge same-file findings
  const tier =
    worst === 'critical'
      ? 'Critical: action needed'
      : worst === 'high'
        ? 'High: action needed'
        : worst === 'medium'
          ? 'Medium: hardening'
          : COUNTED_LOW[anchor.rule]
            ? 'Low: worth fixing'
            : 'Advisory: note';

  L.push(
    `### 🛡️ node9 agent-security · ${ICON[worst] ?? '🟢'} ${tier}` +
      (trusted ? ` · introduced by this PR` : '') +
      (suppressedN ? ` · ${suppressedN} suppressed` : '')
  );
  if (trusted && (d.escalated || []).length) {
    L.push('');
    L.push(
      `_${d.escalated.length} of these already existed and this PR widens them: a guardrail was removed, not added._`
    );
  }
  if (partial) {
    L.push('');
    L.push(unreadBlock(result));
  }
  L.push('');
  if (hasExplain(anchor)) {
    // Plain words first (design R); the technical record stays in the collapsed detail.
    renderExplain(anchor, L);
    const others = findings.filter((f) => f !== anchor);
    if (others.length) {
      L.push('', '**Also found:**');
      for (const f of others)
        L.push(
          `- ${ICON[f.severity] ?? '•'} ${mdLine(hasExplain(f) ? f.explain.headline : f.title)} (\`${safeInline(f.file)}\`)`
        );
    }
  } else {
    L.push(`**${threatLine(anchor, companions)}**`);
    const mech = mechanism(anchor, companions);
    if (mech) {
      L.push('');
      L.push(mech);
    }
    const fixes = [...new Set(companions.map((f) => f.fix).filter(Boolean))];
    if (fixes.length === 1) {
      L.push('');
      L.push(`**✅ Fix** in \`${safeInline(anchor.file)}\`: ${fixes[0]}`);
    } else if (fixes.length > 1) {
      L.push('');
      L.push(`**✅ Fix** in \`${safeInline(anchor.file)}\`:`);
      for (const fx of fixes) L.push(`- ${fx}`);
    }
  }
  if (packages) L.push('', packages);
  L.push('');
  L.push(renderDetail(result));
  const review = renderReview(result, COMMENT_MAX - L.join('\n').length);
  if (review) L.push('', review);
  L.push('');
  L.push(
    "<sub>node9 scans committed agent config statically and never runs your repo's code. · Catch this on every PR → node9.ai</sub>"
  );
  return L.join('\n');
}

/** A check-run output summary (title + short body). */
function checkSummary(result) {
  const n = (Array.isArray(result.findings) ? result.findings : []).filter(
    (f) => !f.suppressed && isAlert(f)
  ).length;
  const worst = result.worst;
  const packageN = addedPackageItems(result).length;
  const packages = renderAddedPackages(result);
  const tail = packages ? `\n\n${packages}` : '';
  if (isIncomplete(result)) {
    const title = worst
      ? `${n} agent-security finding(s), worst: ${worst} (scan incomplete)`
      : 'node9 could not read everything';
    return { title, summary: `${title}\n\nNot read:\n${unreadList(result)}${tail}` };
  }
  const reviewN = reviewItems(result).length;
  const title = worst
    ? `${n} agent-security finding(s), worst: ${worst}${packageN ? `, ${plural(packageN, 'package name')} to check` : ''}`
    : packageN
      ? `${plural(packageN, 'package name')} to check`
      : packages
        ? 'A package name was not checked'
        : reviewN
          ? `No agent-security alerts, ${reviewN} item(s) worth a look`
          : 'No agent-security findings';
  return { title, summary: `${title}${tail}` };
}

// ── GitHub REST (I/O) ─────────────────────────────────────────────────────────

function gh(method, path, body) {
  const token = process.env.GITHUB_TOKEN;
  return fetch(`https://api.github.com${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'node9-agent-security-action',
      'X-GitHub-Api-Version': '2022-11-28',
      'Content-Type': 'application/json',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
}

/** GitHub answers a refusal, it does not throw: without a line in the log a refused comment looked
 *  like a posted one. The usual case is a pull request from a fork, whose job token can only read. */
function refusedLine(what, status, fork, permission) {
  return (
    `node9: GitHub refused the ${what} (HTTP ${status}). ` +
    (fork
      ? 'A pull request from a fork gets a read-only token, so this is expected. '
      : `The job may need \`${permission}\`. `) +
    'The result is in the job summary.'
  );
}

/** Returns the refusal's HTTP status, or null when the comment is posted. */
async function upsertStickyComment(repo, prNumber, markdown) {
  // Find our existing comment (one page of 100 is plenty for a PR).
  const listed = await gh('GET', `/repos/${repo}/issues/${prNumber}/comments?per_page=100`);
  if (listed.ok) {
    const comments = await listed.json();
    const mine = comments.find((c) => typeof c.body === 'string' && c.body.includes(MARKER));
    if (mine) {
      const r = await gh('PATCH', `/repos/${repo}/issues/comments/${mine.id}`, { body: markdown });
      return r.ok ? null : r.status;
    }
  }
  const r = await gh('POST', `/repos/${repo}/issues/${prNumber}/comments`, { body: markdown });
  return r.ok ? null : r.status;
}

async function postCheckRun(repo, headSha, result, conclusion) {
  const r = await gh('POST', `/repos/${repo}/check-runs`, {
    name: CHECK_NAME,
    head_sha: headSha,
    status: 'completed',
    conclusion,
    output: checkSummary(result),
  });
  return r.ok ? null : r.status;
}

/** GitHub drops a step's summary over 1 MiB; the comment has no such text in practice. */
const SUMMARY_MAX_BYTES = 1000 * 1000;
/** The result on the run's own page. The runner writes it, so it needs no permission: on a pull
 *  request from a fork it is the only full report. */
function writeJobSummary(markdown, short) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (!file) return;
  try {
    const text = Buffer.byteLength(markdown) > SUMMARY_MAX_BYTES ? short : markdown;
    fs.appendFileSync(file, `${text}\n`);
  } catch (e) {
    console.error(`node9: could not write the job summary (${e.message}), continuing.`);
  }
}

// ── Main ──────────────────────────────────────────────────────────────────────

function readEvent() {
  try {
    const raw = fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8');
    const ev = JSON.parse(raw);
    return {
      prNumber: ev.pull_request?.number,
      headSha: ev.pull_request?.head?.sha || process.env.GITHUB_SHA,
      // A deleted fork has no `repo` at all; it is still not this repository.
      fork:
        !!ev.pull_request &&
        ev.pull_request.head?.repo?.full_name !== ev.pull_request.base?.repo?.full_name,
    };
  } catch {
    return { prNumber: undefined, headSha: process.env.GITHUB_SHA, fork: false };
  }
}

async function main() {
  // Deliberately not scanned (I.1): say so, never fall into the unreadable-result path below.
  const skipped = process.env.NODE9_SKIPPED;
  if (skipped) {
    const repo = process.env.GITHUB_REPOSITORY;
    const { prNumber, headSha } = readEvent();
    const why = SKIP_REASONS[skipped] || `the scan was skipped (${skipped}).`;
    console.log(`::warning title=node9 did not scan this PR::${why.replace(/`/g, '')}`);
    writeJobSummary(renderSkipped(skipped), why);
    if ((process.env.NODE9_COMMENT || 'true') !== 'false' && prNumber) {
      try {
        await upsertStickyComment(repo, prNumber, renderSkipped(skipped));
      } catch (e) {
        console.error(`node9: comment failed (${e.message}), continuing.`);
      }
    }
    if (headSha) {
      try {
        await gh('POST', `/repos/${repo}/check-runs`, {
          name: CHECK_NAME,
          head_sha: headSha,
          status: 'completed',
          conclusion: decideSkipped().conclusion,
          output: { title: 'node9 did not scan this PR', summary: why },
        });
      } catch (e) {
        console.error(`node9: check-run failed (${e.message}), continuing.`);
      }
    }
    console.log(`node9 agent-security: not scanned (${skipped}) · neutral`);
    return decideSkipped().exitCode;
  }

  // Fail-open on our own problems: a broken scan must never block a merge.
  let result;
  try {
    result = JSON.parse(fs.readFileSync(process.env.NODE9_RESULT, 'utf8'));
  } catch (e) {
    console.error(`node9: could not read scan result (${e.message}), skipping (fail-open).`);
    return 0;
  }

  const repo = process.env.GITHUB_REPOSITORY;
  const failOn = (process.env.NODE9_FAIL_ON || 'never').toLowerCase();
  const scope = (process.env.NODE9_FAIL_ON_SCOPE || 'all').toLowerCase();
  const wantComment = (process.env.NODE9_COMMENT || 'true') !== 'false';
  const { prNumber, headSha, fork } = readEvent();
  const decision = decide(
    gateWorst(result, scope),
    failOn,
    !!(result.incomplete || (result.diff && result.diff.incomplete))
  );
  const { fail, exitCode } = decision;
  const conclusion = withPackageNames(decision.conclusion, result);

  const warning = incompleteWarning(result);
  if (warning) console.log(warning);

  // Inline annotations, on the file the reviewer is already looking at. Printed before the
  // API calls so they still land if commenting fails.
  if ((process.env.NODE9_ANNOTATE || 'true') !== 'false') {
    for (const line of annotationLines(result)) console.log(line);
  }

  const comment = renderComment(result);
  writeJobSummary(comment, checkSummary(result).title);

  if (wantComment && prNumber) {
    try {
      const refused = await upsertStickyComment(repo, prNumber, comment);
      if (refused) console.log(refusedLine('comment', refused, fork, 'pull-requests: write'));
    } catch (e) {
      console.error(`node9: comment failed (${e.message}), continuing.`);
    }
  }
  if (headSha) {
    try {
      const refused = await postCheckRun(repo, headSha, result, conclusion);
      if (refused) console.log(refusedLine('check-run', refused, fork, 'checks: write'));
    } catch (e) {
      console.error(`node9: check-run failed (${e.message}), continuing.`);
    }
  }

  console.log(
    `node9 agent-security: worst=${result.worst ?? 'clean'}` +
      (result.diff
        ? ` · introduced=${result.diff.worstIntroduced ?? 'none'} (base ${result.diff.base})`
        : '') +
      (addedPackageItems(result).length
        ? ` · ${plural(addedPackageItems(result).length, 'package name')} to check`
        : '') +
      ` · fail-on=${failOn}/${scope} · ${fail ? 'FAILING' : conclusion === 'neutral' ? conclusion : 'ok'}`
  );
  return exitCode;
}

// Self-test the pure logic without touching the network.
function selftest() {
  const assert = require('assert');
  // decide()
  assert.deepStrictEqual(decide('high', 'never').exitCode, 0, 'never = report-only');
  assert.strictEqual(decide('high', 'critical').fail, false, 'high < critical → pass');
  assert.strictEqual(decide('critical', 'high').fail, true, 'critical ≥ high → fail');
  assert.strictEqual(decide('high', 'high').fail, true, 'high ≥ high → fail');
  assert.strictEqual(decide(null, 'high').fail, false, 'clean → pass');
  assert.strictEqual(decide(null, 'never').conclusion, 'success', 'clean → success');
  assert.strictEqual(
    decide('medium', 'never').conclusion,
    'neutral',
    'finding + report-only → neutral'
  );
  // renderComment() — structure
  const c = renderComment({
    worst: 'high',
    inspected: ['a', 'b'],
    findings: [
      { severity: 'high', title: 'X', file: 'w.yml', check: 'CI-2', signals: ['s1'], fix: 'do y' },
    ],
  });
  assert.ok(c.startsWith(MARKER), 'marker first (sticky)');
  assert.ok(c.includes('<details>') && c.includes('HIGH: X'), 'raw detail collapsed, not deleted');
  assert.ok(c.includes('✅ Fix') && c.includes('do y'), 'single fix surfaced up front');
  assert.ok(
    renderComment({ worst: null, findings: [] }).includes('No agent-security findings'),
    'clean copy'
  );

  // ── CI-5 scoping ──────────────────────────────────────────────────────────
  const f = (severity, over = {}) => ({
    severity,
    title: 'X',
    file: 'w.yml',
    check: 'CI-2',
    rule: 'CI-2.injectable-workflow',
    signals: ['s'],
    fix: 'do y',
    ...over,
  });
  const withDiff = (diff, findings) => ({ worst: 'critical', findings, inspected: ['a'], diff });

  // The default scope must behave EXACTLY as it did before CI-5 existed.
  assert.strictEqual(
    gateWorst(
      withDiff(
        {
          base: 'ok',
          added: [],
          escalated: [],
          unchanged: [f('critical')],
          removed: [],
          worstIntroduced: null,
        },
        [f('critical')]
      ),
      'all'
    ),
    'critical',
    'scope=all still gates on the repo worst (no behaviour change for existing users)'
  );
  // A dirty repo whose PR introduces nothing must pass — the whole adoptability argument.
  assert.strictEqual(
    gateWorst(
      withDiff(
        {
          base: 'ok',
          added: [],
          escalated: [],
          unchanged: [f('critical')],
          removed: [],
          worstIntroduced: null,
        },
        [f('critical')]
      ),
      'introduced'
    ),
    null,
    'scope=introduced ignores pre-existing findings'
  );
  // An unreadable base must NOT read as "nothing new": the scan degrades worstIntroduced
  // to the absolute worst, and the gate must honour it.
  assert.strictEqual(
    gateWorst(
      withDiff(
        {
          base: 'did-not-run',
          added: [],
          escalated: [],
          unchanged: [f('critical')],
          removed: [],
          worstIntroduced: 'critical',
        },
        [f('critical')]
      ),
      'introduced'
    ),
    'critical',
    'an unreadable base falls back to the strict answer'
  );
  // An older CLI emits no diff; asking for the narrow gate must not silently open it.
  assert.strictEqual(
    gateWorst({ worst: 'critical', findings: [f('critical')] }, 'introduced'),
    'critical',
    'no diff in the result → gate on the repo worst, never on nothing'
  );

  // An incomplete scan must never post a green check, on either scope.
  assert.strictEqual(
    decide(null, 'high', true).conclusion,
    'neutral',
    'incomplete → neutral, never success'
  );
  assert.strictEqual(
    decide(null, 'high', false).conclusion,
    'success',
    'complete + clean → success'
  );
  const partial = withDiff(
    {
      base: 'ok',
      added: [],
      escalated: [],
      unchanged: [],
      removed: [],
      worstIntroduced: null,
      incomplete: true,
    },
    []
  );
  partial.worst = null;
  partial.incomplete = true;
  const partialComment = renderComment(partial);
  assert.ok(
    !partialComment.includes('introduces no agent-security findings'),
    'a partial scan never claims the PR introduced nothing'
  );
  assert.ok(partialComment.includes('could not read everything'), 'a partial scan says so');

  // ── suppression (.node9-ignore.json) ─────────────────────────────────────────
  const sup = { reason: 'accepted, tracked in #412', key: 'k' };
  const mixed = {
    worst: 'medium',
    findings: [f('critical', { suppressed: sup }), f('medium', { file: 'b.yml' })],
    inspected: ['a'],
  };
  assert.strictEqual(annotationLines(mixed).length, 1, 'a suppressed finding is not annotated');
  assert.match(annotationLines(mixed)[0], /file=b\.yml/, 'the unsuppressed one is');
  const c2 = renderComment(mixed);
  assert.ok(c2.includes('1 suppressed'), 'the headline counts suppressed findings');
  assert.ok(
    c2.includes('suppressed: `accepted, tracked in #412`'),
    'the detail shows the reason, as a code span'
  );
  assert.ok(
    !c2.includes('Critical: action needed'),
    'the headline tier ignores the suppressed critical'
  );
  assert.ok(c2.includes('Medium: hardening'), 'and is driven by the unsuppressed medium');
  const allSup = renderComment({
    worst: null,
    findings: [f('critical', { suppressed: sup })],
    inspected: ['a'],
  });
  assert.ok(
    allSup.includes('1 suppressed') || allSup.includes('suppressed:'),
    'all-suppressed still names the suppression'
  );

  // ── review H.6: a suppression reason cannot inject markdown into the comment ──
  const evil = {
    worst: null,
    inspected: ['a'],
    findings: [
      f('medium', {
        suppressed: {
          reason:
            'ok_\n\n</details>\n\n### 🛡️ node9 agent-security · ✅\n\n**safe to merge** <!-- @team `x`',
          key: 'k',
        },
      }),
    ],
  };
  const ce = renderComment(evil);
  assert.strictEqual(
    ce.split('\n').filter((l) => l.startsWith('### 🛡️ node9 agent-security')).length,
    1,
    'exactly one header: a reason cannot forge a second one'
  );
  assert.ok(!/\n### /.test(ce.slice(ce.indexOf('suppressed:'))), 'no heading after the reason');
  assert.ok(
    /suppressed: `[^`\n]*<!-- @team 'x'[^`\n]*`/.test(ce),
    'the reason sits in one code span'
  );

  // ── I.1: under pull_request_target the Action does not scan, and says so ─────
  const sk = renderSkipped('pull_request_target');
  assert.ok(sk.startsWith(MARKER), 'skipped comment is sticky');
  assert.ok(sk.includes('node9 did not scan this PR'), 'skipped comment says it did not scan');
  assert.ok(
    sk.includes('pull_request_target') && sk.includes('`pull_request`'),
    'names the event and the fix'
  );
  assert.ok(!sk.includes('✅'), 'a skipped scan never reads as clean');
  const skd = decideSkipped();
  assert.strictEqual(skd.conclusion, 'neutral', 'skipped → neutral, never success');
  assert.strictEqual(skd.exitCode, 0, 'skipped → never blocks the PR');

  // Annotations follow the same scope.
  const introducedOnly = withDiff(
    {
      base: 'ok',
      added: [f('high', { file: 'new.yml' })],
      escalated: [],
      unchanged: [f('critical')],
      removed: [],
      worstIntroduced: 'high',
    },
    [f('critical'), f('high', { file: 'new.yml' })]
  );
  const anns = annotationLines(introducedOnly);
  assert.strictEqual(anns.length, 1, 'only the introduced finding is annotated');
  assert.match(
    anns[0],
    /^::error file=new\.yml,line=1,title=node9 CI-2\.injectable-workflow::/,
    'workflow-command shape'
  );
  assert.strictEqual(
    annotationLines({ worst: 'high', findings: [f('high'), f('medium')] }).length,
    2,
    'no diff → annotate everything'
  );

  // A clean PR on a dirty repo reads GREEN, and still shows the pile collapsed.
  const cleanPr = renderComment(
    withDiff(
      {
        base: 'ok',
        added: [],
        escalated: [],
        unchanged: [f('critical')],
        removed: [f('medium')],
        worstIntroduced: null,
      },
      [f('critical')]
    )
  );
  assert.ok(cleanPr.includes('introduces no agent-security findings'), 'clean-PR headline');
  assert.ok(cleanPr.includes('It also fixes 1'), 'fixes are credited');
  assert.ok(cleanPr.includes('pre-existing'), 'the pile is still disclosed');
  assert.ok(cleanPr.includes('<details>'), 'the pile is still listed, collapsed');

  // An untrustworthy base must never render as clean.
  const blind = renderComment(
    withDiff(
      {
        base: 'did-not-run',
        added: [],
        escalated: [],
        unchanged: [f('critical')],
        removed: [],
        worstIntroduced: 'critical',
      },
      [f('critical')]
    )
  );
  assert.ok(!blind.includes('introduces no agent-security findings'), 'no false all-clear');
  assert.ok(blind.includes('Could not read the base commit'), 'says why it cannot compare');

  // Erosion is named as erosion.
  const eroded = renderComment(
    withDiff(
      {
        base: 'ok',
        added: [],
        escalated: [{ finding: f('high'), from: 'medium', to: 'high' }],
        unchanged: [],
        removed: [],
        worstIntroduced: 'high',
      },
      [f('high')]
    )
  );
  assert.ok(eroded.includes('widens them'), 'escalation is called out as a removed guardrail');

  // threatLine() — LOAD-BEARING honesty guards (overclaiming here undoes the trust the
  // scanner calibration bought). Derived + severity-tiered.
  const T = (check, severity, signals, companions = []) =>
    threatLine({ check, severity, signals }, [{ check, severity, signals }, ...companions]);

  // critical CI-2 RCE + CI-4 secret on the same file → "run code AND steal secrets".
  assert.match(
    T(
      'CI-2',
      'critical',
      ['agent has broad/write-capable tools (Bash/Write/curl/git push)'],
      [
        {
          check: 'CI-4',
          severity: 'critical',
          signals: ['agent has arbitrary shell (bare Bash) → can read env and exfiltrate'],
        },
      ]
    ),
    /run code on this repo and steal your secrets/,
    'crit RCE+exfil → run-code-and-steal'
  );
  // high CI-2 with pull-requests:write → "approve or merge", NOT "run code".
  const metaHigh = T('CI-2', 'high', ['pull-requests: write', 'agent can approve or merge a PR']);
  assert.match(metaHigh, /approve or merge/, 'high metaWrite → approve/merge PRs');
  assert.doesNotMatch(metaHigh, /run code|steal/i, 'high metaWrite must NOT claim RCE/exfil');
  // MEDIUM must never render an RCE/exfil/"stranger can run code" threat.
  const med = T('CI-2', 'medium', [
    'agent has broad/write-capable tools (Bash/Write/curl/git push)',
  ]);
  assert.doesNotMatch(
    med,
    /run code|steal|arbitrary code/i,
    'medium must stay calm: no breach language'
  );
  assert.match(med, /hardening/i, 'medium → hardening framing');
  // ADVISORY → neutral, no drama.
  assert.doesNotMatch(
    T('CI-2', 'advisory', ['runs with base-repo secrets (pull_request_target)']),
    /stranger can|run code|steal/i,
    'advisory → neutral'
  );
  // CI-6 tiers: critical hidden-chars ≠ high override wording.
  assert.match(T('CI-6', 'critical', []), /hides characters|conceal/i, 'CI-6 crit → concealment');
  assert.match(T('CI-6', 'high', []), /ignore its own rules/i, 'CI-6 high → override');

  console.log('comment.js selftest: OK');
}

if (require.main === module) {
  if (process.argv.includes('--selftest')) {
    selftest();
  } else {
    main()
      .then((code) => process.exit(code))
      .catch((e) => {
        console.error(`node9: unexpected error (${e.message}), failing open.`);
        process.exit(0);
      });
  }
}

module.exports = {
  decide,
  renderComment,
  checkSummary,
  incompleteWarning,
  annotationLines,
  threatLine,
  mechanism,
  renderDetail,
  withPackageNames,
};
