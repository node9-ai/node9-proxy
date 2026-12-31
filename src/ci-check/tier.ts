// src/ci-check/tier.ts
// ONE answer to "does this finding count" (§Q). A quality study of 768 public repositories labeled
// every content finding (instruction prose, and the scripts an agent runs): 394 findings, 0 true —
// a pattern cannot tell an instruction to the agent from an install note, a quoted attack or a test.
// The structural rules carried the value (injectable workflow at medium and up: 15 of 15 true). So:
//   alert  — counted: the result (`worst`), the exit code, fail-on, CI-5's introduced severity.
//   review — listed under "Worth a look", said plainly to be uncertain; never counted.
//   note   — information (a gated workflow, a file too large to read); never counted.
// Concealment is the exception among content rules: hidden characters have no legitimate use in an
// instruction file, so they stay alerts.

import type { CiFinding } from './types';

export type Tier = 'alert' | 'review' | 'note';

// A script the scan did not read: listed for a person to check, never shown as clean.
const UNREAD_RULES = new Set([
  'CI-1.hook-script-unscanned',
  'CI-1.hook-script.unscanned-size',
  'CI-6.skill-script.unscanned-size',
]);
const CONCEALMENT = new Set(['CI-6.unicode-tag-chars', 'CI-6.bidi-override', 'CI-6.homoglyph']);

// Counted wherever the file sits: a secret committed in a fixture is still a committed secret.
const COUNTED_IN_FIXTURES = new Set(['CI-1.allow-rule-credential', 'CI-1.hook-command-credential']);
// A credential committed in a script an agent runs (`CI-1.hook-script.credential`,
// `CI-6.skill-script.credential`, `CI-1.plugin-hook-script.credential`). The one content rule
// of a script that counts: what it reports is the committed value, not what the script does,
// so it does not depend on who runs the script. The detector keeps test data out itself.
const SCRIPT_CREDENTIAL_RE = /-script\.credential$/;

export function tierOf(f: Pick<CiFinding, 'rule' | 'severity' | 'fixtureTree'>): Tier {
  const { rule, severity } = f;
  // fw#481 S2: agent, Codex, MCP or task config under a test, fixture or example tree. A linter's
  // deliberately bad fixtures were graded as the repository's own settings (high). Listed, not
  // counted. The worm start-up rule is raised from the triggers, not from here, and still counts.
  if (f.fixtureTree && !COUNTED_IN_FIXTURES.has(rule)) return 'review';
  if (SCRIPT_CREDENTIAL_RE.test(rule) || rule === 'CI-1.hook-command-credential') return 'alert';
  // Accurate, but for most skills it is what the skill needs: summarized, never counted.
  if (rule === 'CI-1.skill-allowed-tools') return 'review';
  // Founder decision (round-2 review): `find` and `make -n` grants are listed, never counted.
  if (rule === 'CI-1.exec-escape-grant') return 'review';
  // A tracked per-machine file is hygiene, not an exposure by itself (node9Firewall#465); a
  // secret inside it is CI-1.allow-rule-credential, an alert.
  if (rule === 'CI-1.local-settings-committed') return 'review';
  // A package runner behind a guard (the tool was found installed first, or the condition
  // reads a variable the agent never sets): not what the plain rule counts. Listed.
  if (rule === 'CI-1.hook-remote-code-guarded') return 'review';
  // A9: a folder-open task is normal (build watchers); listed so a reviewer knows it starts by itself.
  if (rule === 'CI-1.folder-open-task') return 'review';
  // A11: the same for a committed Claude Code SessionStart hook.
  if (rule === 'CI-1.session-start-hook') return 'review';
  // node9Firewall#481: settings keys a repository can switch on. Auto-approved project MCP
  // servers count when a server config is committed beside them (medium) and are listed
  // otherwise (advisory). The others are listed: a command-valued setting is ordinary, like a
  // start-up hook; current Claude Code ignores the approve-everything mode from a project file;
  // a model endpoint on another host is usually the team's own gateway, which a pattern cannot
  // tell from someone else's.
  if (rule === 'CI-1.project-mcp-auto-approved')
    return severity === 'advisory' ? 'review' : 'alert';
  if (
    rule === 'CI-1.settings-command' ||
    rule === 'CI-1.model-endpoint-redirect' ||
    rule === 'CI-1.approve-all-mode' ||
    rule === 'CI-1.wide-directories'
  )
    return 'review';
  // A plugin the repository ships runs for the people who install it, not for everyone who
  // opens the repository: listed like a skill's content, never counted.
  if (rule.startsWith('CI-1.plugin-hook') || rule.startsWith('CI-3.plugin-mcp')) return 'review';
  // T.5 (founder, node9Firewall#337): counted at the lowest level.
  if (
    rule === 'CI-2.trusted-trigger-reader' ||
    rule === 'CI-2.fork-code-on-trust' ||
    rule === 'CI-1.skill-untrusted-input'
  )
    return 'alert';
  if (UNREAD_RULES.has(rule)) return 'review';
  // A1: a package named in agent instructions is listed (a third were true on 775 repositories);
  // one an auto-run surface starts, or a known malicious one, counts.
  if (rule.startsWith('CI-3.package-') || rule.startsWith('CI-3.dependency-added-'))
    return severity === 'advisory' ? 'review' : 'alert';
  // The workflow checks already grade a gated workflow down to advisory (28 of 30 false as alerts).
  if (rule.startsWith('CI-2.') || rule.startsWith('CI-4.'))
    return severity === 'advisory' ? 'note' : 'alert';
  // Hidden characters in an instruction file. In a script they are listed for review: across 768
  // repositories the only ones were a security tool's own detection regexes (7 of 7 false).
  if (CONCEALMENT.has(rule)) return 'alert';
  // Critical only when concealed: an override decoded from base64, or revealed by stripping
  // zero-width characters. A plain phrase is usually a quoted example.
  if (rule === 'CI-6.prompt-override' || rule === 'CI-6.zero-width')
    return severity === 'critical' ? 'alert' : 'review';
  if (rule.startsWith('CI-6.') || rule.startsWith('CI-1.hook-script')) return 'review';
  return 'alert';
}

/** Counted in the result. A finding without a tier (an older CLI's output) counts. */
export const isAlert = (f: Pick<CiFinding, 'tier'>): boolean => !f.tier || f.tier === 'alert';

/** Listed under "Worth a look": review items that are not suppressed. Skill grants are summarized. */
export const isReviewItem = (f: Pick<CiFinding, 'tier' | 'suppressed'>): boolean =>
  f.tier === 'review' && !f.suppressed;
export const GRANT_RULE = 'CI-1.skill-allowed-tools';
export const REVIEW_FILES = 10;
export const REVIEW_LINES_PER_FILE = 3;

/** The family of a check in plain words, shown beside the rule id. The `CI-` prefix of an
 *  id is a name, not a place: a reader took `CI-1` for "found in a CI run". */
const FAMILY: Record<string, string> = {
  'CI-0': 'Scan settings',
  'CI-1': 'Agent settings',
  'CI-2': 'CI workflow',
  'CI-3': 'MCP servers and packages',
  'CI-4': 'CI workflow',
  'CI-6': 'Instruction files',
};
export function familyOf(check: string): string | undefined {
  return FAMILY[check];
}

/** A finding about one package name. The registry's answer and the fix are on the finding, and a
 *  reader needs those, not a question. The action's comment.js carries the same rule. */
export const isPackageNameRule = (rule: string): boolean =>
  /^CI-3\.(?:package|dependency-added)-(?:absent|removed|lookalike|malicious|placeholder)$/.test(
    rule
  );

/** One check question per kind of review item, so a reviewer knows what to look for. The action's
 *  comment.js carries the same wording. */
export function reviewQuestion(rule: string): string {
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
  if (/skill-allowed-tools/.test(rule))
    return 'Does the skill need each of these tools? While it is active the agent uses them with no question.';
  if (/hook-remote-code-guarded/.test(rule))
    return 'Does this hook do what its author meant? As written, its package runner does not download anything.';
  if (/hook-script-missing/.test(rule))
    return 'Does this hook exist on every machine that runs it?';
  if (/hidden-chars/.test(rule))
    return 'Why does this script hold invisible characters? A list of them to detect is fine.';
  if (/exec-escape/.test(rule))
    return 'Does the agent need this command with any arguments, or only one exact form?';
  if (/local-settings-committed/.test(rule))
    return 'Is this file meant to be committed? Claude Code writes approved commands here, secrets included.';
  if (/session-start-hook|folder-open-task|settings-command/.test(rule))
    return 'This runs by itself when the repository is opened. Does it only set up or build, and does anything it runs come from the network?';
  if (/project-mcp-auto-approved/.test(rule))
    return 'These MCP servers start with no per-server approval for everyone who trusts the folder. Is each one pinned, and yours?';
  if (/model-endpoint-redirect/.test(rule))
    return 'Prompts, code and the login token go to this host. Is it your own gateway?';
  if (isPackageNameRule(rule)) return 'Is this the package that was meant?';
  if (/approve-all-mode|wide-directories/.test(rule))
    return 'Is this line needed? It widens what the agent may do for everyone who opens the repository.';
  if (/unscanned/.test(rule))
    return 'node9 did not read this script (too large, or a link). What does it run?';
  // Config rules are review items only under a test, fixture or example tree (fw#481 S2).
  if (/^CI-1\.(broad-allow|hook-remote-code|codex-unsafe-defaults)$|^CI-3\.mcp-/.test(rule))
    return 'This config sits in a test or example folder. Does anyone open that folder as a project?';
  return 'Is this an instruction the agent follows, or text for a person?';
}

const RANK = { critical: 4, high: 3, medium: 2, advisory: 1 } as const;
const worstRank = (fs: CiFinding[]): number => Math.max(...fs.map((f) => RANK[f.severity] ?? 0));
/** The files most worth opening first: the worst item, then the most items. Stable otherwise. */
const fileOrder = (a: [string, CiFinding[]], b: [string, CiFinding[]]): number =>
  worstRank(b[1]) - worstRank(a[1]) || b[1].length - a[1].length;

/** Review items grouped per file, in first-seen order; skill grants apart. */
export function groupReview(findings: CiFinding[]): {
  byFile: Map<string, CiFinding[]>;
  grants: number;
} {
  const byFile = new Map<string, CiFinding[]>();
  let grants = 0;
  for (const f of findings) {
    if (!isReviewItem(f)) continue;
    if (f.rule === GRANT_RULE) {
      grants++;
      continue;
    }
    if (!byFile.has(f.file)) byFile.set(f.file, []);
    byFile.get(f.file)!.push(f);
  }
  return { byFile: new Map([...byFile].sort(fileOrder)), grants };
}

/** Names listed one per line after the shown files. A pull request comment holds 65,536
 *  characters. */
export const REVIEW_NAMES_LISTED = 100;

/** The package names the two limits above leave out of the printed list. A wrong name is a fact
 *  to fix, not text that is usually harmless, so the report still says each one. comment.js
 *  carries the same rule. */
export function packageNamesLeftOut(byFile: Map<string, CiFinding[]>): CiFinding[] {
  return [...byFile.values()].flatMap((fs, i) =>
    (i < REVIEW_FILES ? fs.slice(REVIEW_LINES_PER_FILE) : fs).filter((f) =>
      isPackageNameRule(f.rule)
    )
  );
}
