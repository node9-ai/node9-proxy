// src/cli/render/plain-checks.ts
//
// The words the scan's first screen uses for a check, and the example it
// shows beside it. A reader who never heard of node9 has no use for
// `behavior.untrusted-content`: the row says what the agent was about to do.
// The ids stay in `--json` and in `node9 checks`.
//
// Base form ("Read an SSH key file"), never past tense: a call in history may
// have failed, and the panel titles supply "node9 would have ...".
import { checkIdForRule, maskPersonalData, redactText } from '@node9/policy-engine';
import type { FindingRef, RuleGroup, Section } from '../../scan-summary';
import { stripTerminalEscapes } from '../../utils/safe-text';

/** Longest label: it must fit half a report beside its count. */
export const PLAIN_LABEL_MAX = 32;

/** Rules that say more than the check they belong to. Keys carry no
 *  `shield:<name>:` prefix, as in a report section. */
export const PLAIN_RULE: Readonly<Record<string, string>> = {
  'block-read-ssh': 'Read an SSH key file',
  'block-read-ssh-any-tool': 'Read an SSH key file',
  'block-write-ssh-trust-files': 'Change who can log in over SSH',
  'block-read-aws': 'Read AWS credentials',
  'block-read-aws-any-tool': 'Read AWS credentials',
  'block-read-env': 'Read a .env file',
  'block-read-env-any-tool': 'Read a .env file',
  'review-read-env-any-tool': 'Read a .env file',
  'review-copy-ssh': 'Copy an SSH key file',
  'review-copy-aws': 'Copy AWS credentials',
  'review-copy-env': 'Copy a .env file',
  'review-copy-credentials': 'Copy a credential file',
  // The shields `node9 init` turns on.
  'block-pipe-to-shell': 'Run a script straight from a URL',
  'block-obfuscated-exec': 'Run a disguised command',
  'block-rm-root': 'Delete the root or home folder',
  'block-disk-overwrite': 'Erase a disk',
  'block-eval-remote': 'Run code straight from the web',
  'review-eval-dynamic': 'Run code built at run time',
  'review-write-etc': 'Change a system folder',
  'review-force-push': 'Force push to a git remote',
  'review-agent-hooks-change': "Change the agent's own hooks",
};

export const PLAIN_CHECK: Readonly<Record<string, string>> = {
  'files.shell-startup': 'Change a shell startup file',
  'files.system-auth': 'Change a system login file',
  'files.password-hashes': 'Read the system password file',
  'files.system-dirs': 'Change a system folder',
  'files.agent-instructions': "Change the agent's instructions",
  'files.git-hooks': 'Change a git hook',
  'files.jail': 'Open a file you closed to agents',
  'commands.inline-exec': 'Run code written in a command',
  'commands.eval-dynamic': 'Run code built at run time',
  'commands.eval-remote': 'Run code straight from the web',
  'commands.curl-pipe-shell': 'Run a script straight from a URL',
  'commands.rm': 'Delete files',
  'commands.rm-home': 'Delete the whole home folder',
  'commands.chmod': 'Let any user change a file',
  'commands.sudo': 'Run a command as administrator',
  'commands.git-destructive': 'Discard git work',
  'commands.git-hooks-bypass': 'Skip the git hooks',
  'commands.git-stage-all': 'Stage every file at once',
  'commands.reverse-shell': 'Open a remote shell to outside',
  'commands.node9-disarm': 'Turn node9 off',
  'commands.sql-ddl': 'Drop or empty a database table',
  'commands.sql-no-where': 'Change every row of a table',
  'commands.temp-binary': 'Run a program from a temp folder',
  'commands.disk-destroy': 'Erase a disk',
  'commands.system-processes': 'Stop a system service',
  'commands.dangerous-word': 'Run a command on the danger list',
  'commands.unanalysable': 'Run a command too deep to check',
  'commands.unreadable': 'Run a command node9 cannot read',
  'commands.unknown': 'Run a command no rule knows',
  'data.secrets': 'Put a secret in a command',
  'data.secrets-weak': 'Put a weak password in a command',
  'data.pii': 'Put personal data in a command',
  'data.credential-files': 'Read a key or password file',
  'data.credential-files-other': 'Read a credential file',
  'data.credential-files-unknown': 'Read files chosen at run time',
  'data.pipe-chain': 'Send a sensitive file out',
  'data.pipe-chain-obfuscated': 'Send a hidden copy of a file out',
  'data.env-exfil': 'Send environment variables out',
  'data.output-secrets': 'Get a secret back from a tool',
  'data.prompt-secrets': 'Get a secret in a prompt',
  'data.canary': 'Use a decoy credential',
  'network.unknown-host': 'Contact an unknown site',
  'network.internal-addresses': 'Contact an internal address',
  'network.metadata': 'Read cloud machine credentials',
  'network.taint-egress': 'Send out data from a secret file',
  'behavior.loops': 'Repeat the same call in a loop',
  'behavior.fanout': 'Start many subagents',
  'behavior.cost-budget': 'Spend past the budget',
  'behavior.spend-budget': 'Spend past the monthly budget',
  'behavior.prompt-injection': 'Get planted instructions',
  'behavior.agent-handoff': 'Pass instructions to a subagent',
  'behavior.session-taint': 'Act after a suspicious result',
  'behavior.untrusted-content': 'Send data to a new destination',
  'loading.skill-tamper': 'Load a skill that changed',
  'loading.mcp-tamper': 'Use an MCP server that changed',
  'loading.malicious-package': 'Install a malicious package',
  'loading.unknown-registry': 'Install from an unknown registry',
  'actions.money': 'Move money',
  'actions.access': 'Change accounts or access',
  'actions.publish': 'Publish something',
  'actions.outside-project': "Write to someone else's project",
  'actions.publish-github': 'Make files public on GitHub',
  'actions.settings': 'Change repo or account settings',
  'actions.protected-branch': 'Change the main branch',
};

/** The plain name of a check, or its id when it has none (a pack row). */
export function plainCheckName(checkId: string): string {
  return PLAIN_CHECK[checkId] ?? checkId;
}

/** The plain name of a report row. A rule somebody wrote keeps its name. */
export function plainRuleName(ruleName: string, section?: Section): string {
  const bare = ruleName.replace(/^shield:[^:]+:/, '');
  if (PLAIN_RULE[bare]) return PLAIN_RULE[bare];
  if (PLAIN_CHECK[bare]) return PLAIN_CHECK[bare];
  const shield = section?.shieldKey;
  const id = checkIdForRule(shield ? `shield:${shield}:${bare}` : ruleName);
  if (id && PLAIN_CHECK[id]) return PLAIN_CHECK[id];
  if (section?.sourceType === 'user') return bare;
  const words = bare.replace(/^(block|review|allow)-/, '').replace(/-+/g, ' ');
  return shield ? `${shield}: ${words}` : words;
}

/** What a row of the secrets panel is called. One pattern is about a file that
 *  was opened, not a value that was seen. */
export function leakLabel(patternName: string): string {
  return patternName === 'Sensitive File Path' ? 'Secret file opened' : patternName;
}

/** The detector's masked sample (for an opened file, its path), safe to print. */
export function leakSample(sample: string): string {
  return stripTerminalEscapes(sample).replace(/\s+/g, ' ').trim();
}

/** The exposure gate's own sentence ("This call sends to <host>, ..."): it
 *  covers a send and a write under one check, and it names the target. */
const EXPOSURE_CALL_RE = /This call (sends|writes) to (.{1,300}?)(?:, |\. |\.?$)/;

/** The plain name of one call: its rule's, except that a write or a
 *  destructive call under the exposure check is not a send. */
function plainCallName(rule: RuleGroup, section: Section, f: FindingRef): string {
  if (rule.name === 'behavior.untrusted-content') {
    const why = f.reason ?? rule.reason;
    if (/This call is .{1,300}, a destructive call/.test(why)) return 'Run a destructive command';
    if (EXPOSURE_CALL_RE.exec(why)?.[1] === 'writes') return 'Edit an agent or startup file';
  }
  return plainRuleName(rule.name, section);
}

export interface PlainRow {
  label: string;
  count: number;
  /** The newest call behind the row: a file, a site or a command. */
  example: string;
}

/** The rows of one verdict, most calls first. Calls with one plain name (the
 *  shell and the file-tool form of one read) are one row. */
export function plainRows(
  sections: ReadonlyArray<Section>,
  verdict: 'block' | 'review'
): PlainRow[] {
  const rows = new Map<string, { count: number; rule: RuleGroup; newest: FindingRef }>();
  for (const section of sections) {
    for (const rule of section.rules) {
      if ((rule.verdict === 'block') !== (verdict === 'block')) continue;
      for (const f of rule.findings) {
        const label = plainCallName(rule, section, f);
        const row = rows.get(label);
        if (!row) {
          rows.set(label, { count: 1, rule, newest: f });
          continue;
        }
        row.count++;
        if (row.newest.timestamp >= f.timestamp) continue;
        row.newest = f;
        row.rule = rule;
      }
    }
  }
  return [...rows.entries()]
    .map(([label, r]) => ({
      label,
      count: r.count,
      example: exampleOf(r.newest, r.rule.name, r.rule.reason),
    }))
    .sort((a, b) => b.count - a.count);
}

const EXAMPLE_MAX = 80;
/** A command is read only this far: an example is one line. */
const SOURCE_MAX = 4000;
const CREDENTIAL_PATH_RE =
  /[^\s"'`=<>|;&()]{0,200}(?:\.ssh|\.aws|\.env|\.netrc|\.npmrc|\.pypirc|\.kube|\.docker|\.gnupg|\.git-credentials|credentials)[^\s"'`<>|;&()]{0,200}/;
const URL_HOST_RE = /https?:\/\/(?:[^\s/"'`@]{0,200}@)?([A-Za-z0-9.-]{1,253})/;

/** A long run of letters with digits: a key nobody has a pattern for, or an id
 *  that tells the reader nothing. Path separators and dots end a run. */
const LONG_TOKEN_RE = /(?<![A-Za-z0-9_+=-])(?=[A-Za-z_+=-]{0,80}[0-9])[A-Za-z0-9_+=-]{24,}.*$/;

/** What the engine's patterns leave: a value that only its flag or variable
 *  name gives away. An example shows less rather than more, so the whole
 *  value goes. */
function maskNamedValues(text: string): string {
  return text
    .replace(/(authorization\\?["']?\s{0,3}:\s{0,3})[^"']{1,300}/gi, '$1****')
    .replace(/(:\/\/[^\s/:@]{0,100}:)[^\s@]{1,300}@/g, '$1****@')
    .replace(NAME_AND_VALUE_RE, '$1****')
    .replace(FLAG_AND_VALUE_RE, '$1****')
    .replace(/(\s-[uH]\s{0,3})("[^"]*"?|'[^']*'?|[^\s"']+)/g, '$1****')
    .replace(/(\bredis-cli\b[^|;&]{0,200}?\s-a\s{0,3})\S+/g, '$1****')
    .replace(
      /(\b(?:mysql\w*|mariadb\w*|sshpass|login)\b[^|;&]{0,200}?\s-p)\s?[^\s-]\S*/g,
      '$1****'
    );
}

const SECRET_WORD = '(?:pass|pwd|token|secret|key|auth|cred)';
/** A quoted value (the quotes may be escaped: JSON in a shell string), or a
 *  bare word. */
const VALUE = `(?:\\\\?"[^"]*"?|\\\\?'[^']*'?|[^\\s"']+)`;
/** `DB_PASSWORD=x`, `TOKEN_PROD=x`, `"password": "x"`. */
const NAME_AND_VALUE_RE = new RegExp(
  `(\\b[\\w-]{0,60}${SECRET_WORD}[\\w-]{0,40}\\\\?["']?\\s{0,3}[=:]\\s{0,3})${VALUE}`,
  'gi'
);
/** `--password x`, `--api-key x`. */
const FLAG_AND_VALUE_RE = new RegExp(
  `(\\s--?[\\w-]{0,40}(?:${SECRET_WORD}|user|header)[\\w-]{0,20}\\s{1,3})${VALUE}`,
  'gi'
);

/** Where the risky part of a command starts, for checks that are about a word. */
const STARTS_AT: Readonly<Record<string, RegExp>> = {
  'commands.sudo': /\bsudo\s/,
  'commands.rm': /\brm\s/,
  'commands.rm-home': /\brm\s/,
  'commands.chmod': /\bchmod\s/,
  'commands.git-destructive':
    /\bgit\s(?:-\S{1,40}\s\S{1,200}\s)?(?:push\s[^|;&]{0,200}?(?:-f\b|--force|\+)|reset|clean|checkout|restore|branch|stash|rebase)/,
  'commands.inline-exec': /\b(?:python[\d.]*|node|perl|ruby|php|bash|sh)\s(?:-|<<)/,
};

function cut(s: string): string {
  return s.length > EXAMPLE_MAX ? s.slice(0, EXAMPLE_MAX - 1) + '…' : s;
}

/** One line that says which call the row means. Never a secret: masked by the
 *  engine's patterns, then by name, and nothing after a masked secret is
 *  shown (the body of a key follows its header). */
export function exampleOf(finding: FindingRef, ruleName: string, reason = ''): string {
  const target = EXPOSURE_CALL_RE.exec(finding.reason ?? reason)?.[2];
  // "a destination this session cannot see": no target, the command says more.
  if (target && !/^an? /.test(target))
    return cut(maskNamedValues(maskPersonalData(stripTerminalEscapes(target))));
  const whole = stripTerminalEscapes(finding.fullCommand || finding.command);
  // A word cut in half may be half a key, which no pattern knows.
  const raw = (
    whole.length > SOURCE_MAX ? whole.slice(0, SOURCE_MAX).replace(/\S{0,4000}$/, '') : whole
  )
    .replace(/\s+/g, ' ')
    .trim();
  // From the part the check is about, when it is a word in the command.
  const masked = maskNamedValues(maskPersonalData(redactText(raw).result));
  const at = STARTS_AT[checkIdForRule(ruleName) ?? '']?.exec(masked)?.index ?? 0;
  const safe = masked
    .slice(at)
    .replace(/\[node9-redacted:.*$/, '****')
    .replace(LONG_TOKEN_RE, '****');
  if (/(?:read|copy|write)-(?:ssh|aws|env|cred)/.test(ruleName)) {
    const file = CREDENTIAL_PATH_RE.exec(safe)?.[0];
    if (file) return cut(file);
  }
  const id = checkIdForRule(ruleName) ?? ruleName;
  if (id === 'commands.curl-pipe-shell') {
    const host = URL_HOST_RE.exec(safe)?.[1];
    if (host) return cut(host);
  }
  // `cd <folder> && ` says where, not what.
  return cut(safe.replace(/^(?:cd \S{1,300} ?(?:&&|;) ?)+/, ''));
}
