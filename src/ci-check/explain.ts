// src/ci-check/explain.ts
// ONE place for what a finding means in plain words (design R, 2026-09-28). The signals say
// what the scan saw, in the vocabulary of the check; a reader who does not know GitHub Actions
// cannot tell from them what could happen. Each analyzer hands its facts here and gets back:
//   headline  what is wrong, in one line
//   happens   what an attacker can do, in one or two sentences
//   saw       only the facts found in this repository, each with its technical term in a span
//   fix       at most four steps, most important first
// The same text is shown by the PR comment, the CLI and the hosted page. Repository text (tool
// names, secret names, server names, paths) only ever appears inside a code span made by
// `code()`, which strips backticks and line breaks. No em dash in any string here.

import { safeText } from './suppress';
import type { Explain, Severity } from './types';

const code = (v: string, max = 80): string => `\`${safeText(v, max)}\``;
const codes = (vs: string[], max = 3): string => {
  const shown = vs.slice(0, max).map((v) => code(v));
  const more = vs.length - shown.length;
  return more > 0 ? `${shown.join(', ')} and ${more} more` : shown.join(', ');
};
const sentence = (parts: string[], and = false): string =>
  parts.length <= 1
    ? (parts[0] ?? '')
    : `${parts.slice(0, -1).join(', ')} ${and ? 'and' : 'or'} ${parts[parts.length - 1]}`;

// ── CI-2: an AI agent in a GitHub workflow ──────────────────────────────────

export interface WorkflowFacts {
  severity: Severity;
  /** `allowed_non_write_users: "*"` with github_token: anyone can start the agent. */
  anyone: boolean;
  /** The input that opens it: Claude's `allowed_non_write_users` or Codex's `allow-users`. */
  anyoneInput?: 'allowed_non_write_users' | 'allow-users';
  /** Nothing checks who starts the agent, and untrusted input reaches it. */
  ungated: boolean;
  /** Every agent job is held by an actor check. */
  gated: boolean;
  /** The events that start the workflow. */
  triggers: string[];
  /** The triggers that run with the repository's secrets (pull_request_target, workflow_run). */
  secretTriggers: string[];
  /** The untrusted pull request is checked out into the workspace root, or a subfolder. */
  head: 'root' | 'subdir' | null;
  /** The text of the pull request or issue reaches the agent's prompt. */
  readsText: boolean;
  /** Broad or write-capable tools granted to the agent. */
  tools: string[];
  /** Among them, a tool that runs any command (bare Bash, curl, sh). */
  shell: boolean;
  /** It can push code: a write token with a git or gh tool, or a personal access token. */
  pushCode: boolean;
  /** It can change pull requests or issues (comment, label, approve). */
  editThreads: boolean;
  /** N2: it can write text (comment, edit, review) with a token that can write threads. */
  writesText?: boolean;
  /** Gates round B: a maintainer's action starts the gated agent on an outsider's item, and the
   *  agent then reads what the outsider wrote. Plain-language parts, set when B decided the grade. */
  steered?: {
    start: string;
    content: string;
    reach: string;
    /** Where a comment filter works, when what the agent reads is the thread: the action's own
     *  input (tag mode), or the place the agent fetches the comments. */
    commentFilter?: 'action' | 'fetch';
    /** Team items: the item is the team's own, and what the outsider wrote is a comment on it. */
    teamItem?: boolean;
    /** What the agent reads is the logs or files of the run that started the workflow. */
    ofRun?: boolean;
  };
  pat: boolean;
  /** `show_full_output: true`: everything the agent prints is in the public Actions log. */
  publicOutput: boolean;
  /** `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` switched off: keys are in the agent's shell. */
  scrubOff: boolean;
  /** A reusable workflow (`workflow_call`): who can reach it depends on the caller. */
  reusable: boolean;
}

/** Stranger-written events that run in the base repository, with its secrets and token. The
 *  review events of a fork pull request run like `pull_request` (no secrets), so they are not here. */
const BASE_CONTEXT_EVENT_RE = /^(?:issues|issue_comment|discussion|discussion_comment)$/;

/** "An issue, a comment or a discussion": the base-context events among the triggers. */
function baseContextStarts(triggers: string[]): string {
  const acts: string[] = [];
  const add = (a: string) => acts.includes(a) || acts.push(a);
  for (const t of triggers) {
    if (t === 'issues') add('an issue');
    else if (t === 'issue_comment' || t === 'discussion_comment') add('a comment');
    else if (t === 'discussion') add('a discussion');
  }
  const s = sentence(acts);
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** What starts it, as a stranger does it: "a pull request", "an issue", "a comment". */
function strangerAction(triggers: string[]): string {
  const acts: string[] = [];
  const add = (a: string) => acts.includes(a) || acts.push(a);
  for (const t of triggers) {
    if (/^pull_request(_target)?$|^workflow_run$/.test(t)) add('a pull request');
    else if (t === 'issues') add('an issue');
    else if (/comment|review/.test(t)) add('a comment');
  }
  return sentence(acts.length ? acts : ['a pull request or issue']);
}

// The check on who starts the agent sits in front of the agent. A step beside it can still run what
// a stranger wrote, so no text here may call the workflow safe because of that check.
const OTHER_STEPS = 'This does not cover the other steps in the workflow.';
const GATE_IS_ON_AGENT = `Only people with write access can start the agent. ${OTHER_STEPS}`;

export function explainWorkflow(f: WorkflowFacts): Explain {
  const withSecrets = f.secretTriggers.length > 0 || f.pat;
  const saw: string[] = [];
  const open = `\`${f.anyoneInput ?? 'allowed_non_write_users'}: "*"\``;
  if (f.anyone) saw.push(`Anyone can start the agent (${open}).`);
  else if (f.ungated) saw.push('Nothing checks who starts the agent.');
  else if (f.gated) saw.push('Only people with write access can start the agent.');
  // Where a stranger can start it, "What can happen" already names how; the trigger list
  // would only repeat it.
  if (f.triggers.length && !f.anyone && !f.ungated)
    saw.push(`It starts on ${codes(f.triggers, 4)}.`);
  if (f.secretTriggers.length)
    saw.push(`It runs with the repository's secrets (${codes(f.secretTriggers)}).`);
  if (f.head === 'root')
    saw.push("It works on the stranger's files, not yours (it checks out the pull request).");
  if (f.head === 'subdir') saw.push('It checks out the pull request into a separate folder.');
  if (f.readsText) saw.push('It reads the text of the pull request or issue.');
  if (f.shell) saw.push(`It can run any command (${codes(f.tools)}).`);
  else if (f.tools.length) saw.push(`It has tools that can change things (${codes(f.tools)}).`);
  if (f.pat) saw.push('It holds a personal access token.');
  else if (f.pushCode) saw.push('It can push code to the repository.');
  // N2: a high grade from narrow tools names the write it rests on.
  if (
    !f.tools.length &&
    !f.pushCode &&
    f.writesText &&
    (f.severity === 'high' || f.severity === 'critical')
  )
    saw.push('It can comment on or edit issues and pull requests.');
  if (f.publicOutput) saw.push('Everything it prints is public (`show_full_output: true`).');
  if (f.scrubOff)
    saw.push('Its shell holds your keys (`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` is off).');

  const fix: string[] = [];
  if (f.anyone) fix.push(`Let only people with write access start it: remove ${open}.`);
  else if (f.ungated) fix.push('Let only people with write access start it.');
  if (f.head === 'root' && f.secretTriggers.length)
    fix.push("Do not check out the pull request's files in this workflow.");
  if (f.tools.length) fix.push('Give the agent only the tools the job needs.');
  const optOuts = [
    f.publicOutput ? '`show_full_output: true`' : '',
    f.scrubOff ? 'the `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` line' : '',
  ].filter(Boolean);
  if (optOuts.length) fix.push(`Remove ${optOuts.join(' and ')}.`);

  const who = strangerAction(f.triggers);
  if (f.reusable)
    return {
      headline: 'A reusable workflow hands untrusted input to an AI agent',
      happens:
        'Who can reach this agent depends on the workflows that call this one. If a caller runs on pull requests or issues from strangers, they can tell the agent what to do.',
      saw,
      fix: fix.length ? fix : ['Check every workflow that calls this one: only trusted events.'],
    };

  if (f.steered?.teamItem && (f.severity === 'high' || f.severity === 'medium'))
    return {
      headline:
        "An outsider's comment can steer this repository's AI agent once a team member acts",
      happens: `The agent runs on the team's own pull requests and issues, and its prompt has it fetch the comments. Anyone can write a comment there. A stranger's comment waits until ${f.steered.start} starts the agent, and instructions hidden in that comment act with ${f.steered.reach}.`,
      saw,
      fix: [
        'Keep only comments from people with write access where they are fetched: the command the prompt or a skill runs, or a step before the agent.',
        'Or take the shell and the write token out of the job the agent runs in.',
      ],
    };

  if (f.steered && (f.severity === 'high' || f.severity === 'medium'))
    return {
      headline:
        f.severity === 'high'
          ? "An outsider can steer this repository's AI agent through a maintainer's routine action"
          : "An outsider can steer this repository's AI agent once a maintainer acts",
      happens: `Only people with write access can start the agent, but ${f.steered.start} starts it on an outsider's issue or pull request. The agent then reads ${f.steered.content}, and instructions hidden there act with ${f.steered.reach}.`,
      saw,
      fix: f.steered.ofRun
        ? [
            "Run the job only for runs of this repository's own branches (`github.event.workflow_run.head_repository.full_name == github.repository`).",
            'Or take the shell and the write token out of the job the agent runs in.',
          ]
        : [
            "Give the agent the diff or the item's text as a file, not a checkout of the pull request.",
            'Take the shell and the write token out of the job the agent runs in.',
            ...(f.steered.commentFilter === 'action'
              ? [
                  'Or let it read only comments from people with write access (`include_comments_by_actor`).',
                ]
              : f.steered.commentFilter === 'fetch'
                ? [
                    'Or keep only comments from people with write access where they are fetched: the command the prompt or a skill runs, or a step before the agent.',
                  ]
                : []),
          ],
    };

  if (f.severity === 'critical' || f.severity === 'high')
    return {
      headline: `Anyone can make this repository's AI agent act with its ${withSecrets ? 'secrets' : 'permissions'}`,
      happens:
        `A stranger opens ${who} with instructions for the agent. The agent follows them with this repository's ${withSecrets ? 'secrets' : 'permissions'}` +
        (f.publicOutput ? ', and everything it prints is public.' : '.'),
      saw,
      fix: fix.slice(0, 4),
    };

  if (f.severity === 'medium') {
    const cannot = [
      f.shell ? '' : 'run commands',
      f.pushCode ? '' : 'push code',
      withSecrets ? '' : 'reach secrets beyond the default token',
    ].filter(Boolean);
    const limits = cannot.length
      ? ` What limits the damage: it cannot ${sentence(cannot)}` +
        (f.editThreads ? ', so at most it can comment on, label or close issues.' : '.')
      : '';
    return {
      headline: "Anyone can steer this repository's AI agent, with limited power",
      happens: `A stranger can open ${who} that tells the agent what to do.${limits}`,
      saw,
      fix: (fix.length ? fix : ['Let only people with write access start it.']).slice(0, 4),
    };
  }

  // advisory: nothing a stranger can do today
  const power = [
    withSecrets ? 'has secrets' : '',
    f.shell ? 'can run commands' : '',
    f.pushCode ? 'can push code' : '',
  ].filter(Boolean);
  const wouldBe = power.length ? `an agent that ${sentence(power, true)}` : 'the agent';
  if (f.gated)
    return {
      headline: 'An AI agent that strangers cannot start today',
      happens: `${GATE_IS_ON_AGENT} If that check is ever removed, anyone could steer ${wouldBe}.`,
      saw,
      fix: ['Keep the check on who can start the agent.'],
    };
  if (f.ungated)
    return {
      headline: "Anyone can steer this repository's AI agent, but it can do very little",
      happens: `A stranger can open ${who} that tells the agent what to do. It has no tools or permissions that could do real harm today. Giving it more would change that.`,
      saw,
      fix: [
        'Nothing urgent. Before giving the agent more tools, let only people with write access start it.',
      ],
    };
  // An issue, comment or discussion event next to `pull_request` runs in this repository with its
  // secrets and token, whoever writes the text (2026-12-07): not the pull-request note.
  if (
    f.triggers.includes('pull_request') &&
    !f.secretTriggers.length &&
    f.triggers.some((t) => BASE_CONTEXT_EVENT_RE.test(t))
  )
    return {
      headline: 'Strangers can start this AI agent, but what they write does not reach it',
      happens: `${baseContextStarts(f.triggers)} starts it with this repository's secrets and token. Nothing a stranger writes reaches the agent today. If that changes, they could steer ${wouldBe}.`,
      saw,
      fix: [
        'Nothing urgent. Before handing the agent the text of issues or comments, let only people with write access start it.',
      ],
    };
  if (f.triggers.includes('pull_request') && !f.secretTriggers.length)
    return {
      headline: 'An AI agent runs on pull requests, with no secrets for strangers',
      happens:
        'Pull requests from forks run with a read-only token and no secrets, so a stranger cannot do lasting harm today. It would become dangerous if this workflow were switched to `pull_request_target`.',
      saw,
      fix: ['Keep it on `pull_request`, not `pull_request_target`.'],
    };
  return {
    headline: 'An AI agent workflow that strangers cannot start today',
    happens: `Nothing a stranger writes reaches the agent today. If that changes, they could steer ${wouldBe}.`,
    saw,
    fix: ['Nothing to do now. Keep untrusted events away from this workflow.'],
  };
}

// ── CI-4: secrets the agent can read ─────────────────────────────────────────

export interface SecretFacts {
  severity: Severity;
  secrets: string[];
  /** Strangers can start the agent. */
  injectable: boolean;
  /** It can run any command, so it can print them. */
  shell: boolean;
  /** No shell, but it can read files, and a cloud key file sits in the workspace. */
  readsFile?: boolean;
}

export function explainSecrets(f: SecretFacts): Explain {
  const names = codes(f.secrets);
  const saw = [
    `It can read ${names}.`,
    f.injectable ? 'Strangers can start it.' : 'Strangers cannot start it.',
    f.shell
      ? 'It can run any command, so it can print them.'
      : f.readsFile
        ? 'It cannot run commands, but it can read files, and the key is in a file in the workspace.'
        : 'It cannot run commands.',
  ];
  const idToken = f.secrets.some((s) => /^id-token/.test(s));
  if (f.severity !== 'advisory')
    return {
      headline: `The agent can leak ${names}`,
      happens: `A stranger who starts the agent can make it print ${f.secrets.length === 1 ? 'this secret and take it' : 'these secrets and take them'}.`,
      saw,
      fix: [
        `Move ${f.secrets.length === 1 ? 'it' : 'them'} to a separate job the agent does not run in.`,
        f.readsFile && !f.shell
          ? 'Or sign in to the cloud only after the agent step, or without a key file (workload identity).'
          : 'Or take away its shell (`Bash`).',
        ...(idToken ? ['Remove `id-token: write` if the agent does not need it.'] : []),
      ],
    };
  return {
    headline: `Secrets the agent can read: ${names}`,
    happens: f.injectable
      ? 'It cannot run commands, so it cannot print them today. Giving it a shell would change that.'
      : `Strangers cannot start the agent, so they cannot make it print ${f.secrets.length === 1 ? 'this secret' : 'these secrets'} today. ${OTHER_STEPS}`,
    saw,
    fix: ['Nothing urgent. If you can, move them to a separate job the agent does not run in.'],
  };
}

// ── CI-2: the agent's output written into the job environment ───────────────

export interface AgentOutputEnvFacts {
  severity: Severity;
  /** Written to `$GITHUB_PATH` (a directory the later steps search), not `$GITHUB_ENV`. */
  path: boolean;
  triggers: string[];
  /** The agent job is held by an actor check. */
  gated: boolean;
  /** Plain `pull_request`: fork PRs get no secrets. */
  plainPr: boolean;
  /** A reusable workflow: who reaches it depends on the caller. */
  reusable: boolean;
  holds: { codeWrite: boolean; pat: boolean; prWrite: boolean; cloud: boolean; secrets: string[] };
}

export function explainAgentOutputEnv(f: AgentOutputEnvFacts): Explain {
  const file = f.path ? '`$GITHUB_PATH`' : '`$GITHUB_ENV`';
  const saw = [
    `The workflow writes the agent's answer into ${file}, which every later step of the job reads.`,
  ];
  if (f.gated) saw.push('Only people with write access can start the agent.');
  else saw.push(`It starts on ${codes(f.triggers, 4)}, and the agent reads what a stranger wrote.`);
  const held = [
    f.holds.codeWrite ? 'a token that can push code or publish' : '',
    f.holds.pat ? 'a personal access token' : '',
    f.holds.prWrite && !f.holds.codeWrite ? 'a token that can change pull requests' : '',
    f.holds.cloud ? 'cloud credentials' : '',
    f.holds.secrets.length ? `the secrets ${codes(f.holds.secrets)}` : '',
  ].filter(Boolean);
  if (held.length) saw.push(`The job holds ${sentence(held, true)}.`);
  const fix = [
    "Write the agent's answer to a file and read it in the next step with a strict parser (a fixed list of values, or a number).",
    `Never append the agent's free text to ${file}.`,
  ];
  if (!f.path)
    fix.push(
      'If a value must go there, remove line breaks and write it under a fixed name, or use a delimiter made at run time.'
    );
  const how = f.path
    ? 'It can add a folder to the PATH, so a later step runs a program of its choosing.'
    : 'It can add a line such as `NODE_OPTIONS` or `BASH_ENV`, so a later step runs its code.';
  if (f.severity === 'advisory')
    return {
      headline: "The agent's answer is written into the job's environment",
      happens: f.gated
        ? `${GATE_IS_ON_AGENT} If that check is removed, a stranger who steers the agent could make the next steps run their code. ${how}`
        : `Pull requests from forks run with a read-only token and no secrets, so a stranger cannot do lasting harm today. It would become dangerous on \`pull_request_target\`. ${how}`,
      saw,
      fix: fix.slice(0, 4),
    };
  if (f.reusable)
    return {
      headline: "A reusable workflow writes the agent's answer into the job's environment",
      happens: `If a workflow that calls this one runs on pull requests or issues from strangers, they can steer the agent's answer and make the next steps run their code. ${how}`,
      saw,
      fix: fix.slice(0, 4),
    };
  return {
    headline: "A stranger can run code in this job through the agent's answer",
    happens: `A stranger writes ${strangerAction(f.triggers)} that steers what the agent answers. The workflow puts that answer into ${file}. ${how} That code runs with everything the job holds${held.length ? '' : ' (at least its token and cache)'}.`,
    saw,
    fix: fix.slice(0, 4),
  };
}

// ── CI-1: broad permissions in a committed settings file ─────────────────────

export interface GrantFacts {
  high: boolean;
  file: string;
  broad: string[];
  bareShell: boolean;
  hasBackstop: boolean;
  /** Every `permissions.deny` entry, as written. Absent for a caller that has none to show. */
  deny?: string[];
}

/** A template, example or starter: its settings are copied into other projects. */
export const TEMPLATE_PATH_RE =
  /(^|\/)(templates?|examples?|samples?|starters?|scaffolds?|boilerplates?)\//i;

/** What a broad grant lets the agent do, in the order a reader should meet them. */
type GrantGroup = 'machines' | 'code' | 'github' | 'git' | 'files' | 'other';
const GRANT_GROUPS: GrantGroup[] = ['machines', 'code', 'github', 'git', 'files', 'other'];
const GROUP_LABEL: Record<GrantGroup, string> = {
  machines: 'Reaches other machines',
  code: 'Runs any code or program',
  github: 'Writes to GitHub',
  git: 'Runs git',
  files: 'Changes files',
  other: 'Other broad commands',
};
/** What an agent that reads a malicious instruction can do with a group. */
const GROUP_IMPACT: Partial<Record<GrantGroup, string>> = {
  machines: 'change or switch off another machine, or send a file out',
  code: 'run whatever that instruction says',
  github: 'write to GitHub as that developer',
  files: 'change any file in the project',
};
const MACHINE_PROGRAMS = new Set([
  'ssh',
  'scp',
  'sftp',
  'rsync',
  'curl',
  'wget',
  'nc',
  'ncat',
  'invoke-webrequest',
  'iwr',
  'invoke-restmethod',
  'irm',
]);
/** Programs that only write, move or delete: broad, but they run no other program. */
const PLAIN_PROGRAMS = new Set(['tee', 'tar', 'dd', 'install', 'rm']);

/** The program a shell grant approves, lowercased: `Bash(FOO=1 /usr/bin/ssh -o x *)` is
 *  `ssh`. Null for a grant that names none (`Bash`, `Bash(*)`, `Write`). */
function grantProgram(grant: string): string | null {
  const m =
    /^(?:Bash|PowerShell)\(\s*(?:[A-Z_][A-Z0-9_]{0,40}=\S{0,200} )*(?:\/[\w./-]{0,80}\/)?([A-Za-z][\w.-]{0,40})/.exec(
      grant
    );
  return m ? m[1].toLowerCase() : null;
}

function grantGroup(grant: string): GrantGroup {
  if (/^(?:Write|Edit)(?:$|\()/.test(grant)) return 'files';
  if (/^mcp__/.test(grant)) return 'code';
  const program = grantProgram(grant);
  // A bare shell grant runs anything.
  if (program === null) return 'code';
  if (MACHINE_PROGRAMS.has(program)) return 'machines';
  if (program === 'gh' || /^(?:Bash|PowerShell)\(\s*git push\b/.test(grant)) return 'github';
  if (program === 'git') return 'git';
  if (PLAIN_PROGRAMS.has(program)) return 'other';
  return 'code';
}

/** The first word a deny rule holds a command to: `Bash(sshpass *reboot*)` is `sshpass`.
 *  Null for a rule that is not about a shell command, or that starts with a wildcard. */
function denyFirstWord(rule: string): string | null {
  return /^(?:Bash|PowerShell)\(\s*[*:]/.test(rule) ? null : grantProgram(rule);
}

/** Programs that run a command given to them as an argument, in the order to name them: an
 *  approved one is a way around a deny rule on that command. `curl` or `scp` is not one, and
 *  `find` is left out because current Claude Code asks before `find -exec`. */
const CARRIERS = [
  'ssh',
  'bash',
  'sh',
  'zsh',
  'eval',
  'python3',
  'python',
  'node',
  'deno',
  'bun',
  'ruby',
  'perl',
  'php',
  'pwsh',
  'powershell',
  'make',
  'awk',
];

/** The two sentences about a deny list, counted from the file. */
function denySentences(f: GrantFacts): string[] {
  const deny = f.deny ?? [];
  if (deny.length === 0) return [];
  const out: string[] = [];
  const firstWords = deny.map(denyFirstWord);
  const held = new Set(firstWords.filter((w): w is string => w !== null));
  // Approved programs that run a command another way, and that no deny rule starts with.
  const approved = new Set(f.broad.map(grantProgram));
  const carriers = CARRIERS.filter((p) => approved.has(p) && !held.has(p));
  const rules = `The deny list has ${deny.length} rule${deny.length === 1 ? '' : 's'}.`;
  if (!deny.some((d) => /^(?:Bash|PowerShell)\b/.test(d)))
    return [
      deny.length === 1
        ? 'The deny list has 1 rule, and it is not about a command.'
        : `The deny list has ${deny.length} rules, none of them about a command.`,
    ];
  if (f.bareShell)
    out.push(
      `${rules} A deny rule stops only the spelling it names: with \`Bash\` approved, any other spelling of the same command still runs.`
    );
  else if (carriers.length)
    out.push(
      `${rules} A deny rule stops only the spelling it names: the same command through ${sentence(
        carriers.slice(0, 3).map((p) => code(p))
      )} is still approved.`
    );
  else out.push(`${rules} A deny rule stops only the spelling it names.`);
  // The first word most of the rules share.
  const counts = new Map<string, number>();
  for (const w of firstWords) if (w !== null) counts.set(w, (counts.get(w) ?? 0) + 1);
  const [word, n] = [...counts.entries()].sort((a, b) => b[1] - a[1])[0] ?? ['', 0];
  if (n >= 2 && deny.length > n && n * 2 > deny.length)
    out.push(`${n} of the ${deny.length} apply only to commands that start with ${code(word)}.`);
  return out;
}

/** How many grants a pasted block may hold. */
const FIX_CODE_MAX = 30;
/** The longest grant it prints. */
const FIX_CODE_LEN = 160;

export function explainGrant(f: GrantFacts): Explain {
  const git = f.broad.some((a) => /^Bash\(git:/.test(a));
  const files = f.broad.some((a) => /^Write|^Edit$/.test(a));
  const template = TEMPLATE_PATH_RE.test(f.file);
  // Any other broad grant is a runner (an interpreter, a launcher, an exec escape): without a
  // phrase for it the headline had no verb ("Agents in this repository  without asking").
  const runner = f.broad.some((a) => !/^Bash\(git:|^Write|^Edit$/.test(a));
  const what = f.bareShell
    ? 'run commands and change files'
    : sentence(
        [
          runner ? 'run programs' : '',
          git ? 'run git commands' : '',
          files ? 'change files' : '',
        ].filter(Boolean),
        true
      );
  const groups = new Map<GrantGroup, string[]>();
  for (const grant of f.broad) {
    const group = grantGroup(grant);
    groups.set(group, [...(groups.get(group) ?? []), grant]);
  }
  const hasDeny = (f.deny?.length ?? 0) > 0;
  const saw: string[] = [];
  if (template) saw.push('This is a template: every project made from it gets these permissions.');
  const count = `${f.broad.length} broad tool${f.broad.length === 1 ? '' : 's'} or command${f.broad.length === 1 ? '' : 's'}`;
  // A caller without the deny list (a skill has none to give) keeps the one-line form.
  saw.push(
    `${code(f.file, 200)} approves ${count} without asking${
      f.deny === undefined ? (f.hasBackstop ? ' and has a deny list' : ' with no deny list') : ''
    }.`
  );
  for (const group of GRANT_GROUPS) {
    const grants = groups.get(group);
    if (grants) saw.push(`${GROUP_LABEL[group]}: ${codes(grants, 5)}.`);
  }
  saw.push(...denySentences(f));
  if (f.deny !== undefined && !hasDeny) saw.push('There is no deny list.');
  if (git) saw.push('`Bash(git:*)` looks narrow, but git can run other programs.');

  // The grants a reader can move to `ask` as they are: the ones that reach out, run code or
  // write to GitHub. A bare shell grant is narrowed by hand, not moved.
  const movable = (['machines', 'code', 'github'] as const)
    .flatMap((g) => groups.get(g) ?? [])
    .filter((g) => grantProgram(g) !== null || /^mcp__/.test(g));
  const fix: string[] = [];
  if (f.bareShell)
    fix.push('Allow only the exact commands you need, for example `Bash(npm test)`.');
  if (movable.length)
    fix.push(
      'Move the commands that reach other machines, run code or write to GitHub from `allow` to `ask`, so the agent asks first.'
    );
  if (git)
    fix.push(
      'Replace `Bash(git:*)` with the git commands you use, for example `Bash(git status)`.'
    );
  if (!hasDeny && !f.hasBackstop)
    fix.push('Or add a `deny` list for commands that must never run.');
  // Claude Code ranks deny, then ask, then allow: an exact `allow` rule beside a broad `ask`
  // rule is still asked about. So the form that needs no question is allowed in place of
  // the broad rule, not next to it.
  if (movable.length)
    fix.push(
      `An \`ask\` rule wins over an \`allow\` rule. For a form the agent needs without a question, take the broad rule out of both lists and allow only that form${
        movable.some((g) => grantProgram(g) === 'gh') ? ', for example `Bash(gh pr view *)`' : ''
      }. In the default permission mode a command on neither list is asked about.`
    );
  if (!fix.length) fix.push('Allow only the exact tools and commands you need.');

  const who = template
    ? 'Every project made from this template lets'
    : 'Anyone who opens this repository with Claude Code lets';
  const impacts = GRANT_GROUPS.map((g) => (groups.has(g) ? GROUP_IMPACT[g] : undefined)).filter(
    (s): s is string => s !== undefined
  );
  const happens = f.high
    ? `${who} the agent ${what} without asking. If the agent reads a malicious instruction (in an issue, a web page, a library's README), it runs it on that developer's computer at once.`
    : impacts.length
      ? `${who} the agent ${what} without asking. An agent that reads a malicious instruction (in an issue, a web page, a library's README) can then ${sentence(impacts, true)}, with no question to the developer.`
      : `${who} the agent ${what} without asking. A malicious instruction the agent reads could use that.`;
  const out: Explain = {
    headline: `${template ? 'This template lets agents' : 'Agents in this repository'} ${f.bareShell ? 'run commands' : what} without asking`,
    happens,
    saw,
    fix: fix.slice(0, 4),
    applies: template
      ? 'A developer who opens a project made from this template in Claude Code and trusts the folder.'
      : 'A developer who opens this repository in Claude Code and trusts the folder.',
    // The finding is capped at medium (analyzeAgentConfig), with or without a deny list.
    severity:
      'Medium, not high: the file changes only by a merge, and it applies to a developer who opens the repository and trusts the folder. Personal or managed settings, which the scan cannot see, may be stricter.',
  };
  // Only entries printed exactly as the file has them: a changed one would match nothing.
  const pasted = movable.filter((g) => safeText(g, FIX_CODE_LEN) === g).slice(0, FIX_CODE_MAX);
  if (pasted.length)
    out.fixCode = {
      title: 'Move these from `allow` to `ask`:',
      code: JSON.stringify({ permissions: { ask: pasted } }, null, 2),
      note:
        (movable.length > pasted.length
          ? `${pasted.length} of ${movable.length} are shown; copy the rest from the file. `
          : '') + 'Not run by the scan. Pattern rules catch common spellings, not every one.',
    };
  return out;
}

// ── CI-3: an MCP server that is not pinned ───────────────────────────────────

/** The package an `npx` command line runs, without its version: the first argument after
 *  npx that is not a flag. */
export function npxPackage(argv: string): string | null {
  const t = argv.split(/\s+/);
  const i = t.findIndex((x) => /(^|\/)npx$/.test(x));
  if (i < 0) return null;
  for (let k = i + 1; k < t.length; k++) {
    if (/^-/.test(t[k])) {
      if (/^(-p|--package)$/.test(t[k])) k++; // the next token is a value, not the package
      continue;
    }
    const m = /^(@?[^@\s]+)(@.*)?$/.exec(t[k]);
    return m ? m[1] : null;
  }
  return null;
}

export function explainMcp(f: {
  name: string;
  argv: string;
  registry?: string;
  pkg?: string | null;
}): Explain {
  const pkg = f.pkg ?? npxPackage(f.argv);
  const registry = f.registry ?? 'npm';
  const image = registry === 'the image registry';
  const what = pkg
    ? `the newest ${code(pkg)}`
    : image
      ? 'the newest image'
      : 'the newest version of the package';
  // The pin in the launcher's own syntax (review, round 2: one npm example for every registry).
  const example = !pkg
    ? null
    : image
      ? `${pkg}@sha256:…`
      : registry === 'PyPI'
        ? `${pkg}==x.y.z`
        : registry === 'the Go module proxy'
          ? `${pkg}@vX.Y.Z`
          : `${pkg}@x.y.z`;
  return {
    headline: `MCP server ${code(f.name, 60)} installs whatever version is newest, every time`,
    happens: `Each run downloads ${what} from ${registry}. If it is ever taken over, the next version runs on every developer's computer.`,
    saw: [`It starts with ${code(f.argv, 120)}.`],
    fix: [
      example ? `Pin an exact version, for example ${code(example)}.` : 'Pin an exact version.',
    ],
  };
}
