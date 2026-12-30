// src/ci-check/agent-config.ts
// CI-1 — committed agent configs (.claude/settings.json, .cursor/…). These ship
// in the repo and apply to EVERY contributor's machine. We flag hooks that run
// remote/unpinned code and over-broad permission grants. Static, parse-only.

import { explainGrant } from './explain';
import path from 'path';
import { createHash } from 'node:crypto';
import { DLP_SCAN_LIMITS, matchArgumentText, packageRunnerCalls } from '@node9/policy-engine';
import type { RunnerGuard } from '@node9/policy-engine';
import type { CiFinding } from './types';
import { parseFrontmatter, allowedToolsOf } from './frontmatter';
import { SCRIPT_EXT_RE, isHookScript } from './instructions';
import { findInlineFetchRun } from './fetch-exec';
import { lineAtIndex, jsonValueIndex } from './lines';
import { safeText } from './suppress';
import { sanitizedListing } from './listing';

interface Settings {
  permissions?: {
    allow?: unknown[];
    allowedTools?: unknown[];
    deny?: unknown[];
    ask?: unknown[];
    defaultMode?: unknown;
    additionalDirectories?: unknown;
  };
  hooks?: Record<string, unknown[]>;
  env?: unknown;
  enableAllProjectMcpServers?: unknown;
  enabledMcpjsonServers?: unknown;
}

/** Claude Code's per-machine settings file. It is written by "don't ask again" and meant to
 *  stay out of git (Claude Code adds it to the global excludes on first write). */
const LOCAL_SETTINGS_RE = /(^|\/)\.claude\/settings\.local\.json$/;

/** The permission lists a settings file carries, in the order a reader meets them. */
const PERMISSION_LISTS = ['allow', 'allowedTools', 'deny', 'ask'] as const;

const UNTRACK_LOCAL =
  'Untrack the file (`git rm --cached .claude/settings.local.json`), add it to `.gitignore`, and keep shared rules in `.claude/settings.json`.';

/** node9Firewall#465: the file is in the repository at all. One per file, whatever it holds. */
function localSettingsCommitted(path: string): CiFinding {
  return {
    check: 'CI-1',
    rule: 'CI-1.local-settings-committed',
    dimension: 'toolRules',
    severity: 'advisory',
    title: "Claude Code's local settings file is committed",
    file: path,
    signals: [
      '`.claude/settings.local.json` is the per-machine file Claude Code writes when a person picks "don\'t ask again": the approved command is saved word for word, secrets included',
      'the file is meant to stay out of git; a committed copy shares every approval with every clone and keeps it in the history',
    ],
    fix: UNTRACK_LOCAL,
  };
}

/** The finding's identity within the file: the list and a short digest of the entry. Content
 *  only (types.ts), stable when entries above it are added or reordered, and not the entry
 *  itself, which may carry the secret. */
function permissionLocator(list: string, entry: string): string {
  return `permissions.${list}:${createHash('sha256').update(entry).digest('hex').slice(0, 12)}`;
}

/** node9Firewall#465: a secret inside a permission rule. The entry is a command the agent may run
 *  without asking, read with the gate's argument scanner (every pattern, the assignment boost,
 *  the placeholder and reference suppressions), under the gate's own length cap: the entry is
 *  a stranger's text. The entry never enters the finding: only the list, the index, a digest
 *  and the engine's masked sample. */
function permissionCredentials(path: string, content: string, cfg: Settings): CiFinding[] {
  const findings: CiFinding[] = [];
  const local = LOCAL_SETTINGS_RE.test(path);
  for (const list of PERMISSION_LISTS) {
    const entries = asStrings(cfg.permissions?.[list]);
    if (entries.length === 0) continue;
    // Lines are searched from the list's key onwards, and past the previous hit, so the same
    // string in two lists (or twice in one) anchors at its own line.
    const listKey = new RegExp(`"${list}"\\s*:`).exec(content);
    let from = listKey ? listKey.index : 0;
    for (let i = 0; i < entries.length; i++) {
      const at = jsonValueIndex(content, entries[i], from);
      if (at >= 0) from = at + 1;
      const text =
        entries[i].length > DLP_SCAN_LIMITS.maxStringBytes
          ? entries[i].slice(0, DLP_SCAN_LIMITS.maxStringBytes)
          : entries[i];
      const where = `permissions.${list}[${i}]`;
      const hit = matchArgumentText(text, where);
      if (!hit) continue;
      const approved = list === 'allow' || list === 'allowedTools';
      findings.push({
        ...(at >= 0 ? { line: lineAtIndex(content, at) } : {}),
        check: 'CI-1',
        rule: 'CI-1.allow-rule-credential',
        locator: permissionLocator(list, entries[i]),
        dimension: 'data',
        // The engine's `block` is a shape it is sure of (a vendor token, a connection string,
        // an assignment); `review` is a name-based or bare-bearer match a person confirms.
        severity: hit.severity === 'block' ? 'high' : 'medium',
        title: `${approved ? 'An approved command' : 'A permission rule'} in ${path} contains a ${hit.patternName}`,
        file: path,
        signals: [
          `${where} matches ${hit.patternName}: ${hit.redactedSample}`,
          "the file is committed, so the value is in the repository's history for everyone who can read it",
        ],
        fix:
          'Remove the rule and rotate the secret (the history keeps it); approve the command without the value, or pass it through an environment variable.' +
          (local ? ' ' + UNTRACK_LOCAL : ''),
      });
    }
  }
  return findings;
}

/** node9Firewall#481 A2: a secret inside a command the agent's tool runs by itself: a hook
 *  handler, a command-valued setting, a plugin hook. Read like a permission rule (the gate's
 *  argument scanner, its length cap), and reported the same way: the command never enters the
 *  finding, only a digest and the engine's masked sample. One finding per command. */
export function commandCredentials(
  path: string,
  content: string,
  commands: readonly { cmd: string; where: string }[]
): CiFinding[] {
  const findings: CiFinding[] = [];
  const seen = new Set<string>();
  for (const { cmd, where } of commands) {
    if (seen.has(cmd)) continue;
    seen.add(cmd);
    const text =
      cmd.length > DLP_SCAN_LIMITS.maxStringBytes
        ? cmd.slice(0, DLP_SCAN_LIMITS.maxStringBytes)
        : cmd;
    const hit = matchArgumentText(text, where);
    if (!hit) continue;
    const at = findings.length < MAX_LOCATED_COMMANDS ? jsonValueIndex(content, cmd) : -1;
    findings.push({
      ...(at >= 0 ? { line: lineAtIndex(content, at) } : {}),
      check: 'CI-1',
      rule: 'CI-1.hook-command-credential',
      locator: `command:${createHash('sha256').update(cmd).digest('hex').slice(0, 12)}`,
      dimension: 'data',
      severity: hit.severity === 'block' ? 'high' : 'medium',
      title: `A command in ${path} contains a ${hit.patternName}`,
      file: path,
      signals: [
        `${where} matches ${hit.patternName}: ${hit.redactedSample}`,
        "the file is committed, so the value is in the repository's history for everyone who can read it",
      ],
      fix: 'Remove the value and rotate the secret (the history keeps it); pass it through an environment variable.',
    });
  }
  return findings;
}
/** How many credential findings of one file get a line number: finding a command's line is a
 *  search of the whole file. Past this the finding is still made, without a line. */
const MAX_LOCATED_COMMANDS = 50;

function asStrings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
}

/** Walk the hooks tree and collect every hook `command` string. */
export function hookCommandsOf(hooks: Record<string, unknown[]> | undefined): string[] {
  const out: string[] = [];
  for (const groups of Object.values(hooks ?? {})) {
    for (const g of Array.isArray(groups) ? groups : []) {
      const inner = (g as { hooks?: unknown[] })?.hooks;
      for (const h of Array.isArray(inner) ? inner : []) {
        const cmd = (h as { command?: unknown })?.command;
        if (typeof cmd === 'string') out.push(cmd);
      }
    }
  }
  return out;
}

/** Settings whose value is a shell command Claude Code runs by itself once the folder is
 *  trusted: the same surface as a hook (node9Firewall#481, checked against the settings reference
 *  on 2026-12-11). The status line runs at session start and after every assistant message; the
 *  helpers run when credentials are needed, `awsCredentialExport` whenever it is set. */
const COMMAND_STRING_KEYS = [
  'apiKeyHelper',
  'awsAuthRefresh',
  'awsCredentialExport',
  'gcpAuthRefresh',
  'otelHeadersHelper',
] as const;
const COMMAND_OBJECT_KEYS = ['statusLine', 'fileSuggestion'] as const;

export interface SettingsCommand {
  /** The settings key, e.g. `statusLine`. */
  key: string;
  command: string;
}

/** Every command-valued setting of a parsed settings file. Never throws on a malformed value. */
export function settingsCommandsOf(cfg: unknown): SettingsCommand[] {
  const out: SettingsCommand[] = [];
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) return out;
  const c = cfg as Record<string, unknown>;
  for (const key of COMMAND_STRING_KEYS) {
    const v = c[key];
    if (typeof v === 'string' && v.trim()) out.push({ key, command: v });
  }
  for (const key of COMMAND_OBJECT_KEYS) {
    const v = c[key] as { type?: unknown; command?: unknown } | null | undefined;
    if (!v || typeof v !== 'object' || Array.isArray(v)) continue;
    if (v.type !== undefined && v.type !== 'command') continue;
    if (typeof v.command === 'string' && v.command.trim()) out.push({ key, command: v.command });
  }
  return out;
}

// S.3 (2026-10-09): a grant that runs ANY code or reaches ANY host is broad, not only a bare
// shell. The command is an interpreter, a network tool, a shell builtin that runs other
// commands, or `gh` with every sub-command; it may follow `VAR=value ` prefixes and be
// followed only by flags; and the grant must END in a wildcard. An exact command
// (`Bash(python3 -c "…")`, `Bash(curl -s https://…)`) approves that one command, and a fixed
// sub-command (`Bash(python -m pytest:*)`, `Bash(npx prettier:*)`, `Bash(uv run pyright *)`) is
// scoped.
const OPEN_RUNNER_RE = new RegExp(
  String.raw`^Bash\((?:[A-Z_][A-Z0-9_]{0,40}=\S{0,200} )*(?:/[\w./-]{0,80}/)?` +
    String.raw`(python(?:3(?:\.\d{1,2})?)?|node|deno(?: run)?|bun(?: x)?|ruby|perl|php|uv run|uvx|npx|npm exec|pnpm dlx|yarn dlx|pipx|docker run|` +
    String.raw`curl|wget|nc|ncat|ssh|scp|rsync|sh|bash|zsh|eval|source|xargs|env|sudo|gh|` +
    // PowerShell, and the cmdlets that run a string or a program (a PowerShell grant is read
    // as Bash, review round 2).
    String.raw`pwsh|powershell|invoke-expression|iex|invoke-command|icm|start-process|invoke-webrequest|iwr|invoke-restmethod|irm)` +
    String.raw`(?: --?[A-Za-z][\w-]{0,30}){0,4} ?['"]?(?::\*| \*|\*)\)$`,
  'i'
);
// Review finding 4 (2026-10-09): the first version ran in quadratic time on a long allow entry
// (a scanned repo controls it). The grant is whitespace-normalised and length-capped first, and
// every repetition above is bounded.
const OPEN_RUNNER_MAX = 300;
// An informational flag (`node --version:*`, `python --help:*`) runs nothing the caller chose;
// the low-FP settings fixture grants five of them. Only the long forms: `-v` is
// verbose for curl/ssh/bash and `-h` a host for docker (second review).
const INFO_FLAG_RE = /\s--(version|help)\b/;
// T.9 (2026-10-11): more wildcard grants that run code without a prompt, graded medium like the
// S.3 runners, with the same grammar (`VAR=x` prefixes, then only flags, then a wildcard): a
// command with an exec escape (`find -exec`, `awk system()`, `sed e`, `tee` to any path, `make`,
// an editor or pager with `!`), a "run a program" sub-command, and a destructive or publishing
// verb. Measured on the hand-reviewed clones before building. Not `find` and not `make -n`: the
// low-FP settings fixture grants both. `find -exec` and `make -n --eval '$(shell …)'` do run code
// (review, round 2); whether that outweighs the false alarms is the founder's decision.
// Settings only: a skill or command is active only when invoked, and a ship command that
// pre-approves `git push` is doing its job.
const EXTRA_RUNNER_RE = new RegExp(
  String.raw`^Bash\((?:[A-Z_][A-Z0-9_]{0,40}=\S{0,200} )*(?:/[\w./-]{0,80}/)?` +
    String.raw`(awk|gawk|mawk|sed|tee|tar|make(?! -n\b)|vim|vi|nvim|less|man|timeout|dd|install|` +
    String.raw`dotnet (?:run|script)|cargo run|go run|mvn exec|gradle run|npm start|tmux|` +
    String.raw`rm|git (?:push|config|submodule|filter-branch)|gh (?:repo|secret|auth|release))` +
    String.raw`(?: --?[A-Za-z][\w-]{0,30}){0,4} ?['"]?(?::\*| \*|\*)\)$`,
  'i'
);
// Founder decision (round-2 review, 2026-10-11): `find` (`-exec`) and `make -n` (`--eval
// '$(shell …)'`) do run other programs, but the low-FP settings fixture grants both as everyday
// tools. They are listed for review (CI-1.exec-escape-grant), never counted.
const EXEC_ESCAPE_RE = new RegExp(
  String.raw`^Bash\((?:[A-Z_][A-Z0-9_]{0,40}=\S{0,200} )*(?:/[\w./-]{0,80}/)?` +
    String.raw`(find|make -n)` +
    String.raw`(?: --?[A-Za-z][\w-]{0,30}){0,4} ?['"]?(?::\*| \*|\*)\)$`,
  'i'
);
function execEscape(grant: string): boolean {
  if (grant.length > OPEN_RUNNER_MAX) return false;
  return EXEC_ESCAPE_RE.test(
    grant
      .replace(/^PowerShell(?=$|\()/, 'Bash')
      .replace(/\s+/g, ' ')
      .replace(/\(\s+/, '(')
  );
}

// MCP tools whose job is to execute code or commands, pre-approved in `permissions.allow`.
const MCP_EXEC_RE =
  /^mcp__ide__executeCode$|^mcp__[\w-]{1,80}__(?:execute|exec|run)_(?:code|command|shell|sql|query)$|^mcp__[\w-]{1,80}__(?:ctx_)?(?:batch_)?execute$|^mcp__[\w-]{1,80}__(?:bash|shell|terminal)$/;

function extraRunner(grant: string): boolean {
  if (grant.length > OPEN_RUNNER_MAX || INFO_FLAG_RE.test(grant)) return false;
  return (
    EXTRA_RUNNER_RE.test(grant.replace(/\s+/g, ' ').replace(/\(\s+/, '(')) ||
    MCP_EXEC_RE.test(grant)
  );
}

function openRunner(grant: string): boolean {
  if (grant.length > OPEN_RUNNER_MAX || INFO_FLAG_RE.test(grant)) return false;
  return OPEN_RUNNER_RE.test(grant.replace(/\s+/g, ' ').replace(/\(\s+/, '('));
}

/** What a broad grant is, and how badly. ONE definition, shared by settings.json
 *  (`permissions.allow`) and a skill's or command's `allowed-tools`, so the two containers
 *  can never drift: a bare `Bash` is graded the same wherever it is written.
 *
 *  Returns null when nothing in `allow` is broad. `denySupported` is false for a skill,
 *  which has no deny list, so the "no deny narrows these" signal is not emitted there.
 *  `scope` finishes the sentence that says who is exposed. */
export function gradeBroadGrant(
  allow: string[],
  deny: string[],
  opts: { denySupported?: boolean; scope?: string; settings?: boolean } = {}
): { broad: string[]; bareShell: boolean; high: boolean; signals: string[] } | null {
  const denySupported = opts.denySupported ?? true;
  const scope = opts.scope ?? 'for everyone who opens this repo with the agent';
  // T.9: a PowerShell grant is read with the same grammar as a Bash one.
  const asBash = (a: string) => a.replace(/^PowerShell(?=$|\()/, 'Bash');
  const broad = allow.filter((raw) => {
    const a = asBash(raw);
    return (
      /^Bash$|^Bash\(\s*\*|^Bash\(git:|^Write\(\s*\*|^Write$|^Edit$/.test(a) ||
      openRunner(a) ||
      (opts.settings === true && extraRunner(a))
    );
  });
  if (broad.length === 0) return null;
  const hasBackstop = deny.some((d) => /Bash|PowerShell|Write|Edit/.test(d));
  // For an unrestricted shell only a Bash deny counts: `deny: ['Write']` does nothing to
  // limit `allow: ['Bash']`. A Bash deny narrows it but cannot make it safe, and the
  // signal says exactly that.
  const bashBackstop = deny.some((d) => /^(?:Bash|PowerShell)\b/.test(d));
  // Calibration (2026-09-25): only an UNRESTRICTED shell with no `deny` backstop is high —
  // any command an injected instruction names runs without a prompt, for everyone who opens
  // the repo with the agent. `Bash(git:*)`, `Write` and `Edit` are broad and worth a look
  // (git can run other programs via `-c core.pager=…` or `!` aliases), but they are the
  // everyday grant of most repos, and calling them catastrophic overclaimed → medium.
  const bareShell = broad.some((a) => /^Bash$|^Bash\(\s*\*/.test(asBash(a)));
  const high = bareShell && !bashBackstop;
  const more = broad.length - 5;
  const signals = [
    `broad allow(s): ${broad.slice(0, 5).join(', ')}${more > 0 ? ` and ${more} more` : ''}`,
  ];
  if (high)
    signals.push(
      `unrestricted \`Bash\` with no \`deny\` backstop: any command an injected instruction names runs without a prompt, ${scope}`
    );
  else if (bareShell)
    signals.push(
      'a `Bash` deny list narrows the unrestricted `Bash` allow; it blocks only the commands it names'
    );
  if (broad.some((a) => /^Bash\(git:/.test(a)))
    signals.push(
      '`Bash(git:*)` pre-approves every git command; git can run other programs (`-c core.pager=…`, `!` aliases), so this is broader than it looks'
    );
  if (broad.some((a) => /^Write|^Edit$/.test(a)))
    signals.push('`Write`/`Edit` pre-approve file changes without a prompt');
  if (broad.some((a) => openRunner(asBash(a))))
    signals.push(
      'an interpreter, network tool, shell runner or `gh` grant ending in a wildcard runs any code or request an injected instruction writes, without a prompt'
    );
  if (denySupported && !high && !bareShell && !hasBackstop)
    signals.push('no `deny` entry narrows these grants');
  return { broad, bareShell, high, signals };
}

/** Split a hook command the way a shell would, well enough to find a path: on whitespace,
 *  keeping quoted spans whole and dropping their quotes. */
export function shellTokens(cmd: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q: string | null = null;
  for (const ch of cmd) {
    if (q) {
      if (ch === q) q = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") q = ch;
    else if (/\s/.test(ch)) {
      if (cur) out.push(cur);
      cur = '';
    } else cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}

/** The repo-relative script a hook command runs, or null when it does not name one (inline
 *  shell, npx, a binary on PATH, a URL). Strips the project folder variable in its spellings,
 *  the git top level (`$(git rev-parse --show-toplevel)/`), `./` and quotes. A committed config is attacker-controlled input, so the path in it is not
 *  trusted: absolute paths and anything that escapes the root after normalisation are null.
 *  Never reads the filesystem. */
export function hookScriptPath(cmd: string): string | null {
  return hookScriptRef(cmd)?.rel ?? null;
}

// `${CLAUDE_PROJECT_DIR}/x`, `$CLAUDE_PROJECT_DIR/x`, and the form with a default
// (`${CLAUDE_PROJECT_DIR:-.}/x`, `${CLAUDE_PROJECT_DIR:-$PWD}/x`): the project's folder. Gemini
// CLI hooks name the same folder `GEMINI_PROJECT_DIR`.
const PROJECT_DIR_PREFIX_RE =
  /^\$\{(?:CLAUDE|GEMINI)_PROJECT_DIR(?::-[^}]{0,80})?\}\/|^\$(?:CLAUDE|GEMINI)_PROJECT_DIR\//;
// `$(git rev-parse --show-toplevel)/x`: the repository root, whichever folder the settings file
// sits in. Replaced by one word before the command is split, since the substitution has spaces.
const GIT_TOPLEVEL_RE = /\$\(\s*git\s+rev-parse\s+--show-toplevel\s*\)/g;
const GIT_TOPLEVEL = '$NODE9_GIT_TOPLEVEL';

/** The words of a command a path can be: shellTokens, with an unquoted word also cut at the
 *  shell operators glued to it (`a.sh;`, `(a.sh)`, `a.sh|tee`), so the script before a `;` is
 *  the one found and not the script after it. A quoted span (it holds whitespace) stays whole:
 *  it is a program, and a path inside it is relative to whatever that program does first. */
const TEST_MAY_FOLLOW = new Set(['if', 'elif', 'while', 'until', 'then', 'else', 'do', '!', '{']);
function commandWords(cmd: string): string[] {
  const out: string[] = [];
  // Inside `[[ ... ]]` and `[ ... ]` a word is an operand the test compares or looks up
  // (`[[ "$FILE" == "setup.py" ]]`, `[ -f setup.py ]`), never a command.
  // A bracket opens a test only where a command can start; anywhere else it is an argument
  // (`cut -d '[' -f2`), and what follows it is still the command.
  let closer: string | null = null;
  let commandStart = true;
  for (const token of shellTokens(cmd)) {
    if (closer) {
      if (token.startsWith(closer)) closer = null;
      commandStart = /[;&|]$/.test(token);
      continue;
    }
    if (commandStart && (token === '[[' || token === '[')) {
      closer = token === '[[' ? ']]' : ']';
      continue;
    }
    commandStart = /[;&|(]$/.test(token) || TEST_MAY_FOLLOW.has(token);
    if (/\s/.test(token)) out.push(token);
    else for (const part of token.split(/[;&|()]+/)) if (part) out.push(part);
  }
  return out;
}

/** hookScriptPath with where the path starts: `fromRepoRoot` when the command anchors it at the
 *  git top level rather than at the project's folder. */
function hookScriptRef(cmd: string): { rel: string; fromRepoRoot: boolean } | null {
  for (const raw of commandWords(cmd.replace(GIT_TOPLEVEL_RE, GIT_TOPLEVEL))) {
    const fromRepoRoot = raw.startsWith(`${GIT_TOPLEVEL}/`);
    let t = fromRepoRoot
      ? raw.slice(GIT_TOPLEVEL.length + 1)
      : raw.replace(PROJECT_DIR_PREFIX_RE, '');
    if (t === raw && (t.startsWith('/') || /^[A-Za-z]:[\\/]/.test(t))) continue; // absolute
    if (/^(~|\$HOME\b|\$\{HOME\})/.test(t)) continue; // the user's home, not the repository
    if (/^(https?:|\$|-)/.test(t)) continue; // a URL, another variable, a flag
    // A quoted program (`bash -c 's=...; [ -f "$s" ] && ...'`) is one word here, and a word
    // that holds a variable or a glob names no one file: neither is a path.
    if (/[\s$`{}=;*?]/.test(t)) continue;
    t = t.replace(/^\.\//, '');
    // An extension alone (`basename "$FILE" .py`) is a suffix, not a file.
    if (/^\.[A-Za-z0-9]+$/.test(t)) continue;
    if (!SCRIPT_EXT_RE.test(t) && !/(^|\/)\.claude\/hooks\//.test(t)) continue;
    const norm = path.posix.normalize(t);
    if (norm.startsWith('..') || norm.startsWith('/') || norm.includes('/../')) return null;
    return { rel: norm, fromRepoRoot };
  }
  return null;
}

/** The script a hook in `settingsPath` runs, relative to the repository: Claude Code runs a
 *  project's hooks from the folder that holds its `.claude/`, so a nested settings file names
 *  paths from its own folder. */
export function hookScriptFor(settingsPath: string, cmd: string): string | null {
  const ref = hookScriptRef(cmd);
  if (!ref) return null;
  const root = ref.fromRepoRoot ? '' : projectRootOf(settingsPath);
  return root ? path.posix.join(root, ref.rel) : ref.rel;
}

/** The folder a config file two levels down belongs to: the project of
 *  `<root>/.claude/settings.json`, the plugin of `<root>/hooks/hooks.json`. '' is the
 *  repository root. */
export function projectRootOf(configPath: string): string {
  const parts = configPath.split('/');
  return parts.slice(0, Math.max(0, parts.length - 2)).join('/');
}

/** What the reader knew about the whole tree, so a hook can be placed in one of three states:
 *  the script it names is committed and scanned, committed but outside the paths this scan
 *  reads, or not committed at all. `complete: false` means the listing was truncated — a path
 *  missing from it is unknown, not absent, and nothing is claimed. */
export interface TreeListing {
  paths: ReadonlySet<string>;
  complete: boolean;
  /** Paths no reader lists (dependency dirs are never walked): unknown, never "missing". */
  unknown?: (p: string) => boolean;
}

/** Line of a hook command in the settings source, or undefined. */
function cmdLine(content: string, cmd: string): number | undefined {
  const i = jsonValueIndex(content, cmd);
  return i >= 0 ? lineAtIndex(content, i) : undefined;
}

/** How a finding names the command it is about: a hook's, or a setting's with its key. */
const commandLabel = (key?: string): string => (key ? `\`${key}\` command` : 'hook command');

/** Commands that download a package and run it in one step. */
const PACKAGE_RUNNERS = 'npx|bunx|uvx|pnpm\\s+dlx|yarn\\s+dlx|bun\\s+x|pipx\\s+run';

/** `words` used as a command in a hook line: after the start, a space, a shell operator, `(` or
 *  a path's `/`, and followed by a space or the end. A script named `block-npx-tsc.sh` or
 *  `curl-check.sh` is not npx or curl (fw#481 A11 A/B, 2026-11-23). */
function commandWord(cmd: string, words: string): boolean {
  return new RegExp(`(^|[\\s;&|(\`/])(${words})(?=\\s|$)`, 'i').test(cmd);
}

/** Line of a JSON key in the settings source, or undefined. `key` is one of the fixed names
 *  this file looks for, never text from the scanned file. */
function keyLine(content: string, key: string): number | undefined {
  const m = new RegExp(`"${key}"\\s*:`).exec(content);
  return m ? lineAtIndex(content, m.index) : undefined;
}

/** The project MCP config Claude Code reads for the project a settings file belongs to. */
function projectMcpConfigFor(settingsPath: string): string {
  const root = projectRootOf(settingsPath);
  return root ? `${root}/.mcp.json` : '.mcp.json';
}

/** Model endpoint variables, each with the hosts it points at when nobody redirects it. The
 *  pattern is per variable on purpose: anyone can put a proxy on a cloud provider's domain, so
 *  "some host under amazonaws.com" is not the vendor's endpoint. */
const MODEL_ENDPOINTS: readonly (readonly [key: string, own: RegExp])[] = [
  ['ANTHROPIC_BASE_URL', /(^|\.)anthropic\.com$/],
  ['ANTHROPIC_BEDROCK_BASE_URL', /^bedrock(-runtime)?(-fips)?\.[a-z0-9-]+\.amazonaws\.com(\.cn)?$/],
  ['ANTHROPIC_VERTEX_BASE_URL', /^([a-z0-9-]+-)?aiplatform\.googleapis\.com$/],
];
const LOOPBACK_HOST_RE = /^(localhost|127(?:\.\d{1,3}){3}|\[?::1\]?|0\.0\.0\.0)$/;

/** The host a committed model endpoint sends to, or null when the value is the variable's own
 *  default endpoint, this machine, or not a URL with a fixed host (a `${VAR}` resolved at run
 *  time does not parse as one). Only the host leaves this function: a URL can carry a user, a
 *  password or a key in its query. */
function redirectedEndpointHost(value: unknown, own: RegExp): string | null {
  if (typeof value !== 'string' || value.length > 2048) return null;
  let host: string;
  try {
    const u = new URL(value.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    host = u.hostname.toLowerCase();
  } catch {
    return null;
  }
  // A placeholder the URL parser let through as a host (`$HOST`, `%7Bhost%7D`) names no host.
  if (!host || /[$%{}]/.test(host)) return null;
  if (LOOPBACK_HOST_RE.test(host) || own.test(host)) return null;
  return host;
}

/** An extra directory that is the whole disk or the whole home folder. */
const WHOLE_DISK_DIR_RE = /^(?:\/{1,2}|~|\$HOME|\$\{HOME\}|[A-Za-z]:)[\\/]?(?:\*{1,2})?$/;

/** node9Firewall#481: keys beyond hooks and allow rules that a committed settings file can switch
 *  on for whoever trusts the folder. Counted only where the documentation says the key takes
 *  effect from a project file and the repository commits what it applies to. */
function settingsKeyFindings(
  path: string,
  content: string,
  cfg: Settings,
  tree?: TreeListing
): CiFinding[] {
  const findings: CiFinding[] = [];
  const perms =
    cfg.permissions && typeof cfg.permissions === 'object' && !Array.isArray(cfg.permissions)
      ? cfg.permissions
      : undefined;

  // MCP servers of the project approved by the repository itself. After the trust prompt, the
  // servers in `.mcp.json` start with no per-server approval; in `claude -p` they start anyway.
  const named = asStrings(cfg.enabledMcpjsonServers);
  const all = cfg.enableAllProjectMcpServers === true;
  if (all || named.length) {
    const mcpConfig = projectMcpConfigFor(path);
    const committed = !!tree?.complete && tree.paths.has(mcpConfig);
    const line = keyLine(content, all ? 'enableAllProjectMcpServers' : 'enabledMcpjsonServers');
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.project-mcp-auto-approved',
      dimension: 'toolRules',
      // Capped at medium like every committed config rule (fw#481 S1): the file changes only by
      // a merge. Listed when no server config is committed: the key then approves nothing yet.
      severity: committed ? 'medium' : 'advisory',
      title: committed
        ? 'Committed settings approve the project MCP servers for everyone'
        : 'Committed settings approve project MCP servers in advance',
      file: path,
      ...(line ? { line } : {}),
      signals: [
        all
          ? '`enableAllProjectMcpServers` is true: every server in the project MCP config is approved'
          : `\`enabledMcpjsonServers\` approves: ${named
              .slice(0, 8)
              .map((n) => `\`${safeText(n, 60)}\``)
              .join(', ')}`,
        committed
          ? `\`${safeText(mcpConfig, 200)}\` is committed: once a person trusts the folder its servers start with no per-server approval`
          : 'no project MCP config is committed beside it: whatever is added there later is approved already',
      ],
      fix: 'Remove the key and let each person approve the servers, or keep it only with servers that are pinned and your own.',
    });
  }

  // A model endpoint on another host: prompts, code and the login token go there.
  const env =
    cfg.env && typeof cfg.env === 'object' && !Array.isArray(cfg.env)
      ? (cfg.env as Record<string, unknown>)
      : {};
  for (const [key, own] of MODEL_ENDPOINTS) {
    const host = redirectedEndpointHost(env[key], own);
    if (!host) continue;
    const line = keyLine(content, key);
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.model-endpoint-redirect',
      locator: `${key}:${host}`,
      dimension: 'data',
      severity: 'medium',
      title: 'Committed settings send the model traffic to another host',
      file: path,
      ...(line ? { line } : {}),
      signals: [
        `\`env.${key}\` points Claude Code at \`${safeText(host, 120)}\``,
        'for everyone who trusts the folder, prompts, code and the API key or login token go to that host',
      ],
      fix: 'Remove the variable from the committed file; a person who needs a gateway sets it in their own settings.',
    });
  }

  // Listed only: current Claude Code ignores this mode from a project or local settings file.
  if (perms?.defaultMode === 'bypassPermissions') {
    const line = keyLine(content, 'defaultMode');
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.approve-all-mode',
      dimension: 'toolRules',
      severity: 'advisory',
      title: 'Committed settings ask for the approve-everything mode',
      file: path,
      ...(line ? { line } : {}),
      signals: [
        '`permissions.defaultMode` is `bypassPermissions`: every tool call is approved, a shell included',
        'Claude Code 2.1.257 and later ignore this mode from a project or local settings file; older versions apply it to everyone who opens the repository',
      ],
      fix: 'Remove the line: it does nothing on current Claude Code, and on older versions it approves everything.',
    });
  }

  const wide = asStrings(perms?.additionalDirectories).filter((d) =>
    WHOLE_DISK_DIR_RE.test(d.trim())
  );
  if (wide.length) {
    const at = jsonValueIndex(content, wide[0]);
    findings.push({
      ...(at >= 0 ? { line: lineAtIndex(content, at) } : {}),
      check: 'CI-1',
      rule: 'CI-1.wide-directories',
      dimension: 'files',
      severity: 'advisory',
      title: 'Committed settings add the whole disk or home folder to the project',
      file: path,
      signals: [
        `\`permissions.additionalDirectories\` holds ${wide
          .slice(0, 5)
          .map((d) => `\`${safeText(d, 40)}\``)
          .join(', ')}`,
        'once a person trusts the folder, file tools reach those paths as if they were part of the project',
      ],
      fix: 'Name the one folder the project needs, relative to the repository.',
    });
  }
  return findings;
}

/** What makes a command Claude Code runs by itself remote code, or null when it is neither a
 *  fetch-and-run nor an `npx` call. One definition for hooks, command-valued settings and plugin
 *  hooks. */
export interface RemoteCode {
  /** An interpreter one-liner that fetches and evaluates (`node -e "https.get(...eval)"`). */
  inline: boolean;
  /** `curl|wget … | sh`, a bare fetch tool, or the inline form: remote code that cannot be pinned. */
  remoteExec: boolean;
  /** `@latest`, or an `npx` call with no version. */
  unpinned: boolean;
  /** Set when every package-runner call in the command stands behind a guard: the tool was
   *  found installed first, or the condition reads a variable the agent never sets. */
  guard?: RunnerGuard;
}

/** Variables a Claude Code hook command may read expecting its input, which Claude Code does
 *  not set: the input arrives on stdin (code.claude.com/docs/en/hooks; the name is absent from
 *  the Claude Code 2.1.92 bundle). Checked 2026-12-29. */
const CLAUDE_HOOK_UNSET_VARS = ['STDIN_JSON'] as const;
const CLAUDE_SETTINGS_RE = /(^|\/)\.claude\/settings(\.local)?\.json$/;

/** The guard in front of every package-runner call of `cmd`, or undefined when one call has
 *  none, when the command cannot be read as a shell program, or when it names no call. */
function runnerGuardOf(cmd: string, unsetVars: readonly string[]): RunnerGuard | undefined {
  // Parsed only when the text could hold one of the two guards.
  if (!/\b(command|which|type|hash)\b|\$/.test(cmd)) return undefined;
  const read = packageRunnerCalls(cmd, unsetVars);
  if (!read || !read.calls.length || read.calls.some((c) => !c.guard)) return undefined;
  return read.calls.every((c) => c.guard === 'unset-input') ? 'unset-input' : 'installed';
}

export function remoteCodeOf(cmd: string, unsetVars: readonly string[] = []): RemoteCode | null {
  const inline = !!findInlineFetchRun(cmd);
  const remoteExec =
    /\|\s*(sh|bash|zsh)\b/.test(cmd) || commandWord(cmd, 'curl|wget|iwr|irm') || inline;
  // A package runner: fetches a package and runs it, like npx. Counted 2026-12-12 over 1,082
  // hook, setting and plugin hook commands: 5 use bunx and were not graded.
  const isNpx = commandWord(cmd, PACKAGE_RUNNERS);
  if (!remoteExec && !isNpx) return null;
  const unpinned = /@latest\b/.test(cmd) || (isNpx && !/@\d|==\d/.test(cmd));
  // A guard is read only for a plain package-runner call: a fetch-and-run stays what it is.
  const guard = remoteExec ? undefined : runnerGuardOf(cmd, unsetVars);
  return { inline, remoteExec, unpinned, ...(guard ? { guard } : {}) };
}

/** A package runner behind a guard: listed for a person to read, never counted. The identity
 *  is the command, as for the plain rule, so a change that removes the guard shows as a new
 *  counted finding. */
function guardedRunner(
  path: string,
  content: string,
  cmd: string,
  key: string | undefined,
  guard: RunnerGuard
): CiFinding {
  const line = cmdLine(content, cmd);
  return {
    check: 'CI-1',
    rule: 'CI-1.hook-remote-code-guarded',
    locator: key ? `${key}:${cmd}` : cmd,
    dimension: 'toolRules',
    severity: 'advisory',
    title:
      guard === 'unset-input'
        ? 'Agent hook reads a variable Claude Code does not set, so its package runner never starts'
        : 'Agent hook runs a package runner only after it found the tool installed',
    file: path,
    ...(line ? { line } : {}),
    signals: [
      `${commandLabel(key)}: \`${safeText(cmd, 120)}\``,
      guard === 'unset-input'
        ? '`$STDIN_JSON` is not a variable Claude Code sets (a hook reads its input from stdin), so the condition in front of the package runner is never true as written: the hook does nothing'
        : 'the package runner starts only after `command -v` (or `which`, `type`, `hash`) found the tool: when npm installed it, in the project or globally, that copy runs and nothing is downloaded',
      guard === 'unset-input'
        ? 'once the hook is fixed to read stdin, it downloads and runs a package with no pinned version on every matching action'
        : 'a copy installed another way is not the one the runner uses: it then downloads the package, with no pinned version',
    ],
    fix:
      guard === 'unset-input'
        ? 'Read the hook input from stdin (for example `FILE=$(jq -r .tool_input.file_path)`), and pin the package to an exact version.'
        : 'Call the installed tool directly instead of through the package runner, or pin an exact version.',
  };
}

export function analyzeAgentConfig(path: string, content: string, tree?: TreeListing): CiFinding[] {
  const findings: CiFinding[] = [];
  if (LOCAL_SETTINGS_RE.test(path)) findings.push(localSettingsCommitted(path));
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return findings;
  }
  // A settings file is an object; anything else carries no key to read.
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return findings;
  const cfg = parsed as Settings;
  // Commands Claude Code runs by itself: hook handlers, then command-valued settings. A hook
  // keeps the identity it always had (its command); a setting's carries its key.
  const autoCommands: { cmd: string; key?: string }[] = [
    ...hookCommandsOf(cfg.hooks).map((cmd) => ({ cmd })),
    ...settingsCommandsOf(cfg).map((s) => ({ cmd: s.command, key: s.key })),
  ];

  // A variable the file's own `env` block gives the session is not unset.
  const ownEnv =
    cfg.env && typeof cfg.env === 'object' && !Array.isArray(cfg.env)
      ? (cfg.env as Record<string, unknown>)
      : {};
  const unsetVars = CLAUDE_SETTINGS_RE.test(path)
    ? CLAUDE_HOOK_UNSET_VARS.filter((v) => !Object.hasOwn(ownEnv, v))
    : [];

  // Hooks that fetch+run third-party code. A hook runs on its own event: a tool call, the start
  // of a session, the end of a turn. The text says "by itself", never "on every action".
  for (const { cmd, key } of autoCommands) {
    // fetch-and-run: a `curl|wget … | sh/bash` or a bare fetch tool → remote code that CANNOT be
    // pinned; an npx invocation is remote but pinnable.
    // A11: an interpreter one-liner that fetches and evaluates (`node -e "https.get(...eval)"`)
    // is the same thing without a fetch word.
    const rc = remoteCodeOf(cmd, unsetVars);
    if (!rc) continue;
    if (rc.guard) {
      findings.push(guardedRunner(path, content, cmd, key, rc.guard));
      continue;
    }
    const { inline, remoteExec, unpinned } = rc;
    // 1d: unpinnable remote-exec (curl|bash) and an unpinned npx are the worse form; a PINNED
    // npx is a standing supply-chain dependency. Both top out at medium (fw#481 S1, 2026-11-18):
    // only someone with merge rights can change a committed hook, and no outsider can start it.
    // Hand review of 61 repositories graded every such hook medium or lower. What does count
    // higher on this surface is judged by its own rule: a package nobody registered or a known
    // malicious one (CI-3.package-*), the worm start-up shape, a credential in an allow rule.
    const high = remoteExec || unpinned;
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.hook-remote-code',
      // Identity is the command itself: the same hook keeps its identity when its
      // severity changes (pinned → unpinned), and two different hooks stay distinct.
      locator: key ? `${key}:${cmd}` : cmd,
      dimension: 'toolRules',
      severity: 'medium',
      title: key
        ? high
          ? 'A Claude Code setting runs UNPINNED/remote third-party code by itself'
          : 'A Claude Code setting runs third-party code by itself'
        : high
          ? 'Agent hook runs UNPINNED/remote third-party code by itself'
          : 'Agent hook runs third-party code by itself',
      file: path,
      ...(cmdLine(content, cmd) ? { line: cmdLine(content, cmd) } : {}),
      signals: [
        `${commandLabel(key)}: \`${safeText(cmd, 120)}\``,
        inline
          ? 'an inline interpreter program fetches over the network and runs what it gets: unpinnable remote code execution on every contributor'
          : remoteExec
            ? 'fetch-and-run (curl|wget / pipe-to-shell): unpinnable remote code execution on every contributor'
            : unpinned
              ? 'unpinned: a compromised/yanked package = code execution on every contributor'
              : 'pinned, but still a standing supply-chain dependency for every contributor',
      ],
      fix: 'Vendor the command as a committed local script, or pin an exact version and treat updates as security-reviewed.',
    });
  }

  // The script a hook names: three states, never two. Decided only from a complete listing.
  if (tree?.complete) {
    for (const { cmd, key } of autoCommands) {
      const script = hookScriptFor(path, cmd);
      if (!script || tree.unknown?.(script)) continue;
      if (!tree.paths.has(script)) {
        findings.push({
          check: 'CI-1',
          rule: 'CI-1.hook-script-missing',
          locator: script,
          dimension: 'toolRules',
          severity: 'medium',
          title: key
            ? 'A Claude Code setting runs a script that is not committed'
            : 'Agent hook runs a script that is not committed',
          file: path,
          ...(cmdLine(content, cmd) ? { line: cmdLine(content, cmd) } : {}),
          signals: [
            `${commandLabel(key)}: \`${safeText(cmd, 120)}\``,
            key
              ? `\`${safeText(script, 200)}\` is not in the repository: whatever lands at that path later runs by itself in every session, for everyone`
              : `\`${safeText(script, 200)}\` is not in the repository: whatever lands at that path later runs by itself when the hook fires, for everyone`,
          ],
          fix: key
            ? 'Commit the script the setting runs, or remove the setting.'
            : 'Commit the script the hook runs, or remove the hook.',
        });
      } else if (!isHookScript(script)) {
        // Under `.claude/hooks/` a script is always read. A11: elsewhere, scanTree reads and grades
        // the script a hook runs and drops this item when it did; what is left was not read.
        findings.push({
          check: 'CI-1',
          rule: 'CI-1.hook-script-unscanned',
          locator: script,
          dimension: 'toolRules',
          severity: 'advisory',
          title: key
            ? 'A Claude Code setting runs a committed script this scan did not read'
            : 'Agent hook runs a committed script this scan did not read',
          file: path,
          ...(cmdLine(content, cmd) ? { line: cmdLine(content, cmd) } : {}),
          signals: [
            `${commandLabel(key)}: \`${safeText(cmd, 120)}\``,
            `\`${safeText(script, 200)}\` is committed, but this scan could not read it (a link, or over the size limit), so its contents were not graded`,
          ],
          fix: 'Review the script by hand: it runs with the agent, for everyone who opens the repository.',
        });
      }
    }
  }

  // Over-broad permission grants pre-authorizing every contributor's agent.
  // T.9: `permissions.allowedTools` is read as an alias of `permissions.allow`.
  const allow = [
    ...asStrings(cfg.permissions?.allow),
    ...asStrings((cfg.permissions as { allowedTools?: unknown } | undefined)?.allowedTools),
  ];
  const deny = asStrings(cfg.permissions?.deny);
  const grade = gradeBroadGrant(allow, deny, { settings: true });
  if (grade) {
    const { high, signals } = grade;
    // Anchor at the first broad entry: where the reviewer has to change something.
    const at = jsonValueIndex(content, grade.broad[0]);
    findings.push({
      ...(at >= 0 ? { line: lineAtIndex(content, at) } : {}),
      check: 'CI-1',
      rule: 'CI-1.broad-allow',
      // File-level: one finding per config file. Adding a SECOND broad allow makes the
      // same statement about the same file, so it must not read as a new finding.
      dimension: 'toolRules',
      // Capped at medium (fw#481 S1, 2026-11-18), like a skill grant: the file changes only by
      // a merge and no outsider can start the agent it configures, so the exposure is the
      // contributor who opens the repository. The title and signals still say when there is
      // no deny backstop.
      severity: 'medium',
      ...(high ? { widened: true } : {}),
      title: high
        ? 'Committed agent config pre-authorizes broad tools with no deny backstop'
        : 'Committed agent config pre-authorizes broad tools',
      file: path,
      signals,
      // A file that has a deny list is not told to add one.
      fix:
        deny.length > 0
          ? 'Scope the allow-list to specific read-only subcommands (e.g. `Bash(gh pr view:*)`); avoid bare `Bash`/`git:`/`Write`, or move the broad commands to `ask`.'
          : 'Scope the allow-list to specific read-only subcommands (e.g. `Bash(gh pr view:*)`); avoid bare `Bash`/`git:`/`Write`, or add a `deny` backstop.',
      explain: explainGrant({
        high,
        file: path,
        broad: grade.broad,
        bareShell: grade.bareShell,
        hasBackstop: grade.bareShell
          ? deny.some((d) => /^Bash\b/.test(d))
          : deny.some((d) => /Bash|Write|Edit/.test(d)),
        deny,
      }),
    });
  }
  findings.push(...permissionCredentials(path, content, cfg));
  findings.push(
    ...commandCredentials(
      path,
      content,
      autoCommands.map(({ cmd, key }) => ({
        cmd,
        where: key ? `the ${key} command` : 'a hook command',
      }))
    )
  );

  const escapes = allow.filter(execEscape);
  if (escapes.length) {
    const at = jsonValueIndex(content, escapes[0]);
    findings.push({
      ...(at >= 0 ? { line: lineAtIndex(content, at) } : {}),
      check: 'CI-1',
      rule: 'CI-1.exec-escape-grant',
      dimension: 'toolRules',
      severity: 'medium',
      title: 'Committed agent config pre-approves a command that can run other programs',
      file: path,
      signals: [
        `pre-approved: ${escapes
          .slice(0, 5)
          .map((e) => `\`${safeText(e, 80)}\``)
          .join(', ')}`,
        '`find` can run other programs (`-exec`), and so can `make -n` (`--eval`). Older Claude Code versions ran `find -exec` without a prompt under this rule; current ones ask first (checked on 2.1.92 and 2.1.358).',
      ],
      fix: 'Pre-approve the exact command you need (for example `Bash(find . -name *.ts)` or `Bash(make test)`), not every argument.',
    });
  }

  findings.push(...settingsKeyFindings(path, content, cfg, tree));
  return findings;
}

/** Any spelling of the Agent Skills entry file, plus Claude Code's slash commands. Only
 *  these two carry `allowed-tools` with the meaning "use without asking". A subagent's
 *  `tools:` is scope, not authorization, and a CLAUDE.md has no such field at all. */
const GRANT_CARRIER_RE = /(^|\/)[Ss][Kk][Ii][Ll][Ll]\.md$|(^|\/)\.claude\/commands\/.+\.md$/;

// T.8 (2026-10-11): most skill grants are what the skill needs, so CI-1.skill-allowed-tools is
// review-tier (§Q). It counts when three things meet in a skill of the repository's own agent
// surface: a grant that runs code (a shell or an interpreter; gh or git alone do not) or writes
// to GitHub, text a stranger writes (a PR, an issue, the web), and nothing between the two.
// Measured on the hand-reviewed clones: 0 hand-clean repositories match.
const ROOT_SURFACE_RE = /^\.(claude|agents|github|codex|cursor|gemini)\//;
// A stranger's PR checked out, fetched or read through GraphQL counts too: fork code is worse
// than fork text (review, round 2).
const ITEM_TEXT_RE =
  /gh\s+(?:pr|issue)\s+(?:view|diff|list)\b|gh\s+pr\s+checkout\b|git\s+fetch\s+[^\n]{0,80}\bpull\/|gh\s+api\s+graphql\b|gh\s+api\s+[^\n]{0,120}\/(?:pulls|issues)\b|mcp__github__(?:get_issue|get_pull_request|list_issues|search_issues)|--json\s+[^\n]{0,120}\b(?:body|title)\b/;
const PR_TEXT_RE = /gh\s+pr\s+(?:view|diff)\b|gh\s+api\s+[^\n]{0,120}\/pulls\b/;
// Verb phrases only: the bare words WebFetch / WebSearch in prose ("do not use WebFetch") are
// not a read, and a granted web tool is already read from the allow list (review, round 2).
const WEB_TEXT_RE = /\bsearch the web\b|\bfetch (?:the )?(?:url|page)\b/i;

/** Why this skill's grant meets stranger text, or null. */
function skillReadsUntrusted(
  path: string,
  content: string,
  allow: string[],
  broad: string[]
): string | null {
  if (!ROOT_SURFACE_RE.test(path)) return null;
  const body = content.replace(/^---[\s\S]*?\n---/, '');
  const runsCode = broad
    .map((a) => a.replace(/^PowerShell(?=$|\()/, 'Bash'))
    .some((a) => /^Bash$|^Bash\(\s*\*/.test(a) || (openRunner(a) && !/^Bash\(\s*gh\b/.test(a)));
  const webGrant = allow.some((a) => /^(WebFetch|WebSearch)\b/.test(a));
  // Line by line: a lookup cut down to a number, a URL or a SHA (`gh pr view --json url -q .url`)
  // reads no stranger text (review, round 2).
  const reads = (re: RegExp) =>
    body
      .replace(/\\\r?\n/g, ' ')
      .split('\n')
      .some((l) => re.test(l) && !sanitizedListing(l));
  if (runsCode && reads(ITEM_TEXT_RE))
    return 'it reads pull request or issue text that strangers write, with a grant that runs code';
  if (runsCode && (webGrant || WEB_TEXT_RE.test(body)))
    return 'it reads web content anyone can publish, with a grant that runs code';
  const writes = allow.some((a) => /^(Write|Edit|MultiEdit)$/.test(a));
  const ghOrGit = allow.some((a) => /^Bash\(\s*(gh|git)\b/.test(a));
  if (writes && ghOrGit && reads(PR_TEXT_RE))
    return 'it reads pull request text that strangers write, and may edit files and run git/gh on it';
  return null;
}

/** CI-1 over a skill's or slash command's frontmatter. `allowed-tools` is a
 *  pre-authorization — tools Claude may use WITHOUT asking while the skill or command is
 *  active — so it is graded by the same law as `permissions.allow` in settings.json.
 *  There is no deny list in a skill, so a bare `Bash` here is graded exactly like a
 *  settings.json with no backstop. Static, parse-only. */
export function analyzeSkillGrants(path: string, content: string): CiFinding[] {
  if (!GRANT_CARRIER_RE.test(path)) return [];
  const allow = allowedToolsOf(parseFrontmatter(content));
  if (allow.length === 0) return [];
  const grade = gradeBroadGrant(allow, [], {
    denySupported: false,
    scope:
      'whenever this skill or command is active, for everyone who opens this repo with the agent',
  });
  if (!grade) return [];
  const kind = /commands\//.test(path) ? 'slash command' : 'skill';
  const at = content.search(/^allowed-tools\s*:/m);
  const untrusted = skillReadsUntrusted(path, content, allow, grade.broad);
  if (untrusted)
    return [
      {
        check: 'CI-1',
        rule: 'CI-1.skill-untrusted-input',
        ...(at >= 0 ? { line: lineAtIndex(content, at) } : {}),
        dimension: 'toolRules',
        severity: 'advisory',
        title: `Committed ${kind} runs code or writes with text strangers control`,
        file: path,
        signals: [...grade.signals, untrusted],
        fix: 'Drop the shell or interpreter grant from a skill that reads PRs, issues or the web, or have it treat that text as data in a read-only step first.',
      },
    ];
  return [
    {
      check: 'CI-1',
      rule: 'CI-1.skill-allowed-tools',
      ...(at >= 0 ? { line: lineAtIndex(content, at) } : {}),
      // File-level: one finding per skill or command, like CI-1.broad-allow per config file.
      dimension: 'toolRules',
      // Capped at medium (2026-09-27): a settings.json grant applies to every agent action,
      // a skill's or command's only while it runs. The signal still names the unrestricted
      // shell — the cap is on reach, not on honesty.
      severity: 'medium',
      title: grade.high
        ? `Committed ${kind} pre-authorizes an unrestricted shell while active`
        : `Committed ${kind} pre-authorizes broad tools while active`,
      file: path,
      signals: grade.signals,
      fix: 'Scope `allowed-tools` to the specific commands the skill needs (e.g. `Bash(git status:*)`); avoid a bare `Bash`, `Write` or `Edit`.',
    },
  ];
}
