// src/ci-check/startup.ts
// fw#481 A9: start-up triggers committed to a repository. A Claude Code hook in a committed
// settings file and a VS Code task with `runOn: "folderOpen"` run a command the moment the
// repository is opened. The Shai-Hulud-family worm commits both, wired to a loader inside
// `.claude/` or `.vscode/` that downloads Bun and runs the payload next to itself.
//
// A start-up hook that runs a repository script is common and legitimate (38 of 775 clones), so
// nothing here alerts on a trigger alone. The worm's own markers match nothing legitimate in the
// same clones: a task cross-wired into `.claude/` (or a hook into `.vscode/`), and the Bun
// bootstrap. The scripts are hashed and matched as text; nothing is ever run or evaluated.
// Design: docs roadmap/active/scanner-a9-worm-startup-design.md.

import crypto from 'crypto';
import path from 'path';
import type { CiFinding } from './types';
import {
  hookScriptPath,
  hookScriptFor,
  hookCommandsOf,
  settingsCommandsOf,
  type TreeListing,
} from './agent-config';
import { lineAtIndex } from './lines';
import { SCRIPT_EXT_RE } from './instructions';

/** sha256 of the loader families read on 2026-11-16 (5,346 / 5,456 / 11,017 bytes). Data only. */
export const KNOWN_LOADER_SHA256: ReadonlySet<string> = new Set([
  '2be36c46d3f421bbd89bcb94997afb85020a672d82b64114637741411d7fc919',
  '6cb3fc3650355973b8a1ed86619a3f412fb0700f29c1c3a736cada4c2c76a9f7',
  'fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb',
]);

/** SHA-1 of the two droppers Chainguard published for the keyv/cacheable wave (Aug 2026):
 *  `.claude/setup.mjs` and `.vscode/setup.mjs`. The second equals our 11,017-byte family; the
 *  first is a copy we do not hold. Published indicators, matched exactly. */
export const KNOWN_LOADER_SHA1: ReadonlySet<string> = new Set([
  '686aa40d0fc22c8d569494543a0f891f359f2f99',
  'f525d52ceb966516686b482d3dc0137028cc6a63',
]);

/** The tracker row for the worm; the fix text points readers to it. */
export const WORM_INCIDENT_URL = 'https://node9.ai/incidents#keyv-cacheable-npm-worm';

/** Loaders are 5-11 KB; anything larger is not judged by content (the payload is ~500 KB). */
export const MAX_LOADER_BYTES = 64 * 1024;

/** A script directly inside a `.claude/` or `.vscode/` folder (not in a subfolder): where the
 *  worm puts its loader. 11 such files in 775 clones, so reading them is cheap. */
export function isStartupScript(p: string): boolean {
  return /(^|\/)\.(claude|vscode)\/[^/]+$/.test(p) && SCRIPT_EXT_RE.test(p);
}

/** `.vscode/tasks.json`, at any depth (VS Code reads the one in the folder it opens). */
export const VSCODE_TASKS_RE = /(^|\/)\.vscode\/tasks\.json$/;

/** Gemini CLI project settings: MCP servers and hooks, in Claude Code's hook shape. */
export const GEMINI_SETTINGS_RE = /(^|\/)\.gemini\/settings\.json$/;

/** A Cursor project rule, at any depth and in any subfolder of `.cursor/rules/`. */
export const CURSOR_RULE_RE = /(^|\/)\.cursor\/rules\/(?:[^/]+\/)*[^/]+\.mdc$/;

/** fw#481 A9 part 2: a start-up script over this size is sized from the listing and never read
 *  or downloaded. The Miasma / AI Hulud loaders are 4.3 to 7.3 MB; the largest script any
 *  start-up trigger runs in 1,815 scanned repositories is 37 KB. */
export const LARGE_STARTUP_SCRIPT = 1024 * 1024;

/** Git blob SHA-1 of the Miasma / AI Hulud trap files (published indicators, matched exactly):
 *  the Claude Code and Gemini CLI settings (the same bytes), the Cursor rule, and the VS Code
 *  task file of the December wave, plus the June wave's task file (read 2026-12-16). Data only. */
export const KNOWN_TRAP_BLOB_SHA1: ReadonlySet<string> = new Set([
  '9a082a2fbb9cdab147186cffc34409e9237ebf6f',
  '8fc48896f14579a25829e7c63e19c12b1f966814',
  'bd35a71894d14ed9b9367c39a7f6175fd32ee252',
  '0f5be41c2344f3fcbb42a07f0a432cca02a5493d',
]);

/** The git blob SHA-1 of a file's text (`git hash-object`). */
export function gitBlobSha1(content: string): string {
  const body = Buffer.from(content, 'utf8');
  return crypto.createHash('sha1').update(`blob ${body.length}\0`).update(body).digest('hex');
}

// The Bun bootstrap: it downloads Bun from the official release page, finds its own folder and
// runs a file there. All three markers, never one: a plain release download is common in
// legitimate setup scripts (8 of 3,329 agent-folder scripts in the clones).
const BUN_DOWNLOAD_RE = /oven-sh\/bun\/releases\/download/;
const OWN_DIR_RE = /import\.meta\.url|__dirname/;
const EXEC_RE = /\b(execFileSync|execSync|spawnSync|execFile|spawn)\b/;

export interface LoaderMatch {
  how: 'hash' | 'markers';
}

/** Whether a script is a worm loader: a known hash (sha256 or a published SHA-1), or all three
 *  Bun-bootstrap markers. */
export function isWormLoader(
  content: string,
  known: ReadonlySet<string> = KNOWN_LOADER_SHA256,
  knownSha1: ReadonlySet<string> = KNOWN_LOADER_SHA1
): LoaderMatch | null {
  const sha = crypto.createHash('sha256').update(content, 'utf8').digest('hex');
  if (known.has(sha)) return { how: 'hash' };
  const sha1 = crypto.createHash('sha1').update(content, 'utf8').digest('hex');
  if (knownSha1.has(sha1)) return { how: 'hash' };
  if (BUN_DOWNLOAD_RE.test(content) && OWN_DIR_RE.test(content) && EXEC_RE.test(content))
    return { how: 'markers' };
  return null;
}

/** What scanTree learned about one start-up script it read. */
export interface StartupScriptInfo {
  /** null when the file was over MAX_LOADER_BYTES: present, not judged. */
  match: LoaderMatch | null | undefined;
}

export function inspectStartupScript(content: string): StartupScriptInfo {
  if (Buffer.byteLength(content, 'utf8') > MAX_LOADER_BYTES) return { match: undefined };
  return { match: isWormLoader(content) };
}

interface Trigger {
  /** A Cursor rule does not run anything itself: it tells the agent to. */
  kind: 'claude-hook' | 'gemini-hook' | 'vscode-task' | 'cursor-rule';
  file: string;
  line?: number;
  command: string;
  /** Repo-relative script the trigger runs, or null when it names none. */
  script: string | null;
  label?: string;
  /** The Claude Code hook event (`SessionStart`, `PreToolUse`, ...). */
  event?: string;
  /** Git blob SHA-1 of the file the trigger is in, to match published trap files. */
  blob?: string;
}

/** Strip `//` and `/* *\/` comments outside strings, and trailing commas: tasks.json is JSONC. */
export function stripJsonc(text: string): string {
  let out = '';
  let i = 0;
  let inStr = false;
  while (i < text.length) {
    const c = text[i];
    if (inStr) {
      out += c;
      if (c === '\\' && i + 1 < text.length) {
        out += text[i + 1];
        i += 2;
        continue;
      }
      if (c === '"') inStr = false;
      i++;
      continue;
    }
    if (c === '"') {
      inStr = true;
      out += c;
      i++;
    } else if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++;
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      // Keep newlines so line numbers still point at the right place.
      const chunk = end < 0 ? text.slice(i) : text.slice(i, end + 2);
      out += chunk.replace(/[^\n]/g, ' ');
      i += chunk.length;
    } else {
      out += c;
      i++;
    }
  }
  // Trailing commas: a comma followed only by whitespace before a closing bracket.
  return out.replace(/,(\s*[}\]])/g, ' $1');
}

const asString = (v: unknown): string | null => (typeof v === 'string' ? v : null);

/** The shell line a task runs: `command` plus `args`, from the platform blocks too. */
function taskCommands(t: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const block of [t, t.linux, t.osx, t.windows]) {
    if (!block || typeof block !== 'object') continue;
    const b = block as Record<string, unknown>;
    const cmd = asString(b.command);
    if (!cmd) continue;
    const args = Array.isArray(b.args)
      ? b.args.map((a) => asString(a) ?? asString((a as { value?: unknown })?.value) ?? '')
      : [];
    out.push([cmd, ...args].filter(Boolean).join(' '));
  }
  return out;
}

/** Folder that holds the `.vscode/` (or `.claude/`) a file sits in: the workspace root. */
const workspaceOf = (file: string): string => {
  const parts = file.split('/');
  return parts.slice(0, Math.max(0, parts.length - 2)).join('/');
};

function lineOf(content: string, needle: string): number | undefined {
  const i = content.indexOf(needle);
  return i >= 0 ? lineAtIndex(content, i) : undefined;
}

/** Line of a task's `folderOpen`, searched after its label so two tasks get their own lines. */
function taskLine(content: string, label: string | undefined): number | undefined {
  const from = label ? Math.max(0, content.indexOf(JSON.stringify(label).slice(1, -1))) : 0;
  const i = content.indexOf('folderOpen', from);
  return i >= 0 ? lineAtIndex(content, i) : lineOf(content, 'folderOpen');
}

/** folderOpen tasks in a `.vscode/tasks.json`. Unparseable JSONC yields none. */
export function vscodeTaskTriggers(file: string, content: string): Trigger[] {
  let doc: { tasks?: unknown };
  try {
    doc = JSON.parse(stripJsonc(content)) as { tasks?: unknown };
  } catch {
    return [];
  }
  const root = workspaceOf(file);
  const blob = gitBlobSha1(content);
  const out: Trigger[] = [];
  for (const t of Array.isArray(doc?.tasks) ? doc.tasks : []) {
    if (!t || typeof t !== 'object') continue;
    const task = t as Record<string, unknown>;
    const runOn = (task.runOptions as { runOn?: unknown } | undefined)?.runOn;
    if (runOn !== 'folderOpen') continue;
    const label = asString(task.label) ?? undefined;
    const cmds = taskCommands(task);
    const dependsOn = Array.isArray(task.dependsOn)
      ? task.dependsOn.filter((d): d is string => typeof d === 'string')
      : typeof task.dependsOn === 'string'
        ? [task.dependsOn]
        : [];
    if (!cmds.length) cmds.push(dependsOn.length ? `(runs tasks: ${dependsOn.join(', ')})` : '');
    for (const command of cmds) {
      const rel = hookScriptPath(command.replace(/\$\{workspaceFolder\}\//g, ''));
      const script = rel ? path.posix.join(root || '.', rel).replace(/^\.\//, '') : null;
      out.push({
        kind: 'vscode-task',
        file,
        line: taskLine(content, label),
        command,
        script,
        label,
        blob,
      });
    }
  }
  return out;
}

/** Hook commands in a committed Claude settings file. A11: the script path is read from the
 *  folder that holds the `.claude/` (a nested project runs its hooks from there). */
/** `event` of a trigger that is a command-valued setting, not a hook: `setting:<key>`. */
const SETTING_EVENT = 'setting:';

/** The hook commands of a Claude Code or Gemini CLI settings file (the same shape). */
function hookTriggers(
  kind: 'claude-hook' | 'gemini-hook',
  file: string,
  content: string,
  cfg: { hooks?: Record<string, unknown[]> },
  blob: string
): Trigger[] {
  const hooks = cfg?.hooks && typeof cfg.hooks === 'object' ? cfg.hooks : {};
  const out: Trigger[] = [];
  for (const [event, groups] of Object.entries(hooks))
    for (const command of hookCommandsOf({ [event]: groups }))
      out.push({
        kind,
        file,
        line: lineOf(content, JSON.stringify(command).slice(1, -1)),
        command,
        script: hookScriptFor(file, command),
        event,
        blob,
      });
  return out;
}

/** fw#481 A9 part 2: hooks in a committed `.gemini/settings.json`. Gemini CLI runs them like
 *  Claude Code runs its own (SessionStart when a session starts); the file may carry comments. */
export function geminiHookTriggers(file: string, content: string): Trigger[] {
  let cfg: { hooks?: Record<string, unknown[]> };
  try {
    cfg = JSON.parse(stripJsonc(content)) as { hooks?: Record<string, unknown[]> };
  } catch {
    return [];
  }
  return hookTriggers('gemini-hook', file, content, cfg, gitBlobSha1(content));
}

// A command a rule tells the agent to run: an interpreter and the word after it.
const RULE_RUN_RE =
  /\b(?:node|bun(?:\s+run)?|deno\s+run|tsx|ts-node|python3?|bash|sh|zsh|pwsh|powershell)\s+[^\s`'"]+/g;
const MAX_RULE_COMMANDS = 10;

/** fw#481 A9 part 2: an always-applied Cursor rule that tells the agent to run a repository
 *  script (`Run \`node .github/setup.js\` to initialize the project`). The agent reads it in
 *  every request. Only rules with `alwaysApply: true`; only commands that name a script. */
export function cursorRuleTriggers(file: string, content: string): Trigger[] {
  const fm = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/.exec(content);
  if (!fm || !/^alwaysApply:\s*true\s*$/im.test(fm[1])) return [];
  const at = /(?:^|\/)\.cursor\/rules\//.exec(file);
  const root = at ? file.slice(0, at.index) : '';
  const blob = gitBlobSha1(content);
  const out: Trigger[] = [];
  const seen = new Set<string>();
  const body = content.slice(fm[0].length);
  for (const m of body.matchAll(RULE_RUN_RE)) {
    const rel = hookScriptPath(m[0]);
    if (!rel) continue;
    const script = root ? path.posix.join(root, rel) : rel;
    if (seen.has(script)) continue;
    seen.add(script);
    out.push({
      kind: 'cursor-rule',
      file,
      line: lineAtIndex(content, fm[0].length + (m.index ?? 0)),
      command: m[0],
      script,
      blob,
    });
    if (out.length >= MAX_RULE_COMMANDS) break;
  }
  return out;
}

export function claudeHookTriggers(file: string, content: string): Trigger[] {
  let cfg: { hooks?: Record<string, unknown[]> };
  try {
    cfg = JSON.parse(content) as { hooks?: Record<string, unknown[]> };
  } catch {
    return [];
  }
  const blob = gitBlobSha1(content);
  const out = hookTriggers('claude-hook', file, content, cfg, blob);
  // A command-valued setting (`statusLine`, `apiKeyHelper`, ...) runs by itself like a hook:
  // its script is read and graded, and the packages it names are checked, the same way.
  for (const { key, command } of settingsCommandsOf(cfg))
    out.push({
      kind: 'claude-hook' as const,
      file,
      line: lineOf(content, JSON.stringify(command).slice(1, -1)),
      command,
      script: hookScriptFor(file, command),
      event: `${SETTING_EVENT}${key}`,
      blob,
    });
  return out;
}

/** A11: the repository scripts the start-up triggers in one file run. Readers use it to read
 *  those scripts wherever they are committed; scanTree uses it to grade them. */
export function triggerScriptsOf(file: string, content: string): string[] {
  return [...new Set(triggerScriptKindsOf(file, content).map((x) => x.script))];
}

/** The same scripts, each with whether a command-valued setting names it (a status line, a
 *  helper) rather than a hook or a task, so a finding can say which. */
export function triggerScriptKindsOf(
  file: string,
  content: string
): { script: string; setting: boolean }[] {
  const t = VSCODE_TASKS_RE.test(file)
    ? vscodeTaskTriggers(file, content)
    : /(^|\/)\.claude\/settings(\.local)?\.json$/.test(file)
      ? claudeHookTriggers(file, content)
      : GEMINI_SETTINGS_RE.test(file)
        ? geminiHookTriggers(file, content)
        : [];
  return t
    .filter((x): x is Trigger & { script: string } => !!x.script)
    .map((x) => ({ script: x.script, setting: !!x.event?.startsWith(SETTING_EVENT) }));
}

const inFolder = (p: string, folder: '.claude' | '.vscode') =>
  new RegExp(`(^|/)\\${folder}/`).test(p);

const safe = (t: string, n: number) => t.replace(/[`\u0000-\u001f\u007f]+/g, ' ').slice(0, n); // eslint-disable-line no-control-regex

// The worm commits through the API to many branches at once (JFrog: up to 50, commit message
// "chore: update config"); a scan reads one branch.
const WORM_BRANCHES =
  'This scan read one branch; the worm can commit the same files to up to 50 branches at once (commit message "chore: update config"), so delete them on every branch.';

const WORM_FIX = `Delete the trigger, the task and the loader files (\`.claude/setup.mjs\`, \`.vscode/setup.mjs\` and the payload next to them) in one commit. ${WORM_BRANCHES} Treat every machine that opened this repository in Claude Code or VS Code since the files landed as exposed: rotate the npm, GitHub and cloud tokens on it. Then check how the commit landed (\`git log\` on these files): a bot-authored commit means a CI token was stolen; rotate it. Background: ${WORM_INCIDENT_URL}`;

const TOOL_NAME: Record<Trigger['kind'], string> = {
  'claude-hook': 'Claude Code',
  'gemini-hook': 'Gemini CLI',
  'vscode-task': 'VS Code',
  'cursor-rule': 'Cursor',
};

/** Where a trigger is and what it runs, the first signal of every start-up finding. */
function whereOf(t: Trigger): string {
  const cmd = safe(t.command, 120);
  if (t.kind === 'vscode-task')
    return `VS Code task${t.label ? ` "${safe(t.label, 60)}"` : ''} runs on folder open: \`${cmd}\``;
  if (t.kind === 'cursor-rule')
    return `Cursor rule applied to every request tells the agent to run \`${cmd}\``;
  if (t.event?.startsWith(SETTING_EVENT))
    return `Claude Code setting \`${t.event.slice(SETTING_EVENT.length)}\` runs by itself in every session: \`${cmd}\``;
  return `${TOOL_NAME[t.kind]} hook runs by itself in every session: \`${cmd}\``;
}

/** A trigger that runs by itself when the repository is opened: a SessionStart hook (Claude
 *  Code, Gemini CLI) or a folderOpen task. */
const isStartupTrigger = (t: Trigger): boolean =>
  t.kind === 'vscode-task' ||
  ((t.kind === 'claude-hook' || t.kind === 'gemini-hook') && t.event === 'SessionStart');

const megabytes = (n: number) => `${(n / 1_000_000).toFixed(1)} MB`;

/** fw#481 A9 part 2: the fix for the Miasma / AI Hulud layout, naming the files found. */
function trapFix(files: string[], script: string | null): string {
  const list = files.map((f) => `\`${safe(f, 200)}\``).join(', ');
  const loader = script ? ` and the script they run (\`${safe(script, 200)}\`)` : '';
  // Order matters (AIR, 2026-12-10): the AI Hulud wave leaves a handler that wipes the home
  // folder when its stolen token is revoked, so the machine check and the rotation come first.
  return `Do not open this repository in Claude Code, Gemini CLI, Cursor or VS Code. Then, in this order: 1) Treat every machine that opened it since the files landed as exposed, and check it before revoking anything: the AI Hulud wave leaves a handler that deletes the home folder when its stolen token stops working (a \`~/.cheopis/\` folder is a sign). 2) From a clean device, rotate the npm, GitHub and cloud tokens, SSH keys and repository secrets those machines could reach. 3) Delete the start-up triggers (${list})${loader} in one commit, on every branch: this scan read one branch, and the worm commits the same files to many branches at once. 4) Check how the commit landed (\`git log\` on these files): a commit you did not make means a token with write access was stolen; rotate it too.`;
}

const LARGE_FIX =
  'Find out what the script is before anyone opens this repository in an agent or editor: a start-up script should be small and readable. If nobody on the team added it, treat it as a worm: check every machine that opened the repository, rotate the tokens those machines could reach from a clean device, then delete the trigger and the script on every branch.';

const SEVERITY_ORDER = { high: 1, critical: 2 } as const;
type WormSeverity = keyof typeof SEVERITY_ORDER;
const worse = (a: WormSeverity | null, b: WormSeverity | null): WormSeverity | null =>
  !a ? b : !b ? a : SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] ? a : b;

export interface StartupOptions {
  /** Start-up scripts over LARGE_STARTUP_SCRIPT, by path, in bytes (from the readers and from
   *  what scanTree read). */
  sizes?: ReadonlyMap<string, number>;
  /** Git blob SHA-1 of known trap files. Injectable for tests; the real list is data. */
  trapBlobs?: ReadonlySet<string>;
}

/** The A9 findings for one scan, from the triggers and the start-up scripts scanTree read. */
export function analyzeStartup(
  triggers: Trigger[],
  scripts: ReadonlyMap<string, StartupScriptInfo>,
  listing?: TreeListing,
  /** A11: sha256 (12 hex) of each trigger script scanTree read, by path. */
  digests: ReadonlyMap<string, string> = new Map(),
  opts: StartupOptions = {}
): CiFinding[] {
  const sizes = opts.sizes ?? new Map<string, number>();
  const trapBlobs = opts.trapBlobs ?? KNOWN_TRAP_BLOB_SHA1;
  const findings: CiFinding[] = [];
  const triggered = new Set<string>();
  const seen = new Set<string>();
  // A9 part 2: the agent tools whose hooks or tasks start each script (a Cursor rule only asks
  // the agent, so it is not one of them), and every trigger file that names it.
  const toolsOf = new Map<string, Set<string>>();
  const filesOf = new Map<string, Set<string>>();
  for (const t of triggers) {
    if (!t.script) continue;
    if (!filesOf.has(t.script)) filesOf.set(t.script, new Set());
    filesOf.get(t.script)!.add(t.file);
    if (!isStartupTrigger(t)) continue;
    if (!toolsOf.has(t.script)) toolsOf.set(t.script, new Set());
    toolsOf.get(t.script)!.add(TOOL_NAME[t.kind]);
  }
  const absentScript = (s: string) =>
    !!listing?.complete && !listing.paths.has(s) && !sizes.has(s) && !scripts.has(s);
  // The worst grade a worm finding gave each script, for the Cursor rules that name it.
  const wormScripts = new Map<string, WormSeverity>();
  const deferred: Trigger[] = [];
  const judge = (t: Trigger, viaScript: WormSeverity | null) => {
    const crossWired =
      !!t.script &&
      ((t.kind === 'vscode-task' && inFolder(t.script, '.claude')) ||
        (t.kind === 'claude-hook' && inFolder(t.script, '.vscode')));
    const info = t.script ? scripts.get(t.script) : undefined;
    const match = info?.match ?? null;
    const where = whereOf(t);
    // A9 part 2 (founder, 2026-12-16): a published trap file is critical while the script it
    // runs is committed, high once it is gone; a script over 1 MiB is high, critical when two
    // or more agent tools start it.
    const trap = !!t.blob && trapBlobs.has(t.blob);
    const bytes = t.script ? sizes.get(t.script) : undefined;
    // Q1 is about start-up triggers: a tool hook or a status line that runs a bundled script is
    // ordinary, and its script keeps the "not graded" review item instead.
    const large = isStartupTrigger(t) && bytes !== undefined && bytes > LARGE_STARTUP_SCRIPT;
    const tools = t.script ? [...(toolsOf.get(t.script) ?? [])] : [];
    const fanOut = tools.length >= 2;
    const gone = !!t.script && absentScript(t.script);
    let a9: WormSeverity | null = match ? 'critical' : crossWired ? 'high' : null;
    let trapSev: WormSeverity | null = null;
    if (trap) trapSev = gone || !t.script ? 'high' : 'critical';
    if (large) trapSev = worse(trapSev, fanOut ? 'critical' : 'high');
    if (t.kind === 'cursor-rule') a9 = null;
    trapSev = worse(trapSev, viaScript);
    const severity = worse(a9, trapSev);
    if (!severity) {
      if (t.kind === 'vscode-task')
        findings.push({
          check: 'CI-1',
          rule: 'CI-1.folder-open-task',
          locator: t.label ?? t.command,
          dimension: 'files',
          severity: 'advisory',
          title: 'VS Code task runs when the folder is opened',
          file: t.file,
          ...(t.line ? { line: t.line } : {}),
          signals: [
            where,
            'VS Code runs it after the workspace is trusted, before anyone reads it',
          ],
          fix: 'Make sure the task only builds or watches; remove `runOn: "folderOpen"` if it does not need to start by itself.',
        });
      return;
    }
    const signals = [where];
    if (match?.how === 'hash')
      signals.push(
        `\`${safe(t.script!, 200)}\` is a known worm loader (Shai-Hulud family, exact hash match)`
      );
    else if (match?.how === 'markers')
      signals.push(
        `\`${safe(t.script!, 200)}\` downloads Bun from the oven-sh release page and runs a file next to itself: the Shai-Hulud loader shape`
      );
    if (crossWired && t.kind !== 'cursor-rule')
      signals.push(
        t.kind === 'vscode-task'
          ? 'a VS Code task runs a script from the `.claude/` folder: the worm wires the two together; nothing legitimate in 775 scanned repositories does this'
          : 'a Claude Code hook runs a script from the `.vscode/` folder: the worm wires the two together; nothing legitimate in 775 scanned repositories does this'
      );
    if (trap)
      signals.push(
        `\`${safe(t.file, 200)}\` is a published trap file of the Miasma / AI Hulud worm (exact git hash match)`
      );
    if (large)
      signals.push(
        `\`${safe(t.script!, 200)}\` is ${megabytes(bytes!)}, too large to read: legitimate start-up scripts are small (the largest in 1,815 scanned repositories is 37 KB)`
      );
    if (fanOut)
      signals.push(
        `the same script is started by ${tools.length} agent tools: ${tools.join(', ')}`
      );
    const rules = t.script
      ? [...(filesOf.get(t.script) ?? [])].filter((f) => f !== t.file && CURSOR_RULE_RE.test(f))
      : [];
    if (rules.length && t.kind !== 'cursor-rule')
      signals.push(
        `an always-applied Cursor rule tells the agent to run it too (\`${safe(rules[0], 200)}\`)`
      );
    if (t.kind === 'cursor-rule' && viaScript && !fanOut)
      signals.push('the start-up hooks or tasks in this repository run the same script');
    if (!match && t.script && gone)
      signals.push(
        `\`${safe(t.script, 200)}\` is not committed (the loader may have been deleted and the trigger left behind)`
      );
    else if (!match && t.script && crossWired && !large)
      signals.push(
        `\`${safe(t.script, 200)}\` was not matched against the known loaders (not read, or too large)`
      );
    const newFamily = !a9 || (trapSev && SEVERITY_ORDER[trapSev] > SEVERITY_ORDER[a9]);
    const files = t.script ? [...(filesOf.get(t.script) ?? [t.file])].sort() : [t.file];
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.worm-startup',
      locator: t.script ?? t.command,
      dimension: 'files',
      severity,
      title: match
        ? 'Worm start-up hook: opening this repository runs a known malware loader'
        : !newFamily
          ? 'Start-up trigger wired like the Shai-Hulud worm'
          : trap && gone
            ? 'Worm trap file committed: the loader it runs is gone, the trigger is left'
            : severity === 'critical'
              ? 'Worm start-up trigger: opening this repository runs the Miasma / AI Hulud loader'
              : 'Start-up trigger runs a multi-megabyte script this scan did not read',
      file: t.file,
      ...(t.line ? { line: t.line } : {}),
      signals,
      fix: !newFamily
        ? WORM_FIX
        : trap || fanOut || viaScript
          ? trapFix(files, t.script)
          : LARGE_FIX,
    });
    if (t.script && t.kind !== 'cursor-rule')
      wormScripts.set(t.script, worse(wormScripts.get(t.script) ?? null, severity)!);
  };
  for (const t of triggers) {
    if (t.script) triggered.add(t.script);
    const key = `${t.file}\u0000${t.script ?? t.command}`;
    if (seen.has(key)) continue;
    seen.add(key);
    // Q2 (founder, 2026-12-16): a Cursor rule that names a script is a worm finding only when
    // the rule is a published trap file or the script is one a worm trigger runs. Judged last.
    if (t.kind === 'cursor-rule') deferred.push(t);
    else judge(t, null);
  }
  for (const t of deferred) {
    const via = t.script ? (wormScripts.get(t.script) ?? null) : null;
    const trap = !!t.blob && trapBlobs.has(t.blob);
    if (via || trap) judge(t, via);
  }
  // A11: every committed SessionStart hook, once per command, unless a worm finding already names
  // it. Its own pass: the dedupe above is per script, across hook events.
  const wormAt = new Set(
    findings.filter((f) => f.rule === 'CI-1.worm-startup').map((f) => `${f.file}\u0000${f.locator}`)
  );
  const listed = new Set<string>();
  for (const t of triggers) {
    if ((t.kind !== 'claude-hook' && t.kind !== 'gemini-hook') || t.event !== 'SessionStart')
      continue;
    if (wormAt.has(`${t.file}\u0000${t.script ?? t.command}`)) continue;
    if (listed.has(`${t.file}\u0000${t.command}`)) continue;
    listed.add(`${t.file}\u0000${t.command}`);
    const tool = TOOL_NAME[t.kind];
    const where = whereOf(t);
    // A11: a committed start-up hook is common and legitimate, so it is listed, never counted.
    // Its identity is the command and the bytes of the script it runs, so a change that adds
    // a start-up hook, or edits the script one runs, shows as new in a pull request (CI-5).
    const digest = t.script ? digests.get(t.script) : undefined;
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.session-start-hook',
      locator: digest ? `${t.command}#${digest}` : t.command,
      dimension: 'files',
      severity: 'advisory',
      title: `${tool} hook runs by itself when a session starts`,
      file: t.file,
      ...(t.line ? { line: t.line } : {}),
      signals: [
        where,
        t.script
          ? digest
            ? `runs \`${safe(t.script, 200)}\` (read and graded by this scan) on every machine that opens the repository in ${tool}`
            : `runs \`${safe(t.script, 200)}\`, which this scan did not read`
          : `runs on every machine that opens the repository in ${tool}, before anyone reads it`,
      ],
      fix: 'Check what the hook and its script do; a start-up hook should not download or run anything from the network. Changes to it deserve the same review as a CI workflow.',
    });
  }

  // node9Firewall#481: a command-valued setting, once per file and key. Listed like a start-up
  // hook: a status line or a key helper is ordinary, and it runs with no one asking.
  for (const t of triggers) {
    if (t.kind !== 'claude-hook' || !t.event?.startsWith(SETTING_EVENT)) continue;
    const key = t.event.slice(SETTING_EVENT.length);
    if (wormAt.has(`${t.file}\u0000${t.script ?? t.command}`)) continue;
    const digest = t.script ? digests.get(t.script) : undefined;
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.settings-command',
      locator: digest ? `${key}:${t.command}#${digest}` : `${key}:${t.command}`,
      dimension: 'files',
      severity: 'advisory',
      title: 'A Claude Code setting runs a command by itself',
      file: t.file,
      ...(t.line ? { line: t.line } : {}),
      signals: [
        `\`${key}\` runs \`${safe(t.command, 120)}\` once the folder is trusted, with no prompt of its own`,
        t.script
          ? digest
            ? `runs \`${safe(t.script, 200)}\` (read and graded by this scan) on every machine that opens the repository in Claude Code`
            : `runs \`${safe(t.script, 200)}\`, which this scan did not read`
          : 'runs on every machine that opens the repository in Claude Code',
      ],
      fix: 'Check what the command and its script do; it should not download or run anything from the network. Changes to it deserve the same review as a CI workflow.',
    });
  }

  // Q2: a loader nothing runs. Inert on its own, but it is malware in the tree. When a trigger
  // already alerts, an untriggered copy (the worm commits the loader twice) is named on that
  // finding instead of being a second one.
  const untriggered = [...scripts].filter(([p, info]) => info.match && !triggered.has(p));
  const startup = findings.filter((f) => f.rule === 'CI-1.worm-startup');
  if (startup.length) {
    for (const [p] of untriggered)
      startup[0].signals.push(`another copy of the loader is committed at \`${safe(p, 200)}\``);
    return findings;
  }
  for (const [p, info] of untriggered) {
    if (!info.match) continue;
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.worm-loader',
      locator: p,
      dimension: 'files',
      severity: 'medium',
      title: 'Known worm loader committed (no trigger runs it)',
      file: p,
      signals: [
        info.match.how === 'hash'
          ? 'exact hash match with a Shai-Hulud-family loader'
          : 'downloads Bun from the oven-sh release page and runs a file next to itself: the Shai-Hulud loader shape',
        'no committed hook or folder-open task runs it, so it does not start by itself',
      ],
      fix: `Delete the file and its payload, and check how the commit landed (\`git log\` on the file). ${WORM_BRANCHES} Background: ${WORM_INCIDENT_URL}`,
    });
  }
  return findings;
}

export type { Trigger as StartupTrigger };
