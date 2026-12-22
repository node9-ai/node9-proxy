// src/setup.ts
import fs from 'fs';
import path from 'path';
import os from 'os';
import chalk from 'chalk';
import { confirm as rawConfirm } from '@inquirer/prompts';
import { parse as parseToml, stringify as stringifyToml } from 'smol-toml';
import {
  mcpUpstreamString,
  classifyMcp,
  toGateway,
  fromGateway,
  migrateMcpLaunchers,
  updateMcpServers,
  type LauncherMigration,
} from './mcp-wrap';
import {
  MCP_WRAP_SUBCOMMAND,
  LEGACY_MCP_WRAP_SUBCOMMAND,
  isMcpWrapSubcommand,
  parseNode9Launch,
} from './mcp-entry';
import {
  shimPath,
  shimBody,
  ensureShim,
  ensureShims,
  pinsNode,
  pinnedNode,
  runsOnNode,
  resolvesToJsFile,
  node9Argv,
  mcpLauncherArgv,
  toForwardSlashes,
} from './node9-shim';
import {
  SHIM_COMMAND_PATH,
  isNode9Hook,
  isStaleHookCommand,
  node9HookSubcommand,
} from './hook-command';
import { isNode9CursorHookCommand } from './cursor-hooks';
import { readHookErrorPolicy } from './hook-error';
import { codexTrustInstruction } from './codex-trust';
import { establishCodexTrust } from './codex-app-server';
import * as yaml from 'yaml';
import { seedMcpPinsIfMissing } from './mcp-pin';
import { settleWrap } from './mcp-choice';
import { recordHookBaseline, clearUnwiredMarks, forgetHookReadds } from './daemon/hook-baseline';
import { renderOpencodeShim } from './setup-opencode-shim';
import { renderPiShim } from './setup-pi-shim';
import { atomicWriteSync } from './utils/atomic-write';
import {
  backupBeforeUnattendedWrite,
  ConfigLeftAloneError,
  isUnattended,
  isUnattendedRestore,
  readConfigToChange,
  refuseUnparseableInUnattended,
  UNATTENDED_BACKUP_SUFFIX,
} from './utils/unattended';
import { isScriptInstall } from './install-method';

// Non-interactive guard for setup prompts. Under `curl | sh` (no TTY) or when a
// caller (e.g. `node9 connect`, or an installer one-liner) sets
// NODE9_NONINTERACTIVE=1, every confirm() resolves to its declared `default`
// instead of hanging on stdin. Every prompt's default is the safe choice
// (wrap=true; remove-legacy-hooks=false), so this preserves intent while making
// setup runnable unattended. Gated on the explicit flag only — a missing TTY is
// NOT a reliable signal (test runners lack one).
export function isNonInteractive(): boolean {
  return process.env.NODE9_NONINTERACTIVE === '1';
}
async function confirm(opts: { message: string; default?: boolean }): Promise<boolean> {
  // The daemon putting lost hooks back: nothing of the user's own is changed.
  if (isUnattendedRestore()) return false;
  if (isNonInteractive()) return opts.default ?? false;
  return rawConfirm(opts);
}

// utils/unattended.ts holds the two rules for an agent's config file: a file
// that could not be read is never replaced (ConfigLeftAloneError, any run), and
// an unattended run (the daemon adding node9 to an agent by itself) backs a
// file up before node9 first writes it.
export { ConfigLeftAloneError, isUnattended, UNATTENDED_BACKUP_SUFFIX };

/**
 * One setup, for a command the user typed. A config file that could not be
 * read stops it: one line that names the file, and exit code 1. Returns whether
 * the setup ran to its end.
 */
export async function runSetupCommand(run: () => Promise<void> | void): Promise<boolean> {
  try {
    await run();
    return true;
  } catch (err) {
    if (!(err instanceof ConfigLeftAloneError)) throw err;
    console.error(chalk.red(`\n✗ ${err.message}.`));
    console.error(chalk.gray('  Fix that file, then run this command again.'));
    process.exitCode = 1;
    return false;
  }
}

/**
 * Wire each agent in turn. One whose config file could not be read is skipped
 * and returned in `leftAlone`; the agents after it are still wired.
 */
export async function setupAgents(
  agents: string[]
): Promise<{ wired: string[]; leftAlone: string[] }> {
  const wired: string[] = [];
  const leftAlone: string[] = [];
  for (const agent of agents) {
    try {
      await setupAgent(agent);
      wired.push(agent);
    } catch (err) {
      if (!(err instanceof ConfigLeftAloneError)) throw err;
      leftAlone.push(`${agent}: ${err.message}`);
      console.log(chalk.yellow(`  ⚠️  ${err.message}: ${agent} was not set up.`));
    }
  }
  return { wired, leftAlone };
}

// Wire one agent by key (the dispatch shared by `init` and `connect`).
export async function setupAgent(agent: string): Promise<void> {
  if (agent === 'claude') await setupClaude();
  else if (agent === 'gemini') await setupGemini();
  else if (agent === 'antigravity') await setupAntigravity();
  else if (agent === 'copilot') await setupCopilot();
  else if (agent === 'cursor') await setupCursor();
  else if (agent === 'codex') await setupCodex();
  else if (agent === 'windsurf') await setupWindsurf();
  else if (agent === 'vscode') await setupVSCode();
  else if (agent === 'claudeDesktop') await setupClaudeDesktop();
  else if (agent === 'opencode') await setupOpencode();
  else if (agent === 'pi') await setupPi();
  else if (agent === 'hermes') setupHermes();
  else return; // unknown key — don't record a governance intent for it
  // Record node9's intent to govern this agent so the daemon's hook-heal pass can
  // tell "an update wiped a server we govern" (nudge) from "never governed" (ignore).
  recordHookBaseline(agent, Date.now());
  // Wired now: no longer "removed by the user" or "installed and never wired".
  clearUnwiredMarks(agent);
  // A person ran this setup (init, heal): the daemon's count of its own re-adds
  // of this agent's hooks starts over. An agent that shares its hooks file with
  // this one keeps its own record until it is set up too; init and heal go over
  // both.
  if (!isUnattended()) forgetHookReadds(agent);
  moveMcpEntriesToLauncher();
}

/**
 * Move the node9 MCP entries that are already in agent configs to the
 * launcher, and say which. Called by every attended setup command (init,
 * agents add, heal): the entries an older node9 wrote start on the agent's
 * PATH Node, and under an old one they do not start. Covers every agent, not
 * only the one being set up: the launcher is one per machine, and a person who
 * fixes one agent should not have to name the others.
 */
export function moveMcpEntriesToLauncher(): LauncherMigration[] {
  let moved: LauncherMigration[];
  const failed: string[] = [];
  try {
    moved = migrateMcpLaunchers({
      // Unattended: only to a launcher that is already there, and never a TOML
      // file, the same limits the daemon's own launcher pass keeps.
      unattended: isUnattended(),
      onError: (entry) => failed.push(`${entry.name} (${entry.agentLabel})`),
    });
  } catch (err) {
    // Setup has done its own work by now; this pass must not fail it.
    const msg = err instanceof Error ? err.message : String(err);
    console.log(chalk.yellow(`  ⚠️  Could not move MCP entries to the node9 launcher: ${msg}`));
    return [];
  }
  const byAgent = new Map<string, string[]>();
  for (const m of moved) {
    byAgent.set(m.agentLabel, [...(byAgent.get(m.agentLabel) ?? []), m.name]);
  }
  for (const [label, names] of byAgent) {
    console.log(
      chalk.green(
        `  ✅ ${label}: ${names.length} node9 MCP entr${names.length === 1 ? 'y' : 'ies'}`
      ) +
        chalk.gray(
          ` now start${names.length === 1 ? 's' : ''} on the Node that ran this setup (${names.join(', ')})`
        )
    );
  }
  if (moved.length > 0) {
    console.log(chalk.gray('     Restart the agent for the change to take effect.'));
  }
  if (failed.length > 0) {
    console.log(
      chalk.yellow(
        `  ⚠️  Could not rewrite ${failed.length} node9 MCP entr${failed.length === 1 ? 'y' : 'ies'}: ${failed.join(', ')}. ` +
          "They still start on the agent's PATH Node. Check that the config file is writable, then run: node9 heal"
      )
    );
  }
  return moved;
}

// Detect installed agents and wire each (non-interactive when the caller sets
// NODE9_NONINTERACTIVE / there's no TTY). Returns the wired agent keys.
export async function setupDetectedAgents(): Promise<string[]> {
  const detected = detectAgents();
  const found = (Object.keys(detected) as Array<keyof typeof detected>).filter((k) => detected[k]);
  // An agent whose config file could not be read is said (setupAgents) and
  // left out of the wired list; the connection itself does not fail on it.
  return (await setupAgents(found)).wired;
}

interface McpServer {
  type?: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
}

interface ClaudeConfig {
  mcpServers?: Record<string, McpServer>;
  [key: string]: unknown;
}

interface HookEntry {
  type: string;
  command: string;
  timeout?: number;
}

interface HookMatcher {
  matcher: string;
  hooks: HookEntry[];
}

interface ClaudeSettings {
  hooks?: {
    PreToolUse?: HookMatcher[];
    PostToolUse?: HookMatcher[];
    [key: string]: HookMatcher[] | undefined;
  };
  [key: string]: unknown;
}

interface GeminiHookEntry {
  name?: string;
  type?: string;
  command: string;
  args?: string[];
  timeout?: number;
}

interface GeminiHookMatcher {
  matcher: string;
  hooks: GeminiHookEntry[];
}

interface GeminiSettings {
  mcpServers?: Record<string, McpServer>;
  hooks?: {
    BeforeTool?: GeminiHookMatcher[];
    AfterTool?: GeminiHookMatcher[];
    [key: string]: GeminiHookMatcher[] | undefined;
  };
  [key: string]: unknown;
}

/**
 * The MCP server entry node9 injects into agent configs: its own server. It
 * starts through the launcher (~/.node9/bin/node9), so it runs on the Node
 * that ran setup. Written as `{ command: 'node9' }` it took `node` from the
 * agent's PATH, and where that was an old Node the server never came up.
 */
function node9SelfEntry(): McpServer {
  const [command, ...launcherArgs] = mcpLauncherArgv();
  return { command, args: [...launcherArgs, 'mcp-server'] };
}

type AnyMcpEntry = { command?: unknown; args?: unknown } | undefined;

/**
 * The keys under which a servers map holds node9's own MCP server. Any key
 * and any launch form count: setup must not add a second copy beside an entry
 * that pins its Node, and teardown must remove the one that is there.
 */
function node9SelfKeys(servers: Record<string, AnyMcpEntry>): string[] {
  return Object.keys(servers).filter((name) => {
    const server = servers[name];
    return !!server && parseNode9Launch(server)?.subcommand === 'mcp-server';
  });
}

/** Returns true if the servers map already has the node9 MCP server entry. */
function hasNode9McpServer(servers: Record<string, AnyMcpEntry>): boolean {
  return node9SelfKeys(servers).length > 0;
}

/** Removes the node9 MCP server entry from a servers map. Returns true if removed. */
function removeNode9McpServer(servers: Record<string, AnyMcpEntry>): boolean {
  const keys = node9SelfKeys(servers);
  for (const key of keys) delete servers[key];
  return keys.length > 0;
}

/**
 * The servers a setup flow offers to wrap: spawnable, and not started by
 * node9 in any launch form. classifyMcp is the inventory's own reading, so
 * setup, `mcp gateway` and the reconciler agree on what is node9's. The
 * upstream is quoted (mcpUpstreamString): the gateway re-splits it with
 * tokenize, and a bare join lost the separators of a Windows path and split
 * an argument that holds a space.
 */
function mcpWrapCandidates(
  servers: Record<string, McpServer>
): Array<{ name: string; upstream: string }> {
  return Object.entries(servers)
    .filter(([, server]) => classifyMcp(server) === 'ungoverned')
    .map(([name, server]) => ({ name, upstream: mcpUpstreamString(server) }));
}

/**
 * Wrap the named servers in place: through the launcher, so they start on the
 * Node that runs this setup, and with the config key as `--config-name`, so
 * the gateway reports "redis-prod", not the command-derived "redis". `extra`
 * is a flow's own fixed keys (VS Code's `type`).
 */
function wrapMcpServers(
  servers: Record<string, McpServer>,
  names: string[],
  extra: Partial<McpServer> = {}
): void {
  const launcher = mcpLauncherArgv();
  for (const name of names) {
    servers[name] = { ...(toGateway(servers[name], name, launcher) as McpServer), ...extra };
  }
}

/**
 * Reverse every node9 wrap in a servers map, in place, in any launch form and
 * whatever flags sit between the subcommand and `--upstream`. The upstream is
 * split by tokenize (fromGateway), the inverse of how it was built, so a
 * quoted argument with a space comes back as one argument. Returns the names
 * restored and the names that read as wraps but carry no usable upstream:
 * those are left as they are, and said so.
 */
function unwrapMcpServers(
  servers: Record<string, McpServer>,
  extra: Partial<McpServer> = {}
): { unwrapped: string[]; unreadable: string[] } {
  const unwrapped: string[] = [];
  const unreadable: string[] = [];
  for (const [name, server] of Object.entries(servers)) {
    if (classifyMcp(server) !== 'gatewayed') continue;
    const original = fromGateway(server) as McpServer | null;
    if (!original) {
      unreadable.push(name);
      continue;
    }
    const { args, ...rest } = original;
    servers[name] = { ...rest, ...extra, ...(args && args.length > 0 ? { args } : {}) };
    unwrapped.push(name);
  }
  return { unwrapped, unreadable };
}

function printUnreadableWraps(names: string[], file: string): void {
  if (names.length === 0) return;
  console.log(
    chalk.yellow(
      `  ⚠️  Left as they are in ${file}: ${names.join(', ')} (a node9 wrap with no --upstream to restore)`
    )
  );
}

function printDaemonTip(): void {
  console.log(chalk.cyan('\n   💡 Node9 will protect you automatically using Native OS popups.'));
}

// Notice for the two agents that can render node9's review prompt inline
// (Claude Code, GitHub Copilot). Inline review is ON by default — surface it
// at setup so the behavior isn't a surprise, and point at how to opt out.
function printInlineAskNotice(): void {
  console.log(
    chalk.cyan(
      '   💬 Review prompts appear inline in your agent (approve/deny in the chat) by default.'
    )
  );
  console.log(
    chalk.gray(
      '      Prefer node9’s own approver? Set "reviewChannel": "approver" in config, or add --no-ask to the hook.\n' +
        '      (Inline is the default for every review; with a cloud workspace the outcome ships to the dashboard as audit.)'
    )
  );
}

/**
 * Returns a shell-safe hook command that works regardless of the user's $PATH.
 * Hooks run in a restricted shell (no .bashrc / nvm init), so bare "node9"
 * is often not found. Using the full node + cli.js paths avoids this.
 *
 * Issue #185: Claude Code on Windows runs hooks through Git Bash. The
 * previously-generated unquoted `C:\Program Files\nodejs\node.exe ...`
 * form broke there — bash split on whitespace and stripped backslash
 * escapes, producing `C:Program: command not found`. Both paths now get
 * quoted, and backslashes normalise to forward slashes (accepted by Git
 * Bash, cmd, PowerShell, and POSIX shells alike). Quoting unconditionally
 * also protects POSIX users whose $HOME has a space.
 *
 * Windows follow-up (2026-09-22): the #185 form is TWO quoted paths, so the
 * emitted string both begins with a quote and contains four of them. Per the
 * documented `cmd /?` rules, quotes survive only when there are EXACTLY TWO;
 * otherwise cmd strips the leading quote and the last quote, and the
 * remainder splits on the space inside `Program Files`. cmd then tries to
 * execute `C:/Program` and exits 1. Codex Desktop discards a failed hook
 * silently, so every tool call ran unchecked and no audit row was written.
 * Measured on Windows 11 across `cmd /d /c`, `cmd /d /s /c` and
 * `powershell -Command`; `/s` escaped it only because the string does not
 * END in a quote.
 *
 * The invariant that fixes it: ON WINDOWS A HOOK COMMAND MUST NEVER BEGIN
 * WITH A QUOTE. Dropping the absolute node path is enough — `node` is put on
 * PATH by the Node installer and by nvm-windows (a machine-level PATH entry,
 * not a shell-init mechanism, so the restricted-shell concern above is a
 * POSIX-only one). Keeping the cli.js path absolute and quoted preserves
 * everything #185 bought: space-safety under Git Bash, immunity to a second
 * node9 on PATH, and stale-path detection in isStaleHookCommand.
 *
 * `platform` is injectable so the Windows branches are exercised by CI, which
 * runs on Linux.
 */
export function fullPathCommand(
  subcommand: string,
  platform: NodeJS.Platform = process.platform,
  home: string = os.homedir(),
  opts: { pinGlobalBin?: boolean } = {}
): string {
  if (process.env.NODE9_TESTING === '1') return `node9 ${subcommand}`;
  const nodeExec = toForwardSlashes(process.execPath); // e.g. C:/Program Files/nodejs/node.exe
  const cliScript = toForwardSlashes(process.argv[1]); // dist/cli.js (dev) or .../bin/node9 (global)
  const isWindows = platform === 'win32';
  // When installed globally or via npm link, argv[1] is the binary itself — a
  // self-contained executable that must not be prefixed with node. On Windows
  // it cannot be quoted (leading quote) and cannot be left bare (a space in
  // the path would split it), so fall back to the PATH-resolved name. npm puts
  // its global bin dir on PATH at install time; this is the form verified
  // end-to-end against Codex Desktop on 2026-09-22.
  const isJs = cliScript.endsWith('.js');
  // A one-line-installer install runs on a private Node that is not on PATH,
  // so `node` may not exist for the agent. Its launcher, node9.cmd (and an sh
  // script for Git Bash) in ~/.local/bin, is on PATH and names that Node and
  // cli.js by absolute path (fw#572).
  if (isWindows && isScriptInstall(process.argv[1], home, platform)) return `node9 ${subcommand}`;
  if (isWindows) return isJs ? `node "${cliScript}" ${subcommand}` : `node9 ${subcommand}`;
  // POSIX global install (npm, bun, npm link): argv[1] is <prefix>/bin/node9, a
  // link to dist/cli.js that runs through `#!/usr/bin/env node`. That shebang
  // takes `node` from the AGENT's PATH, and a desktop agent whose PATH starts
  // with an older system Node crashed every hook on load and ran each tool
  // call unchecked. When the bin is JavaScript, it goes through the shim like
  // a .js path, so the hook runs on the Node that runs this setup. A wrapper
  // that is not JavaScript (pnpm writes a shell script) keeps the bin itself.
  // Codex passes pinGlobalBin: false (see codexHookCommand).
  if (!isJs && (opts.pinGlobalBin === false || !pinsNode(nodeExec, cliScript))) {
    return `"${cliScript}" ${subcommand}`;
  }
  // POSIX: the command in the agent's config points at a shim node9 owns,
  // not at node + cli.js directly. Codex keys hook trust to the command's
  // CONTENT, so a command that embeds process.execPath expires every time nvm
  // switches node versions — and node9's own self-heal then rewrites it,
  // which is exactly the moment Codex silently stops running the hook
  // (measured 2026-09-22; see codex-trust.ts). The shim's PATH never changes;
  // its BODY carries the absolute node + cli.js and is rewritten freely.
  // Windows keeps `node "<cli.js>"`: `node` is a PATH lookup there and the
  // cli.js path lives under the npm prefix, so it is already upgrade-stable.
  // Both shims in one call: the launcher of the MCP entries pins the same Node.
  ensureShims(home, pinnedNode(nodeExec, cliScript), cliScript);
  // Forward slashes: this string is a POSIX shell command, and it must not
  // depend on the separator the HOST happens to use. path.join on a Windows
  // test runner yields backslashes, which would make the emitted command vary
  // by who ran the build -- the same environment-dependence that made the
  // pre-#185 rows pass on Linux by accident.
  return `"${toForwardSlashes(hookShimPath(home))}" ${subcommand}`;
}

// ── Shims ─────────────────────────────────────────────────────────────────────
// ~/.node9/bin/hook and ~/.node9/bin/node9 live in node9-shim.ts with the
// reasoning. The hook names stay exported from here: callers and tests import
// them from setup.
export { pinsNode, pinnedNode };
export { isNode9Hook, isStaleHookCommand, node9HookSubcommand };

export function hookShimPath(home: string = os.homedir()): string {
  return shimPath('hook', home);
}

export function hookShimBody(nodeExec: string, cliScript: string): string {
  return shimBody('hook', nodeExec, cliScript);
}

/** Writes the hook shim alone. Setup itself calls ensureShims, which also
 *  writes the launcher; this stays for callers that pin the hook file. */
export function ensureHookShim(home: string, nodeExec: string, cliScript: string): boolean {
  return ensureShim('hook', home, nodeExec, cliScript);
}

/**
 * True if `command` is a node9 HUD statusLine command — across install shapes
 * (`node9 hud`, a global binary path, dev `node cli.js hud`, or a stale path).
 * Used so node9 only ever sets/removes ITS OWN statusLine and never touches one
 * the user configured (e.g. ccstatusline). Tighter than a bare `includes('node9')`
 * so a user statusLine that merely contains "node9" in its path isn't clobbered. (#186)
 */
export function isNode9StatusLine(command: string | undefined): boolean {
  if (!command) return false;
  const c = String(command).trim();
  return c.includes('node9') && /(^|\s)hud$/.test(c);
}

// A node9 hook command authored by pre-#185 code on Windows always
// contained backslashes (`C:\\Program Files\\...`). Post-#185
// fullPathCommand emits zero backslashes — paths get forward-slashed.
// POSIX hook commands never contain backslashes. So any backslash in a
// node9 hook is unambiguous evidence of a legacy format that needs
// rewriting — even when the underlying files still exist on disk.
export function isLegacyHookFormat(command: string): boolean {
  if (!command) return false;
  return command.includes('\\');
}

// A hook command that BEGINS with a quote is broken on Windows: cmd's
// quote-stripping rules chop it at the first space in the path (see
// fullPathCommand). Every node9 install that ran the #185-era code on
// Windows carries this shape, and neither of the predicates above catches
// it — the paths still exist on disk and the forward-slash normalisation
// left no backslashes. Without this branch those users stay silently
// unenforced after upgrading, because self-heal never rewrites their hooks.
// POSIX is unaffected: there a leading quote is correct and required.
export function isWindowsQuoteBrokenHook(
  command: string,
  platform: NodeJS.Platform = process.platform
): boolean {
  if (!command) return false;
  if (platform !== 'win32') return false;
  return command.trimStart().startsWith('"');
}

// Combined predicate for the self-heal branches. A hook needs rewriting
// because its absolute path is gone, because its shape is from pre-#185
// code, or because it is the #185-era Windows form that cmd cannot run.
// Separating the predicates keeps each name describing one thing; this
// wrapper exists so the 6 call sites in setupClaude / setupCodex don't
// repeat the OR.
// The pre-shim POSIX form: two quoted absolute paths, the first of which is
// process.execPath. Correct and runnable, but it changes whenever nvm switches
// node — and on Codex every change silently expires trust. Migrating it to the
// shim costs the user ONE re-trust now instead of one per node upgrade. Never
// fires on Windows, where this shape is the D1 bug and already handled above.
export function isChurnProneHookForm(
  command: string,
  platform: NodeJS.Platform = process.platform
): boolean {
  if (!command || platform === 'win32') return false;
  return /^"[^"]+" "[^"]*cli\.js" (?:check|log|hud)\b/.test(command.trim());
}

// The POSIX global form, `"<prefix>/bin/node9" check` (or unquoted), whose bin is
// JavaScript run through `#!/usr/bin/env node`: the agent's PATH picks the
// Node. Migrated to the shim, which pins the Node that runs setup. Not for
// Codex: a rewrite there needs a re-trust, and a failed re-trust would turn a
// working hook off (needsRewrite's `pathNode` option).
export function isPathNodeHookForm(
  command: string,
  platform: NodeJS.Platform = process.platform,
  execPath: string = process.execPath
): boolean {
  // Under bun this run would write the bin again, and flag it again next time.
  if (!command || platform === 'win32' || !runsOnNode(execPath)) return false;
  // Quoted (post-#185) or bare (pre-#185, still on machines that never re-ran setup).
  const m = /^(?:"([^"]+)"|(\/\S+)) (?:check|log|hud)\b/.exec(command.trim());
  const bin = m ? (m[1] ?? m[2]) : undefined;
  if (!bin || bin.endsWith('.js') || SHIM_COMMAND_PATH.test(bin)) return false;
  return resolvesToJsFile(bin);
}

export function needsRewrite(
  command: string,
  platform: NodeJS.Platform = process.platform,
  opts: { pathNode?: boolean } = {}
): boolean {
  return (
    isStaleHookCommand(command) ||
    isLegacyHookFormat(command) ||
    isWindowsQuoteBrokenHook(command, platform) ||
    isChurnProneHookForm(command, platform) ||
    (opts.pathNode !== false && isPathNodeHookForm(command, platform))
  );
}

/**
 * The rewrite of a node9 hook command: the current form, keeping what the
 * user added after the subcommand (`--no-ask`, `--agent x`). `fallback` is
 * the subcommand when `old` names none node9 knows.
 */
export function rewrittenHookCommand(old: string, fallback: string): string {
  const m = /(?:node9|cli\.js|[/\\]hook)"? ((?:check|log|hud)\b.*)$/.exec(old.trim());
  return fullPathCommand(m ? m[1] : fallback);
}

function readJson<T>(filePath: string): T | null {
  try {
    if (fs.existsSync(filePath)) {
      return JSON.parse(fs.readFileSync(filePath, 'utf-8')) as T;
    }
  } catch {
    // A corrupt file reads as absent: for a caller that only looks, or removes
    // node9's own entries (it then writes nothing). A caller that goes on to
    // write the file uses readJsonToChange.
    refuseUnparseableInUnattended(filePath, 'JSON');
  }
  return null;
}

/**
 * Read a JSON config that this setup is about to change. A file that is there
 * and is not a config object throws ConfigLeftAloneError: starting from `{}`
 * would write back a file with node9's entries only.
 */
function readJsonToChange<T>(filePath: string): T | null {
  return readConfigToChange<T>(filePath, 'JSON', (text) => JSON.parse(text));
}

function writeJson(filePath: string, data: unknown): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  backupBeforeUnattendedWrite(filePath);
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n');
}

// ── MCP wrap vocabulary ───────────────────────────────────────────────────────

// The subcommand names and their history live in mcp-entry.ts, with the parser
// that reads an entry. Re-exported: callers and tests import them from here.
export { MCP_WRAP_SUBCOMMAND, isMcpWrapSubcommand };

export function mcpWrapArgs(upstream: string): string[] {
  return [MCP_WRAP_SUBCOMMAND, '--upstream', upstream];
}

// Rewrites, in place, any node9 wrap still using the invalid subcommand, and
// returns the repaired server names. The wrap loops skip anything already
// commanded by `node9`, so without this a broken wrap survives every upgrade
// untouched — the same trap the hook self-heal had to solve for #185.
export function repairLegacyMcpWraps(
  servers: Record<string, { command?: string; args?: unknown } | undefined>
): string[] {
  const repaired: string[] = [];
  for (const [name, server] of Object.entries(servers)) {
    const launch = server ? parseNode9Launch(server) : null;
    if (!server || !launch) continue;
    if (launch.subcommand !== LEGACY_MCP_WRAP_SUBCOMMAND || launch.rest[0] !== '--upstream')
      continue;
    // The launcher stays: an entry that pins its Node keeps its pin.
    servers[name] = {
      ...server,
      args: [...launch.launcher.slice(1), MCP_WRAP_SUBCOMMAND, ...launch.rest],
    };
    repaired.push(name);
  }
  return repaired;
}

// ── Codex app-managed MCP servers ─────────────────────────────────────────────

// The ChatGPT desktop app injects and rewrites some [mcp_servers] entries
// itself — `node_repl` backs its browser and computer-use tooling. Its env
// carries per-launch values (a named pipe with a fresh uuid, CODEX_CLI_PATH),
// so the entry is the app's to own, not ours.
//
// node9 wrapped it anyway. Two consequences, both observed on a real machine
// 2026-09-24: while wrapped it failed to spawn and took the app's computer-use
// down with it, and the app then overwrote the entry back to unwrapped — so the
// wrap never stuck and `init` churned it on every run.
//
// Detection prefers the runtime path and the env keys over the name: a user
// could name their own server `node_repl`, and the app could rename its own.
export function isCodexAppManagedServer(
  name: string,
  server: { command?: string; env?: Record<string, unknown> } | undefined
): boolean {
  if (!server) return false;
  const cmd = (server.command ?? '').replace(/\\/g, '/').toLowerCase();
  if (cmd.includes('/openai/codex/runtimes/')) return true;
  const envKeys = Object.keys(server.env ?? {});
  if (envKeys.some((k) => k.startsWith('NODE_REPL_') || k === 'CODEX_CLI_PATH')) return true;
  return name === 'node_repl';
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// ── Teardown ──────────────────────────────────────────────────────────────────

// ── Claude Code's MCP file ────────────────────────────────────────────────────
// Claude Code keeps its user-scope MCP servers in ~/.claude.json, the file
// that also holds the rest of its state (projects, account, history) and that
// it rewrites while it runs. node9 used to write ~/.claude/.mcp.json, a file
// Claude Code does not load (checked against 2.1.92 and 2.1.259): `node9 init`
// reported the MCP server added, and Claude Code never saw it or any wrap.
//
// Two rules follow from the file being Claude Code's own:
//   - Every change is an edit of the servers map inside the file as it is at
//     that moment (updateMcpServers), never a write-back of a copy read
//     earlier. Setup waits on a prompt between its read and its write.
//   - A file that does not parse is left alone. Replacing it with one that
//     holds only node9's entry would cost the user their Claude Code state.

function claudeMcpPath(homeDir: string): string {
  return path.join(homeDir, '.claude.json');
}

/** The servers in ~/.claude.json as they are now, or null when the file is
 *  there and cannot be read as a config: the caller then leaves it alone. */
function readClaudeMcpServers(mcpPath: string): Record<string, McpServer> | null {
  let raw: string;
  try {
    raw = fs.readFileSync(mcpPath, 'utf-8');
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? {} : null;
  }
  try {
    const root = JSON.parse(raw) as ClaudeConfig | null;
    if (!root || typeof root !== 'object' || Array.isArray(root)) return null;
    const servers = root.mcpServers;
    return servers && typeof servers === 'object' && !Array.isArray(servers) ? servers : {};
  } catch {
    return null;
  }
}

/** Edit ~/.claude.json's servers; a failure is said, and does not stop setup. */
function updateClaudeMcp(
  mcpPath: string,
  mutate: (servers: Record<string, McpServer>) => boolean
): boolean {
  try {
    return updateMcpServers(mcpPath, 'json', mutate);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.log(chalk.yellow(`  ⚠️  Could not update ~/.claude.json: ${msg}`));
    return false;
  }
}

/**
 * ~/.claude/.mcp.json, the file node9 wrote before. Claude Code does not load
 * it, so whatever node9 left there does nothing: its own server entry is
 * removed and its wraps are undone, which gives back the entries a person may
 * have kept there. A file that held nothing else is deleted.
 */
function retireLegacyClaudeMcpFile(homeDir: string): void {
  const legacyPath = path.join(homeDir, '.claude', '.mcp.json');
  const legacy = readJson<ClaudeConfig>(legacyPath);
  if (!legacy?.mcpServers || typeof legacy.mcpServers !== 'object') return;
  const removedOwn = removeNode9McpServer(legacy.mcpServers);
  const { unwrapped } = unwrapMcpServers(legacy.mcpServers);
  if (!removedOwn && unwrapped.length === 0) return;
  const onlyNode9 = Object.keys(legacy.mcpServers).length === 0 && Object.keys(legacy).length === 1;
  if (onlyNode9) {
    fs.rmSync(legacyPath, { force: true });
    console.log(chalk.gray('  🧹 Removed ~/.claude/.mcp.json (Claude Code does not load it)'));
  } else {
    writeJson(legacyPath, legacy);
    console.log(
      chalk.gray(
        "  🧹 Took node9's entries out of ~/.claude/.mcp.json (Claude Code does not load it)"
      )
    );
  }
}

export function teardownClaude(): void {
  const homeDir = os.homedir();
  const hooksPath = path.join(homeDir, '.claude', 'settings.json');
  const mcpPath = claudeMcpPath(homeDir);
  let changed = false;

  // Remove hook matchers from settings.json
  const settings = readJson<ClaudeSettings>(hooksPath);
  if (settings?.hooks) {
    for (const event of ['PreToolUse', 'PostToolUse', 'UserPromptSubmit'] as const) {
      const before = settings.hooks[event]?.length ?? 0;
      settings.hooks[event] = settings.hooks[event]?.filter(
        (m) => !m.hooks.some((h) => isNode9Hook(h.command))
      );
      if ((settings.hooks[event]?.length ?? 0) < before) changed = true;
      if (settings.hooks[event]?.length === 0) delete settings.hooks[event];
    }
    if (changed) {
      writeJson(hooksPath, settings);
      console.log(
        chalk.green('  ✅ Removed PreToolUse / PostToolUse hooks from ~/.claude/settings.json')
      );
    } else {
      console.log(chalk.blue('  ℹ️  No Node9 hooks found in ~/.claude/settings.json'));
    }
  }

  // Unwrap MCP servers in ~/.claude.json
  let removedOwn = false;
  let unreadable: string[] = [];
  const mcpChanged = updateClaudeMcp(mcpPath, (servers) => {
    removedOwn = removeNode9McpServer(servers);
    const result = unwrapMcpServers(servers);
    unreadable = result.unreadable;
    return removedOwn || result.unwrapped.length > 0;
  });
  if (removedOwn) {
    console.log(chalk.green('  ✅ Removed node9 MCP server entry from ~/.claude.json'));
  }
  printUnreadableWraps(unreadable, '~/.claude.json');
  if (mcpChanged) {
    console.log(chalk.green('  ✅ Unwrapped MCP servers in ~/.claude.json'));
  }
  retireLegacyClaudeMcpFile(homeDir);
}

export function teardownGemini(): void {
  const homeDir = os.homedir();
  const settingsPath = path.join(homeDir, '.gemini', 'settings.json');

  const settings = readJson<GeminiSettings>(settingsPath);
  if (!settings) {
    console.log(chalk.blue('  ℹ️  ~/.gemini/settings.json not found — nothing to remove'));
    return;
  }

  let changed = false;
  for (const event of ['BeforeTool', 'AfterTool'] as const) {
    const before = settings.hooks?.[event]?.length ?? 0;
    if (settings.hooks?.[event]) {
      settings.hooks[event] = settings.hooks[event]!.filter(
        (m) => !m.hooks.some((h) => isNode9Hook(h.command))
      );
      if ((settings.hooks[event]?.length ?? 0) < before) changed = true;
      if (settings.hooks[event]?.length === 0) delete settings.hooks[event];
    }
  }

  // Unwrap MCP servers
  if (settings.mcpServers) {
    // Remove the node9 MCP server entry added by setup
    if (removeNode9McpServer(settings.mcpServers)) {
      changed = true;
      console.log(chalk.green('  ✅ Removed node9 MCP server entry from ~/.gemini/settings.json'));
    }

    const unwrapped = unwrapMcpServers(settings.mcpServers);
    if (unwrapped.unwrapped.length > 0) changed = true;
    printUnreadableWraps(unwrapped.unreadable, '~/.gemini/settings.json');
  }

  if (changed) {
    writeJson(settingsPath, settings);
    console.log(chalk.green('  ✅ Removed Node9 hooks from ~/.gemini/settings.json'));
  } else {
    console.log(chalk.blue('  ℹ️  No Node9 hooks found in ~/.gemini/settings.json'));
  }
}

export function teardownCursor(): void {
  const homeDir = os.homedir();
  const mcpPath = path.join(homeDir, '.cursor', 'mcp.json');

  if (unwireCursorHooks(homeDir)) {
    console.log(chalk.green('  ✅ Removed Node9 hooks from ~/.cursor/hooks.json'));
  }

  const mcpConfig = readJson<CursorMcpConfig>(mcpPath);
  if (!mcpConfig?.mcpServers) {
    console.log(chalk.blue('  ℹ️  ~/.cursor/mcp.json not found — nothing to remove'));
    return;
  }

  let changed = false;

  // Remove the node9 MCP server entry added by setup
  if (removeNode9McpServer(mcpConfig.mcpServers)) {
    changed = true;
    console.log(chalk.green('  ✅ Removed node9 MCP server entry from ~/.cursor/mcp.json'));
  }

  const unwrapped = unwrapMcpServers(mcpConfig.mcpServers);
  if (unwrapped.unwrapped.length > 0) changed = true;
  printUnreadableWraps(unwrapped.unreadable, '~/.cursor/mcp.json');

  if (changed) {
    writeJson(mcpPath, mcpConfig);
    console.log(chalk.green('  ✅ Unwrapped MCP servers in ~/.cursor/mcp.json'));
  } else {
    console.log(chalk.blue('  ℹ️  No Node9-wrapped MCP servers found in ~/.cursor/mcp.json'));
  }
}

// ── Claude Code ──────────────────────────────────────────────────────────────

/**
 * Leave one Claude hook event with working node9 hooks and no duplicates.
 *
 * - No node9 hook in the event: add one.
 * - A node9 hook whose binary or cli.js is gone (or whose shape is legacy):
 *   rewrite it to the current command.
 * - A node9 hook that is then identical to an earlier one under the same
 *   matcher: remove it, and drop a matcher this left empty.
 *
 * Detection goes through isNode9Hook, the predicate every other agent uses.
 * This used a substring test (`includes('node9 check')`) that missed every
 * quoted form, `"/old/bin/node9" check` and `".../cli.js" check` alike. After
 * a move from a bun to an npm install the old PreToolUse/PostToolUse entries
 * were neither recognised nor repaired; new ones were added beside them, and
 * every Claude Code tool call then failed twice on the dead paths (#480).
 *
 * Returns true when the settings object changed.
 */
export function wireClaudeNode9Event(
  settings: ClaudeSettings,
  event: string,
  subcommand: 'check' | 'log',
  addedMessage: string
): boolean {
  if (!settings.hooks) settings.hooks = {};
  const matchers = settings.hooks[event] ?? [];

  // Repair and de-duplicate first, whatever else the event holds: a dead entry
  // must not survive just because the event also needs a hook added.
  let repaired = 0;
  let removed = 0;
  const emptied = new Set<HookMatcher>();
  const seen = new Set<string>();
  for (const m of matchers) {
    if (!m || !Array.isArray(m.hooks)) continue;
    const kept: HookEntry[] = [];
    for (const h of m.hooks) {
      const own = node9HookSubcommand(h?.command);
      if (own) {
        // Keep the hook's own subcommand: a stray `log` must not become a
        // second `check` (or the reverse) just because of where it sits.
        if (needsRewrite(h.command)) {
          h.command = rewrittenHookCommand(h.command, own);
          repaired++;
        }
        const key = `${m.matcher}\0${h.command}`;
        if (seen.has(key)) {
          removed++;
          continue;
        }
        seen.add(key);
      }
      kept.push(h);
    }
    if (kept.length === 0 && m.hooks.length > 0) emptied.add(m);
    m.hooks = kept;
  }
  const remaining = matchers.filter((m) => !emptied.has(m));
  settings.hooks[event] = remaining;

  // Only a node9 hook with THIS event's subcommand counts: a stray `node9 log`
  // under PreToolUse must not stand in for the `check` that gates the call.
  const hasNode9 = remaining.some(
    (m) =>
      Array.isArray(m?.hooks) && m.hooks.some((h) => node9HookSubcommand(h?.command) === subcommand)
  );
  let added = false;
  if (!hasNode9) {
    remaining.push({
      matcher: '.*',
      hooks: [{ type: 'command', command: fullPathCommand(subcommand), timeout: 600 }],
    });
    console.log(chalk.green(addedMessage));
    added = true;
  }

  if (repaired > 0) {
    console.log(chalk.yellow(`  🔧 ${event} hook repaired (stale path → current binary)`));
  }
  if (removed > 0) {
    console.log(chalk.yellow(`  🔧 ${event}: removed ${removed} duplicate node9 hook(s)`));
  }
  return added || repaired > 0 || removed > 0;
}

/**
 * node9 hook commands in a Claude settings object whose binary or cli.js no
 * longer exists. Each one makes Claude Code print an error on every tool call
 * (#480); doctor reports them.
 */
export function deadClaudeNode9Hooks(settings: ClaudeSettings | null): string[] {
  const dead: string[] = [];
  for (const matchers of Object.values(settings?.hooks ?? {})) {
    if (!Array.isArray(matchers)) continue;
    for (const m of matchers) {
      if (!m || !Array.isArray(m.hooks)) continue;
      for (const h of m.hooks) {
        if (h && isNode9Hook(h.command) && isStaleHookCommand(h.command)) dead.push(h.command);
      }
    }
  }
  return dead;
}

export async function setupClaude(): Promise<void> {
  // Seed the MCP pin registry (#179) so absence-vs-empty is distinguishable.
  // Idempotent — no-op if file already exists.
  seedMcpPinsIfMissing();

  const homeDir = os.homedir();
  const mcpPath = claudeMcpPath(homeDir);
  const hooksPath = path.join(homeDir, '.claude', 'settings.json');

  const settings = readJsonToChange<ClaudeSettings>(hooksPath) ?? {};
  // null: ~/.claude.json is there and does not parse. The hooks are still
  // installed; the MCP part is skipped, and said.
  const mcpReadable = readClaudeMcpServers(mcpPath) !== null;
  if (!mcpReadable) {
    console.log(
      chalk.yellow(
        '  ⚠️  ~/.claude.json could not be read as JSON, so node9 left it alone: no MCP server added, none wrapped.'
      )
    );
  }

  let hooksChanged = false;
  let anythingChanged = false;

  // ── Step 1: Pure additions — apply immediately, no prompt ────────────────
  if (!settings.hooks) settings.hooks = {};

  // PreToolUse / PostToolUse / UserPromptSubmit (prompt DLP: node9 check scans
  // payload.prompt for credentials and blocks before the prompt reaches the
  // model; the Claude block shape is picked inside check.ts via detectAiAgent).
  for (const [event, subcommand, added] of [
    ['PreToolUse', 'check', '  ✅ PreToolUse hook added  → node9 check'],
    ['PostToolUse', 'log', '  ✅ PostToolUse hook added → node9 log'],
    ['UserPromptSubmit', 'check', '  ✅ UserPromptSubmit hook added → node9 check (prompt DLP)'],
  ] as const) {
    if (wireClaudeNode9Event(settings, event, subcommand, added)) {
      hooksChanged = true;
      anythingChanged = true;
    }
  }

  // Add the node9 MCP server entry if not already present (pure addition — no prompt)
  // Also repair any wrap left behind with the invalid `mcp` subcommand. The
  // wrap loop below skips anything already commanded by node9, so without this
  // a broken wrap survives every upgrade with the user's own server dead. Like
  // the addition above there is nothing for the user to decide, so no prompt.
  let addNode9McpServer = false;
  let repairedMcpWraps: string[] = [];
  const mcpAdded =
    mcpReadable &&
    updateClaudeMcp(mcpPath, (servers) => {
      repairedMcpWraps = repairLegacyMcpWraps(
        servers as Record<string, { command?: string; args?: unknown }>
      );
      addNode9McpServer = !hasNode9McpServer(servers);
      if (addNode9McpServer) servers['node9'] = node9SelfEntry();
      return addNode9McpServer || repairedMcpWraps.length > 0;
    });
  if (mcpAdded) {
    if (addNode9McpServer) {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
    if (repairedMcpWraps.length > 0) {
      console.log(
        chalk.yellow(
          `  🔧 repaired ${repairedMcpWraps.length} MCP wrap(s) → node9 ${MCP_WRAP_SUBCOMMAND}`
        )
      );
    }
    anythingChanged = true;
  }
  retireLegacyClaudeMcpFile(homeDir);

  // ── HUD (statusLine) — set alongside hooks in the same write ────────────
  const hudCommand = fullPathCommand('hud');
  const statusLineObj = { type: 'command', command: hudCommand };
  const existingStatusLine = settings.statusLine as
    { type?: string; command?: string } | string | undefined;
  const existingStatusCommand =
    typeof existingStatusLine === 'object' ? existingStatusLine?.command : existingStatusLine;
  // Only set node9's HUD when there's no statusLine yet, or the existing one is
  // already node9's (e.g. self-heal a stale path). NEVER overwrite a statusLine
  // the user set themselves (e.g. ccstatusline) — silently doing so destroys
  // their config, and uninstall then leaves them with nothing.
  const isNode9OrEmpty = !existingStatusCommand || isNode9StatusLine(existingStatusCommand);
  if (isNode9OrEmpty && existingStatusCommand !== hudCommand) {
    settings.statusLine = statusLineObj as unknown as string;
    hooksChanged = true;
    anythingChanged = true;
  }

  if (hooksChanged) {
    writeJson(hooksPath, settings);
    console.log('');
  }

  // ── Step 2: Modifications — show preview and ask ─────────────────────────
  const serversToWrap = mcpWrapCandidates(readClaudeMcpServers(mcpPath) ?? {});

  if (serversToWrap.length > 0) {
    console.log(chalk.bold('The following existing entries will be modified:\n'));
    console.log(chalk.white(`  ${mcpPath}`));
    for (const { name, upstream } of serversToWrap) {
      console.log(
        chalk.gray(
          `    • ${name}: "${upstream}" → node9 ${MCP_WRAP_SUBCOMMAND} --upstream "${upstream}"`
        )
      );
    }
    console.log('');

    const proceed = await confirm({ message: 'Wrap these MCP servers?', default: true });
    if (proceed) {
      // The prompt may have waited minutes, and Claude Code rewrites this file
      // while it runs: wrap what is in it NOW, and only the servers that were
      // shown and are still unwrapped.
      let wrapped = 0;
      updateClaudeMcp(mcpPath, (servers) => {
        const names = serversToWrap
          .map((w) => w.name)
          .filter((name) => servers[name] && classifyMcp(servers[name]) === 'ungoverned');
        wrapMcpServers(servers, names);
        wrapped = names.length;
        return wrapped > 0;
      });
      if (wrapped > 0) {
        console.log(chalk.green(`\n  ✅ ${wrapped} MCP server(s) wrapped`));
        anythingChanged = true;
      }
    } else {
      settleWrap(
        mcpPath,
        serversToWrap.map((w) => w.name)
      );
      console.log(chalk.yellow('  Skipped MCP server wrapping.'));
    }
    console.log('');
  }

  // ── Summary ───────────────────────────────────────────────────────────────
  if (!anythingChanged && serversToWrap.length === 0) {
    console.log(chalk.blue('ℹ️  Node9 is already fully configured for Claude Code.'));
    printDaemonTip();
    return;
  }

  if (anythingChanged) {
    console.log(chalk.green.bold('🛡️  Node9 is now protecting Claude Code!'));
    console.log(chalk.gray('    Restart Claude Code for changes to take effect.'));
    printDaemonTip();
    printInlineAskNotice();
  }
}

// ── Gemini CLI ───────────────────────────────────────────────────────────────

export async function setupGemini(): Promise<void> {
  // Gemini CLI is EOL for consumer/free tiers on 2026-06-18 — replaced by
  // Antigravity (agy). Enterprise Code Assist licenses keep working, so
  // the target stays functional; everyone else should wire agy instead.
  console.log(
    chalk.yellow(
      '  ⚠️  Gemini CLI stops serving AI Pro/Ultra and free tiers on 2026-06-18\n' +
        '     (replaced by Antigravity). If you use agy, run: node9 agents add antigravity'
    )
  );
  console.log('');
  seedMcpPinsIfMissing(); // #179: distinguish never-installed from no-pins-yet
  const homeDir = os.homedir();
  const settingsPath = path.join(homeDir, '.gemini', 'settings.json');

  const settings = readJsonToChange<GeminiSettings>(settingsPath) ?? {};
  const servers = settings.mcpServers ?? {};

  let hooksChanged = false;
  let anythingChanged = false;

  // ── Step 1: Pure additions — apply immediately, no prompt ────────────────
  if (!settings.hooks) settings.hooks = {};

  const hasBeforeHook =
    Array.isArray(settings.hooks.BeforeTool) &&
    settings.hooks.BeforeTool.some((m) =>
      m.hooks.some((h) => h.command?.includes('node9 check') || h.command?.includes('cli.js check'))
    );
  if (!hasBeforeHook) {
    if (!settings.hooks.BeforeTool) settings.hooks.BeforeTool = [];
    // If it was an object (old format), we re-initialize it as an array
    if (!Array.isArray(settings.hooks.BeforeTool)) settings.hooks.BeforeTool = [];

    settings.hooks.BeforeTool.push({
      matcher: '.*',
      hooks: [
        {
          name: 'node9-check',
          type: 'command',
          command: fullPathCommand('check'),
          timeout: 600000,
        },
      ],
    });
    console.log(chalk.green('  ✅ BeforeTool hook added → node9 check'));
    hooksChanged = true;
    anythingChanged = true;
  }

  const hasAfterHook =
    Array.isArray(settings.hooks.AfterTool) &&
    settings.hooks.AfterTool.some((m) =>
      m.hooks.some((h) => h.command?.includes('node9 log') || h.command?.includes('cli.js log'))
    );
  if (!hasAfterHook) {
    if (!settings.hooks.AfterTool) settings.hooks.AfterTool = [];
    // If it was an object (old format), we re-initialize it as an array
    if (!Array.isArray(settings.hooks.AfterTool)) settings.hooks.AfterTool = [];

    settings.hooks.AfterTool.push({
      matcher: '.*',
      hooks: [{ name: 'node9-log', type: 'command', command: fullPathCommand('log') }],
    });
    console.log(chalk.green('  ✅ AfterTool hook added  → node9 log'));
    hooksChanged = true;
    anythingChanged = true;
  }

  // Add the node9 MCP server entry if not already present (pure addition — no prompt)
  // Also repair any wrap left behind with the invalid `mcp` subcommand. The
  // wrap loop below skips anything already commanded by node9, so without this
  // a broken wrap survives every upgrade with the user's own server dead. Like
  // the addition above there is nothing for the user to decide, so no prompt.
  // This flow defers the write to the shared `hooksChanged` branch rather than
  // writing here, which is why it sets the flag instead of calling write.
  const repairedMcpWraps = repairLegacyMcpWraps(
    servers as Record<string, { command?: string; args?: unknown }>
  );
  const addNode9McpServer = !hasNode9McpServer(servers);
  if (addNode9McpServer || repairedMcpWraps.length > 0) {
    if (addNode9McpServer) servers['node9'] = node9SelfEntry();
    settings.mcpServers = servers;
    if (addNode9McpServer) {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
    if (repairedMcpWraps.length > 0) {
      console.log(
        chalk.yellow(
          `  🔧 repaired ${repairedMcpWraps.length} MCP wrap(s) → node9 ${MCP_WRAP_SUBCOMMAND}`
        )
      );
    }
    hooksChanged = true;
    anythingChanged = true;
  }

  if (hooksChanged) {
    writeJson(settingsPath, settings);
    console.log('');
  }

  // ── Step 2: Modifications — show preview and ask ─────────────────────────
  const serversToWrap = mcpWrapCandidates(servers);

  if (serversToWrap.length > 0) {
    console.log(chalk.bold('The following existing entries will be modified:\n'));
    console.log(chalk.white(`  ${settingsPath}  (mcpServers)`));
    for (const { name, upstream } of serversToWrap) {
      console.log(
        chalk.gray(
          `    • ${name}: "${upstream}" → node9 ${MCP_WRAP_SUBCOMMAND} --upstream "${upstream}"`
        )
      );
    }
    console.log('');

    const proceed = await confirm({ message: 'Wrap these MCP servers?', default: true });
    if (proceed) {
      wrapMcpServers(
        servers,
        serversToWrap.map((w) => w.name)
      );
      settings.mcpServers = servers;
      writeJson(settingsPath, settings);
      console.log(chalk.green(`\n  ✅ ${serversToWrap.length} MCP server(s) wrapped`));
      anythingChanged = true;
    } else {
      settleWrap(
        settingsPath,
        serversToWrap.map((w) => w.name)
      );
      console.log(chalk.yellow('  Skipped MCP server wrapping.'));
    }
    console.log('');
  }

  // ── Summary ───────────────────────────────────────────────────────────────
  if (!anythingChanged && serversToWrap.length === 0) {
    console.log(chalk.blue('ℹ️  Node9 is already fully configured for Gemini CLI.'));
    printDaemonTip();
    return;
  }

  if (anythingChanged) {
    console.log(chalk.green.bold('🛡️  Node9 is now protecting Gemini CLI!'));
    console.log(chalk.gray('    Restart Gemini CLI for changes to take effect.'));
    printDaemonTip();
  }
}

// ── Antigravity (agy CLI + IDE) ───────────────────────────────────────────────
// Gemini CLI's successor (consumer tiers EOL 2026-06-18). Shares the
// ~/.gemini root with legacy Gemini CLI but reads entirely different
// files: hooks from ~/.gemini/config/hooks.json (NOT settings.json) and
// MCP servers from ~/.gemini/config/mcp_config.json — both shared by the
// agy CLI and the Antigravity IDE, so one setup covers both surfaces.
// All protocol behaviors verified live against agy 1.0.6
// (doc/roadmap/antigravity-target.md, Phase 0 results).

interface AntigravityHooksFile {
  hooks?: {
    PreToolUse?: GeminiHookMatcher[];
    PostToolUse?: GeminiHookMatcher[];
    [key: string]: GeminiHookMatcher[] | undefined;
  };
  [key: string]: unknown;
}

interface AntigravityMcpConfig {
  mcpServers?: Record<string, McpServer>;
  [key: string]: unknown;
}

export async function setupAntigravity(): Promise<void> {
  seedMcpPinsIfMissing(); // #179: distinguish never-installed from no-pins-yet
  const homeDir = os.homedir();
  const hooksPath = path.join(homeDir, '.gemini', 'config', 'hooks.json');
  const mcpPath = path.join(homeDir, '.gemini', 'config', 'mcp_config.json');

  // agy creates mcp_config.json as a 0-byte file on install: an empty file
  // reads as null, so both that and a missing file land on `{}` here.
  const hooksFile = readJsonToChange<AntigravityHooksFile>(hooksPath) ?? {};
  const mcpConfig = readJsonToChange<AntigravityMcpConfig>(mcpPath) ?? {};
  const servers = mcpConfig.mcpServers ?? {};

  let hooksChanged = false;
  let anythingChanged = false;

  // ── Step 1: Pure additions — apply immediately, no prompt ────────────────
  if (!hooksFile.hooks) hooksFile.hooks = {};

  // The --agent flag pins attribution and — critically — selects the
  // agy block-response shape in check.ts: agy honours ONLY
  // `decision:"deny"`; the Claude shape is silently ignored and the
  // tool RUNS (fail-open, verified live). Timeout is in seconds and a
  // decision arriving after it is ignored (fail-open), so 600 s covers
  // slow human approvals, matching the Claude hook entry.
  const hasPreHook = hooksFile.hooks.PreToolUse?.some((m) =>
    m.hooks.some((h) => isNode9Hook(h.command))
  );
  if (!hasPreHook) {
    if (!Array.isArray(hooksFile.hooks.PreToolUse)) hooksFile.hooks.PreToolUse = [];
    hooksFile.hooks.PreToolUse.push({
      matcher: '.*',
      hooks: [
        {
          name: 'node9-check',
          type: 'command',
          command: fullPathCommand('check --agent antigravity'),
          timeout: 600,
        },
      ],
    });
    console.log(chalk.green('  ✅ PreToolUse hook added  → node9 check'));
    hooksChanged = true;
    anythingChanged = true;
  } else if (hooksFile.hooks.PreToolUse) {
    // Self-heal: rewrite Node9 hooks whose absolute paths have vanished.
    for (const matcher of hooksFile.hooks.PreToolUse) {
      for (const h of matcher.hooks) {
        const cmd = h.command ?? '';
        if (isNode9Hook(cmd) && needsRewrite(cmd)) {
          h.command = fullPathCommand('check --agent antigravity');
          console.log(chalk.yellow('  🔧 PreToolUse hook repaired (stale path → current binary)'));
          hooksChanged = true;
          anythingChanged = true;
        }
      }
    }
  }

  const hasPostHook = hooksFile.hooks.PostToolUse?.some((m) =>
    m.hooks.some((h) => isNode9Hook(h.command))
  );
  if (!hasPostHook) {
    if (!Array.isArray(hooksFile.hooks.PostToolUse)) hooksFile.hooks.PostToolUse = [];
    hooksFile.hooks.PostToolUse.push({
      matcher: '.*',
      hooks: [
        {
          name: 'node9-log',
          type: 'command',
          command: fullPathCommand('log --agent antigravity'),
          timeout: 600,
        },
      ],
    });
    console.log(chalk.green('  ✅ PostToolUse hook added → node9 log'));
    hooksChanged = true;
    anythingChanged = true;
  } else if (hooksFile.hooks.PostToolUse) {
    for (const matcher of hooksFile.hooks.PostToolUse) {
      for (const h of matcher.hooks) {
        const cmd = h.command ?? '';
        if (isNode9Hook(cmd) && needsRewrite(cmd)) {
          h.command = fullPathCommand('log --agent antigravity');
          console.log(chalk.yellow('  🔧 PostToolUse hook repaired (stale path → current binary)'));
          hooksChanged = true;
          anythingChanged = true;
        }
      }
    }
  }
  // Note: no UserPromptSubmit hook — agy 1.0.6 has no such event
  // (binary contains only PreToolUse/PostToolUse), so paste-into-prompt
  // DLP is not available for Antigravity.

  if (hooksChanged) {
    writeJson(hooksPath, hooksFile);
    console.log('');
  }

  // Add the node9 MCP server entry if not already present (pure addition — no prompt)
  // Also repair any wrap left behind with the invalid `mcp` subcommand. The
  // wrap loop below skips anything already commanded by node9, so without this
  // a broken wrap survives every upgrade with the user's own server dead. Like
  // the addition above there is nothing for the user to decide, so no prompt.
  const repairedMcpWraps = repairLegacyMcpWraps(
    servers as Record<string, { command?: string; args?: unknown }>
  );
  const addNode9McpServer = !hasNode9McpServer(servers);
  if (addNode9McpServer || repairedMcpWraps.length > 0) {
    if (addNode9McpServer) servers['node9'] = node9SelfEntry();
    mcpConfig.mcpServers = servers;
    writeJson(mcpPath, mcpConfig);
    if (addNode9McpServer) {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
    if (repairedMcpWraps.length > 0) {
      console.log(
        chalk.yellow(
          `  🔧 repaired ${repairedMcpWraps.length} MCP wrap(s) → node9 ${MCP_WRAP_SUBCOMMAND}`
        )
      );
    }
    anythingChanged = true;
  }

  // ── Step 1.5: Legacy Gemini CLI migration ─────────────────────────────────
  // A machine that ran `node9 setup gemini` before migrating to agy still
  // has node9 BeforeTool/AfterTool hooks in ~/.gemini/settings.json — a
  // file agy never reads. They're dead config unless the user still runs
  // the legacy Gemini CLI (enterprise Code Assist keeps working past the
  // 2026-06-18 consumer EOL), so offer cleanup, default no.
  const legacySettings = readJson<GeminiSettings>(path.join(homeDir, '.gemini', 'settings.json'));
  const legacyHasNode9 = (['BeforeTool', 'AfterTool'] as const).some((ev) =>
    legacySettings?.hooks?.[ev]?.some((m) => m.hooks.some((h) => isNode9Hook(h.command)))
  );
  if (legacyHasNode9) {
    console.log(
      chalk.yellow(
        '  ⚠️  Found node9 hooks for the legacy Gemini CLI in ~/.gemini/settings.json.\n' +
          '     Gemini CLI stops serving AI Pro/Ultra and free tiers on 2026-06-18.\n' +
          '     Keep them only if you still use Gemini CLI (e.g. enterprise Code Assist).'
      )
    );
    const clean = await confirm({
      message: 'Remove the legacy Gemini CLI hooks?',
      default: false,
    });
    if (clean) {
      teardownGemini();
      anythingChanged = true;
    }
    console.log('');
  }

  // ── Step 2: Modifications — show preview and ask ─────────────────────────
  const serversToWrap = mcpWrapCandidates(servers);

  if (serversToWrap.length > 0) {
    console.log(chalk.bold('The following existing entries will be modified:\n'));
    console.log(chalk.white(`  ${mcpPath}`));
    for (const { name, upstream } of serversToWrap) {
      console.log(
        chalk.gray(
          `    • ${name}: "${upstream}" → node9 ${MCP_WRAP_SUBCOMMAND} --upstream "${upstream}"`
        )
      );
    }
    console.log('');

    const proceed = await confirm({ message: 'Wrap these MCP servers?', default: true });
    if (proceed) {
      wrapMcpServers(
        servers,
        serversToWrap.map((w) => w.name)
      );
      mcpConfig.mcpServers = servers;
      writeJson(mcpPath, mcpConfig);
      console.log(chalk.green(`\n  ✅ ${serversToWrap.length} MCP server(s) wrapped`));
      anythingChanged = true;
    } else {
      settleWrap(
        mcpPath,
        serversToWrap.map((w) => w.name)
      );
      console.log(chalk.yellow('  Skipped MCP server wrapping.'));
    }
    console.log('');
  }

  // ── Summary ───────────────────────────────────────────────────────────────
  if (!anythingChanged && serversToWrap.length === 0) {
    console.log(chalk.blue('ℹ️  Node9 is already fully configured for Antigravity.'));
    printDaemonTip();
    return;
  }

  if (anythingChanged) {
    console.log(chalk.green.bold('🛡️  Node9 is now protecting Antigravity!'));
    console.log(
      chalk.gray(
        '    Covers both the agy CLI and the Antigravity IDE (shared ~/.gemini/config).\n' +
          '    Restart agy / the IDE for changes to take effect.'
      )
    );
    printDaemonTip();
  }
}

export function teardownAntigravity(): void {
  const homeDir = os.homedir();
  const hooksPath = path.join(homeDir, '.gemini', 'config', 'hooks.json');
  const mcpPath = path.join(homeDir, '.gemini', 'config', 'mcp_config.json');
  let changed = false;

  // Remove hook matchers from hooks.json
  const hooksFile = readJson<AntigravityHooksFile>(hooksPath);
  if (hooksFile?.hooks) {
    for (const event of ['PreToolUse', 'PostToolUse'] as const) {
      const before = hooksFile.hooks[event]?.length ?? 0;
      hooksFile.hooks[event] = hooksFile.hooks[event]?.filter(
        (m) => !m.hooks.some((h) => isNode9Hook(h.command))
      );
      if ((hooksFile.hooks[event]?.length ?? 0) < before) changed = true;
      if (hooksFile.hooks[event]?.length === 0) delete hooksFile.hooks[event];
    }
    if (changed) {
      writeJson(hooksPath, hooksFile);
      console.log(
        chalk.green('  ✅ Removed PreToolUse / PostToolUse hooks from ~/.gemini/config/hooks.json')
      );
    } else {
      console.log(chalk.blue('  ℹ️  No Node9 hooks found in ~/.gemini/config/hooks.json'));
    }
  } else {
    console.log(chalk.blue('  ℹ️  ~/.gemini/config/hooks.json not found — nothing to remove'));
  }

  // Unwrap MCP servers in mcp_config.json
  const mcpConfig = readJson<AntigravityMcpConfig>(mcpPath);
  if (mcpConfig?.mcpServers) {
    let mcpChanged = false;

    if (removeNode9McpServer(mcpConfig.mcpServers)) {
      mcpChanged = true;
      console.log(
        chalk.green('  ✅ Removed node9 MCP server entry from ~/.gemini/config/mcp_config.json')
      );
    }

    const unwrapped = unwrapMcpServers(mcpConfig.mcpServers);
    if (unwrapped.unwrapped.length > 0) mcpChanged = true;
    printUnreadableWraps(unwrapped.unreadable, '~/.gemini/config/mcp_config.json');
    if (mcpChanged) {
      writeJson(mcpPath, mcpConfig);
      console.log(chalk.green('  ✅ Unwrapped MCP servers in ~/.gemini/config/mcp_config.json'));
    }
  }
}

// ── GitHub Copilot CLI ────────────────────────────────────────────────────────
// The terminal agent (`copilot`, npm @github/copilot) — distinct from the
// VS Code Copilot extension, which stays under the `vscode` MCP target.
// Hooks live in ~/.copilot/hooks/*.json; Copilot merges every file in that
// dir, so node9 owns a dedicated node9.json rather than editing the
// auto-managed settings.json. Payload is byte-identical to Claude Code, so
// check/log need no new dialect — only the --agent copilot flag (which also
// selects the Copilot deny shape, see copilotPermissionAnswer). All verified live against
// Copilot CLI 1.0.60 (doc/roadmap/copilot-target.md).

// Copilot accepts bash / powershell / command; `command` is the
// cross-platform fallback, so we emit a single fullPathCommand string —
// matching how the other hook agents register.
interface CopilotHookMatcher {
  type?: string;
  command?: string;
  timeoutSec?: number;
}

interface CopilotHooksFile {
  version?: number;
  hooks?: {
    PreToolUse?: CopilotHookMatcher[];
    PostToolUse?: CopilotHookMatcher[];
    UserPromptSubmit?: CopilotHookMatcher[];
    [key: string]: CopilotHookMatcher[] | undefined;
  };
  [key: string]: unknown;
}

interface CopilotMcpConfig {
  mcpServers?: Record<string, McpServer>;
  [key: string]: unknown;
}

/**
 * Write node9's hooks into ~/.copilot/hooks/node9.json. Copilot CLI reads
 * that file, and so does VS Code's Copilot agent (docs roadmap/active/
 * vscode-copilot-tools-design.md), so `agents add copilot` and
 * `agents add vscode` both call this. Returns whether the file changed.
 */
export function wireCopilotHooks(homeDir: string = os.homedir()): boolean {
  const hooksPath = path.join(homeDir, '.copilot', 'hooks', 'node9.json');
  const hooksFile = readJsonToChange<CopilotHooksFile>(hooksPath) ?? { version: 1 };
  if (!hooksFile.version) hooksFile.version = 1;
  if (!hooksFile.hooks) hooksFile.hooks = {};

  let hooksChanged = false;

  // Each event registers one node9 command hook. timeoutSec is seconds;
  // preToolUse is fail-closed (a timeout DENIES the tool), so 600 s covers
  // slow human approvals without spuriously blocking. --agent copilot pins
  // attribution AND selects the Copilot deny shape in check.
  const addHook = (
    event: 'PreToolUse' | 'PostToolUse' | 'UserPromptSubmit',
    subcommand: string
  ) => {
    const arr = Array.isArray(hooksFile.hooks![event]) ? hooksFile.hooks![event]! : [];
    const present = arr.some((h) => isNode9Hook(h.command));
    if (!present) {
      arr.push({ type: 'command', command: fullPathCommand(subcommand), timeoutSec: 600 });
      hooksFile.hooks![event] = arr;
      console.log(chalk.green(`  ✅ ${event} hook added  → node9 ${subcommand.split(' ')[0]}`));
      hooksChanged = true;
    } else {
      // Self-heal: rewrite node9 hooks whose absolute paths have vanished.
      for (const h of arr) {
        if (h.command && isNode9Hook(h.command) && needsRewrite(h.command)) {
          h.command = rewrittenHookCommand(h.command, subcommand);
          console.log(chalk.yellow(`  🔧 ${event} hook repaired (stale path → current binary)`));
          hooksChanged = true;
        }
      }
    }
  };

  addHook('PreToolUse', 'check --agent copilot');
  addHook('PostToolUse', 'log --agent copilot');
  // Copilot DOES have UserPromptSubmit (unlike agy) — wire prompt DLP.
  addHook('UserPromptSubmit', 'check --agent copilot');

  if (hooksChanged) {
    writeJson(hooksPath, hooksFile);
    console.log('');
  }
  return hooksChanged;
}

export async function setupCopilot(): Promise<void> {
  seedMcpPinsIfMissing(); // #179
  const homeDir = os.homedir();
  const mcpPath = path.join(homeDir, '.copilot', 'mcp-config.json');

  const mcpConfig = readJsonToChange<CopilotMcpConfig>(mcpPath) ?? {};
  const servers = mcpConfig.mcpServers ?? {};

  let anythingChanged = wireCopilotHooks(homeDir);

  // Add the node9 MCP server entry if not already present (pure addition).
  // Also repair any wrap left behind with the invalid `mcp` subcommand. The
  // wrap loop below skips anything already commanded by node9, so without this
  // a broken wrap survives every upgrade with the user's own server dead. Like
  // the addition above there is nothing for the user to decide, so no prompt.
  const repairedMcpWraps = repairLegacyMcpWraps(
    servers as Record<string, { command?: string; args?: unknown }>
  );
  const addNode9McpServer = !hasNode9McpServer(servers);
  if (addNode9McpServer || repairedMcpWraps.length > 0) {
    if (addNode9McpServer) servers['node9'] = node9SelfEntry();
    mcpConfig.mcpServers = servers;
    writeJson(mcpPath, mcpConfig);
    if (addNode9McpServer) {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
    if (repairedMcpWraps.length > 0) {
      console.log(
        chalk.yellow(
          `  🔧 repaired ${repairedMcpWraps.length} MCP wrap(s) → node9 ${MCP_WRAP_SUBCOMMAND}`
        )
      );
    }
    anythingChanged = true;
  }

  // Wrap existing non-node9 MCP servers.
  const serversToWrap = mcpWrapCandidates(servers);

  if (serversToWrap.length > 0) {
    console.log(chalk.bold('The following existing entries will be modified:\n'));
    console.log(chalk.white(`  ${mcpPath}`));
    for (const { name, upstream } of serversToWrap) {
      console.log(
        chalk.gray(
          `    • ${name}: "${upstream}" → node9 ${MCP_WRAP_SUBCOMMAND} --upstream "${upstream}"`
        )
      );
    }
    console.log('');

    const proceed = await confirm({ message: 'Wrap these MCP servers?', default: true });
    if (proceed) {
      wrapMcpServers(
        servers,
        serversToWrap.map((w) => w.name)
      );
      mcpConfig.mcpServers = servers;
      writeJson(mcpPath, mcpConfig);
      console.log(chalk.green(`\n  ✅ ${serversToWrap.length} MCP server(s) wrapped`));
      anythingChanged = true;
    } else {
      settleWrap(
        mcpPath,
        serversToWrap.map((w) => w.name)
      );
      console.log(chalk.yellow('  Skipped MCP server wrapping.'));
    }
    console.log('');
  }

  if (!anythingChanged) {
    console.log(chalk.blue('ℹ️  Node9 is already fully configured for GitHub Copilot CLI.'));
    printDaemonTip();
    return;
  }

  console.log(chalk.green.bold('🛡️  Node9 is now protecting GitHub Copilot CLI!'));
  console.log(chalk.gray('    Restart Copilot CLI for changes to take effect.'));
  printDaemonTip();
  printInlineAskNotice();
}

export function teardownCopilot(): void {
  const homeDir = os.homedir();
  const hooksPath = path.join(homeDir, '.copilot', 'hooks', 'node9.json');
  const mcpPath = path.join(homeDir, '.copilot', 'mcp-config.json');

  const hooksFile = readJson<CopilotHooksFile>(hooksPath);
  let changed = false;
  if (hooksFile?.hooks) {
    for (const event of ['PreToolUse', 'PostToolUse', 'UserPromptSubmit'] as const) {
      const before = hooksFile.hooks[event]?.length ?? 0;
      hooksFile.hooks[event] = hooksFile.hooks[event]?.filter((h) => !isNode9Hook(h.command));
      if ((hooksFile.hooks[event]?.length ?? 0) < before) changed = true;
      if (hooksFile.hooks[event]?.length === 0) delete hooksFile.hooks[event];
    }
    if (changed) {
      // If node9 authored every hook (the common case — node9.json is a
      // dedicated file), the hooks object is now empty: remove the file
      // entirely rather than leaving a {version:1, hooks:{}} husk.
      if (Object.keys(hooksFile.hooks).length === 0) {
        try {
          fs.unlinkSync(hooksPath);
          console.log(chalk.green('  ✅ Removed ~/.copilot/hooks/node9.json'));
        } catch {
          writeJson(hooksPath, hooksFile);
        }
      } else {
        writeJson(hooksPath, hooksFile);
        console.log(chalk.green('  ✅ Removed Node9 hooks from ~/.copilot/hooks/node9.json'));
      }
    } else {
      console.log(chalk.blue('  ℹ️  No Node9 hooks found in ~/.copilot/hooks/node9.json'));
    }
  } else {
    console.log(chalk.blue('  ℹ️  ~/.copilot/hooks/node9.json not found — nothing to remove'));
  }
  // VS Code's Copilot agent runs the same hooks: with them gone it is back
  // to its MCP servers only. Say so rather than drop it silently.
  if (changed && fs.existsSync(path.join(homeDir, '.vscode'))) {
    console.log(
      chalk.yellow(
        "  ⚠️  VS Code's Copilot agent used these hooks too. To keep it checked: node9 agents add vscode"
      )
    );
  }

  // Unwrap MCP servers.
  const mcpConfig = readJson<CopilotMcpConfig>(mcpPath);
  if (mcpConfig?.mcpServers) {
    let mcpChanged = false;
    if (removeNode9McpServer(mcpConfig.mcpServers)) {
      mcpChanged = true;
      console.log(
        chalk.green('  ✅ Removed node9 MCP server entry from ~/.copilot/mcp-config.json')
      );
    }
    const unwrapped = unwrapMcpServers(mcpConfig.mcpServers);
    if (unwrapped.unwrapped.length > 0) mcpChanged = true;
    printUnreadableWraps(unwrapped.unreadable, '~/.copilot/mcp-config.json');
    if (mcpChanged) {
      writeJson(mcpPath, mcpConfig);
      console.log(chalk.green('  ✅ Unwrapped MCP servers in ~/.copilot/mcp-config.json'));
    }
  }
}

// ── Cursor ───────────────────────────────────────────────────────────────────

interface CursorMcpConfig {
  mcpServers?: Record<string, McpServer>;
  [key: string]: unknown;
}

/** Returns the Claude Desktop config path for the current platform, or null if unsupported. */
export function claudeDesktopConfigPath(homeDir: string = os.homedir()): string | null {
  if (process.platform === 'darwin') {
    return path.join(
      homeDir,
      'Library',
      'Application Support',
      'Claude',
      'claude_desktop_config.json'
    );
  }
  if (process.platform === 'linux') {
    return path.join(homeDir, '.config', 'Claude', 'claude_desktop_config.json');
  }
  if (process.platform === 'win32') {
    // `||`, not `??` (repo rule): an empty APPDATA passes a ?? guard and makes
    // this path RELATIVE, so the config would be read/written in the cwd.
    const appData = process.env.APPDATA || path.join(homeDir, 'AppData', 'Roaming');
    return path.join(appData, 'Claude', 'claude_desktop_config.json');
  }
  return null;
}

/**
 * Opencode's config dir, honoring $XDG_CONFIG_HOME (XDG spec: used only when
 * set AND absolute; otherwise ~/.config). Single source of truth so detection
 * (`node9 init` + doctor) and the shim write/remove paths can't drift — the
 * root cause of #186 staying open on custom-XDG machines.
 */
export function opencodeConfigDir(home: string = os.homedir()): string {
  const xdg = process.env.XDG_CONFIG_HOME;
  const base = xdg && path.isAbsolute(xdg) ? xdg : path.join(home, '.config');
  return path.join(base, 'opencode');
}

// Common install dirs that aren't always on the PATH a node9 process inherits
// (bun, npm-global, ~/.local/bin) — agents like opencode/pi land here on
// CachyOS/Arch and were invisible to a bare process.env.PATH scan (#186).
function commonBinDirs(home: string): string[] {
  return [
    path.join(home, '.local', 'bin'),
    path.join(home, '.bun', 'bin'),
    path.join(home, '.npm-global', 'bin'),
    '/usr/local/bin',
    '/opt/homebrew/bin',
  ];
}

/**
 * Returns true if `binary` is found and executable on PATH or in a common
 * install dir that isn't always on a node9 process's PATH (bun, npm-global,
 * ~/.local/bin). Used by {@link detectAgents} to catch agents that ship a CLI
 * binary but create their config dir lazily on first launch — e.g. Opencode
 * (#186), installed-but-never-launched.
 */
function binaryInPath(binary: string, home: string = os.homedir()): boolean {
  const pathEnv = process.env.PATH ?? '';
  const dirs = [...pathEnv.split(path.delimiter), ...commonBinDirs(home)];
  const seen = new Set<string>();
  for (const dir of dirs) {
    if (!dir || seen.has(dir)) continue;
    seen.add(dir);
    try {
      fs.accessSync(path.join(dir, binary), fs.constants.X_OK);
      return true;
    } catch {
      // not in this dir — keep scanning
    }
  }
  return false;
}

/**
 * Detect which AI agents are installed on this machine.
 * Used by `node9 init` to auto-wire all detected agents.
 */
export function detectAgents(homeDir: string = os.homedir()): {
  claude: boolean;
  gemini: boolean;
  antigravity: boolean;
  copilot: boolean;
  cursor: boolean;
  codex: boolean;
  windsurf: boolean;
  vscode: boolean;
  claudeDesktop: boolean;
  opencode: boolean;
  pi: boolean;
  hermes: boolean;
} {
  const exists = (p: string): boolean => {
    try {
      return fs.existsSync(p);
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT') {
        process.stderr.write(`[node9] detectAgents: cannot access ${p}: ${code ?? String(err)}\n`);
      }
      return false;
    }
  };
  const desktopPath = claudeDesktopConfigPath(homeDir);
  return {
    claude: exists(path.join(homeDir, '.claude')) || exists(path.join(homeDir, '.claude.json')),
    // Antigravity (agy) shares the ~/.gemini root, so a bare
    // `exists(~/.gemini)` would report the (EOL'd) Gemini CLI as
    // installed on every agy machine — and `node9 init` would then
    // write BeforeTool hooks into settings.json, a file agy ignores,
    // while reporting the machine protected (silent protection gap,
    // verified live on a machine with both installed). Gemini CLI
    // creates ~/.gemini/settings.json on first run; agy does not touch
    // it (it uses antigravity-cli/settings.json) — that file is the
    // legacy-CLI discriminator.
    gemini:
      exists(path.join(homeDir, '.gemini', 'settings.json')) || binaryInPath('gemini', homeDir),
    // agy creates ~/.gemini/antigravity-cli/ on first launch; the IDE
    // creates antigravity-ide/. PATH fallback covers installed-but-
    // never-launched (same class as opencode #186).
    antigravity:
      exists(path.join(homeDir, '.gemini', 'antigravity-cli')) ||
      exists(path.join(homeDir, '.gemini', 'antigravity-ide')) ||
      binaryInPath('agy', homeDir),
    // GitHub Copilot CLI creates ~/.copilot on first launch; PATH
    // fallback covers installed-but-never-launched (same as opencode #186).
    copilot: exists(path.join(homeDir, '.copilot')) || binaryInPath('copilot', homeDir),
    cursor: exists(path.join(homeDir, '.cursor')),
    codex: exists(path.join(homeDir, '.codex')),
    windsurf: exists(path.join(homeDir, '.codeium', 'windsurf')),
    vscode: exists(path.join(homeDir, '.vscode')),
    claudeDesktop: desktopPath !== null && exists(path.dirname(desktopPath)),
    // Opencode creates its config dir lazily on first launch — fall back to a
    // PATH lookup so installed-but-never-launched CLIs are still wired. Config
    // dir honors $XDG_CONFIG_HOME via opencodeConfigDir (#186, custom-XDG).
    opencode: exists(opencodeConfigDir(homeDir)) || binaryInPath('opencode', homeDir),
    // Pi (https://pi.dev): config dir is ~/.pi/agent (CONFIG_DIR_NAME=".pi"
    // + agentDir, verified against opensources/pi-main/packages/coding-agent/
    // src/config.ts:449,475). The Bun-compiled binary path may create this
    // dir lazily on first launch — same class of bug as opencode's #186
    // (design R6) — so fall back to PATH lookup for installed-but-never-
    // launched pi.
    pi: exists(path.join(homeDir, '.pi', 'agent')) || binaryInPath('pi', homeDir),
    // Hermes Agent (https://github.com/NousResearch/hermes-agent): home dir
    // is $HERMES_HOME (default ~/.hermes) per hermes_constants.py:30. config.yaml
    // appears after `hermes setup` has run; the directory alone exists from
    // install time. PATH fallback covers the rare case where the user blew
    // away ~/.hermes but kept the binary.
    hermes: exists(hermesHomeDir(homeDir)) || binaryInPath('hermes', homeDir),
  };
}

// ── Grok Build (formerly Cursor): native hooks ───────────────────────────────

/** One entry in ~/.cursor/hooks.json (Grok Build hooks docs). */
interface CursorHookEntry {
  command?: string;
  type?: string;
  /** Seconds. */
  timeout?: number;
  failClosed?: boolean;
  matcher?: string;
  [key: string]: unknown;
}

interface CursorHooksFile {
  version?: number;
  hooks?: Record<string, CursorHookEntry[] | unknown>;
  [key: string]: unknown;
}

/**
 * The events node9 wires: the three it wires for Claude Code, `stop` for the
 * turn's tokens, and `beforeReadFile` for a credential in what is read. The app's preToolUse covers every tool (shell, file
 * reads and writes with their content, MCP, subagents), so its per-kind
 * events (beforeShellExecution, beforeReadFile, ...) would only check the
 * same call twice.
 */
const CURSOR_NODE9_EVENTS = [
  ['preToolUse', 'check --agent cursor'],
  ['beforeSubmitPrompt', 'check --agent cursor'],
  ['postToolUse', 'log --agent cursor'],
  // The turn's tokens, for cost and the spend budget (cost-cursor.ts).
  ['stop', 'log --agent cursor'],
  // The content of a file the agent reads, before the model sees it: a
  // credential in it stops the read (R4).
  ['beforeReadFile', 'check --agent cursor'],
] as const;

/** Seconds: room for a person to answer a review, as for every other agent. */
const CURSOR_HOOK_TIMEOUT_S = 600;

function cursorHooksPath(homeDir: string): string {
  return path.join(homeDir, '.cursor', 'hooks.json');
}

/**
 * Write node9's entries into ~/.cursor/hooks.json, next to whatever else is
 * there: entries that are not node9's are kept as they are; a node9 entry
 * whose node9 is gone is rewritten; a second copy of a node9 entry is removed.
 * A file that does not parse is left alone (it holds the user's own hooks).
 * `failClosed` follows the machine's onHookError: a hook that crashes or times
 * out stops the call only where the machine asked for that.
 *
 * Returns whether the file changed, or 'unreadable'.
 */
export function wireCursorHooks(homeDir: string = os.homedir()): boolean | 'unreadable' {
  const hooksPath = cursorHooksPath(homeDir);
  let file: CursorHooksFile = { version: 1 };
  if (fs.existsSync(hooksPath)) {
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(hooksPath, 'utf-8'));
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return 'unreadable';
      }
      file = parsed as CursorHooksFile;
    } catch {
      return 'unreadable';
    }
  }
  if (file.version === undefined) file.version = 1;
  if (file.hooks === undefined) file.hooks = {};
  if (!file.hooks || typeof file.hooks !== 'object' || Array.isArray(file.hooks)) {
    return 'unreadable';
  }
  const hooks = file.hooks as Record<string, unknown>;
  // An event that holds something other than a list is the user's own shape:
  // left alone, like a file that does not parse.
  for (const [event] of CURSOR_NODE9_EVENTS) {
    if (hooks[event] !== undefined && !Array.isArray(hooks[event])) return 'unreadable';
  }
  const failClosed = readHookErrorPolicy(homeDir).policy === 'block';

  let changed = false;
  for (const [event, subcommand] of CURSOR_NODE9_EVENTS) {
    const current = Array.isArray(hooks[event]) ? (hooks[event] as CursorHookEntry[]) : [];
    const kept: CursorHookEntry[] = [];
    let own: CursorHookEntry | undefined;
    for (const entry of current) {
      if (entry && isNode9Hook(entry.command)) {
        if (own) {
          changed = true; // a second node9 entry: dropped
          continue;
        }
        own = entry;
      }
      kept.push(entry);
    }
    if (!own) {
      own = { command: fullPathCommand(subcommand) };
      kept.push(own);
      changed = true;
      console.log(chalk.green(`  ✅ ${event} hook added → node9 ${subcommand.split(' ')[0]}`));
    } else if (
      !isNode9CursorHookCommand(own.command) ||
      node9HookSubcommand(own.command) !== subcommand.split(' ')[0] ||
      needsRewrite(own.command!)
    ) {
      own.command = fullPathCommand(subcommand);
      changed = true;
      console.log(chalk.yellow(`  🔧 ${event} hook repaired → current node9`));
    }
    if (own.timeout !== CURSOR_HOOK_TIMEOUT_S) {
      own.timeout = CURSOR_HOOK_TIMEOUT_S;
      changed = true;
    }
    if ((own.failClosed === true) !== failClosed) {
      if (failClosed) own.failClosed = true;
      else delete own.failClosed;
      changed = true;
    }
    if (kept.length !== current.length) changed = true;
    hooks[event] = kept;
  }
  if (changed) writeJson(hooksPath, file);
  return changed;
}

/** Remove node9's entries from ~/.cursor/hooks.json; delete the file when
 *  nothing else is left in it. Returns whether anything was removed. */
export function unwireCursorHooks(homeDir: string = os.homedir()): boolean {
  const hooksPath = cursorHooksPath(homeDir);
  const file = readJson<CursorHooksFile>(hooksPath);
  if (!file?.hooks || typeof file.hooks !== 'object') return false;
  const hooks = file.hooks as Record<string, unknown>;
  let removed = false;
  for (const event of Object.keys(hooks)) {
    const entries = hooks[event];
    if (!Array.isArray(entries)) continue;
    const kept = entries.filter((e) => !(e && isNode9Hook((e as CursorHookEntry).command)));
    if (kept.length === entries.length) continue;
    removed = true;
    if (kept.length === 0) delete hooks[event];
    else hooks[event] = kept;
  }
  if (!removed) return false;
  const onlyVersionLeft =
    Object.keys(hooks).length === 0 &&
    Object.keys(file).every((k) => k === 'version' || k === 'hooks');
  if (onlyVersionLeft) {
    try {
      fs.unlinkSync(hooksPath);
      return true;
    } catch {
      /* fall through: write what is left */
    }
  }
  writeJson(hooksPath, file);
  return true;
}

export async function setupCursor(): Promise<void> {
  seedMcpPinsIfMissing(); // #179
  const homeDir = os.homedir();
  const mcpPath = path.join(homeDir, '.cursor', 'mcp.json');

  const mcpConfig = readJsonToChange<CursorMcpConfig>(mcpPath) ?? {};
  const servers = mcpConfig.mcpServers ?? {};

  let anythingChanged = false;

  // Native hooks (~/.cursor/hooks.json): every tool call, every prompt, and
  // the record of each call that ran. The MCP wrap below stays: it also
  // scans what a tool returns.
  const wired = wireCursorHooks(homeDir);
  if (wired === 'unreadable') {
    console.log(
      chalk.yellow(
        '  ⚠️  ~/.cursor/hooks.json could not be read as JSON, so node9 left it alone: no hook added.'
      )
    );
  } else if (wired) {
    anythingChanged = true;
  }

  // Add the node9 MCP server entry if not already present (pure addition — no prompt)
  // Also repair any wrap left behind with the invalid `mcp` subcommand. The
  // wrap loop below skips anything already commanded by node9, so without this
  // a broken wrap survives every upgrade with the user's own server dead. Like
  // the addition above there is nothing for the user to decide, so no prompt.
  const repairedMcpWraps = repairLegacyMcpWraps(
    servers as Record<string, { command?: string; args?: unknown }>
  );
  const addNode9McpServer = !hasNode9McpServer(servers);
  if (addNode9McpServer || repairedMcpWraps.length > 0) {
    if (addNode9McpServer) servers['node9'] = node9SelfEntry();
    mcpConfig.mcpServers = servers;
    writeJson(mcpPath, mcpConfig);
    if (addNode9McpServer) {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
    if (repairedMcpWraps.length > 0) {
      console.log(
        chalk.yellow(
          `  🔧 repaired ${repairedMcpWraps.length} MCP wrap(s) → node9 ${MCP_WRAP_SUBCOMMAND}`
        )
      );
    }
    anythingChanged = true;
  }

  // ── Modifications — show preview and ask ─────────────────────────
  const serversToWrap = mcpWrapCandidates(servers);

  if (serversToWrap.length > 0) {
    console.log(chalk.bold('The following existing entries will be modified:\n'));
    console.log(chalk.white(`  ${mcpPath}`));
    for (const { name, upstream } of serversToWrap) {
      console.log(
        chalk.gray(
          `    • ${name}: "${upstream}" → node9 ${MCP_WRAP_SUBCOMMAND} --upstream "${upstream}"`
        )
      );
    }
    console.log('');

    const proceed = await confirm({ message: 'Wrap these MCP servers?', default: true });
    if (proceed) {
      wrapMcpServers(
        servers,
        serversToWrap.map((w) => w.name)
      );
      mcpConfig.mcpServers = servers;
      writeJson(mcpPath, mcpConfig);
      console.log(chalk.green(`\n  ✅ ${serversToWrap.length} MCP server(s) wrapped`));
      anythingChanged = true;
    } else {
      settleWrap(
        mcpPath,
        serversToWrap.map((w) => w.name)
      );
      console.log(chalk.yellow('  Skipped MCP server wrapping.'));
    }
    console.log('');
  }

  // ── Summary ───────────────────────────────────────────────────────────────
  if (!anythingChanged) {
    console.log(chalk.blue('ℹ️  Node9 is already fully configured for Grok Build (Cursor).'));
    printDaemonTip();
    return;
  }

  console.log(chalk.green.bold('🛡️  Node9 is now protecting Grok Build (Cursor)!'));
  console.log(chalk.gray('    Restart Grok Build for changes to take effect.'));
  printDaemonTip();
}

// ── Codex ─────────────────────────────────────────────────────────────────────

interface CodexConfig {
  mcp_servers?: Record<string, McpServer>;
  features?: { hooks?: boolean };
  // Deprecated top-level alias for [features].hooks — still honored by Codex.
  codex_hooks?: boolean;
  [key: string]: unknown;
}

// Codex's hooks.json uses Claude-compatible event names but allows entries
// without a `matcher` (UserPromptSubmit has no tool to match on).
interface CodexHookMatcher {
  matcher?: string;
  hooks: HookEntry[];
}

interface CodexHooksFile {
  hooks?: {
    PreToolUse?: CodexHookMatcher[];
    PostToolUse?: CodexHookMatcher[];
    UserPromptSubmit?: CodexHookMatcher[];
    [key: string]: CodexHookMatcher[] | undefined;
  };
  [key: string]: unknown;
}

// Codex's hook tool names map to the agent's tool surface as of the
// openai/codex source referenced in #178:
//   Bash         — covers shell_command + exec_command
//   apply_patch  — covers Write / Edit via patch body DLP
//   mcp__*       — MCP tool gating (mirrors Claude Code)
const CODEX_PRE_TOOL_MATCHERS = ['^Bash$', '^apply_patch$', '^mcp__.*'];

// Codex's SessionStart payload has no turn_id (the Codex fingerprint), so the
// command names the agent. It carries the session notice only: UX, short timeout.
const CODEX_SESSION_START_SUBCOMMAND = 'check --agent codex';

/** Every command node9 writes into ~/.codex/hooks.json: the set `node9 init`
 *  asks Codex to trust (byte-identical commands only, see selectHooksToTrust). */
/**
 * A Codex hook command. Codex trusts a hook by its exact text, and node9's
 * trust step runs only from setup, so moving a working global-install hook
 * onto the shim could leave it untrusted and skipped. Codex keeps the bin
 * form; the PATH-node fix covers the other agents.
 */
function codexHookCommand(subcommand: string): string {
  return fullPathCommand(subcommand, process.platform, os.homedir(), { pinGlobalBin: false });
}

export function codexHookCommands(): string[] {
  return [
    codexHookCommand('check'),
    codexHookCommand('log'),
    codexHookCommand(CODEX_SESSION_START_SUBCOMMAND),
  ];
}

function readToml<T>(filePath: string): T | null {
  try {
    if (fs.existsSync(filePath)) {
      return parseToml(fs.readFileSync(filePath, 'utf-8')) as T;
    }
  } catch {
    // ignore corrupt or missing files (unattended: see readJson)
    refuseUnparseableInUnattended(filePath, 'TOML');
  }
  return null;
}

/** readJsonToChange, for a TOML file. */
function readTomlToChange<T>(filePath: string): T | null {
  return readConfigToChange<T>(filePath, 'TOML', (text) => parseToml(text));
}

function writeToml(filePath: string, data: unknown): void {
  backupBeforeUnattendedWrite(filePath);
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(filePath, stringifyToml(data as Record<string, unknown>));
}

export async function setupCodex(): Promise<void> {
  seedMcpPinsIfMissing(); // #179
  const homeDir = os.homedir();
  const configPath = path.join(homeDir, '.codex', 'config.toml');
  const hooksPath = path.join(homeDir, '.codex', 'hooks.json');

  const config = readTomlToChange<CodexConfig>(configPath) ?? {};
  const servers = config.mcp_servers ?? {};

  let anythingChanged = false;

  // ── Codex native hooks (~/.codex/hooks.json) ─────────────────────────────
  // Codex exposes PreToolUse / UserPromptSubmit / PostToolUse hooks with a
  // Claude-compatible payload shape. Wire the same `node9 check` / `node9 log`
  // shims used by setupClaudeCode so Bash + apply_patch + prompt-submit are
  // shield-evaluated, not just MCP traffic.
  const hooksFile = readJsonToChange<CodexHooksFile>(hooksPath) ?? {};
  if (!hooksFile.hooks) hooksFile.hooks = {};
  let hooksChanged = false;

  // PreToolUse — one matcher per Codex tool surface.
  if (!hooksFile.hooks.PreToolUse) hooksFile.hooks.PreToolUse = [];
  for (const matcher of CODEX_PRE_TOOL_MATCHERS) {
    const existing = hooksFile.hooks.PreToolUse.find((m) => m.matcher === matcher);
    if (!existing) {
      hooksFile.hooks.PreToolUse.push({
        matcher,
        hooks: [{ type: 'command', command: codexHookCommand('check'), timeout: 600 }],
      });
      hooksChanged = true;
    } else if (!existing.hooks.some((h) => isNode9Hook(h.command ?? ''))) {
      // The matcher exists but nothing under it is ours: another tool, or a
      // leftover, owns this tool surface. Keying the decision on "does a
      // matcher entry exist" instead of "is node9 present" let that case fall
      // through silently — setup then printed "hooks added" while the surface
      // stayed ungated, and doctor read the file as wired because the OTHER
      // matchers were node9. Dogfound on Codex/Windows 2026-09-22, where a
      // foreign ^Bash$ hook survived a full remove + add cycle.
      // Append rather than replace: Codex runs every hook under a matcher, so
      // the user's own command keeps working alongside ours.
      existing.hooks.push({ type: 'command', command: codexHookCommand('check'), timeout: 600 });
      hooksChanged = true;
    } else {
      // Self-heal stale absolute paths (mirrors setupClaudeCode behavior).
      for (const h of existing.hooks) {
        const cmd = h.command ?? '';
        if (isNode9Hook(cmd) && needsRewrite(cmd, process.platform, { pathNode: false })) {
          h.command = codexHookCommand('check');
          hooksChanged = true;
        }
      }
    }
  }

  // UserPromptSubmit — DLP guard on pasted prompts.
  if (!hooksFile.hooks.UserPromptSubmit) hooksFile.hooks.UserPromptSubmit = [];
  const hasPromptHook = hooksFile.hooks.UserPromptSubmit.some((m) =>
    m.hooks.some((h) => isNode9Hook(h.command))
  );
  if (!hasPromptHook) {
    hooksFile.hooks.UserPromptSubmit.push({
      hooks: [{ type: 'command', command: codexHookCommand('check'), timeout: 600 }],
    });
    hooksChanged = true;
  } else {
    for (const m of hooksFile.hooks.UserPromptSubmit) {
      for (const h of m.hooks) {
        const cmd = h.command ?? '';
        if (isNode9Hook(cmd) && needsRewrite(cmd, process.platform, { pathNode: false })) {
          h.command = codexHookCommand('check');
          hooksChanged = true;
        }
      }
    }
  }

  // PostToolUse — audit log.
  if (!hooksFile.hooks.PostToolUse) hooksFile.hooks.PostToolUse = [];
  const hasPostHook = hooksFile.hooks.PostToolUse.some((m) =>
    m.hooks.some((h) => isNode9Hook(h.command))
  );
  if (!hasPostHook) {
    hooksFile.hooks.PostToolUse.push({
      matcher: '.*',
      hooks: [{ type: 'command', command: codexHookCommand('log'), timeout: 600 }],
    });
    hooksChanged = true;
  } else {
    for (const m of hooksFile.hooks.PostToolUse) {
      for (const h of m.hooks) {
        const cmd = h.command ?? '';
        if (isNode9Hook(cmd) && needsRewrite(cmd, process.platform, { pathNode: false })) {
          h.command = codexHookCommand('log');
          hooksChanged = true;
        }
      }
    }
  }

  // SessionStart — the session notice ("node9 is on", at which level).
  if (!hooksFile.hooks.SessionStart) hooksFile.hooks.SessionStart = [];
  const hasStartHook = hooksFile.hooks.SessionStart.some((m) =>
    m.hooks.some((h) => isNode9Hook(h.command))
  );
  if (!hasStartHook) {
    hooksFile.hooks.SessionStart.push({
      hooks: [
        {
          type: 'command',
          command: codexHookCommand(CODEX_SESSION_START_SUBCOMMAND),
          timeout: 30,
        },
      ],
    });
    hooksChanged = true;
  } else {
    for (const m of hooksFile.hooks.SessionStart) {
      for (const h of m.hooks) {
        const cmd = h.command ?? '';
        if (isNode9Hook(cmd) && needsRewrite(cmd, process.platform, { pathNode: false })) {
          h.command = codexHookCommand(CODEX_SESSION_START_SUBCOMMAND);
          hooksChanged = true;
        }
      }
    }
  }

  if (hooksChanged) {
    writeJson(hooksPath, hooksFile);
    console.log(chalk.green('  ✅ Codex hooks added         → node9 check / node9 log'));
    anythingChanged = true;
  }

  // Hooks are present in the file whether we just wrote them or they were
  // already there — drives the re-run UX so the trust hint isn't gated on
  // anythingChanged.
  const hooksInstalled = (hooksFile.hooks?.PreToolUse?.length ?? 0) > 0;

  // Add the node9 MCP server entry if not already present (pure addition — no prompt)
  // Also repair any wrap left behind with the invalid `mcp` subcommand. The
  // wrap loop below skips anything already commanded by node9, so without this
  // a broken wrap survives every upgrade with the user's own server dead. Like
  // the addition above there is nothing for the user to decide, so no prompt.
  //
  // Unattended (the daemon adding node9 by itself, node9-proxy#522 phase 4):
  // config.toml is not written at all. writeToml rewrites the whole file and
  // drops the user's comments, which is why the daemon's MCP reconciler never
  // rewrites TOML either. The hooks above are what check Codex's shell, patch
  // and prompt; its MCP servers wait for a person to run `node9 agents add codex`.
  const tomlAllowed = !isUnattended();
  const repairedMcpWraps = tomlAllowed
    ? repairLegacyMcpWraps(servers as Record<string, { command?: string; args?: unknown }>)
    : [];
  const addNode9McpServer = tomlAllowed && !hasNode9McpServer(servers);
  if (addNode9McpServer || repairedMcpWraps.length > 0) {
    if (addNode9McpServer) servers['node9'] = node9SelfEntry();
    config.mcp_servers = servers;
    writeToml(configPath, config);
    if (addNode9McpServer) {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
    if (repairedMcpWraps.length > 0) {
      console.log(
        chalk.yellow(
          `  🔧 repaired ${repairedMcpWraps.length} MCP wrap(s) → node9 ${MCP_WRAP_SUBCOMMAND}`
        )
      );
    }
    anythingChanged = true;
  }

  // ── Modifications — show preview and ask ─────────────────────────
  const serversToWrap: Array<{ name: string; upstream: string }> = [];
  const appManaged: string[] = [];
  for (const candidate of tomlAllowed ? mcpWrapCandidates(servers) : []) {
    // Entries the Codex app owns are not ours to wrap — see
    // isCodexAppManagedServer. Skipping them is the fix for a wrap that broke
    // the app's own tooling and never stuck.
    if (isCodexAppManagedServer(candidate.name, servers[candidate.name])) {
      appManaged.push(candidate.name);
      continue;
    }
    serversToWrap.push(candidate);
  }

  if (appManaged.length > 0) {
    console.log(
      chalk.gray(`  ℹ️  Managed by the Codex app — not wrapped: ${appManaged.join(', ')}`)
    );
  }

  if (serversToWrap.length > 0) {
    console.log(chalk.bold('The following existing entries will be modified:\n'));
    console.log(chalk.white(`  ${configPath}`));
    for (const { name, upstream } of serversToWrap) {
      console.log(
        chalk.gray(
          `    • ${name}: "${upstream}" → node9 ${MCP_WRAP_SUBCOMMAND} --upstream "${upstream}"`
        )
      );
    }
    console.log('');

    const proceed = await confirm({ message: 'Wrap these MCP servers?', default: true });
    if (proceed) {
      wrapMcpServers(
        servers,
        serversToWrap.map((w) => w.name)
      );
      config.mcp_servers = servers;
      writeToml(configPath, config);
      console.log(chalk.green(`\n  ✅ ${serversToWrap.length} MCP server(s) wrapped`));
      anythingChanged = true;
    } else {
      settleWrap(
        configPath,
        serversToWrap.map((w) => w.name)
      );
      console.log(chalk.yellow('  Skipped MCP server wrapping.'));
    }
    console.log('');
  }

  // ── Summary ───────────────────────────────────────────────────────────────
  // Codex honors [features].hooks (and the deprecated top-level codex_hooks
  // alias). Default is true; only an explicit `false` disables the hook layer.
  // If it's been turned off, Node9's hooks.json sits dormant — surface that
  // loudly so the operator knows MCP-only is all they're getting.
  const hooksDisabled = config.features?.hooks === false || config.codex_hooks === false;
  if (hooksDisabled) {
    console.log(
      chalk.yellow(
        '  ⚠️  Codex hooks are disabled in ~/.codex/config.toml ([features].hooks = false).\n' +
          '     Re-enable hooks to activate Node9 shield evaluation on Bash, apply_patch,\n' +
          '     MCP tool calls, and prompt submissions. Until then, only MCP proxy wrapping\n' +
          '     is active.'
      )
    );
    console.log('');
  }

  // Trust reminder must surface whenever hooks are installed — both on the
  // first-run success path AND on re-runs that don't change anything,
  // because a user who never trusted hooks the first time still needs to.
  // Establish Codex trust for node9's own hooks, or say plainly that it did
  // not happen. Codex runs a hook only once it is trusted, trust is keyed to
  // the hook's content, and the desktop app offers no working way to grant it
  // (its Hooks page renders "No hooks found"). So node9 asks Codex's own
  // app-server to trust exactly the commands node9 wrote — never computing a
  // hash, never selecting by pattern — and re-verifies before claiming it.
  // See codex-app-server.ts and codex-auto-trust-design.md.
  //
  // This runs LAST: node9's own writeToml() calls above rewrite the whole of
  // config.toml, and the trust write must be the final one, done by Codex.
  // Any failure falls back to the manual instruction; init itself still
  // succeeds, because the hooks ARE installed and MCP/network protection is
  // already live — only shell gating waits on trust.
  const ensureCodexTrust = async (): Promise<void> => {
    // When Codex agrees it records the trust in config.toml itself. Unattended,
    // that file is kept as it was first, like any file node9 writes.
    backupBeforeUnattendedWrite(configPath);
    const outcome = await establishCodexTrust(codexHookCommands());
    if (outcome.ok) {
      console.log(chalk.green('  ✅ Trusted with Codex'));
      return;
    }
    if (process.env.NODE9_DEBUG === '1') {
      console.error(chalk.gray(`  [codex trust] ${outcome.reason}`));
    }
    console.log(chalk.yellow('  ⚠️  Could not establish trust with Codex automatically.'));
    console.log(chalk.yellow(codexTrustInstruction()));
  };

  if (!anythingChanged && serversToWrap.length === 0) {
    if (hooksInstalled) {
      console.log(chalk.blue('ℹ️  Codex hooks already installed.'));
      // Re-running init must repair an untrusted install, so this path tries
      // too. When everything is already trusted it writes nothing.
      await ensureCodexTrust();
    } else {
      console.log(
        chalk.blue(
          'ℹ️  No MCP servers found to wrap. Add MCP servers to ~/.codex/config.toml and re-run.'
        )
      );
    }
    printDaemonTip();
    return;
  }

  if (anythingChanged) {
    console.log(chalk.green.bold('🛡️  Node9 hooks installed for Codex.'));
    await ensureCodexTrust();
    console.log(chalk.gray('    Restart Codex for changes to take effect.'));
    printDaemonTip();
  }
}

export function teardownCodex(): void {
  const homeDir = os.homedir();
  const configPath = path.join(homeDir, '.codex', 'config.toml');
  const hooksPath = path.join(homeDir, '.codex', 'hooks.json');

  // Remove Node9 hook entries from ~/.codex/hooks.json (parallel to teardownClaude).
  const hooksFile = readJson<CodexHooksFile>(hooksPath);
  if (hooksFile?.hooks) {
    let hooksChanged = false;
    for (const event of ['PreToolUse', 'PostToolUse', 'UserPromptSubmit', 'SessionStart']) {
      const before = hooksFile.hooks[event]?.length ?? 0;
      hooksFile.hooks[event] = hooksFile.hooks[event]?.filter(
        (m) => !m.hooks.some((h) => isNode9Hook(h.command))
      );
      if ((hooksFile.hooks[event]?.length ?? 0) < before) hooksChanged = true;
      if (hooksFile.hooks[event]?.length === 0) delete hooksFile.hooks[event];
    }
    if (hooksChanged) {
      writeJson(hooksPath, hooksFile);
      console.log(chalk.green('  ✅ Removed Node9 hooks from ~/.codex/hooks.json'));
    }
  }

  const config = readToml<CodexConfig>(configPath);
  if (!config?.mcp_servers) {
    console.log(chalk.blue('  ℹ️  ~/.codex/config.toml not found — nothing to remove'));
    return;
  }

  let changed = false;

  // Remove the node9 MCP server entry added by setup
  if (removeNode9McpServer(config.mcp_servers)) {
    changed = true;
    console.log(chalk.green('  ✅ Removed node9 MCP server entry from ~/.codex/config.toml'));
  }

  const unwrapped = unwrapMcpServers(config.mcp_servers);
  if (unwrapped.unwrapped.length > 0) changed = true;
  printUnreadableWraps(unwrapped.unreadable, '~/.codex/config.toml');

  if (changed) {
    writeToml(configPath, config);
    console.log(chalk.green('  ✅ Unwrapped MCP servers in ~/.codex/config.toml'));
  } else {
    console.log(chalk.blue('  ℹ️  No Node9-wrapped MCP servers found in ~/.codex/config.toml'));
  }
}

// ── HUD (Claude Code statusLine) ─────────────────────────────────────────────

export function setupHud(): void {
  const homeDir = os.homedir();
  const hooksPath = path.join(homeDir, '.claude', 'settings.json');

  const settings = readJsonToChange<ClaudeSettings>(hooksPath) ?? {};

  const hudCommand = fullPathCommand('hud');
  // Claude Code expects statusLine as { command: string }, not a bare string.
  const statusLineObj = { type: 'command', command: hudCommand };
  const existing = settings.statusLine as { type?: string; command?: string } | string | undefined;
  const existingCommand = typeof existing === 'object' ? existing?.command : existing;

  if (existingCommand === hudCommand) {
    console.log(chalk.blue('ℹ️  node9 HUD is already configured in ~/.claude/settings.json'));
    console.log(chalk.gray('   Restart Claude Code to activate.'));
    return;
  }

  // Never overwrite a statusLine the user set themselves (e.g. ccstatusline).
  // Only set node9's HUD when the slot is empty or already a node9 HUD (stale
  // path → self-heal). Otherwise leave it and tell the user how to opt in.
  if (existing && existingCommand !== hudCommand && !isNode9StatusLine(existingCommand)) {
    console.log(
      chalk.yellow(
        `  ⚠️  statusLine is already set to: "${existingCommand}"\n` +
          `     Leaving it as-is — node9 won't overwrite a statusLine you configured.\n` +
          `     Remove it from ~/.claude/settings.json first if you want the node9 HUD.`
      )
    );
    return;
  }

  settings.statusLine = statusLineObj as unknown as string;
  writeJson(hooksPath, settings);

  console.log(chalk.green.bold('✅ node9 HUD added to Claude Code statusline'));
  console.log(chalk.gray('   Settings: ~/.claude/settings.json'));
  console.log(chalk.gray('   Restart Claude Code to activate.'));
}

export function teardownHud(): void {
  const homeDir = os.homedir();
  const hooksPath = path.join(homeDir, '.claude', 'settings.json');

  const settings = readJson<ClaudeSettings>(hooksPath);
  if (!settings) {
    console.log(chalk.blue('  ℹ️  ~/.claude/settings.json not found — nothing to remove'));
    return;
  }

  const existing = settings.statusLine as { command?: string } | string | undefined;
  const existingCommand = typeof existing === 'object' ? existing?.command : existing;
  if (!isNode9StatusLine(existingCommand)) {
    console.log(chalk.blue('  ℹ️  node9 HUD not found in ~/.claude/settings.json'));
    return;
  }

  delete settings.statusLine;
  writeJson(hooksPath, settings);
  console.log(chalk.green('  ✅ node9 HUD removed from ~/.claude/settings.json'));
  console.log(chalk.gray('   Restart Claude Code for changes to take effect.'));
}

// ── Windsurf ──────────────────────────────────────────────────────────────────
// Config: ~/.codeium/windsurf/mcp_config.json
// Format: { mcpServers: { name: { command, args } } }
// Note: Windsurf does not yet support pre-execution hooks — MCP proxy only.

interface WindsurfMcpConfig {
  mcpServers?: Record<string, McpServer>;
  [key: string]: unknown;
}

/**
 * The closing lines of an MCP-only setup (Windsurf, Claude Desktop). The app
 * runs no commands of its own, so node9 checks only its MCP servers, and
 * "protecting" is said only when every server it has runs through node9. A
 * server the user declined to wrap is named also when nothing was written
 * this run (node9-proxy#534).
 */
function printMcpOnlyOutcome(
  app: string,
  servers: Record<string, McpServer>,
  changed: boolean
): void {
  let checked = 0;
  let remote = 0;
  let unwrapped = 0;
  for (const server of Object.values(servers)) {
    const state = classifyMcp(server);
    if (state === 'gatewayed') checked++;
    else if (state === 'remote') remote++;
    else if (state === 'ungoverned') unwrapped++;
  }
  if (unwrapped > 0) {
    console.log(
      chalk.yellow(
        `  ⚠️  ${unwrapped} MCP server(s) in ${app} still run without node9.\n` +
          '     Run this command again to wrap them.'
      )
    );
  }
  if (remote > 0) {
    // A server reached over a URL is not started by the app, so node9 cannot
    // stand in front of it.
    console.log(
      chalk.yellow(
        `  ⚠️  ${remote} remote MCP server(s) in ${app} are reached over the network; node9 does not check their calls.`
      )
    );
  }
  if (!changed) {
    if (unwrapped === 0) {
      console.log(chalk.blue(`ℹ️  Node9 is already fully configured for ${app}.`));
      printDaemonTip();
    }
    return;
  }
  if (checked > 0 && unwrapped === 0 && remote === 0) {
    console.log(chalk.green.bold(`🛡️  Node9 is now protecting ${app} via MCP proxy!`));
  } else if (checked > 0) {
    console.log(chalk.green.bold(`🛡️  Node9 now checks ${checked} MCP server(s) in ${app}.`));
  } else {
    console.log(chalk.green.bold(`✅ node9 tools are now available in ${app}.`));
    if (unwrapped === 0 && remote === 0) {
      console.log(
        chalk.gray(
          `    ${app} has no MCP servers of its own, so there is nothing for node9 to check yet.`
        )
      );
    }
  }
  console.log(chalk.gray(`    Restart ${app} for changes to take effect.`));
  printDaemonTip();
}

export async function setupWindsurf(): Promise<void> {
  seedMcpPinsIfMissing(); // #179
  const homeDir = os.homedir();
  const mcpPath = path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json');

  const mcpConfig = readJsonToChange<WindsurfMcpConfig>(mcpPath) ?? {};
  const servers = mcpConfig.mcpServers ?? {};

  let anythingChanged = false;

  // Also repair any wrap left behind with the invalid `mcp` subcommand. The
  // wrap loop below skips anything already commanded by node9, so without this
  // a broken wrap survives every upgrade with the user's own server dead. Like
  // the addition above there is nothing for the user to decide, so no prompt.
  const repairedMcpWraps = repairLegacyMcpWraps(
    servers as Record<string, { command?: string; args?: unknown }>
  );
  const addNode9McpServer = !hasNode9McpServer(servers);
  if (addNode9McpServer || repairedMcpWraps.length > 0) {
    if (addNode9McpServer) servers['node9'] = node9SelfEntry();
    mcpConfig.mcpServers = servers;
    writeJson(mcpPath, mcpConfig);
    if (addNode9McpServer) {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
    if (repairedMcpWraps.length > 0) {
      console.log(
        chalk.yellow(
          `  🔧 repaired ${repairedMcpWraps.length} MCP wrap(s) → node9 ${MCP_WRAP_SUBCOMMAND}`
        )
      );
    }
    anythingChanged = true;
  }

  // Wrap existing non-node9 MCP servers
  const serversToWrap = mcpWrapCandidates(servers);

  if (serversToWrap.length > 0) {
    console.log(chalk.bold('The following existing entries will be modified:\n'));
    console.log(chalk.white(`  ${mcpPath}`));
    for (const { name, upstream } of serversToWrap) {
      console.log(
        chalk.gray(
          `    • ${name}: "${upstream}" → node9 ${MCP_WRAP_SUBCOMMAND} --upstream "${upstream}"`
        )
      );
    }
    console.log('');
    const proceed = await confirm({ message: 'Wrap these MCP servers?', default: true });
    if (proceed) {
      wrapMcpServers(
        servers,
        serversToWrap.map((w) => w.name)
      );
      mcpConfig.mcpServers = servers;
      writeJson(mcpPath, mcpConfig);
      console.log(chalk.green(`\n  ✅ ${serversToWrap.length} MCP server(s) wrapped`));
      anythingChanged = true;
    } else {
      settleWrap(
        mcpPath,
        serversToWrap.map((w) => w.name)
      );
      console.log(chalk.yellow('  Skipped MCP server wrapping.'));
    }
    console.log('');
  }

  console.log(
    chalk.yellow(
      '  ⚠️  Note: Windsurf does not yet support native pre-execution hooks.\n' +
        '     MCP proxy wrapping is the only supported protection mode for Windsurf.'
    )
  );
  console.log('');

  printMcpOnlyOutcome('Windsurf', servers, anythingChanged);
}

export function teardownWindsurf(): void {
  const homeDir = os.homedir();
  const mcpPath = path.join(homeDir, '.codeium', 'windsurf', 'mcp_config.json');

  const mcpConfig = readJson<WindsurfMcpConfig>(mcpPath);
  if (!mcpConfig?.mcpServers) {
    console.log(
      chalk.blue('  ℹ️  ~/.codeium/windsurf/mcp_config.json not found — nothing to remove')
    );
    return;
  }

  let changed = false;
  if (removeNode9McpServer(mcpConfig.mcpServers)) {
    changed = true;
    console.log(
      chalk.green('  ✅ Removed node9 MCP server entry from ~/.codeium/windsurf/mcp_config.json')
    );
  }

  const unwrapped = unwrapMcpServers(mcpConfig.mcpServers);
  if (unwrapped.unwrapped.length > 0) changed = true;
  printUnreadableWraps(unwrapped.unreadable, '~/.codeium/windsurf/mcp_config.json');

  if (changed) {
    writeJson(mcpPath, mcpConfig);
    console.log(chalk.green('  ✅ Unwrapped MCP servers in ~/.codeium/windsurf/mcp_config.json'));
  } else {
    console.log(
      chalk.blue('  ℹ️  No Node9-wrapped MCP servers found in ~/.codeium/windsurf/mcp_config.json')
    );
  }
}

// ── VSCode (GitHub Copilot) ───────────────────────────────────────────────────
// Config: ~/.vscode/mcp.json  (VS Code 1.99+, requires GitHub Copilot extension)
// Format: { servers: { name: { type: "stdio", command, args } } }
// Hooks: VS Code's Copilot agent runs ~/.copilot/hooks (wireCopilotHooks), so
// every agent tool call reaches node9; the MCP servers are wrapped as well.

interface VSCodeMcpServer {
  type?: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
}

interface VSCodeMcpConfig {
  servers?: Record<string, VSCodeMcpServer>;
  [key: string]: unknown;
}

export async function setupVSCode(): Promise<void> {
  seedMcpPinsIfMissing(); // #179
  const homeDir = os.homedir();
  const mcpPath = path.join(homeDir, '.vscode', 'mcp.json');

  const mcpConfig = readJsonToChange<VSCodeMcpConfig>(mcpPath) ?? {};
  const servers = mcpConfig.servers ?? {};

  // VS Code's Copilot agent runs the hooks in ~/.copilot/hooks: every tool
  // call reaches node9, not only the MCP ones.
  let anythingChanged = wireCopilotHooks(homeDir);

  // Also repair any wrap left behind with the invalid `mcp` subcommand. VS Code
  // keeps its own entry shape and its own presence check, which is why this
  // block is spelled separately from the seven above — but the defect and the
  // reasoning are identical: the wrap loop below skips anything already
  // commanded by node9, so a broken wrap would survive every upgrade.
  const repairedMcpWraps = repairLegacyMcpWraps(
    servers as unknown as Record<string, { command?: string; args?: unknown }>
  );
  const addNode9McpServer = !hasNode9McpServer(servers);
  if (addNode9McpServer || repairedMcpWraps.length > 0) {
    if (addNode9McpServer) {
      servers['node9'] = { type: 'stdio', ...node9SelfEntry() };
    }
    mcpConfig.servers = servers;
    writeJson(mcpPath, mcpConfig);
    if (addNode9McpServer) {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
    if (repairedMcpWraps.length > 0) {
      console.log(
        chalk.yellow(
          `  🔧 repaired ${repairedMcpWraps.length} MCP wrap(s) → node9 ${MCP_WRAP_SUBCOMMAND}`
        )
      );
    }
    anythingChanged = true;
  }

  // Wrap existing non-node9 MCP servers
  const serversToWrap = mcpWrapCandidates(servers);

  if (serversToWrap.length > 0) {
    console.log(chalk.bold('The following existing entries will be modified:\n'));
    console.log(chalk.white(`  ${mcpPath}`));
    for (const { name, upstream } of serversToWrap) {
      console.log(
        chalk.gray(
          `    • ${name}: "${upstream}" → node9 ${MCP_WRAP_SUBCOMMAND} --upstream "${upstream}"`
        )
      );
    }
    console.log('');
    const proceed = await confirm({ message: 'Wrap these MCP servers?', default: true });
    if (proceed) {
      wrapMcpServers(
        servers,
        serversToWrap.map((w) => w.name),
        { type: 'stdio' }
      );
      mcpConfig.servers = servers;
      writeJson(mcpPath, mcpConfig);
      console.log(chalk.green(`\n  ✅ ${serversToWrap.length} MCP server(s) wrapped`));
      anythingChanged = true;
    } else {
      settleWrap(
        mcpPath,
        serversToWrap.map((w) => w.name)
      );
      console.log(chalk.yellow('  Skipped MCP server wrapping.'));
    }
    console.log('');
  }

  console.log(
    chalk.yellow(
      '  ⚠️  Note: node9 checks the GitHub Copilot agent in VS Code (agent hooks, VS Code 1.139+).\n' +
        '     Other AI extensions in VS Code are not covered by these hooks.'
    )
  );
  console.log('');

  if (!anythingChanged && serversToWrap.length === 0) {
    console.log(chalk.blue('ℹ️  Node9 is already fully configured for VSCode.'));
    printDaemonTip();
    return;
  }

  if (anythingChanged) {
    console.log(
      chalk.green.bold(
        "🛡️  Node9 is now protecting VS Code's Copilot agent: every tool call is checked."
      )
    );
    console.log(chalk.gray('    Restart VSCode for changes to take effect.'));
    printDaemonTip();
  }
}

export function teardownVSCode(): void {
  const homeDir = os.homedir();
  const mcpPath = path.join(homeDir, '.vscode', 'mcp.json');

  const mcpConfig = readJson<VSCodeMcpConfig>(mcpPath);
  if (!mcpConfig?.servers) {
    console.log(chalk.blue('  ℹ️  ~/.vscode/mcp.json not found — nothing to remove'));
    return;
  }

  let changed = false;

  if (removeNode9McpServer(mcpConfig.servers)) {
    changed = true;
    console.log(chalk.green('  ✅ Removed node9 MCP server entry from ~/.vscode/mcp.json'));
  }

  const unwrapped = unwrapMcpServers(mcpConfig.servers, { type: 'stdio' });
  if (unwrapped.unwrapped.length > 0) changed = true;
  printUnreadableWraps(unwrapped.unreadable, '~/.vscode/mcp.json');

  if (changed) {
    writeJson(mcpPath, mcpConfig);
    console.log(chalk.green('  ✅ Unwrapped MCP servers in ~/.vscode/mcp.json'));
  } else {
    console.log(chalk.blue('  ℹ️  No Node9-wrapped MCP servers found in ~/.vscode/mcp.json'));
  }
}

// ── Claude Desktop ────────────────────────────────────────────────────────────
// Config: ~/Library/Application Support/Claude/claude_desktop_config.json (macOS)
//         ~/.config/Claude/claude_desktop_config.json (Linux)
// Format: { mcpServers: { name: { command, args } } }
// Note: Claude Desktop does not support pre-execution hooks — MCP proxy only.

export async function setupClaudeDesktop(): Promise<void> {
  seedMcpPinsIfMissing(); // #179
  const configPath = claudeDesktopConfigPath();
  if (!configPath) {
    console.log(chalk.yellow('  ⚠️  Claude Desktop is not supported on this platform.'));
    return;
  }

  const config = readJsonToChange<ClaudeConfig>(configPath) ?? {};
  const servers = config.mcpServers ?? {};

  let anythingChanged = false;

  // Also repair any wrap left behind with the invalid `mcp` subcommand. The
  // wrap loop below skips anything already commanded by node9, so without this
  // a broken wrap survives every upgrade with the user's own server dead. Like
  // the addition above there is nothing for the user to decide, so no prompt.
  const repairedMcpWraps = repairLegacyMcpWraps(
    servers as Record<string, { command?: string; args?: unknown }>
  );
  const addNode9McpServer = !hasNode9McpServer(servers);
  if (addNode9McpServer || repairedMcpWraps.length > 0) {
    if (addNode9McpServer) servers['node9'] = node9SelfEntry();
    config.mcpServers = servers;
    writeJson(configPath, config);
    if (addNode9McpServer) {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
    if (repairedMcpWraps.length > 0) {
      console.log(
        chalk.yellow(
          `  🔧 repaired ${repairedMcpWraps.length} MCP wrap(s) → node9 ${MCP_WRAP_SUBCOMMAND}`
        )
      );
    }
    anythingChanged = true;
  }

  const serversToWrap = mcpWrapCandidates(servers);

  if (serversToWrap.length > 0) {
    console.log(chalk.bold('The following existing entries will be modified:\n'));
    console.log(chalk.white(`  ${configPath}`));
    for (const { name, upstream } of serversToWrap) {
      console.log(
        chalk.gray(
          `    • ${name}: "${upstream}" → node9 ${MCP_WRAP_SUBCOMMAND} --upstream "${upstream}"`
        )
      );
    }
    console.log('');
    const proceed = await confirm({ message: 'Wrap these MCP servers?', default: true });
    if (proceed) {
      wrapMcpServers(
        servers,
        serversToWrap.map((w) => w.name)
      );
      config.mcpServers = servers;
      writeJson(configPath, config);
      console.log(chalk.green(`\n  ✅ ${serversToWrap.length} MCP server(s) wrapped`));
      anythingChanged = true;
    } else {
      settleWrap(
        configPath,
        serversToWrap.map((w) => w.name)
      );
      console.log(chalk.yellow('  Skipped MCP server wrapping.'));
    }
    console.log('');
  }

  console.log(
    chalk.yellow(
      '  ⚠️  Note: Claude Desktop does not support pre-execution hooks.\n' +
        '     MCP proxy wrapping is the only supported protection mode.'
    )
  );
  console.log('');

  printMcpOnlyOutcome('Claude Desktop', servers, anythingChanged);
}

export function teardownClaudeDesktop(): void {
  const configPath = claudeDesktopConfigPath();
  if (!configPath) {
    console.log(chalk.yellow('  ⚠️  Claude Desktop is not supported on this platform.'));
    return;
  }

  const config = readJson<ClaudeConfig>(configPath);
  if (!config?.mcpServers) {
    console.log(chalk.blue('  ℹ️  Claude Desktop config not found — nothing to remove'));
    return;
  }

  let changed = false;

  if (removeNode9McpServer(config.mcpServers)) {
    changed = true;
    console.log(chalk.green(`  ✅ Removed node9 MCP server entry from ${configPath}`));
  }

  const unwrapped = unwrapMcpServers(config.mcpServers);
  if (unwrapped.unwrapped.length > 0) changed = true;
  printUnreadableWraps(unwrapped.unreadable, 'Claude Desktop config');

  if (changed) {
    writeJson(configPath, config);
    console.log(chalk.green('  ✅ Unwrapped MCP servers in Claude Desktop config'));
  } else {
    console.log(chalk.blue('  ℹ️  No Node9-wrapped MCP servers found in Claude Desktop config'));
  }
}

// ── Opencode (#186 part 1) ───────────────────────────────────────────────────
//
// Opencode integration shape (verified against
// /home/nadav/node9/opensources/opencode-dev):
//
//   - Config:  ~/.config/opencode/opencode.json
//              MCP servers under `mcp.<name>` with shape
//              { type: "local", command: string[], enabled?, timeout? }
//              (packages/opencode/src/config/mcp.ts).
//
//   - Plugins: ~/.config/opencode/plugins/*.js (or .ts)
//              Auto-discovered via Glob.scan("{plugin,plugins}/*.{ts,js}", …)
//              (packages/opencode/src/config/plugin.ts:29). Each plugin file
//              default-exports an object `{ id, server }`; `server` is an
//              async function that returns a Hooks object
//              (packages/opencode/src/plugin/shared.ts:272 readV1Plugin).
//
//   - Blocking: a hook handler throwing an Error propagates through the
//               plugin trigger (packages/opencode/src/plugin/index.ts:273)
//               and halts the tool call.
//
// We write the plugin file via renderOpencodeShim (separate module) and
// add an `mcp.node9` entry to opencode.json with the canonical local
// command. Plugins dir is NOT auto-created by Opencode (only `data /
// config / state / tmp / log / bin / repos` are — packages/core/src/global.ts:34),
// so setupOpencode must mkdir -p it itself.

interface OpencodeMcpEntry {
  type?: 'local' | 'remote';
  command?: string[];
  environment?: Record<string, string>;
  enabled?: boolean;
  timeout?: number;
  url?: string;
}

interface OpencodeConfig {
  mcp?: Record<string, OpencodeMcpEntry>;
  [key: string]: unknown;
}

/**
 * Reads the current node9 version from the installed package.json.
 * Embedded as a constant in the shim so subsequent `node9 init` runs
 * can self-heal mismatched shims. Also consumed by the init telemetry
 * payload (process.env.npm_package_version is undefined for global
 * installs — only npm-script invocations get it).
 */
export function node9Version(): string {
  try {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf-8')
    ) as { version?: string };
    return pkg.version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

const OPENCODE_PLUGIN_NAME = 'node9.js';

export async function setupOpencode(): Promise<void> {
  seedMcpPinsIfMissing(); // #179: distinguish never-installed from no-pins-yet
  const homeDir = os.homedir();
  const configDir = opencodeConfigDir(homeDir);
  const pluginsDir = path.join(configDir, 'plugins');
  const configPath = path.join(configDir, 'opencode.json');
  const pluginPath = path.join(pluginsDir, OPENCODE_PLUGIN_NAME);

  // Opencode's top-level await auto-creates ~/.config/opencode/ on first
  // run (packages/core/src/global.ts:34) but NOT the plugins/ subdir.
  // mkdir -p so subsequent writeFileSync doesn't fail with ENOENT on
  // users who installed Opencode but never launched it.
  try {
    fs.mkdirSync(pluginsDir, { recursive: true });
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== 'EEXIST') {
      console.log(chalk.yellow(`  ⚠️  Could not create ${pluginsDir}: ${code ?? String(err)}`));
      return;
    }
  }

  const shimContent = renderOpencodeShim({
    node9Argv: node9Argv('hook'),
    version: node9Version(),
  });

  // Write the shim file. Self-heal: if the on-disk content differs from
  // what we'd write right now (different version, hand-edits, etc.),
  // overwrite. The file lives in a directory we own — users are
  // expected to keep their custom plugins elsewhere.
  let pluginChanged = false;
  const existingShim = (() => {
    try {
      return fs.readFileSync(pluginPath, 'utf-8');
    } catch {
      return null;
    }
  })();
  if (existingShim !== shimContent) {
    backupBeforeUnattendedWrite(pluginPath);
    fs.writeFileSync(pluginPath, shimContent);
    pluginChanged = true;
    if (existingShim) {
      console.log(chalk.yellow('  🔧 Opencode plugin shim updated to current version'));
    } else {
      console.log(
        chalk.green(
          '  ✅ Opencode plugin installed → pre/post tool hooks + prompt check (OpenCode 1.x and 2.x)'
        )
      );
    }
  }

  // Read/update opencode.json. We use the same JSON file Opencode itself
  // ships with; comments-preserving .jsonc support is out of scope for
  // this first cut — Opencode merges .json + .jsonc at load time, so a
  // user with a .jsonc keeps it untouched and our .json sits alongside.
  const config = readJsonToChange<OpencodeConfig>(configPath) ?? {};
  const mcp = config.mcp ?? {};
  let configChanged = false;

  // Build the canonical mcp.node9 entry. command[] is [...argv, 'mcp-server'].
  // POSIX: the launcher, like every other agent's entry. Windows keeps
  // node + cli.js, which starts there today.
  const node9Launch = process.platform === 'win32' ? node9Argv('hook') : mcpLauncherArgv();
  const desiredCommand = [...node9Launch, 'mcp-server'];
  const desiredEntry: OpencodeMcpEntry = {
    type: 'local',
    command: desiredCommand,
    enabled: true,
  };

  const existing = mcp['node9'];
  const entryMatches =
    existing &&
    existing.type === 'local' &&
    Array.isArray(existing.command) &&
    existing.command.length === desiredCommand.length &&
    existing.command.every((c, i) => c === desiredCommand[i]) &&
    existing.enabled !== false;
  if (!entryMatches) {
    mcp['node9'] = desiredEntry;
    config.mcp = mcp;
    configChanged = true;
    if (existing) {
      console.log(chalk.yellow('  🔧 Opencode MCP entry updated (node9)'));
    } else {
      console.log(chalk.green('  ✅ node9 MCP server added   → node9 mcp-server'));
    }
  }

  // Wrap any existing third-party local MCP servers (matches the prompt
  // flow used by setupClaude / setupGemini / setupCursor / setupCodex).
  // Out of scope for this first cut — wiring MCP wrapping for Opencode
  // requires the same UX flow we'd need for Pi anyway, so it can land
  // alongside Pi support in PR2 if needed. For now, node9 is added; any
  // existing MCP servers are left as-is.
  // TODO(#186 PR2): MCP-wrap third-party Opencode MCP servers.

  if (configChanged) writeJson(configPath, config);

  if (pluginChanged || configChanged) {
    console.log(chalk.green.bold('🛡️  Node9 is now protecting Opencode!'));
    console.log(chalk.gray('    Restart Opencode for changes to take effect.'));
    printDaemonTip();
  } else {
    console.log(chalk.blue('  ℹ️  Node9 is already fully configured for Opencode.'));
  }
}

export function teardownOpencode(): void {
  const homeDir = os.homedir();
  const configDir = opencodeConfigDir(homeDir);
  const pluginsDir = path.join(configDir, 'plugins');
  const configPath = path.join(configDir, 'opencode.json');
  const pluginPath = path.join(pluginsDir, OPENCODE_PLUGIN_NAME);

  // 1. Remove the plugin shim if it's ours. We don't try to detect
  // hand-edited shims via content sniffing; the file lives in a
  // node9-owned filename (node9.js) and `node9 teardown` is an
  // explicit user action.
  try {
    if (fs.existsSync(pluginPath)) {
      fs.unlinkSync(pluginPath);
      console.log(chalk.green('  ✅ Removed node9 plugin from ~/.config/opencode/plugins/'));
    }
  } catch (err) {
    console.log(chalk.yellow(`  ⚠️  Could not remove ${pluginPath}: ${String(err)}`));
  }

  // 2. Remove mcp.node9 from opencode.json (and unwrap any node9-
  // wrapped third-party MCP servers — same shape as the other teardowns).
  const config = readJson<OpencodeConfig>(configPath);
  if (!config) {
    console.log(chalk.blue('  ℹ️  ~/.config/opencode/opencode.json not found — nothing to remove'));
    return;
  }
  const mcp = config.mcp ?? {};
  let changed = false;

  if (mcp['node9']) {
    delete mcp['node9'];
    changed = true;
    console.log(
      chalk.green('  ✅ Removed node9 MCP server entry from ~/.config/opencode/opencode.json')
    );
  }

  if (changed) {
    config.mcp = mcp;
    writeJson(configPath, config);
  } else {
    console.log(chalk.blue('  ℹ️  No node9 entries found in ~/.config/opencode/opencode.json'));
  }
}

// ── setupPi (doc/roadmap/pi-integration.md) ──────────────────────────────────
//
// Pi (https://pi.dev) is an extensible coding-agent harness. We wire
// protection via a single extension file dropped into
// ~/.pi/agent/extensions/node9.js — pi's loader auto-discovers files in
// that directory at startup (verified against opensources/pi-main/packages/
// coding-agent/src/core/extensions/loader.ts:594-600).
//
// Pi has NO MCP client (greppling opensources/pi-main turns up only the
// agent's own MCP-unrelated infra), so unlike setupOpencode, there's no
// JSON config file to update — only the extension shim.

const PI_EXTENSION_NAME = 'node9.js';

export async function setupPi(): Promise<void> {
  seedMcpPinsIfMissing(); // #179: distinguish never-installed from no-pins-yet
  const homeDir = os.homedir();
  const extensionsDir = path.join(homeDir, '.pi', 'agent', 'extensions');
  const extensionPath = path.join(extensionsDir, PI_EXTENSION_NAME);

  // ~/.pi/agent/extensions/ may not exist on a fresh pi install, or on
  // a Bun-compiled-binary install where ~/.pi/agent/ itself is created
  // lazily on first launch. mkdir -p so the subsequent writeFileSync
  // doesn't fail with ENOENT (design R6, mirrors the opencode pattern).
  // recursive:true never throws EEXIST — only real fs failures (EACCES,
  // ENOSPC, EROFS) reach the catch.
  try {
    fs.mkdirSync(extensionsDir, { recursive: true });
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code;
    console.log(chalk.yellow(`  ⚠️  Could not create ${extensionsDir}: ${code ?? String(err)}`));
    return;
  }

  const shimContent = renderPiShim({
    node9Argv: node9Argv('hook'),
    version: node9Version(),
  });

  // Write the shim file. Self-heal: if the on-disk content differs from
  // what we'd write right now (different version, hand-edits, etc.),
  // overwrite. The file lives in a directory we own; users keep their
  // custom extensions in adjacent files (we don't touch foo.js / bar.ts).
  const existingShim = (() => {
    try {
      return fs.readFileSync(extensionPath, 'utf-8');
    } catch {
      return null;
    }
  })();

  if (existingShim === shimContent) {
    console.log(chalk.blue('  ℹ️  Node9 is already fully configured for Pi.'));
    return;
  }

  backupBeforeUnattendedWrite(extensionPath);
  fs.writeFileSync(extensionPath, shimContent);
  if (existingShim) {
    console.log(chalk.yellow('  🔧 Pi extension shim updated to current version'));
  } else {
    console.log(
      chalk.green('  ✅ Pi extension installed → tool_call / tool_result / input / user_bash')
    );
  }
  console.log(chalk.green.bold('🛡️  Node9 is now protecting Pi!'));
  console.log(chalk.gray('    Restart Pi for changes to take effect.'));
  printDaemonTip();
}

export function teardownPi(): void {
  const homeDir = os.homedir();
  const extensionPath = path.join(homeDir, '.pi', 'agent', 'extensions', PI_EXTENSION_NAME);

  // We only remove the node9-owned file. Users' other extensions in
  // ~/.pi/agent/extensions/ are left alone — we don't scan content,
  // we just delete by the known filename we wrote.
  try {
    if (fs.existsSync(extensionPath)) {
      fs.unlinkSync(extensionPath);
      console.log(chalk.green('  ✅ Removed node9 extension from ~/.pi/agent/extensions/'));
    } else {
      console.log(chalk.blue('  ℹ️  No Pi extension installed — nothing to remove'));
    }
  } catch (err) {
    console.log(chalk.yellow(`  ⚠️  Could not remove ${extensionPath}: ${String(err)}`));
  }
}

// ── Hermes Agent (https://github.com/NousResearch/hermes-agent) ─────────────
//
// Hermes is a Python agent with a Claude-Code-style shell-hooks system
// (verified against opensources/hermes-agent-main/agent/shell_hooks.py).
// Integration shape:
//
//   1. Append a `hooks:` block to ~/.hermes/config.yaml that pipes
//      pre_tool_call / post_tool_call events directly to `node9 check`
//      and `node9 log`. No bridge script — canonicalToolName() in
//      utils/hook-payload.ts translates Hermes's vocabulary
//      (terminal → Bash, etc.) so existing shields match.
//
//   2. Pre-populate ~/.hermes/shell-hooks-allowlist.json. `hooks_auto_accept`
//      in config.yaml triggers auto-allowlisting only on Hermes startup;
//      without a pre-populated entry the first session blocks on a TTY
//      consent prompt (Finding F1 from the 2026-05-26 cloud smoke test,
//      see doc/roadmap/hermes-integration/).
//
//   3. Set hooks_auto_accept: true so future allowlist additions
//      (different hook commands) don't prompt either.

const HERMES_CONFIG_FILENAME = 'config.yaml';
const HERMES_ALLOWLIST_FILENAME = 'shell-hooks-allowlist.json';

function hermesHomeDir(homeDir: string = os.homedir()): string {
  // hermes_constants.py:30 — HERMES_HOME wins, else ~/.hermes.
  // Validate the env value is absolute before trusting it: a relative
  // HERMES_HOME would silently resolve against process.cwd() inside
  // path.join() / fs calls, producing surprising read/write locations.
  // Hermes itself also requires an absolute HERMES_HOME, so a silent
  // fallback keeps node9 aligned with the agent's own behaviour.
  const env = process.env.HERMES_HOME?.trim();
  if (env && path.isAbsolute(env)) return env;
  return path.join(homeDir, '.hermes');
}

export function hermesConfigPath(homeDir: string = os.homedir()): string {
  return path.join(hermesHomeDir(homeDir), HERMES_CONFIG_FILENAME);
}

function hermesAllowlistPath(homeDir: string = os.homedir()): string {
  return path.join(hermesHomeDir(homeDir), HERMES_ALLOWLIST_FILENAME);
}

interface HermesHookEntry {
  command?: string;
  matcher?: string;
  timeout?: number;
}

interface HermesAllowlistEntry {
  event?: string;
  command?: string;
  approved_at?: string;
  script_mtime_at_approval?: string;
}

interface HermesAllowlist {
  approvals?: HermesAllowlistEntry[];
}

// One entry per hook event we wire. Subcommand label used in user-facing log
// messages — `node9 check` / `node9 log` mirroring the Claude/Gemini output.
const HERMES_HOOK_PLAN: Array<{
  event: 'pre_tool_call' | 'post_tool_call';
  subcmd: 'check' | 'log';
}> = [
  { event: 'pre_tool_call', subcmd: 'check' },
  { event: 'post_tool_call', subcmd: 'log' },
];

export function setupHermes(): void {
  const homeDir = os.homedir();
  const configPath = hermesConfigPath(homeDir);
  const allowlistPath = hermesAllowlistPath(homeDir);

  if (!fs.existsSync(configPath)) {
    console.log(chalk.yellow(`  ⚠️  Hermes config not found at ${configPath}`));
    console.log(chalk.gray('     Run `hermes setup` first, then re-run node9 agents add hermes.'));
    return;
  }

  let anythingChanged = false;

  // ── 1. ~/.hermes/config.yaml ─────────────────────────────────────────────
  // Document API preserves comments and key ordering outside the hooks
  // block. The hooks block itself we rewrite per-event, which loses any
  // user comments inside that block — fair trade for not having to do
  // surgical YAMLMap mutation.
  const raw = fs.readFileSync(configPath, 'utf-8');
  const doc = yaml.parseDocument(raw);
  // parseDocument is permissive: a corrupt config returns a Document
  // with errors[].length > 0 and a partial JS view via toJS(). Writing
  // it back would either throw ("Document with errors cannot be
  // stringified") or silently lose user content. Bail with a hint so
  // the user fixes their YAML rather than letting us trash it.
  if (doc.errors.length > 0) {
    console.log(chalk.yellow(`  ⚠️  Hermes config.yaml has YAML parse errors:`));
    for (const err of doc.errors.slice(0, 3)) {
      console.log(chalk.gray(`     • ${err.message}`));
    }
    console.log(
      chalk.gray(
        '     Fix the file (or run `hermes config edit`), then re-run node9 agents add hermes.'
      )
    );
    return;
  }
  const current = (doc.toJS() ?? {}) as {
    hooks?: Record<string, HermesHookEntry[]>;
    hooks_auto_accept?: boolean;
  };

  for (const { event, subcmd } of HERMES_HOOK_PLAN) {
    const command = fullPathCommand(subcmd);
    const existing = current.hooks?.[event] ?? [];
    const node9Idx = existing.findIndex(
      (e) => typeof e?.command === 'string' && isNode9Hook(e.command)
    );

    if (node9Idx === -1) {
      const newEntries = [...existing, { command, timeout: 10 }];
      doc.setIn(['hooks', event], newEntries);
      console.log(chalk.green(`  ✅ Hermes ${event} hook added → node9 ${subcmd}`));
      anythingChanged = true;
    } else if (
      existing[node9Idx].command !== command ||
      isStaleHookCommand(existing[node9Idx].command ?? '')
    ) {
      // Self-heal: paths change on reinstall (nvm version bumps, global
      // → npm-link transitions, etc.) — mirror the Claude pattern.
      const newEntries = [...existing];
      newEntries[node9Idx] = { ...newEntries[node9Idx], command };
      doc.setIn(['hooks', event], newEntries);
      console.log(chalk.yellow(`  🔧 Hermes ${event} hook repaired (stale path → current binary)`));
      anythingChanged = true;
    }
  }

  if (current.hooks_auto_accept !== true) {
    doc.set('hooks_auto_accept', true);
    console.log(chalk.green('  ✅ hooks_auto_accept set to true'));
    anythingChanged = true;
  }

  if (anythingChanged) {
    atomicWriteSync(configPath, doc.toString());
  }

  // ── 2. ~/.hermes/shell-hooks-allowlist.json ──────────────────────────────
  // Finding F1 from the cloud smoke test: hooks_auto_accept gates the
  // auto-write of allowlist entries during register_callbacks(), but
  // doesn't back-fill on its own. Pre-populating here lets gateway/cron
  // mode (no TTY for the consent prompt) start cleanly.
  let allowlist: HermesAllowlist = {};
  if (fs.existsSync(allowlistPath)) {
    try {
      allowlist = JSON.parse(fs.readFileSync(allowlistPath, 'utf-8'));
    } catch {
      // Corrupt or partial allowlist — rebuild rather than skip silently.
      allowlist = {};
    }
  }
  if (!Array.isArray(allowlist.approvals)) allowlist.approvals = [];

  const nowIso = new Date().toISOString();
  let allowlistChanged = false;
  for (const { event, subcmd } of HERMES_HOOK_PLAN) {
    const command = fullPathCommand(subcmd);
    const existingIdx = allowlist.approvals.findIndex(
      (e) => e?.event === event && typeof e?.command === 'string' && isNode9Hook(e.command)
    );
    if (existingIdx === -1) {
      allowlist.approvals.push({ event, command, approved_at: nowIso });
      allowlistChanged = true;
    } else if (allowlist.approvals[existingIdx].command !== command) {
      // Self-heal stale path
      allowlist.approvals[existingIdx] = { event, command, approved_at: nowIso };
      allowlistChanged = true;
    }
  }

  if (allowlistChanged) {
    atomicWriteSync(allowlistPath, JSON.stringify(allowlist, null, 2) + '\n');
    console.log(chalk.green('  ✅ Hermes shell-hooks allowlist populated'));
    anythingChanged = true;
  }

  if (anythingChanged) {
    console.log(chalk.green.bold('🛡️  Node9 is now protecting Hermes Agent!'));
    console.log(chalk.gray('    Restart Hermes for changes to take effect.'));
    printDaemonTip();
  } else {
    console.log(chalk.blue('ℹ️  Node9 is already fully configured for Hermes Agent.'));
    printDaemonTip();
  }
}

export function teardownHermes(): void {
  const homeDir = os.homedir();
  const configPath = hermesConfigPath(homeDir);
  const allowlistPath = hermesAllowlistPath(homeDir);

  if (!fs.existsSync(configPath)) {
    console.log(chalk.blue(`  ℹ️  ${configPath} not found — nothing to remove`));
    return;
  }

  // ── 1. Strip node9 entries from config.yaml ──────────────────────────────
  const raw = fs.readFileSync(configPath, 'utf-8');
  const doc = yaml.parseDocument(raw);
  // Same parseDocument-with-errors guard as setupHermes — we can't
  // safely round-trip a corrupt config without losing the user's
  // content. Skip the config step but still proceed to the allowlist
  // cleanup below, which is a separate file.
  if (doc.errors.length > 0) {
    console.log(
      chalk.yellow(`  ⚠️  Skipping ${configPath} — file has YAML parse errors, fix it manually.`)
    );
  } else {
    teardownHermesConfigDoc(doc, configPath);
  }

  // ── 2. Strip node9 approvals from the allowlist ──────────────────────────
  teardownHermesAllowlist(allowlistPath);
}

// Strip node9 hook entries from a successfully-parsed config Document
// and write the result back. Extracted so teardownHermes can skip this
// step (but still clean the allowlist) when the config has YAML errors
// that would make round-tripping unsafe.
function teardownHermesConfigDoc(doc: yaml.Document.Parsed, configPath: string): void {
  let anythingChanged = false;
  const current = (doc.toJS() ?? {}) as {
    hooks?: Record<string, HermesHookEntry[]>;
  };

  for (const { event } of HERMES_HOOK_PLAN) {
    const existing = current.hooks?.[event] ?? [];
    const filtered = existing.filter(
      (e) => !(typeof e?.command === 'string' && isNode9Hook(e.command))
    );
    if (filtered.length === existing.length) continue;

    if (filtered.length === 0) {
      // Drop the empty event key entirely so the config stays tidy.
      doc.deleteIn(['hooks', event]);
    } else {
      doc.setIn(['hooks', event], filtered);
    }
    anythingChanged = true;
  }

  // If hooks: is now empty, drop it. Leaves hooks_auto_accept alone —
  // user may have set it for non-node9 hooks they add later.
  const afterHooks = doc.toJS()?.hooks;
  if (afterHooks && typeof afterHooks === 'object' && Object.keys(afterHooks).length === 0) {
    doc.delete('hooks');
    anythingChanged = true;
  }

  if (anythingChanged) {
    fs.writeFileSync(configPath, doc.toString());
    console.log(chalk.green(`  ✅ Removed Node9 hooks from ${configPath}`));
  } else {
    console.log(chalk.blue(`  ℹ️  No Node9 hooks found in ${configPath}`));
  }
}

// Remove node9 approvals from the allowlist file, preserving any
// user-added entries for their own hook scripts.
function teardownHermesAllowlist(allowlistPath: string): void {
  if (!fs.existsSync(allowlistPath)) return;

  try {
    const raw = fs.readFileSync(allowlistPath, 'utf-8');
    const allowlist = JSON.parse(raw) as HermesAllowlist;
    if (!Array.isArray(allowlist.approvals)) return;

    const before = allowlist.approvals.length;
    allowlist.approvals = allowlist.approvals.filter(
      (e) => !(typeof e?.command === 'string' && isNode9Hook(e.command))
    );
    if (allowlist.approvals.length === before) return;

    atomicWriteSync(allowlistPath, JSON.stringify(allowlist, null, 2) + '\n');
    console.log(chalk.green(`  ✅ Removed Node9 entries from ${allowlistPath}`));
  } catch {
    // Corrupt allowlist on teardown — leave it alone; user can delete
    // it themselves if they want a fresh start.
  }
}

// ── Agent wired-status checks ─────────────────────────────────────────────────
// Each function returns true if node9 hooks/MCP are present in the agent config.

export type AgentName =
  | 'claude'
  | 'gemini'
  | 'antigravity'
  | 'copilot'
  | 'cursor'
  | 'codex'
  | 'windsurf'
  | 'vscode'
  | 'claudeDesktop'
  | 'opencode'
  | 'pi'
  | 'hermes';
