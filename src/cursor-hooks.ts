// src/cursor-hooks.ts
// Grok Build (formerly Cursor) hook files, read from the hook itself.
//
// A Cursor call can reach `node9 check` twice: through node9's native entry in
// ~/.cursor/hooks.json (`--agent cursor`) and through the Claude Code hooks the
// app imports from ~/.claude/settings.json ("Third-Party Imports", on by
// default). The app runs every matching hook and lets any deny win, so the
// imported call can step aside when a working native entry exists: one
// verdict, one audit row, one approval prompt per call.
import { createHash } from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { isNode9Hook, isStaleHookCommand } from './hook-command';
import { isMcpWrapSubcommand, parseNode9Launch } from './mcp-entry';
import { ensureOwnDir, isSameOwnDir } from './utils/own-dir';

/** The flag node9 writes on its native Cursor hook entries. */
export const CURSOR_AGENT_FLAG = '--agent cursor';

/** The hook files the app reads for every project of this user: the user's
 *  own, and the machine-wide one IT installs (Grok Build hooks docs). */
export function cursorHookFiles(
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform
): string[] {
  const files = [path.join(home, '.cursor', 'hooks.json')];
  if (platform === 'darwin') files.push('/Library/Application Support/Cursor/hooks.json');
  else if (platform === 'win32') files.push('C:\\ProgramData\\Cursor\\hooks.json');
  else files.push('/etc/cursor/hooks.json');
  return files;
}

/** True when the command is a node9 native Cursor hook entry. */
export function isNode9CursorHookCommand(command: unknown): boolean {
  return (
    typeof command === 'string' &&
    isNode9Hook(command) &&
    /(?:^|\s)--agent(?:\s+|=)cursor(?:\s|$)/.test(command)
  );
}

/** A matcher that lets every call through to the hook: none, '', '*', '.*'. */
function matchesEverything(matcher: unknown): boolean {
  return matcher === undefined || matcher === '' || matcher === '*' || matcher === '.*';
}

/**
 * True when a native node9 entry for this Cursor event is in one of the hook
 * files, sees every call (no narrowing matcher) and still points at a node9
 * that exists. A stale or narrowed entry does not count: the imported call
 * must then check. Never throws: an unreadable file counts as no entry.
 */
export function nativeCursorHookWired(
  event: string,
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform
): boolean {
  for (const file of cursorHookFiles(home, platform)) {
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(file, 'utf-8'));
      const hooks = (parsed as { hooks?: unknown } | null)?.hooks;
      if (!hooks || typeof hooks !== 'object') continue;
      const entries = (hooks as Record<string, unknown>)[event];
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        const e = entry as { command?: unknown; matcher?: unknown } | null;
        const command = e?.command;
        if (
          isNode9CursorHookCommand(command) &&
          matchesEverything(e?.matcher) &&
          !isStaleHookCommand(command as string)
        ) {
          return true;
        }
      }
    } catch {
      /* missing or unreadable: no native entry in this file */
    }
  }
  return false;
}

// ── Sessions the native hook has run in ─────────────────────────────────────
// An entry in the file is not proof the app runs it: the app reads its hook
// files when it starts, so between `node9 agents add cursor` and a restart
// the native hook does not fire, and an imported call that stepped aside on
// the file alone would leave the call with no check. The native hook notes
// each (session, event) it runs for; the imported call steps aside only for
// an event the native hook has already run in this session, so the first call
// of each kind in a session may be checked twice, and none is checked zero
// times.

const SESSIONS_DIR = 'cursor-native-sessions';
const MAX_SESSIONS = 1500; // three events per session

/** One note per (session, event): a native entry the app runs for one event
 *  says nothing about another event's entry, which the app may not have
 *  loaded (it was added after the app started). */
function sessionFile(dir: string, sessionId: string, event: string): string {
  return path.join(
    dir,
    createHash('sha256').update(`${sessionId}\0${event}`).digest('hex').slice(0, 32)
  );
}

/** Note that node9's native hook for this event ran in this session.
 *  Best-effort, never throws. */
export function noteNativeCursorSession(
  sessionId: unknown,
  event: string,
  home: string = os.homedir()
): void {
  if (typeof sessionId !== 'string' || !sessionId || !event) return;
  try {
    const dir = path.join(home, '.node9', SESSIONS_DIR);
    const own = ensureOwnDir(dir);
    if (!own) return;
    const file = sessionFile(dir, sessionId, event);
    if (fs.existsSync(file)) return;
    // Keep the list small: drop the oldest notes once it is full.
    const names = fs.readdirSync(dir);
    if (names.length >= MAX_SESSIONS) {
      const byAge = names
        .map((n) => {
          try {
            return { n, t: fs.lstatSync(path.join(dir, n)).mtimeMs };
          } catch {
            return { n, t: 0 };
          }
        })
        .sort((a, b) => a.t - b.t);
      for (const { n } of byAge.slice(0, names.length - MAX_SESSIONS + 1)) {
        try {
          fs.unlinkSync(path.join(dir, n));
        } catch {
          /* another hook removed it */
        }
      }
    }
    if (!isSameOwnDir(dir, own)) return;
    // 'wx': never written through a link planted at the path.
    fs.writeFileSync(file, '', { flag: 'wx', mode: 0o600 });
  } catch {
    /* a lost note only means the imported call checks too */
  }
}

/**
 * The imported Claude Code hook steps aside for this call: node9's native
 * entry covers the event in a hook file AND has already run for this event in
 * this session.
 * Otherwise the imported call checks, at worst a second verdict for the same
 * call, never none.
 */
export function cursorImportRouteYields(
  event: string,
  sessionId: unknown,
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform
): boolean {
  if (typeof sessionId !== 'string' || !sessionId) return false;
  if (!nativeCursorHookWired(event, home, platform)) return false;
  try {
    const file = sessionFile(path.join(home, '.node9', SESSIONS_DIR), sessionId, event);
    return fs.lstatSync(file).isFile();
  } catch {
    return false;
  }
}

// ── MCP servers the app runs ────────────────────────────────────────────────
// A Grok Build MCP call reaches preToolUse as `MCP:<tool>` with the tool's
// arguments and no server name (live capture, 3.32.24). The server is found
// from the app's MCP files and the tool lists node9 keeps per server
// (~/.node9/mcp-tools.json, filled by the MCP gateway); node9's own server
// owns the `node9_*` tools.

/** A server named in one of the app's MCP files. `wrapped`: every entry with
 *  this name starts `node9 mcp-gateway`, which gives that call its verdict. */
export interface CursorMcpServer {
  name: string;
  wrapped: boolean;
  node9Self: boolean;
}

function readMcpServers(file: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(file, 'utf-8'));
    const servers = (parsed as { mcpServers?: unknown } | null)?.mcpServers;
    return servers && typeof servers === 'object' && !Array.isArray(servers)
      ? (servers as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

/** The servers in ~/.cursor/mcp.json and the workspace's .cursor/mcp.json. */
export function cursorMcpServers(
  workspace: string | undefined,
  home: string = os.homedir()
): CursorMcpServer[] {
  const files = [path.join(home, '.cursor', 'mcp.json')];
  if (workspace && path.isAbsolute(workspace)) {
    files.push(path.join(workspace, '.cursor', 'mcp.json'));
  }
  const byName = new Map<string, CursorMcpServer>();
  for (const file of files) {
    for (const [name, entry] of Object.entries(readMcpServers(file))) {
      const launch = entry && typeof entry === 'object' ? parseNode9Launch(entry) : null;
      const wrapped = !!launch && isMcpWrapSubcommand(launch.subcommand);
      const node9Self = !!launch && launch.subcommand === 'mcp-server';
      const seen = byName.get(name);
      // The same name in two files: wrapped only if both are.
      byName.set(name, {
        name,
        wrapped: seen ? seen.wrapped && wrapped : wrapped,
        node9Self: seen ? seen.node9Self && node9Self : node9Self,
      });
    }
  }
  return [...byName.values()];
}

/** The tool lists node9 keeps per MCP server: server name -> tool names. */
function knownServerTools(home: string): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  try {
    const parsed: unknown = JSON.parse(
      fs.readFileSync(path.join(home, '.node9', 'mcp-tools.json'), 'utf-8')
    );
    if (!parsed || typeof parsed !== 'object') return out;
    for (const entry of Object.values(parsed as Record<string, unknown>)) {
      const e = entry as { name?: unknown; tools?: unknown } | null;
      if (!e || typeof e.name !== 'string' || !Array.isArray(e.tools)) continue;
      const names = out.get(e.name) ?? new Set<string>();
      for (const t of e.tools) {
        const n = typeof t === 'string' ? t : (t as { name?: unknown } | null)?.name;
        if (typeof n === 'string') names.add(n);
      }
      out.set(e.name, names);
    }
  } catch {
    /* no registry: no tool is matched to a server */
  }
  return out;
}

/**
 * The server an `MCP:<tool>` call goes to, when exactly one of the app's
 * servers has a tool of that name; otherwise none. Never throws.
 */
export function resolveCursorMcpTool(
  tool: string,
  workspace: string | undefined,
  home: string = os.homedir()
): CursorMcpServer | undefined {
  try {
    const servers = cursorMcpServers(workspace, home);
    if (servers.length === 0) return undefined;
    const tools = knownServerTools(home);
    const matches = servers.filter((s) =>
      s.node9Self ? tool.startsWith('node9_') : (tools.get(s.name)?.has(tool) ?? false)
    );
    return matches.length === 1 ? matches[0] : undefined;
  } catch {
    return undefined;
  }
}
