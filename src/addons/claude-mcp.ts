// src/addons/claude-mcp.ts
// Claude Code's MCP servers, read straight from its config files on each
// hook call that needs them (node9Firewall#376 item 6, phase 3). The daemon's
// index (index-file.ts) can be hours old; read here, a server renamed or added
// since the last report is still judged by its identity, and a project's own
// `.mcp.json` is covered too. Only JSON, only the files Claude Code itself
// reads, and nothing from them leaves this function but names, identities and
// whether the server runs through node9.

import os from 'os';
import path from 'path';
import {
  MCP_WRAP_SUBCOMMAND,
  gatewayUpstream,
  parseNode9Launch,
  remoteAuthKind,
  type McpRemoteAuth,
} from '../mcp-entry';
import { tokenize } from '../mcp-cmd';
import { readSmallFile } from '../utils/read-small-file';
import {
  mcpIdentityFromCommand,
  mcpIdentityFromUrl,
  mcpPackageFromCommand,
  mcpLaunchLine,
  MAX_MCP_PLACES,
  type McpPackage,
  type McpPlace,
} from './identity';
import type { McpIndexEntry } from './index-file';

/** ~/.claude.json carries prompt history too; past this it is not read. */
const MAX_BYTES = 8 * 1024 * 1024;

function readJson(file: string): Record<string, unknown> | null {
  try {
    // One descriptor checks and reads (a link is followed: dotfile managers
    // link ~/.claude.json).
    const text = readSmallFile(file, MAX_BYTES);
    if (text === null) return null;
    const v = JSON.parse(text) as unknown;
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function serversOf(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

/** One config entry as an index entry; null for node9's own server. */
function entryOf(name: string, raw: unknown): McpIndexEntry | null {
  if (!raw || typeof raw !== 'object') return null;
  const s = raw as { command?: unknown; args?: unknown; url?: unknown };
  const launch = parseNode9Launch(s);
  if (launch) {
    const upstream =
      launch.subcommand === MCP_WRAP_SUBCOMMAND || gatewayUpstream(launch) !== null
        ? gatewayUpstream(launch)
        : null;
    if (!upstream) return null; // node9's own server, or a wrap it cannot read
    const [command, ...args] = tokenize(upstream);
    return {
      name,
      identity: mcpIdentityFromCommand(command ?? '', args),
      state: 'governed',
      agents: ['claude'],
    };
  }
  if (typeof s.command !== 'string' || s.command.trim() === '')
    return { name, identity: mcpIdentityFromUrl(s.url), state: 'remote', agents: ['claude'] };
  const args = Array.isArray(s.args)
    ? s.args.filter((a): a is string => typeof a === 'string')
    : [];
  return {
    name,
    identity: mcpIdentityFromCommand(s.command, args),
    state: 'outside',
    agents: ['claude'],
  };
}

/**
 * The servers Claude Code may load in `cwd`: user scope (`mcpServers` in
 * ~/.claude.json), local scope (`projects[<dir>].mcpServers` there) and
 * project scope (`<dir>/.mcp.json`), for the working directory and its parents.
 */
export function claudeMcpEntries(
  cwd: string | undefined,
  home: string = os.homedir()
): McpIndexEntry[] {
  const out: McpIndexEntry[] = [];
  const add = (servers: Record<string, unknown>) => {
    for (const [name, raw] of Object.entries(servers).slice(0, 200)) {
      const e = entryOf(name, raw);
      if (e) out.push(e);
    }
  };
  const user = readJson(path.join(home, '.claude.json'));
  add(serversOf(user?.mcpServers));
  if (cwd && path.isAbsolute(cwd)) {
    const projects = serversOf(user?.projects);
    let dir = path.resolve(cwd);
    for (let i = 0; i < 32; i++) {
      add(serversOf((projects[dir] as { mcpServers?: unknown } | undefined)?.mcpServers));
      if (dir !== home) add(serversOf(readJson(path.join(dir, '.mcp.json'))?.mcpServers));
      const up = path.dirname(dir);
      if (up === dir) break;
      dir = up;
    }
  }
  return out;
}

/** Project folders read for their MCP servers, at most. */
const MAX_PROJECTS = 200;

/** The command a config entry launches (the upstream, for a gateway wrap);
 *  null for a remote server or node9's own. */
function launchOf(raw: unknown): { command: string; args: string[] } | null {
  if (!raw || typeof raw !== 'object') return null;
  const s = raw as { command?: unknown; args?: unknown };
  const launch = parseNode9Launch(s);
  if (launch) {
    const upstream =
      launch.subcommand === MCP_WRAP_SUBCOMMAND || gatewayUpstream(launch) !== null
        ? gatewayUpstream(launch)
        : null;
    if (!upstream) return null;
    const [command, ...args] = tokenize(upstream);
    return command ? { command, args } : null;
  }
  if (typeof s.command !== 'string' || s.command.trim() === '') return null;
  const args = Array.isArray(s.args)
    ? s.args.filter((a): a is string => typeof a === 'string')
    : [];
  return { command: s.command, args };
}

/** What Claude Code's projects configure, from one walk over them. */
export interface ClaudeProjectMcp {
  /** Every server name a project gives, node9's own included. */
  names: string[];
  /** One entry per name, identity, state and sign-in kind, with its registry
   *  package when it runs one, and for a server reached by URL the sign-in
   *  its entry names. node9's own server is not an entry. */
  servers: ClaudeProjectServer[];
}

export interface ClaudeProjectServer {
  entry: McpIndexEntry;
  pkg: McpPackage | null;
  auth?: McpRemoteAuth;
  /** The projects that configure it, for a server that runs a package. */
  places?: McpPlace[];
}

/**
 * The MCP servers of Claude Code's projects: `projects[dir].mcpServers` in
 * ~/.claude.json and each folder's `.mcp.json`. One read of ~/.claude.json
 * (it can be megabytes) and one of each project file serve the three things
 * built on them: the names the seen list leaves out, the entries of the
 * add-ons report, and the packages the daemon checks. Nothing about a project
 * but names and identities leaves this function. Daemon and CLI only.
 */
export function claudeProjectMcp(home: string = os.homedir()): ClaudeProjectMcp {
  const names = new Set<string>();
  const servers = new Map<string, ClaudeProjectServer>();
  const add = (group: Record<string, unknown>, dir: string) => {
    for (const [name, raw] of Object.entries(group).slice(0, 200)) {
      names.add(name);
      const entry = entryOf(name, raw);
      if (!entry) continue;
      const auth = entry.state === 'remote' ? remoteAuthKind(raw) : null;
      const key = `${entry.name}\0${entry.identity}\0${entry.state}\0${auth ?? ''}`;
      const l = launchOf(raw);
      const place: McpPlace | null = l
        ? {
            launch: mcpLaunchLine(l.command, l.args, (raw as { env?: unknown }).env),
            ...(path.isAbsolute(dir) ? { cwd: dir } : {}),
          }
        : null;
      const known = servers.get(key);
      if (known) {
        // The same server in another project: that project's registries count too.
        if (place && known.places && known.places.length < MAX_MCP_PLACES) known.places.push(place);
        continue;
      }
      const pkg = l ? mcpPackageFromCommand(l.command, l.args) : null;
      servers.set(key, {
        entry,
        pkg,
        ...(auth ? { auth } : {}),
        ...(pkg && place ? { places: [place] } : {}),
      });
    }
  };
  const projects = serversOf(readJson(path.join(home, '.claude.json'))?.projects);
  for (const [dir, p] of Object.entries(projects).slice(0, MAX_PROJECTS)) {
    add(serversOf((p as { mcpServers?: unknown } | null)?.mcpServers), dir);
    if (path.isAbsolute(dir) && path.resolve(dir) !== path.resolve(home))
      add(serversOf(readJson(path.join(dir, '.mcp.json'))?.mcpServers), dir);
  }
  return { names: [...names], servers: [...servers.values()] };
}

/**
 * The names Claude Code's projects give their MCP servers, node9's own
 * included. The hook judges a call to such a server by what its config runs
 * (claudeMcpEntries), so the list of servers seen only in calls
 * (mcp-seen.ts) must leave these names out.
 */
export function claudeProjectMcpNames(home: string = os.homedir()): string[] {
  return claudeProjectMcp(home).names;
}

/**
 * The registry packages the MCP servers of Claude Code's projects run. The
 * hook stops a call to such a server when its package is malicious
 * (resolve.ts), so the daemon's package check must know about them as it
 * knows the user-level ones (release review 2026-11-27).
 */
export function claudeProjectMcpPackages(
  home: string = os.homedir()
): Array<{ identity: string; pkg: McpPackage; places: McpPlace[] }> {
  const out = new Map<string, { pkg: McpPackage; places: McpPlace[] }>();
  for (const { entry, pkg, places } of claudeProjectMcp(home).servers) {
    if (!pkg) continue;
    const known = out.get(entry.identity);
    if (known) known.places.push(...(places ?? []));
    else out.set(entry.identity, { pkg, places: [...(places ?? [])] });
  }
  return [...out].map(([identity, v]) => ({ identity, ...v }));
}
