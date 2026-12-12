// src/ci-check/plugin-hooks.ts
// The hook file of a Claude Code plugin a repository ships (node9Firewall#481). A plugin is a
// folder with `.claude-plugin/plugin.json`; its hooks live in `hooks/hooks.json` beside it and
// load when a person installs and enables the plugin. Nearly every command there runs a script
// inside the plugin through `${CLAUDE_PLUGIN_ROOT}` (461 of 514 commands measured on 2026-12-11),
// so the value is in finding that script and reading it.
//
// A plugin runs for the people who install it, not for everyone who opens the repository. What
// is found here is listed and never counted, like the content of a skill (tier.ts). Static,
// parse-only: nothing is run and no path outside the repository is followed.

import path from 'path';
import type { CiFinding } from './types';
import {
  commandCredentials,
  hookCommandsOf,
  projectRootOf,
  remoteCodeOf,
  shellTokens,
  type TreeListing,
} from './agent-config';
import { SCRIPT_EXT_RE } from './instructions';
import { analyzeMcpServers, type McpServerSpec } from './mcp';
import { jsonValueIndex, lineAtIndex } from './lines';
import { safeText } from './suppress';

const PLUGIN_MANIFEST_RE = /(^|\/)\.claude-plugin\/plugin\.json$/;
const PLUGIN_HOOKS_RE = /(^|\/)hooks\/hooks\.json$/;

/** Said on every finding from a plugin, so a reader knows whose machine it is about. */
const PLUGIN_SIGNAL =
  'part of a plugin this repository ships: it runs for the people who install the plugin, not for everyone who opens the repository';

/** How many scripts one hook command may name. Real commands name one, or a runner and a file. */
const MAX_SCRIPTS_PER_COMMAND = 4;
/** How many findings of one hooks file get a line number. Finding a command's line is a search
 *  of the whole file, so an unbounded number of them would cost file size times command count
 *  on a file built to be slow; past this the finding is still made, without a line. */
const MAX_LOCATED_FINDINGS = 50;

/** The folders that are plugin roots: each holds `.claude-plugin/plugin.json`. The repository
 *  root is the empty string. */
export function pluginRootsOf(paths: Iterable<string>): Set<string> {
  const roots = new Set<string>();
  for (const p of paths) {
    const m = PLUGIN_MANIFEST_RE.exec(p);
    if (m) roots.add(p.slice(0, m.index));
  }
  return roots;
}

/** The plugin root a `hooks/hooks.json` path belongs to (its grandparent folder). */
export function pluginRootOfHooksFile(hooksPath: string): string {
  return projectRootOf(hooksPath);
}

/** The plugin manifest itself: `<plugin>/.claude-plugin/plugin.json`. It can declare hooks
 *  (inline, or as paths to hook files) and MCP servers of its own. */
export const isPluginManifest = (p: string): boolean => PLUGIN_MANIFEST_RE.test(p);

/** `hooks/hooks.json` directly inside a plugin root. The same file name under a folder with no
 *  manifest belongs to something else (other tools use it too) and is not read. */
export function isPluginHooksFile(p: string, pluginRoots: ReadonlySet<string>): boolean {
  return PLUGIN_HOOKS_RE.test(p) && pluginRoots.has(pluginRootOfHooksFile(p));
}

export interface PluginHookCommand {
  event: string;
  command: string;
}

const asObject = (x: unknown): Record<string, unknown> | null =>
  x && typeof x === 'object' && !Array.isArray(x) ? (x as Record<string, unknown>) : null;

/** Every hook command of a plugin hooks file: `{ "hooks": { "<Event>": [...] } }`, or the event
 *  map with no wrapper. For a manifest (`manifest: true`) only what its `hooks` key holds inline
 *  is read, in either form: the manifest's other keys are not an event map. Never throws on
 *  malformed content. */
export function pluginHookCommands(content: string, manifest = false): PluginHookCommand[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  const doc = asObject(parsed);
  if (!doc) return [];
  const declared = asObject(doc.hooks);
  // A manifest's `hooks` is one inline object, or a list that mixes paths and inline objects.
  const maps: Record<string, unknown>[] = manifest
    ? (Array.isArray(doc.hooks) ? doc.hooks.slice(0, MAX_DECLARED_HOOK_FILES) : [doc.hooks])
        .map(asObject)
        .filter((x): x is Record<string, unknown> => x !== null)
    : [declared ?? doc];
  const out: PluginHookCommand[] = [];
  for (const map of maps) {
    const events = manifest || map === declared ? (asObject(map.hooks) ?? map) : map;
    for (const [event, groups] of Object.entries(events)) {
      if (!Array.isArray(groups)) continue;
      for (const command of hookCommandsOf({ [event]: groups })) out.push({ event, command });
    }
  }
  return out;
}
/** How many entries of a manifest's `hooks` list are read. Real manifests have one or two. */
const MAX_DECLARED_HOOK_FILES = 20;

// `${CLAUDE_PLUGIN_ROOT}/x`, `${CLAUDE_PLUGIN_ROOT:-.}/x`, `$CLAUDE_PLUGIN_ROOT/x`. The quotes
// of `"${CLAUDE_PLUGIN_ROOT}"/x` are gone by the time a token gets here.
const ROOT_PREFIX_RE = /^(?:\$\{CLAUDE_PLUGIN_ROOT(?::-[^}]{0,80})?\}|\$CLAUDE_PLUGIN_ROOT)\/(.+)$/;

// A file a command can run: a script by its extension, a Windows command file, or a file with no
// extension at all (`hooks/run-hook`, `bin/tool`). A `.md`, `.json` or `.env` behind the plugin
// root variable is an argument, not a program, and is not this scan's to open.
const RUNNABLE_NAME_RE = /(^|\/)[^/.]+$|\.(cmd|bat)$/i;

/** The repository-relative files a plugin hook command runs from its own plugin: every word that
 *  starts with the plugin root variable and names something runnable. Only that variable anchors
 *  a path: a relative path in a plugin hook is resolved from the user's project at run time,
 *  which the scan cannot know. The command is the plugin author's text, so the path must stay
 *  inside the plugin: where the plugin is installed nothing else of the repository exists, and
 *  a hooks file must not be able to point the reader at any file it likes. Never reads the
 *  filesystem. */
export function pluginHookScripts(hooksPath: string, cmd: string): string[] {
  const root = pluginRootOfHooksFile(hooksPath);
  const out: string[] = [];
  for (const token of shellTokens(cmd)) {
    if (out.length >= MAX_SCRIPTS_PER_COMMAND) break;
    const m = ROOT_PREFIX_RE.exec(token);
    if (!m) continue;
    const rel = m[1].replace(/[;&|)]+$/, '');
    // Another variable, a glob or a command substitution inside the path names no one file.
    if (!rel || rel.length > 400 || /[$`*?\\\0]/.test(rel)) continue;
    if (!SCRIPT_EXT_RE.test(rel) && !RUNNABLE_NAME_RE.test(rel)) continue;
    const inPlugin = path.posix.normalize(rel);
    if (inPlugin === '.' || inPlugin.startsWith('../') || inPlugin === '..') continue;
    if (inPlugin.startsWith('/') || inPlugin.endsWith('/')) continue;
    const norm = root ? `${root}/${inPlugin}` : inPlugin;
    if (!out.includes(norm)) out.push(norm);
  }
  return out;
}

/** Every script the commands of one hooks file run from the plugin, once each. */
export function pluginHookScriptsOf(hooksPath: string, content: string): string[] {
  const out = new Set<string>();
  for (const { command } of pluginHookCommands(content, isPluginManifest(hooksPath)))
    for (const s of pluginHookScripts(hooksPath, command)) out.add(s);
  return [...out];
}

/** Findings from the hooks file itself: a command that fetches and runs remote code or an
 *  unpinned package, and the state of each script a command names. With a complete listing a
 *  script is in one of three states, never two: not committed, committed and read (scanTree
 *  drops the "not read" item once it has graded the script), or committed and not read. */
export function analyzePluginHooks(
  hooksPath: string,
  content: string,
  tree?: TreeListing,
  /** The file's commands, when the caller has already parsed them. */
  commands: PluginHookCommand[] = pluginHookCommands(content)
): CiFinding[] {
  const findings: CiFinding[] = [];
  let located = 0;
  const lineOf = (cmd: string): { line?: number } => {
    if (located++ >= MAX_LOCATED_FINDINGS) return {};
    const at = jsonValueIndex(content, cmd);
    return at >= 0 ? { line: lineAtIndex(content, at) } : {};
  };
  const seenScripts = new Set<string>();
  for (const { event, command } of commands) {
    const rc = remoteCodeOf(command);
    if (rc) {
      const high = rc.remoteExec || rc.unpinned;
      findings.push({
        check: 'CI-1',
        rule: 'CI-1.plugin-hook-remote-code',
        locator: command,
        dimension: 'toolRules',
        severity: 'medium',
        title: high
          ? 'A plugin hook runs UNPINNED/remote third-party code'
          : 'A plugin hook runs third-party code',
        file: hooksPath,
        ...lineOf(command),
        signals: [
          `${safeText(event, 40)} hook command: \`${safeText(command, 120)}\``,
          rc.inline
            ? 'an inline interpreter program fetches over the network and runs what it gets'
            : rc.remoteExec
              ? 'fetch-and-run (curl|wget / pipe-to-shell): remote code that cannot be pinned'
              : rc.unpinned
                ? 'unpinned: a compromised or yanked package is code execution for everyone who has the plugin'
                : 'pinned, but still a standing supply-chain dependency of the plugin',
          PLUGIN_SIGNAL,
        ],
        fix: 'Ship the code inside the plugin, or pin an exact version and treat updates as security-reviewed.',
      });
    }
    if (!tree?.complete) continue;
    for (const script of pluginHookScripts(hooksPath, command)) {
      if (seenScripts.has(script) || tree.unknown?.(script)) continue;
      seenScripts.add(script);
      const committed = tree.paths.has(script);
      findings.push({
        check: 'CI-1',
        rule: committed ? 'CI-1.plugin-hook-script-unscanned' : 'CI-1.plugin-hook-script-missing',
        locator: script,
        dimension: 'toolRules',
        severity: committed ? 'advisory' : 'medium',
        title: committed
          ? 'A plugin hook runs a committed script this scan did not read'
          : 'A plugin hook runs a script that is not committed',
        file: hooksPath,
        ...lineOf(command),
        signals: [
          `${safeText(event, 40)} hook command: \`${safeText(command, 120)}\``,
          committed
            ? `\`${safeText(script, 200)}\` is committed, but this scan did not read it (a link, over the size limit, or past the number of plugin scripts one scan reads), so its contents were not graded`
            : `\`${safeText(script, 200)}\` is not in the repository: the plugin runs whatever is at that path where it is installed`,
          PLUGIN_SIGNAL,
        ],
        fix: committed
          ? 'Review the script by hand: it runs by itself for everyone who has the plugin.'
          : 'Commit the script the hook runs, or remove the hook.',
      });
    }
  }
  // A committed secret counts whoever runs the plugin: reported like one in a project hook.
  findings.push(
    ...commandCredentials(
      hooksPath,
      content,
      commands.map(({ event, command }) => ({
        cmd: command,
        where: `a ${safeText(event, 40)} plugin hook command`,
      }))
    )
  );
  return findings;
}

/** The hook files a manifest names by path (`"hooks": "./x.json"`, or a list of paths), inside
 *  the plugin, other than the default `hooks/hooks.json` this scan reads by its name. */
export function manifestHookFiles(manifestPath: string, content: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  const doc = asObject(parsed);
  if (!doc) return [];
  const root = pluginRootOfHooksFile(manifestPath);
  const out: string[] = [];
  const declared = Array.isArray(doc.hooks) ? doc.hooks : [doc.hooks];
  for (const d of declared.slice(0, MAX_DECLARED_HOOK_FILES)) {
    if (typeof d !== 'string' || d.length > 400 || /[$`*?\\\0]/.test(d)) continue;
    const rel = path.posix.normalize(d);
    if (rel === '.' || rel.startsWith('../') || rel === '..' || rel.startsWith('/')) continue;
    if (rel === 'hooks/hooks.json') continue;
    const full = root ? `${root}/${rel}` : rel;
    if (!out.includes(full)) out.push(full);
  }
  return out;
}

/** node9Firewall#481: what a plugin manifest declares in itself. Inline hooks are graded as the
 *  plugin's hooks; a hook file it names at another path is listed as not read; inline MCP
 *  servers go through the MCP rules, an unpinned launch listed under a plugin id (the plugin
 *  runs for the people who install it) and an inline credential counted (a committed secret is
 *  committed whoever runs the plugin). */
export function analyzePluginManifest(
  manifestPath: string,
  content: string,
  tree?: TreeListing,
  own: ReadonlySet<string> = new Set(),
  commands: PluginHookCommand[] = pluginHookCommands(content, true)
): CiFinding[] {
  const findings = analyzePluginHooks(manifestPath, content, tree, commands);
  for (const file of manifestHookFiles(manifestPath, content)) {
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.plugin-hook-file-unscanned',
      locator: file,
      dimension: 'toolRules',
      severity: 'advisory',
      title: 'A plugin manifest names a hook file this scan did not read',
      file: manifestPath,
      signals: [
        `\`hooks\` names \`${safeText(file, 200)}\`: this scan reads a plugin's hooks from \`hooks/hooks.json\` and from the manifest itself, so the commands in that file were not graded`,
        PLUGIN_SIGNAL,
      ],
      fix: 'Review the hook file by hand: its commands run by themselves for everyone who has the plugin.',
    });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return findings;
  }
  const declared = asObject(asObject(parsed)?.mcpServers);
  if (!declared) return findings;
  const servers: Record<string, McpServerSpec> = {};
  for (const [name, spec] of Object.entries(declared)) {
    const s = asObject(spec);
    if (s) servers[name] = { ...(s as McpServerSpec), anchor: name };
  }
  for (const f of analyzeMcpServers(servers, manifestPath, content, own)) {
    if (f.rule !== 'CI-3.mcp-unpinned') {
      findings.push(f);
      continue;
    }
    // The project explanation (everyone who opens the repository) does not hold for a plugin.
    const rest = { ...f };
    delete rest.explain;
    findings.push({
      ...rest,
      rule: 'CI-3.plugin-mcp-unpinned',
      title: f.title.replace(/^MCP server/, 'Plugin MCP server'),
      signals: [...f.signals, PLUGIN_SIGNAL],
    });
  }
  return findings;
}

/** A finding from a script a plugin hook runs, marked with whose machine it is about. */
export function asPluginFinding(f: CiFinding): CiFinding {
  return { ...f, signals: [...f.signals, PLUGIN_SIGNAL] };
}
