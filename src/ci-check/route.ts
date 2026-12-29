// src/ci-check/route.ts
// ONE answer to "which check reads this path". A file's meaning comes from the path the agent
// opens it by: `.claude/settings.json` is agent settings wherever its bytes live. scanTree
// dispatches on this, and the readers use it to drop a duplicate only when the SAME bytes would
// go to the SAME check (K.3) — never merely because the bytes were already read under another
// name.

import {
  isAppDoc,
  isHookScript,
  isInstructionFile,
  isSkillManifest,
  isSkillScript,
} from './instructions';
import { CURSOR_RULE_RE, isStartupScript, VSCODE_TASKS_RE } from './startup';
import { SUPPRESSIONS_FILE } from './suppress';
import { isPluginHooksFile, isPluginManifest } from './plugin-hooks';

/** T.3: every committed MCP server config the scanner reads (Claude, Cursor, VS Code, Kiro,
 *  Gemini CLI, opencode), at any depth. */
export const MCP_CONFIG_RE =
  /\.mcp\.json$|\.cursor\/mcp\.json$|(^|\/)\.vscode\/mcp\.json$|(^|\/)\.kiro\/settings\/mcp\.json$|(^|\/)\.gemini\/settings\.json$|(^|\/)opencode\.json$|(^|\/)\.opencode\/config\.json$/;

/** A root issue form or issue template (GitHub reads only the root `.github/ISSUE_TEMPLATE`). */
export const ISSUE_FORM_RE = /^\.github\/ISSUE_TEMPLATE\/[^/]+\.(ya?ml|md)$/i;

export type Route =
  | 'suppressions'
  | 'workflow'
  | 'agent-config'
  /** A9: `.vscode/tasks.json`, read for tasks that run when the folder is opened. */
  | 'vscode-tasks'
  | 'hook-script'
  /** A9: a script directly inside `.claude/` or `.vscode/`, read only for the worm loader. */
  | 'startup-script'
  | 'skill-script'
  | 'mcp'
  /** A9 part 2: a Cursor rule, read only for a command it tells the agent to run. */
  | 'cursor-rule'
  /** `hooks/hooks.json` of a Claude Code plugin the repository ships (beside its manifest). */
  | 'plugin-hooks'
  /** `.claude-plugin/plugin.json`: hooks and MCP servers a plugin declares in its manifest. */
  | 'plugin-manifest'
  | 'codex'
  | 'instruction'
  /** An application's own doc under an app-root skill: graded only if the SKILL.md names it. */
  | 'app-doc'
  /** T.6.9: a root issue form; read only for the labels it applies, never graded. */
  | 'issue-form'
  /** T.3: the root package manifest; read only for the package name it publishes. */
  | 'manifest'
  /** node9Firewall#481 R7: a dependency list inside a skill folder (package.json,
   *  requirements*.txt, pyproject.toml), read for the packages it names. */
  | 'skill-manifest'
  /** Team items: a text file a step of an agent job names (a prompt file), which no check reads
   *  by its own path. Set by the readers only; read by CI-2 for a comment fetch, never graded. */
  | 'prompt-file';

/** The check a path is routed to, in scanTree's order; null when no check reads it. */
export function routeOf(
  path: string,
  skillDirs: ReadonlySet<string>,
  appDirs: ReadonlySet<string> = new Set(),
  /** Folders that hold `.claude-plugin/plugin.json` (pluginRootsOf over the same tree). */
  pluginRoots: ReadonlySet<string> = new Set()
): Route | null {
  if (path === SUPPRESSIONS_FILE) return 'suppressions';
  if (/\.github\/workflows\/.+\.ya?ml$/.test(path)) return 'workflow';
  if (ISSUE_FORM_RE.test(path)) return 'issue-form';
  if (path === 'package.json' || path === 'pyproject.toml') return 'manifest';
  if (/\.claude\/settings(\.local)?\.json$/.test(path)) return 'agent-config';
  if (isHookScript(path)) return 'hook-script';
  if (isSkillScript(path, skillDirs)) return 'skill-script';
  if (VSCODE_TASKS_RE.test(path)) return 'vscode-tasks';
  if (isStartupScript(path)) return 'startup-script';
  if (MCP_CONFIG_RE.test(path)) return 'mcp';
  if (CURSOR_RULE_RE.test(path)) return 'cursor-rule';
  if (/(^|\/)\.codex\/config\.toml$/.test(path)) return 'codex';
  if (isPluginHooksFile(path, pluginRoots)) return 'plugin-hooks';
  if (isPluginManifest(path)) return 'plugin-manifest';
  if (isInstructionFile(path, skillDirs, appDirs)) return 'instruction';
  if (isSkillManifest(path, skillDirs)) return 'skill-manifest';
  if (isAppDoc(path, skillDirs, appDirs)) return 'app-doc';
  return null;
}
