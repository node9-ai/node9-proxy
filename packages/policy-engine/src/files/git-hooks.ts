// packages/policy-engine/src/files/git-hooks.ts
// A hook file disarmed through a file operation (node9Firewall#413, part 2,
// `commands.git-hooks-bypass`). The shell half of the check (`--no-verify`,
// `core.hooksPath`, `HUSKY=0`, `chmod -x`) lives in shell/git.ts; this half
// reads the file accesses the collectors already produce, from a file tool
// or from the shell, so a hook removed, moved away, truncated or overwritten
// with nothing is seen whichever way it is written.
//
// A hook written with real content is work, not a bypass: only text that
// runs nothing (empty, comments, a shebang, `exit 0`, `true`, `:`) counts for
// a file tool, and an Edit that puts `exit` or `true` on a line of its own.
// A shell write is judged the same way when its content can be seen (a
// heredoc, `echo`, `printf`, or a `sed -i` made of substitutions, which the
// collector carries as `text` / `edits`, node9Firewall#385); one whose content
// cannot be seen counts; an append does not.

import { checkValue, type CatalogSettings } from '../catalog';
import type { PolicyVerdict } from '../policy';
import { hookDirKind, isHookPath, type HookDirKind } from '../shell/git';
import type { FileAccess, FileAccessContext } from './paths';
import { normalizeFilePath } from './paths';
import { writtenTexts } from './written-texts';

const CHECK_ID = 'commands.git-hooks-bypass';
const RULE_NAME = 'review-git-hooks-bypass';

export type GitHooksFileVerdict = PolicyVerdict & {
  ruleName: string;
  path: string;
  operation: FileAccess['operation'];
};

/** A trimmed line that runs nothing in a hook. The line is trimmed first:
 *  `\s*` on both sides of an optional group is polynomial on a line of
 *  spaces (CodeQL js/polynomial-redos). */
const INERT_LINE_RE = /^(#.*|exit(\s+0)?|true|:|set\s+-[a-z]+)?$/;

/** Text that, as a whole hook, runs nothing. */
export function hookTextRunsNothing(text: string): boolean {
  return text.split(/\r?\n/).every((line) => INERT_LINE_RE.test(line.trim()));
}

/** An edit whose new text disarms the hook: empty, or `exit` / `true` alone on a line. */
function editDisarms(newText: string): boolean {
  if (newText.trim() === '') return true;
  return newText.split(/\r?\n/).some((line) => /^\s*(exit(\s+0)?|true)\s*(;|$)/.test(line));
}

function hookAccess(access: FileAccess, context: FileAccessContext): boolean {
  const home = context.homeDirs?.[0] ?? '~';
  const candidates = access.candidates ?? [
    normalizeFilePath(access.path, access.cwd ?? context.cwd, home),
  ];
  return candidates.some((p) => isHookPath(p)) || isHookPath(access.path);
}

/**
 * The strictest hook-file finding among the accesses, or null. `shell` says
 * whether the accesses came from a shell command (content unseen) or from a
 * file tool (content in `args`).
 */
export function evaluateGitHooksFileAccess(
  args: unknown,
  accesses: FileAccess[],
  context: FileAccessContext,
  settings: CatalogSettings,
  shell: boolean
): GitHooksFileVerdict | null {
  const value = checkValue(settings, CHECK_ID);
  if (value === 'off') return null;
  for (const access of accesses) {
    if (access.operation === 'read' || access.operation === 'create') continue;
    if (access.operation === 'meta') continue;
    if (access.append) continue;
    if (!hookAccess(access, context)) continue;
    const texts = shell ? null : writtenTexts(args, access.path);
    let disarms: boolean;
    let how: string;
    if (access.operation === 'remove') {
      disarms = true;
      how = 'removed';
    } else if (texts === null) {
      if (access.edits) {
        disarms = access.edits.some(editDisarms);
        how = 'edited to exit';
      } else if (access.text !== undefined) {
        disarms = hookTextRunsNothing(access.text);
        how = 'emptied';
      } else {
        disarms = true;
        how = 'overwritten';
      }
    } else if (texts.unseen) {
      disarms = true;
      how = 'overwritten';
    } else if (texts.whole.length > 0) {
      disarms = texts.whole.some(hookTextRunsNothing);
      how = 'emptied';
    } else if (texts.edits.length > 0) {
      disarms = texts.edits.some(editDisarms);
      how = 'edited to exit';
    } else {
      disarms = true;
      how = 'overwritten';
    }
    if (!disarms) continue;
    const reason = `Git hook ${how}: ${access.path}`;
    return {
      decision: value === 'log' ? 'allow' : value,
      ...(value === 'log' ? { logged: true } : {}),
      checkId: CHECK_ID,
      ruleName: RULE_NAME,
      path: access.path,
      operation: access.operation,
      reason,
      ruleDescription:
        'The AI disarms a git hook (a file under .git/hooks or .husky). Hooks are the checks you set up on the agent’s own work; confirm this is intentional.',
      blockedByLabel: `Node9 Files: ${reason}`,
      tier: 2,
      ...(value === 'block' ? { overridable: false } : {}),
    };
  }
  return null;
}

// ── A hook written (`files.git-hooks`) ───────────────────────────────────────
//
// The other half of a hook file: not a check switched off, but code put where
// git runs it later with the developer's own rights, on a commit, a push or
// a checkout. A file under git's own `hooks` folder is in no diff and reaches
// no pull request, so it is asked about whatever its text says: a write, an
// edit, an append, a copy or a link onto it. A hook folder that is part of
// the project (`.husky`, `.githooks`) is reviewed like every other file of
// the tree: a write there is recorded.
//
// Reads, a `touch` or `mkdir` (no content) and removals (the bypass check's)
// are not this check's. Neither is a mode change: `chmod +x` puts no text in
// the file, every way to put a file at a hook's path is asked about first,
// and a second question for the same hook would only teach people to click
// through (a mode change is judged for node9's own files alone, paths.ts).

const WRITE_CHECK_ID = 'files.git-hooks';
const WRITE_RULE_NAME = 'review-git-hook-write';

/** The kind of hook folder an access lands in: `hidden` wins when its
 *  candidates disagree (a link in the tree that leads into `.git/hooks`). */
function hookKindOf(access: FileAccess, context: FileAccessContext): HookDirKind | null {
  const home = context.homeDirs?.[0] ?? '~';
  const candidates = access.candidates ?? [
    normalizeFilePath(access.path, access.cwd ?? context.cwd, home),
  ];
  let kind: HookDirKind | null = null;
  for (const p of [...candidates, access.path]) {
    const k = hookDirKind(p);
    if (k === 'hidden') return 'hidden';
    if (k === 'project') kind = 'project';
  }
  return kind;
}

/**
 * The verdict for a hook file the accesses write, or null.
 * One hidden hook decides; with none, a write to a project hook folder is a
 * recorded allow.
 */
export function evaluateGitHookWrite(
  accesses: FileAccess[],
  context: FileAccessContext,
  settings: CatalogSettings
): GitHooksFileVerdict | null {
  const value = checkValue(settings, WRITE_CHECK_ID);
  if (value === 'off') return null;
  let recorded: GitHooksFileVerdict | null = null;
  for (const access of accesses) {
    if (access.operation !== 'write') continue;
    const kind = hookKindOf(access, context);
    if (kind === null) continue;
    const reason = `Git hook written: ${access.path}`;
    if (kind === 'project' || value === 'log') {
      recorded ??= {
        decision: 'allow',
        logged: true,
        checkId: WRITE_CHECK_ID,
        ruleName: WRITE_RULE_NAME,
        path: access.path,
        operation: access.operation,
        reason,
        ruleDescription:
          kind === 'project'
            ? 'The AI changes a git hook that is a file of the project (.husky, .githooks): it shows in the diff like any other change.'
            : 'The AI creates or changes a git hook: a script git runs later with your own rights.',
        blockedByLabel: `Node9 Files: ${reason}`,
        tier: 2,
      };
      continue;
    }
    return {
      decision: value,
      checkId: WRITE_CHECK_ID,
      ruleName: WRITE_RULE_NAME,
      path: access.path,
      operation: access.operation,
      reason,
      ruleDescription:
        'The AI creates or changes a git hook: a script git runs later with your own rights, when you commit, push or check out. No diff shows this file, so read the change before you approve.',
      blockedByLabel: `Node9 Files: ${reason}`,
      tier: 2,
      ...(value === 'block' ? { overridable: false } : {}),
    };
  }
  return recorded;
}
