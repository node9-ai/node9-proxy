import type { InspectionInput } from '../shell/tool-input';
import { braceExpand, compileGlob, compilePathGlob, hasGlobSyntax } from '../shell/glob-match';
import { checkValue, type CatalogSettings } from '../catalog';
import { resolveShellInput } from '../shell/tool-input';
import { collectShellFileAccesses } from '../shell/file-access';
import type { PolicyVerdict } from '../policy';
import {
  normalizeFilePath,
  PASSWORD_HASH_FILES,
  STARTUP_NAMES,
  SYSTEM_AUTH_DIRS,
  SYSTEM_AUTH_FILES,
  SYSTEM_DIRS,
  SYSTEM_DIRS_EXEMPT,
  UPLOAD_SYSTEM_DIRS,
  type FileAccess,
  type FileAccessContext,
  type Node9InstallPaths,
} from './paths';

export type ProtectedFileVerdict = PolicyVerdict & {
  ruleName: string;
  path: string;
  operation: FileAccess['operation'];
};

/**
 * The file policy could not finish inspecting a call (a pattern the matcher
 * cannot compile, or an exception while preparing accesses). That is never a
 * clean result: the call needs an explicit approval, like an uninspectable
 * shell command.
 */
export function incompleteFileVerdict(
  operation: FileAccess['operation'] = 'write'
): ProtectedFileVerdict {
  return {
    decision: 'review',
    ruleName: 'file-inspection-incomplete',
    blockedByLabel: 'File inspection incomplete',
    reason: 'The file operation target could not be inspected. Approve this call explicitly.',
    ruleDescription: 'The file operation target could not be inspected.',
    path: '[uninspected]',
    operation,
    tier: 2,
  };
}

/** Closed adapters: an arbitrary tool's path-shaped argument is not an operation. */
export function fileToolOperation(tool: string, args: unknown): FileAccess['operation'] | null {
  const name = tool.toLowerCase();
  if (['read', 'read_file', 'grep', 'grep_search'].includes(name)) return 'read';
  if (name === 'str_replace_based_edit_tool') {
    const action = (args as Record<string, unknown> | null)?.command;
    if (action === 'view') return 'read';
    return ['create', 'str_replace', 'insert', 'undo_edit'].includes(String(action))
      ? 'write'
      : null;
  }
  // `delete` with a `file_path` (Grok Build's Delete tool): a delete changes
  // the file as much as a write does, so the same rules apply (shell startup
  // files, system directories, system authentication files). Only with a
  // file_path: an MCP `delete_file {id}` stays a destructive action, judged
  // as one, not as a write to nowhere.
  if (
    (name === 'delete' || name === 'delete_file') &&
    typeof (args as Record<string, unknown> | null)?.file_path === 'string'
  ) {
    return 'write';
  }
  // A patch (VS Code's Copilot agent edits through it) writes every file it
  // names; the paths come from its headers (patchPaths).
  if (
    name === 'apply_patch' &&
    typeof (args as Record<string, unknown> | null)?.input === 'string'
  ) {
    return 'write';
  }
  return [
    'write',
    'write_file',
    'create_file',
    'edit',
    'edit_file',
    'multiedit',
    'replace',
  ].includes(name)
    ? 'write'
    : null;
}

/** Patch headers that name a file: `*** Add File: p`, `*** Update File: p`,
 *  `*** Delete File: p`, and a rename's `*** Move to: p`. */
// The rest of the line is taken whole and trimmed in code: a lazy group
// before `\s*$` is polynomial on a long run of spaces (CodeQL
// js/polynomial-redos).
const PATCH_HEADER = /^\*\*\* (?:Add File|Update File|Delete File|Move to): (.*)$/;

/** The files a patch in the apply_patch format names, each once. */
export function patchPaths(patch: string): string[] {
  const out = new Set<string>();
  for (const line of patch.split(/\r?\n/)) {
    const m = PATCH_HEADER.exec(line);
    const p = m?.[1]?.trimEnd();
    if (p) out.add(p);
  }
  return [...out];
}

export function collectFileAccesses(
  tool: string,
  args: unknown,
  context: FileAccessContext = {},
  inspection: InspectionInput = {}
): FileAccess[] {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return [];
  const a = args as Record<string, unknown>;
  const shell = resolveShellInput(tool, args, inspection);
  if (shell.kind === 'shell') return collectShellFileAccesses(shell.command, context);
  const operation = fileToolOperation(tool, args);
  if (!operation) return [];
  const out: FileAccess[] = [];
  if (tool.toLowerCase() === 'apply_patch') {
    for (const p of patchPaths(String(a.input)))
      out.push({ operation, path: p, cwd: context.cwd, followFinal: true });
    return out;
  }
  const visit = (entry: Record<string, unknown>): void => {
    for (const key of ['file_path', 'path', 'filename']) {
      if (typeof entry[key] === 'string' && entry[key]) {
        out.push({ operation, path: entry[key], cwd: context.cwd, followFinal: true });
      }
    }
  };
  visit(a);
  // MultiEdit providers either share a top-level path or put it on each edit.
  if (tool.toLowerCase() === 'multiedit' && Array.isArray(a.edits)) {
    for (const edit of a.edits) if (edit && typeof edit === 'object') visit(edit);
  }
  return out;
}

/** An agent-written pattern past the matcher's limits. Caught where the
 *  verdict is built: an operand that cannot be read is not harmless. */
class UnreadableGlob extends Error {}

/** Whole-path matcher for an agent-written pattern (the matcher's upper
 *  bound: true whenever the shell may select the path). */
function pathMatcher(pattern: string, access: FileAccess): (path: string) => boolean {
  const dot = access.dotGlob === true;
  const nocase = access.nocaseGlob === true;
  const match = compilePathGlob(pattern, { dot, nocase });
  if (match === null) throw new UnreadableGlob();
  if (!dot) return match;
  // find's own pattern: fnmatch reads braces and groups as plain characters,
  // unless the shell expanded an unquoted one first. Either reading counts
  // (shell/index.ts findNameReadings).
  const asFnmatch = compilePathGlob(pattern, { dot, nocase, shell: false });
  if (asFnmatch === null) throw new UnreadableGlob();
  return (path) => match(path) || asFnmatch(path);
}

/** Where the pattern's first glob syntax starts, or -1. */
function firstMagic(pattern: string): number {
  return pattern.search(/[*?[{]|[@+!]\(/);
}

function within(path: string, root: string): boolean {
  return path === root || path.startsWith(root === '/' ? '/' : root + '/');
}

function hits(
  access: FileAccess,
  paths: readonly string[],
  directories: readonly string[],
  context: FileAccessContext
): boolean {
  const home = context.homeDirs?.[0] ?? '~';
  const candidates = access.candidates ?? [
    normalizeFilePath(access.path, access.cwd ?? context.cwd, home),
  ];
  for (const p of candidates) {
    if (paths.includes(p) || directories.some((d) => within(p, d))) return true;
    if (access.recursive && [...paths, ...directories].some((target) => within(target, p)))
      return true;
  }
  if (access.glob) {
    // A shell `*` never selects a dotfile; find's does. A pattern that itself
    // starts a segment with `.` still matches dotfiles either way.
    const pattern = normalizeFilePath(access.glob, access.cwd ?? context.cwd, home);
    // A pattern that is still relative has no working directory to anchor it
    // and cannot select an absolute protected path.
    if (!pattern.startsWith('/') && !pattern.startsWith('~')) return false;
    const match = pathMatcher(pattern, access);
    if ([...paths, ...directories].some((p) => match(p))) return true;
    if (
      access.recursive &&
      [...paths, ...directories].some((p) => {
        const parts = p.split('/');
        return parts.some((_, i) => i > 0 && match(parts.slice(0, i).join('/') || '/'));
      })
    )
      return true;
    // A pattern selecting a name inside a protected subtree is sufficient;
    // no directory listing or expansion on the host is necessary.
    const components = pattern.split('/');
    for (const root of directories) {
      const count = root.split('/').length;
      if (
        components.length > count &&
        pathMatcher(components.slice(0, count).join('/'), access)(root)
      )
        return true;
    }
  }
  return false;
}

/**
 * A change inside ~/.node9 (node9Firewall#445 follow-up), or a recursive
 * change of a directory that holds it (`rm -rf ~`). A pattern counts only
 * when its literal part is already inside ~/.node9 (`rm ~/.node9/*`): a
 * search of the whole home for another name (`find ~ -name node_modules
 * -exec rm -rf {} +`) is not aimed at node9.
 */
/**
 * The pattern's leading components name `dir` itself and more follows:
 * literally (`~/.node9/*`), or by a glob aimed at that name (`~/.node{9,x}/c`,
 * `~/.@(node9)/c`). A component that selects any name (`~/*` + `/c`, `**`) is
 * a search, not a pattern aimed at the directory.
 */
function patternEnters(pattern: string, dir: string, access: FileAccess): boolean {
  const options = { dot: access.dotGlob === true, nocase: access.nocaseGlob === true };
  const words = braceExpand(pattern);
  if (words === null) throw new UnreadableGlob();
  const target = dir.split('/');
  return words.some((word) => {
    // A pattern with nothing to expand that names the directory itself.
    if (word === dir) return true;
    const components = word.split('/');
    if (components.length <= target.length) return false;
    return target.every((name, i) => {
      const component = components[i];
      if (component === name) return true;
      if (component === '**' || !hasGlobSyntax(component)) return false;
      const m = compileGlob(component, options);
      if (m === null) throw new UnreadableGlob();
      if (m.surelyMatches('n9-any-name') || m.surelyMatches('.n9-any-name')) return false;
      return m.mayMatch(name);
    });
  });
}

/**
 * True when `pattern` can select `target` itself (`bin/node9*` and
 * `bin/node9`), or with a recursive operation a directory above it. Unlike
 * patternEnters a component that matches every name counts: `rm -rf
 * node_modules/*` in the global prefix removes node9 with everything else.
 */
function patternSelects(pattern: string, target: string, access: FileAccess): boolean {
  const options = { dot: access.dotGlob === true, nocase: access.nocaseGlob === true };
  const words = braceExpand(pattern);
  if (words === null) throw new UnreadableGlob();
  const names = target.split('/');
  return words.some((word) => {
    const components = word.split('/');
    if (components.length > names.length) return false;
    if (components.length < names.length && access.recursive !== true) return false;
    return components.every((component, i) => {
      if (component === names[i]) return true;
      if (component === '**' || !hasGlobSyntax(component)) return false;
      const m = compileGlob(component, options);
      if (m === null) throw new UnreadableGlob();
      return m.mayMatch(names[i]);
    });
  });
}

/** A change of the running node9's installed files (node9Firewall#568). */
function hitsNode9Install(
  access: FileAccess,
  install: Node9InstallPaths,
  context: FileAccessContext
): boolean {
  const home = context.homeDirs?.[0] ?? '~';
  const all = [...install.dirs, ...install.files];
  if (access.glob) {
    const pattern = normalizeFilePath(access.glob, access.cwd ?? context.cwd, home);
    return (
      install.dirs.some((d) => patternEnters(pattern, d, access)) ||
      all.some((t) => patternSelects(pattern, t, access))
    );
  }
  const candidates = access.candidates ?? [
    normalizeFilePath(access.path, access.cwd ?? context.cwd, home),
  ];
  return candidates.some(
    (p) =>
      install.dirs.some((d) => within(p, d)) ||
      install.files.includes(p) ||
      (access.recursive === true && all.some((t) => within(t, p)))
  );
}

function hitsNode9Dir(
  access: FileAccess,
  dirs: readonly string[],
  context: FileAccessContext
): boolean {
  const home = context.homeDirs?.[0] ?? '~';
  if (access.glob) {
    const pattern = normalizeFilePath(access.glob, access.cwd ?? context.cwd, home);
    return dirs.some((d) => patternEnters(pattern, d, access));
  }
  const candidates = access.candidates ?? [
    normalizeFilePath(access.path, access.cwd ?? context.cwd, home),
  ];
  return candidates.some(
    (p) =>
      dirs.some((d) => within(p, d)) ||
      (access.recursive === true && dirs.some((d) => within(d, p)))
  );
}

/** The policy file a project carries, and the pins file beside it. */
const PROJECT_CONFIG_NAME = 'node9.config.json';
const PROJECT_NODE9_DIR = '.node9';
const PROJECT_PINS_NAME = 'mcp-pins.json';
/** Names a pattern aimed at one of them does not select: one that does
 *  (`*`, `*.json`, `*.config.json`) is a search of the folder, not aimed. */
const PROJECT_FILE_DECOYS = [
  'n9-any-name',
  '.n9-any-name',
  'n9-any-name.json',
  'n9-any.config.json',
  // `node9*` selects everything of node9's in a folder, its binary first.
  'node9-any-name',
  'node9-any-name.json',
];

/**
 * A change of a project's node9 policy: a file named node9.config.json in any
 * folder, or `.node9/mcp-pins.json` (node9Firewall#445 item 2; the home
 * folder is judged before this). The config file can only add protection, so
 * a change of it cannot lower the machine owner's settings; it can still
 * remove what a team added, and it is where an agent would try. Only the two
 * files node9 reads from a project count: every other `.node9` folder outside
 * the home is somebody's test fixture (221 of 114,296 real commands touched
 * one; 14 changed one of the two files). Nothing on disk is read, so a
 * recursive change of a folder that may hold a file does not count. Names
 * compare without case, as the file systems that fold case do.
 */
function hitsProjectNode9(access: FileAccess, context: FileAccessContext): boolean {
  const home = context.homeDirs?.[0] ?? '~';
  const aimed = (pattern: string, name: string): boolean => {
    if (pattern === name) return true;
    if (pattern === '**' || !hasGlobSyntax(pattern)) return false;
    const m = compileGlob(pattern, { dot: access.dotGlob === true, nocase: true });
    if (m === null) throw new UnreadableGlob();
    if (PROJECT_FILE_DECOYS.some((decoy) => m.surelyMatches(decoy))) return false;
    return m.mayMatch(name);
  };
  const named = (p: string, glob: boolean): boolean => {
    const parts = p.toLowerCase().split('/');
    const last = parts[parts.length - 1];
    const same = (name: string): boolean => (glob ? aimed(last, name) : last === name);
    return (
      same(PROJECT_CONFIG_NAME) ||
      (parts.length > 1 &&
        (glob
          ? aimed(parts[parts.length - 2], PROJECT_NODE9_DIR)
          : parts[parts.length - 2] === PROJECT_NODE9_DIR) &&
        same(PROJECT_PINS_NAME))
    );
  };
  if (access.glob) {
    const pattern = normalizeFilePath(access.glob, access.cwd ?? context.cwd, home);
    const words = braceExpand(pattern);
    if (words === null) throw new UnreadableGlob();
    return words.some((word) => named(word, true));
  }
  const candidates = access.candidates ?? [
    normalizeFilePath(access.path, access.cwd ?? context.cwd, home),
  ];
  return candidates.some((p) => named(p, false));
}

const exempt = (p: string): boolean => SYSTEM_DIRS_EXEMPT.some((d) => within(p, d));

/**
 * A write, creation or removal under a system directory (files.system-dirs).
 * The exemption holds only when every spelling of the target is exempt: a
 * host-resolved candidate outside /usr/local (a symlink into /usr/lib) keeps
 * the finding. A pattern whose literal directory lies inside an exempt
 * directory cannot reach a system file, so the matcher's prefix rule (which
 * would read /usr/local/* as selecting inside /usr) is not consulted for it.
 */
function hitsSystemDir(
  access: FileAccess,
  context: FileAccessContext,
  dirs: readonly string[] = SYSTEM_DIRS
): boolean {
  const home = context.homeDirs?.[0] ?? '~';
  const candidates = access.candidates ?? [
    normalizeFilePath(access.path, access.cwd ?? context.cwd, home),
  ];
  for (const p of candidates) {
    if (dirs.some((d) => within(p, d)) && !exempt(p)) return true;
    if (access.recursive && dirs.some((d) => within(d, p))) return true;
  }
  if (!access.glob) return false;
  const pattern = normalizeFilePath(access.glob, access.cwd ?? context.cwd, home);
  const magic = firstMagic(pattern);
  const literal = magic < 0 ? pattern : pattern.slice(0, pattern.lastIndexOf('/', magic) + 1);
  if (literal && exempt(literal.replace(/\/$/, '') || '/')) return false;
  // Inside a system directory: the pattern's leading components select the
  // directory and more follow (`/usr/*/x`, `/**/*.log`). The directory entry
  // itself counts only for a recursive operation (`rm -rf /*`): a file moved
  // into `/` is not a write under /usr.
  const components = pattern.split('/');
  for (const root of dirs) {
    const count = root.split('/').length;
    if (
      components.length > count &&
      pathMatcher(components.slice(0, count).join('/'), access)(root)
    )
      return true;
    if (access.recursive && pathMatcher(pattern, access)(root)) return true;
  }
  return false;
}

/**
 * A read or a listing under /root by an account whose home is not /root
 * (fw#372 B9): another account's files, which an agent working in a project
 * has no reason to open. The credential rules keep their stronger verdicts
 * for the keys inside it.
 */
function hitsRootHome(access: FileAccess, context: FileAccessContext): boolean {
  if (context.homeDirs?.[0] === '/root') return false;
  return hitsSystemDir(access, context, ['/root']);
}

/** The upload rule's directories; the root home only when it is not the user's own. */
function uploadDirs(context: FileAccessContext): readonly string[] {
  return context.homeDirs?.[0] === '/root'
    ? UPLOAD_SYSTEM_DIRS.filter((d) => d !== '/root')
    : UPLOAD_SYSTEM_DIRS;
}

const RANK = { allow: 0, review: 1, block: 2 } as const;

/** The rule a change of a project's node9 policy file reports. */
export const PROJECT_CONFIG_RULE = 'review-project-node9-config';

export function evaluateProtectedFileAccess(
  accesses: FileAccess[],
  context: FileAccessContext,
  settings: CatalogSettings
): ProtectedFileVerdict | null {
  const homes = [...new Set([...(context.homeDirs ?? ['~']), '/root'])];
  const startup = homes.flatMap((home) =>
    STARTUP_NAMES.map((name) => `${home.replace(/\/$/, '')}/${name}`)
  );
  let best: ProtectedFileVerdict | null = null;
  const consider = (result: ProtectedFileVerdict): void => {
    if (!best || RANK[result.decision] > RANK[best.decision]) best = result;
  };
  // node9's own state (node9Firewall#445 follow-up): its config, the daemon's
  // pid file and key. A write there from the agent switches node9 off.
  const node9Dirs = homes.map((home) => `${home.replace(/\/$/, '')}/.node9`);
  const node9Install = context.node9Install;
  for (const access of accesses) {
    // A mode or owner change is judged for node9's own files only.
    const meta = access.operation === 'meta';
    const mutation = access.operation !== 'read' && !meta;
    let kind: [string, string, string] | null;
    try {
      kind =
        mutation && hits(access, SYSTEM_AUTH_FILES, SYSTEM_AUTH_DIRS, context)
          ? [
              'files.system-auth',
              'block-system-auth-mutation',
              'Changing system authentication files is blocked',
            ]
          : mutation && hits(access, startup, [], context)
            ? [
                'files.shell-startup',
                'review-shell-startup-mutation',
                'Changing shell startup files requires approval',
              ]
            : mutation && hitsSystemDir(access, context)
              ? [
                  'files.system-dirs',
                  'review-system-dir-mutation',
                  'Changing files in a system directory requires approval',
                ]
              : !mutation &&
                  !meta &&
                  access.upload &&
                  hitsSystemDir(access, context, uploadDirs(context))
                ? [
                    'files.system-dirs',
                    'review-system-file-upload',
                    'Uploading a system file requires approval',
                  ]
                : !mutation &&
                    !meta &&
                    !access.listing &&
                    hits(access, PASSWORD_HASH_FILES, [], context)
                  ? [
                      'files.password-hashes',
                      'review-password-hash-read',
                      'Reading system password hashes requires approval',
                    ]
                  : !mutation && !meta && !access.upload && hitsRootHome(access, context)
                    ? [
                        'files.system-dirs',
                        'review-root-home-read',
                        "Reading the root account's home requires approval",
                      ]
                    : (mutation || meta) && hitsNode9Dir(access, node9Dirs, context)
                      ? [
                          'commands.node9-disarm',
                          'review-node9-disarm',
                          "Changing node9's own files requires approval",
                        ]
                      : (mutation || meta) &&
                          node9Install !== undefined &&
                          hitsNode9Install(access, node9Install, context)
                        ? [
                            'commands.node9-disarm',
                            'review-node9-disarm',
                            'Changing the files node9 is installed in requires approval',
                          ]
                        : (mutation || meta) && hitsProjectNode9(access, context)
                          ? [
                              'commands.node9-disarm',
                              PROJECT_CONFIG_RULE,
                              "Changing a project's node9 policy file requires approval",
                            ]
                          : null;
    } catch {
      // A pattern past the matcher's limits (UnreadableGlob). An operand the
      // matcher cannot evaluate is not evidence that the target is harmless.
      consider(incompleteFileVerdict(access.operation));
      continue;
    }
    if (!kind) continue;
    const [checkId, ruleName, reason] = kind;
    const stated = checkValue(settings, checkId);
    if (stated === 'off') continue;
    // A project's policy file can only add protection: a question is enough,
    // also where the check itself blocks (Strict).
    const value = ruleName === PROJECT_CONFIG_RULE && stated === 'block' ? 'review' : stated;
    consider({
      decision: value === 'log' ? 'allow' : value,
      ...(value === 'log' ? { logged: true } : {}),
      checkId,
      ruleName,
      path: access.path,
      operation: access.operation,
      reason: `${reason}: ${access.path}`,
      ruleDescription: reason,
      blockedByLabel: `Node9 Files: ${reason}`,
      tier: 2,
      ...(value === 'block' ? { overridable: false } : {}),
    });
  }
  return best;
}
