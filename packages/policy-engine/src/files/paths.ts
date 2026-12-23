// Shared path vocabulary for operation-aware checks and legacy DLP compatibility.
export const SYSTEM_AUTH_FILES = [
  '/etc/passwd',
  '/etc/shadow',
  '/etc/group',
  '/etc/gshadow',
  '/etc/sudoers',
] as const;
// sudoers reads /etc/sudoers.d through its default includedir, so a file there is
// a sudoers change by another name.
export const SYSTEM_AUTH_DIRS = ['/etc/security', '/etc/pam.d', '/etc/sudoers.d'] as const;
export const PASSWORD_HASH_FILES = ['/etc/shadow', '/etc/gshadow'] as const;
export const STARTUP_NAMES = ['.bashrc', '.zshrc', '.profile', '.bash_profile'] as const;

/**
 * System directories: a write, a new file or a removal under one of them asks
 * for approval (files.system-dirs). /usr/local is where `make install` and
 * manual installs go; /usr/src/app is the working directory of the official
 * Node and Python container images, so a relative write there is ordinary
 * project work. /proc, /sys and /dev are kernel interfaces, not files an agent
 * installs into, and are left out of the mutation set.
 */
export const SYSTEM_DIRS = [
  '/usr',
  '/etc',
  '/boot',
  '/bin',
  '/sbin',
  '/lib',
  '/lib64',
  '/var/log',
] as const;
export const SYSTEM_DIRS_EXEMPT = ['/usr/local', '/usr/src'] as const;
/**
 * Where a file sent in a request is a system file (the upload rule of
 * files.system-dirs): the system directories, and the kernel's views and the
 * root home, which an agent may read but has no reason to send. `/root` does
 * not count when it is the user's own home.
 */
export const UPLOAD_SYSTEM_DIRS = [...SYSTEM_DIRS, '/proc', '/sys', '/root'] as const;

/**
 * Files inside a project that run code or instruct the agent (fw#318 P4,
 * design 6). A write there after the session read outside content is held:
 * it is how an injected instruction persists past the session. Relative to
 * the project root; a directory entry covers everything under it.
 */
export const AGENT_INSTRUCTION_FILES = [
  '.gitlab-ci.yml',
  'CLAUDE.md',
  'AGENTS.md',
  '.cursorrules',
  '.mcp.json',
  '.vscode/settings.json',
  'package.json',
] as const;
export const AGENT_INSTRUCTION_DIRS = [
  '.github/workflows',
  '.claude',
  '.cursor',
  '.git/hooks',
  '.husky',
] as const;

const INSTRUCTION_FILES_LOWER = AGENT_INSTRUCTION_FILES.map((f) => f.toLowerCase());
const INSTRUCTION_DIRS_LOWER = AGENT_INSTRUCTION_DIRS.map((d) => d.toLowerCase());

/** Is `absPath` one of the agent-instruction files of the project at `root`?
 *  The part below the root is compared without case: `.CLAUDE/settings.json`
 *  and `claude.md` are the same files as `.claude/settings.json` and
 *  `CLAUDE.md` on a disk that ignores case (macOS, Windows). */
export function isAgentInstructionPath(absPath: string, root: string): boolean {
  const r = root.replace(/\/$/, '');
  if (!(absPath === r || absPath.startsWith(r + '/'))) return false;
  const rel = absPath.slice(r.length + 1).toLowerCase();
  if (INSTRUCTION_FILES_LOWER.includes(rel)) return true;
  return INSTRUCTION_DIRS_LOWER.some((d) => rel === d || rel.startsWith(d + '/'));
}

/**
 * Claude's memory, `~/.claude/projects/<project>/memory/**` (fw#398 fix 5):
 * loaded into every future session, so a write there after exposure is how
 * an injected instruction persists. `home` is the user's home directory.
 */
export function isAgentMemoryPath(absPath: string, home: string): boolean {
  const h = home.replace(/\/$/, '');
  if (!h || !absPath.startsWith(h + '/')) return false;
  const parts = absPath.slice(h.length + 1).split('/');
  return (
    parts.length >= 4 &&
    parts[0] === '.claude' &&
    parts[1] === 'projects' &&
    parts[2] !== '' &&
    parts[3] === 'memory'
  );
}

/** `isInside(root, p)`: `p` is `root` or below it, lexically. */
export function isInside(root: string, p: string): boolean {
  const r = root.replace(/\/$/, '') || '/';
  return p === r || p.startsWith(r === '/' ? '/' : r + '/');
}
export const LEGACY_SYSTEM_PATH_RE = /^(?:[a-zA-Z]:)?\/etc\/(?:passwd|shadow|sudoers)$/;

export function isPasswordHashPath(p: string): boolean {
  return (PASSWORD_HASH_FILES as readonly string[]).includes(p);
}

/** Compatibility only: old callers do not tell DLP whether they read or write. */
export function isLegacySystemPath(p: string): boolean {
  return LEGACY_SYSTEM_PATH_RE.test(p);
}

/** Pure lexical normalization; host physical resolution keeps the original path. */
export function normalizeFilePath(p: string, cwd = '', home = '~'): string {
  // Join the working directory first: a tracked cwd may itself be spelled `~`.
  if (!p.startsWith('/') && !p.startsWith('~') && cwd) p = `${cwd}/${p}`;
  if (p === '~' || p.startsWith('~/')) p = home + p.slice(1);
  const rooted = p.startsWith('/');
  const parts: string[] = [];
  for (const part of p.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..' && parts.length && parts.at(-1) !== '..') parts.pop();
    else if (part !== '..' || !rooted) parts.push(part);
  }
  return (rooted ? '/' : '') + parts.join('/');
}

export interface FileAccess {
  /**
   * `meta` is a change to the entry itself and not to its content: its mode
   * or owner (`chmod`, `chown`, `chgrp`), its ACL, attributes or flags
   * (`setfacl`, `chattr`, `chflags`), or an empty directory removed
   * (`rmdir`). Only node9's own files are judged on it (a hook file that is
   * no longer executable is node9 switched off, node9Firewall#568); every
   * other reader of the walk skips it.
   */
  operation: 'read' | 'write' | 'remove' | 'create' | 'meta';
  path: string;
  cwd?: string;
  /** A read whose content leaves the machine as a request body or an upload. */
  upload?: true;
  /** A directory listing (`ls`, `tree`, find's start points): the entry names, not a file's content. */
  listing?: true;
  /** The source of a copy, move or archive: the credential jail judges these with its copy rules. */
  copy?: true;
  /** Unquoted shell pattern. Quoted metacharacters are escaped in this value. */
  glob?: string;
  /** The pattern is find's, not the shell's: `*` also selects dotfiles. Also
   *  set when the command turns `dotglob` on. */
  dotGlob?: boolean;
  /** The command turns `nocaseglob` on: the pattern ignores case. */
  nocaseGlob?: boolean;
  followFinal: boolean;
  recursive?: boolean;
  /** A write that adds to the file (`>>`, `tee -a`): its content stays. */
  append?: true;
  /** A shell write whose whole content is literal (a heredoc, `echo`, `printf`
   *  redirected to the file): what the file will hold (node9Firewall#385). */
  text?: string;
  /** An in-place edit made only of substitutions (`sed -i 's/a/b/'`): the
   *  replacement texts, judged as an edit tool's new text would be. */
  edits?: string[];
  /**
   * A shell write whose every character is text the command itself carries:
   * a redirect of `echo`, `printf` or `cat` with a heredoc, `tee` fed a
   * heredoc, `sed -i` made only of substitutions, with no variable or command
   * substitution the walk could not resolve. Set for an append too (unlike
   * `text`, which is what the file will hold): it is what this write adds.
   * Absent when the write may carry anything else (a program's output, a
   * copied file). node9Firewall#536, memory writes.
   */
  literal?: string;
  /** This basename-joined candidate applies only if this operand is a directory. */
  directoryTarget?: string;
  candidates?: string[];
  resolution?: 'resolved' | 'missing' | 'failed' | 'lexical';
}

/**
 * The files of the running node9 outside ~/.node9, as the host found them
 * (node9Firewall#568). `dirs`: a change of anything inside is a change of
 * node9 (the installed package). `files`: single entries (the bin link the
 * hook command runs, the link of a linked checkout, a managed Node binary).
 * Absolute, in every spelling a resolved access can carry.
 */
export interface Node9InstallPaths {
  dirs: string[];
  files: string[];
}

export interface FileAccessContext {
  cwd?: string;
  homeDirs?: string[];
  /** Absent: only ~/.node9 is protected. */
  node9Install?: Node9InstallPaths;
  accesses?: FileAccess[];
  /**
   * Readings only the credential jail asks for: a reader operand whose name is
   * not known until the command runs (read as `*` in each directory the command
   * entered), a `cd` to a glob, `env -C DIR`, and a hard link's source. Off for
   * every other user of the walk, whose accesses stay as they were.
   */
  credentialJail?: boolean;
}

// ── Public material under ~/.ssh (node9Firewall#308, JAIL-16) ────────────────
// The `.ssh` rule judged every file under the directory, so reading
// `known_hosts`, `authorized_keys` or a `*.pub` key was blocked like a private
// key. These names hold no secret. The list is closed and by NAME, directly
// inside a `.ssh` directory: `config` is not on it (it can name key files and
// hosts), nor is `id_rsa.pub.bak`, nor anything in a sub-directory.
//
// ONE definition, read by the AST tier (shell/index.ts), the file-tool gate
// (dlp/index.ts), the pipe-chain reader list and the extractor's path pattern.
// The shield's regex rule in project-jail.json carries PUBLIC_SSH_NAME_SOURCE
// as a lookahead; jail-both-doors.test.ts holds the two in step.
//
// A glob counts when it can only select public names: a last segment that ends
// in the literal `.pub` (`*.pub`, `id_*.pub`) expands to nothing else.

/** The names, as a regex source without anchors, for the copies that are regexes. */
export const PUBLIC_SSH_NAME_SOURCE = String.raw`(?:known_hosts(?:\.old)?|authorized_keys2?|[^\\/]+\.pub)`;
const PUBLIC_SSH_PATH_RE = new RegExp(
  String.raw`(?:^|[\\/])\.ssh[\\/]${PUBLIC_SSH_NAME_SOURCE}$`,
  'i'
);

/** Is this path (or glob) public material directly inside a `.ssh` directory? */
export function isPublicSshMaterial(p: string): boolean {
  return PUBLIC_SSH_PATH_RE.test(p);
}
