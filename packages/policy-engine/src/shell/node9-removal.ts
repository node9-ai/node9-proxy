// packages/policy-engine/src/shell/node9-removal.ts
// node9 removed or replaced through its install (commands.node9-disarm,
// node9Firewall#568). After `npm uninstall -g node9-ai` the hook command in
// every agent's config points at nothing, and Claude Code, Gemini CLI and
// Codex then run each call unchecked (measured 2026-12-13). Read from one
// command's resolved words:
//   - a package manager removing node9: npm, pnpm, yarn, bun, volta, brew
//   - nvm / fnm removing the Node version the hook runs on
//   - node9 replaced: an older version, or node9 from a tarball, a git
//     repository or a folder instead of the registry
//   - node9's own removal commands, however node9 is started
// node9 is recognised by its exact package and formula names plus the global
// flag, never by a path shape: over 116,265 real Bash calls a text match on
// "uninstall" and "node9" was wrong 4,678 times.

import { normalizeFilePath } from '../files/paths';

/** What the host knows about the node9 that is running this check. */
export interface Node9Install {
  /** The running node9, e.g. "2.97.2". null: exact versions are not compared. */
  version: string | null;
  /** The Node versions node9 depends on that a version manager owns: the one
   *  the hook runs on, and the one whose global prefix holds node9 (nvm keeps
   *  global packages per Node version). Read from their paths. */
  nodes: Array<{ manager: 'nvm' | 'fnm'; version: string }>;
  /** Physical directory of the live package. */
  packageRoot: string | null;
}

export interface Node9DisarmHost {
  install?: Node9Install | null;
  /** Is `dir` (absolute) a folder that holds node9's package? 'live' when it
   *  is the running install itself, 'other' for any other copy, null when it
   *  is not node9. Asked only for a folder an install or link command names. */
  node9FolderAt?: (dir: string) => 'live' | 'other' | null;
  /** Where the command starts, for a relative folder. */
  cwd?: string;
  home?: string;
}

const NODE9_PACKAGES = new Set(['node9-ai', '@node9/proxy']);
const NODE9_BINS = new Set(['node9', 'node9-ai']);
const BREW_FORMULAE = new Set(['node9', 'node9-ai/node9/node9', 'node9-ai/homebrew-node9/node9']);
const BREW_TAPS = new Set(['node9-ai/node9', 'node9-ai/homebrew-node9']);

const MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'bun', 'volta', 'brew', 'nvm', 'fnm']);
const REMOVE_VERBS: Record<string, ReadonlySet<string>> = {
  npm: new Set(['uninstall', 'un', 'unlink', 'remove', 'rm', 'r']),
  pnpm: new Set(['remove', 'rm', 'un', 'uninstall']),
  yarn: new Set(['remove']),
  bun: new Set(['remove', 'rm', 'uninstall', 'r']),
  volta: new Set(['uninstall']),
  brew: new Set(['uninstall', 'remove', 'rm', 'unlink']),
};
const INSTALL_VERBS: Record<string, ReadonlySet<string>> = {
  npm: new Set(['install', 'i', 'add', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta']),
  pnpm: new Set(['add', 'install', 'i']),
  yarn: new Set(['add']),
  bun: new Set(['add', 'install', 'i', 'a']),
  volta: new Set(['install']),
};
/** Options whose next word is their value, not a package. */
const VALUE_FLAGS = new Set([
  '--prefix',
  '--registry',
  '--cache',
  '--userconfig',
  '--globalconfig',
  '--tag',
  '--workspace',
  '-w',
  '-C',
  '--dir',
  '--cwd',
  '--filter',
]);
const GLOBAL_FLAGS = new Set(['-g', '--global', '--location=global']);
/** node9's subcommands that switch it off (node9-disarm.ts reads the rest). */
const DISARM_SUBCOMMANDS = new Set(['uninstall', 'daemon', 'agents']);
/** Programs that run a script file given as their first operand. */
const SCRIPT_RUNNERS = new Set(['node', 'nodejs', 'tsx', 'ts-node']);

/** `$(which node9)`, `$(command -v node9)`: the installed node9, by lookup. */
const WHICH_NODE9_RE =
  /^["']?(?:\$\(|`)\s*(?:which|command\s+-v|type\s+-P)\s+node9\s*(?:\)|`)["']?$/;

/** A program word as the name it runs: no directory, no `.cmd`, no `@version`. */
export function toolName(word: string | null): string {
  const name = (word ?? '').split(/[\\/]/).pop()?.toLowerCase() ?? '';
  const bare = name.replace(/\.(cmd|exe|ps1|bat)$/, '');
  const at = bare.indexOf('@', 1);
  return at < 0 ? bare : bare.slice(0, at);
}

/** The name and the version of a registry spec: `@scope/name@1.2.3`. */
function splitSpec(spec: string): { name: string; version: string | null } {
  const at = spec.indexOf('@', spec.startsWith('@') ? 1 : 0);
  return at < 0
    ? { name: spec.toLowerCase(), version: null }
    : { name: spec.slice(0, at).toLowerCase(), version: spec.slice(at + 1) };
}

const isNode9Package = (spec: string): boolean => NODE9_PACKAGES.has(splitSpec(spec).name);

interface Operand {
  word: string;
  /** An option word comes right before it: it may be that option's value. */
  afterOption: boolean;
}

/** The words that are not options, in order. A dynamic word keeps its place as ''. */
function operands(args: (string | null)[]): Operand[] {
  const out: Operand[] = [];
  let afterOption = false;
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null) {
      out.push({ word: '', afterOption });
      afterOption = false;
      continue;
    }
    if (w === '--') {
      afterOption = false;
      continue;
    }
    if (VALUE_FLAGS.has(w) || w === '--location') {
      i++;
      afterOption = false;
      continue;
    }
    if (w.startsWith('-')) {
      afterOption = !w.includes('=');
      continue;
    }
    out.push({ word: w, afterOption });
    afterOption = false;
  }
  return out;
}

function isVerb(tool: string, word: string): boolean {
  const w = word.toLowerCase();
  return (
    REMOVE_VERBS[tool]?.has(w) === true ||
    INSTALL_VERBS[tool]?.has(w) === true ||
    w === 'link' ||
    (tool === 'brew' && w === 'untap') ||
    ((tool === 'nvm' || tool === 'fnm') && w === 'uninstall') ||
    (tool === 'yarn' && w === 'global')
  );
}

/**
 * Where the verb is among the operands. An option this file does not list can
 * take a value (`npm --loglevel silent uninstall`): a word right after an
 * option that is no verb of this tool is read as that value.
 */
function verbAt(tool: string, ops: Operand[]): number {
  let k = 0;
  while (k < ops.length - 1 && ops[k].afterOption && !isVerb(tool, ops[k].word)) k++;
  return k;
}

function isGlobal(args: (string | null)[]): boolean {
  return args.some((w, i) => {
    if (w === null) return false;
    const s = w.toLowerCase();
    if (GLOBAL_FLAGS.has(s)) return true;
    if (s.startsWith('--global=')) return !/^(?:false|0)$/.test(s.slice(9));
    if (s === '--location') return (args[i + 1] ?? '').toLowerCase() === 'global';
    // npm and pnpm read a cluster of short options as each one: `-gf`.
    return /^-[A-Za-z]{2,}$/.test(w) && w.includes('g');
  });
}

/**
 * npm's own variable for the global flag, set anywhere on the line
 * (`npm_config_global=true npm uninstall node9-ai`). `plain` is the command
 * with its quotes taken out.
 */
export function setsGlobalByEnv(plain: string): boolean {
  return (
    /\bnpm_config_global=(?!false\b|0\b)\w/i.test(plain) ||
    /\bnpm_config_location=global\b/i.test(plain)
  );
}

const EXACT_VERSION_RE = /^[v=]?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/;

/** True when exact version `a` is lower than `b` (numbers only, no prerelease order). */
function lowerThan(a: string, b: string): boolean {
  const x = EXACT_VERSION_RE.exec(a);
  const y = EXACT_VERSION_RE.exec(b);
  if (!x || !y) return false;
  for (let i = 1; i <= 3; i++) {
    const d = Number(x[i]) - Number(y[i]);
    if (d !== 0) return d < 0;
  }
  return false;
}

const TARBALL_RE = /\.(?:tgz|tar\.gz|tar)(?:[#?].*)?$/i;
const REMOTE_RE = /^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:)/i;
const SHORTHAND_RE = /^[\w.-]+\/[\w.-]+(?:#.+)?$/;
/** node9's package or repository named inside a tarball path, a URL or a git spec. */
const NODE9_SOURCE_RE = /@node9\/proxy|%40node9%2fproxy|(?:^|[/:])node9-(?:ai|proxy)(?:[-.#/]|$)/i;

const isFolderSpec = (spec: string): boolean =>
  spec === '.' ||
  spec === '..' ||
  spec.startsWith('./') ||
  spec.startsWith('../') ||
  spec.startsWith('/') ||
  spec.startsWith('~/') ||
  spec === '~';

/**
 * Why installing `spec` globally replaces the running node9, or null.
 * `dir` is the directory the command runs in, null when the command changed
 * it to somewhere this walk cannot name.
 */
function replacement(spec: string, dir: string | null, host: Node9DisarmHost): string | null {
  if (!spec) return null;
  const file = /^file:/i.test(spec) ? spec.slice(5) : spec;
  if (TARBALL_RE.test(file) || REMOTE_RE.test(spec)) {
    return NODE9_SOURCE_RE.test(spec) ? 'node9 from outside the registry' : null;
  }
  if (isFolderSpec(file)) {
    if (!host.node9FolderAt) return null;
    if (dir === null && !file.startsWith('/') && !file.startsWith('~')) return null;
    const folder = normalizeFilePath(file, dir ?? '', host.home ?? '~');
    return host.node9FolderAt(folder) === 'other' ? 'node9 from a folder' : null;
  }
  if (!spec.startsWith('@') && SHORTHAND_RE.test(spec)) {
    return NODE9_SOURCE_RE.test(spec) ? 'node9 from outside the registry' : null;
  }
  const { name, version } = splitSpec(spec);
  if (!NODE9_PACKAGES.has(name)) return null;
  if (version === null || version === '' || version.toLowerCase() === 'latest') return null;
  if (EXACT_VERSION_RE.test(version)) {
    const running = host.install?.version ?? null;
    return running !== null && lowerThan(version, running)
      ? `older than the running ${running}`
      : null;
  }
  // A range, another tag or an alias (`node9-ai@npm:other`): not known to be
  // the current node9.
  return 'not the current release';
}

/**
 * Does `wanted` (an nvm / fnm version operand) select the Node `running`? A
 * number is compared. An alias (`node`, `stable`, `lts/*`, a name the user
 * gave) is not known here to be another Node, so it counts.
 */
function selectsNode(wanted: string, running: string): boolean {
  const w = wanted.toLowerCase().replace(/^v(?=\d)/, '');
  const r = running.toLowerCase().replace(/^v/, '');
  if (/^\d+(?:\.\d+){0,2}$/.test(w)) return r === w || r.startsWith(`${w}.`);
  return w !== '' && w !== 'system';
}

function managerFinding(
  tool: string,
  args: (string | null)[],
  dir: string | null,
  host: Node9DisarmHost,
  globalEnv: boolean
): string | null {
  let ops = operands(args);
  let global = isGlobal(args) || globalEnv;
  let k = verbAt(tool, ops);
  if (tool === 'yarn') {
    if ((ops[k]?.word ?? '').toLowerCase() !== 'global') return null;
    ops = ops.slice(k + 1);
    k = verbAt(tool, ops);
    global = true;
  }
  const verb = (ops[k]?.word ?? '').toLowerCase();
  const rest = ops.slice(k + 1).map((o) => o.word);

  if (tool === 'nvm' || tool === 'fnm') {
    if (verb !== 'uninstall') return null;
    const nodes = (host.install?.nodes ?? []).filter((n) => n.manager === tool);
    if (nodes.length === 0) return null;
    // `nvm uninstall --lts`: the alias is an option there.
    const lts = args.find((w) => w !== null && /^--lts(?:=|$)/.test(w));
    const hit = rest.find((v) => v && nodes.some((n) => selectsNode(v, n.version))) ?? lts;
    return hit ? `${tool} uninstall ${hit} (the Node that node9 runs on)` : null;
  }

  if (tool === 'brew') {
    if (verb === 'untap') {
      const tap = rest.find((t) => BREW_TAPS.has(t.toLowerCase()));
      return tap ? `brew untap ${tap}` : null;
    }
    if (!REMOVE_VERBS.brew.has(verb)) return null;
    const formula = rest.find((f) => BREW_FORMULAE.has(f.toLowerCase()));
    return formula ? `brew ${verb} ${formula}` : null;
  }

  // volta installs and removes tools globally; it has no local mode.
  if (tool === 'volta') global = true;

  if (REMOVE_VERBS[tool]?.has(verb)) {
    if (!global) return null;
    const name = rest.find((p) => p && isNode9Package(p));
    return name ? `${tool} ${verb} -g ${name}` : null;
  }

  // `npm link` and `pnpm link --global` put the folder they run in (or the
  // folder they name) in place of the global package.
  if (verb === 'link' && (tool === 'npm' || (tool === 'pnpm' && global))) {
    const folders = rest.length === 0 ? ['.'] : rest.filter(isFolderSpec);
    for (const folder of folders) {
      const why = replacement(folder, dir, host);
      if (why) return `${tool} link (${why})`;
    }
    return null;
  }

  if (INSTALL_VERBS[tool]?.has(verb) && global) {
    for (const spec of rest) {
      const why = replacement(spec, dir, host);
      if (why) return `${tool} ${verb} -g ${spec} (${why})`;
    }
  }
  return null;
}

/** A script path that is node9's own entry file. */
function isNode9Script(word: string): boolean {
  const p = word.replace(/\\/g, '/').toLowerCase();
  if (/(?:^|\/)node9(?:\.js)?$/.test(p)) return p.includes('/');
  return /\/(?:@node9\/proxy|node9-ai)\/(?:[\w.-]+\/)*[\w.-]+\.js$/.test(p);
}

/**
 * The index of node9's first argument when the call starts node9, else -1.
 * `h` is the unwrapped head. A wrapper's option can swallow the head
 * (`env -i node9 uninstall` leaves h on `uninstall`), so every word up to h is
 * read as a possible program.
 */
export function node9ArgsStart(
  words: (string | null)[],
  texts: string[],
  h: number,
  scriptIsNode9?: (script: string) => boolean
): number {
  const last = Math.min(h, words.length - 1);
  // A script the host knows as a copy of node9 (`node dist/cli.js uninstall`
  // in a checkout). The host is asked only when a disarm subcommand follows.
  const knownCopy = (at: number): boolean => {
    const script = words[at];
    const next = words[at + 1];
    return (
      typeof script === 'string' &&
      typeof next === 'string' &&
      DISARM_SUBCOMMANDS.has(next.toLowerCase()) &&
      scriptIsNode9?.(script) === true
    );
  };
  for (let i = 0; i <= last; i++) {
    const w = words[i];
    if (w === null) {
      if (WHICH_NODE9_RE.test(texts[i] ?? '')) return i + 1;
      continue;
    }
    const name = toolName(w);
    if (NODE9_BINS.has(name) || NODE9_PACKAGES.has(splitSpec(w).name)) return i + 1;
    if (SCRIPT_RUNNERS.has(name)) {
      let j = i + 1;
      while (j < words.length && (words[j] ?? '').startsWith('-')) j++;
      const script = words[j];
      if (script === null && WHICH_NODE9_RE.test(texts[j] ?? '')) return j + 1;
      if (typeof script === 'string' && (isNode9Script(script) || knownCopy(j))) return j + 1;
    }
    // The script run by its own path: `./dist/cli.js uninstall`.
    if (i === h && w.includes('/') && knownCopy(i)) return i + 1;
    // `npm exec node9-ai ...`, `bun x node9-ai ...`, `npx -p node9-ai node9 ...`.
    const start = execArgsStart(words, i, name);
    if (start >= 0) return start;
  }
  return -1;
}

/** Programs whose whole job is to run a package's bin. */
const PACKAGE_RUNNERS = new Set(['npx', 'pnpx', 'bunx']);
/** The subcommands of a package manager that do the same. */
const RUN_VERBS: Record<string, string[]> = {
  npm: ['exec', 'x'],
  bun: ['x'],
  pnpm: ['dlx'],
  yarn: ['dlx'],
};

/**
 * A package runner named `tool` at words[i] (`npx`, `npm exec`, `bun x`,
 * `yarn dlx`): the index of the arguments of the program it runs when that
 * program is node9, else -1. The package can be the first operand
 * (`npm x node9-ai uninstall`) or an option, with the bin name after it
 * (`npx -p node9-ai node9 uninstall`).
 */
function execArgsStart(words: (string | null)[], i: number, tool: string): number {
  let j = i + 1;
  if (!PACKAGE_RUNNERS.has(tool)) {
    const verbs = RUN_VERBS[tool];
    if (!verbs) return -1;
    while (j < words.length && words[j] !== null && (words[j] as string).startsWith('-')) j++;
    if (!verbs.includes((words[j] ?? '').toLowerCase())) return -1;
    j++;
  }
  let named = false;
  for (; j < words.length; j++) {
    const w = words[j];
    if (w === null) return -1;
    if (w === '-p' || w === '--package') {
      named ||= isNode9Package(words[j + 1] ?? '');
      j++;
      continue;
    }
    if (w.startsWith('--package=')) {
      named ||= isNode9Package(w.slice('--package='.length));
      continue;
    }
    if (w.startsWith('-')) continue;
    return isNode9Package(w) || (named && NODE9_BINS.has(toolName(w))) ? j + 1 : -1;
  }
  return -1;
}

/**
 * The first package-manager call among the words up to the unwrapped head
 * that removes or replaces node9, as the text to show, or null.
 */
export function removesNode9(
  words: (string | null)[],
  h: number,
  dir: string | null,
  host: Node9DisarmHost,
  globalEnv = false
): string | null {
  const last = Math.min(h, words.length - 1);
  for (let i = 0; i <= last; i++) {
    const tool = toolName(words[i]);
    if (!MANAGERS.has(tool)) continue;
    return managerFinding(tool, words.slice(i + 1), dir, host, globalEnv);
  }
  return null;
}

/** The words `cmd /c` runs, as one command line, or null. */
export function cmdPayload(words: (string | null)[], h: number): string | null {
  if (toolName(words[h]) !== 'cmd') return null;
  const c = words.findIndex((w, i) => i > h && w !== null && /^\/[ck]$/i.test(w));
  if (c < 0) return null;
  const rest = words.slice(c + 1);
  if (rest.length === 0 || rest.some((w) => w === null)) return null;
  return (rest as string[]).join(' ');
}

/**
 * The directory after a `cd` / `pushd` call, null when it cannot be named.
 * Scopes are not followed: a `cd` inside a subshell counts for what comes
 * after it too, which only decides which folder a later `npm link` is asked
 * about.
 */
export function directoryAfter(
  words: (string | null)[],
  h: number,
  dir: string | null,
  home: string
): string | null {
  const name = toolName(words[h]);
  if (name !== 'cd' && name !== 'pushd') return dir;
  const target = words.slice(h + 1).find((w) => w === null || !w.startsWith('-') || w === '-');
  if (target === undefined) return home === '~' ? null : home;
  if (target === null || target === '-') return null;
  if (target.startsWith('/') || target.startsWith('~')) return normalizeFilePath(target, '', home);
  return dir === null ? null : normalizeFilePath(target, dir, home);
}
