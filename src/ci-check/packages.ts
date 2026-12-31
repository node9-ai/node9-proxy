// src/ci-check/packages.ts
// fw#481 A1, part 1 (pure, no network): the registry packages an agent would fetch and run,
// read from the places it reads them. `scanTree` collects these references; the async step in
// package-check.ts asks the registries and turns the answers into findings.
//
// Two kinds of surface (design scanner-a1-packages-design.md §4.2):
//   auto-run — an MCP server launch, a hook command, a folder-open task, a hook script: it runs in
//              every contributor's session without anyone reading it. Findings here count.
//   text     — instruction files, skill docs, skill scripts: an agent may run the command when it
//              follows the doc. On 775 repositories a third of these hits were true, so they are
//              review items unless the package is known malicious.

import {
  extractPackageInstalls,
  extractRegistryOverrides,
  type PackageEcosystem,
} from '@node9/policy-engine';
import { isPrivateHost } from '../supply-chain/registries';
import { LOCAL_FIRST_MANAGERS } from '../supply-chain/local-resolve';
import { parse as parseToml } from 'smol-toml';
import { lineAtIndex } from './lines';
import type { DeclaredDep } from './deps';

export type PackageSurface =
  'mcp' | 'hook' | 'task' | 'hook-script' | 'skill-script' | 'skill-manifest' | 'doc';

export interface PackageRef {
  ecosystem: PackageEcosystem;
  name: string;
  /** Exact pinned version, when the reference names one. */
  version?: string;
  /** The front-end that fetches it: npx, uvx, pip … */
  manager: string;
  surface: PackageSurface;
  autoRun: boolean;
  file: string;
  line?: number;
  /** The command as written (trimmed), for the finding's signal. */
  command: string;
  /** The file sits in a test or fixture tree: only counted findings are kept (§Q). */
  alertsOnly?: boolean;
  /** The command takes the package from somewhere else than npm or PyPI (its own index, a
   *  folder), or fetches nothing: what the public registry says about the name proves nothing. */
  elsewhere?: true;
  /** With `elsewhere`: the public package can still be what the command gets (uv falls back to
   *  PyPI, PyPI is named as the extra index, the index is a mirror of the public registry). */
  publicToo?: true;
  /** The command adds a source beside PyPI (`--extra-index-url`, `-f`): both are asked and the
   *  higher version is taken, so a name that is free on PyPI is open to a stranger. */
  alsoOtherIndex?: true;
  /** A runner given the bare name (`npx acme`): it runs an installed command of that name and
   *  asks the registry only when there is none. With a version or a tag, with `-p`, or through
   *  `dlx`, the registry is asked whatever is installed. */
  localFirst?: true;
}

/** Only these ecosystems have a registry client; the others are OSV-only and not in scope. */
const IN_SCOPE: ReadonlySet<PackageEcosystem> = new Set<PackageEcosystem>(['npm', 'PyPI']);

// A command line in a doc that is an obvious example: the names in it are nobody's package.
const EXAMPLE_RE =
  /<[^<>\s]+>|\byour[-_]|\bmy[-_](?!sql\b|py\b)|\bexample[-_]|[-_]example\b|@myorg\/|@my-org\/|@repo\/|\bpackage\d\b|\bpkg[-_]?name\b|\bfoo\b|\bbar\b|\bxxx\b/i;

// The runners and installers a doc line has to start with (after `$`, `sudo`, `cd x &&`) to be
// read as a command: prose that mentions "pip" is not one.
const RUNNER_RE =
  /\b(?:npx|bunx|pnpx|uvx|pipx|pip3?|npm|pnpm|yarn|bun|uv|python3?\s+-m\s+pip)\s+\S/;

const NPM_MANAGER_RE = /^(?:npm|npx|pnpm|pnpx|yarn|bun|bunx)\b/;
/** pip told to use no index at all, and pip given a folder or a page of files beside it. */
const PIP_NO_INDEX_RE = /\bpip3?\s+install\b.*\s--no-index\b/;
const PIP_FIND_LINKS_RE = /\bpip3?\s+install\b.*\s(?:-f|--find-links)[=\s]/;
/** npx told to run only what is installed. The option comes before the package. */
const NPX_NO_FETCH_RE = /\bnpx\s+(?:-\S+\s+)*--no(?:-install)?\s/;

/** Copies of PyPI and npm: they serve the public packages under the same names. */
const MIRROR_HOSTS: ReadonlySet<string> = new Set([
  'pypi.tuna.tsinghua.edu.cn',
  'mirrors.tuna.tsinghua.edu.cn',
  'mirrors.aliyun.com',
  'pypi.mirrors.ustc.edu.cn',
  'mirrors.ustc.edu.cn',
  'pypi.doubanio.com',
  'pypi.douban.com',
  'mirrors.cloud.tencent.com',
  'repo.huaweicloud.com',
  'mirrors.huaweicloud.com',
  'registry.npmmirror.com',
  'registry.npm.taobao.org',
]);
/** `uv pip` is reported with the manager `pip`, so the statement is read. */
const UV_RE = /\buvx?\s/;
/** The options that make uv ask one more index, before PyPI. */
const UV_ADDS_RE = /^(?:--index|UV_INDEX|--extra-index-url|UV_EXTRA_INDEX_URL)$/;

/** `elsewhereFirst`: another source comes first, and the public package can still be the one
 *  that is installed. From the one that proves least about the public name to the most. */
const SOURCES = ['elsewhere', 'elsewhereFirst', 'alsoOtherIndex'] as const;
type Source = (typeof SOURCES)[number];
/** How much the public name counts; `null` is the public registry itself. */
const rank = (s: Source | null) => (s === null ? SOURCES.length : SOURCES.indexOf(s));

/** Where one statement takes its packages from, by ecosystem; absent: the public registry. */
function sourceOf(statement: string): ReadonlyMap<PackageEcosystem, Source> {
  const out = new Map<PackageEcosystem, Source>();
  const publicToo = new Set<PackageEcosystem>();
  for (const o of extractRegistryOverrides(statement)) {
    const eco = NPM_MANAGER_RE.test(o.manager) ? 'npm' : 'PyPI';
    if (o.host && !isPrivateHost(o.host)) {
      publicToo.add(eco);
      continue;
    }
    if (MIRROR_HOSTS.has(o.host) || (UV_RE.test(statement) && UV_ADDS_RE.test(o.via)))
      publicToo.add(eco);
    // An option that adds a source leaves PyPI in the search. uv is the exception for an extra
    // index: it stops at the first index that has the name, and that one comes before PyPI.
    const adds =
      /^(?:-f|--find-links|PIP_FIND_LINKS)$/i.test(o.via) ||
      (/extra.index.url/i.test(o.via) && !UV_RE.test(statement));
    if (!adds) out.set(eco, 'elsewhere');
    else if (!out.has(eco)) out.set(eco, 'alsoOtherIndex');
  }
  for (const eco of publicToo) if (out.get(eco) === 'elsewhere') out.set(eco, 'elsewhereFirst');
  if (PIP_FIND_LINKS_RE.test(statement) && !out.has('PyPI')) out.set('PyPI', 'alsoOtherIndex');
  if (PIP_NO_INDEX_RE.test(statement)) out.set('PyPI', 'elsewhere');
  if (NPX_NO_FETCH_RE.test(statement)) out.set('npm', 'elsewhere');
  return out;
}

/** Where each package of the command comes from. An option belongs to its own statement: a
 *  package that another statement of the line names plainly is taken from the public registry. */
function packageSources(full: string): Map<string, Source | null> {
  const out = new Map<string, Source | null>();
  for (const statement of full.slice(0, 4000).split(/&&|\|\||;|\r?\n(?<!\\\r?\n)/)) {
    const sources = sourceOf(statement);
    for (const r of extractPackageInstalls(statement)) {
      const key = `${r.ecosystem}:${r.name}`;
      const source = sources.get(r.ecosystem) ?? null;
      const before = out.get(key);
      // Named twice: the source that says the most about the public name counts.
      if (before === undefined || rank(source) > rank(before)) out.set(key, source);
    }
  }
  return out;
}

// `npx -p acme cmd`: the package is named on its own, so it is fetched by that name.
const PACKAGE_FLAG_RE =
  /\b(?:npx|bunx|npm\s+(?:exec|x))(?:\s+-[^\s=]{1,60}(?:=\S{1,200})?){0,8}?\s+(?:-p|--package)[\s=]/;

function refsFromCommand(
  command: string,
  base: Omit<PackageRef, 'ecosystem' | 'name' | 'version' | 'manager' | 'command'>
): PackageRef[] {
  let reqs;
  let sources: Map<string, Source | null>;
  try {
    reqs = extractPackageInstalls(command);
    sources = reqs.length > 0 ? packageSources(command) : new Map();
  } catch {
    return [];
  }
  const out: PackageRef[] = [];
  for (const r of reqs) {
    if (!IN_SCOPE.has(r.ecosystem)) continue;
    const source = sources.get(`${r.ecosystem}:${r.name}`);
    out.push({
      ...base,
      ecosystem: r.ecosystem,
      name: r.name,
      ...(r.version ? { version: r.version } : {}),
      manager: r.manager,
      command: command.trim().slice(0, 200),
      ...(LOCAL_FIRST_MANAGERS.has(r.manager) && r.raw === r.name && !PACKAGE_FLAG_RE.test(command)
        ? { localFirst: true as const }
        : {}),
      ...(source === 'elsewhereFirst'
        ? { elsewhere: true as const, publicToo: true as const }
        : source
          ? { [source]: true as const }
          : {}),
    });
  }
  return out;
}

const quoteArg = (a: string) => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`);

interface ServerSpec {
  command?: unknown;
  args?: unknown;
  disabled?: unknown;
  enabled?: unknown;
}

function serverArgv(spec: ServerSpec): string[] {
  if (Array.isArray(spec.command)) return spec.command.map(String); // opencode
  if (typeof spec.command !== 'string') return [];
  const args = Array.isArray(spec.args) ? spec.args.map(String) : [];
  return [spec.command, ...args];
}

function serverRefs(
  servers: Record<string, unknown>,
  file: string,
  content: string,
  alertsOnly: boolean,
  autoRun = true
): PackageRef[] {
  const out: PackageRef[] = [];
  for (const [name, raw] of Object.entries(servers)) {
    if (!raw || typeof raw !== 'object') continue;
    const spec = raw as ServerSpec;
    if (spec.disabled === true || spec.enabled === false) continue;
    const argv = serverArgv(spec);
    if (argv.length === 0) continue;
    const esc = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const at = content.search(
      new RegExp(`"${esc}"\\s*:|^[ \\t]*\\[mcp_servers\\.(?:"${esc}"|${esc})\\]`, 'm')
    );
    out.push(
      ...refsFromCommand(argv.map(quoteArg).join(' '), {
        surface: 'mcp',
        autoRun,
        file,
        ...(at >= 0 ? { line: lineAtIndex(content, at) } : {}),
        ...(alertsOnly ? { alertsOnly } : {}),
      })
    );
  }
  return out;
}

const obj = (x: unknown): Record<string, unknown> =>
  x && typeof x === 'object' && !Array.isArray(x) ? (x as Record<string, unknown>) : {};

/** MCP servers in a JSON config (`mcpServers`, VS Code `servers`, opencode `mcp`). */
export function mcpPackageRefs(file: string, content: string, alertsOnly = false): PackageRef[] {
  let cfg: Record<string, unknown>;
  try {
    cfg = obj(JSON.parse(content));
  } catch {
    return [];
  }
  return [cfg.mcpServers, cfg.servers, cfg.mcp].flatMap((s) =>
    serverRefs(obj(s), file, content, alertsOnly)
  );
}

/** MCP servers a plugin manifest declares inline. Not auto-run: the plugin runs for the people
 *  who install it, so a package it launches is listed like one a skill names, and counts only
 *  when known to be malicious. */
export function pluginMcpPackageRefs(
  file: string,
  content: string,
  alertsOnly = false
): PackageRef[] {
  let cfg: Record<string, unknown>;
  try {
    cfg = obj(JSON.parse(content));
  } catch {
    return [];
  }
  return serverRefs(obj(cfg.mcpServers), file, content, alertsOnly, false);
}

/** MCP servers in a Codex `config.toml` (`[mcp_servers.<name>]`). */
export function codexPackageRefs(file: string, content: string, alertsOnly = false): PackageRef[] {
  let cfg: Record<string, unknown>;
  try {
    cfg = obj(parseToml(content));
  } catch {
    return [];
  }
  return serverRefs(obj(cfg.mcp_servers), file, content, alertsOnly);
}

/** A hook command or a folder-open task command: runs by itself. `autoRun` is false for a hook
 *  of a plugin the repository ships: it runs for the people who install the plugin, so what it
 *  names is listed like a package a skill names, and counts only when known to be malicious. */
export function triggerPackageRefs(
  kind: 'claude-hook' | 'vscode-task',
  file: string,
  command: string,
  line: number | undefined,
  alertsOnly = false,
  autoRun = true
): PackageRef[] {
  return refsFromCommand(command, {
    surface: kind === 'claude-hook' ? 'hook' : 'task',
    autoRun,
    file,
    ...(line ? { line } : {}),
    ...(alertsOnly ? { alertsOnly } : {}),
  });
}

const SHELL_FENCE_RE =
  /^\s*(?:```|~~~)\s*(?:(?:ba|z|da)?sh|shell|console|terminal|cmd|powershell|ps1)?\s*$/i;
const ANY_FENCE_RE = /^\s*(?:```|~~~)/;
// A Markdown block inside a doc (an example notice, a README template) is still Markdown: its
// inline code spans are read like the doc's own.
const MD_FENCE_RE = /^\s*(?:```|~~~)\s*(?:markdown|md|mdx)\s*$/i;

/** The words that introduce an install line in a comment: `# Install: pip install x`. */
const INSTALL_LABEL_RE =
  /^(?:install(?:ation)?(?:\s+(?:first|with))?|requires?|requirements?|dependenc(?:y|ies)|prerequisites?|setup)\s*:\s*/i;
/** Words a sentence has and a command does not: "pip install commands now check both indexes". */
const SENTENCE_RE =
  /\w[,;.](?:\s|$)|\s(?:the|an?|in|at|on|is|are|and|for|to|from|with|now|then|when|if|it|its|so|that|this|means|commands?|instead|before|after)(?:\s|$)/i;

/** The command a comment in a code block consists of, or null. `text` is the comment without its
 *  marker. Measured on 3,086 repositories (missing-package-quarantine-and-comment-installs): a
 *  comment that is a command, with or without an install label, gave no false alarm; a command
 *  inside a sentence or after code on the line did, so those are not read. */
function commentCommand(text: string): string | null {
  const t = text
    .replace(INSTALL_LABEL_RE, '')
    .replace(/^`([^`]*)`.*$/, '$1')
    .replace(/^\$\s+/, '')
    // A remark after the command: "x  # note", "x (note)", "x - note", "x or conda install x".
    .replace(/\s+(?:#|\(|[-\u2013\u2014]\s|\u2192|->|or\s).*$/i, '')
    .trim();
  if (t.search(RUNNER_RE) !== 0 || SENTENCE_RE.test(t)) return null;
  return t;
}

/** Command lines in a Markdown doc: shell code blocks (and blocks with no language), and inline
 *  code spans that start with a runner. In a block of any other language only a comment that is
 *  itself an install command. Prose is never read as a command. */
function docCommandLines(content: string): { text: string; line: number }[] {
  const out: { text: string; line: number }[] = [];
  const lines = content.split('\n');
  let fence: 'shell' | 'markdown' | 'other' | null = null;
  for (let i = 0; i < lines.length; i++) {
    // The file is a stranger's: a long run of spaces would make the patterns below quadratic.
    const l = lines[i].replace(/[^\S\n]{2,}/g, '  ');
    if (ANY_FENCE_RE.test(l)) {
      if (fence) fence = null;
      else fence = SHELL_FENCE_RE.test(l) ? 'shell' : MD_FENCE_RE.test(l) ? 'markdown' : 'other';
      continue;
    }
    if (fence === 'other') {
      const comment = /^\s*(?:#|\/\/)\s*(\S.*)$/.exec(l);
      const t = comment && commentCommand(comment[1]);
      if (t) out.push({ text: t, line: i + 1 });
      continue;
    }
    if (fence === 'shell') {
      const comment = /^\s*#\s*(\S.*)$/.exec(l);
      if (comment && INSTALL_LABEL_RE.test(comment[1])) {
        const labelled = commentCommand(comment[1]);
        if (labelled) {
          out.push({ text: labelled, line: i + 1 });
          continue;
        }
      }
      const t = l.replace(/^\s*(?:\$|>|PS>|#)\s+/, '').replace(/\s+#\s.*$/, '');
      if (RUNNER_RE.test(t)) out.push({ text: t, line: i + 1 });
      continue;
    }
    for (const m of l.matchAll(/`([^`\n]+)`/g)) {
      const t = m[1].replace(/^\s*\$\s+/, '');
      if (RUNNER_RE.test(t) && /^\s*(?:sudo\s+)?[\w.-]+(?:\s|$)/.test(t))
        out.push({ text: t, line: i + 1 });
    }
  }
  return out;
}

const SHELL_SCRIPT_RE = /\.(?:sh|bash|zsh)$/i;

/** Text surfaces: a doc's command lines, or the lines of a shell script. Other script languages
 *  are not read (their install notes live in comments and strings). */
export function textPackageRefs(
  file: string,
  content: string,
  surface: 'doc' | 'skill-script' | 'hook-script',
  alertsOnly = false
): PackageRef[] {
  let lines: { text: string; line: number }[];
  if (surface === 'doc') lines = docCommandLines(content);
  else {
    const first = content.slice(0, 120).split('\n')[0];
    if (!SHELL_SCRIPT_RE.test(file) && !/^#!.*\b(?:ba|z|da)?sh\b/.test(first)) return [];
    lines = content
      .split('\n')
      .map((text, i) => ({ text: text.replace(/(^|\s)#.*$/, ''), line: i + 1 }))
      .filter((l) => RUNNER_RE.test(l.text));
  }
  const out: PackageRef[] = [];
  for (const { text, line } of lines) {
    if (EXAMPLE_RE.test(text)) continue;
    out.push(
      ...refsFromCommand(text, {
        surface,
        autoRun: surface === 'hook-script',
        file,
        line,
        ...(alertsOnly ? { alertsOnly } : {}),
      })
    );
  }
  return out;
}

/** node9Firewall#481 R7: the registry packages a dependency list inside a skill names. Not
 *  auto-run: the list is installed when someone sets the skill up, so a name is listed like one
 *  a skill's doc names, and counts only when known to be malicious. A package the same file
 *  publishes itself (a workspace sibling) is not a registry dependency. */
export function skillManifestPackageRefs(
  deps: readonly DeclaredDep[],
  ownNames: ReadonlySet<string>,
  alertsOnly = false
): PackageRef[] {
  const out: PackageRef[] = [];
  for (const d of deps) {
    if (!IN_SCOPE.has(d.ecosystem) || ownNames.has(d.name)) continue;
    out.push({
      ecosystem: d.ecosystem,
      name: d.name,
      ...(d.version ? { version: d.version } : {}),
      manager: d.ecosystem === 'npm' ? 'npm' : 'pip',
      surface: 'skill-manifest',
      autoRun: false,
      file: d.file,
      ...(d.line ? { line: d.line } : {}),
      command: d.spec,
      ...(alertsOnly ? { alertsOnly } : {}),
    });
  }
  return out;
}

/** The dependency names a repository declares in its root manifests (package.json
 *  dependencies of every kind, and its own name). A bin it runs through `npx X` may come
 *  from one of these under a different package name. */
export function declaredNpmNames(manifests: { path: string; content: string }[]): Set<string> {
  const out = new Set<string>();
  for (const m of manifests) {
    if (!/(^|\/)package\.json$/.test(m.path)) continue;
    let doc: Record<string, unknown>;
    try {
      doc = obj(JSON.parse(m.content));
    } catch {
      continue;
    }
    if (typeof doc.name === 'string') out.add(doc.name.toLowerCase());
    for (const k of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'])
      for (const n of Object.keys(obj(doc[k]))) out.add(n.toLowerCase());
  }
  return out;
}

/** Could a declared package provide the bin `bin`? The usual shapes: the same name, a scoped
 *  package of that name (`@dotenvx/dotenvx`), a package in the bin's own scope (`@slidev/cli`),
 *  or `<bin>-cli`. A name match only, no registry read: it can excuse a doc's `npx X`, never
 *  an MCP launch. */
export function binProvidedBy(bin: string, declared: ReadonlySet<string>): string | null {
  const b = bin.toLowerCase();
  for (const d of declared) {
    if (d === b || d.endsWith(`/${b}`) || d.startsWith(`@${b}/`) || d === `${b}-cli`) return d;
  }
  return null;
}
