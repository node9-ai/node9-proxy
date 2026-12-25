// The package registries the user configured (node9Firewall#415 item 4).
//
// An install that names a registry on its command line (`npm i --registry
// https://<host> pkg`) is judged by loading.unknown-registry, and a host the
// user already set up is not unknown. "Set up" means what the package
// managers themselves read: the npm, yarn and bun config files, pip's and
// uv's config files, the project's pyproject.toml / Pipfile sources, and the
// variables those tools read from the environment the agent runs in. A URL
// counts when its key names a registry or an index (`registry=`,
// `index-url =`, `npmRegistryServer:`), when it is a `url` inside a section
// that declares one (`[[tool.uv.index]]`, `[[tool.poetry.source]]`, Pipfile's
// `[[source]]`, bunfig's `[install.scopes]`), or when it continues such a key
// on an indented line (pip's multi-line `extra-index-url`). A project's own
// links (`[project.urls] Source = "https://gitlab.com/…"`) are not
// registries: counting them let any package on that host in.
//
// Known limit: a registry the agent writes into one of these files in an
// earlier call is "configured" by then. The package manager reads the file
// without any flag, so the flag check could not have seen it either.
//
// The same files also say which names a private registry serves
// (`registryRouting`): an npm scope mapped to a host, or a whole ecosystem
// pointed at one. The package check uses it to keep the name of a company's
// own package away from the public registries and OSV (check.ts).

import os from 'os';
import path from 'path';
import fs from 'fs';
import { isPublicRegistryHost, registryHost } from '@node9/policy-engine';
import { readCappedText } from '../utils/read-capped';

const MAX_CONFIG_BYTES = 256 * 1024;
const MAX_PARENT_DIRS = 12;
const TTL_MS = 5_000;

/** Config files looked for in the working directory and each parent. */
const PROJECT_FILES = [
  '.npmrc',
  '.yarnrc',
  '.yarnrc.yml',
  'bunfig.toml',
  'pip.conf',
  'uv.toml',
  'pyproject.toml',
  'Pipfile',
];
const ENV_VARS = [
  'npm_config_registry',
  'NPM_CONFIG_REGISTRY',
  'YARN_REGISTRY',
  'YARN_NPM_REGISTRY_SERVER',
  'BUN_CONFIG_REGISTRY',
  'PIP_INDEX_URL',
  'PIP_EXTRA_INDEX_URL',
  'PIP_FIND_LINKS',
  'UV_INDEX_URL',
  'UV_EXTRA_INDEX_URL',
  'UV_INDEX',
  'UV_DEFAULT_INDEX',
  'PIPENV_PYPI_MIRROR',
];
/** Variables that move a config file, or change how the files are read. */
const PATH_VARS = [
  'NPM_CONFIG_USERCONFIG',
  'npm_config_userconfig',
  'XDG_CONFIG_HOME',
  'PIP_CONFIG_FILE',
  'VIRTUAL_ENV',
  'UV_CONFIG_FILE',
  'APPDATA',
  'UV_INDEX_STRATEGY',
];
/** Keys that name a registry or an index. */
const REGISTRY_KEY_RE = /registry|index|find-links|mirror/i;
/** Sections whose keys (`url = …`, `myorg = { url = … }`) declare a registry. */
const REGISTRY_SECTION_RE = /index|source|registr|scopes|mirror/i;
const URL_RE = /https?:\/\/[^\s"'<>,;]+/gi;

/** Whose format a config file is written in: it decides how its registry
 *  lines are placed (a scope, the default registry, a Python index). */
type FileKind = 'npmrc' | 'yarnrc' | 'yarn-yml' | 'bunfig' | 'pip' | 'python';
interface ConfigFile {
  file: string;
  kind: FileKind;
}
const KIND_OF: Record<string, FileKind> = {
  '.npmrc': 'npmrc',
  '.yarnrc': 'yarnrc',
  '.yarnrc.yml': 'yarn-yml',
  'bunfig.toml': 'bunfig',
  'pip.conf': 'pip',
};

function userFiles(home: string, env: NodeJS.ProcessEnv): ConfigFile[] {
  const xdg = env.XDG_CONFIG_HOME || path.join(home, '.config');
  const of = (kind: FileKind, ...files: string[]): ConfigFile[] =>
    files.filter(Boolean).map((file) => ({ file, kind }));
  return [
    ...of(
      'npmrc',
      env.NPM_CONFIG_USERCONFIG || env.npm_config_userconfig || path.join(home, '.npmrc'),
      '/etc/npmrc',
      // pnpm's own global file, in .npmrc format.
      path.join(xdg, 'pnpm', 'rc')
    ),
    ...of('yarnrc', path.join(home, '.yarnrc')),
    ...of('yarn-yml', path.join(home, '.yarnrc.yml')),
    ...of('bunfig', path.join(home, '.bunfig.toml')),
    ...of(
      'pip',
      env.PIP_CONFIG_FILE || '',
      path.join(xdg, 'pip', 'pip.conf'),
      path.join(home, '.pip', 'pip.conf'),
      '/etc/pip.conf',
      env.VIRTUAL_ENV ? path.join(env.VIRTUAL_ENV, 'pip.conf') : '',
      // macOS and Windows keep pip's file elsewhere.
      path.join(home, 'Library', 'Application Support', 'pip', 'pip.conf'),
      env.APPDATA ? path.join(env.APPDATA, 'pip', 'pip.ini') : '',
      path.join(home, 'pip', 'pip.ini'),
      env.VIRTUAL_ENV ? path.join(env.VIRTUAL_ENV, 'pip.ini') : ''
    ),
    ...of('python', env.UV_CONFIG_FILE || '', path.join(xdg, 'uv', 'uv.toml'), '/etc/uv/uv.toml'),
  ];
}

function projectFiles(cwd: string | undefined): ConfigFile[] {
  if (!cwd || !path.isAbsolute(cwd)) return [];
  const out: ConfigFile[] = [];
  let dir = cwd;
  for (let i = 0; i < MAX_PARENT_DIRS; i++) {
    for (const f of PROJECT_FILES)
      out.push({ file: path.join(dir, f), kind: KIND_OF[f] ?? 'python' });
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return out;
}

/** The key of a config line: before `=` (ini, toml, .npmrc, where `@scope:
 *  registry=` keeps its colon), else before `:` (yaml). */
function keyOf(line: string): string | null {
  const eq = line.indexOf('=');
  if (eq > 0) return line.slice(0, eq).trim();
  const colon = line.search(/:\s/);
  return colon > 0 ? line.slice(0, colon).trim() : null;
}

function hostsInText(text: string, out: Set<string>): void {
  let section = '';
  let continues = false;
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#') || t.startsWith(';')) continue;
    if (t.startsWith('[')) {
      section = t.replace(/^\[+|\]+$/g, '').trim();
      continues = false;
      continue;
    }
    let counts: boolean;
    if (/^\s/.test(line) && continues && /^["']?https?:/i.test(t)) {
      counts = true;
    } else {
      const key = keyOf(t);
      const projectLinks = /(?:^|\.)urls$/i.test(section);
      counts =
        key !== null &&
        !projectLinks &&
        (REGISTRY_KEY_RE.test(key) || REGISTRY_SECTION_RE.test(section));
      continues = counts;
    }
    if (!counts) continue;
    for (const m of t.matchAll(URL_RE)) {
      const host = registryHost(m[0]);
      if (host) out.add(host);
    }
  }
}

/**
 * Which names the user's configuration takes from a registry that is not the
 * public one. A registry on this machine counts as private here: a local
 * Verdaccio is where a company's own packages are often published.
 */
export interface RegistryRouting {
  /** npm scopes (`@acme`, lowercase) mapped to a private registry, with its host. */
  npmScopes: Map<string, string>;
  /** A private registry stands in for npm as a whole: the default registry is
   *  replaced, or a registry line could not be placed on one scope. */
  npm: boolean;
  /** A private index is configured for Python, in place of PyPI or beside it. */
  pypi: boolean;
  /** pip's default index is a private one (`index-url` in a pip config file,
   *  `PIP_INDEX_URL`): pip then never asks PyPI. An extra index does not set
   *  this, and pip takes the highest version from every index it has. */
  pipDefault: boolean;
  /** uv is told to weigh every index together (`index-strategy =
   *  "unsafe-best-match"` or `"unsafe-first-match"`, or `UV_INDEX_STRATEGY`).
   *  By default uv stops at the first index that has the name. */
  uvUnsafe: boolean;
  /** pip is given PyPI as an extra index (`extra-index-url` in a pip config
   *  file, `PIP_EXTRA_INDEX_URL`): PyPI answers even with a private default. */
  pipPublicExtra: boolean;
}

const PYPI_URL_RE = /https?:\/\/(?:[^@/\s]*@)?(?:pypi\.org|pypi\.python\.org)(?:[/:\s"']|$)/i;

const UNSAFE_STRATEGY_RE = /^unsafe-(?:best|first)-match$/i;

/** Not one of the public registries. Unlike `isPublicRegistryHost`, the
 *  machine itself is private. */
export function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1') return true;
  if (/^127(?:\.\d{1,3}){3}$/.test(h)) return true;
  return !isPublicRegistryHost(h);
}

const unquote = (v: string): string => v.trim().replace(/^["']|["']$/g, '');
const scopeName = (v: string): string => {
  const s = unquote(v).toLowerCase();
  return s.startsWith('@') ? s : `@${s}`;
};
const firstHost = (text: string): string | null => {
  const m = /https?:\/\/[^\s"'<>,;}]+/i.exec(text);
  return m ? registryHost(m[0]) : null;
};

/** One registry line of an npm-family file, placed. `scope` null: the default. */
type Placed = { scope: string | null; host: string };

/** `.npmrc` (`registry=…`, `@scope:registry=…`) and yarn 1's `.yarnrc`
 *  (`registry "…"`, `"@scope:registry" "…"`). */
function placeIni(text: string): Placed[] {
  const out: Placed[] = [];
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#') || t.startsWith(';')) continue;
    const m = /^["']?([^"'\s=]+)["']?\s*(?:=|\s)\s*(.+)$/.exec(t);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const host = firstHost(m[2]);
    if (!host) continue;
    if (key === 'registry') out.push({ scope: null, host });
    else {
      const scoped = /^(@[^:]+):registry$/.exec(key);
      if (scoped) out.push({ scope: scoped[1], host });
    }
  }
  return out;
}

/** `.yarnrc.yml`: `npmRegistryServer` at the top, or under `npmScopes: <scope>:`. */
function placeYarnYml(text: string): Placed[] {
  const out: Placed[] = [];
  let inScopes = false;
  let scopeIndent = -1;
  let scope: string | null = null;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    const t = line.trim();
    if (indent === 0) {
      inScopes = /^npmScopes:\s*$/.test(t);
      scopeIndent = -1;
      scope = null;
      if (/^npmRegistryServer:/.test(t)) {
        const host = firstHost(t);
        if (host) out.push({ scope: null, host });
      }
      continue;
    }
    if (!inScopes) continue;
    if (scopeIndent < 0) scopeIndent = indent;
    if (indent === scopeIndent) {
      const m = /^(["']?[@\w.-]+["']?):\s*$/.exec(t);
      scope = m ? scopeName(m[1]) : null;
    } else if (scope && /^npmRegistryServer:/.test(t)) {
      const host = firstHost(t);
      if (host) out.push({ scope, host });
    }
  }
  return out;
}

/** `bunfig.toml`: `[install] registry = …` and `[install.scopes] "@acme" = …`,
 *  each a URL or a `{ url = … }` table. */
function placeBunfig(text: string): Placed[] {
  const out: Placed[] = [];
  let section = '';
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    if (t.startsWith('[')) {
      section = t
        .replace(/^\[+|\]+$/g, '')
        .trim()
        .toLowerCase();
      continue;
    }
    const eq = t.indexOf('=');
    if (eq <= 0) continue;
    const key = t.slice(0, eq);
    const host = firstHost(t.slice(eq + 1));
    if (!host) continue;
    if (section === 'install' && unquote(key).toLowerCase() === 'registry')
      out.push({ scope: null, host });
    else if (section === 'install.scopes') out.push({ scope: scopeName(key), host });
  }
  return out;
}

const PLACERS: Record<Exclude<FileKind, 'python' | 'pip'>, (text: string) => Placed[]> = {
  npmrc: placeIni,
  yarnrc: placeIni,
  'yarn-yml': placeYarnYml,
  bunfig: placeBunfig,
};

function routeText(kind: FileKind, text: string, hosts: Set<string>, r: RegistryRouting): void {
  if (kind === 'python' || kind === 'pip') {
    for (const h of hosts) if (isPrivateHost(h)) r.pypi = true;
    // Its value may continue on indented lines: the file is tested as a whole.
    if (kind === 'pip' && /^\s*extra[-_]index[-_]url\s*[=:]/im.test(text) && PYPI_URL_RE.test(text))
      r.pipPublicExtra = true;
    for (const line of text.split(/\r?\n/)) {
      const m = /^\s*(index[-_]url|index[-_]strategy)\s*[=:]\s*["']?([^\s"']+)/i.exec(line);
      if (!m) continue;
      if (/strategy/i.test(m[1])) {
        if (UNSAFE_STRATEGY_RE.test(m[2])) r.uvUnsafe = true;
      } else if (kind === 'pip') {
        const host = registryHost(m[2]);
        if (host && isPrivateHost(host)) r.pipDefault = true;
      }
    }
    return;
  }
  const placed = new Set<string>();
  for (const p of PLACERS[kind](text)) {
    placed.add(p.host);
    if (!isPrivateHost(p.host)) continue;
    if (p.scope) r.npmScopes.set(p.scope, p.host);
    else r.npm = true;
  }
  // A registry line this reader could not place on a scope (a format it does
  // not know) may be the default registry: every npm name may be private.
  // Where packages are published to says nothing about where installs come from.
  const loose = new Set<string>();
  const publish = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*[#;]/.test(line)) continue;
    const to = /publish/i.test(keyOf(line.trim()) ?? '')
      ? publish
      : /registry/i.test(line)
        ? loose
        : null;
    if (!to) continue;
    for (const m of line.matchAll(URL_RE)) {
      const h = registryHost(m[0]);
      if (h) to.add(h);
    }
  }
  for (const h of hosts) if (!publish.has(h)) loose.add(h);
  for (const h of loose) if (!placed.has(h) && isPrivateHost(h)) r.npm = true;
}

const NPM_ENV_RE = /^(?:npm_config_registry|YARN_|BUN_)/i;

interface Configured {
  hosts: Set<string>;
  routing: RegistryRouting;
}
const cache = new Map<string, { at: number; value: Configured }>();

function configured(cwd: string | undefined, env: NodeJS.ProcessEnv, home: string): Configured {
  // Everything the answer depends on: the directories and every variable read.
  const key = [
    cwd ?? '',
    home,
    ...ENV_VARS.map((n) => env[n] ?? ''),
    ...PATH_VARS.map((n) => env[n] ?? ''),
  ].join('\u0000');
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < TTL_MS) return hit.value;
  const hosts = new Set<string>();
  const routing: RegistryRouting = {
    npmScopes: new Map(),
    npm: false,
    pypi: false,
    pipDefault: false,
    uvUnsafe: UNSAFE_STRATEGY_RE.test(env.UV_INDEX_STRATEGY ?? ''),
    pipPublicExtra: PYPI_URL_RE.test(env.PIP_EXTRA_INDEX_URL ?? ''),
  };
  for (const name of ENV_VARS) {
    const v = env[name];
    if (!v) continue;
    for (const url of v.split(/\s+/)) {
      const host = registryHost(url);
      if (!host) continue;
      hosts.add(host);
      if (!isPrivateHost(host)) continue;
      if (NPM_ENV_RE.test(name)) routing.npm = true;
      else routing.pypi = true;
      if (name === 'PIP_INDEX_URL') routing.pipDefault = true;
    }
  }
  for (const { file, kind } of [...userFiles(home, env), ...projectFiles(cwd)]) {
    // O_NONBLOCK: a FIFO at the path must not hang the gate on open.
    const r = readCappedText(
      file,
      MAX_CONFIG_BYTES,
      fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0)
    );
    if (!r) continue;
    const inFile = new Set<string>();
    hostsInText(r.text, inFile);
    for (const h of inFile) hosts.add(h);
    routeText(kind, r.text, inFile, routing);
  }
  const value = { hosts, routing };
  cache.set(key, { at: Date.now(), value });
  return value;
}

/** The registry hosts the user's own configuration names. Never throws. */
export function configuredRegistryHosts(
  cwd?: string,
  env: NodeJS.ProcessEnv = process.env,
  home: string = os.homedir()
): Set<string> {
  return configured(cwd, env, home).hosts;
}

/** Which names that configuration takes from a private registry. Never throws. */
export function registryRouting(
  cwd?: string,
  env: NodeJS.ProcessEnv = process.env,
  home: string = os.homedir()
): RegistryRouting {
  return configured(cwd, env, home).routing;
}

/** Test seam: forget the cached reads. */
export function _resetRegistryCache(): void {
  cache.clear();
}
