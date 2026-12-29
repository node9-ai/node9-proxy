// src/supply-chain/check.ts
// The package check on the hook's hot path: for a shell command that installs
// or runs registry packages, decide block / review / allow before it runs.
//
//   known malicious (OSV MAL- record covers the version) → block (or review,
//       per policy.packageCheck.onMalicious), advisory id in the reason
//   a malicious record exists but the version is unknown → review
//   published under maxAgeHours, or an npm install script → review
//   ...unless the release is built from the same repository as the one before
//       it (registry provenance), and an install script the previous release
//       also ran is no signal (node9Firewall#385)
//   ...and, with establishedAge off (Standard), a young release of a package
//       over a year old that released within the last 180 days is its normal
//       cadence, not a signal; Strict keeps asking (node9Firewall#385 wave 3)
//   a release without the provenance its previous release had → review
//   no package by that name on npm or PyPI, or npm's security holding package
//       in its place → review (node9Firewall#385 wave 3; policy.packageCheck
//       .lookalike), unless the install can come from a registry the user set up.
//       The message says what is known about the name and no more: a 404 does
//       not prove anyone can register it (similar-name.ts)
//   a name one edit (or a separator, a scope, a padding word) away from one of
//       the most downloaded names, when the package is absent, under a year old
//       or (npm) under 1,000 downloads a week → review (same knob)
//   anything else, and every lookup failure → allow
//
// The registry also names the version an unpinned install resolves to, so it
// is asked for that even when both signals are off (node9Firewall#412).
//
// Contract: never throws, never blocks because a lookup failed. Failures are
// returned as `misses` for the caller to record.
import picomatch from 'picomatch';
import fs from 'fs';
import path from 'path';
import {
  extractPackageInstalls,
  extractRegistryOverrides,
  isBashTool,
  type PackageEcosystem,
  type PackageInstallRequest,
  type RegistryOverride,
} from '@node9/policy-engine';
import { lookupIndex, entryCovers, type OsvEntry } from './osv-index';
import { queryOsvMalicious, type OnlineQuery } from './osv-online';
import {
  HAS_REGISTRY_CLIENT,
  pypiHistory,
  registryInfo,
  registryStanding,
  type RegistryInfo,
  type ReleaseHistory,
} from './registry';
import { npmSourceRepo, pypiSourceRepo, type SourceRepo } from './provenance';
import { resolveInstalled, LOCAL_FIRST_MANAGERS } from './local-resolve';
import { isPrivateHost, registryRouting, type RegistryRouting } from './registries';
import { describeNearMiss, nearMiss, popularNameTest } from './lookalike';
import { endpoints } from './net';
import { mcpConfigInstalls, mcpShellInstalls } from './mcp-config';
import {
  isPythonStdlibName,
  probeSimilar,
  pypiProjectClaim,
  pypiRefusesAsStdlib,
  pypiSimilarFromIndex,
  type NameClaim,
} from './similar-name';

export interface PackageCheckConfig {
  enabled: boolean;
  onMalicious: 'block' | 'review';
  newPackage: 'review' | 'off';
  maxAgeHours: number;
  installScript: 'review' | 'off';
  /** A name that looks like a popular one, does not exist on the registry,
   *  or was removed as malicious (node9Firewall#385, wave 3). */
  lookalike: 'review' | 'off';
  /** Whether a young release of an established package (first release over
   *  a year ago, the previous one within 180 days) still asks for its age
   *  alone. Off at Standard, review at Strict (node9Firewall#385, wave 3). */
  establishedAge: 'review' | 'off';
  onlineFallback: boolean;
  allow: string[];
  /** The company's own packages, as name globs (`@acme/*`, `acme-*`): never
   *  asked of a public service, still compared with the local index. With a
   *  list, every other name is looked up even behind a private registry. */
  internal?: string[];
}

/** What the check knows about the command around the package. */
interface CheckContext {
  command: string;
  /** The hook's validated absolute working directory. */
  cwd?: string;
  /** Whether this name can only come from the public registry: no private
   *  registry serves its scope or its ecosystem (`nameSources`). A 404 from
   *  the public registry proves nothing about any other name. */
  publicOnly: (p: PackageInstallRequest) => boolean;
  /** Whether this name may be a package of a private registry (`privateNames`):
   *  it is then compared with the local index and asked of nobody. */
  isPrivate: (p: PackageInstallRequest) => boolean;
  /** Whether this is one of the company's own packages in an install the
   *  public registry can answer (`publicCanAnswer`). Absent where the install
   *  is not known (a list of names with no command). */
  ownFromPublic?: (p: PackageInstallRequest) => boolean;
  /** Set when the caller reads history (`node9 scan`). */
  history?: HistoryLookup;
  /** Told when the registry says the package only holds its name (PyPI). It
   *  is a field of the scan's answer, not a finding: the hook does not judge it. */
  onReserved?: (p: PackageInstallRequest) => void;
  /** Told when the registry was asked and gave no answer, so an unpinned
   *  install has no known version. */
  onNoAnswer?: (p: PackageInstallRequest) => void;
  /** How to learn what is known about a name the registry does not have
   *  (similar-name.ts). `probe`: guessed variants, a few requests, for the hook.
   *  `index`: PyPI names are left for one read of PyPI's project list after
   *  every name is checked; npm names are probed. Absent: nothing is asked and
   *  the finding carries only the 404. */
  similar?: {
    mode: 'probe' | 'index';
    maxProbes?: number;
    /** What the probes for one name may take. */
    budgetMs?: number;
    /** Epoch ms: no probe runs past it (the scan's deadline). */
    until?: number;
  };
}

/**
 * A reading of history asks the advisory service once for everything it
 * found, not once per call (cli/commands/scan-packages.ts). The check stays
 * offline: it reports what the local index could not settle, and on a second
 * reading takes the answers back.
 */
export interface HistoryLookup {
  /** The advisory ids the caller already holds for a query; undefined when it
   *  never asked. An empty list is an answer: nothing known. */
  answers?: (query: OnlineQuery) => string[] | undefined;
  /** The queries one package needs that neither the local index nor `answers`
   *  settled. `publicOnly`: the names can only come from the public registry,
   *  so asking a public service about them tells it nothing private. */
  unanswered?: (queries: OnlineQuery[], publicOnly: boolean) => void;
}

export interface PackageFinding {
  pkg: PackageInstallRequest;
  version?: string;
  /** The finding is about the copy already in node_modules, not a download. */
  installed?: boolean;
  kind:
    | 'malicious'
    | 'malicious-unpinned'
    | 'new'
    | 'install-script'
    | 'provenance-drop'
    | 'absent'
    | 'placeholder'
    | 'lookalike'
    /** One of the company's own packages, in an install the public registry
     *  can answer (dependency confusion). */
    | 'own-from-public';
  detail: string;
  advisories?: string[];
  /** For `absent`: what public registry data says about registering the name.
   *  Absent when only the 404 is known. */
  claim?: NameClaim;
  /** The registry's page of the name could not be read: the name may be registered, so it is
   *  never called open, and the answer is not one to keep. */
  pageUnread?: true;
}

export interface PackageCheckResult {
  verdict: 'allow' | 'review' | 'block';
  reason?: string;
  findings: PackageFinding[];
  misses: string[];
  checked: number;
}

/**
 * At most this many packages per command get NETWORK lookups (registry,
 * OSV online). Every package, however many, is checked against the local
 * index: that costs one small file read, and capping it would let ten benign
 * names in front of a malicious one wave it through.
 */
const MAX_NETWORK_PACKAGES = 10;

const ALLOW: PackageCheckResult = { verdict: 'allow', findings: [], misses: [], checked: 0 };

function commandOf(toolName: string, args: unknown): string | null {
  if (!isBashTool(toolName) || !args || typeof args !== 'object') return null;
  const a = args as Record<string, unknown>;
  return typeof a.command === 'string' ? a.command : typeof a.cmd === 'string' ? a.cmd : null;
}

const KIND: Record<PackageEcosystem, string> = {
  npm: 'npm package',
  PyPI: 'PyPI package',
  RubyGems: 'RubyGems package',
  'crates.io': 'crates.io package',
  Go: 'Go module',
  NuGet: 'NuGet package',
  Maven: 'Maven artifact',
  Packagist: 'Packagist package',
  VSCode: 'VS Code extension',
};

function label(p: PackageInstallRequest, version?: string): string {
  const named = `${KIND[p.ecosystem]} "${p.name}${version ? `@${version}` : ''}"`;
  // Not run by this call: the agent's host starts it with the MCP server.
  return p.via === 'mcp-server' ? `MCP server's ${named}` : named;
}

const REGISTRY_NAME: Partial<Record<PackageEcosystem, string>> = { npm: 'npm', PyPI: 'PyPI' };

/**
 * The `absent` message, from what is known about the name. With only the 404:
 * the name is not there today, and what a later registration would do. It
 * never says the name can be registered: the registry may refuse it.
 */
function absentDetail(p: PackageInstallRequest, claim?: NameClaim): string {
  const reg = REGISTRY_NAME[p.ecosystem];
  if (claim?.state === 'stdlib')
    return `${label(p)} is a Python standard library module, not a PyPI project; PyPI does not allow that name, so the install fails`;
  if (claim?.state === 'similar-exists') {
    // A probe only ever finds a name that differs by separators; PyPI's project list also
    // finds one that differs by the characters PyPI reads as the same (l, i, 1; o, 0).
    const bare = (n: string) => n.replace(/[._-]/g, '').toLowerCase();
    const how =
      bare(p.name) === bare(claim.similar) ? 'separators' : 'separators and look-alike characters';
    return `${label(p)} does not exist on ${reg}, and "${claim.similar}" does (the same name apart from ${how}); ${reg} refuses a new name that close to an existing one, so the install fails. "${claim.similar}" may be the package that was meant`;
  }
  if (claim?.state === 'no-release')
    return `${label(p)} is a registered ${reg} project with no release, so the install fails today; whoever holds the name decides what a later install fetches`;
  if (claim?.state === 'quarantined')
    return `${label(p)} is registered on ${reg}, and ${reg} has quarantined the project, so the install fails today`;
  return `${label(p)} does not exist on ${reg} today; if someone registers the name later, this command installs their code`;
}

/** What the hook may spend on a name the registry does not have: the path ends
 *  in a question to a person either way. The names of one command are checked
 *  at the same time, so this is also what a command with several of them waits. */
const HOOK_SIMILAR = { mode: 'probe', maxProbes: 16, budgetMs: 1500 } as const;

/** What probes can learn about a missing name; undefined when nothing, or when
 *  the answer is left for the PyPI project list (`index` mode). */
async function claimFor(
  p: PackageInstallRequest,
  ctx: CheckContext,
  /** What the lookups before this one already took of the name's budget. */
  spentMs = 0
): Promise<NameClaim | undefined> {
  if (!ctx.similar) return undefined;
  if (ctx.similar.mode === 'index' && p.ecosystem === 'PyPI') return undefined;
  const left = ctx.similar.until !== undefined ? ctx.similar.until - Date.now() : Infinity;
  const budgetMs = Math.min((ctx.similar.budgetMs ?? Infinity) - spentMs, left);
  if (budgetMs <= 0) return undefined;
  try {
    const similar = await probeSimilar(p.ecosystem, p.name, {
      ...(ctx.similar.maxProbes !== undefined ? { maxProbes: ctx.similar.maxProbes } : {}),
      ...(Number.isFinite(budgetMs) ? { budgetMs } : {}),
    });
    return similar ? { state: 'similar-exists', similar } : undefined;
  } catch {
    return undefined;
  }
}

/** A lookalike younger than this has no standing by age. */
const LOOKALIKE_MAX_AGE_MS = 365 * 24 * 3_600_000;
/** An npm lookalike under this many downloads a week has no standing by use. */
const LOOKALIKE_MIN_WEEKLY_DOWNLOADS = 1000;

/** The same request named twice (by the command and by a file it writes) is one. */
function withoutRepeats(requests: PackageInstallRequest[]): PackageInstallRequest[] {
  const seen = new Set<string>();
  return requests.filter((r) => {
    const k = JSON.stringify([r.ecosystem, r.manager, r.name, r.raw, r.localCwd, r.via]);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** Front-ends whose registry flag or variable speaks for npm names; the
 *  others (`pip`, `uv`, `pipx`, `pipenv`) speak for PyPI names. */
const NPM_FRONT_ENDS = new Set(['npm', 'pnpm', 'yarn', 'bun', 'npx', 'pnpx', 'bunx']);

/** Says whether a name may be a package of a private registry. */
export type PrivateNames = (ecosystem: PackageEcosystem, name: string) => boolean;

/** What the registries around a command say about a name. */
interface NameSources {
  /** One of the company's own packages (by its list) in an install the
   *  public registry can answer. */
  ownFromPublic: (p: PackageInstallRequest) => boolean;
  /** A private registry may serve it: its scope is mapped to one, or one
   *  stands in for its whole ecosystem. */
  privateMay: PrivateNames;
  /** `privateMay`, less the names that are public wherever they come from. */
  isPrivate: PrivateNames;
}

const NOWHERE_PRIVATE: NameSources = {
  privateMay: () => false,
  isPrivate: () => false,
  ownFromPublic: () => false,
};

/** The flags and variables that replace the default Python index. The rest
 *  (`--extra-index-url`, `--index`, `--find-links`) add one beside it. */
const DEFAULT_INDEX_VIA = new Set([
  '-i',
  '--index-url',
  '--default-index',
  'PIP_INDEX_URL',
  'UV_INDEX_URL',
  'UV_DEFAULT_INDEX',
  'PIPENV_PYPI_MIRROR',
]);
const PYPI_HOST_RE = /^(?:pypi\.org|pypi\.python\.org|files\.pythonhosted\.org)$/i;
const PIP_MANAGER_RE = /^(?:pip3?|pipx)$/;
const UV_MANAGER_RE = /^uvx?(?: |$)/;
const NO_INDEX_RE = /(?:^|\s)(?:--no-index\b|PIP_NO_INDEX=(?!0|false|no|off)\S)/i;
const UNSAFE_STRATEGY_RE =
  /(?:--index-strategy(?:=|\s+)|UV_INDEX_STRATEGY=)["']?unsafe-(?:best|first)-match/i;

/**
 * Whether the public registry can answer for this name in this install: the
 * way a package someone else publishes under a company's own name gets
 * installed (dependency confusion). Decided from the command and the
 * configuration, with no request. Where it cannot be told, the answer is no.
 *
 *   npm, yarn, pnpm, bun: the registry that serves the name is the public
 *   one. A scope mapped to a private registry wins over everything; then a
 *   registry the command names; then the configured default.
 *
 *   pip: PyPI is still the default index. A private index beside it (an
 *   extra index) does not help: pip takes the highest version from all.
 *
 *   uv: no private index at all, or one with a strategy that weighs every
 *   index together. By default uv stops at the first index that has the
 *   name, and the ones the user adds come before PyPI.
 *
 *   Other Python front ends: only with no private index configured anywhere.
 *   Other ecosystems are not judged: their private settings are not read.
 */
function publicCanAnswer(
  p: PackageInstallRequest,
  command: string,
  routing: RegistryRouting,
  overrides: RegistryOverride[]
): boolean {
  if (p.ecosystem === 'npm') {
    if (p.name.startsWith('@')) {
      const scope = p.name.slice(0, p.name.indexOf('/')).toLowerCase();
      if (routing.npmScopes.has(scope)) return false;
    }
    const named = overrides.filter((o) => NPM_FRONT_ENDS.has(o.manager));
    if (named.length > 0) return named.every((o) => !isPrivateHost(o.host));
    return !routing.npm;
  }
  if (p.ecosystem !== 'PyPI') return false;
  const named = overrides.filter((o) => !NPM_FRONT_ENDS.has(o.manager));
  const anyPrivate = routing.pypi || named.some((o) => isPrivateHost(o.host));
  if (PIP_MANAGER_RE.test(p.manager)) {
    if (NO_INDEX_RE.test(command)) return false;
    // PyPI beside a private default index is still an index of the install.
    if (routing.pipPublicExtra) return true;
    if (named.some((o) => !DEFAULT_INDEX_VIA.has(o.via) && PYPI_HOST_RE.test(o.host))) return true;
    const defaults = named.filter((o) => DEFAULT_INDEX_VIA.has(o.via));
    if (defaults.length > 0) return defaults.every((o) => !isPrivateHost(o.host));
    return !routing.pipDefault;
  }
  if (!anyPrivate) return true;
  if (UV_MANAGER_RE.test(p.manager)) return routing.uvUnsafe || UNSAFE_STRATEGY_RE.test(command);
  return false;
}

/** What a pattern of the company's list may hold: the characters of a package
 *  name (a Maven name has a colon) and a star, with a letter or digit among
 *  them. A negation (`!name`), braces or an extglob would match names the
 *  pattern does not spell: `!x` matches every other package. */
const OWN_PATTERN_RE = /^(?=.*[a-z0-9])[a-z0-9@/._~:*-]+$/i;

/**
 * The test for the company's list of its own packages (`packageCheck.internal`),
 * or null when it names nothing. A pattern that would name every package (a
 * bare star, a negation) would switch the lookups off for all of them: it is
 * left out (`OWN_PATTERN_RE`). PyPI treats `-`, `_` and `.` alike, so a pattern
 * written with one matches a name written with another.
 */
function listedNames(internal: readonly string[] | undefined): PrivateNames | null {
  const patterns = (internal ?? []).filter((p) => typeof p === 'string' && OWN_PATTERN_RE.test(p));
  if (patterns.length === 0) return null;
  const asWritten = picomatch(patterns, { nocase: true });
  const pep503 = picomatch(
    patterns.map((p) => p.replace(/[-_.]+/g, '-')),
    { nocase: true }
  );
  return (ecosystem, name) =>
    asWritten(name) || (ecosystem === 'PyPI' && pep503(name.replace(/[-_.]+/g, '-')));
}

/**
 * Where the names of this command can come from:
 *
 *   - a name on the company's list of its own packages, in any ecosystem;
 *   - an npm name under a scope the configuration maps to a private registry;
 *   - any npm or PyPI name when a private registry stands in for the whole
 *     ecosystem: the default registry is replaced, an extra index is
 *     configured, or the command names one (`--registry`, `--index-url`,
 *     `PIP_INDEX_URL=…`), also on an MCP launch line.
 *
 * Such a name is asked of no public service, since the name of a company's
 * own package tells an outsider what to publish under it. The exception is a
 * name among the most downloaded of its registry: that one is public wherever
 * the install takes it from. Other ecosystems have no registry lookup and no
 * private setting read here.
 */
async function nameSources(
  command: string,
  cwd: string | undefined,
  internal?: readonly string[]
): Promise<NameSources> {
  const routing = registryRouting(cwd);
  const overrides = extractRegistryOverrides(command);
  const named = overrides.filter((o) => isPrivateHost(o.host));
  const npm = routing.npm || named.some((o) => NPM_FRONT_ENDS.has(o.manager));
  const pypi = routing.pypi || named.some((o) => !NPM_FRONT_ENDS.has(o.manager));
  const listed = listedNames(internal);
  if (!npm && !pypi && routing.npmScopes.size === 0 && !listed) return NOWHERE_PRIVATE;
  const scoped: PrivateNames = (ecosystem, name) => {
    if (ecosystem !== 'npm' || !name.startsWith('@')) return false;
    return routing.npmScopes.has(name.slice(0, name.indexOf('/')).toLowerCase());
  };
  const privateMay: PrivateNames = (ecosystem, name) => {
    if (listed?.(ecosystem, name)) return true;
    if (ecosystem === 'PyPI') return pypi;
    if (ecosystem !== 'npm') return false;
    return npm || scoped(ecosystem, name);
  };
  // Read once here, so the answer per name is immediate.
  // A list that cannot be loaded makes no name well known: the check goes on.
  const none = (): boolean => false;
  const popular = {
    npm: await popularNameTest('npm').catch(() => none),
    PyPI: await popularNameTest('PyPI').catch(() => none),
  };
  const wellKnown: PrivateNames = (ecosystem, name) =>
    (ecosystem === 'npm' || ecosystem === 'PyPI') && popular[ecosystem](name);
  return {
    ownFromPublic: (p) =>
      listed?.(p.ecosystem, p.name) === true && publicCanAnswer(p, command, routing, overrides),
    privateMay,
    // With a list the company has said which names are its own: those, and
    // the names under a scope mapped to a private registry. Every other name
    // is a public one and is looked up, also behind a private registry.
    isPrivate: listed
      ? (ecosystem, name) =>
          listed(ecosystem, name) || (scoped(ecosystem, name) && !wellKnown(ecosystem, name))
      : (ecosystem, name) => privateMay(ecosystem, name) && !wellKnown(ecosystem, name),
  };
}

/** The names of this command that no public service is asked about
 *  (`nameSources`). For the callers that send names themselves. `internal`:
 *  the company's list of its own packages (`policy.packageCheck.internal`). */
export async function privateNames(
  command: string,
  cwd: string | undefined,
  internal?: readonly string[]
): Promise<PrivateNames> {
  return (await nameSources(command, cwd, internal)).isPrivate;
}

function contextFor(command: string, cwd: string | undefined, from: NameSources): CheckContext {
  return {
    command,
    cwd,
    publicOnly: (p) => !from.privateMay(p.ecosystem, p.name),
    isPrivate: (p) => from.isPrivate(p.ecosystem, p.name),
    ownFromPublic: from.ownFromPublic,
  };
}

/** Why a package is asked of no service: over the per-command cap (or the
 *  caller is offline), or its name may belong to a private registry. */
type NoNetwork = false | 'cap' | 'private';

/**
 * The lookalike finding for a name that resembles a popular one
 * (node9Firewall#385, wave 3), or null when the package has standing of its
 * own: absent from the registry → finding; first published under a year ago
 * → finding; otherwise (npm) its downloads last week decide, under 1,000 →
 * finding. Age and downloads both unreadable is a miss, never a finding.
 */
async function lookalikeFinding(
  p: PackageInstallRequest,
  version: string | undefined,
  info: RegistryInfo | null,
  absent: boolean,
  ctx: CheckContext,
  misses: string[],
  /** For a name that is absent: what the registry's own page of it says. */
  held?: NameClaim
): Promise<PackageFinding | null> {
  const near = await nearMiss(p.ecosystem, p.name);
  if (!near) return null;
  const alike = `${label(p)} looks like "${near.popular}" (${describeNearMiss(near)})`;
  if (absent) {
    if (!ctx.publicOnly(p)) return null;
    return {
      pkg: p,
      kind: 'lookalike',
      detail:
        held?.state === 'quarantined'
          ? `${alike} and ${REGISTRY_NAME[p.ecosystem]} has quarantined it`
          : held?.state === 'no-release'
            ? `${alike} and has no release on ${REGISTRY_NAME[p.ecosystem]}`
            : `${alike} and does not exist on ${REGISTRY_NAME[p.ecosystem]}`,
      ...(held ? { claim: held } : {}),
    };
  }
  if (!info) return null;
  // The creation time the document already gave is kept; the downloads are
  // asked whenever the age alone does not make the finding.
  const standing = await registryStanding(p.ecosystem, p.name, {
    created: info.createdAtMs === undefined,
    downloads: p.ecosystem === 'npm',
  });
  const createdAtMs = info.createdAtMs ?? standing.createdAtMs;
  const ageMs = createdAtMs !== undefined ? Date.now() - createdAtMs : NaN;
  if (Number.isFinite(ageMs) && ageMs < LOOKALIKE_MAX_AGE_MS) {
    return {
      pkg: p,
      version,
      kind: 'lookalike',
      detail: `${alike} and was first published ${Math.max(1, Math.round(ageMs / 86_400_000))} days ago`,
    };
  }
  if (
    p.ecosystem === 'npm' &&
    standing.weeklyDownloads !== undefined &&
    standing.weeklyDownloads < LOOKALIKE_MIN_WEEKLY_DOWNLOADS
  ) {
    return {
      pkg: p,
      version,
      kind: 'lookalike',
      detail: `${alike} and had ${standing.weeklyDownloads} downloads last week`,
    };
  }
  if (
    !Number.isFinite(ageMs) &&
    (p.ecosystem !== 'npm' || standing.weeklyDownloads === undefined)
  ) {
    misses.push(`${alike}: its age and downloads could not be read, so it is not a finding`);
  }
  return null;
}

/**
 * The names OSV may file this package under. A Go command names a package
 * path (`host/owner/repo/cmd/tool`) and OSV names the module that contains it,
 * so every prefix of two or more elements is a candidate, longest first
 * (at most six). Every other ecosystem: the name itself.
 */
export function osvNames(p: PackageInstallRequest): string[] {
  if (p.ecosystem !== 'Go') return [p.name];
  const parts = p.name.split('/');
  const out: string[] = [];
  for (let n = parts.length; n >= 2 && out.length < 6; n--) out.push(parts.slice(0, n).join('/'));
  return out;
}

/** Whether the local index settles a query by itself: a record, or a fresh
 *  index with none. The test `maliciousFor` applies before it goes online. */
export function indexSettles(query: OnlineQuery): boolean {
  const local = lookupIndex(query.ecosystem, query.name);
  return local.status === 'hit' || (local.status === 'clean' && local.fresh);
}

/** Malicious lookup for one package: local index first, OSV online on a gap. */
async function maliciousFor(
  p: PackageInstallRequest,
  version: string | undefined,
  cfg: PackageCheckConfig,
  misses: string[],
  networkCapped: NoNetwork,
  ctx?: CheckContext
): Promise<PackageFinding | null> {
  const names = osvNames(p);
  const local = names.map((n) => lookupIndex(p.ecosystem, n));
  const hits = local.flatMap((l) => (l.status === 'hit' ? l.entries : []));
  const entries: OsvEntry[] | null = hits.length > 0 ? hits : null;
  const freshClean = local.every((l) => l.status === 'clean' && l.fresh);
  const status = local.some((l) => l.status === 'unavailable') ? 'unavailable' : local[0].status;

  if (!entries && !freshClean) {
    // No index, or a stale one that has nothing: ask OSV online.
    const queries: OnlineQuery[] = names.map((name) => ({
      ecosystem: p.ecosystem,
      name,
      ...(version ? { version } : {}),
    }));
    // A reading of history may already hold the answer (HistoryLookup).
    const held = ctx?.history?.answers ? queries.map((q) => ctx.history!.answers!(q)) : [];
    let perName: string[][] | null = null;
    if (held.length > 0 && held.every((ids) => ids !== undefined)) {
      perName = held as string[][];
    } else if (!cfg.onlineFallback || networkCapped) {
      ctx?.history?.unanswered?.(queries, !ctx.isPrivate(p));
      misses.push(
        `${label(p, version)}: local index ${status}, no online lookup (${
          networkCapped === 'private'
            ? 'it can come from a private registry'
            : networkCapped
              ? 'over the per-command network cap'
              : 'online fallback off'
        })`
      );
      return null;
    } else {
      try {
        perName = await queryOsvMalicious(queries);
      } catch (err) {
        misses.push(`${label(p, version)}: OSV online ${(err as Error).message}`);
        return null;
      }
    }
    const ids = perName ? [[...new Set(perName.flat())]] : null;
    if (!ids) {
      misses.push(`${label(p, version)}: OSV online unavailable`);
      return null;
    }
    if (ids[0].length === 0) return null;
    // Online with a version answers exactly; without one it means "some version".
    return version
      ? {
          pkg: p,
          version,
          kind: 'malicious',
          advisories: ids[0],
          detail: `${label(p, version)} (${ids[0].join(', ')})`,
        }
      : {
          pkg: p,
          kind: 'malicious-unpinned',
          advisories: ids[0],
          detail: `${label(p)} has known malicious versions (${ids[0].join(', ')}); pin a version that is not affected`,
        };
  }
  if (!entries) return null;

  const covering = entries.filter((e) => entryCovers(e, version) === true).map((e) => e.id);
  if (covering.length > 0) {
    return {
      pkg: p,
      version,
      kind: 'malicious',
      advisories: covering,
      detail: `${label(p, version)} (${covering.join(', ')})`,
    };
  }
  const unknown = entries.filter((e) => entryCovers(e, version) === 'unknown').map((e) => e.id);
  if (unknown.length > 0) {
    return {
      pkg: p,
      kind: 'malicious-unpinned',
      advisories: unknown,
      detail: `${label(p)} has known malicious versions (${unknown.join(', ')}); pin a version that is not affected`,
    };
  }
  return null;
}

/** `npx <pkg>` with a copy in node_modules runs that copy: the install is in
 *  the past, so only the index matters (a hit still blocks, the run is now),
 *  and nothing is asked of the registry or OSV online. */
function checkInstalled(
  p: PackageInstallRequest,
  version: string,
  misses: string[],
  ctx?: CheckContext
): PackageFinding[] {
  const local = lookupIndex(p.ecosystem, p.name);
  if (local.status === 'unavailable') {
    // A reading of history asks about it with the rest (HistoryLookup).
    const query: OnlineQuery = { ecosystem: p.ecosystem, name: p.name, version };
    const held = ctx?.history?.answers?.(query);
    if (held)
      return held.length === 0
        ? []
        : [
            {
              pkg: p,
              version,
              installed: true,
              kind: 'malicious',
              advisories: held,
              detail: `installed ${label(p, version)} (${held.join(', ')})`,
            },
          ];
    if (ctx) ctx.history?.unanswered?.([query], !ctx.isPrivate(p));
    misses.push(`${label(p, version)}: installed copy, local index unavailable`);
    return [];
  }
  if (local.status !== 'hit') return [];
  const covering = local.entries.filter((e) => entryCovers(e, version) === true).map((e) => e.id);
  if (covering.length === 0) return [];
  return [
    {
      pkg: p,
      version,
      installed: true,
      kind: 'malicious',
      advisories: covering,
      detail: `installed ${label(p, version)} (${covering.join(', ')})`,
    },
  ];
}

/** The half of the sentence that says what is missing where the command runs. */
function ownFromPublicWhy(p: PackageInstallRequest): string {
  if (p.ecosystem !== 'PyPI') return 'no private registry is set up for it here';
  return PIP_MANAGER_RE.test(p.manager)
    ? 'PyPI is still an index of this install, and pip takes the highest version from any index'
    : 'no private index comes before PyPI here';
}

/**
 * A package of the same repository, linked into node_modules by the
 * workspace (npm, yarn, pnpm workspaces): the install takes the local copy,
 * so nothing is fetched under its name. A link into a package store (pnpm's
 * node_modules/.pnpm) is an installed copy, not a workspace package.
 */
function linkedFromWorkspace(p: PackageInstallRequest, cwd: string | undefined): boolean {
  if (p.ecosystem !== 'npm' || p.localCwd === null) return false;
  const from =
    cwd && path.isAbsolute(cwd)
      ? (p.localCwd ?? []).reduce((dir, step) => path.resolve(dir, step), cwd)
      : undefined;
  const installed = resolveInstalled(p.name, from);
  if (!installed || (p.version && p.version !== installed.version)) return false;
  try {
    if (!fs.lstatSync(installed.dir).isSymbolicLink()) return false;
    return !fs.realpathSync(installed.dir).split(path.sep).includes('node_modules');
  } catch {
    return false;
  }
}

async function checkOne(
  p: PackageInstallRequest,
  cfg: PackageCheckConfig,
  misses: string[],
  networkCapped: NoNetwork,
  ctx: CheckContext
): Promise<PackageFinding[]> {
  const { cwd } = ctx;
  if (
    p.ecosystem === 'npm' &&
    LOCAL_FIRST_MANAGERS.has(p.manager) &&
    p.localCwd !== null &&
    (p.raw === p.name || p.version)
  ) {
    const localCwd =
      cwd && path.isAbsolute(cwd)
        ? (p.localCwd ?? []).reduce((dir, step) => path.resolve(dir, step), cwd)
        : undefined;
    const installed = resolveInstalled(p.name, localCwd);
    if (installed && (!p.version || p.version === installed.version))
      return checkInstalled(p, installed.version, misses, ctx);
  }
  const findings: PackageFinding[] = [];
  let info: RegistryInfo | null = null;
  let absent = false;
  // Registry metadata exists for npm and PyPI only; the other ecosystems are
  // checked against OSV alone, and no request leaves for a registry that
  // would answer for a different ecosystem. With both signals off the
  // registry is still asked for an unpinned install: it names the version the
  // install gets, and without it a record on any old version reads as "has
  // known malicious versions" (node9Firewall#412, the Soft level).
  const wantsRegistry =
    (cfg.newPackage !== 'off' ||
      cfg.installScript !== 'off' ||
      cfg.lookalike !== 'off' ||
      !p.version) &&
    HAS_REGISTRY_CLIENT.has(p.ecosystem);
  if (wantsRegistry && !networkCapped) {
    try {
      // With the age signal off there is no window, so the per-version time
      // (a second, larger request) is never fetched.
      const windowMs = cfg.newPackage === 'off' ? 0 : cfg.maxAgeHours * 3_600_000;
      const looked = await registryInfo(p.ecosystem, p.name, p.version, windowMs, p.raw);
      // An absent name is still asked of OSV below: a removed malicious
      // package keeps its record.
      if (looked === 'absent') absent = true;
      else info = looked;
      if (!absent && !info) misses.push(`${label(p, p.version)}: registry metadata unavailable`);
      else if (info?.ageFallback)
        misses.push(
          `${label(p, info.version)}: ${
            info.publishedAtMs === undefined
              ? 'publish time unavailable'
              : 'age from the package modified time'
          } (${info.ageFallback})`
        );
    } catch (err) {
      misses.push(`${label(p, p.version)}: registry ${(err as Error).message}`);
    }
  }
  if (wantsRegistry && !networkCapped && !absent && !info) ctx.onNoAnswer?.(p);
  if (info?.reserved) ctx.onReserved?.(p);
  const version = p.version ?? info?.version;

  const mal = await maliciousFor(p, version, cfg, misses, networkCapped, ctx);
  if (mal) findings.push(mal);

  // No request is made for it: the name is on the company's own list.
  if (ctx.ownFromPublic?.(p) && !linkedFromWorkspace(p, cwd)) {
    findings.push({
      pkg: p,
      kind: 'own-from-public',
      detail: `${label(p)} is one of your company's packages, but this install can fetch it from ${
        p.ecosystem === 'PyPI' ? 'PyPI' : 'the public npm registry'
      }: ${ownFromPublicWhy(p)}. A package with the same name published by someone else would be installed`,
    });
  }

  // `absent` is only ever true after a registry answer, so this block never
  // runs over the network cap.
  if (cfg.lookalike !== 'off' && (absent || info)) {
    // `pip install sqlite3`: a standard library module is that, whatever
    // popular name it also resembles.
    const stdlib =
      absent &&
      !!ctx.similar &&
      p.ecosystem === 'PyPI' &&
      ctx.publicOnly(p) &&
      isPythonStdlibName(p.name);
    // PyPI answers 404 for a project it quarantined and for one with no release: the name's
    // own page tells those from a name nobody holds, and is asked before anything is said.
    const askedAt = Date.now();
    const page =
      absent && !stdlib && ctx.similar && p.ecosystem === 'PyPI' && ctx.publicOnly(p)
        ? await pypiProjectClaim(
            p.name,
            Math.min(
              ctx.similar.budgetMs ?? Infinity,
              ctx.similar.until !== undefined ? ctx.similar.until - askedAt : Infinity
            )
          )
        : undefined;
    const held = page && page !== 'unregistered' ? page : undefined;
    const pageMs = Date.now() - askedAt;
    const pageUnread = page === null ? { pageUnread: true as const } : {};
    const alike = stdlib
      ? null
      : await lookalikeFinding(p, version, info, absent, ctx, misses, held);
    if (alike) findings.push({ ...alike, ...pageUnread });
    else if (absent && ctx.publicOnly(p)) {
      const claim: NameClaim | undefined = stdlib
        ? { state: 'stdlib' }
        : (held ?? (await claimFor(p, ctx, pageMs)));
      findings.push({
        pkg: p,
        kind: 'absent',
        detail: absentDetail(p, claim),
        ...(claim ? { claim } : {}),
        ...pageUnread,
      });
    }
  }
  if (info?.placeholder && cfg.lookalike !== 'off') {
    findings.push({
      pkg: p,
      version,
      kind: 'placeholder',
      detail: `${label(p)} was removed by npm as malicious; what remains is a security holding package`,
    });
  }

  if (cfg.newPackage !== 'off' && info?.publishedAtMs !== undefined) {
    const ageH = (Date.now() - info.publishedAtMs) / 3_600_000;
    if (ageH >= 0 && ageH < cfg.maxAgeHours) {
      findings.push({
        pkg: p,
        version,
        kind: 'new',
        detail: info.ageFallback
          ? `${label(p, version)} has package metadata updated ${Math.max(1, Math.round(ageH))}h ago (under ${cfg.maxAgeHours}h); version publish time unavailable`
          : `${label(p, version)} was published ${Math.max(1, Math.round(ageH))}h ago (under ${cfg.maxAgeHours}h)`,
      });
    }
  }
  if (cfg.installScript !== 'off' && info?.hasInstallScript) {
    findings.push({
      pkg: p,
      version,
      kind: 'install-script',
      detail: `${label(p, version)} runs an install script`,
    });
  }
  if (info && version && (cfg.newPackage !== 'off' || cfg.installScript !== 'off')) {
    return byHistory(p, version, info, findings, misses, cfg);
  }
  return findings;
}

const SOFT: ReadonlySet<PackageFinding['kind']> = new Set(['new', 'install-script']);

/** A package older than this has standing of its own. */
const ESTABLISHED_MS = 365 * 24 * 3_600_000;
/** A previous release older than this makes the young one a revival. */
const DORMANT_MS = 180 * 24 * 3_600_000;

/**
 * Option (b) of node9Firewall#385 wave 3: the age finding on an established
 * package is its normal release cadence, not a signal, when the package's
 * first release is over a year old and the previous release came within the
 * last 180 days. Kept when either time is unknown, when this is the first
 * release, or when the package was dormant (the revival pattern). The other
 * findings on the same release stand on their own.
 */
function establishedCadence(info: RegistryInfo, h: ReleaseHistory): boolean {
  if (info.createdAtMs === undefined || !h.previous || h.previousPublishedAtMs === undefined) {
    return false;
  }
  const now = Date.now();
  return now - info.createdAtMs >= ESTABLISHED_MS && now - h.previousPublishedAtMs < DORMANT_MS;
}

/**
 * Weigh the age and install-script findings against the release before this
 * one (node9Firewall#385):
 *
 *   an install script the previous release also ran is how the package has
 *   always installed (esbuild, bcrypt): no finding. A script that appears in
 *   this release, a first release, or an unknown history keep it.
 *
 *   a release built from the same source repository as the previous one, both
 *   by registry provenance, is the project's own CI publishing: its age and
 *   install-script findings are dropped. A release without the provenance its
 *   previous release had is a finding of its own, whatever its age.
 *
 * Malicious findings are never touched. Every lookup that fails leaves the
 * findings as they were and records a miss.
 */
async function byHistory(
  p: PackageInstallRequest,
  version: string,
  info: RegistryInfo,
  findings: PackageFinding[],
  misses: string[],
  cfg: PackageCheckConfig
): Promise<PackageFinding[]> {
  let out = findings;
  let h: ReleaseHistory | undefined = info.history;
  if (!h && p.ecosystem === 'PyPI' && out.some((f) => SOFT.has(f.kind))) {
    try {
      const read = await pypiHistory(p.name, version);
      if (read) {
        h = read.history;
        if (info.createdAtMs === undefined) info.createdAtMs = read.createdAtMs;
      }
    } catch (err) {
      misses.push(`${label(p, version)}: release history ${(err as Error).message}`);
    }
  }
  if (!h || !h.previous) return out;
  const previous = h.previous;

  if (h.previousHasInstallScript === true) {
    out = out.filter((f) => f.kind !== 'install-script');
  }
  if (cfg.establishedAge === 'off' && establishedCadence(info, h)) {
    out = out.filter((f) => f.kind !== 'new');
  }

  const drop = (): PackageFinding => ({
    pkg: p,
    version,
    kind: 'provenance-drop',
    detail: `${label(p, version)} was published without the provenance its previous release (${previous}) had`,
  });

  if (p.ecosystem === 'npm') {
    // The abbreviated document says per version whether provenance exists, so
    // a drop costs no request and is a finding even outside the age window.
    if (h.previousProvenance && h.provenance === false) return [...out, drop()];
    if (!out.some((f) => SOFT.has(f.kind)) || !h.provenance || !h.previousProvenance) return out;
    const [now, before] = await Promise.all([
      npmSourceRepo(p.name, version),
      npmSourceRepo(p.name, previous),
    ]);
    return vouched(p, version, now, before, out, misses);
  }

  if (p.ecosystem === 'PyPI') {
    if (!out.some((f) => SOFT.has(f.kind)) || !info.file || !h.previousFile) return out;
    const [now, before] = await Promise.all([
      pypiSourceRepo(p.name, version, info.file),
      pypiSourceRepo(p.name, previous, h.previousFile),
    ]);
    if (now === 'none' && before !== 'none' && before !== 'unknown') return [...out, drop()];
    return vouched(p, version, now, before, out, misses);
  }
  return out;
}

function vouched(
  p: PackageInstallRequest,
  version: string,
  now: SourceRepo,
  before: SourceRepo,
  findings: PackageFinding[],
  misses: string[]
): PackageFinding[] {
  if (now === 'unknown' || before === 'unknown') {
    misses.push(`${label(p, version)}: provenance unreadable, findings kept`);
    return findings;
  }
  if (now === 'none' || before === 'none' || now !== before) return findings;
  return findings.filter((f) => !SOFT.has(f.kind));
}

/**
 * Run the package check for one tool call. Fast exit when the call is neither
 * a shell command that installs or runs a package nor a file write that adds an
 * MCP server (the write reads at most the one file it names).
 */
export async function runPackageCheck(
  toolName: string,
  args: unknown,
  cfg: PackageCheckConfig,
  /** The hook's validated absolute working directory; where `npx` looks for node_modules. */
  cwd?: string,
  /** No request leaves the machine: the local OSV index and node_modules only.
   *  A forecast over history runs this way; what the index cannot answer is a
   *  miss, never an allow. */
  opts: {
    offline?: boolean;
    /** The file a write names is not read: it is not the file the call met
     *  (a history scan). Everything the write names then counts as added. */
    fileUnknown?: boolean;
    /** The caller reads history and asks the advisory service itself. */
    history?: HistoryLookup;
  } = {}
): Promise<PackageCheckResult> {
  if (!cfg.enabled) return ALLOW;
  try {
    const command = commandOf(toolName, args);
    // A write that adds an MCP server names the package that server will run
    // (mcp-config.ts), whether a file tool or a shell command does the writing.
    const written = command
      ? mcpShellInstalls(command, cwd, { fileUnknown: opts.fileUnknown })
      : mcpConfigInstalls(toolName, args, cwd, { fileUnknown: opts.fileUnknown });
    const named = command
      ? withoutRepeats([...extractPackageInstalls(command), ...written.requests])
      : written.requests;
    // What the write reader could not read is recorded even when nothing else is found.
    const unread = written.misses;
    // An MCP config written with content node9 could not follow is asked about:
    // a server it cannot see may launch anything.
    const blind = written.unreadable ?? [];
    const nothing: PackageCheckResult =
      blind.length > 0
        ? {
            verdict: 'review',
            reason: `📦 Package check: an MCP server config is written that node9 could not read (${blind.join('; ')})`,
            findings: [],
            misses: unread,
            checked: 0,
          }
        : unread.length > 0
          ? { ...ALLOW, misses: unread }
          : ALLOW;
    if (named.length === 0) return nothing;
    const isAllowed = cfg.allow.length > 0 ? picomatch(cfg.allow) : () => false;
    const requests = named.filter((p) => !isAllowed(p.name));
    if (requests.length === 0) return nothing;

    const misses: string[] = [...unread];
    const checked = requests;
    // Registry flags are read off the command and off the launch lines it writes.
    const line = [command, written.commandLine].filter(Boolean).join('\n');
    const ctx: CheckContext = {
      ...contextFor(line, cwd, await nameSources(line, cwd, cfg.internal)),
      ...(opts.history && { history: opts.history }),
      // A reading of history makes no request: nothing is probed there.
      ...(opts.offline !== true && { similar: HOOK_SIMILAR }),
    };
    // A private name is asked of nobody and takes no place under the cap.
    let asked = 0;
    const held = checked.map((p): NoNetwork => {
      if (ctx.isPrivate(p)) return 'private';
      return opts.offline === true || asked++ >= MAX_NETWORK_PACKAGES ? 'cap' : false;
    });
    const settled = await Promise.allSettled(
      checked.map((p, i) => checkOne(p, cfg, misses, held[i], ctx))
    );
    const findings: PackageFinding[] = [];
    settled.forEach((s, i) => {
      if (s.status === 'fulfilled') findings.push(...s.value);
      else misses.push(`${label(checked[i])}: ${(s.reason as Error)?.message ?? 'check failed'}`);
    });

    const malicious = findings.filter((f) => f.kind === 'malicious');
    if (malicious.length > 0 && cfg.onMalicious === 'block') {
      return {
        verdict: 'block',
        reason: `📦 Known malicious package: ${malicious.map((f) => f.detail).join('; ')}`,
        findings,
        misses,
        checked: checked.length,
      };
    }
    if (findings.length > 0) {
      return {
        verdict: 'review',
        reason: `📦 Package check: ${findings.map((f) => f.detail).join('; ')}`,
        findings,
        misses,
        checked: checked.length,
      };
    }
    if (blind.length > 0) return { ...nothing, findings, misses, checked: checked.length };
    return { verdict: 'allow', findings, misses, checked: checked.length };
  } catch (err) {
    // The check itself failed: fail open, and say so.
    return { ...ALLOW, misses: [`package check error: ${(err as Error)?.message ?? err}`] };
  }
}

/** What a scan's probes for one missing name may take: a slow registry must not hold a
 *  lookup slot (measured 0.3 to 1 s a name, 2026-12-27). */
const SCAN_PROBE_MS = 4000;
/** The longest read of PyPI's project list (measured 3.3 s under load). */
const INDEX_READ_MS = 10_000;
/** Under this much time left the list is not read: it would not finish. */
const INDEX_MIN_MS = 1000;
/** What the probes may take, all names together, when the list cannot be read. */
const INDEX_FALLBACK_MS = 8000;

/** warehouse's PROJECT_NAME_RE: PyPI refuses any other name outright. */
const PYPI_VALID_NAME_RE = /^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$/i;

/**
 * The second pass of a scan: every PyPI name the registry does not have, and
 * that nothing is known about yet, is compared with PyPI's list of every
 * project in one request. The name itself in the list is a project with no
 * release. A similar project makes the name one PyPI refuses;
 * none in the full list is `open`, unless PyPI refuses the name for a reason
 * of its own. When the list cannot be read, guessed
 * variants are probed instead and nothing is ever called `open`. Nothing here
 * runs past the caller's deadline: the list read ends at it, the probes end at
 * it or after 8 s, and a finding that got no answer keeps what the 404 proves.
 */
async function claimPypiNames(out: NameCheck[], deadline: number | undefined): Promise<void> {
  const open = out.flatMap((c) =>
    c.findings.filter((f) => f.kind === 'absent' && f.pkg.ecosystem === 'PyPI' && !f.claim)
  );
  if (open.length === 0) return;
  const left = deadline !== undefined ? deadline - Date.now() : Infinity;
  if (left < INDEX_MIN_MS) return;
  // Names the list holds itself: registered, with no release (the registry's 404).
  const registered = new Set<string>();
  const index = await pypiSimilarFromIndex([...new Set(open.map((f) => f.pkg.name))], {
    timeoutMs: Math.min(INDEX_READ_MS, left),
    registered,
  });
  const probesUntil = Math.min(deadline ?? Infinity, Date.now() + INDEX_FALLBACK_MS);
  for (const f of open) {
    let claim: NameClaim | undefined;
    if (index) {
      const similar = index.get(f.pkg.name);
      if (similar) claim = { state: 'similar-exists', similar };
      // The name is taken: nobody else can register it, and its holder can publish.
      else if (registered.has(f.pkg.name)) claim = { state: 'no-release' };
      // A name PyPI refuses on its own (not a valid name, or a standard library module of
      // some Python version) is not called free, whatever the list holds. Nor is a name whose
      // own page could not be read: the list leaves out a project PyPI has quarantined.
      else if (f.pageUnread) continue;
      else if (PYPI_VALID_NAME_RE.test(f.pkg.name) && !pypiRefusesAsStdlib(f.pkg.name))
        claim = { state: 'open' };
    } else {
      const budgetMs = probesUntil - Date.now();
      if (budgetMs <= 0) break;
      const similar = await probeSimilar('PyPI', f.pkg.name, { budgetMs }).catch(() => null);
      if (similar) claim = { state: 'similar-exists', similar };
    }
    if (!claim) continue;
    f.claim = claim;
    f.detail = absentDetail(f.pkg, claim);
  }
}

/** What a static scan asks of the registries for one package (fw#481 A1). */
export interface NameCheck {
  findings: PackageFinding[];
  misses: string[];
  /** Whether the registry was asked (false over the network cap or offline). */
  registryAsked: boolean;
  /** The registry was asked and gave no answer: the version of an unpinned install is unknown. */
  noAnswer?: true;
  /** Why a public name was not asked: over the count limit, after the caller's deadline, or
   *  after the registry failed five names in a row. Absent for an asked name, an offline run
   *  and a private name. */
  notAsked?: 'limit' | 'time' | 'failures';
  /** When the package was first published (epoch ms), when `created` was asked and readable. */
  createdAtMs?: number;
  /** PyPI: an empty package that holds the name, by its own description. */
  reserved?: true;
}

/**
 * The package check for a list of packages a repository names, outside any shell command
 * (`scan-repo`, fw#481 A1). Same lookups as the gate, minus the signals that describe one
 * version at one moment (age, install script, provenance): a repository scan is not the
 * moment the agent runs the command, the gate is. A registry 404 is read as "no project has
 * this name today", and with `similar: 'index'` each such finding also says what public data
 * shows about registering it (`claim`); the caller decides what a private registry setting
 * excuses.
 *
 * Never throws. At most `networkCap` packages are looked up online, in the order given, and
 * none is started after `deadline`; the rest are checked against the local OSV index only, and
 * say so in `misses` and `notAsked`.
 */
export async function checkPackageNames(
  requests: PackageInstallRequest[],
  opts: {
    networkCap: number;
    /** Epoch ms: no lookup starts at or after it (one in flight finishes). */
    deadline?: number;
    offline?: boolean;
    concurrency?: number;
    created?: boolean;
    /** Names that may belong to a private registry (`privateNames`), by their
     *  place in `requests`: compared with the local index, asked of nobody. */
    isPrivate?: (index: number) => boolean;
    /** Say what is known about each name the registry does not have: npm names
     *  are probed for a variant one separator away, PyPI names are compared with
     *  PyPI's list of every project, read once (10.7 MB on 2026-12-27). */
    similar?: 'index';
  } = {
    networkCap: 100,
  }
): Promise<NameCheck[]> {
  const cfg: PackageCheckConfig = {
    enabled: true,
    onMalicious: 'block',
    newPackage: 'off',
    maxAgeHours: 0,
    installScript: 'off',
    lookalike: 'review',
    establishedAge: 'off',
    onlineFallback: true,
    allow: [],
  };
  const privateAt = new Set(requests.flatMap((_, i) => (opts.isPrivate?.(i) ? [i] : [])));
  const ctx: CheckContext = {
    command: '',
    publicOnly: (p) => !privateAt.has(requests.indexOf(p)),
    isPrivate: (p) => privateAt.has(requests.indexOf(p)),
    onNoAnswer: (p) => {
      out[requests.indexOf(p)].noAnswer = true;
    },
    onReserved: (p) => {
      out[requests.indexOf(p)].reserved = true;
    },
    ...(opts.similar && !opts.offline
      ? {
          similar: {
            mode: 'index' as const,
            budgetMs: SCAN_PROBE_MS,
            ...(opts.deadline !== undefined ? { until: opts.deadline } : {}),
          },
        }
      : {}),
  };
  const out: NameCheck[] = requests.map(() => ({
    findings: [],
    misses: [],
    registryAsked: false,
  }));
  // A registry that cannot be reached would cost every remaining name its timeouts: after this
  // many failed names in a row with no answer, the rest are not asked (they read as capped).
  const MAX_FAILED_IN_A_ROW = 5;
  let failedInARow = 0;
  const ep = endpoints();
  const hasEndpoint = (eco: PackageEcosystem) =>
    eco === 'npm' ? !!ep.npmRegistry : eco === 'PyPI' ? !!ep.pypi : false;
  let next = 0;
  const worker = async () => {
    while (next < requests.length) {
      const i = next++;
      const why: NameCheck['notAsked'] =
        i >= opts.networkCap
          ? 'limit'
          : failedInARow >= MAX_FAILED_IN_A_ROW
            ? 'failures'
            : opts.deadline !== undefined && Date.now() >= opts.deadline
              ? 'time'
              : undefined;
      const capped: NoNetwork = privateAt.has(i)
        ? 'private'
        : opts.offline === true || why
          ? 'cap'
          : false;
      if (capped === 'cap' && opts.offline !== true && why) out[i].notAsked = why;
      const misses: string[] = [];
      try {
        out[i].findings = await checkOne(requests[i], cfg, misses, capped, ctx);
      } catch (err) {
        misses.push(`${label(requests[i])}: ${(err as Error)?.message ?? 'check failed'}`);
      }
      // A scan does not judge age, so the version's publish time is not missing for it.
      out[i].misses = misses.filter(
        (m) => !/publish time unavailable|age from the package modified time/.test(m)
      );
      out[i].registryAsked =
        !capped &&
        HAS_REGISTRY_CLIENT.has(requests[i].ecosystem) &&
        hasEndpoint(requests[i].ecosystem);
      if (out[i].registryAsked) failedInARow = out[i].misses.length > 0 ? failedInARow + 1 : 0;
      if (
        opts.created &&
        out[i].registryAsked &&
        !out[i].findings.some((f) => f.kind === 'absent')
      ) {
        try {
          const st = await registryStanding(requests[i].ecosystem, requests[i].name, {
            created: true,
            downloads: false,
          });
          if (st.createdAtMs !== undefined) out[i].createdAtMs = st.createdAtMs;
        } catch {
          /* unknown age: no finding */
        }
      }
    }
  };
  await Promise.all(
    Array.from({ length: Math.max(1, Math.min(opts.concurrency ?? 8, requests.length)) }, worker)
  );
  if (ctx.similar) await claimPypiNames(out, opts.deadline);
  return out;
}
