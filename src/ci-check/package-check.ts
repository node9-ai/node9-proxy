// src/ci-check/package-check.ts
// fw#481 A1, part 2 (network): ask npm, PyPI and OSV about the packages scanTree found, and turn
// the answers into findings. Design: scanner-a1-packages-design.md §4.
//
// | Signal                                   | Auto-run | Text   | Rule                    |
// | OSV MAL- covers the version              | critical | high   | CI-3.package-malicious  |
// | OSV MAL- exists, version unknown         | review   | review | CI-3.package-malicious  |
// | name not on the registry today           | high     | review | CI-3.package-absent     |
// |   ...and the registry refuses the name   | medium   | review | CI-3.package-absent     |
// |   ...and PyPI has quarantined it         | high     | review | CI-3.package-absent     |
// | npm removed it as malicious (holding pkg)| medium   | review | CI-3.package-removed    |
// | PyPI has an empty package holding it     | medium   | review | CI-3.package-placeholder|
// | look-alike of a popular name             | high     | review | CI-3.package-lookalike  |
//
// Age, install scripts and provenance are left to the gate, which checks them when the agent
// runs the command (§4.3). Never throws; a failed lookup is a note, never a finding or a clean.
//
// Every name is asked, inside a time budget (missing-package-check-cap-and-wording-design.md):
// a count cap of 100 left most of a skills catalog unasked. When names are still left out, the
// summary, a note and every renderer say how many and why.

import crypto from 'crypto';
import dns from 'dns';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import type { PackageInstallRequest } from '@node9/policy-engine';
import { checkPackageNames, type NameCheck } from '../supply-chain/check';
import type { NameClaim } from '../supply-chain/similar-name';
import { endpoints, fetchJson } from '../supply-chain/net';
import { binProvidedBy, type PackageRef } from './packages';
import type { DeclaredDep, ManifestSet } from './deps';
import type { CiFinding, Severity } from './types';

export interface PackageSummary {
  /** Distinct packages the scan found. */
  names: number;
  /** How many of them were asked of a registry (live or from the cache). */
  checked: number;
  /** Not asked of a registry: checked against the local OSV index only. */
  capped: number;
  /** Names whose lookup failed (not graded). */
  failed: number;
  /** Why names were left out, when the scan meant to ask them: the time budget ran out, the
   *  registry failed five names in a row, or the scan is over the lookup ceiling. Absent when
   *  every name was asked and on an offline run. */
  stopped?: 'time' | 'failures' | 'limit';
  /** PR mode: names this change adds that got no answer (the lookup failed, or was not made), so
   *  nothing is known about them. A reader of the pull request must not take the silence for an answer. */
  unanswered?: string[];
}

export interface PackageCheckOptions {
  /** No request leaves the machine (tests, the A/B over local clones). */
  offline?: boolean;
  /** The ceiling on registry lookups per scan (a safety limit; the time budget is the real
   *  bound). Auto-run surfaces first, then the most named packages. */
  networkCap?: number;
  /** Epoch ms after which no lookup starts. Default: `packageDeadline()` from now. One
   *  deadline is shared by the head scan, the added dependencies and the base scan of a run. */
  deadline?: number;
  /** Lookups at once. */
  concurrency?: number;
  /** PR mode: the base scan's references. A name the head has and the base has not is one this
   *  change adds, and is asked right after the auto-run ones. */
  base?: readonly PackageRef[];
  /** The disk cache directory; null turns it off. Default ~/.node9/cache/packages. */
  cacheDir?: string | null;
  /** Packages the repository declares (root manifests): a doc's `npx X` may run their bin. */
  declared?: ReadonlySet<string>;
  /** Shared between the base and head scans of one run, so a name is asked once. */
  memo?: Map<string, NameCheck>;
}

/** A safety ceiling, not the working limit: the largest of 2,429 measured repositories names
 *  750 packages (2026-12-27). */
export const DEFAULT_NETWORK_CAP = 2000;
/** The package step's own time: at 16 lookups at once about 1,700 names (measured 29 a second). */
const PACKAGE_STEP_BUDGET_MS = 60_000;
/** No lookup starts after the process has run this long: the hosted scan engine stops the CLI
 *  at 120 s (node9Firewall scan.service.ts), and a result cut off there is no result. */
const SCAN_WALL_BUDGET_MS = 100_000;
/** What the step gets however long the repository took to read. */
const MIN_STEP_BUDGET_MS = 10_000;
const SCAN_CONCURRENCY = 16;

/**
 * When the package step stops starting lookups (epoch ms). With no budget given: 60 s from now,
 * less when the process is already far into the 100 s it has, never under 10 s. A budget given
 * by hand (`--package-check-seconds`) is taken as given.
 */
export function packageDeadline(
  seconds?: number,
  now: number = Date.now(),
  uptimeMs: number = process.uptime() * 1000
): number {
  if (seconds !== undefined && Number.isFinite(seconds) && seconds >= 0)
    return now + seconds * 1000;
  const left = SCAN_WALL_BUDGET_MS - uptimeMs;
  return now + Math.max(MIN_STEP_BUDGET_MS, Math.min(PACKAGE_STEP_BUDGET_MS, left));
}

type Stopped = NonNullable<PackageSummary['stopped']>;

/** Why names were left out, from the names themselves: time before failures before the ceiling. */
function stoppedBy(checks: NameCheck[]): Stopped | undefined {
  const why = new Set(checks.map((c) => c.notAsked));
  return why.has('time')
    ? 'time'
    : why.has('failures')
      ? 'failures'
      : why.has('limit')
        ? 'limit'
        : undefined;
}

/** A package name as a note may print it: the characters of a registry name, bounded. */
const PRINTABLE_NAME_RE = /^[@a-z0-9][a-z0-9._/-]{0,79}$/i;

/** "a, b, c and 207 more" for the names left out, the first five. */
function leftOutList(names: string[]): string {
  const shown = names.filter((n) => PRINTABLE_NAME_RE.test(n)).slice(0, 5);
  const more = names.length - shown.length;
  if (shown.length === 0) return '';
  return ` Not asked: ${shown.join(', ')}${more > 0 ? ` and ${more} more` : ''}.`;
}

/** The registry's silence is a miss, not a sign of a malicious version: a popular package with
 *  one bad release long ago would be reported whenever its lookup times out. The name is then
 *  listed as not checked. */
const withoutGuess = (c: NameCheck): NameCheck =>
  c.noAnswer
    ? {
        ...c,
        findings: c.findings.filter((f) => f.kind !== 'malicious-unpinned' || !!f.pkg.version),
      }
    : c;

/** " No answer for a, b.": the names whose lookup failed, the first ten. */
function failedList(names: string[]): string {
  const all = [...new Set(names)];
  const shown = all.filter((n) => PRINTABLE_NAME_RE.test(n)).slice(0, 10);
  if (shown.length === 0) return '';
  const more = all.length - shown.length;
  return `. No answer for: ${shown.join(', ')}${more > 0 ? ` and ${more} more` : ''}`;
}

/** Bounds the JSON; a report shows the first ten and counts the rest. */
const UNANSWERED_MAX = 500;
/** Nothing is known about the name: asked with no answer, or left out by a limit. */
const noAnswer = (c: NameCheck | undefined): boolean =>
  !!c && c.findings.length === 0 && (!!c.notAsked || (c.registryAsked && c.misses.length > 0));
const printableNames = (names: string[]): string[] =>
  [...new Set(names.filter((n) => PRINTABLE_NAME_RE.test(n)))].slice(0, UNANSWERED_MAX);

/** The names among `refs` that the base does not have. Empty outside PR mode. */
function addedNames(refs: readonly PackageRef[], base?: readonly PackageRef[]): string[] {
  if (!base) return [];
  const pkg = (r: PackageRef) => `${r.ecosystem}:${r.name}`;
  const old = new Set(base.map(pkg));
  return printableNames(refs.filter((r) => !old.has(pkg(r))).map((r) => r.name));
}

const STOP_REASON: Record<Stopped, (cap: number, seconds: number) => string> = {
  time: (_cap, seconds) =>
    `the lookups stopped at the time limit (${seconds} s); auto-run commands and commands in agent instructions were asked first, and --package-check-seconds raises the limit`,
  failures: () => 'the registry stopped answering (5 lookups in a row failed)',
  limit: (cap) => `they were over the limit of ${cap} registry lookups a scan`,
};
const CACHE_TTL_MS = 12 * 3_600_000;

const keyOf = (r: Pick<PackageRef, 'ecosystem' | 'name' | 'version'>) =>
  `${r.ecosystem}\u0000${r.name}\u0000${r.version ?? ''}`;

function defaultCacheDir(): string {
  return path.join(os.homedir(), '.node9', 'cache', 'packages');
}

/** Part of every cache key: an answer stored by an engine that knew less about a missing name
 *  (no `claim`, or no check for a quarantine) or an empty package is not read back as today's. */
const CACHE_VERSION = 'v4';

function cachePath(dir: string, key: string): string {
  return path.join(
    dir,
    `${crypto.createHash('sha1').update(`${CACHE_VERSION}\u0000${key}`).digest('hex')}.json`
  );
}

function readCache<T>(dir: string | null, key: string): T | undefined {
  if (!dir) return undefined;
  try {
    const raw = JSON.parse(fs.readFileSync(cachePath(dir, key), 'utf8')) as {
      at: number;
      key: string;
      value: T;
    };
    if (raw.key !== key || Date.now() - raw.at > CACHE_TTL_MS) return undefined;
    return raw.value;
  } catch {
    return undefined;
  }
}

function writeCache(dir: string | null, key: string, value: unknown): void {
  if (!dir) return;
  try {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(cachePath(dir, key), JSON.stringify({ at: Date.now(), key, value }));
  } catch {
    /* a cache that cannot be written only costs a lookup next time */
  }
}

/** Whether an npm scope already has packages (only its owner can publish under it), or null
 *  when unknown. A scope with none can be claimed by anyone who creates the user or org. */
async function scopeOwned(
  scope: string,
  cacheDir: string | null,
  memo: Map<string, boolean | null>
): Promise<boolean | null> {
  const key = `npm-org\u0000${scope}`;
  if (memo.has(key)) return memo.get(key)!;
  const cached = readCache<boolean>(cacheDir, key);
  if (cached !== undefined) {
    memo.set(key, cached);
    return cached;
  }
  // `/-/org/<scope>/package` answers 200 for an org or a user that exists (even with no
  // public package) and 404 when nobody holds the name. npm search's `scope:` filter returns
  // nothing for every scope (2026-11-17), so it cannot tell the two apart.
  let owned: boolean | null = null;
  const base = endpoints().npmRegistry;
  if (base) {
    try {
      const res = await fetchJson(`${base}/-/org/${encodeURIComponent(scope)}/package`, {
        timeoutMs: 3000,
        maxBytes: 4 * 1024 * 1024,
      });
      owned = res !== null;
    } catch {
      owned = null;
    }
  }
  memo.set(key, owned);
  if (owned !== null) writeCache(cacheDir, key, owned);
  return owned;
}

let reachable: Promise<boolean> | undefined;

/**
 * Can the npm registry's name be resolved at all? Asked once per process through a c-ares
 * resolver that is cancelled after a second: the fetch itself resolves through getaddrinfo,
 * which cannot be cancelled, so with a DNS server that never answers every lookup would hold
 * the process open for its full timeout (the usage ping hit the same, fw#388). A local or IP
 * registry (tests, a mirror) is not probed.
 */
export function registryReachable(): Promise<boolean> {
  if (reachable) return reachable;
  const base = endpoints().npmRegistry;
  let host = '';
  try {
    host = base ? new URL(base).hostname : '';
  } catch {
    host = '';
  }
  if (!host) return (reachable = Promise.resolve(false));
  if (net.isIP(host) || host === 'localhost' || host.endsWith('.test'))
    return (reachable = Promise.resolve(true));
  reachable = new Promise((resolve) => {
    const resolver = new dns.Resolver({ timeout: 1000, tries: 1 });
    const cap = setTimeout(() => {
      resolver.cancel();
      resolve(false);
    }, 1500);
    resolver.resolve4(host, (err, addrs) => {
      clearTimeout(cap);
      resolver.cancel();
      resolve(!err && addrs.length > 0);
    });
  });
  return reachable;
}

/** Tests only: forget the probe answer. */
export function _resetRegistryProbe(): void {
  reachable = undefined;
}

const SURFACE_WORDS: Record<PackageRef['surface'], string> = {
  mcp: 'an MCP server this repository configures, started in every contributor’s agent session',
  hook: 'an agent hook, run by itself in every session',
  task: 'a VS Code task that runs when the folder is opened',
  'hook-script': 'a hook script, run by itself in every session',
  'skill-script': 'a skill script the agent runs',
  'skill-manifest': 'a dependency list inside a skill, installed when the skill is set up',
  doc: 'agent instructions the agent may follow',
};

const NPX_LIKE = new Set(['npx', 'bunx', 'npm exec', 'pnpm dlx', 'yarn dlx']);

const registryOf = (r: PackageRef) => (r.ecosystem === 'npm' ? 'npm' : 'PyPI');

/** Whether the registry refuses the name, as far as its public data shows: nobody can take it
 *  while that holds, so the reference is broken rather than open to a takeover. */
const refused = (claim?: NameClaim) =>
  claim?.state === 'similar-exists' || claim?.state === 'stdlib';

/**
 * What a missing name's finding says, from what is known about the name
 * (supply-chain/similar-name.ts). A 404 proves that no project has the name today; it does not
 * prove anyone can register it, so no text here says so.
 */
function absentText(
  name: string,
  reg: 'npm' | 'PyPI',
  claim: NameClaim | undefined
): { signal: string; fix: string } {
  if (claim?.state === 'stdlib')
    return {
      signal: `${name} is a module of the Python standard library, not a PyPI project. PyPI does not allow a project by that name, so nothing can be registered under it: the command fails`,
      fix: `Remove ${name} from the install command: it ships with Python.`,
    };
  if (claim?.state === 'similar-exists')
    return {
      signal:
        reg === 'PyPI'
          ? `${name} is not on PyPI, and ${claim.similar} is. PyPI treats the two names as the same (they differ only by separators or look-alike characters) and refuses a new project that close to an existing one, so nobody can register ${name} while ${claim.similar} exists: the command fails`
          : `${name} is not on npm, and ${claim.similar} is. The names differ only by punctuation, and npm refuses a new unscoped name that close to an existing one: the command fails`,
      fix: `If ${claim.similar} is the package you meant, write that name. Check it first: a similar name is not proof that it is the right package.`,
    };
  if (claim?.state === 'quarantined')
    return {
      signal: `${name} is registered on PyPI, and PyPI has quarantined the project, so nothing can be installed from it: the command fails today. The answer PyPI gives here does not say why`,
      fix: 'Look at its page on PyPI, then replace the package or remove the command.',
    };
  if (claim?.state === 'no-release')
    return {
      signal: `${name} is on PyPI's project list, so the name is taken, but PyPI has no release of it to install: the command fails today, and whoever holds the name decides what it installs once they publish`,
      fix: 'Use the published package name (it may be scoped, or the tool may be installed another way). If the project is yours, publish a release and pin a version.',
    };
  const fix =
    'Use the published package name (it may be scoped, or the tool may be installed another way). If the package is yours, publish it and pin a version.';
  if (claim?.state === 'open')
    return {
      signal: `${name} is not on PyPI, and no PyPI project has a name close enough for PyPI to refuse it (checked against the full project list). Whoever registers the name first decides what this command installs. PyPI's own list of blocked names is not public and was not checked`,
      fix,
    };
  return {
    signal: `${name} is not on ${reg} today: the command fails now, and if the name is registered later it fetches whatever was published under it`,
    fix,
  };
}

/** Missing on PyPI while the command adds another source: it may work today. */
const otherIndexText = (name: string) => ({
  signal: `${name} is not on PyPI, and the command adds another source beside it, where the package may be. Both are searched and the higher version is taken, so whoever registers the name on PyPI can decide what this command installs`,
  fix: 'If the package comes from the other source, keep PyPI out of the search for it (`--index-url` with that index, or `--no-index` with `--find-links`), or register the name on PyPI. If not, correct the name.',
});

/** What a name held by an empty package means. The package's own summary is not quoted: it is a
 *  stranger's text, and the report may be a public comment. */
const placeholderText = (name: string) => ({
  signal: `${name} is on PyPI, but by its own description its only release is a placeholder: it holds the name, or stands in for a package that is not published there. The command installs no working tool today, and whoever holds the name decides what a later release contains`,
  fix: 'Find where the real package is published and write that name. If the name is yours, publish a real release first.',
});

/** An answer that only says what the public registry has under the name: nothing for a command
 *  that takes the package from somewhere else. So is a malicious record of some version of the
 *  public package. A record that covers the version this reference gets is not one of these. */
const aboutThePublicName = (f: NameCheck['findings'][number]): boolean =>
  f.kind === 'absent' ||
  f.kind === 'malicious-unpinned' ||
  (f.kind === 'lookalike' && (!!f.claim || /does not exist/.test(f.detail)));

/** The answer proves nothing about this command, because of where it takes the package from. A
 *  malicious record still counts while the public package can be what the command gets. With
 *  a source beside PyPI, that is a missing name PyPI lets nobody register: only the other source
 *  can have it, so the command may work and no stranger can take the name. */
const settledBySource = (r: PackageRef, f: NameCheck['findings'][number]): boolean =>
  r.elsewhere
    ? aboutThePublicName(f) && !(r.publicToo && f.kind === 'malicious-unpinned')
    : !!r.alsoOtherIndex && f.kind === 'absent' && f.claim?.state === 'similar-exists';

function finding(
  r: PackageRef,
  rule: string,
  severity: Severity,
  title: string,
  signal: string,
  fix: string
): CiFinding {
  return {
    check: 'CI-3',
    rule,
    dimension: r.surface === 'mcp' ? 'mcp' : r.surface === 'doc' ? 'instructions' : 'toolRules',
    severity,
    title,
    file: r.file,
    ...(r.line ? { line: r.line } : {}),
    locator: `${r.ecosystem}:${r.name}`,
    signals: [`\`${r.command.replace(/`/g, "'")}\`: ${SURFACE_WORDS[r.surface]}`, signal],
    fix,
  };
}

/** What an npm package puts on the command line: the names in its `bin`, or null when the
 *  registry gives no answer. A plain string is one command, named after the package. */
async function binNamesOf(
  name: string,
  version: string | undefined,
  cacheDir: string | null
): Promise<string[] | null> {
  const at = version && /^\d+\.\d+\.\d+[\w.+-]*$/.test(version) ? version : 'latest';
  const key = `npm-bin\u0000${name}@${at}`;
  const cached = readCache<string[]>(cacheDir, key);
  if (cached !== undefined) return cached;
  const base = endpoints().npmRegistry;
  if (!base) return null;
  try {
    const doc = (await fetchJson(
      `${base}/${name.replace(/\//g, '%2f')}/${encodeURIComponent(at)}`,
      {
        timeoutMs: 3000,
        maxBytes: 1024 * 1024,
      }
    )) as { bin?: unknown } | null;
    const bin = doc?.bin;
    const names =
      typeof bin === 'string'
        ? [name.slice(name.indexOf('/') + 1)]
        : bin && typeof bin === 'object'
          ? Object.keys(bin)
          : [];
    writeCache(cacheDir, key, names);
    return names;
  } catch {
    return null;
  }
}

/** Install commands of one file asked for the command another line of it runs. */
const SUPPLIERS_MAX = 10;
/** Packages asked for their commands in one scan, and the failures after which it stops asking:
 *  the files are the pull request author's, and may name any number of packages. */
const BIN_LOOKUPS_MAX = 50;
const BIN_FAILURES_MAX = 3;

/**
 * Does a package the same file installs bring the command this `npx X` runs? `npm install
 * @acme/sdk` and then `npx acme`: npx runs the installed one and asks no registry for `acme`.
 * Not for `npx acme@latest` or `pnpm dlx acme`, which ask the registry all the same.
 * Only for a command an agent is told to run: what starts by itself runs with or without that
 * install. No answer from the registry excuses nothing.
 */
function suppliedInFile(
  refs: readonly PackageRef[],
  cacheDir: string | null,
  offline: boolean
): (r: PackageRef) => Promise<boolean> {
  let installs: Map<string, Map<string, PackageRef>> | null = null;
  const memo = new Map<string, Promise<boolean>>();
  const binsOf = new Map<string, Promise<string[] | null>>();
  let failures = 0;
  const bins = (x: PackageRef): Promise<string[] | null> => {
    const key = `${x.name}@${x.version ?? ''}`;
    let got = binsOf.get(key);
    if (!got) {
      if (binsOf.size >= BIN_LOOKUPS_MAX || failures >= BIN_FAILURES_MAX)
        return Promise.resolve(null);
      got = binNamesOf(x.name, x.version, cacheDir).then((names) => {
        if (names === null) failures++;
        return names;
      });
      binsOf.set(key, got);
    }
    return got;
  };
  return (r) => {
    if (offline || r.autoRun || r.ecosystem !== 'npm' || !r.localFirst)
      return Promise.resolve(false);
    if (!installs) {
      installs = new Map();
      for (const x of refs) {
        if (x.ecosystem !== 'npm' || NPX_LIKE.has(x.manager) || x.elsewhere) continue;
        const inFile = installs.get(x.file) ?? new Map<string, PackageRef>();
        if (inFile.size < SUPPLIERS_MAX) inFile.set(x.name, x);
        installs.set(x.file, inFile);
      }
    }
    const from = [...(installs.get(r.file)?.values() ?? [])].filter((x) => x.name !== r.name);
    if (from.length === 0) return Promise.resolve(false);
    const key = `${r.file}\u0000${r.name}`;
    let hit = memo.get(key);
    if (!hit) {
      hit = Promise.all(from.map(bins)).then((all) => all.some((names) => names?.includes(r.name)));
      memo.set(key, hit);
    }
    return hit;
  };
}

/** A verdict on the name alone, which a package installed under another name can settle. */
const nameInDoubt = (c: NameCheck): boolean =>
  c.findings.some((f) => f.kind === 'absent' || f.kind === 'lookalike');

/** The findings for one reference, from what the registries said about its package. */
async function findingsFor(
  r: PackageRef,
  check: NameCheck,
  declared: ReadonlySet<string>,
  cacheDir: string | null,
  scopeMemo: Map<string, boolean | null>,
  supplied: (r: PackageRef) => Promise<boolean>
): Promise<CiFinding[]> {
  const out: CiFinding[] = [];
  const reg = registryOf(r);
  if (check.reserved && !r.elsewhere) {
    const text = placeholderText(r.name);
    out.push(
      finding(
        r,
        'CI-3.package-placeholder',
        r.autoRun ? 'medium' : 'advisory',
        r.autoRun
          ? `Package started by itself is an empty placeholder on ${reg}: ${r.name}`
          : `Instructions name a package that is an empty placeholder on ${reg}: ${r.name}`,
        text.signal,
        text.fix
      )
    );
  }
  const excused = nameInDoubt(check) && (await supplied(r));
  for (const f of check.findings) {
    if (settledBySource(r, f)) continue;
    if (excused && (f.kind === 'absent' || f.kind === 'lookalike')) continue;
    switch (f.kind) {
      case 'malicious':
        out.push(
          finding(
            r,
            'CI-3.package-malicious',
            r.autoRun ? 'critical' : 'high',
            `Known malicious package: ${r.name}`,
            `OSV lists ${r.name}${f.version ? `@${f.version}` : ''} as malicious (${(f.advisories ?? []).join(', ')})`,
            'Remove the reference. Treat every machine that ran it as exposed: rotate the tokens on it.'
          )
        );
        break;
      case 'malicious-unpinned':
        // Without a registry answer the version is unknown only because nobody asked (over the
        // cap): a popular package with one compromised release long ago would read as suspect.
        if (!check.registryAsked) break;
        out.push(
          finding(
            r,
            'CI-3.package-malicious',
            'advisory',
            `Package with known malicious versions: ${r.name}`,
            `OSV lists malicious versions of ${r.name} (${(f.advisories ?? []).join(', ')}); the version this reference gets could not be resolved`,
            'Pin a version that is not affected, or remove the reference.'
          )
        );
        break;
      case 'absent': {
        if (r.ecosystem === 'npm' && r.name.startsWith('@')) {
          const owned = await scopeOwned(r.name.slice(1, r.name.indexOf('/')), cacheDir, scopeMemo);
          if (owned !== false) break; // owned, or unknown: only the owner can publish there
        }
        if (!r.autoRun && NPX_LIKE.has(r.manager) && binProvidedBy(r.name, declared)) break;
        const text =
          r.alsoOtherIndex && !refused(f.claim)
            ? otherIndexText(r.name)
            : absentText(r.name, reg, f.claim);
        out.push(
          finding(
            r,
            'CI-3.package-absent',
            // Started by itself: high while the name may be taken, medium when the registry
            // refuses it (the launch is broken, nobody can register the name).
            r.autoRun ? (refused(f.claim) ? 'medium' : 'high') : 'advisory',
            f.claim?.state === 'quarantined'
              ? r.autoRun
                ? `Package started by itself is quarantined on ${reg}: ${r.name}`
                : `Instructions name a package ${reg} has quarantined: ${r.name}`
              : r.autoRun
                ? `Package started by itself is not on ${reg}: ${r.name}`
                : `Instructions name a package that is not on ${reg}: ${r.name}`,
            text.signal,
            text.fix
          )
        );
        break;
      }
      case 'placeholder':
        out.push(
          finding(
            r,
            'CI-3.package-removed',
            r.autoRun ? 'medium' : 'advisory',
            `Package removed by npm as malicious: ${r.name}`,
            `npm removed ${r.name} as malicious; the name now serves an empty security holding package, so the command no longer does what this file says`,
            'Replace the command with the package you meant. Check whether anyone ran it before the removal.'
          )
        );
        break;
      case 'lookalike':
        if (!r.autoRun && NPX_LIKE.has(r.manager) && binProvidedBy(r.name, declared)) break;
        out.push(
          finding(
            r,
            'CI-3.package-lookalike',
            r.autoRun ? 'high' : 'advisory',
            `Package name looks like a popular one: ${r.name}`,
            f.detail.replace(/^(npm|PyPI) package /, ''),
            'Check the name letter by letter against the package you meant, and pin it.'
          )
        );
        break;
      default:
        break; // age, install script, provenance: the gate's, at run time (§4.3)
    }
  }
  return out;
}

/**
 * Check every package reference and return the findings, the notes and a summary. One finding
 * per (file, package); the first reference in a file anchors it.
 */
export async function checkPackageRefs(
  refs: PackageRef[],
  opts: PackageCheckOptions = {}
): Promise<{ findings: CiFinding[]; notes: string[]; summary: PackageSummary }> {
  const cacheDir = opts.cacheDir === undefined ? defaultCacheDir() : opts.cacheDir;
  const cap = opts.networkCap ?? DEFAULT_NETWORK_CAP;
  const startedAt = Date.now();
  const deadline = opts.deadline ?? packageDeadline(undefined, startedAt);
  // No network: one note, nothing asked, nothing graded, no wait on timeouts.
  if (!opts.offline && refs.length > 0 && !(await registryReachable())) {
    const names = new Set(refs.map(keyOf)).size;
    const unanswered = addedNames(refs, opts.base);
    return {
      findings: [],
      notes: [
        `packages: npm could not be reached, so the ${names} package name(s) the agent surfaces name were not checked`,
      ],
      summary: {
        names,
        checked: 0,
        capped: 0,
        failed: names,
        ...(unanswered.length > 0 ? { unanswered } : {}),
      },
    };
  }
  const memo = opts.memo ?? new Map<string, NameCheck>();
  const declared = opts.declared ?? new Set<string>();

  // Distinct packages, auto-run ones first, then (PR mode) names this change adds, then names
  // an agent is told to run (a doc, a script), then names only a skill's dependency list holds,
  // each by how often it is named. A skill collection's lists name hundreds of packages (430 in
  // one repository, 2026-12-12): they must not use up the time that the commands an agent runs
  // need. A name a change adds is used once, so by use alone it would be asked last.
  const inBase = opts.base ? new Set(opts.base.map(keyOf)) : null;
  const groups = new Map<
    string,
    { req: PackageRef; autoRun: boolean; listOnly: boolean; count: number }
  >();
  for (const r of refs) {
    const k = keyOf(r);
    const listOnly = r.surface === 'skill-manifest';
    const g = groups.get(k);
    if (g) {
      g.count++;
      g.autoRun ||= r.autoRun;
      g.listOnly &&= listOnly;
    } else groups.set(k, { req: r, autoRun: r.autoRun, listOnly, count: 1 });
  }
  const added = (k: string) => (inBase && !inBase.has(k) ? 1 : 0);
  const order = [...groups.entries()].sort(
    ([ka, a], [kb, b]) =>
      Number(b.autoRun) - Number(a.autoRun) ||
      added(kb) - added(ka) ||
      Number(a.listOnly) - Number(b.listOnly) ||
      b.count - a.count
  );

  const results = new Map<string, NameCheck>();
  const todo: [string, PackageRef][] = [];
  for (const [k, g] of order) {
    const hit = memo.get(k) ?? readCache<NameCheck>(opts.offline ? null : cacheDir, k);
    if (hit) results.set(k, hit);
    else todo.push([k, g.req]);
  }
  const already = results.size;
  const answers = await checkPackageNames(
    todo.map(([, r]): PackageInstallRequest => ({
      ecosystem: r.ecosystem,
      manager: r.manager,
      name: r.name,
      ...(r.version ? { version: r.version } : {}),
      raw: r.version ? `${r.name}@${r.version}` : r.name,
    })),
    {
      networkCap: Math.max(0, cap),
      deadline,
      offline: opts.offline,
      concurrency: opts.concurrency ?? SCAN_CONCURRENCY,
      similar: 'index',
    }
  );
  const asked = answers.map(withoutGuess);
  todo.forEach(([k], i) => {
    const c = asked[i];
    results.set(k, c);
    memo.set(k, c);
    if (c.registryAsked && c.misses.length === 0 && !c.findings.some((f) => f.pageUnread))
      writeCache(cacheDir, k, c);
  });

  // One finding per (file, package) on auto-run surfaces. On text surfaces one per package: a
  // name repeated across twelve skill docs is one thing to fix, and the other files are named on
  // it. When an auto-run surface has the same package, the docs are named on that finding.
  const scopeMemo = new Map<string, boolean | null>();
  const scopeCache = opts.offline ? null : cacheDir;
  const supplied = suppliedInFile(refs, scopeCache, !!opts.offline);
  const excusedHere = async (r: PackageRef, c?: NameCheck) =>
    !!c && nameInDoubt(c) && (await supplied(r));
  const findings: CiFinding[] = [];
  const byPackage = new Map<string, { anchor: CiFinding[]; files: Set<string> }>();
  const seen = new Set<string>();
  for (const r of refs) {
    const pkg = `${r.ecosystem}:${r.name}`;
    const once = r.autoRun ? `${r.file}\u0000${pkg}` : `text\u0000${pkg}`;
    const entry = byPackage.get(pkg);
    if (!r.autoRun && entry) {
      // A command whose own source settles the answer is not one more place to fix.
      const answer = results.get(keyOf(r));
      const own =
        r.elsewhere || r.alsoOtherIndex || (await excusedHere(r, answer)) ? answer : undefined;
      if (
        own &&
        (await findingsFor(r, own, declared, scopeCache, scopeMemo, supplied)).length === 0
      )
        continue;
      if (!entry.anchor.some((f) => f.file === r.file)) entry.files.add(r.file);
      continue;
    }
    if (seen.has(once)) continue;
    seen.add(once);
    const check = results.get(keyOf(r));
    if (!check) continue;
    let found = await findingsFor(r, check, declared, scopeCache, scopeMemo, supplied);
    if (r.alertsOnly) found = found.filter((f) => f.severity !== 'advisory');
    if (found.length === 0) {
      // Nothing to say about this command; the same name in a plain command is still judged.
      if (r.elsewhere || r.alsoOtherIndex || (await excusedHere(r, check))) seen.delete(once);
      continue;
    }
    findings.push(...found);
    if (!entry) byPackage.set(pkg, { anchor: found, files: new Set() });
    else if (r.autoRun && entry.anchor.every((f) => f.severity === 'advisory')) {
      // An auto-run finding outranks the doc one: it carries the doc files from now on.
      const docs = entry.anchor.filter((f) => f.severity === 'advisory');
      for (const d of docs) {
        findings.splice(findings.indexOf(d), 1);
        entry.files.add(d.file);
      }
      entry.anchor = found;
    }
  }
  for (const { anchor, files } of byPackage.values()) {
    if (files.size === 0) continue;
    const list = [...files].sort();
    const shown = list
      .slice(0, 5)
      .map((f) => `\`${f}\``)
      .join(', ');
    for (const f of anchor)
      f.signals.push(
        `also named in ${list.length} other file(s): ${shown}${list.length > 5 ? ', …' : ''}`
      );
  }

  const capped = asked.filter((c) => !c.registryAsked).length;
  const failedNames = [...results.entries()]
    .filter(([, c]) => c.registryAsked && c.misses.length > 0)
    .map(([k]) => groups.get(k)!.req.name);
  const failed = failedNames.length;
  const stopped = opts.offline ? undefined : stoppedBy(asked);
  const unanswered = addedNames(
    refs.filter((r) => !r.elsewhere && !r.alertsOnly && noAnswer(results.get(keyOf(r)))),
    opts.base
  );
  const summary: PackageSummary = {
    names: groups.size,
    checked: already + asked.filter((c) => c.registryAsked).length,
    capped,
    failed,
    ...(stopped ? { stopped } : {}),
    ...(unanswered.length > 0 ? { unanswered } : {}),
  };
  const notes: string[] = [];
  if (stopped) {
    const leftOut = todo.filter((_, i) => asked[i].notAsked).map(([, r]) => r.name);
    const seconds = Math.max(0, Math.round((deadline - startedAt) / 1000));
    notes.push(
      `packages: ${capped} of ${groups.size} package names were not asked of npm or PyPI: ${STOP_REASON[stopped](cap, seconds)}.${leftOutList(leftOut)} Names not asked were compared with the local malicious-package index only, where one exists.`
    );
  }
  if (failed > 0)
    notes.push(
      `packages: the registry lookup failed for ${failed} package name(s); those are not graded${failedList(failedNames)}`
    );
  return { findings, notes, summary };
}

const NEW_PACKAGE_MS = 7 * 24 * 3_600_000;

/**
 * PR mode (§4.5): findings for the dependencies a change adds. Every one is introduced by the
 * change, so the PR comment shows it as new. A private registry or index the repository sets up
 * excuses a public 404 (the package may live there), never a malicious record.
 */
export async function checkAddedDeps(
  added: DeclaredDep[],
  head: Pick<ManifestSet, 'privateNpm' | 'privatePy'>,
  opts: Pick<PackageCheckOptions, 'offline' | 'cacheDir' | 'networkCap' | 'deadline'> = {}
): Promise<{ findings: CiFinding[]; notes: string[]; unanswered?: string[] }> {
  const isPrivate = (d: DeclaredDep) => (d.ecosystem === 'npm' ? head.privateNpm : head.privatePy);
  if (added.length === 0) return { findings: [], notes: [] };
  if (!opts.offline && !(await registryReachable()))
    return {
      findings: [],
      notes: [
        `dependencies: npm could not be reached, so the ${added.length} added dependency name(s) were not checked`,
      ],
      unanswered: printableNames(added.filter((d) => !isPrivate(d)).map((d) => d.name)),
    };
  const cacheDir = opts.offline
    ? null
    : opts.cacheDir === undefined
      ? defaultCacheDir()
      : opts.cacheDir;
  const answers = await checkPackageNames(
    added.map((d): PackageInstallRequest => ({
      ecosystem: d.ecosystem,
      manager: d.ecosystem === 'npm' ? 'npm' : 'pip',
      name: d.name,
      ...(d.version ? { version: d.version } : {}),
      raw: d.version ? `${d.name}@${d.version}` : d.name,
    })),
    {
      networkCap: opts.networkCap ?? DEFAULT_NETWORK_CAP,
      deadline: opts.deadline ?? packageDeadline(),
      offline: opts.offline,
      created: true,
      similar: 'index',
    }
  );
  const checks = answers.map(withoutGuess);
  const scopeMemo = new Map<string, boolean | null>();
  const findings: CiFinding[] = [];
  const failed: string[] = [];
  for (let i = 0; i < added.length; i++) {
    const d = added[i];
    const c = checks[i];
    if (c.registryAsked && c.misses.length > 0) failed.push(d.name);
    const reg = d.ecosystem === 'npm' ? 'npm' : 'PyPI';
    const priv = isPrivate(d);
    const make = (kind: string, severity: Severity, title: string, signal: string, fix: string) => {
      findings.push({
        check: 'CI-3',
        rule: `CI-3.dependency-added-${kind}`,
        dimension: 'files',
        severity,
        title,
        file: d.file,
        ...(d.line ? { line: d.line } : {}),
        locator: `${d.ecosystem}:${d.name}`,
        signals: [`this change adds \`${d.spec.replace(/`/g, "'")}\``, signal],
        fix,
      });
    };
    if (c.reserved && !priv) {
      const text = placeholderText(d.name);
      make(
        'placeholder',
        'advisory',
        `Added dependency is an empty placeholder on ${reg}: ${d.name}`,
        text.signal.replace('The command installs', 'It installs'),
        text.fix
      );
    }
    for (const f of c.findings) {
      if (f.kind === 'malicious')
        make(
          'malicious',
          'critical',
          `Added dependency is known malicious: ${d.name}`,
          `OSV lists ${d.name}${f.version ? `@${f.version}` : ''} as malicious (${(f.advisories ?? []).join(', ')})`,
          'Remove the dependency before merging. Treat any machine or CI run that installed it as exposed.'
        );
      else if (f.kind === 'malicious-unpinned')
        make(
          'malicious',
          'advisory',
          `Added dependency has known malicious versions: ${d.name}`,
          `OSV lists malicious versions of ${d.name} (${(f.advisories ?? []).join(', ')})`,
          'Pin a version that is not affected.'
        );
      else if (f.kind === 'absent') {
        if (priv) continue;
        if (d.ecosystem === 'npm' && d.name.startsWith('@')) {
          const owned = await scopeOwned(d.name.slice(1, d.name.indexOf('/')), cacheDir, scopeMemo);
          if (owned !== false) continue;
        }
        if (f.claim?.state === 'similar-exists')
          make(
            'absent',
            'medium',
            `Added dependency does not exist on ${reg}: ${d.name}`,
            `${d.name} is not on ${reg}, and ${f.claim.similar} is: the registry refuses a new name that close to an existing one, so the install fails. ${f.claim.similar} may be the package that was meant`,
            `If ${f.claim.similar} is the package you meant, write that name. Check it first: a similar name is not proof that it is the right package.`
          );
        else if (f.claim?.state === 'stdlib') {
          const text = absentText(d.name, reg, f.claim);
          make(
            'absent',
            'medium',
            `Added dependency does not exist on ${reg}: ${d.name}`,
            text.signal.replace(/the command fails$/, 'the install fails'),
            'Remove it from the dependency list: it ships with Python.'
          );
        } else if (f.claim?.state === 'quarantined') {
          const text = absentText(d.name, reg, f.claim);
          make(
            'absent',
            'high',
            `Added dependency is quarantined on ${reg}: ${d.name}`,
            text.signal.replace('the command fails today', 'the install fails today'),
            'Look at its page on PyPI before merging, then replace the dependency or remove it.'
          );
        } else if (f.claim?.state === 'no-release')
          make(
            'absent',
            'high',
            `Added dependency has no release on ${reg}: ${d.name}`,
            `${d.name} is on PyPI's project list but has no release: the install fails today, and whoever holds the name decides what it installs once they publish`,
            'Find the real package name before merging. If the project is yours, publish a release and pin it.'
          );
        else
          make(
            'absent',
            'high',
            `Added dependency does not exist on ${reg}: ${d.name}`,
            `${d.name} is not on ${reg}: the install fails today, and if someone registers the name it installs their code (a package name an AI model invented is the usual source)`,
            'Find the real package name before merging; do not register the name yourself to make the install pass.'
          );
      } else if (f.kind === 'placeholder')
        make(
          'removed',
          'high',
          `Added dependency was removed by npm as malicious: ${d.name}`,
          `npm removed ${d.name} as malicious; only a security holding package remains`,
          'Replace it with the package you meant.'
        );
      else if (f.kind === 'lookalike') {
        if (priv && (f.claim || /does not exist/.test(f.detail))) continue;
        make(
          'lookalike',
          'high',
          `Added dependency looks like a popular package: ${d.name}`,
          f.detail.replace(/^(npm|PyPI) package /, ''),
          'Check the name letter by letter against the package you meant.'
        );
      }
    }
    if (
      c.createdAtMs !== undefined &&
      Date.now() - c.createdAtMs < NEW_PACKAGE_MS &&
      !c.findings.some((f) => f.kind === 'malicious' || f.kind === 'lookalike')
    )
      make(
        'new',
        'advisory',
        `Added dependency was first published days ago: ${d.name}`,
        `${d.name} was first published ${Math.max(1, Math.round((Date.now() - c.createdAtMs) / 86_400_000))} day(s) ago`,
        'Make sure this is the package you meant and that its owner is who you expect.'
      );
  }
  const notes =
    failed.length > 0
      ? [
          `dependencies: the registry lookup failed for ${failed.length} added dependency name(s); those are not graded${failedList(failed)}`,
        ]
      : [];
  const stopped = opts.offline ? undefined : stoppedBy(checks);
  if (stopped) {
    const leftOut = added.filter((_, i) => checks[i].notAsked).map((d) => d.name);
    notes.push(
      `dependencies: ${leftOut.length} added dependency name(s) were not asked of npm or PyPI: ${
        stopped === 'time'
          ? 'the lookups stopped at the time limit'
          : stopped === 'failures'
            ? 'the registry stopped answering'
            : 'they were over the lookup limit of a scan'
      }.${leftOutList(leftOut)}`
    );
  }
  const unanswered = printableNames(
    added.filter((d, i) => !isPrivate(d) && noAnswer(checks[i])).map((d) => d.name)
  );
  return { findings, notes, ...(unanswered.length > 0 ? { unanswered } : {}) };
}
