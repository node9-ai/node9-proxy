// src/supply-chain/similar-name.ts
// What public registry answers say about a package name that is not on the registry
// (docs: missing-package-check-cap-and-wording-design.md, gap 2).
//
// A 404 proves only that no project has the name today. Whether anyone can register it is a
// different question, and for some names the answer is no:
//
//   PyPI (warehouse, packaging/services.py, check_project_name) refuses a new project whose
//   name is a standard library module, or whose `ultranormalize_name` equals that of an
//   existing project: `.`, `_` and `-` removed, `l` and `i` read as `1`, `o` as `0`, lowercase.
//   Its list of every project (the Simple index) is public, so "is there such a project" has
//   an exact answer.
//
//   npm (blog, 2017-12-26, "New Package Moniker rules") refuses a new unscoped package whose
//   name equals an existing one once punctuation is removed. There is no affordable list of
//   every npm name, so only guessed variants can be asked about.
//
// Nothing here can show that a name CAN be registered: PyPI's list of prohibited names is not
// public and npm's rule in force is not documented. `open` means only that the full PyPI list
// has no project close enough for PyPI to refuse the name.
//
// Every function fails soft: a lookup that fails answers "not found" or null, never throws.
import type { PackageEcosystem } from '@node9/policy-engine';
import { endpoints, fetchJson, headExists } from './net';
import { PYPI_STDLIB_REFUSED } from './pypi-stdlib-names';

/** What is known about registering a name that is not on its registry. */
export type NameClaim =
  /** The registry treats an existing name as the same, so it refuses this one. */
  | { state: 'similar-exists'; similar: string }
  /** PyPI: a standard library module name, which PyPI never accepts. */
  | { state: 'stdlib' }
  /** PyPI: the full project list has no name close enough for PyPI to refuse this one. */
  | { state: 'open' }
  /** PyPI: the project list holds the name itself, so it is taken, but the project has no
   *  release (PyPI's JSON API answers 404 for such a project). Its holder can publish. */
  | { state: 'no-release' }
  /** PyPI: the project is registered and PyPI has quarantined it. The JSON API answers 404 and
   *  the full list leaves it out, so only the project's own page shows it. PyPI does not say
   *  why there: nothing here may call the project malicious. */
  | { state: 'quarantined' };

/** warehouse's SQL function `ultranormalize_name`, character for character. */
export function pypiUltranormalize(name: string): string {
  return name
    .replace(/[._-]/g, '')
    .replace(/[lLiI]/g, '1')
    .replace(/[oO]/g, '0')
    .toLowerCase();
}

/** PEP 503: the name PyPI files a project under. */
const pypiCanonical = (name: string) => name.toLowerCase().replace(/[-_.]+/g, '-');

// The top-level modules of CPython 3.12 (`sys.stdlib_module_names`, public ones) and the five
// that 3.12 removed: the names of which "it ships with Python" is true today. Every one is in
// the set PyPI refuses (pypi-stdlib-names.ts; a test holds the two together). The claim is
// only ever made for a name PyPI answered 404 for: `asyncio` and `typing` exist as old
// projects and never reach it.
const PYTHON_STDLIB = new Set(
  (
    'abc aifc antigravity argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb ' +
    'binascii bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop ' +
    'collections colorsys compileall concurrent configparser contextlib contextvars copy copyreg ' +
    'crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis distutils doctest email ' +
    'encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib ' +
    'functools gc genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac ' +
    'html http idlelib imaplib imghdr imp importlib inspect io ipaddress itertools json keyword ' +
    'lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap ' +
    'modulefinder msilib msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path numbers ' +
    'opcode operator optparse os ossaudiodev pathlib pdb pickle pickletools pipes pkgutil ' +
    'platform plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr ' +
    'pydoc pydoc_data pyexpat queue quopri random re readline reprlib resource rlcompleter runpy ' +
    'sched secrets select selectors shelve shlex shutil signal site smtpd smtplib sndhdr socket ' +
    'socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string ' +
    'stringprep struct subprocess sunau symtable sys sysconfig syslog tabnanny tarfile telnetlib ' +
    'tempfile termios textwrap this threading time timeit tkinter token tokenize tomllib trace ' +
    'traceback tracemalloc tty turtle turtledemo types typing unicodedata unittest urllib uu uuid ' +
    'venv warnings wave weakref webbrowser winreg winsound wsgiref xdrlib xml xmlrpc zipapp ' +
    'zipfile zipimport zlib zoneinfo'
  )
    .split(' ')
    .map(pypiCanonical)
);

const stdlibKey = (name: string) => pypiCanonical(name.replace(/^[-_.]+|[-_.]+$/g, ''));

/** The names `isPythonStdlibName` answers yes for, in their canonical form. */
export const pythonStdlibNames = (): string[] => [...PYTHON_STDLIB];

/** Whether the name is a module of today's Python standard library, which PyPI refuses. */
export function isPythonStdlibName(name: string): boolean {
  return PYTHON_STDLIB.has(stdlibKey(name));
}

let stdlibRefused: Set<string> | undefined;

/**
 * Whether PyPI refuses the name as a standard library module of any Python version: also a
 * Python 2 module (`urllib2`), a private one (`_thread`, refused as `thread`) and a submodule
 * (`os.path`). Wider than `isPythonStdlibName`: such a name cannot be registered, but "it
 * ships with Python" is not true of all of them, so it is only kept from being called free.
 */
export function pypiRefusesAsStdlib(name: string): boolean {
  stdlibRefused ??= new Set(PYPI_STDLIB_REFUSED.split(' '));
  return stdlibRefused.has(stdlibKey(name));
}

const MAX_VARIANTS = 40;
const SEPARATOR_RE = /[._-]/;

/**
 * The names one separator away from `name`, most likely first: each separator removed, all of
 * them removed, (npm) all of them written as a hyphen, then one hyphen added at each place.
 * At most 40. A name can differ from an existing one by more than that; those are not guessed
 * (a 14-letter name has 8,192 ways to place separators).
 *
 * PyPI files `a-b`, `a_b` and `a.b` under one project, so those are not variants of each other
 * there. A scoped npm name has none: only its scope's owner can publish under it.
 */
export function separatorVariants(ecosystem: PackageEcosystem, name: string): string[] {
  if (ecosystem !== 'npm' && ecosystem !== 'PyPI') return [];
  // A scoped name, and anything that is not plainly a registry name: it would go into a URL.
  if (!/^[a-z0-9][a-z0-9._-]*$/i.test(name)) return [];
  const s = ecosystem === 'PyPI' ? pypiCanonical(name) : name.toLowerCase();
  const same = (v: string) => (ecosystem === 'PyPI' ? pypiCanonical(v) === s : v === s);
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (v: string) => {
    if (out.length >= MAX_VARIANTS || !v || same(v) || seen.has(v)) return;
    if (SEPARATOR_RE.test(v[0]) || SEPARATOR_RE.test(v[v.length - 1])) return;
    seen.add(v);
    out.push(v);
  };
  for (let i = 0; i < s.length; i++)
    if (SEPARATOR_RE.test(s[i])) add(s.slice(0, i) + s.slice(i + 1));
  add(s.replace(/[._-]/g, ''));
  if (ecosystem === 'npm') add(s.replace(/[._]/g, '-'));
  for (let i = 1; i < s.length; i++) {
    if (SEPARATOR_RE.test(s[i - 1]) || SEPARATOR_RE.test(s[i])) continue;
    add(`${s.slice(0, i)}-${s.slice(i)}`);
  }
  return out;
}

const PROBE_TIMEOUT_MS = 2000;
const PROBE_CONCURRENCY = 8;

function existsUrl(ecosystem: PackageEcosystem, name: string): string | null {
  const ep = endpoints();
  if (ecosystem === 'npm') return ep.npmRegistry ? `${ep.npmRegistry}/${name}` : null;
  if (ecosystem === 'PyPI')
    return ep.pypi ? `${ep.pypi}/pypi/${encodeURIComponent(name)}/json` : null;
  return null;
}

/**
 * An existing package one separator away from `name`, or null when none of the guessed
 * variants exists or the registry could not be asked. Null says nothing about the name: a
 * similar package may exist further away. Each variant costs one HEAD request.
 */
export async function probeSimilar(
  ecosystem: PackageEcosystem,
  name: string,
  opts: { maxProbes?: number; budgetMs?: number } = {}
): Promise<string | null> {
  const variants = separatorVariants(ecosystem, name).slice(0, opts.maxProbes ?? MAX_VARIANTS);
  if (variants.length === 0 || !existsUrl(ecosystem, variants[0])) return null;
  const until = opts.budgetMs !== undefined ? Date.now() + opts.budgetMs : Infinity;
  for (let at = 0; at < variants.length; at += PROBE_CONCURRENCY) {
    const left = until - Date.now();
    if (left <= 0) return null;
    const timeoutMs = Math.min(PROBE_TIMEOUT_MS, left);
    const batch = variants.slice(at, at + PROBE_CONCURRENCY);
    const found = await Promise.all(
      batch.map((v) =>
        headExists(existsUrl(ecosystem, v)!, timeoutMs).then(
          (yes) => yes,
          () => false
        )
      )
    );
    // The most likely variant that exists, not the first to answer.
    const hit = found.indexOf(true);
    if (hit !== -1) return batch[hit];
  }
  return null;
}

/** The page of a project with nothing to install is about 150 bytes; a page over this is a
 *  project with releases, and its status is not worth megabytes. */
const PAGE_MAX_BYTES = 256 * 1024;
const PAGE_TIMEOUT_MS = 2000;

/**
 * What PyPI's page of one project says about a name its JSON API answers 404 for:
 *   - a claim: the name is registered, and quarantined or without a release;
 *   - `unregistered`: PyPI has no such project either;
 *   - null: the page could not be read, so the name may be registered and must not be called
 *     open.
 */
export async function pypiProjectClaim(
  name: string,
  timeoutMs: number = PAGE_TIMEOUT_MS
): Promise<Extract<NameClaim, { state: 'quarantined' | 'no-release' }> | 'unregistered' | null> {
  const base = endpoints().pypi;
  if (!base || timeoutMs <= 0) return null;
  try {
    const page = await fetchJson(`${base}/simple/${encodeURIComponent(pypiCanonical(name))}/`, {
      timeoutMs: Math.min(timeoutMs, PAGE_TIMEOUT_MS),
      maxBytes: PAGE_MAX_BYTES,
      headers: { Accept: 'application/vnd.pypi.simple.v1+json' },
    });
    if (page === null) return 'unregistered';
    const status = (page as { 'project-status'?: { status?: unknown } })['project-status']?.status;
    return { state: status === 'quarantined' ? 'quarantined' : 'no-release' };
  } catch {
    return null;
  }
}

/** Measured 2026-12-27: 979,684 projects, 10.7 MB on the wire, 48 MB of JSON. */
const INDEX_MAX_BYTES = 256 * 1024 * 1024;
const INDEX_TIMEOUT_MS = 10_000;
const INDEX_NAME_RE = /"name":\s*"([^"\\]+)"/g;
/** Longer than any project name plus its key, so a name cut by a chunk edge is kept whole. */
const INDEX_CARRY = 512;

/**
 * For each name, the existing PyPI project PyPI would treat as the same (equal
 * `ultranormalize_name`), or null when the full project list has none. One request for all the
 * names: the Simple index in its JSON form, read as a stream and never held whole.
 *
 * Returns null when the list could not be read to its end: then nothing is known, and no name
 * may be called free of a similar project. No package name is sent.
 *
 * A name the list holds itself is added to `opts.registered`: the project exists, though the
 * registry answered 404 for it (PyPI's JSON API does that for a project with no release). Such
 * a name is taken, so it has no similar project to report and is not free either.
 */
export async function pypiSimilarFromIndex(
  names: readonly string[],
  opts: { timeoutMs?: number; registered?: Set<string> } = {}
): Promise<Map<string, string | null> | null> {
  const out = new Map<string, string | null>(names.map((n) => [n, null]));
  if (names.length === 0) return out;
  const base = endpoints().pypi;
  if (!base) return null;
  const wanted = new Map<string, string[]>();
  for (const n of names) {
    const u = pypiUltranormalize(n);
    wanted.set(u, [...(wanted.get(u) ?? []), n]);
  }
  try {
    const res = await fetch(`${base}/simple/`, {
      headers: { Accept: 'application/vnd.pypi.simple.v1+json' },
      signal: AbortSignal.timeout(opts.timeoutMs ?? INDEX_TIMEOUT_MS),
    });
    if (!res.ok || !res.body) return null;
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let carry = '';
    let total = 0;
    let head = '';
    let tail = '';
    const scan = (text: string, final: boolean) => {
      // A match that ends inside the last INDEX_CARRY characters may be a name the next chunk
      // continues, so it is left for the next pass (the final pass reads to the end).
      const safe = final ? text.length : Math.max(0, text.length - INDEX_CARRY);
      INDEX_NAME_RE.lastIndex = 0;
      let keepFrom = safe;
      for (let m = INDEX_NAME_RE.exec(text); m; m = INDEX_NAME_RE.exec(text)) {
        if (m.index + m[0].length > safe) {
          keepFrom = Math.min(safe, m.index);
          break;
        }
        const asked = wanted.get(pypiUltranormalize(m[1]));
        if (!asked) continue;
        for (const n of asked) {
          if (pypiCanonical(m[1]) === pypiCanonical(n)) opts.registered?.add(n);
          else if (out.get(n) === null) out.set(n, m[1]);
        }
      }
      return text.slice(keepFrom);
    };
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > INDEX_MAX_BYTES) {
        await reader.cancel().catch(() => {});
        return null;
      }
      const chunk = decoder.decode(value, { stream: true });
      if (head.length < 64) head = (head + chunk).slice(0, 64);
      tail = (tail + chunk).slice(-64);
      carry = scan(carry + chunk, false);
    }
    const last = decoder.decode();
    tail = (tail + last).trimEnd().slice(-2);
    scan(carry + last, true);
    // The whole list, to its closing brackets: a cut-off or foreign document proves nothing.
    if (!/^\s*\{/.test(head) || tail !== ']}') return null;
    return out;
  } catch {
    return null;
  }
}
