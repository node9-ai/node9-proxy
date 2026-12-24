// ReDoS-safe regex validation and LRU-cached compilation.
// Pure utility — no fs/process/os imports. Errors return null silently.
import safeRegex from 'safe-regex2';
import { repetitionAmbiguity } from './regex-ambiguity';

// 256, not 100: the length cap is a crude ReDoS proxy — the real analysis is
// safe-regex2 below. At 100 it silently killed LEGITIMATE shield rules: a
// jail-path fragment built from a Windows profile path
// (C:\Users\<name>\AppData\...) exceeds 100 escaped chars, getCompiledRegex
// returned null, and the `matches` operator read null as NO MATCH — so a rule
// that promised "block" silently allowed (the 2026-08-19 Windows CI red, and a
// live product bug for every Windows jail user). Escaped-literal fragments
// cannot backtrack; 256 keeps a hard ceiling while fitting real paths.
const MAX_REGEX_LENGTH = 256;
const REGEX_CACHE_MAX = 500;
// A refused pattern is cached as null: its analysis is not repeated per call.
const regexCache = new Map<string, RegExp | null>();

/**
 * Validates a user-supplied regex pattern against known ReDoS vectors.
 * Returns null if valid, or an error string describing the problem.
 */
export function validateRegex(pattern: string, flags = ''): string | null {
  if (!pattern) return 'Pattern is required';
  if (pattern.length > MAX_REGEX_LENGTH) return `Pattern exceeds max length of ${MAX_REGEX_LENGTH}`;

  // Compile check first — rejects structurally invalid patterns (unbalanced parens,
  // bad escapes, etc.) before they reach safe-regex2, which may misanalyse them.
  try {
    new RegExp(pattern);
  } catch (e) {
    return `Invalid regex syntax: ${(e as Error).message}`;
  }

  // Quantified backreferences — safe-regex2 does not analyse backreferences,
  // so we keep this explicit guard: \1+ \2* \1{2,} can cause catastrophic backtracking.
  // \d+ matches multi-digit group numbers (\10, \11, …) correctly.
  if (/\\\d+[*+{]/.test(pattern)) return 'Quantified backreferences are forbidden (ReDoS risk)';

  // ReDoS check via safe-regex2: it rejects a repetition inside a repetition
  // and more than 25 repetitions. It replaced hand-rolled heuristics that had
  // false positives ((GET|POST)+). It does NOT catch overlapping alternatives
  // such as (x|xx)*; the next check does.
  if (!safeRegex(pattern)) return 'Pattern rejected: potential ReDoS vulnerability detected';

  // safe-regex2 only looks for a repetition inside a repetition. A repeated
  // group whose alternatives overlap, such as (a|a)* or (\w|\d)+, passes it
  // and still backtracks exponentially: see regex-ambiguity.ts.
  const ambiguity = repetitionAmbiguity(pattern, flags);
  if (ambiguity === 'ambiguous') {
    return 'Pattern rejected: a repeated group can match the same text in more than one way (ReDoS risk)';
  }
  if (ambiguity === 'too-complex') {
    return 'Pattern rejected: a repeated group has too many alternatives to check for ReDoS';
  }
  if (ambiguity === 'too-many-branches') {
    return 'Pattern rejected: too many groups whose alternatives overlap (ReDoS risk)';
  }

  return null;
}

/**
 * Compiles a regex with validation and LRU caching.
 * Returns null if the pattern is invalid or dangerous (fail-closed).
 */
export function getCompiledRegex(pattern: string, flags = ''): RegExp | null {
  // Validate flags before anything else — invalid flags (e.g. 'z') would throw
  // inside new RegExp(); reject explicitly.
  if (flags && !/^[gimsuy]+$/.test(flags)) return null;
  const key = `${pattern}\0${flags}`;
  const cached = regexCache.get(key);
  if (cached !== undefined) {
    regexCache.delete(key);
    regexCache.set(key, cached);
    return cached;
  }

  let re: RegExp | null = null;
  if (validateRegex(pattern, flags) === null) {
    try {
      re = new RegExp(pattern, flags);
    } catch {
      re = null;
    }
  }
  if (regexCache.size >= REGEX_CACHE_MAX) {
    const oldest = regexCache.keys().next().value;
    if (oldest !== undefined) regexCache.delete(oldest);
  }
  regexCache.set(key, re);
  return re;
}
