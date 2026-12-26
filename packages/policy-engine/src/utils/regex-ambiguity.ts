// Detects a repeated group that can match the same text in more than one way.
// Pure utility: no fs/process/os imports.
//
// safe-regex2 only rejects a repetition inside a repetition. It accepts
// ^(a|a)*$, ^(a|aa)+$ and ^(\w|\d)+$, where each pass of the group can be
// taken in two ways. On a text that almost matches, a backtracking engine
// tries every combination: 30 characters take seconds, 40 take hours.
//
// After safe-regex2 has passed a pattern, the body of every repetition is
// free of repetitions, so the texts one pass can match form a finite list of
// "words": sequences of character sets. The repetition is ambiguous exactly
// when some text can be split into those words in two ways, which the
// Sardinas-Patterson test decides.
//
// A second, cruder bound covers groups that are not repeated: thirty copies
// of (a|a) in a row have no repetition at all and still take 2^30 paths. The
// number of alternatives that can start on the same character is multiplied
// across the pattern and capped.
//
// These are checks on the exponential shapes, not a proof that a pattern is
// fast. Polynomial patterns (\s*\s*\s*x) pass them; a host that runs
// patterns on text it does not control should also bound the time of the run.
import ret, { types, type Token, type Tokens, type SetTokens } from 'ret';

/** One character position: sorted, merged, inclusive code point ranges. */
type CharSet = Array<[number, number]>;
/** One way a piece of the pattern can match. */
type Word = CharSet[];

const MAX_CODE_POINT = 0x10ffff;
/** Limits of the analysis. Past them the pattern is refused, not waved on:
 *  otherwise padding an ambiguous group with alternatives would hide it. */
const MAX_WORDS = 256;
const MAX_WORD_LENGTH = 64;
const MAX_SUFFIXES = 2000;
/** Cap on the product of overlapping alternatives across one pattern. */
export const MAX_BRANCHING = 1024;
/** Above this many non-ASCII code points a set is folded as a whole. */
const MAX_FOLDED_CODE_POINTS = 1024;
/** Stands in for an escape only the `u` flag understands: \p{..}, \u{..}. */
const ANY_CHAR_PLACEHOLDER = 0xe000;
const FULL: CharSet = [[0, MAX_CODE_POINT]];
const LINE_TERMINATORS = '10-10,13-13,8232-8233';

/** What the flags of the run change about which characters a set matches. */
interface Mode {
  ignoreCase: boolean;
  dotAll: boolean;
  unicode: boolean;
}

class TooComplex extends Error {}

function normalize(ranges: CharSet): CharSet {
  const sorted = ranges.filter(([from, to]) => from <= to).sort((a, b) => a[0] - b[0]);
  const out: CharSet = [];
  for (const [from, to] of sorted) {
    const last = out[out.length - 1];
    if (last && from <= last[1] + 1) last[1] = Math.max(last[1], to);
    else out.push([from, to]);
  }
  return out;
}

function complement(ranges: CharSet): CharSet {
  const out: CharSet = [];
  let next = 0;
  for (const [from, to] of ranges) {
    if (from > next) out.push([next, from - 1]);
    next = to + 1;
  }
  if (next <= MAX_CODE_POINT) out.push([next, MAX_CODE_POINT]);
  return out;
}

// Under the `i` flag a set also covers the other case of its letters.
function foldCase(ranges: CharSet): CharSet {
  const extra: CharSet = [];
  let nonAscii = 0;
  for (const [from, to] of ranges) {
    const upperFrom = Math.max(from, 65);
    const upperTo = Math.min(to, 90);
    if (upperFrom <= upperTo) extra.push([upperFrom + 32, upperTo + 32]);
    const lowerFrom = Math.max(from, 97);
    const lowerTo = Math.min(to, 122);
    if (lowerFrom <= lowerTo) extra.push([lowerFrom - 32, lowerTo - 32]);
    // The `u` flag also folds the Kelvin sign to k and the long s to s.
    if (from <= 107 && to >= 107) extra.push([0x212a, 0x212a]);
    if (from <= 75 && to >= 75) extra.push([0x212a, 0x212a]);
    if (from <= 115 && to >= 115) extra.push([0x17f, 0x17f]);
    if (from <= 83 && to >= 83) extra.push([0x17f, 0x17f]);
    if (from <= 0x212a && to >= 0x212a) extra.push([75, 75], [107, 107]);
    if (to >= 0x80) nonAscii += to - Math.max(from, 0x80) + 1;
  }
  if (nonAscii > MAX_FOLDED_CODE_POINTS) {
    // Too many letters to fold one by one: take every non-ASCII character.
    extra.push([0x80, MAX_CODE_POINT]);
  } else if (nonAscii > 0) {
    const add = (text: string): void => {
      const point = text.codePointAt(0);
      if (point !== undefined && String.fromCodePoint(point) === text) extra.push([point, point]);
    };
    for (const [from, to] of ranges) {
      for (let point = Math.max(from, 0x80); point <= to; point++) {
        // A lone surrogate has no case.
        if (point >= 0xd800 && point <= 0xdfff) continue;
        const ch = String.fromCodePoint(point);
        const upper = ch.toUpperCase();
        const lower = ch.toLowerCase();
        add(upper);
        add(lower);
        add(upper.toLowerCase());
        add(lower.toUpperCase());
      }
    }
  }
  return normalize(ranges.concat(extra));
}

function hasPlaceholder(tok: SetTokens[number]): boolean {
  if (tok.type === types.CHAR) return tok.value === ANY_CHAR_PLACEHOLDER;
  if (tok.type === types.RANGE) return false;
  return tok.set.some(hasPlaceholder);
}

function rangesOf(tok: SetTokens[number]): CharSet {
  if (tok.type === types.CHAR) return [[tok.value, tok.value]];
  if (tok.type === types.RANGE) return [[tok.from, tok.to]];
  const inner = normalize(tok.set.flatMap(rangesOf));
  return tok.not ? complement(inner) : inner;
}

const keyOfSet = (set: CharSet): string => set.map((range) => range.join('-')).join(',');

/** The characters one CHAR, RANGE or SET token matches under `mode`. */
function atomOf(tok: SetTokens[number], mode: Mode): CharSet {
  if (mode.unicode && hasPlaceholder(tok)) return FULL;
  if (mode.dotAll && tok.type === types.SET && tok.not) {
    // `ret` writes a dot as "not a line terminator"; with `s` it matches all.
    if (keyOfSet(normalize(tok.set.flatMap(rangesOf))) === LINE_TERMINATORS) return FULL;
  }
  const ranges = normalize(rangesOf(tok));
  return mode.ignoreCase ? foldCase(ranges) : ranges;
}

function intersects(a: CharSet, b: CharSet): boolean {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i][1] < b[j][0]) i++;
    else if (b[j][1] < a[i][0]) j++;
    else return true;
  }
  return false;
}

function concat(left: Word[], right: Word[]): Word[] {
  const out: Word[] = [];
  for (const l of left) {
    for (const r of right) {
      if (l.length + r.length > MAX_WORD_LENGTH) throw new TooComplex();
      out.push(l.concat(r));
      if (out.length > MAX_WORDS) throw new TooComplex();
    }
  }
  return out;
}

function wordsOfSequence(stack: Token[], mode: Mode): Word[] {
  let acc: Word[] = [[]];
  for (const tok of stack) acc = concat(acc, wordsOf(tok, mode));
  return acc;
}

/** Every way `tok` can match, as words. */
function wordsOf(tok: Token, mode: Mode): Word[] {
  switch (tok.type) {
    case types.CHAR:
    case types.RANGE:
    case types.SET:
      return [[atomOf(tok, mode)]];
    case types.POSITION:
      return [[]];
    case types.GROUP: {
      // A lookahead or lookbehind consumes nothing.
      if (tok.followedBy || tok.notFollowedBy) return [[]];
      let out: Word[] = [];
      for (const alternative of tok.options ?? [tok.stack ?? []]) {
        out = out.concat(wordsOfSequence(alternative, mode));
        if (out.length > MAX_WORDS) throw new TooComplex();
      }
      return out;
    }
    // A backreference has no fixed set of texts, and a repetition here means
    // the caller did not run safe-regex2 first.
    default:
      throw new TooComplex();
  }
}

/** `a` and `b` have the same length and can be the same text. */
const sameText = (a: Word, b: Word): boolean =>
  a.length === b.length && a.every((set, k) => intersects(set, b[k]));
/** `a` is shorter than `b` and can be the start of it. */
const startOf = (a: Word, b: Word): boolean =>
  a.length < b.length && a.every((set, k) => intersects(set, b[k]));
const keyOf = (word: Word): string => word.map(keyOfSet).join('|');

/**
 * Sardinas-Patterson: can some text be split into `words` in two ways?
 * Positions are compared by whether their sets overlap, so the answer leans
 * towards "yes" where two sets share only some characters.
 */
function splitsTwoWays(words: Word[]): boolean {
  // A pass that can match nothing can be taken any number of times.
  if (words.some((word) => word.length === 0)) return true;

  let frontier: Word[] = [];
  for (let i = 0; i < words.length; i++) {
    for (let j = 0; j < words.length; j++) {
      if (i === j) continue;
      if (i < j && sameText(words[i], words[j])) return true;
      if (startOf(words[i], words[j])) frontier.push(words[j].slice(words[i].length));
    }
  }

  const seen = new Set<string>();
  while (frontier.length > 0) {
    const next: Word[] = [];
    for (const suffix of frontier) {
      const key = keyOf(suffix);
      if (seen.has(key)) continue;
      seen.add(key);
      if (seen.size > MAX_SUFFIXES) throw new TooComplex();
      for (const word of words) {
        if (sameText(suffix, word)) return true;
        if (startOf(suffix, word)) next.push(word.slice(suffix.length));
        if (startOf(word, suffix)) next.push(suffix.slice(word.length));
      }
    }
    frontier = next;
  }
  return false;
}

function findAmbiguity(tok: Tokens, mode: Mode): 'ambiguous' | 'too-complex' | null {
  if (tok.type === types.REPETITION) {
    // A group taken once at most cannot be split two ways across passes.
    if (tok.max > 1) {
      try {
        if (splitsTwoWays(wordsOf(tok.value, mode))) return 'ambiguous';
      } catch (err) {
        if (!(err instanceof TooComplex)) throw err;
        return 'too-complex';
      }
    }
    return findAmbiguity(tok.value, mode);
  }
  if (tok.type !== types.ROOT && tok.type !== types.GROUP) return null;
  for (const sequence of tok.options ?? [tok.stack ?? []]) {
    for (const child of sequence) {
      const found = findAmbiguity(child, mode);
      if (found) return found;
    }
  }
  return null;
}

/** The characters a piece can start with, and whether it can match nothing. */
interface First {
  set: CharSet;
  nullable: boolean;
}

function firstOfSequence(stack: Token[], mode: Mode): First {
  let set: CharSet = [];
  for (const tok of stack) {
    const first = firstOf(tok, mode);
    set = normalize(set.concat(first.set));
    if (!first.nullable) return { set, nullable: false };
  }
  return { set, nullable: true };
}

function firstOf(tok: Token, mode: Mode): First {
  switch (tok.type) {
    case types.CHAR:
    case types.RANGE:
    case types.SET:
      return { set: atomOf(tok, mode), nullable: false };
    case types.POSITION:
      return { set: [], nullable: true };
    case types.GROUP: {
      if (tok.followedBy || tok.notFollowedBy) return { set: [], nullable: true };
      let set: CharSet = [];
      let nullable = false;
      for (const alternative of tok.options ?? [tok.stack ?? []]) {
        const first = firstOfSequence(alternative, mode);
        set = normalize(set.concat(first.set));
        nullable = nullable || first.nullable;
      }
      return { set, nullable };
    }
    case types.REPETITION: {
      const first = firstOf(tok.value, mode);
      return { set: first.set, nullable: first.nullable || tok.min === 0 };
    }
    default:
      return { set: FULL, nullable: true };
  }
}

/**
 * Rough upper bound on the paths a backtracking engine can take through the
 * alternations of `tok`: pieces in a row multiply, alternatives that can start
 * on the same character add up, and alternatives that cannot start together
 * count as the largest of them. Stops counting just past MAX_BRANCHING.
 */
function branching(tok: Tokens, mode: Mode): number {
  const cap = (n: number): number => Math.min(n, MAX_BRANCHING + 1);
  if (tok.type === types.REPETITION) return branching(tok.value, mode);
  if (tok.type !== types.ROOT && tok.type !== types.GROUP) return 1;
  const alternatives = tok.options ?? [tok.stack ?? []];
  const paths = alternatives.map((sequence) =>
    sequence.reduce((product, child) => cap(product * branching(child, mode)), 1)
  );
  if (alternatives.length === 1) return paths[0];
  const firsts = alternatives.map((sequence) => firstOfSequence(sequence, mode));
  let together = 0;
  let alone = 1;
  firsts.forEach((first, i) => {
    const overlaps = firsts.some(
      (other, j) =>
        i !== j && (first.nullable || other.nullable || intersects(first.set, other.set))
    );
    if (overlaps) together = cap(together + paths[i]);
    else alone = Math.max(alone, paths[i]);
  });
  return Math.max(together, alone);
}

export type RegexShapeProblem = 'ambiguous' | 'too-complex' | 'too-many-branches';

function parse(pattern: string, flags: string): { root: Tokens; mode: Mode } | null {
  const mode: Mode = {
    ignoreCase: flags.includes('i'),
    dotAll: flags.includes('s'),
    unicode: flags.includes('u'),
  };
  // `ret` reads a pattern as if `u` were absent: \p{L} becomes the text "p{L}".
  // Under `u`, swap each such escape for a placeholder read as "any character".
  const source = mode.unicode
    ? pattern.replace(/\\(?:\\|[pP]\{[^}]*\}|u\{[0-9a-fA-F]+\})/g, (escape) =>
        escape === '\\\\' ? escape : String.fromCharCode(ANY_CHAR_PLACEHOLDER)
      )
    : pattern;
  try {
    return { root: ret(source), mode };
  } catch {
    return null;
  }
}

/**
 * Returns why `pattern`, run with `flags`, is refused, or null when no
 * exponential shape is found. Meant to run after safe-regex2 has accepted the
 * pattern; a pattern `ret` cannot parse returns null and is left to the other
 * checks (safe-regex2 uses the same parser and refuses it).
 */
export function repetitionAmbiguity(pattern: string, flags = ''): RegexShapeProblem | null {
  const parsed = parse(pattern, flags);
  if (!parsed) return null;
  const found = findAmbiguity(parsed.root, parsed.mode);
  if (found) return found;
  return branching(parsed.root, parsed.mode) > MAX_BRANCHING ? 'too-many-branches' : null;
}

/** The branching bound of `pattern`, capped at MAX_BRANCHING + 1. */
export function alternationBranching(pattern: string, flags = ''): number {
  const parsed = parse(pattern, flags);
  return parsed ? branching(parsed.root, parsed.mode) : 1;
}
