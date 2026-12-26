import { describe, it, expect } from 'vitest';
import { MAX_BRANCHING, alternationBranching, repetitionAmbiguity } from './regex-ambiguity';
import { getCompiledRegex, validateRegex } from './regex';
import * as engine from '../index';

// Each of these passes safe-regex2 (no repetition inside a repetition) and
// backtracks exponentially on a text that almost matches. Measured on
// ^(a|a)*$: 28 characters 2.6 s, 32 characters 44 s.
const AMBIGUOUS = [
  ['two identical alternatives', '^(a|a)*$'],
  ['one alternative twice the other', '^(a|aa)+$'],
  ['a class inside another class', '^(\\w|\\d)+$'],
  ['a character inside a class', '^(a|[ab])*$'],
  ['one or two of the same class', '^(\\d|\\d\\d)+$'],
  ['a word that is two other words', '(a|b|ab)*c'],
  ['the overlap one level down', '^(x(a|a))*$'],
  ['dot and whitespace', '^(.|\\s)*$'],
  ['a bounded count', '^(a|a){25}$'],
  ['a small bounded count', '^(a|a){2}$'],
  ['a non-capturing group', '(?:ab|abab)*'],
  ['an alternative that can be empty', '^(a|)*$'],
] as const;

// Repeated groups with alternatives that a text can be split into in one way
// only. A check that refuses these would silently turn off real rules.
const UNAMBIGUOUS = [
  ['different first letters', '^(GET|POST)+$'],
  ['same first letter, different words', '^(get|git)+$'],
  ['a prefix whose rest is not a word', '^(a|ab)*$'],
  ['file extensions', '^(?:\\.js|\\.ts|\\.tsx)+$'],
  ['complementary classes', '(\\s|\\S)*'],
  ['an escaped character or any other', '(?:[^"\\\\]|\\\\.)*'],
  ['words before a literal', '(?:foo|bar)*baz'],
  ['an optional group', '^(a|a)?$'],
  ['letters that differ only by case, run without the i flag', '^(a|A)+$'],
  ['dot or newline, run without the s flag', '^(.|\\n)*x$'],
  ['an unrepeated group', '^(a|aa)$'],
  ['plain repetitions', '[a-z]+\\d*'],
  ['a lookahead in the group', '^(?:(?=x)a|b)+$'],
  [
    'a recursive-delete rule',
    '(^|&&|\\|\\||;)\\s*rm\\b[^;&|]*\\s(-[rRfF]*[rR][rRfF]*|--recursive)(\\s|$)',
  ],
] as const;

describe('repetitionAmbiguity', () => {
  it.each(AMBIGUOUS)('flags %s: %s', (_label, pattern) => {
    expect(repetitionAmbiguity(pattern)).toBe('ambiguous');
  });

  it.each(UNAMBIGUOUS)('passes %s: %s', (_label, pattern) => {
    expect(repetitionAmbiguity(pattern)).toBeNull();
  });

  it('refuses a group with more alternatives than it can compare', () => {
    // 2^9 = 512 ways through one pass, over the limit of 256. Without the
    // refusal, padding an ambiguous group like this would hide it.
    const padded = '^((a|b)(c|d)(e|f)(g|h)(i|j)(k|l)(m|n)(o|p)(q|q))*$';
    expect(repetitionAmbiguity(padded)).toBe('too-complex');
  });

  it('refuses a backreference inside a repeated group', () => {
    expect(repetitionAmbiguity('^(a)(b\\1)*$')).toBe('too-complex');
  });

  it('leaves a pattern it cannot parse to the other checks', () => {
    expect(repetitionAmbiguity('(unclosed')).toBeNull();
  });

  it('answers quickly on the longest pattern validateRegex lets through', () => {
    const long = '(' + Array.from({ length: 60 }, (_, i) => `w${i}`).join('|') + ')*';
    expect(long.length).toBeLessThanOrEqual(256);
    const started = Date.now();
    expect(repetitionAmbiguity(long)).toBeNull();
    expect(Date.now() - started).toBeLessThan(500);
  });
});

describe('validateRegex: an ambiguous repeated group is rejected', () => {
  it.each(AMBIGUOUS)('rejects %s: %s', (_label, pattern) => {
    expect(validateRegex(pattern)).toMatch(/Pattern rejected/);
    expect(getCompiledRegex(pattern)).toBeNull();
  });

  it.each(UNAMBIGUOUS)('accepts %s: %s', (_label, pattern) => {
    expect(validateRegex(pattern)).toBeNull();
    expect(getCompiledRegex(pattern)).toBeInstanceOf(RegExp);
  });

  it('says which problem it found', () => {
    expect(validateRegex('^(a|a)*$')).toContain('more than one way');
    expect(validateRegex('^((a|b)(c|d)(e|f)(g|h)(i|j)(k|l)(m|n)(o|p)(q|q))*$')).toContain(
      'too many alternatives'
    );
  });
});

describe('every pattern the engine ships still validates', () => {
  // A built-in rule whose pattern is rejected compiles to null and silently
  // stops matching, so a stricter check must not refuse any of them.
  function conditionPatterns(): string[] {
    const found = new Set<string>();
    const seen = new Set<unknown>();
    const walk = (value: unknown, depth: number): void => {
      if (value === null || typeof value !== 'object' || depth > 12 || seen.has(value)) return;
      seen.add(value);
      if (value instanceof RegExp) return;
      if (Array.isArray(value)) {
        for (const item of value) walk(item, depth + 1);
        return;
      }
      const rec = value as Record<string, unknown>;
      if ((rec.op === 'matches' || rec.op === 'notMatches') && typeof rec.value === 'string') {
        found.add(rec.value);
      }
      for (const key of Object.keys(rec)) walk(rec[key], depth + 1);
    };
    walk(engine, 0);
    return [...found];
  }

  it('finds the built-in rule conditions', () => {
    expect(conditionPatterns().length).toBeGreaterThan(50);
  });

  it('accepts each of them', () => {
    const refused = conditionPatterns().filter((pattern) => validateRegex(pattern) !== null);
    expect(refused).toEqual([]);
  });
});

// The same pattern is safe or not depending on the flags of the run. Each of
// these was measured past 1500 ms on about 32 characters with its flags.
const AMBIGUOUS_WITH_FLAGS = [
  ['ASCII letters that differ by case', '^(a|A)+$', 'i'],
  ['non-ASCII letters that differ by case', '^(\u00e9|\u00c9)+$', 'i'],
  [
    'the literal non-ASCII letters',
    '^(\u00e9|\u00c9)+$'.replace(/\\u00e9/, '\u00e9').replace(/\\u00c9/, '\u00c9'),
    'i',
  ],
  ['dot or newline under s', '^(.|\\n)*x$', 's'],
  ['a Unicode property and a letter', '^(\\p{L}|a)+$', 'u'],
  ['a code point escape and the same letter', '^(\\u{61}|a)+$', 'u'],
  ['k and the Kelvin sign', '^(k|\u212a)+$', 'iu'],
] as const;

describe('flags change what a group can match', () => {
  it.each(AMBIGUOUS_WITH_FLAGS)('rejects %s: %s with flags %s', (_label, pattern, flags) => {
    expect(repetitionAmbiguity(pattern, flags)).toBe('ambiguous');
    expect(validateRegex(pattern, flags)).toMatch(/Pattern rejected/);
    expect(getCompiledRegex(pattern, flags)).toBeNull();
  });

  it('accepts the same case and dot patterns when the flag is absent', () => {
    expect(getCompiledRegex('^(a|A)+$')).toBeInstanceOf(RegExp);
    expect(getCompiledRegex('^(\u00e9|\u00c9)+$')).toBeInstanceOf(RegExp);
    expect(getCompiledRegex('^(.|\\n)*x$')).toBeInstanceOf(RegExp);
  });

  it('does not take an escaped backslash before p{ for a property escape', () => {
    // \\\\p{L} is a backslash followed by the text "p{L}", not a class.
    expect(repetitionAmbiguity('^(\\\\p|a)+$', 'u')).toBeNull();
  });
});

describe('groups in a row whose alternatives overlap', () => {
  // No repetition at all, and still 2^30 paths: measured past 1500 ms.
  const chain = (n: number): string => '^' + '(a|a)'.repeat(n) + '$';

  it('rejects a long chain', () => {
    expect(chain(30).length).toBeLessThanOrEqual(256);
    expect(repetitionAmbiguity(chain(30))).toBe('too-many-branches');
    expect(validateRegex(chain(30))).toContain('alternatives overlap');
    expect(getCompiledRegex(chain(30))).toBeNull();
  });

  it('draws the line at MAX_BRANCHING paths', () => {
    expect(alternationBranching(chain(10))).toBe(1024);
    expect(MAX_BRANCHING).toBe(1024);
    expect(validateRegex(chain(10))).toBeNull();
    expect(validateRegex(chain(11))).toContain('alternatives overlap');
  });

  it('rejects a chain hidden in a lookahead', () => {
    expect(validateRegex('^(?=' + '(a|a)'.repeat(30) + ')x')).toContain('alternatives overlap');
  });

  it('adds the branches of an alternation instead of multiplying them', () => {
    // Five separate branches with a few choices each: about twenty paths.
    const verbs = '(?:POST|PUT|PATCH|DELETE)';
    const pattern = `-X\\s*${verbs}|--(?:request|method)[=\\s]+${verbs}|\\s${verbs}\\s|^(?!.*\\s(?:-G|--get)).*(?:\\s-d|\\s--data|\\s-F\\s)`;
    expect(alternationBranching(pattern)).toBeLessThan(50);
    expect(validateRegex(pattern)).toBeNull();
  });

  it('counts alternatives that cannot start together once', () => {
    expect(alternationBranching('(GET|POST)(abort|continue|skip)(x|y)(1|2)')).toBe(1);
  });
});

describe('getCompiledRegex remembers a refusal', () => {
  it('returns null again without a second analysis', () => {
    // Refused as too complex after about 0.3 ms of analysis: 2,000 uncached
    // calls would take over half a second.
    const pattern = '^((a|b)(c|d)(e|f)(g|h)(i|j)(k|l)(m|n)(o|p)(q|r))*$';
    expect(getCompiledRegex(pattern)).toBeNull();
    const started = Date.now();
    for (let i = 0; i < 2000; i++) expect(getCompiledRegex(pattern)).toBeNull();
    expect(Date.now() - started).toBeLessThan(150);
  });

  it('keeps flags apart: the same pattern can be fine without i and refused with it', () => {
    expect(getCompiledRegex('^(b|B)+$')).toBeInstanceOf(RegExp);
    expect(getCompiledRegex('^(b|B)+$', 'i')).toBeNull();
    expect(getCompiledRegex('^(b|B)+$')).toBeInstanceOf(RegExp);
  });
});
