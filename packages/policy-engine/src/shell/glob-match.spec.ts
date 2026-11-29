import { describe, it, expect } from 'vitest';
import {
  braceExpand,
  compileGlob,
  compilePathGlob,
  hasGlobSyntax,
  shellGlobMode,
  GLOB_LIMITS,
} from './glob-match';

// ─────────────────────────────────────────────────────────────────────────────
// The matcher for agent-written globs (node9Firewall#509). Every expectation
// in the bash tables below was read off real bash 5.2 (`bash -O extglob`) in a
// directory holding the named files; jail-glob-bash.spec.ts repeats the
// comparison on generated patterns wherever bash is installed.
// ─────────────────────────────────────────────────────────────────────────────

const may = (pattern: string, name: string, options = {}): boolean => {
  const m = compileGlob(pattern, options);
  if (m === null) throw new Error(`not compiled: ${pattern}`);
  return m.mayMatch(name);
};
const sure = (pattern: string, name: string, options = {}): boolean => {
  const m = compileGlob(pattern, options);
  if (m === null) throw new Error(`not compiled: ${pattern}`);
  return m.surelyMatches(name);
};

describe('braceExpand: brace expansion as text, before any glob reading', () => {
  it.each([
    ['.env{,}', ['.env', '.env']],
    ['.e{n,}v', ['.env', '.ev']],
    ['{.env,x}', ['.env', 'x']],
    ['a{b,c}{d,e}', ['abd', 'abe', 'acd', 'ace']],
    ['{a,b{c,d}}', ['a', 'bc', 'bd']],
    ['{a..c}', ['a', 'b', 'c']],
    ['{1..3}x', ['1x', '2x', '3x']],
    ['{01..03}', ['01', '02', '03']],
    ['{3..1}', ['3', '2', '1']],
    ['{1..7..3}', ['1', '4', '7']],
    // The group is expanded first, so each word keeps its own negation.
    ['!({id_,env}|)', ['!(id_|)', '!(env|)']],
    // Not groups: no comma, an escaped brace, an unclosed one.
    ['{a}', ['{a}']],
    ['\\{a,b}', ['\\{a,b}']],
    ['{a,b', ['{a,b']],
    ['{{a},b}', ['{a}', 'b']],
    ['plain', ['plain']],
  ])('%s', (text, words) => {
    expect(braceExpand(text)).toEqual(words);
  });

  it('refuses a word that expands past the limit', () => {
    expect(braceExpand('{a,b}'.repeat(6))).toHaveLength(64);
    expect(braceExpand('{a,b}'.repeat(7))).toBeNull();
    expect(braceExpand('{1..100000}')).toBeNull();
  });
});

describe('hasGlobSyntax: one definition for the jail and the file-access walk', () => {
  it.each(['.e*', '.en?', '.[e]nv', '@(.env)', '.e+(n)v', '!(x)', '.env{,}', '{a..c}', '.e{n,}v'])(
    'glob: %s',
    (text) => {
      expect(hasGlobSyntax(text)).toBe(true);
    }
  );
  it.each(['.env', 'HEAD@{1}', '{a}', 'a(b)', '\\*', '\\@(x)', '\\{a,b}', 'x,y', 'a..b'])(
    'not a glob: %s',
    (text) => {
      expect(hasGlobSyntax(text)).toBe(false);
    }
  );
});

describe('plain globs', () => {
  it.each([
    ['.e*', '.env', true],
    ['.en?', '.env', true],
    ['.[e]nv', '.env', true],
    ['.e[!x]v', '.env', true],
    ['.e[^x]v', '.env', true],
    ['.en[[:alpha:]]', '.env', true],
    ['.env*', '.env.local', true],
    ['id_*', 'id_rsa', true],
    ['*.pub', 'id_rsa', false],
    ['.e*', 'n9-any-name', false],
    ['*', 'n9-any-name', true],
    ['.*', '.n9-any-name', true],
    ['\\*', '*', true],
    ['\\*', 'a', false],
    ['.en[v', '.en[v', true], // an unclosed bracket is literal
    ['[]e]', ']', true],
    ['[a-c]', 'b', true],
    ['[a-c]', 'd', false],
  ])('%s vs %s -> %s', (pattern, name, expected) => {
    expect(may(pattern, name)).toBe(expected);
    expect(sure(pattern, name)).toBe(expected);
  });

  it('a wildcard never takes a leading dot, unless `dot`', () => {
    for (const pattern of ['*', '?env', '[.]env', '*.env', '*env']) {
      expect(may(pattern, '.env')).toBe(false);
      expect(may(pattern, '.env', { dot: true })).toBe(true);
    }
  });

  it('an equivalence class, a collating symbol or an unknown class is not compiled', () => {
    // bash does not read these the same way twice: `.e[[=e=]][en]` selects both
    // `.een` and `.en`. The jail reads an uncompiled pattern as aimed.
    for (const pattern of ['.[[=e=]]nv', '.[[.e.]]nv', '.e[[=e=]][en]', '.[[:nosuch:]]nv'])
      expect(compileGlob(pattern)).toBeNull();
    expect(compileGlob('.[[:alpha:]]nv')).not.toBeNull();
  });

  it('nocase folds both sides (find -iname)', () => {
    expect(may('.ENV', '.env', { nocase: true })).toBe(true);
    expect(may('.E[N-P]V', '.env', { nocase: true })).toBe(true);
    expect(may('.ENV', '.env')).toBe(false);
  });
});

describe('extglob and braces, as bash 5.2 reads them', () => {
  // bash selects `.env` with every one of these.
  it.each([
    '@(.env)',
    '.e@(nv)',
    '+(.env)',
    '?(.env)',
    '*(.env)',
    '.@(env|envrc)',
    '.!(x)',
    '.env@()',
    '.env?(x)',
    '.env*(x)',
    '@(.e)nv',
    '@(.|x)env',
    '?(.)env',
    '.e+(n)v',
    '.e!(x)v',
    '.+(e|n|v)',
    '@(@(.env))',
    '.e@(n@(v))',
    '@(.e*)',
    '@(.en?)',
    '.@(*)',
    '.e@(n|)v',
    '.env{,}',
    '.{env,envrc}',
    '.e{n,}v',
    '{.env,x}',
    '.e{n..n}v',
    '{.e,}nv',
    '.env{,.local}',
    '{.,}env',
    '.e{n,x}{v,y}',
    '{@(.env),x}',
    // A `*` directly before a negated group, with the name used up, matches
    // whatever follows it.
    '.env*!(x)v',
    '.env*!(x)zzz',
    '.env*?(q)!(x)zzz',
  ])('%s may select .env', (pattern) => {
    expect(may(pattern, '.env')).toBe(true);
  });

  // bash does not select `.env` with these.
  it.each(['!(*.txt)', '@(*)', '!(a)', '.en{v}', '.e\\{n,\\}v', '.e*!(x)env', '*(x).envx'])(
    '%s does not select .env',
    (pattern) => {
      expect(sure(pattern, '.env')).toBe(false);
    }
  );

  it('`**(x)` is a star and then the group `*(x)`', () => {
    expect(may('**(x)', 'env')).toBe(true);
    expect(sure('**(x)', 'env')).toBe(true);
  });

  it('the lower bound never trusts a negated group', () => {
    // bash selects `.x` with `.!(env)`; the lower bound still says "not sure".
    expect(may('.!(env)', '.x')).toBe(true);
    expect(sure('.!(env)', '.x')).toBe(false);
  });

  it('the lower bound: after a `*`, a group must take a character', () => {
    // bash does not select `h` with `*+(|x)`: it never tries the rest of the
    // pattern against an empty tail.
    expect(sure('*+(|x)', 'h')).toBe(false);
    expect(may('*+(|x)', 'h')).toBe(true);
    expect(sure('*+(h)', 'h')).toBe(true);
  });

  it('the lower bound: a dot name needs a pattern that starts with a literal dot', () => {
    expect(sure('@(x|).e', '.e')).toBe(false);
    expect(sure('.e', '.e')).toBe(true);
    expect(sure('.*', '.n9-any-name')).toBe(true);
    expect(sure('?(.)*', '.n9-any-name')).toBe(false);
  });
});

describe('fnmatch mode (find -name): braces and extglob are literal', () => {
  const find = { dot: true, shell: false } as const;
  it.each([
    ['.env', '.env', true],
    ['.e*', '.env', true],
    ['*', '.env', true],
    ['@(.env)', '.env', false],
    ['@(.env)', '@(.env)', true],
    ['.env{,}', '.env', false],
    ['.env{,}', '.env{,}', true],
    ['+(*)', '+(x)', true],
  ])('%s vs %s -> %s', (pattern, name, expected) => {
    expect(may(pattern, name, find)).toBe(expected);
    expect(sure(pattern, name, find)).toBe(expected);
  });
});

describe('compilePathGlob: whole paths', () => {
  const path = (pattern: string, target: string, options = {}): boolean => {
    const m = compilePathGlob(pattern, options);
    if (m === null) throw new Error(`not compiled: ${pattern}`);
    return m(target);
  };
  it.each([
    ['/etc/shadow', '/etc/shadow', true],
    ['/etc/shado?', '/etc/shadow', true],
    ['/etc/shado@(w)', '/etc/shadow', true],
    ['/etc/@(shadow)', '/etc/shadow', true],
    ['/@(etc)/passwd', '/etc/passwd', true],
    ['/{etc,x}/passwd', '/etc/passwd', true],
    ['/et{c/passwd,x}', '/etc/passwd', true], // a brace group may span a `/`
    ['/**/passwd', '/etc/passwd', true],
    ['/**', '/etc/passwd', true],
    ['/*/passwd', '/etc/passwd', true],
    ['/*', '/etc/passwd', false], // `*` does not cross a `/`
    ['/etc/*', '/etc', false],
    ['~/.node{9,x}/config.json', '~/.node9/config.json', true],
    ['~/*/config.json', '~/.node9/config.json', false], // `*` skips a dot directory
    ['/usr/bin', '/usr/sbin', false],
  ])('%s vs %s -> %s', (pattern, target, expected) => {
    expect(path(pattern, target)).toBe(expected);
  });

  it('`dot` lets a wildcard take a dot directory (find)', () => {
    expect(path('~/*/config.json', '~/.node9/config.json', { dot: true })).toBe(true);
  });
});

describe('shellGlobMode: options the command turns on', () => {
  it.each([
    ['shopt -s dotglob; cat ?env', true, false],
    ['bash -O dotglob -c "cat ?env"', true, false],
    ['GLOBIGNORE=x; cat ?env', true, false],
    ['setopt globdots; cat ?env', true, false],
    ['shopt -s nocaseglob; cat .EN?', false, true],
    ['shopt -s dotglob nocaseglob; cat ?ENV', true, true],
    ['cat ?env', false, false],
    ['cat mydotglobfile', false, false],
  ])('%s', (command, dot, nocase) => {
    expect(shellGlobMode(command)).toEqual({ dot, nocase });
  });
});

describe('limits: a pattern past them is not compiled', () => {
  it('length', () => {
    expect(compileGlob('a'.repeat(GLOB_LIMITS.length))).not.toBeNull();
    expect(compileGlob('a'.repeat(GLOB_LIMITS.length + 1))).toBeNull();
    // A path glob is limited per segment, so a deep directory stays readable.
    expect(compilePathGlob(`/${'a'.repeat(GLOB_LIMITS.length + 1)}`)).toBeNull();
    expect(compilePathGlob(`/${'dir/'.repeat(200)}*.map`)).not.toBeNull();
    expect(compilePathGlob(`/${'dir/'.repeat(1100)}*.map`)).toBeNull();
  });
  it('brace words', () => {
    expect(compileGlob('{a,b}'.repeat(6))).not.toBeNull();
    expect(compileGlob('{a,b}'.repeat(7))).toBeNull();
  });
  it('nesting depth', () => {
    const nest = (depth: number): string => {
      let p = 'x';
      for (let i = 0; i < depth; i++) p = `@(${p})`;
      return p;
    };
    expect(compileGlob(nest(GLOB_LIMITS.depth))).not.toBeNull();
    expect(compileGlob(nest(GLOB_LIMITS.depth + 1))).toBeNull();
  });
  it('never throws on malformed input', () => {
    for (const pattern of [
      '@(',
      '@(a|',
      '[',
      '[!',
      '{',
      '{a,',
      '\\',
      '!(',
      '+((((',
      '{}',
      '[]',
      '@()',
    ])
      expect(() => compileGlob(pattern)?.mayMatch('.env')).not.toThrow();
  });
});

describe('cost: no pattern inside the limits is slow', () => {
  // Each of these makes a backtracking matcher exponential. picomatch 4.0.7
  // needs 363 ms for `+(*)z`, over 8 s for `+(*)+(*)z` and for ten `{*,?}`,
  // against names as short as `id_rsa`.
  const NAMES = [
    '.env',
    '.env.local',
    '.env.development.local',
    'n9-any-name',
    '.n9-any-name',
    '.ssh',
    'id_rsa',
    'id_ed25519',
    'credentials',
  ];
  const FAMILIES = [
    '+(!(e))',
    '!(*e)',
    '+(*)',
    '*(*)',
    '@(+(*))',
    '*(@(*))',
    '!(*e|*n)',
    '?(*e|*n)',
    '*(*e*)',
    '!(!(!(e)))',
    '+(!(+(e)))',
    '*?',
    '+(+(+(*)))',
    '*(*(*(*(*))))',
    '+(.|e|n|v)',
    '*(e|n|v|.|*)',
  ];
  const fill = (unit: string, tail: string): string =>
    unit.repeat(Math.floor((GLOB_LIMITS.length - tail.length) / unit.length)) + tail;

  it.each(FAMILIES)('%s repeated to the length limit', (unit) => {
    for (const tail of ['z', '', 'v']) {
      const pattern = fill(unit, tail);
      const started = performance.now();
      const m = compileGlob(pattern);
      expect(m).not.toBeNull();
      for (const name of NAMES) {
        m?.mayMatch(name);
        m?.surelyMatches(name);
      }
      // A backtracking matcher takes seconds to forever here. The bound is
      // loose so a slow Windows runner never flakes it.
      expect(performance.now() - started).toBeLessThan(2000);
    }
  });

  it('the two patterns that hung the 2.75.0 hook', () => {
    for (const pattern of [
      '+(!(e))'.repeat(8) + 'z',
      '!(*e)'.repeat(40) + 'z',
      '{*,?}'.repeat(6) + 'z',
    ]) {
      const started = performance.now();
      const m = compileGlob(pattern, { dot: true });
      for (const name of NAMES) m?.mayMatch(name);
      expect(performance.now() - started).toBeLessThan(2000);
    }
  });
});
