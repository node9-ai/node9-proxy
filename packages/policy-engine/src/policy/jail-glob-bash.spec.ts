import { describe, it, expect, afterAll } from 'vitest';
import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { compileGlob } from '../shell/glob-match';

// ─────────────────────────────────────────────────────────────────────────────
// The glob matcher against the real thing (node9Firewall#509).
//
// The jail asks the matcher whether a glob the agent wrote can select a jailed
// name. The only specification that matters is what bash does with the same
// pattern, so this suite generates patterns (every extglob operator, nesting,
// braces, bracket classes, a `*` in front of a negated group), lets a real
// `bash -O extglob` expand them in a directory of fixture files, and holds the
// matcher to two one-way promises:
//
//   mayMatch       bash selects the file      =>  mayMatch is true
//   surelyMatches  surelyMatches is true      =>  bash selects the file
//
// The first is the security one: a file bash opens is a file the jail sees.
// The second keeps the "selects any name" exemption honest: a pattern is let
// through as `cat *` only when bash really expands it to any name.
//
// `find -name` gets the same treatment against the real find (fnmatch: no
// braces, no extglob), where the two bounds must agree exactly.
//
// Linux only: CI runs Ubuntu and Windows, and macOS ships bash 3.2, whose
// extglob reading differs.
// ─────────────────────────────────────────────────────────────────────────────

function bashWithExtglob(): boolean {
  if (process.platform !== 'linux') return false;
  try {
    const out = execFileSync('bash', ['-O', 'extglob', '-c', 'echo ${BASH_VERSINFO[0]}'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return parseInt(out, 10) >= 5;
  } catch {
    return false;
  }
}

const FILES = [
  '.env',
  '.envrc',
  '.env.local',
  'env',
  'x',
  '.x',
  'nv',
  'a.txt',
  '.e',
  'e',
  '.ssh',
  'id_rsa',
  'v',
  'en',
  '.en',
  'config',
  'credentials',
  'n9-any-name',
  '.n9-any-name',
];
const JAILED = ['.env', '.env.local'];
const ANY_NAME = ['n9-any-name', '.n9-any-name'];

/** A seeded generator (mulberry32): the same patterns on every run. */
function generator(seed: number): (k: number) => number {
  let state = seed;
  return (k) => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % k;
  };
}

const LITERALS = [
  '.',
  'e',
  'n',
  'v',
  'x',
  '.e',
  'nv',
  '.env',
  'env',
  'rc',
  'a',
  'id_',
  'rsa',
  '.s',
];
const WILDCARDS = ['*', '?', '[en]', '[!x]', '[a-z]', '[.e]', '[[:alpha:]]', '**', '[^.]', '[]e]'];

function shellPatterns(count: number, seed: number): string[] {
  const rnd = generator(seed);
  const pick = <T>(list: T[]): T => list[rnd(list.length)];
  const sequence = (depth: number, length: number): string => {
    let out = '';
    for (let i = 0; i < length; i++) out += atom(depth);
    return out;
  };
  const atom = (depth: number): string => {
    const roll = rnd(depth > 1 ? 6 : 11);
    if (roll < 4) return pick(LITERALS);
    if (roll < 6) return pick(WILDCARDS);
    if (roll < 9) {
      const alternatives: string[] = [];
      for (let i = 0, n = 1 + rnd(3); i < n; i++)
        alternatives.push(sequence(depth + 1, 1 + rnd(2)));
      if (rnd(4) === 0) alternatives.push('');
      return `${pick(['@', '+', '*', '?', '!', '!'])}(${alternatives.join('|')})`;
    }
    // The shape bash reads most oddly: a star directly before a negation.
    if (roll === 9) return `*!(${sequence(depth + 1, 1)})`;
    const alternatives: string[] = [];
    for (let i = 0, n = 2 + rnd(2); i < n; i++)
      alternatives.push(rnd(4) === 0 ? '' : sequence(depth + 1, 1 + rnd(2)));
    return `{${alternatives.join(',')}}`;
  };
  const patterns = new Set<string>();
  for (let tries = 0; patterns.size < count && tries < count * 20; tries++) {
    const pattern = sequence(0, 1 + rnd(4));
    if (pattern.length <= 100) patterns.add(pattern);
  }
  return [...patterns];
}

function fnmatchPatterns(count: number, seed: number): string[] {
  const rnd = generator(seed);
  const pick = <T>(list: T[]): T => list[rnd(list.length)];
  // Braces and extglob openers are plain characters to fnmatch.
  const atoms = [...LITERALS, ...WILDCARDS, '@(', ')', '{', '}', ',', '+(', '!(', '|'];
  const patterns = new Set<string>();
  for (let tries = 0; patterns.size < count && tries < count * 20; tries++) {
    let pattern = '';
    for (let i = 0, n = 1 + rnd(4); i < n; i++) pattern += pick(atoms);
    patterns.add(pattern);
  }
  return [...patterns];
}

/** What a shell loop prints per pattern, split back into one block each. */
function runPerPattern(
  dir: string,
  patterns: string[],
  loopBody: string,
  setup = ':'
): Set<string>[] {
  const list = path.join(dir, '..', 'patterns.txt');
  fs.writeFileSync(list, patterns.join('\n') + '\n');
  const script = `cd '${dir}' && ${setup} && while IFS= read -r p; do ${loopBody}; echo '<<SEP>>'; done < '${list}'`;
  const out = execFileSync('bash', ['-O', 'extglob', '-c', script], {
    encoding: 'utf8',
    maxBuffer: 1 << 28,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  return out
    .split('<<SEP>>\n')
    .slice(0, patterns.length)
    .map((block) => new Set(block.split('\n')));
}

describe.skipIf(!bashWithExtglob())('the glob matcher against real bash', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-glob-'));
  const dir = path.join(root, 'files');
  fs.mkdirSync(dir);
  for (const file of FILES) fs.writeFileSync(path.join(dir, file), 'x');
  afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

  it('shell patterns: bash never selects a file mayMatch rules out, and surelyMatches never claims one bash skips', () => {
    const patterns = shellPatterns(2500, 20261128);
    // `eval` so one malformed pattern cannot end the loop.
    const selected = runPerPattern(dir, patterns, `eval "printf '%s\\n' $p" 2>/dev/null`);
    const missed: string[] = [];
    const overclaimed: string[] = [];
    const escaped: string[] = [];
    let compiled = 0;
    let exact = 0;
    let comparisons = 0;
    patterns.forEach((pattern, i) => {
      const m = compileGlob(pattern, { dot: false });
      if (m === null) return; // past the limits: the jail treats it as aimed
      compiled++;
      const bash = selected[i];
      const plain = !pattern.includes('!(');
      for (const file of FILES) {
        const inBash = bash.has(file);
        const mayBe = m.mayMatch(file);
        const surely = m.surelyMatches(file);
        if (inBash && !mayBe) missed.push(`${pattern} -> ${file}`);
        if (surely && !inBash) overclaimed.push(`${pattern} -> ${file}`);
        if (plain) {
          comparisons++;
          if (mayBe === inBash) exact++;
        }
      }
      // The jail's own question, as matchSensitiveGlob asks it.
      const bashAimed = JAILED.some((f) => bash.has(f)) && !ANY_NAME.some((f) => bash.has(f));
      const jailAimed =
        JAILED.some((f) => m.mayMatch(f)) && !ANY_NAME.some((f) => m.surelyMatches(f));
      if (bashAimed && !jailAimed) escaped.push(pattern);
    });
    expect(compiled).toBeGreaterThan(2000);
    expect(missed).toEqual([]);
    expect(overclaimed).toEqual([]);
    expect(escaped).toEqual([]);
    // Not a matcher that says yes to everything: without a negated group the
    // upper bound is bash's own answer almost every time.
    expect(exact / comparisons).toBeGreaterThan(0.97);
  }, 120_000);

  // `dotglob` and `nocaseglob` change what a pattern selects; the jail reads a
  // command that mentions them with the matching option.
  const MODES: Array<[string, string, { dot?: boolean; nocase?: boolean }]> = [
    ['dotglob', 'shopt -s dotglob', { dot: true }],
    ['nocaseglob', 'shopt -s nocaseglob', { nocase: true }],
  ];
  it.each(MODES)(
    'shell patterns under %s',
    (_name, setup, options) => {
      const patterns = shellPatterns(700, 509509).map((p) =>
        options.nocase ? p.replace(/[env]/g, (c) => c.toUpperCase()) : p
      );
      const selected = runPerPattern(dir, patterns, `eval "printf '%s\\n' $p" 2>/dev/null`, setup);
      const missed: string[] = [];
      const overclaimed: string[] = [];
      patterns.forEach((pattern, i) => {
        const m = compileGlob(pattern, options);
        if (m === null) return;
        for (const file of FILES) {
          const inBash = selected[i].has(file);
          if (inBash && !m.mayMatch(file)) missed.push(`${pattern} -> ${file}`);
          if (m.surelyMatches(file) && !inBash) overclaimed.push(`${pattern} -> ${file}`);
        }
      });
      expect(missed).toEqual([]);
      expect(overclaimed).toEqual([]);
    },
    120_000
  );

  it('find -name patterns: both bounds equal the real find', () => {
    const patterns = fnmatchPatterns(400, 509);
    const selected = runPerPattern(
      dir,
      patterns,
      `find . -maxdepth 1 -type f -name "$p" -printf '%f\\n' 2>/dev/null`
    );
    const wrong: string[] = [];
    patterns.forEach((pattern, i) => {
      const m = compileGlob(pattern, { dot: true, shell: false });
      if (m === null) return;
      for (const file of FILES) {
        const found = selected[i].has(file);
        if (m.mayMatch(file) !== found || m.surelyMatches(file) !== found)
          wrong.push(`${pattern} -> ${file} (find: ${found})`);
      }
    });
    expect(wrong).toEqual([]);
  }, 120_000);
});
