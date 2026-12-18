import { describe, it, expect } from 'vitest';
import { analyzeFsOperation, jailedGlobTarget } from '../shell/index';

// ─────────────────────────────────────────────────────────────────────────────
// THE SAME READ, THROUGH AN OPERAND THE JAIL DID NOT READ
//
// `cat .env` is blocked. Four spellings of the same read were not:
//
//   dd if=.env            the file is the value of `if=`; the jail judged the
//                         whole word `if=.env`, which is not the name `.env`
//                         (a key under `~/.ssh/` blocked only because that rule
//                         matches a directory anywhere in the word)
//   perl -ne print .env   with -n or -p the operands after the code are files
//                         perl reads line by line; perl was not a reader
//   ruby -ne print .env   the same switch, the same loop
//   busybox cat .env      the applet is the command; busybox was not unwrapped
//
// Each is a normalisation before the matcher, never a new verdict: the operand
// gets exactly what `cat` of the same path gets.
// ─────────────────────────────────────────────────────────────────────────────

const K = '/home/u/.ssh/id_rsa';
const v = (c: string) => {
  const r = analyzeFsOperation(c);
  return r ? r.verdict : 'null';
};

describe('dd: the input file is the value of if=', () => {
  it.each([
    ['dd if=.env'],
    ['dd if=.env of=/dev/stdout'],
    ['dd bs=1 if=.env.local count=100'],
    ['dd if=./config/.env.production status=none'],
    [`dd if=${K}`],
    ['sudo dd if=.env'],
    ['dd if=~/.aws/credentials'],
  ])('%s', (c) => expect(v(c)).toBe('block'));

  it.each([
    ['dd if=/dev/zero of=disk.img bs=1M count=10'],
    ['dd if=README.md of=copy.md'],
    ['dd if=.env.example of=.env'],
    ['dd if=notes.env.txt'],
  ])('not a read of a jailed file: %s', (c) => expect(v(c)).toBe('null'));
});

describe('perl and ruby: with -n or -p the operands after the code are files read', () => {
  it.each([
    ['perl -ne print .env'],
    ["perl -ne 'print' .env"],
    ["perl -pe '' .env"],
    ["perl -pe 's/a/b/' .env.local"],
    ["perl -lne 'print if /KEY/' .env"],
    ["perl -n -e 'print' .env"],
    ["perl -wnl -e 'print' -- .env"],
    // The slurp switch in a bundle: `-0` takes digits, then the bundle goes on.
    ["perl -0ne 'print' .env"],
    ["perl -0pe 's/a/b/' .env"],
    ["perl -0777 -ne 'print' .env"],
    ["perl -0777ne 'print' .env"],
    ["perl -l012 -ne 'print' .env"],
    ["perl -0x1Fne 'print' .env"],
    ["perl -lne 'print' .env"],
    ["perl -l012e 'print' -n .env"],
    [`perl -ne print ${K}`],
    ["ruby -ne 'print' .env"],
    ["ruby -pe '$_.upcase!' .env"],
    ["env LC_ALL=C perl -ne 'print' .env"],
    ["find . -name '*.txt' -exec perl -ne 'print' .env {} +"],
  ])('%s', (c) => expect(v(c)).toBe('block'));

  it.each([
    // No line loop: the operand after the code is an argument of the program.
    ["perl -e 'print 1' .env"],
    // The code names the file; nothing is an operand.
    ["perl -ne 'print if /\\.env/' README.md"],
    ["perl -pe 's/\\.env/.env.example/' docs/setup.md"],
    // In-place edit: a write of the operand, not a print of it.
    ["perl -pi -e 's/a/b/' .env"],
    ["perl -i.bak -pe 's/a/b/' .env"],
    ["ruby -i -pe '$_.upcase!' .env"],
    // A script file, with its own arguments.
    ['perl script.pl .env'],
    ['perl -n script.pl README.md'],
    // The dev fixtures the .env rule leaves alone.
    ["perl -ne 'print' .env.example"],
  ])('not a read of a jailed file: %s', (c) => expect(v(c)).toBe('null'));
});

describe('busybox and toybox: the applet is the command', () => {
  it.each([
    ['busybox cat .env'],
    ['busybox head -n 5 .env'],
    ['toybox cat .env'],
    [`busybox cat ${K}`],
    ['/bin/busybox cat .env'],
    ['sudo busybox cat .env'],
    ["busybox sh -c 'cat .env'"],
  ])('%s', (c) => expect(v(c)).toBe('block'));

  it.each([['busybox --list'], ['busybox cat README.md'], ['busybox ls -la'], ['toybox uname -a']])(
    'not a read of a jailed file: %s',
    (c) => expect(v(c)).toBe('null')
  );
});

describe('jailedGlobTarget: the jailed name a search glob is aimed at', () => {
  // A search tool given a directory and a glob reads every file the glob
  // selects. A glob aimed at a jailed name is a read of that file; a glob that
  // also selects ordinary names is a search, as `cat .e*` against `cat *`.
  it.each([
    ['.env', '.env'],
    ['.env.local', '.env.local'],
    ['config/.env.production', 'config/.env.production'],
    ['*.env*', '.env'],
    ['.env*', '.env'],
    ['.e*', '.env'],
    ['**/.env', '.env'],
    ['**/.env.*', '.env'],
    ['{.env,.env.local}', '.env'],
    ['.ssh/*', '.ssh/id_rsa'],
    ['.ssh/id_*', '.ssh/id_rsa'],
    ['**/.aws/*', '.aws/credentials'],
  ])('%s is aimed at a jailed file', (glob, target) => {
    expect(jailedGlobTarget(glob)).toBe(target);
  });

  it('a literal glob is the path itself; the path scan judges it', () => {
    expect(jailedGlobTarget('README.md')).toBe('README.md');
    expect(jailedGlobTarget('**/.env.example')).toBe('.env.example');
  });

  it.each([
    ['*'],
    ['**'],
    ['**/*'],
    ['*.ts'],
    ['**/*.{ts,tsx}'],
    ['src/**/*.json'],
    ['*.md'],
    ['*.example'],
    ['.github/**'],
    ['.ssh/*.pub'],
    // An exclusion reads nothing.
    ['!.env'],
    ['!*.env*'],
    [''],
  ])('%s is a search, not a read of a jailed file', (glob) => {
    expect(jailedGlobTarget(glob)).toBeNull();
  });
});
