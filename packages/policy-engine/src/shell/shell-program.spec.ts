import { describe, it, expect } from 'vitest';
import { shellCodeAt, shellProgram } from './shell-program';

const read = (line: string): string => {
  const args = line === '' ? [] : line.split(' ').map((w) => (w === '$X' ? null : w));
  const p = shellProgram(args, 'bash');
  return p.kind === 'stdin' ? 'stdin' : `${p.kind} ${args[p.at] === null ? '$X' : args[p.at]}`;
};

// Every row was checked against bash 5 (and dash where it knows the option).
describe('shellProgram: what a shell runs', () => {
  it.each([
    ['', 'stdin'],
    ['-e', 'stdin'],
    ['-', 'stdin'],
    ['--', 'stdin'],
    ['-e -u -o pipefail', 'stdin'],
    ['-euo pipefail', 'stdin'],
    ['-exo pipefail', 'stdin'],
    ['-oO pipefail extglob', 'stdin'],
    ['+e', 'stdin'],
    ['+o posix', 'stdin'],
    ['--norc', 'stdin'],
    ['-norc', 'stdin'],
    ['-posix', 'stdin'],
    ['--rcfile /dev/null', 'stdin'],
    ['-rcfile /dev/null', 'stdin'],
    ['-s foo', 'stdin'],
    ['-s foo -c x', 'stdin'],
    ['-euo pipefail -s foo', 'stdin'],
    ['-s $X', 'stdin'],
  ])('bash %s -> %s', (args, want) => expect(read(args)).toBe(want));

  it.each([
    ['-c CODE', 'code CODE'],
    ['-lc CODE', 'code CODE'],
    ['-c CODE a b', 'code CODE'],
    ['-c -e CODE', 'code CODE'],
    ['-c -- CODE', 'code CODE'],
    ['-oc pipefail CODE', 'code CODE'],
    ['-euo pipefail -c CODE', 'code CODE'],
    ['--rcfile /dev/null -c CODE', 'code CODE'],
    ['-c $X', 'code $X'],
  ])('bash %s -> %s', (args, want) => expect(read(args)).toBe(want));

  it.each([
    ['x.sh', 'script x.sh'],
    ['x.sh -c CODE', 'script x.sh'],
    ['-x x.sh -c CODE', 'script x.sh'],
    ['-euo pipefail x.sh', 'script x.sh'],
    ['- x.sh', 'script x.sh'],
    ['-- x.sh', 'script x.sh'],
    ['-C x.sh', 'script x.sh'],
    ['$X', 'unknown $X'],
    ['-e $X x.sh', 'unknown $X'],
  ])('bash %s -> %s', (args, want) => expect(read(args)).toBe(want));

  it('reads the code past a word it cannot read, and not a script own -c', () => {
    expect(shellCodeAt([null, '-c', 'CODE'], 'bash')).toBe(2);
    expect(shellCodeAt([null, null, '-lc', 'CODE'], 'bash')).toBe(3);
    expect(shellCodeAt(['x.sh', '-c', 'CODE'], 'bash')).toBe(-1);
    expect(shellCodeAt([null, 'x.sh', '-c', 'CODE'], 'bash')).toBe(-1);
  });
});
