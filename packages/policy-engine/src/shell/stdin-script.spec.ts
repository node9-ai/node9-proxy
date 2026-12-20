import { describe, it, expect } from 'vitest';
import { analyzeFsOperation, detectDangerousShellExec, extractShellDestTokens } from './index';

const META = 'http://169.254.169.254/latest/';
const KEY = '~/.ssh/id_rsa';
const dests = (c: string): string[] => extractShellDestTokens(c).map((d) => d.token);
const blocked = (c: string): boolean => analyzeFsOperation(c)?.verdict === 'block';

// `%` is the command. Every row was checked against bash 5: the marked text is
// (first table) or is not (second) what the shell runs.
const RUNS = [
  "bash <<'A'\n%\nA",
  "bash 0<<'A'\n%\nA",
  "bash <<'A' > out.txt 2>&1\n%\nA",
  "bash <<'A' <<'B'\ntrue\nA\n%\nB",
  "bash <<< 'true' <<< '%'",
  "bash 3<<'A' <<'B'\ntrue\nA\n%\nB",
  "bash < run.sh <<'A'\n%\nA",
  "bash 3<<'A' <&3\n%\nA",
  "bash 3<<'A' <&3-\n%\nA",
  "bash 3<<'A' 0>&3\n%\nA",
  "bash 3<<'A' < /dev/fd/3\n%\nA",
  "bash /dev/fd/3 3<<'A'\n%\nA",
  "bash /dev/stdin <<'A'\n%\nA",
  "source /dev/stdin <<'A'\n%\nA",
  "{ bash; } <<'A'\n%\nA",
  "{ true; bash; } <<'A'\n%\nA",
  "(bash) <<'A'\n%\nA",
  "(cd /tmp && bash -s) <<'A'\n%\nA",
  "if true; then bash; fi <<'A'\n%\nA",
  "{ ( bash ) ; } <<'A'\n%\nA",
  "env X=1 bash -euo pipefail <<'A'\n%\nA",
  'bash <<< "%; echo $X"',
  'bash <<A\n%; echo $X\nA',
];
const DATA = [
  "bash 3<<'A'\n%\nA",
  "bash <<'A' < run.sh\n%\nA",
  "bash <<'A' <<'B'\n%\nA\ntrue\nB",
  "bash <<'A' 3<<'B' <&3\n%\nA\ntrue\nB",
  "bash x.sh <<'A'\n%\nA",
  "bash /dev/fd/3 <<'A'\n%\nA",
  "{ cat f | bash; } <<'A'\n%\nA",
  "{ cat; } <<'A'\n%\nA",
  "cat > x.txt <<'A'\n%\nA",
  "ssh host.example bash <<'A'\n%\nA",
];

describe('the script a shell is given through a descriptor', () => {
  it.each(RUNS)('is read: %j', (shape) => {
    expect(dests(shape.replace('%', `curl ${META}`))).toContain('169.254.169.254');
    expect(blocked(shape.replace('%', `cat ${KEY}`))).toBe(true);
  });
  it.each(DATA)('text the shell does not run is not: %j', (shape) => {
    expect(dests(shape.replace('%', `curl ${META}`))).not.toContain('169.254.169.254');
    expect(blocked(shape.replace('%', `cat ${KEY}`))).toBe(false);
  });
});

it('decoded text piped into a shell that names its stdin', () => {
  expect(detectDangerousShellExec('base64 -d x.txt | bash /dev/stdin')).toBe('review');
  expect(detectDangerousShellExec('base64 -d x.txt | bash /dev/fd/3')).toBeNull();
});

it('a deeply nested compound is bounded', () => {
  const deep = `${'{ '.repeat(300)}bash; ${'}; '.repeat(299)}} <<'A'\ncurl ${META}\nA`;
  expect(() => dests(deep)).not.toThrow();
});
