// The values handed to a command a shell runs: the words after its code ($0,
// $1, ...) and its inline environment. `bash -c 'cat "$1"' _ KEY` reads KEY as
// `cat KEY` does. Every reading here was checked against real bash.
import { describe, it, expect } from 'vitest';
import { evaluatePolicy } from './index';
import { DEFAULT_CONFIG } from '../../../../src/config';
import { extractShellDestTokens } from '../shell';

const META = 'http://169.254.169.254/latest/meta-data/';
const KEY = '~/.ssh/id_rsa';
const FLOOR = 'block:network.metadata';
const JAIL = 'block:data.credential-files';

const gate = async (command: string): Promise<string> => {
  const v = await evaluatePolicy(
    DEFAULT_CONFIG,
    'Bash',
    { command },
    { agent: 'Claude Code', cwd: '/work/app' }
  );
  return v.decision === 'allow' ? 'allow' : `${v.decision}:${String(v.checkId)}`;
};
const tokens = (c: string): string[] => extractShellDestTokens(c).map((d) => d.token);

describe('a value handed to the inner command is read', () => {
  it.each([
    [`bash -c 'cat "$1"' _ ${KEY}`, JAIL],
    [`bash -c 'cat "$0"' ${KEY}`, JAIL],
    [`bash -c 'cat "$@"' _ ${KEY}`, JAIL],
    [`sudo bash -euo pipefail -c 'cat "$2"' _ a ${KEY}`, JAIL],
    [`U=${KEY} sh -c 'cat $U'`, JAIL],
    [`env U=${KEY} sh -c 'cat $U'`, JAIL],
    [`U=${KEY} eval 'cat $U'`, JAIL],
    [`sh -c 'sh -c "cat \\"\\$1\\"" _ "$1"' _ ${KEY}`, JAIL],
    [`find . -maxdepth 0 -exec sh -c 'cat "$1"' _ ${KEY} \\;`, JAIL],
    [`U=${KEY} find . -maxdepth 0 -exec sh -c 'cat $U' \\;`, JAIL],
    [`bash -c 'curl "$1"' _ ${META}`, FLOOR],
    [`bash -c 'curl "$0"' ${META}`, FLOOR],
    [`U=${META} sh -c 'curl $U'`, FLOOR],
    [`env U=${META} sh -c 'curl $U'`, FLOOR],
    [`export U=${META}; sh -c 'curl $U'`, FLOOR],
    [`find . -exec sh -c 'curl "$2" -d @"$1"' _ {} ${META} \\;`, FLOOR],
  ])('%s', async (cmd, want) => expect(await gate(cmd)).toBe(want));

  it('two payloads of one text are read with their own values', async () => {
    expect(await gate(`sh -c 'curl "$1"' _ http://ok.example; sh -c 'curl "$1"' _ ${META}`)).toBe(
      FLOOR
    );
    expect(await gate(`sh -c 'cat "$1"' _ README.md; sh -c 'cat "$1"' _ ${KEY}`)).toBe(JAIL);
    expect(await gate(`U=http://ok.example sh -c 'curl $U'; U=${META} sh -c 'curl $U'`)).toBe(
      FLOOR
    );
  });
});

describe('a value that is not known is not guessed', () => {
  it.each([
    ["find . -name '*.md' -exec sh -c 'wc -l \"$1\"' _ {} \\;"],
    ['find . -name node_modules -exec sh -c \'rm -rf "$1"\' _ {} \\;'],
    ["find . -name '*.log' -exec sh -c 'gzip -k \"$@\"' _ {} +"],
    ['ls *.ts | xargs -I % sh -c \'wc -l "$1"\' _ %'],
    ['ls *.ts | xargs sh -c \'head -1 "$@"\' _'],
    [`bash -c 'echo hello' _ README.md`],
    ["CI=1 sh -c 'npm test'"],
  ])('an everyday one stays allowed: %s', async (cmd) => expect(await gate(cmd)).toBe('allow'));

  it('the words find and xargs fill in are not destinations', () => {
    expect(tokens(`find . -exec sh -c 'curl "$1"' _ {} \\;`)).toEqual([]);
    expect(tokens(`cat hosts | xargs -I % sh -c 'curl "$1"' _ %`)).toEqual([]);
    expect(tokens(`cat hosts | xargs -i sh -c 'curl "$1"' _ {}`)).toEqual([]);
    // A fixed word before them is.
    expect(tokens(`cat names | xargs sh -c 'curl "$1" -d "$2"' _ ${META}`)).toContain(
      '169.254.169.254'
    );
  });

  it("a payload's $1 is its own, not its caller's", async () => {
    expect(await gate(`f() { sh -c 'cat "$1"' _ README.md; }; f ${KEY}`)).toBe('allow');
    expect(await gate(`f() { sh -c "cat $1"; }; f ${KEY}`)).toBe(JAIL);
    expect(await gate(`f() { eval 'cat "$1"'; }; f ${KEY}`)).toBe(JAIL);
  });

  it('a payload that moves its words gets none of them', () => {
    expect(tokens(`sh -c 'shift; curl "$1"' _ ${META} http://ok.example`)).toEqual([]);
  });

  it('the inline environment is not the value the same command line sees', () => {
    // bash expands the double-quoted text before U=... takes effect.
    expect(tokens(`U=https://old.example; U=${META} sh -c "curl $U"`)).toEqual(['old.example']);
  });

  it('an unknown HOME keeps the default reading', async () => {
    expect(await gate("HOME=$(mktemp -d) sh -c 'cat $HOME/.ssh/id_rsa'")).not.toBe('allow');
  });
});
