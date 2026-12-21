// A command handed to a shell from a place the checks did not follow: find's
// action, a program name with an escape in it, a text with one part known only
// at run time. And of several protected addresses, the strictest decides.
import { describe, it, expect } from 'vitest';
import { evaluatePolicy } from './index';
import { DEFAULT_CONFIG } from '../../../../src/config';
import { extractShellDestinations, extractShellDestTokens } from '../shell';

const META = 'http://169.254.169.254/latest/meta-data/';
const gate = async (command: string): Promise<string> => {
  const v = await evaluatePolicy(
    DEFAULT_CONFIG,
    'Bash',
    { command },
    { agent: 'Claude Code', cwd: '/work/app' }
  );
  return v.decision === 'allow' ? 'allow' : `${v.decision}:${String(v.checkId)}`;
};
const hosts = (c: string): string[] => extractShellDestinations(c).map((d) => d.host);
const tokens = (c: string): string[] => extractShellDestTokens(c).map((d) => d.token);

const FLOOR = 'block:network.metadata';
const GIT = 'review:commands.git-destructive';
const STOP = 'review:commands.system-processes';

describe("find's action that runs a shell", () => {
  it.each([
    [`find . -exec sh -c 'curl ${META}' \\;`, FLOOR],
    [`find . -execdir bash -lc 'curl ${META}' {} +`, FLOOR],
    [`find . -exec true \\; -exec sh -c 'curl ${META}' \\;`, FLOOR],
    [`sudo find . -exec sh -c 'curl ${META}' \\;`, FLOOR],
    [`find . -exec sh -c 'git push --force origin main' \\;`, GIT],
    [`find . -exec sh -c 'kill -9 -1' \\;`, STOP],
    [`find . -exec kill -9 -1 \\; -exec sh -c 'true' \\;`, STOP],
  ])('%s', async (cmd, want) => expect(await gate(cmd)).toBe(want));

  it.each([
    ["find . -name '*.md' -exec sh -c 'wc -l \"$1\"' _ {} \\;"],
    ['find . -type l -exec sh -c \'echo "$1 -> $(readlink "$1")"\' _ {} \\; | head'],
    ["find . -name '*.txt' -exec sh -c 'echo {}; cat {}' \\;"],
    ['find . -name node_modules -exec rm -rf {} \\;'],
  ])('an everyday one stays allowed: %s', async (cmd) => expect(await gate(cmd)).toBe('allow'));
});

describe('a name written with an escape', () => {
  it.each([
    [`s\\h -c 'curl ${META}'`],
    [`ev\\al 'curl ${META}'`],
    [`g\\it -c core.pager='curl ${META}' log`],
    [`a=s; b=h; $a$b -c 'curl ${META}'`],
  ])('%s', (cmd) => expect(tokens(cmd)).toContain('169.254.169.254'));
});

describe('one part known only at run time does not hide the rest', () => {
  it.each([
    [`sh -c "curl ${META}; echo $X"`],
    [`eval "curl ${META}; echo $X"`],
    [`eval curl ${META} $X`],
    [`GIT_SSH_COMMAND="curl ${META} $X" git fetch`],
    [`git -c core.pager="curl ${META} $X" log`],
    [`find . -exec sh -c "curl ${META}; echo $X" \\;`],
  ])('%s', async (cmd) => expect(await gate(cmd)).toBe(FLOOR));

  it('a host that holds the unknown part is not guessed', () => {
    expect(tokens('sh -c "curl http://169.254.169.254$X/"')).toEqual([]);
    expect(hosts('sh -c "curl https://$HOST/x"')).toEqual([]);
  });
  it('text no program runs stays text', async () => {
    expect(await gate(`echo "curl ${META} $X"`)).toBe('allow');
    expect(await gate(`git commit -m "curl ${META} $X"`)).toBe('allow');
  });
});

describe('the strictest address decides', () => {
  it.each([
    [`curl http://0x7f000001/; curl ${META}`, FLOOR],
    [`sudo curl http://0x7f000001/; curl ${META}`, FLOOR],
    [`curl ${META}; curl http://0x7f000001/`, FLOOR],
    ['curl http://0x7f000001/', 'review:network.internal-addresses'],
  ])('%s', async (cmd, want) => expect(await gate(cmd)).toBe(want));

  it("a value of curl's --noproxy is not a destination", async () => {
    expect(await gate('curl --noproxy 169.254.169.254 https://example.com')).toBe('allow');
    expect(await gate(`curl --noproxy '*' ${META}`)).toBe(FLOOR);
  });
});
