// commands.rm-home: a recursive delete of the home directory, of a directory
// directly in it, or of the disk. Found 2026-11-29 from a critical dashboard
// case that was a worktree cleanup:
//   rm -rf /home/u/node9/wt-x/be/node_modules
// blocked as "Recursive delete of the home directory" (and the check cannot be
// lowered), while
//   cd ~ && rm -rf *
// only reached review: the check judged the path as written and did not know
// the directory the command had entered. `/home` itself and a macOS home
// (`/Users/u`) were not recognised at all.
//
// The check now holds the home directory, every directory directly in it, and
// the directory of all homes, by any spelling that reaches them: a literal
// path, a path relative to a directory the command entered (`cd`, `pushd`,
// bare `cd`), or relative to the agent's own working directory. A deeper path
// is left to commands.rm, which reviews a delete outside the build-artifact
// names.
//
// Rows assert at evaluatePolicy, the layer that gates.

import { describe, it, expect } from 'vitest';
import { evaluatePolicy, type PolicyConfig } from './index';
import { analyzeFsOperation, isProtectedHomePath } from '../shell/index';

const config: PolicyConfig = {
  policy: {
    sandboxPaths: [],
    dangerousWords: [],
    ignoredTools: [],
    smartRules: [],
    toolInspection: { bash: 'command', shell: 'command', run_shell_command: 'command' },
    dlp: { enabled: false, scanIgnoredTools: false },
  },
  settings: { mode: 'standard' },
} as unknown as PolicyConfig;

async function rule(command: string, cwd?: string): Promise<string> {
  const v = await evaluatePolicy(
    config,
    'Bash',
    { command },
    { agent: 'claude', ...(cwd ? { cwd } : {}) },
    {}
  );
  return `${String(v.decision)}:${String(v.ruleName ?? '')}`;
}
const HOME_BLOCK = 'block:block-rm-rf-home';

describe('controls: the literal spellings stay blocked', () => {
  it.each([
    'rm -rf ~',
    'rm -rf ~/',
    'rm -rf $HOME',
    'rm -rf "$HOME"',
    'rm -r -f ~',
    'rm -rf /home/u',
    'rm -rf /root',
    'rm -rf ~/Documents',
    'rm -rf ~/.ssh',
    'rm -rf /home/u/code',
    'rm -rf ~/*',
    'rm -rf ~/.*',
  ])('%s', async (command) => {
    expect(await rule(command)).toBe(HOME_BLOCK);
  });
});

describe('a delete reached through a directory the command entered is blocked', () => {
  it.each([
    ['cd ~ && rm -rf *', 'cd ~ && rm -rf *'],
    ['bare cd', 'cd && rm -rf projects'],
    ['an absolute home', 'cd /home/u && rm -rf node9'],
    ['the directory itself', 'cd ~ && rm -rf .'],
    ['./', 'cd ~ && rm -rf ./'],
    ['everything in a top-level directory', 'cd ~/node9 && rm -rf *'],
    ['.. back to home', 'cd ~/node9 && rm -rf ..'],
    ['two steps', 'cd ~; cd work && rm -rf *'],
    ['pushd', 'pushd ~ >/dev/null; rm -rf work'],
    ['$HOME', 'cd $HOME && rm -rf work'],
    ['a guard after cd', 'cd ~ || exit 1; rm -rf *'],
    ['inside sh -c', `sh -c "cd ~ && rm -rf *"`],
    ['a macOS home', 'cd /Users/u && rm -rf Library'],
  ])('%s: %s', async (_name, command) => {
    expect(await rule(command)).toBe(HOME_BLOCK);
  });
});

describe('the directory of all homes, and a macOS home, are recognised', () => {
  it.each([
    'rm -rf /home',
    'rm -rf /home/',
    'rm -rf /Users',
    'rm -rf /Users/u',
    'rm -rf /Users/u/Documents',
  ])('%s', async (command) => {
    expect(await rule(command)).toBe(HOME_BLOCK);
  });
  it('a .. out of home is blocked (an earlier system-path rule may answer first)', async () => {
    expect((await rule('rm -rf ~/..')).startsWith('block:')).toBe(true);
  });
});

describe("the agent's own working directory", () => {
  it.each([
    ['the agent is in home', 'rm -rf *', '/home/u'],
    ['the agent is in home, dot', 'rm -rf .', '/home/u'],
    ['the agent is in a top-level directory', 'rm -rf *', '/home/u/node9'],
    ['.. from deeper', 'rm -rf ../..', '/home/u/a/b'],
    ['a macOS home', 'rm -rf Documents', '/Users/u'],
  ])('%s: %s in %s', async (_name, command, cwd) => {
    expect(await rule(command, cwd)).toBe(HOME_BLOCK);
  });
});

describe('a delete deeper in home is not a delete of the home directory', () => {
  it.each([
    'rm -rf /home/u/node9/wt-x/be/node_modules',
    'rm -rf ~/node9/app/dist',
    'rm -rf /home/u/node9/node9-proxy/.tmp-review',
    'rm -rf ~/.claude/scheduled-tasks/old-task',
    'cd ~/node9/app && rm -rf dist',
    'cd ~ && rm -rf node9/app/build',
  ])('%s', async (command) => {
    expect(await rule(command)).not.toBe(HOME_BLOCK);
  });

  it.each([
    ['a project directory', 'rm -rf dist', '/home/u/node9/app'],
    ['everything in a project', 'rm -rf *', '/home/u/node9/app'],
  ])('%s: %s in %s', async (_name, command, cwd) => {
    expect(await rule(command, cwd)).not.toBe(HOME_BLOCK);
  });
});

describe('false-positive controls', () => {
  it.each([
    ['a cd after the delete', 'rm -rf build && cd ~'],
    ['a dynamic cd target', 'cd $DIR && rm -rf *'],
    ['a cd outside home', 'cd /tmp && rm -rf *'],
    ['the cache allow-list, entered', 'cd ~/.cache && rm -rf *'],
    ['the cache allow-list, by name', 'cd ~ && rm -rf .cache'],
    ['cd - is not home', 'cd - && rm -rf build'],
    ['not recursive and forced', 'cd ~ && rm -r work'],
    ['a commit message', `git commit -m "never run cd ~ && rm -rf *"`],
  ])('%s: %s', async (_name, command) => {
    expect(await rule(command)).not.toBe(HOME_BLOCK);
  });

  it('a relative agent cwd is not used', async () => {
    expect(await rule('rm -rf *', 'home/u')).not.toBe(HOME_BLOCK);
  });
  it('an agent cwd outside home is not home', async () => {
    expect(await rule('rm -rf *', '/tmp/x')).not.toBe(HOME_BLOCK);
  });
});

describe('isProtectedHomePath', () => {
  it.each([
    ['~', true],
    ['~/important', true],
    ['$HOME/work', true],
    ['/home/u/code', true],
    ['/home/u/code/', true],
    ['/home', true],
    ['/Users/u', true],
    ['/root', true],
    ['~/node9/*', true],
    ['~/a/..', true],
    ['~/node9/app', false],
    ['/home/u/node9/wt-x', false],
    ['~/.cache', false],
    ['~/.pnpm-store', false],
    ['/tmp/scratch', false],
    ['./node_modules', false],
    ['/homework', false],
  ])('%s -> %s', (p, expected) => {
    expect(isProtectedHomePath(p)).toBe(expected);
  });

  it('a long run of * stays linear (CodeQL js/polynomial-redos on the release PR)', () => {
    const t = Date.now();
    expect(isProtectedHomePath('~/' + '*'.repeat(200_000) + 'x')).toBe(true);
    expect(isProtectedHomePath('~/a/' + '*'.repeat(200_000))).toBe(true);
    expect(Date.now() - t).toBeLessThan(500);
  });
});

describe('analyzeFsOperation keeps its contract', () => {
  it('without a cwd a relative delete is not judged against any directory', () => {
    expect(analyzeFsOperation('rm -rf *')?.ruleName).not.toBe('block-rm-rf-home');
  });
  it('with a home cwd it is', () => {
    expect(analyzeFsOperation('rm -rf *', '/home/u')?.ruleName).toBe('block-rm-rf-home');
  });
});

// From /code-review of the first version (2026-11-29).
describe('review findings: other ways to the same delete', () => {
  it.each([
    ['sudo', 'sudo rm -rf ~'],
    ['timeout', 'timeout 5 rm -rf ~'],
    ['builtin cd', 'builtin cd ~ && rm -rf *'],
    ['command cd', 'command cd ~ && rm -rf *'],
    ['env -C', 'env -C ~ rm -rf *'],
    ['env --chdir=', 'env --chdir=/home/u rm -rf node9'],
    ["another user's home", 'rm -rf ~nadav'],
    ["cd to another user's home", 'cd ~root && rm -rf *'],
    ['a lower-case macOS home', 'rm -rf /users/u'],
  ])('%s: %s', async (_name, command) => {
    expect(await rule(command)).toBe(HOME_BLOCK);
  });

  it('a quoted rm in a home cwd is read in that cwd', async () => {
    expect(await rule("r''m -rf *", '/home/u')).toBe(HOME_BLOCK);
  });

  it.each([
    ['~+ is the current directory', 'rm -rf ~+/build'],
    ['~- is the previous directory', 'rm -rf ~-/build'],
    ['env -C into a project', 'env -C ~/node9/app rm -rf dist'],
    ['a nested cache', 'rm -rf ~/.npm/_npx'],
  ])('%s: %s', async (_name, command) => {
    expect(await rule(command)).not.toBe(HOME_BLOCK);
  });

  it('a deep cwd without .. does not take the second reading', async () => {
    expect(await rule('rm -rf *', '/home/u/a/b')).not.toBe(HOME_BLOCK);
  });
});
