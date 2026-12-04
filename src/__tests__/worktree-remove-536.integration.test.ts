/**
 * node9Firewall#536: `git worktree remove --force` of a clean worktree is not
 * asked about; one that holds work still is.
 *
 * Real git, a real repository with real linked worktrees, and the built hook
 * (`dist/cli.js check`): the reader in src/policy/worktree-state.ts runs a
 * git process, so nothing here is mocked. Requires `npm run build`.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { worktreeState, branchState } from '../policy/worktree-state';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
// The engine names a worktree to ask about only by a POSIX absolute path
// (`/...` or `~/...`), so on Windows the reader is never reached.
const describeUnix = process.platform === 'win32' ? describe.skip : describe;

let root: string;
let home: string;
let repo: string;
const wt = (name: string): string => path.join(root, name);

/** git for the fixture: no inherited GIT_* (a commit hook sets GIT_DIR), no user config. */
function git(cwd: string, ...args: string[]): string {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!k.toUpperCase().startsWith('GIT_')) env[k] = v;
  }
  env.HOME = home;
  env.USERPROFILE = home;
  env.GIT_CONFIG_NOSYSTEM = '1';
  const r = spawnSync(
    'git',
    [
      '-c',
      'user.name=node9 test',
      '-c',
      'user.email=test@example.test',
      '-c',
      'commit.gpgsign=false',
      '-c',
      'core.hooksPath=/dev/null',
      ...args,
    ],
    { cwd, env, encoding: 'utf8' }
  );
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(`git ${args.join(' ')} failed: ${r.stderr}`);
  return r.stdout;
}

function check(command: string): { status: number | null; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.NODE9_API_KEY;
  delete env.NODE9_API_URL;
  const r = spawnSync(
    process.execPath,
    [
      CLI,
      'check',
      JSON.stringify({
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command },
        cwd: repo,
      }),
    ],
    {
      encoding: 'utf8',
      timeout: 60000,
      cwd: repo,
      env: {
        ...env,
        NODE9_NO_AUTO_DAEMON: '1',
        NODE9_TESTING: '1',
        HOME: home,
        USERPROFILE: home,
        TMPDIR: path.join(root, 'tmp'),
      },
    }
  );
  expect(r.error).toBeUndefined();
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

beforeAll(() => {
  if (process.platform === 'win32') return;
  if (!fs.existsSync(CLI)) throw new Error('dist/cli.js is missing: run `npm run build` first');
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'node9-wt536-')));
  home = path.join(root, 'home');
  repo = path.join(root, 'repo');
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.mkdirSync(path.join(root, 'tmp'), { recursive: true });
  fs.mkdirSync(repo, { recursive: true });
  fs.writeFileSync(
    path.join(home, '.node9', 'config.json'),
    JSON.stringify({
      settings: {
        mode: 'standard',
        autoStartDaemon: false,
        approvers: { native: false, browser: false, cloud: false, terminal: false },
      },
    })
  );

  git(repo, 'init', '-q');
  git(repo, 'checkout', '-q', '-b', 'main');
  fs.writeFileSync(path.join(repo, 'a.txt'), 'one\n');
  fs.writeFileSync(path.join(repo, '.gitignore'), 'node_modules/\n');
  git(repo, 'add', '.');
  git(repo, 'commit', '-q', '-m', 'first');

  // Clean, on its own branch.
  git(repo, 'worktree', 'add', '-q', '-b', 'b-clean', wt('wt-clean'));
  // Clean except for what the project itself ignores.
  git(repo, 'worktree', 'add', '-q', '-b', 'b-ignored', wt('wt-ignored'));
  fs.mkdirSync(path.join(wt('wt-ignored'), 'node_modules'));
  fs.writeFileSync(path.join(wt('wt-ignored'), 'node_modules', 'x.js'), 'x\n');
  // A tracked file changed.
  git(repo, 'worktree', 'add', '-q', '-b', 'b-changed', wt('wt-changed'));
  fs.writeFileSync(path.join(wt('wt-changed'), 'a.txt'), 'edited by hand\n');
  // A new file nobody committed.
  git(repo, 'worktree', 'add', '-q', '-b', 'b-untracked', wt('wt-untracked'));
  fs.writeFileSync(path.join(wt('wt-untracked'), 'notes.txt'), 'notes\n');
  // Detached on a commit `main` holds.
  git(repo, 'worktree', 'add', '-q', '--detach', wt('wt-detached-held'));
  // Detached, with a commit of its own that no ref holds.
  git(repo, 'worktree', 'add', '-q', '--detach', wt('wt-detached-own'));
  fs.writeFileSync(path.join(wt('wt-detached-own'), 'b.txt'), 'work\n');
  git(wt('wt-detached-own'), 'add', '.');
  git(wt('wt-detached-own'), 'commit', '-q', '-m', 'only here');
  // Clean, and locked by a person.
  git(repo, 'worktree', 'add', '-q', '-b', 'b-locked', wt('wt-locked'));
  git(repo, 'worktree', 'lock', wt('wt-locked'));

  // Stage 2: branches, and a remote to hold what was pushed.
  const remote = path.join(root, 'remote.git');
  git(root, 'init', '-q', '--bare', remote);
  git(repo, 'remote', 'add', 'origin', remote);
  git(repo, 'push', '-q', 'origin', 'main');
  const commitOn = (branch: string, file: string): void => {
    git(repo, 'checkout', '-q', '-b', branch, 'main');
    fs.writeFileSync(path.join(repo, file), `${branch}\n`);
    git(repo, 'add', file);
    git(repo, 'commit', '-q', '-m', `work on ${branch}`);
    git(repo, 'checkout', '-q', 'main');
  };
  // At main's own commit: merged in every sense.
  git(repo, 'branch', 'b-merged');
  // A commit of its own, pushed: the remote-tracking branch holds it.
  commitOn('b-pushed', 'pushed.txt');
  git(repo, 'push', '-q', 'origin', 'b-pushed');
  // Commits of their own that nothing else has.
  commitOn('b-own', 'own.txt');
  commitOn('b-twin1', 'twin.txt');
  git(repo, 'branch', 'b-twin2', 'b-twin1');
  // Rebased: main moves on, then takes the branch's change under a new id.
  commitOn('b-rebased', 'rebased.txt');
  commitOn('b-upstream', 'upstream.txt');
  fs.writeFileSync(path.join(repo, 'main2.txt'), 'main moves on\n');
  git(repo, 'add', 'main2.txt');
  git(repo, 'commit', '-q', '-m', 'main moves on');
  git(repo, 'cherry-pick', 'b-rebased');
  git(repo, 'cherry-pick', 'b-upstream');
  git(repo, 'push', '-q', 'origin', 'main');
  // Its change is on main under a new id, but it also carries a merge
  // commit, which `git cherry` does not list.
  commitOn('b-side', 'side.txt');
  commitOn('b-merge-base', 'merge-base.txt');
  git(repo, 'checkout', '-q', '-b', 'b-with-merge', 'b-merge-base');
  git(repo, 'merge', '-q', '--no-ff', '-m', 'merge side', 'b-side');
  git(repo, 'checkout', '-q', 'main');
  git(repo, 'cherry-pick', 'b-side');
  git(repo, 'cherry-pick', 'b-merge-base');
  // Its upstream is origin/main, and the repository may be on any branch.
  git(repo, 'branch', '-q', '--set-upstream-to=origin/main', 'b-upstream');
}, 120000);

afterAll(() => {
  if (!root) return;
  try {
    fs.rmSync(root, { recursive: true, force: true });
  } catch {
    // a leaked temp dir must not fail the suite
  }
});

describeUnix('worktreeState: what a forced removal would delete', () => {
  it.each([
    ['wt-clean', 'clean'],
    ['wt-ignored', 'clean'],
    ['wt-detached-held', 'clean'],
    ['wt-changed', 'work'],
    ['wt-untracked', 'work'],
    ['wt-detached-own', 'work'],
    ['wt-locked', 'unknown'],
    ['no-such-dir', 'unknown'],
  ])('%s is %s', (name, state) => {
    expect(worktreeState(wt(name))).toBe(state);
  });

  it('the main work tree, a plain folder and a relative path are never judged', () => {
    expect(worktreeState(repo)).toBe('unknown');
    expect(worktreeState(home)).toBe('unknown');
    expect(worktreeState('wt-clean')).toBe('unknown');
  });

  it('agrees with git: a plain removal succeeds exactly where the state is clean', () => {
    // `--dry-run` does not exist for worktree remove, so ask on copies.
    for (const [name, removable] of [
      ['probe-clean', true],
      ['probe-changed', false],
    ] as const) {
      git(repo, 'worktree', 'add', '-q', '-b', `b-${name}`, wt(name));
      if (!removable) fs.writeFileSync(path.join(wt(name), 'a.txt'), 'changed\n');
      const state = worktreeState(wt(name));
      // git itself, through the fixture's clean environment: under a commit
      // hook an inherited GIT_DIR would send this to the real repository.
      let removed = true;
      let why = '';
      try {
        git(repo, 'worktree', 'remove', wt(name));
      } catch (e) {
        removed = false;
        why = String(e);
      }
      expect(removed, `${name}: ${why}`).toBe(removable);
      expect(state).toBe(removable ? 'clean' : 'work');
    }
  });

  it('untracked files count even when the user config hides them from git status', () => {
    git(wt('wt-untracked'), 'config', 'status.showUntrackedFiles', 'no');
    try {
      expect(worktreeState(wt('wt-untracked'))).toBe('work');
    } finally {
      git(wt('wt-untracked'), 'config', '--unset', 'status.showUntrackedFiles');
    }
  });

  it('a GIT_DIR in the environment does not send the read elsewhere', () => {
    const before = process.env.GIT_DIR;
    process.env.GIT_DIR = path.join(wt('wt-changed'), '.git');
    try {
      expect(worktreeState(wt('wt-clean'))).toBe('clean');
    } finally {
      if (before === undefined) delete process.env.GIT_DIR;
      else process.env.GIT_DIR = before;
    }
  });
});

describeUnix('branchState: what a forced branch delete would lose', () => {
  it('the fixture is what it says: the rebased commit has a new id on main', () => {
    const own = git(repo, 'rev-list', '--count', 'main..b-rebased').trim();
    expect(own).toBe('1');
    expect(git(repo, 'cherry', 'main', 'b-rebased').trim().startsWith('- ')).toBe(true);
  });

  it.each([
    [['b-merged'], 'clean'],
    [['b-clean'], 'clean'], // checked out in a worktree, at a commit main has
    [['b-pushed'], 'clean'],
    [['b-rebased'], 'clean'],
    [['b-upstream'], 'clean'],
    [['b-merged', 'b-pushed', 'b-rebased'], 'clean'],
    [['b-own'], 'work'],
    [['b-merged', 'b-own'], 'work'],
    // each twin holds the other: one may go, both may not
    [['b-twin1'], 'clean'],
    [['b-twin1', 'b-twin2'], 'work'],
    // every plain commit has an equivalent, but a merge commit is its own
    [['b-with-merge'], 'unknown'],
    [['no-such-branch'], 'unknown'],
    [['b-merged', 'no-such-branch'], 'unknown'],
  ] as const)('%j is %s', (branches, state) => {
    expect(branchState([...branches], [], repo)).toBe(state);
  });

  it('a branch deleted elsewhere in the same command holds nothing', () => {
    expect(branchState(['b-twin1'], [], repo)).toBe('clean');
    expect(branchState(['b-twin1'], [], repo, ['b-twin1', 'b-twin2'])).toBe('work');
    expect(branchState(['b-twin2'], [], repo, ['b-twin1', 'b-twin2'])).toBe('work');
  });

  it('follows the directories the command entered', () => {
    expect(branchState(['b-own'], [repo], home)).toBe('work');
    expect(branchState(['b-rebased'], ['repo'], root)).toBe('clean');
    expect(branchState(['b-rebased'], ['repo', '.'], root)).toBe('clean');
    // not a repository, a missing directory, a relative working directory
    expect(branchState(['b-rebased'], [], home)).toBe('unknown');
    expect(branchState(['b-rebased'], ['no-such-dir'], root)).toBe('unknown');
    expect(branchState(['b-rebased'], [], 'repo')).toBe('unknown');
  });

  it('never compares with a detached HEAD', () => {
    // In this worktree HEAD is detached: a rebased branch has no base to be
    // compared with, while a held one is still held.
    expect(branchState(['b-rebased'], [], wt('wt-detached-held'))).toBe('unknown');
    expect(branchState(['b-pushed'], [], wt('wt-detached-held'))).toBe('clean');
  });

  it('a name that is not a plain branch name is never read', () => {
    for (const name of ['-D', 'a..b', 'x y', '', 'refs/heads/*', '--all'])
      expect(branchState([name], [], repo)).toBe('unknown');
    expect(branchState([], [], repo)).toBe('unknown');
  });

  it('answers unknown when the environment points git elsewhere', () => {
    const before = process.env.GIT_DIR;
    process.env.GIT_DIR = path.join(repo, '.git');
    try {
      expect(branchState(['b-merged'], [], repo)).toBe('unknown');
    } finally {
      if (before === undefined) delete process.env.GIT_DIR;
      else process.env.GIT_DIR = before;
    }
  });
});

describeUnix('node9 check: git branch -D (the built hook)', () => {
  const decision = (out: string): { decision: string; reason: string } | null => {
    if (out.trim() === '') return null;
    const parsed = JSON.parse(out.trim());
    return {
      decision: parsed.hookSpecificOutput.permissionDecision,
      reason: parsed.hookSpecificOutput.permissionDecisionReason,
    };
  };

  it('the real cleanup line: a clean worktree and its merged branch, no question', () => {
    const r = check(
      `cd ${repo} && git worktree remove --force ${wt('wt-clean')} && git branch -D b-clean | tail -1`
    );
    expect(r.status).toBe(0);
    expect(r.stdout).toBe('');
  });

  it('a branch rebased onto main under new ids is deleted without a question', () => {
    const r = check('git branch -D b-rebased');
    expect(r.status).toBe(0);
    expect(r.stdout).toBe('');
    const pushed = check(`git -C ${repo} branch -D b-pushed -q`);
    expect(pushed.status).toBe(0);
    expect(pushed.stdout).toBe('');
  });

  it('a branch with commits of its own is asked about, and the reason says so', () => {
    const r = check('git branch -D b-own');
    expect(r.status).toBe(0);
    const d = decision(r.stdout);
    expect(d?.decision).toBe('ask');
    expect(d?.reason).toContain('commits no other branch, tag or remote holds');
  });

  it('two branches that only hold each other are asked about, in one call or two', () => {
    for (const cmd of [
      'git branch -D b-twin1 b-twin2',
      'git branch -D b-twin1 && git branch -D b-twin2',
    ]) {
      const r = check(cmd);
      expect(r.status, cmd).toBe(0);
      expect(decision(r.stdout)?.decision, cmd).toBe('ask');
    }
    // one of them alone is held by the other
    expect(check('git branch -D b-twin1').stdout).toBe('');
  });

  it('a commit made first, a missing branch, another repository: asked about as before', () => {
    for (const cmd of [
      'git commit --allow-empty -m x && git branch -D b-merged',
      'git branch -D no-such-branch',
      `git --git-dir=${path.join(repo, '.git')} branch -D b-merged`,
      `cd ${home} && git branch -D b-merged`,
    ]) {
      const r = check(cmd);
      expect(r.status, cmd).toBe(0);
      const d = decision(r.stdout);
      expect(d?.decision, cmd).toBe('ask');
      expect(d?.reason, cmd).toContain('destructive git operation');
    }
  });

  it('no branch was deleted by the checks', () => {
    const left = git(repo, 'branch', '--format=%(refname:short)');
    for (const name of ['b-clean', 'b-rebased', 'b-pushed', 'b-own', 'b-twin1', 'b-twin2'])
      expect(left, name).toContain(name);
  });
});

describeUnix('node9 check: git worktree remove --force (the built hook)', () => {
  const asks = (out: string): { decision: string; reason: string } => {
    const parsed = JSON.parse(out.trim());
    return {
      decision: parsed.hookSpecificOutput.permissionDecision,
      reason: parsed.hookSpecificOutput.permissionDecisionReason,
    };
  };

  it('a clean worktree is removed without a question', () => {
    const r = check(`git worktree remove --force ${wt('wt-clean')}`);
    expect(r.status).toBe(0);
    expect(r.stdout).toBe('');
  });

  it('the real shape: cd, several clean trees, a listing', () => {
    const r = check(
      `cd ${repo} && git worktree remove --force ${wt('wt-clean')} && git worktree remove --force ${wt('wt-ignored')} && git worktree list`
    );
    expect(r.status).toBe(0);
    expect(r.stdout).toBe('');
  });

  it('a worktree with a changed file is asked about, and the reason says what goes', () => {
    const r = check(`git worktree remove --force ${wt('wt-changed')}`);
    expect(r.status).toBe(0);
    const a = asks(r.stdout);
    expect(a.decision).toBe('ask');
    expect(a.reason).toContain('holds changes, untracked files or commits no branch keeps');
  });

  it('one tree with work among clean ones is still asked about', () => {
    const r = check(
      `git worktree remove --force ${wt('wt-clean')} && git worktree remove --force ${wt('wt-untracked')}`
    );
    expect(r.status).toBe(0);
    expect(asks(r.stdout).decision).toBe('ask');
  });

  it('a commit no branch holds is work', () => {
    const r = check(`git worktree remove --force ${wt('wt-detached-own')}`);
    expect(r.status).toBe(0);
    expect(asks(r.stdout).decision).toBe('ask');
  });

  it('a path the hook cannot place, and a locked tree, are asked about as before', () => {
    for (const cmd of [
      'git worktree remove --force ../wt-clean',
      `git worktree remove --force ${wt('wt-locked')}`,
      `mv ${path.join(home, 'x')} ${wt('wt-clean')}/ ; git worktree remove --force ${wt('wt-clean')}`,
    ]) {
      const r = check(cmd);
      expect(r.status, cmd).toBe(0);
      const a = asks(r.stdout);
      expect(a.decision, cmd).toBe('ask');
      expect(a.reason, cmd).toContain('destructive git operation');
      expect(a.reason, cmd).not.toContain('holds changes');
    }
  });

  it('nothing was removed or changed by the checks', () => {
    for (const name of ['wt-clean', 'wt-ignored', 'wt-changed', 'wt-untracked', 'wt-locked']) {
      expect(fs.existsSync(path.join(wt(name), '.git')), name).toBe(true);
    }
    expect(fs.readFileSync(path.join(wt('wt-changed'), 'a.txt'), 'utf8')).toBe('edited by hand\n');
  });
});
