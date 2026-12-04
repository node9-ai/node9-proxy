// What a forced `git worktree remove` would delete (node9Firewall#536).
//
// `git worktree remove --force <path>` is a destructive git operation in
// general and a no-op of the flag in the common case: the worktree is clean,
// and git would remove it without `--force` too. The command line cannot tell
// the two apart, so the engine marks the finding as waiting on the disk
// (GitFinding.ifWorktreeHasWork) and this module answers, by asking git the
// question git itself asks before a plain removal.
//
// This is the one place the hook runs a git process. It runs only for that
// one command shape, reads and never writes, and every doubt (a path that is
// not a linked worktree, a lock, submodules, an error, a timeout) answers
// 'unknown', which leaves the finding standing.

import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { readSmallFile } from '../utils/read-small-file';
import { forecastRun } from '../auth/forecast-context';

export type WorktreeState = 'clean' | 'work' | 'unknown';

/**
 * All the git reads of one answer, together. A healthy read takes 10 to
 * 30 ms and an answer needs up to three; past this budget it is 'unknown'.
 * One budget, not one per read: a long-lived host (the gateway) waits on
 * this call.
 */
const GIT_BUDGET_MS = 1500;
/** Output past this is not needed to know the tree holds work. */
const GIT_MAX_OUTPUT = 256 * 1024;

/**
 * The repository's own config is read by git. These switch off the two
 * settings that run a program on a read (`core.fsmonitor` on `status`, any
 * hook). What is left (a clean filter on a changed file) is what the judged
 * command, a git command in the same repository, runs anyway.
 */
const GIT_READ_ONLY = ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null'];

/** The hook's environment without the variables that point git elsewhere. */
function gitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!k.toUpperCase().startsWith('GIT_')) env[k] = v;
  }
  env.GIT_OPTIONAL_LOCKS = '0';
  env.GIT_TERMINAL_PROMPT = '0';
  env.LC_ALL = 'C';
  return env;
}

interface GitRead {
  /** The exit code, or null when git did not run to an exit (missing, timed out, too much output). */
  status: number | null;
  stdout: string;
}

function gitRead(worktree: string, args: string[], deadline: number): GitRead {
  const left = deadline - Date.now();
  if (left <= 0) return { status: null, stdout: '' };
  const r = spawnSync('git', [...GIT_READ_ONLY, '-C', worktree, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
    env: gitEnv(),
    timeout: left,
    maxBuffer: GIT_MAX_OUTPUT,
    windowsHide: true,
  });
  return {
    status: r.error ? null : r.status,
    stdout: typeof r.stdout === 'string' ? r.stdout : '',
  };
}

/**
 * The state of the linked worktree at `worktree` (absolute, or under `~/`):
 *
 *  - 'clean': `git status --porcelain --ignore-submodules=none` prints
 *    nothing (the test git makes before a removal without `--force`; here
 *    untracked files are always listed), and HEAD is a branch, or a commit
 *    some ref still holds. Files the project ignores are not work.
 *  - 'work': changed or untracked files, or a detached HEAD on a commit no
 *    ref holds (it would be left to the garbage collector).
 *  - 'unknown': anything else. Never throws.
 */
export function worktreeState(worktree: string): WorktreeState {
  try {
    // A forecast replays a session and must not read the machine's state.
    if (forecastRun()) return 'unknown';
    const expanded =
      worktree === '~' || worktree.startsWith('~/')
        ? path.join(os.homedir(), worktree.slice(1))
        : worktree;
    if (!path.isAbsolute(expanded) || expanded.includes('\0')) return 'unknown';
    const top = path.resolve(expanded);

    // A linked worktree's top holds a `.git` FILE that names its admin
    // directory. A `.git` directory is a main work tree (git refuses to
    // remove it), a symlink or anything else is not judged here.
    const dotGit = path.join(top, '.git');
    if (!fs.lstatSync(dotGit).isFile()) return 'unknown';
    const pointer = /^gitdir: (.+?)\r?\n?$/.exec(readSmallFile(dotGit, 4096) ?? '');
    if (!pointer) return 'unknown';
    const adminDir = path.resolve(top, pointer[1]);
    // Locked by a person (`git worktree lock`): not for an agent to settle.
    if (fs.existsSync(path.join(adminDir, 'locked'))) return 'unknown';
    // git refuses a plain removal of a worktree with submodules.
    if (fs.existsSync(path.join(top, '.gitmodules'))) return 'unknown';

    // git's own test before a plain removal, with untracked files always
    // listed: a `status.showUntrackedFiles=no` in the user's config hides
    // them from git's test, and they are work all the same.
    const deadline = Date.now() + GIT_BUDGET_MS;
    const status = gitRead(
      top,
      ['status', '--porcelain', '--ignore-submodules=none', '--untracked-files=normal'],
      deadline
    );
    if (status.stdout.trim() !== '') return 'work';
    if (status.status !== 0) return 'unknown';

    // On a branch the commits stay under it when the tree goes.
    const head = gitRead(top, ['symbolic-ref', '-q', 'HEAD'], deadline);
    if (head.status === 0) return 'clean';
    if (head.status !== 1) return 'unknown';
    // Detached: the commit must be held by a ref, or the removal orphans it.
    const held = gitRead(top, ['for-each-ref', '--count=1', '--contains', 'HEAD'], deadline);
    if (held.status !== 0) return 'unknown';
    return held.stdout.trim() !== '' ? 'clean' : 'work';
  } catch {
    return 'unknown';
  }
}
