// What a forced git removal would delete (node9Firewall#536).
//
// `git worktree remove --force <path>` and `git branch -D <name>` are
// destructive git operations in general and lose nothing in the common case:
// the worktree is clean, the branch's commits live on elsewhere (merged, or
// rebased and pushed under new ids). The command line cannot tell, so the
// engine marks the finding as waiting on the disk (GitFinding.
// ifWorktreeHasWork, ifBranchHolds) and this module answers, by asking git.
//
// This is the one place the hook runs a git process. It runs only for those
// two command shapes, reads and never writes, and every doubt (a path that is
// not what it should be, a lock, an error, a timeout) answers 'unknown', which
// leaves the finding standing.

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

/** Variables that send git to another repository than the directory it runs in. */
const GIT_REDIRECT_ENV = ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_NAMESPACE'];

/** A plain local branch name, as the engine passes it. Checked again here. */
const REF_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$/;

/**
 * What `git branch -D <branches>` would lose in the repository at `cwd` after
 * entering `dirs` in order:
 *
 *  - 'clean': for every branch, another ref (a branch not being deleted, a
 *    remote-tracking branch, a tag) contains its tip, or `git cherry` against
 *    its upstream (the current branch when it has none) lists no commit
 *    without an equivalent there: the rebase-and-push case.
 *  - 'work': a branch has commits of its own.
 *  - 'unknown': anything else, a branch that does not exist included (a
 *    wrong directory must never read as "nothing to lose"). Never throws.
 *
 * `alsoDeleted`: the branches every forced delete of the same command names;
 * like `branches` themselves, none of them counts as holding a commit.
 */
export function branchState(
  branches: string[],
  dirs: string[],
  cwd: string,
  alsoDeleted: string[] = []
): WorktreeState {
  try {
    if (forecastRun()) return 'unknown';
    // The command's git will follow these; this read strips them, so the two
    // would look at different repositories.
    if (GIT_REDIRECT_ENV.some((k) => process.env[k])) return 'unknown';
    if (!path.isAbsolute(cwd) || branches.length === 0) return 'unknown';
    if (branches.some((b) => !REF_NAME_RE.test(b) || b.includes('..'))) return 'unknown';
    let top = cwd;
    for (const d of dirs) {
      if (d === '' || d.includes('\0')) return 'unknown';
      const expanded = d === '~' || d.startsWith('~/') ? path.join(os.homedir(), d.slice(1)) : d;
      // A relative `cd` consults CDPATH: where it lands is not known here.
      if (!path.isAbsolute(expanded) && process.env.CDPATH) return 'unknown';
      top = path.resolve(top, expanded);
    }
    if (!fs.statSync(top).isDirectory()) return 'unknown';

    const deadline = Date.now() + GIT_BUDGET_MS;
    // Nothing this command deletes counts as holding anything.
    const doomed = new Set([...branches, ...alsoDeleted].map((b) => `refs/heads/${b}`));
    let state: WorktreeState = 'clean';
    for (const branch of branches) {
      const one = oneBranchState(top, `refs/heads/${branch}`, doomed, deadline);
      if (one === 'unknown') return 'unknown';
      if (one === 'work') state = 'work';
    }
    return state;
  } catch {
    return 'unknown';
  }
}

function oneBranchState(
  top: string,
  ref: string,
  doomed: ReadonlySet<string>,
  deadline: number
): WorktreeState {
  const tip = gitRead(top, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], deadline);
  const sha = tip.stdout.trim();
  if (tip.status !== 0 || !/^[0-9a-f]{40,64}$/.test(sha)) return 'unknown';

  // Held by a ref that stays: its commits are all still reachable.
  const holders = gitRead(
    top,
    ['for-each-ref', '--format=%(refname)', '--contains', sha],
    deadline
  );
  const held = holders.stdout
    .split('\n')
    .some((r) => r !== '' && !doomed.has(r) && r !== 'refs/stash' && !r.startsWith('refs/bisect/'));
  if (held) return 'clean';
  if (holders.status !== 0) return 'unknown';

  // Not held: rebased and pushed? Compare with the branch's upstream, or with
  // the branch the repository is on. Never with a detached HEAD, whose
  // commits nothing keeps, nor with a branch this same call deletes.
  const upstream = gitRead(
    top,
    ['rev-parse', '--symbolic-full-name', '--verify', '--quiet', `${ref}@{upstream}`],
    deadline
  );
  let base = upstream.status === 0 ? upstream.stdout.trim() : '';
  if (!base.startsWith('refs/')) {
    const head = gitRead(top, ['symbolic-ref', '-q', 'HEAD'], deadline);
    if (head.status !== 0) return 'unknown';
    base = head.stdout.trim();
  }
  if (!base.startsWith('refs/') || doomed.has(base)) return 'unknown';
  // `git cherry` leaves merge commits out, and a merge can carry changes of
  // its own (a conflict resolved by hand): with one on the branch there is
  // no telling by patch, so the finding stands.
  const merges = gitRead(top, ['rev-list', '--count', '--merges', `${base}..${ref}`], deadline);
  if (merges.status !== 0 || merges.stdout.trim() !== '0') return 'unknown';
  const cherry = gitRead(top, ['cherry', base, ref], deadline);
  const own = cherry.stdout.split('\n').some((l) => l.startsWith('+ '));
  if (own) return 'work';
  return cherry.status === 0 ? 'clean' : 'unknown';
}
