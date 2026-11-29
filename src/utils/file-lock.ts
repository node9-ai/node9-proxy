import fs from 'fs';
import path from 'path';

export interface FileLockOptions {
  /** How long to wait for another process to release the lock. */
  waitMs: number;
  /** A lock older than this belongs to a process that died; it is taken over. */
  staleMs: number;
  /** Pause between attempts. */
  pollMs?: number;
  /**
   * When the lock cannot be taken in time: `throw` (a writer that must not run
   * unserialised) or `run` (a hot path that would rather race than wait).
   */
  whenBusy: 'throw' | 'run';
}

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Windows answers EPERM (or EACCES, EBUSY) for a lock that is only briefly
 * out of reach: a deleted file stays "delete pending" while any process
 * still has a handle on it (another waiter's stat, the virus scanner), and
 * creating or removing that name fails until the last handle closes. On
 * POSIX the same codes mean a real permission problem, which waiting does
 * not fix.
 */
export function isTransientWindowsLockError(err: unknown): boolean {
  if (process.platform !== 'win32') return false;
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return code === 'EPERM' || code === 'EACCES' || code === 'EBUSY';
}

/** How long the release keeps retrying a lock Windows will not delete yet. */
const RELEASE_RETRY_MS = 250;

/**
 * Run `fn` holding `<file>.lock` (O_EXCL), so a read-modify-write of `file`
 * is serialised across processes. The lock is a file because the writers are
 * separate short-lived processes (hooks, CLI commands) with nothing else in
 * common.
 */
export function withFileLock<T>(filePath: string, fn: () => T, options: FileLockOptions): T {
  const lockPath = `${filePath}.lock`;
  const deadline = Date.now() + options.waitMs;
  // Not taken: run without it, or refuse. Every way out of the loop below
  // goes through here or holds the lock, so the wait is bounded by `waitMs`.
  const notTaken = (err: unknown): boolean => {
    if (options.whenBusy === 'run') return false;
    throw err;
  };
  try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
  } catch {
    /* the open below reports it */
  }
  let held = false;
  for (;;) {
    try {
      fs.closeSync(fs.openSync(lockPath, 'wx'));
      held = true;
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'EEXIST' && !isTransientWindowsLockError(err)) {
        held = notTaken(err);
        break;
      }
      // A lock being released (Windows: still delete pending) is a lock
      // somebody holds: wait for it. Running without it here let two
      // processes into the section at once on Windows (2 of 60 records lost).
      let stale = false;
      try {
        stale = Date.now() - fs.statSync(lockPath).mtimeMs > options.staleMs;
      } catch {
        /* the holder released it between our two calls: try again */
      }
      if (stale) {
        try {
          fs.unlinkSync(lockPath);
          continue;
        } catch {
          /* another waiter took it over first */
        }
      }
      if (Date.now() > deadline) {
        held = notTaken(new Error(`${filePath} is locked by another node9 process; try again.`));
        break;
      }
      sleepSync(options.pollMs ?? 20);
    }
  }
  try {
    return fn();
  } finally {
    if (held) releaseLock(lockPath);
  }
}

/**
 * Remove the lock. On Windows the delete can fail while another process has a
 * handle on the file; left in place, every other writer would wait for it to
 * go stale and then run without it. Retry for a short while instead.
 */
function releaseLock(lockPath: string): void {
  const deadline = Date.now() + RELEASE_RETRY_MS;
  for (;;) {
    try {
      fs.unlinkSync(lockPath);
      return;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
      if (!isTransientWindowsLockError(err) || Date.now() > deadline) return; // best effort
      sleepSync(2);
    }
  }
}
