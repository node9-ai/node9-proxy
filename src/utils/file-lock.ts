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
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') {
        held = notTaken(err);
        break;
      }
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
    if (held) {
      try {
        fs.unlinkSync(lockPath);
      } catch {
        /* best effort */
      }
    }
  }
}
