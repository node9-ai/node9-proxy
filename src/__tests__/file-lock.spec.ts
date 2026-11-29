// withFileLock: the lock file that serialises a read-modify-write across
// node9's short-lived processes.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { withFileLock } from '../utils/file-lock';

let dir: string;
const file = () => path.join(dir, 'state.json');
const lock = () => `${file()}.lock`;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-file-lock-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('withFileLock', () => {
  it('holds the lock while the function runs and releases it after', () => {
    const seen = withFileLock(file(), () => fs.existsSync(lock()), {
      waitMs: 100,
      staleMs: 1000,
      whenBusy: 'throw',
    });
    expect(seen).toBe(true);
    expect(fs.existsSync(lock())).toBe(false);
  });

  it('releases the lock when the function throws', () => {
    expect(() =>
      withFileLock(
        file(),
        () => {
          throw new Error('boom');
        },
        { waitMs: 100, staleMs: 1000, whenBusy: 'throw' }
      )
    ).toThrow('boom');
    expect(fs.existsSync(lock())).toBe(false);
  });

  it('creates the directory of a file that does not exist yet', () => {
    const nested = path.join(dir, 'a', 'b', 'state.json');
    expect(
      withFileLock(nested, () => 'ran', { waitMs: 100, staleMs: 1000, whenBusy: 'throw' })
    ).toBe('ran');
  });

  it("whenBusy 'throw': refuses after the wait and leaves the holder's lock", () => {
    fs.writeFileSync(lock(), '');
    const started = Date.now();
    expect(() =>
      withFileLock(file(), () => 'ran', {
        waitMs: 60,
        staleMs: 60_000,
        pollMs: 5,
        whenBusy: 'throw',
      })
    ).toThrow(/locked by another node9 process/);
    expect(Date.now() - started).toBeLessThan(2000);
    expect(fs.existsSync(lock())).toBe(true);
  });

  it("whenBusy 'run': runs without the lock after the wait and leaves the holder's lock", () => {
    fs.writeFileSync(lock(), '');
    const started = Date.now();
    expect(
      withFileLock(file(), () => 'ran', { waitMs: 60, staleMs: 60_000, pollMs: 5, whenBusy: 'run' })
    ).toBe('ran');
    expect(Date.now() - started).toBeGreaterThanOrEqual(50);
    expect(Date.now() - started).toBeLessThan(2000);
    // Not ours: releasing it would let a third process in beside the holder.
    expect(fs.existsSync(lock())).toBe(true);
  });

  it('takes over a lock left by a process that died', () => {
    fs.writeFileSync(lock(), '');
    const old = new Date(Date.now() - 10_000);
    fs.utimesSync(lock(), old, old);
    expect(
      withFileLock(file(), () => 'ran', { waitMs: 60, staleMs: 2000, pollMs: 5, whenBusy: 'throw' })
    ).toBe('ran');
    expect(fs.existsSync(lock())).toBe(false);
  });

  it("whenBusy 'run': a lock that cannot be created does not stop the function", () => {
    // The lock's directory is a file: the open fails with ENOTDIR, not EEXIST.
    const blocked = path.join(file(), 'state.json');
    fs.writeFileSync(file(), '');
    expect(withFileLock(blocked, () => 'ran', { waitMs: 60, staleMs: 1000, whenBusy: 'run' })).toBe(
      'ran'
    );
    expect(() =>
      withFileLock(blocked, () => 'ran', { waitMs: 60, staleMs: 1000, whenBusy: 'throw' })
    ).toThrow();
  });
});
