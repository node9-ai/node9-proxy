// Every hook on the machine reads, extends and rewrites ~/.node9/loop-state.json.
// Without a lock, two hooks finishing at the same instant each wrote back what
// they had read, and one call's record was gone: a missing repeat hides a loop,
// a missing new call leaves another agent's count one step closer to a block.
//
// Real processes, because the failure only exists between processes. Four
// writers start on the same clock tick and record 60 distinct calls each; every
// one of the 240 must be in the file afterwards. On the code before the lock
// this loses records on every run (measured three times: the first writer kept
// 11, 25 and 36 of its 60).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

let home: string;

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-loop-concurrency-'));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
});
afterEach(() => {
  try {
    fs.rmSync(home, { recursive: true, force: true });
  } catch {
    /* best effort */
  }
});

const WRITERS = 4;
const CALLS = 60;

function runWriter(id: number, startAt: number): Promise<number | null> {
  const driver = path.join(home, `driver-${id}.ts`);
  fs.writeFileSync(
    driver,
    `import { recordAndCheck } from ${JSON.stringify(path.resolve('src/loop-detector.ts'))};
     while (Date.now() < ${startAt}) { /* every writer starts on the same tick */ }
     // recordAndCheck answers count 0 only when it failed open (a read or
     // write threw): say how many in the exit code, so a lost record names
     // its path in the failure.
     let failedOpen = 0;
     for (let i = 0; i < ${CALLS}; i++) {
       const r = recordAndCheck('Bash', { command: 'writer ${id} call ' + i }, 5, 600_000, 'session-${id}');
       if (r.count === 0) failedOpen++;
     }
     process.exitCode = failedOpen === 0 ? 0 : 100 + Math.min(failedOpen, 100);
    `
  );
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [require.resolve('tsx/cli'), driver], {
      env: { ...process.env, HOME: home, USERPROFILE: home },
      stdio: 'ignore',
    });
    child.on('exit', (code) => resolve(code));
    child.on('error', () => resolve(null));
  });
}

describe('loop-state.json under concurrent hooks', () => {
  it('keeps every record when four processes write at once', async () => {
    // Late enough for every tsx child to be loaded and waiting.
    const startAt = Date.now() + 6000;
    const codes = await Promise.all(
      Array.from({ length: WRITERS }, (_, id) => runWriter(id, startAt))
    );
    // 0 = every call recorded; 100 + n = n calls failed open (a write threw).
    expect(codes).toEqual(Array(WRITERS).fill(0));

    const stateFile = path.join(home, '.node9', 'loop-state.json');
    const records = JSON.parse(fs.readFileSync(stateFile, 'utf-8')) as Array<{ s?: string }>;
    for (let id = 0; id < WRITERS; id++) {
      expect(records.filter((r) => r.s === `session-${id}`)).toHaveLength(CALLS);
    }
    expect(records).toHaveLength(WRITERS * CALLS);
    // Nothing left behind: no lock, no temp file.
    expect(fs.readdirSync(path.join(home, '.node9'))).toEqual(['loop-state.json']);
  }, 60_000);
});
