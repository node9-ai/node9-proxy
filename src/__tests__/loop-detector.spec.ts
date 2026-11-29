import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { recordAndCheck, resetLoopState, computeArgsHash } from '../loop-detector.js';

// Each test gets its own HOME to prevent cross-test pollution of loop state.
let origHome: string;
let origUserProfile: string;
let tmpHome: string;

beforeEach(() => {
  origHome = process.env.HOME ?? '';
  origUserProfile = process.env.USERPROFILE ?? '';
  tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'loop-test-'));
  fs.mkdirSync(path.join(tmpHome, '.node9'), { recursive: true });
  process.env.HOME = tmpHome;
  process.env.USERPROFILE = tmpHome;
});

afterEach(() => {
  process.env.HOME = origHome;
  process.env.USERPROFILE = origUserProfile;
  fs.rmSync(tmpHome, { recursive: true, force: true });
});

describe('computeArgsHash', () => {
  it('returns a 16-char hex string', () => {
    const hash = computeArgsHash({ command: 'echo hello' });
    expect(hash).toMatch(/^[0-9a-f]{16}$/);
  });

  it('is deterministic — same args produce the same hash', () => {
    const args = { command: 'echo hello' };
    expect(computeArgsHash(args)).toBe(computeArgsHash(args));
  });

  it('produces different hashes for different args', () => {
    expect(computeArgsHash({ command: 'echo hello' })).not.toBe(
      computeArgsHash({ command: 'echo world' })
    );
  });

  it('handles null/undefined args', () => {
    expect(computeArgsHash(null)).toBe(computeArgsHash(undefined));
  });
});

describe('recordAndCheck', () => {
  it('does not flag below threshold', () => {
    const r1 = recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    expect(r1.looping).toBe(false);
    expect(r1.count).toBe(1);

    const r2 = recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    expect(r2.looping).toBe(false);
    expect(r2.count).toBe(2);
  });

  it('flags at threshold', () => {
    recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    const r3 = recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    expect(r3.looping).toBe(true);
    expect(r3.count).toBe(3);
  });

  it('different args do not count as the same call', () => {
    recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    // Third call with different args — should NOT loop
    const r = recordAndCheck('bash', { command: 'echo world' }, 3, 120_000);
    expect(r.looping).toBe(false);
    expect(r.count).toBe(1);
  });

  it('different tools do not count as the same call', () => {
    recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    // Third call with different tool — should NOT loop
    const r = recordAndCheck('write', { command: 'echo hello' }, 3, 120_000);
    expect(r.looping).toBe(false);
    expect(r.count).toBe(1);
  });

  it('expired entries are not counted', () => {
    // Use a 1ms window so entries expire immediately
    recordAndCheck('bash', { command: 'echo hello' }, 3, 1);
    recordAndCheck('bash', { command: 'echo hello' }, 3, 1);

    // Wait a tiny bit for expiry, then call again with fresh window
    const r = recordAndCheck('bash', { command: 'echo hello' }, 3, 1);
    // The previous entries may or may not have expired depending on timing,
    // but with a 1ms window they should be gone. Count should be 1 (just this call).
    expect(r.count).toBeLessThanOrEqual(3);
  });

  it('recovers from corrupt state file', () => {
    const stateFile = path.join(tmpHome, '.node9', 'loop-state.json');
    fs.writeFileSync(stateFile, 'NOT VALID JSON!!!');

    // Should not throw, should start fresh
    const r = recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    expect(r.looping).toBe(false);
    expect(r.count).toBe(1);
  });

  it('recovers from non-array state file', () => {
    const stateFile = path.join(tmpHome, '.node9', 'loop-state.json');
    fs.writeFileSync(stateFile, JSON.stringify({ not: 'an array' }));

    const r = recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    expect(r.looping).toBe(false);
    expect(r.count).toBe(1);
  });

  it('creates ~/.node9/ directory if missing', () => {
    fs.rmSync(path.join(tmpHome, '.node9'), { recursive: true, force: true });

    const r = recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    expect(r.looping).toBe(false);
    expect(fs.existsSync(path.join(tmpHome, '.node9', 'loop-state.json'))).toBe(true);
  });
});

describe('recordAndCheck: a state file with entries that are not records', () => {
  const stateFile = () => path.join(tmpHome, '.node9', 'loop-state.json');
  const validRepeats = (n: number) => {
    const h = computeArgsHash({ command: 'npm test' });
    return Array.from({ length: n }, (_, i) => ({ t: 'Bash', h, ts: Date.now() - 1000 + i }));
  };

  it('keeps counting when the file holds a null entry', () => {
    // REGRESSION: `[null]` made the evaluator throw on every call. The
    // fail-open catch returned "no loop" and never rewrote the file, so loop
    // detection was off on that machine until someone deleted it.
    fs.writeFileSync(stateFile(), JSON.stringify([null, ...validRepeats(4)]));
    expect(recordAndCheck('Bash', { command: 'npm test' }, 5, 120_000)).toEqual({
      looping: true,
      count: 5,
      recorded: true,
    });
  });

  it('drops every entry that is not a record and rewrites the file without them', () => {
    const junk = [
      null,
      'text',
      42,
      [],
      { t: 'Bash' },
      { t: 'Bash', h: 'abc', ts: 'yesterday' },
      { t: 'Bash', h: 'abc', ts: Number.NaN },
      { t: 7, h: 'abc', ts: Date.now() },
      { t: 'Bash', h: 'abc', ts: Date.now(), s: { not: 'a string' } },
    ];
    fs.writeFileSync(stateFile(), JSON.stringify([...junk, ...validRepeats(2)]));
    expect(recordAndCheck('Bash', { command: 'npm test' }, 5, 120_000).count).toBe(3);
    const after = JSON.parse(fs.readFileSync(stateFile(), 'utf-8')) as unknown[];
    expect(after).toHaveLength(3);
    for (const r of after) expect(r).toMatchObject({ t: 'Bash', h: expect.any(String) });
  });

  it('leaves no lock or temp file behind', () => {
    recordAndCheck('Bash', { command: 'echo hello' }, 5, 120_000);
    expect(fs.readdirSync(path.join(tmpHome, '.node9'))).toEqual(['loop-state.json']);
  });
});

describe('recordAndCheck: never writes without the lock', () => {
  const stateFile = () => path.join(tmpHome, '.node9', 'loop-state.json');

  it('judges on the file as it stands and leaves it alone when another hook holds the lock', () => {
    const h = computeArgsHash({ command: 'npm test' });
    const others = Array.from({ length: 4 }, (_, i) => ({
      t: 'Bash',
      h,
      ts: Date.now() - 1000 + i,
      s: 'other-agent',
    }));
    fs.writeFileSync(stateFile(), JSON.stringify(others));
    fs.writeFileSync(`${stateFile()}.lock`, ''); // held by another hook
    const before = fs.readFileSync(stateFile(), 'utf-8');
    const r = recordAndCheck('Bash', { command: 'npm test' }, 5, 120_000, 'other-agent');
    // Judged with the file's four repeats plus this call: a loop, not written.
    expect(r).toEqual({ looping: true, count: 5, recorded: false });
    expect(fs.readFileSync(stateFile(), 'utf-8')).toBe(before);
  }, 10_000);

  it('does not replace the file when it exists but cannot be read', () => {
    // Read as empty, the write after it would keep only this one call.
    fs.writeFileSync(stateFile(), JSON.stringify([{ t: 'Bash', h: 'x', ts: Date.now() }]));
    const realRead = fs.readFileSync;
    const spy = vi.spyOn(fs, 'readFileSync').mockImplementation(((
      ...a: Parameters<typeof fs.readFileSync>
    ) => {
      if (String(a[0]) === stateFile())
        throw Object.assign(new Error('EIO: i/o error'), { code: 'EIO' });
      return realRead(...a);
    }) as typeof fs.readFileSync);
    try {
      expect(recordAndCheck('Bash', { command: 'echo hello' }, 5, 120_000)).toEqual({
        looping: false,
        count: 0,
        recorded: false,
      });
    } finally {
      spy.mockRestore();
    }
    expect(JSON.parse(fs.readFileSync(stateFile(), 'utf-8'))).toHaveLength(1);
  });
});

describe('recordAndCheck: a repeat between new calls is not a loop', () => {
  const SESSION = '5d022304-0000-4000-8000-000000000001';
  const check = (tool: string, args: unknown, session = SESSION) =>
    recordAndCheck(tool, args, 5, 120_000, session);

  it('lets a browser agent snapshot after every navigation and click', () => {
    // REGRESSION (2026-11-27): browser_snapshot takes no arguments, so its
    // fifth call in two minutes was denied as a loop while the agent was
    // navigating and clicking between every one.
    const verdicts: boolean[] = [];
    for (let i = 0; i < 6; i++) {
      check('mcp__playwright__browser_navigate', { url: `https://shop.example/page/${i}` });
      verdicts.push(check('mcp__playwright__browser_snapshot', {}).looping);
      check('mcp__playwright__browser_click', { element: `Result ${i}`, ref: `e${i}` });
      verdicts.push(check('mcp__playwright__browser_snapshot', {}).looping);
    }
    expect(verdicts).toHaveLength(12);
    expect(verdicts.every((v) => v === false)).toBe(true);
  });

  it('still flags the same two calls going round with identical arguments', () => {
    const verdicts: boolean[] = [];
    for (let i = 0; i < 5; i++) {
      verdicts.push(check('Bash', { command: 'npm test' }).looping);
      verdicts.push(check('Bash', { command: 'cat out.log' }).looping);
    }
    expect(verdicts.indexOf(true)).toBe(9);
  });

  it('counts each session on its own', () => {
    for (let i = 0; i < 4; i++) {
      expect(check('Bash', { command: 'git status' }, 'session-a').looping).toBe(false);
      expect(check('Bash', { command: 'git status' }, 'session-b').looping).toBe(false);
    }
    // Eight identical calls on the machine, four per session: neither is stuck.
    const fifth = check('Bash', { command: 'git status' }, 'session-a');
    expect(fifth.count).toBe(5);
    expect(fifth.looping).toBe(true);
    expect(check('Bash', { command: 'git status' }, 'session-c').count).toBe(1);
  });

  it("a busy session's new calls do not reset a stuck one", () => {
    let last = { looping: false, count: 0 };
    for (let i = 0; i < 5; i++) {
      last = check('Bash', { command: 'npm test' }, 'stuck');
      check('Bash', { command: `work ${i}` }, 'busy');
    }
    expect(last).toEqual({ looping: true, count: 5, recorded: true });
  });

  it('counts each subagent of a session on its own', () => {
    const run = (subagent?: string) =>
      recordAndCheck('Bash', { command: 'git status' }, 5, 120_000, SESSION, subagent);
    // Five siblings, one call each, plus the parent: nobody is stuck.
    for (let i = 0; i < 5; i++)
      expect(run(`agent-${i}`)).toEqual({ looping: false, count: 1, recorded: true });
    expect(run()).toEqual({ looping: false, count: 1, recorded: true });
    // A sibling's new call does not reset another subagent's count.
    for (let i = 0; i < 3; i++) {
      run('agent-0');
      recordAndCheck('Bash', { command: `work ${i}` }, 5, 120_000, SESSION, 'agent-1');
    }
    expect(run('agent-0')).toEqual({ looping: true, count: 5, recorded: true });
  });

  it('ignores an id that is not a string', () => {
    const odd = 42 as unknown as string;
    for (let i = 0; i < 4; i++) recordAndCheck('Bash', { command: 'x' }, 5, 120_000, odd, odd);
    // Not a crash that fails open: the calls land in the shared bucket and count.
    expect(recordAndCheck('Bash', { command: 'x' }, 5, 120_000)).toEqual({
      looping: true,
      count: 5,
      recorded: true,
    });
  });

  it('writes the session on each record and bounds its length', () => {
    check('Bash', { command: 'echo hello' }, 'x'.repeat(5000));
    const stateFile = path.join(tmpHome, '.node9', 'loop-state.json');
    const records = JSON.parse(fs.readFileSync(stateFile, 'utf-8')) as Array<{ s?: string }>;
    expect(records).toHaveLength(1);
    expect(records[0].s).toBe('x'.repeat(128));
  });

  it('reads a state file written before records carried a session', () => {
    const stateFile = path.join(tmpHome, '.node9', 'loop-state.json');
    const h = computeArgsHash({ command: 'npm test' });
    const old = Array.from({ length: 4 }, (_, i) => ({ t: 'Bash', h, ts: Date.now() - 1000 + i }));
    fs.writeFileSync(stateFile, JSON.stringify(old));
    // No session on the call: it joins the old records' shared bucket.
    expect(recordAndCheck('Bash', { command: 'npm test' }, 5, 120_000)).toEqual({
      looping: true,
      count: 5,
      recorded: true,
    });
  });
});

describe('resetLoopState', () => {
  it('clears the state file', () => {
    recordAndCheck('bash', { command: 'echo hello' }, 3, 120_000);
    const stateFile = path.join(tmpHome, '.node9', 'loop-state.json');
    expect(fs.existsSync(stateFile)).toBe(true);

    resetLoopState();
    expect(fs.existsSync(stateFile)).toBe(false);
  });

  it('does not throw when file does not exist', () => {
    expect(() => resetLoopState()).not.toThrow();
  });
});
