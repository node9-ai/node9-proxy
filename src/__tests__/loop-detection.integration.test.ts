/**
 * Integration tests for loop detection in `node9 check`.
 *
 * Spawns the real built CLI subprocess with an isolated HOME directory.
 * Loop state lives at ~/.node9/loop-state.json and persists across
 * sequential check invocations within the same tmpHome.
 *
 * Requirements:
 *   - `npm run build` must be run before these tests
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

// Each test cold-starts 4–5 `node9 check` subprocesses; under parallel CI load
// the cumulative time can exceed the 30s global test budget and flake. Give this
// file 60s so a load spike can't trip a false timeout (each spawn is still capped).
vi.setConfig({ testTimeout: 60000 });

const CLI = path.resolve(__dirname, '../../dist/cli.js');

interface RunResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCheck(
  payload: object,
  env: Record<string, string> = {},
  cwd = os.tmpdir(),
  timeoutMs = 60000
): RunResult {
  const baseEnv = { ...process.env };
  delete baseEnv.NODE9_API_KEY;
  delete baseEnv.NODE9_API_URL;
  const result = spawnSync(process.execPath, [CLI, 'check', JSON.stringify(payload)], {
    encoding: 'utf-8',
    timeout: timeoutMs,
    cwd,
    env: {
      ...baseEnv,
      NODE9_NO_AUTO_DAEMON: '1',
      NODE9_TESTING: '1',
      ...env,
      ...(env.HOME != null ? { USERPROFILE: env.HOME } : {}),
    },
  });

  if (result.status === null) {
    const errorMsg = result.error?.message || 'Process terminated';
    console.error(`[runCheck Fail] ${errorMsg}\nStderr: ${result.stderr}`);
  }

  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
  };
}

function makeTempHome(config: object): string {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-loop-test-'));
  const node9Dir = path.join(tmpHome, '.node9');
  fs.mkdirSync(node9Dir, { recursive: true });
  fs.writeFileSync(path.join(node9Dir, 'config.json'), JSON.stringify(config));
  return tmpHome;
}

function cleanupHome(tmpHome: string) {
  try {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  } catch (e: unknown) {
    if ((e as NodeJS.ErrnoException).code !== 'EBUSY') throw e;
  }
}

beforeAll(() => {
  if (!fs.existsSync(CLI)) {
    throw new Error('dist/cli.js not found — run `npm run build` first');
  }
});

describe('loop detection — default config (threshold=5, window=120s)', () => {
  let tmpHome: string;

  beforeEach(() => {
    tmpHome = makeTempHome({
      settings: { mode: 'standard', autoStartDaemon: false },
    });
  });
  afterEach(() => cleanupHome(tmpHome));

  const payload = { tool_name: 'bash', tool_input: { command: 'echo stuck' } };

  it('allows first four identical calls (below threshold)', () => {
    const r1 = runCheck(payload, { HOME: tmpHome }, tmpHome);
    expect(r1.status).toBe(0);

    const r2 = runCheck(payload, { HOME: tmpHome }, tmpHome);
    expect(r2.status).toBe(0);

    const r3 = runCheck(payload, { HOME: tmpHome }, tmpHome);
    expect(r3.status).toBe(0);

    const r4 = runCheck(payload, { HOME: tmpHome }, tmpHome);
    expect(r4.status).toBe(0);
  });

  it('blocks the fifth identical call with a gentle loop message', () => {
    runCheck(payload, { HOME: tmpHome }, tmpHome);
    runCheck(payload, { HOME: tmpHome }, tmpHome);
    runCheck(payload, { HOME: tmpHome }, tmpHome);
    runCheck(payload, { HOME: tmpHome }, tmpHome);

    const r5 = runCheck(payload, { HOME: tmpHome }, tmpHome);
    expect(r5.status).toBe(2);
    const parsed = JSON.parse(r5.stdout.trim());
    expect(parsed.decision).toBe('block');
    expect(parsed.reason).toContain('Loop Detected');
  });

  it('does not flag different args as a loop', () => {
    runCheck({ tool_name: 'bash', tool_input: { command: 'echo a' } }, { HOME: tmpHome }, tmpHome);
    runCheck({ tool_name: 'bash', tool_input: { command: 'echo b' } }, { HOME: tmpHome }, tmpHome);
    const r3 = runCheck(
      { tool_name: 'bash', tool_input: { command: 'echo c' } },
      { HOME: tmpHome },
      tmpHome
    );
    expect(r3.status).toBe(0);
  });

  it('does not flag different tools as a loop', () => {
    runCheck({ tool_name: 'bash', tool_input: { command: 'echo x' } }, { HOME: tmpHome }, tmpHome);
    runCheck({ tool_name: 'bash', tool_input: { command: 'echo x' } }, { HOME: tmpHome }, tmpHome);
    // Third call is a different tool with same args shape
    const r3 = runCheck(
      { tool_name: 'write', tool_input: { command: 'echo x' } },
      { HOME: tmpHome },
      tmpHome
    );
    expect(r3.status).toBe(0);
  });
});

describe('loop detection: a repeat between new calls (real hook, session id on the payload)', () => {
  let tmpHome: string;

  beforeEach(() => {
    tmpHome = makeTempHome({
      settings: { mode: 'standard', autoStartDaemon: false },
    });
  });
  afterEach(() => cleanupHome(tmpHome));

  const SESSION = '5d022304-0000-4000-8000-000000000001';
  const call = (tool_name: string, tool_input: object, session_id = SESSION) =>
    runCheck({ tool_name, tool_input, session_id }, { HOME: tmpHome }, tmpHome);

  it('does not deny a browser agent its snapshots between navigations and clicks', () => {
    // REGRESSION (2026-11-27, an outside user): nine "Loop Detected" denials
    // on mcp__playwright__browser_snapshot in one ordinary browsing session.
    // The snapshot takes no arguments; the fifth in two minutes was denied.
    const snapshots: RunResult[] = [];
    for (let i = 0; i < 3; i++) {
      const nav = call('mcp__playwright__browser_navigate', {
        url: `https://shop.example/page/${i}`,
      });
      snapshots.push(call('mcp__playwright__browser_snapshot', {}));
      const click = call('mcp__playwright__browser_click', {
        element: `Result ${i}`,
        ref: `e${i}`,
      });
      snapshots.push(call('mcp__playwright__browser_snapshot', {}));
      // The calls in between must reach the gate too, or they prove nothing.
      expect(nav.status).toBe(0);
      expect(click.status).toBe(0);
    }
    expect(snapshots).toHaveLength(6);
    for (const r of snapshots) {
      expect(r.stdout).not.toContain('Loop Detected');
      expect(r.status).toBe(0);
    }
  });

  it('still blocks the same snapshot five times with nothing in between', () => {
    for (let i = 0; i < 4; i++) {
      expect(call('mcp__playwright__browser_snapshot', {}).status).toBe(0);
    }
    const r5 = call('mcp__playwright__browser_snapshot', {});
    expect(r5.status).toBe(2);
    const parsed = JSON.parse(r5.stdout.trim());
    expect(parsed.decision).toBe('block');
    expect(parsed.reason).toContain('Loop Detected');
    expect(parsed.reason).toContain('with nothing new in between');
  });

  it('counts subagents of one session separately (payload agent_id)', () => {
    // Claude Code subagents send the parent's session_id plus their own
    // agent_id. Five of them running one command once each are not a loop.
    const payload = { tool_name: 'bash', tool_input: { command: 'git status' } };
    for (let i = 0; i < 6; i++) {
      const r = runCheck(
        { ...payload, session_id: SESSION, agent_id: `agent-${i}` },
        { HOME: tmpHome },
        tmpHome
      );
      expect(r.stdout).not.toContain('Loop Detected');
      expect(r.status).toBe(0);
    }
    // One subagent on its own still trips the threshold.
    let last: RunResult | undefined;
    for (let i = 0; i < 4; i++) {
      last = runCheck(
        { ...payload, session_id: SESSION, agent_id: 'agent-0' },
        { HOME: tmpHome },
        tmpHome
      );
    }
    expect(last!.status).toBe(2);
    expect(JSON.parse(last!.stdout.trim()).reason).toContain('Loop Detected');
  });

  it('counts two sessions running the same command separately', () => {
    const payload = { command: 'echo same-in-both' };
    for (let i = 0; i < 4; i++) {
      expect(call('bash', payload, 'session-a').status).toBe(0);
      expect(call('bash', payload, 'session-b').status).toBe(0);
    }
    // Eight identical calls on the machine, four in each session.
    const fifthA = call('bash', payload, 'session-a');
    expect(fifthA.status).toBe(2);
    expect(JSON.parse(fifthA.stdout.trim()).reason).toContain('Loop Detected');
  });
});

describe('loop detection — disabled via config', () => {
  let tmpHome: string;

  beforeEach(() => {
    tmpHome = makeTempHome({
      settings: { mode: 'standard', autoStartDaemon: false },
      policy: { loopDetection: { enabled: false } },
    });
  });
  afterEach(() => cleanupHome(tmpHome));

  it('allows repeated identical calls when loop detection is disabled', () => {
    const payload = { tool_name: 'bash', tool_input: { command: 'echo repeat' } };

    runCheck(payload, { HOME: tmpHome }, tmpHome);
    runCheck(payload, { HOME: tmpHome }, tmpHome);
    const r3 = runCheck(payload, { HOME: tmpHome }, tmpHome);

    // Without loop detection, the 3rd call goes through normal policy evaluation.
    // It should not be blocked by loop detection (may still be reviewed/allowed by policy).
    expect(r3.status).not.toBe(2);
  });
});

describe('loop detection — custom threshold', () => {
  let tmpHome: string;

  beforeEach(() => {
    tmpHome = makeTempHome({
      settings: { mode: 'standard', autoStartDaemon: false },
      policy: { loopDetection: { threshold: 5 } },
    });
  });
  afterEach(() => cleanupHome(tmpHome));

  it('allows 4 identical calls when threshold is 5', () => {
    const payload = { tool_name: 'bash', tool_input: { command: 'echo high-threshold' } };

    for (let i = 0; i < 4; i++) {
      const r = runCheck(payload, { HOME: tmpHome }, tmpHome);
      expect(r.status).toBe(0);
    }
  });

  it('blocks at the 5th identical call when threshold is 5', () => {
    const payload = { tool_name: 'bash', tool_input: { command: 'echo high-threshold' } };

    for (let i = 0; i < 4; i++) {
      runCheck(payload, { HOME: tmpHome }, tmpHome);
    }

    const r5 = runCheck(payload, { HOME: tmpHome }, tmpHome);
    expect(r5.status).toBe(2);
    const parsed = JSON.parse(r5.stdout.trim());
    expect(parsed.decision).toBe('block');
    expect(parsed.reason).toContain('Loop Detected');
  });
});
