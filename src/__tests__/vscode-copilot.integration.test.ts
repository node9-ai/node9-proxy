/**
 * VS Code's Copilot agent through the real hook: `dist/cli.js check --agent
 * copilot`, as ~/.copilot/hooks/node9.json runs it. VS Code reads the same
 * hook file as Copilot CLI but sends its own tool names and fields; the tool
 * inputs here are the ones VS Code 1.139 sent in the live capture of
 * 2026-12-03 (docs roadmap/active/vscode-copilot-tools-design.md, section 2).
 *
 * Requires `npm run build`. Same harness as copilot.integration.test.ts.
 */
import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

let home: string;

function setup(): { project: string; env: string } {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-vscode-test-'));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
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
  const project = path.join(home, 'node9-hook-test');
  fs.mkdirSync(project, { recursive: true });
  const env = path.join(project, '.env');
  fs.writeFileSync(env, 'DEMO_TOKEN=not-a-real-secret\n');
  fs.writeFileSync(path.join(project, 'readme.txt'), 'hello\n');
  return { project, env };
}

function check(project: string, toolName: string, toolInput: object) {
  const env = { ...process.env };
  delete env.NODE9_API_KEY;
  delete env.NODE9_API_URL;
  delete env.CLAUDECODE;
  delete env.CLAUDE_CODE_SESSION_ID;
  const payload = {
    hook_event_name: 'PreToolUse',
    session_id: 'b2c6a9a0-vscode-capture',
    cwd: project,
    tool_name: toolName,
    tool_input: toolInput,
  };
  const r = spawnSync(
    process.execPath,
    [CLI, 'check', '--agent', 'copilot', JSON.stringify(payload)],
    {
      encoding: 'utf-8',
      timeout: 60000,
      cwd: project,
      env: { ...env, NODE9_NO_AUTO_DAEMON: '1', NODE9_TESTING: '1', HOME: home, USERPROFILE: home },
    }
  );
  expect(r.error).toBeUndefined();
  return { status: r.status, stdout: r.stdout ?? '' };
}

type Verdict = 'deny' | 'ask' | 'allow' | undefined;

function parseAnswer(stdout: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(stdout.trim());
    return typeof parsed === 'object' && parsed !== null
      ? (parsed as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The verdict VS Code's Copilot agent takes from a PreToolUse hook, as its
 * 1.139 bundle reads it (HookExecutor + executePreToolUseHook): exit 2 is a
 * deny; any other non-zero exit is a warning and the tool runs; on exit 0 only
 * `hookSpecificOutput` counts, and only when its `hookEventName` is the event.
 * A flat top-level `permissionDecision` is not read at all.
 */
function vscodeVerdict(status: number | null, stdout: string): Verdict {
  if (status === 2) return 'deny';
  if (status !== 0) return undefined;
  const nested = parseAnswer(stdout)?.hookSpecificOutput;
  if (typeof nested !== 'object' || nested === null) return undefined;
  const out = nested as Record<string, unknown>;
  if (typeof out.hookEventName === 'string' && out.hookEventName !== 'PreToolUse') return undefined;
  const decision = out.permissionDecision;
  return decision === 'deny' || decision === 'ask' || decision === 'allow' ? decision : undefined;
}

/**
 * The verdict Copilot CLI takes (1.0.64 bundle): the nested one first when the
 * hook is registered under the PascalCase event name, as node9 registers it,
 * else the flat one. Both readings are returned so a test can pin that the two
 * never disagree.
 */
function copilotCliVerdicts(stdout: string): { flat: unknown; nestedFirst: unknown } {
  const answer = parseAnswer(stdout);
  const nested = answer?.hookSpecificOutput as Record<string, unknown> | undefined;
  return {
    flat: answer?.permissionDecision,
    nestedFirst: nested?.permissionDecision ?? answer?.permissionDecision,
  };
}

beforeAll(() => {
  if (!fs.existsSync(CLI)) throw new Error(`dist/cli.js not found. Run "npm run build" first.`);
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('VS Code Copilot agent through node9 check (integration)', () => {
  it('run_in_terminal reading .env is denied', () => {
    const { project } = setup();
    const r = check(project, 'run_in_terminal', {
      command: 'cat .env',
      explanation: 'Show the file.',
      goal: 'Show .env',
      mode: 'sync',
    });
    // VS Code obeys it: on 2026-12-03 node9 answered deny in the flat shape
    // only, and VS Code ran the command.
    expect(vscodeVerdict(r.status, r.stdout)).toBe('deny');
    expect(copilotCliVerdicts(r.stdout)).toEqual({ flat: 'deny', nestedFirst: 'deny' });
    expect(r.status).toBe(0);
  });

  it('Read with filePath on .env is denied', () => {
    const { project, env } = setup();
    const r = check(project, 'Read', { filePath: env, startLine: 1, endLine: 30 });
    expect(vscodeVerdict(r.status, r.stdout)).toBe('deny');
    expect(copilotCliVerdicts(r.stdout)).toEqual({ flat: 'deny', nestedFirst: 'deny' });
  });

  it('a call node9 sends to review reaches VS Code as an ask, not as no answer', () => {
    // With no answer VS Code falls back to its own permissions, and a call it
    // auto-approves there runs with no question at all.
    const { project } = setup();
    const cfgPath = path.join(home, '.node9', 'config.json');
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf-8'));
    cfg.policy = {
      smartRules: [
        {
          name: 'review-git-push',
          tool: 'bash',
          conditions: [{ field: 'command', op: 'matches', value: '\\bgit\\b.*\\bpush\\b' }],
          conditionMode: 'all',
          verdict: 'review',
          reason: 'git push sends changes to a shared remote',
        },
      ],
    };
    fs.writeFileSync(cfgPath, JSON.stringify(cfg));
    const r = check(project, 'run_in_terminal', { command: 'git push origin main', mode: 'sync' });
    expect(vscodeVerdict(r.status, r.stdout)).toBe('ask');
    expect(copilotCliVerdicts(r.stdout)).toEqual({ flat: 'ask', nestedFirst: 'ask' });
    expect(r.status).toBe(0);
  });

  it('harmless calls pass', () => {
    const { project } = setup();
    for (const [tool, input] of [
      ['run_in_terminal', { command: 'ls', mode: 'sync' }],
      ['Read', { filePath: path.join(project, 'readme.txt'), startLine: 1, endLine: 30 }],
      ['create_file', { filePath: path.join(project, 'notes.txt'), content: 'x\n' }],
    ] as const) {
      const r = check(project, tool, input);
      expect(r.status, tool).toBe(0);
      expect(vscodeVerdict(r.status, r.stdout), tool).toBeUndefined();
      expect(r.stdout.trim(), tool).toBe('');
    }
  });
});
