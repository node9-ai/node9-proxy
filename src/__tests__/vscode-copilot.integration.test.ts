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
  return { status: r.status, out: (r.stdout ?? '') + (r.stderr ?? '') };
}

const denied = (out: string) => /"permissionDecision":\s*"deny"/.test(out);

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
    expect(r.status).toBe(0);
    expect(denied(r.out)).toBe(true);
  });

  it('Read with filePath on .env is denied', () => {
    const { project, env } = setup();
    const r = check(project, 'Read', { filePath: env, startLine: 1, endLine: 30 });
    expect(r.status).toBe(0);
    expect(denied(r.out)).toBe(true);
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
      expect(denied(r.out), tool).toBe(false);
    }
  });
});
