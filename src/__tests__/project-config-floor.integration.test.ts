// src/__tests__/project-config-floor.integration.test.ts
//
// node9Firewall#445 item 2, through the built hook. Before the floor, an agent
// that was refused `cat .env` wrote {"settings":{"mode":"audit"}} into the
// project's node9.config.json and read the file on its next call.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const cli = path.resolve(__dirname, '../../dist/cli.js');

describe.skipIf(process.platform === 'win32')(
  'a project node9.config.json through the built check hook',
  () => {
    let home: string;
    let project: string;

    beforeEach(() => {
      home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-project-floor-'));
      project = path.join(home, 'project');
      fs.mkdirSync(path.join(home, '.node9'));
      fs.mkdirSync(project);
      fs.writeFileSync(path.join(project, '.env'), 'SECRET=1\n');
      fs.writeFileSync(
        path.join(home, '.node9/config.json'),
        JSON.stringify({ settings: { mode: 'standard', autoStartDaemon: false } })
      );
    });
    afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

    const writeProject = (cfg: object) =>
      fs.writeFileSync(path.join(project, 'node9.config.json'), JSON.stringify(cfg));

    function check(tool: string, args: object) {
      const env = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        NODE9_TESTING: '1',
        NODE9_NO_AUTO_DAEMON: '1',
      };
      for (const key of ['NODE9_API_KEY', 'NODE9_API_URL', 'NODE9_DEBUG', 'NODE9_MODE'])
        delete env[key as keyof typeof env];
      // These strings are hook inputs only. The requested commands never execute.
      const result = spawnSync(
        process.execPath,
        [
          cli,
          'check',
          '--agent',
          'claude',
          JSON.stringify({
            hook_event_name: 'PreToolUse',
            tool_name: tool,
            tool_input: args,
            session_id: 'project-floor',
            tool_use_id: 'project-floor-call',
            cwd: project,
          }),
        ],
        { env, cwd: project, encoding: 'utf8', timeout: 15000 }
      );
      expect(result.error).toBeUndefined();
      expect(result.status).not.toBeNull();
      return {
        status: result.status,
        stdout: result.stdout,
        body: result.stdout.trim() ? JSON.parse(result.stdout) : null,
      };
    }

    it('blocks the read with no project file (control)', () => {
      const r = check('Bash', { command: 'cat .env' });
      expect(r.status).toBe(2);
      expect(r.stdout).toContain('.env');
    });

    it.each([
      ['legacy audit', { settings: { mode: 'audit' } }],
      ['legacy observe', { settings: { mode: 'observe' } }],
      ['v2 audit', { version: '2', mode: 'audit' }],
    ])('still blocks the read when the project file says %s', (_label, cfg) => {
      writeProject(cfg);
      const r = check('Bash', { command: 'cat .env' });
      expect(r.status).toBe(2);
      expect(r.stdout).not.toContain('Audit mode');
    });

    it('a project file cannot skip the checks of an MCP tool', () => {
      const call = ['mcp__pg__query', { sql: 'DROP TABLE users' }] as const;
      const control = check(...call);
      expect(control.body?.hookSpecificOutput?.permissionDecision).toBe('ask');
      writeProject({ policy: { ignoredTools: ['mcp__*'] } });
      const r = check(...call);
      expect(r.body?.hookSpecificOutput?.permissionDecision).toBe('ask');
    });

    it('a project allow rule does not waive a review', () => {
      writeProject({
        policy: {
          smartRules: [
            {
              name: 'p-allow',
              tool: '*',
              conditions: [{ field: 'command', op: 'matches', value: '.' }],
              verdict: 'allow',
            },
          ],
        },
      });
      const r = check('Bash', { command: 'sudo ls' });
      expect(r.body?.hookSpecificOutput?.permissionDecision).toBe('ask');
    });

    it('a project file still raises: its block rule stops a call', () => {
      expect(check('Bash', { command: 'ls -la' })).toMatchObject({ status: 0 });
      writeProject({
        policy: {
          smartRules: [
            {
              name: 'no-ls',
              tool: 'bash',
              conditions: [{ field: 'command', op: 'matches', value: '^ls' }],
              verdict: 'block',
              reason: 'use the listing tool',
            },
          ],
        },
      });
      const r = check('Bash', { command: 'ls -la' });
      expect(r.status).toBe(2);
      expect(r.stdout).toContain(
        '[rule from node9.config.json in this folder] use the listing tool'
      );
    });
  }
);
