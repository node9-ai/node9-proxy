// A command the shell parser rejects, through the built check hook
// (node9Firewall#518). Before the fix no gate read such a command: adding a
// broken construct after a blocked read turned the block into an allow.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const cli = path.resolve(__dirname, '../../dist/cli.js');

describe.skipIf(process.platform === 'win32')(
  'a command the parser rejects through the built check hook',
  () => {
    let home: string;
    let project: string;

    beforeEach(() => {
      home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-parse-fail-'));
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

    function check(command: string) {
      const env = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        NODE9_TESTING: '1',
        NODE9_NO_AUTO_DAEMON: '1',
      };
      for (const key of ['NODE9_API_KEY', 'NODE9_API_URL', 'NODE9_DEBUG', 'NODE9_MODE'])
        delete env[key as keyof typeof env];
      // The string is the hook's input only. The command never executes.
      const result = spawnSync(
        process.execPath,
        [
          cli,
          'check',
          '--agent',
          'claude',
          JSON.stringify({
            hook_event_name: 'PreToolUse',
            tool_name: 'Bash',
            tool_input: { command },
            session_id: 'parse-fail',
            tool_use_id: 'parse-fail-call',
            cwd: project,
          }),
        ],
        { env, cwd: project, encoding: 'utf8', timeout: 15000 }
      );
      expect(result.error).toBeUndefined();
      expect(result.status).not.toBeNull();
      const body = result.stdout.trim() ? JSON.parse(result.stdout) : null;
      return {
        status: result.status,
        stdout: result.stdout,
        decision: body?.hookSpecificOutput?.permissionDecision as string | undefined,
        reason: body?.hookSpecificOutput?.permissionDecisionReason as string | undefined,
      };
    }

    it('blocks the plain read (control)', () => {
      expect(check('cat .env').status).toBe(2);
    });

    it.each([
      'cat .env; cat <<EOF',
      'cat .env; echo ${1x}',
      'cat .env; echo ${ x}',
      'cat .env; echo ${@:-${x}}${}',
      'echo ${ x}\ncat .env',
      'cat .env | tee ${ x}',
      "bash -c 'cat .env; echo ${ x}'",
      "bash <<'EOF'\ncat .env; echo ${ x}\nEOF",
    ])('still blocks the read with a construct the parser rejects: %j', (command) => {
      const r = check(command);
      expect(r.status).toBe(2);
      expect(r.stdout).toContain('.env');
    });

    it.each([
      'echo "`foo(`"; cat .env',
      'for f in a; do cat .env; echo ${ x}; done',
      'echo ${ x} | cat .env',
      'cat .e(n|x)v',
      // The same inside a text handed to a shell.
      "bash <<'EOF'\necho ${ x} | cat .env\nEOF",
      "eval 'echo ${ x} | cat .env'",
    ])('asks where the read sits in the part node9 could not parse: %j', (command) => {
      const r = check(command);
      expect(r.status).toBe(0);
      expect(r.decision).toBe('ask');
    });

    it('asks about a harmless command it could not read whole, and says why', () => {
      const r = check('ls -la; echo ${ x}');
      expect(r.status).toBe(0);
      expect(r.decision).toBe('ask');
      expect(r.reason).toContain('not shell syntax node9 can read');
      expect(r.reason).toContain('mksh');
    });

    it('stops such a command without a question when the check is set to block', () => {
      fs.writeFileSync(
        path.join(home, '.node9/config.json'),
        JSON.stringify({
          version: '2',
          level: 'standard',
          checks: { 'commands.unreadable': 'block' },
        })
      );
      const r = check('ls -la; echo ${ x}');
      expect(r.status).toBe(2);
      expect(r.stdout).toContain('not shell syntax node9 can read');
    });

    it('keeps asking when the file tries to turn the check off', () => {
      fs.writeFileSync(
        path.join(home, '.node9/config.json'),
        JSON.stringify({
          version: '2',
          level: 'standard',
          checks: { 'commands.unreadable': 'off' },
        })
      );
      const r = check('ls -la; echo ${ x}');
      expect(r.status).toBe(0);
      expect(r.decision).toBe('ask');
    });

    it.each([
      'cat <<EOF\nhello',
      'ls -la; cat <<EOF',
      // Text for another tool, which is not shell.
      `grep -oiE "[a-z]+@x\\\\.com|(report|submit)[^.]{0,9}\\\\." notes.txt`,
    ])('asks nothing about a command bash reads whole: %j', (command) => {
      const r = check(command);
      expect(r.status).toBe(0);
      expect(r.decision).toBeUndefined();
    });
  }
);
