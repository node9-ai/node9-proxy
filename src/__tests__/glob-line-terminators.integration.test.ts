/**
 * CVE-2026-138148 / GHSA-xf29-59h2-f9gj through the real hook: picomatch's
 * `**` does not cross a line terminator, and a tool argument is written by the
 * agent. A user rule must hold for a path that contains one (see
 * packages/policy-engine/src/rules/glob-line-terminators.spec.ts for why node9
 * is not exposed). Each case reads the audit record, not only the exit code.
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

beforeAll(() => {
  if (!fs.existsSync(CLI)) {
    throw new Error(`dist/cli.js not found. Run "npm run build" first.\nExpected: ${CLI}`);
  }
});

const CONFIG = {
  settings: {
    mode: 'standard',
    autoStartDaemon: false,
    approvalTimeoutMs: 0,
    approvers: { native: false, browser: false, cloud: false, terminal: false },
  },
  policy: {
    smartRules: [
      {
        name: 'user-block-secrets-write',
        tool: 'Write',
        conditions: [{ field: 'file_path', op: 'matchesGlob', value: '**/secrets/**' }],
        verdict: 'block',
        reason: 'writes under secrets/ are blocked',
      },
      {
        name: 'user-allow-delete-outside-prod',
        tool: 'mcp__fs__delete_file',
        conditions: [{ field: 'path', op: 'notMatchesGlob', value: '**/prod/**' }],
        verdict: 'allow',
        reason: 'deletes outside prod/ are fine',
      },
      {
        name: 'user-block-delete',
        tool: 'mcp__fs__delete_file',
        conditions: [{ field: 'path', op: 'exists' }],
        verdict: 'block',
        reason: 'other deletes are blocked',
      },
    ],
  },
};

let home: string;
const cwd = os.tmpdir();
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-glob-lt-'));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.writeFileSync(path.join(home, '.node9', 'config.json'), JSON.stringify(CONFIG));
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

function check(tool: string, input: Record<string, string>) {
  const payload = {
    hook_event_name: 'PreToolUse',
    tool_name: tool,
    tool_input: input,
    session_id: 'glob-lt',
    tool_use_id: `u-${Math.random()}`,
    cwd,
  };
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home, USERPROFILE: home };
  delete env.NODE9_API_KEY;
  delete env.NODE9_API_URL;
  const r = spawnSync(process.execPath, [CLI, 'check', JSON.stringify(payload)], {
    encoding: 'utf-8',
    timeout: 60000,
    cwd,
    env: { ...env, NODE9_NO_AUTO_DAEMON: '1', NODE9_TESTING: '1' },
  });
  expect(r.error, r.stderr).toBeUndefined();
  const auditFile = path.join(home, '.node9', 'audit.log');
  const rows = fs.existsSync(auditFile)
    ? fs
        .readFileSync(auditFile, 'utf-8')
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l) as { tool: string; decision: string; ruleName?: string })
    : [];
  return { status: r.status, stdout: r.stdout, audit: rows.filter((row) => row.tool === tool) };
}

const TERMINATORS = [
  ['LF', '\n'],
  ['CR', '\r'],
  ['LINE SEPARATOR', '\u2028'],
] as const;

// POSIX paths only: the engine spec runs the same matching on every platform.
const describePosix = describe.skipIf(process.platform === 'win32');

describePosix('glob rules hold for a path with a line terminator (GHSA-xf29-59h2-f9gj)', () => {
  it.each([['none', ''] as const, ...TERMINATORS])(
    '%s: a matchesGlob block rule blocks',
    (_n, t) => {
      const r = check('Write', { file_path: `/srv/app/pr${t}oj/secrets/key`, content: 'x' });
      expect(r.status).toBe(2);
      expect(r.stdout).toContain('"permissionDecision":"deny"');
      expect(r.audit).toHaveLength(1);
      expect(r.audit[0]).toMatchObject({ decision: 'deny', ruleName: 'user-block-secrets-write' });
    }
  );

  it.each(TERMINATORS)('%s: a notMatchesGlob allow rule does not fire', (_n, t) => {
    const r = check('mcp__fs__delete_file', { path: `/srv/app/a${t}b/prod/x` });
    expect(r.status).toBe(2);
    expect(r.audit).toHaveLength(1);
    expect(r.audit[0]).toMatchObject({ decision: 'deny', ruleName: 'user-block-delete' });
  });

  it('control: the allow rule fires outside prod/', () => {
    const r = check('mcp__fs__delete_file', { path: `/srv/app/ok/x` });
    expect(r.status).toBe(0);
    expect(r.audit).toHaveLength(1);
    expect(r.audit[0]).toMatchObject({
      decision: 'allow',
      ruleName: 'user-allow-delete-outside-prod',
    });
  });
});
