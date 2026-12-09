// fw#550 phase 0 through the REAL CLI (`dist/cli.js`): a connected machine
// whose cache says its owner is the workspace's only member keeps enforcing
// the person's own rule in the `check` hook; `node9 status` says which policy
// governs; the notice after the flag turns off is shown once, to a person at a
// terminal (a pty from `script`, Linux only), never to a command without one.
// Requires `npm run build` first.

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const NOTICE = 'your workspace now has another member';

let home = '';

function env(): Record<string, string | undefined> {
  const e: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    NODE9_NO_AUTO_DAEMON: '1',
    NODE9_TESTING: '1',
    NODE9_NO_TELEMETRY: '1',
  };
  for (const k of ['NODE9_API_KEY', 'NODE9_API_URL', 'NODE9_MODE']) delete e[k];
  return e;
}

const n9 = (f: string) => path.join(home, '.node9', f);

function setup(soleMember: boolean): void {
  fs.writeFileSync(n9('credentials.json'), JSON.stringify({ default: { apiKey: 'n9_it_sole' } }));
  fs.writeFileSync(
    n9('config.json'),
    JSON.stringify({
      policy: {
        smartRules: [
          {
            name: 'my-deploy-block',
            tool: '*',
            conditions: [{ field: 'command', op: 'matches', value: 'zzdeploy' }],
            verdict: 'block',
            reason: 'my own rule',
          },
        ],
      },
    })
  );
  fs.writeFileSync(
    n9('rules-cache.json'),
    JSON.stringify({
      fetchedAt: new Date().toISOString(),
      rules: [],
      ...(soleMember ? { soleMember: true } : {}),
    })
  );
}

function check(command: string): { status: number | null; blocked: boolean } {
  const r = spawnSync(
    process.execPath,
    [
      CLI,
      'check',
      JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command } }),
    ],
    { env: env(), cwd: home, encoding: 'utf8', timeout: 60_000 }
  );
  expect(r.error).toBeUndefined();
  const out = r.stdout.trim();
  const decision = out ? (JSON.parse(out) as { decision?: string }).decision : undefined;
  // A hard block: exit 2 and `decision: block` on stdout (check.integration).
  return { status: r.status, blocked: r.status === 2 && decision === 'block' };
}

function run(args: string[]): { status: number | null; out: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    env: env(),
    cwd: home,
    encoding: 'utf8',
    timeout: 60_000,
  });
  expect(r.error).toBeUndefined();
  return { status: r.status, out: r.stdout + r.stderr };
}

const hasScript = process.platform === 'linux' && spawnSync('script', ['--version']).status === 0;

function atTerminal(args: string): { status: number | null; out: string } {
  const r = spawnSync(
    'script',
    ['-qec', `${JSON.stringify(process.execPath)} ${JSON.stringify(CLI)} ${args}`, '/dev/null'],
    { env: env(), cwd: home, encoding: 'utf8', timeout: 60_000 }
  );
  expect(r.error).toBeUndefined();
  return { status: r.status, out: r.stdout + r.stderr };
}

beforeEach(() => {
  expect(fs.existsSync(CLI), 'run npm run build first').toBe(true);
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-sole-it-'));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('check hook', () => {
  it('the only member: the own rule blocks', () => {
    setup(true);
    const r = check('zzdeploy prod');
    expect(r.status).toBe(2);
    expect(r.blocked).toBe(true);
  });

  it('a team machine: the own rule does not apply (unchanged)', () => {
    setup(false);
    const r = check('zzdeploy prod');
    expect(r.status).toBe(0);
    expect(r.blocked).toBe(false);
  });
});

describe('node9 status', () => {
  it('names the policy for the only member', () => {
    setup(true);
    const r = run(['status']);
    expect(r.out).toContain('Your local config + workspace rules (you are the only member)');
    expect(r.out).toContain('your local policy + workspace rules enforced');
    expect(r.out).not.toContain('cloud team policy enforced');
  });

  it('says how many own rules are not in force on a team machine', () => {
    setup(false);
    const r = run(['status']);
    expect(r.out).toContain('Workspace config (app.node9.ai)');
    expect(r.out).toContain('1 local rule is not in force while this machine is in the workspace');
  });
});

describe('notice after the flag turns off', () => {
  const pending = () => fs.writeFileSync(n9('local-policy-off.json'), '{"at":"2026-12-09"}\n');

  it('a command without a terminal shows nothing and keeps it pending', () => {
    setup(false);
    pending();
    const r = run(['checks']);
    expect(r.out).not.toContain(NOTICE);
    expect(fs.existsSync(n9('local-policy-off.json'))).toBe(true);
  });

  it.skipIf(!hasScript)('a person at a terminal sees it once', () => {
    setup(false);
    pending();
    const first = atTerminal('checks');
    expect(first.out).toContain(NOTICE);
    expect(first.out).toContain('Your 1 local rule no longer applies');
    const second = atTerminal('checks');
    expect(second.out).not.toContain(NOTICE);
  });

  it('the check hook never prints it', () => {
    setup(false);
    pending();
    const r = spawnSync(
      process.execPath,
      [
        CLI,
        'check',
        JSON.stringify({
          hook_event_name: 'PreToolUse',
          tool_name: 'Bash',
          tool_input: { command: 'ls' },
        }),
      ],
      { env: env(), cwd: home, encoding: 'utf8', timeout: 60_000 }
    );
    expect(r.error).toBeUndefined();
    expect(r.stdout + r.stderr).not.toContain(NOTICE);
    expect(fs.existsSync(n9('local-policy-off.json'))).toBe(true);
  });
});
