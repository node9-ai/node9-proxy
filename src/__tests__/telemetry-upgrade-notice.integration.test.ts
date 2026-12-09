// The usage notice for an install that never recorded a choice (fw#503 B1),
// through the REAL CLI: `dist/cli.js` with a HOME that already has a config.
// A command run without a terminal (how a coding agent runs it) must record
// nothing; a person at a terminal (a pty from `script`, Linux only) sees the
// notice once and the count turns on. Requires `npm run build` first.

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const NOTICE_START = 'node9 now sends anonymous usage counts';

let home = '';

function env(): Record<string, string | undefined> {
  const e: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    NODE9_NO_AUTO_DAEMON: '1',
    // Never reach production from a test, whatever a command decides to send.
    NODE9_TELEMETRY_URL: 'http://127.0.0.1:9',
  };
  for (const k of [
    'NODE9_TESTING',
    'NODE9_NO_TELEMETRY',
    'DO_NOT_TRACK',
    'CI',
    'GITHUB_ACTIONS',
    'GITLAB_CI',
    'TF_BUILD',
    'BUILDKITE',
    'NODE9_API_KEY',
    'NODE9_API_URL',
  ])
    delete e[k];
  return e;
}

function choiceFile(): string {
  return path.join(home, '.node9', 'telemetry.json');
}

const hasScript = process.platform === 'linux' && spawnSync('script', ['--version']).status === 0;

/** Runs the CLI inside a pty, so stdin and stderr are terminals. */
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
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-upgrade-notice-'));
  // An existing install from before the notice: a config, no telemetry.json.
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.writeFileSync(path.join(home, '.node9', 'config.json'), '{}\n');
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('usage notice for an existing install', () => {
  it('records nothing when the command runs without a terminal (a coding agent)', () => {
    const r = spawnSync(process.execPath, [CLI, 'checks'], {
      env: env(),
      cwd: home,
      encoding: 'utf8',
      timeout: 60_000,
    });
    expect(r.error).toBeUndefined();
    expect(r.status).toBe(0);
    expect(r.stdout + r.stderr).not.toContain(NOTICE_START);
    expect(fs.existsSync(choiceFile())).toBe(false);
  });

  it.skipIf(!hasScript)('a person at a terminal sees it once and the count turns on', () => {
    const first = atTerminal('checks');
    expect(first.status).toBe(0);
    expect(first.out).toContain(NOTICE_START);
    expect(JSON.parse(fs.readFileSync(choiceFile(), 'utf8'))).toEqual({ choice: 'on' });

    const second = atTerminal('checks');
    expect(second.status).toBe(0);
    expect(second.out).not.toContain(NOTICE_START);
  });

  it.skipIf(!hasScript)(
    '`node9 telemetry off` as the first command is never turned on first',
    () => {
      const r = atTerminal('telemetry off');
      expect(r.status).toBe(0);
      expect(r.out).not.toContain(NOTICE_START);
      expect(JSON.parse(fs.readFileSync(choiceFile(), 'utf8'))).toEqual({ choice: 'off' });
    }
  );

  it.skipIf(!hasScript)(
    'a new machine gets nothing here: the wizard, init and login handle it',
    () => {
      fs.rmSync(path.join(home, '.node9', 'config.json'));
      const r = atTerminal('checks');
      expect(r.out).not.toContain(NOTICE_START);
      expect(fs.existsSync(choiceFile())).toBe(false);
    }
  );
});
