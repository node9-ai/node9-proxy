// fw#550: the login output, through the REAL CLI (`dist/cli.js login <key>`).
// The agent wiring used to narrate every hook it added (tens of lines), and
// the one line about the person's own rules came last and was missed. Now the
// wiring is quiet, the scorecard names the agents, and the local-rules line
// sits right under "Connected". NODE9_TESTING skips the cloud steps, so no
// network is touched; systemctl and friends are stubs. Requires a build.

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
let home = '';

beforeEach(() => {
  expect(fs.existsSync(CLI), 'run npm run build first').toBe(true);
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-login-out-'));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.mkdirSync(path.join(home, 'stubs'));
  for (const s of ['systemctl', 'loginctl', 'launchctl', 'xdg-open']) {
    fs.writeFileSync(path.join(home, 'stubs', s), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  }
  // Two agents node9 detects from their home folders, so wiring has work to do.
  fs.mkdirSync(path.join(home, '.cursor'));
  fs.mkdirSync(path.join(home, '.codex'));
  fs.writeFileSync(
    path.join(home, '.node9', 'config.json'),
    JSON.stringify({
      policy: {
        smartRules: [
          {
            name: 'my-deploy-block',
            tool: '*',
            conditions: [{ field: 'command', op: 'matches', value: 'zzdeploy' }],
            verdict: 'block',
          },
        ],
      },
    })
  );
});
afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

describe('node9 login output', () => {
  it.skipIf(process.platform === 'win32')(
    'is quiet about wiring and leads with the local-rules line',
    () => {
      const env: Record<string, string | undefined> = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        PATH: `${path.join(home, 'stubs')}${path.delimiter}${process.env.PATH ?? ''}`,
        NODE9_TESTING: '1',
        NODE9_NO_AUTO_DAEMON: '1',
        NODE9_NO_TELEMETRY: '1',
      };
      for (const k of ['NODE9_API_KEY', 'NODE9_API_URL', 'CI', 'GITHUB_ACTIONS']) delete env[k];
      const r = spawnSync(process.execPath, [CLI, 'login', 'n9_live_login_output_test'], {
        env,
        cwd: home,
        encoding: 'utf8',
        timeout: 60_000,
      });
      expect(r.error).toBeUndefined();
      expect(r.status).toBe(0);
      const out = r.stdout + r.stderr;
      expect(out).toMatch(/Agents: wired: .*cursor/);
      expect(out).not.toMatch(/hook added|Node9 is now protecting|Native OS popups/);
      const lines = r.stdout.split('\n');
      const head = lines.findIndex((l) => l.includes('Connected'));
      expect(head).toBeGreaterThanOrEqual(0);
      const next = lines.slice(head + 1).find((l) => l.trim() !== '');
      expect(next).toContain('Your 1 local rule does not apply');
    }
  );
});
