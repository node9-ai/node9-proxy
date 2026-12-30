// The anonymous count of `node9 scan` (src/scan-count.ts): what it carries and
// when it is on. The run itself is in scan-count.integration.test.ts.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { scanCountNotice, scanRunVia, startScanCount } from '../scan-count';
import { scanCountOn, writeTelemetryChoice } from '../telemetry-switch';
import { buildScanPing } from '../telemetry';

let home: string;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-scancount-'));
  vi.spyOn(os, 'homedir').mockReturnValue(home);
});
afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(home, { recursive: true, force: true });
});

describe('scanRunVia', () => {
  it.each([
    ['/home/u/.npm/_npx/0daf4b474e897570/node_modules/@node9/proxy/dist/cli.js', 'npx'],
    [
      'C:\\Users\\u\\AppData\\npm-cache\\_npx\\ab12\\node_modules\\@node9\\proxy\\dist\\cli.js',
      'npx',
    ],
    ['/home/u/.cache/pnpm/dlx/abc/1/node_modules/@node9/proxy/dist/cli.js', 'npx'],
    ['/tmp/xfs-1/dlx-123/node_modules/@node9/proxy/dist/cli.js', 'npx'],
    ['/tmp/bunx-1000-node9-ai@latest/node_modules/@node9/proxy/dist/cli.js', 'npx'],
    ['/usr/lib/node_modules/node9-ai/node_modules/@node9/proxy/dist/cli.js', 'installed'],
    ['/opt/homebrew/Cellar/node9/2.0.0/libexec/dist/cli.js', 'installed'],
    ['/home/u/my_npx_tools/dist/cli.js', 'installed'],
  ])('%s -> %s', (script, expected) => {
    expect(scanRunVia(script)).toBe(expected);
  });
});

describe('the ping body', () => {
  it('holds exactly six fields', () => {
    const ping = buildScanPing('npx', false);
    expect(Object.keys(ping).sort()).toEqual([
      'event',
      'finished',
      'machine_id',
      'node9_version',
      'os',
      'run_via',
    ]);
    expect(ping).toMatchObject({ event: 'scan', run_via: 'npx', finished: false });
    expect(ping.machine_id).toMatch(/^[0-9a-f-]{36}$/);
    expect(JSON.stringify(ping)).not.toContain(os.hostname());
    expect(JSON.stringify(ping)).not.toContain(home);
  });
});

describe('the notice', () => {
  it('names a command the reader can type', () => {
    expect(scanCountNotice('npx')).toContain('npx node9-ai telemetry off');
    expect(scanCountNotice('installed')).toContain(' node9 telemetry off');
    expect(scanCountNotice('installed')).not.toContain('npx node9-ai');
  });
  it('is product copy: one line, no em dash', () => {
    expect(scanCountNotice('npx')).not.toMatch(/[\u2014\n]/);
  });
});

describe('scanCountOn', () => {
  it('is on for a machine with no recorded choice, and after `telemetry on`', () => {
    expect(scanCountOn({})).toBe(true);
    writeTelemetryChoice('on');
    expect(scanCountOn({})).toBe(true);
  });
  it('is off after `telemetry off`', () => {
    writeTelemetryChoice('off');
    expect(scanCountOn({})).toBe(false);
  });
  it.each(['NODE9_NO_TELEMETRY', 'DO_NOT_TRACK', 'NODE9_TESTING', 'CI', 'GITHUB_ACTIONS'])(
    'is off with %s',
    (name) => {
      expect(scanCountOn({ [name]: '1' })).toBe(false);
    }
  );
});

describe('startScanCount', () => {
  it('says and counts nothing without a person at the terminal', () => {
    vi.stubEnv('NODE9_TESTING', '');
    vi.stubEnv('CI', '');
    const print = vi.fn();
    expect(startScanCount(false, print)).toBeNull();
    expect(print).not.toHaveBeenCalled();
    vi.unstubAllEnvs();
  });
});
