// The anonymous count of `node9 scan`, through the REAL CLI: `dist/cli.js` in an
// empty HOME, in a pty from `script` (Linux only), with a local listener in
// place of the server. Requires `npm run build` first.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { spawn, spawnSync } from 'child_process';
import fs from 'fs';
import http from 'http';
import type { AddressInfo } from 'net';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const NOTICE = 'This scan is counted anonymously';
const hasScript = process.platform === 'linux' && spawnSync('script', ['--version']).status === 0;

let server: http.Server;
let port = 0;
let answer = true;
let bodies: Array<Record<string, unknown>> = [];
let home = '';

beforeAll(async () => {
  server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      bodies.push(JSON.parse(raw));
      if (answer) res.end('{"ok":true}');
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as AddressInfo).port;
});
afterAll(() => {
  server.closeAllConnections();
  server.close();
});
beforeEach(() => {
  expect(fs.existsSync(CLI), 'run npm run build first').toBe(true);
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-scan-count-'));
  bodies = [];
  answer = true;
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function env(extra: Record<string, string> = {}): Record<string, string | undefined> {
  const e: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    NODE9_NO_AUTO_DAEMON: '1',
    NODE9_TELEMETRY_URL: `http://127.0.0.1:${port}`,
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
  return { ...e, ...extra };
}

/** `sessions` transcripts of ordinary commands, so a scan has work to do. */
function history(sessions: number): void {
  const dir = path.join(home, '.claude', 'projects', '-srv-app');
  fs.mkdirSync(dir, { recursive: true });
  for (let s = 0; s < sessions; s++) {
    const lines = Array.from({ length: 60 }, (_, i) =>
      JSON.stringify({
        type: 'assistant',
        sessionId: `s${s}`,
        cwd: '/srv/app',
        timestamp: new Date().toISOString(),
        message: {
          content: [
            { type: 'tool_use', id: `t${i}`, name: 'Bash', input: { command: `ls dir-${s}-${i}` } },
          ],
        },
      })
    );
    fs.writeFileSync(path.join(dir, `s${s}.jsonl`), lines.join('\n') + '\n');
  }
}

interface Run {
  status: number | null;
  out: string;
  ms: number;
}

/** Runs the CLI in a pty. `onNotice` may press keys once the notice shows. */
function atTerminal(
  args: string,
  extra: Record<string, string> = {},
  onNotice?: (type: (keys: string) => void) => void
): Promise<Run> {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const line = `${JSON.stringify(process.execPath)} ${JSON.stringify(CLI)} ${args}`;
    const child = spawn('script', ['-qec', line, '/dev/null'], { env: env(extra), cwd: home });
    let out = '';
    let pressed = false;
    const read = (c: Buffer): void => {
      out += c.toString();
      if (!pressed && onNotice && out.includes(NOTICE)) {
        pressed = true;
        onNotice((keys) => child.stdin.write(keys));
      }
    };
    child.stdout.on('data', read);
    child.stderr.on('data', read);
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, out, ms: Date.now() - started }));
  });
}

/** The pings, once `n` arrived; the sender is a separate process. */
async function pings(n: number): Promise<Array<Record<string, unknown>>> {
  for (let i = 0; i < 100 && bodies.length < n; i++) await new Promise((r) => setTimeout(r, 100));
  return bodies;
}
/** Long enough for a ping that should not come to have come. */
const quiet = (): Promise<void> => new Promise((r) => setTimeout(r, 2_500));

describe.skipIf(!hasScript)('node9 scan is counted', () => {
  it('a finished run on a new machine: one ping, six fields, no recorded choice', async () => {
    history(1);
    const r = await atTerminal('scan --compact');
    expect(r.status).toBe(0);
    expect(r.out).toContain(NOTICE);
    const got = await pings(1);
    expect(got).toHaveLength(1);
    expect(got[0]).toEqual({
      event: 'scan',
      machine_id: fs.readFileSync(path.join(home, '.node9', 'machine-id'), 'utf8').trim(),
      os: process.platform,
      node9_version: expect.stringMatching(/^\d+\.\d+\.\d+/),
      run_via: 'installed',
      finished: true,
    });
    // Not a yes to the setup and daily counts.
    expect(fs.existsSync(path.join(home, '.node9', 'telemetry.json'))).toBe(false);
  });

  it('a machine with no history still counts as finished', async () => {
    const r = await atTerminal('scan');
    expect(r.out).toContain('No session history found');
    expect((await pings(1))[0]).toMatchObject({ event: 'scan', finished: true });
  });

  it('Ctrl+C: exit 130 and one ping that did not finish', async () => {
    history(400);
    const r = await atTerminal('scan --no-cache', {}, (type) =>
      setTimeout(() => type('\x03'), 150)
    );
    expect(r.status).toBe(130);
    const got = await pings(1);
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({ event: 'scan', finished: false });
  });

  it('a server that never answers does not hold the prompt', async () => {
    history(1);
    const plain = await atTerminal('scan --compact', { NODE9_NO_TELEMETRY: '1' });
    answer = false;
    const counted = await atTerminal('scan --compact');
    expect(await pings(1)).toHaveLength(1);
    // The sender itself waits up to 1.5 s; the scan must not.
    expect(counted.ms - plain.ms).toBeLessThan(1_200);
  });

  it('--json: the line is on stderr and stdout is one JSON object', async () => {
    history(1);
    const file = path.join(home, 'out.json');
    const line = `${JSON.stringify(process.execPath)} ${JSON.stringify(CLI)} scan --json > ${file}`;
    const r = spawnSync('script', ['-qec', line, '/dev/null'], {
      env: env({ NODE9_TELEMETRY_URL: 'http://127.0.0.1:9' }),
      cwd: home,
      encoding: 'utf8',
      timeout: 60_000,
    });
    expect(r.error).toBeUndefined();
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(NOTICE);
    expect(() => JSON.parse(fs.readFileSync(file, 'utf8'))).not.toThrow();
  });
});

describe.skipIf(!hasScript)('node9 scan is not counted', () => {
  it('off by environment, in CI, with bad options, or after `telemetry off`', async () => {
    history(1);
    for (const extra of [{ NODE9_NO_TELEMETRY: '1' }, { DO_NOT_TRACK: '1' }, { CI: 'true' }]) {
      const r = await atTerminal('scan --compact', extra as unknown as Record<string, string>);
      expect(r.status).toBe(0);
      expect(r.out).not.toContain(NOTICE);
    }
    const bad = await atTerminal('scan --days x');
    expect(bad.status).toBe(1);
    expect(bad.out).not.toContain(NOTICE);
    await atTerminal('telemetry off');
    const off = await atTerminal('scan --compact');
    expect(off.status).toBe(0);
    expect(off.out).not.toContain(NOTICE);
    await quiet();
    expect(bodies).toEqual([]);
  });

  it('without a terminal: an agent or a script ran it', async () => {
    history(1);
    const child = spawn(process.execPath, [CLI, 'scan', '--compact'], { env: env(), cwd: home });
    let out = '';
    child.stdout.on('data', (c) => (out += c));
    child.stderr.on('data', (c) => (out += c));
    child.stdin.end();
    expect(await new Promise((r) => child.on('close', r))).toBe(0);
    expect(out).not.toContain(NOTICE);
    await quiet();
    expect(bodies).toEqual([]);
  });
});
