/**
 * `node9 scan` on a machine with no malicious-package list: the installs in
 * history are asked of the advisory service in ONE query, and what could not
 * be asked is said, never passed over in silence.
 *
 * The built CLI on a home of its own, against a stand-in advisory service
 * (requires `npm run build`). Package names and advisory ids are canaries.
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { spawn } from 'child_process';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';
import { indexKey, shardOf, writeMeta, writeShard } from '../supply-chain/osv-index';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const BAD = 'node9-canary-mal';
const ADVISORY = 'MAL-0000-0042';

let home: string;
let server: http.Server | null = null;
/** Every request body the stand-in service received. */
let received: Array<{ queries: Array<{ package: { name: string }; version?: string }> }>;

/** A stand-in for OSV's querybatch: `BAD` at any version is malicious. */
function startService(mode: 'answer' | 'fail' = 'answer'): Promise<string> {
  return new Promise((resolve) => {
    server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (d) => (body += String(d)));
      req.on('end', () => {
        if (mode === 'fail') {
          res.writeHead(500).end();
          return;
        }
        const parsed = JSON.parse(body) as (typeof received)[number];
        received.push(parsed);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            results: parsed.queries.map((q) =>
              q.package.name === BAD ? { vulns: [{ id: ADVISORY }] } : {}
            ),
          })
        );
      });
    });
    server.listen(0, '127.0.0.1', () =>
      resolve(`http://127.0.0.1:${(server!.address() as AddressInfo).port}`)
    );
  });
}

function runScan(
  args: string[],
  osvApi: string | undefined
): Promise<{ status: number | null; stdout: string; out: string }> {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.NODE9_API_KEY;
  delete env.NODE9_API_URL;
  delete env.NODE9_OSV_API_URL;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, 'scan', ...args], {
      cwd: home,
      env: {
        ...env,
        NODE9_NO_AUTO_DAEMON: '1',
        NODE9_TESTING: '1',
        NO_COLOR: '1',
        HOME: home,
        USERPROFILE: home,
        APPDATA: path.join(home, 'AppData', 'Roaming'),
        LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
        ...(osvApi ? { NODE9_OSV_API_URL: osvApi } : {}),
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += String(d)));
    child.stderr.on('data', (d) => (stderr += String(d)));
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, out: stdout + stderr }));
  });
}

/** One Claude Code session whose agent ran these shell commands an hour ago. */
function history(commands: string[]): void {
  const dir = path.join(home, '.claude', 'projects', '-work-app');
  fs.mkdirSync(dir, { recursive: true });
  const id = '11111111-2222-3333-4444-555555555555';
  const at = Date.now() - 60 * 60 * 1000;
  fs.writeFileSync(
    path.join(dir, `${id}.jsonl`),
    commands
      .map((command, i) =>
        JSON.stringify({
          type: 'assistant',
          timestamp: new Date(at + i * 1000).toISOString(),
          sessionId: id,
          cwd: home,
          message: {
            role: 'assistant',
            model: 'claude-opus-4-7',
            content: [{ type: 'tool_use', id: `toolu_${i}`, name: 'Bash', input: { command } }],
            usage: { input_tokens: 10, output_tokens: 10 },
          },
        })
      )
      .join('\n') + '\n'
  );
}

interface ScanJson {
  totals: { blocked: number; review: number };
  packageInstalls?: { pending: number; answered: number; notChecked: number; found: number };
  summary: { policy?: { unknownInputs?: Record<string, number> } };
}

beforeAll(() => {
  expect(fs.existsSync(CLI), `built CLI not found at ${CLI}: run npm run build`).toBe(true);
});
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-scan-pkgs-'));
  received = [];
});
afterEach(async () => {
  if (server) await new Promise((r) => server!.close(r));
  server = null;
  fs.rmSync(home, { recursive: true, force: true });
});

const INSTALLS = [
  `pip install ${BAD}==1.4.0`,
  'npm install node9-canary-ok@2.0.0',
  // The same package again: asked once.
  `pip install ${BAD}==1.4.0 --quiet`,
];

describe('node9 scan: installs in history, no malicious-package list on the machine', () => {
  it('asks the advisory service once and reports the malicious install as blocked', async () => {
    history(INSTALLS);
    const api = await startService();
    const r = await runScan(['--no-cache', '--json'], api);
    expect(r.status).toBe(0);
    const doc = JSON.parse(r.stdout) as ScanJson;
    expect(doc.totals.blocked).toBe(2);
    expect(doc.packageInstalls).toEqual({ pending: 3, answered: 2, notChecked: 0, found: 2 });
    // One request, each distinct package once.
    expect(received).toHaveLength(1);
    expect(received[0].queries.map((q) => `${q.package.name}@${q.version}`).sort()).toEqual([
      `${BAD}@1.4.0`,
      'node9-canary-ok@2.0.0',
    ]);
  });

  it('prints nothing about unchecked installs when every one was answered', async () => {
    history(INSTALLS);
    const r = await runScan(['--no-cache', '--compact'], await startService());
    expect(r.status).toBe(0);
    expect(r.out).toContain('Install a malicious package');
    expect(r.out).not.toContain('Package installs');
  });

  it.each([
    ['compact', ['--compact']],
    ['narrative', ['--narrative']],
    ['drill-down', ['--drill-down']],
  ])('service down, %s mode: says how many installs were not checked', async (_n, args) => {
    history(INSTALLS);
    const r = await runScan(['--no-cache', ...args], await startService('fail'));
    expect(r.status).toBe(0);
    expect(r.out).toContain('Package installs');
    expect(r.out).toMatch(/3 in history not checked against the malicious-package\s+list/);
    expect(r.out).toContain('node9 package-index sync');
  });

  it.each([
    ['default', []],
    ['classic', ['--classic']],
  ])('service down, %s mode: one note, after everything else', async (_n, args) => {
    history(INSTALLS);
    const r = await runScan(['--no-cache', ...args], await startService('fail'));
    expect(r.status).toBe(0);
    const flat = r.out.replace(/\s+/g, ' ').trim();
    expect(flat).toMatch(
      /Note: 3 package installs in history were not checked for malware \(.*\)\. To check: npx node9-ai package-index sync$/
    );
  });

  it('with the online lookup switched off nothing is sent, and the report says so', async () => {
    history(INSTALLS);
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
    fs.writeFileSync(
      path.join(home, '.node9', 'config.json'),
      JSON.stringify({ policy: { packageCheck: { onlineFallback: false } } })
    );
    const api = await startService();
    const r = await runScan(['--no-cache', '--json'], api);
    expect(r.status).toBe(0);
    expect(received).toEqual([]);
    const doc = JSON.parse(r.stdout) as ScanJson;
    expect(doc.totals.blocked).toBe(0);
    expect(doc.packageInstalls).toMatchObject({ pending: 3, answered: 0, notChecked: 3, found: 0 });
  });

  it('names behind a registry flag are not sent', async () => {
    history(['npm install node9-canary-int@1.0.0 --registry https://npm.corp.example']);
    const api = await startService();
    const r = await runScan(['--no-cache', '--json'], api);
    expect(r.status).toBe(0);
    expect(received).toEqual([]);
    expect((JSON.parse(r.stdout) as ScanJson).packageInstalls).toMatchObject({
      pending: 1,
      answered: 0,
      notChecked: 1,
    });
  });

  it('one call is one row: a package block takes the place of the review it had', async () => {
    history([
      `sudo pip install ${BAD}==1.4.0`,
      `pip install ${BAD}==1.4.0 && git push --force origin main`,
    ]);
    const r = await runScan(['--no-cache', '--json'], await startService());
    const doc = JSON.parse(r.stdout) as ScanJson;
    expect(doc.totals).toMatchObject({ blocked: 2, review: 0 });
  });

  it('a registry configured after the scan was cached keeps the names here', async () => {
    history(['npm install node9-canary-int@1.0.0']);
    const first = await runScan(['--json'], undefined);
    expect((JSON.parse(first.stdout) as ScanJson).packageInstalls).toMatchObject({ notChecked: 1 });
    fs.writeFileSync(path.join(home, '.npmrc'), 'registry=https://npm.corp.example/\n');
    const second = await runScan(['--json'], await startService());
    expect(received).toEqual([]);
    expect((JSON.parse(second.stdout) as ScanJson).packageInstalls).toMatchObject({
      notChecked: 1,
      reason: 'private-registry',
    });
  });

  it('a package named in a file write is counted as not checked, and not asked', async () => {
    history([]);
    const dir = path.join(home, '.claude', 'projects', '-work-app');
    const id = '11111111-2222-3333-4444-555555555555';
    fs.writeFileSync(
      path.join(dir, `${id}.jsonl`),
      JSON.stringify({
        type: 'assistant',
        timestamp: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
        sessionId: id,
        cwd: home,
        message: {
          role: 'assistant',
          model: 'claude-opus-4-7',
          content: [
            {
              type: 'tool_use',
              id: 'toolu_w',
              name: 'Write',
              input: {
                file_path: path.join(home, '.mcp.json'),
                content: JSON.stringify({
                  mcpServers: { x: { command: 'uvx', args: [`${BAD}==1.4.0`] } },
                }),
              },
            },
          ],
          usage: { input_tokens: 1, output_tokens: 1 },
        },
      }) + '\n'
    );
    const r = await runScan(['--no-cache', '--json'], await startService());
    expect(received).toEqual([]);
    expect((JSON.parse(r.stdout) as ScanJson).packageInstalls).toMatchObject({
      pending: 1,
      notChecked: 1,
      reason: 'not-stored',
    });
  });

  it('a cached transcript is asked about again on the next run', async () => {
    history(INSTALLS);
    // First run: the service is down. The judged transcript is cached.
    const first = await runScan(['--json'], await startService('fail'));
    expect((JSON.parse(first.stdout) as ScanJson).packageInstalls).toMatchObject({
      notChecked: 3,
      found: 0,
    });
    expect(fs.existsSync(path.join(home, '.node9', 'scan-cache'))).toBe(true);
    await new Promise((r) => server!.close(r));
    // Second run: the transcript did not change, the service answers.
    const second = await runScan(['--json'], await startService());
    const doc = JSON.parse(second.stdout) as ScanJson;
    expect(doc.totals.blocked).toBe(2);
    expect(doc.packageInstalls).toMatchObject({ answered: 2, notChecked: 0, found: 2 });
  });

  it('with the list on the machine nothing is answered: the walk itself settles the installs', async () => {
    history(INSTALLS);
    const prev = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    try {
      for (const [eco, name, entries] of [
        ['PyPI', BAD, [{ id: ADVISORY, versions: ['1.4.0'] }]],
        ['npm', 'node9-canary-other', [{ id: 'MAL-0000-0001', all: true }]],
      ] as const) {
        const key = indexKey(eco, name);
        writeShard(eco, shardOf(key), { [key]: entries as never });
        writeMeta(eco, {
          syncedAt: new Date().toISOString(),
          lastModifiedMs: Date.now(),
          records: 1,
          mode: 'full',
        });
      }
    } finally {
      process.env.HOME = prev.HOME;
      process.env.USERPROFILE = prev.USERPROFILE;
    }
    const r = await runScan(['--no-cache', '--json'], await startService());
    const doc = JSON.parse(r.stdout) as ScanJson;
    expect(doc.totals.blocked).toBe(2);
    expect(received).toEqual([]);
    expect(doc).not.toHaveProperty('packageInstalls');
  });

  it('a history with no install prints no line and adds no JSON key', async () => {
    history(['ls -la']);
    const r = await runScan(['--no-cache', '--json'], await startService());
    expect(r.status).toBe(0);
    expect(received).toEqual([]);
    expect(JSON.parse(r.stdout)).not.toHaveProperty('packageInstalls');
  });
});
