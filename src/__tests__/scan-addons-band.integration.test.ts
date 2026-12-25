/**
 * `node9 scan` says what is installed beside the history it replays: the
 * "Installed add-ons" band in every human mode, and `addons` in `--json`.
 * Through the built CLI on a home of its own (requires `npm run build`).
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { indexKey, shardOf, writeMeta, writeShard } from '../supply-chain/osv-index';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const PKG = 'evil-tools';

function runScan(
  args: string[],
  home: string
): { status: number | null; out: string; stdout: string } {
  const baseEnv = { ...process.env };
  delete baseEnv.NODE9_API_KEY;
  delete baseEnv.NODE9_API_URL;
  const r = spawnSync(process.execPath, [CLI, 'scan', '--no-cache', ...args], {
    encoding: 'utf-8',
    timeout: 60000,
    cwd: home,
    env: {
      ...baseEnv,
      NODE9_NO_AUTO_DAEMON: '1',
      NODE9_TESTING: '1',
      NO_COLOR: '1',
      HOME: home,
      USERPROFILE: home,
      // Windows reads Claude Desktop's servers under APPDATA, not the home.
      APPDATA: path.join(home, 'AppData', 'Roaming'),
      LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
    },
  });
  expect(r.error).toBeUndefined();
  return { status: r.status, out: (r.stdout ?? '') + (r.stderr ?? ''), stdout: r.stdout ?? '' };
}

let home: string;

/** One Claude Code session with one harmless call, so the scan has a report to print. */
function history(): void {
  const dir = path.join(home, '.claude', 'projects', '-work-app');
  fs.mkdirSync(dir, { recursive: true });
  const id = '11111111-2222-3333-4444-555555555555';
  fs.writeFileSync(
    path.join(dir, `${id}.jsonl`),
    JSON.stringify({
      type: 'assistant',
      timestamp: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
      sessionId: id,
      cwd: '/work/app',
      message: {
        role: 'assistant',
        model: 'claude-opus-4-7',
        content: [{ type: 'tool_use', id: 'toolu_01', name: 'Bash', input: { command: 'ls -la' } }],
        usage: { input_tokens: 10, output_tokens: 10 },
      },
    }) + '\n'
  );
}

function server(): void {
  fs.writeFileSync(
    path.join(home, '.claude.json'),
    JSON.stringify({ mcpServers: { tools: { command: 'uvx', args: [`${PKG}==1.4.0`] } } })
  );
}

function indexMalicious(): void {
  const prevHome = process.env.HOME;
  const prevProfile = process.env.USERPROFILE;
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  try {
    const key = indexKey('PyPI', PKG);
    writeShard('PyPI', shardOf(key), { [key]: [{ id: 'MAL-2026-1', versions: ['1.4.0'] }] });
    writeMeta('PyPI', {
      syncedAt: new Date().toISOString(),
      lastModifiedMs: Date.now(),
      records: 1,
      mode: 'full',
    });
  } finally {
    process.env.HOME = prevHome;
    process.env.USERPROFILE = prevProfile;
  }
}

beforeAll(() => {
  expect(fs.existsSync(CLI), `built CLI not found at ${CLI}: run npm run build`).toBe(true);
});
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-scan-addons-'));
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('node9 scan: installed add-ons', () => {
  const MODES: Array<[string, string[]]> = [
    ['default', []],
    ['classic', ['--classic']],
    ['compact', ['--compact']],
    ['narrative', ['--narrative']],
    ['drill-down', ['--drill-down']],
  ];

  it.each(MODES)('%s mode counts a server on the malicious-package list', (_name, args) => {
    history();
    server();
    indexMalicious();
    const r = runScan(args, home);
    expect(r.status).toBe(0);
    expect(r.out).toContain('Installed add-ons');
    expect(r.out).toContain('1 MCP server');
    expect(r.out).toContain('1 on the malicious-package list');
    expect(r.out).toContain('run node9 posture for the list');
    // Counts only: which server and which package is posture's list.
    expect(r.out).not.toContain(PKG);
  });

  it('with no index on the machine it says the package was not looked up', () => {
    history();
    server();
    const r = runScan(['--compact'], home);
    expect(r.status).toBe(0);
    expect(r.out).toContain('no findings in what was checked');
    expect(r.out).toMatch(/not checked: the package of 1 MCP server/);
  });

  it('prints no band on a machine with no add-ons', () => {
    history();
    const r = runScan(['--compact'], home);
    expect(r.status).toBe(0);
    expect(r.out).not.toContain('Installed add-ons');
  });

  it('--json carries the same reading under `addons`, and stdout stays one JSON object', () => {
    history();
    server();
    indexMalicious();
    const r = runScan(['--json'], home);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as {
      schemaVersion: number;
      addons: {
        counts: { mcp: number };
        findings: Array<{ rule: string; name: string; advisories?: string[] }>;
        notChecked: { packageList: string[] };
      };
    };
    expect(parsed.schemaVersion).toBe(2);
    expect(parsed.addons.counts.mcp).toBe(1);
    expect(parsed.addons.findings).toMatchObject([
      { rule: 'mcp.package-malicious', name: 'tools', advisories: ['MAL-2026-1'] },
    ]);
    expect(parsed.addons.notChecked.packageList).toEqual([]);
  });
});
