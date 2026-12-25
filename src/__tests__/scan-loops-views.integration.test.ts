/**
 * `node9 scan` counts loops the same way in the views that are printed by the
 * command itself: `--drill-down`, `--json`, and the record it keeps for the
 * trend line. Through the built CLI on a home of its own (requires
 * `npm run build`).
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const FILE = '/work/app/proposal.md';

function runScan(args: string[], home: string): { status: number | null; stdout: string } {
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
  return { status: r.status, stdout: r.stdout ?? '' };
}

let home: string;

/** One Claude Code session: six different edits of one file, then one command three times. */
function history(): void {
  const dir = path.join(home, '.claude', 'projects', '-work-app');
  fs.mkdirSync(dir, { recursive: true });
  const id = '11111111-2222-3333-4444-555555555555';
  const start = Date.now() - 60 * 60 * 1000;
  const inputs: Array<[string, Record<string, unknown>]> = [
    ...Array.from({ length: 6 }, (_, i): [string, Record<string, unknown>] => [
      'Edit',
      { file_path: FILE, old_string: `para ${i}`, new_string: `new text ${i}` },
    ]),
    ...Array.from({ length: 3 }, (): [string, Record<string, unknown>] => [
      'Bash',
      { command: 'npm run lint' },
    ]),
  ];
  const lines = inputs.map(([name, input], i) =>
    JSON.stringify({
      type: 'assistant',
      timestamp: new Date(start + i * 5000).toISOString(),
      sessionId: id,
      cwd: '/work/app',
      message: {
        id: `m${i}`,
        role: 'assistant',
        model: 'claude-opus-4-7',
        content: [{ type: 'tool_use', id: `toolu_${i}`, name, input }],
        usage: { input_tokens: 10, output_tokens: 10 },
      },
    })
  );
  fs.writeFileSync(path.join(dir, `${id}.jsonl`), lines.join('\n') + '\n');
}

beforeAll(() => {
  expect(fs.existsSync(CLI), `built CLI not found at ${CLI}: run npm run build`).toBe(true);
});
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-scan-loops-'));
  history();
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('node9 scan: one loop count in every view', () => {
  it('--json: totals count the loop, the list keeps both kinds', () => {
    const r = runScan(['--json'], home);
    expect(r.status).toBe(0);
    const json = JSON.parse(r.stdout);
    expect(json.totals.loops).toBe(1);
    expect(json.summary.byVerdict.loops).toBe(1);
    expect(json.summary.loops.map((l: { kind: string }) => l.kind).sort()).toEqual([
      'long-iteration',
      'loop',
    ]);
  });

  it('--drill-down: one repeated pattern, the edited file under its own heading', () => {
    const r = runScan(['--drill-down'], home);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('1 repeated pattern found');
    expect(r.stdout).toMatch(/1 loops?\b/);
    const [loopsPart, sustained] = r.stdout.split('Sustained work');
    expect(sustained, 'no "Sustained work" heading').toBeDefined();
    expect(loopsPart).not.toContain('proposal.md');
    expect(sustained).toContain('proposal.md');
    expect(sustained).toContain('not counted as loops');
  });

  it('the trend record keeps the loop count the scorecard shows', () => {
    const r = runScan(['--drill-down'], home);
    expect(r.status).toBe(0);
    const record = JSON.parse(
      fs.readFileSync(path.join(home, '.node9', 'scan-history.json'), 'utf-8')
    );
    const last = Array.isArray(record) ? record[record.length - 1] : record;
    expect(last.loops).toBe(1);
  });
});
