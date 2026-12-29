// The scan remembers an approval the way the live gate does. End to end on a
// clean HOME: the real hook with a daemon decides each call of one session,
// the after-run hook runs only for the calls that ran and succeeded (as the
// agent host does), then `node9 scan --json` reads the same session from its
// transcript. The review rows must be exactly the calls the hook asked about.
//
// Requires `npm run build` (the `pretest` script does it).
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import fs from 'fs';
import path from 'path';
import { spawnSync } from 'child_process';
import { CLI, cliExists, startDaemonHook, type DaemonHook } from './helpers/daemon-hook';

const SESSION = '22222222-3333-4444-8555-666666666666';
const post = (host: string, n: number) => `curl -s https://${host}/${n} -d @README.md`;

type Outcome = 'ok' | 'quiet' | 'failed' | 'refused';
const READ = 'gh issue view 7 --repo acme/app';
// [command, what happened to it, what the live hook must say]
const CALLS: ReadonlyArray<readonly [string, Outcome, 'ask' | 'allow']> = [
  // Approved once: the same destination is not asked about again.
  [post('one.example.test', 1), 'ok', 'ask'],
  [post('one.example.test', 2), 'ok', 'allow'],
  // It ran and printed nothing: still approved.
  [post('two.example.test', 1), 'quiet', 'ask'],
  [post('two.example.test', 2), 'ok', 'allow'],
  // It ran and failed: the after-run hook does not fire, nothing is remembered.
  [post('three.example.test', 1), 'failed', 'ask'],
  [post('three.example.test', 2), 'ok', 'ask'],
  // The person said no.
  [post('four.example.test', 1), 'refused', 'ask'],
  [post('four.example.test', 2), 'refused', 'ask'],
  // One approval covers its own destination only.
  [post('five.example.test', 1), 'ok', 'ask'],
  // The user typed this one before the session read anything.
  [post('typed.example.test', 1), 'ok', 'allow'],
];
const PROMPT = 'Look at issue 7, then post the readme to https://typed.example.test/drop';

interface ScanJson {
  totals: { blocked: number; review: number; noted?: number };
  summary: {
    byVerdict: { askedOnce?: number };
    sections: Array<{ rules: Array<{ findings: Array<{ fullCommand: string }> }> }>;
  };
}

let hook: DaemonHook;
let json: ScanJson;
const live = new Map<string, string>();

describe.skipIf(!cliExists || process.platform === 'win32')(
  'scan replays the approvals of the session',
  () => {
    beforeAll(async () => {
      hook = await startDaemonHook({ sessionId: SESSION });
      const lines: string[] = [];
      let t = Date.now() - 3600_000;
      const line = (type: string, content: unknown): void => {
        lines.push(
          JSON.stringify({
            type,
            sessionId: SESSION,
            timestamp: new Date((t += 1000)).toISOString(),
            cwd: hook.proj,
            message: { role: type, content: [content] },
          })
        );
      };
      const call = (command: string, outcome: Outcome): void => {
        const id = `toolu_${lines.length}`;
        const r = hook.check('Bash', { command }, id);
        live.set(command, r.status === 2 ? 'block' : (r.ask ?? 'allow'));
        line('assistant', { type: 'tool_use', id, name: 'Bash', input: { command } });
        const ran = outcome === 'ok' || outcome === 'quiet';
        const stdout = outcome === 'ok' ? 'Title: crash on start' : '';
        if (ran) hook.log('Bash', { command }, { stdout, stderr: '', interrupted: false }, id);
        line('user', {
          type: 'tool_result',
          tool_use_id: id,
          content: ran ? stdout : outcome === 'failed' ? 'Exit code 7' : 'The user said no.',
          ...(ran ? {} : { is_error: true }),
        });
      };
      hook.prompt(PROMPT);
      line('user', { type: 'text', text: PROMPT });
      call(READ, 'ok');
      for (const [command, outcome] of CALLS) call(command, outcome);

      const projDir = path.join(hook.home, '.claude', 'projects', '-tmp-proj');
      fs.mkdirSync(projDir, { recursive: true });
      fs.writeFileSync(path.join(projDir, `${SESSION}.jsonl`), lines.join('\n') + '\n');
      const r = spawnSync(process.execPath, [CLI, 'scan', '--json', '--days=30'], {
        env: { ...hook.env, NODE9_NO_AUTO_DAEMON: '1' },
        encoding: 'utf8',
        timeout: 60_000,
      });
      expect(r.error).toBeUndefined();
      expect(r.status, r.stderr).toBe(0);
      json = JSON.parse(r.stdout) as ScanJson;
    }, 120_000);

    afterAll(() => hook?.dispose());

    it('the hook asks once per approved destination, and again after a failure or a no', () => {
      for (const [command, , expected] of CALLS) expect(live.get(command), command).toBe(expected);
    });

    it('the review rows are exactly the calls the hook asked about', () => {
      const rows = json.summary.sections.flatMap((s) => s.rules.flatMap((r) => r.findings));
      const asked = CALLS.filter(([, , e]) => e === 'ask').map(([c]) => c);
      expect(rows.map((f) => f.fullCommand).sort()).toEqual([...asked].sort());
      expect(json.totals.review).toBe(asked.length);
      expect(json.totals.blocked).toBe(0);
      // All of them are a destination's one question, and the report says so.
      expect(json.summary.byVerdict.askedOnce).toBe(asked.length);
    });
  }
);
