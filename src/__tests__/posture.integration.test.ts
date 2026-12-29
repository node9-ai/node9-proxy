/**
 * Integration tests for `node9 posture` — spawns the built CLI subprocess
 * (`dist/cli.js`) against an isolated HOME so the scorecard is deterministic.
 *
 * Requires `npm run build` first (asserts dist/cli.js exists).
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { indexKey, shardOf, writeMeta, writeShard } from '../supply-chain/osv-index';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

interface RunResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runPosture(
  args: string[],
  home: string,
  cwd = home,
  extraEnv: Record<string, string> = {}
): RunResult {
  const baseEnv = { ...process.env };
  delete baseEnv.NODE9_API_KEY;
  delete baseEnv.NODE9_API_URL;
  // `npx vitest` sets npm_command to `exec`, which the report reads as "ran
  // through npx": a test that depends on it sets it. Dropped in any letter
  // case: on Windows vitest adds an upper-case copy of every variable, names
  // there ignore case, and the copy would win over the value a test sets.
  for (const name of Object.keys(baseEnv)) {
    if (name.toLowerCase() === 'npm_command') delete baseEnv[name];
  }
  const result = spawnSync(process.execPath, [CLI, 'posture', ...args], {
    encoding: 'utf-8',
    timeout: 60000,
    cwd,
    env: {
      ...baseEnv,
      NODE9_NO_AUTO_DAEMON: '1',
      NODE9_TESTING: '1',
      HOME: home,
      USERPROFILE: home,
      // Windows reads the Claude Desktop config under APPDATA, not under the
      // home folder. Left as the runner's own, a test file running beside this
      // one that wires the app there makes this bare home look wired.
      APPDATA: path.join(home, 'AppData', 'Roaming'),
      LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
      ...extraEnv,
    },
  });
  if (result.status === null) {
    console.error(`[runPosture Fail] ${result.error?.message} (signal ${result.signal})`);
  }
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

describe('node9 posture (integration)', () => {
  let home: string;

  beforeAll(() => {
    expect(fs.existsSync(CLI), `built CLI not found at ${CLI} — run npm run build`).toBe(true);
  });

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'posture-int-'));
  });

  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('prints a scorecard with a score and the posture header', () => {
    const r = runPosture([], home);
    expect(r.status).not.toBeNull();
    expect(r.stdout).toContain('Node9 Posture');
    expect(r.stdout).toMatch(/Score: \d+\/100/);
  });

  it('a Docker config that only names a credential helper is not a credential finding', () => {
    fs.mkdirSync(path.join(home, '.docker'));
    fs.writeFileSync(
      path.join(home, '.docker', 'config.json'),
      JSON.stringify({ auths: {}, credsStore: 'desktop' })
    );
    const r = runPosture(['--json'], home);
    expect(r.status).not.toBeNull();
    const parsed = JSON.parse(r.stdout) as { findings: Array<{ title: string }> };
    expect(parsed.findings.some((f) => /credential file/.test(f.title))).toBe(false);
    const text = runPosture([], home).stdout;
    expect(text).not.toContain('credential file');
    expect(text).not.toContain('read the credentials');
  });

  it('a Docker config with a stored login is reported in its own words', () => {
    setUpOnce();
    fs.mkdirSync(path.join(home, '.docker'));
    fs.writeFileSync(
      path.join(home, '.docker', 'config.json'),
      JSON.stringify({ auths: { 'registry.example.test': { auth: 'Zml4dHVyZTpmaXh0dXJl' } } })
    );
    const r = runPosture(['--json'], home);
    expect(r.status).not.toBeNull();
    const parsed = JSON.parse(r.stdout) as {
      findings: Array<{ title: string; what?: string; fix?: string }>;
    };
    const row = parsed.findings.find((f) => /credential file/.test(f.title));
    expect(row?.title).toBe('1 credential file readable by the agent');
    expect(row?.what).toBe('Your Docker registry login can be read by programs you run.');
    expect(row?.fix).toContain('the agent then needs your approval to read this file');
    expect(row?.fix).not.toContain('blocks');
  });

  it('emits valid JSON with --json containing score, findings, and all checks', () => {
    const r = runPosture(['--json'], home);
    const parsed = JSON.parse(r.stdout);
    expect(typeof parsed.score).toBe('number');
    expect(Array.isArray(parsed.findings)).toBe(true);
    expect(typeof parsed.tier).toBe('string');
    // 8 Phase-0 checks + 5 governed-config dimensions (Report UI v2 · P3):
    // Data, Approvals, Tool governance, Files, Cost; + 3 OWASP phase-1 checks
    // (node9Firewall#320): Agent permissions, Outside content, Instruction files.
    expect(parsed.checksRun).toBe(17); // Agent-to-agent joined (node9Firewall#428)
    // Every finding names its OWASP risk.
    for (const f of parsed.findings) expect(f.owasp).toMatch(/^ASI(0[1-9]|10)$/);
  });

  // node9 was set up on this machine at some point and no agent is wired now:
  // the full report, where "not in-path" is the alarm.
  const setUpOnce = () => {
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
    fs.writeFileSync(path.join(home, '.node9', 'config.json'), JSON.stringify({ version: '2' }));
  };

  it('set up once and not wired now: the first action is install-aware', () => {
    setUpOnce();
    const parsed = JSON.parse(runPosture(['--json'], home).stdout);
    // The reader may have no `node9` on PATH, so the action leads with the
    // install: the rest of the scorecard's `node9 …` fixes work after it.
    expect(parsed.headline).toBeTruthy();
    expect(parsed.headline.action).toMatch(/npm i -g node9-ai/i);
    expect(parsed.headline.action).toMatch(/node9 init/i);
    expect(parsed.unguarded).toBeUndefined();
  });

  it('set up once and not wired now: critical, exits 2', () => {
    // No node9 hooks/MCP for any agent, so the Coverage check is critical
    // ("not in-path") → critical tier → process.exitCode = 2. Deterministic
    // regardless of the default policy.
    setUpOnce();
    const r = runPosture(['--json'], home);
    const parsed = JSON.parse(r.stdout);
    expect(parsed.tier).toBe('critical');
    expect(r.status).toBe(2);
    expect(parsed.findings.some((f: { category: string }) => f.category === 'Coverage')).toBe(true);
  });

  // A machine where node9 was never set up (the `npx node9-ai posture`
  // reader): scored on what is on the machine, not on node9 being absent.
  describe('node9 was never set up here', () => {
    const NODE9_STEP = /node9 (init|shield|egress|jail|sandbox|daemon)|npm i -g/;
    // A key in the shape the secret scanner knows, built here so this file
    // holds no key-shaped literal.
    const FAKE_AWS_KEY = 'AKIA' + 'J2XZKZMV' + 'P3NQRSTU';

    // "The agent runs as root" is a row about the machine: a test run as
    // root is not a clean machine.
    const asRoot = process.getuid?.() === 0;

    it.skipIf(asRoot)('a clean machine is not critical, exits 0, and no row is about node9', () => {
      const r = runPosture(['--json'], home);
      const parsed = JSON.parse(r.stdout);
      expect(parsed.tier).not.toBe('critical');
      expect(r.status).toBe(0);
      expect(parsed.unguarded.notScored).toEqual(
        expect.arrayContaining(['Coverage', 'Egress', 'Cost'])
      );
      const categories = parsed.findings.map((f: { category: string }) => f.category);
      for (const c of ['Coverage', 'Egress', 'Cost', 'Approval gate'])
        expect(categories).not.toContain(c);
      for (const f of parsed.findings) expect(f.fix ?? '').not.toMatch(NODE9_STEP);
      if (parsed.headline) expect(parsed.headline.action).not.toMatch(NODE9_STEP);
    });

    it('a plaintext key in a file: critical, exits 2, and the first advice is about the key', () => {
      const clean = JSON.parse(runPosture(['--json'], home).stdout);
      fs.writeFileSync(path.join(home, '.env'), `AWS_ACCESS_KEY_ID=${FAKE_AWS_KEY}\n`);
      const r = runPosture(['--json'], home);
      const parsed = JSON.parse(r.stdout);
      expect(parsed.tier).toBe('critical');
      expect(r.status).toBe(2);
      expect(parsed.score).toBeLessThan(clean.score);
      expect(parsed.headline.action).toMatch(/^Move each secret out of the file/);
      expect(parsed.headline.action).not.toMatch(NODE9_STEP);
      expect(r.stdout).not.toContain(FAKE_AWS_KEY);
    });

    // Opening a FIFO nobody writes to blocks for good unless it is opened
    // without waiting: a pipe in the key folder must not hang the report.
    it.skipIf(process.platform === 'win32')('a named pipe in ~/.ssh does not hold the run', () => {
      const ssh = path.join(home, '.ssh');
      fs.mkdirSync(ssh);
      const made = spawnSync('mkfifo', [path.join(ssh, 'agent-pipe')]);
      expect(made.error).toBeUndefined();
      expect(made.status).toBe(0);
      fs.writeFileSync(
        path.join(ssh, 'id_work'),
        '-----BEGIN OPENSSH ' + 'PRIVATE KEY-----\nplaceholder\n'
      );
      const r = runPosture(['--json'], home);
      expect(r.status).not.toBeNull();
      const row = (
        JSON.parse(r.stdout) as { findings: Array<{ title: string; detail: string[] }> }
      ).findings.find((f) => /credential file/.test(f.title));
      expect(row?.detail).toEqual([path.join('~', '.ssh', 'id_work')]);
    });

    it('node9 is installed and not set up: the last line says to run it', () => {
      const out = runPosture([], home).stdout;
      expect(out).toContain('node9 is one: run node9 to set it up');
      expect(out).not.toContain('npm install');
    });

    it('a run that carries a node9 API key gets the full report', () => {
      const r = runPosture(['--json'], home, home, {
        NODE9_API_KEY: 'test-key',
        NODE9_API_URL: 'http://127.0.0.1:9',
      });
      const parsed = JSON.parse(r.stdout);
      expect(parsed.unguarded).toBeUndefined();
      expect(parsed.tier).toBe('critical');
      expect(r.status).toBe(2);
    });

    it('a stored Docker login: the step is about that file, with no SSH advice', () => {
      fs.mkdirSync(path.join(home, '.docker'));
      fs.writeFileSync(
        path.join(home, '.docker', 'config.json'),
        JSON.stringify({ auths: { 'registry.example.test': { auth: 'Zml4dHVyZTpmaXh0dXJl' } } })
      );
      const parsed = JSON.parse(runPosture(['--json'], home).stdout) as {
        findings: Array<{ title: string; fix?: string }>;
      };
      const row = parsed.findings.find((f) => /credential file/.test(f.title));
      expect(row?.fix).toBe(
        'Delete the ones you no longer use. Any program you run can read the rest.'
      );
    });

    it('the text report offers node9 once, at the end, and tells no one to run a node9 command', () => {
      fs.writeFileSync(path.join(home, '.env'), `AWS_ACCESS_KEY_ID=${FAKE_AWS_KEY}\n`);
      const out = runPosture([], home, home, { npm_command: 'exec' }).stdout;
      const end = out.indexOf('No runtime guard found on this machine');
      expect(end).toBeGreaterThan(0);
      expect(out.slice(0, end)).not.toMatch(NODE9_STEP);
      expect(out.slice(0, end)).not.toContain('npm install');
      expect(out.match(/npm install -g node9-ai/g)).toHaveLength(1);
      expect(out).not.toContain('auth/signup');
    });
  });

  it('--ship with no credentials nudges on stderr, keeps stdout clean JSON, exits 2', () => {
    // No NODE9_API_KEY and no credentials file. --ship must not break the
    // command: the login nudge goes to stderr so --json stdout stays a clean,
    // parseable document, and the critical exit code is unchanged.
    setUpOnce();
    const r = runPosture(['--ship', '--json'], home);
    // stdout is still a single valid JSON document (no status text mixed in).
    const parsed = JSON.parse(r.stdout);
    expect(typeof parsed.score).toBe('number');
    // The ship status / nudge is on stderr, not stdout.
    expect(r.stdout).not.toMatch(/node9 login/i);
    expect(r.stderr).toMatch(/node9 login/i);
    // --ship is best-effort and never changes the exit semantics.
    expect(r.status).toBe(2);
  });

  // The add-on checks as posture rows (installed-addons-in-reports-design).
  describe('an MCP server that runs a package on the malicious-package list', () => {
    const PKG = 'evil-tools';

    function server(): void {
      fs.writeFileSync(
        path.join(home, '.claude.json'),
        JSON.stringify({ mcpServers: { tools: { command: 'uvx', args: [`${PKG}==1.4.0`] } } })
      );
    }

    /** A local malicious-package index in `home` that lists the package. */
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

    interface Parsed {
      findings: Array<{ category: string; severity: string; title: string; detail: string[] }>;
      passedCategories: string[];
      headline: { risk: string; action: string } | null;
    }

    it('is a critical Supply chain row naming the server, the package and the advisory, and leads the headline', () => {
      server();
      indexMalicious();
      const r = runPosture(['--json'], home);
      expect(r.status).not.toBeNull();
      const parsed = JSON.parse(r.stdout) as Parsed;
      const row = parsed.findings.find((f) => f.title.includes('malicious-package list'));
      expect(row).toMatchObject({
        category: 'Supply chain',
        severity: 'critical',
        title: '1 MCP server runs a package on the malicious-package list',
        detail: ['tools (Claude Code): PyPI evil-tools@1.4.0, MAL-2026-1'],
      });
      expect(parsed.headline?.risk).toContain('malicious-package list');
      expect(parsed.headline?.action).toMatch(/^Remove the server/);
      const text = runPosture([], home).stdout;
      expect(text).toContain('runs a package on the malicious-package list');
      expect(text).toContain('MAL-2026-1');
    });

    it('with no index on the machine the row says "not checked": the category does not pass', () => {
      server();
      const r = runPosture(['--json'], home);
      expect(r.status).not.toBeNull();
      const parsed = JSON.parse(r.stdout) as Parsed;
      const row = parsed.findings.find((f) => f.title.includes('not checked against'));
      expect(row).toMatchObject({
        category: 'Supply chain',
        severity: 'advisory',
        detail: ['tools'],
      });
      expect(parsed.passedCategories).not.toContain('Supply chain');
    });
  });
});
