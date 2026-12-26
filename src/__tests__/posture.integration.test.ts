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

function runPosture(args: string[], home: string, cwd = home): RunResult {
  const baseEnv = { ...process.env };
  delete baseEnv.NODE9_API_KEY;
  delete baseEnv.NODE9_API_URL;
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
    // Bare home is not wired → the headline's #1 action is install-aware (a cold
    // `npx node9-ai posture` reader has no `node9` on PATH), so it leads with the
    // install so the rest of the scorecard's `node9 …` fixes actually work.
    expect(parsed.headline).toBeTruthy();
    expect(parsed.headline.action).toMatch(/npm i -g node9-ai/i);
    expect(parsed.headline.action).toMatch(/node9 init/i);
  });

  it('reports critical + exits 2 when node9 is not wired (bare home)', () => {
    // A bare HOME has no node9 hooks/MCP for any agent, so the Coverage check
    // is critical ("not in-path") → critical tier → process.exitCode = 2.
    // Deterministic regardless of the default policy.
    const r = runPosture(['--json'], home);
    const parsed = JSON.parse(r.stdout);
    expect(parsed.tier).toBe('critical');
    expect(r.status).toBe(2);
    expect(parsed.findings.some((f: { category: string }) => f.category === 'Coverage')).toBe(true);
  });

  it('--ship with no credentials nudges on stderr, keeps stdout clean JSON, exits 2', () => {
    // No NODE9_API_KEY and a bare HOME → no credentials. --ship must not break
    // the command: the login nudge goes to stderr so --json stdout stays a
    // clean, parseable document, and the critical exit code is unchanged.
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
