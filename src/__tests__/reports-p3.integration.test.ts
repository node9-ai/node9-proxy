// Reports cleanup P3 (fw#421): sessions fold into report, blast folds into
// posture, one wiring registry, scan --json schemaVersion 2. Spawns the built
// CLI (dist/cli.js) against a synthetic HOME.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { claudeDesktopConfigPath } from '../setup';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
// A key the DLP recognises by shape; split so the literal never appears whole.
const FAKE_AWS_KEY = ['AKIA', 'QX7Z3BHD', 'M7NPLKV5'].join('');

let home: string;

function run(
  args: string[],
  extraEnv: Record<string, string> = {}
): { status: number | null; stdout: string; stderr: string } {
  const baseEnv = { ...process.env };
  delete baseEnv.NODE9_API_KEY;
  delete baseEnv.NODE9_API_URL;
  delete baseEnv.HERMES_HOME;
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf-8',
    timeout: 90_000,
    cwd: home,
    env: {
      ...baseEnv,
      HOME: home,
      USERPROFILE: home,
      NODE9_TESTING: '1',
      NODE9_NO_AUTO_DAEMON: '1',
      NO_COLOR: '1',
      FORCE_COLOR: '0',
      ...extraEnv,
    },
  });
  expect(r.error).toBeUndefined();
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

const writeJson = (rel: string, obj: unknown) => {
  const p = path.join(home, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(obj));
};

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-p3-'));
  writeJson('.node9/config.json', { settings: { mode: 'standard' } });
  fs.mkdirSync(path.join(home, '.ssh'), { recursive: true });
  fs.writeFileSync(path.join(home, '.ssh', 'id_rsa'), 'not a real key\n', { mode: 0o600 });
  // One recent Claude session with a Bash call, laid out as Claude Code
  // writes it: ~/.claude/history.jsonl indexes the session by project, the
  // transcript sits under projects/<project path with / as ->/<id>.jsonl.
  // That encoding is POSIX-only (a Windows path keeps its drive colon), a
  // pre-existing limit of buildSessions, so the sessions cases skip on win32.
  if (process.platform !== 'win32') seedClaudeSession();
  // Cursor protected through MCP only (no hook file exists for it).
  writeJson('.cursor/mcp.json', {
    mcpServers: { node9: { command: 'node9', args: ['mcp-server'] } },
  });
});

function seedClaudeSession(): void {
  const project = path.join(home, 'proj');
  const projDir = path.join(home, '.claude', 'projects', project.replace(/\//g, '-'));
  fs.mkdirSync(projDir, { recursive: true });
  const now = new Date().toISOString();
  fs.writeFileSync(
    path.join(home, '.claude', 'history.jsonl'),
    JSON.stringify({
      display: 'list the files',
      timestamp: Date.now(),
      project,
      sessionId: 'sess-p3-aaaa',
    }) + '\n'
  );
  fs.writeFileSync(
    path.join(projDir, 'sess-p3-aaaa.jsonl'),
    [
      JSON.stringify({
        type: 'user',
        timestamp: now,
        cwd: home,
        sessionId: 'sess-p3-aaaa',
        message: { content: [{ type: 'text', text: 'list the files' }] },
      }),
      JSON.stringify({
        type: 'assistant',
        timestamp: now,
        cwd: home,
        sessionId: 'sess-p3-aaaa',
        message: {
          model: 'claude-sonnet-4-6',
          content: [{ type: 'tool_use', id: 't1', name: 'Bash', input: { command: 'ls -la' } }],
          usage: { input_tokens: 100, output_tokens: 50 },
        },
      }),
    ].join('\n') + '\n'
  );
}

afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe.skipIf(process.platform === 'win32')('sessions fold into report', () => {
  it('report --sessions lists the session in the report window', () => {
    const r = run(['report', '--sessions']);
    expect(r.status).toBe(0);
    // The list shows the first 8 characters of the id and the first prompt.
    expect(r.stdout).toContain('sess-p3-');
    expect(r.stdout).toContain('list the files');
    expect(r.stdout).toMatch(/last 30 days/i);
  });

  it('report --session <id> prints the tool trace', () => {
    const r = run(['report', '--session', 'sess-p3']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('sess-p3-aaaa');
    expect(r.stdout).toContain('ls -la');
  });

  it('report --period 7d --sessions uses the 7-day window', () => {
    const r = run(['report', '--period', '7d', '--sessions']);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/last 7 days/i);
  });

  it('the sessions alias prints the same list, 30 days by default', () => {
    const r = run(['sessions']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('sess-p3-');
    expect(r.stdout).toContain('list the files');
    expect(r.stdout).toMatch(/last 30 days/i);
    expect(run(['sessions', '--days', '7']).stdout).toMatch(/last 7 days/i);
  });

  it('--sessions with --json names the limit instead of printing a half envelope', () => {
    const r = run(['report', '--sessions', '--json']);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/--sessions.*--json|--json.*--sessions/);
  });
});

describe('blast folds into posture', () => {
  it('blast prints the posture Secrets rows and no score', () => {
    // Standard mode: node9's DLP covers the credential file, so the row is
    // the covered line, naming the file; the pointer and no score either way.
    const r = run(['blast']);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/Secrets/);
    expect(r.stdout).toMatch(/~[\\/]\.ssh[\\/]id_rsa/); // posture prints the platform separator
    expect(r.stdout).toMatch(/node9 posture/);
    expect(r.stdout).not.toMatch(/\/100/);
  });

  it('blast in audit mode shows the open Secrets row with posture wording', () => {
    writeJson('.node9/config.json', { settings: { mode: 'audit' } });
    const r = run(['blast']);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/credential file.*readable by the agent/);
    expect(r.stdout).toMatch(/~[\\/]\.ssh[\\/]id_rsa/); // posture prints the platform separator
    expect(r.stdout).not.toMatch(/\/100/);
  });

  it('posture reports a secret environment variable by name and pattern, never its value', () => {
    const r = run(['posture', '--json'], { MY_CLOUD_KEY: FAKE_AWS_KEY });
    const result = JSON.parse(r.stdout) as {
      findings: Array<{ category: string; title: string; detail: string[] }>;
    };
    const f = result.findings.find(
      (x) => x.category === 'Secrets' && /environment variable/.test(x.title)
    );
    expect(f).toBeDefined();
    expect(f!.detail.join('\n')).toContain('MY_CLOUD_KEY');
    expect(r.stdout).not.toContain(FAKE_AWS_KEY);
  });
});

describe('one wiring registry', () => {
  it('agents list shows all twelve agents; Cursor protected, its kind now hooks', () => {
    const r = run(['agents', 'list']);
    expect(r.status).toBe(0);
    for (const label of ['Claude Code', 'Cursor', 'Windsurf', 'VSCode', 'Claude Desktop', 'Pi']) {
      expect(r.stdout).toContain(label);
    }
    const cursor = r.stdout.split('\n').find((l) => l.includes('Cursor')) ?? '';
    // Installed and protected (here by the MCP wrap); Grok Build (Cursor) is
    // a hooks agent since node9 writes ~/.cursor/hooks.json.
    expect(cursor).toMatch(/✓.*✓.*hooks/);
  });

  /** The commands the table marks with an arrow, one per unwired agent. */
  const hintedCommands = (stdout: string): string[] =>
    [...stdout.matchAll(/← (node9 agents add \S+)/g)].map((m) => m[1]);
  /** The closing block alone: from its first line to the blank line after it
   *  (the Gemini migration note below it names a command of its own). */
  const closingBlock = (stdout: string): string => {
    const from = stdout.indexOf('not yet wired');
    if (from === -1) return '';
    const lineStart = stdout.lastIndexOf('\n', from) + 1;
    const blank = stdout.indexOf('\n\n', from);
    return stdout.slice(lineStart, blank === -1 ? undefined : blank);
  };

  it('agents list: the closing line gives the command for every unwired agent', () => {
    // Two agents installed and not wired. The machine running the test may
    // add more (a binary on PATH), so the check is against the table itself.
    fs.mkdirSync(path.join(home, '.codex'), { recursive: true });
    // Windsurf with a server of its own: with none there is nothing for node9
    // to check, and the list names no command for it (node9-proxy#534).
    writeJson('.codeium/windsurf/mcp_config.json', {
      mcpServers: { git: { command: 'uvx', args: ['mcp-server-git'] } },
    });
    const r = run(['agents', 'list']);
    expect(r.status).toBe(0);

    const hinted = hintedCommands(r.stdout);
    expect(hinted).toEqual(
      expect.arrayContaining(['node9 agents add codex', 'node9 agents add windsurf'])
    );
    // The count, then one command per line and nothing else.
    expect(closingBlock(r.stdout).split('\n')).toEqual([
      `  ${hinted.length} agents not yet wired. Run:`,
      ...hinted.map((cmd) => `    ${cmd}`),
    ]);
  });

  it('agents list: one unwired agent gets one line with its command', () => {
    // At least Codex is installed and not wired. Whatever else is unwired
    // here (the seeded Claude session, a binary on the PATH of the machine
    // running the test) is wired with the real command, until one is left.
    fs.mkdirSync(path.join(home, '.codex'), { recursive: true });
    let hinted = hintedCommands(run(['agents', 'list']).stdout);
    expect(hinted.length).toBeGreaterThan(0);
    for (const cmd of hinted.slice(1)) {
      // `agents add antigravity` asks a question on a terminal.
      expect(run(cmd.split(' ').slice(1), { NODE9_NONINTERACTIVE: '1' }).status).toBe(0);
    }
    const r = run(['agents', 'list']);
    expect(r.status).toBe(0);
    hinted = hintedCommands(r.stdout);
    expect(hinted).toHaveLength(1);
    expect(closingBlock(r.stdout)).toBe(`  1 agent not yet wired. Run: ${hinted[0]}`);
  }, 120_000);

  it('claudeDesktopConfigPath resolves under the given home (APPDATA on Windows)', () => {
    const p = claudeDesktopConfigPath(home);
    if (process.platform === 'win32') expect(p === null || typeof p === 'string').toBe(true);
    else expect(p === null || p.startsWith(home)).toBe(true);
  });
});

describe('scan --json schemaVersion 2', () => {
  it('has no score or band anywhere', () => {
    const r = run(['scan', '--json', '--days', '7']);
    expect(r.status).toBe(0);
    const env = JSON.parse(r.stdout) as Record<string, unknown>;
    expect(env.schemaVersion).toBe(2);
    expect(env).not.toHaveProperty('score');
    expect(env).not.toHaveProperty('band');
    expect(env.blast as object).not.toHaveProperty('score');
    expect(JSON.stringify(env)).not.toMatch(/"band"/);
    // Cursor is protected through MCP only: the one registry counts that as wired.
    expect(env.isWired).toBe(true);
  });
});
