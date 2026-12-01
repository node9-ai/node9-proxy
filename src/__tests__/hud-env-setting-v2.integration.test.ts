// `hud.showEnvironmentCounts: false` hides the statusline's third line (the
// CLAUDE.md / rules / MCPs / hooks counts). The HUD reads the setting straight
// from the config files, and it only looked under `settings`. In a v2 file the
// setting lives under `device` (every legacy `settings` key without a home of
// its own goes there), so on a v2 machine the choice was ignored.
//
// Each run spawns `dist/cli.js hud` with its own HOME and a stub daemon on a
// private port (NODE9_TESTING=1 + NODE9_DAEMON_PORT), and feeds the statusline
// JSON on stdin the way Claude Code does.
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { spawn } from 'child_process';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const ENV_LINE = /\d+ CLAUDE\.md/;

const rooms: string[] = [];
const servers: http.Server[] = [];

beforeAll(() => {
  if (!fs.existsSync(CLI))
    throw new Error(`dist/cli.js not found. Run "npm run build" first. Expected: ${CLI}`);
});

afterEach(async () => {
  for (const s of servers.splice(0)) await new Promise((r) => s.close(r));
  for (const r of rooms.splice(0)) fs.rmSync(r, { recursive: true, force: true });
});

/** A stand-in daemon that answers /status, on a port of its own. */
async function stubDaemon(): Promise<number> {
  const status = {
    mode: 'standard',
    session: { allowed: 1, blocked: 0, dlpHits: 0, wouldBlock: 0, estimatedCost: 0 },
    taintedCount: 0,
    lastRuleHit: null,
    lastBlockedTool: null,
  };
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(status));
  });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return (server.address() as { port: number }).port;
}

interface Sandbox {
  home: string;
  project: string;
}

function sandbox(): Sandbox {
  const room = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-hud-env-'));
  rooms.push(room);
  const home = path.join(room, 'home');
  const project = path.join(room, 'project');
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
  fs.mkdirSync(project);
  // Something to count, so the environment line has a reason to render.
  fs.writeFileSync(path.join(home, '.claude', 'CLAUDE.md'), '# rules\n');
  return { home, project };
}

function writeJson(file: string, value: unknown): void {
  fs.writeFileSync(file, JSON.stringify(value, null, 2));
}

function hudOnce(sb: Sandbox, port: number): Promise<{ status: number | null; stdout: string }> {
  return new Promise((resolve, reject) => {
    // Async spawn: the stub daemon lives in this process and must keep serving.
    const child = spawn(process.execPath, [CLI, 'hud'], {
      cwd: sb.project,
      env: {
        PATH: path.dirname(process.execPath),
        HOME: sb.home,
        USERPROFILE: sb.home,
        NODE_DISABLE_COMPILE_CACHE: '1',
        NODE9_TESTING: '1',
        NODE9_NO_AUTO_DAEMON: '1',
        NODE9_DAEMON_PORT: String(port),
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    child.stdout.on('data', (c: Buffer) => (stdout += c.toString()));
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout }));
    child.stdin.end(JSON.stringify({ cwd: sb.project }));
  });
}

/** The HUD gives the daemon 50 ms; a loaded machine can miss that, which
 *  renders "offline" and skips line 3 for an unrelated reason. Retry those. */
async function hud(sb: Sandbox, port: number): Promise<string> {
  let out = '';
  for (let attempt = 0; attempt < 5; attempt++) {
    const r = await hudOnce(sb, port);
    expect(r.status).toBe(0);
    out = r.stdout;
    if (!/offline/.test(out)) return out;
  }
  throw new Error(`HUD never reached the stub daemon:\n${out}`);
}

const globalConfig = (sb: Sandbox) => path.join(sb.home, '.node9', 'config.json');

describe('HUD hud.showEnvironmentCounts', () => {
  it('shows the environment line when nothing is set', async () => {
    const sb = sandbox();
    writeJson(globalConfig(sb), { version: '2' });
    expect(await hud(sb, await stubDaemon())).toMatch(ENV_LINE);
  }, 30000);

  it('hides it when a v2 file sets device.hud.showEnvironmentCounts to false', async () => {
    const sb = sandbox();
    writeJson(globalConfig(sb), {
      version: '2',
      device: { hud: { showEnvironmentCounts: false } },
    });
    expect(await hud(sb, await stubDaemon())).not.toMatch(ENV_LINE);
  }, 30000);

  it('still reads settings.hud from a legacy file', async () => {
    const sb = sandbox();
    writeJson(globalConfig(sb), { settings: { hud: { showEnvironmentCounts: false } } });
    expect(await hud(sb, await stubDaemon())).not.toMatch(ENV_LINE);
  }, 30000);

  it('lets a v2 project file override the global one', async () => {
    const sb = sandbox();
    writeJson(globalConfig(sb), {
      version: '2',
      device: { hud: { showEnvironmentCounts: false } },
    });
    writeJson(path.join(sb.project, 'node9.config.json'), {
      version: '2',
      device: { hud: { showEnvironmentCounts: true } },
    });
    expect(await hud(sb, await stubDaemon())).toMatch(ENV_LINE);
  }, 30000);
});
