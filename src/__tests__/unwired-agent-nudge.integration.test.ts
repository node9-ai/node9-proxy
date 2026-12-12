/**
 * node9-proxy#522: an agent installed after node9, which node9 was never wired
 * into, is reported once by the daemon's hourly hook-heal pass.
 *
 * The machine state is made by the real CLI (`dist/cli.js agents add/remove`,
 * `pause`) in a clean HOME, and the pass reads it with the real agent registry
 * and the real verdict. Only the desktop notification is replaced: it is turned
 * off under tests, and it is the one thing the pass sends.
 *
 * Requirements: `npm run build` first.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

vi.mock('../ui/native', () => ({ sendDesktopNotification: vi.fn(), askNativePopup: vi.fn() }));

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const cliExists = fs.existsSync(CLI);
if (!cliExists) {
  console.warn(`[unwired-agent-nudge] skipped: dist/cli.js not found. Run "npm run build".`);
}
// The agents' own config layouts under HOME are the POSIX ones here.
const itUnix = it.skipIf(process.platform === 'win32' || !cliExists);

describe('hook-heal: an installed agent node9 was never wired into', () => {
  let home: string;
  let emptyPath: string;
  let savedEnv: Record<string, string | undefined>;
  let runHookHeal: (home?: string) => void;
  let sent: ReturnType<typeof vi.fn>;

  /** The real CLI in the test HOME. PATH holds no agent binary: only what is
   *  under HOME counts as installed, on any developer machine. */
  function cli(...args: string[]) {
    const result = spawnSync(process.execPath, [CLI, ...args], {
      encoding: 'utf-8',
      timeout: 60000,
      cwd: home,
      env: {
        PATH: emptyPath,
        HOME: home,
        USERPROFILE: home,
        TMPDIR: path.join(home, 'tmp'),
        NODE_DISABLE_COMPILE_CACHE: '1',
        NODE9_TESTING: '1',
        NODE9_NO_AUTO_DAEMON: '1',
        NODE9_NONINTERACTIVE: '1',
      },
    });
    expect(result.error).toBeUndefined();
    expect(result.status, result.stderr).toBe(0);
    return result;
  }

  const idsIn = (file: string): string[] => {
    const p = path.join(home, '.node9', file);
    return fs.existsSync(p) ? (JSON.parse(fs.readFileSync(p, 'utf-8')) as string[]) : [];
  };
  const baseline = (): string[] =>
    Object.keys(
      JSON.parse(fs.readFileSync(path.join(home, '.node9', 'hooks-baseline.json'), 'utf-8'))
    );

  beforeEach(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-unwired-'));
    emptyPath = path.join(home, 'empty-path');
    fs.mkdirSync(emptyPath);
    fs.mkdirSync(path.join(home, 'tmp'));
    savedEnv = {
      HOME: process.env.HOME,
      USERPROFILE: process.env.USERPROFILE,
      PATH: process.env.PATH,
      XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME,
      HERMES_HOME: process.env.HERMES_HOME,
    };
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    process.env.PATH = emptyPath;
    delete process.env.XDG_CONFIG_HOME;
    delete process.env.HERMES_HOME;
    vi.spyOn(os, 'homedir').mockReturnValue(home);
    // Agent detection also probes two system directories for a binary
    // (`/usr/local/bin/gemini`, ...). Whatever this machine has there is not
    // part of the test: only what is under the test HOME is installed.
    const realAccess = fs.accessSync.bind(fs);
    vi.spyOn(fs, 'accessSync').mockImplementation((p, mode) => {
      if (/^\/(usr\/local|opt\/homebrew)\/bin\//.test(String(p))) {
        throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      }
      return realAccess(p, mode);
    });
    vi.resetModules();
    runHookHeal = (await import('../daemon/hook-heal.js')).runHookHeal;
    sent = (await import('../ui/native.js')).sendDesktopNotification as ReturnType<typeof vi.fn>;
    sent.mockClear();
  });

  afterEach(() => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    vi.restoreAllMocks();
    fs.rmSync(home, { recursive: true, force: true });
  });

  itUnix('tells the user once, with the command, and writes nothing to the agent', () => {
    cli('agents', 'add', 'claude');
    fs.mkdirSync(path.join(home, '.codex')); // Codex installed after node9

    runHookHeal(home);
    expect(sent).toHaveBeenCalledTimes(1);
    const [title, body] = sent.mock.calls[0] as [string, string];
    expect(title).toBe('⚠️ node9: an agent is not checked');
    expect(body).toBe(
      'Codex is installed and node9 does not check it. Run: node9 agents add codex'
    );
    expect(idsIn('unwired-agents-nudged.json')).toEqual(['codex']);
    expect(fs.readdirSync(path.join(home, '.codex'))).toEqual([]); // no config written

    runHookHeal(home); // the next hourly pass
    runHookHeal(home);
    expect(sent).toHaveBeenCalledTimes(1);
  });

  itUnix('names every new agent in one notification', () => {
    cli('agents', 'add', 'claude');
    fs.mkdirSync(path.join(home, '.codex'));
    fs.mkdirSync(path.join(home, '.cursor'));

    runHookHeal(home);
    expect(sent).toHaveBeenCalledTimes(1);
    const [title, body] = sent.mock.calls[0] as [string, string];
    expect(title).toBe('⚠️ node9: 2 agents are not checked');
    expect(body).toBe(
      'Codex and Cursor are installed and node9 does not check them. ' +
        'Run: node9 agents add codex, node9 agents add cursor'
    );
  });

  itUnix('a later agent gets its own notification; the first is not repeated', () => {
    cli('agents', 'add', 'claude');
    fs.mkdirSync(path.join(home, '.codex'));
    runHookHeal(home);
    fs.mkdirSync(path.join(home, '.cursor'));
    runHookHeal(home);

    expect(sent).toHaveBeenCalledTimes(2);
    expect((sent.mock.calls[1] as [string, string])[1]).toBe(
      'Cursor is installed and node9 does not check it. Run: node9 agents add cursor'
    );
  });

  itUnix('says nothing when every installed agent is wired', () => {
    cli('agents', 'add', 'claude');
    runHookHeal(home);
    runHookHeal(home);
    expect(sent).not.toHaveBeenCalled();
  });

  itUnix('says nothing on a machine where node9 is wired into no agent', () => {
    fs.mkdirSync(path.join(home, '.node9'));
    fs.mkdirSync(path.join(home, '.codex'));
    runHookHeal(home);
    expect(sent).not.toHaveBeenCalled();
    expect(idsIn('unwired-agents-nudged.json')).toEqual([]);
  });

  itUnix('`node9 pause` silences it, and the agent is still reported afterwards', () => {
    cli('agents', 'add', 'claude');
    fs.mkdirSync(path.join(home, '.codex'));
    cli('pause', '--duration', '10m');

    runHookHeal(home);
    expect(sent).not.toHaveBeenCalled();
    expect(idsIn('unwired-agents-nudged.json')).toEqual([]);

    cli('resume');
    runHookHeal(home);
    expect(sent).toHaveBeenCalledTimes(1);
  });

  itUnix('`agents remove` on an agent the user does not want silences it', () => {
    cli('agents', 'add', 'claude');
    fs.mkdirSync(path.join(home, '.codex'));
    cli('agents', 'remove', 'codex');
    expect(idsIn('hooks-declined.json')).toEqual(['codex']);

    runHookHeal(home);
    expect(sent).not.toHaveBeenCalled();
  });

  itUnix(
    '`agents remove` on an agent that is not installed does not silence a later install',
    () => {
      cli('agents', 'add', 'claude');
      cli('agents', 'remove', 'codex'); // no Codex on this machine
      expect(idsIn('hooks-declined.json')).toEqual([]);

      fs.mkdirSync(path.join(home, '.codex')); // installed later
      runHookHeal(home);
      expect(sent).toHaveBeenCalledTimes(1);
      expect((sent.mock.calls[0] as [string, string])[1]).toContain('node9 agents add codex');
    }
  );

  itUnix('`agents remove` on a wired agent is not reported as lost protection', () => {
    cli('agents', 'add', 'claude');
    fs.mkdirSync(path.join(home, '.codex'));
    cli('agents', 'add', 'codex');
    expect(baseline().sort()).toEqual(['claude', 'codex']);

    cli('agents', 'remove', 'codex');
    expect(baseline()).toEqual(['claude']);

    runHookHeal(home);
    expect(sent).not.toHaveBeenCalled();
  });

  itUnix('`agents add` takes the agent over: baseline, and no marks left', () => {
    cli('agents', 'add', 'claude');
    fs.mkdirSync(path.join(home, '.codex'));
    cli('agents', 'remove', 'codex');
    runHookHeal(home);

    cli('agents', 'add', 'codex');
    expect(idsIn('hooks-declined.json')).toEqual([]);
    expect(baseline().sort()).toEqual(['claude', 'codex']);

    // Its hooks are lost later (an update rewrote the file): the lost-hooks
    // message, not the never-wired one.
    fs.rmSync(path.join(home, '.codex', 'hooks.json'));
    runHookHeal(home);
    expect(sent).toHaveBeenCalledTimes(1);
    expect((sent.mock.calls[0] as [string, string])[0]).toBe('⚠️ node9: protection removed');
  });

  itUnix('an MCP-only agent with a server counts; one with nothing to check does not', () => {
    cli('agents', 'add', 'claude');
    // Windsurf: no hooks, node9 checks its MCP servers once they are wrapped.
    // It has one, started by Windsurf itself.
    fs.mkdirSync(path.join(home, '.codeium', 'windsurf'), { recursive: true });
    fs.writeFileSync(
      path.join(home, '.codeium', 'windsurf', 'mcp_config.json'),
      JSON.stringify({ mcpServers: { git: { command: 'uvx', args: ['mcp-server-git'] } } })
    );
    // Claude Desktop with no MCP server: node9 has nothing to check there.
    fs.mkdirSync(path.join(home, '.config', 'Claude'), { recursive: true });

    runHookHeal(home);
    expect(sent).toHaveBeenCalledTimes(1);
    expect((sent.mock.calls[0] as [string, string])[1]).toBe(
      'Windsurf is installed and node9 does not check it. Run: node9 agents add windsurf'
    );
  });

  itUnix('Windsurf with no MCP server of its own is not reported', () => {
    // node9-proxy#534: `agents add windsurf` would add node9's tools and say
    // there is nothing to check, so a notice naming that command is noise.
    cli('agents', 'add', 'claude');
    fs.mkdirSync(path.join(home, '.codeium', 'windsurf'), { recursive: true });

    runHookHeal(home);
    expect(sent).not.toHaveBeenCalled();
  });
});
