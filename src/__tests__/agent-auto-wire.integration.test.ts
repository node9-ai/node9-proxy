/**
 * node9-proxy#522 phase 4: with `settings.agentAutoWire` on, the daemon's
 * hook-heal pass adds node9 to an agent that was installed after node9, where
 * it would otherwise only tell the user.
 *
 * The machine state is made by the real CLI (`dist/cli.js agents add/remove`,
 * `pause`) in a clean HOME. The pass runs in this process with the real agent
 * registry and verdict, and the setup it starts is the real
 * `dist/cli.js agents add <id>` as a child process. Only the desktop
 * notification is replaced: it is turned off under tests, and it is how the
 * pass reports.
 *
 * Requirements: `npm run build` first.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

vi.mock('../ui/native', () => ({ sendDesktopNotification: vi.fn(), askNativePopup: vi.fn() }));
// The record a workspace machine sends of what the daemon did. Nothing leaves
// the test: the call is kept, and checked.
vi.mock('../auth/cloud', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  auditLocalAllow: vi.fn().mockResolvedValue(undefined),
}));

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const cliExists = fs.existsSync(CLI);
if (!cliExists) {
  console.warn(`[agent-auto-wire] skipped: dist/cli.js not found. Run "npm run build".`);
}
// The agents' own config layouts under HOME are the POSIX ones here.
const itUnix = it.skipIf(process.platform === 'win32' || !cliExists);

const CHILD_ENV = {
  NODE_DISABLE_COMPILE_CACHE: '1',
  NODE9_TESTING: '1',
  NODE9_NO_AUTO_DAEMON: '1',
};

describe('hook-heal with agentAutoWire: node9 adds itself to a new agent', () => {
  let home: string;
  let emptyPath: string;
  let savedEnv: Record<string, string | undefined>;
  let runHookHeal: (
    home?: string,
    autoWire?: { cliScript?: string; timeoutMs?: number }
  ) => Promise<void>;
  let sent: ReturnType<typeof vi.fn>;
  let audit: ReturnType<typeof vi.fn>;

  /** The real CLI in the test HOME. PATH holds no agent binary: only what is
   *  under HOME counts as installed, on any developer machine. */
  function cli(args: string[], extraEnv: Record<string, string> = {}, expectOk = true) {
    const result = spawnSync(process.execPath, [CLI, ...args], {
      encoding: 'utf-8',
      timeout: 60000,
      cwd: home,
      env: {
        PATH: emptyPath,
        HOME: home,
        USERPROFILE: home,
        TMPDIR: path.join(home, 'tmp'),
        NODE9_NONINTERACTIVE: '1',
        ...CHILD_ENV,
        ...extraEnv,
      },
    });
    expect(result.error).toBeUndefined();
    if (expectOk) expect(result.status, result.stderr).toBe(0);
    return result;
  }

  const node9File = (name: string): string => path.join(home, '.node9', name);
  const idsIn = (file: string): string[] =>
    fs.existsSync(node9File(file))
      ? (JSON.parse(fs.readFileSync(node9File(file), 'utf-8')) as string[])
      : [];
  const baseline = (): string[] =>
    Object.keys(JSON.parse(fs.readFileSync(node9File('hooks-baseline.json'), 'utf-8'))).sort();
  const attempts = (): Record<string, { at: number; outcome: string }> =>
    fs.existsSync(node9File('agent-auto-wire.json'))
      ? (JSON.parse(fs.readFileSync(node9File('agent-auto-wire.json'), 'utf-8')) as Record<
          string,
          { at: number; outcome: string }
        >)
      : {};
  const notifications = (): Array<[string, string]> => sent.mock.calls as Array<[string, string]>;

  /** The user's own switch, in their own config file. */
  function setAutoWire(on: boolean): void {
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
    const file = node9File('config.json');
    const config = fs.existsSync(file)
      ? (JSON.parse(fs.readFileSync(file, 'utf-8')) as { settings?: Record<string, unknown> })
      : {};
    config.settings = { ...(config.settings ?? {}), agentAutoWire: on };
    fs.writeFileSync(file, JSON.stringify(config, null, 2));
  }

  /** Cursor, installed after node9, with a hook and an MCP server of the user's. */
  const cursorHooks = (): string => path.join(home, '.cursor', 'hooks.json');
  const cursorMcp = (): string => path.join(home, '.cursor', 'mcp.json');
  const USER_HOOKS = JSON.stringify(
    { version: 1, hooks: { preToolUse: [{ command: 'echo mine' }] } },
    null,
    2
  );
  const USER_MCP = JSON.stringify(
    { mcpServers: { files: { command: 'npx', args: ['-y', 'some-file-server'] } } },
    null,
    2
  );
  function installCursor(): void {
    fs.mkdirSync(path.join(home, '.cursor'));
    fs.writeFileSync(cursorHooks(), USER_HOOKS);
    fs.writeFileSync(cursorMcp(), USER_MCP);
  }
  const cursorIsWired = (): boolean =>
    fs.existsSync(cursorHooks()) && /node9|cli\.js/.test(fs.readFileSync(cursorHooks(), 'utf-8'));

  /** A stand-in for the node9 CLI, for what the real one does not do on demand. */
  function fakeCli(body: string): string {
    const file = path.join(home, 'fake-cli.js');
    fs.writeFileSync(file, body);
    return file;
  }

  beforeEach(async () => {
    home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'node9-autowire-')));
    emptyPath = path.join(home, 'empty-path');
    fs.mkdirSync(emptyPath);
    fs.mkdirSync(path.join(home, 'tmp'));
    const set: Record<string, string | undefined> = {
      HOME: home,
      USERPROFILE: home,
      PATH: emptyPath,
      TMPDIR: path.join(home, 'tmp'),
      XDG_CONFIG_HOME: undefined,
      HERMES_HOME: undefined,
      NODE9_UNATTENDED: undefined,
      NODE9_NONINTERACTIVE: undefined,
      ...CHILD_ENV,
    };
    savedEnv = {};
    for (const [k, v] of Object.entries(set)) {
      savedEnv[k] = process.env[k];
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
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
    audit = (await import('../auth/cloud.js')).auditLocalAllow as unknown as ReturnType<
      typeof vi.fn
    >;
    audit.mockClear();
  });

  afterEach(() => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    vi.restoreAllMocks();
    fs.rmSync(home, { recursive: true, force: true });
  });

  itUnix('adds node9 to the new agent, keeps what was there, and says so', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(cursorIsWired()).toBe(true);
    // The user's own hook is still there, next to node9's.
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toContain('echo mine');
    // Each file node9 wrote was first kept as it was.
    expect(fs.readFileSync(`${cursorHooks()}.node9-auto-bak`, 'utf-8')).toBe(USER_HOOKS);
    expect(fs.readFileSync(`${cursorMcp()}.node9-auto-bak`, 'utf-8')).toBe(USER_MCP);

    expect(baseline()).toEqual(['claude', 'cursor']);
    expect(attempts().cursor.outcome).toBe('wired');
    expect(idsIn('unwired-agents-nudged.json')).toEqual([]);
    expect(idsIn('unwired-agents-notice.json')).toEqual([]);

    expect(notifications()).toEqual([
      [
        'node9: added to Cursor',
        'node9 was added to Cursor on this machine. Restart Cursor to turn it on. ' +
          'To undo: node9 agents remove cursor',
      ],
    ]);
  });

  itUnix('writes nothing and says nothing more on the passes after', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    setAutoWire(true);
    await runHookHeal(home, { cliScript: CLI });
    const hooksAfter = fs.readFileSync(cursorHooks(), 'utf-8');
    const mcpAfter = fs.readFileSync(cursorMcp(), 'utf-8');
    const firstAttempt = attempts().cursor.at;

    // A CLI that would leave a mark if the pass started it again.
    const mark = path.join(home, 'ran-again');
    const tripwire = fakeCli(`require('fs').writeFileSync(${JSON.stringify(mark)}, '1');`);
    await runHookHeal(home, { cliScript: tripwire });
    await runHookHeal(home, { cliScript: tripwire });

    expect(fs.existsSync(mark)).toBe(false);
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(hooksAfter);
    expect(fs.readFileSync(cursorMcp(), 'utf-8')).toBe(mcpAfter);
    expect(attempts().cursor.at).toBe(firstAttempt);
    expect(notifications()).toHaveLength(1);
  });

  itUnix('with the switch off the agent is only reported, as before', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    setAutoWire(false);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(USER_HOOKS);
    expect(fs.readFileSync(cursorMcp(), 'utf-8')).toBe(USER_MCP);
    expect(attempts()).toEqual({});
    expect(notifications()).toEqual([
      [
        '⚠️ node9: an agent is not checked',
        'Cursor is installed and node9 does not check it. Run: node9 agents add cursor',
      ],
    ]);
  });

  itUnix('`agents remove` after an auto-wire stays removed', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    setAutoWire(true);
    await runHookHeal(home, { cliScript: CLI });
    expect(cursorIsWired()).toBe(true);

    cli(['agents', 'remove', 'cursor']);
    expect(cursorIsWired()).toBe(false);
    sent.mockClear();

    await runHookHeal(home, { cliScript: CLI });
    await runHookHeal(home, { cliScript: CLI });
    expect(cursorIsWired()).toBe(false);
    expect(notifications()).toEqual([]);
  });

  itUnix('an agent the user removed node9 from before is never wired', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    cli(['agents', 'remove', 'cursor']); // the user's "not this one"
    const hooksBefore = fs.readFileSync(cursorHooks(), 'utf-8');
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(hooksBefore);
    expect(cursorIsWired()).toBe(false);
    expect(attempts()).toEqual({});
    expect(notifications()).toEqual([]);
  });

  itUnix(
    'a config file that does not parse: nothing written, told once, wired once it is fixed',
    async () => {
      cli(['agents', 'add', 'claude']);
      installCursor();
      const broken = '{ "mcpServers": { // my servers\n  "files": { "command": "npx" } } }';
      fs.writeFileSync(cursorMcp(), broken);
      setAutoWire(true);

      await runHookHeal(home, { cliScript: CLI });
      await runHookHeal(home, { cliScript: CLI });

      expect(fs.readFileSync(cursorMcp(), 'utf-8')).toBe(broken);
      expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(USER_HOOKS);
      expect(fs.readdirSync(path.join(home, '.cursor')).sort()).toEqual(['hooks.json', 'mcp.json']);
      expect(attempts()).toEqual({}); // no attempt spent
      expect(notifications()).toEqual([
        [
          '⚠️ node9: could not add itself to Cursor',
          '~/.cursor/mcp.json could not be read as JSON, so node9 left Cursor as it is. ' +
            'Fix the file and node9 adds itself on its next check.',
        ],
      ]);

      fs.writeFileSync(cursorMcp(), USER_MCP); // the user fixes the file
      sent.mockClear();
      await runHookHeal(home, { cliScript: CLI });
      expect(cursorIsWired()).toBe(true);
      expect(notifications().map(([title]) => title)).toEqual(['node9: added to Cursor']);
    }
  );

  itUnix('an agent outside the list is reported, never wired (Windsurf)', async () => {
    cli(['agents', 'add', 'claude']);
    const dir = path.join(home, '.codeium', 'windsurf');
    fs.mkdirSync(dir, { recursive: true });
    const mcp = path.join(dir, 'mcp_config.json');
    fs.writeFileSync(mcp, USER_MCP);
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(mcp, 'utf-8')).toBe(USER_MCP);
    expect(attempts()).toEqual({});
    expect(notifications()).toEqual([
      [
        '⚠️ node9: an agent is not checked',
        'Windsurf is installed and node9 does not check it. Run: node9 agents add windsurf',
      ],
    ]);
  });

  itUnix('Codex: hooks only, config.toml is not written, and the open step is said', async () => {
    cli(['agents', 'add', 'claude']);
    fs.mkdirSync(path.join(home, '.codex'));
    const toml =
      '# my Codex settings\nmodel = "o3"   # keep this one\n\n' +
      '[mcp_servers.files]\ncommand = "npx"\nargs = ["-y", "some-file-server"]\n';
    const configToml = path.join(home, '.codex', 'config.toml');
    fs.writeFileSync(configToml, toml);
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(configToml, 'utf-8')).toBe(toml);
    // node9 does not write it. Codex does, when it agrees to trust the hooks, so
    // the file is kept as it was before Codex is asked.
    expect(fs.readFileSync(`${configToml}.node9-auto-bak`, 'utf-8')).toBe(toml);
    const hooks = fs.readFileSync(path.join(home, '.codex', 'hooks.json'), 'utf-8');
    expect(hooks).toMatch(/PreToolUse[\s\S]*check/);
    expect(baseline()).toEqual(['claude', 'codex']);
    expect(attempts().codex.outcome).toBe('wired');
    // No Codex binary here, so nobody trusted the hooks: Codex does not run them.
    expect(notifications()).toEqual([
      [
        'node9: one step left for Codex',
        "node9 was added to Codex. Open Codex and trust node9's hooks: " +
          'until then node9 does not run there.',
      ],
    ]);
  });

  itUnix('a setup that fails is one attempt: reported with the command, not retried', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    setAutoWire(true);
    const failing = fakeCli(`process.stderr.write('boom'); process.exit(3);`);

    await runHookHeal(home, { cliScript: failing });

    expect(attempts().cursor.outcome).toBe('failed');
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(USER_HOOKS);
    expect(notifications()).toEqual([
      [
        '⚠️ node9: an agent is not checked',
        'Cursor is installed and node9 does not check it. Run: node9 agents add cursor',
      ],
    ]);
    const log = fs.readFileSync(node9File('hook-debug.log'), 'utf-8');
    expect(log).toContain('agent-auto-wire');
    expect(log).toContain('boom');

    // The real CLI would wire it now. The one attempt is spent, so it is not run.
    await runHookHeal(home, { cliScript: CLI });
    expect(cursorIsWired()).toBe(false);
    expect(notifications()).toHaveLength(1);
  });

  itUnix(
    'a setup that outlives the deadline is ended with everything it started',
    async () => {
      cli(['agents', 'add', 'claude']);
      installCursor();
      setAutoWire(true);
      const pidFile = path.join(home, 'child.pid');
      const grandPidFile = path.join(home, 'grandchild.pid');
      // Ignores the first signal, and has a child of its own (as the Codex
      // setup has Codex's app-server).
      const hanging = fakeCli(
        `const fs = require('fs'), { spawn } = require('child_process');` +
          `process.on('SIGTERM', () => {});` +
          `const g = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });` +
          `fs.writeFileSync(${JSON.stringify(grandPidFile)}, String(g.pid));` +
          `fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));` +
          `setInterval(() => {}, 1000);`
      );
      // Signal 0 only asks whether the process is there.
      const gone = (file: string): boolean => {
        try {
          process.kill(Number(fs.readFileSync(file, 'utf-8')), 0);
          return false;
        } catch {
          return true;
        }
      };

      await runHookHeal(home, { cliScript: hanging, timeoutMs: 1500 });

      // The pass came back only once the setup was gone.
      expect(gone(pidFile)).toBe(true);
      await vi.waitFor(() => expect(gone(grandPidFile)).toBe(true), { timeout: 5000 });
      expect(attempts().cursor.outcome).toBe('timeout');
      expect(notifications().map(([title]) => title)).toEqual([
        '⚠️ node9: an agent is not checked',
      ]);
    },
    20000
  );

  itUnix('with no CLI to run there is no attempt, and the agent is reported', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    setAutoWire(true);

    await runHookHeal(home, { cliScript: path.join(home, 'no-such-cli.js') });

    expect(attempts()).toEqual({});
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(USER_HOOKS);
    expect(notifications().map(([title]) => title)).toEqual(['⚠️ node9: an agent is not checked']);
  });

  itUnix('`node9 pause` stops it', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    setAutoWire(true);
    cli(['pause', '--duration', '1h']);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(USER_HOOKS);
    expect(attempts()).toEqual({});
    expect(notifications()).toEqual([]);
  });

  itUnix('nothing is wired on a machine where node9 protects no agent', async () => {
    installCursor();
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(USER_HOOKS);
    expect(attempts()).toEqual({});
    expect(notifications()).toEqual([]);
  });

  itUnix('an empty config file is not a broken one (a fresh Antigravity has one)', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    fs.writeFileSync(cursorMcp(), '');
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(cursorIsWired()).toBe(true);
    expect(notifications().map(([title]) => title)).toEqual(['node9: added to Cursor']);
  });

  itUnix('a link left at the backup name is not written through', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    const elsewhere = path.join(home, 'elsewhere.txt');
    fs.writeFileSync(elsewhere, 'keep me');
    fs.symlinkSync(elsewhere, `${cursorMcp()}.node9-auto-bak`);
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(elsewhere, 'utf-8')).toBe('keep me');
    expect(cursorIsWired()).toBe(true);
  });

  itUnix('Claude Code as the new agent: ~/.claude.json is kept as it was first', async () => {
    installCursor();
    cli(['agents', 'add', 'cursor']);
    fs.mkdirSync(path.join(home, '.claude'));
    const claudeJson = path.join(home, '.claude.json');
    const original = JSON.stringify({ numStartups: 7, mcpServers: {} }, null, 2);
    fs.writeFileSync(claudeJson, original);
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(path.join(home, '.claude', 'settings.json'), 'utf-8')).toContain(
      'PreToolUse'
    );
    expect(fs.readFileSync(claudeJson, 'utf-8')).toContain('node9');
    expect(fs.readFileSync(`${claudeJson}.node9-auto-bak`, 'utf-8')).toBe(original);
    expect(notifications().map(([title]) => title)).toEqual(['node9: added to Claude Code']);
  });

  itUnix(
    'VS Code is not wired while the user has node9 removed from Copilot CLI (one hooks file)',
    async () => {
      cli(['agents', 'add', 'claude']);
      fs.mkdirSync(path.join(home, '.copilot'));
      cli(['agents', 'remove', 'copilot']); // the user's "not this one"
      fs.mkdirSync(path.join(home, '.vscode'));
      setAutoWire(true);

      await runHookHeal(home, { cliScript: CLI });

      // The file both of them load was not written.
      expect(fs.existsSync(path.join(home, '.copilot', 'hooks', 'node9.json'))).toBe(false);
      expect(attempts()).toEqual({});
      expect(notifications()).toEqual([
        [
          '⚠️ node9: an agent is not checked',
          'VSCode is installed and node9 does not check it. Run: node9 agents add vscode',
        ],
      ]);
    }
  );

  itUnix('node9 reached the MCP servers and not the hooks: said as that, once', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    // Valid JSON that the hooks setup will not touch: an event that is no list.
    const oddHooks = JSON.stringify({ version: 1, hooks: { preToolUse: 'not a list' } });
    fs.writeFileSync(cursorHooks(), oddHooks);
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(oddHooks);
    expect(fs.readFileSync(cursorMcp(), 'utf-8')).toContain('node9');
    expect(notifications()).toEqual([
      [
        'node9: one step left for Cursor',
        'node9 was added to the MCP servers of Cursor only: its hooks file could not be ' +
          'changed, so its own commands are not checked. Run: node9 doctor',
      ],
    ]);

    // The next pass does not call this "hooks an update removed", and does not
    // run the setup a second time to "put them back": one attempt per agent.
    expect(attempts().cursor.outcome).toBe('mcp-only');
    const mark = path.join(home, 'ran-again');
    const tripwire = fakeCli(`require('fs').writeFileSync(${JSON.stringify(mark)}, '1');`);
    await runHookHeal(home, { cliScript: tripwire });
    expect(fs.existsSync(mark)).toBe(false);
    expect(fs.existsSync(node9File('agent-hook-readds.json'))).toBe(false);
    expect(notifications()).toHaveLength(1);
  });

  itUnix('an agent the user removes while the pass runs is not wired after all', async () => {
    cli(['agents', 'add', 'claude']);
    fs.mkdirSync(path.join(home, '.codex'));
    installCursor();
    setAutoWire(true);
    // Codex is first. Its "setup" fails, and meanwhile the user removes Cursor.
    const ran = path.join(home, 'ran.log');
    const racing = fakeCli(
      `const fs = require('fs');` +
        `fs.appendFileSync(${JSON.stringify(ran)}, process.argv[4] + '\\n');` +
        `fs.writeFileSync(${JSON.stringify(node9File('hooks-declined.json'))}, '["cursor"]');` +
        `process.exit(1);`
    );

    await runHookHeal(home, { cliScript: racing });

    expect(fs.readFileSync(ran, 'utf-8')).toBe('codex\n');
    expect(attempts().cursor).toBeUndefined();
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(USER_HOOKS);
  });

  itUnix('a list of removed agents that cannot be read means no auto-wire', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    fs.writeFileSync(node9File('hooks-declined.json'), '["cursor"'); // cut short
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(USER_HOOKS);
    expect(attempts()).toEqual({});
    expect(notifications().map(([title]) => title)).toEqual(['⚠️ node9: an agent is not checked']);
  });

  itUnix('a setup the daemon did not live to see finish is reported on the next pass', async () => {
    installCursor();
    cli(['agents', 'add', 'claude']);
    // The daemon recorded the attempt, started the setup, and stopped. The
    // setup is its own process and finished the job.
    cli(['agents', 'add', 'cursor'], { NODE9_UNATTENDED: '1' });
    fs.mkdirSync(path.join(home, '.codex')); // and one that never got anywhere
    const longAgo = Date.now() - 10 * 60_000;
    fs.writeFileSync(
      node9File('agent-auto-wire.json'),
      JSON.stringify({
        cursor: { at: longAgo, outcome: 'started' },
        codex: { at: longAgo, outcome: 'started' },
      })
    );
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(attempts().cursor.outcome).toBe('wired');
    expect(attempts().codex.outcome).toBe('failed');
    expect(fs.existsSync(path.join(home, '.codex', 'hooks.json'))).toBe(false); // not retried
    expect(notifications().map(([title]) => title)).toEqual([
      'node9: added to Cursor',
      '⚠️ node9: an agent is not checked',
    ]);

    await runHookHeal(home, { cliScript: CLI });
    expect(notifications()).toHaveLength(2);
  });

  // ── The unattended setup itself (`NODE9_UNATTENDED=1`) ──────────────────────

  itUnix('unattended setup refuses a config file that does not parse', () => {
    installCursor();
    const broken = '{ "mcpServers": { // my servers\n } }';
    fs.writeFileSync(cursorMcp(), broken);

    const result = cli(['agents', 'add', 'cursor'], { NODE9_UNATTENDED: '1' }, false);

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(
      '~/.cursor/mcp.json could not be read as JSON, so node9 left it alone'
    );
    expect(fs.readFileSync(cursorMcp(), 'utf-8')).toBe(broken);
  });

  itUnix('the backup is the file from before node9, and a later write keeps it', () => {
    installCursor();
    cli(['agents', 'add', 'cursor'], { NODE9_UNATTENDED: '1' });
    expect(fs.readFileSync(`${cursorMcp()}.node9-auto-bak`, 'utf-8')).toBe(USER_MCP);

    // The user adds a server; the next unattended run wraps it and writes again.
    const config = JSON.parse(fs.readFileSync(cursorMcp(), 'utf-8')) as {
      mcpServers: Record<string, unknown>;
    };
    config.mcpServers.second = { command: 'npx', args: ['-y', 'another-server'] };
    fs.writeFileSync(cursorMcp(), JSON.stringify(config, null, 2));
    cli(['agents', 'add', 'cursor'], { NODE9_UNATTENDED: '1' });

    const after = JSON.parse(fs.readFileSync(cursorMcp(), 'utf-8')) as {
      mcpServers: Record<string, { command: string; args: string[] }>;
    };
    // The second run did write: the new server now starts through node9.
    expect(after.mcpServers.second.command).not.toBe('npx');
    expect(after.mcpServers.second.args.join(' ')).toContain('another-server');
    expect(fs.readFileSync(`${cursorMcp()}.node9-auto-bak`, 'utf-8')).toBe(USER_MCP);
  });

  itUnix('a setup run by a person makes no such backup and is not held to the rule', () => {
    installCursor();
    cli(['agents', 'add', 'cursor']);
    expect(fs.existsSync(`${cursorMcp()}.node9-auto-bak`)).toBe(false);
    expect(fs.existsSync(`${cursorHooks()}.node9-auto-bak`)).toBe(false);
  });

  // ── The switch ──────────────────────────────────────────────────────────────

  itUnix('the switch is read from the user config, never from a project file', async () => {
    const { getConfig } = await import('../config/index.js');
    const project = path.join(home, 'repo');
    fs.mkdirSync(project);
    fs.writeFileSync(
      path.join(project, 'node9.config.json'),
      JSON.stringify({ settings: { agentAutoWire: true } })
    );
    expect(getConfig(project).settings.agentAutoWire).not.toBe(true);

    setAutoWire(true);
    expect(getConfig(project).settings.agentAutoWire).toBe(true);

    fs.writeFileSync(
      node9File('config.json'),
      JSON.stringify({ settings: { agentAutoWire: 'yes' } })
    );
    expect(getConfig(project).settings.agentAutoWire).not.toBe(true);
  });

  // ── The workspace switch (phase 4b) ─────────────────────────────────────────

  /** The machine belongs to a workspace. */
  function login(): void {
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
    fs.writeFileSync(
      node9File('credentials.json'),
      JSON.stringify({ default: { apiKey: 'n9_test_key', apiUrl: 'http://127.0.0.1:9' } })
    );
  }
  /**
   * What a policy sync leaves on disk for the body the backend sends: the
   * cache is written by the real extractor, as the sync does it. (Writing the
   * cache by hand hid that the extractor dropped the key.)
   */
  async function setWorkspaceSwitch(value: unknown): Promise<void> {
    const { extractManagedConfig } = await import('../daemon/sync.js');
    const managedConfig = extractManagedConfig({
      managedConfig: { locked: [], agentAutoWire: value },
    } as never);
    login(); // only a machine of the workspace syncs its policy
    fs.writeFileSync(
      node9File('rules-cache.json'),
      JSON.stringify({ rules: [], shields: [], ...(managedConfig ? { managedConfig } : {}) })
    );
  }
  /** The daemon drops its cached config on every hook call; nothing does here. */
  async function configChanged(): Promise<void> {
    (await import('../config/index.js'))._resetConfigCache();
  }
  const ADDED_TO_CURSOR =
    'node9 was added to Cursor on this machine. Restart Cursor to turn it on. ' +
    'To undo: node9 agents remove cursor';

  itUnix(
    'the workspace switch adds node9 to a new agent, and says whose switch it is',
    async () => {
      cli(['agents', 'add', 'claude']);
      installCursor();
      await setWorkspaceSwitch(true); // the user's own switch is not set

      await runHookHeal(home, { cliScript: CLI });

      expect(cursorIsWired()).toBe(true);
      expect(attempts().cursor.outcome).toBe('wired');
      expect(notifications()).toEqual([
        [
          'node9: added to Cursor',
          `${ADDED_TO_CURSOR}. Your workspace turns this on for new agents.`,
        ],
      ]);
    }
  );

  itUnix(
    "only `true` from the workspace turns it on, and it never turns the user's own off",
    async () => {
      cli(['agents', 'add', 'claude']);
      installCursor();
      const mark = path.join(home, 'ran');
      const tripwire = fakeCli(`require('fs').writeFileSync(${JSON.stringify(mark)}, '1');`);
      for (const value of [false, 'true', 1, null, { on: true }]) {
        await setWorkspaceSwitch(value);
        await configChanged();
        await runHookHeal(home, { cliScript: tripwire });
        expect(fs.existsSync(mark), JSON.stringify(value)).toBe(false);
      }
      sent.mockClear();

      // The user's own switch, with a workspace that says nothing about it.
      await setWorkspaceSwitch(false);
      setAutoWire(true);
      await configChanged();
      await runHookHeal(home, { cliScript: CLI });

      expect(cursorIsWired()).toBe(true);
      expect(notifications()).toEqual([['node9: added to Cursor', ADDED_TO_CURSOR]]);
    }
  );

  itUnix('a cache that holds anything but `true` does not turn it on', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    login();
    const mark = path.join(home, 'ran');
    const tripwire = fakeCli(`require('fs').writeFileSync(${JSON.stringify(mark)}, '1');`);
    // Written by hand: what an edited or older cache file could hold.
    for (const value of ['true', 1, false, {}]) {
      fs.writeFileSync(
        node9File('rules-cache.json'),
        JSON.stringify({
          rules: [],
          shields: [],
          managedConfig: { locked: [], agentAutoWire: value },
        })
      );
      await configChanged();
      await runHookHeal(home, { cliScript: tripwire });
      expect(fs.existsSync(mark), JSON.stringify(value)).toBe(false);
    }
  });

  itUnix(
    'the workspace switch stops with the workspace: a logged-out machine ignores a cache left behind',
    async () => {
      cli(['agents', 'add', 'claude']);
      installCursor();
      cli(['agents', 'remove', 'cursor']);
      const hooksBefore = fs.readFileSync(cursorHooks(), 'utf-8');
      await setWorkspaceSwitch(true);
      fs.rmSync(node9File('credentials.json')); // `node9 logout` leaves the cache

      await runHookHeal(home, { cliScript: CLI });

      expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(hooksBefore);
      expect(attempts()).toEqual({});
      expect(notifications()).toEqual([]);
    }
  );

  itUnix(
    'a `login --local` machine keeps its own switch: the workspace does not set it',
    async () => {
      cli(['agents', 'add', 'claude']);
      installCursor();
      await setWorkspaceSwitch(true);
      fs.writeFileSync(
        node9File('credentials.json'),
        JSON.stringify({
          default: { apiKey: 'n9_test_key', apiUrl: 'http://127.0.0.1:9', localOnly: true },
        })
      );

      await runHookHeal(home, { cliScript: CLI });

      expect(cursorIsWired()).toBe(false);
      expect(attempts()).toEqual({});
    }
  );

  itUnix('an attempts record that cannot be read means no auto-wire', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    cli(['agents', 'remove', 'cursor']);
    await setWorkspaceSwitch(true);
    // Read as "no attempts", every removed agent would get its one time again.
    const torn = '{ "cursor": { "at": 1, "outco';
    fs.writeFileSync(node9File('agent-auto-wire.json'), torn);

    await runHookHeal(home, { cliScript: CLI });

    expect(cursorIsWired()).toBe(false);
    expect(fs.readFileSync(node9File('agent-auto-wire.json'), 'utf-8')).toBe(torn);
  });

  itUnix('the first sync after a node9 upgrade is a full one', async () => {
    const { etagForNextSync } = await import('../daemon/sync.js');
    const write = (cache: object) =>
      fs.writeFileSync(node9File('rules-cache.json'), JSON.stringify({ rules: [], ...cache }));
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });

    // Written by this version: the server may answer "nothing changed".
    write({ etag: 'abc', writtenBy: '2.84.0' });
    expect(etagForNextSync('2.84.0')).toBe('abc');
    // Written by another version, or by one from before the field: what that
    // version kept of the body is not what this one would keep.
    expect(etagForNextSync('2.85.0')).toBeUndefined();
    write({ etag: 'abc' });
    expect(etagForNextSync('2.85.0')).toBeUndefined();
    // No cache at all.
    fs.rmSync(node9File('rules-cache.json'));
    expect(etagForNextSync('2.85.0')).toBeUndefined();
  });

  itUnix(
    'the workspace switch wins once over `agents remove`; a second removal stays a removal',
    async () => {
      cli(['agents', 'add', 'claude']);
      installCursor();
      cli(['agents', 'remove', 'cursor']); // the user's "not this one"
      await setWorkspaceSwitch(true);

      await runHookHeal(home, { cliScript: CLI });

      expect(cursorIsWired()).toBe(true);
      expect(attempts().cursor.outcome).toBe('wired');
      expect(idsIn('hooks-declined.json')).toEqual([]);
      expect(notifications()).toHaveLength(1);

      cli(['agents', 'remove', 'cursor']);
      sent.mockClear();
      await runHookHeal(home, { cliScript: CLI });
      await runHookHeal(home, { cliScript: CLI });

      expect(cursorIsWired()).toBe(false);
      expect(idsIn('hooks-declined.json')).toEqual(['cursor']);
      expect(notifications()).toEqual([]);
    }
  );

  itUnix("a file on the machine cannot claim the switch is the workspace's", async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    cli(['agents', 'remove', 'cursor']);
    const hooksBefore = fs.readFileSync(cursorHooks(), 'utf-8');
    // The user's own switch, and a claim only the policy sync may make.
    fs.writeFileSync(
      node9File('config.json'),
      JSON.stringify({ settings: { agentAutoWire: true, agentAutoWireManaged: true } })
    );

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(hooksBefore);
    expect(attempts()).toEqual({});
    expect(notifications()).toEqual([]);
  });

  itUnix('workspace switch: a removed agent whose one attempt is spent stays removed', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    cli(['agents', 'remove', 'cursor']);
    const record = JSON.stringify({ cursor: { at: 1, outcome: 'wired' } });
    fs.writeFileSync(node9File('agent-auto-wire.json'), record);
    await setWorkspaceSwitch(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(cursorIsWired()).toBe(false);
    expect(fs.readFileSync(node9File('agent-auto-wire.json'), 'utf-8')).toBe(record);
    expect(notifications()).toEqual([]);
  });

  itUnix(
    'workspace switch: a failed setup on a removed agent does not remind the user',
    async () => {
      cli(['agents', 'add', 'claude']);
      installCursor();
      cli(['agents', 'remove', 'cursor']);
      await setWorkspaceSwitch(true);

      await runHookHeal(home, { cliScript: fakeCli(`process.exit(3);`) });

      expect(attempts().cursor.outcome).toBe('failed');
      expect(notifications()).toEqual([]);
      expect(idsIn('unwired-agents-nudged.json')).toEqual([]);
    }
  );

  itUnix(
    'workspace switch: VS Code is not wired while Copilot CLI stays removed (one hooks file)',
    async () => {
      cli(['agents', 'add', 'claude']);
      fs.mkdirSync(path.join(home, '.copilot'));
      cli(['agents', 'remove', 'copilot']);
      // Copilot CLI already had its one attempt: its removal stands.
      fs.writeFileSync(
        node9File('agent-auto-wire.json'),
        JSON.stringify({ copilot: { at: 1, outcome: 'wired' } })
      );
      fs.mkdirSync(path.join(home, '.vscode'));
      await setWorkspaceSwitch(true);

      await runHookHeal(home, { cliScript: CLI });

      expect(fs.existsSync(path.join(home, '.copilot', 'hooks', 'node9.json'))).toBe(false);
      expect(attempts().vscode).toBeUndefined();
    }
  );

  itUnix('the report to the workspace says where node9 was removed by the user', async () => {
    cli(['agents', 'add', 'claude']);
    installCursor();
    const { collectAgents } = await import('../addons/agents.js');
    const row = (id: string) => collectAgents(home).find((a) => a.id === id);

    expect(row('cursor')).toMatchObject({ protection: 'not-protected' });
    expect(row('cursor')?.declined).toBeUndefined(); // never added is not removed

    cli(['agents', 'remove', 'cursor']);
    expect(row('cursor')?.declined).toBe(true);
    expect(row('claude')?.declined).toBeUndefined();

    cli(['agents', 'add', 'cursor']);
    expect(row('cursor')).toMatchObject({ protection: 'protected' });
    expect(row('cursor')?.declined).toBeUndefined();
  });

  itUnix(
    'a workspace machine records what the daemon did; another machine sends nothing',
    async () => {
      cli(['agents', 'add', 'claude']);
      installCursor();
      fs.mkdirSync(path.join(home, '.gemini'));
      fs.writeFileSync(path.join(home, '.gemini', 'settings.json'), '{}\n');
      setAutoWire(true);

      // No workspace: Gemini CLI is wired first (a failing setup for it), no record.
      await runHookHeal(home, { cliScript: CLI });
      expect(cursorIsWired()).toBe(true);
      expect(audit).not.toHaveBeenCalled();

      // The same machine, logged in. The user's own switch still works there.
      cli(['agents', 'remove', 'cursor']);
      cli(['agents', 'add', 'claude']); // keeps the baseline non-empty
      fs.rmSync(node9File('agent-auto-wire.json'));
      fs.rmSync(node9File('hooks-declined.json'), { force: true });
      login();
      await configChanged();
      await runHookHeal(home, { cliScript: CLI });

      expect(cursorIsWired()).toBe(true);
      // The row is node9's own: no agent in its context, so the dashboard does
      // not count it as a call Cursor made.
      expect(audit.mock.calls.map((c) => [c[0], c[1], c[2], c[4]])).toEqual([
        ['agent:cursor', { agent: 'cursor' }, 'agent-auto-wired', undefined],
      ]);
    }
  );

  itUnix('`node9 uninstall` bookkeeping forgets the attempts', async () => {
    const store = await import('../daemon/hook-baseline.js');
    expect(store.recordAutoWireAttempt('cursor', 'failed', 1)).toBe(true);
    expect(store.loadAutoWireAttempts()).toEqual({ cursor: { at: 1, outcome: 'failed' } });
    store.clearHookBaseline();
    expect(store.loadAutoWireAttempts()).toEqual({});
    expect(fs.existsSync(node9File('agent-auto-wire.json'))).toBe(false);
  });
});
