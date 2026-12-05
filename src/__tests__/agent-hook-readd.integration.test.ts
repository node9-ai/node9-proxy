/**
 * node9-proxy#522 phase 4c: with `settings.agentAutoWire` on, the daemon's
 * hook-heal pass puts node9's hooks back on an agent it protects when they go
 * missing (an update of the agent rewrote its config), where it would
 * otherwise only tell the user to run `node9 heal`.
 *
 * A wipe by an update and a deletion by hand look the same, so this is
 * bounded: at most 3 times per agent in 7 days. After that node9 says once
 * that it keeps being removed and leaves the agent alone until a person adds
 * node9 to it again.
 *
 * The machine state is made by the real CLI (`dist/cli.js`) in a clean HOME.
 * The pass runs in this process, and the setup it starts is the real
 * `dist/cli.js agents add <id>` as a child process. Only the desktop
 * notification is replaced.
 *
 * Requirements: `npm run build` first.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

vi.mock('../ui/native', () => ({ sendDesktopNotification: vi.fn(), askNativePopup: vi.fn() }));
// The record a workspace machine sends of what the daemon did: kept, not sent.
vi.mock('../auth/cloud', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  auditLocalAllow: vi.fn().mockResolvedValue(undefined),
}));

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const cliExists = fs.existsSync(CLI);
if (!cliExists) {
  console.warn(`[agent-hook-readd] skipped: dist/cli.js not found. Run "npm run build".`);
}
// The agents' own config layouts under HOME are the POSIX ones here.
const itUnix = it.skipIf(process.platform === 'win32' || !cliExists);

const CHILD_ENV = {
  NODE_DISABLE_COMPILE_CACHE: '1',
  NODE9_TESTING: '1',
  NODE9_NO_AUTO_DAEMON: '1',
};

const DAY = 24 * 3600_000;

interface Readds {
  at: number[];
  startedAt?: number;
  failedAt?: number;
  gaveUpAt?: number;
}

describe('hook-heal with agentAutoWire: node9 puts its lost hooks back', () => {
  let home: string;
  let emptyPath: string;
  let savedEnv: Record<string, string | undefined>;
  let runHookHeal: (
    home?: string,
    autoWire?: { cliScript?: string; timeoutMs?: number }
  ) => Promise<void>;
  let sent: ReturnType<typeof vi.fn>;
  let audit: ReturnType<typeof vi.fn>;

  function cli(args: string[], extraEnv: Record<string, string> = {}) {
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
    expect(result.status, result.stderr).toBe(0);
    return result;
  }

  const node9File = (name: string): string => path.join(home, '.node9', name);
  const idsIn = (file: string): string[] =>
    fs.existsSync(node9File(file))
      ? (JSON.parse(fs.readFileSync(node9File(file), 'utf-8')) as string[])
      : [];
  const readds = (): Record<string, Readds> =>
    fs.existsSync(node9File('agent-hook-readds.json'))
      ? (JSON.parse(fs.readFileSync(node9File('agent-hook-readds.json'), 'utf-8')) as Record<
          string,
          Readds
        >)
      : {};
  const notifications = (): Array<[string, string]> => sent.mock.calls as Array<[string, string]>;

  function setAutoWire(on: boolean): void {
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
    const file = node9File('config.json');
    const config = fs.existsSync(file)
      ? (JSON.parse(fs.readFileSync(file, 'utf-8')) as { settings?: Record<string, unknown> })
      : {};
    config.settings = { ...(config.settings ?? {}), agentAutoWire: on };
    fs.writeFileSync(file, JSON.stringify(config, null, 2));
  }

  const cursorHooks = (): string => path.join(home, '.cursor', 'hooks.json');
  const cursorMcp = (): string => path.join(home, '.cursor', 'mcp.json');
  /** The one hooks file Copilot CLI and VS Code both load. */
  const sharedHooks = (): string => path.join(home, '.copilot', 'hooks', 'node9.json');
  /** What an update of the agent leaves: its own file, without node9's entries. */
  const AFTER_UPDATE = JSON.stringify(
    { version: 1, hooks: { preToolUse: [{ command: 'echo mine' }] } },
    null,
    2
  );
  const cursorIsWired = (): boolean =>
    fs.existsSync(cursorHooks()) && /node9|cli\.js/.test(fs.readFileSync(cursorHooks(), 'utf-8'));

  /** Cursor with node9 added by the user (`node9 agents add cursor`). */
  function cursorWiredByHand(): void {
    fs.mkdirSync(path.join(home, '.cursor'), { recursive: true });
    cli(['agents', 'add', 'cursor']);
    expect(cursorIsWired()).toBe(true);
  }
  /** An update of Cursor rewrites its hooks file: node9's entries are gone. */
  function updateWipesCursorHooks(): void {
    fs.writeFileSync(cursorHooks(), AFTER_UPDATE);
    expect(cursorIsWired()).toBe(false);
  }

  /** A stand-in for the node9 CLI, for what the real one does not do on demand. */
  function fakeCli(body: string): string {
    const file = path.join(home, 'fake-cli.js');
    fs.writeFileSync(file, body);
    return file;
  }
  /** A CLI that leaves a mark if the pass starts it. */
  function tripwire(): { script: string; ran: () => boolean } {
    const mark = path.join(home, 'ran');
    return {
      script: fakeCli(`require('fs').writeFileSync(${JSON.stringify(mark)}, '1');`),
      ran: () => fs.existsSync(mark),
    };
  }

  const RESTORED: [string, string] = [
    'node9: back on Cursor',
    "Cursor had lost node9's hooks (likely an update of Cursor), and node9 put them back. " +
      'Restart Cursor to turn it on. To stop this: node9 agents remove cursor',
  ];
  const LOST: [string, string] = [
    '⚠️ node9: protection removed',
    "Cursor lost node9's hooks (likely an agent update). Run: node9 heal  to restore protection.",
  ];

  beforeEach(async () => {
    home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'node9-readd-')));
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
    // Agent detection also probes two system directories for a binary. Whatever
    // this machine has there is not part of the test.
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

  itUnix('puts the hooks back, keeps what the update left, and says so', async () => {
    cursorWiredByHand();
    updateWipesCursorHooks();
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(cursorIsWired()).toBe(true);
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toContain('echo mine');
    // The file as the update left it was kept before node9 wrote it.
    expect(fs.readFileSync(`${cursorHooks()}.node9-auto-bak`, 'utf-8')).toBe(AFTER_UPDATE);
    expect(readds().cursor.at).toHaveLength(1);
    expect(readds().cursor.startedAt).toBeUndefined();
    expect(readds().cursor.failedAt).toBeUndefined();
    expect(notifications()).toEqual([RESTORED]);
    expect(idsIn('hook-heal-notified.json')).toEqual([]);
    const log = fs.readFileSync(node9File('hook-debug.log'), 'utf-8');
    expect(log).toContain('agent-hook-readd');
  });

  itUnix('writes nothing and says nothing more on the passes after', async () => {
    cursorWiredByHand();
    updateWipesCursorHooks();
    setAutoWire(true);
    await runHookHeal(home, { cliScript: CLI });
    const hooksAfter = fs.readFileSync(cursorHooks(), 'utf-8');

    const wire = tripwire();
    await runHookHeal(home, { cliScript: wire.script });
    await runHookHeal(home, { cliScript: wire.script });

    expect(wire.ran()).toBe(false);
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(hooksAfter);
    expect(readds().cursor.at).toHaveLength(1);
    expect(notifications()).toEqual([RESTORED]);
  });

  itUnix('with the switch off lost hooks are only reported, as before', async () => {
    cursorWiredByHand();
    updateWipesCursorHooks();
    setAutoWire(false);

    await runHookHeal(home, { cliScript: CLI });
    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(AFTER_UPDATE);
    expect(readds()).toEqual({});
    expect(notifications()).toEqual([LOST]);
  });

  itUnix('a user who was told with the switch off gets the hooks back once it is on', async () => {
    cursorWiredByHand();
    updateWipesCursorHooks();
    await runHookHeal(home, { cliScript: CLI });
    expect(notifications()).toEqual([LOST]);

    setAutoWire(true);
    // The daemon drops its cached config on every hook call; nothing does here.
    (await import('../config/index.js'))._resetConfigCache();
    await runHookHeal(home, { cliScript: CLI });

    expect(cursorIsWired()).toBe(true);
    expect(notifications()).toEqual([LOST, RESTORED]);
    expect(idsIn('hook-heal-notified.json')).toEqual([]);
  });

  itUnix(
    'three times in 7 days, and no more: the fourth is not done and is said once',
    async () => {
      cursorWiredByHand();
      setAutoWire(true);
      for (let i = 0; i < 3; i++) {
        updateWipesCursorHooks();
        await runHookHeal(home, { cliScript: CLI });
        expect(cursorIsWired()).toBe(true);
      }
      expect(readds().cursor.at).toHaveLength(3);
      expect(notifications()).toEqual([RESTORED, RESTORED, RESTORED]);
      sent.mockClear();

      updateWipesCursorHooks();
      const wire = tripwire();
      await runHookHeal(home, { cliScript: wire.script });

      expect(wire.ran()).toBe(false);
      expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(AFTER_UPDATE);
      expect(readds().cursor.gaveUpAt).toBeTypeOf('number');
      expect(notifications()).toEqual([
        [
          '⚠️ node9: keeps being removed from Cursor',
          'node9 tried 3 times in 7 days to put its hooks back on Cursor and they are gone ' +
            'again. Something on this machine removes them, so node9 stopped. Run: node9 doctor',
        ],
      ]);

      // And it stays that way: no run and nothing more said, even with the real CLI.
      await runHookHeal(home, { cliScript: CLI });
      await runHookHeal(home, { cliScript: CLI });
      expect(cursorIsWired()).toBe(false);
      expect(notifications()).toHaveLength(1);
    }
  );

  itUnix('after it stopped, a person adding node9 again starts the count over', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    fs.writeFileSync(
      node9File('agent-hook-readds.json'),
      JSON.stringify({ cursor: { at: [Date.now() - DAY], gaveUpAt: Date.now() - DAY } })
    );

    cli(['agents', 'add', 'cursor']); // by hand
    expect(readds().cursor).toBeUndefined();

    updateWipesCursorHooks();
    await runHookHeal(home, { cliScript: CLI });
    expect(cursorIsWired()).toBe(true);
    expect(notifications()).toEqual([RESTORED]);
  });

  itUnix('the setup the daemon itself runs does not start the count over', () => {
    cursorWiredByHand();
    const record = JSON.stringify({ cursor: { at: [Date.now() - DAY, Date.now() - 1000] } });
    fs.writeFileSync(node9File('agent-hook-readds.json'), record);

    // What the daemon's child is: `agents add`, unattended.
    cli(['agents', 'add', 'cursor'], { NODE9_UNATTENDED: '1' });

    expect(fs.readFileSync(node9File('agent-hook-readds.json'), 'utf-8')).toBe(record);
  });

  itUnix('`node9 heal` by a person starts the count over too', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    updateWipesCursorHooks();
    fs.writeFileSync(
      node9File('agent-hook-readds.json'),
      JSON.stringify({ cursor: { at: [Date.now() - DAY], gaveUpAt: Date.now() - DAY } })
    );

    cli(['heal']);
    expect(cursorIsWired()).toBe(true);
    expect(readds().cursor).toBeUndefined();

    updateWipesCursorHooks();
    await runHookHeal(home, { cliScript: CLI });
    expect(cursorIsWired()).toBe(true);
  });

  itUnix('re-adds older than 7 days do not count', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    const old = Date.now() - 8 * DAY;
    fs.writeFileSync(
      node9File('agent-hook-readds.json'),
      JSON.stringify({ cursor: { at: [old, old + 1000, old + 2000] } })
    );
    updateWipesCursorHooks();

    await runHookHeal(home, { cliScript: CLI });

    expect(cursorIsWired()).toBe(true);
    expect(readds().cursor.at).toHaveLength(1); // the old ones are dropped
    expect(notifications()).toEqual([RESTORED]);
  });

  itUnix('`node9 agents remove` is the "no": the hooks are not put back', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    updateWipesCursorHooks();
    await runHookHeal(home, { cliScript: CLI });
    sent.mockClear();

    cli(['agents', 'remove', 'cursor']);
    expect(cursorIsWired()).toBe(false);
    expect(readds().cursor).toBeUndefined();

    await runHookHeal(home, { cliScript: CLI });
    await runHookHeal(home, { cliScript: CLI });
    expect(cursorIsWired()).toBe(false);
    expect(notifications()).toEqual([]);
  });

  itUnix(
    'a hooks file that does not parse: nothing written, told once, put back once it is fixed',
    async () => {
      cursorWiredByHand();
      setAutoWire(true);
      const broken = '{ "version": 1, "hooks": { // mine\n } }';
      fs.writeFileSync(cursorHooks(), broken);
      const mcpBefore = fs.readFileSync(cursorMcp(), 'utf-8');

      await runHookHeal(home, { cliScript: CLI });
      await runHookHeal(home, { cliScript: CLI });

      expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(broken);
      expect(fs.readFileSync(cursorMcp(), 'utf-8')).toBe(mcpBefore);
      expect(readds()).toEqual({}); // none of the three was spent on it
      expect(notifications()).toEqual([
        [
          '⚠️ node9: could not put its hooks back on Cursor',
          '~/.cursor/hooks.json could not be read as JSON, so node9 left Cursor as it is. ' +
            'Fix the file and node9 puts its hooks back on its next check.',
        ],
      ]);

      fs.writeFileSync(cursorHooks(), AFTER_UPDATE);
      await runHookHeal(home, { cliScript: CLI });
      expect(cursorIsWired()).toBe(true);
      expect(notifications()).toHaveLength(2);
      expect(notifications()[1]).toEqual(RESTORED);
    }
  );

  itUnix('a setup that fails counts as one, is reported, and is not retried', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    updateWipesCursorHooks();
    const failing = fakeCli(`process.stderr.write('boom'); process.exit(3);`);

    await runHookHeal(home, { cliScript: failing });

    expect(readds().cursor.at).toHaveLength(1);
    expect(readds().cursor.failedAt).toBeTypeOf('number');
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(AFTER_UPDATE);
    expect(notifications()).toEqual([LOST]);
    const log = fs.readFileSync(node9File('hook-debug.log'), 'utf-8');
    expect(log).toContain('agent-hook-readd');
    expect(log).toContain('boom');

    // The real CLI would put them back now. Not while the hooks are still gone.
    await runHookHeal(home, { cliScript: CLI });
    expect(cursorIsWired()).toBe(false);
    expect(notifications()).toHaveLength(1);
  });

  itUnix('after a failure, hooks that come back and are lost again are tried again', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    updateWipesCursorHooks();
    await runHookHeal(home, { cliScript: fakeCli(`process.exit(3);`) });
    expect(readds().cursor.failedAt).toBeTypeOf('number');

    // The hooks are back by some other way (not `agents add`): a restored file.
    cli(['agents', 'add', 'cursor'], { NODE9_UNATTENDED: '1' });
    await runHookHeal(home, { cliScript: CLI });
    expect(readds().cursor.failedAt).toBeUndefined();
    sent.mockClear();

    updateWipesCursorHooks();
    await runHookHeal(home, { cliScript: CLI });
    expect(cursorIsWired()).toBe(true);
    expect(readds().cursor.at).toHaveLength(2);
    expect(notifications()).toEqual([RESTORED]);
  });

  itUnix('`node9 pause` stops it', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    updateWipesCursorHooks();
    cli(['pause', '--duration', '1h']);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(AFTER_UPDATE);
    expect(readds()).toEqual({});
    expect(notifications()).toEqual([]);
  });

  itUnix('a setup the daemon did not live to see finish is reported on the next pass', async () => {
    cursorWiredByHand(); // the hooks are back: the setup finished on its own
    setAutoWire(true);
    const longAgo = Date.now() - 10 * 60_000;
    fs.writeFileSync(
      node9File('agent-hook-readds.json'),
      JSON.stringify({ cursor: { at: [longAgo], startedAt: longAgo } })
    );

    await runHookHeal(home, { cliScript: CLI });

    expect(readds().cursor.startedAt).toBeUndefined();
    expect(readds().cursor.at).toHaveLength(1);
    expect(notifications()).toEqual([RESTORED]);

    await runHookHeal(home, { cliScript: CLI });
    expect(notifications()).toHaveLength(1);
  });

  itUnix('a setup that never finished is a failure: reported, and not started again', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    updateWipesCursorHooks();
    const longAgo = Date.now() - 10 * 60_000;
    fs.writeFileSync(
      node9File('agent-hook-readds.json'),
      JSON.stringify({ cursor: { at: [longAgo], startedAt: longAgo } })
    );

    const wire = tripwire();
    await runHookHeal(home, { cliScript: wire.script });

    expect(wire.ran()).toBe(false);
    expect(readds().cursor.startedAt).toBeUndefined();
    expect(readds().cursor.failedAt).toBeTypeOf('number');
    expect(notifications()).toEqual([LOST]);
  });

  itUnix('Codex: hooks.json gets the hooks back and config.toml is not written', async () => {
    fs.mkdirSync(path.join(home, '.codex'));
    cli(['agents', 'add', 'codex']); // by hand: this one may write config.toml
    const configToml = path.join(home, '.codex', 'config.toml');
    const hooksJson = path.join(home, '.codex', 'hooks.json');
    const tomlBefore = fs.readFileSync(configToml, 'utf-8');
    fs.writeFileSync(hooksJson, '{}\n'); // an update of Codex
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.readFileSync(hooksJson, 'utf-8')).toMatch(/PreToolUse[\s\S]*check/);
    expect(fs.readFileSync(configToml, 'utf-8')).toBe(tomlBefore);
    expect(readds().codex.at).toHaveLength(1);
    // No Codex binary here, so nobody trusted the new hooks.
    expect(notifications()).toEqual([
      [
        'node9: one step left for Codex',
        "node9 put its hooks back on Codex. Open Codex and trust node9's hooks: " +
          'until then node9 does not run there.',
      ],
    ]);
  });

  itUnix('a new agent and lost hooks in one pass: both are handled', async () => {
    cursorWiredByHand();
    updateWipesCursorHooks();
    fs.mkdirSync(path.join(home, '.gemini'));
    fs.writeFileSync(path.join(home, '.gemini', 'settings.json'), '{}\n');
    setAutoWire(true);

    await runHookHeal(home, { cliScript: CLI });

    expect(cursorIsWired()).toBe(true);
    expect(fs.readFileSync(path.join(home, '.gemini', 'settings.json'), 'utf-8')).toContain(
      'BeforeTool'
    );
    expect(notifications().map(([title]) => title)).toEqual([
      'node9: back on Cursor',
      'node9: added to Gemini CLI',
    ]);
  });

  itUnix(
    'Copilot CLI hooks are not put back while node9 is removed from VS Code (one hooks file)',
    async () => {
      fs.mkdirSync(path.join(home, '.copilot'));
      fs.mkdirSync(path.join(home, '.vscode'));
      cli(['agents', 'add', 'copilot']);
      cli(['agents', 'remove', 'vscode']); // the user's "not this one"
      fs.rmSync(sharedHooks()); // lost
      setAutoWire(true);

      const wire = tripwire();
      await runHookHeal(home, { cliScript: wire.script });

      expect(wire.ran()).toBe(false);
      expect(fs.existsSync(sharedHooks())).toBe(false);
      expect(readds()).toEqual({});
      expect(notifications().map(([title]) => title)).toEqual(['⚠️ node9: protection removed']);
    }
  );

  itUnix(
    'only the hooks come back: an MCP server the user keeps unwrapped stays as it is',
    async () => {
      cursorWiredByHand();
      setAutoWire(true);
      // Added by the user after node9, and not wrapped (the switch for that is another one).
      const config = JSON.parse(fs.readFileSync(cursorMcp(), 'utf-8')) as {
        mcpServers: Record<string, unknown>;
      };
      config.mcpServers.mine = { command: 'npx', args: ['-y', 'some-server'] };
      const mcpBefore = JSON.stringify(config, null, 2) + '\n';
      fs.writeFileSync(cursorMcp(), mcpBefore);
      updateWipesCursorHooks();

      await runHookHeal(home, { cliScript: CLI });

      expect(cursorIsWired()).toBe(true);
      expect(fs.readFileSync(cursorMcp(), 'utf-8')).toBe(mcpBefore);
      expect(notifications()).toEqual([RESTORED]);
    }
  );

  // ── Copilot CLI and VS Code load one hooks file ─────────────────────────────

  function copilotAndVSCodeWiredByHand(): void {
    fs.mkdirSync(path.join(home, '.copilot'));
    fs.mkdirSync(path.join(home, '.vscode'));
    cli(['agents', 'add', 'copilot']);
    cli(['agents', 'add', 'vscode']);
    expect(fs.existsSync(sharedHooks())).toBe(true);
  }

  itUnix('one hooks file for two agents: one setup run, one count, both named', async () => {
    copilotAndVSCodeWiredByHand();
    setAutoWire(true);
    fs.rmSync(sharedHooks());

    await runHookHeal(home, { cliScript: CLI });

    expect(fs.existsSync(sharedHooks())).toBe(true);
    expect(Object.keys(readds())).toEqual(['copilot']);
    expect(readds().copilot.at).toHaveLength(1);
    expect(notifications()).toEqual([
      [
        'node9: back on 2 agents',
        "GitHub Copilot and VSCode had lost node9's hooks (likely an update), and node9 put " +
          'them back. Restart them to turn it on. ' +
          'To stop this: node9 agents remove copilot, node9 agents remove vscode',
      ],
    ]);
  });

  itUnix(
    'the limit is on the hooks file, whichever of its agents the re-adds were for',
    async () => {
      copilotAndVSCodeWiredByHand();
      setAutoWire(true);
      const t = Date.now() - DAY;
      fs.writeFileSync(
        node9File('agent-hook-readds.json'),
        JSON.stringify({ copilot: { at: [t, t + 1000] }, vscode: { at: [t + 2000] } })
      );
      fs.rmSync(sharedHooks());

      const wire = tripwire();
      await runHookHeal(home, { cliScript: wire.script });

      expect(wire.ran()).toBe(false);
      expect(fs.existsSync(sharedHooks())).toBe(false);
      expect(notifications().map(([title]) => title)).toEqual([
        '⚠️ node9: keeps being removed from GitHub Copilot and VSCode',
      ]);

      // Stopped for both: the other one does not write the file back.
      await runHookHeal(home, { cliScript: wire.script });
      expect(wire.ran()).toBe(false);
      expect(notifications()).toHaveLength(1);
    }
  );

  itUnix('an agent the user removed node9 from is not given its hooks back', async () => {
    // VS Code alone. Removing node9 from it leaves the hooks file both load, so
    // it still reads as wired, and the first pass on an empty baseline takes
    // it for an agent node9 protects.
    fs.mkdirSync(path.join(home, '.vscode'));
    cli(['agents', 'add', 'vscode']);
    cli(['agents', 'remove', 'vscode']);
    await runHookHeal(home, { cliScript: CLI });
    sent.mockClear();
    fs.rmSync(sharedHooks());
    setAutoWire(true);
    (await import('../config/index.js'))._resetConfigCache();

    const wire = tripwire();
    await runHookHeal(home, { cliScript: wire.script });

    expect(wire.ran()).toBe(false);
    expect(fs.existsSync(sharedHooks())).toBe(false);
    expect(idsIn('hooks-declined.json')).toEqual(['vscode']);
    expect(readds()).toEqual({});
  });

  itUnix('an agent the user removes while the pass runs is not given its hooks back', async () => {
    cursorWiredByHand();
    fs.mkdirSync(path.join(home, '.gemini'));
    fs.writeFileSync(path.join(home, '.gemini', 'settings.json'), '{}\n');
    cli(['agents', 'add', 'gemini']);
    setAutoWire(true);
    fs.writeFileSync(path.join(home, '.gemini', 'settings.json'), '{}\n'); // both lost
    updateWipesCursorHooks();
    // Gemini is first. Its "setup" fails, and meanwhile the user removes Cursor.
    const ran = path.join(home, 'ran.log');
    const racing = fakeCli(
      `const fs = require('fs');` +
        `fs.appendFileSync(${JSON.stringify(ran)}, process.argv[4] + '\\n');` +
        `fs.writeFileSync(${JSON.stringify(node9File('hooks-declined.json'))}, '["cursor"]');` +
        `process.exit(1);`
    );

    await runHookHeal(home, { cliScript: racing });

    expect(fs.readFileSync(ran, 'utf-8')).toBe('gemini\n');
    expect(readds().cursor).toBeUndefined();
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(AFTER_UPDATE);
  });

  itUnix('a record that cannot be read means no re-add, and the plain report', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    updateWipesCursorHooks();
    fs.writeFileSync(node9File('agent-hook-readds.json'), '{ "cursor": { "at": [');

    const wire = tripwire();
    await runHookHeal(home, { cliScript: wire.script });
    await runHookHeal(home, { cliScript: wire.script });

    expect(wire.ran()).toBe(false);
    expect(fs.readFileSync(cursorHooks(), 'utf-8')).toBe(AFTER_UPDATE);
    expect(notifications()).toEqual([LOST]);
  });

  itUnix('a re-add that is running right now is neither started again nor reported', async () => {
    cursorWiredByHand();
    setAutoWire(true);
    updateWipesCursorHooks();
    const justNow = Date.now() - 5000;
    const record = JSON.stringify({ cursor: { at: [justNow], startedAt: justNow } });
    fs.writeFileSync(node9File('agent-hook-readds.json'), record);

    const wire = tripwire();
    await runHookHeal(home, { cliScript: wire.script });

    expect(wire.ran()).toBe(false);
    expect(fs.readFileSync(node9File('agent-hook-readds.json'), 'utf-8')).toBe(record);
    expect(notifications()).toEqual([]);
  });

  itUnix(
    'a workspace machine records a re-add and a stop; another machine sends nothing',
    async () => {
      cursorWiredByHand();
      setAutoWire(true);
      updateWipesCursorHooks();
      await runHookHeal(home, { cliScript: CLI });
      expect(audit).not.toHaveBeenCalled(); // no workspace

      fs.writeFileSync(
        node9File('credentials.json'),
        JSON.stringify({ default: { apiKey: 'n9_test_key', apiUrl: 'http://127.0.0.1:9' } })
      );
      updateWipesCursorHooks();
      await runHookHeal(home, { cliScript: CLI });
      updateWipesCursorHooks();
      await runHookHeal(home, { cliScript: CLI });
      updateWipesCursorHooks(); // the fourth in 7 days
      await runHookHeal(home, { cliScript: CLI });

      expect(audit.mock.calls.map((c) => [c[0], c[2]])).toEqual([
        ['agent:cursor', 'agent-hooks-restored'],
        ['agent:cursor', 'agent-hooks-restored'],
        ['agent:cursor', 'agent-hooks-keep-removed'],
      ]);
    }
  );

  itUnix('`node9 uninstall` bookkeeping forgets the re-adds', async () => {
    const store = await import('../daemon/hook-baseline.js');
    expect(store.saveHookReadds('cursor', { at: [1] })).toBe(true);
    expect(store.loadHookReadds()).toEqual({ cursor: { at: [1] } });
    store.clearHookBaseline();
    expect(store.loadHookReadds()).toEqual({});
    expect(fs.existsSync(node9File('agent-hook-readds.json'))).toBe(false);
  });
});
