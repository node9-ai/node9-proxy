// Claude Desktop with no MCP server is not "unwired" (node9-proxy#534, part C).
//
// node9 checks only the MCP tools that app is given. With none set up there is
// nothing to check, and the verdict (agent-verdict.ts) has said so since the
// dashboard shows it. These screens asked a different question ("is there a
// node9 entry?") and told the user to run `node9 agents add claudeDesktop`.
// Each case runs the real CLI in a clean HOME.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { unwiredAgentHint } from '../cli/first-run';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

let home: string;

/** Windows reads the app's config under APPDATA, not under the home folder. */
const appData = () => path.join(home, 'AppData', 'Roaming');
const desktopConfig = () =>
  process.platform === 'darwin'
    ? path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json')
    : process.platform === 'win32'
      ? path.join(appData(), 'Claude', 'claude_desktop_config.json')
      : path.join(home, '.config', 'Claude', 'claude_desktop_config.json');

function env(): NodeJS.ProcessEnv {
  const base = { ...process.env };
  delete base.NODE9_API_KEY;
  delete base.NODE9_API_URL;
  return {
    ...base,
    HOME: home,
    USERPROFILE: home,
    APPDATA: appData(),
    NODE9_TESTING: '1',
    NODE9_NO_AUTO_DAEMON: '1',
    NODE9_NONINTERACTIVE: '1',
    NO_COLOR: '1',
    FORCE_COLOR: '0',
  };
}

function run(
  args: string[],
  extraEnv: Record<string, string> = {}
): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf-8',
    timeout: 90_000,
    cwd: home,
    env: { ...env(), ...extraEnv },
  });
  expect(r.error).toBeUndefined();
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

/** The text `node9_status` returns to the agent that calls it. */
function statusTool(): string {
  const request = {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'node9_status', arguments: {} },
  };
  const r = spawnSync(process.execPath, [CLI, 'mcp-server'], {
    input: JSON.stringify(request) + '\n',
    encoding: 'utf-8',
    timeout: 60_000,
    cwd: home,
    env: env(),
  });
  expect(r.error).toBeUndefined();
  for (const line of (r.stdout ?? '').split('\n').filter(Boolean)) {
    try {
      const msg = JSON.parse(line) as {
        id?: number;
        result?: { content?: Array<{ text?: string }> };
      };
      if (msg.id === 1) return msg.result?.content?.[0]?.text ?? '';
    } catch {
      /* not a JSON-RPC line */
    }
  }
  return '';
}

const writeDesktopConfig = (config: unknown) => {
  fs.mkdirSync(path.dirname(desktopConfig()), { recursive: true });
  fs.writeFileSync(desktopConfig(), JSON.stringify(config));
};
/** A local MCP server as the app's own settings screen writes it. */
const oneServer = {
  mcpServers: {
    files: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp'] },
  },
};
const desktopRow = (stdout: string) =>
  stdout.split('\n').find((l) => l.includes('Claude Desktop')) ?? '';

const supported = ['linux', 'darwin', 'win32'].includes(process.platform);

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-desktop-'));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.writeFileSync(
    path.join(home, '.node9', 'config.json'),
    JSON.stringify({ settings: { mode: 'standard' } })
  );
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe.skipIf(!supported)('Claude Desktop with no MCP server: nothing to check', () => {
  it('agents list: the row says so, names no command, and is not counted', () => {
    // What the app writes on a machine with no local MCP server: its own
    // settings and no `mcpServers` key.
    writeDesktopConfig({ globalShortcut: 'Ctrl+Space' });
    const r = run(['agents', 'list']);
    expect(r.status).toBe(0);

    const row = desktopRow(r.stdout);
    expect(row).toMatch(/Claude Desktop\s+✓\s+—\s+mcp\s+nothing to check, no MCP servers$/);
    expect(r.stdout).not.toContain('node9 agents add claudeDesktop');
    // Whatever else is unwired on the machine running the test, the count is
    // the number of rows with a command, and this row has none.
    const hinted = [...r.stdout.matchAll(/← (node9 agents add \S+)/g)];
    const counted = r.stdout.match(/(\d+) agents? not yet wired/);
    expect(counted ? Number(counted[1]) : 0).toBe(hinted.length);
  });

  it('agents list: an empty mcpServers object reads the same', () => {
    writeDesktopConfig({ mcpServers: {} });
    const r = run(['agents', 'list']);
    expect(r.status).toBe(0);
    expect(desktopRow(r.stdout)).toContain('nothing to check, no MCP servers');
    expect(r.stdout).not.toContain('node9 agents add claudeDesktop');
  });

  it('agents list: a server that does not go through node9 still gets the command', () => {
    writeDesktopConfig(oneServer);
    const r = run(['agents', 'list']);
    expect(r.status).toBe(0);
    expect(desktopRow(r.stdout)).toMatch(/✓\s+✗\s+mcp\s+← node9 agents add claudeDesktop$/);
    expect(r.stdout).toMatch(/not yet wired\. Run:[\s\S]*node9 agents add claudeDesktop/);
  });

  it('agents list: a config that cannot be parsed is not called nothing to check', () => {
    fs.mkdirSync(path.dirname(desktopConfig()), { recursive: true });
    fs.writeFileSync(desktopConfig(), '{ "mcpServers": ');
    const r = run(['agents', 'list']);
    expect(r.status).toBe(0);
    expect(desktopRow(r.stdout)).not.toContain('nothing to check');
  });

  it('node9_status (the MCP tool) reports it the same way', () => {
    writeDesktopConfig({});
    expect(statusTool()).toMatch(/^ {2}Claude Desktop: nothing to check, no MCP servers$/m);

    writeDesktopConfig(oneServer);
    expect(statusTool()).toMatch(/^ {2}Claude Desktop: not wired$/m);
  });

  it('the line under `node9` help leaves it out', () => {
    // In-process: the line is printed only on a terminal. Windows finds the
    // app's config through APPDATA.
    const before = process.env.APPDATA;
    process.env.APPDATA = appData();
    try {
      writeDesktopConfig({});
      expect(unwiredAgentHint(home)).not.toContain('Claude Desktop');

      writeDesktopConfig(oneServer);
      expect(unwiredAgentHint(home)).toContain('Claude Desktop');
    } finally {
      if (before === undefined) delete process.env.APPDATA;
      else process.env.APPDATA = before;
    }
  });

  it('the setup summary does not call it "not configured"', () => {
    writeDesktopConfig({});
    const r = run(['init', '--recommended', '--skip-setup']);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/^ {2}Claude Desktop: nothing to check, no MCP servers \(.+\)$/m);
    expect(r.stdout).not.toMatch(/Claude Desktop: not configured/);
  });
});

describe.skipIf(!supported)('after `agents add claudeDesktop` with no MCP server', () => {
  // node9-proxy#534 review: node9's own tools entry is not a server node9
  // checks. Every screen must keep saying "nothing to check" once it is there,
  // the way a machine looks after `node9 init`.
  beforeEach(() => {
    writeDesktopConfig({ globalShortcut: 'Ctrl+Space' });
    expect(run(['agents', 'add', 'claudeDesktop']).status).toBe(0);
  });

  it('agents list, doctor and node9_status still say nothing to check', () => {
    const list = run(['agents', 'list']);
    expect(list.status).toBe(0);
    expect(desktopRow(list.stdout)).toMatch(
      /Claude Desktop\s+✓\s+—\s+mcp\s+nothing to check, no MCP servers$/
    );

    const doctor = run(['doctor']);
    expect(doctor.stdout).toMatch(/^ {5}· Claude Desktop: nothing to check, no MCP servers$/m);
    expect(doctor.stdout).not.toContain('Claude Desktop — MCP proxy active');

    expect(statusTool()).toMatch(/^ {2}Claude Desktop: nothing to check, no MCP servers$/m);
  });

  it('a server wrapped by node9 makes it protected again', () => {
    writeDesktopConfig(oneServer);
    expect(run(['agents', 'add', 'claudeDesktop']).status).toBe(0);
    const list = run(['agents', 'list']);
    expect(desktopRow(list.stdout)).toMatch(/Claude Desktop\s+✓\s+✓\s+mcp$/);
    expect(run(['doctor']).stdout).toContain('Claude Desktop — MCP proxy active');
  });
});

describe.skipIf(!supported)('agents add claudeDesktop: what it says it did', () => {
  it('no MCP server: adds the node9 tools and does not claim protection', () => {
    writeDesktopConfig({ globalShortcut: 'Ctrl+Space' });
    const r = run(['agents', 'add', 'claudeDesktop']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('node9 MCP server added');
    expect(r.stdout).not.toMatch(/now protecting/i);
    expect(r.stdout).toContain(
      'Claude Desktop has no MCP servers of its own, so there is nothing for node9 to check yet.'
    );

    // The entry itself is unchanged by this fix: node9's tools are in the app.
    const written = JSON.parse(fs.readFileSync(desktopConfig(), 'utf-8')) as {
      globalShortcut?: string;
      mcpServers?: Record<string, { args?: string[] }>;
    };
    expect(written.globalShortcut).toBe('Ctrl+Space');
    expect(Object.keys(written.mcpServers ?? {})).toEqual(['node9']);
    expect(written.mcpServers?.node9?.args).toEqual(['mcp-server']);
  });

  it('one MCP server: wraps it and says it is protecting', () => {
    writeDesktopConfig(oneServer);
    const r = run(['agents', 'add', 'claudeDesktop']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('1 MCP server(s) wrapped');
    expect(r.stdout).toContain('Node9 is now protecting Claude Desktop via MCP proxy!');
    expect(r.stdout).not.toContain('nothing for node9 to check');
  });

  it('only a remote (URL) server: no claim of protection, and no claim that there is none', () => {
    // node9 cannot wrap a server it does not start.
    writeDesktopConfig({ mcpServers: { docs: { url: 'https://mcp.example.com/sse' } } });
    const r = run(['agents', 'add', 'claudeDesktop']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('node9 tools are now available in Claude Desktop.');
    expect(r.stdout).not.toMatch(/now protecting/i);
    expect(r.stdout).not.toContain('has no MCP servers of its own');
  });

  it('a run that writes nothing still names a server left unwrapped', () => {
    // node9 is already in the app and the user then added a server there.
    // Answering no to the wrap question writes nothing this run.
    writeDesktopConfig({
      mcpServers: { node9: { command: 'node9', args: ['mcp-server'] }, ...oneServer.mcpServers },
    });
    const r = run(['agents', 'add', 'claudeDesktop'], {
      NODE9_UNATTENDED: '1',
      NODE9_UNATTENDED_RESTORE: '1',
    });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Skipped MCP server wrapping.');
    expect(r.stdout).toContain('1 MCP server(s) in Claude Desktop still run without node9.');
    expect(r.stdout).not.toContain('already fully configured');
  });

  it('a remote server next to a wrapped one: no "protecting" claim', () => {
    writeDesktopConfig({
      mcpServers: { ...oneServer.mcpServers, docs: { url: 'https://mcp.example.com/sse' } },
    });
    const r = run(['agents', 'add', 'claudeDesktop']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Node9 now checks 1 MCP server(s) in Claude Desktop.');
    expect(r.stdout).toContain(
      '1 remote MCP server(s) in Claude Desktop are reached over the network; node9 does not check their calls.'
    );
    expect(r.stdout).not.toMatch(/now protecting/i);
  });

  it('Windsurf with no MCP server: no "protecting" claim', () => {
    fs.mkdirSync(path.join(home, '.codeium', 'windsurf'), { recursive: true });
    const r = run(['agents', 'add', 'windsurf']);
    expect(r.status).toBe(0);
    expect(r.stdout).not.toMatch(/now protecting/i);
    expect(r.stdout).toContain('node9 tools are now available in Windsurf.');
    expect(r.stdout).toContain(
      'Windsurf has no MCP servers of its own, so there is nothing for node9 to check yet.'
    );
  });

  it('one MCP server left unwrapped: says so instead of "protecting"', () => {
    // The one run where "Wrap these MCP servers?" is answered no without a
    // terminal: the unattended restore (utils/unattended.ts).
    writeDesktopConfig(oneServer);
    const r = run(['agents', 'add', 'claudeDesktop'], {
      NODE9_UNATTENDED: '1',
      NODE9_UNATTENDED_RESTORE: '1',
    });
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('Skipped MCP server wrapping.');
    expect(r.stdout).toContain('1 MCP server(s) in Claude Desktop still run without node9.');
    expect(r.stdout).not.toMatch(/now protecting/i);

    const written = JSON.parse(fs.readFileSync(desktopConfig(), 'utf-8')) as {
      mcpServers?: Record<string, { command?: string }>;
    };
    expect(written.mcpServers?.files?.command).toBe('npx');
  });
});

// An agent node9 reaches only through its MCP servers is protected when every
// server it starts runs through node9, not when any node9 entry is in its file
// (docs roadmap/active/mcp-only-unwrapped-server-design.md, node9-proxy#534).
describe.skipIf(!supported)('an MCP-only agent with a server that is not wrapped', () => {
  const windsurfConfig = () => path.join(home, '.codeium', 'windsurf', 'mcp_config.json');
  const readServers = (file: string) =>
    (JSON.parse(fs.readFileSync(file, 'utf-8')) as { mcpServers: Record<string, unknown> })
      .mcpServers;
  /** What the app writes when the user adds a server after node9 was wired:
   *  the new entry next to the ones node9 wrapped. */
  const addServerInApp = (file: string, name: string, entry: unknown) => {
    const config = JSON.parse(fs.readFileSync(file, 'utf-8')) as {
      mcpServers: Record<string, unknown>;
    };
    config.mcpServers[name] = entry;
    fs.writeFileSync(file, JSON.stringify(config));
  };
  const git = { command: 'uvx', args: ['mcp-server-git'] };
  const rowOf = (stdout: string, label: string) =>
    stdout.split('\n').find((l) => l.includes(label)) ?? '';

  it('one wrapped, one added later: every screen says one server is not checked', () => {
    writeDesktopConfig(oneServer);
    expect(run(['agents', 'add', 'claudeDesktop']).status).toBe(0);
    addServerInApp(desktopConfig(), 'git', git);

    const list = run(['agents', 'list']);
    expect(list.status).toBe(0);
    expect(desktopRow(list.stdout)).toMatch(
      /Claude Desktop\s+✓\s+~\s+mcp\s+← node9 agents add claudeDesktop\s+\(1 MCP server\(s\) not checked\)$/
    );
    // node9 is on it: not in the "not yet wired" block, in a block of its own.
    expect(list.stdout).toContain(
      '  1 agent has MCP servers node9 does not check. Run: node9 agents add claudeDesktop'
    );
    const notWired = list.stdout.match(/not yet wired\. Run:[\s\S]*?\n\n/)?.[0] ?? '';
    expect(notWired).not.toContain('claudeDesktop');

    const doctor = run(['doctor']);
    expect(doctor.stdout).toContain(
      'Claude Desktop: 1 MCP server(s) run without node9, so their calls are not checked'
    );
    expect(doctor.stdout).not.toContain('Claude Desktop — MCP proxy active');

    expect(statusTool()).toMatch(/^ {2}Claude Desktop: 1 MCP server\(s\) not checked$/m);

    const before = process.env.APPDATA;
    process.env.APPDATA = appData();
    try {
      expect(unwiredAgentHint(home)).toContain('Claude Desktop');
    } finally {
      if (before === undefined) delete process.env.APPDATA;
      else process.env.APPDATA = before;
    }

    const summary = run(['init', '--recommended', '--skip-setup']);
    expect(summary.stdout).toMatch(
      /^ {2}Claude Desktop: configured, 1 MCP server\(s\) not checked \(.+\)$/m
    );

    // The command the screens name closes it.
    expect(run(['agents', 'add', 'claudeDesktop']).status).toBe(0);
    expect(desktopRow(run(['agents', 'list']).stdout)).toMatch(/Claude Desktop\s+✓\s+✓\s+mcp$/);
    expect(run(['doctor']).stdout).toContain('Claude Desktop — MCP proxy active');
  }, 120_000);

  it('node9 status says the same as the other screens', () => {
    // The last wiring screen on the old reading listed only node9's entries.
    writeDesktopConfig(oneServer);
    expect(run(['agents', 'add', 'claudeDesktop']).status).toBe(0);
    addServerInApp(desktopConfig(), 'git', git);
    let status = run(['status']);
    expect(status.status).toBe(0);
    expect(status.stdout).toMatch(
      /^ {4}⚠️ {2}1 MCP server\(s\) not checked\. Run: node9 agents add claudeDesktop$/m
    );

    // Every server wrapped: no line.
    expect(run(['agents', 'add', 'claudeDesktop']).status).toBe(0);
    status = run(['status']);
    expect(status.stdout).not.toContain('MCP server(s) not checked');

    // No server of its own: said, as on the other screens.
    writeDesktopConfig({});
    status = run(['status']);
    expect(status.stdout).toMatch(/^ {4}nothing to check, no MCP servers$/m);
  });

  it('node9 in the app and no server wrapped: not wired, with the count', () => {
    // The wrap question answered no (the unattended restore is the one run
    // that does so without a terminal): node9's own entry, the server as it was.
    writeDesktopConfig(oneServer);
    const add = run(['agents', 'add', 'claudeDesktop'], {
      NODE9_UNATTENDED: '1',
      NODE9_UNATTENDED_RESTORE: '1',
    });
    expect(add.status).toBe(0);
    expect(Object.keys(readServers(desktopConfig())).sort()).toEqual(['files', 'node9']);

    const list = run(['agents', 'list']);
    expect(desktopRow(list.stdout)).toMatch(
      /Claude Desktop\s+✓\s+✗\s+mcp\s+← node9 agents add claudeDesktop\s+\(1 MCP server\(s\) not checked\)$/
    );
    const doctor = run(['doctor']);
    // A warning, not a failure: a user may leave a server unwrapped on
    // purpose, and that must not turn `node9 doctor` red (exit 1).
    expect(doctor.stdout).toMatch(
      /^ {2}⚠️ {2}Claude Desktop: 1 MCP server\(s\) run without node9, so their calls are not checked$/m
    );
    expect(doctor.stdout).not.toMatch(/❌ +Claude Desktop/);
    expect(doctor.stdout).not.toContain('Claude Desktop — MCP proxy active');
  });

  it('Windsurf: the same rule', () => {
    fs.mkdirSync(path.dirname(windsurfConfig()), { recursive: true });
    fs.writeFileSync(windsurfConfig(), JSON.stringify(oneServer));
    expect(run(['agents', 'add', 'windsurf']).status).toBe(0);
    expect(rowOf(run(['agents', 'list']).stdout, 'Windsurf')).toMatch(/Windsurf\s+✓\s+✓\s+mcp$/);

    addServerInApp(windsurfConfig(), 'git', git);
    expect(rowOf(run(['agents', 'list']).stdout, 'Windsurf')).toMatch(
      /Windsurf\s+✓\s+~\s+mcp\s+← node9 agents add windsurf\s+\(1 MCP server\(s\) not checked\)$/
    );
    const doctor = run(['doctor']);
    expect(doctor.stdout).toContain(
      'Windsurf: 1 MCP server(s) run without node9, so their calls are not checked'
    );
    expect(doctor.stdout).not.toContain('Windsurf — MCP proxy active');
  });

  it('Windsurf with no MCP server of its own has nothing to check, like Claude Desktop', () => {
    // `agents add windsurf` says so; the screens used to say "protected".
    fs.mkdirSync(path.dirname(windsurfConfig()), { recursive: true });
    const before = run(['agents', 'list']);
    expect(rowOf(before.stdout, 'Windsurf')).toMatch(
      /Windsurf\s+✓\s+—\s+mcp\s+nothing to check, no MCP servers$/
    );
    expect(before.stdout).not.toContain('node9 agents add windsurf');

    const add = run(['agents', 'add', 'windsurf']);
    expect(add.status).toBe(0);
    expect(add.stdout).toContain('there is nothing for node9 to check yet');

    expect(rowOf(run(['agents', 'list']).stdout, 'Windsurf')).toMatch(
      /Windsurf\s+✓\s+—\s+mcp\s+nothing to check, no MCP servers$/
    );
    const doctor = run(['doctor']);
    expect(doctor.stdout).toMatch(/^ {5}· Windsurf: nothing to check, no MCP servers$/m);
    expect(doctor.stdout).not.toContain('Windsurf — MCP proxy active');
    expect(statusTool()).toMatch(/^ {2}Windsurf: nothing to check, no MCP servers$/m);
  });

  it('a remote server next to wrapped ones is not a gap', () => {
    // node9 cannot wrap a server the app does not start, so the command the
    // screens would name could not close it.
    writeDesktopConfig(oneServer);
    expect(run(['agents', 'add', 'claudeDesktop']).status).toBe(0);
    addServerInApp(desktopConfig(), 'docs', { url: 'https://mcp.example.com/sse' });

    expect(desktopRow(run(['agents', 'list']).stdout)).toMatch(/Claude Desktop\s+✓\s+✓\s+mcp$/);
    expect(run(['doctor']).stdout).toContain('Claude Desktop — MCP proxy active');
  });
});
