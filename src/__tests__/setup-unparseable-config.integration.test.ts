/**
 * A setup command the user typed must never replace an agent's config file it
 * could not read. `node9 agents add vscode` on a `~/.vscode/mcp.json` that held
 * a comment used to read the file as absent, start from an empty config, and
 * write back a file with node9's entry only: the user's MCP servers were gone,
 * with no backup and exit code 0. The same read-then-write was in every agent's
 * setup, for hooks files and MCP files alike.
 *
 * The real CLI (`dist/cli.js`) runs in a clean HOME.
 *
 * Requirements: `npm run build` first.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const cliExists = fs.existsSync(CLI);
if (!cliExists) {
  console.warn(`[setup-unparseable-config] skipped: dist/cli.js not found. Run "npm run build".`);
}
// The agents' own config layouts under HOME are the POSIX ones here.
const itUnix = it.skipIf(process.platform === 'win32' || !cliExists);

const CHILD_ENV = {
  NODE_DISABLE_COMPILE_CACHE: '1',
  NODE9_TESTING: '1',
  NODE9_NO_AUTO_DAEMON: '1',
};

// What a person leaves in a config file: a comment, a trailing comma.
const WITH_COMMENT = `{
  // my own servers
  "servers": { "files": { "command": "npx", "args": ["-y", "some-file-server"] } }
}
`;
const TRAILING_COMMA = `{
  "mcpServers": { "files": { "command": "npx", "args": ["-y", "some-file-server"] } },
}
`;
const BROKEN_SETTINGS = `{
  "permissions": { "allow": ["Bash(ls:*)"] },
}
`;
const BROKEN_TOML = `model = "gpt-5"
[mcp_servers.files
command = "npx"
`;

const claudeDesktopFile =
  process.platform === 'darwin'
    ? 'Library/Application Support/Claude/claude_desktop_config.json'
    : '.config/Claude/claude_desktop_config.json';

/** [command, file under HOME, what the user left in it] */
const CASES: Array<[string[], string, string]> = [
  [['agents', 'add', 'claude'], '.claude/settings.json', BROKEN_SETTINGS],
  [['agents', 'add', 'gemini'], '.gemini/settings.json', BROKEN_SETTINGS],
  [['agents', 'add', 'antigravity'], '.gemini/config/hooks.json', BROKEN_SETTINGS],
  [['agents', 'add', 'antigravity'], '.gemini/config/mcp_config.json', TRAILING_COMMA],
  [['agents', 'add', 'copilot'], '.copilot/mcp-config.json', TRAILING_COMMA],
  [['agents', 'add', 'cursor'], '.cursor/mcp.json', TRAILING_COMMA],
  [['agents', 'add', 'codex'], '.codex/config.toml', BROKEN_TOML],
  [['agents', 'add', 'codex'], '.codex/hooks.json', BROKEN_SETTINGS],
  [['agents', 'add', 'windsurf'], '.codeium/windsurf/mcp_config.json', TRAILING_COMMA],
  [['agents', 'add', 'vscode'], '.vscode/mcp.json', WITH_COMMENT],
  [['agents', 'add', 'claudeDesktop'], claudeDesktopFile, TRAILING_COMMA],
  [['agents', 'add', 'opencode'], '.config/opencode/opencode.json', TRAILING_COMMA],
  // The two older spellings of the same setup, and the HUD line.
  [['addto', 'cursor'], '.cursor/mcp.json', TRAILING_COMMA],
  [['setup', 'vscode'], '.vscode/mcp.json', WITH_COMMENT],
  [['setup', 'hud'], '.claude/settings.json', BROKEN_SETTINGS],
];

describe('setup leaves a config file it cannot read as it is', () => {
  let home: string;
  let emptyPath: string;

  function cli(args: string[]) {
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
      },
    });
    expect(result.error).toBeUndefined();
    return result;
  }

  function put(rel: string, content: string): string {
    const file = path.join(home, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
    return file;
  }

  beforeEach(() => {
    home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'node9-unparseable-')));
    fs.mkdirSync(path.join(home, 'tmp'));
    emptyPath = path.join(home, 'empty-bin');
    fs.mkdirSync(emptyPath);
  });
  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  for (const [args, rel, content] of CASES) {
    itUnix(`node9 ${args.join(' ')}: ~/${rel} that does not parse is not replaced`, () => {
      const file = put(rel, content);

      const result = cli(args);

      expect(fs.readFileSync(file, 'utf-8')).toBe(content);
      expect(result.status, result.stdout + result.stderr).toBe(1);
      // Said in one line that names the file, not as a crash.
      expect(result.stderr).toContain(`~/${rel}`);
      expect(result.stderr).toContain('so node9 left it alone');
      expect(result.stderr).not.toContain('Unhandled error');
      // Nothing claims the agent is protected now.
      expect(result.stdout).not.toContain('is now protecting');
    });
  }

  itUnix('once the file is fixed, the same command adds node9 and keeps what was there', () => {
    const file = put('.vscode/mcp.json', WITH_COMMENT);
    expect(cli(['agents', 'add', 'vscode']).status).toBe(1);

    fs.writeFileSync(file, WITH_COMMENT.replace('  // my own servers\n', ''));
    const result = cli(['agents', 'add', 'vscode']);

    expect(result.status, result.stderr).toBe(0);
    const servers = (
      JSON.parse(fs.readFileSync(file, 'utf-8')) as { servers: Record<string, { args?: string[] }> }
    ).servers;
    expect(Object.keys(servers).sort()).toEqual(['files', 'node9']);
    // The user's server is still there: wrapped by node9, with its own command inside.
    expect(JSON.stringify(servers.files)).toContain('some-file-server');
  });

  itUnix('a JSON file that holds something other than a config object is not replaced', () => {
    const file = put('.cursor/mcp.json', '["not", "a", "config"]\n');

    const result = cli(['agents', 'add', 'cursor']);

    expect(fs.readFileSync(file, 'utf-8')).toBe('["not", "a", "config"]\n');
    expect(result.status, result.stdout + result.stderr).toBe(1);
    expect(result.stderr).toContain('~/.cursor/mcp.json');
  });

  itUnix('an empty config file is not a broken one: node9 is added', () => {
    // Antigravity creates mcp_config.json as a 0-byte file on install.
    const file = put('.gemini/config/mcp_config.json', '');

    const result = cli(['agents', 'add', 'antigravity']);

    expect(result.status, result.stderr).toBe(0);
    const config = JSON.parse(fs.readFileSync(file, 'utf-8')) as {
      mcpServers: Record<string, unknown>;
    };
    expect(Object.keys(config.mcpServers)).toEqual(['node9']);
  });

  itUnix('node9 agents remove still leaves such a file alone, and does not fail', () => {
    const file = put('.cursor/mcp.json', TRAILING_COMMA);

    const result = cli(['agents', 'remove', 'cursor']);

    expect(result.status, result.stderr).toBe(0);
    expect(fs.readFileSync(file, 'utf-8')).toBe(TRAILING_COMMA);
  });

  itUnix('node9 init: one agent with such a file does not stop the others', () => {
    const cursorMcp = put('.cursor/mcp.json', TRAILING_COMMA);
    const geminiSettings = put('.gemini/settings.json', '{}\n');

    const result = cli(['init', '--recommended']);

    expect(fs.readFileSync(cursorMcp, 'utf-8')).toBe(TRAILING_COMMA);
    // Gemini comes after Cursor in no fixed order: either way it is wired.
    expect(fs.readFileSync(geminiSettings, 'utf-8')).toContain('BeforeTool');
    expect(result.status, result.stdout + result.stderr).toBe(1);
    expect(result.stdout).toContain('Setup needs attention');
    expect(result.stdout).toContain('~/.cursor/mcp.json');
    expect(result.stderr).not.toContain('Unhandled error');
  });
});
