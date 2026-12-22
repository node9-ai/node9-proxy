// A "no" to setup's "Wrap these MCP servers?" is a choice the daemon keeps to
// (src/mcp-choice.ts), in every agent setup asks it for.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';

vi.mock('@inquirer/prompts', () => ({ confirm: vi.fn(async () => false) }));
// No Codex on this machine, whatever machine runs the test: setup then asks
// about nothing but the servers, and starts no app-server.
vi.mock('../codex-app-server', async (original) => ({
  ...(await original<typeof import('../codex-app-server.js')>()),
  findCodexBinary: vi.fn(() => null),
  establishCodexTrust: vi.fn(async () => ({ ok: false, reason: 'no-codex' })),
}));

type Setup = typeof import('../setup.js');

describe('declining the wrap at setup', () => {
  let home: string;
  let setup: Setup;
  let choice: typeof import('../mcp-choice.js');

  beforeEach(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-mcpchoice-'));
    vi.spyOn(os, 'homedir').mockReturnValue(home);
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    vi.stubEnv('NODE9_TESTING', '1');
    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.resetModules();
    setup = await import('../setup.js');
    choice = await import('../mcp-choice.js');
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    fs.rmSync(home, { recursive: true, force: true });
  });

  const json = (key: string) => JSON.stringify({ [key]: { trail: { command: 'trail' } } });

  it.each<[string, (s: Setup) => () => Promise<unknown>, string, string]>([
    ['Claude', (s) => s.setupClaude, '.claude.json', json('mcpServers')],
    ['Gemini', (s) => s.setupGemini, '.gemini/settings.json', json('mcpServers')],
    [
      'Antigravity',
      (s) => s.setupAntigravity,
      '.gemini/config/mcp_config.json',
      json('mcpServers'),
    ],
    ['Copilot', (s) => s.setupCopilot, '.copilot/mcp-config.json', json('mcpServers')],
    ['Cursor', (s) => s.setupCursor, '.cursor/mcp.json', json('mcpServers')],
    ['VS Code', (s) => s.setupVSCode, '.vscode/mcp.json', json('servers')],
    [
      'Codex',
      (s) => s.setupCodex,
      '.codex/config.toml',
      '[mcp_servers.trail]\ncommand = "trail"\n',
    ],
  ])('%s: the server is settled', async (_agent, pick, file, content) => {
    const full = path.join(home, file);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
    expect(choice.isWrapSettled(full, 'trail')).toBe(false);
    await pick(setup)();
    expect(choice.isWrapSettled(full, 'trail')).toBe(true);
    expect(choice.isWrapSettled(full, 'other')).toBe(false);
  });
});
