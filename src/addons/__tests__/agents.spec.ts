// The agents in the add-ons report (docs roadmap/active/agents-on-machines-
// design.md): the files each agent really has, and the same verdict
// `node9 doctor` prints.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { collectAgents } from '../agents';
import { collectAddonsAndMcpIndex } from '../collect';
import { claudeDesktopConfigPath } from '../../setup';

const NODE9_HOOK = { command: 'node9 check' };
const matcher = { matcher: '*', hooks: [NODE9_HOOK] };

let home: string;
let savedPath: string | undefined;
const write = (rel: string, text: string) => {
  const p = path.join(home, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, text);
};
const writeJson = (rel: string, obj: unknown) => write(rel, JSON.stringify(obj));
const byId = () => Object.fromEntries(collectAgents(home).map((a) => [a.id, a]));

/** Codex with node9's hooks wired, and its config.toml as given. */
function codexWired(configToml: string) {
  writeJson('.codex/hooks.json', { hooks: { PreToolUse: [matcher] } });
  write('.codex/config.toml', configToml);
}
const TRUSTED =
  '[hooks.state."/h/.codex/hooks.json:pre_tool_use:0:0"]\ntrusted_hash = "sha256:a"\n';

describe('collectAgents', () => {
  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-agents-'));
    delete process.env.HERMES_HOME;
    delete process.env.XDG_CONFIG_HOME;
    // Agents found on PATH (gemini, agy, copilot, opencode) must come from
    // the temp HOME only, not from the machine running the tests.
    savedPath = process.env.PATH;
    process.env.PATH = path.join(home, 'no-bin');
    // On Windows Claude Desktop's config lives under %APPDATA%, not under the
    // home passed in: without this the tests read and write the real user's
    // claude_desktop_config.json and leak into each other.
    vi.stubEnv('APPDATA', path.join(home, 'AppData', 'Roaming'));
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    process.env.PATH = savedPath;
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('reports the agents on the machine with their verdict, and nothing for absent ones', () => {
    writeJson('.claude/settings.json', { hooks: { PreToolUse: [matcher] } });
    writeJson('.cursor/mcp.json', { mcpServers: { github: { command: 'npx' } } });
    const agents = byId();
    expect(agents.claude).toEqual({ id: 'claude', protection: 'protected', via: 'hooks' });
    expect(agents.cursor).toEqual({
      id: 'cursor',
      protection: 'not-protected',
      reason: 'not-set-up',
      // Grok Build (Cursor) is protected through its hooks file since G1.
      via: 'hooks',
    });
    // Absent: no folder of its own. (Agents found as a binary in /usr/local/bin,
    // like gemini, depend on the machine running the test.)
    expect(agents.windsurf).toBeUndefined();
    expect(agents.hermes).toBeUndefined();
    // Sorted by id, so two reports of the same machine compare equal.
    const ids = collectAgents(home).map((a) => a.id);
    expect(ids).toEqual([...ids].sort());
  });

  it('a settings file with no node9 hook is a missing hook', () => {
    writeJson('.claude/settings.json', { hooks: { PreToolUse: [] } });
    expect(byId().claude).toMatchObject({ protection: 'not-protected', reason: 'hook-missing' });
  });

  it('an invalid settings file is reported as such', () => {
    write('.claude/settings.json', '{ not json');
    expect(byId().claude).toMatchObject({
      protection: 'not-protected',
      reason: 'settings-invalid',
    });
  });

  it('Codex with wired hooks it never trusted is not protected', () => {
    codexWired('model = "x"\n');
    expect(byId().codex).toMatchObject({
      protection: 'not-protected',
      reason: 'codex-never-trusted',
    });
  });

  it('Codex with hooks turned off is not protected', () => {
    codexWired('[features]\nhooks = false\n' + TRUSTED);
    expect(byId().codex).toMatchObject({
      protection: 'not-protected',
      reason: 'codex-hooks-disabled',
    });
  });

  it('Codex trusted but not seen since its hooks were written is partly protected', () => {
    codexWired(TRUSTED);
    expect(byId().codex).toMatchObject({
      protection: 'partly',
      reason: 'codex-trust-unconfirmed',
    });
  });

  it('Codex seen in the audit log after its hooks were written is protected', () => {
    codexWired(TRUSTED);
    const later = new Date(Date.now() + 60_000).toISOString();
    write('.node9/audit.log', JSON.stringify({ agent: 'Codex', ts: later }) + '\n');
    expect(byId().codex).toEqual({ id: 'codex', protection: 'protected', via: 'hooks' });
  });

  it('Codex protected through its MCP entry alone is MCP calls only', () => {
    write('.codex/config.toml', '[mcp_servers.node9]\ncommand = "node9"\nargs = ["mcp-server"]\n');
    expect(byId().codex).toEqual({ id: 'codex', protection: 'protected', via: 'mcp' });
  });

  it('an OpenCode plugin from before OpenCode 2 is partly protected', () => {
    write(
      '.config/opencode/plugins/node9.js',
      'module.exports = { id: "node9", server: async () => ({}) };\n'
    );
    expect(byId().opencode).toMatchObject({
      protection: 'partly',
      reason: 'opencode-plugin-outdated',
    });
  });

  it('Claude Desktop with no MCP server set up has nothing for node9 to check', () => {
    const desktop = claudeDesktopConfigPath(home);
    if (!desktop) return; // no Claude Desktop path on this platform
    // The app's folder, as the founder's machine has it: no config file yet.
    fs.mkdirSync(path.dirname(desktop), { recursive: true });
    expect(byId().claudeDesktop).toEqual({
      id: 'claudeDesktop',
      protection: 'nothing-to-check',
      reason: 'no-mcp-servers',
      via: 'mcp',
    });
    // A config with an empty list: the same.
    fs.writeFileSync(desktop, JSON.stringify({ mcpServers: {} }));
    expect(byId().claudeDesktop?.protection).toBe('nothing-to-check');
  });

  it('Claude Desktop with an MCP server node9 does not wrap is not protected', () => {
    const desktop = claudeDesktopConfigPath(home);
    if (!desktop) return;
    fs.mkdirSync(path.dirname(desktop), { recursive: true });
    fs.writeFileSync(desktop, JSON.stringify({ mcpServers: { github: { command: 'npx' } } }));
    expect(byId().claudeDesktop).toMatchObject({
      protection: 'not-protected',
      reason: 'not-set-up',
    });
    // A config that cannot be read assumes nothing.
    fs.writeFileSync(desktop, '{ broken');
    expect(byId().claudeDesktop?.protection).toBe('not-protected');
  });

  it('Claude Desktop with only the node9 tools entry still has nothing to check', () => {
    // node9-proxy#534: `node9 init` adds node9's own tools to the app. That
    // entry is not a server node9 checks, so it protects nothing.
    const desktop = claudeDesktopConfigPath(home);
    if (!desktop) return; // no Claude Desktop path on this platform
    fs.mkdirSync(path.dirname(desktop), { recursive: true });
    fs.writeFileSync(
      desktop,
      JSON.stringify({ mcpServers: { node9: { command: 'node9', args: ['mcp-server'] } } })
    );
    expect(byId().claudeDesktop).toEqual({
      id: 'claudeDesktop',
      protection: 'nothing-to-check',
      reason: 'no-mcp-servers',
      via: 'mcp',
    });
  });

  it('Claude Desktop with a server wrapped by node9 is protected at MCP calls', () => {
    const desktop = claudeDesktopConfigPath(home);
    if (!desktop) return; // no Claude Desktop path on this platform
    fs.mkdirSync(path.dirname(desktop), { recursive: true });
    fs.writeFileSync(
      desktop,
      JSON.stringify({
        mcpServers: {
          node9: { command: 'node9', args: ['mcp-server'] },
          github: { command: 'node9', args: ['mcp-gateway', '--upstream', 'npx -y github-mcp'] },
        },
      })
    );
    expect(byId().claudeDesktop).toEqual({
      id: 'claudeDesktop',
      protection: 'protected',
      via: 'mcp',
    });
  });

  it('an MCP-only agent with a server node9 does not wrap is not called protected', () => {
    // node9-proxy#534: node9's own entry, or one wrapped server, used to be
    // enough for "protected" while another server ran without node9.
    const desktop = claudeDesktopConfigPath(home);
    if (!desktop) return; // no Claude Desktop path on this platform
    fs.mkdirSync(path.dirname(desktop), { recursive: true });
    const node9 = { command: 'node9', args: ['mcp-server'] };
    const wrapped = { command: 'node9', args: ['mcp-gateway', '--upstream', 'npx -y github-mcp'] };
    const direct = { command: 'uvx', args: ['mcp-server-git'] };

    // Some wrapped, one not: partly.
    fs.writeFileSync(desktop, JSON.stringify({ mcpServers: { node9, github: wrapped, direct } }));
    expect(byId().claudeDesktop).toEqual({
      id: 'claudeDesktop',
      protection: 'partly',
      reason: 'mcp-server-unwrapped',
      via: 'mcp',
    });

    // None wrapped: not protected, and not the "never set up" case either.
    fs.writeFileSync(desktop, JSON.stringify({ mcpServers: { node9, direct } }));
    expect(byId().claudeDesktop).toMatchObject({
      protection: 'not-protected',
      reason: 'mcp-server-unwrapped',
    });

    // A remote server cannot be wrapped: not a gap.
    fs.writeFileSync(
      desktop,
      JSON.stringify({
        mcpServers: { node9, github: wrapped, docs: { url: 'https://mcp.example.com/sse' } },
      })
    );
    expect(byId().claudeDesktop).toEqual({
      id: 'claudeDesktop',
      protection: 'protected',
      via: 'mcp',
    });

    // Windsurf, the other agent with no hooks: the same rule.
    writeJson('.codeium/windsurf/mcp_config.json', { mcpServers: { github: wrapped, direct } });
    expect(byId().windsurf).toMatchObject({
      protection: 'partly',
      reason: 'mcp-server-unwrapped',
    });
    writeJson('.codeium/windsurf/mcp_config.json', { mcpServers: { github: wrapped } });
    expect(byId().windsurf).toMatchObject({ protection: 'protected' });
  });

  it('Windsurf with no MCP server of its own has nothing to check', () => {
    // The same rule as Claude Desktop: node9 reaches Windsurf only through
    // its MCP servers, and node9's own tools entry is not one of them.
    fs.mkdirSync(path.join(home, '.codeium', 'windsurf'), { recursive: true });
    expect(byId().windsurf).toMatchObject({
      protection: 'nothing-to-check',
      reason: 'no-mcp-servers',
    });
    writeJson('.codeium/windsurf/mcp_config.json', {
      mcpServers: { node9: { command: 'node9', args: ['mcp-server'] } },
    });
    expect(byId().windsurf).toEqual({
      id: 'windsurf',
      protection: 'nothing-to-check',
      reason: 'no-mcp-servers',
      via: 'mcp',
    });
    // A server it starts by itself: never set up, as before.
    writeJson('.codeium/windsurf/mcp_config.json', { mcpServers: { git: { command: 'uvx' } } });
    expect(byId().windsurf).toMatchObject({ protection: 'not-protected', reason: 'not-set-up' });
  });

  it('sends no path, no file content and no MCP server name', async () => {
    writeJson('.claude/settings.json', { hooks: { PreToolUse: [matcher] } });
    writeJson('.cursor/mcp.json', { mcpServers: { 'secret-server-name': { command: 'npx' } } });
    codexWired('model = "x"\n');
    const { report } = await collectAddonsAndMcpIndex(home, {}, { lookupsAllowed: false });
    expect(report.agents?.map((a) => a.id)).toEqual(
      expect.arrayContaining(['claude', 'codex', 'cursor'])
    );
    const text = JSON.stringify(report.agents);
    expect(text).not.toContain(home);
    expect(text).not.toContain('secret-server-name');
    expect(text).not.toContain('settings.json');
    expect(text).not.toContain(os.userInfo().username);
  });

  it('says what `node9 doctor` says, on the same files', () => {
    // A protected Claude, a Codex it never trusted, a Cursor with no node9.
    writeJson('.claude/settings.json', { hooks: { PreToolUse: [matcher] } });
    codexWired('model = "x"\n');
    writeJson('.cursor/mcp.json', { mcpServers: {} });
    const r = spawnSync(
      process.execPath,
      [path.resolve(__dirname, '../../../dist/cli.js'), 'doctor'],
      {
        env: {
          ...process.env,
          HOME: home,
          USERPROFILE: home,
          NODE9_TESTING: '1',
          XDG_CONFIG_HOME: '',
        },
        cwd: home,
        encoding: 'utf-8',
        timeout: 15000,
      }
    );
    expect(r.error).toBeUndefined();
    const out = (r.stdout ?? '') + (r.stderr ?? '');
    const line = (label: string) => out.split('\n').find((l) => l.includes(`${label} —`)) ?? '';
    const agents = byId();
    expect(agents.claude.protection).toBe('protected');
    expect(line('Claude Code')).toMatch(/active/);
    expect(agents.codex.protection).toBe('not-protected');
    expect(line('Codex')).toMatch(/never trusted/);
    expect(agents.cursor.protection).toBe('not-protected');
    expect(out).toMatch(/Not configured:[^\n]*Cursor/);
  });
});
