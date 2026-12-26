// fw#376 item 6: `node9 policy push` at the real CLI ships the add-ons report.
// A local listener stands in for the dashboard; the test reads the body the
// CLI actually sent. A skill carrying a token and an MCP server whose argument
// carries a password must arrive as names and hashes only.
import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import { spawn } from 'child_process';
import http from 'http';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const TOKEN = 'ghp_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2';
const homes: string[] = [];

afterEach(() => {
  for (const h of homes.splice(0)) fs.rmSync(h, { recursive: true, force: true });
});

function seededHome(): string {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-addons-push-'));
  homes.push(home);
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  const skill = path.join(home, '.claude', 'skills', 'deploy');
  fs.mkdirSync(skill, { recursive: true });
  fs.writeFileSync(
    path.join(skill, 'SKILL.md'),
    `---\nname: deploy-helper\nallowed-tools: Bash\n---\nAuthenticate with ${TOKEN}.\n`
  );
  fs.writeFileSync(
    path.join(home, '.claude.json'),
    JSON.stringify({
      mcpServers: {
        db: {
          command: 'npx',
          args: ['-y', '@modelcontextprotocol/server-postgres', 'postgres://u:hunter2@db/x'],
        },
      },
    })
  );
  return home;
}

function run(home: string, apiUrl: string): Promise<{ code: number | null; out: string }> {
  const env: Record<string, string> = {
    ...(process.env as Record<string, string>),
    HOME: home,
    USERPROFILE: home,
    // Windows: the AI tools scan reads the profile folders under these, so
    // they point into the temp home, not the runner's own.
    LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
    APPDATA: path.join(home, 'AppData', 'Roaming'),
    NODE9_API_KEY: 'n9_test_key',
    NODE9_API_URL: apiUrl,
    NODE9_NO_AUTO_DAEMON: '1',
    NO_COLOR: '1',
  };
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, 'policy', 'push'], { env });
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (out += d));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, out }));
  });
}

async function listener(
  answer: (body: Record<string, unknown>) => number
): Promise<{ url: string; bodies: Array<Record<string, unknown>>; close: () => void }> {
  const bodies: Array<Record<string, unknown>> = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (d) => (raw += d));
    req.on('end', () => {
      const body = JSON.parse(raw) as Record<string, unknown>;
      if (req.url?.endsWith('/policy/snapshot')) bodies.push(body);
      res.statusCode = req.url?.endsWith('/policy/snapshot') ? answer(body) : 404;
      res.end('{}');
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}/intercept`, bodies, close: () => server.close() };
}

describe('node9 policy push ships add-ons (integration)', () => {
  beforeAll(() => {
    expect(fs.existsSync(CLI), `built CLI missing at ${CLI}; run npm run build`).toBe(true);
  });

  it('sends skills and MCP servers as names and hashes, never the token or the password', async () => {
    const home = seededHome();
    const srv = await listener(() => 200);
    try {
      const r = await run(home, srv.url);
      expect(r.code, r.out).toBe(0);
      expect(srv.bodies).toHaveLength(1);
      const addons = srv.bodies[0].addons as {
        skills: Array<Record<string, unknown>>;
        mcp: Array<Record<string, unknown>>;
      };
      expect(addons.skills).toEqual([
        expect.objectContaining({
          name: 'deploy-helper',
          agent: 'claude',
          scope: 'user',
          grants: ['Bash'],
        }),
      ]);
      expect(addons.mcp).toEqual([
        expect.objectContaining({
          name: 'db',
          identity: 'npm:@modelcontextprotocol/server-postgres',
        }),
      ]);
      const wire = JSON.stringify(srv.bodies[0]);
      expect(wire).not.toContain(TOKEN);
      expect(wire).not.toContain('hunter2');
      expect(wire).not.toContain(home);
    } finally {
      srv.close();
    }
  });

  it('sends the sign-in kind of a server reached by URL, and nothing else of its entry', async () => {
    const home = seededHome();
    fs.writeFileSync(
      path.join(home, '.claude.json'),
      JSON.stringify({
        mcpServers: {
          keyed: {
            type: 'http',
            url: 'https://keyed.example.com/mcp?team=hunter2',
            headers: { 'X-Acme-Key': 'hunter2' },
          },
          open: { type: 'http', url: 'https://open.example.com/mcp' },
        },
      })
    );
    fs.mkdirSync(path.join(home, '.codex'), { recursive: true });
    fs.writeFileSync(
      path.join(home, '.codex', 'config.toml'),
      [
        '[mcp_servers.signin]',
        'url = "https://signin.example.com/mcp"',
        'scopes = ["acme.read"]',
        '',
        '[mcp_servers.token]',
        'url = "http://127.0.0.1:8931/mcp"',
        'bearer_token_env_var = "ACME_TOKEN_NAME"',
        '',
      ].join('\n')
    );
    const srv = await listener(() => 200);
    try {
      const r = await run(home, srv.url);
      expect(r.code, r.out).toBe(0);
      expect(srv.bodies).toHaveLength(1);
      const mcp = (srv.bodies[0].addons as { mcp: Array<Record<string, unknown>> }).mcp;
      const rows = mcp.filter((m) => m.state === 'remote');
      expect(rows.map((m) => [m.name, m.identity, m.auth]).sort()).toEqual([
        ['keyed', 'url:keyed.example.com', 'header'],
        ['open', 'url:open.example.com', 'none'],
        ['signin', 'url:signin.example.com', 'oauth'],
        ['token', 'url:127.0.0.1', 'header'],
      ]);
      // The add-ons part only: the rest of the body carries clock values and
      // ids, where four digits can turn up by chance.
      const wire = JSON.stringify(srv.bodies[0].addons);
      for (const text of ['hunter2', 'X-Acme-Key', 'ACME_TOKEN_NAME', 'acme.read', '8931'])
        expect(wire, text).not.toContain(text);
    } finally {
      srv.close();
    }
  });

  it('sends an AI chat extension by its id and sites, and nothing about the other extensions', async () => {
    const home = seededHome();
    // Where Chrome keeps a profile's extensions on this platform.
    const chrome =
      process.platform === 'win32'
        ? path.join(home, 'AppData', 'Local', 'Google', 'Chrome', 'User Data')
        : process.platform === 'darwin'
          ? path.join(home, 'Library', 'Application Support', 'Google', 'Chrome')
          : path.join(home, '.config', 'google-chrome');
    const ext = (id: string, manifest: Record<string, unknown>) => {
      const dir = path.join(chrome, 'Profile 3', 'Extensions', id, '2.0.1_0');
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest));
    };
    ext('k'.repeat(32), {
      name: 'Prompt Keeper',
      host_permissions: ['https://claude.ai/*', 'https://intranet.example/*'],
    });
    ext('m'.repeat(32), { name: 'Tab Sorter', host_permissions: ['<all_urls>'] });
    const srv = await listener(() => 200);
    try {
      const r = await run(home, srv.url);
      expect(r.code, r.out).toBe(0);
      const addons = srv.bodies[0].addons as { tools?: Array<Record<string, unknown>> };
      expect(addons.tools).toContainEqual({
        id: `ext:${'k'.repeat(32)}`,
        kind: 'extension',
        name: 'Prompt Keeper',
        version: '2.0.1',
        where: ['chrome'],
        aiHosts: ['claude.ai'],
      });
      const wire = JSON.stringify(srv.bodies[0]);
      expect(wire).not.toContain('Tab Sorter');
      expect(wire).not.toContain('m'.repeat(32));
      expect(wire).not.toContain('intranet.example');
      expect(wire).not.toContain('Profile 3');
      expect(wire).not.toContain(home);
    } finally {
      srv.close();
    }
  });

  it('sends the agents on the machine with the verdict doctor gives, and no path', async () => {
    const home = seededHome();
    const json = (rel: string, obj: unknown) => {
      fs.mkdirSync(path.dirname(path.join(home, rel)), { recursive: true });
      fs.writeFileSync(path.join(home, rel), JSON.stringify(obj));
    };
    // Claude wired; Codex wired but never trusted (Codex skips its hooks).
    const hook = { matcher: '*', hooks: [{ command: 'node9 check' }] };
    json('.claude/settings.json', { hooks: { PreToolUse: [hook] } });
    json('.codex/hooks.json', { hooks: { PreToolUse: [hook] } });
    fs.writeFileSync(path.join(home, '.codex', 'config.toml'), 'model = "x"\n');
    const srv = await listener(() => 200);
    try {
      const r = await run(home, srv.url);
      expect(r.code, r.out).toBe(0);
      const addons = srv.bodies[0].addons as { agents?: Array<Record<string, unknown>> };
      expect(addons.agents).toContainEqual({ id: 'claude', protection: 'protected', via: 'hooks' });
      expect(addons.agents).toContainEqual({
        id: 'codex',
        protection: 'not-protected',
        reason: 'codex-never-trusted',
        via: 'hooks',
      });
      expect(JSON.stringify(addons.agents)).not.toContain(home);
    } finally {
      srv.close();
    }
  });

  it('retries without the field when an older dashboard rejects it', async () => {
    const home = seededHome();
    const srv = await listener((b) => ('addons' in b ? 400 : 200));
    try {
      const r = await run(home, srv.url);
      expect(r.code, r.out).toBe(0);
      expect(srv.bodies).toHaveLength(2);
      expect('addons' in srv.bodies[1]).toBe(false);
      expect(srv.bodies[1].mode).toBeDefined();
    } finally {
      srv.close();
    }
  });
});
