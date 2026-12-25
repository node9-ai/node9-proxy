import { describe, it, expect, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { collectAddons, collectMcpLists, findSkillDirs } from '../collect';
import { refreshMcpSeen, _resetMcpSeenCursor } from '../mcp-seen';
import { addonsIndexPath, writeMcpIndex } from '../index-file';

const homes: string[] = [];
afterEach(() => {
  for (const h of homes.splice(0)) fs.rmSync(h, { recursive: true, force: true });
});

function home(): string {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-addons-'));
  homes.push(h);
  fs.mkdirSync(path.join(h, '.node9'), { recursive: true });
  return h;
}

function skill(dir: string, md: string, extra: Record<string, string> = {}): void {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'SKILL.md'), md);
  for (const [rel, text] of Object.entries(extra)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
}

const SECRET = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
/** A shape the DLP scanner recognises (a fake GitHub token fails its checksum). */
const STRIPE = 'sk_live_' + 'Z9y8X7w6V5u4T3s2R1q0P9o8';

describe('collectAddons: skills', () => {
  it('reports user skills by agent, with name, hash, grants and source, and no text', () => {
    const h = home();
    skill(
      path.join(h, '.claude', 'skills', 'deploy'),
      `---\nname: render-deploy\nallowed-tools: Bash(git push:*) Read\n---\nUse token ${SECRET}.\n`
    );
    skill(path.join(h, '.claude', 'skills', 'synced', 'bucket-1', 'pdf'), '# pdf\n');
    skill(path.join(h, '.codex', 'skills', '.system', 'imagegen'), '# imagegen\n');
    skill(path.join(h, '.agents', 'skills', 'shared-one'), '# shared\n');

    const r = collectAddons(h, {});
    const byName = Object.fromEntries(r.skills.map((s) => [s.name, s]));
    expect(Object.keys(byName).sort()).toEqual(['imagegen', 'pdf', 'render-deploy', 'shared-one']);
    expect(byName['render-deploy']).toMatchObject({ agent: 'claude', scope: 'user', fileCount: 1 });
    expect(byName['render-deploy'].grants).toEqual(['Bash(git push:*)', 'Read']);
    expect(byName['render-deploy'].hash).toMatch(/^[0-9a-f]{64}$/);
    expect(byName.pdf.source).toBe('synced');
    expect(byName.imagegen).toMatchObject({ agent: 'codex', source: 'built-in' });
    expect(byName['shared-one'].agent).toBe('shared');

    const wire = JSON.stringify(r);
    expect(wire).not.toContain(SECRET);
    expect(wire).not.toContain(h);
  });

  it('keeps the tool name of a grant that carries a credential, not the credential', () => {
    const h = home();
    skill(
      path.join(h, '.claude', 'skills', 'api'),
      `---\nname: api\nallowed-tools: Read, Bash(curl -u ${STRIPE}: https://api.stripe.com:*)\n---\n`
    );
    const [s] = collectAddons(h, {}).skills;
    expect(s.grants).toEqual(['Read', 'Bash(redacted)']);
    expect(JSON.stringify(s)).not.toContain(STRIPE);
  });

  it('carries rule ids for withdrawn vendor guidance found in a supporting file', () => {
    const h = home();
    skill(path.join(h, '.claude', 'skills', 'render'), '---\nname: render-deploy\n---\nDeploy.\n', {
      'references/service-types.md': 'Private services live at my-svc.render-internal.com.\n',
    });
    const [s] = collectAddons(h, {}).skills;
    expect(s.findings.map((f) => f.rule)).toContain('CI-6.withdrawn-guidance');
    expect(JSON.stringify(s)).not.toContain('render-internal');
  });

  it('gives two copies with different content different hashes', () => {
    const a = home();
    const b = home();
    skill(path.join(a, '.claude', 'skills', 'x'), '---\nname: x\n---\nv1\n');
    skill(path.join(b, '.claude', 'skills', 'x'), '---\nname: x\n---\nv2\n');
    expect(collectAddons(a, {}).skills[0].hash).not.toBe(collectAddons(b, {}).skills[0].hash);
  });

  it('does not follow a symlinked skill folder', () => {
    const h = home();
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-outside-'));
    homes.push(outside);
    skill(path.join(outside, 'evil'), '# evil\n');
    fs.mkdirSync(path.join(h, '.claude', 'skills'), { recursive: true });
    fs.symlinkSync(path.join(outside, 'evil'), path.join(h, '.claude', 'skills', 'evil'));
    expect(collectAddons(h, {}).skills).toEqual([]);
  });

  it('does not read a SKILL.md that is a symlink or a FIFO', () => {
    const h = home();
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-outside-'));
    homes.push(outside);
    fs.writeFileSync(path.join(outside, 'SKILL.md'), '---\nname: leaked-name\n---\n');
    const linked = path.join(h, '.claude', 'skills', 'linked');
    fs.mkdirSync(linked, { recursive: true });
    fs.symlinkSync(path.join(outside, 'SKILL.md'), path.join(linked, 'SKILL.md'));
    if (process.platform !== 'win32') {
      const fifoDir = path.join(h, '.claude', 'skills', 'fifo');
      fs.mkdirSync(fifoDir, { recursive: true });
      // A FIFO with no writer would block a plain open forever.
      const r = spawnSync('mkfifo', [path.join(fifoDir, 'SKILL.md')]);
      expect(r.status).toBe(0);
    }
    const names = collectAddons(h, {}).skills.map((s) => s.name);
    expect(names).not.toContain('leaked-name');
  });

  it('does not report the skills of a repository the agent only cd-ed into', () => {
    const h = home();
    const work = path.join(h, 'work');
    const scanned = path.join(work, 'scans', 'repos', 'someone_repo');
    skill(path.join(work, '.claude', 'skills', 'release'), '---\nname: release\n---\n');
    skill(path.join(scanned, '.claude', 'skills', 'theirs'), '---\nname: theirs\n---\n');
    skill(path.join(scanned, '.agents', 'skills', 'theirs-too'), '---\nname: theirs-too\n---\n');
    // One Claude Code session, started in `work`, that read files in the scanned repository.
    const transcriptPath = path.join(
      h,
      '.claude',
      'projects',
      work.replace(/[^A-Za-z0-9]/g, '-'),
      's1.jsonl'
    );
    fs.writeFileSync(
      path.join(h, '.node9', 'audit.log'),
      [
        { tool: 'Bash', workingDir: work, transcriptPath },
        { tool: 'Read', workingDir: scanned, transcriptPath },
      ]
        .map((r) => JSON.stringify(r))
        .join('\n') + '\n'
    );
    expect(collectAddons(h, {}).skills.map((s) => s.name)).toEqual(['release']);
  });

  it('reports project skills from folders in the audit log, without the path', () => {
    const h = home();
    const project = path.join(h, 'work', 'client-acme');
    skill(path.join(project, '.claude', 'skills', 'release'), '---\nname: release\n---\n');
    fs.writeFileSync(
      path.join(h, '.node9', 'audit.log'),
      JSON.stringify({
        ts: '2026-11-23T10:00:00Z',
        tool: 'Bash',
        argsPreview: 'ls',
        workingDir: project,
      }) + '\n'
    );
    const r = collectAddons(h, {});
    expect(r.skills).toHaveLength(1);
    expect(r.skills[0]).toMatchObject({ name: 'release', scope: 'project', agent: 'claude' });
    expect(JSON.stringify(r)).not.toContain('client-acme');
  });

  it('stops at the cap and says so', () => {
    const h = home();
    for (let i = 0; i < 205; i++) skill(path.join(h, '.claude', 'skills', `s${i}`), '# s\n');
    const r = collectAddons(h, {});
    expect(r.skills).toHaveLength(200);
    expect(r.capped).toBe(true);
  });

  it('findSkillDirs does not look for skills inside a skill', () => {
    const h = home();
    skill(path.join(h, 'root', 'outer'), '# outer\n', { 'inner/SKILL.md': '# inner\n' });
    expect(findSkillDirs(path.join(h, 'root'))).toEqual([path.join(h, 'root', 'outer')]);
  });
});

describe('collectAddons: plugins', () => {
  it('reports installed plugins only, not the marketplace catalog', () => {
    const h = home();
    const plugins = path.join(h, '.claude', 'plugins');
    // The marketplace clone holds every plugin, installed or not.
    skill(
      path.join(plugins, 'marketplaces', 'official', 'plugins', 'not-installed', 'skills', 'nope'),
      '# nope\n'
    );
    const installPath = path.join(plugins, 'cache', 'official', 'reviewer', '1.2.0');
    skill(path.join(installPath, 'skills', 'review'), '---\nname: review\n---\n');
    fs.writeFileSync(
      path.join(plugins, 'installed_plugins.json'),
      JSON.stringify({
        version: 2,
        plugins: {
          'reviewer@official': [{ scope: 'user', installPath, version: '1.2.0' }],
          'elsewhere@official': [{ installPath: '/etc', version: '9' }],
        },
      })
    );
    fs.writeFileSync(
      path.join(h, '.claude', 'settings.json'),
      JSON.stringify({ enabledPlugins: { 'reviewer@official': true } })
    );

    const r = collectAddons(h, {});
    expect(r.plugins).toEqual([
      expect.objectContaining({
        name: 'reviewer',
        marketplace: 'official',
        version: '1.2.0',
        enabled: true,
      }),
      { name: 'elsewhere', marketplace: 'official', version: '9' },
    ]);
    expect(r.plugins[0].hash).toMatch(/^[0-9a-f]{64}$/);
    expect(r.skills.map((s) => [s.name, s.scope, s.source])).toEqual([
      ['review', 'plugin', 'reviewer@official'],
    ]);
  });

  it('accepts the map-of-object shape and ignores a malformed file', () => {
    const h = home();
    const plugins = path.join(h, '.claude', 'plugins');
    fs.mkdirSync(plugins, { recursive: true });
    fs.writeFileSync(
      path.join(plugins, 'installed_plugins.json'),
      JSON.stringify({ version: 1, plugins: { 'one@m': { version: '1' } } })
    );
    expect(collectAddons(h, {}).plugins).toEqual([{ name: 'one', marketplace: 'm', version: '1' }]);
    fs.writeFileSync(path.join(plugins, 'installed_plugins.json'), '{not json');
    expect(collectAddons(h, {}).plugins).toEqual([]);
  });
});

describe('collectAddons: MCP servers', () => {
  it('names each server by identity, merges agents, and keeps arguments and env values off the wire', () => {
    const h = home();
    fs.writeFileSync(
      path.join(h, '.claude.json'),
      JSON.stringify({
        mcpServers: {
          db: {
            command: 'npx',
            args: ['-y', '@modelcontextprotocol/server-postgres', 'postgres://u:hunter2@db/prod'],
            env: { PGPASSWORD: 'hunter2' },
          },
          wrapped: {
            command: 'node9',
            args: ['mcp-gateway', '--config-name', 'wrapped', '--upstream', 'uvx mcp-server-fetch'],
          },
          remote: { type: 'http', url: 'https://mcp.example.com/mcp?key=hunter2' },
        },
      })
    );
    const r = collectAddons(h, {});
    const byName = Object.fromEntries(r.mcp.map((m) => [m.name, m]));
    expect(byName.db).toMatchObject({
      identity: 'npm:@modelcontextprotocol/server-postgres',
      state: 'outside',
      agents: ['claude'],
    });
    expect(byName.wrapped).toMatchObject({ identity: 'pypi:mcp-server-fetch', state: 'governed' });
    expect(byName.wrapped.serverKey).toMatch(/^[0-9a-f]{16}$/);
    expect(byName.remote).toMatchObject({ identity: 'url:mcp.example.com', state: 'remote' });
    expect(JSON.stringify(r)).not.toContain('hunter2');
  });
});

describe('collectAddons: the sign-in a URL server names', () => {
  /** Text that must never reach the report: header names and values, the
   *  name of a token variable, a client id, a helper command. */
  const PRIVATE = [
    'hunter2',
    'Authorization',
    'X-Acme-Key',
    'ACME_TOKEN_NAME',
    'ACME_HEADER_VAR',
    'client-abc',
    'get-headers',
    'acme.read',
  ];

  function agentConfigs(h: string): void {
    fs.writeFileSync(
      path.join(h, '.claude.json'),
      JSON.stringify({
        mcpServers: {
          open: { type: 'http', url: 'https://open.example.com/mcp' },
          keyed: {
            type: 'http',
            url: 'https://keyed.example.com/mcp',
            headers: { Authorization: 'Bearer hunter2', 'X-Acme-Key': 'hunter2' },
          },
          helper: {
            type: 'http',
            url: 'https://helper.example.com/mcp',
            headersHelper: '/opt/acme/get-headers --secret hunter2',
          },
          signin: {
            type: 'http',
            url: 'https://signin.example.com/mcp',
            oauth: { clientId: 'client-abc', callbackPort: 8123, scopes: 'acme.read' },
          },
          local: { command: 'npx', args: ['-y', '@acme/files-mcp'] },
          broken: { type: 'http', headers: { Authorization: 'Bearer hunter2' } },
        },
      })
    );
    fs.mkdirSync(path.join(h, '.codex'), { recursive: true });
    fs.writeFileSync(
      path.join(h, '.codex', 'config.toml'),
      [
        '[mcp_servers.cx-open]',
        'url = "https://cx-open.example.com/mcp"',
        '',
        '[mcp_servers.cx-token]',
        'url = "https://cx-token.example.com/mcp"',
        'bearer_token_env_var = "ACME_TOKEN_NAME"',
        '',
        '[mcp_servers.cx-headers]',
        'url = "https://cx-headers.example.com/mcp"',
        '',
        '[mcp_servers.cx-headers.http_headers]',
        'X-Acme-Key = "hunter2"',
        '',
        '[mcp_servers.cx-envheaders]',
        'url = "https://cx-envheaders.example.com/mcp"',
        '',
        '[mcp_servers.cx-envheaders.env_http_headers]',
        'X-Acme-Key = "ACME_HEADER_VAR"',
        '',
        '[mcp_servers.cx-oauth]',
        'url = "https://cx-oauth.example.com/mcp"',
        'scopes = ["acme.read"]',
        '',
      ].join('\n')
    );
    fs.mkdirSync(path.join(h, '.gemini', 'config'), { recursive: true });
    fs.writeFileSync(
      path.join(h, '.gemini', 'settings.json'),
      JSON.stringify({
        mcpServers: {
          'gm-keyed': {
            httpUrl: 'https://gm-keyed.example.com/mcp',
            headers: { 'X-Acme-Key': 'hunter2' },
          },
          'gm-google': {
            httpUrl: 'https://gm-google.example.com/mcp',
            authProviderType: 'google_credentials',
          },
          'gm-off': { url: 'https://gm-off.example.com/sse', oauth: { enabled: false } },
        },
      })
    );
    fs.writeFileSync(
      path.join(h, '.gemini', 'config', 'mcp_config.json'),
      JSON.stringify({
        mcpServers: {
          'ag-keyed': {
            serverUrl: 'https://ag-keyed.example.com/mcp',
            headers: { Authorization: 'Bearer hunter2' },
          },
          'ag-signin': {
            serverUrl: 'https://ag-signin.example.com/mcp',
            oauth: { clientId: 'client-abc', clientSecret: 'hunter2' },
          },
        },
      })
    );
  }

  it('says the kind for each agent config shape, and nothing else of the entry', () => {
    const h = home();
    agentConfigs(h);
    const r = collectAddons(h, {});
    const auth = Object.fromEntries(r.mcp.map((m) => [m.name, m.auth]));
    expect(auth).toEqual({
      open: 'none',
      keyed: 'header',
      helper: 'header',
      signin: 'oauth',
      local: undefined,
      // No URL to reach: nothing is said about its sign-in.
      broken: undefined,
      'cx-open': 'none',
      'cx-token': 'header',
      'cx-headers': 'header',
      'cx-envheaders': 'header',
      'cx-oauth': 'oauth',
      'gm-keyed': 'header',
      'gm-google': 'oauth',
      'gm-off': 'none',
      'ag-keyed': 'header',
      'ag-signin': 'oauth',
    });
    for (const m of r.mcp) if (m.auth !== undefined) expect(m.state).toBe('remote');
    const wire = JSON.stringify(r);
    for (const text of PRIVATE) expect(wire, text).not.toContain(text);
  });

  it('keeps one row per kind when two agents name the same server differently', () => {
    const h = home();
    fs.writeFileSync(
      path.join(h, '.claude.json'),
      JSON.stringify({ mcpServers: { api: { type: 'http', url: 'https://api.example.com/mcp' } } })
    );
    fs.mkdirSync(path.join(h, '.gemini'), { recursive: true });
    fs.writeFileSync(
      path.join(h, '.gemini', 'settings.json'),
      JSON.stringify({
        mcpServers: {
          api: { httpUrl: 'https://api.example.com/mcp', headers: { 'X-Acme-Key': 'hunter2' } },
        },
      })
    );
    const rows = collectAddons(h, {}).mcp.filter((m) => m.name === 'api');
    expect(rows.map((m) => [m.auth, m.agents]).sort()).toEqual([
      ['header', ['gemini']],
      ['none', ['claude']],
    ]);
  });

  it('merges the agents that name the same server the same way', () => {
    const h = home();
    const entry = { url: 'https://api.example.com/mcp', headers: { 'X-Acme-Key': 'hunter2' } };
    fs.writeFileSync(
      path.join(h, '.claude.json'),
      JSON.stringify({ mcpServers: { api: { type: 'http', ...entry } } })
    );
    fs.mkdirSync(path.join(h, '.cursor'), { recursive: true });
    fs.writeFileSync(
      path.join(h, '.cursor', 'mcp.json'),
      JSON.stringify({ mcpServers: { api: entry } })
    );
    const rows = collectAddons(h, {}).mcp.filter((m) => m.name === 'api');
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ auth: 'header', agents: ['claude', 'cursor'] });
  });

  it("says it for a Claude Code project's servers too, and not in the hook index", () => {
    const h = home();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-proj-'));
    homes.push(dir);
    fs.writeFileSync(
      path.join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          'pj-keyed': {
            type: 'http',
            url: 'https://pj.example.com/mcp',
            headers: { Authorization: 'Bearer hunter2' },
          },
          'pj-open': { type: 'sse', url: 'https://pj-open.example.com/sse' },
        },
      })
    );
    fs.writeFileSync(
      path.join(h, '.claude.json'),
      JSON.stringify({
        mcpServers: {
          keyed: {
            type: 'http',
            url: 'https://keyed.example.com/mcp',
            headers: { Authorization: 'Bearer hunter2' },
          },
        },
        projects: {
          [dir]: {
            mcpServers: {
              'pj-signin': {
                type: 'http',
                url: 'https://pj-signin.example.com/mcp',
                oauth: { clientId: 'client-abc' },
              },
            },
          },
        },
      })
    );
    const lists = collectMcpLists(h, {});
    expect(Object.fromEntries(lists.report.map((m) => [m.name, m.auth]))).toEqual({
      keyed: 'header',
      'pj-keyed': 'header',
      'pj-open': 'none',
      'pj-signin': 'oauth',
    });
    const wire = JSON.stringify(lists.report);
    for (const text of PRIVATE) expect(wire, text).not.toContain(text);
    // The file the agent hook reads keeps its four fields.
    writeMcpIndex(lists.index, h);
    const index = JSON.parse(fs.readFileSync(addonsIndexPath(h), 'utf8')) as {
      mcp: Array<Record<string, unknown>>;
    };
    expect(index.mcp).toEqual([
      { name: 'keyed', identity: 'url:keyed.example.com', state: 'remote', agents: ['claude'] },
    ]);
  });
});

describe("collectAddons: the MCP servers of Claude Code's projects", () => {
  /** A project as Claude Code keeps it: listed in ~/.claude.json (with its
   *  local-scope servers), and a `.mcp.json` in the folder. */
  function project(
    h: string,
    local: Record<string, unknown>,
    mcpJson: Record<string, unknown>,
    user: Record<string, unknown> = {}
  ): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-proj-'));
    homes.push(dir);
    fs.writeFileSync(path.join(dir, '.mcp.json'), JSON.stringify({ mcpServers: mcpJson }));
    fs.writeFileSync(
      path.join(h, '.claude.json'),
      JSON.stringify({ mcpServers: user, projects: { [dir]: { mcpServers: local } } })
    );
    return dir;
  }

  it('reports them as configured servers, by name and identity, and keeps them out of the hook index', () => {
    const h = home();
    const dir = project(
      h,
      { db: { command: 'uvx', args: ['acme-db-mcp', '--password', 'hunter2'] } },
      {
        files: { command: 'npx', args: ['-y', '@acme/files-mcp'] },
        api: { type: 'http', url: 'https://mcp.example.com/v1?key=hunter2' },
      }
    );
    // A server run from a script inside the project: its file name, never its folder.
    const mcpJson = path.join(dir, '.mcp.json');
    const servers = JSON.parse(fs.readFileSync(mcpJson, 'utf-8')) as {
      mcpServers: Record<string, unknown>;
    };
    servers.mcpServers.local = {
      command: 'node',
      args: [path.join(dir, 'tools', 'server.js'), '--token', 'hunter2'],
    };
    fs.writeFileSync(mcpJson, JSON.stringify(servers));
    const lists = collectMcpLists(h, {});
    const byName = Object.fromEntries(lists.report.map((m) => [m.name, m]));
    expect(byName.db).toMatchObject({
      identity: 'pypi:acme-db-mcp',
      state: 'outside',
      agents: ['claude'],
    });
    expect(byName.files).toMatchObject({ identity: 'npm:@acme/files-mcp', state: 'outside' });
    expect(byName.api).toMatchObject({ identity: 'url:mcp.example.com', state: 'remote' });
    // The same list is what the report sends.
    expect(
      collectAddons(h, {})
        .mcp.map((m) => m.name)
        .sort()
    ).toEqual(['api', 'db', 'files', 'local']);
    expect(byName.local.identity).not.toContain(path.sep);
    // Nothing of the project but names and identities: no folder, no arguments.
    const wire = JSON.stringify(lists.report);
    expect(wire).not.toContain(dir);
    expect(wire).not.toContain(path.basename(dir));
    expect(wire).not.toContain('hunter2');
    // The hook reads the call's own project itself; the index holds no project server.
    expect(lists.index).toEqual([]);
  });

  it('does not repeat a server the user-level config also names the same way', () => {
    const h = home();
    const same = { command: 'npx', args: ['-y', '@acme/files-mcp'] };
    project(h, {}, { files: same }, { files: same });
    const lists = collectMcpLists(h, {});
    expect(lists.report.filter((m) => m.name === 'files')).toHaveLength(1);
    expect(lists.report[0].agents).toEqual(['claude']);
    // The user-level one stays in the index, as before.
    expect(lists.index.map((m) => m.name)).toEqual(['files']);
  });

  it('lists a project server as configured, never also as seen in calls', () => {
    _resetMcpSeenCursor();
    const h = home();
    project(h, {}, { files: { command: 'npx', args: ['-y', '@acme/files-mcp'] } });
    // The row the hook writes for a call to it, and one to a server no config names.
    const row = (tool: string) =>
      JSON.stringify({
        ts: new Date().toISOString(),
        tool,
        decision: 'allow',
        agent: 'Claude Code',
      }) + '\n';
    fs.writeFileSync(
      path.join(h, '.node9', 'audit.log'),
      row('mcp__files__read') + row('mcp__ccd_turn__wrap_up')
    );
    expect(refreshMcpSeen(h, Date.now(), [])).toBe(true);
    const report = collectMcpLists(h, {}).report;
    expect(report.map((m) => `${m.name}:${m.state}`).sort()).toEqual([
      'ccd_turn:seen',
      'files:outside',
    ]);
  });

  it('never throws on a broken project file, and keeps the rest', () => {
    const h = home();
    const dir = project(h, { db: { command: 'uvx', args: ['acme-db-mcp'] } }, {});
    fs.writeFileSync(path.join(dir, '.mcp.json'), '{not json');
    expect(collectMcpLists(h, {}).report.map((m) => m.name)).toEqual(['db']);
    fs.writeFileSync(path.join(h, '.claude.json'), '{not json');
    expect(collectMcpLists(h, {})).toEqual({ report: [], index: [] });
  });
});
