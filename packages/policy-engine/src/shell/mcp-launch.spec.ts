import { describe, it, expect } from 'vitest';
import {
  extractMcpLaunchInstalls,
  extractPackageInstalls,
  mcpServerLaunches,
} from './package-install';

/** name[@version] of every request, with where it came from. */
const names = (command: string) =>
  extractPackageInstalls(command).map(
    (r) => `${r.ecosystem}:${r.name}${r.version ? '@' + r.version : ''}`
  );

describe('mcp add: the package the new server will run (node9Firewall#514)', () => {
  it('reads the command after the separator', () => {
    const got = extractPackageInstalls('claude mcp add files -- npx -y left-pad@1.3.0');
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({
      ecosystem: 'npm',
      manager: 'npx',
      name: 'left-pad',
      version: '1.3.0',
      via: 'mcp-server',
      // The host starts the server later: a local node_modules copy proves nothing.
      localCwd: null,
    });
  });

  it('reads it behind options, an env value and a scope', () => {
    expect(
      names(
        'claude mcp add --transport stdio -s user files -e API_KEY=abc -- npx -y left-pad@1.3.0'
      )
    ).toEqual(['npm:left-pad@1.3.0']);
    expect(names('claude mcp add files --env A=1 -- bunx left-pad')).toEqual(['npm:left-pad']);
  });

  it('reads it with no separator: the first operand is the name', () => {
    expect(names('claude mcp add files npx left-pad@1.3.0')).toEqual(['npm:left-pad@1.3.0']);
    expect(names('gemini mcp add -s user files npx -y left-pad')).toEqual(['npm:left-pad']);
    expect(names('claude mcp add files -e A=1 B=2 npx left-pad')).toEqual(['npm:left-pad']);
  });

  it('reads every agent CLI that spells it this way', () => {
    expect(names('codex mcp add files -- npx -y left-pad@1.3.0')).toEqual(['npm:left-pad@1.3.0']);
    expect(names('gemini mcp add files -- pnpm dlx left-pad')).toEqual(['npm:left-pad']);
    expect(names('some-agent --profile work mcp add files -- yarn dlx left-pad')).toEqual([
      'npm:left-pad',
    ]);
  });

  it('reads the PyPI runners', () => {
    expect(names('claude mcp add fetch -- uvx mcp-server-fetch==2025.4.7')).toEqual([
      'PyPI:mcp-server-fetch@2025.4.7',
    ]);
    expect(names('claude mcp add fetch -- pipx run mcp-server-fetch')).toEqual([
      'PyPI:mcp-server-fetch',
    ]);
    expect(names('claude mcp add fetch -- uv tool run mcp-server-fetch')).toEqual([
      'PyPI:mcp-server-fetch',
    ]);
  });

  it('reads a launch behind a wrapper or a shell', () => {
    expect(names('claude mcp add files -- env DEBUG=1 npx -y left-pad')).toEqual(['npm:left-pad']);
    expect(names('claude mcp add files -- sh -c "npx -y left-pad@1.3.0"')).toEqual([
      'npm:left-pad@1.3.0',
    ]);
  });

  it('is found inside a larger command', () => {
    expect(names('cd app && claude mcp add files -- npx -y left-pad | tee log')).toEqual([
      'npm:left-pad',
    ]);
    expect(names('bash -lc "claude mcp add files -- npx -y left-pad"')).toEqual(['npm:left-pad']);
  });

  it('reads add-json', () => {
    const got = extractPackageInstalls(
      `claude mcp add-json files '{"command":"npx","args":["-y","left-pad@1.3.0"]}'`
    );
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({ name: 'left-pad', version: '1.3.0', via: 'mcp-server' });
    expect(
      names(`claude mcp add-json -s user files '{"type":"stdio","command":"uvx","args":["httpx"]}'`)
    ).toEqual(['PyPI:httpx']);
  });

  it('reads the editor form', () => {
    expect(
      names(`code --add-mcp '{"name":"files","command":"npx","args":["-y","left-pad@1.3.0"]}'`)
    ).toEqual(['npm:left-pad@1.3.0']);
  });

  it('reads JSON given in double quotes, backslashes and all', () => {
    // The form editor docs print: the word reaches us with its `\"` escapes.
    expect(
      names(
        'code --add-mcp "{\\"name\\":\\"files\\",\\"command\\":\\"npx\\",\\"args\\":[\\"-y\\",\\"left-pad@1.3.0\\"]}"'
      )
    ).toEqual(['npm:left-pad@1.3.0']);
    expect(
      names('claude mcp add-json files "{\\"command\\":\\"uvx\\",\\"args\\":[\\"httpx\\"]}"')
    ).toEqual(['PyPI:httpx']);
  });

  it('reads the launch wherever the separator stands', () => {
    // `--` only ends the options: the name and the command may be on either side.
    expect(names('claude mcp add files npx -- -y left-pad@1.3.0')).toEqual(['npm:left-pad@1.3.0']);
    expect(names('claude mcp add -- files npx -y left-pad')).toEqual(['npm:left-pad']);
    expect(names('claude mcp add -s user -- files npx -y left-pad')).toEqual(['npm:left-pad']);
  });

  it('reads the flag form', () => {
    expect(names('q mcp add --name files --command npx --args -y,left-pad@1.3.0')).toEqual([
      'npm:left-pad@1.3.0',
    ]);
    expect(names('q mcp add --name files --command uvx --args httpx --scope global')).toEqual([
      'PyPI:httpx',
    ]);
  });

  it('reads the agent CLI behind any runner or interpreter', () => {
    expect(names('pnpm dlx agent-cli mcp add files -- npx -y left-pad')).toEqual([
      'npm:agent-cli',
      'npm:left-pad',
    ]);
    expect(names('yarn dlx agent-cli mcp add files -- npx -y left-pad')).toEqual([
      'npm:agent-cli',
      'npm:left-pad',
    ]);
    expect(names('npm exec agent-cli -- mcp add files npx left-pad')).toContain('npm:left-pad');
    expect(names('bun x agent-cli mcp add files -- npx -y left-pad')).toContain('npm:left-pad');
    expect(names('node ./agent/cli.js mcp add files -- npx -y left-pad')).toEqual(['npm:left-pad']);
  });

  it('yields nothing for a remote server, a local program or another mcp verb', () => {
    expect(names('claude mcp add --transport http docs https://mcp.example.com/mcp')).toEqual([]);
    expect(names('claude mcp add files -- node ./server.js')).toEqual([]);
    expect(names('claude mcp add files -- docker run -i --rm example/image')).toEqual([]);
    expect(names('claude mcp list')).toEqual([]);
    expect(names('claude mcp remove npx')).toEqual([]);
    expect(
      names(`claude mcp add-json docs '{"type":"http","url":"https://mcp.example.com"}'`)
    ).toEqual([]);
    expect(names(`claude mcp add-json files 'not json'`)).toEqual([]);
  });

  it('does not read words that only mention mcp add', () => {
    expect(names('git commit -m "mcp add npx left-pad"')).toEqual([]);
    expect(names('echo mcp add files -- npx left-pad')).toEqual([]);
    expect(names('printf mcp add files -- npx left-pad')).toEqual([]);
  });

  it('reads the agent CLI run through a package runner', () => {
    expect(names('npx -y @example/agent-cli mcp add files -- npx -y left-pad@1.3.0')).toEqual([
      'npm:@example/agent-cli',
      'npm:left-pad@1.3.0',
    ]);
    expect(names('bunx agent-cli mcp add files -- uvx httpx')).toEqual([
      'npm:agent-cli',
      'PyPI:httpx',
    ]);
    // The runner's own package is all there is when no server is added.
    expect(names('npx -y @example/agent-cli mcp list')).toEqual(['npm:@example/agent-cli']);
  });

  it('reads pnpx, in a shell command too', () => {
    expect(names('pnpx left-pad@1.3.0')).toEqual(['npm:left-pad@1.3.0']);
    expect(names('claude mcp add files -- pnpx left-pad')).toEqual(['npm:left-pad']);
    expect(extractPackageInstalls('pnpx left-pad')[0].manager).toBe('pnpm dlx');
  });

  it('a dynamic launch command is unknowable, not a crash', () => {
    expect(names('claude mcp add files -- $RUNNER -y left-pad')).toEqual([]);
    expect(names('claude mcp add $NAME npx left-pad')).toEqual(['npm:left-pad']);
  });

  it('leaves an ordinary run exactly as it was', () => {
    const got = extractPackageInstalls('npx -y left-pad@1.3.0');
    expect(got).toHaveLength(1);
    expect(got[0].via).toBeUndefined();
    expect(got[0].localCwd).toBeUndefined();
  });
});

describe('extractMcpLaunchInstalls: one entry, as argv', () => {
  const of = (command: string, args: string[] = []) =>
    extractMcpLaunchInstalls(command, args).map(
      (r) => `${r.ecosystem}:${r.name}${r.version ? '@' + r.version : ''}`
    );

  it('reads each runner', () => {
    expect(of('npx', ['-y', 'left-pad@1.3.0'])).toEqual(['npm:left-pad@1.3.0']);
    expect(of('pnpx', ['left-pad@1.3.0'])).toEqual(['npm:left-pad@1.3.0']);
    expect(of('bunx', ['left-pad'])).toEqual(['npm:left-pad']);
    expect(of('pnpm', ['dlx', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('yarn', ['dlx', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('npm', ['exec', '--', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('uvx', ['--from', 'httpx==0.27.0', 'httpx'])).toEqual(['PyPI:httpx@0.27.0']);
    expect(of('pipx', ['run', 'httpx'])).toEqual(['PyPI:httpx']);
  });

  it('reads -p and scoped names', () => {
    expect(of('npx', ['-y', '-p', '@scope/tool@2.0.0', 'tool-bin'])).toEqual([
      'npm:@scope/tool@2.0.0',
    ]);
    expect(of('npx', ['-y', '@scope/server', '/data'])).toEqual(['npm:@scope/server']);
  });

  it('reads a Windows launch', () => {
    expect(of('cmd', ['/c', 'npx', '-y', 'left-pad@1.3.0'])).toEqual(['npm:left-pad@1.3.0']);
    expect(of('cmd.exe', ['/C', 'npx.cmd', '-y', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('C:\\Program Files\\nodejs\\npx.cmd', ['-y', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('powershell', ['-NoProfile', '-Command', 'npx -y left-pad'])).toEqual([
      'npm:left-pad',
    ]);
  });

  it('reads the other Windows launchers', () => {
    expect(of('cmd', ['/d', '/s', '/c', 'npx', '-y', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('wsl', ['npx', '-y', 'left-pad@1.3.0'])).toEqual(['npm:left-pad@1.3.0']);
    expect(of('wsl.exe', ['-d', 'Ubuntu', '-e', 'npx', '-y', 'left-pad'])).toEqual([
      'npm:left-pad',
    ]);
    expect(of('powershell', ['npx', '-y', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(
      of('pwsh', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', '& npx -y left-pad'])
    ).toEqual(['npm:left-pad']);
    expect(of('cmd', ['/c', 'wsl', 'npx', 'left-pad'])).toEqual(['npm:left-pad']);
    // A script file is not a command line we can read.
    expect(of('powershell', ['-File', 'start.ps1'])).toEqual([]);
    expect(of('cmd', ['/c'])).toEqual([]);
  });

  it('reads a launcher switch by any spelling the launcher takes', () => {
    // PowerShell's code switch, shortened or with a slash.
    for (const flag of ['-c', '-com', '-Command', '/c', '--command']) {
      expect(of('powershell', ['-NoProfile', flag, 'npx -y left-pad']), flag).toEqual([
        'npm:left-pad',
      ]);
    }
    expect(
      of('pwsh', ['-WorkingDirectory', 'C:/srv', '-OutputFormat', 'Text', '-c', 'npx -y left-pad'])
    ).toEqual(['npm:left-pad']);
    // An encoded command or a script file is not a command line we can read.
    for (const flag of ['-e', '-enc', '-EncodedCommand', '-f', '-File']) {
      expect(of('powershell', ['-NoProfile', flag, 'bnB4AA==']), flag).toEqual([]);
    }
    // cmd's switches with a value, written onto each other, or doubled.
    expect(of('cmd', ['/e:on', '/v:on', '/c', 'npx', '-y', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('cmd', ['/d/s/c', 'npx', '-y', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('cmd', ['//c', 'npx', '-y', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('cmd', ['/k', 'npx', '-y', 'left-pad'])).toEqual(['npm:left-pad']);
    expect(of('cmd', ['/d'])).toEqual([]);
  });

  it('reads a command line in the command even when args follow', () => {
    expect(of('npx -y left-pad@1.3.0', ['/data'])).toEqual(['npm:left-pad@1.3.0']);
  });

  it('keeps the local context only for a server that starts here', () => {
    expect(extractMcpLaunchInstalls('npx', ['left-pad'])[0].localCwd).toBeNull();
    expect(
      extractMcpLaunchInstalls('npx', ['left-pad'], { local: true })[0].localCwd
    ).toBeUndefined();
    expect(extractMcpLaunchInstalls('npx', ['left-pad'], { local: true })[0].via).toBe(
      'mcp-server'
    );
  });

  it('reads a command line carried as one argument of cmd', () => {
    expect(of('cmd', ['/c', 'npx -y left-pad@1.3.0'])).toEqual(['npm:left-pad@1.3.0']);
  });

  it('reads a whole command line given as the command', () => {
    expect(of('npx -y left-pad@1.3.0')).toEqual(['npm:left-pad@1.3.0']);
  });

  it('reads a shell entry', () => {
    expect(of('bash', ['-c', 'cd /srv && npx -y left-pad'])).toEqual(['npm:left-pad']);
  });

  it('marks every request and drops the local context', () => {
    const got = extractMcpLaunchInstalls('npx', ['left-pad']);
    expect(got[0]).toMatchObject({ via: 'mcp-server', localCwd: null });
  });

  it('yields nothing for a program that fetches nothing', () => {
    expect(of('node', ['server.js'])).toEqual([]);
    expect(of('python', ['-m', 'my_server'])).toEqual([]);
    expect(of('docker', ['run', '-i', 'example/image'])).toEqual([]);
    expect(of('/usr/local/bin/my-server')).toEqual([]);
    expect(of('')).toEqual([]);
  });
});

describe('mcpServerLaunches: entries of a parsed config', () => {
  it('reads the shapes the agents use', () => {
    const entry = { command: 'npx', args: ['-y', 'left-pad'] };
    const want = [entry];
    expect(mcpServerLaunches({ mcpServers: { files: entry } })).toEqual(want); // Claude Code, Cursor, Gemini
    expect(mcpServerLaunches({ servers: { files: { type: 'stdio', ...entry } } })).toEqual(want); // VS Code
    expect(mcpServerLaunches({ mcp: { servers: { files: entry } } })).toEqual(want); // VS Code settings
    expect(mcpServerLaunches({ mcp_servers: { files: entry } })).toEqual(want); // Codex (TOML)
    expect(mcpServerLaunches({ 'amp.mcpServers': { files: entry } })).toEqual(want);
    expect(mcpServerLaunches({ modelContextProtocolServers: [entry] })).toEqual(want); // Continue
    expect(
      mcpServerLaunches({ projects: { '/home/u/app': { mcpServers: { files: entry } } } })
    ).toEqual(want); // ~/.claude.json
    expect(
      mcpServerLaunches({
        context_servers: { files: { command: { path: 'npx', args: ['-y', 'left-pad'] } } },
      })
    ).toEqual(want); // Zed
  });

  it('reads the opencode shape: the whole argv in command', () => {
    expect(
      mcpServerLaunches({
        mcp: {
          files: { type: 'local', command: ['npx', '-y', 'left-pad'], environment: { A: '1' } },
        },
      })
    ).toEqual([{ command: 'npx', args: ['-y', 'left-pad'], env: { A: '1' } }]);
    expect(
      mcpServerLaunches({ mcp: { odd: { command: [] }, odder: { command: [7, 'npx'] } } })
    ).toEqual([]);
  });

  it('reads the root as servers only when told to', () => {
    const map = { files: { command: 'npx', args: ['left-pad'] } };
    expect(mcpServerLaunches(map)).toEqual([]);
    expect(mcpServerLaunches(map, { rootIsServers: true })).toEqual([
      { command: 'npx', args: ['left-pad'] },
    ]);
  });

  it('does not read a command outside a servers key', () => {
    expect(
      mcpServerLaunches({
        hooks: { PreToolUse: [{ hooks: [{ type: 'command', command: 'npx prettier' }] }] },
        tasks: [{ command: 'npx', args: ['left-pad'] }],
      })
    ).toEqual([]);
  });

  it('skips remote entries and tolerates odd values', () => {
    expect(
      mcpServerLaunches({
        mcpServers: {
          docs: { type: 'http', url: 'https://mcp.example.com' },
          odd: { command: 'npx', args: ['-y', 7, null, 'left-pad'] },
          none: { command: 'node' },
          bad: 'npx',
        },
      })
    ).toEqual([
      { command: 'npx', args: ['-y', 'left-pad'] },
      { command: 'node', args: [] },
    ]);
    expect(mcpServerLaunches(null)).toEqual([]);
    expect(mcpServerLaunches('npx')).toEqual([]);
    expect(mcpServerLaunches([])).toEqual([]);
  });

  it('stops on a pathologically deep or wide document', () => {
    let deep: unknown = { command: 'npx', args: ['left-pad'] };
    for (let i = 0; i < 40; i++) deep = { mcpServers: deep };
    expect(mcpServerLaunches(deep)).toEqual([]);
    // Far more entries than any config holds are all read…
    const wide: Record<string, unknown> = {};
    for (let i = 0; i < 500; i++) wide['s' + i] = { command: 'node', args: ['s' + i + '.js'] };
    wide.last = { command: 'npx', args: ['left-pad'] };
    let truncated = false;
    const all = mcpServerLaunches({ mcpServers: wide }, { onTruncated: () => (truncated = true) });
    expect(all).toHaveLength(501);
    expect(all[500]).toEqual({ command: 'npx', args: ['left-pad'] });
    expect(truncated).toBe(false);
    // …and a document past the limit says that it was not read whole.
    const huge: Record<string, unknown> = {};
    for (let i = 0; i < 20_500; i++) huge['s' + i] = { command: 'node' };
    expect(
      mcpServerLaunches({ mcpServers: huge }, { onTruncated: () => (truncated = true) })
    ).toHaveLength(20_000);
    expect(truncated).toBe(true);
  });
});
