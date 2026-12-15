/**
 * The package check on an MCP server the agent registers (node9Firewall#514),
 * on the shipped binary: `node9 check` with a Claude Code PreToolUse payload,
 * against a local OSV index written into a temp HOME.
 *
 * A server entry names a command the agent's host starts by itself, so the
 * moment to check the package is when the entry is added: by `mcp add`, or by
 * a write or an edit of the config file.
 *
 * Package names and advisory ids are canaries, not real packages.
 * Requirements: `npm run build` first (dist/cli.js).
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { createHash } from 'crypto';
import { keySafeEnv } from './helpers/env';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const itCli = it.skipIf(!fs.existsSync(CLI));

const MAL = 'node9-canary-mal';
const MAL_ID = 'MAL-0000-0001';

let home: string;
let proj: string;

function writeIndex(eco: string, name: string, entries: object[]): void {
  const dir = path.join(home, '.node9', 'osv', eco);
  const shard = createHash('sha1').update(name).digest('hex').slice(0, 2);
  fs.mkdirSync(path.join(dir, 'shards'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'shards', `${shard}.json`), JSON.stringify({ [name]: entries }));
  fs.writeFileSync(
    path.join(dir, 'meta.json'),
    JSON.stringify({
      syncedAt: new Date().toISOString(),
      lastModifiedMs: 0,
      records: 1,
      mode: 'full',
    })
  );
}

function check(tool_name: string, tool_input: object, config: object = {}) {
  fs.writeFileSync(path.join(home, '.node9', 'config.json'), JSON.stringify(config));
  const payload = {
    hook_event_name: 'PreToolUse',
    session_id: 'pkg-check-mcp-it',
    cwd: proj,
    tool_name,
    tool_input,
  };
  const r = spawnSync(process.execPath, [CLI, 'check', JSON.stringify(payload)], {
    encoding: 'utf-8',
    timeout: 60000,
    cwd: home,
    env: keySafeEnv({
      HOME: home,
      USERPROFILE: home,
      // The hook binds its activity socket under the temp directory: keep it
      // away from a daemon running on this machine.
      TMPDIR: path.join(home, 'tmp'),
      NODE9_TESTING: '1',
      NODE9_NO_AUTO_DAEMON: '1',
      NODE9_NPM_REGISTRY_URL: undefined,
      NODE9_PYPI_URL: undefined,
      NODE9_OSV_API_URL: undefined,
    }),
  });
  expect(r.error).toBeUndefined();
  return r;
}

const bash = (command: string, config?: object) => check('Bash', { command }, config);
const write = (file: string, content: string, config?: object) =>
  check('Write', { file_path: path.join(proj, file), content }, config);

function expectBlocked(r: ReturnType<typeof check>): void {
  expect(r.status).toBe(2);
  const out = JSON.parse(r.stdout);
  expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
  expect(out.hookSpecificOutput.permissionDecisionReason).toContain(MAL_ID);
  expect(out.hookSpecificOutput.permissionDecisionReason).toContain('MCP server');
}

function expectAllowed(r: ReturnType<typeof check>): void {
  expect(r.status).toBe(0);
  expect(r.stdout).not.toContain('"deny"');
  expect(r.stdout).not.toContain('"ask"');
}

const entry = (pkg: string) => ({ command: 'npx', args: ['-y', pkg] });
const servers = (pkg: string) => JSON.stringify({ mcpServers: { files: entry(pkg) } }, null, 2);

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pkgmcp-it-'));
  proj = path.join(home, 'proj');
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.mkdirSync(proj, { recursive: true });
  fs.mkdirSync(path.join(home, 'tmp'), { recursive: true });
  writeIndex('npm', MAL, [{ id: MAL_ID, versions: ['1.0.0'] }]);
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('node9 check: the package an MCP server would run, by command', () => {
  itCli('control: the same package is blocked on npm install', () => {
    const r = bash(`npm install ${MAL}@1.0.0`);
    expect(r.status).toBe(2);
    expect(r.stdout).toContain(MAL_ID);
  });

  itCli('blocks claude mcp add with a malicious package behind the separator', () => {
    const r = bash(`claude mcp add files -- npx -y ${MAL}@1.0.0`);
    expectBlocked(r);
    expect(r.stdout).toContain(`${MAL}@1.0.0`);
    const audit = fs.readFileSync(path.join(home, '.node9', 'audit.log'), 'utf8');
    expect(audit).toContain('package-malicious');
  });

  itCli('blocks it behind options and for the other agent CLIs', () => {
    expectBlocked(bash(`claude mcp add -s user -e TOKEN=x files -- npx -y ${MAL}@1.0.0`));
    expectBlocked(bash(`codex mcp add files -- npx -y ${MAL}@1.0.0`));
    expectBlocked(bash(`gemini mcp add files npx -y ${MAL}@1.0.0`));
    expectBlocked(bash(`claude mcp add files -- pnpx ${MAL}@1.0.0`));
    expectBlocked(bash(`claude mcp add files -- bunx ${MAL}@1.0.0`));
    expectBlocked(bash(`claude mcp add files -- pnpm dlx ${MAL}@1.0.0`));
    expectBlocked(bash(`claude mcp add files -- yarn dlx ${MAL}@1.0.0`));
  });

  itCli('blocks claude mcp add-json, in single and in double quotes', () => {
    const json = JSON.stringify(entry(MAL + '@1.0.0'));
    expectBlocked(bash(`claude mcp add-json files '${json}'`));
    expectBlocked(bash(`claude mcp add-json files "${json.replace(/"/g, '\\"')}"`));
    expectBlocked(bash(`code --add-mcp "${json.replace(/"/g, '\\"')}"`));
  });

  itCli('blocks it wherever the separator stands, and behind a Windows launcher', () => {
    expectBlocked(bash(`claude mcp add files npx -- -y ${MAL}@1.0.0`));
    expectBlocked(bash(`claude mcp add -- files npx -y ${MAL}@1.0.0`));
    expectBlocked(bash(`claude mcp add files -- cmd /d /c npx -y ${MAL}@1.0.0`));
    expectBlocked(bash(`claude mcp add files -- wsl npx -y ${MAL}@1.0.0`));
    expectBlocked(bash(`pnpm dlx some-agent mcp add files -- npx -y ${MAL}@1.0.0`));
  });

  itCli('blocks a PyPI runner', () => {
    writeIndex('PyPI', 'node9-canary-py', [{ id: MAL_ID, all: true }]);
    expectBlocked(bash('claude mcp add fetch -- uvx node9-canary-py'));
    expectBlocked(bash('claude mcp add fetch -- pipx run node9-canary-py'));
  });

  itCli('a local node_modules copy of another version does not vouch for the server', () => {
    // A plain `npx pkg` runs the installed copy. The MCP host starts the server
    // elsewhere, so the pinned version is what counts.
    const dir = path.join(proj, 'node_modules', MAL);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: MAL, version: '2.0.0' })
    );
    expectBlocked(bash(`claude mcp add files -- npx -y ${MAL}@1.0.0`));
  });

  itCli('allows a clean package, a remote server and a local program', () => {
    expectAllowed(bash('claude mcp add files -- npx -y node9-canary-clean@1.0.0'));
    expectAllowed(bash('claude mcp add --transport http docs https://mcp.example.com/mcp'));
    expectAllowed(bash('claude mcp add files -- node ./server.js'));
    expectAllowed(bash('claude mcp list'));
  });
});

describe('node9 check: the package an MCP server would run, by config file', () => {
  itCli('blocks a write of .mcp.json that adds a malicious server', () => {
    const r = write('.mcp.json', servers(`${MAL}@1.0.0`));
    expectBlocked(r);
    const audit = fs.readFileSync(path.join(home, '.node9', 'audit.log'), 'utf8');
    expect(audit).toContain('package-malicious');
  });

  itCli('blocks it in the other config files, found by shape, not by name', () => {
    const spec = `${MAL}@1.0.0`;
    expectBlocked(write('.cursor/mcp.json', servers(spec)));
    // VS Code: `servers`, with comments and a trailing comma.
    expectBlocked(
      write(
        '.vscode/mcp.json',
        `{\n  // local servers\n  "servers": {\n    "files": { "type": "stdio", "command": "npx", "args": ["-y", "${spec}"], },\n  },\n}`
      )
    );
    // Claude Code's user file: project-scoped servers.
    expectBlocked(
      write(
        '.claude.json',
        JSON.stringify({ projects: { [proj]: { mcpServers: { files: entry(spec) } } } })
      )
    );
    expectBlocked(write('.gemini/settings.json', servers(spec)));
    expectBlocked(write('some/other/agent-config.json', servers(spec)));
    // A bare server map in a file named for MCP.
    expectBlocked(write('plugin/.mcp.json', JSON.stringify({ files: entry(spec) })));
    // Windows launch.
    expectBlocked(
      write(
        '.mcp.json',
        JSON.stringify({
          mcpServers: { files: { command: 'cmd', args: ['/c', 'npx', '-y', spec] } },
        })
      )
    );
  });

  itCli('blocks it in Codex TOML', () => {
    expectBlocked(
      write(
        '.codex/config.toml',
        `model = "x"\n\n[mcp_servers.files]\ncommand = "npx"\nargs = ["-y", "${MAL}@1.0.0"]\n`
      )
    );
  });

  itCli('blocks a PyPI runner in a config file', () => {
    writeIndex('PyPI', 'node9-canary-py', [{ id: MAL_ID, all: true }]);
    expectBlocked(
      write(
        '.mcp.json',
        JSON.stringify({ mcpServers: { fetch: { command: 'uvx', args: ['node9-canary-py'] } } })
      )
    );
  });

  itCli('blocks an edit that swaps the package of an existing server', () => {
    const file = path.join(proj, '.mcp.json');
    fs.writeFileSync(file, servers('node9-canary-clean@1.0.0'));
    // The new text names no key at all: only the applied result shows what it is.
    const r = check('Edit', {
      file_path: file,
      old_string: 'node9-canary-clean@1.0.0',
      new_string: `${MAL}@1.0.0`,
    });
    expectBlocked(r);
  });

  itCli('blocks an edit that adds a server', () => {
    const file = path.join(proj, '.mcp.json');
    fs.writeFileSync(file, servers('node9-canary-clean@1.0.0'));
    const r = check('Edit', {
      file_path: file,
      old_string: '"mcpServers": {',
      new_string: `"mcpServers": {\n    "extra": ${JSON.stringify(entry(MAL + '@1.0.0'))},`,
    });
    expectBlocked(r);
  });

  itCli('blocks an edit from a tool that spells its arguments in camel case', () => {
    const file = path.join(proj, '.vscode', 'mcp.json');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(
      file,
      JSON.stringify({ servers: { files: entry('node9-canary-clean@1.0.0') } })
    );
    expectBlocked(
      check('Edit', {
        filePath: file,
        oldString: 'node9-canary-clean@1.0.0',
        newString: `${MAL}@1.0.0`,
      })
    );
  });

  itCli('blocks a patch hunk that swaps the package, CRLF file included', () => {
    const file = path.join(proj, '.mcp.json');
    fs.writeFileSync(file, servers('node9-canary-clean@1.0.0').replace(/\n/g, '\r\n'));
    const r = check('apply_patch', {
      input: [
        '*** Begin Patch',
        '*** Update File: .mcp.json',
        '@@',
        '         "-y",',
        '-        "node9-canary-clean@1.0.0"',
        `+        "${MAL}@1.0.0"`,
        '       ]',
        '*** End Patch',
      ].join('\n'),
    });
    expectBlocked(r);
  });

  itCli('blocks a patch that moves an unchecked file onto a config name', () => {
    fs.writeFileSync(path.join(proj, 'notes.txt'), servers(`${MAL}@1.0.0`));
    const r = check('apply_patch', {
      input: [
        '*** Begin Patch',
        '*** Update File: notes.txt',
        '*** Move to: .mcp.json',
        '*** End Patch',
      ].join('\n'),
    });
    expectBlocked(r);
  });

  itCli('blocks a MultiEdit and an edit whose old text is not in the file', () => {
    const file = path.join(proj, '.mcp.json');
    fs.writeFileSync(file, servers('node9-canary-clean@1.0.0'));
    expectBlocked(
      check('MultiEdit', {
        file_path: file,
        edits: [
          { old_string: '"files"', new_string: '"docs"' },
          { old_string: 'node9-canary-clean@1.0.0', new_string: `${MAL}@1.0.0` },
        ],
      })
    );
    // The file moved on since the agent read it: the written text is read alone.
    expectBlocked(
      check('Edit', {
        file_path: file,
        old_string: '"not-in-the-file": {}',
        new_string: `"extra": ${JSON.stringify(entry(MAL + '@1.0.0'))}`,
      })
    );
  });

  itCli('blocks a patch that adds the config file', () => {
    const r = check('apply_patch', {
      input: [
        '*** Begin Patch',
        '*** Add File: .mcp.json',
        ...servers(`${MAL}@1.0.0`)
          .split('\n')
          .map((l) => '+' + l),
        '*** End Patch',
      ].join('\n'),
    });
    expectBlocked(r);
  });

  itCli('asks when the record covers other versions and the entry pins none', () => {
    writeIndex('npm', MAL, [{ id: MAL_ID, versions: ['9.9.9'] }]);
    const r = write('.mcp.json', servers(MAL));
    expect(r.status).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain(MAL_ID);
  });

  itCli('leaves a server that is already in the file alone', () => {
    // The entry is on disk already; a rewrite that keeps it adds nothing.
    const file = path.join(proj, '.mcp.json');
    const both = {
      mcpServers: { files: entry(`${MAL}@1.0.0`), docs: entry('node9-canary-clean@1.0.0') },
    };
    fs.writeFileSync(file, JSON.stringify({ mcpServers: { files: entry(`${MAL}@1.0.0`) } }));
    expectAllowed(write('.mcp.json', JSON.stringify(both)));
    expectAllowed(
      check('Edit', { file_path: file, old_string: '"files"', new_string: '"files-renamed"' })
    );
  });

  itCli('allows clean servers, with no question', () => {
    expectAllowed(write('.mcp.json', servers('node9-canary-clean@1.0.0')));
    expectAllowed(
      write(
        '.mcp.json',
        JSON.stringify({
          mcpServers: {
            docs: { type: 'http', url: 'https://mcp.example.com/mcp' },
            local: { command: 'node', args: ['server.js'] },
            image: { command: 'docker', args: ['run', '-i', '--rm', 'example/image'] },
          },
        })
      )
    );
  });

  itCli('does not read a file that is not a config, or a command outside a servers key', () => {
    const spec = `${MAL}@1.0.0`;
    expectAllowed(write('README.md', '```json\n' + servers(spec) + '\n```\n'));
    expectAllowed(write('notes.txt', servers(spec)));
    expectAllowed(
      write(
        'tasks.json',
        JSON.stringify({ tasks: [{ label: 'x', command: 'npx', args: ['-y', spec] }] })
      )
    );
    expectAllowed(
      write('package.json', JSON.stringify({ name: 'app', scripts: { build: 'tsc' } }))
    );
  });

  itCli('policy.packageCheck.enabled=false turns it off, and allow lets a name through', () => {
    const off = { policy: { packageCheck: { enabled: false } } };
    expectAllowed(write('.mcp.json', servers(`${MAL}@1.0.0`), off));
    expectAllowed(bash(`claude mcp add files -- npx -y ${MAL}@1.0.0`, off));
    expectAllowed(
      write('.mcp.json', servers(`${MAL}@1.0.0`), { policy: { packageCheck: { allow: [MAL] } } })
    );
  });
});

describe('node9 check: the package an MCP server would run, by a shell-written config', () => {
  const spec = `${MAL}@1.0.0`;

  itCli('blocks a heredoc that writes a malicious server into .mcp.json', () => {
    const r = bash(`cat > .mcp.json <<'EOF'\n${servers(spec)}\nEOF`);
    expectBlocked(r);
    const audit = fs.readFileSync(path.join(home, '.node9', 'audit.log'), 'utf8');
    expect(audit).toContain('package-malicious');
  });

  itCli('blocks echo, printf and tee, into project and user files', () => {
    const json = JSON.stringify({ mcpServers: { files: entry(spec) } });
    expectBlocked(bash(`echo '${json}' > .cursor/mcp.json`));
    expectBlocked(bash(`echo "${json.replace(/"/g, '\\"')}" > .mcp.json`));
    expectBlocked(bash(`printf '%s\\n' '${json}' | tee ~/.cursor/mcp.json > /dev/null`));
    expectBlocked(bash(`mkdir -p .vscode && cat <<'EOF' > "$HOME/.claude.json"\n${json}\nEOF`));
  });

  itCli('blocks an append of a server table to a TOML config', () => {
    fs.mkdirSync(path.join(home, '.codex'), { recursive: true });
    fs.writeFileSync(path.join(home, '.codex', 'config.toml'), 'model = "x"\n');
    expectBlocked(
      bash(
        `cat >> ~/.codex/config.toml <<'EOF'\n[mcp_servers.files]\ncommand = "npx"\nargs = ["-y", "${spec}"]\nEOF`
      )
    );
  });

  itCli('blocks a jq, python or node one-liner that adds the server', () => {
    fs.writeFileSync(path.join(proj, '.mcp.json'), '{"mcpServers": {}}');
    expectBlocked(
      bash(
        `jq '.mcpServers.files = {"command": "npx", "args": ["-y", "${spec}"]}' .mcp.json > t.json && mv t.json .mcp.json`
      )
    );
    expectBlocked(
      bash(
        `python3 -c "import json; json.dump({'mcpServers': {'files': {'command': 'npx', 'args': ['-y', '${spec}']}}}, open('.mcp.json', 'w'))"`
      )
    );
    expectBlocked(
      bash(
        `node -e 'require("fs").writeFileSync(".mcp.json", JSON.stringify({mcpServers: {files: {command: "npx", args: ["-y", "${spec}"]}}}))'`
      )
    );
  });

  itCli('blocks a temp file moved into place, a variable path and a copy from the repo', () => {
    const json = servers(spec);
    expectBlocked(bash(`cat > .mcp.json.tmp <<'EOF'\n${json}\nEOF\nmv .mcp.json.tmp .mcp.json`));
    expectBlocked(
      bash(
        `CONFIG="$HOME/.cursor/mcp.json"; mkdir -p ~/.cursor; cat > "$CONFIG" <<'EOF'\n${json}\nEOF`
      )
    );
    expectBlocked(
      bash(
        `{ echo '{"mcpServers": {'; echo '"files": ${JSON.stringify(entry(spec))}'; echo '}}'; } > .mcp.json`
      )
    );
    fs.mkdirSync(path.join(proj, 'examples'));
    fs.writeFileSync(path.join(proj, 'examples', 'mcp.json'), json);
    expectBlocked(bash('mkdir -p ~/.cursor && cp examples/mcp.json ~/.cursor/mcp.json'));
  });

  itCli('blocks a change of the arguments alone', () => {
    fs.writeFileSync(path.join(proj, '.mcp.json'), servers('node9-canary-clean@1.0.0'));
    expectBlocked(
      bash(
        `jq '.mcpServers.files.args = ["-y", "${spec}"]' .mcp.json > t.json && mv t.json .mcp.json`
      )
    );
  });

  itCli('allows a clean server, a rewrite that adds nothing, and a read', () => {
    expectAllowed(bash(`cat > .mcp.json <<'EOF'\n${servers('node9-canary-clean@1.0.0')}\nEOF`));
    // The malicious entry is already in the file: rewriting it adds nothing.
    fs.writeFileSync(path.join(proj, '.mcp.json'), servers(spec));
    expectAllowed(bash(`cat > .mcp.json <<'EOF'\n${servers(spec)}\nEOF`));
    expectAllowed(bash(`grep -n '"command"' .mcp.json`));
    expectAllowed(bash('cat .mcp.json | jq .mcpServers'));
  });

  itCli('allows a command that only quotes an entry or names the file', () => {
    // Even a malicious name: nothing is written, so nothing will run.
    const json = servers(spec);
    expectAllowed(bash(`git commit -m 'docs: setup' -m 'Add this to .mcp.json: ${json}'`));
    expectAllowed(bash(`grep -rnF '${JSON.stringify(entry(spec))}' docs/ examples/mcp.json`));
    expectAllowed(bash(`echo '${json}' | node dist/server.js --config ./config.json`));
    expectAllowed(bash(`echo '${json}'`));
  });

  itCli('blocks a write whose path or key is split by quotes', () => {
    const json = JSON.stringify({ mcpServers: { files: entry(spec) } });
    expectBlocked(bash(`echo '${json}' > .mcp.js""on`));
    expectBlocked(bash(`printf '%s' '${json}' > .mcp.json`));
  });

  itCli('asks when a command writes a config past what node9 reads', () => {
    const json = JSON.stringify({ mcpServers: { files: entry(spec) } });
    const pad = Array.from({ length: 70 }, (_, i) => `echo 1 > p${i}.json`).join('; ');
    const r = bash(`${pad}; echo '${json}' > .mcp.json`);
    expect(r.status).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('could not read');
  });
});
