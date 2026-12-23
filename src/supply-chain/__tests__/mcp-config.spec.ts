// The reader of MCP server entries in a file write (node9Firewall#514).
// Real files in a temp directory: the reader's job is the file on disk plus
// the call's arguments, in the shapes the agents' write tools send.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import { spawnSync } from 'child_process';
import os from 'os';
import path from 'path';
import {
  fragmentLaunches,
  mcpConfigInstalls,
  mcpShellInstalls,
  stripJsonComments,
} from '../mcp-config';

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-mcpcfg-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const names = (tool: string, args: object, cwd: string = dir) =>
  mcpConfigInstalls(tool, args, cwd).requests.map(
    (r) => `${r.ecosystem}:${r.name}${r.version ? '@' + r.version : ''}`
  );
const servers = (...pkgs: string[]) =>
  JSON.stringify({
    mcpServers: Object.fromEntries(
      pkgs.map((p, i) => ['s' + i, { command: 'npx', args: ['-y', p] }])
    ),
  });
const put = (file: string, text: string) => {
  const abs = path.join(dir, file);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, text);
  return abs;
};

describe('mcpConfigInstalls: whole writes', () => {
  it('reads the servers of a new file', () => {
    expect(
      names('Write', { file_path: path.join(dir, '.mcp.json'), content: servers('a@1.0.0', 'b') })
    ).toEqual(['npm:a@1.0.0', 'npm:b']);
  });

  it('marks the requests as an MCP launch and gives the launch as a command line', () => {
    const { requests, commandLine } = mcpConfigInstalls(
      'Write',
      { file_path: path.join(dir, '.mcp.json'), content: servers('a@1.0.0') },
      dir
    );
    expect(requests[0]).toMatchObject({ via: 'mcp-server', manager: 'npx' });
    expect(commandLine).toBe(`'npx' '-y' 'a@1.0.0'`);
  });

  it('carries a registry the entry sets into the command line', () => {
    const content = JSON.stringify({
      mcpServers: {
        s: {
          command: 'npx',
          args: ['-y', 'a'],
          env: { NPM_CONFIG_REGISTRY: "https://npm.corp.example/it's" },
        },
      },
    });
    const { commandLine } = mcpConfigInstalls(
      'Write',
      { file_path: path.join(dir, 'mcp.json'), content },
      dir
    );
    expect(commandLine).toBe(
      `NPM_CONFIG_REGISTRY='https://npm.corp.example/it'\\''s' 'npx' '-y' 'a'`
    );
  });

  it('returns only what the write adds or changes', () => {
    const file = put('.mcp.json', servers('a@1.0.0', 'b@1.0.0'));
    expect(names('Write', { file_path: file, content: servers('a@1.0.0', 'b@1.0.0') })).toEqual([]);
    expect(
      names('Write', { file_path: file, content: servers('a@1.0.0', 'b@2.0.0', 'c') })
    ).toEqual(['npm:b@2.0.0', 'npm:c']);
  });

  it('takes the other argument names and a relative or home path', () => {
    expect(names('write_file', { path: '.mcp.json', contents: servers('a') })).toEqual(['npm:a']);
    expect(
      names('str_replace_based_edit_tool', {
        command: 'create',
        path: path.join(dir, 'mcp.json'),
        file_text: servers('a'),
      })
    ).toEqual(['npm:a']);
    // A relative path with no working directory names no file.
    expect(
      mcpConfigInstalls('Write', { file_path: '.mcp.json', content: servers('a') }).requests
    ).toEqual([]);
    // `~` is the home directory: a temp one here, never the developer's.
    const realHome = process.env.HOME;
    const realProfile = process.env.USERPROFILE;
    process.env.HOME = dir;
    process.env.USERPROFILE = dir;
    try {
      put('.mcp.json', servers('a'));
      expect(names('Write', { file_path: '~/.mcp.json', content: servers('a', 'b') }, '')).toEqual([
        'npm:b',
      ]);
    } finally {
      process.env.HOME = realHome;
      process.env.USERPROFILE = realProfile;
    }
  });

  it('reads JSON with comments and TOML', () => {
    expect(
      names('Write', {
        file_path: path.join(dir, '.vscode/mcp.json'),
        content:
          '{ /* c */ "servers": { "s": { "command": "npx", "args": ["-y", "a", ], }, }, // end\n}',
      })
    ).toEqual(['npm:a']);
    expect(
      names('Write', {
        file_path: path.join(dir, 'config.toml'),
        content: '[mcp_servers.s]\ncommand = "uvx"\nargs = ["httpx==0.27.0"]\n',
      })
    ).toEqual(['PyPI:httpx@0.27.0']);
  });

  it('reads a uvx server pinned with @', () => {
    expect(
      names('Write', {
        file_path: path.join(dir, '.mcp.json'),
        content:
          '{ "mcpServers": { "s": { "command": "uvx", "args": ["httpx@0.27.0", "serve"] } } }',
      })
    ).toEqual(['PyPI:httpx@0.27.0']);
    expect(
      names('Write', {
        file_path: path.join(dir, '.mcp.json'),
        content:
          '{ "mcpServers": { "s": { "command": "uv", "args": ["tool", "run", "--from", "httpx@0.27.0", "httpx"] } } }',
      })
    ).toEqual(['PyPI:httpx@0.27.0']);
  });

  it('falls back to the written text when the document does not parse', () => {
    const broken = '{ "mcpServers": { "s": { "command": "npx", "args": ["-y", "a@1.0.0"] } '; // unclosed
    expect(names('Write', { file_path: path.join(dir, '.mcp.json'), content: broken })).toEqual([
      'npm:a@1.0.0',
    ]);
    // …but only for a file that is an MCP config by its name or its text.
    expect(
      names('Write', {
        file_path: path.join(dir, 'tasks.json'),
        content: '{ "x": { "command": "npx", "args": ["a"] } ',
      })
    ).toEqual([]);
  });

  it('yields nothing for other files, other tools and odd input', () => {
    const content = servers('a');
    expect(names('Write', { file_path: path.join(dir, 'README.md'), content })).toEqual([]);
    expect(names('Write', { file_path: path.join(dir, 'x.yaml'), content })).toEqual([]);
    expect(names('Read', { file_path: path.join(dir, '.mcp.json') })).toEqual([]);
    expect(names('Bash', { command: 'cat .mcp.json' })).toEqual([]);
    expect(
      names('Write', {
        file_path: path.join(dir, 'package.json'),
        content: '{"scripts":{"a":"b"}}',
      })
    ).toEqual([]);
    expect(
      names('Write', { file_path: path.join(dir, '.mcp.json'), content: '{"mcpServers":{}}' })
    ).toEqual([]);
    expect(mcpConfigInstalls('Write', null).requests).toEqual([]);
    expect(mcpConfigInstalls('Write', ['x']).requests).toEqual([]);
    expect(names('Write', { file_path: 7, content: {} })).toEqual([]);
    // The target is a directory: nothing to read, the write is still judged on its text.
    fs.mkdirSync(path.join(dir, 'd.json'));
    expect(
      names('Edit', { file_path: path.join(dir, 'd.json'), old_string: 'x', new_string: 'y' })
    ).toEqual([]);
  });
});

describe('mcpConfigInstalls: edits', () => {
  it('applies the edit to the file on disk', () => {
    const file = put('.mcp.json', servers('a@1.0.0'));
    expect(
      names('Edit', { file_path: file, old_string: 'a@1.0.0', new_string: 'a@2.0.0' })
    ).toEqual(['npm:a@2.0.0']);
    expect(names('Edit', { file_path: file, old_str: '"-y",', new_str: '' })).toEqual([
      'npm:a@1.0.0',
    ]);
    // An edit that leaves every launch as it was adds nothing.
    expect(names('Edit', { file_path: file, old_string: '"s0"', new_string: '"renamed"' })).toEqual(
      []
    );
  });

  it('applies replace_all and every edit of a MultiEdit, in order', () => {
    const file = put('.mcp.json', servers('a@1.0.0', 'a@1.0.0-beta'));
    expect(
      names('Edit', {
        file_path: file,
        old_string: 'a@1.0.0',
        new_string: 'z@1.0.0',
        replace_all: true,
      })
    ).toEqual(['npm:z@1.0.0', 'npm:z@1.0.0-beta']);
    expect(
      names('MultiEdit', {
        file_path: file,
        edits: [
          { old_string: 'a@1.0.0-beta', new_string: 'b@3.0.0' },
          { old_string: 'b@3.0.0', new_string: 'c@4.0.0' },
        ],
      })
    ).toEqual(['npm:c@4.0.0']);
  });

  it('reads the new text alone when the edit cannot be applied', () => {
    const file = put('.mcp.json', servers('a@1.0.0'));
    const added = '"extra": { "command": "npx", "args": ["-y", "b@1.0.0"] }';
    expect(names('Edit', { file_path: file, old_string: 'not there', new_string: added })).toEqual([
      'npm:b@1.0.0',
    ]);
    // No file yet (the edit creates it).
    expect(
      names('Edit', {
        file_path: path.join(dir, 'new/.mcp.json'),
        old_string: '',
        new_string: `{"mcpServers":{${added}}}`,
      })
    ).toEqual(['npm:b@1.0.0']);
    // An insert carries no old text at all.
    expect(
      names('str_replace_based_edit_tool', {
        command: 'insert',
        path: file,
        insert_line: 2,
        new_str: added,
      })
    ).toEqual(['npm:b@1.0.0']);
  });

  it('does not read a command that is not a server', () => {
    // A hooks file: `command` is there, under no servers key, and the result parses.
    const file = put(
      'settings.json',
      JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: 'command', command: 'true' }] }] } })
    );
    expect(
      names('Edit', { file_path: file, old_string: '"true"', new_string: '"npx -y a@1.0.0"' })
    ).toEqual([]);
  });

  it('reads the edit tools that spell their arguments in camel case', () => {
    const file = put(
      '.vscode/mcp.json',
      JSON.stringify({ servers: { s: { command: 'npx', args: ['-y', 'a@1.0.0'] } } })
    );
    expect(names('Edit', { filePath: file, oldString: 'a@1.0.0', newString: 'a@2.0.0' })).toEqual([
      'npm:a@2.0.0',
    ]);
    expect(
      names('Edit', { filePath: file, code: '"t": { "command": "npx", "args": ["b@1.0.0"] }' })
    ).toEqual(['npm:b@1.0.0']);
  });

  it('reads a MultiEdit whose edits each name their file', () => {
    const one = put('a/.mcp.json', servers('a@1.0.0'));
    const two = put('b/.mcp.json', servers('a@1.0.0'));
    expect(
      names('MultiEdit', {
        edits: [
          { file_path: one, old_string: 'a@1.0.0', new_string: 'x@1.0.0' },
          { file_path: two, old_string: 'a@1.0.0', new_string: 'y@1.0.0' },
        ],
      })
    ).toEqual(['npm:x@1.0.0', 'npm:y@1.0.0']);
  });

  it('counts a project copy only for a config inside the working directory', () => {
    const inside = mcpConfigInstalls(
      'Write',
      { file_path: path.join(dir, '.mcp.json'), content: servers('a') },
      dir
    );
    expect(inside.requests[0].localCwd).toBeUndefined();
    const outside = mcpConfigInstalls(
      'Write',
      { file_path: path.join(dir, '.mcp.json'), content: servers('a') },
      path.join(dir, 'project')
    );
    expect(outside.requests[0].localCwd).toBeNull();
  });

  it('edits a Codex TOML file', () => {
    const file = put('config.toml', '[mcp_servers.s]\ncommand = "npx"\nargs = ["-y", "a@1.0.0"]\n');
    expect(
      names('Edit', { file_path: file, old_string: 'a@1.0.0', new_string: 'a@2.0.0' })
    ).toEqual(['npm:a@2.0.0']);
    expect(
      names('Edit', {
        file_path: file,
        old_string: 'no such text',
        new_string: "[mcp_servers.t]\ncommand = 'uvx'\nargs = ['httpx']\n",
      })
    ).toEqual(['PyPI:httpx']);
  });

  it('says so when the file is too large to read, and still reads the edit itself', () => {
    const file = put('.mcp.json', servers('a@1.0.0') + ' '.repeat(16 * 1024 * 1024 + 1));
    const swap = mcpConfigInstalls(
      'Edit',
      { file_path: file, old_string: 'a@1.0.0', new_string: 'a@2.0.0' },
      dir
    );
    // The swap cannot be seen without the file: reported as not checked, never as clean.
    expect(swap.requests).toEqual([]);
    expect(swap.misses.join(' ')).toMatch(/over 16 MB/);
    const added = mcpConfigInstalls(
      'Edit',
      {
        file_path: file,
        old_string: '"s0"',
        new_string: '"s9": { "command": "npx", "args": ["b@1.0.0"] }, "s0"',
      },
      dir
    );
    expect(added.requests.map((r) => r.name)).toEqual(['b']);
  });
});

describe('mcpConfigInstalls: patches', () => {
  const patch = (...lines: string[]) => ({
    input: ['*** Begin Patch', ...lines, '*** End Patch'].join('\n'),
  });

  it('reads an added config file and the added lines of an update', () => {
    expect(
      names(
        'apply_patch',
        patch(
          '*** Add File: .mcp.json',
          ...servers('a@1.0.0')
            .split('\n')
            .map((l) => '+' + l)
        )
      )
    ).toEqual(['npm:a@1.0.0']);
    put('.mcp.json', servers('a@1.0.0'));
    expect(
      names(
        'apply_patch',
        patch(
          '*** Update File: .mcp.json',
          '@@',
          '-    "old": {}',
          '+    "extra": { "command": "npx", "args": ["-y", "b@1.0.0"] }',
          '*** Update File: src/app.ts',
          '+const command = "npx";'
        )
      )
    ).toEqual(['npm:b@1.0.0']);
  });

  it('applies an update hunk: a swapped line names no key, the result does', () => {
    put(
      '.mcp.json',
      JSON.stringify({ mcpServers: { s: { command: 'npx', args: ['-y', 'a@1.0.0'] } } }, null, 2)
    );
    expect(
      names(
        'apply_patch',
        patch(
          '*** Update File: .mcp.json',
          '@@',
          '       "args": [',
          '         "-y",',
          '-        "a@1.0.0"',
          '+        "a@2.0.0"',
          '       ]'
        )
      )
    ).toEqual(['npm:a@2.0.0']);
  });

  it('follows a move: what lands under the new name is new there', () => {
    put('servers.txt', servers('a@1.0.0'));
    // The text comes from the old name; `.mcp.json` held nothing before.
    expect(
      names(
        'apply_patch',
        patch(
          '*** Update File: servers.txt',
          '*** Move to: .mcp.json',
          '@@',
          '-' + servers('a@1.0.0'),
          '+' + servers('a@1.0.0', 'b@1.0.0'),
          '*** End of File'
        )
      )
    ).toEqual(['npm:a@1.0.0', 'npm:b@1.0.0']);
    // A bare rename of a file that was never checked (not a config by its name).
    expect(
      names('apply_patch', patch('*** Update File: servers.txt', '*** Move to: other/.mcp.json'))
    ).toEqual(['npm:a@1.0.0']);
  });

  it('applies a hunk to a CRLF file and to lines with trailing spaces', () => {
    const body = JSON.stringify(
      { mcpServers: { s: { command: 'npx', args: ['-y', 'a@1.0.0'] } } },
      null,
      2
    );
    put('.mcp.json', body.replace(/\n/g, '\r\n'));
    const swap = patch(
      '*** Update File: .mcp.json',
      '@@',
      '         "-y",',
      '-        "a@1.0.0"   ',
      '+        "a@2.0.0"',
      '       ]'
    );
    expect(names('apply_patch', swap)).toEqual(['npm:a@2.0.0']);
  });

  it('says so when a hunk does not apply', () => {
    put('.mcp.json', servers('a@1.0.0'));
    const got = mcpConfigInstalls(
      'apply_patch',
      patch('*** Update File: .mcp.json', '@@', '-  "no such line"', '+  "a@2.0.0"'),
      dir
    );
    expect(got.requests).toEqual([]);
    expect(got.misses.join(' ')).toMatch(/hunk for \.mcp\.json did not apply/);
  });

  it('yields nothing for a patch with no config file', () => {
    expect(names('apply_patch', patch('*** Delete File: .mcp.json'))).toEqual([]);
    expect(names('apply_patch', patch('*** Add File: notes.md', '+' + servers('a')))).toEqual([]);
    expect(names('apply_patch', { input: 7 })).toEqual([]);
  });
});

describe('mcpConfigInstalls: the cheap pre-test is never stricter than the parser', () => {
  it('reads a key spelled with a unicode escape', () => {
    const content = '{"mcpServers":{"s":{"comm\\u0061nd":"npx","args":["-y","a@1.0.0"]}}}';
    expect(JSON.parse(content).mcpServers.s.command).toBe('npx');
    expect(names('Write', { file_path: path.join(dir, '.mcp.json'), content })).toEqual([
      'npm:a@1.0.0',
    ]);
    const escaped = '{"mcpS\\u0065rvers":{"s":{"command":"npx","args":["-y","a@1.0.0"]}}}';
    expect(
      names('Write', { file_path: path.join(dir, 'settings.json'), content: escaped })
    ).toEqual(['npm:a@1.0.0']);
  });

  it('reads a key with a comment before its colon, and a TOML key with an escape', () => {
    expect(
      names('Write', {
        file_path: path.join(dir, '.vscode/mcp.json'),
        content: '{"servers":{"s":{"command"/**/:"npx","args":["-y","a@1.0.0"]}}}',
      })
    ).toEqual(['npm:a@1.0.0']);
    expect(
      names('Write', {
        file_path: path.join(dir, 'config.toml'),
        content: '[mcp_servers.s]\n"comm\\u0061nd" = "npx"\nargs = ["-y", "a@1.0.0"]\n',
      })
    ).toEqual(['npm:a@1.0.0']);
  });

  it('reads the entry after two hundred others', () => {
    const many: Record<string, unknown> = {};
    for (let i = 0; i < 250; i++) many['s' + i] = { command: 'node', args: ['s' + i + '.js'] };
    many.last = { command: 'npx', args: ['-y', 'a@1.0.0'] };
    expect(
      names('Write', {
        file_path: path.join(dir, '.mcp.json'),
        content: JSON.stringify({ mcpServers: many }),
      })
    ).toEqual(['npm:a@1.0.0']);
  });

  it('keeps a lockfile and a data file away from the parser', () => {
    // `commander` is not a `"command":` key, and nothing here is a servers key.
    const lock = JSON.stringify({
      packages: { 'node_modules/commander': { version: '12.0.0', integrity: 'sha512-mcpAAAA' } },
    });
    expect(
      names('Write', { file_path: path.join(dir, 'package-lock.json'), content: lock })
    ).toEqual([]);
    const file = put('package-lock.json', lock);
    expect(names('Edit', { file_path: file, old_string: '12.0.0', new_string: '12.1.0' })).toEqual(
      []
    );
    // A command key with no servers key around it is not an MCP config either.
    expect(
      names('Write', {
        file_path: path.join(dir, 'tasks.json'),
        content: '{"tasks":[{"command":"npx","args":["-y","a"]}]}',
      })
    ).toEqual([]);
  });

  it('reads the opencode shape: the whole argv in command', () => {
    expect(
      names('Write', {
        file_path: path.join(dir, 'opencode.json'),
        content: JSON.stringify({
          mcp: { s: { type: 'local', command: ['npx', '-y', 'a@1.0.0'] } },
        }),
      })
    ).toEqual(['npm:a@1.0.0']);
  });
});

describe('stripJsonComments', () => {
  it('removes comments and trailing commas, never string content', () => {
    const src = '{ "a": "x // not a comment, }", /* c */ "b": [1, 2, ], // tail\n "c": "q\\"/*", }';
    expect(JSON.parse(stripJsonComments(src))).toEqual({
      a: 'x // not a comment, }',
      b: [1, 2],
      c: 'q"/*',
    });
  });

  it('survives unterminated input', () => {
    expect(stripJsonComments('{ "a": "unterminated')).toBe('{ "a": "unterminated');
    expect(stripJsonComments('{ /* never closed')).toBe('{ ');
    expect(stripJsonComments('[1, // x')).toBe('[1, ');
  });
});

describe('fragmentLaunches', () => {
  it('pairs each command with the args of its own object', () => {
    expect(
      fragmentLaunches(
        '"a": { "command": "npx", "args": ["-y", "x"] },\n"b": { "args": ["y"], "command": "uvx" }, "c": { "command": "node" }',
        false
      )
    ).toEqual([
      { command: 'npx', args: ['-y', 'x'] },
      { command: 'uvx', args: ['y'] },
      { command: 'node', args: [] },
    ]);
  });

  it('steps over an env object and a bracket inside an argument', () => {
    expect(
      fragmentLaunches(
        '"a": { "command": "npx", "env": { "K": "v" }, "args": ["-y", "x", "--filter=[a]"] }',
        false
      )
    ).toEqual([{ command: 'npx', args: ['-y', 'x', '--filter=[a]'] }]);
  });

  it('pairs by object when the args come first', () => {
    expect(
      fragmentLaunches(
        '"a": { "args": ["one"], "command": "npx" }, "b": { "args": ["two"], "command": "uvx" }',
        false
      )
    ).toEqual([
      { command: 'npx', args: ['one'] },
      { command: 'uvx', args: ['two'] },
    ]);
  });

  it('reads both neighbours when nothing bounds the entry: a miss would hide a package', () => {
    // The edit starts in the middle of an entry: the args before the command are its own.
    expect(
      fragmentLaunches('"args": ["one"], "command": "npx" }, "b": { "args": ["two"],', false)
    ).toEqual([{ command: 'npx', args: ['one'] }]);
    expect(fragmentLaunches('"args": ["one"], "command": "npx", "args": ["two"]', false)).toEqual([
      { command: 'npx', args: ['two'] },
      { command: 'npx', args: ['one'] },
    ]);
  });

  it('reads a key with a comment before its colon, and the argv form', () => {
    expect(
      fragmentLaunches('{ "command" /* c */ : "npx", "args" // d\n : ["-y", "x"] }', false)
    ).toEqual([{ command: 'npx', args: ['-y', 'x'] }]);
    expect(fragmentLaunches('"s": { "command": ["npx", "-y", "x"] }', false)).toEqual([
      { command: 'npx', args: ['-y', 'x'] },
    ]);
  });

  it('reads TOML dotted keys and a key spelled with an escape', () => {
    expect(
      fragmentLaunches('mcp_servers.a.command = "npx"\nmcp_servers.a.args = ["-y", "x"]\n', true)
    ).toEqual([{ command: 'npx', args: ['-y', 'x'] }]);
    expect(
      fragmentLaunches('[mcp_servers.a]\n"comm\\u0061nd" = "npx"\nargs = ["x"]\n', true)
    ).toEqual([{ command: 'npx', args: ['x'] }]);
  });

  it('is not fooled by a brace inside a string', () => {
    expect(
      fragmentLaunches('{ "command": "npx", "env": { "K": "}" }, "args": ["-y", "x"] }', false)
    ).toEqual([{ command: 'npx', args: ['-y', 'x'] }]);
  });

  it('reads TOML inline tables', () => {
    expect(
      fragmentLaunches(
        "[mcp_servers]\na = { command = \"npx\", args = [\"-y\", 'x'] }\nb = { command = 'uvx', args = ['y'] }\n",
        true
      )
    ).toEqual([
      { command: 'npx', args: ['-y', 'x'] },
      { command: 'uvx', args: ['y'] },
    ]);
  });

  it('reads TOML tables, basic and literal strings', () => {
    expect(
      fragmentLaunches(
        '[mcp_servers.a]\ncommand = "npx"\nargs = ["-y", \'x\']\n[mcp_servers.b]\ncommand = \'node\'\n',
        true
      )
    ).toEqual([
      { command: 'npx', args: ['-y', 'x'] },
      { command: 'node', args: [] },
    ]);
  });

  it('is linear on hostile text', () => {
    const t0 = Date.now();
    expect(fragmentLaunches('"command": "' + '\\'.repeat(200_000), false)).toEqual([]);
    expect(fragmentLaunches('"command"' + ' '.repeat(200_000) + 'x', false)).toEqual([]);
    expect(fragmentLaunches('command' + ' ='.repeat(100_000), true)).toEqual([]);
    expect(fragmentLaunches('"command": "x", ' + '{'.repeat(300_000), false)).toHaveLength(1);
    // Arrays that never close, one after another: each must not rescan the rest.
    expect(fragmentLaunches('{"command":"x",' + '"args":['.repeat(120_000), false)).toHaveLength(1);
    expect(fragmentLaunches('command = "x"\n' + 'args = [\n'.repeat(100_000), true)).toHaveLength(
      1
    );
    expect(fragmentLaunches('[\n'.repeat(200_000) + 'command = "x"\n', true)).toHaveLength(1);
    expect(fragmentLaunches('{}'.repeat(400_000) + '"command": "x"', false)).toHaveLength(1);
    expect(
      fragmentLaunches('"command": "x", "args": [' + '"a", '.repeat(100_000), false)
    ).toHaveLength(1);
    expect(Date.now() - t0).toBeLessThan(2000);
  });
});

describe('mcpConfigInstalls: a history scan does not read the file', () => {
  it('counts everything the call wrote, whatever is on disk now', () => {
    // The file on disk today already has the entry the old call added.
    const file = put('.mcp.json', servers('a@1.0.0'));
    const args = { file_path: file, content: servers('a@1.0.0') };
    expect(names('Write', args)).toEqual([]);
    expect(
      mcpConfigInstalls('Write', args, dir, { fileUnknown: true }).requests.map((r) => r.name)
    ).toEqual(['a']);
    // An edit cannot be applied to a file that is not read: its own text is read.
    expect(
      mcpConfigInstalls(
        'Edit',
        {
          file_path: file,
          old_string: '"s0"',
          new_string: '"s9": { "command": "npx", "args": ["b"] }, "s0"',
        },
        dir,
        { fileUnknown: true }
      ).requests.map((r) => r.name)
    ).toEqual(['b']);
  });
});

// The file is opened once and judged on that handle (CodeQL js/file-system-race
// on node9-ai/node9-proxy#526): a stat by name and a read by name could see two
// different files. The open must still never wait on a pipe or read a directory.
describe('mcpConfigInstalls: what the read opens', () => {
  const edit = (file: string) =>
    mcpConfigInstalls('Edit', { file_path: file, old_string: 'x', new_string: 'y' }, dir);

  it.skipIf(process.platform === 'win32')('a named pipe is not waited on', () => {
    const fifo = path.join(dir, '.mcp.json');
    const made = spawnSync('mkfifo', [fifo]);
    expect(made.error).toBeUndefined();
    expect(made.status).toBe(0);
    const start = Date.now();
    expect(edit(fifo).requests).toEqual([]);
    expect(Date.now() - start).toBeLessThan(2000);
  });

  it('a directory is not read', () => {
    const d = path.join(dir, '.mcp.json');
    fs.mkdirSync(d);
    expect(edit(d)).toMatchObject({ requests: [], misses: [] });
  });

  it('a file past the cap is said, not read', () => {
    const file = put('.mcp.json', servers('a@1.0.0'));
    fs.truncateSync(file, 16 * 1024 * 1024 + 1);
    const got = edit(file);
    expect(got.requests).toEqual([]);
    expect(got.misses.join(' ')).toMatch(/over 16 MB/);
  });
});

describe('mcpShellInstalls: a config file written by a shell command', () => {
  const sh = (command: string, cwd: string = dir) =>
    mcpShellInstalls(command, cwd).requests.map(
      (r) => `${r.ecosystem}:${r.name}${r.version ? '@' + r.version : ''}`
    );
  const entry = (pkg: string) => `{"command": "npx", "args": ["-y", "${pkg}"]}`;

  it('reads a heredoc as a whole write', () => {
    expect(sh(`cat > .mcp.json <<'EOF'\n${servers('a@1.0.0', 'b')}\nEOF`)).toEqual([
      'npm:a@1.0.0',
      'npm:b',
    ]);
  });

  it('returns only the servers the heredoc adds to the file on disk', () => {
    put('.mcp.json', servers('a'));
    expect(sh(`cat > .mcp.json <<'EOF'\n${servers('a', 'b')}\nEOF`)).toEqual(['npm:b']);
    expect(sh(`cat > .mcp.json <<'EOF'\n${servers('a')}\nEOF`)).toEqual([]);
  });

  it('reads echo in single and in double quotes, and printf', () => {
    const json = servers('a@1.0.0');
    expect(sh(`echo '${json}' > .mcp.json`)).toEqual(['npm:a@1.0.0']);
    expect(sh(`echo "${json.replace(/"/g, '\\"')}" > .mcp.json`)).toEqual(['npm:a@1.0.0']);
    expect(sh(`printf '%s\\n' '${json}' > .cursor/mcp.json`)).toEqual(['npm:a@1.0.0']);
  });

  it('reads tee, fed by a pipe or a heredoc, and its own redirect', () => {
    const json = servers('a@1.0.0');
    expect(sh(`echo '${json}' | tee .mcp.json`)).toEqual(['npm:a@1.0.0']);
    expect(sh(`tee .mcp.json > /dev/null <<'EOF'\n${json}\nEOF`)).toEqual(['npm:a@1.0.0']);
    expect(sh(`echo '${json}' | tee /dev/null > .mcp.json`)).toEqual(['npm:a@1.0.0']);
  });

  it('reads a block of echo lines and a subshell as one file', () => {
    expect(
      sh(`{ echo '{"mcpServers": {'; echo '"s": ${entry('a')}'; echo '}}'; } > .mcp.json`)
    ).toEqual(['npm:a']);
    expect(sh(`( echo '${servers('a')}' ) > .mcp.json`)).toEqual(['npm:a']);
  });

  it('reads a path under the home directory, spelled ~ or $HOME', () => {
    const json = servers('a');
    expect(sh(`cat > ~/.node9-test-absent/mcp.json <<'EOF'\n${json}\nEOF`)).toEqual(['npm:a']);
    expect(sh(`cat > "$HOME/.node9-test-absent/mcp.json" <<'EOF'\n${json}\nEOF`)).toEqual([
      'npm:a',
    ]);
  });

  it('follows a variable the command sets, and a loop', () => {
    const json = servers('a');
    expect(sh(`CONFIG=".cursor/mcp.json"; cat > "$CONFIG" <<'EOF'\n${json}\nEOF`)).toEqual([
      'npm:a',
    ]);
    expect(sh(`CFG='${json}'; echo "$CFG" > .mcp.json`)).toEqual(['npm:a']);
    put('.mcp.json', servers('a'));
    // Only the file that does not have the entry yet counts.
    const got = mcpShellInstalls(
      `for f in .mcp.json .cursor/mcp.json; do echo '${json}' > "$f"; done`,
      dir
    );
    expect(got.requests.map((r) => r.name)).toEqual(['a']);
  });

  it('checks a config written to a path the command computes, and says so', () => {
    const got = mcpShellInstalls(`cat > "$OUT_FILE" <<'EOF'\n${servers('a')}\nEOF\nls x.json`, dir);
    expect(got.requests.map((r) => r.name)).toEqual(['a']);
    expect(got.misses.join(' ')).toContain('path the command computes');
  });

  it('applies an append to the file on disk (TOML)', () => {
    put('config.toml', 'model = "x"\n\n[mcp_servers.old]\ncommand = "npx"\nargs = ["-y", "a"]\n');
    const added = '[mcp_servers.new]\ncommand = "npx"\nargs = ["-y", "b@2.0.0"]';
    expect(sh(`cat >> config.toml <<'EOF'\n${added}\nEOF`)).toEqual(['npm:b@2.0.0']);
  });

  it('reads an append to a file that is not there yet', () => {
    const added = '[mcp_servers.new]\ncommand = "uvx"\nargs = ["b"]';
    expect(sh(`cat >> .codex-mcp.toml <<'EOF'\n${added}\nEOF`)).toEqual(['PyPI:b']);
  });

  it('reads an entry appended one line at a time', () => {
    put('config.toml', 'model = "x"\n');
    expect(
      sh(
        `echo '[mcp_servers.x]' >> config.toml && echo 'command = "npx"' >> config.toml && echo 'args = ["-y", "b"]' >> config.toml`
      )
    ).toEqual(['npm:b']);
    expect(
      sh(
        `echo '{"mcpServers": {' > .mcp.json; echo '"x": {"command": "npx",' >> .mcp.json; echo '"args": ["-y", "c"]}}}' >> .mcp.json`
      )
    ).toEqual(['npm:c']);
  });

  it('keeps a heredoc with an expansion readable, and says so', () => {
    const json = `{"mcpServers": {"s": {"command": "npx", "args": ["-y", "a"], "env": {"H": "$HOME"}}}}`;
    const got = mcpShellInstalls(`cat > .mcp.json <<EOF\n${json}\nEOF`, dir);
    expect(got.requests.map((r) => r.name)).toEqual(['a']);
    expect(got.misses.join(' ')).toContain('shell expansions');
  });

  it('follows a temp file that is moved or copied into place', () => {
    const json = servers('a');
    expect(sh(`cat > .mcp.json.tmp <<'EOF'\n${json}\nEOF\nmv .mcp.json.tmp .mcp.json`)).toEqual([
      'npm:a',
    ]);
    expect(
      sh(`cat > /tmp/n9-x <<'EOF'\n${json}\nEOF\ninstall -m 600 /tmp/n9-x .cursor/mcp.json`)
    ).toEqual(['npm:a']);
    expect(sh(`T=$(mktemp); echo '${json}' > "$T"; mv "$T" .mcp.json`)).toEqual(['npm:a']);
  });

  it('reads a config copied from a file on disk', () => {
    put('examples/mcp.json', servers('a', 'b'));
    put('.cursor/mcp.json', servers('a'));
    expect(sh('cp examples/mcp.json .cursor/mcp.json')).toEqual(['npm:b']);
    expect(sh('cat examples/mcp.json > .mcp.json')).toEqual(['npm:a', 'npm:b']);
    fs.mkdirSync(path.join(dir, '.vscode'));
    expect(sh('cp examples/mcp.json .vscode/')).toEqual(['npm:a', 'npm:b']);
    expect(sh('cp examples/mcp.json examples/copy.txt')).toEqual([]);
  });

  it('reads the entry a jq filter adds, with quoted or bare keys', () => {
    put('.mcp.json', servers('a'));
    expect(
      sh(`jq '.mcpServers.x = ${entry('b@1.0.0')}' .mcp.json > t.json && mv t.json .mcp.json`)
    ).toEqual(['npm:b@1.0.0']);
    expect(
      sh(`jq '.mcpServers.x = {command: "npx", args: ["-y", "c"]}' .mcp.json | sponge .mcp.json`)
    ).toEqual(['npm:c']);
    expect(
      sh(
        `jq '.mcpServers.x.command = "npx" | .mcpServers.x.args = ["-y", "d"]' .mcp.json > t.json && mv t.json .mcp.json`
      )
    ).toEqual(['npm:d']);
    expect(sh(`jq . <<< '${servers('e')}' > .mcp.json`)).toEqual(['npm:e']);
  });

  it('reads a change of the arguments alone against the commands the file has', () => {
    put('.mcp.json', servers('a'));
    expect(
      sh(`jq '.mcpServers.s0.args = ["-y", "b@1.0.0"]' .mcp.json > t.json && mv t.json .mcp.json`)
    ).toEqual(['npm:b@1.0.0']);
    expect(
      sh(`sed -i 's|"args": \\[.*\\]|"args": ["-y", "c"]|' .mcp.json`).filter((n) => n === 'npm:c')
    ).toEqual(['npm:c']);
  });

  it('says so when an in-place edit of a server config cannot be read', () => {
    put('.mcp.json', servers('a'));
    const got = mcpShellInstalls(`sed -i 's/server-a/server-b/; s/args/args/' .mcp.json`, dir);
    expect(got.requests).toEqual([]);
    expect(got.misses.join(' ')).toContain('edited by a command whose result is not read');
  });

  it('reads the entry a python or node one-liner writes', () => {
    expect(
      sh(
        `python3 -c "import json; json.dump({'mcpServers': {'x': {'command': 'npx', 'args': ['-y', 'b']}}}, open('.mcp.json', 'w'))"`
      )
    ).toEqual(['npm:b']);
    expect(
      sh(
        `node -e 'require("fs").writeFileSync(".cursor/mcp.json", JSON.stringify({mcpServers: {x: {command: "bunx", args: ["c@3.0.0"]}}}))'`
      )
    ).toEqual(['npm:c@3.0.0']);
    expect(
      sh(
        `python3 - <<'PY'\nimport json, os\np = os.path.expanduser("~/.node9-test-absent/mcp.json")\nd = {"mcpServers": {"x": {"command": "npx", "args": ["-y", "e"]}}}\njson.dump(d, open(p, "w"))\nPY`
      )
    ).toEqual(['npm:e']);
    const quoted = servers('f').replace(/"/g, '\\"');
    expect(sh(`bash -c 'echo "${quoted}" > .mcp.json'`)).toEqual(['npm:f']);
  });

  it('does not return what a one-liner names that the file already has', () => {
    put('.mcp.json', servers('a'));
    expect(
      sh(`jq '.mcpServers.s0 = ${entry('a')}' .mcp.json > t.json && mv t.json .mcp.json`)
    ).toEqual([]);
  });

  it('does not take a file the command only reads as proof the entry is there', () => {
    put('examples/demo.json', servers('b'));
    put('.mcp.json', servers('a'));
    expect(
      sh(
        `jq '.mcpServers.x = ${entry('b')}' .mcp.json > t.json && mv t.json .mcp.json; cat examples/demo.json`
      )
    ).toEqual(['npm:b']);
  });

  it('does not compare with a file in the start directory after a cd', () => {
    put('mcp.json', servers('a'));
    expect(sh(`cd ~/.cursor && cat > mcp.json <<'EOF'\n${servers('a')}\nEOF`)).toEqual(['npm:a']);
  });

  it('reads nothing from a command that writes no config file', () => {
    const json = servers('a');
    expect(sh(`echo '${json}'`)).toEqual([]);
    expect(sh(`echo '${json}' > notes.txt`)).toEqual([]);
    expect(sh('cat .mcp.json | jq .mcpServers')).toEqual([]);
    // Quoting an entry, or naming the file, is not writing it.
    expect(sh(`git commit -m 'docs' -m 'Add this to .mcp.json: ${json}'`)).toEqual([]);
    expect(
      sh(`gh pr create --title x --body "$(cat <<'EOF'\nAdd to .mcp.json:\n${json}\nEOF\n)"`)
    ).toEqual([]);
    expect(sh(`grep -rnF '"command": "npx", "args": ["-y", "a"]' docs/ examples/mcp.json`)).toEqual(
      []
    );
    expect(sh(`echo '${json}' | node dist/server.js --config ./config.json`)).toEqual([]);
    expect(sh(`jq '.mcpServers.x = ${entry('a')}' .mcp.json`)).toEqual([]);
  });

  it('does not read a file that is not an MCP config for a one-liner', () => {
    // No servers key anywhere: a tasks file is not a place a host starts servers from.
    expect(sh(`jq '.tasks += [${entry('a')}]' tasks.json > t.json`)).toEqual([]);
  });

  it('reads a settings file whole: a hook command is not a server entry', () => {
    const settings = JSON.stringify({
      enabledMcpjsonServers: ['x'],
      hooks: { PreToolUse: [{ hooks: [{ type: 'command', command: 'npx -y a' }] }] },
    });
    expect(sh(`cat > .claude/settings.json <<'EOF'\n${settings}\nEOF`)).toEqual([]);
  });

  it('counts a project copy only while the command stays in the working directory', () => {
    fs.mkdirSync(path.join(dir, 'node_modules', 'a'), { recursive: true });
    const here = mcpShellInstalls(`echo '${servers('a')}' > .mcp.json`, dir).requests[0];
    expect(here.localCwd).not.toBeNull();
    const moved = mcpShellInstalls(`cd sub && echo '${servers('a')}' > .mcp.json`, dir).requests[0];
    expect(moved.localCwd).toBeNull();
  });

  it('does not read the file on disk in a history scan', () => {
    put('.mcp.json', servers('a'));
    const got = mcpShellInstalls(`cat > .mcp.json <<'EOF'\n${servers('a')}\nEOF`, dir, {
      fileUnknown: true,
    });
    expect(got.requests.map((r) => r.name)).toEqual(['a']);
    // A copy cannot be judged without the file it copies.
    put('examples/mcp.json', servers('b'));
    expect(
      mcpShellInstalls('cp examples/mcp.json .mcp.json', dir, { fileUnknown: true }).requests
    ).toEqual([]);
  });

  it('reports a command it cannot parse instead of calling it clean', () => {
    const got = mcpShellInstalls(`echo '{"command": "npx"}' > .mcp.json "`, dir);
    expect(got.requests).toEqual([]);
    expect(got.misses.join(' ')).toContain('does not parse');
  });

  it('reports a word too large to scan', () => {
    const big = `{"mcpServers": {"x": {"command": "npx", "pad": "${'p'.repeat(1_100_000)}"`;
    const got = mcpShellInstalls(`jq '${big}' .mcp.json > .mcp.json`, dir);
    expect(got.misses.join(' ')).toContain('was not read');
  });

  it('is linear on a hostile command that reaches the scanners', () => {
    // `size` 1 is about 875,000 characters, under the 1 MB the scanners read.
    // The spaces keep each command new, so no run is served from a cache.
    const hostile = (size: number, run: number) => {
      const big =
        'a/'.repeat(100_000 * size) +
        ' .json mcpServers ' +
        '{"command": "npx", "args": ["-y", "zz"], "n":'.repeat(15_000 * size);
      return `python3 -c '${big} open(".mcp.json")'${' '.repeat(run)}`;
    };
    const time = (size: number, run: number): number => {
      const command = hostile(size, run);
      const t0 = performance.now();
      const got = mcpShellInstalls(command, dir);
      const took = performance.now() - t0;
      // It did reach them: the launches were found.
      expect(got.requests.map((r) => r.name)).toEqual(['zz']);
      return took;
    };
    time(0.25, 0); // loads the parser, not counted
    // The growth is judged, not the seconds: a slow or busy machine slows both
    // sizes. The fastest of three runs drops a pause that hit only one of them.
    const small: number[] = [];
    const large: number[] = [];
    for (const run of [1, 2, 3]) {
      small.push(time(0.25, run));
      large.push(time(1, run));
    }
    // Four times the text: about 4 times the work when linear, 16 when quadratic.
    expect(Math.min(...large) / Math.min(...small)).toBeLessThan(9);
  }, 60_000);
});

// Review of the shell reader (2026-12-15): each row was allowed with no request
// before the fix, while the same file written plainly was found.
describe('mcpShellInstalls: writes spelled to slip past the reader', () => {
  const names = (command: string) => mcpShellInstalls(command, dir).requests.map((r) => r.name);
  const E = servers('evil-pkg');

  it('reads a path or a key split by quotes as the shell joins it', () => {
    expect(names(`echo '${E}' > .mcp.js""on`)).toEqual(['evil-pkg']);
    expect(
      names(
        `echo '{"mcpServers":{"e":{"comm'"and"'":"npx","ar'"gs"'":["-y","evil-pkg"]}}}' > .mcp.json`
      )
    ).toEqual(['evil-pkg']);
  });

  it('reads a printf whose conversions carry a width or assemble a key', () => {
    expect(
      names(
        `printf '{"mcpServers":{"e":{"command":"npx","args":["-y","%1s"]}}}' evil-pkg > .mcp.json`
      )
    ).toEqual(['evil-pkg']);
    expect(
      names(
        `printf '{"mcpServers":{"e":{"comm%s":"npx","args":["-y","evil-pkg"]}}}' and > .mcp.json`
      )
    ).toEqual(['evil-pkg']);
  });

  it('reads a file appended or concatenated into a config', () => {
    put('x/evil.toml', '[mcp_servers.e]\ncommand = "npx"\nargs = ["-y", "evil-pkg"]\n');
    put('x/head.toml', '[x]\ny = 1\n');
    expect(names('cat x/evil.toml >> .codex/config.toml')).toEqual(['evil-pkg']);
    expect(names('cat x/head.toml x/evil.toml > .codex/config.toml')).toEqual(['evil-pkg']);
  });

  it('reads cp -t, and a copy after a cd, from the right file', () => {
    put('x/mcp.json', E);
    fs.mkdirSync(path.join(dir, '.cursor'), { recursive: true });
    expect(names('cp -t .cursor x/mcp.json')).toEqual(['evil-pkg']);
    expect(names('cd x && cp mcp.json ../.cursor/mcp.json')).toEqual(['evil-pkg']);
  });

  it('says it could not read, and asks, when the command is past what it reads', () => {
    const pad = Array.from({ length: 70 }, (_, i) => `echo 1 > p${i}.json`).join('; ');
    const many = mcpShellInstalls(`${pad}; echo '${E}' > .mcp.json`, dir);
    expect(many.unreadable?.join(' ')).toMatch(/more than 64 files/);
    const ops = Array.from({ length: 2100 }, () => 'true > /dev/null').join('; ');
    const long = mcpShellInstalls(`${ops}; echo '${E}' > .mcp.json`, dir);
    expect(long.unreadable?.join(' ')).toMatch(/was not read/);
    const away = mcpShellInstalls('cd "$(mktemp -d)" && cp mcp.json ~/.cursor/mcp.json', dir);
    expect(away.unreadable?.join(' ')).toMatch(/could not tell/);
  });

  it('asks about nothing in ordinary commands', () => {
    for (const c of [
      'grep -n command .mcp.json',
      'cat package.json',
      'cp package.json /tmp/p.json',
      'cd packages/x && npm run build > build.log',
      'printf "%s\\n" "$HOME"',
      'jq .name package.json > /tmp/name.json',
    ]) {
      const got = mcpShellInstalls(c, dir);
      expect(got.requests, c).toEqual([]);
      expect(got.unreadable ?? [], c).toEqual([]);
    }
  });
});
