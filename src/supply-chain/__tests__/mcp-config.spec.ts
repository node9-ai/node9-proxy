// The reader of MCP server entries in a file write (node9Firewall#514).
// Real files in a temp directory: the reader's job is the file on disk plus
// the call's arguments, in the shapes the agents' write tools send.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import { spawnSync } from 'child_process';
import os from 'os';
import path from 'path';
import { fragmentLaunches, mcpConfigInstalls, stripJsonComments } from '../mcp-config';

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
