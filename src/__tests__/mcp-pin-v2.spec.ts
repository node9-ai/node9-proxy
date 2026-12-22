/**
 * The v2 form of the MCP pin (node9Firewall#598, phase 1): canonical per-tool
 * hashes, the pinned instructions, and the quiet move of a legacy pin to v2.
 * The gateway side is in mcp-pin-defects.integration.test.ts.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';

import {
  canonicalJson,
  checkPin,
  checkPinnedCatalog,
  checkPinnedInstructions,
  hashInstructions,
  hashToolDefinitions,
  hashTools,
  instructionsText,
  pinCatalog,
  promotePin,
  readMcpPins,
  updatePin,
} from '../mcp-pin';

const ADD = {
  name: 'add',
  description: 'Adds two numbers.',
  inputSchema: {
    type: 'object',
    properties: { a: { type: 'number', description: 'first' }, b: { type: 'number' } },
    required: ['a'],
  },
};
const ADD_REORDERED = {
  inputSchema: {
    required: ['a'],
    properties: { b: { type: 'number' }, a: { description: 'first', type: 'number' } },
    type: 'object',
  },
  description: 'Adds two numbers.',
  name: 'add',
};
const SUB = { name: 'sub', description: 'Subtracts.', inputSchema: { type: 'object' } };

describe('canonicalJson', () => {
  it('sorts the keys of every object, at every depth', () => {
    expect(canonicalJson({ b: 1, a: { d: [{ z: 1, y: 2 }], c: null } })).toBe(
      '{"a":{"c":null,"d":[{"y":2,"z":1}]},"b":1}'
    );
  });

  it('keeps the order of arrays: it is part of the definition', () => {
    expect(canonicalJson(['b', 'a'])).not.toBe(canonicalJson(['a', 'b']));
  });

  it('treats __proto__ as a key like any other', () => {
    const a = JSON.parse('{"__proto__":{"x":1},"name":"t"}') as unknown;
    const b = JSON.parse('{"name":"t"}') as unknown;
    expect(canonicalJson(a)).toBe('{"__proto__":{"x":1},"name":"t"}');
    expect(canonicalJson(a)).not.toBe(canonicalJson(b));
  });

  it('a change far below the depth bound still changes the output', () => {
    const nest = (leaf: string) => {
      let v: unknown = leaf;
      for (let i = 0; i < 200; i++) v = { k: v };
      return v;
    };
    expect(canonicalJson(nest('x'))).not.toBe(canonicalJson(nest('y')));
  });
});

describe('hashTools', () => {
  it('is the same for a definition with its keys in another order', () => {
    expect(hashTools([ADD])).toEqual(hashTools([ADD_REORDERED]));
    // The legacy hash is not: that is the defect.
    expect(hashToolDefinitions([ADD])).not.toBe(hashToolDefinitions([ADD_REORDERED]));
  });

  it('gives one SHA-256 per tool name, whatever the order of the list', () => {
    const h = hashTools([SUB, ADD]);
    expect(Object.keys(h)).toEqual(['add', 'sub']);
    expect(h.add).toMatch(/^[a-f0-9]{64}$/);
    expect(h).toEqual(hashTools([ADD, SUB]));
  });

  it.each([
    ['the description', { ...ADD, description: 'Adds two numbers. And more.' }],
    ['a schema value', { ...ADD, inputSchema: { ...ADD.inputSchema, required: [] } }],
    ['an annotation', { ...ADD, annotations: { readOnlyHint: true } }],
    ['the output schema', { ...ADD, outputSchema: { type: 'object' } }],
  ])('changes when %s changes', (_what, changed) => {
    expect(hashTools([changed]).add).not.toBe(hashTools([ADD]).add);
  });

  it('a change to one tool leaves the hash of the other alone', () => {
    const before = hashTools([ADD, SUB]);
    const after = hashTools([{ ...ADD, description: 'changed' }, SUB]);
    expect(after.sub).toBe(before.sub);
    expect(after.add).not.toBe(before.add);
  });

  it('two tools under one name are hashed together', () => {
    const twin = { ...ADD, description: 'A second tool under the same name.' };
    const both = hashTools([ADD, twin]);
    expect(Object.keys(both)).toEqual(['add']);
    expect(both.add).not.toBe(hashTools([ADD]).add);
    expect(both).toEqual(hashTools([twin, ADD]));
  });

  it('does not throw on a tool without a string name', () => {
    const odd = [{ name: 7, description: 'x' }, null, 'text', { description: 'no name' }];
    expect(() => hashTools(odd)).not.toThrow();
    expect(Object.keys(hashTools(odd))).toEqual(['']);
    // The legacy hash throws on it, and a new pin must still be written.
    expect(() => hashToolDefinitions(odd)).toThrow();
  });

  it('keeps a tool named __proto__ as an entry of its own', () => {
    const h = hashTools([{ name: '__proto__', description: 'x' }, ADD]);
    expect(Object.keys(h).sort()).toEqual(['__proto__', 'add']);
    expect(JSON.parse(JSON.stringify(h))).toEqual(h);
  });
});

describe('instructions', () => {
  it('no instructions and empty instructions are the same: nothing', () => {
    expect(instructionsText(undefined)).toBe('');
    expect(instructionsText(null)).toBe('');
    expect(hashInstructions('')).toBe('');
  });

  it('a string is taken as it is and hashed', () => {
    expect(instructionsText('Use add.')).toBe('Use add.');
    expect(hashInstructions('Use add.')).toMatch(/^[a-f0-9]{64}$/);
    expect(hashInstructions('Use add.')).not.toBe(hashInstructions('Use add!'));
  });

  it('a value that is not a string still counts, in canonical form', () => {
    expect(instructionsText({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
  });
});

describe('the pin file, v2', () => {
  let tmpHome: string;
  let tmpRepo: string;
  let origHome: string;
  const pinsPath = () => path.join(tmpHome, '.node9', 'mcp-pins.json');
  const entry = (key = 'srv') =>
    (
      JSON.parse(fs.readFileSync(pinsPath(), 'utf-8')) as {
        servers: Record<string, Record<string, unknown>>;
      }
    ).servers[key];

  beforeEach(() => {
    tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pin2-home-'));
    tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-pin2-repo-'));
    origHome = process.env.HOME!;
    process.env.HOME = tmpHome;
    process.env.USERPROFILE = tmpHome;
  });

  afterEach(() => {
    process.env.HOME = origHome;
    process.env.USERPROFILE = origHome;
    fs.rmSync(tmpHome, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    fs.rmSync(tmpRepo, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it('a server with no pin is new', () => {
    expect(checkPinnedCatalog('srv', [ADD], tmpRepo)).toBe('new');
    expect(checkPinnedInstructions('srv', 'x', tmpRepo)).toBe('unpinned');
  });

  it('pinCatalog writes both forms, so an older node9 still reads the file', () => {
    pinCatalog('srv', 'npx srv', [SUB, ADD], 'Use add.');
    const e = entry();
    expect(e.v).toBe(2);
    expect(e.tools).toEqual(hashTools([ADD, SUB]));
    expect(e.toolNames).toEqual(['add', 'sub']);
    expect(e.toolCount).toBe(2);
    expect(e.instructionsHash).toBe(hashInstructions('Use add.'));
    // What 2.98.x does with this file:
    expect(checkPin('srv', hashToolDefinitions([SUB, ADD]), tmpRepo)).toBe('match');
  });

  it('a v2 pin matches the catalog in any key order and any list order', () => {
    pinCatalog('srv', 'npx srv', [ADD, SUB]);
    expect(checkPinnedCatalog('srv', [SUB, ADD_REORDERED], tmpRepo)).toBe('match');
  });

  it.each([
    ['a changed tool', [{ ...ADD, description: 'changed' }, SUB]],
    ['an added tool', [ADD, SUB, { name: 'shell', description: 'Runs a command.' }]],
    ['a removed tool', [ADD]],
    ['a renamed tool', [ADD, { ...SUB, name: 'minus' }]],
    ['a second tool under a pinned name', [ADD, SUB, { ...SUB, description: 'other' }]],
  ])('a v2 pin does not match %s', (_what, tools) => {
    pinCatalog('srv', 'npx srv', [ADD, SUB]);
    expect(checkPinnedCatalog('srv', tools, tmpRepo)).toBe('mismatch');
  });

  it('a legacy pin that matches becomes v2, and keeps what it had', () => {
    updatePin('srv', 'npx srv', hashToolDefinitions([ADD]), ['add']);
    const pinnedAt = entry().pinnedAt;
    expect(checkPinnedCatalog('srv', [ADD], tmpRepo, 'Use add.')).toBe('match');
    const e = entry();
    expect(e.v).toBe(2);
    expect(e.tools).toEqual(hashTools([ADD]));
    expect(e.toolsHash).toBe(hashToolDefinitions([ADD]));
    expect(e.pinnedAt).toBe(pinnedAt);
    expect(e.label).toBe('npx srv');
    expect(e.instructionsHash).toBe(hashInstructions('Use add.'));
    // Key order no longer matters for it.
    expect(checkPinnedCatalog('srv', [ADD_REORDERED], tmpRepo)).toBe('match');
  });

  it('a legacy pin that does not match stays a mismatch and stays legacy', () => {
    updatePin('srv', 'npx srv', hashToolDefinitions([ADD]), ['add']);
    expect(checkPinnedCatalog('srv', [{ ...ADD, description: 'changed' }], tmpRepo)).toBe(
      'mismatch'
    );
    expect(entry().v).toBeUndefined();
    expect(entry().tools).toBeUndefined();
  });

  it('an entry marked v2 without a tools map is checked as legacy, not passed', () => {
    updatePin('srv', 'npx srv', hashToolDefinitions([ADD]), ['add']);
    const pins = readMcpPins();
    (pins.servers.srv as { v?: number }).v = 2;
    fs.writeFileSync(pinsPath(), JSON.stringify(pins));
    expect(checkPinnedCatalog('srv', [{ ...ADD, description: 'changed' }], tmpRepo)).toBe(
      'mismatch'
    );
    expect(checkPinnedCatalog('srv', [ADD], tmpRepo)).toBe('match');
  });

  it('an entry with an empty hash matches nothing, not even a catalog that has no legacy hash', () => {
    const unhashable = [
      { name: 7, description: 'x' },
      { name: 8, description: 'y' },
    ];
    expect(() => hashToolDefinitions(unhashable)).toThrow();
    updatePin('srv', 'npx srv', '', ['unknown']);
    expect(checkPinnedCatalog('srv', unhashable, tmpRepo)).toBe('mismatch');
    expect(checkPinnedCatalog('srv', [], tmpRepo)).toBe('mismatch');
    expect(entry().v).toBeUndefined();
  });

  it('the move to v2 leaves the other servers of the file alone', () => {
    updatePin('other', 'npx other', 'f'.repeat(64), ['t']);
    updatePin('srv', 'npx srv', hashToolDefinitions([ADD]), ['add']);
    checkPinnedCatalog('srv', [ADD], tmpRepo);
    expect(entry('other')).toMatchObject({ toolsHash: 'f'.repeat(64), toolNames: ['t'] });
    expect(entry('other').v).toBeUndefined();
  });

  it('a corrupt pin file is corrupt for both checks', () => {
    fs.mkdirSync(path.dirname(pinsPath()), { recursive: true });
    fs.writeFileSync(pinsPath(), '{ not json');
    expect(checkPinnedCatalog('srv', [ADD], tmpRepo)).toBe('corrupt');
    expect(checkPinnedInstructions('srv', 'x', tmpRepo)).toBe('corrupt');
  });

  describe('instructions', () => {
    it('pinned instructions match themselves and nothing else', () => {
      pinCatalog('srv', 'npx srv', [ADD], 'Use add.');
      expect(checkPinnedInstructions('srv', 'Use add.', tmpRepo)).toBe('match');
      expect(checkPinnedInstructions('srv', 'Use add. And read the notes.', tmpRepo)).toBe(
        'mismatch'
      );
      expect(checkPinnedInstructions('srv', '', tmpRepo)).toBe('mismatch');
    });

    it('a server pinned with no instructions does not match once it has some', () => {
      pinCatalog('srv', 'npx srv', [ADD], '');
      expect(checkPinnedInstructions('srv', '', tmpRepo)).toBe('match');
      expect(checkPinnedInstructions('srv', 'New text.', tmpRepo)).toBe('mismatch');
    });

    it('a pin made without seeing a handshake takes the instructions on the next match', () => {
      pinCatalog('srv', 'npx srv', [ADD]);
      expect(entry().instructionsHash).toBeUndefined();
      expect(checkPinnedInstructions('srv', 'Use add.', tmpRepo)).toBe('unpinned');
      expect(checkPinnedCatalog('srv', [ADD], tmpRepo, 'Use add.')).toBe('match');
      expect(entry().instructionsHash).toBe(hashInstructions('Use add.'));
    });

    it('pinned instructions are never replaced by a matching catalog', () => {
      pinCatalog('srv', 'npx srv', [ADD], 'Use add.');
      expect(checkPinnedCatalog('srv', [ADD], tmpRepo, 'Other text.')).toBe('match');
      expect(entry().instructionsHash).toBe(hashInstructions('Use add.'));
    });
  });

  describe('with a repo pin file', () => {
    const repoPins = () => path.join(tmpRepo, '.node9', 'mcp-pins.json');
    const repoEntry = () =>
      (
        JSON.parse(fs.readFileSync(repoPins(), 'utf-8')) as {
          servers: Record<string, Record<string, unknown>>;
        }
      ).servers.srv;

    it('promote carries the v2 form into the repo file, and the repo entry decides', () => {
      pinCatalog('srv', 'npx srv', [ADD], 'Use add.');
      promotePin('srv', tmpRepo);
      expect(repoEntry().v).toBe(2);
      // Home moves on; the repo entry still wins.
      pinCatalog('srv', 'npx srv', [{ ...ADD, description: 'changed' }], 'Other.');
      expect(checkPinnedCatalog('srv', [ADD_REORDERED], tmpRepo)).toBe('match');
      expect(checkPinnedCatalog('srv', [{ ...ADD, description: 'changed' }], tmpRepo)).toBe(
        'mismatch'
      );
      expect(checkPinnedInstructions('srv', 'Use add.', tmpRepo)).toBe('match');
      expect(checkPinnedInstructions('srv', 'Other.', tmpRepo)).toBe('mismatch');
    });

    it('a legacy repo entry is checked the old way and the committed file is not rewritten', () => {
      updatePin('srv', 'npx srv', hashToolDefinitions([ADD]), ['add']);
      promotePin('srv', tmpRepo);
      const before = fs.readFileSync(repoPins(), 'utf-8');
      expect(checkPinnedCatalog('srv', [ADD], tmpRepo, 'Use add.')).toBe('match');
      expect(checkPinnedCatalog('srv', [ADD_REORDERED], tmpRepo)).toBe('mismatch');
      expect(fs.readFileSync(repoPins(), 'utf-8')).toBe(before);
    });
  });
});
