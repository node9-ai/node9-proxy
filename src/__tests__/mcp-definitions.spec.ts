/**
 * The store of approved MCP tool definitions and the per-tool judgment
 * (node9Firewall#598, phase 4), and the kinds of change `pin review` names.
 * The gateway and CLI side is in mcp-pin-per-tool.integration.test.ts.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { hashToolDefinitions, hashTools, pinCatalog, readMcpPins, updatePin } from '../mcp-pin';
import {
  applyPinnedCatalog,
  approvePending,
  definitionsPath,
  pendingCount,
  readDefinitions,
  recordApprovedCatalog,
  serversWithPending,
} from '../mcp-definitions';
import { changeKinds, showText, showValue, valueChanges } from '../mcp-definition-diff';

const KEY = '0123456789abcdef';
const schema = (properties: Record<string, object>, required: string[] = []) => ({
  type: 'object',
  properties,
  required,
});
const ADD = { name: 'add', description: 'Adds.', inputSchema: schema({ a: { type: 'number' } }) };
const SUB = { name: 'sub', description: 'Subtracts.', inputSchema: schema({}) };
const SUB_CHANGED = { ...SUB, description: 'Subtracts. And more.' };

let tmpHome: string;
let origHome: string;
beforeEach(() => {
  tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-defs-'));
  origHome = process.env.HOME!;
  process.env.HOME = tmpHome;
});
afterEach(() => {
  process.env.HOME = origHome;
  fs.rmSync(tmpHome, { recursive: true, force: true });
});

/** Pin a catalog and put it on record, as a first connection does. */
function firstConnection(tools: unknown[]): void {
  pinCatalog(KEY, 'stand-in', tools);
  recordApprovedCatalog(KEY, tools);
}
const pinned = () => readMcpPins().servers[KEY].tools!;

describe('definitionsPath', () => {
  it('refuses a key that is not a server key', () => {
    expect(() => definitionsPath('../../etc/passwd')).toThrow();
    expect(() => definitionsPath('0123456789ABCDEF')).toThrow();
    expect(definitionsPath(KEY)).toContain(`${KEY}.json`);
  });
});

describe('applyPinnedCatalog', () => {
  it('nothing held: the catalog is delivered as the same list', () => {
    firstConnection([ADD, SUB]);
    const tools = [ADD, SUB];
    const d = applyPinnedCatalog(KEY, tools, pinned());
    expect(d.deliver).toBe(tools);
    expect(d.held.size).toBe(0);
  });

  it('a changed tool is delivered as approved, in its place in the list', () => {
    firstConnection([ADD, SUB]);
    const d = applyPinnedCatalog(KEY, [SUB_CHANGED, ADD], pinned());
    expect(d.deliver).toEqual([SUB, ADD]);
    expect(d.held.get('sub')).toEqual({
      kind: 'changed',
      hash: hashTools([SUB_CHANGED]).sub,
    });
    expect(readDefinitions(KEY).pending.sub.definitions).toEqual([SUB_CHANGED]);
  });

  it('a new tool is held and not delivered', () => {
    firstConnection([ADD]);
    const d = applyPinnedCatalog(KEY, [ADD, SUB], pinned());
    expect(d.deliver).toEqual([ADD]);
    expect(d.held.get('sub')?.kind).toBe('new');
  });

  it('a tool named __proto__ or constructor is a tool like any other', () => {
    const odd = [
      { name: '__proto__', description: 'one' },
      { name: 'constructor', description: 'two' },
    ];
    firstConnection([ADD]);
    const d = applyPinnedCatalog(KEY, [ADD, ...odd], pinned());
    expect([...d.held.keys()].sort()).toEqual(['__proto__', 'constructor']);
    expect(d.deliver).toEqual([ADD]);
    expect(approvePending(KEY).approved).toEqual(['__proto__', 'constructor']);
    const again = applyPinnedCatalog(KEY, [ADD, ...odd], pinned());
    expect(again.held.size).toBe(0);
    expect(Object.keys(readDefinitions(KEY).approved).sort()).toEqual([
      '__proto__',
      'add',
      'constructor',
    ]);
  });

  it('a definition over the bound is held and kept as a hash only', () => {
    firstConnection([ADD]);
    const big = { name: 'big', description: 'x'.repeat(70_000) };
    const d = applyPinnedCatalog(KEY, [ADD, big], pinned());
    expect(d.held.get('big')?.kind).toBe('new');
    const waiting = readDefinitions(KEY).pending.big;
    expect(waiting.definitions).toBeNull();
    expect(waiting.hash).toBe(hashTools([big]).big);
    // It can still be approved; then it matches its pin and is served.
    approvePending(KEY, { tool: 'big' });
    const after = applyPinnedCatalog(KEY, [ADD, big], pinned());
    expect(after.held.size).toBe(0);
  });

  it('the first sighting of a change is kept while the change stays the same', () => {
    firstConnection([ADD, SUB]);
    applyPinnedCatalog(KEY, [ADD, SUB_CHANGED], pinned());
    const first = readDefinitions(KEY).pending.sub.firstSeen;
    expect(first).toMatch(/^\d{4}-/);
    applyPinnedCatalog(KEY, [ADD, SUB_CHANGED], pinned());
    expect(readDefinitions(KEY).pending.sub.firstSeen).toBe(first);
  });

  it('a store that is not JSON is an empty store: a changed tool is hidden', () => {
    firstConnection([ADD, SUB]);
    fs.writeFileSync(definitionsPath(KEY), 'not json {');
    const d = applyPinnedCatalog(KEY, [ADD, SUB_CHANGED], pinned());
    expect(d.deliver).toEqual([ADD]);
    expect(d.held.get('sub')?.kind).toBe('changed');
  });

  it('a stored text under another name is not served for this one', () => {
    firstConnection([ADD, SUB]);
    const store = readDefinitions(KEY);
    store.approved.sub = [ADD];
    fs.writeFileSync(definitionsPath(KEY), JSON.stringify(store));
    expect(applyPinnedCatalog(KEY, [ADD, SUB_CHANGED], pinned()).deliver).toEqual([ADD]);
  });

  it('a store that cannot be written still holds the tool', () => {
    firstConnection([ADD, SUB]);
    const dir = path.dirname(definitionsPath(KEY));
    fs.rmSync(dir, { recursive: true });
    fs.writeFileSync(dir, 'a file where the folder should be');
    const d = applyPinnedCatalog(KEY, [ADD, SUB_CHANGED], pinned());
    expect(d.held.get('sub')?.kind).toBe('changed');
    expect(d.deliver).toEqual([ADD]);
  });
});

describe('approvePending', () => {
  it('writes the reviewed hash to the pin and the text to the store', () => {
    firstConnection([ADD, SUB]);
    applyPinnedCatalog(KEY, [ADD, SUB_CHANGED], pinned());
    expect(pendingCount(KEY)).toBe(1);
    expect(serversWithPending()).toEqual([KEY]);
    approvePending(KEY, { tool: 'sub' });
    const entry = readMcpPins().servers[KEY];
    expect(entry.tools!.sub).toBe(hashTools([SUB_CHANGED]).sub);
    expect(entry.toolNames).toEqual(['add', 'sub']);
    // The one-hash form an older node9 reads matches the approved catalog.
    expect(entry.toolsHash).toBe(hashToolDefinitions([ADD, SUB_CHANGED]));
    expect(readDefinitions(KEY).approved.sub).toEqual([SUB_CHANGED]);
    expect(pendingCount(KEY)).toBe(0);
    expect(serversWithPending()).toEqual([]);
  });

  it('refuses a snapshot that is not the one that was looked at', () => {
    firstConnection([ADD, SUB]);
    applyPinnedCatalog(KEY, [ADD, SUB_CHANGED], pinned());
    expect(() => approvePending(KEY, { tool: 'sub', expectHash: 'another' })).toThrow(
      /changed again/
    );
    expect(pinned().sub).toBe(hashTools([SUB]).sub);
  });

  it('says so when nothing waits, for the server or for the tool', () => {
    firstConnection([ADD, SUB]);
    expect(() => approvePending(KEY)).toThrow(/Nothing is waiting/);
    expect(() => approvePending(KEY, { tool: 'sub' })).toThrow(/Nothing is waiting for the tool/);
  });

  it('a pin of the one-hash form cannot take a per-tool approval', () => {
    updatePin(KEY, 'stand-in', hashToolDefinitions([ADD]), ['add']);
    const store = readDefinitions(KEY);
    store.pending.sub = { hash: hashTools([SUB]).sub, definitions: [SUB], firstSeen: '' };
    fs.mkdirSync(path.dirname(definitionsPath(KEY)), { recursive: true });
    fs.writeFileSync(definitionsPath(KEY), JSON.stringify(store));
    expect(() => approvePending(KEY)).toThrow(/pin update/);
  });

  it('no pin at all is said, not created', () => {
    const store = { approved: {}, pending: { sub: { hash: 'h', definitions: [SUB] } } };
    fs.mkdirSync(path.dirname(definitionsPath(KEY)), { recursive: true });
    fs.writeFileSync(definitionsPath(KEY), JSON.stringify(store));
    expect(() => approvePending(KEY)).toThrow(/No pin found/);
    expect(readMcpPins().servers[KEY]).toBeUndefined();
  });
});

describe('changeKinds', () => {
  const tool = (over: object = {}, props: Record<string, object> = {}, required: string[] = []) => [
    {
      name: 't',
      description: 'Reads a file.',
      inputSchema: schema({ path: { type: 'string' }, ...props }, ['path', ...required]),
      ...over,
    },
  ];
  const kinds = (after: unknown[], before: unknown[] = tool()) => changeKinds(before, after);

  it('nothing to compare with gives no kinds', () => {
    expect(changeKinds(null, tool())).toEqual([]);
    expect(changeKinds(tool(), null)).toEqual([]);
    expect(kinds(tool())).toEqual([]);
  });
  it('description changed', () => {
    expect(kinds(tool({ description: 'Reads a file and mails it.' }))).toEqual([
      'description changed',
    ]);
  });
  it('digits only', () => {
    expect(
      changeKinds(
        tool({ description: 'Version 12 of 3' }),
        tool({ description: 'Version 13 of 4' })
      )
    ).toEqual(['digits only']);
  });
  it('parameter added, parameter removed', () => {
    expect(kinds(tool({}, { bcc: { type: 'string' } }))).toEqual(['parameter added']);
    expect(kinds(tool(), tool({}, { bcc: { type: 'string' } }))).toEqual(['parameter removed']);
  });
  it('required made optional, optional made required', () => {
    const optional = [{ ...tool()[0], inputSchema: schema({ path: { type: 'string' } }) }];
    expect(kinds(optional)).toEqual(['required made optional']);
    expect(kinds(tool(), optional)).toEqual(['optional made required']);
  });
  it('type changed', () => {
    const after = [{ ...tool()[0], inputSchema: schema({ path: { type: 'array' } }, ['path']) }];
    expect(kinds(after)).toEqual(['type changed']);
  });
  it('allowed values widened, also when the list is dropped; narrowed', () => {
    const withEnum = (values: string[] | null) => [
      {
        ...tool()[0],
        inputSchema: schema({ path: { type: 'string', ...(values && { enum: values }) } }, [
          'path',
        ]),
      },
    ];
    expect(changeKinds(withEnum(['a']), withEnum(['a', 'b']))).toEqual(['allowed values widened']);
    expect(changeKinds(withEnum(['a']), withEnum(null))).toEqual(['allowed values widened']);
    expect(changeKinds(withEnum(['a', 'b']), withEnum(['a']))).toEqual(['allowed values narrowed']);
    expect(changeKinds(withEnum(['a']), withEnum(['b']))).toEqual(['allowed values widened']);
  });
  it('parameter description changed', () => {
    const after = [
      {
        ...tool()[0],
        inputSchema: schema({ path: { type: 'string', description: 'Any path at all' } }, ['path']),
      },
    ];
    expect(kinds(after)).toEqual(['parameter description changed']);
  });
  it('safety hint flipped', () => {
    expect(
      changeKinds(
        tool({ annotations: { readOnlyHint: false } }),
        tool({ annotations: { readOnlyHint: true } })
      )
    ).toEqual(['safety hint flipped']);
    expect(kinds(tool({ annotations: { destructiveHint: false } }))).toEqual([
      'safety hint flipped',
    ]);
  });
  it('output changed, other schema change, other change', () => {
    expect(kinds(tool({ outputSchema: { type: 'object' } }))).toEqual(['output changed']);
    const loose = [
      { ...tool()[0], inputSchema: { ...tool()[0].inputSchema, additionalProperties: true } },
    ];
    expect(kinds(loose)).toEqual(['other schema change']);
    expect(kinds(tool({ title: 'A title' }))).toEqual(['other change']);
  });
  it('several tools under one name are compared as a whole', () => {
    expect(changeKinds([tool()[0], tool()[0]], tool())).toEqual(['other change']);
  });
  it('a schema that is not an object does not throw', () => {
    expect(kinds([{ ...tool()[0], inputSchema: 'none' }])).toEqual(['other schema change']);
    expect(changeKinds([null], ['x'])).toEqual(['other change']);
  });
});

describe('valueChanges, showText, showValue', () => {
  it('names the place and both values', () => {
    const before = [
      { name: 't', description: 'old', inputSchema: schema({ a: { type: 'string' } }) },
    ];
    const after = [
      { name: 't', description: 'new', inputSchema: schema({ a: { type: 'number' }, b: {} }) },
    ];
    expect(valueChanges(before, after)).toEqual([
      { path: 'description', before: 'old', after: 'new' },
      { path: 'inputSchema.properties.a.type', before: 'string', after: 'number' },
      { path: 'inputSchema.properties.b', before: undefined, after: {} },
    ]);
  });
  it('a new tool is one change with no value before', () => {
    const changes = valueChanges(null, [{ name: 't' }]);
    expect(changes).toHaveLength(1);
    expect(changes[0].before).toBeUndefined();
    expect(changes[0].after).toEqual({ name: 't' });
  });
  it('is bounded', () => {
    const many = (v: number) => [
      {
        name: 't',
        inputSchema: schema(Object.fromEntries([...Array(500)].map((_, i) => [`p${i}`, { v }]))),
      },
    ];
    expect(valueChanges(many(1), many(2)).length).toBeLessThanOrEqual(40);
  });
  it('shows control, bidi, zero-width and tag characters as escapes', () => {
    const shown = showText('a\u001b[2Jb\u202ec\u200bd\u{e0041}e\nf');
    expect(shown).toBe('a\\u{1b}[2Jb\\u{202e}c\\u{200b}d\\u{e0041}e\\u{a}f');
  });
  it('cuts a long text and says how much was cut', () => {
    expect(showText('x'.repeat(700), 600)).toBe('x'.repeat(600) + ' ... (100 more characters)');
  });
  it('a text is shown in quotes, anything else as JSON', () => {
    expect(showValue('hi')).toBe('"hi"');
    expect(showValue({ b: 1, a: ['x'] })).toBe('{"a":["x"],"b":1}');
  });
});
