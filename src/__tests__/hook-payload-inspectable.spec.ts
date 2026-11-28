// node9Firewall#383, step 0: shapes of tool arguments that made node9's own
// code throw, so the before-run hook let the call run.
import { describe, it, expect } from 'vitest';
import {
  extractToolName,
  inspectableArgs,
  inspectablePayload,
  MAX_PAYLOAD_DEPTH,
} from '../utils/hook-payload';

/** JSON text nested `n` objects deep around a leaf, parsed. */
function deepObject(n: number, leaf: string): unknown {
  return JSON.parse('{"a":'.repeat(n) + JSON.stringify(leaf) + '}'.repeat(n));
}

/** Depth of the deepest value in a tree, without recursion. */
function depthOf(root: unknown): number {
  let max = 0;
  const stack: [unknown, number][] = [[root, 0]];
  while (stack.length > 0) {
    const [v, d] = stack.pop()!;
    if (d > max) max = d;
    if (v !== null && typeof v === 'object')
      for (const child of Object.values(v)) stack.push([child, d + 1]);
  }
  return max;
}

describe('inspectablePayload', () => {
  it('leaves an ordinary payload as it is', () => {
    const payload = {
      hook_event_name: 'PreToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'ls', env: { A: '1' }, list: [1, 'two', null, true] },
    };
    expect(inspectablePayload(JSON.parse(JSON.stringify(payload)))).toEqual(payload);
  });

  it('bounds the depth and keeps every leaf of the subtree it folds', () => {
    const parsed = {
      tool_name: 'mcp__db__query',
      tool_input: { sql: 'drop table users', extra: deepObject(5000, 'needle-value') },
    };
    const safe = inspectablePayload(parsed);
    expect(depthOf(safe)).toBeLessThanOrEqual(MAX_PAYLOAD_DEPTH);
    // The value the model put at the bottom is still there to be scanned.
    expect(JSON.stringify(safe)).toContain('needle-value');
    expect((safe.tool_input as { sql: string }).sql).toBe('drop table users');
  });

  it('folds a million nested arrays without overflowing the stack', () => {
    const parsed = {
      tool_input: JSON.parse('['.repeat(1_000_000) + '"x"' + ']'.repeat(1_000_000)),
    };
    const safe = inspectablePayload(parsed);
    expect(depthOf(safe)).toBeLessThanOrEqual(MAX_PAYLOAD_DEPTH);
  });

  it('makes an object with its own toString or valueOf safe to coerce', () => {
    const parsed = JSON.parse(
      '{"tool_input":{"command":"rm -rf ~/","file_path":{"toString":1,"valueOf":"x","kept":"v"}}}'
    );
    const safe = inspectablePayload(parsed);
    const filePath = (safe.tool_input as { file_path: Record<string, unknown> }).file_path;
    expect(() => String(filePath)).not.toThrow();
    // Renamed, not dropped: the values are still inspected.
    expect(filePath).toEqual({ toString_: 1, valueOf_: 'x', kept: 'v' });
  });

  it('never lets a renamed key overwrite a key the payload already has', () => {
    const parsed = JSON.parse('{"tool_input":{"toString":"a","toString_":"b"}}');
    const input = inspectablePayload(parsed).tool_input as Record<string, unknown>;
    expect(Object.values(input).sort()).toEqual(['a', 'b']);
    expect(() => String(input)).not.toThrow();
  });

  it('keeps a __proto__ key as a key, not as the prototype', () => {
    const parsed = JSON.parse('{"tool_input":{"__proto__":{"polluted":"yes"},"command":"ls"}}');
    const input = inspectablePayload(parsed).tool_input as Record<string, unknown>;
    expect(Object.keys(input)).toContain('__proto__');
    expect((input as { polluted?: string }).polluted).toBeUndefined();
    expect(({} as { polluted?: string }).polluted).toBeUndefined();
  });

  it.each([null, 5, 'text', true, [1, 2]])('reads a payload that is %j as an empty one', (v) => {
    expect(inspectablePayload(v)).toEqual({});
  });
});

describe('extractToolName', () => {
  it.each([5, true, { a: 1 }, ['Bash'], null])('ignores a tool name that is %j', (name) => {
    expect(extractToolName({ tool_name: name as unknown as string })).toBe('');
  });

  it('falls through a non-string name to the next dialect', () => {
    expect(
      extractToolName({ tool_name: 7 as unknown as string, toolCall: { name: 'run_command' } })
    ).toBe('run_command');
  });
});

describe('inspectablePayload copies only what it must', () => {
  it('returns the very same object when nothing needs fixing', () => {
    const parsed = JSON.parse('{"tool_input":{"command":"ls","list":[1,{"a":"b"}]}}');
    expect(inspectablePayload(parsed)).toBe(parsed);
  });

  it('keeps untouched siblings as the original objects', () => {
    const parsed = JSON.parse('{"tool_input":{"toString":1},"tool_response":{"stdout":"ok"}}');
    const safe = inspectablePayload(parsed);
    expect(safe).not.toBe(parsed);
    expect(safe.tool_response).toBe(parsed.tool_response);
  });
});

describe('inspectableArgs takes what an SDK caller passes', () => {
  it('ends on a value that contains itself', () => {
    const req: Record<string, unknown> = { url: '/x', body: { token: 'abc' } };
    req.self = req;
    (req.body as Record<string, unknown>).parent = req;
    const safe = inspectableArgs([req]) as Array<Record<string, unknown>>;
    expect(safe[0].url).toBe('/x');
    expect(safe[0].self).toBe('[node9: circular reference]');
    expect((safe[0].body as Record<string, unknown>).token).toBe('abc');
  });

  it('ends on a cycle below the depth limit too', () => {
    const a: Record<string, unknown> = {};
    let node = a;
    for (let i = 0; i < 100; i++) {
      const next: Record<string, unknown> = {};
      node.next = next;
      node = next;
    }
    node.back = a;
    expect(() => inspectableArgs(a)).not.toThrow();
  });

  it('hands a Buffer, a Date, a Map and a class instance on unchanged', () => {
    class Point {
      constructor(public x: number) {}
    }
    const buf = Buffer.alloc(1_000_000, 1);
    const when = new Date(0);
    const map = new Map([['k', 'v']]);
    const point = new Point(3);
    const safe = inspectableArgs([buf, when, map, point]) as unknown[];
    expect(safe[0]).toBe(buf);
    expect(safe[1]).toBe(when);
    expect(safe[2]).toBe(map);
    expect(safe[3]).toBe(point);
  });

  it('walks a value shared many times once', () => {
    // 2^40 paths through 40 shared levels: without memo this never ends.
    let shared: unknown = { leaf: 'x' };
    for (let i = 0; i < 40; i++) shared = { a: shared, b: shared };
    const t = Date.now();
    inspectableArgs(shared);
    expect(Date.now() - t).toBeLessThan(1000);
  });
});
