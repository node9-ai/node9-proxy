// src/mcp-definition-diff.ts
// What changed between the approved definition of an MCP tool and the one
// the server serves now (node9Firewall#598, phase 4): the kinds of change in
// plain words, and the values that differ, for `node9 mcp pin review`.
// Computed on the machine; the kinds carry no text of the definition.

import { canonicalJson } from './mcp-pin';

export type ChangeKind =
  | 'description changed'
  | 'digits only'
  | 'parameter added'
  | 'parameter removed'
  | 'required made optional'
  | 'optional made required'
  | 'type changed'
  | 'allowed values widened'
  | 'allowed values narrowed'
  | 'parameter description changed'
  | 'safety hint flipped'
  | 'output changed'
  | 'other schema change'
  | 'other change';

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const own = (o: Obj, k: string): unknown =>
  Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined;
const same = (a: unknown, b: unknown): boolean => canonicalJson(a) === canonicalJson(b);
const noDigits = (v: unknown): string => canonicalJson(v).replace(/\d+/g, '0');

const HINTS = ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint'];

/** The kinds of change in one tool's text: digits only, or more. */
function textKind(before: unknown, after: unknown, more: ChangeKind): ChangeKind {
  return typeof before === 'string' &&
    typeof after === 'string' &&
    noDigits(before) === noDigits(after)
    ? 'digits only'
    : more;
}

function schemaKinds(before: unknown, after: unknown, kinds: Set<ChangeKind>): void {
  if (same(before, after)) return;
  if (!isObj(before) || !isObj(after)) {
    kinds.add('other schema change');
    return;
  }
  const propsA = isObj(own(before, 'properties')) ? (own(before, 'properties') as Obj) : {};
  const propsB = isObj(own(after, 'properties')) ? (own(after, 'properties') as Obj) : {};
  const list = (v: unknown): string[] =>
    Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  const reqA = new Set(list(own(before, 'required')));
  const reqB = new Set(list(own(after, 'required')));
  for (const name of Object.keys(propsB))
    if (own(propsA, name) === undefined) kinds.add('parameter added');
  for (const name of Object.keys(propsA)) {
    const a = own(propsA, name);
    const b = own(propsB, name);
    if (b === undefined) {
      kinds.add('parameter removed');
      continue;
    }
    if (reqA.has(name) && !reqB.has(name)) kinds.add('required made optional');
    if (!reqA.has(name) && reqB.has(name)) kinds.add('optional made required');
    if (same(a, b)) continue;
    if (!isObj(a) || !isObj(b)) {
      kinds.add('other schema change');
      continue;
    }
    const seen = new Set<string>();
    for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
      if (same(own(a, key), own(b, key))) continue;
      seen.add(key);
      if (key === 'type') kinds.add('type changed');
      else if (key === 'description')
        kinds.add(textKind(own(a, key), own(b, key), 'parameter description changed'));
      else if (key === 'enum') {
        const was = Array.isArray(own(a, key))
          ? (own(a, key) as unknown[]).map(canonicalJson)
          : null;
        const now = Array.isArray(own(b, key))
          ? (own(b, key) as unknown[]).map(canonicalJson)
          : null;
        // No list of allowed values is the widest list there is.
        const widened = now === null || (was !== null && now.some((v) => !was.includes(v)));
        const narrowed = was === null || (now !== null && was.some((v) => !now.includes(v)));
        if (widened) kinds.add('allowed values widened');
        if (narrowed && !widened) kinds.add('allowed values narrowed');
      } else kinds.add('other schema change');
    }
  }
  // Anything of the schema outside the parameters and the required list.
  for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (key === 'properties' || key === 'required') continue;
    if (!same(own(before, key), own(after, key))) kinds.add('other schema change');
  }
}

/**
 * The kinds of change between two definitions of one tool name. Each side is
 * the list the server served under that name (nearly always one tool).
 * Empty when there is nothing to compare with.
 */
export function changeKinds(before: unknown[] | null, after: unknown[] | null): ChangeKind[] {
  if (!before || !after) return [];
  const kinds = new Set<ChangeKind>();
  if (before.length !== 1 || after.length !== 1 || !isObj(before[0]) || !isObj(after[0])) {
    if (!same(before, after)) kinds.add('other change');
    return [...kinds];
  }
  const a = before[0];
  const b = after[0];
  for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
    const x = own(a, key);
    const y = own(b, key);
    if (same(x, y)) continue;
    if (key === 'description') kinds.add(textKind(x, y, 'description changed'));
    else if (key === 'inputSchema') schemaKinds(x, y, kinds);
    else if (key === 'outputSchema') kinds.add('output changed');
    else if (key === 'annotations') {
      const hx = isObj(x) ? x : {};
      const hy = isObj(y) ? y : {};
      if (HINTS.some((h) => own(hx, h) !== own(hy, h))) kinds.add('safety hint flipped');
      const rest = (o: Obj) =>
        Object.fromEntries(Object.entries(o).filter(([k]) => !HINTS.includes(k)));
      if (!same(rest(hx), rest(hy))) kinds.add('other change');
    } else kinds.add('other change');
  }
  return [...kinds];
}

export interface ValueChange {
  /** Where in the definition, e.g. `inputSchema.properties.path.type`. */
  path: string;
  /** The value on each side; undefined when that side has none. */
  before?: unknown;
  after?: unknown;
}

const MAX_DIFF_DEPTH = 12;

function walk(path: string, a: unknown, b: unknown, depth: number, out: ValueChange[]): void {
  if (same(a, b)) return;
  if (isObj(a) && isObj(b) && depth < MAX_DIFF_DEPTH) {
    for (const key of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort())
      walk(path ? `${path}.${key}` : key, own(a, key), own(b, key), depth + 1, out);
    return;
  }
  out.push({ path: path || '(definition)', before: a, after: b });
}

/** The values that differ, by their place in the definition. All of them: who
 *  prints a part says how many are left. A stored definition is bounded. */
export function valueChanges(before: unknown[] | null, after: unknown[] | null): ValueChange[] {
  const out: ValueChange[] = [];
  const one = (list: unknown[] | null): unknown =>
    list === null ? undefined : list.length === 1 ? list[0] : list;
  walk('', one(before), one(after), 0, out);
  return out;
}

// Control characters, and the characters a terminal does not show or that
// reorder what it shows (bidi controls, zero-width, tags, variation selectors).
// eslint-disable-next-line no-control-regex
const HIDDEN =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufe00-\ufe0f\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]|[\u{e0100}-\u{e01ef}]/gu;

/** Text of a definition, safe to print: every hidden or control character is
 *  shown as `\u{hex}`, and a long text is cut with a note of what was cut. */
export function showText(text: string, max = 600): string {
  const cut = text.length > max ? text.slice(0, max) : text;
  const shown = cut.replace(HIDDEN, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
  return text.length > max ? `${shown} ... (${text.length - max} more characters)` : shown;
}

/** A value of a definition, safe to print: a text in quotes, anything else as
 *  JSON. */
export function showValue(value: unknown, max = 600): string {
  return typeof value === 'string'
    ? `"${showText(value, max)}"`
    : showText(canonicalJson(value), max);
}
