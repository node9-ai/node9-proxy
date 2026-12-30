// Smart-rule matcher. Pure functions: tool-name pattern matching, nested
// field lookup, and condition evaluation against args.
//
// Inputs come in as plain JS values; outputs are booleans. Hosts pass the
// SmartRule shape they already validated with zod — this layer doesn't
// re-validate, it only evaluates.

import pm from 'picomatch';
import type { SmartRule } from '../types';
import { normalizeCommandForPolicy } from '../shell';
import { getCompiledRegex } from '../utils/regex';
import { commandReadings, fileAccessView, remoteCommands, runView } from '../shell';

/**
 * Glob match a tool name against one pattern or a list, with case-insensitive
 * matching and a leading-`./` tolerance: `./bin/foo` matches `bin/foo` and
 * vice-versa so authoring is forgiving.
 */
export function matchesPattern(text: string, patterns: string[] | string): boolean {
  const p = Array.isArray(patterns) ? patterns : [patterns];
  if (p.length === 0) return false;
  const isMatch = pm(p, { nocase: true, dot: true });
  const target = text.toLowerCase();
  const directMatch = isMatch(target);
  if (directMatch) return true;
  const withoutDotSlash = text.replace(/^\.\//, '');
  return isMatch(withoutDotSlash) || isMatch(`./${withoutDotSlash}`);
}

/** `<server>` from a `mcp__<server>__<tool>` name: the hook's spelling. Same
 *  pattern as the gateway's extractMcpServer. */
export function mcpServerFromToolName(toolName: string): string | undefined {
  const match = toolName.match(/^mcp__([^_](?:[^_]|_(?!_))*?)__/i);
  return match?.[1];
}

/**
 * Whether a rule's server scope admits a call (node9Firewall#390). `server`
 * needs a label that matches; `notServer` refuses a label that matches and
 * admits a call with none.
 */
export function ruleServerMatches(
  rule: { server?: string; notServer?: string },
  serverLabel: string | undefined
): boolean {
  // A label is outside data: anything but a string is no label. `*` in a
  // glob does not cross `/`, so `@stripe/mcp` or `stripe/prod` is read with
  // the slashes as dashes.
  const label =
    typeof serverLabel === 'string'
      ? serverLabel.trim().replace(/[\\/]/g, '-') || undefined
      : undefined;
  if (rule.server) {
    if (!label || !matchesPattern(label, rule.server)) return false;
  }
  if (rule.notServer && label && matchesPattern(label, rule.notServer)) return false;
  return true;
}

/**
 * Path segments that would walk the prototype chain or read class internals.
 * Smart-rule field paths come from user-authored config and are evaluated
 * against attacker-controlled tool args, so we explicitly refuse to traverse
 * these — both to avoid prototype pollution reads and to make sure a smart
 * rule can never accidentally match against `Object.prototype`-inherited
 * properties like `toString`.
 */
const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Reads `obj.a.b.c` style nested keys. Returns null when any segment is
 * missing, the parent isn't an object, or the path attempts to walk the
 * prototype chain (`__proto__`, `constructor`, `prototype`).
 */
export function getNestedValue(obj: unknown, path: string): unknown {
  if (!obj || typeof obj !== 'object') return null;
  const segments = path.split('.');
  for (const seg of segments) {
    if (FORBIDDEN_PATH_SEGMENTS.has(seg)) return null;
  }
  return walkPath(obj, segments);
}

/**
 * A `*` segment over an array reads the rest of the path from each element
 * and joins the string and number results with newlines, so a `matches`
 * condition with the `m` flag tests each one (`files.*.path`, the files of a
 * push through an MCP tool; node9Firewall#415). Elsewhere `*` is a plain key.
 */
function walkPath(obj: unknown, segments: string[]): unknown {
  let cur: unknown = obj;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (seg === '*' && Array.isArray(cur)) {
      const rest = segments.slice(i + 1);
      const parts: string[] = [];
      for (const el of cur.slice(0, 256)) {
        const v = rest.length === 0 ? el : walkPath(el, rest);
        if (typeof v === 'string' || typeof v === 'number') parts.push(String(v));
      }
      return parts.length === 0 ? undefined : parts.join('\n');
    }
    if (cur === null || cur === undefined) return undefined;
    cur = (cur as Record<string, unknown>)[seg];
  }
  return cur;
}

/**
 * Evaluates a SmartRule's conditions against an args object.
 * Returns true if the rule matches under its conditionMode (default: 'all').
 *
 * The 'command' field gets normalizeCommandForPolicy applied so quoted
 * message text (commit messages, PR bodies) doesn't accidentally match.
 *
 * Fail-closed semantics: invalid regex patterns return false; missing fields
 * + notMatchesGlob return false (an attacker cannot satisfy an allow-rule
 * by omitting a field).
 */
export function evaluateSmartConditions(
  args: unknown,
  rule: SmartRule,
  opts: { localOnly?: boolean } = {}
): boolean {
  if (!rule.conditions || rule.conditions.length === 0) return true;
  if (evaluateConditionsOn(args, rule)) return true;
  if (opts.localOnly || !readsRemoteLines(rule)) return false;
  // Each line the command runs on another machine (`ssh HOST CMD`) is judged
  // as a command of its own: every condition of the rule is tested on that
  // line alone. A rule can so match a remote line, and no text of a remote
  // line can satisfy or defeat a condition for what runs on this machine.
  return remoteRuleArgs(args).some((unit) => evaluateConditionsOn(unit, rule));
}

/**
 * Does the rule read the lines a command runs on another machine? A path rule
 * (the jail's `access` reading) does not: a path on that line is a file of the
 * other machine. Neither does an allow rule a person or a pack wrote: `allow
 * docker ps` is about this machine's docker, and it ends the evaluation, so
 * matched through `ssh HOST 'docker ps'` it would also wave through what the
 * ssh command itself does here. The product's own waiver (a delete of `dist`)
 * reads the line like the review it waives; the policy decides what it waives.
 */
function readsRemoteLines(rule: SmartRule): boolean {
  if (rule.verdict === 'allow' && !rule.builtin) return false;
  const onCommand = (rule.conditions ?? []).filter((c) => c.field === 'command');
  return onCommand.length > 0 && !onCommand.some((c) => c.reading === 'access');
}

/**
 * The same call once per line the command runs on another machine, with that
 * line in place of the command. Empty for a call that runs nothing elsewhere.
 */
export function remoteRuleArgs(args: unknown): unknown[] {
  const raw = getNestedValue(args, 'command');
  if (typeof raw !== 'string' || typeof args !== 'object' || args === null) return [];
  return remoteCommands(raw).map((line) => ({ ...(args as object), command: line }));
}

/** The rule's conditions on one command: this machine's, or one remote line. */
function evaluateConditionsOn(args: unknown, rule: SmartRule): boolean {
  if (!rule.conditions || rule.conditions.length === 0) return true;
  const mode = rule.conditionMode ?? 'all';

  // Per-field memo across this rule's conditions. Multiple conditions on the
  // same `command` field would otherwise normalize/collapse the same value
  // repeatedly (and normalize itself ASTs the command). The string is
  // identical across conditions so the work is the same — cache it.
  const fieldCache = new Map<string, string | null>();
  const resolveField = (field: string): string | null => {
    // has() is load-bearing: a stored `null` (= field absent) must be
    // distinguishable from "not yet computed" so we don't re-normalize
    // on every condition. Don't drop the has() guard without rewriting
    // the cache to use a sentinel value.
    if (fieldCache.has(field)) return fieldCache.get(field) ?? null;
    const rawVal = getNestedValue(args, field);
    const rawStr = rawVal !== null && rawVal !== undefined ? String(rawVal) : null;
    // For command fields, strip quoted string arguments (commit messages,
    // inline scripts) so patterns match only actual shell commands, not their
    // text args. Normalize BEFORE collapsing whitespace so heredoc structure
    // (which requires newlines) is preserved for the AST parser.
    const stripped =
      field === 'command' && rawStr !== null ? normalizeCommandForPolicy(rawStr) : rawStr;
    // Then collapse whitespace so multi-space SQL doesn't bypass regex checks.
    const val = stripped !== null ? stripped.replace(/\s+/g, ' ').trim() : null;
    fieldCache.set(field, val);
    return val;
  };

  // Every reading of the field a regex must be tested against. Only `command`
  // has more than one (see commandReadings): `\` is an escape in POSIX and a
  // separator in cmd/PowerShell, and nothing here knows which shell will run.
  // Testing a single reading silently drops matches that exist in the text.
  const readingsCache = new Map<string, string[]>();
  const resolveFieldReadings = (field: string, reading?: 'access' | 'run'): string[] => {
    // A file-access rule (the jail, fw#385) reads the command without its
    // interpreter line and with each program cut to its name, and with the
    // code body of a stdin interpreter kept (node9Firewall#414: a path in
    // `python3 - <<'PY'` is a file the program opens); every other rule reads
    // the whole text. Only `command` has the access view.
    const access = reading === 'access' && field === 'command';
    // A rule about what runs (`reading: 'run'`, node9Firewall#536) reads the
    // command without the text a text-only program prints, searches for or
    // stores (runView). Where that view drops nothing, it is the whole text.
    const run = reading === 'run' && field === 'command';
    const key = access ? `${field}\u0000access` : run ? `${field}\u0000run` : field;
    const cached = readingsCache.get(key);
    if (cached) return cached;
    const primary = resolveField(field);
    if (primary === null) {
      readingsCache.set(key, []);
      return [];
    }
    let out = [primary];
    if (field === 'command') {
      const raw = getNestedValue(args, field);
      if (typeof raw === 'string') {
        const text = access ? fileAccessView(raw) : run ? runView(raw) : raw;
        const collapsed = commandReadings(text, { codeBodies: access }).map((r) =>
          r.replace(/\s+/g, ' ').trim()
        );
        // `primary` is the whole text: a view that dropped part of it leaves it out.
        const viewOnly = access || (run && text !== raw);
        out = viewOnly ? [...new Set(collapsed)] : [...new Set([primary, ...collapsed])];
      }
    }
    readingsCache.set(key, out);
    return out;
  };

  const results = rule.conditions.map((cond) => {
    const val = resolveField(cond.field);

    switch (cond.op) {
      case 'exists':
        return val !== null && val !== '';
      case 'notExists':
        return val === null || val === '';
      case 'contains':
        return val !== null && cond.value ? val.includes(cond.value) : false;
      case 'notContains':
        return val !== null && cond.value ? !val.includes(cond.value) : true;
      case 'matches': {
        if (val === null || !cond.value) return false;
        const reM = getCompiledRegex(cond.value, cond.flags ?? '');
        if (!reM) return false; // invalid/dangerous pattern → fail closed
        // ANY reading matching is a match — strictest wins, never first-wins.
        return resolveFieldReadings(cond.field, cond.reading).some((v) => reM.test(v));
      }
      case 'notMatches': {
        if (!cond.value) return false; // no pattern → fail closed
        if (val === null) return true; // field absent → condition passes (preserve original)
        const reN = getCompiledRegex(cond.value, cond.flags ?? '');
        if (!reN) return false; // invalid/dangerous pattern → fail closed
        // Mirror of `matches`: this condition holds only when NO reading
        // matches, so an allow-rule cannot be satisfied by the reading that
        // happens to miss.
        return !resolveFieldReadings(cond.field, cond.reading).some((v) => reN.test(v));
      }
      case 'matchesGlob':
        return val !== null && cond.value ? pm.isMatch(val, cond.value) : false;
      case 'notMatchesGlob':
        // Both absent field AND missing pattern → fail closed.
        // For a security tool, fail-closed is the safer default: an attacker
        // omitting a field must not satisfy a notMatchesGlob allow rule.
        // Rule authors who need "pass when field absent" should add an explicit
        // 'notExists' condition paired with 'notMatchesGlob'.
        return val !== null && cond.value ? !pm.isMatch(val, cond.value) : false;
      default:
        return false;
    }
  });

  return mode === 'any' ? results.some((r) => r) : results.every((r) => r);
}
