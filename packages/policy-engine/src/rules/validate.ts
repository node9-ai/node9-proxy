// Validation for a full smart rule that crosses a trust boundary: a rule the
// SaaS stores and ships to every machine of a workspace (node9Firewall#550).
// Pure, no dependency: the backend and the proxy check the same thing.
//
// It is an allow-list normalizer. It copies the fields it knows into a fresh
// object and drops everything else, so a stored rule can never carry
// `source`, `pinned` or `builtin`: the server owns those.
//
// It is stricter than the proxy's config schema on purpose. A rule this
// rejects never behaves as written on a machine either: an invalid or unsafe
// regex compiles to null and the condition never matches, `notContains`
// without a value matches every call, and the `g` / `y` flags make a cached
// regex stateful, so the same rule can match one call and miss the next.
import type { SmartCondition, SmartRule } from '../types';
import { validateRegex } from '../utils/regex';

export const SMART_RULE_LIMITS = {
  conditions: 50,
  name: 200,
  tool: 500,
  server: 200,
  field: 200,
  value: 1000,
  text: 2000,
  recoveryCommand: 1000,
} as const;

/** State predicates a machine knows how to evaluate (see session-history). */
export const STATE_PREDICATES = ['no_test_passed_since_last_edit'] as const;

const OPS: ReadonlyArray<SmartCondition['op']> = [
  'matches',
  'notMatches',
  'contains',
  'notContains',
  'exists',
  'notExists',
  'matchesGlob',
  'notMatchesGlob',
];
const REGEX_OPS = new Set<SmartCondition['op']>(['matches', 'notMatches']);
const VALUE_OPS = new Set<SmartCondition['op']>([
  'matches',
  'notMatches',
  'contains',
  'notContains',
  'matchesGlob',
  'notMatchesGlob',
]);
// Stateless flags only: a `g` or `y` regex keeps lastIndex between test()
// calls, and getCompiledRegex caches one instance per pattern.
const FLAGS = /^[imsu]*$/;
const VERDICTS = ['allow', 'review', 'block'] as const;

export type SmartRuleValidation = { ok: true; rule: SmartRule } | { ok: false; problems: string[] };

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function validateSmartRule(input: unknown): SmartRuleValidation {
  const problems: string[] = [];
  if (!isRecord(input)) return { ok: false, problems: ['rule must be an object'] };

  // Optional text field: absent is fine, present must be a string within the cap.
  const text = (key: string, max: number, required = false): string | undefined => {
    const v = input[key];
    if (v === undefined) {
      if (required) problems.push(`${key} is required`);
      return undefined;
    }
    if (typeof v !== 'string') {
      problems.push(`${key} must be a string`);
      return undefined;
    }
    if (required && !v.trim()) {
      problems.push(`${key} must not be empty`);
      return undefined;
    }
    if (v.length > max) {
      problems.push(`${key} exceeds ${max} characters`);
      return undefined;
    }
    return v;
  };

  const name = text('name', SMART_RULE_LIMITS.name);
  const tool = text('tool', SMART_RULE_LIMITS.tool, true);
  const server = text('server', SMART_RULE_LIMITS.server);
  const notServer = text('notServer', SMART_RULE_LIMITS.server);
  if (server === '') problems.push('server must not be empty');
  if (notServer === '') problems.push('notServer must not be empty');
  const reason = text('reason', SMART_RULE_LIMITS.text);
  const description = text('description', SMART_RULE_LIMITS.text);
  const recoveryCommand = text('recoveryCommand', SMART_RULE_LIMITS.recoveryCommand);

  const verdict = input.verdict;
  if (!VERDICTS.includes(verdict as (typeof VERDICTS)[number])) {
    problems.push('verdict must be one of: allow, review, block');
  }

  const mode = input.conditionMode;
  if (mode !== undefined && mode !== 'all' && mode !== 'any') {
    problems.push('conditionMode must be all or any');
  }

  const conditions: SmartCondition[] = [];
  const rawConditions = input.conditions;
  // An empty list is a whole-tool rule: the engine matches every call to the
  // tool (evaluateSmartConditions), and 77 shipped action rules are written
  // that way. The proxy's config-file schema refuses it; cloud rules never go
  // through that schema.
  if (!Array.isArray(rawConditions)) {
    problems.push('conditions must be an array');
  } else if (rawConditions.length > SMART_RULE_LIMITS.conditions) {
    problems.push(`a rule may have at most ${SMART_RULE_LIMITS.conditions} conditions`);
  } else {
    rawConditions.forEach((c, i) => {
      const at = `condition ${i + 1}`;
      if (!isRecord(c)) {
        problems.push(`${at} must be an object`);
        return;
      }
      const { field, op, value, flags, reading } = c;
      let ok = true;
      if (typeof field !== 'string' || !field.trim()) {
        problems.push(`${at}: field is required`);
        ok = false;
      } else if (field.length > SMART_RULE_LIMITS.field) {
        problems.push(`${at}: field exceeds ${SMART_RULE_LIMITS.field} characters`);
        ok = false;
      }
      if (!OPS.includes(op as SmartCondition['op'])) {
        problems.push(`${at}: op must be one of: ${OPS.join(', ')}`);
        return;
      }
      const o = op as SmartCondition['op'];
      if (value !== undefined && typeof value !== 'string') {
        problems.push(`${at}: value must be a string`);
        ok = false;
      } else if (VALUE_OPS.has(o) && (typeof value !== 'string' || value === '')) {
        problems.push(`${at}: ${o} needs a value`);
        ok = false;
      } else if (typeof value === 'string' && value.length > SMART_RULE_LIMITS.value) {
        problems.push(`${at}: value exceeds ${SMART_RULE_LIMITS.value} characters`);
        ok = false;
      } else if (REGEX_OPS.has(o) && typeof value === 'string') {
        // The flags change what a set matches (`i`, `s`, `u`), so the check for
        // an ambiguous group needs them. Malformed flags are reported below.
        const problem = validateRegex(
          value,
          typeof flags === 'string' && FLAGS.test(flags) ? flags : ''
        );
        if (problem) {
          problems.push(`${at}: ${problem}`);
          ok = false;
        }
      }
      const flagsOk =
        flags === undefined ||
        (typeof flags === 'string' && FLAGS.test(flags) && new Set(flags).size === flags.length);
      if (!flagsOk) {
        problems.push(`${at}: flags may only use i, m, s, u, each once`);
        ok = false;
      } else if (ok && REGEX_OPS.has(o) && typeof value === 'string' && flags) {
        // validateRegex compiles without flags; a machine compiles WITH them
        // (getCompiledRegex), and `u` refuses escapes plain mode accepts
        // (`\-`, a lone `{`). A pattern that fails here would never match.
        try {
          new RegExp(value, flags);
        } catch (e) {
          problems.push(
            `${at}: the pattern does not compile with flags ${flags}: ${(e as Error).message}`
          );
          ok = false;
        }
      }
      if (reading !== undefined && reading !== 'access' && reading !== 'run') {
        problems.push(`${at}: reading may only be access or run`);
        ok = false;
      }
      if (!ok) return;
      conditions.push({
        field: field as string,
        op: o,
        ...(typeof value === 'string' ? { value } : {}),
        ...(typeof flags === 'string' ? { flags } : {}),
        ...(reading === 'access' || reading === 'run' ? { reading } : {}),
      });
    });
  }

  let dependsOnState: string[] | undefined;
  if (input.dependsOnState !== undefined) {
    if (
      !Array.isArray(input.dependsOnState) ||
      !input.dependsOnState.every((p) => typeof p === 'string')
    ) {
      problems.push('dependsOnState must be a list of strings');
    } else {
      // Unknown predicates are dropped, not fatal: the proxy schema does the same.
      dependsOnState = (input.dependsOnState as string[]).filter((p) =>
        (STATE_PREDICATES as readonly string[]).includes(p)
      );
    }
  }

  if (problems.length > 0) return { ok: false, problems };

  const rule: SmartRule = {
    ...(name !== undefined ? { name } : {}),
    tool: tool as string,
    ...(server !== undefined ? { server } : {}),
    ...(notServer !== undefined ? { notServer } : {}),
    conditions,
    ...(mode !== undefined ? { conditionMode: mode as 'all' | 'any' } : {}),
    verdict: verdict as SmartRule['verdict'],
    ...(reason !== undefined ? { reason } : {}),
    ...(description !== undefined ? { description } : {}),
    ...(dependsOnState !== undefined ? { dependsOnState } : {}),
    ...(recoveryCommand !== undefined ? { recoveryCommand } : {}),
  };
  return { ok: true, rule };
}
