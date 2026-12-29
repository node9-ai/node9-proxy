import { describe, it, expect } from 'vitest';
import { validateSmartRule, SMART_RULE_LIMITS } from './validate';

const base = {
  name: 'block-deploy',
  tool: 'bash',
  conditions: [{ field: 'command', op: 'matches', value: 'deploy\\s+prod' }],
  verdict: 'block',
};

function problems(input: unknown): string[] {
  const r = validateSmartRule(input);
  return r.ok ? [] : r.problems;
}

describe('validateSmartRule', () => {
  it('keeps the run reading of a condition', () => {
    const rule = {
      name: 'review-admin',
      tool: 'bash',
      conditions: [{ field: 'command', op: 'matches', value: '\\bdoas\\s', reading: 'run' }],
      verdict: 'review',
    };
    const result = validateSmartRule(rule);
    expect(result.ok && result.rule.conditions?.[0].reading).toBe('run');
  });

  it('accepts a full rule and returns every known field', () => {
    const full = {
      name: 'allow-stripe-read',
      tool: 'mcp__*__*',
      server: 'stripe*',
      notServer: 'stripe-prod',
      conditions: [
        { field: 'command', op: 'matches', value: '^ls', flags: 'i', reading: 'access' },
        { field: 'path', op: 'notMatchesGlob', value: '**/.env' },
        { field: 'url', op: 'exists' },
        { field: 'body', op: 'notContains', value: 'secret' },
      ],
      conditionMode: 'any',
      verdict: 'allow',
      reason: 'read only',
      description: 'Reads are fine',
      dependsOnState: ['no_test_passed_since_last_edit'],
      recoveryCommand: 'npm test',
    };
    const r = validateSmartRule(full);
    expect(r).toEqual({ ok: true, rule: full });
  });

  it('returns a fresh object, never the input', () => {
    const r = validateSmartRule(base);
    expect(r.ok && r.rule).not.toBe(base);
    expect(r.ok && r.rule.conditions[0]).not.toBe(base.conditions[0]);
  });

  it('drops fields the server owns and keys it does not know', () => {
    const r = validateSmartRule({
      ...base,
      source: 'SHIELD:aws',
      pinned: true,
      builtin: true,
      __proto__: { verdict: 'allow' },
      extra: 1,
      conditions: [{ ...base.conditions[0], junk: true }],
    });
    expect(r).toEqual({ ok: true, rule: base });
  });

  it('drops unknown state predicates and keeps known ones', () => {
    const r = validateSmartRule({
      ...base,
      dependsOnState: ['no_test_passed_since_last_edit', 'made_up'],
    });
    expect(r.ok && r.rule.dependsOnState).toEqual(['no_test_passed_since_last_edit']);
  });

  it.each([
    ['not an object', null, 'rule must be an object'],
    ['an array', [base], 'rule must be an object'],
    ['no tool', { ...base, tool: undefined }, 'tool is required'],
    ['a blank tool', { ...base, tool: '   ' }, 'tool must not be empty'],
    ['a bad verdict', { ...base, verdict: 'deny' }, 'verdict must be one of'],
    ['a bad mode', { ...base, conditionMode: 'none' }, 'conditionMode must be all or any'],
    ['no conditions list', { ...base, conditions: undefined }, 'conditions must be an array'],
    [
      'too many conditions',
      { ...base, conditions: Array(SMART_RULE_LIMITS.conditions + 1).fill(base.conditions[0]) },
      'at most',
    ],
    ['an empty server', { ...base, server: '' }, 'server must not be empty'],
    [
      'an unknown op',
      { ...base, conditions: [{ field: 'command', op: 'equals', value: 'x' }] },
      'op must be one of',
    ],
    ['an empty field', { ...base, conditions: [{ field: '', op: 'exists' }] }, 'field is required'],
    [
      'an invalid regex',
      { ...base, conditions: [{ field: 'command', op: 'matches', value: '(' }] },
      'Invalid regex syntax',
    ],
    [
      'a ReDoS regex',
      { ...base, conditions: [{ field: 'command', op: 'matches', value: '(a+)+$' }] },
      'ReDoS',
    ],
    [
      'a too long regex',
      { ...base, conditions: [{ field: 'command', op: 'notMatches', value: 'a'.repeat(300) }] },
      'max length',
    ],
    [
      'matches without a value',
      { ...base, conditions: [{ field: 'command', op: 'matches' }] },
      'matches needs a value',
    ],
    [
      'notContains without a value',
      { ...base, conditions: [{ field: 'command', op: 'notContains' }] },
      'notContains needs a value',
    ],
    [
      'a glob without a value',
      { ...base, conditions: [{ field: 'path', op: 'matchesGlob', value: '' }] },
      'matchesGlob needs a value',
    ],
    [
      'a number value',
      { ...base, conditions: [{ field: 'command', op: 'contains', value: 5 }] },
      'value must be a string',
    ],
    [
      'the g flag',
      { ...base, conditions: [{ ...base.conditions[0], flags: 'gi' }] },
      'flags may only use',
    ],
    [
      'the y flag',
      { ...base, conditions: [{ ...base.conditions[0], flags: 'y' }] },
      'flags may only use',
    ],
    [
      'a repeated flag',
      { ...base, conditions: [{ ...base.conditions[0], flags: 'ii' }] },
      'each once',
    ],
    [
      'a pattern the u flag cannot compile',
      { ...base, conditions: [{ field: 'command', op: 'matches', value: 'a\\-b', flags: 'u' }] },
      'does not compile with flags u',
    ],
    [
      'an unknown reading',
      { ...base, conditions: [{ ...base.conditions[0], reading: 'raw' }] },
      'reading may only be access or run',
    ],
    ['a long name', { ...base, name: 'n'.repeat(SMART_RULE_LIMITS.name + 1) }, 'name exceeds'],
    ['a non-string reason', { ...base, reason: 7 }, 'reason must be a string'],
    [
      'a non-list dependsOnState',
      { ...base, dependsOnState: 'x' },
      'dependsOnState must be a list',
    ],
  ])('rejects %s', (_label, input, expected) => {
    const found = problems(input);
    expect(found.length).toBeGreaterThan(0);
    expect(found.join(' | ')).toContain(expected);
  });

  it('reports every problem, not only the first', () => {
    expect(problems({ tool: '', verdict: 'x', conditions: 'x' }).length).toBe(3);
  });

  it('accepts what a machine compiles: the pattern with its flags', () => {
    const r = validateSmartRule({
      ...base,
      conditions: [{ field: 'command', op: 'matches', value: 'a-b', flags: 'iu' }],
    });
    expect(r.ok).toBe(true);
  });

  it('accepts a whole-tool rule (no conditions), as the engine runs it', () => {
    const r = validateSmartRule({ ...base, conditions: [] });
    expect(r).toEqual({ ok: true, rule: { ...base, conditions: [] } });
  });

  it('keeps a value on exists, which the engine ignores', () => {
    const r = validateSmartRule({
      ...base,
      conditions: [{ field: 'url', op: 'exists', value: '' }],
    });
    expect(r.ok).toBe(true);
  });
});
