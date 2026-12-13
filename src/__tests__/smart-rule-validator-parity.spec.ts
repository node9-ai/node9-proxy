// node9Firewall#550 step A: the SaaS stores full smart rules and checks them
// with the engine's validateSmartRule; a machine checks its config file with
// the proxy's SmartRuleSchema. Two validators for one rule shape can drift, so
// this pins them together:
//
//  1. Real inputs: every rule node9 ships (defaults, shields, action checks)
//     passes the engine validator unchanged, apart from the fields the server
//     owns. A rule a user copies from what we ship can always be imported.
//  2. Whatever the engine accepts, the proxy schema accepts, with the same
//     result, except a whole-tool rule (no conditions), which config files
//     cannot hold and cloud rules have always used.
//  3. What the proxy accepts and the engine refuses is listed here by name,
//     each one a rule that does not behave as written on a machine.
import { describe, it, expect } from 'vitest';
import {
  validateSmartRule,
  BUILTIN_SHIELDS,
  GENERAL_ACTION_RULES,
  type SmartRule,
} from '@node9/policy-engine';
import { SmartRuleSchema } from '../config-schema';
import { DEFAULT_CONFIG } from '../config';

function withoutServerFields(r: SmartRule): Record<string, unknown> {
  const rest = JSON.parse(JSON.stringify(r)) as Record<string, unknown>;
  delete rest.source;
  delete rest.pinned;
  delete rest.builtin;
  return rest;
}

const shipped: Array<[string, SmartRule]> = [
  ...DEFAULT_CONFIG.policy.smartRules.map((r) => [`default ${r.name}`, r] as [string, SmartRule]),
  ...Object.entries(BUILTIN_SHIELDS).flatMap(([shield, def]) =>
    def.smartRules.map((r) => [`shield ${shield} ${r.name}`, r] as [string, SmartRule])
  ),
  ...(GENERAL_ACTION_RULES as SmartRule[]).map(
    (r) => [`action ${r.name}`, r] as [string, SmartRule]
  ),
];

describe('validateSmartRule against the proxy schema', () => {
  it('covers a real number of shipped rules', () => {
    expect(shipped.length).toBeGreaterThan(50);
  });

  it.each(shipped)('accepts the shipped rule %s unchanged', (_label, rule) => {
    const r = validateSmartRule(rule);
    expect(r.ok ? [] : r.problems).toEqual([]);
    expect(r.ok && r.rule).toEqual(withoutServerFields(rule));
  });

  // The proxy schema refuses a rule with no conditions (a config file must
  // say what it matches); the engine and every cloud rule treat it as the
  // whole tool. Shipped whole-tool rules never go through that schema.
  const shippedWithConditions = shipped.filter(([, r]) => r.conditions.length > 0);

  it.each(shippedWithConditions)('the proxy schema reads %s as the engine does', (_label, rule) => {
    const engine = validateSmartRule(rule);
    const proxy = SmartRuleSchema.safeParse(rule);
    expect(proxy.success).toBe(true);
    expect(engine.ok && engine.rule).toEqual(proxy.success && proxy.data);
  });

  // Hand-written rules a user may have in config.json.
  const accepted: Array<[string, unknown]> = [
    [
      'multi-condition any',
      {
        name: 'r1',
        tool: 'bash',
        conditionMode: 'any',
        conditions: [
          { field: 'command', op: 'contains', value: 'terraform destroy' },
          { field: 'command', op: 'matches', value: 'kubectl\\s+delete', flags: 'i' },
        ],
        verdict: 'block',
        reason: 'infra',
      },
    ],
    [
      'negated ops and a server scope',
      {
        tool: '*',
        server: 'github',
        conditions: [
          { field: 'repo', op: 'notMatchesGlob', value: 'acme/*' },
          { field: 'branch', op: 'notExists' },
        ],
        verdict: 'review',
      },
    ],
    [
      'state predicates, known and unknown',
      {
        tool: 'bash',
        conditions: [{ field: 'command', op: 'matches', value: '^git push' }],
        verdict: 'block',
        dependsOnState: ['no_test_passed_since_last_edit', 'unknown_one'],
        recoveryCommand: 'npm test',
      },
    ],
  ];

  it.each(accepted)('both accept %s with the same result', (_label, input) => {
    const engine = validateSmartRule(input);
    const proxy = SmartRuleSchema.safeParse(input);
    expect(engine.ok ? [] : engine.problems).toEqual([]);
    expect(proxy.success).toBe(true);
    expect(engine.ok && engine.rule).toEqual(proxy.success && proxy.data);
  });

  const cond = (c: Record<string, unknown>) => ({
    tool: 'bash',
    conditions: [{ field: 'command', ...c }],
    verdict: 'allow',
  });
  // Accepted by the proxy schema, refused by the engine. Each never behaves as
  // written on a machine.
  const engineOnly: Array<[string, unknown, string]> = [
    [
      'an invalid regex (compiles to null, never matches)',
      cond({ op: 'matches', value: '(' }),
      'Invalid regex',
    ],
    [
      'a ReDoS regex (refused at compile, never matches)',
      cond({ op: 'matches', value: '(a+)+$' }),
      'ReDoS',
    ],
    ['matches without a value (never matches)', cond({ op: 'matches' }), 'needs a value'],
    [
      'notContains without a value (matches every call)',
      cond({ op: 'notContains' }),
      'needs a value',
    ],
    [
      'the g flag (stateful cached regex)',
      cond({ op: 'matches', value: 'x', flags: 'g' }),
      'flags may only use',
    ],
    [
      'an unknown flag (compiles to null)',
      cond({ op: 'matches', value: 'x', flags: 'z' }),
      'flags may only use',
    ],
    [
      'a repeated flag (compiles to null)',
      cond({ op: 'matches', value: 'x', flags: 'ii' }),
      'each once',
    ],
    [
      'a pattern the u flag refuses (compiles to null)',
      cond({ op: 'matches', value: 'a\\-b', flags: 'u' }),
      'does not compile',
    ],
    [
      'a blank tool (throws in the matcher)',
      { ...cond({ op: 'exists' }), tool: ' ' },
      'tool must not be empty',
    ],
  ];

  it('only the proxy schema refuses a whole-tool rule (no conditions)', () => {
    const rule = { tool: 'mcp__stripe__create_refund', conditions: [], verdict: 'review' };
    expect(SmartRuleSchema.safeParse(rule).success).toBe(false);
    expect(validateSmartRule(rule).ok).toBe(true);
  });

  it.each(engineOnly)('only the engine refuses %s', (_label, input, problem) => {
    expect(SmartRuleSchema.safeParse(input).success).toBe(true);
    const engine = validateSmartRule(input);
    expect(engine.ok).toBe(false);
    expect(engine.ok ? '' : engine.problems.join(' | ')).toContain(problem);
  });
});
