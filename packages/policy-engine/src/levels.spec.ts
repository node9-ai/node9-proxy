// The five protection levels (node9Firewall#385 item 5). The table is
// agreed with the founder; these tests pin its rules, not its every cell.

import { describe, it, expect } from 'vitest';
import {
  LEVELS,
  levelOf,
  levelCheckValue,
  reviewsEveryAgentFileWrite,
  holdsEveryMemoryWrite,
  levelChecks,
  levelPackageSignals,
  isRecordOnly,
  reviewsEveryInline,
  isBlockAll,
  isModeValue,
  boostsHandoffAfterExposure,
} from './levels';
import { CHECK_BY_ID, resolveCheck, resolveCheckMap, CHECKS } from './catalog';
import { configurableValues, checksFromLegacyPolicy } from './catalog-knobs';

describe('levelOf', () => {
  it('reads observe as audit and unset or unknown as standard', () => {
    expect(levelOf('observe')).toBe('audit');
    expect(levelOf('audit')).toBe('audit');
    expect(levelOf(undefined)).toBe('standard');
    expect(levelOf('paranoid')).toBe('standard');
    for (const l of LEVELS) expect(levelOf(l)).toBe(l);
  });

  it('accepts the five levels and observe as mode values, nothing else', () => {
    for (const v of ['observe', 'audit', 'soft', 'standard', 'strict', 'block-all'])
      expect(isModeValue(v)).toBe(true);
    expect(isModeValue('paranoid')).toBe(false);
    expect(isModeValue(undefined)).toBe(false);
  });

  it('names the three behaviours of a level', () => {
    expect(isRecordOnly('observe')).toBe(true);
    expect(isRecordOnly('audit')).toBe(true);
    expect(isRecordOnly('soft')).toBe(false);
    expect(reviewsEveryInline('strict')).toBe(true);
    expect(reviewsEveryInline('block-all')).toBe(true);
    expect(reviewsEveryInline('standard')).toBe(false);
    expect(isBlockAll('block-all')).toBe(true);
    expect(isBlockAll('strict')).toBe(false);
  });
});

describe('the level table', () => {
  it('never gives a check a value the check does not allow', () => {
    for (const level of LEVELS) {
      for (const [id, v] of Object.entries(levelChecks(level))) {
        // The catch-all is the one row only a level sets.
        if (id === 'commands.unknown') continue;
        expect(CHECK_BY_ID.has(id), `${level}: ${id} is not in the catalog`).toBe(true);
        expect(configurableValues(id), `${level}: ${id} = ${v}`).toContain(v);
      }
    }
  });

  it('Standard and Audit change nothing: every check keeps its catalog default', () => {
    expect(levelChecks('standard')).toEqual({});
    expect(levelChecks('audit')).toEqual({});
    expect(levelPackageSignals('standard')).toBeUndefined();
  });

  it('Block all is Strict plus the catch-all and a blocked suspect binary', () => {
    expect(levelChecks('block-all')).toEqual({
      ...levelChecks('strict'),
      'commands.unknown': 'review',
      'commands.temp-binary': 'block',
    });
  });

  it('a level never touches an app protection; of the action checks, Strict raises money and Soft lowers outside projects', () => {
    for (const level of LEVELS) {
      for (const id of Object.keys(levelChecks(level))) {
        expect(id.startsWith('packs.')).toBe(false);
        if (id.startsWith('actions.'))
          expect(['actions.money', 'actions.outside-project']).toContain(id);
      }
    }
  });

  it('money: recorded at Audit, Soft and Standard, asked at Strict and Block all', () => {
    // Founder decision 2026-10-25 (bench "option A").
    for (const level of ['audit', 'soft', 'standard'])
      expect(resolveCheck({ mode: level }, 'actions.money')!.value, level).toBe('log');
    for (const level of ['strict', 'block-all'])
      expect(resolveCheck({ mode: level }, 'actions.money')!.value, level).toBe('review');
    // A user who asked to be consulted is asked at every level.
    for (const level of LEVELS)
      expect(
        resolveCheck({ mode: level, checks: { 'actions.money': 'review' } }, 'actions.money')!
          .value,
        level
      ).toBe('review');
    // Access and publishing were not part of the decision: still review.
    expect(resolveCheck({ mode: 'standard' }, 'actions.access')!.value).toBe('review');
    expect(resolveCheck({ mode: 'standard' }, 'actions.publish')!.value).toBe('review');
  });

  it('a pull request in an outside project: asked from Standard up, recorded at Soft', () => {
    // Founder decision 2026-12-21. Audit stops nothing: it records the question.
    const value = (config: Parameters<typeof resolveCheck>[0]) =>
      resolveCheck(config, 'actions.outside-project')!.value;
    expect(value({ mode: 'soft' })).toBe('log');
    for (const level of ['audit', 'standard', 'strict', 'block-all'])
      expect(value({ mode: level }), level).toBe('review');
    // What the user chose wins at every level.
    for (const level of LEVELS)
      for (const own of ['off', 'log', 'review', 'block'] as const)
        expect(value({ mode: level, checks: { 'actions.outside-project': own } })).toBe(own);
  });

  it('files made public on GitHub: a question at every level that asks', () => {
    // Founder decision 2026-12-21: asks from its first release.
    for (const level of LEVELS)
      expect(resolveCheck({ mode: level }, 'actions.publish-github')!.value, level).toBe('review');
  });

  it('what Soft blocks is the same at every level: Soft lowers no block', () => {
    for (const id of Object.keys(levelChecks('soft'))) {
      expect(CHECK_BY_ID.get(id)!.defaultValue, id).not.toBe('block');
    }
  });

  it('Strict only raises: no check is weaker than at Standard', () => {
    const rank = { off: 0, log: 1, review: 2, block: 3 } as const;
    for (const [id, v] of Object.entries(levelChecks('strict'))) {
      expect(rank[v], id).toBeGreaterThan(rank[CHECK_BY_ID.get(id)!.defaultValue]);
    }
  });

  it('Soft turns the package registry signals off; the others keep them', () => {
    expect(levelPackageSignals('soft')).toEqual({
      newPackage: 'off',
      installScript: 'off',
      lookalike: 'off',
      establishedAge: 'off',
    });
    // Strict asks about a young release of an established package (wave 3).
    expect(levelPackageSignals('strict')).toEqual({ establishedAge: 'review' });
    expect(levelPackageSignals('block-all')).toEqual({ establishedAge: 'review' });
  });

  it('spot values from the agreed table', () => {
    expect(levelCheckValue('soft', 'commands.rm')).toBe('log');
    expect(levelCheckValue('soft', 'behavior.untrusted-content')).toBe('log');
    expect(levelCheckValue('strict', 'commands.sql-ddl')).toBe('block');
    expect(levelCheckValue('strict', 'commands.rm')).toBeUndefined(); // stays review
    expect(levelCheckValue('strict', 'commands.node9-disarm')).toBe('block');
    // node9Firewall#413 part 2: Soft log, Standard review (catalog), Strict block.
    expect(levelCheckValue('soft', 'commands.git-hooks-bypass')).toBe('log');
    expect(levelCheckValue('standard', 'commands.git-hooks-bypass')).toBeUndefined();
    expect(levelCheckValue('strict', 'commands.git-hooks-bypass')).toBe('block');
    expect(levelCheckValue('block-all', 'commands.git-hooks-bypass')).toBe('block');
    // A git hook written: Soft records, every other level asks (no block).
    expect(levelCheckValue('soft', 'files.git-hooks')).toBe('log');
    expect(levelCheckValue('standard', 'files.git-hooks')).toBeUndefined();
    expect(levelCheckValue('strict', 'files.git-hooks')).toBeUndefined();
    expect(levelCheckValue('block-all', 'files.git-hooks')).toBeUndefined();
    // Part 4: Soft logs every write; Standard keeps the catalog's review (the
    // evaluator asks only on a signalled write); Strict asks on every write.
    expect(levelCheckValue('soft', 'files.agent-instructions')).toBe('log');
    expect(levelCheckValue('standard', 'files.agent-instructions')).toBeUndefined();
    expect(reviewsEveryAgentFileWrite('standard')).toBe(false);
    expect(reviewsEveryAgentFileWrite('strict')).toBe(true);
    expect(reviewsEveryAgentFileWrite('block-all')).toBe(true);
    // node9Firewall#536: after outside content Strict and Block all hold every
    // memory write; Standard judges what the write carries.
    expect(holdsEveryMemoryWrite('standard')).toBe(false);
    expect(holdsEveryMemoryWrite('strict')).toBe(true);
    expect(holdsEveryMemoryWrite('block-all')).toBe(true);
    // Part 3 is a preference: off at every level (catalog default), never set by one.
    for (const level of ['audit', 'soft', 'standard', 'strict', 'block-all'])
      expect(levelCheckValue(level, 'commands.git-stage-all')).toBeUndefined();
    // node9Firewall#415: Soft log, Standard review (catalog), Strict block; the
    // reverse shell blocks at every level (catalog default, no level row).
    for (const id of ['data.env-exfil', 'loading.unknown-registry']) {
      expect(levelCheckValue('soft', id)).toBe('log');
      expect(levelCheckValue('standard', id)).toBeUndefined();
      expect(levelCheckValue('strict', id)).toBe('block');
      expect(levelCheckValue('block-all', id)).toBe('block');
    }
    for (const level of ['soft', 'standard', 'strict', 'block-all']) {
      expect(levelCheckValue(level, 'commands.reverse-shell')).toBeUndefined();
    }
    expect(levelCheckValue('strict', 'network.unknown-host')).toBe('review');
    // fw#470 1b.4: the brief to a subagent is recorded from Standard (the
    // catalog default, the plain two-sign rule) and asked about at Strict,
    // where a session that read outside content needs one sign.
    expect(CHECK_BY_ID.get('behavior.agent-handoff')!.defaultValue).toBe('log');
    expect(levelCheckValue('standard', 'behavior.agent-handoff')).toBeUndefined();
    expect(levelCheckValue('strict', 'behavior.agent-handoff')).toBe('review');
    expect(levelCheckValue('block-all', 'behavior.agent-handoff')).toBe('review');
    for (const level of ['audit', 'soft', 'standard'])
      expect(boostsHandoffAfterExposure(level)).toBe(false);
    expect(boostsHandoffAfterExposure('strict')).toBe(true);
    expect(boostsHandoffAfterExposure('block-all')).toBe(true);
    expect(levelCheckValue('strict', 'network.internal-addresses')).toBe('block');
    // Fixed checks keep today's value at every level.
    for (const level of LEVELS) {
      for (const id of [
        'files.jail',
        'data.credential-files-other',
        'behavior.session-taint',
        'commands.unanalysable',
        'data.output-secrets',
      ]) {
        expect(levelCheckValue(level, id), `${level}: ${id}`).toBeUndefined();
      }
    }
  });
});

describe('resolveCheck under a level', () => {
  it('a check nobody stated takes the level value, with source default', () => {
    expect(resolveCheck({ mode: 'soft' }, 'commands.rm')).toEqual({
      id: 'commands.rm',
      value: 'log',
      source: 'default',
    });
    expect(resolveCheck({ mode: 'strict' }, 'files.system-dirs')).toEqual({
      id: 'files.system-dirs',
      value: 'block',
      source: 'default',
    });
  });

  it('an explicit entry wins over the level', () => {
    expect(
      resolveCheck({ mode: 'soft', checks: { 'commands.rm': 'review' } }, 'commands.rm')
    ).toMatchObject({ value: 'review', source: 'configured' });
  });

  it('a stated knob wins over the level', () => {
    expect(
      resolveCheck({ mode: 'soft', commandChecks: { rmAdvisory: 'block' } }, 'commands.rm')
    ).toMatchObject({ value: 'block', source: 'configured' });
  });

  it('a knob the level wrote reads as the default of that level', () => {
    // getConfig writes egress.enabled/mode for Strict; the source stays default.
    expect(
      resolveCheck(
        { mode: 'strict', egress: { enabled: true, mode: 'review' } },
        'network.unknown-host'
      )
    ).toMatchObject({ value: 'review', source: 'default' });
  });

  it('a locked check stays locked at Soft', () => {
    expect(resolveCheck({ mode: 'soft' }, 'commands.rm-home')).toMatchObject({
      value: 'block',
      source: 'locked',
    });
  });

  it('Standard resolves exactly as with no mode', () => {
    expect(resolveCheckMap({ mode: 'standard' })).toEqual(resolveCheckMap({}));
  });

  it('only Block all turns the catch-all on', () => {
    expect(resolveCheck({ mode: 'block-all' }, 'commands.unknown')!.value).toBe('review');
    expect(resolveCheck({ mode: 'strict' }, 'commands.unknown')!.value).toBe('off');
    expect(checksFromLegacyPolicy({}, 'block-all')['commands.unknown']).toBe('review');
    expect(checksFromLegacyPolicy({}, 'strict')['commands.unknown']).toBeUndefined();
  });

  it('Block all blocks a suspect binary unless a person stated the check', () => {
    expect(resolveCheck({ mode: 'block-all' }, 'commands.temp-binary')).toMatchObject({
      value: 'block',
      source: 'default',
    });
    expect(
      resolveCheck(
        { mode: 'block-all', checks: { 'commands.temp-binary': 'review' } },
        'commands.temp-binary'
      )!.value
    ).toBe('review');
  });

  it('every catalog check resolves at every level', () => {
    for (const level of LEVELS) {
      const map = resolveCheckMap({ mode: level });
      expect(Object.keys(map)).toHaveLength(CHECKS.length);
    }
  });
});

// A project's node9.config.json may raise the level and never lower it
// (node9Firewall#445 item 2). That rule compares levels by their place in
// LEVELS, which is only sound while a higher level never gives a check a
// weaker value than a lower one does.
describe('a higher level never weakens a check', () => {
  const RANK = { off: 0, log: 1, review: 2, block: 3 } as const;
  const enforcing = LEVELS.filter((l) => l !== 'audit');

  it('holds for every check in the catalog, from Soft up to Block all', () => {
    const maps = enforcing.map((level) => resolveCheckMap({ mode: level }));
    const weakened: string[] = [];
    for (const id of Object.keys(maps[0])) {
      for (let i = 1; i < maps.length; i++) {
        if (RANK[maps[i][id]] < RANK[maps[i - 1][id]])
          weakened.push(
            `${id}: ${enforcing[i - 1]}=${maps[i - 1][id]} ${enforcing[i]}=${maps[i][id]}`
          );
      }
    }
    expect(weakened).toEqual([]);
  });

  it('the level switches only ever add at Strict and Block all', () => {
    for (const on of [reviewsEveryInline, reviewsEveryAgentFileWrite, boostsHandoffAfterExposure]) {
      expect(on('standard')).toBe(false);
      expect(on('strict')).toBe(true);
      expect(on('block-all')).toBe(true);
    }
  });
});
