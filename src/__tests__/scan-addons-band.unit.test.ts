// The "Installed add-ons" band of `node9 scan`: what is installed, what the
// add-on checks found, and what nobody checked. Counts only: the list is
// `node9 posture`. Pure, synthetic input.
import { describe, it, expect } from 'vitest';
import type { AddonFinding, AddonStanding } from '../addons/standing-report';
import { addonsBand, addonsBandLines } from '../cli/render/addons-band';

function standing(over: {
  counts?: Partial<AddonStanding['counts']>;
  findings?: AddonFinding[];
  skillText?: AddonStanding['skillText'];
  notChecked?: Partial<AddonStanding['notChecked']>;
}): AddonStanding {
  return {
    counts: { mcp: 0, skills: 0, plugins: 0, ...over.counts },
    findings: over.findings ?? [],
    skillText: over.skillText ?? [],
    notChecked: {
      packageList: [],
      registry: 0,
      remote: 0,
      noPackage: 0,
      definitions: 0,
      definitionsIncomplete: 0,
      skillHosts: 0,
      seenOnly: 0,
      ...over.notChecked,
    },
  };
}

const mcp = (name: string, rule: string, severity: AddonFinding['severity']): AddonFinding => ({
  kind: 'mcp',
  rule,
  severity,
  name,
  agents: ['claude'],
});

describe('addonsBand', () => {
  it('is absent when nothing is installed', () => {
    expect(addonsBand(standing({}))).toBeNull();
    expect(addonsBandLines(standing({}))).toEqual([]);
  });

  it('counts what is installed, leaving out a kind there is none of', () => {
    const b = addonsBand(standing({ counts: { mcp: 1, skills: 19 } }))!;
    expect(b.counts).toBe('1 MCP server, 19 skills');
    expect(addonsBand(standing({ counts: { plugins: 2 } }))!.counts).toBe('2 plugins');
  });

  it('counts add-ons, not findings: a server with two findings is one', () => {
    const b = addonsBand(
      standing({
        counts: { mcp: 3, skills: 1 },
        findings: [
          mcp('a', 'mcp.package-malicious', 'critical'),
          mcp('a', 'mcp.definition-injection', 'high'),
          mcp('b', 'mcp.package-lookalike', 'high'),
          {
            kind: 'skill',
            rule: 'skill.host-unregistered',
            severity: 'high',
            name: 'b',
            agents: [],
          },
        ],
      })
    )!;
    // `a` is on the list; server `b` and skill `b` are two other add-ons.
    expect(b.findings).toBe('1 on the malicious-package list, 2 with other findings');
    expect(b.tone).toBe('bad');
    expect(b.pointer).toBe(true);
  });

  it('says "with findings" when none is on the list, and says so when nothing was found', () => {
    const some = addonsBand(
      standing({ counts: { mcp: 1 }, findings: [mcp('a', 'mcp.package-new', 'medium')] })
    )!;
    expect(some.findings).toBe('1 with findings');
    expect(some.tone).toBe('warn');
    const none = addonsBand(standing({ counts: { mcp: 1 } }))!;
    expect(none.findings).toBe('no findings in what was checked');
    expect(none.tone).toBe('ok');
    expect(none.pointer).toBe(false);
  });

  it('names what was not checked, and always the skill scripts when there are skills', () => {
    const b = addonsBand(
      standing({
        counts: { mcp: 4, skills: 2 },
        notChecked: { packageList: ['x', 'y'], remote: 1, definitions: 3, skillHosts: 1 },
      })
    )!;
    expect(b.notChecked).toEqual([
      'the package of 2 MCP servers (no current malicious-package list on this machine)',
      '1 MCP server reached by URL',
      'the tool definitions of 3 MCP servers',
      'the domains 1 skill names',
      'skill scripts',
    ]);
    // Servers nobody could look up are a reason to open posture, too.
    expect(b.pointer).toBe(true);
    expect(addonsBand(standing({ counts: { mcp: 1 } }))!.notChecked).toEqual([]);
  });
});

describe('addonsBand: what the band must not pass over', () => {
  it('a skill whose text was flagged is said, not "no findings"', () => {
    const b = addonsBand(
      standing({
        counts: { skills: 3 },
        skillText: [{ name: 'x', agents: ['claude'], rules: [{ rule: 'CI-6', severity: 'high' }] }],
      })
    )!;
    expect(b.findings).toBe('the text of 1 skill needs a look (named in node9 scan --json)');
    expect(b.tone).toBe('warn');
    // Posture has no such row, so the band does not send the reader there.
    expect(b.pointer).toBe(false);
  });

  it('plugins alone do not read as checked', () => {
    expect(addonsBand(standing({ counts: { plugins: 2 } }))!.notChecked).toEqual(['plugin code']);
  });
});

describe('addonsBandLines', () => {
  it('prints the label once and keeps every line inside the width', () => {
    const lines = addonsBandLines(
      standing({
        counts: { mcp: 4, skills: 2, plugins: 1 },
        findings: [mcp('a', 'mcp.package-malicious', 'critical')],
        notChecked: { packageList: ['x', 'y'], remote: 1, definitions: 3, skillHosts: 1 },
      }),
      { color: false }
    );
    expect(lines[0]).toBe('Installed add-ons     4 MCP servers, 2 skills, 1 plugin');
    expect(lines[1].trim()).toBe('1 on the malicious-package list');
    expect(lines.join('\n')).toContain('not checked: the package of 2 MCP servers');
    expect(lines[lines.length - 1].trim()).toBe('run node9 posture for the list');
    expect(lines.filter((l) => l.includes('Installed add-ons'))).toHaveLength(1);
    for (const l of lines) expect(l.length).toBeLessThanOrEqual(78);
    for (const l of lines.slice(1)) expect(l.startsWith(' '.repeat(22))).toBe(true);
  });
});
