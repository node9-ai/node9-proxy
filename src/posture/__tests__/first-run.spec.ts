// The report for a machine where node9 was never set up: only the rows that
// are true without it are scored and shown, no fix names a node9 command,
// and a machine that was set up keeps the full report.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { everSetUp, isGuardRow, isUnguarded, machineView } from '../first-run';
import { renderPosture } from '../render';
import { scorePosture } from '../score';
import { deriveHeadline } from '../headline';
import type { Finding, PostureResult } from '../types';

const row = (over: Partial<Finding>): Finding => ({
  category: 'Secrets',
  severity: 'high',
  title: 'a row',
  detail: [],
  coverage: { state: 'open' },
  ...over,
});

const NOT_WIRED = row({
  category: 'Coverage',
  severity: 'critical',
  title: 'node9 is not in-path for any agent',
  owner: 'node9',
  fix: 'Run `node9 init` to put node9 in-path for your agents.',
});
const EGRESS = row({ category: 'Egress', title: 'Egress is open', owner: 'node9' });
const COST = row({ category: 'Cost', severity: 'advisory', title: 'no ceiling', scoreWeight: 4 });
const ISOLATION = row({
  category: 'Isolation',
  severity: 'advisory',
  title: 'Running directly on the host',
  owner: 'os',
  node9Reduces: true,
  scoreWeight: 12,
  gain: 'jailed container',
  cost: 'the agent works inside /workspace',
  fix: 'node9 sandbox run <agent>',
  withoutNode9: { fix: 'Run the agent in a container or a VM when the work allows it.' },
});
const PLAINTEXT = row({
  severity: 'critical',
  title: '1 plaintext secret on disk',
  detail: ['AWS Access Key in ~/.env'],
  owner: 'node9',
  fix: 'Move each secret out of the file. Run `node9 shield enable project-jail`.',
  withoutNode9: { fix: 'Move each secret out of the file and rotate it.' },
});
const UNWRAPPED = row({
  category: 'Supply chain',
  severity: 'medium',
  title: '2 of 2 MCP servers run outside node9',
  owner: 'node9',
  needsGuard: true,
  fix: 'Run `node9 init`.',
});
const BAD_PACKAGE = row({
  category: 'Supply chain',
  severity: 'critical',
  title: 'An MCP server runs a listed package',
  owner: 'os',
  fix: "Remove the server from the agent's MCP config.",
});
const NO_STEP = row({
  category: 'Outside content',
  title: 'a row whose only fix is a node9 step',
  owner: 'node9',
  fix: 'Run `node9 egress watch`.',
});

const CHECKS = ['Secrets', 'Egress', 'Supply chain', 'Isolation', 'Approvals', 'Cost', 'Coverage'];

let home: string;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'posture-first-run-'));
});
afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

function result(findings: Finding[], passed: string[] = []): PostureResult {
  const view = machineView(findings, passed, CHECKS, home);
  const { score, tier } = scorePosture(view.findings, CHECKS.length);
  return {
    agent: 'agent on this host',
    findings: view.findings,
    passedCategories: view.passedCategories,
    erroredCategories: [],
    headline: deriveHeadline(view.findings),
    score,
    tier,
    checksRun: CHECKS.length,
    unguarded: view.unguarded,
  };
}

describe('when the first-run view applies', () => {
  it('not wired and never set up: it applies', () => {
    expect(isUnguarded([NOT_WIRED, EGRESS], home, {})).toBe(true);
  });

  it('a home that holds a node9 config keeps the full report', () => {
    fs.mkdirSync(path.join(home, '.node9'));
    fs.writeFileSync(path.join(home, '.node9', 'config.json'), '{}');
    expect(everSetUp(home)).toBe(true);
    expect(isUnguarded([NOT_WIRED, EGRESS], home)).toBe(false);
  });

  it('a home that holds a login keeps the full report', () => {
    fs.mkdirSync(path.join(home, '.node9'));
    fs.writeFileSync(path.join(home, '.node9', 'credentials.json'), '{}');
    expect(isUnguarded([NOT_WIRED], home)).toBe(false);
  });

  it('a run that carries a node9 API key keeps the full report', () => {
    expect(isUnguarded([NOT_WIRED], home, { NODE9_API_KEY: 'k' })).toBe(false);
    expect(isUnguarded([NOT_WIRED], home, {})).toBe(true);
  });

  it('a wired machine never gets it, set up or not', () => {
    expect(isUnguarded([EGRESS, ISOLATION], home)).toBe(false);
  });

  it('other files under ~/.node9 are not a setup', () => {
    fs.mkdirSync(path.join(home, '.node9'));
    fs.writeFileSync(path.join(home, '.node9', 'install-id'), 'x');
    expect(everSetUp(home)).toBe(false);
  });
});

describe('which rows are about the machine', () => {
  it('rows about node9 itself are guard rows; a marked row in a mixed category too', () => {
    expect([NOT_WIRED, EGRESS, COST, UNWRAPPED].every(isGuardRow)).toBe(true);
    expect([PLAINTEXT, ISOLATION, BAD_PACKAGE].some(isGuardRow)).toBe(false);
  });

  it('the view keeps machine rows only and names the checks it left out', () => {
    const view = machineView(
      [PLAINTEXT, EGRESS, UNWRAPPED, BAD_PACKAGE, ISOLATION, COST, NOT_WIRED],
      ['Approvals', 'Instruction files'],
      CHECKS,
      home
    );
    expect(view.findings.map((f) => f.title)).toEqual([
      PLAINTEXT.title,
      BAD_PACKAGE.title,
      ISOLATION.title,
    ]);
    // A green row for a check that reads node9's policy would be false comfort.
    expect(view.passedCategories).toEqual(['Instruction files']);
    expect(view.unguarded.notScored).toEqual(['Egress', 'Approvals', 'Cost', 'Coverage']);
  });

  it('a category whose only rows need a guard is shown as checked, not dropped', () => {
    const view = machineView([UNWRAPPED, PLAINTEXT], ['Isolation'], CHECKS, home);
    expect(view.findings.map((f) => f.category)).toEqual(['Secrets']);
    // In the order the checks ran.
    expect(view.passedCategories).toEqual(['Supply chain', 'Isolation']);
  });

  it('finds the agents on the machine', () => {
    fs.mkdirSync(path.join(home, '.codex'));
    expect(machineView([], [], CHECKS, home).unguarded.agentsFound).toContain('Codex');
  });
});

describe('fix lines need no node9', () => {
  it('a row takes its own no-node9 step, and loses the lines that describe a node9 step', () => {
    const [iso] = machineView([ISOLATION], [], CHECKS, home).findings;
    expect(iso.fix).toBe('Run the agent in a container or a VM when the work allows it.');
    expect(iso.gain).toBeUndefined();
    expect(iso.cost).toBeUndefined();
    expect(iso.owner).toBe('os');
    // Still scored: the machine has no container either way.
    expect(iso.scoreWeight).toBe(12);
  });

  it('a fix that names no node9 command is kept as it is', () => {
    const [pkg] = machineView([BAD_PACKAGE], [], CHECKS, home).findings;
    expect(pkg.fix).toBe(BAD_PACKAGE.fix);
  });

  it('a fix that can only be done with node9 is not printed', () => {
    const [f] = machineView([NO_STEP], [], CHECKS, home).findings;
    expect(f.fix).toBeUndefined();
  });

  it('nothing in the rendered rows tells the reader to run a node9 command', () => {
    const out = renderPosture(result([PLAINTEXT, NO_STEP, ISOLATION, EGRESS, NOT_WIRED]));
    const body = out.slice(0, out.indexOf('No runtime guard found'));
    expect(body).not.toMatch(/node9 (init|shield|egress|jail|sandbox|daemon)/);
    expect(body).not.toContain('npm i');
  });
});

describe('score and first advice', () => {
  it('a clean machine is not critical; one with a plaintext secret is', () => {
    const clean = result([ISOLATION, EGRESS, COST, NOT_WIRED]);
    const secrets = result([PLAINTEXT, ISOLATION, EGRESS, COST, NOT_WIRED]);
    expect(clean.score).toBe(88);
    expect(clean.tier).toBe('good');
    expect(secrets.tier).toBe('critical');
    expect(clean.score).toBeGreaterThan(secrets.score);
  });

  it('the first advice is the worst finding on the machine, not "install node9"', () => {
    const r = result([PLAINTEXT, ISOLATION, EGRESS, NOT_WIRED]);
    expect(r.headline?.action).toMatch(/^Move each secret out of the file and rotate it\./);
    expect(r.headline?.action).toContain('~/.env');
    expect(r.headline?.action).not.toMatch(/node9/);
  });

  it('a clean machine has no headline and says so', () => {
    const r = result([ISOLATION, EGRESS, NOT_WIRED]);
    expect(r.headline).toBeNull();
    expect(renderPosture(r)).toContain('Nothing urgent found on this machine.');
  });
});

describe('the rendered first-run report', () => {
  // The list comes from the machine (a binary on PATH counts), so the test
  // sets it: what is asserted is the sentence.
  it('says which agents were found, or that none was', () => {
    const r = result([NOT_WIRED]);
    r.unguarded = { ...r.unguarded!, agentsFound: [] };
    expect(renderPosture(r)).toContain('No coding agent was found on it.');
    r.unguarded = { ...r.unguarded, agentsFound: ['Claude Code', 'Codex'] };
    expect(renderPosture(r)).toContain('Agents found: Claude Code, Codex.');
  });

  it('offers node9 once, at the end, with the install command and no sign-up link', () => {
    const out = renderPosture(result([PLAINTEXT, ISOLATION, EGRESS, COST, NOT_WIRED]), {
      viaNpx: true,
    });
    expect(out.match(/npm install -g node9-ai/g)).toHaveLength(1);
    expect(out).not.toContain('auth/signup');
    expect(out).toMatch(/4 checks of this report need such\s+a guard/);
    expect(out.indexOf('No runtime guard found')).toBeGreaterThan(out.indexOf('plaintext secret'));
  });

  it('with node9 already on the machine it says to run it, not to install it', () => {
    const out = renderPosture(result([PLAINTEXT, NOT_WIRED]));
    expect(out).toContain('node9 is one: run node9 to set it up');
    expect(out).not.toContain('npm install');
  });

  it('a result without the marker renders the full report, as before', () => {
    const full: PostureResult = { ...result([NOT_WIRED]), findings: [NOT_WIRED] };
    delete full.unguarded;
    const out = renderPosture(full);
    expect(out).toContain('node9 is not in-path for any agent');
    expect(out).toContain('auth/signup');
  });
});
