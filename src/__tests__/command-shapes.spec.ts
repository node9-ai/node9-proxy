// One action, many spellings (fixtures/command-shapes.json).
//
// Each case hides an action whose plain form the default config stops behind
// a shell or utility shape: a newline, a leading redirection, a wrapper, a
// substitution, an option that names an output file or a command. The fixture
// records the decision at Standard with the shipped defaults, and for every
// case that stays allowed, why.
//
// The Bash cases run here, in process, through the host's evaluatePolicy with
// the default config of an empty home. The agent-tool cases (Read, Grep, Glob,
// Write, Edit, Monitor) are decided in the hook and run through the built CLI
// in command-shapes.integration.test.ts.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import fs from 'fs';
import os from 'os';
import { getConfig, _resetConfigCache } from '../config';
import { evaluatePolicy } from '../policy';
import {
  assertedHere,
  loadShapeCases,
  makeShapeProject,
  type ShapeCase,
} from './helpers/command-shapes';

const all = loadShapeCases('PROJECT', 'HOMEDIR');
const bash = all.filter((c) => c.command !== undefined);

describe('command shapes: the fixture', () => {
  it('has unique ids and one of the two call forms per case', () => {
    expect(new Set(all.map((c) => c.id)).size).toBe(all.length);
    for (const c of all) expect((c.command !== undefined) !== (c.tool !== undefined)).toBe(true);
  });

  it('gives a reason for every case that stays allowed, and only for those', () => {
    for (const c of all) {
      if (c.expect === 'allow') expect(c.open, c.id).toMatch(/\S/);
      else expect(c.open, c.id).toBeUndefined();
    }
  });
});

describe('command shapes: Bash cases at Standard, shipped defaults', () => {
  let project: string;
  let config: ReturnType<typeof getConfig>;

  beforeAll(() => {
    project = makeShapeProject();
    _resetConfigCache();
    config = getConfig(project);
    // The fixture pins the shipped level; a developer's NODE9_MODE must not move it.
    expect(config.settings.mode).toBe('standard');
  });
  afterAll(() => {
    fs.rmSync(project, { recursive: true, force: true });
    _resetConfigCache();
  });

  it.each(bash.map((c): [string, ShapeCase] => [c.id, c]))('%s', async (_id, c) => {
    if (!assertedHere(c)) return;
    const v = await evaluatePolicy('Bash', { command: c.command }, 'claude', project, { config });
    expect(`${v.decision}  <-  ${c.command}`).toBe(`${c.expect}  <-  ${c.command}`);
  });

  it('inline code for another machine is asked about at Strict as it is at Standard', async () => {
    const strict = { ...config, settings: { ...config.settings, mode: 'strict' as const } };
    const command = `ssh host 'python3 -c "import shutil; shutil.rmtree(\\"/srv/data\\")"'`;
    for (const c of [config, strict]) {
      const v = await evaluatePolicy('Bash', { command }, 'claude', project, { config: c });
      expect(v.decision, c.settings.mode).toBe('review');
      expect(v.checkId, c.settings.mode).toBe('commands.inline-exec');
    }
  });

  it('runs in a home that is not the developer own', () => {
    expect(os.homedir()).toContain('node9-test-home-');
  });
});
