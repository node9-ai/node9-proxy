// node9Firewall#481: compiled code shipped inside a skill. A reviewer reads the skill's Markdown
// and scripts; bytecode, a native library or an executable in the same folder cannot be read,
// and the scripts can load it. Found from the path listing alone, listed, never counted.
//
// Counted first (2026-12-12) over 39,345 skill folders in 1,517 repositories: `.pyc` 8 files in
// 3 repositories, `.wasm` 4 in 1. Archives and data files are left out.

import { describe, it, expect } from 'vitest';
import { scanTree } from '../ci-check';
import { compiledCodeInSkills } from '../ci-check/skill-binaries';
import { tierOf, reviewQuestion } from '../ci-check/tier';
import { scanRepoRuleOwasp } from '../../packages/policy-engine/src/owasp';
import type { RepoTree } from '../ci-check/types';

const RULE = 'CI-6.skill-compiled-code';
const S = '.claude/skills/report';
const SKILL =
  '---\nname: report\ndescription: Use when writing the weekly report.\n---\n\n# Report\n';
function tree(extraPaths: string[], skillDir = S, withListing = true): RepoTree {
  const files = [{ path: `${skillDir}/SKILL.md`, content: SKILL }];
  return {
    source: 'owner/repo',
    notes: [],
    files,
    ...(withListing
      ? { paths: [...files.map((f) => f.path), ...extraPaths], pathsComplete: true }
      : {}),
  };
}
const found = (t: RepoTree) => scanTree(t).findings.filter((f) => f.rule === RULE);

describe('compiled code in a skill', () => {
  it('bytecode beside the scripts: one listed finding for the skill, naming the files', () => {
    const [f, ...rest] = found(
      tree([`${S}/scripts/__pycache__/tool.cpython-312.pyc`, `${S}/scripts/tool.py`])
    );
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({
      check: 'CI-6',
      severity: 'advisory',
      file: `${S}/SKILL.md`,
      locator: S,
    });
    expect(f.signals[0]).toContain('scripts/__pycache__/tool.cpython-312.pyc');
    expect(tierOf(f)).toBe('review');
    expect(reviewQuestion(RULE)).toMatch(/Compiled code/);
    expect(scanRepoRuleOwasp(RULE)).toBe('ASI04');
  });
  it('never counted', () => {
    const r = scanTree(tree([`${S}/bin/helper.exe`, `${S}/lib/native.so`]));
    expect(r.worst).toBeNull();
    expect(r.findings.filter((f) => f.rule === RULE)).toHaveLength(1);
  });
  it('names three files and counts the rest', () => {
    const many = ['a', 'b', 'c', 'd', 'e'].map((n) => `${S}/lib/${n}.wasm`);
    const [f] = found(tree(many));
    expect(f.signals[0]).toMatch(/^5 compiled files/);
    expect(f.signals[0]).toContain('and 2 more');
    expect(f.signals[0]).not.toContain('lib/d.wasm');
  });
  it('one finding per skill, each for its own files', () => {
    const t = tree([`${S}/x.pyc`, '.claude/skills/other/y.so']);
    t.files.push({ path: '.claude/skills/other/SKILL.md', content: SKILL });
    t.paths!.push('.claude/skills/other/SKILL.md');
    expect(
      found(t)
        .map((f) => f.locator)
        .sort()
    ).toEqual(['.claude/skills/other', S]);
  });
});

describe('what is not compiled code of a skill', () => {
  it('an archive, compressed data, an image and source', () => {
    expect(
      found(
        tree([
          `${S}/report.zip`,
          `${S}/scripts/data.json.gz`,
          `${S}/assets/logo.png`,
          `${S}/scripts/run.py`,
        ])
      )
    ).toEqual([]);
  });
  it('a compiled file outside any skill, and one in a dependency tree inside the skill', () => {
    expect(found(tree(['build/app.exe', 'lib/native.so']))).toEqual([]);
    expect(found(tree([`${S}/node_modules/dep/build/addon.node`, `${S}/.venv/lib/x.so`]))).toEqual(
      []
    );
  });
  it('a skill under a test or example tree is not graded', () => {
    const dir = 'tests/fixtures/skills/report';
    expect(found(tree([`${dir}/scripts/x.pyc`], dir))).toEqual([]);
  });
  it('with no path listing nothing is claimed', () => {
    expect(found(tree([`${S}/x.pyc`], S, false))).toEqual([]);
  });
  it('a listing built to be large is bounded: fifty skills, and linear in paths', () => {
    const dirs = new Set(Array.from({ length: 400 }, (_, i) => `skills/s${i}`));
    const paths = [...dirs].flatMap((d) =>
      Array.from({ length: 50 }, (_, j) => `${d}/lib/m${j}.so`)
    );
    const t = performance.now();
    const fs_ = compiledCodeInSkills(paths, dirs);
    expect(performance.now() - t).toBeLessThan(2000);
    expect(fs_).toHaveLength(50);
    // The skills past the limit are counted on the last finding, not dropped in silence.
    expect(fs_[49].signals.at(-1)).toBe(
      '350 more skills in this repository ship compiled code and are not listed'
    );
    expect(fs_[0].signals).toHaveLength(2);
  });
});
