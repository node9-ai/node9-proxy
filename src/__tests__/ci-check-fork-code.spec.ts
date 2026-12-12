// T.7 — fork code in a gated agent job (2026-10-11). WRITTEN BEFORE THE IMPLEMENTATION.
// Founder decision (node9Firewall#337): an agent that a maintainer starts on fork code is a
// problem, counted at the lowest level (advisory, tier alert). The job's gate (the action's
// write check, a label, an association or membership test) stops a stranger from starting it,
// but once a maintainer does, the agent runs inside the fork's checkout: its CLAUDE.md,
// `.claude/settings.json` hooks, `.mcp.json` and build scripts, next to the job's secrets.

import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';
import { scanTree } from '../ci-check';
import { isAlert } from '../ci-check/tier';
import type { RepoTree } from '../ci-check/types';

const FX = path.join(__dirname, 'fixtures', 'ci-check', 'fork-code');
const tree = (f: string): RepoTree => ({
  source: 'owner/repo',
  notes: [],
  files: [{ path: `.github/workflows/${f}`, content: fs.readFileSync(path.join(FX, f), 'utf8') }],
});
const rules = (f: string) =>
  scanTree(tree(f))
    .findings.filter(isAlert)
    .map((x) => `${x.rule}:${x.severity}`);

describe('T.7 — a maintainer-started agent inside the fork head', () => {
  it.each([
    'pr-target-head-implicit-gate.yml',
    'comment-gh-pr-checkout.yml',
    'refs-pull-head-membership.yml',
    'label-gate-head.yml',
  ])('%s: counted', (f) => {
    expect(rules(f)).toContain('CI-2.fork-code-on-trust:advisory');
  });
});

describe('T.7 — what stays as it is', () => {
  it.each(['same-repo-test.yml', 'codex-read-only-sandbox.yml', 'trusted-author-gate.yml'])(
    '%s: no alert',
    (f) => {
      expect(rules(f)).toEqual([]);
    }
  );

  // Gates round B: no fork code in the workspace (T.7 stays silent), but a maintainer's label
  // hands the outsider's pull request to an agent that can comment with a write token: medium.
  it('base-checkout.yml: no fork-code alert, medium under the steered-agent rule', () => {
    expect(rules('base-checkout.yml')).toEqual(['CI-2.injectable-workflow:medium']);
  });
});

// Two misses found by hand on a public repository (2026-12-09): the PR head ref reached the
// checkout through a step output, and the agent was a YAML-driven runner (`praisonai workflow
// run`) the scan did not know. Both are the T.7 shape, counted at the same level.
describe('T.7 — the head reached through a step output, and a YAML agent runner', () => {
  it.each([
    'comment-head-ref-from-step-output.yml',
    'comment-yaml-agent-runner.yml',
    'pr-open-comment-head-runner.yml',
    'comment-head-ref-block-output.yml',
  ])('%s: counted', (f) => {
    expect(rules(f)).toContain('CI-2.fork-code-on-trust:advisory');
  });

  it('comment-base-ref-suffix-output.yml: `head_ref=` is not the `ref` output', () => {
    expect(rules('comment-base-ref-suffix-output.yml')).not.toContain(
      'CI-2.fork-code-on-trust:advisory'
    );
  });

  it('comment-base-ref-from-step-output.yml: a step output that names the default branch is not the head', () => {
    expect(rules('comment-base-ref-from-step-output.yml')).not.toContain(
      'CI-2.fork-code-on-trust:advisory'
    );
  });

  // The A/B run on 780 clones: a job held on every event keeps the old reading, so a
  // same-repository test in a run script (which the scan cannot read) does not become an alert.
  it('comment-held-same-repo-in-script.yml: a job held on every event is not passed on', () => {
    expect(rules('comment-held-same-repo-in-script.yml')).not.toContain(
      'CI-2.fork-code-on-trust:advisory'
    );
  });

  it("says that the runner's own config comes from the fork", () => {
    const f = scanTree(tree('comment-yaml-agent-runner.yml')).findings.find(
      (x) => x.rule === 'CI-2.fork-code-on-trust'
    );
    expect(f?.signals.join(' ')).toMatch(/\.github\/reviewer\.yaml/);
    expect(f?.signals.join(' ')).toMatch(/the MCP servers it starts/);
    expect(f?.signals.join(' ')).not.toMatch(/tools approved in advance/);
  });
});
