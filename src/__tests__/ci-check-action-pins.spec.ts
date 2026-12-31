// claude-code-action pinned by commit, on workflow_run (2026-12-31).
//
// 1. The commit of a known release is read as that release: before v1.0.185 the action does not
//    check who started the upstream run. An unknown commit keeps the benefit of the doubt.
// 2. An `if:` that needs `workflow_run.pull_requests[0]` runs for this repository's own branches.
// 3. On workflow_run the action leaves the PR's own `.claude` in place, so its hooks are a shell.
//
// The commits are releases of the public action. Every workflow is synthetic.

import fs from 'fs';
import path from 'path';
import { describe, it, expect } from 'vitest';
import {
  analyzeForkCodeOnTrust,
  analyzeWorkflow,
  analyzeWorkflowSecrets,
} from '../ci-check/workflows';
import { claudeActionRelease } from '../ci-check/claude-action-releases';

const WF = '.github/workflows/after-ci.yml';
const TABLE = new Map(
  fs
    .readFileSync(path.join(__dirname, '../ci-check/claude-action-releases.ts'), 'utf8')
    .split('\n')
    .flatMap((l) => {
      const m = /^(\d+\.\d+\.\d+) (?:[0-9a-f]{40} )*([0-9a-f]{40})$/.exec(l);
      return m ? [[m[1], m[2]] as const] : [];
    })
);
const OLD = idOf('1.0.100');
const EDGE_OLD = idOf('1.0.184');
const EDGE_NEW = idOf('1.0.185');
const NEW = idOf('1.0.298');
const UNKNOWN = 'a'.repeat(40);

function idOf(version: string): string {
  // Read from the table itself, so a refresh cannot leave this file behind.
  const id = TABLE.get(version);
  if (!id) throw new Error(`${version} is not in the table`);
  return id;
}

function afterCi(o: {
  ref: string;
  if?: string;
  head?: boolean;
  args?: string;
  between?: string;
  prompt?: string;
}): string {
  return [
    'on:',
    '  workflow_run:',
    '    workflows: [CI]',
    '    types: [completed]',
    'jobs:',
    '  fix:',
    ...(o.if ? [`    if: ${o.if}`] : []),
    '    runs-on: ubuntu-latest',
    '    permissions:',
    '      contents: write',
    '      pull-requests: write',
    '    steps:',
    '      - uses: actions/checkout@v4',
    ...(o.head === false
      ? []
      : ['        with:', '          ref: ${{ github.event.workflow_run.head_sha }}']),
    ...(o.between ? [`      - run: ${o.between}`] : []),
    `      - uses: anthropics/claude-code-action@${o.ref}`,
    '        with:',
    '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
    `          claude_args: ${o.args ?? '--allowedTools "Read,Grep"'}`,
    `          prompt: ${o.prompt ?? 'Review the changes in this checkout.'}`,
    '',
  ].join('\n');
}
const scan = (o: Parameters<typeof afterCi>[0]) => analyzeWorkflow(WF, afterCi(o));
const sev = (o: Parameters<typeof afterCi>[0]) => scan(o)?.severity ?? 'none';
const says = (o: Parameters<typeof afterCi>[0]) => (scan(o)?.signals ?? []).join('\n');

describe('the release table', () => {
  it('knows a release by its commit, in any case, and nothing else', () => {
    expect(claudeActionRelease(OLD)).toBe('1.0.100');
    expect(claudeActionRelease(OLD.toUpperCase())).toBe('1.0.100');
    expect(claudeActionRelease(UNKNOWN)).toBeNull();
    expect(claudeActionRelease('v1')).toBeNull();
    // An earlier id of the moving `v1` tag, which the tag listing no longer shows.
    expect(claudeActionRelease('2f6ae6dec5e61533cbcb273c336448960b2c6a06')).toBe('1.0.87');
  });
});

describe('a commit pin on workflow_run', () => {
  it('of a release with no actor check there: graded as that release', () => {
    expect(sev({ ref: OLD })).toBe(sev({ ref: 'v1.0.100' }));
    expect(says({ ref: OLD })).toMatch(/\(v1\.0\.100\) predates v1\.0\.185/);
    expect(says({ ref: OLD })).not.toMatch(/confirm the pinned commit/);
  });
  it('the edge: 1.0.184 has no check, 1.0.185 has', () => {
    expect(says({ ref: EDGE_OLD })).toMatch(/predates v1\.0\.185/);
    expect(says({ ref: EDGE_NEW })).not.toMatch(/predates v1\.0\.185/);
    expect(sev({ ref: EDGE_NEW })).toBe(sev({ ref: 'v1.0.185' }));
  });
  it('of a release that has it: held, and nothing to confirm', () => {
    expect(sev({ ref: NEW })).toBe(sev({ ref: 'v1' }));
    expect(says({ ref: NEW })).not.toMatch(/confirm the pinned commit|predates/);
  });
  it('of no known release: held, and the finding asks to confirm it', () => {
    expect(sev({ ref: UNKNOWN })).toBe(sev({ ref: 'v1' }));
    expect(says({ ref: UNKNOWN })).toMatch(/confirm the pinned commit/);
  });
});

describe('an `if:` that needs the first pull request of the run', () => {
  const PR = 'github.event.workflow_run.pull_requests[0]';
  it.each([
    PR,
    `${PR}.number`,
    `${PR} != null`,
    `${PR}.number != ''`,
    `github.event.workflow_run.conclusion == 'failure' && ${PR}`,
  ])('holds the job: %s', (cond) => {
    expect(says({ ref: OLD, if: cond })).not.toMatch(/hook in the PR/);
    expect(['none', 'advisory']).toContain(sev({ ref: OLD, if: cond }));
  });
  it.each([
    `${PR}.head.repo.full_name != github.repository`,
    `${PR} == null`,
    `${PR}.number == ''`,
    `github.event.workflow_run.conclusion == 'failure' || ${PR}`,
  ])('does not hold it: %s', (cond) => {
    expect(sev({ ref: OLD, if: `\${{ ${cond} }}` })).toBe(sev({ ref: OLD }));
  });
  it('the fork-code rule reads the inverse the same way', () => {
    const gated = { ref: 'v1', args: '--allowedTools "Bash"' };
    const own = afterCi({ ...gated, if: `\${{ ${PR}.number }}` });
    const inverse = afterCi({
      ...gated,
      if: `\${{ ${PR}.head.repo.full_name != github.repository }}`,
    });
    const open = afterCi(gated);
    expect(analyzeForkCodeOnTrust(WF, own)).toEqual([]);
    expect(analyzeForkCodeOnTrust(WF, open)).not.toEqual([]);
    const grades = (wf: string) => analyzeForkCodeOnTrust(WF, wf).map((f) => f.severity);
    expect(grades(inverse)).toEqual(grades(open));
  });
});

describe('an `if:` on what started the run', () => {
  const EV = 'github.event.workflow_run.event';
  const FAILED = "github.event.workflow_run.conclusion == 'failure'";
  // Reads the log of a failed run with a shell: the shape of a CI triage job.
  const triage = {
    ref: OLD,
    head: false,
    args: '--allowedTools "Bash,Read"',
    prompt: 'Read the log with gh run view ${{ github.event.workflow_run.id }} --log-failed',
  };
  const loud = ['high', 'critical'];
  const secrets = (cond?: string) => {
    const wf = afterCi({ ...triage, if: cond }).replace(
      '        with:\n          anthropic',
      '        env:\n          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\n        with:\n          anthropic'
    );
    return analyzeWorkflowSecrets(WF, wf)?.severity ?? 'none';
  };

  it.each([
    `${EV} == 'push'`,
    `'push' == ${EV}`,
    `${EV} == 'schedule' || ${EV} == 'workflow_dispatch'`,
    `${FAILED} && github.event.workflow_run.head_branch == 'main' && ${EV} == 'push'`,
    `github.event_name == 'workflow_dispatch' || (${FAILED} && ${EV} == 'push')`,
  ])('only runs with write access can start: %s', (cond) => {
    expect(loud).toContain(sev(triage));
    expect(loud).toContain(secrets());
    // Not even "once a maintainer runs it again": no outsider's run ever gets here.
    expect(['none', 'advisory']).toContain(sev({ ...triage, if: cond }));
    expect(['none', 'advisory']).toContain(secrets(cond));
  });
  it.each([
    `${EV} == 'pull_request'`,
    `${EV} == 'pull_request_target'`,
    `${EV} == 'issue_comment'`,
    `${EV} != 'push'`,
    `${EV} == 'push' || ${EV} == 'pull_request'`,
    `${FAILED} || ${EV} == 'push'`,
    // A fork can call its branch `main`.
    "github.event.workflow_run.head_branch == 'main'",
  ])('an outsider can start it: %s', (cond) => {
    const wrapped = `\${{ ${cond} }}`;
    expect(loud).toContain(sev({ ...triage, if: wrapped }));
    expect(loud).toContain(secrets(wrapped));
  });
  it('the test may sit on a job this one needs', () => {
    const behind = (cond: string) =>
      afterCi(triage)
        .replace('on:\n', 'on:\n  workflow_dispatch:\n')
        .replace(
          /jobs:\n( {2}[\w-]+:\n)/,
          `jobs:\n  gate:\n    if: ${cond}\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n$1    needs: gate\n`
        );
    const grade = (cond: string) => analyzeWorkflow(WF, behind(cond))?.severity ?? 'none';
    const dispatch = "github.event_name == 'workflow_dispatch'";
    expect(['none', 'advisory']).toContain(grade(`${EV} == 'push'`));
    expect(['none', 'advisory']).toContain(grade(`${dispatch} || ${EV} == 'push'`));
    expect(loud).toContain(grade(`${dispatch} || ${EV} == 'pull_request'`));
  });
  it('the fork-code rule reads it the same way', () => {
    const on = (cond?: string) =>
      analyzeForkCodeOnTrust(WF, afterCi({ ref: 'v1', args: '--allowedTools "Bash"', if: cond }));
    expect(on(`${EV} == 'push'`)).toEqual([]);
    expect(on(`${EV} == 'pull_request'`)).toEqual(on());
    expect(on()).not.toEqual([]);
  });
});

describe("the PR's own `.claude` on workflow_run", () => {
  const HOOK = /hook in the PR's own/;
  it('the agent starts in the PR code: its hooks are a shell next to the write token', () => {
    expect(sev({ ref: OLD })).toBe('critical');
    expect(says({ ref: OLD })).toMatch(HOOK);
  });
  it('not when the job stays on the default branch', () => {
    expect(says({ ref: OLD, head: false })).not.toMatch(HOOK);
    expect(['none', 'advisory', 'medium']).toContain(sev({ ref: OLD, head: false }));
  });
  it("not when the project's settings are not loaded, or the folder is removed first", () => {
    const args = '--setting-sources user --allowedTools "Read,Grep"';
    expect(says({ ref: OLD, args })).not.toMatch(HOOK);
    expect(says({ ref: OLD, between: 'rm -rf .claude' })).not.toMatch(HOOK);
    expect(says({ ref: OLD, between: 'ls .claude' })).toMatch(HOOK);
    expect(says({ ref: OLD, between: 'rm -rf .claude/commands' })).toMatch(HOOK);
    expect(says({ ref: OLD, between: 'rm -f .claude/settings.json' })).not.toMatch(HOOK);
  });
  it('not when the action refuses an outsider', () => {
    expect(says({ ref: NEW })).not.toMatch(HOOK);
  });
});

describe('a tool that could read an item, on workflow_run', () => {
  const args = '--allowedTools "Edit,Bash(gh:*),Bash(curl:*)"';
  const o = { ref: OLD, head: false, args };
  it('with nothing that names one: reported, medium at most', () => {
    expect(sev({ ...o, prompt: 'Update the lock file.' })).toBe('medium');
    expect(sev({ ...o, prompt: '${{ steps.audit.outputs.prompt }}' })).toBe('medium');
    const wf = afterCi({ ...o, prompt: 'Update the lock file.' }).replace(
      '        with:\n          anthropic',
      '        env:\n          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\n        with:\n          anthropic'
    );
    expect(analyzeWorkflowSecrets(WF, wf)?.severity).toBe('medium');
  });
  it('a prompt that names the pull request, the head checkout or another trigger: as before', () => {
    const high = ['high', 'critical'];
    for (const prompt of [
      'Read the open PR and fix it.',
      'Fix the CI failure.',
      '/repair',
      'See ${{ github.event.workflow_run.html_url }}',
      'Follow docs/repair.md',
    ])
      expect(high, prompt).toContain(sev({ ...o, prompt }));
    expect(high).toContain(sev({ ...o, head: true, prompt: 'Update the lock file.' }));
    const both = afterCi({ ...o, ref: 'beta', prompt: 'Update the lock file.' })
      .replace('on:\n', 'on:\n  issues:\n    types: [opened]\n')
      .replace('anthropics/claude-code-action@', 'anthropics/claude-code-base-action@');
    expect(high).toContain(analyzeWorkflow(WF, both)?.severity);
  });
});

describe('an agent held to its own branch, pinned by commit', () => {
  const mention = (ref: string) =>
    [
      'on:',
      '  issue_comment:',
      '    types: [created]',
      'jobs:',
      '  claude:',
      "    if: contains(github.event.comment.body, '@claude')",
      '    runs-on: ubuntu-latest',
      '    permissions:',
      '      contents: write',
      '      pull-requests: write',
      '      id-token: write',
      '    steps:',
      '      - uses: actions/checkout@v4',
      `      - uses: anthropics/claude-code-action@${ref}`,
      '        with:',
      '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
      '',
    ].join('\n');
  const grade = (ref: string) => analyzeWorkflow(WF, mention(ref))?.severity ?? 'none';
  it('reads like the version tag, on both sides of v1.0.273', () => {
    expect(grade(NEW)).toBe(grade('v1.0.298'));
    expect(grade(idOf('1.0.272'))).toBe(grade('v1.0.272'));
    expect(grade(UNKNOWN)).toBe(grade('v1.0.272'));
    expect(grade(NEW)).not.toBe(grade(OLD));
  });
});
