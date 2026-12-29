// Two shapes the branch-name checkout fix left without an alert (2026-12-28). WRITTEN BEFORE THE
// IMPLEMENTATION.
//
// 1. A claude-code-action `prompt:` that is only a dispatch input (`${{ inputs.prompt || '' }}`)
//    is empty on every other event, and the action then runs in tag mode: it builds the prompt
//    from the issue or pull request and its comments. The scanner read any non-empty `prompt:`
//    as agent mode.
// 2. A `workflow_run` handler that puts the LOGS of the run that started it in front of an
//    agent. What a fork's run prints is the fork's. The scanner knew this for artifacts (T.4),
//    not for logs.
//
// Every fixture is synthetic: made-up names, paths and prompt text.

import { describe, it, expect } from 'vitest';
import { analyzeWorkflow } from '../ci-check/workflows';
import { SEVERITY_RANK } from '../ci-check/types';
import { tierOf } from '../ci-check/tier';
import type { CiFinding } from '../ci-check/types';

const ci2 = (wf: string, name = 'agent.yml') => analyzeWorkflow(`.github/workflows/${name}`, wf);
const rank = (wf: string) => {
  const f = ci2(wf);
  return f ? SEVERITY_RANK[f.severity] : -1;
};
const signals = (f: CiFinding | null) => (f?.signals ?? []).join(' | ');
/** What a reader of the report sees: the grade and every signal. */
const seen = (wf: string) => {
  const f = ci2(wf);
  return { severity: f?.severity ?? 'none', signals: f?.signals ?? [] };
};

// --- shape 1 ---

const COMMENT_AND_DISPATCH = [
  '  issue_comment:',
  '    types: [created]',
  '  workflow_dispatch:',
  '    inputs:',
  '      prompt:',
  '        description: Task for the agent',
].join('\n');

/** A mention bot behind a trusted-commenter gate. `prompt` is the YAML of the prompt line, or
 *  null for no prompt at all (tag mode). */
function mentionBot(
  prompt: string | null,
  on = COMMENT_AND_DISPATCH,
  o: { checkout?: boolean; tools?: string } = {}
): string {
  return [
    'on:',
    on,
    'jobs:',
    '  agent:',
    "    if: github.event_name == 'workflow_dispatch' || (contains(github.event.comment.body, '@bot') && github.event.comment.author_association == 'MEMBER')",
    '    runs-on: ubuntu-latest',
    '    permissions:',
    '      contents: write',
    '      issues: write',
    '      pull-requests: write',
    '    steps:',
    ...(o.checkout === false ? [] : ['      - uses: actions/checkout@v4']),
    '      - uses: anthropics/claude-code-action@v1',
    '        with:',
    '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
    `          claude_args: --allowedTools "${o.tools ?? 'Bash(git:*),Edit,Write,Read'}"`,
    ...(prompt === null ? [] : [`          prompt: ${prompt}`]),
    '',
  ].join('\n');
}

describe('a prompt that is only a dispatch input is tag mode on every other event', () => {
  const tag = seen(mentionBot(null));
  const agent = seen(mentionBot('"Tidy the changelog and open a pull request."'));

  it('the fixture tells the two modes apart', () => {
    expect(SEVERITY_RANK[tag.severity as keyof typeof SEVERITY_RANK]).toBeGreaterThan(
      SEVERITY_RANK[agent.severity as keyof typeof SEVERITY_RANK] ?? -1
    );
  });

  it.each([
    ["github.event.inputs.x || ''", "${{ github.event.inputs.prompt || '' }}"],
    ['inputs.x', '${{ inputs.prompt }}'],
    ['inputs.x || ""', '${{ inputs.prompt || "" }}'],
    ['two inputs', "${{ inputs.prompt || github.event.inputs.task || '' }}"],
  ])('%s reads as no prompt', (_name, expr) => {
    expect(seen(mentionBot(expr))).toEqual(tag);
  });

  it('the tool list is not the whole policy either, as with no prompt', () => {
    // Nothing checked out and a read-only list: a set prompt makes the list the policy; tag mode
    // adds the action's own tools.
    const o = { checkout: false, tools: 'Read,Grep,Glob' };
    const wf = (prompt: string | null) => mentionBot(prompt, COMMENT_AND_DISPATCH, o);
    expect(seen(wf('"Tidy the changelog."'))).not.toEqual(seen(wf(null)));
    expect(seen(wf("${{ inputs.prompt || '' }}"))).toEqual(seen(wf(null)));
  });

  it('open to every commenter with a read-only list: graded as with no prompt', () => {
    const wf = (prompt: string | null) =>
      [
        'on:',
        COMMENT_AND_DISPATCH,
        'jobs:',
        '  agent:',
        '    runs-on: ubuntu-latest',
        '    permissions:',
        '      contents: read',
        '      issues: write',
        '    steps:',
        '      - uses: anthropics/claude-code-action@v1',
        '        with:',
        '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
        '          github_token: ${{ secrets.GITHUB_TOKEN }}',
        '          allowed_non_write_users: "*"',
        '          claude_args: --allowedTools "Read,Grep,Glob"',
        ...(prompt === null ? [] : [`          prompt: ${prompt}`]),
        '',
      ].join('\n');
    expect(seen(wf('"Answer the question."'))).not.toEqual(seen(wf(null)));
    expect(seen(wf("${{ inputs.prompt || '' }}"))).toEqual(seen(wf(null)));
  });

  it('a fallback text is a prompt on every event: agent mode', () => {
    expect(seen(mentionBot("${{ inputs.prompt || 'Review the open pull requests.' }}"))).toEqual(
      seen(mentionBot('"Review the open pull requests."'))
    );
  });

  it('text around the expression is a prompt: agent mode', () => {
    expect(seen(mentionBot('"Task: ${{ inputs.prompt }}"')).severity).toBe(agent.severity);
  });

  it('another expression is not read as empty', () => {
    for (const expr of [
      '${{ steps.build.outputs.prompt }}',
      '${{ vars.AGENT_PROMPT }}',
      "${{ inputs.prompt || vars.AGENT_PROMPT || '' }}",
    ])
      expect(seen(mentionBot(expr)).severity, expr).toBe(agent.severity);
  });

  it("a dispatch-only workflow is unchanged: the prompt is always the maintainer's", () => {
    const on = ['  workflow_dispatch:', '    inputs:', '      prompt:', '        required: true'];
    const wf = (prompt: string) => mentionBot(prompt, on.join('\n'));
    expect(seen(wf('${{ inputs.prompt }}'))).toEqual(seen(wf('"Tidy the changelog."')));
  });

  it("a reusable-only workflow is unchanged: the prompt is the caller's", () => {
    const on = ['  workflow_call:', '    inputs:', '      prompt:', '        type: string'];
    const wf = (prompt: string) => mentionBot(prompt, on.join('\n'));
    expect(seen(wf('${{ inputs.prompt }}')).severity).toBe(seen(wf('"Tidy."')).severity);
  });
});

// --- shape 2 ---

interface RunShape {
  on?: string[];
  jobIf?: string | null;
  before?: string[];
  prompt?: string;
  tools?: string;
  extraJobs?: string[];
  needs?: string;
}

const LOG_SCRIPT = [
  '      - id: failure',
  '        uses: actions/github-script@v7',
  '        with:',
  '          script: |',
  '            const jobs = await github.rest.actions.listJobsForWorkflowRun({',
  '              owner: context.repo.owner, repo: context.repo.repo,',
  '              run_id: ${{ github.event.workflow_run.id }},',
  '            });',
  '            const out = [];',
  "            for (const job of jobs.data.jobs.filter((j) => j.conclusion === 'failure')) {",
  '              const logs = await github.rest.actions.downloadJobLogsForWorkflowRun({',
  '                owner: context.repo.owner, repo: context.repo.repo, job_id: job.id,',
  '              });',
  "              out.push(logs.data.split('\\n').slice(-500).join('\\n'));",
  '            }',
  '            return out;',
];

/** A handler that runs after `CI` completes. By default: a github-script step downloads the
 *  failed jobs' logs into the prompt of an agent with a shell. */
function afterCi(s: RunShape = {}): string {
  const prompt =
    s.prompt ?? 'CI failed. Error logs: ${{ steps.failure.outputs.result }}. Fix the cause.';
  return [
    'on:',
    ...(s.on ?? ['  workflow_run:', '    workflows: [CI]', '    types: [completed]']),
    'jobs:',
    ...(s.extraJobs ?? []),
    '  fix:',
    ...(s.needs ? [`    needs: ${s.needs}`] : []),
    ...(s.jobIf === null
      ? []
      : [`    if: ${s.jobIf ?? "github.event.workflow_run.conclusion == 'failure'"}`]),
    '    runs-on: ubuntu-latest',
    '    permissions:',
    '      contents: write',
    '      pull-requests: write',
    '      actions: read',
    '    steps:',
    '      - uses: actions/checkout@v4',
    ...(s.before ?? LOG_SCRIPT),
    '      - uses: anthropics/claude-code-action@v1',
    '        with:',
    '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
    `          claude_args: ${JSON.stringify(s.tools ?? '--allowedTools "Bash,Edit,Write,Read"')}`,
    `          prompt: ${JSON.stringify(prompt)}`,
    '',
  ].join('\n');
}

const NO_LOGS = afterCi({ before: [], prompt: 'CI failed. Look at the code and fix the cause.' });

describe('the logs of the run that started a workflow_run handler', () => {
  it('the fixture without a log read is a note at most', () => {
    expect(rank(NO_LOGS)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });

  it('a github-script step downloads the job logs into the prompt: an alert', () => {
    const f = ci2(afterCi());
    expect(rank(afterCi())).toBeGreaterThanOrEqual(SEVERITY_RANK.medium);
    expect(f && tierOf(f)).toBe('alert');
    expect(signals(f)).toMatch(/logs of the (?:triggering|outsider's) run/);
    expect(signals(f)).not.toMatch(/artifacts of the triggering run/);
    expect(f?.fix).toMatch(/own branches/);
    const plain = [f?.explain?.happens, ...(f?.explain?.fix ?? [])].join(' ');
    expect(plain).toMatch(/logs of the outsider's run/);
    expect(plain).toMatch(/own branches/);
    expect(plain).not.toMatch(/checkout of the pull request/);
  });

  it.each([
    ['gh run view --log-failed', 'gh run view "$RUN_ID" --log-failed > /tmp/failed.log'],
    ['gh run view --log', 'gh run view ${{ github.event.workflow_run.id }} --log > run.log'],
    [
      'the REST logs path with a variable',
      'gh api "repos/$REPO/actions/runs/$RUN_ID/logs" > l.zip',
    ],
    ['the REST job logs path', 'curl -sL "$API/repos/$REPO/actions/jobs/$JOB_ID/logs" -o job.log'],
    ['octokit run logs', 'node -e "octokit.rest.actions.downloadWorkflowRunLogs({run_id})"'],
  ])('a step before the agent: %s', (_name, cmd) => {
    const wf = afterCi({
      before: [
        '      - env:',
        '          RUN_ID: ${{ github.event.workflow_run.id }}',
        `        run: ${JSON.stringify(cmd)}`,
      ],
      prompt: 'CI failed. The failed log is saved in the workspace. Fix the cause.',
    });
    expect(rank(wf), cmd).toBeGreaterThanOrEqual(SEVERITY_RANK.medium);
  });

  it.each([
    [
      'gh run view --log-failed',
      'Check the logs: gh run view ${{ github.event.workflow_run.id }} --log-failed',
    ],
    [
      'gh run download',
      'Use `gh run download ${{ github.event.workflow_run.id }}` to get the reports.',
    ],
    ['an MCP log tool', 'Read the failed job with mcp__github_ci__download_job_log first.'],
  ])('the agent is told to read them: %s', (_name, told) => {
    const wf = afterCi({ before: [], prompt: `CI failed. ${told} Then fix the cause.` });
    expect(rank(wf), told).toBeGreaterThanOrEqual(SEVERITY_RANK.medium);
  });

  it('an MCP log tool in the tool list', () => {
    const wf = afterCi({
      before: [],
      prompt: 'CI failed. Find out why and fix the cause.',
      tools: '--allowedTools "Bash,Edit,mcp__github_ci__download_job_log"',
    });
    expect(rank(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.medium);
  });
});

describe('run logs: an agent no actor check holds says what it reads', () => {
  // A build of the action that is not the official one: nothing checks who started the run.
  const open = (wf: string) =>
    wf.replace(
      'anthropics/claude-code-action@v1',
      'someone/claude-code-action@0123456789abcdef0123456789abcdef01234567'
    );
  it('logs fetched by a step', () => {
    const f = ci2(open(afterCi()));
    expect(rank(open(afterCi()))).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(signals(f)).toMatch(/reads the logs of the triggering run/);
  });
  it('files the agent is told to download', () => {
    const wf = open(
      afterCi({
        before: [],
        prompt: 'CI failed. Use `gh run download` for the reports, then fix the cause.',
      })
    );
    expect(signals(ci2(wf))).toMatch(/told to download the files of the triggering run/);
    expect(signals(ci2(wf))).not.toMatch(/before the agent runs/);
  });
});

describe('run logs: what stays as it is', () => {
  it('gh run view without the logs', () => {
    const wf = afterCi({
      before: ['      - run: gh run view "${{ github.event.workflow_run.id }}" --json conclusion'],
      prompt: 'CI failed. Look at the code and fix the cause.',
    });
    expect(seen(wf).severity).toBe(seen(NO_LOGS).severity);
  });

  it('the workflow it follows is one no stranger can start', () => {
    const f = analyzeWorkflow(
      '.github/workflows/agent.yml',
      afterCi(),
      undefined,
      undefined,
      new Set(['CI'])
    );
    expect(f ? SEVERITY_RANK[f.severity] : -1).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });

  it('a log fetch after the agent has run', () => {
    const wf = afterCi({
      before: [],
      prompt: 'CI failed. Look at the code and fix the cause.',
    }).replace(
      /\n$/,
      '\n      - run: gh run view "${{ github.event.workflow_run.id }}" --log-failed > failed.log\n'
    );
    expect(seen(wf).severity).toBe(seen(NO_LOGS).severity);
  });

  const RUN_AND_COMMENT = [
    '  workflow_run:',
    '    workflows: [CI]',
    '    types: [completed]',
    '  issue_comment:',
    '    types: [created]',
  ];
  const MEMBER = "github.event.comment.author_association == 'MEMBER'";

  it('a trusted run next to a comment trigger: the comment has no run to read', () => {
    const wf = (before?: string[]) =>
      afterCi({
        on: RUN_AND_COMMENT,
        jobIf: `github.event_name == 'workflow_run' || ${MEMBER}`,
        ...(before ? { before } : {}),
        prompt: 'CI failed. Look at the saved log and fix the cause.',
      });
    const trusted = (w: string) => {
      const f = analyzeWorkflow(
        '.github/workflows/agent.yml',
        w,
        undefined,
        undefined,
        new Set(['CI'])
      );
      return { severity: f?.severity ?? 'none', signals: f?.signals ?? [] };
    };
    expect(trusted(wf())).toEqual(trusted(wf([])));
  });

  it("a comment job of the same file: no run started it, so no run's logs", () => {
    const wf = (before?: string[]) =>
      afterCi({
        on: RUN_AND_COMMENT,
        jobIf: `github.event_name == 'issue_comment' && ${MEMBER}`,
        ...(before ? { before } : {}),
        prompt: 'Look at the saved log and fix the cause.',
      });
    expect(seen(wf())).toEqual(seen(wf([])));
  });

  it('a job both a comment and a completed run start: the logs come with the run', () => {
    const f = ci2(
      afterCi({
        on: RUN_AND_COMMENT,
        jobIf: `github.event_name == 'workflow_run' || ${MEMBER}`,
        prompt: 'CI failed. Look at the saved log and fix the cause.',
      })
    );
    expect(f?.severity).toBe('medium');
    expect(signals(f)).toMatch(/a maintainer's re-run starts the agent/);
  });

  it('a comment workflow that reads the logs of some run is not this rule', () => {
    const wf = (before?: string[]) =>
      afterCi({
        on: ['  issue_comment:', '    types: [created]'],
        jobIf: MEMBER,
        ...(before ? { before } : {}),
        prompt: 'Look at the saved log and fix the cause.',
      });
    expect(seen(wf())).toEqual(seen(wf([])));
  });

  describe('an agent no actor check holds, on a comment', () => {
    // A build of the action that is not the official one: any commenter starts it. The comment
    // is the open door there; the sentence about the run's logs must not appear with it.
    const open = (s: RunShape, trusted?: string[]) =>
      signals(
        analyzeWorkflow(
          '.github/workflows/agent.yml',
          afterCi({ prompt: 'Look at the saved log and fix the cause.', ...s }).replace(
            'anthropics/claude-code-action@v1',
            'someone/claude-code-action@0123456789abcdef0123456789abcdef01234567'
          ),
          undefined,
          undefined,
          trusted ? new Set(trusted) : undefined
        )
      );
    const LOGS = /logs of the triggering run/;

    it('the fixture: on a completed run the sentence is there', () => {
      expect(open({ on: RUN_AND_COMMENT, jobIf: null })).toMatch(LOGS);
    });
    it('the run it follows is one no stranger can start', () => {
      expect(open({ on: RUN_AND_COMMENT, jobIf: null }, ['CI'])).not.toMatch(LOGS);
    });
    it('a comment job of the same file', () => {
      expect(
        open({ on: RUN_AND_COMMENT, jobIf: "github.event_name == 'issue_comment'" })
      ).not.toMatch(LOGS);
    });
    it('a comment workflow', () => {
      expect(open({ on: ['  issue_comment:', '    types: [created]'], jobIf: null })).not.toMatch(
        LOGS
      );
    });
  });

  it('a reviewer holds the completed-run start: the comment start has no logs', () => {
    const wf = afterCi({
      on: RUN_AND_COMMENT,
      jobIf: `github.event_name == 'workflow_run' || ${MEMBER}`,
      prompt: 'CI failed. Look at the saved log and fix the cause.',
    }).replace(
      '    runs-on: ubuntu-latest',
      "    runs-on: ubuntu-latest\n    environment: ${{ github.event_name == 'workflow_run' && 'fixer' || '' }}"
    );
    const held = analyzeWorkflow(
      '.github/workflows/agent.yml',
      wf,
      undefined,
      undefined,
      undefined,
      { protected: new Set(['fixer']) }
    );
    expect(signals(held)).not.toMatch(/logs of the/);
    expect(signals(ci2(wf))).toMatch(/logs of the outsider's run/);
  });

  it('--log named in the sentence after the command is not its flag', () => {
    const wf = afterCi({
      before: [],
      prompt:
        'CI failed. Run `gh run view ${{ github.event.workflow_run.id }} --json conclusion` for the result. Never pass --log, it is too long. Fix the cause.',
    });
    expect(seen(wf).severity).toBe(seen(NO_LOGS).severity);
  });

  it.each([
    ['a bare output', 'needs.triage.outputs.fix'],
    ['the value first', "'fix' == needs.triage.outputs.action"],
    [
      'next to the conclusion',
      "github.event.workflow_run.conclusion == 'failure' && needs.triage.outputs.fix == 'true'",
    ],
  ])('a gate job decides, %s: the note stays', (_name, jobIf) => {
    const wf = afterCi({
      extraJobs: [
        '  triage:',
        '    runs-on: ubuntu-latest',
        '    outputs:',
        '      action: ${{ steps.t.outputs.action }}',
        '      fix: ${{ steps.t.outputs.fix }}',
        '    steps:',
        '      - id: t',
        '        run: python3 .github/scripts/triage.py',
      ],
      needs: 'triage',
      jobIf,
    });
    expect(rank(wf), jobIf).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });

  it('a job both a comment and a completed run start: told to download, same start', () => {
    const f = ci2(
      afterCi({
        on: RUN_AND_COMMENT,
        jobIf: `github.event_name == 'workflow_run' || ${MEMBER}`,
        before: [],
        prompt: 'CI failed. Use `gh run download` for the reports, then fix the cause.',
      })
    );
    expect(f?.severity).toBe('medium');
    expect(signals(f)).toMatch(
      /a maintainer's re-run starts the agent.*files of the outsider's run/
    );
    expect(f?.fix).toMatch(/own branches/);
  });

  it('only runs of this repository reach the job', () => {
    const wf = afterCi({
      jobIf:
        "github.event.workflow_run.conclusion == 'failure' && github.event.workflow_run.head_repository.full_name == github.repository",
    });
    expect(rank(wf)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });

  it('a job on another trigger of the same file', () => {
    const wf = afterCi({
      on: [
        '  workflow_run:',
        '    workflows: [CI]',
        '    types: [completed]',
        '  schedule:',
        "    - cron: '0 3 * * 1'",
      ],
      jobIf: "github.event_name == 'schedule'",
    });
    expect(rank(wf)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });

  it('a workflow with no workflow_run trigger', () => {
    const wf = afterCi({ on: ['  schedule:', "    - cron: '0 3 * * 1'"], jobIf: null });
    expect(rank(wf)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });

  it('a gate job decides in a script the scan cannot read: the note stays', () => {
    const wf = afterCi({
      extraJobs: [
        '  triage:',
        '    runs-on: ubuntu-latest',
        '    outputs:',
        '      action: ${{ steps.t.outputs.action }}',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - id: t',
        '        run: python3 .github/scripts/triage.py',
      ],
      needs: 'triage',
      jobIf: "needs.triage.outputs.action == 'fix'",
    });
    expect(rank(wf)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });

  it('an agent that only reads and has nothing to write with', () => {
    const wf = afterCi({ tools: '--allowedTools "Read,Grep,Glob"' }).replace(
      /      contents: write\n      pull-requests: write\n/,
      '      contents: read\n'
    );
    expect(rank(wf)).toBeLessThan(SEVERITY_RANK.medium);
  });

  it('an artifact download keeps its own sentence', () => {
    const wf = afterCi({
      before: [
        '      - uses: actions/download-artifact@v4',
        '        with:',
        '          run-id: ${{ github.event.workflow_run.id }}',
      ],
      prompt: 'CI failed. The report is in the workspace. Fix the cause.',
    });
    expect(signals(ci2(wf))).toMatch(/files of the outsider's run/);
    expect(signals(ci2(wf))).not.toMatch(/logs of the/);
  });
});

describe('bounded work', () => {
  it('a long run script is read once', () => {
    const big = 'gh run view 1 '.repeat(20_000) + '--log';
    const wf = afterCi({ before: [`      - run: ${JSON.stringify(big)}`] });
    const t = Date.now();
    ci2(wf);
    expect(Date.now() - t).toBeLessThan(3000);
  });
});
