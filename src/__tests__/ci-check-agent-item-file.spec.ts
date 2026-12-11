// The reach of a run-step agent through a file (design: docs roadmap/active/
// scanner-agent-cli-gaps-design.md, section 11). The issue or pull request text often never sits
// in the agent's command or env: a step before it fetches the item and saves it to a file, and
// the prompt or the command names that file. The same for the item's number written to
// `$GITHUB_ENV`. Also here: the tool policy of a Claude CLI run step. Shapes only; no repository
// names.

import { describe, it, expect } from 'vitest';
import { analyzeWorkflow } from '../ci-check/workflows';
import { SEVERITY_RANK } from '../ci-check/types';

const ci2 = (wf: string) => analyzeWorkflow('.github/workflows/agent.yml', wf);
const sev = (wf: string) => ci2(wf)?.severity ?? 'none';
const rank = (wf: string) => {
  const s = ci2(wf)?.severity;
  return s ? SEVERITY_RANK[s] : 0;
};
const sig = (wf: string) => (ci2(wf)?.signals ?? []).join(' | ');
const indent = (text: string, n: number) =>
  text
    .split('\n')
    .map((l) => (l ? ' '.repeat(n) + l : l))
    .join('\n');

const ON_ISSUES = 'on:\n  issues:\n    types: [opened]';
const ON_PR_TARGET = 'on:\n  pull_request_target:\n    types: [opened, synchronize]';
const ON_DISPATCH = 'on:\n  workflow_dispatch:';

interface StepSpec {
  name: string;
  id?: string;
  env?: string[];
  run?: string;
  uses?: string;
  script?: string;
}

const step = (s: StepSpec) =>
  [
    `- name: ${s.name}`,
    s.id ? `  id: ${s.id}` : '',
    s.uses ? `  uses: ${s.uses}` : '',
    s.env?.length ? `  env:\n${indent(s.env.join('\n'), 4)}` : '',
    s.script ? `  with:\n    script: |\n${indent(s.script, 6)}` : '',
    s.run ? `  run: |\n${indent(s.run, 4)}` : '',
  ]
    .filter(Boolean)
    .join('\n');

/** One job named `agent`, with the given steps. */
const wf = (o: {
  on?: string;
  perms?: string[];
  jobIf?: string;
  steps: StepSpec[];
  extra?: string;
}) => `
${o.on ?? ON_ISSUES}
jobs:
${o.extra ?? ''}  agent:
${o.jobIf ? `    if: ${o.jobIf}\n` : ''}    runs-on: ubuntu-latest
    permissions:
${indent((o.perms ?? ['contents: read', 'issues: write']).join('\n'), 6)}
    steps:
${indent(o.steps.map(step).join('\n'), 6)}
`;

const CLAUDE_KEY = 'ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}';
const OPENAI_KEY = 'OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}';
const TOKEN = 'GH_TOKEN: ${{ github.token }}';
const ISSUE = 'ISSUE: ${{ github.event.issue.number }}';
const ITEM_FILE_SIGNAL = /saves the issue or pull request text to a file/;
const SHELL_SIGNAL = /broad\/write-capable tools: [^|]*`Bash`/;

const FETCH_ISSUE: StepSpec = {
  name: 'Collect the issue',
  env: [TOKEN, ISSUE],
  run: 'gh issue view "$ISSUE" --json number,title,body > issue.json',
};
const OPEN_AGENT: StepSpec = {
  name: 'Run the agent',
  env: [CLAUDE_KEY],
  run: [
    'body=$(jq -r .body issue.json)',
    'claude -p "Triage this issue: $body" --dangerously-skip-permissions',
  ].join('\n'),
};

describe('an earlier step saves the item to a file the agent reads', () => {
  it('the agent step reads the saved file: reach, and the shell counts', () => {
    const w = wf({ steps: [FETCH_ISSUE, OPEN_AGENT] });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(w)).toMatch(ITEM_FILE_SIGNAL);
    expect(sig(w)).toMatch(SHELL_SIGNAL);
  });

  it('the prompt is written by a step in between and goes in on stdin', () => {
    const w = wf({
      steps: [
        FETCH_ISSUE,
        {
          name: 'Write the prompt',
          run: [
            "cat > prompt.md <<'PROMPT'",
            'Classify the issue stored in issue.json.',
            'PROMPT',
          ].join('\n'),
        },
        {
          name: 'Run the agent',
          env: [OPENAI_KEY],
          run: 'codex exec --dangerously-bypass-approvals-and-sandbox - < prompt.md',
        },
      ],
    });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(w)).toMatch(ITEM_FILE_SIGNAL);
  });

  it('an API response saved to a file and reshaped by the next step', () => {
    const w = wf({
      perms: ['contents: read', 'issues: read'],
      steps: [
        {
          name: 'Fetch',
          env: [TOKEN, 'NUM: ${{ steps.trigger.outputs.number }}'],
          run: 'gh api "repos/$GITHUB_REPOSITORY/issues/$NUM" > .triage/data.json',
        },
        {
          name: 'Write the issue',
          run: "jq -r '.title, .body' .triage/data.json > .triage/issue.md",
        },
        {
          name: 'Run the agent',
          env: [CLAUDE_KEY],
          run: [
            'printf "%s" "Triage the issue in .triage/issue.md" | claude -p \\',
            '  --allowedTools "Read,Grep,Glob,Write" \\',
            '  --disallowedTools "Bash,WebFetch"',
          ].join('\n'),
        },
      ],
    });
    // Reached, but with file tools only and a read-only token: medium, not high.
    expect(sev(w)).toBe('medium');
    expect(sig(w)).toMatch(ITEM_FILE_SIGNAL);
  });

  it('a github-script step that fetches the diff and writes the prompt file', () => {
    const w = wf({
      on: ON_PR_TARGET,
      perms: ['contents: read', 'pull-requests: write'],
      steps: [
        {
          name: 'Prepare',
          uses: 'actions/github-script@v7',
          script: [
            'const { data: diff } = await github.rest.pulls.get({',
            "  ...context.repo, pull_number: Number(process.env.NUM), mediaType: { format: 'diff' },",
            '});',
            "require('fs').writeFileSync(`${process.env.RUNNER_TEMP}/review-prompt.txt`, diff);",
          ].join('\n'),
        },
        {
          name: 'Run the agent',
          env: [CLAUDE_KEY],
          run: 'claude -p --dangerously-skip-permissions < "$RUNNER_TEMP/review-prompt.txt"',
        },
      ],
    });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(w)).toMatch(ITEM_FILE_SIGNAL);
  });

  it('a pull request diff saved and piped to the agent', () => {
    const w = wf({
      on: ON_PR_TARGET,
      steps: [
        {
          name: 'Diff',
          env: [TOKEN, 'NUM: ${{ steps.pr.outputs.number }}'],
          run: 'gh pr diff "$NUM" > pr.diff',
        },
        {
          name: 'Run the agent',
          env: [CLAUDE_KEY],
          run: 'cat pr.diff | claude -p "Review this diff" --dangerously-skip-permissions',
        },
      ],
    });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(w)).toMatch(ITEM_FILE_SIGNAL);
  });

  it('the event text itself written to a file by an earlier step', () => {
    const w = wf({
      steps: [
        {
          name: 'Save the request',
          env: ['BODY: ${{ github.event.issue.body }}'],
          run: 'printf \'%s\' "$BODY" > request.md',
        },
        {
          name: 'Run the agent',
          env: [CLAUDE_KEY],
          run: 'claude -p "$(cat request.md)" --dangerously-skip-permissions',
        },
      ],
    });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(w)).toMatch(ITEM_FILE_SIGNAL);
  });

  it('the body read from the event file with jq', () => {
    const w = wf({
      steps: [
        { name: 'Save', run: 'jq -r .issue.body "$GITHUB_EVENT_PATH" > body.md' },
        {
          name: 'Run the agent',
          env: [CLAUDE_KEY],
          run: 'claude -p "$(cat body.md)" --dangerously-skip-permissions',
        },
      ],
    });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(w)).toMatch(ITEM_FILE_SIGNAL);
  });

  it('the event text in an unquoted heredoc that builds the prompt', () => {
    const w = wf({
      steps: [
        {
          name: 'Write the prompt',
          env: ['TITLE: ${{ github.event.issue.title }}'],
          run: ['cat > prompt.md <<EOF', 'Triage this issue: $TITLE', 'EOF'].join('\n'),
        },
        {
          name: 'Run the agent',
          env: [CLAUDE_KEY],
          run: 'claude -p "$(cat prompt.md)" --dangerously-skip-permissions',
        },
      ],
    });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(w)).toMatch(ITEM_FILE_SIGNAL);
  });

  it('a maintainer comment starts a gated job on an item file: the steered grade', () => {
    const w = wf({
      on: 'on:\n  issue_comment:\n    types: [created]',
      jobIf:
        "contains(github.event.comment.body, '/triage') && github.event.comment.author_association == 'MEMBER'",
      steps: [
        { ...FETCH_ISSUE, env: [TOKEN, 'ISSUE: ${{ steps.target.outputs.number }}'] },
        OPEN_AGENT,
      ],
    });
    expect(sev(w)).toBe('high');
    expect(sig(w)).toMatch(/a maintainer's comment command or mention starts the agent/);
  });
});

describe('what is not an item file', () => {
  const noReach = (w: string) => {
    expect(rank(w)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
    expect(sig(w)).not.toMatch(ITEM_FILE_SIGNAL);
  };

  it('a selection with no text field (the author login)', () => {
    noReach(
      wf({
        steps: [
          {
            name: 'Author',
            env: [TOKEN, ISSUE],
            run: 'gh issue view "$ISSUE" --json author --jq .author.login > author.txt',
          },
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'echo "author: $(cat author.txt)"\nclaude -p "Write the weekly summary" --dangerously-skip-permissions',
          },
        ],
      })
    );
  });

  it('a fetch kept in a shell variable, never saved', () => {
    noReach(
      wf({
        steps: [
          {
            name: 'Gate',
            env: [TOKEN, ISSUE],
            run: 'state=$(gh issue view "$ISSUE" --json state --jq .state)\necho "state=$state" >> "$GITHUB_OUTPUT"',
          },
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'claude -p "Write the weekly summary" --dangerously-skip-permissions',
          },
        ],
      })
    );
  });

  it('a saved file no step names again before the agent', () => {
    noReach(
      wf({
        steps: [
          FETCH_ISSUE,
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'claude -p "Write the weekly summary" --dangerously-skip-permissions',
          },
          { name: 'Keep', run: 'cp issue.json "$RUNNER_TEMP/kept.json"' },
        ],
      })
    );
  });

  it('a fetch that runs after the agent', () => {
    noReach(
      wf({
        steps: [
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'claude -p "Write the weekly summary" --dangerously-skip-permissions > issue.json',
          },
          { ...FETCH_ISSUE, run: FETCH_ISSUE.run + '\ncat issue.json' },
        ],
      })
    );
  });

  it('the labels of the item', () => {
    noReach(
      wf({
        steps: [
          {
            name: 'Labels',
            env: [TOKEN, 'NUM: ${{ steps.trigger.outputs.number }}'],
            run: 'gh api "repos/$GITHUB_REPOSITORY/issues/$NUM/labels" > labels.json\ncat labels.json',
          },
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'claude -p "Write the weekly summary" --dangerously-skip-permissions',
          },
        ],
      })
    );
  });

  it('a login picked from the comments, and a number picked from the event file', () => {
    noReach(
      wf({
        steps: [
          {
            name: 'Pick',
            env: [TOKEN, 'NUM: ${{ steps.trigger.outputs.number }}'],
            run: [
              'gh api "repos/$GITHUB_REPOSITORY/issues/$NUM/comments" --jq \'.[].user.login\' > logins.txt',
              'jq -r .issue.number "$GITHUB_EVENT_PATH" > number.txt',
              'cat logins.txt number.txt',
            ].join('\n'),
          },
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'claude -p "Write the weekly summary for $(cat number.txt)" --dangerously-skip-permissions',
          },
        ],
      })
    );
  });

  it('a prompt file that only tells the agent which command to run', () => {
    noReach(
      wf({
        steps: [
          {
            name: 'Write the prompt',
            run: [
              'cat > prompt.md <<EOF',
              'Summarise the week. Use gh pr list to find merged work.',
              'EOF',
            ].join('\n'),
          },
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'claude -p "$(cat prompt.md)" --dangerously-skip-permissions',
          },
        ],
      })
    );
  });

  it('a saved file only an upload step lists, and a longer file name that contains it', () => {
    noReach(
      wf({
        steps: [
          { ...FETCH_ISSUE, run: 'gh issue view "$ISSUE" --json title,body > sue.json' },
          { name: 'Keep', uses: 'actions/upload-artifact@v4', script: 'sue.json' },
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'claude -p "Summarise issue.json of last week" --dangerously-skip-permissions',
          },
        ],
      })
    );
  });

  it('a github-script that reads only the number and writes a file', () => {
    noReach(
      wf({
        steps: [
          {
            name: 'Number',
            uses: 'actions/github-script@v7',
            script:
              "require('fs').writeFileSync('number.txt', String(context.payload.issue.number));",
          },
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'echo "run $(cat number.txt)"\nclaude -p "Write the weekly summary" --dangerously-skip-permissions',
          },
        ],
      })
    );
  });

  it('a file saved in another job', () => {
    noReach(
      wf({
        extra: [
          '  collect:',
          '    runs-on: ubuntu-latest',
          '    steps:',
          '      - env:',
          '          GH_TOKEN: ${{ github.token }}',
          '          ISSUE: ${{ github.event.issue.number }}',
          '        run: |',
          '          gh issue view "$ISSUE" --json title,body > issue.json',
          '          cat issue.json',
          '',
        ].join('\n'),
        steps: [
          {
            name: 'Run the agent',
            env: [CLAUDE_KEY],
            run: 'claude -p "Write the weekly summary" --dangerously-skip-permissions',
          },
        ],
      })
    );
  });

  it('an agent started through the agentic-workflow firewall keeps its grade', () => {
    const boxed: StepSpec = {
      name: 'Run the agent',
      env: [CLAUDE_KEY],
      run: [
        'awf --config "$RUNNER_TEMP/awf-config.json" \\',
        '  -- /bin/bash -c \'claude -p "$(cat prompt.txt)" --dangerously-skip-permissions\'',
      ].join('\n'),
    };
    const exported: StepSpec = {
      name: 'Set the number',
      run: 'echo "ISSUE_NUMBER=${{ github.event.issue.number }}" >> $GITHUB_ENV',
    };
    const fetched = {
      ...FETCH_ISSUE,
      run: FETCH_ISSUE.run + '\njq -r .body issue.json > prompt.txt',
    };
    const plain = wf({ steps: [boxed] });
    const withItem = wf({ steps: [exported, fetched, boxed] });
    expect(sev(withItem)).toBe(sev(plain));
    expect(sig(withItem)).not.toMatch(ITEM_FILE_SIGNAL);
    expect(sig(withItem)).not.toMatch(/given the PR\/issue number/);
  });

  it('a workflow no stranger can start keeps its grade', () => {
    const w = wf({ on: ON_DISPATCH, steps: [FETCH_ISSUE, OPEN_AGENT] });
    expect(rank(w)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });
});

describe('the item number written to GITHUB_ENV', () => {
  const agent: StepSpec = {
    name: 'Run the agent',
    env: [CLAUDE_KEY, TOKEN],
    run: 'claude -p "$(cat .github/prompts/triage.md)" --dangerously-skip-permissions',
  };

  it('an earlier step exports the number: the agent is handed the item', () => {
    const w = wf({
      perms: ['contents: write', 'issues: write'],
      steps: [
        {
          name: 'Set the number',
          run: 'echo "ISSUE_NUMBER=${{ github.event.issue.number }}" >> $GITHUB_ENV',
        },
        agent,
      ],
    });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(w)).toMatch(/given the PR\/issue number/);
  });

  it('the number through the step env, exported with a quoted target', () => {
    const w = wf({
      steps: [
        { name: 'Set the number', env: [ISSUE], run: 'echo "NUM=$ISSUE" >> "$GITHUB_ENV"' },
        agent,
      ],
    });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('another value exported: no handle', () => {
    const w = wf({
      steps: [{ name: 'Branch', run: 'echo "BRANCH=triage-$GITHUB_RUN_ID" >> $GITHUB_ENV' }, agent],
    });
    expect(rank(w)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });

  it('the number exported after the agent: no handle', () => {
    const w = wf({
      steps: [
        agent,
        {
          name: 'Set the number',
          run: 'echo "ISSUE_NUMBER=${{ github.event.issue.number }}" >> $GITHUB_ENV',
        },
      ],
    });
    expect(rank(w)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
  });
});

describe('the tool policy of a Claude CLI run step', () => {
  const diff: StepSpec = {
    name: 'Diff',
    env: [TOKEN, 'NUM: ${{ steps.pr.outputs.number }}'],
    run: 'gh pr diff "$NUM" > "$RUNNER_TEMP/pr.diff"',
  };
  const review = (flags: string): StepSpec => ({
    name: 'Run the agent',
    env: [CLAUDE_KEY],
    run: `claude --print ${flags} < "$RUNNER_TEMP/pr.diff" > "$RUNNER_TEMP/review.txt"`,
  });
  const TEXT_ONLY = /the agent can only produce text/;

  it('no tools at all: text only, whatever key is in its env', () => {
    const w = wf({
      on: ON_PR_TARGET,
      perms: ['contents: read', 'pull-requests: write'],
      steps: [diff, review('--tools "" --setting-sources ""')],
    });
    expect(sev(w)).toBe('advisory');
    expect(sig(w)).toMatch(ITEM_FILE_SIGNAL);
    expect(sig(w)).toMatch(TEXT_ONLY);
  });

  it('no built-in tools, but MCP servers with permissions skipped: not text only', () => {
    const w = wf({
      on: ON_PR_TARGET,
      perms: ['contents: read', 'pull-requests: write'],
      steps: [diff, review('--tools "" --mcp-config mcp.json --dangerously-skip-permissions')],
    });
    expect(sev(w)).toBe('medium');
    expect(sig(w)).not.toMatch(TEXT_ONLY);
  });

  it('read tools next to the model key: not text only', () => {
    const w = wf({
      on: ON_PR_TARGET,
      perms: ['contents: read', 'pull-requests: write'],
      steps: [diff, review('--tools "Read,Grep,Glob" --setting-sources ""')],
    });
    expect(sev(w)).toBe('medium');
    expect(sig(w)).not.toMatch(TEXT_ONLY);
  });

  it('no tool flag: the policy is not known', () => {
    const w = wf({
      on: ON_PR_TARGET,
      perms: ['contents: read', 'pull-requests: write'],
      steps: [diff, review('')],
    });
    expect(sev(w)).toBe('medium');
    expect(sig(w)).not.toMatch(TEXT_ONLY);
  });

  it('no tools, but permissions skipped on the same command: a shell is not ruled out by a list alone', () => {
    const w = wf({
      on: ON_PR_TARGET,
      perms: ['contents: read', 'pull-requests: write'],
      steps: [diff, review('--allowedTools "Read" --dangerously-skip-permissions')],
    });
    expect(rank(w)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(w)).not.toMatch(TEXT_ONLY);
  });
});
