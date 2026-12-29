// The comment-filter advice only where it works (2026-12-27). WRITTEN BEFORE THE IMPLEMENTATION.
//
// Every steered finding ended with "or let it read only comments from people with write access
// (claude-code-action `include_comments_by_actor`)". That input is read by the action's tag mode
// only (it filters the thread the action itself puts in the prompt). With `prompt:` set, with
// another agent, or when the outsider's content is code, a title or a run's files, it does
// nothing. The third fix line now follows the content kind and the mode.

import { describe, it, expect } from 'vitest';
import { analyzeWorkflow } from '../ci-check/workflows';

const ci2 = (wf: string) => analyzeWorkflow('.github/workflows/agent.yml', wf);
const fixOf = (wf: string) => ci2(wf)?.fix ?? '';
const reportFix = (wf: string) => (ci2(wf)?.explain?.fix ?? []).join(' | ');
const signals = (wf: string) => (ci2(wf)?.signals ?? []).join(' | ');

const ACTION_INPUT = /include_comments_by_actor/;
const AT_THE_FETCH = /where they are fetched/;

/** The mention template: tag mode, started by a maintainer's comment. */
const TAG_MODE = `
on:
  issue_comment:
    types: [created]
jobs:
  claude:
    if: contains(github.event.comment.body, '@claude')
    runs-on: ubuntu-latest
    permissions:
      contents: write
      pull-requests: write
      issues: write
      id-token: write
    steps:
      - uses: actions/checkout@v4
      - uses: anthropics/claude-code-action@v1
        with:
          claude_code_oauth_token: \${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}
          claude_args: --allowedTools "Bash"
`;

/** A label on a pull request starts the agent. */
const labeled = (agent: string, checkout = '      - uses: actions/checkout@v4') => `
on:
  pull_request_target:
    types: [labeled]
jobs:
  fix:
    if: github.event.label.name == 'ai-fix'
    runs-on: ubuntu-latest
    permissions:
      contents: write
      pull-requests: write
    steps:
${checkout}
${agent}
`;

/** A label on an issue starts an agent that is told to read the thread itself. */
const issueLabeled = (agent: string) => `
on:
  issues:
    types: [labeled]
jobs:
  fix:
    if: github.event.label.name == 'ai-fix'
    runs-on: ubuntu-latest
    permissions:
      contents: write
      issues: write
    steps:
      - uses: actions/checkout@v4
${agent}
`;

const CLAUDE_AGENT_MODE = `      - uses: anthropics/claude-code-action@v1
        with:
          claude_code_oauth_token: \${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}
          prompt: Read issue \${{ github.event.issue.number }} and its comments with gh and fix what they ask for.
          claude_args: --allowedTools "Bash"`;

const CODEX = `      - uses: openai/codex-action@v1
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          sandbox: danger-full-access
          prompt: Read issue \${{ github.event.issue.number }} and its comments with gh and fix what they ask for.`;

const CLAUDE_TITLE = `      - uses: anthropics/claude-code-action@v1
        with:
          claude_code_oauth_token: \${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}
          prompt: "Fix what this asks for: \${{ github.event.pull_request.title }}"
          claude_args: --allowedTools "Bash"`;

const HEAD_SHA = `      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}`;

describe('the comment filter of claude-code-action is offered only in tag mode', () => {
  it('tag mode reading the thread: the input is named', () => {
    expect(signals(TAG_MODE)).toMatch(/its comments, which outsiders write/);
    expect(fixOf(TAG_MODE)).toMatch(ACTION_INPUT);
    expect(reportFix(TAG_MODE)).toMatch(ACTION_INPUT);
  });

  it('agent mode (`prompt:` set) reading the thread: filter where the comments are fetched', () => {
    const wf = issueLabeled(CLAUDE_AGENT_MODE);
    expect(signals(wf)).toMatch(/its comments, which outsiders write/);
    expect(fixOf(wf)).not.toMatch(ACTION_INPUT);
    expect(fixOf(wf)).toMatch(AT_THE_FETCH);
    expect(reportFix(wf)).not.toMatch(ACTION_INPUT);
    expect(reportFix(wf)).toMatch(AT_THE_FETCH);
  });

  it('another agent reading the thread: the same', () => {
    const wf = issueLabeled(CODEX);
    expect(signals(wf)).toMatch(/its comments, which outsiders write/);
    expect(fixOf(wf)).not.toMatch(ACTION_INPUT);
    expect(fixOf(wf)).toMatch(AT_THE_FETCH);
    expect(reportFix(wf)).not.toMatch(ACTION_INPUT);
  });
});

describe('no comment filter is offered when the content is not comments', () => {
  it('a prompt file built from the issue body in an earlier step holds no comment', () => {
    const wf = issueLabeled(`      - run: printf '%s' "$BODY" > prompt.md
        env:
          BODY: \${{ github.event.issue.body }}
      - uses: openai/codex-action@v1
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          sandbox: danger-full-access
          prompt-file: prompt.md`);
    expect(ci2(wf)?.severity).toBe('high');
    expect(fixOf(wf)).not.toMatch(/comments/);
    expect(reportFix(wf)).not.toMatch(/comments/);
  });

  it('steered by the pull request code', () => {
    const wf = labeled(CLAUDE_TITLE, HEAD_SHA);
    expect(signals(wf)).toMatch(/the outsider's pull request code/);
    expect(fixOf(wf)).not.toMatch(ACTION_INPUT);
    expect(fixOf(wf)).not.toMatch(AT_THE_FETCH);
    expect(reportFix(wf)).not.toMatch(/comments/);
  });

  it('steered by the pull request title', () => {
    const wf = labeled(CLAUDE_TITLE);
    expect(signals(wf)).toMatch(/the outsider's issue or pull request text/);
    expect(fixOf(wf)).not.toMatch(ACTION_INPUT);
    expect(fixOf(wf)).not.toMatch(AT_THE_FETCH);
    expect(reportFix(wf)).not.toMatch(/comments/);
  });

  it('the two other fix lines stay', () => {
    for (const wf of [TAG_MODE, issueLabeled(CLAUDE_AGENT_MODE), labeled(CLAUDE_TITLE)]) {
      expect(fixOf(wf)).toMatch(/take the shell and the write token out of this job/);
      expect(reportFix(wf)).toMatch(/Take the shell and the write token out of the job/);
    }
  });
});
