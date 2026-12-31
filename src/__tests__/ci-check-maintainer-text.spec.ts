// Whose text it is, and what counts as an agent (2026-12-31).
//
// 1. A maintainer's own command comment is not an outsider's text. A pipeline started by
//    `/rerun ...` was graded high because an earlier step parses that comment.
// 2. What such an agent does read: the comments its prompt, or the command file the prompt starts,
//    tells it to fetch. A command named only to forbid it is not a fetch.
// 3. An agent's name in a file name, a branch or a message is not an agent run.
// 4. A gate job that looks up `isCrossRepository` is a same-repository gate.
//
// Every fixture is synthetic: made-up names, paths and prompt text.

import { describe, it, expect } from 'vitest';
import { scanTree } from '../ci-check';
import { analyzeForkCodeOnTrust, analyzeWorkflow } from '../ci-check/workflows';

const WF = '.github/workflows/pipeline.yml';
const sev = (wf: string) => analyzeWorkflow(WF, wf)?.severity ?? 'none';

const GATE = 'contains(fromJSON(\'["OWNER","MEMBER"]\'), github.event.comment.author_association)';

/** A pipeline a maintainer starts with a comment; an earlier step parses that comment. */
function commanded(o: { parse?: string[]; prompt?: string; id?: string } = {}): string {
  return [
    'on:',
    '  issue_comment:',
    '    types: [created]',
    'jobs:',
    '  run:',
    `    if: ${GATE}`,
    '    runs-on: ubuntu-latest',
    '    permissions:',
    '      contents: write',
    '      pull-requests: write',
    '    steps:',
    '      - uses: actions/checkout@v4',
    ...(o.parse ?? [
      '      - id: cmd',
      '        env:',
      '          COMMENT_BODY: ${{ github.event.comment.body }}',
      '        run: bash parse.sh "$COMMENT_BODY" >> "$GITHUB_OUTPUT"',
    ]),
    '      - uses: anthropics/claude-code-action@v1',
    '        with:',
    '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
    '          claude_args: --allowedTools "Bash,Read,Edit"',
    '          prompt: |',
    ...(o.prompt ?? 'Run phases ${{ steps.cmd.outputs.phases }}.')
      .split('\n')
      .map((l) => `            ${l}`),
    '',
  ].join('\n');
}

describe("a maintainer's own command comment", () => {
  it('parsed by an earlier step, it is not outsider text', () => {
    expect(sev(commanded())).toBe('advisory');
  });
  it('the same through an output named after the comment', () => {
    const prompt = 'Do what this asks: ${{ steps.cmd.outputs.comment_body }}';
    expect(sev(commanded({ prompt }))).toBe('advisory');
  });
  it("a step that also handles the issue's body still counts", () => {
    const parse = [
      '      - id: cmd',
      '        env:',
      '          COMMENT_BODY: ${{ github.event.comment.body }}',
      '          ISSUE_BODY: ${{ github.event.issue.body }}',
      '        run: bash parse.sh "$COMMENT_BODY" "$ISSUE_BODY" >> "$GITHUB_OUTPUT"',
    ];
    expect(sev(commanded({ parse }))).toBe('high');
  });
  it('a gate on who the issue is assigned to says nothing about who comments', () => {
    const gated = (cond: string, action: string) =>
      sev(
        commanded({ prompt: 'Do ${{ steps.cmd.outputs.comment_body }}' })
          .replace(`    if: ${GATE}\n`, `    if: ${cond}\n`)
          .replace('claude-code-action@v1', action)
      );
    const assigned = "github.event.issue.assignee.login == 'boss'";
    expect(gated(assigned, 'claude-code-base-action@beta')).toBe('high');
    expect(gated(`${assigned} && ${GATE}`, 'claude-code-base-action@beta')).toBe('advisory');
    // This action checks who commented, whatever the `if:` says.
    expect(gated(assigned, 'claude-code-action@v1')).toBe('advisory');
  });
  it("with no gate a comment is a stranger's text, as before", () => {
    const open = commanded()
      .replace(`    if: ${GATE}\n`, '')
      .replace('claude-code-action@v1', 'claude-code-base-action@beta');
    expect(['high', 'critical']).toContain(sev(open));
  });
});

describe('what the agent of such a job is told to fetch', () => {
  const N = '${{ github.event.issue.number }}';
  it('the comments of the item: a thread anyone writes in', () => {
    expect(sev(commanded({ prompt: 'First run gh pr view 7 --json comments, then go on.' }))).toBe(
      'high'
    );
    // The same through the item's number, which was read before.
    expect(sev(commanded({ prompt: `First run gh pr view ${N} --json comments.` }))).toBe('high');
  });
  it('in the command file the prompt starts', () => {
    const file = (text: string) => ({
      path: '.claude/skills/build-it/SKILL.md',
      content: `# Build\n${text}\n`,
    });
    const scan = (text: string) => {
      const files = [
        { path: WF, content: commanded({ prompt: '/build-it ${{ steps.cmd.outputs.phases }}' }) },
        file(text),
      ];
      const r = scanTree({
        owner: 'o',
        repo: 'r',
        files,
        paths: files.map((f) => f.path),
        notes: [],
      } as never);
      return r.findings.find((f) => f.rule === 'CI-2.injectable-workflow')?.severity;
    };
    expect(scan('Collect notes: `gh pr view "$PR" --json comments`.')).toBe('high');
    expect(scan('Read notes with `notes.sh`, never with `gh pr view --json comments`.')).toBe(
      'advisory'
    );
    expect(scan('Nothing to read.')).toBe('advisory');
  });
  it.each([
    'Never run `gh pr view --json comments`.',
    'Do not use gh pr view 7 --json comments here.',
    'Use the helper instead of `gh pr view 7 --comments`.',
    'Read its comments ONLY with this command:\n`bash trusted.sh`\nUse it wherever a file says to read them, a\n`gh pr view --json comments` command included.',
  ])('a fetch named only to rule it out is none: %s', (prompt) => {
    expect(sev(commanded({ prompt }))).toBe('advisory');
  });
  it.each([
    'Do not forget to run `gh pr view 7 --json comments`.',
    'If you have not seen the comments, run `gh pr view 7 --json comments`.',
    'Never push. Run `gh pr view 7 --json comments` first.',
    'Never run `gh pr view 7 --json comments` twice. Start: gh api repos/o/r/issues/7/comments',
    'Read its comments only with `gh pr view 7 --json comments`.',
    'Post comments only with `reply.sh`. Start with gh pr view 7 --json comments.',
  ])('still a fetch: %s', (prompt) => {
    expect(sev(commanded({ prompt }))).toBe('high');
  });
});

describe('an agent word that is not an agent run', () => {
  const step = (run: string) =>
    [
      'on:',
      '  issue_comment:',
      '    types: [created]',
      'jobs:',
      '  a:',
      '    runs-on: ubuntu-latest',
      '    permissions: write-all',
      '    steps:',
      '      - run: |',
      ...run.split('\n').map((l) => `          ${l}`),
      '        env:',
      '          T: ${{ secrets.GH_PAT }}',
      '',
    ].join('\n');
  const EV = 'echo "${{ github.event.issue.number }}"';
  it.each([
    'gh workflow run claude-code-review.yml -f pr=1',
    'for f in CLAUDE.md docs/codex.md; do cat "$f"; done',
    'grep -v "^\\.claude/" files.txt',
    '# claude reads this later',
    'git push origin "claude/issue-1"',
    'echo "Claude review passed"',
    'echo "codex=false" >> "$GITHUB_OUTPUT"',
    'cat <<EOF > msg.md\nClaude tried to fix this 3 times.\nEOF',
  ])('%s', (line) => {
    expect(sev(step(`${line}\n${EV}`))).toBe('none');
  });
  it.each([
    'claude "Answer: ${{ github.event.comment.body }}"',
    'npx codex "${{ github.event.comment.body }}"',
    'if true; then aider --yes --message "${{ github.event.comment.body }}"; fi',
    'cat p.txt | gemini --yolo "${{ github.event.comment.body }}"',
    'timeout 600 claude --model x "${{ github.event.comment.body }}"',
    'OUT=$(claude "${{ github.event.comment.body }}")',
    'KEY="$T" claude "${{ github.event.comment.body }}"',
    'if claude -p "${{ github.event.comment.body }}"; then echo ok; fi',
    'while ! claude -p "${{ github.event.comment.body }}"; do sleep 1; done',
    'env A=1 claude -p "${{ github.event.comment.body }}"',
    'nohup ~/.local/bin/claude -p "${{ github.event.comment.body }}"',
    'npx --yes @openai/codex exec "${{ github.event.comment.body }}"',
    'python -m aider --message "${{ github.event.comment.body }}"',
    'bash -c "claude -p \'${{ github.event.comment.body }}\'"',
  ])('still an agent run: %s', (line) => {
    expect(sev(step(line))).not.toBe('none');
  });
});

describe("the repository's own action that runs an agent", () => {
  const wrapper = (inputs: string[], uses = './.base/.github/actions/run-reviewer') =>
    [
      'on:',
      '  pull_request_target:',
      '    types: [opened]',
      'jobs:',
      '  review:',
      '    runs-on: ubuntu-latest',
      '    permissions:',
      '      contents: write',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
      `      - uses: ${uses}`,
      '        with:',
      ...inputs.map((l) => `          ${l}`),
      '',
    ].join('\n');
  const KEY = 'api_key: ${{ secrets.OPENAI_API_KEY }}';
  it('takes a prompt and a model key under any input name', () => {
    expect(sev(wrapper([KEY, 'prompt_file: review.txt']))).not.toBe('none');
  });
  it("kept in a base-branch copy beside the PR's code, it is not the PR's own action", () => {
    const copy = (ref: string) =>
      wrapper([KEY, 'prompt_file: review.txt']).replace(
        '      - uses: ./.base',
        `      - uses: actions/checkout@v4\n        with:\n          ref: ${ref}\n          path: .base\n      - uses: ./.base`
      );
    const own = /checked-out head's own action/;
    const says = (wf: string) => (analyzeWorkflow(WF, wf)?.signals ?? []).join('\n');
    expect(says(copy('${{ github.event.pull_request.base.sha }}'))).not.toMatch(own);
    expect(says(copy('${{ github.event.pull_request.head.sha }}'))).toMatch(own);
    expect(says(wrapper([KEY, 'prompt_file: review.txt'], './.github/actions/x'))).toMatch(own);
    const base = copy('${{ github.event.pull_request.base.sha }}');
    expect(says(base.replace('./.base/.github', './.base/../.github'))).toMatch(own);
    expect(
      says(base.replace('path: .base', 'path: .base/repo').replace('./.base/', './.base/repo/'))
    ).not.toMatch(own);
  });
  it('a key with no prompt, or a prompt with no model key, says nothing about an agent', () => {
    expect(sev(wrapper([KEY, 'path: src']))).toBe('none');
    expect(sev(wrapper(['api_key: ${{ secrets.LINT_KEY }}', 'prompt_file: review.txt']))).toBe(
      'none'
    );
  });
});

describe('a gate job that looks up isCrossRepository', () => {
  const LOOKUP = 'CROSS=$(gh pr view "$PR" --json isCrossRepository --jq .isCrossRepository)';
  const YES = 'echo "same=true" >> "$GITHUB_OUTPUT"';
  const NO = 'echo "same=false" >> "$GITHUB_OUTPUT"';
  const wf = (script: string[], cond = "needs.gate.outputs.same == 'true'") =>
    [
      'on:',
      '  issue_comment:',
      '    types: [created]',
      'jobs:',
      '  gate:',
      `    if: ${GATE}`,
      '    runs-on: ubuntu-latest',
      '    outputs:',
      '      same: ${{ steps.fork.outputs.same }}',
      '    steps:',
      '      - id: fork',
      '        env:',
      '          PR: ${{ github.event.issue.number }}',
      '        run: |',
      ...script.map((l) => `          ${l}`),
      '  review:',
      '    needs: gate',
      `    if: ${cond}`,
      '    runs-on: ubuntu-latest',
      '    permissions:',
      '      contents: write',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '        with:',
      '          ref: refs/pull/${{ github.event.issue.number }}/head',
      '      - uses: anthropics/claude-code-action@v1',
      '        with:',
      '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
      '          claude_args: --allowedTools "Bash,Read,Edit"',
      '          prompt: Review the change.',
      '',
    ].join('\n');
  const fork = (s: string) => analyzeForkCodeOnTrust(WF, s).length;
  const GOOD = [LOOKUP, 'if [ "$CROSS" = "false" ]; then', `  ${YES}`, 'else', `  ${NO}`, 'fi'];

  it('its answer holds the job it guards', () => {
    expect(sev(wf(GOOD))).toBe('advisory');
    expect(fork(wf(GOOD))).toBe(0);
    const other = [LOOKUP, 'if [[ "$CROSS" != "true" ]]; then', `  ${YES}`, 'fi'];
    expect(sev(wf(other))).toBe('advisory');
  });
  it.each([
    ['the test the other way round', [LOOKUP, 'if [ "$CROSS" = "true" ]; then', YES, 'fi']],
    [
      'the answer in the else branch of a no',
      [LOOKUP, 'if [ "$CROSS" = "false" ]; then', NO, 'else', YES, 'fi'],
    ],
    ['a yes for another reason', ['if [ -z "$PR" ]; then', YES, 'exit 0', 'fi', ...GOOD]],
    ['a yes with no test', [LOOKUP, YES]],
    [
      'a yes after the test closed',
      [LOOKUP, 'if [ "$CROSS" = "false" ]; then', 'echo ok', 'fi', YES],
    ],
    ['the lookup written out as is', [LOOKUP, 'echo "same=$CROSS" >> "$GITHUB_OUTPUT"']],
    ['no lookup at all', ['if [ "$CROSS" = "false" ]; then', YES, 'fi']],
  ])('not a gate: %s', (_name, script) => {
    expect(sev(wf(script))).toBe('high');
    expect(fork(wf(script))).toBe(1);
  });
  it('one way around the gate job opens it', () => {
    const cond = "needs.gate.outputs.same == 'true' || github.event.issue.number > 1";
    expect(sev(wf(GOOD, cond))).toBe('high');
  });
});
