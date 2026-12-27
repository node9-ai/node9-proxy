// A branch name is not fork code (2026-12-27). WRITTEN BEFORE THE IMPLEMENTATION.
//
// `actions/checkout` looks a `ref` up in the repository its `repository:` input names, and that
// input defaults to the repository the workflow runs in. So `ref: <the pull request's head
// branch NAME>` with no `repository:` checks out a branch of the base repository: a fork's
// branch name is not found there (or resolves to a base branch of the same name), and no file
// of the fork arrives. The scan read every such step as "checks out the untrusted PR head".
//
// The rule: a ref that carries CONTENT (a head SHA, `refs/pull/N/head`, `gh pr checkout`) is the
// head, as before. A ref that is a NAME is the head only when the same step's `repository:`
// names the head repository. When the scan cannot tell, the old reading stays.

import { describe, it, expect } from 'vitest';
import { scanTree } from '../ci-check';
import type { RepoTree } from '../ci-check/types';

const WF = '.github/workflows/agent.yml';
const scan = (wf: string) =>
  scanTree({ source: 'owner/repo', notes: [], files: [{ path: WF, content: wf }] } as RepoTree);
const rulesOf = (wf: string) => scan(wf).findings.map((f) => f.rule);
const signalsOf = (wf: string) =>
  scan(wf)
    .findings.flatMap((f) => f.signals)
    .join(' | ');

const FORK_CODE = 'CI-2.fork-code-on-trust';
const HEAD_SIGNAL = /untrusted PR head/;

const AGENT = [
  '      - uses: anthropics/claude-code-action@v1',
  '        with:',
  '          claude_code_oauth_token: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}',
  '          prompt: Look at the failing build and fix it.',
  '          claude_args: --allowedTools "Bash"',
];

/** A triager's label starts an agent with a shell, after a checkout with these inputs. */
const labeled = (checkoutWith: string[], pre: string[] = [], agent: string[] = AGENT) =>
  [
    'on:',
    '  pull_request_target:',
    '    types: [labeled]',
    'jobs:',
    '  fix:',
    "    if: github.event.label.name == 'ai-fix'",
    '    runs-on: ubuntu-latest',
    '    permissions:',
    '      contents: write',
    '      pull-requests: write',
    '    steps:',
    ...pre,
    '      - uses: actions/checkout@v4',
    '        with:',
    ...checkoutWith.map((l) => `          ${l}`),
    ...agent,
    '',
  ].join('\n');

/** A maintainer's comment starts the agent; a step works the ref out first. */
const commented = (pre: string[], checkoutWith: string[]) =>
  [
    'on:',
    '  issue_comment:',
    '    types: [created]',
    'jobs:',
    '  fix:',
    '    if: >',
    '      github.event.issue.pull_request &&',
    "      contains(github.event.comment.body, '/fix') &&",
    "      (github.event.comment.author_association == 'OWNER' ||",
    "       github.event.comment.author_association == 'MEMBER')",
    '    runs-on: ubuntu-latest',
    '    permissions:',
    '      contents: write',
    '      pull-requests: write',
    '    steps:',
    ...pre,
    '      - uses: actions/checkout@v4',
    '        with:',
    ...checkoutWith.map((l) => `          ${l}`),
    ...AGENT,
    '',
  ].join('\n');

const NAME = '${{ github.event.pull_request.head.ref }}';
const HEAD_REPO = '${{ github.event.pull_request.head.repo.full_name }}';

describe('a branch name with no head repository is a branch of this repository', () => {
  it.each([
    ['the event field', [`ref: ${NAME}`]],
    ['github.head_ref', ['ref: ${{ github.head_ref }}']],
    [
      'a name with a fallback to the pushed ref',
      [`ref: ${NAME.replace(' }}', ' || github.ref }}')}`],
    ],
    ['a name under refs/heads/', ['ref: refs/heads/${{ github.head_ref }}']],
    ['the base repository spelled out', [`ref: ${NAME}`, 'repository: ${{ github.repository }}']],
    ['the default variable', [`ref: ${NAME}`, 'repository: ${{ env.GITHUB_REPOSITORY }}']],
    ['a fixed repository', [`ref: ${NAME}`, 'repository: octo-org/tools']],
  ])('%s: no head checkout, no fork-code alert', (_n, checkoutWith) => {
    const wf = labeled(checkoutWith);
    expect(rulesOf(wf)).not.toContain(FORK_CODE);
    expect(signalsOf(wf)).not.toMatch(HEAD_SIGNAL);
  });

  it('reads the same as the checkout with no ref at all', () => {
    const named = scan(labeled([`ref: ${NAME}`]));
    const plain = scan(labeled(['fetch-depth: 0']));
    const shape = (r: ReturnType<typeof scan>) =>
      r.findings.map((f) => `${f.rule}:${f.severity}:${f.signals.join(' | ')}`);
    expect(shape(named)).toEqual(shape(plain));
  });
});

describe('a branch name with the head repository is still the fork', () => {
  it.each([
    ['the head repository', [`ref: ${NAME}`, `repository: ${HEAD_REPO}`]],
    [
      'the head repository with a fallback',
      [`ref: ${NAME}`, `repository: ${HEAD_REPO.replace(' }}', ' || github.repository }}')}`],
    ],
    [
      'a repository the scan cannot resolve',
      [`ref: ${NAME}`, 'repository: ${{ needs.pick.outputs.repo }}'],
    ],
    [
      'a repository built from two parts',
      [`ref: ${NAME}`, 'repository: ${{ vars.FORK_OWNER }}/tools'],
    ],
  ])('%s: counted', (_n, checkoutWith) => {
    const wf = labeled(checkoutWith);
    expect(rulesOf(wf)).toContain(FORK_CODE);
    expect(signalsOf(wf)).toMatch(HEAD_SIGNAL);
  });
});

describe('a ref that carries the content, or that the scan cannot classify, stays the head', () => {
  it.each([
    ['the head SHA', ['ref: ${{ github.event.pull_request.head.sha }}']],
    ['refs/pull/N/head', ['ref: refs/pull/${{ github.event.pull_request.number }}/head']],
    [
      'a SHA with a fallback to the name',
      [`ref: \${{ github.event.pull_request.head.sha || github.event.pull_request.head.ref }}`],
    ],
    ['an input named after the head', ['ref: ${{ inputs.head_ref }}']],
    ["another job's output", ['ref: ${{ needs.pick.outputs.head_ref }}']],
    ['a step output the scan cannot read', ['ref: ${{ steps.pick.outputs.head_ref }}']],
    ['a variable of the job', ['ref: ${{ env.HEAD_REF }}']],
    ['a field that is not the branch name', ['ref: ${{ github.event.pull_request.head.label }}']],
  ])('%s: counted', (_n, checkoutWith) => {
    const wf = labeled(checkoutWith);
    expect(rulesOf(wf)).toContain(FORK_CODE);
    expect(signalsOf(wf)).toMatch(HEAD_SIGNAL);
  });

  it('a branch-name checkout, then `pull/<number as an expression>/head` fetched and checked out: counted', () => {
    const wf = labeled(['ref: ${{ github.event.pull_request.head.ref }}']).replace(
      '      - uses: anthropics/claude-code-action@v1',
      [
        '      - run: git fetch origin pull/${{ github.event.pull_request.number }}/head && git checkout FETCH_HEAD',
        '      - uses: anthropics/claude-code-action@v1',
      ].join('\n')
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
    expect(signalsOf(wf)).toMatch(HEAD_SIGNAL);
  });

  it('gh pr checkout in a run step: counted', () => {
    const wf = commented(['      - uses: actions/checkout@v4'], ['fetch-depth: 0']).replace(
      '      - uses: anthropics/claude-code-action@v1',
      [
        '      - run: gh pr checkout ${{ github.event.issue.number }}',
        '        env:',
        '          GH_TOKEN: ${{ github.token }}',
        '      - uses: anthropics/claude-code-action@v1',
      ].join('\n')
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });
});

describe('a step output used as the ref', () => {
  const OUT = ['ref: ${{ steps.pr.outputs.head }}'];
  const step = (run: string[], env: string[] = []) => [
    '      - id: pr',
    '        env:',
    '          GH_TOKEN: ${{ github.token }}',
    ...env.map((l) => `          ${l}`),
    '        run: |',
    ...run.map((l) => `          ${l}`),
  ];

  it('the event field on one branch and `gh pr view --json headRefName` on the other: a name', () => {
    const wf = commented(
      step([
        'if [ "${{ github.event_name }}" = "pull_request" ]; then',
        '  echo "head=${{ github.event.pull_request.head.ref }}" >> "$GITHUB_OUTPUT"',
        'else',
        '  n="${{ github.event.issue.number }}"',
        '  branch="$(gh pr view "$n" --json headRefName --jq .headRefName)"',
        '  echo "head=$branch" >> "$GITHUB_OUTPUT"',
        'fi',
      ]),
      OUT
    );
    expect(rulesOf(wf)).not.toContain(FORK_CODE);
    expect(signalsOf(wf)).not.toMatch(HEAD_SIGNAL);
  });

  it('a name read from the pull request API into a variable: a name', () => {
    const wf = commented(
      step([
        'ref="$(gh api "repos/${{ github.repository }}/pulls/${{ github.event.issue.number }}" --jq \'.head.ref\')"',
        'echo "head_ref=$ref" >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).not.toContain(FORK_CODE);
  });

  it('a name passed in through the step env: a name', () => {
    const wf = commented(
      step(
        ['echo "head_ref=$PR_BRANCH" >> "$GITHUB_OUTPUT"'],
        ['PR_BRANCH: ${{ github.event.pull_request.head.ref }}']
      ),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).not.toContain(FORK_CODE);
  });

  it('a name written by a github-script step: a name', () => {
    const wf = commented(
      [
        '      - id: pr',
        '        uses: actions/github-script@v7',
        '        with:',
        '          script: |',
        '            const pr = context.payload.pull_request;',
        "            core.setOutput('head_ref', pr.head.ref);",
      ],
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).not.toContain(FORK_CODE);
  });

  it('a name on one branch and refs/pull/N/head on the other: the head', () => {
    const wf = commented(
      step([
        'if [ "${{ github.event_name }}" = "pull_request" ]; then',
        '  echo "head=${{ github.event.pull_request.head.ref }}" >> "$GITHUB_OUTPUT"',
        'else',
        '  echo "head=refs/pull/${{ github.event.issue.number }}/head" >> "$GITHUB_OUTPUT"',
        'fi',
      ]),
      OUT
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('a name on one branch and a SHA read into a variable on the other: the head', () => {
    const wf = commented(
      step([
        'if [ "${{ github.event_name }}" = "pull_request" ]; then',
        '  echo "head_ref=${{ github.event.pull_request.head.ref }}" >> "$GITHUB_OUTPUT"',
        'else',
        '  sha="$(gh pr view "${{ github.event.issue.number }}" --json headRefOid --jq .headRefOid)"',
        '  echo "head_ref=$sha" >> "$GITHUB_OUTPUT"',
        'fi',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('a name read with jq from a saved API answer: a name', () => {
    const wf = commented(
      step([
        'gh pr view "${{ github.event.issue.number }}" --json headRefName,author > pr.json',
        "BRANCH=$(jq -r '.headRefName' pr.json)",
        'echo "head_ref=$BRANCH" >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).not.toContain(FORK_CODE);
  });

  it('a commit worked out from the name with git: the head', () => {
    const wf = commented(
      step([
        'name="$(gh pr view "${{ github.event.issue.number }}" --json headRefName --jq .headRefName)"',
        'echo "head_ref=$(git ls-remote "$FORK_URL" "refs/heads/$(gh pr view 1 --json headRefName --jq .headRefName)" | cut -f1)" >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('a variable that is a name on one line and a SHA after `&&` on another: the head', () => {
    const wf = commented(
      step([
        'branch="${{ github.event.pull_request.head.ref }}"',
        '[ -n "$PIN" ] && branch="$(gh pr view 1 --json headRefOid --jq .headRefOid)"',
        'echo "head_ref=$branch" >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('a variable the script also fills with `read`: the old reading stays', () => {
    const wf = commented(
      step([
        'branch="${{ github.event.pull_request.head.ref }}"',
        'read -r branch < picked.txt',
        'echo "head_ref=$branch" >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it.each([
    ['a `while read` loop', 'while IFS= read -r branch; do :; done < picked.txt'],
    ['a `for` loop', 'for branch in $(cat picked.txt); do :; done'],
    ['`read` after `&&`', '[ -f picked.txt ] && read -r branch < picked.txt'],
  ])('a variable the script also fills with %s: the old reading stays', (_name, line) => {
    const wf = commented(
      step([
        'branch="${{ github.event.pull_request.head.ref }}"',
        line,
        'echo "head_ref=$branch" >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('the words `for` and `read` in the text of a message fill nothing: a name', () => {
    const wf = commented(
      step([
        'branch="$(gh api "repos/$REPO/pulls/$NUM" --jq \'.head.ref\')"',
        'echo "This command is only for release branches (got $branch)."',
        'echo "Could not read the branch $branch" >&2',
        'echo "head_ref=$branch" >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).not.toContain(FORK_CODE);
  });

  it('the same output also written in the multi-line form: the old reading stays', () => {
    const wf = commented(
      step([
        'echo "head_ref=${{ github.event.pull_request.head.ref }}" >> "$GITHUB_OUTPUT"',
        '{ echo "head_ref<<EOF"; cat picked.txt; echo EOF; } >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it.each([
    [
      'the old `::set-output` command',
      'echo "::set-output name=head_ref::$(git rev-parse FETCH_HEAD)"',
    ],
    ['a program sent to the output file', './resolve-ref.sh >> "$GITHUB_OUTPUT"'],
    ['a file sent to the output file', 'cat picked.env >> "$GITHUB_OUTPUT"'],
    ['a key held in a variable', 'echo "$KEY=$(git rev-parse FETCH_HEAD)" >> "$GITHUB_OUTPUT"'],
    ['a group of lines sent to the output file', '{ ./resolve-ref.sh; } >> "$GITHUB_OUTPUT"'],
  ])('the output may also be written by %s: the old reading stays', (_name, line) => {
    const wf = commented(
      step(['echo "head_ref=${{ github.event.pull_request.head.ref }}" >> "$GITHUB_OUTPUT"', line]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('a group of keyed lines sent to the output file at once: a name', () => {
    const wf = commented(
      step(
        [
          'NUM=$(gh pr list --head "$HEAD_BRANCH" --json number --jq ".[0].number")',
          '{',
          '  echo "skip=false"',
          '  # the branch the run was for',
          '  echo "head_ref=$HEAD_BRANCH"',
          '  echo "number=$NUM"',
          '} >> "$GITHUB_OUTPUT"',
        ],
        ['HEAD_BRANCH: ${{ github.event.pull_request.head.ref }}']
      ),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).not.toContain(FORK_CODE);
  });

  it('a group with a line the scan cannot put a name on: the old reading stays', () => {
    const wf = commented(
      step(
        ['{', '  echo "head_ref=$HEAD_BRANCH"', '  ./resolve-ref.sh', '} >> "$GITHUB_OUTPUT"'],
        ['HEAD_BRANCH: ${{ github.event.pull_request.head.ref }}']
      ),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('a write continued on the next line with a backslash is still read: a name', () => {
    const wf = commented(
      step([
        'echo "head_ref=${{ github.event.pull_request.head.ref }}" \\',
        '  >> "$GITHUB_OUTPUT"',
        'echo "number=${{ github.event.issue.number }}" >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).not.toContain(FORK_CODE);
  });

  it('a variable the script appends to with `+=`: the old reading stays', () => {
    const wf = commented(
      step([
        'branch="${{ github.event.pull_request.head.ref }}"',
        'branch+="$SUFFIX"',
        'echo "head_ref=$branch" >> "$GITHUB_OUTPUT"',
      ]),
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it.each([
    [
      'loads another file',
      "await require('./.github/scripts/pick.js')({ core, github, context });",
    ],
    ['hands `core` to a function', 'await pick(core, github);'],
    ['takes `setOutput` out of `core`', 'const { setOutput } = core;'],
  ])('a github-script step that also %s: the old reading stays', (_name, line) => {
    const wf = commented(
      [
        '      - id: pr',
        '        uses: actions/github-script@v7',
        '        with:',
        '          script: |',
        "            core.setOutput('head_ref', context.payload.pull_request.head.ref);",
        `            ${line}`,
      ],
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('a value the step never assigns: the old reading stays', () => {
    const wf = commented(step(['echo "head_ref=$PICKED" >> "$GITHUB_OUTPUT"']), [
      'ref: ${{ steps.pr.outputs.head_ref }}',
    ]);
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('a github-script output set from a variable the scan cannot follow: the old reading stays', () => {
    const wf = commented(
      [
        '      - id: pr',
        '        uses: actions/github-script@v7',
        '        with:',
        '          script: |',
        '            const picked = await pick(github, context);',
        "            core.setOutput('head_ref', picked);",
      ],
      ['ref: ${{ steps.pr.outputs.head_ref }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });

  it('a name output with the head repository from the same step: the head', () => {
    const wf = commented(
      step([
        'echo "head=${{ github.event.pull_request.head.ref }}" >> "$GITHUB_OUTPUT"',
        'echo "head_repo=${{ github.event.pull_request.head.repo.full_name }}" >> "$GITHUB_OUTPUT"',
      ]),
      [...OUT, 'repository: ${{ steps.pr.outputs.head_repo }}']
    );
    expect(rulesOf(wf)).toContain(FORK_CODE);
  });
});

describe('workflow_run: the branch of the run that finished', () => {
  const afterRun = (checkoutWith: string[]) =>
    [
      'on:',
      '  workflow_run:',
      '    workflows: [CI]',
      '    types: [completed]',
      'jobs:',
      '  fix:',
      "    if: github.event.workflow_run.conclusion == 'failure'",
      '    runs-on: ubuntu-latest',
      '    permissions:',
      '      contents: write',
      '      pull-requests: write',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '        with:',
      ...checkoutWith.map((l) => `          ${l}`),
      ...AGENT,
      '',
    ].join('\n');
  const BRANCH = 'ref: ${{ github.event.workflow_run.head_branch }}';

  it('head_branch with no repository: no head checkout', () => {
    expect(signalsOf(afterRun([BRANCH]))).not.toMatch(HEAD_SIGNAL);
  });

  it('head_branch with the head repository: the head', () => {
    const wf = afterRun([
      BRANCH,
      'repository: ${{ github.event.workflow_run.head_repository.full_name }}',
    ]);
    expect(signalsOf(wf)).toMatch(HEAD_SIGNAL);
  });

  it('head_sha: the head', () => {
    expect(signalsOf(afterRun(['ref: ${{ github.event.workflow_run.head_sha }}']))).toMatch(
      HEAD_SIGNAL
    );
  });
});

describe('what the finding says once the false checkout is gone', () => {
  it('a prompt that takes the pull request title is steered by its text, not by its code', () => {
    const agent = AGENT.map((l) =>
      l.includes('prompt:')
        ? '          prompt: "Fix what this asks for: ${{ github.event.pull_request.title }}"'
        : l
    );
    const s = signalsOf(labeled([`ref: ${NAME}`], [], agent));
    expect(s).toMatch(/the outsider's issue or pull request text/);
    expect(s).not.toMatch(/the outsider's pull request code/);
  });

  it('with the head repository the same job is steered by the code', () => {
    const agent = AGENT.map((l) =>
      l.includes('prompt:')
        ? '          prompt: "Fix what this asks for: ${{ github.event.pull_request.title }}"'
        : l
    );
    const s = signalsOf(labeled([`ref: ${NAME}`, `repository: ${HEAD_REPO}`], [], agent));
    expect(s).toMatch(/the outsider's pull request code/);
  });
});

describe('an allowlist script after a branch-name checkout is still a gate', () => {
  const NO_GATE = /no effective actor gate|untrusted trigger, no gate/;
  const mention = (pre: string[]) =>
    [
      'on:',
      '  issue_comment:',
      '    types: [created, edited]',
      'jobs:',
      '  check-mention:',
      '    runs-on: ubuntu-latest',
      '    outputs:',
      '      result: ${{ steps.check.outputs.result }}',
      '    steps:',
      ...pre,
      '      - id: check',
      '        uses: actions/github-script@v7',
      '        with:',
      '          script: |',
      "            const fs = require('fs');",
      '            let allowedUsers = [];',
      "            try { allowedUsers = JSON.parse(fs.readFileSync('.github/controllers.json', 'utf8')); }",
      "            catch (error) { allowedUsers = ['owner-a']; }",
      '            return { qualifiedMention: allowedUsers.includes(context.actor) };',
      '  respond:',
      '    needs: check-mention',
      '    if: fromJSON(needs.check-mention.outputs.result).qualifiedMention == true',
      '    runs-on: ubuntu-latest',
      '    permissions:',
      '      contents: read',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - name: Run Claude Code',
      '        env:',
      '          CLAUDE_CODE_OAUTH_TOKEN: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}',
      '          SEARCH_API_KEY: ${{ secrets.SEARCH_API_KEY }}',
      '          REQUEST: ${{ github.event.comment.body }}',
      '        run: |',
      '          claude -p "$REQUEST" --permission-mode bypassPermissions',
      '',
    ].join('\n');
  const checkout = (lines: string[]) => [
    '      - uses: actions/checkout@v4',
    '        with:',
    ...lines.map((l) => `          ${l}`),
  ];

  it('the list is read from a branch of this repository: a gate', () => {
    expect(signalsOf(mention(checkout(['ref: ${{ github.head_ref }}'])))).not.toMatch(NO_GATE);
  });

  it('the list is read from the head SHA: not a gate', () => {
    expect(
      signalsOf(mention(checkout(['ref: ${{ github.event.pull_request.head.sha }}'])))
    ).toMatch(NO_GATE);
  });
});

describe('bounded work on hostile input', () => {
  it('a step that writes one output from 20,000 variables stays fast', () => {
    const run = Array.from({ length: 20_000 }, (_, i) => `v${i}="$v${i + 1}"`);
    const pre = [
      '      - id: pr',
      '        run: |',
      ...run.map((l) => `          ${l}`),
      '          echo "head_ref=$v0 ${{ github.head_ref }}" >> "$GITHUB_OUTPUT"',
    ];
    const wf = commented(pre, ['ref: ${{ steps.pr.outputs.head_ref }}']);
    const t0 = performance.now();
    scan(wf);
    expect(performance.now() - t0).toBeLessThan(3000);
  });

  it('40 writes of one output, each 1,900 characters of redirects and spaces, stay fast', () => {
    // Under the size the name test reads (100,000 characters), so the test reaches it.
    const line = `echo "head_ref=${'> '.repeat(950)}"`;
    const pre = [
      '      - id: pr',
      '        run: |',
      ...Array.from({ length: 40 }, () => `          ${line}`),
      '          echo "head_ref=${{ github.head_ref }}" >> "$GITHUB_OUTPUT"',
    ];
    const wf = commented(pre, ['ref: ${{ steps.pr.outputs.head_ref }}']);
    const t0 = performance.now();
    scan(wf);
    expect(performance.now() - t0).toBeLessThan(3000);
  });

  it('500 checkouts that each read another output of one long step stay fast', () => {
    const pre = [
      '      - id: pr',
      '        run: |',
      ...Array.from({ length: 1_500 }, (_, i) => `          v${i}="$w${i}"`),
      ...Array.from(
        { length: 500 },
        (_, i) => `          echo "head_ref${i}=$v${i} \${{ github.head_ref }}" >> "$GITHUB_OUTPUT"`
      ),
    ];
    const checkouts = Array.from({ length: 500 }, (_, i) => [
      '      - uses: actions/checkout@v4',
      '        with:',
      `          ref: \${{ steps.pr.outputs.head_ref${i} }}`,
    ]).flat();
    const wf = commented([...pre, ...checkouts], ['fetch-depth: 0']);
    const t0 = performance.now();
    scan(wf);
    expect(performance.now() - t0).toBeLessThan(5000);
  });

  it('a 1 MB ref and a 1 MB repository stay fast', () => {
    const big = '${{ github.head_ref }} '.repeat(45_000);
    const wf = labeled([`ref: "${big}"`, `repository: "${'a/'.repeat(500_000)}"`]);
    const t0 = performance.now();
    scan(wf);
    expect(performance.now() - t0).toBeLessThan(3000);
  });
});
