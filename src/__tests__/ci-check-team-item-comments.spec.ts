// An outsider's comment on the team's own pull request or issue (2026-12-28). WRITTEN BEFORE THE
// IMPLEMENTATION.
//
// A review agent runs on the team's own pull requests. Its prompt tells it to fetch the pull
// request's comments first. On a public repository anyone can comment on any pull request, so a
// stranger's comment waits there until a team member pushes the next commit, and the agent then
// reads it with whatever power it has. The steered grade never looked: behind a same-repository
// or trusted-author gate it stopped ("what the agent reads is the team's"), and a plain
// `pull_request` was no start at all (a fork's run has no secrets; a team pull request's has).
//
// The rule: a comment fetch the agent is told to run (in its own text, or in a repository file a
// step of its job names), no author filter in that text, a start a second person makes after the
// comment exists, and a shell or a code tool with a token behind it. Medium, never more.
//
// Every fixture is synthetic: made-up names, paths and prompt text.

import { describe, it, expect, afterAll } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { execFileSync } from 'child_process';
import { scanTree } from '../ci-check';
import { readGitRefTree, readLocalTree } from '../ci-check/fetch';
import { analyzeWorkflow, promptFilePathsOf } from '../ci-check/workflows';
import { tierOf } from '../ci-check/tier';
import type { CiFinding } from '../ci-check/types';

const WF = '.github/workflows/review.yml';
const ci2 = (wf: string) => analyzeWorkflow(WF, wf);
const sev = (wf: string) => ci2(wf)?.severity ?? 'none';
const signals = (f: CiFinding | null | undefined) => (f?.signals ?? []).join(' | ');

const SAME_REPO = 'github.event.pull_request.head.repo.full_name == github.repository';
const FETCH = 'gh pr view ${{ github.event.pull_request.number }} --json comments';
const SHELL = '--allowedTools "Bash,Read,Edit"';
const READ_ONLY = '--allowedTools "Read,Grep,Bash(gh pr view:*),Bash(gh pr comment:*)"';

interface Shape {
  on?: string;
  jobIf?: string;
  perms?: string[];
  before?: string[];
  agent?: string[];
  prompt?: string;
  tools?: string;
}

const PR_SYNC = ['  pull_request:', '    types: [opened, synchronize]'].join('\n');

/** A review job. By default: claude-code-action with a shell, on a team pull request's push. */
function review(s: Shape = {}): string {
  const prompt = s.prompt ?? `Review this pull request. First read the discussion: ${FETCH}`;
  const agent = s.agent ?? [
    '      - uses: anthropics/claude-code-action@v1',
    '        with:',
    '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
    `          claude_args: ${JSON.stringify(s.tools ?? SHELL)}`,
    `          prompt: ${JSON.stringify(prompt)}`,
  ];
  return [
    'on:',
    s.on ?? PR_SYNC,
    'jobs:',
    '  review:',
    ...(s.jobIf === undefined ? [`    if: ${SAME_REPO}`] : s.jobIf ? [`    if: ${s.jobIf}`] : []),
    '    runs-on: ubuntu-latest',
    '    permissions:',
    ...(s.perms ?? ['contents: write', 'pull-requests: write']).map((p) => `      ${p}`),
    '    steps:',
    '      - uses: actions/checkout@v4',
    ...(s.before ?? []),
    ...agent,
    '',
  ].join('\n');
}

describe('a comment fetch on a team pull request', () => {
  it('same-repository gate, a push, a shell, the fetch in the prompt: medium', () => {
    const f = ci2(review());
    expect(f?.severity).toBe('medium');
    expect(f && tierOf(f)).toBe('alert');
    expect(signals(f)).toMatch(/comments, which anyone can write/);
    expect(signals(f)).toMatch(/a shell/);
    expect(f?.fix).toMatch(/where they are fetched/);
  });

  it("says whose text it is: the comments are a stranger's, the code is the team's", () => {
    const f = ci2(review());
    const report = [f?.explain?.headline, f?.explain?.happens, ...(f?.explain?.fix ?? [])].join(
      ' '
    );
    expect(report).toMatch(/comment/i);
    expect(report).not.toMatch(/fork/i);
    expect(report).not.toMatch(/outsider's (?:issue or )?pull request/i);
    expect(signals(f)).not.toMatch(/outsider's (?:issue or )?pull request/i);
    expect(report).not.toMatch(/not a checkout/i);
  });

  it('no gate at all on a plain pull_request: a team pull request still runs with secrets', () => {
    expect(sev(review({ jobIf: '' }))).toBe('medium');
    expect(sev(review({ jobIf: '', on: '  pull_request:' }))).toBe('medium');
    expect(sev(review({ jobIf: '', on: '  pull_request:\n    types: [ready_for_review]' }))).toBe(
      'medium'
    );
  });

  it('without the fetch the same job keeps the grade it had', () => {
    const plain = { prompt: 'Review this pull request and post one summary.' };
    expect(sev(review(plain))).not.toBe('medium');
    expect(sev(review({ ...plain, jobIf: '' }))).toBe('advisory');
  });

  it('the Cursor CLI as the agent', () => {
    const agent = [
      '      - env:',
      '          CURSOR_API_KEY: ${{ secrets.CURSOR_API_KEY }}',
      '          GH_TOKEN: ${{ github.token }}',
      '        run: |',
      '          cursor-agent -p --force "Review this pull request.',
      '          Get existing comments: gh pr view --json comments"',
    ];
    expect(sev(review({ agent }))).toBe('medium');
    // Without the approvals-off flag the scan grants the run no tools: nothing to steer with.
    const tame = agent.map((l) => l.replace(' --force', ''));
    expect(sev(review({ agent: tame }))).not.toBe('medium');
  });

  it('a trusted-author gate on pull_request_target', () => {
    const on = ['  pull_request_target:', '    types: [opened, synchronize]'].join('\n');
    const jobIf = "github.event.pull_request.author_association == 'MEMBER'";
    const f = ci2(review({ on, jobIf }));
    expect(f?.severity).toBe('medium');
    expect(signals(f)).toMatch(/comments, which anyone can write/);
  });

  it('an issue behind a trusted-author gate, started by a label', () => {
    const on = ['  issues:', '    types: [labeled]'].join('\n');
    const jobIf = "github.event.issue.author_association == 'OWNER'";
    const prompt =
      'Implement issue ${{ github.event.issue.number }}. Run gh issue view ${{ github.event.issue.number }} --comments first.';
    const f = ci2(review({ on, jobIf, prompt, perms: ['contents: write', 'issues: write'] }));
    expect(f?.severity).toBe('medium');
    const opened = ['  issues:', '    types: [opened]'].join('\n');
    expect(sev(review({ on: opened, jobIf, prompt }))).not.toBe('medium');
  });

  it('is never more than medium, whatever starts it', () => {
    for (const types of ['labeled', 'synchronize', 'reopened', 'edited', 'ready_for_review']) {
      const on = `  pull_request:\n    types: [${types}]`;
      expect(sev(review({ on })), types).toBe('medium');
    }
  });
});

describe('what counts as a fetch', () => {
  const withPrompt = (prompt: string) => sev(review({ prompt }));
  it('gh pr view and gh issue view that name comments or reviews', () => {
    for (const cmd of [
      'gh pr view 12 --comments',
      'gh pr view 12 -c',
      'gh pr view --json title,body,comments',
      'gh pr view "$PR" --repo "$REPO" --json reviews',
      'gh pr view $PR --json latestReviews,files',
      'gh issue view 7 --comments',
      'gh issue view 7 --json title,comments',
    ])
      expect(withPrompt(`Before you start, run \`${cmd}\`.`), cmd).toBe('medium');
  });
  it('gh api on the comments or reviews of an item', () => {
    for (const cmd of [
      'gh api repos/${{ github.repository }}/issues/${{ github.event.pull_request.number }}/comments',
      'gh api "repos/$REPO/pulls/$PR/comments" --paginate',
      'gh api /repos/acme/widgets/pulls/12/reviews',
    ])
      expect(withPrompt(`Read the earlier feedback with ${cmd} and do not repeat it.`), cmd).toBe(
        'medium'
      );
  });
  it('a GitHub MCP comment tool named in the prompt', () => {
    expect(withPrompt('Call mcp__github__get_pull_request_comments before you review.')).toBe(
      'medium'
    );
    expect(withPrompt('Use mcp__github__get_issue_comments to see the discussion.')).toBe('medium');
  });
  it('not a view that asks for other fields', () => {
    expect(withPrompt('Run gh pr view 12 --json title,body,files and review the diff.')).not.toBe(
      'medium'
    );
    expect(withPrompt('Run gh pr diff 12 and gh pr view 12.')).not.toBe('medium');
  });
  it('not a call that posts: a write method or a body field', () => {
    for (const cmd of [
      'gh api repos/acme/widgets/issues/12/comments -f body="Reviewed."',
      'gh api -X POST repos/acme/widgets/issues/12/comments --input review.json',
      'gh api --method PATCH repos/acme/widgets/pulls/12/comments/3 -F body=@out.md',
      'gh api --method post repos/acme/widgets/pulls/12/comments',
    ])
      expect(withPrompt(`When you are done, post the result: ${cmd}`), cmd).not.toBe('medium');
  });
  it('not a call that keeps only ids or a count', () => {
    for (const cmd of [
      'gh api "repos/$REPO/issues/$PR/comments" --jq \'.[] | select(.body | startswith("<!-- bot -->")) | .id\'',
      'gh pr view "$PR" --json reviews --jq \'[.reviews[] | select(.state == "APPROVED")] | length\'',
      'gh pr view "$PR" --json comments | jq ".comments | length"',
    ])
      expect(withPrompt(`To find the earlier summary, run ${cmd}`), cmd).not.toBe('medium');
  });
});

describe('review round: shapes that are not a fetch, and a job no team item reaches', () => {
  it('a `-c` that belongs to a command after a pipe is not the comments flag', () => {
    const count = "gh pr view 12 --json labels --jq '.labels[].name' | grep -c ready";
    expect(sev(review({ prompt: `Check the labels first: ${count}` }))).not.toBe('medium');
    // The flag of the view itself still counts.
    expect(sev(review({ prompt: 'Read it: `gh pr view 12 -c | head -200`' }))).toBe('medium');
  });
  it('a flag named in the sentence after the command is not a flag of the command', () => {
    const told =
      'Run `gh pr view 12 --json files` first; never pass --comments or --json comments.';
    expect(sev(review({ prompt: told }))).not.toBe('medium');
    // The same flags inside the command still count, quoted or not.
    expect(sev(review({ prompt: 'Run `gh pr view 12 --json "files,comments"` first.' }))).toBe(
      'medium'
    );
  });
  it('a plain pull_request job only forks reach is not a team item', () => {
    for (const fork of [
      'github.event.pull_request.head.repo.full_name != github.repository',
      'github.event.pull_request.head.repo.fork == true',
      'github.event.pull_request.head.repo.fork',
    ])
      expect(sev(review({ jobIf: fork })), fork).not.toBe('medium');
  });
});

describe('guards', () => {
  it('a job that never runs', () => {
    expect(sev(review({ jobIf: 'false' }))).not.toBe('medium');
    expect(sev(review({ jobIf: '${{ false }}' }))).not.toBe('medium');
  });
  it('a pull request that was only just opened holds no comment yet', () => {
    expect(sev(review({ on: '  pull_request:\n    types: [opened]' }))).not.toBe('medium');
    const jobIf = `${SAME_REPO} && github.event.action == 'opened'`;
    expect(sev(review({ jobIf }))).not.toBe('medium');
  });
  it('an author filter next to the fetch', () => {
    for (const cmd of [
      `${FETCH} --jq '.comments[] | select(.author.login == "acme-bot") | .body'`,
      `${FETCH} --jq '.comments[] | select(.authorAssociation == "MEMBER") | .body'`,
      'gh api repos/acme/widgets/issues/12/comments --jq \'.[] | select(.author_association == "OWNER") | .body\'',
    ])
      expect(sev(review({ prompt: `Read the maintainers' notes: ${cmd}` })), cmd).not.toBe(
        'medium'
      );
  });
  it('tools that only read and post a review: a note, as before', () => {
    const before = ci2(review({ tools: READ_ONLY, prompt: 'Review this pull request.' }));
    const after = ci2(review({ tools: READ_ONLY }));
    expect(after?.severity ?? 'none').toBe(before?.severity ?? 'none');
    expect(after?.severity).not.toBe('medium');
  });
  it("a step that runs the pull request's own code is not the agent's reach", () => {
    // On an outsider's pull request that code is the outsider's. Here it is the team's, and a
    // comment cannot change what a step runs: the agent itself only reads.
    const wf = review({ tools: READ_ONLY }).replace(
      '      - uses: actions/checkout@v4',
      [
        '      - uses: actions/checkout@v4',
        '        with:',
        '          ref: ${{ github.event.pull_request.head.sha }}',
        '      - run: bash scripts/prepare-review.sh',
      ].join('\n')
    );
    expect(wf).toMatch(/prepare-review/);
    expect(sev(wf)).not.toBe('medium');
  });
  it('a generated agentic-workflow run keeps its grade', () => {
    const agent = (prompt: string) => [
      '      - env:',
      '          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}',
      '        run: |',
      '          sudo -E awf --allow-domains api.anthropic.com --log-level info \\',
      `            -- claude -p --dangerously-skip-permissions "${prompt}"`,
    ];
    const withFetch = sev(review({ agent: agent('Review. Run gh pr view 1 --json comments') }));
    expect(withFetch).toBe(sev(review({ agent: agent('Review the change') })));
    expect(withFetch).not.toBe('medium');
  });
  // Until 2026-12-31 the fetch changed nothing here. The action's own write check makes this a job
  // a maintainer starts, and an agent told to fetch the comments reads the thread, as one that is
  // handed the item's number does (ci-check-maintainer-text.spec.ts).
  it('a comment trigger held by the action itself: the thread grade, not the team-item one', () => {
    const on = '  issue_comment:\n    types: [created]';
    const open = (prompt: string) =>
      ci2(review({ on, jobIf: '', prompt: `${prompt} \${{ github.event.comment.body }}` }));
    const withFetch = open('Answer the comment. Run gh pr view 12 --json comments first.');
    expect(open('Answer the comment.')?.severity).toBe('advisory');
    expect(withFetch?.severity).toBe('high');
    expect(signals(withFetch)).not.toMatch(/comments, which anyone can write/);
  });
  it("an outsider's item behind an actor gate keeps its own grade and sentence", () => {
    const on = '  issue_comment:\n    types: [created]';
    const jobIf = "github.event.comment.author_association == 'MEMBER'";
    const prompt = `Fix issue \${{ github.event.issue.number }}. Run gh issue view \${{ github.event.issue.number }} --comments`;
    const f = ci2(review({ on, jobIf, prompt, perms: ['contents: write', 'issues: write'] }));
    expect(f?.severity).toBe('high');
    expect(signals(f)).toMatch(/on an outsider's issue or pull request/);
  });
  it('a reviewer-approved environment holds the run', () => {
    const wf = review().replace('    runs-on:', '    environment: review\n    runs-on:');
    const held = analyzeWorkflow(WF, wf, undefined, undefined, undefined, {
      protected: new Set(['review']),
    });
    expect(held?.severity).not.toBe('medium');
    expect(analyzeWorkflow(WF, wf)?.severity).toBe('medium');
  });
});

describe('the fetch in a repository file a step of the job names', () => {
  const PROMPT_FILE = '.github/prompts/review.md';
  const FILE_TEXT = [
    '# Review',
    '',
    '1. Read the diff.',
    '2. Get existing comments so nothing is repeated:',
    '   `gh pr view <number> --json comments`',
    '',
  ].join('\n');
  const loaded = {
    prompt: 'Follow the instructions.',
    before: [`      - run: cat ${PROMPT_FILE} > "$RUNNER_TEMP/prompt.md"`],
  };
  const scan = (wf: string, files: Record<string, string>) =>
    scanTree({
      source: 'owner/repo',
      notes: [],
      files: [
        { path: WF, content: wf },
        ...Object.entries(files).map(([p, content]) => ({ path: p, content })),
      ],
    }).findings.find((f) => f.rule === 'CI-2.injectable-workflow');

  it('a prompt file an earlier step loads', () => {
    expect(scan(review(loaded), { [PROMPT_FILE]: FILE_TEXT })?.severity).toBe('medium');
  });
  it('loaded by an earlier step and passed on as a step output', () => {
    const wf = review({
      prompt: '${{ steps.load.outputs.prompt }}',
      before: [
        '      - id: load',
        '        run: |',
        `          echo "prompt<<EOF" >> "$GITHUB_OUTPUT"`,
        `          cat "\${{ github.workspace }}/${PROMPT_FILE}" >> "$GITHUB_OUTPUT"`,
        `          echo "EOF" >> "$GITHUB_OUTPUT"`,
      ],
    });
    expect(scan(wf, { [PROMPT_FILE]: FILE_TEXT })?.severity).toBe('medium');
  });
  it('named by the agent step itself', () => {
    const wf = review({ prompt: `Read ./${PROMPT_FILE} and do what it says.` });
    expect(scan(wf, { [PROMPT_FILE]: FILE_TEXT })?.severity).toBe('medium');
  });
  it('a slash command or a skill the prompt starts', () => {
    const wf = review({ prompt: '/review-team-pr ${{ github.event.pull_request.number }}' });
    expect(scan(wf, { '.claude/commands/review-team-pr.md': FILE_TEXT })?.severity).toBe('medium');
    expect(scan(wf, { '.claude/skills/review-team-pr/SKILL.md': FILE_TEXT })?.severity).toBe(
      'medium'
    );
    expect(scan(wf, { '.claude/commands/other.md': FILE_TEXT })?.severity).not.toBe('medium');
  });
  it('a checkout into a folder: the path is read without the folder', () => {
    const wf = review({
      prompt: 'Follow the instructions.',
      before: [`      - run: cat ../trusted/${PROMPT_FILE} > "$RUNNER_TEMP/prompt.md"`],
    });
    expect(scan(wf, { [PROMPT_FILE]: FILE_TEXT })?.severity).toBe('medium');
  });
  it('nothing when the file is not in the repository, or holds no fetch', () => {
    expect(scan(review(loaded), {})?.severity).not.toBe('medium');
    expect(
      scan(review(loaded), { [PROMPT_FILE]: '# Review\n\nRead the diff.\n' })?.severity
    ).not.toBe('medium');
  });
  it('nothing when the file filters by author', () => {
    const filtered = FILE_TEXT.replace(
      '--json comments`',
      '--json comments --jq \'.comments[] | select(.authorAssociation == "MEMBER")\'`'
    );
    expect(scan(review(loaded), { [PROMPT_FILE]: filtered })?.severity).not.toBe('medium');
  });
  it('not a file every agent loads anyway, or documentation', () => {
    for (const doc of [
      'CLAUDE.md',
      'AGENTS.md',
      'README.md',
      'CONTRIBUTING.md',
      'docs/CHANGELOG.md',
    ]) {
      const wf = review({
        prompt: 'Follow the instructions.',
        before: [`      - run: cat ${doc}`],
      });
      expect(scan(wf, { [doc]: FILE_TEXT })?.severity, doc).not.toBe('medium');
    }
  });
  it('a prompt file whose name starts like an agent file is still a prompt file', () => {
    const named = '.github/prompts/claude-review.txt';
    const wf = review({
      prompt: 'Follow the instructions.',
      before: [
        '      - env:',
        `          TEMPLATE_PATH: ${named}`,
        '        run: cat "$TEMPLATE_PATH"',
      ],
    });
    expect(promptFilePathsOf(wf)).toContain(named);
    expect(scan(wf, { [named]: FILE_TEXT })?.severity).toBe('medium');
  });
  it('a file another job names does not count', () => {
    const wf =
      review({ prompt: 'Review this pull request.' }) +
      [
        '  lint:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        `      - run: cat ${PROMPT_FILE}`,
        '',
      ].join('\n');
    expect(scan(wf, { [PROMPT_FILE]: FILE_TEXT })?.severity).not.toBe('medium');
  });
  it('the analysis of one scan does not leak into the next', () => {
    expect(scan(review(loaded), { [PROMPT_FILE]: FILE_TEXT })?.severity).toBe('medium');
    expect(ci2(review(loaded))?.severity).not.toBe('medium');
  });

  it('lists the paths a workflow names, for the readers', () => {
    const paths = promptFilePathsOf(review(loaded));
    expect(paths).toContain(PROMPT_FILE);
    expect(promptFilePathsOf(review({ prompt: '/review-team-pr 12' }))).toEqual(
      expect.arrayContaining([
        '.claude/commands/review-team-pr.md',
        '.claude/skills/review-team-pr/SKILL.md',
      ])
    );
    // No agent job: nothing to read.
    expect(
      promptFilePathsOf(`on: push\njobs:\n  a:\n    steps:\n      - run: cat ${PROMPT_FILE}\n`)
    ).toEqual([]);
    expect(promptFilePathsOf('not: [yaml')).toEqual([]);
  });
});

describe('the readers fetch the named file', () => {
  const dirs: string[] = [];
  afterAll(() => dirs.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));
  const PROMPT_FILE = '.github/review/instructions.md';
  const repo = () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-team-comments-'));
    dirs.push(tmp);
    const write = (rel: string, text: string) => {
      const p = path.join(tmp, rel);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, text);
    };
    return { tmp, write };
  };
  const wf = review({
    prompt: 'Follow the instructions.',
    before: [`      - run: cat ${PROMPT_FILE} > "$RUNNER_TEMP/prompt.md"`],
  });
  const ci2Of = (fs_: CiFinding[]) => fs_.find((f) => f.rule === 'CI-2.injectable-workflow');

  it('from a working tree and from a git ref, and grades nothing else in it', () => {
    const { tmp, write } = repo();
    write(WF, wf);
    write(PROMPT_FILE, 'Get existing comments: `gh pr view <n> --comments`\n');
    write('.github/review/other.md', 'Get existing comments: `gh pr view <n> --comments`\n');
    const local = readLocalTree(tmp);
    expect(local.files.map((f) => f.path)).toContain(PROMPT_FILE);
    expect(local.files.map((f) => f.path)).not.toContain('.github/review/other.md');
    const r = scanTree(local);
    expect(ci2Of(r.findings)?.severity).toBe('medium');
    expect(r.findings.filter((f) => f.file === PROMPT_FILE)).toEqual([]);
    expect(r.incomplete).toBe(false);
    // The pull request base is read from a git ref: the same file, or a pull request would
    // report the finding as new.
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', tmp, ...a], { stdio: ['ignore', 'pipe', 'ignore'] });
    git('init', '-q');
    git('add', '-A');
    git('-c', 'user.email=t@example.invalid', '-c', 'user.name=t', 'commit', '-qm', 'x');
    const fromGit = scanTree(readGitRefTree(tmp, 'HEAD')!);
    expect(ci2Of(fromGit.findings)?.severity).toBe('medium');
    expect([...fromGit.inspected].sort()).toEqual([...r.inspected].sort());
  });

  it('a large file is not read', () => {
    const { tmp, write } = repo();
    write(WF, wf);
    write(PROMPT_FILE, 'gh pr view <n> --comments\n' + 'x'.repeat(500_000));
    const local = readLocalTree(tmp);
    expect(local.files.map((f) => f.path)).not.toContain(PROMPT_FILE);
    expect(ci2Of(scanTree(local).findings)?.severity).not.toBe('medium');
  });
});

describe('bounded work', () => {
  const timed = (fn: () => void) => {
    const t = Date.now();
    fn();
    return Date.now() - t;
  };
  it('a very long prompt', () => {
    const prompt = 'Read the diff. '.repeat(70_000) + FETCH;
    expect(timed(() => ci2(review({ prompt })))).toBeLessThan(3000);
  });
  it('thousands of path-like words in a step', () => {
    const words = Array.from({ length: 20_000 }, (_, i) => `docs/notes/n${i}.md`).join(' ');
    const wf = review({ before: [`      - run: echo ${words}`] });
    expect(timed(() => promptFilePathsOf(wf))).toBeLessThan(3000);
    expect(promptFilePathsOf(wf).length).toBeLessThanOrEqual(200);
  });
  it('thousands of fetch-like lines with no end', () => {
    const prompt = Array.from({ length: 5000 }, () => 'gh api repos/a/b/issues/').join(' ');
    expect(timed(() => ci2(review({ prompt })))).toBeLessThan(3000);
  });
});
