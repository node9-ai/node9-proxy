// Three misses found by a hand review of the hosted scan (2026-12-07). WRITTEN BEFORE THE FIX:
// every "now counted" case fails on 2.85.0, and every "stays" case pins the polarity the change
// must keep. Fixtures are synthetic, cut down from two hand-checked repositories.
//
//   1  A mention router: a stranger's comment reaches a repository-local agent action through an
//      earlier step's output (`request_text: ${{ steps.context.outputs.body }}`), and the action
//      runs with `permission_mode: approve-all` (every tool call approved, a shell included).
//      Graded advisory: no reach was seen and no shell.
//   2  Its note said "An AI agent runs on pull requests, with no secrets for strangers" because the
//      caller also listed `pull_request`, while `issues`, `issue_comment` and `discussion` run with
//      the repository's secrets.
//   3  An agent that runs after a pull request is merged (fw#481 S7 gate) and reads that pull
//      request: graded as held by its gate. The merge gate decides who starts it, but the agent then
//      reads what the pull request's author wrote. Gates round B, started by a merge: medium.

import { describe, it, expect } from 'vitest';
import { scanTree } from '../ci-check';
import { SEVERITY_RANK, type CiFinding, type RepoTree } from '../ci-check/types';

const tree = (files: Record<string, string>): RepoTree => ({
  source: 'owner/repo',
  notes: [],
  files: Object.entries(files).map(([path, content]) => ({ path, content })),
});
const ci2 = (files: Record<string, string>, file: string): CiFinding => {
  const f = scanTree(tree(files)).findings.find(
    (x) => x.rule === 'CI-2.injectable-workflow' && x.file === file
  );
  expect(f, `CI-2 finding on ${file}`).toBeDefined();
  return f!;
};

// --- 1 and 2: the mention router -------------------------------------------------------------

const ENTRY = '.github/workflows/entry.yml';
const ROUTER = '.github/workflows/router.yml';

/** The thin caller: the events, a broad mention pre-filter, and the secrets. */
const entry = (events = ['issues', 'issue_comment', 'pull_request', 'discussion']) =>
  [
    'on:',
    ...events.flatMap((e) => [`  ${e}:`, '    types: [created, opened]']),
    'permissions:',
    '  contents: write',
    '  issues: write',
    '  id-token: write',
    'jobs:',
    '  bot:',
    "    if: contains(toJSON(github.event), '@helper-bot')",
    `    uses: ./${ROUTER}`,
    '    secrets:',
    '      BOT_PAT: ${{ secrets.BOT_PAT }}',
    '      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}',
    '',
  ].join('\n');

/** The reusable router: a step reads the event file, a provider resolver, and the agent action. */
const router = ({ mode = 'approve-all', request = 'steps.context.outputs.body' } = {}) =>
  [
    'on:',
    '  workflow_call:',
    '    secrets:',
    '      BOT_PAT:',
    '        required: false',
    '      ANTHROPIC_API_KEY:',
    '        required: false',
    'permissions:',
    '  contents: write',
    '  issues: write',
    '  id-token: write',
    'jobs:',
    '  portal:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      body: ${{ steps.context.outputs.body }}',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - name: Pick a provider',
    '        id: provider',
    '        uses: ./.github/actions/pick-provider',
    '        with:',
    '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
    '      - name: Read the event',
    '        id: context',
    '        run: node tools/read-event.js',
    '      - name: Run the bot',
    '        uses: ./.github/actions/run-bot',
    '        with:',
    '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
    '          github_token: ${{ secrets.BOT_PAT }}',
    `          permission_mode: ${mode}`,
    '          prompt: triage',
    `          request_text: \${{ ${request} }}`,
    '',
  ].join('\n');

const routerFinding = (opts?: Parameters<typeof router>[0], events?: string[]) =>
  ci2({ [ENTRY]: entry(events), [ROUTER]: router(opts) }, ROUTER);

describe("1: a mention router hands a stranger's comment to an approve-all agent", () => {
  it('the full shape: high, with the reach and the shell named', () => {
    const f = routerFinding();
    expect(f.severity).toBe('high');
    const s = f.signals.join(' | ');
    expect(s).toMatch(/earlier step's output/);
    expect(s).toMatch(/`Bash`/);
    expect(s).toMatch(/no effective actor gate/);
  });

  it('the comment text alone reaches the agent: counted without the shell (medium)', () => {
    const f = routerFinding({ mode: 'approve-reads' });
    expect(f.severity).toBe('medium');
    expect(f.signals.join(' | ')).not.toMatch(/`Bash`/);
  });

  it.each(['approve-all', 'bypassPermissions'])(
    '`permission_mode: %s` on a wrapper agent is an unrestricted shell',
    (mode) => {
      // The output here is a route name, not item text: no reach, so only the tools change.
      const f = routerFinding({ mode, request: 'steps.context.outputs.route' });
      expect(f.signals.join(' | ')).toMatch(/broad\/write-capable tools: `Bash`/);
    }
  );

  it.each(['approve-reads', 'deny-all', '${{ inputs.mode }}'])(
    '`permission_mode: %s` is not a shell',
    (mode) => {
      const f = routerFinding({ mode, request: 'steps.context.outputs.route' });
      expect(f.signals.join(' | ')).not.toMatch(/`Bash`/);
    }
  );

  it('an output that is not item text (a route name) is no reach: stays advisory', () => {
    expect(routerFinding({ request: 'steps.context.outputs.route' }).severity).toBe('advisory');
  });

  it("another job's output (`needs.*.outputs.body`) is not counted: a later job may be held by a check the scan cannot read", () => {
    const wf = router({ request: 'needs.portal.outputs.body' })
      .replace('  portal:', '  portal:\n    if: true')
      .concat(
        [
          '  act:',
          '    needs: portal',
          '    runs-on: ubuntu-latest',
          '    steps:',
          '      - uses: ./.github/actions/run-bot',
          '        with:',
          '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
          '          prompt: answer',
          '          request_text: ${{ needs.portal.outputs.body }}',
          '',
        ].join('\n')
      );
    const f = ci2({ [ENTRY]: entry(), [ROUTER]: wf }, ROUTER);
    expect(f.severity).toBe('advisory');
  });

  it("an agent step's own output is not item text read by a later agent", () => {
    const wf = router().replace(
      '        run: node tools/read-event.js',
      [
        '        uses: ./.github/actions/run-bot',
        '        with:',
        '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
        '          prompt: summarize-the-changelog',
      ].join('\n')
    );
    const f = ci2({ [ENTRY]: entry(), [ROUTER]: wf }, ROUTER);
    expect(f.signals.join(' | ')).not.toMatch(/earlier step's output/);
  });

  it('the finding points at the agent that takes the prompt, not at the provider resolver', () => {
    const content = router();
    const f = routerFinding();
    const want = content.split('\n').findIndex((l) => l.includes('./.github/actions/run-bot')) + 1;
    expect(f.line).toBe(want);
  });

  it.each(['body-hash', 'title-length', 'request-id', 'bodyless', 'body_html'])(
    'an output whose name only starts like item text (`%s`) is no reach',
    (name) => {
      const f = routerFinding({ request: `steps.context.outputs.${name}` });
      expect(f.severity).toBe('advisory');
    }
  );

  it.each(['comment-body', 'BODY', 'issue_title', 'pr_body'])(
    'an item-text output (`%s`) is reach',
    (name) => {
      expect(routerFinding({ request: `steps.context.outputs.${name}` }).severity).toBe('high');
    }
  );

  it('the step id is matched without case, as GitHub does', () => {
    expect(routerFinding({ request: 'steps.Context.outputs.body' }).severity).toBe('high');
  });

  it('many references to one output behind a large earlier agent step stay fast', () => {
    const big = 'x'.repeat(500_000);
    const wf = router({ request: 'steps.context.outputs.body' })
      .replace(
        '      - name: Pick a provider',
        [
          '      - name: An earlier agent',
          '        id: early',
          '        env:',
          '          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}',
          `        run: echo ${big} && claude -p "\${{ github.event.comment.body }}"`,
          '      - name: Pick a provider',
        ].join('\n')
      )
      .replace(
        '          prompt: triage',
        `          prompt: triage\n          notes: "${'${{ steps.early.outputs.body }} '.repeat(20_000)}"`
      );
    const t0 = Date.now();
    ci2({ [ENTRY]: entry(), [ROUTER]: wf }, ROUTER);
    expect(Date.now() - t0).toBeLessThan(3_000);
  });
});

describe('2: the note does not say "no secrets" for issue, comment or discussion events', () => {
  it('an advisory router on issues + comments + pull requests: says strangers can start it, with secrets', () => {
    const f = routerFinding({ request: 'steps.context.outputs.route' });
    expect(f.severity).toBe('advisory');
    expect(f.explain!.headline).not.toMatch(/no secrets for strangers|cannot start/);
    expect(f.explain!.headline).toBe(
      'Strangers can start this AI agent, but what they write does not reach it'
    );
    expect(f.explain!.happens).toMatch(/with this repository's secrets/);
    expect(f.explain!.happens).not.toMatch(/read-only token and no secrets/);
  });

  it.each([['issues'], ['issue_comment'], ['discussion'], ['discussion_comment']])(
    '`%s` next to `pull_request`: not the pull-request-only note',
    (ev) => {
      const f = routerFinding({ request: 'steps.context.outputs.route' }, [ev, 'pull_request']);
      expect(f.explain!.headline).not.toMatch(/no secrets for strangers/);
    }
  );

  it('a plain pull_request caller keeps the pull-request note', () => {
    const f = routerFinding({ request: 'steps.context.outputs.route' }, ['pull_request']);
    expect(f.severity).toBe('advisory');
    expect(f.explain!.headline).toBe(
      'An AI agent runs on pull requests, with no secrets for strangers'
    );
  });

  it('a fork review event next to pull_request keeps the pull-request note (it gets no secrets either)', () => {
    const f = routerFinding({ request: 'steps.context.outputs.route' }, [
      'pull_request',
      'pull_request_review_comment',
    ]);
    expect(f.explain!.headline).toBe(
      'An AI agent runs on pull requests, with no secrets for strangers'
    );
  });
});

// --- 3: an agent after a merge reads the merged pull request -------------------------------

const MERGED = '.github/workflows/after-merge.yml';
const afterMerge = ({
  event = 'pull_request_target',
  types = '[closed]',
  jobIf = 'github.event.pull_request.merged == true',
  handle = true,
  mode = 'approve-all',
} = {}) =>
  [
    'on:',
    `  ${event}:`,
    `    types: ${types}`,
    '  workflow_dispatch:',
    'permissions:',
    '  contents: write',
    '  id-token: write',
    'jobs:',
    '  record:',
    `    if: ${jobIf}`,
    '    runs-on: ubuntu-latest',
    // The job env reaches the action too: with the number there, the agent has the handle.
    ...(handle ? ['    env:', '      PR_NUMBER: ${{ github.event.pull_request.number }}'] : []),
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - name: Record the merged pull request',
    '        uses: ./.github/actions/run-bot',
    '        with:',
    '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
    `          permission_mode: ${mode}`,
    '          prompt: record-merged-pr',
    ...(handle ? ['          target_number: ${{ env.PR_NUMBER }}'] : []),
    '',
  ].join('\n');

describe('3: an agent that runs after a merge and reads the merged pull request', () => {
  it('merged gate, the agent reads the pull request, with a shell: medium, steered by the merge', () => {
    const f = ci2({ [MERGED]: afterMerge() }, MERGED);
    expect(f.severity).toBe('medium');
    expect(f.signals.join(' | ')).toMatch(/a maintainer merging or closing the pull request/);
    expect(f.explain!.headline).toMatch(/once a maintainer acts/);
    expect(f.explain!.headline).not.toMatch(/strangers cannot start today/);
  });

  it('the merge gate still decides who starts it: never above medium', () => {
    const f = ci2(
      {
        [MERGED]: afterMerge({
          jobIf:
            "github.event.pull_request.merged == true && github.event.pull_request.base.ref == 'main'",
        }),
      },
      MERGED
    );
    expect(SEVERITY_RANK[f.severity]).toBe(SEVERITY_RANK.medium);
  });

  it('the same-repo-or-merged gate of the hand-checked workflow: medium', () => {
    const jobIf =
      "github.event_name == 'workflow_dispatch' || github.event.pull_request.head.repo.full_name == github.repository || github.event.pull_request.merged == true";
    expect(ci2({ [MERGED]: afterMerge({ jobIf }) }, MERGED).severity).toBe('medium');
  });

  it('plain `pull_request: closed` stays out (a fork run gets no secrets)', () => {
    const f = ci2({ [MERGED]: afterMerge({ event: 'pull_request' }) }, MERGED);
    expect(f.severity).toBe('advisory');
  });

  it('an agent that reads nothing from the pull request stays a note', () => {
    const f = ci2({ [MERGED]: afterMerge({ handle: false }) }, MERGED);
    expect(f.severity).toBe('advisory');
  });

  it('an agent with nothing to write with stays a note', () => {
    const wf = afterMerge({ mode: 'deny-all' }).replace(
      '  contents: write\n  id-token: write',
      '  contents: read'
    );
    expect(ci2({ [MERGED]: wf }, MERGED).severity).toBe('advisory');
  });
});
