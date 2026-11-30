// fw#481 S6 and S7 (2026-11-30): two real actor gates the scanner did not see, so a gated agent
// was graded critical with "no effective actor gate". WRITTEN BEFORE THE FIX: each "gated" case
// fails on the code before the change, and each "not gated" case pins the polarity the change
// must keep. Fixtures are synthetic, cut down from the two hand-checked workflows.
//
//   S6  an allowlist script that copies the actor into a local variable first
//       (`userLogin = context.payload.comment.user.login; allowed.includes(userLogin)`)
//   S7  an agent job that runs only on a merged pull request (`merged == true`)

import { describe, it, expect } from 'vitest';
import { scanTree } from '../ci-check';
import { SEVERITY_RANK, type RepoTree } from '../ci-check/types';

const WF = '.github/workflows/agent.yml';
const tree = (files: Record<string, string>): RepoTree => ({
  source: 'owner/repo',
  notes: [],
  files: Object.entries(files).map(([path, content]) => ({ path, content })),
});
const scan = (wf: string) => scanTree(tree({ [WF]: wf }));
const worst = (wf: string) => {
  const r = scan(wf);
  return r.worst ? SEVERITY_RANK[r.worst] : -1;
};
const signals = (wf: string) =>
  scan(wf)
    .findings.flatMap((f) => f.signals)
    .join(' | ');
const NO_GATE = /no effective actor gate|untrusted trigger, no gate/;

// --- S6 -------------------------------------------------------------------------------------

// The agent: a shell with every provider key, started by the gate job's verdict.
const AGENT_JOB = [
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
].join('\n');

/** A mention workflow whose gate job runs `script` (indented by the caller's lines). */
const mentionWorkflow = (script: string[], preSteps: string[] = []) =>
  [
    'on:',
    '  issues:',
    '    types: [opened, edited]',
    '  issue_comment:',
    '    types: [created, edited]',
    'jobs:',
    '  check-mention:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      result: ${{ steps.check.outputs.result }}',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '        with:',
    '          ref: ${{ github.event.repository.default_branch }}',
    ...preSteps,
    '      - id: check',
    '        uses: actions/github-script@v7',
    '        with:',
    '          script: |',
    ...script.map((l) => `            ${l}`),
    AGENT_JOB,
    '',
  ].join('\n');

const LOAD_LIST = [
  "const fs = require('fs');",
  'let allowedUsers = [];',
  "try { allowedUsers = JSON.parse(fs.readFileSync('.github/controllers.json', 'utf8')); }",
  "catch (error) { allowedUsers = ['owner-a']; }",
];
const PER_EVENT = [
  "let userLogin = '';",
  "if (context.eventName === 'issues') {",
  '  userLogin = context.payload.issue.user.login;',
  "} else if (context.eventName === 'issue_comment') {",
  '  userLogin = context.payload.comment.user.login;',
  '}',
];
const VERDICT = [
  'const isAllowed = allowedUsers.includes(userLogin);',
  'console.log(`User: ${userLogin}, Allowed: ${isAllowed}`);',
  "const hasMention = /@agent\\s+please/i.test(context.payload.comment?.body || '');",
  'return { qualifiedMention: isAllowed && hasMention, user: userLogin };',
];

describe('S6: the actor copied into a local variable before the allowlist test', () => {
  it('an alias assigned only from the item authors and an empty string is a gate', () => {
    const wf = mentionWorkflow([...LOAD_LIST, ...PER_EVENT, ...VERDICT]);
    expect(signals(wf)).not.toMatch(NO_GATE);
    expect(worst(wf)).toBeLessThan(SEVERITY_RANK.critical);
  });

  it('optional chaining and an empty-string fallback still read as the actor', () => {
    const wf = mentionWorkflow([
      ...LOAD_LIST,
      "const author = context.payload.comment?.user?.login ?? '';",
      'const isAllowed = allowedUsers.includes(author);',
      'return { qualifiedMention: isAllowed };',
    ]);
    expect(signals(wf)).not.toMatch(NO_GATE);
  });

  it('an alias that is also assigned the comment body is not a gate', () => {
    const wf = mentionWorkflow([
      ...LOAD_LIST,
      ...PER_EVENT,
      'if (!userLogin) userLogin = context.payload.comment.body;',
      ...VERDICT,
    ]);
    expect(signals(wf)).toMatch(NO_GATE);
    expect(worst(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('an alias never assigned in the script is not a gate', () => {
    const wf = mentionWorkflow([...LOAD_LIST, ...VERDICT]);
    expect(signals(wf)).toMatch(NO_GATE);
  });

  it('an alias that is a function parameter is not a gate', () => {
    const wf = mentionWorkflow([
      ...LOAD_LIST,
      'const check = (userLogin) => allowedUsers.includes(userLogin);',
      'const userLogin2 = context.payload.comment.user.login;',
      'return { qualifiedMention: check(context.payload.comment.body) };',
    ]);
    expect(signals(wf)).toMatch(NO_GATE);
  });

  it('a block list read through an alias is not a gate', () => {
    const wf = mentionWorkflow([
      "const blocked = ['spam-bot'];",
      ...PER_EVENT,
      "return { qualifiedMention: blocked.includes(userLogin) ? 'false' : 'true' };",
    ]);
    expect(signals(wf)).toMatch(NO_GATE);
  });

  it('the one addition: a list read after checking out the pull request head is not a gate', () => {
    const wf = mentionWorkflow(
      [...LOAD_LIST, ...PER_EVENT, ...VERDICT],
      ['      - run: gh pr checkout ${{ github.event.issue.number }}']
    );
    expect(signals(wf)).toMatch(NO_GATE);
  });

  it('the one addition holds for the plain `includes(context.actor)` form too', () => {
    const wf = mentionWorkflow(
      [...LOAD_LIST, 'return { qualifiedMention: allowedUsers.includes(context.actor) };'],
      ['      - run: gh pr checkout ${{ github.event.issue.number }}']
    );
    expect(signals(wf)).toMatch(NO_GATE);
  });

  it('L4-b still holds: a gate job that pastes the comment into a shell is not a gate', () => {
    const wf = mentionWorkflow(
      [...LOAD_LIST, ...PER_EVENT, ...VERDICT],
      ['      - run: echo "${{ github.event.comment.body }}" > /tmp/request.txt']
    );
    expect(signals(wf)).toMatch(NO_GATE);
  });
});

// --- S7 -------------------------------------------------------------------------------------

/** A docs agent on `pull_request_target: closed` with a write token and a code-changing tool. */
const mergedWorkflow = (jobIf: string, types = '[closed]') =>
  [
    'on:',
    '  pull_request_target:',
    `    types: ${types}`,
    '    branches: [main]',
    '  issue_comment:',
    '    types: [created]',
    'permissions:',
    '  contents: write',
    'jobs:',
    '  doc-sync:',
    `    if: ${jobIf}`,
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - name: Sync docs',
    '        env:',
    '          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}',
    '          GH_TOKEN: ${{ github.token }}',
    '        run: |',
    '          claude -p "Update the docs for PR ${{ github.event.pull_request.number }}" \\',
    '            --allowedTools "Edit,Write,Read,Bash(git:*),Bash(gh:*)"',
    '',
  ].join('\n');

describe('S7: an agent that runs only on a merged pull request', () => {
  it.each([
    ['== true', 'github.event.pull_request.merged == true'],
    ["== 'true'", "github.event.pull_request.merged == 'true'"],
    [
      'bare, inside &&',
      "github.event.pull_request.merged && github.event.pull_request.base.ref == 'main'",
    ],
  ])('`merged %s` is a gate', (_n, jobIf) => {
    const wf = mergedWorkflow(jobIf);
    expect(signals(wf)).not.toMatch(NO_GATE);
    expect(worst(wf)).toBeLessThan(SEVERITY_RANK.high);
  });

  it.each([
    ['== false', 'github.event.pull_request.merged == false'],
    ['!= true', 'github.event.pull_request.merged != true'],
    ['negated', '!github.event.pull_request.merged'],
  ])('`merged %s` admits the author closing their own PR: not a gate', (_n, jobIf) => {
    expect(worst(mergedWorkflow(jobIf))).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('`merged == true` in one branch of an `||` does not hold the other branch', () => {
    const wf = mergedWorkflow(
      "github.event_name == 'issue_comment' || github.event.pull_request.merged == true"
    );
    expect(worst(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('a merged test chained into another comparison is not a gate', () => {
    expect(
      worst(mergedWorkflow('github.event.pull_request.merged == true == false'))
    ).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });
});

describe('S6 and S7: bounded work on hostile input', () => {
  it('a long gate script full of includes() and near-miss bindings stays fast', () => {
    const filler = Array.from(
      { length: 400 },
      (_, i) =>
        `const v${i} = list.includes(name${i % 20}); function f${i}(${'a, '.repeat(60)}b) {}`
    );
    const wf = mentionWorkflow([
      ...LOAD_LIST,
      ...filler,
      `const x = (${'('.repeat(2000)}`,
      ...PER_EVENT,
      ...VERDICT,
    ]);
    const t0 = performance.now();
    scan(wf);
    expect(performance.now() - t0).toBeLessThan(1500);
  });

  it('a long `if:` with a merged test stays fast', () => {
    const jobIf =
      'github.event.pull_request.merged == true && ' +
      "(a == 'b' || ".repeat(300) +
      'true' +
      ')'.repeat(300);
    const t0 = performance.now();
    scan(mergedWorkflow(jobIf));
    expect(performance.now() - t0).toBeLessThan(1500);
  });
});

// An independent review of the first version (2026-11-30) found shapes a stranger gets through.
describe('S6 review: shapes a stranger passes are not a gate', () => {
  const gate = (...script: string[]) => signals(mentionWorkflow([...LOAD_LIST, ...script]));

  it("an issue's author tested on a comment event (the commenter is someone else)", () => {
    expect(
      gate(
        'const author = context.payload.issue.user.login;',
        'return { qualifiedMention: allowedUsers.includes(author) };'
      )
    ).toMatch(NO_GATE);
  });

  it('the same in the direct form, which was credited before S6', () => {
    expect(
      gate('return { qualifiedMention: allowedUsers.includes(context.payload.issue.user.login) };')
    ).toMatch(NO_GATE);
  });

  it("an issue's author outside its event branch, or in a branch shared with comments", () => {
    expect(
      gate(
        "let userLogin = '';",
        "if (context.eventName === 'issues' || context.eventName === 'issue_comment') {",
        '  userLogin = context.payload.issue.user.login;',
        '}',
        ...VERDICT
      )
    ).toMatch(NO_GATE);
  });

  it('a destructuring reassignment after the actor', () => {
    expect(
      gate(...PER_EVENT, '({ body: userLogin } = context.payload.comment);', ...VERDICT)
    ).toMatch(NO_GATE);
  });

  it('a method-shorthand parameter', () => {
    expect(
      gate(
        'const userLogin = context.payload.comment.user.login;',
        'const g = { ok(userLogin) { return allowedUsers.includes(userLogin); } };',
        'return { qualifiedMention: g.ok(context.payload.comment.body) };'
      )
    ).toMatch(NO_GATE);
  });

  it('an arrow parameter followed by a default with parentheses', () => {
    expect(
      gate(
        'const userLogin = context.payload.comment.user.login;',
        'const ok = (userLogin, strict = Boolean(1)) => allowedUsers.includes(userLogin);',
        'return { qualifiedMention: ok(context.payload.comment.body) };'
      )
    ).toMatch(NO_GATE);
  });

  it('an undeclared loop variable', () => {
    expect(
      gate(
        ...PER_EVENT,
        "for (userLogin of context.payload.comment.body.split(' ')) {}",
        ...VERDICT
      )
    ).toMatch(NO_GATE);
  });

  it('an assignment that continues on the next line', () => {
    expect(
      gate(
        'let userLogin = context.payload.comment.user.login',
        '  && context.payload.comment.body;',
        ...VERDICT
      )
    ).toMatch(NO_GATE);
  });

  it('a string, not a list (`includes` is then a substring test)', () => {
    expect(
      signals(
        mentionWorkflow([
          "const allowed = process.env.ALLOWED_USERS || 'alice,bob';",
          'const userLogin = context.payload.comment.user.login;',
          'return { qualifiedMention: allowed.includes(userLogin) };',
        ])
      )
    ).toMatch(NO_GATE);
  });

  it('a check whose result decides nothing', () => {
    expect(
      gate(
        'const userLogin = context.payload.comment.user.login;',
        'const isAllowed = allowedUsers.includes(userLogin);',
        "if (!isAllowed) core.warning('not in list');",
        "return { qualifiedMention: /@agent/.test(context.payload.comment?.body || '') };"
      )
    ).toMatch(NO_GATE);
  });

  it('a list read after checking out the fork repository', () => {
    const wf = mentionWorkflow(
      [...LOAD_LIST, ...PER_EVENT, ...VERDICT],
      [
        '      - uses: actions/checkout@v4',
        '        with:',
        '          repository: ${{ github.event.pull_request.head.repo.full_name }}',
      ]
    );
    expect(signals(wf)).toMatch(NO_GATE);
  });
});

describe('S6 review: shapes that are a gate', () => {
  it('an alias named `actor`', () => {
    expect(
      signals(
        mentionWorkflow([
          ...LOAD_LIST,
          'const actor = context.payload.comment.user.login;',
          'return { qualifiedMention: allowedUsers.includes(actor) };',
        ])
      )
    ).not.toMatch(NO_GATE);
  });

  it('a verdict that fails the job', () => {
    expect(
      signals(
        mentionWorkflow([
          ...LOAD_LIST,
          'const who = context.payload.comment.user.login;',
          'const ok = allowedUsers.includes(who);',
          "if (!ok) { core.setFailed('not allowed'); return { qualifiedMention: false }; }",
          'return { qualifiedMention: true };',
        ])
      )
    ).not.toMatch(NO_GATE);
  });
});

describe('S7 review', () => {
  it('a merged pull request whose author edits it (`edited`) is not held by the merged test', () => {
    expect(
      worst(mergedWorkflow('github.event.pull_request.merged == true', '[closed, edited]'))
    ).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('a review event next to the merged test is not held either', () => {
    const wf = mergedWorkflow('github.event.pull_request.merged == true').replace(
      '  issue_comment:\n    types: [created]',
      '  pull_request_review_comment:\n    types: [created]'
    );
    expect(worst(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('a chained merged test does not hide a comment-only workflow', () => {
    const wf = [
      'on:',
      '  issue_comment:',
      '    types: [created]',
      'permissions:',
      '  contents: write',
      'jobs:',
      '  agent:',
      '    if: github.event.pull_request.merged == true == false',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: anthropics/claude-code-base-action@v1',
      '        with:',
      '          prompt: "Handle this: ${{ github.event.comment.body }}"',
      '          allowed_tools: "Bash"',
      '          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}',
      '',
    ].join('\n');
    expect(worst(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });
});

describe('S6 review: cost', () => {
  it('16 alias names and a script of unclosed calls stay fast', () => {
    const names = 'abcdefghijklmnop'.split('');
    const script = [
      ...names.map((c) => `const ok${c} = list.includes(${c});`),
      'function('.repeat(5_000),
    ];
    const t0 = performance.now();
    scan(mentionWorkflow(script));
    expect(performance.now() - t0).toBeLessThan(1500);
  });
});

// A second independent review, of the released-to-dev version (2026-11-30).
describe('second review', () => {
  const gate = (...script: string[]) => signals(mentionWorkflow([...LOAD_LIST, ...script]));

  it('a reusable workflow: the merged test is not a gate (the caller may be a review)', () => {
    const wf = mergedWorkflow('github.event.pull_request.merged == true').replace(
      /on:\n[\s\S]*?permissions:/,
      'on:\n  workflow_call:\npermissions:'
    );
    const gated = mergedWorkflow('github.event.pull_request.merged == true');
    expect(worst(wf)).toBeGreaterThan(worst(gated));
  });

  it('a scalar `types: edited` is read as that type', () => {
    expect(
      worst(mergedWorkflow('github.event.pull_request.merged == true', 'edited'))
    ).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('a list split from the comment body is the stranger’s', () => {
    expect(
      signals(
        mentionWorkflow([
          "const allowed = context.payload.comment.body.split(' ');",
          'const who = context.payload.comment.user.login;',
          'return { qualifiedMention: allowed.includes(who) };',
        ])
      )
    ).toMatch(NO_GATE);
  });

  it('`if (list.includes(who)) core.setFailed(…)` is a block list, whatever the name', () => {
    expect(
      gate(
        'const who = context.payload.comment.user.login;',
        "if (allowedUsers.includes(who)) core.setFailed('bots skip');",
        'return { qualifiedMention: true };'
      )
    ).toMatch(NO_GATE);
  });

  it('a returned verdict that is a hard-coded yes', () => {
    expect(
      gate(
        'const who = context.payload.comment.user.login;',
        'const ok = allowedUsers.includes(who);',
        'return { qualifiedMention: true, note: ok };'
      )
    ).toMatch(NO_GATE);
  });

  it('a prototype name in place of the item does not throw away the file', () => {
    const r = scan(
      mentionWorkflow([
        ...LOAD_LIST,
        "if (context.eventName === 'issues') {",
        '  return { qualifiedMention: allowedUsers.includes(x.constructor.user.login) };',
        '}',
      ])
    );
    expect(r.notes.join(' ')).not.toMatch(/degraded|INCOMPLETE/i);
    expect(r.findings.length).toBeGreaterThan(0);
  });

  it("an issues-only workflow that checks the issue's author is gated", () => {
    const wf = mentionWorkflow([
      ...LOAD_LIST,
      "if (!allowedUsers.includes(context.payload.issue.user.login)) core.setFailed('no');",
      'return { qualifiedMention: true };',
    ]).replace(
      '  issues:\n    types: [opened, edited]\n  issue_comment:\n    types: [created, edited]',
      '  issues:\n    types: [opened]'
    );
    expect(signals(wf)).not.toMatch(NO_GATE);
  });

  it('many alias calls after a long run of `return` lines stay fast', () => {
    const script = [
      "const allowed = ['a'];",
      'const who = context.payload.comment.user.login;',
      ...Array.from({ length: 1000 }, () => 'return a'),
      ';',
      ...Array.from({ length: 300 }, () => 'const ok = allowed.includes(who)'),
    ];
    const t0 = performance.now();
    scan(mentionWorkflow(script));
    expect(performance.now() - t0).toBeLessThan(1500);
  });
});
