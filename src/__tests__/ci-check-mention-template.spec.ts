// One grade for the plain @claude mention template (founder, 2026-12-09; design: docs
// roadmap/active/scanner-mention-template-design.md).
// claude-code-action with no `github_token` mints a Claude App token with contents write
// whatever the job's `permissions:` block says, and from v1.0.273 tag mode's push wrapper refuses
// every branch but the agent's own. So the plain template is medium on both permission blocks;
// anything beyond plain keeps the earlier grade. Shapes only; no repository names.

import { describe, it, expect } from 'vitest';
import { analyzeWorkflow } from '../ci-check/workflows';

const ci2 = (wf: string) => analyzeWorkflow('.github/workflows/claude.yml', wf);
const sev = (wf: string) => ci2(wf)?.severity ?? 'none';
const sig = (wf: string) => (ci2(wf)?.signals ?? []).join(' | ');

const READ_PERMS = '      contents: read\n      pull-requests: read\n      issues: read';
const WRITE_PERMS = '      contents: write\n      pull-requests: write\n      issues: write';

const template = (o: {
  perms?: string;
  ref?: string;
  idToken?: boolean;
  token?: string;
  extra?: string;
}) => `
on:
  issue_comment:
    types: [created]
  pull_request_review_comment:
    types: [created]
  issues:
    types: [opened, assigned]
  pull_request_review:
    types: [submitted]
jobs:
  claude:
    if: |
      (github.event_name == 'issue_comment' && contains(github.event.comment.body, '@claude')) ||
      (github.event_name == 'pull_request_review_comment' && contains(github.event.comment.body, '@claude')) ||
      (github.event_name == 'pull_request_review' && contains(github.event.review.body, '@claude')) ||
      (github.event_name == 'issues' && (contains(github.event.issue.body, '@claude') || contains(github.event.issue.title, '@claude')))
    runs-on: ubuntu-latest
    permissions:
${o.perms ?? READ_PERMS}
${o.idToken === false ? '' : '      id-token: write\n'}      actions: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 1
      - uses: anthropics/claude-code-action@${o.ref ?? 'v1'}
        with:
          claude_code_oauth_token: \${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}
${o.token ? `          github_token: \${{ secrets.${o.token} }}\n` : ''}${o.extra ?? ''}`;

describe('the plain mention template', () => {
  it('is medium with contents: read (the minted App token can write code)', () => {
    const wf = template({ perms: READ_PERMS });
    expect(sev(wf)).toBe('medium');
    expect(sig(wf)).toMatch(/comment command or mention starts the agent/);
    expect(sig(wf)).toMatch(/push code only to the one branch it works on/);
  });

  it('is medium with contents: write too: the same grade for both blocks', () => {
    expect(sev(template({ perms: WRITE_PERMS }))).toBe('medium');
    expect(sev(template({ perms: WRITE_PERMS }))).toBe(sev(template({ perms: READ_PERMS })));
  });

  it('is medium with an App token minted by an earlier step', () => {
    const wf = template({ perms: READ_PERMS, idToken: false }).replace(
      '      - uses: anthropics/claude-code-action@v1\n        with:\n',
      '      - id: app\n        uses: actions/create-github-app-token@v2\n        with:\n' +
        '          app-id: 1\n          private-key: x\n' +
        '      - uses: anthropics/claude-code-action@v1\n        with:\n' +
        '          github_token: ${{ steps.app.outputs.token }}\n'
    );
    expect(wf).toContain('steps.app.outputs.token');
    expect(sev(wf)).toBe('medium');
    expect(sig(wf)).toMatch(/push code only to the one branch it works on/);
  });

  it('is medium on an exact pin from v1.0.273', () => {
    expect(sev(template({ perms: WRITE_PERMS, ref: 'v1.0.273' }))).toBe('medium');
    expect(sev(template({ perms: READ_PERMS, ref: 'v1.0.290' }))).toBe('medium');
  });
});

describe('beyond the plain template: the earlier grade', () => {
  it('an exact pin before v1.0.273 can push any branch: high', () => {
    expect(sev(template({ perms: WRITE_PERMS, ref: 'v1.0.272' }))).toBe('high');
    expect(sev(template({ perms: READ_PERMS, ref: 'v1.0.250' }))).toBe('high');
  });

  it('@beta and a commit SHA are not known to pin the branch: high', () => {
    expect(sev(template({ perms: WRITE_PERMS, ref: 'beta' }))).toBe('high');
    expect(sev(template({ ref: 'de8e0b9c42c6cb58e904c857f164aa072244c1ac' }))).toBe('high');
  });

  it('show_full_output: high', () => {
    const wf = template({ extra: '          show_full_output: true\n' });
    expect(sev(wf)).toBe('high');
  });

  it('a shell grant: high', () => {
    const wf = template({ extra: `          claude_args: '--allowedTools "Bash"'\n` });
    expect(sev(wf)).toBe('high');
  });

  it('a git or gh grant: high', () => {
    const wf = template({ extra: `          claude_args: '--allowedTools "Bash(git:*)"'\n` });
    expect(sev(wf)).toBe('high');
  });

  it('a PAT as github_token: high', () => {
    expect(sev(template({ perms: READ_PERMS, token: 'MY_BOT_PAT' }))).toBe('high');
  });
});

describe('the App token the action mints', () => {
  it('needs id-token: write; without it and with a read-only block nothing can write code', () => {
    const wf = template({ perms: READ_PERMS, idToken: false });
    expect(sig(wf)).not.toMatch(/can push code|can change code/);
  });

  it('is not minted when the default token is passed: the job block then decides', () => {
    const wf = template({ perms: READ_PERMS, token: 'GITHUB_TOKEN' });
    expect(sig(wf)).not.toMatch(/can push code|can change code/);
  });
});
