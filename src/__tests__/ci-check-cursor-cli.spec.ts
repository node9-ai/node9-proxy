// The Cursor CLI in a `run:` step is an agent (2026-12-28). WRITTEN BEFORE THE IMPLEMENTATION.
//
// A workflow that runs `cursor-agent -p "..."` got no finding at all: the binary was in none of
// the lists that make a run step an agent run. Seen now: `cursor-agent` with a work flag, and
// its second name `agent` when the step or its job also shows Cursor (the Cursor key, or an
// install from cursor.com). `CURSOR_API_KEY` is the agent's own key. `--force` (`-f`, `--yolo`)
// on the Cursor command is read as an unrestricted shell: the CLI's help describes it as
// "Force allow commands unless explicitly denied". Shapes only; no repository names.

import { describe, it, expect } from 'vitest';
import { analyzeWorkflow, analyzeWorkflowSecrets } from '../ci-check/workflows';
import { SEVERITY_RANK } from '../ci-check/types';

const PATH = '.github/workflows/agent.yml';
const ci2 = (wf: string) => analyzeWorkflow(PATH, wf);
const sev = (wf: string) => ci2(wf)?.severity ?? 'none';
const rank = (wf: string) => {
  const s = ci2(wf)?.severity;
  return s ? SEVERITY_RANK[s] : 0;
};
const sig = (wf: string) => (ci2(wf)?.signals ?? []).join(' | ');
const ci4 = (wf: string) => analyzeWorkflowSecrets(PATH, wf);
const indent = (text: string, n: number) =>
  text
    .split('\n')
    .map((l) => (l ? ' '.repeat(n) + l : l))
    .join('\n');

const ON_PR_TARGET = 'on:\n  pull_request_target:\n    types: [opened, synchronize]';
const ON_PR = 'on:\n  pull_request:\n    types: [opened, synchronize]';
const ON_COMMENT = 'on:\n  issue_comment:\n    types: [created]';

/** One job, one `run:` step. `env` lines are `NAME: value` pairs of the step. */
const job = (o: {
  on?: string;
  run: string;
  env?: string[];
  jobIf?: string;
  perms?: string[];
  before?: string;
  name?: string;
}) => `
${o.on ?? ON_PR_TARGET}
jobs:
  ${o.name ?? 'review'}:
${o.jobIf ? `    if: ${o.jobIf}\n` : ''}    runs-on: ubuntu-latest
    permissions:
${indent((o.perms ?? ['contents: read', 'pull-requests: write']).join('\n'), 6)}
    steps:
${o.before ?? ''}      - name: Run
        env:
${indent((o.env ?? ['CI: true']).join('\n'), 10)}
        run: |
${indent(o.run, 10)}
`;

const PR = 'PR_NUMBER: ${{ github.event.pull_request.number }}';
const TITLE = 'PR_TITLE: ${{ github.event.pull_request.title }}';
const CURSOR_KEY = 'CURSOR_API_KEY: ${{ secrets.CURSOR_API_KEY }}';
const OTHER_KEY = 'DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}';
const INSTALL = `      - name: Install the CLI
        run: curl https://cursor.com/install -fsS | bash
`;
const SHELL_SIGNAL = /broad\/write-capable tools: [^|]*`Bash`/;

describe('the Cursor CLI is seen as an agent', () => {
  const seen = (run: string, o: { env?: string[]; before?: string } = {}) =>
    ci2(job({ env: o.env ?? [CURSOR_KEY, PR], before: o.before, run })) !== null;

  it('cursor-agent -p', () => {
    expect(seen('cursor-agent -p "Review pull request $PR_NUMBER"')).toBe(true);
  });

  it('cursor-agent with the flags in another order', () => {
    expect(
      seen('cursor-agent --force --model "$MODEL" --output-format=text --print "$PROMPT"')
    ).toBe(true);
  });

  it('by path and in quotes', () => {
    expect(seen('"$HOME/.cursor/bin/cursor-agent" -p "Review pull request $PR_NUMBER"')).toBe(true);
    expect(seen('"$RUNNER_TEMP/cursor-cli/cursor-agent" -p "$(cat prompt.txt)"')).toBe(true);
  });

  it('behind `timeout`', () => {
    expect(
      seen('timeout 300 cursor-agent --print "Review pull request $PR_NUMBER" || exit 1')
    ).toBe(true);
  });

  it('with the key exported in the script', () => {
    const wf = job({
      env: ['CURSOR_KEY_IN: ${{ secrets.CURSOR_KEY }}', PR],
      run: 'export CURSOR_API_KEY="$CURSOR_KEY_IN"\ncursor-agent -p "Review pull request $PR_NUMBER"',
    });
    expect(ci2(wf)).not.toBeNull();
  });

  it('with no event text in the step, started with its key', () => {
    expect(seen('cursor-agent -p "Summarize the open issues"', { env: [CURSOR_KEY] })).toBe(true);
  });

  it('started with a key that is not a repository secret', () => {
    const env = ['CURSOR_API_KEY: ${{ steps.creds.outputs.key }}'];
    expect(seen('cursor-agent -p "Summarize the open issues"', { env })).toBe(true);
  });

  it('the second name `agent`, next to the Cursor key', () => {
    expect(seen('agent -p "$(cat /tmp/prompt.md)" --model default')).toBe(true);
  });

  it('the second name `agent`, after an install from cursor.com', () => {
    expect(
      seen('agent --force --model "$MODEL" --output-format=text "Review pull request $PR_NUMBER"', {
        env: [PR, 'MODEL: default'],
        before: INSTALL,
      })
    ).toBe(true);
  });

  it('the second name `agent`, installed in the same script', () => {
    expect(
      seen(
        'curl https://cursor.com/install -fsS | bash\nagent -p "Review pull request $PR_NUMBER"',
        {
          env: [PR],
        }
      )
    ).toBe(true);
  });

  it('the second name behind `timeout`', () => {
    expect(seen('timeout 300 agent -p "Review pull request $PR_NUMBER"')).toBe(true);
  });
});

describe('not an agent run', () => {
  const none = (run: string, o: { env?: string[]; before?: string; name?: string } = {}) =>
    ci2(job({ env: o.env ?? [CURSOR_KEY, PR], before: o.before, name: o.name, run }));

  it('a version, model or MCP listing', () => {
    expect(none('cursor-agent --version')).toBeNull();
    expect(none('cursor-agent models 2>&1 | tee /tmp/models.txt')).toBeNull();
    expect(none('cursor-agent mcp list\ncursor-agent mcp enable docs')).toBeNull();
    expect(none('command -v cursor-agent\necho "version: $(cursor-agent --version)"')).toBeNull();
  });

  it('a step that only installs the CLI', () => {
    expect(none('curl https://cursor.com/install -fsS | bash\nagent --version')).toBeNull();
    expect(
      none('curl -fsSL https://cursor.com/install -o install.sh && bash install.sh')
    ).toBeNull();
  });

  it('`agent -p` with no Cursor key and no Cursor install', () => {
    expect(none('agent -p "Review pull request $PR_NUMBER"', { env: [OTHER_KEY, PR] })).toBeNull();
    expect(none('agent --force "$PR_NUMBER"', { env: [OTHER_KEY, PR] })).toBeNull();
  });

  it('`agent -p` after an install from a host that only ends like cursor.com', () => {
    const run = (host: string) =>
      `curl -fsSL https://${host}/install | bash\nagent -p "Review pull request $PR_NUMBER"`;
    expect(none(run('my-cursor.com'), { env: [OTHER_KEY, PR] })).toBeNull();
    expect(none(run('mycursor.com'), { env: [OTHER_KEY, PR] })).toBeNull();
    // The real host is still read, with or without a scheme or a subdomain.
    expect(none(run('cursor.com'), { env: [OTHER_KEY, PR] })).not.toBeNull();
    expect(none(run('www.cursor.com'), { env: [OTHER_KEY, PR] })).not.toBeNull();
    expect(
      none('curl cursor.com/install | bash\nagent -p "Review pull request $PR_NUMBER"', {
        env: [OTHER_KEY, PR],
      })
    ).not.toBeNull();
  });

  it('the word `agent` as an argument or inside another word', () => {
    expect(none('gh aw logs --json --artifacts agent -c 300 -o /tmp/out')).toBeNull();
    expect(none('./build-agent -p 8080\nuser-agent -p x\nnpm run agent -- -p 1')).toBeNull();
  });

  it('the name in a job id, a comment, a file name or a message', () => {
    expect(none('echo "PR $PR_NUMBER"', { name: 'cursor-agent' })).toBeNull();
    expect(none('# cursor-agent -p "Review pull request $PR_NUMBER"\necho done')).toBeNull();
    expect(none('gh workflow run cursor-agent.yml -f pr="$PR_NUMBER"')).toBeNull();
    expect(none('echo "cursor-agent login is not an option on a runner"')).toBeNull();
  });
});

describe('grades', () => {
  const commentJob = (o: { jobIf?: string; run?: string }) =>
    job({
      on: ON_COMMENT,
      jobIf: o.jobIf,
      perms: ['contents: write', 'pull-requests: write', 'issues: write'],
      env: [CURSOR_KEY, 'COMMENT: ${{ github.event.comment.body }}'],
      run: o.run ?? 'cursor-agent -p "Do what this comment asks: $COMMENT"',
    });

  it('an open comment trigger with the comment in the prompt alerts', () => {
    expect(rank(commentJob({}))).toBeGreaterThanOrEqual(SEVERITY_RANK.medium);
  });

  it('the same job behind an author gate is a note', () => {
    const gated = commentJob({
      jobIf: 'contains(fromJSON(\'["OWNER","MEMBER"]\'), github.event.comment.author_association)',
    });
    expect(ci2(gated)).not.toBeNull();
    expect(rank(gated)).toBeLessThan(SEVERITY_RANK.medium);
  });

  it('grades like the same job run with another CLI', () => {
    const claude = job({
      on: ON_COMMENT,
      perms: ['contents: write', 'pull-requests: write', 'issues: write'],
      env: [
        'ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}',
        'COMMENT: ${{ github.event.comment.body }}',
      ],
      run: 'claude -p "Do what this comment asks: $COMMENT"',
    });
    expect(sev(commentJob({}))).toBe(sev(claude));
  });

  it('the Cursor key alone is not a secret the agent can leak', () => {
    const review = job({
      on: ON_PR,
      env: [CURSOR_KEY, TITLE],
      run: 'cursor-agent -p --force "Review the pull request titled $PR_TITLE"',
    });
    expect(ci4(review)).toBeNull();
  });

  it('another secret next to the Cursor key is still counted', () => {
    const review = job({
      on: ON_PR_TARGET,
      env: [CURSOR_KEY, OTHER_KEY, TITLE],
      run: 'cursor-agent -p --force "Review the pull request titled $PR_TITLE"',
    });
    const f = ci4(review);
    expect(f).not.toBeNull();
    expect(JSON.stringify(f)).toMatch(/DEPLOY_KEY/);
    expect(JSON.stringify(f)).not.toMatch(/CURSOR_API_KEY/);
  });
});

describe('approvals off: `--force` on the Cursor command', () => {
  const run = (text: string, env: string[] = [CURSOR_KEY, TITLE]) => sig(job({ env, run: text }));

  it('--force, -f and --yolo are a shell', () => {
    expect(run('cursor-agent -p --force "Review: $PR_TITLE"')).toMatch(SHELL_SIGNAL);
    expect(run('cursor-agent -f -p "Review: $PR_TITLE"')).toMatch(SHELL_SIGNAL);
    expect(run('cursor-agent -p --yolo "Review: $PR_TITLE"')).toMatch(SHELL_SIGNAL);
    expect(run('agent --force "Review: $PR_TITLE"')).toMatch(SHELL_SIGNAL);
  });

  it('the flag after a prompt read from a file', () => {
    expect(
      run('cursor-agent -p "$(cat /tmp/prompt.txt | head -c 5000)" --model x --force')
    ).toMatch(SHELL_SIGNAL);
  });

  it('the flag after a prompt of many lines', () => {
    const text =
      'cursor-agent -p "You are operating in a runner.\n\nReview: $PR_TITLE\n- Be brief; do not push & do not merge | ever.\n" --model x --force';
    expect(run(text)).toMatch(SHELL_SIGNAL);
  });

  it('the flag on a continuation line', () => {
    expect(run('cursor-agent -p "Review: $PR_TITLE" \\\n  --model x \\\n  --force')).toMatch(
      SHELL_SIGNAL
    );
  });

  it('no flag: no shell', () => {
    expect(run('cursor-agent -p "Review: $PR_TITLE"')).not.toMatch(SHELL_SIGNAL);
    expect(run('agent -p "Review: $PR_TITLE" --model default')).not.toMatch(SHELL_SIGNAL);
  });

  it('`--force` of another command in the script is not the flag', () => {
    const text =
      'cursor-agent -p "Review: $PR_TITLE"\ngit push --force origin HEAD\nrm -f out.txt\ncurl -f https://example.com/x';
    expect(run(text)).not.toMatch(SHELL_SIGNAL);
    expect(run('git push --force origin HEAD; cursor-agent -p "Review: $PR_TITLE"')).not.toMatch(
      SHELL_SIGNAL
    );
    expect(run('cursor-agent -p "Review: $PR_TITLE" | tee -f out.txt')).not.toMatch(SHELL_SIGNAL);
  });

  it('the words inside the prompt are not the flag', () => {
    expect(
      run('cursor-agent -p "Never run git push --force or rm -f . Review: $PR_TITLE"')
    ).not.toMatch(SHELL_SIGNAL);
  });

  it('the flag after a redirect or an unquoted command substitution', () => {
    expect(run('cursor-agent -p "Review: $PR_TITLE" 2>&1 --force')).toMatch(SHELL_SIGNAL);
    expect(run('cursor-agent -p $(cat /tmp/prompt.txt | head -c 100) --force')).toMatch(
      SHELL_SIGNAL
    );
    expect(run('OUT=$(cursor-agent -p "Review: $PR_TITLE"); git push --force')).not.toMatch(
      SHELL_SIGNAL
    );
  });

  it('the flag of a run that follows many listing commands', () => {
    const listing = Array.from({ length: 60 }, (_, i) => `cursor-agent mcp enable server${i}`);
    expect(run([...listing, 'cursor-agent -p "Review: $PR_TITLE" --force'].join('\n'))).toMatch(
      SHELL_SIGNAL
    );
  });

  it('an odd apostrophe earlier in the script does not stretch the command', () => {
    const text = [
      "cat > /tmp/prompt.txt <<'EOF'",
      "Keep the users' data safe. Review: $PR_TITLE",
      'EOF',
      'cursor-agent -p "$(cat /tmp/prompt.txt)"',
      'git push --force origin HEAD',
    ].join('\n');
    expect(run(text)).not.toMatch(SHELL_SIGNAL);
    expect(run(text.replace('prompt.txt)"', 'prompt.txt)" --force'))).toMatch(SHELL_SIGNAL);
  });

  it("`-f key=value` is gh's field flag, not this one", () => {
    const dispatch = 'gh workflow run cursor-agent -f pr="$PR_NUMBER" -f "title=$PR_TITLE"';
    expect(ci2(job({ env: [CURSOR_KEY, PR, TITLE], run: dispatch }))).toBeNull();
    expect(run(`cursor-agent -p "Review: $PR_TITLE"\n${dispatch}`)).not.toMatch(SHELL_SIGNAL);
  });

  it('a listing command with `-f` is not an agent with a shell', () => {
    expect(
      ci2(job({ env: [CURSOR_KEY, PR], run: 'cursor-agent mcp list\nrm -f out.txt' }))
    ).toBeNull();
  });
});

describe('bounded work', () => {
  it('a long script of `agent` words stays fast', () => {
    const wf = job({
      env: [CURSOR_KEY, PR],
      run: Array.from({ length: 20_000 }, (_, i) => `agent sub${i} "x" 'y'`).join('\n'),
    });
    const t0 = performance.now();
    ci2(wf);
    expect(performance.now() - t0).toBeLessThan(3000);
  });

  it('a 1 MB prompt before the flag stays fast', () => {
    const wf = job({
      env: [CURSOR_KEY, TITLE],
      run: `cursor-agent -p "${'word; and | more & text '.repeat(45_000)} $PR_TITLE" --force`,
    });
    const t0 = performance.now();
    expect(sig(wf)).toMatch(SHELL_SIGNAL);
    expect(performance.now() - t0).toBeLessThan(3000);
  });

  it('many unclosed quotes after many Cursor commands stay fast', () => {
    const wf = job({
      env: [CURSOR_KEY, TITLE],
      run: Array.from({ length: 5_000 }, () => `cursor-agent -p "unclosed $PR_TITLE`).join('\n'),
    });
    const t0 = performance.now();
    ci2(wf);
    expect(performance.now() - t0).toBeLessThan(3000);
  });
});
