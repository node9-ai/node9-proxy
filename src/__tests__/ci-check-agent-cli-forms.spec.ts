// Agent CLIs in `run:` steps that the workflow check did not see, and approvals-off settings it
// did not read (design: docs roadmap/active/scanner-agent-cli-gaps-design.md, phase A).
// Seen now: a command continued over lines with `\`, a binary given by path or in quotes, a
// binary held in a variable with its arguments in a bash array, and an unambiguous agent command
// with no model key in the file. Read as an unrestricted shell now: `opencode run --auto`, the
// PraisonAI auto-approve variable, `--approval-mode yolo`, a full-access sandbox given through
// `-c sandbox_mode=` or through an env default, and the Gemini action without a tool list (every
// release of the action passes `--yolo`). Shapes only; no repository names.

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

const ON_PR_TARGET = 'on:\n  pull_request_target:\n    types: [opened, synchronize]';
const ON_ISSUES = 'on:\n  issues:\n    types: [opened]';

/** One job, one `run:` step. `env` lines are `NAME: value` pairs of the step. */
const job = (o: {
  on?: string;
  run: string;
  env?: string[];
  jobIf?: string;
  perms?: string[];
  before?: string;
  runsOn?: string;
}) => `
${o.on ?? ON_PR_TARGET}
jobs:
  agent:
${o.jobIf ? `    if: ${o.jobIf}\n` : ''}    runs-on: ${o.runsOn ?? 'ubuntu-latest'}
    permissions:
${indent((o.perms ?? ['contents: read', 'pull-requests: write', 'issues: write']).join('\n'), 6)}
    steps:
${o.before ?? ''}      - name: Run the agent
        env:
${indent((o.env ?? []).join('\n'), 10)}
        run: |
${indent(o.run, 10)}
`;

const PR = 'PR_NUMBER: ${{ github.event.pull_request.number }}';
const ISSUE = 'ISSUE_NUMBER: ${{ github.event.issue.number }}';
const CLAUDE_KEY = 'ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}';
const OPENAI_KEY = 'OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}';
const SHELL_SIGNAL = /broad\/write-capable tools: [^|]*`Bash`/;

describe('a command continued over lines', () => {
  const oneLine = job({
    env: [CLAUDE_KEY, PR],
    run: 'claude --dangerously-skip-permissions -p "Review pull request $PR_NUMBER"',
  });
  const continued = job({
    env: [CLAUDE_KEY, PR],
    run: 'claude --dangerously-skip-permissions \\\n  -p "Review pull request $PR_NUMBER"',
  });

  it('grades the same as the one-line form', () => {
    expect(rank(oneLine)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sev(continued)).toBe(sev(oneLine));
    expect(sig(continued)).toMatch(SHELL_SIGNAL);
  });

  it('is seen behind `docker exec` into a named container', () => {
    const wf = job({
      env: [CLAUDE_KEY, PR],
      run: 'docker exec -i -u agent \\\n  -e ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY}" \\\n  agent-box claude --dangerously-skip-permissions \\\n  -p "Review pull request ${PR_NUMBER}" | tee out.txt',
    });
    expect(rank(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('reads an allow list written on a continuation line', () => {
    const wf = job({
      env: [CLAUDE_KEY, PR],
      run: 'claude -p "Review pull request $PR_NUMBER" \\\n  --allowedTools "Read,Bash(gh pr comment:*)"',
    });
    expect(sig(wf)).toMatch(/gh pr comment/);
  });
});

describe('a binary given by path or in quotes', () => {
  it('claude under a home path', () => {
    const wf = job({
      env: [CLAUDE_KEY, PR],
      run: '"$HOME/.local/bin/claude" -p "Review pull request $PR_NUMBER" --dangerously-skip-permissions',
    });
    expect(rank(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(wf)).toMatch(SHELL_SIGNAL);
  });

  it('codex under node_modules', () => {
    const wf = job({
      env: [OPENAI_KEY, PR],
      run: './node_modules/.bin/codex exec --dangerously-bypass-approvals-and-sandbox "Review pull request $PR_NUMBER"',
    });
    expect(rank(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('opencode under a quoted path', () => {
    const wf = job({
      env: ['OPENCODE_API_KEY: ${{ secrets.OPENCODE_API_KEY }}', PR],
      run: '"$HOME/.opencode/bin/opencode" run --auto "Review pull request $PR_NUMBER"',
    });
    expect(rank(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('a file path that only ends in the name of a CLI is not a command', () => {
    const wf = job({
      env: [PR],
      run: 'cat docs/claude > /dev/null\nls vendor/codex\necho "$PR_NUMBER"',
    });
    expect(sev(wf)).toBe('none');
  });
});

describe('a binary in a variable, arguments in an array', () => {
  const held = (sandbox: string) =>
    job({
      on: ON_ISSUES,
      env: [OPENAI_KEY, ISSUE],
      run: [
        'if ! AGENT_BIN="$(command -v codex)"; then',
        '  echo "not installed" >&2',
        '  exit 1',
        'fi',
        '"$AGENT_BIN" --version',
        'args=(',
        '  exec',
        `  --sandbox ${sandbox}`,
        '  --output-last-message out.json',
        ')',
        'if [[ -n "${MODEL:-}" ]]; then',
        '  args+=(--model "$MODEL")',
        'fi',
        '"$AGENT_BIN" "${args[@]}" < prompt.md',
      ].join('\n'),
    });

  it('is an agent step, graded by the flags in the array', () => {
    const wf = held('danger-full-access');
    expect(rank(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(wf)).toMatch(SHELL_SIGNAL);
  });

  it('a read-only sandbox in the array is not a shell', () => {
    expect(sig(held('read-only'))).not.toMatch(SHELL_SIGNAL);
    expect(rank(held('read-only'))).toBeLessThan(SEVERITY_RANK.high);
  });

  it('claude through a package runner with an argument array', () => {
    const wf = job({
      env: [CLAUDE_KEY, PR],
      run: [
        'CLAUDE_ARGS=(-p "Review pull request $PR_NUMBER" --dangerously-skip-permissions --output-format json)',
        'CLAUDE_ARGS+=(--model "${MODEL:-default}")',
        'npx -y @anthropic-ai/claude-code@2 "${CLAUDE_ARGS[@]}" > result.json',
      ].join('\n'),
    });
    expect(rank(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('is put back after `if` and `!` too', () => {
    for (const lead of ['if ', 'if ! ', '! ']) {
      const wf = job({
        on: ON_ISSUES,
        env: [OPENAI_KEY, ISSUE],
        run: `BIN="$(command -v codex)"\n${lead}"$BIN" exec --sandbox danger-full-access "Triage issue $ISSUE_NUMBER" > out.json${lead.startsWith('if') ? '; then echo ok; fi' : ''}`,
      });
      expect(sig(wf)).toMatch(SHELL_SIGNAL);
    }
  });

  it('a variable that holds another tool is not an agent', () => {
    const wf = job({
      env: [PR],
      run: 'TOOL="$(command -v jq)"\nargs=(exec --sandbox danger-full-access)\n"$TOOL" "${args[@]}" < data.json',
    });
    expect(sev(wf)).toBe('none');
  });
});

describe('an agent command with no model key of a known name', () => {
  it('codex exec after a login step is an agent step', () => {
    const wf = job({
      env: [PR],
      before:
        '      - name: Sign in\n        run: printenv AUTH_JSON > "$HOME/.codex/auth.json"\n        env:\n          AUTH_JSON: ${{ secrets.AGENT_AUTH }}\n',
      run: 'codex exec --dangerously-bypass-approvals-and-sandbox "Review pull request $PR_NUMBER"',
    });
    expect(rank(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('a key under a name the check does not list still runs the agent', () => {
    const wf = job({
      env: ['PROVIDER_API_KEY: ${{ secrets.PROVIDER_API_KEY }}', PR],
      run: 'opencode run --auto "Review pull request $PR_NUMBER"',
    });
    expect(rank(wf)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('a read-only codex run with no secret in its step stays out of the alerts', () => {
    for (const flag of ['--sandbox read-only', '-s read-only', '--sandbox=read-only']) {
      const wf = job({
        env: [PR],
        run: `codex exec ${flag} --ephemeral "Label pull request $PR_NUMBER" > out.json`,
      });
      expect(rank(wf)).toBeLessThanOrEqual(SEVERITY_RANK.advisory);
    }
    // With the model key in its env it holds something to take: graded as before the change,
    // and a checkout of the pull request head in the job keeps its reach.
    const withKey = job({
      env: [OPENAI_KEY, PR],
      before:
        '      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n',
      run: 'codex exec --sandbox read-only "Label pull request $PR_NUMBER" > out.json',
    });
    expect(sig(withKey)).toMatch(/checks out the untrusted PR head/);
    expect(sev(withKey)).toBe('medium');
    // The same command with the sandbox switched off is an alert.
    const open = job({
      env: [PR],
      run: 'codex exec --sandbox read-only --dangerously-bypass-approvals-and-sandbox "Label pull request $PR_NUMBER"',
    });
    expect(rank(open)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  // On `pull_request_target` any agent step the check sees gives at least a note, so "none"
  // below means the step is not taken for an agent.
  const plain = (env: string[], runsOn?: string) =>
    job({ env, runsOn, run: 'claude -p "Summarise the open work"' });

  it('is an agent step when a secret under another name is in its env', () => {
    expect(sev(plain(['PROVIDER_KEY: ${{ secrets.PROVIDER_KEY }}']))).not.toBe('none');
  });

  it('is an agent step on a self-hosted runner (the login is on the machine)', () => {
    expect(sev(plain(['LOG_LEVEL: info'], '[self-hosted, linux]'))).not.toBe('none');
  });

  it('is an agent step when its own script writes the secret it signs in with', () => {
    const wf = job({
      env: ['LOG_LEVEL: info'],
      run: 'echo "${{ secrets.AGENT_AUTH }}" > "$HOME/.codex/auth.json"\ncodex exec "Summarise the open work"',
    });
    expect(sev(wf)).not.toBe('none');
  });

  it('an unrelated container started earlier on the line does not hide the agent', () => {
    const wf = job({
      env: ['PROVIDER_KEY: ${{ secrets.PROVIDER_KEY }}'],
      run: 'docker run -d --name db postgres:16 && claude -p "Summarise the open work"',
    });
    expect(sev(wf)).not.toBe('none');
    const later = job({
      env: ['PROVIDER_KEY: ${{ secrets.PROVIDER_KEY }}'],
      run: 'echo "don\'t run this on forks"\ndocker run --rm lint-image\necho done\nclaude -p "Summarise the open work"',
    });
    expect(sev(later)).not.toBe('none');
  });

  it('with no secret in reach at all it has nothing to sign in with: not an agent run', () => {
    expect(sev(plain(['LOG_LEVEL: info']))).toBe('none');
    expect(sev(plain(['GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}']))).toBe('none');
  });

  it('a path that contains the name of an agent SDK is not an agent without a key', () => {
    const wf = job({
      env: ['TOKEN: ${{ secrets.REGISTRY_TOKEN }}'],
      run: 'cd vendor/software-agent-sdk\ngit submodule update --init\nmake image',
    });
    expect(sev(wf)).toBe('none');
  });

  it('a fresh `docker run` container that is handed no key is not read as the job', () => {
    const wf = job({
      env: ['PROVIDER_KEY: ${{ secrets.PROVIDER_KEY }}'],
      run: 'docker run --rm -i -e ANTHROPIC_BASE_URL=http://172.17.0.1:8711 -e ANTHROPIC_API_KEY=proxy \\\n  review-image claude -p --dangerously-skip-permissions < prompt.txt > out.json',
    });
    expect(sev(wf)).toBe('none');
  });

  it('also when the agent is on a later line of the quoted script the container runs', () => {
    const wf = job({
      env: ['PROVIDER_KEY: ${{ secrets.PROVIDER_KEY }}'],
      run: [
        'docker run --rm -i -e ANTHROPIC_API_KEY=proxy \\',
        "  node:22 sh -c 'npm install -g @anthropic-ai/claude-code >&2 &&",
        '    exec claude -p --permission-mode dontAsk --allowedTools "Bash(curl:*),Read"\' \\',
        '  < prompt.txt > out.jsonl',
      ].join('\n'),
    });
    expect(sev(wf)).toBe('none');
  });

  it('an agent inside the gh-aw firewall wrapper with no key is left as before', () => {
    const wf = job({
      env: ['PROVIDER_KEY: ${{ secrets.PROVIDER_KEY }}'],
      run: 'sudo -E awf --allow-domains api.example.com --log-level info \\\n  -- /bin/bash -c "codex exec --dangerously-bypass-approvals-and-sandbox \\"$(cat prompt.txt)\\""',
    });
    expect(sev(wf)).toBe('none');
  });
});

describe('approvals switched off', () => {
  it('`opencode run --auto` is an unrestricted shell', () => {
    const plain = job({
      env: ['OPENCODE_API_KEY: ${{ secrets.OPENCODE_API_KEY }}', PR],
      run: 'opencode run "Review pull request $PR_NUMBER"',
    });
    const auto = job({
      env: ['OPENCODE_API_KEY: ${{ secrets.OPENCODE_API_KEY }}', PR],
      run: 'opencode run --auto "Review pull request $PR_NUMBER"',
    });
    expect(sig(plain)).not.toMatch(SHELL_SIGNAL);
    expect(sig(auto)).toMatch(SHELL_SIGNAL);
    expect(rank(auto)).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
  });

  it('`kilo run --auto` too, and `--auto` of another command is not', () => {
    const kilo = job({
      env: ['KILO_API_KEY: ${{ secrets.KILO_API_KEY }}', PR],
      run: 'kilo run --auto "Review pull request $PR_NUMBER"',
    });
    expect(sig(kilo)).toMatch(SHELL_SIGNAL);
    const other = job({
      env: ['OPENCODE_API_KEY: ${{ secrets.OPENCODE_API_KEY }}', PR],
      run: 'npm version --auto\nopencode run "Review pull request $PR_NUMBER"',
    });
    expect(sig(other)).not.toMatch(SHELL_SIGNAL);
  });

  const praison = (approve: string | null, gate?: string) =>
    job({
      on: 'on:\n  issue_comment:\n    types: [created]',
      jobIf: gate,
      perms: ['contents: write', 'issues: write'],
      env: [
        OPENAI_KEY,
        'ISSUE_NUMBER: ${{ github.event.issue.number }}',
        ...(approve === null ? [] : [`PRAISONAI_AUTO_APPROVE: "${approve}"`]),
      ],
      run: 'praisonai github triage --issue "$ISSUE_NUMBER" --agent-file .github/triage.yaml',
    });

  it('the PraisonAI auto-approve variable is an unrestricted shell', () => {
    expect(sig(praison('true'))).toMatch(SHELL_SIGNAL);
    expect(rank(praison('true'))).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(praison('1'))).toMatch(SHELL_SIGNAL);
    expect(sig(praison('false'))).not.toMatch(SHELL_SIGNAL);
    expect(sig(praison(null))).not.toMatch(SHELL_SIGNAL);
  });

  it("behind a maintainer's comment it is a steered agent with a shell: high", () => {
    const wf = praison(
      'true',
      'contains(github.event.comment.body, \'@bot\') && contains(fromJSON(\'["OWNER","MEMBER","COLLABORATOR"]\'), github.event.comment.author_association)'
    );
    expect(sev(wf)).toBe('high');
    expect(sig(wf)).toMatch(/comment command or mention starts the agent/);
  });

  it('gemini `--approval-mode yolo` and `-y`', () => {
    const base = (flags: string) =>
      job({
        env: ['GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}', PR],
        run: `gemini ${flags} -p "Review pull request $PR_NUMBER"`,
      });
    expect(sig(base(''))).not.toMatch(SHELL_SIGNAL);
    expect(sig(base('--approval-mode yolo'))).toMatch(SHELL_SIGNAL);
    expect(sig(base('--approval-mode=yolo'))).toMatch(SHELL_SIGNAL);
    expect(sig(base('-y'))).toMatch(SHELL_SIGNAL);
    expect(sig(base('--approval-mode default'))).not.toMatch(SHELL_SIGNAL);
  });

  it('codex full access through a config override', () => {
    const wf = job({
      env: [OPENAI_KEY, PR],
      run: 'codex exec -c \'sandbox_mode="danger-full-access"\' "Review pull request $PR_NUMBER"',
    });
    expect(sig(wf)).toMatch(SHELL_SIGNAL);
  });

  const sandboxEnv = (value: string) =>
    job({
      on: ON_ISSUES,
      env: [OPENAI_KEY, ISSUE, `AGENT_SANDBOX: ${value}`],
      run: 'codex exec --sandbox "$AGENT_SANDBOX" "Triage issue $ISSUE_NUMBER"',
    });

  it('a sandbox value that reaches the flag through an env default', () => {
    expect(sig(sandboxEnv("${{ vars.AGENT_SANDBOX || 'danger-full-access' }}"))).toMatch(
      SHELL_SIGNAL
    );
    expect(sig(sandboxEnv('danger-full-access'))).toMatch(SHELL_SIGNAL);
    expect(sig(sandboxEnv("${{ vars.AGENT_SANDBOX || 'read-only' }}"))).not.toMatch(SHELL_SIGNAL);
    // No default in the file: the value is a repository setting the check cannot read.
    expect(sig(sandboxEnv('${{ vars.AGENT_SANDBOX }}'))).not.toMatch(SHELL_SIGNAL);
  });

  it('a codex workspace-write sandbox edits files and is not a shell with network', () => {
    for (const flags of ['--full-auto', '--sandbox workspace-write', '-s workspace-write']) {
      const wf = job({
        env: [OPENAI_KEY, PR],
        run: `codex exec ${flags} "Review pull request $PR_NUMBER"`,
      });
      expect(sig(wf)).not.toMatch(SHELL_SIGNAL);
      expect(sig(wf)).toMatch(/broad\/write-capable tools: [^|]*`Write`/);
      expect(rank(wf)).toBeLessThan(SEVERITY_RANK.critical);
    }
  });
});

describe('what a flag does not grant', () => {
  it('a bypass flag named in a comment line is not a flag', () => {
    const wf = job({
      env: [OPENAI_KEY, PR],
      run: [
        '# `--sandbox read-only`, not `--dangerously-bypass-approvals-and-sandbox`:',
        '# the diff under review is untrusted.',
        'codex exec --sandbox read-only "Review pull request $PR_NUMBER"',
      ].join('\n'),
    });
    expect(sig(wf)).not.toMatch(SHELL_SIGNAL);
    expect(rank(wf)).toBeLessThan(SEVERITY_RANK.high);
  });

  it('a command after a very long prompt is still read', () => {
    const wf = job({
      env: [CLAUDE_KEY, PR],
      run: `cat > prompt.md <<'EOF'\n${'Review with care. '.repeat(14_000)}\nEOF\nclaude -p "$(cat prompt.md) $PR_NUMBER" --dangerously-skip-permissions`,
    });
    expect(sig(wf)).toMatch(SHELL_SIGNAL);
  });

  it('a commented-out agent command is not an agent step', () => {
    const wf = job({
      env: [CLAUDE_KEY, PR],
      run: '# claude -p "Review pull request $PR_NUMBER" --dangerously-skip-permissions\necho "review is switched off"',
    });
    expect(sev(wf)).toBe('none');
  });

  it('claude with permissions skipped and the shell taken out of its tools', () => {
    const disallowed = job({
      env: [CLAUDE_KEY, PR],
      run: 'claude -p "Review pull request $PR_NUMBER" --dangerously-skip-permissions --disallowedTools "Bash,WebFetch,WebSearch"',
    });
    expect(sig(disallowed)).not.toMatch(SHELL_SIGNAL);
    const noTools = job({
      env: [CLAUDE_KEY, PR],
      run: 'claude -p "Review pull request $PR_NUMBER" --dangerously-skip-permissions --tools "Read,Grep"',
    });
    expect(sig(noTools)).not.toMatch(SHELL_SIGNAL);
    // An allow list does not narrow a session whose permissions are skipped.
    const allowOnly = job({
      env: [CLAUDE_KEY, PR],
      run: 'claude -p "Review pull request $PR_NUMBER" --dangerously-skip-permissions --allowedTools "Read,Write"',
    });
    expect(sig(allowOnly)).toMatch(SHELL_SIGNAL);
    // The shell is out, the other tools are not: each one left runs without a prompt.
    expect(sig(disallowed)).toMatch(/broad\/write-capable tools: [^|]*`Write`/);
    expect(sig(noTools)).not.toMatch(/broad\/write-capable tools/);
    const editsLeft = job({
      env: [CLAUDE_KEY, PR],
      run: 'claude -p "Review pull request $PR_NUMBER" --dangerously-skip-permissions --disallowedTools "Bash,Write,Edit,WebFetch"',
    });
    expect(sig(editsLeft)).not.toMatch(/broad\/write-capable tools/);
    // A mode held in a variable is read the same way as the flag.
    const heldMode = job({
      env: [CLAUDE_KEY, PR, 'AGENT_MODE: bypassPermissions'],
      run: 'claude -p "Review pull request $PR_NUMBER" --permission-mode "$AGENT_MODE" --disallowedTools "Bash"',
    });
    expect(sig(heldMode)).not.toMatch(SHELL_SIGNAL);
    const heldOpen = job({
      env: [CLAUDE_KEY, PR, 'AGENT_MODE: bypassPermissions'],
      run: 'claude -p "Review pull request $PR_NUMBER" --permission-mode "$AGENT_MODE"',
    });
    expect(sig(heldOpen)).toMatch(SHELL_SIGNAL);
    // Two commands in one step: the shell taken out of one says nothing about the other.
    const two = job({
      env: [CLAUDE_KEY, PR],
      run: 'claude -p "Review pull request $PR_NUMBER" --dangerously-skip-permissions\nclaude -p "Summarise" --dangerously-skip-permissions --disallowedTools "Bash"',
    });
    expect(sig(two)).toMatch(SHELL_SIGNAL);
    // Only some shell commands are disallowed: the shell is still there.
    const partly = job({
      env: [CLAUDE_KEY, PR],
      run: 'claude -p "Review pull request $PR_NUMBER" --dangerously-skip-permissions --disallowedTools "Bash(curl:*),WebFetch"',
    });
    expect(sig(partly)).toMatch(SHELL_SIGNAL);
  });
});

describe('the Gemini action always runs with every tool call approved', () => {
  const gemini = (settings: string | null) => `
on:
  issues:
    types: [opened]
jobs:
  triage:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      issues: write
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        env:
          ISSUE_TITLE: \${{ github.event.issue.title }}
          ISSUE_BODY: \${{ github.event.issue.body }}
        with:
          gemini_api_key: \${{ secrets.GEMINI_API_KEY }}
${settings === null ? '' : `          settings: |-\n${indent(settings, 12)}\n`}          prompt: |-
            Triage the issue. Title: \${{ github.event.issue.title }}
`;
  const MCP_ONLY = '{\n  "mcpServers": { "tracker": { "command": "tracker-mcp" } }\n}';

  it('with no tool list in its settings it holds a shell', () => {
    expect(sig(gemini(MCP_ONLY))).toMatch(SHELL_SIGNAL);
    expect(rank(gemini(MCP_ONLY))).toBeGreaterThanOrEqual(SEVERITY_RANK.high);
    expect(sig(gemini(null))).toMatch(SHELL_SIGNAL);
  });

  it('settings with an expression in them are still read', () => {
    const wf = gemini(
      '{\n  "telemetry": { "enabled": ${{ vars.TELEMETRY || false }} },\n  "model": { "maxSessionTurns": 25 }\n}'
    );
    expect(sig(wf)).toMatch(SHELL_SIGNAL);
  });

  it('a tool list next to an expression is still the whole tool set', () => {
    const wf = gemini(
      '{\n  "telemetry": { "enabled": ${{ vars.TELEMETRY || false }} },\n  "tools": { "core": ["read_file", "mcp_tracker_get_issue"] }\n}'
    );
    expect(sig(wf)).not.toMatch(SHELL_SIGNAL);
    expect(rank(wf)).toBeLessThan(SEVERITY_RANK.high);
  });

  it('a tool list is the whole tool set, as before', () => {
    const listed = gemini('{\n  "tools": { "core": ["read_file", "glob"] }\n}');
    expect(sig(listed)).not.toMatch(SHELL_SIGNAL);
    expect(rank(listed)).toBeLessThan(SEVERITY_RANK.high);
  });

  it('an exclude list takes the named tools out', () => {
    const noShell = gemini(
      '{\n  "tools": { "exclude": ["run_shell_command", "write_file", "replace", "web_fetch"] }\n}'
    );
    expect(sig(noShell)).not.toMatch(SHELL_SIGNAL);
    const legacy = gemini('{\n  "excludeTools": ["run_shell_command"]\n}');
    expect(sig(legacy)).not.toMatch(SHELL_SIGNAL);
    expect(sig(legacy)).toMatch(/`Write`/);
    // One excluded command leaves the shell.
    const oneCommand = gemini('{\n  "tools": { "exclude": ["run_shell_command(rm)"] }\n}');
    expect(sig(oneCommand)).toMatch(SHELL_SIGNAL);
  });

  it('settings that switch the mode off grant nothing', () => {
    const off = gemini('{\n  "security": { "disableYoloMode": true }\n}');
    expect(sig(off)).not.toMatch(SHELL_SIGNAL);
  });

  it('settings the check cannot parse stay unknown', () => {
    expect(sig(gemini('${{ vars.AGENT_SETTINGS }}'))).not.toMatch(SHELL_SIGNAL);
  });
});
