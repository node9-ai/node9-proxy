// The real hook on a pull request or issue in someone else's project
// (node9Firewall#593, actions.outside-project). Nothing here runs gh.
import { execFileSync, spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const CREATE = 'gh pr create --title "Fix" --body "Calls `split` twice"';
// Backticks inside double quotes are a command for bash, and `split()` is not
// one it can parse: a second question, about the syntax (node9Firewall#518).
const CREATE_UNREADABLE = 'gh pr create --title "Fix" --body "Calls `split()` twice"';
const TEXT =
  'The agent is about to open a pull request in them/lib. This project does not look like yours. ' +
  'The command named no repository, and gh picks this one here. ' +
  'Your copy is acme/lib; to open it there, the command needs --repo acme/lib. ' +
  'If the project is public, the text stays readable after the pull request is closed. ' +
  'To stop asking about this project, the user runs: node9 trust project add them/lib --from acme/lib';

let base: string;
let home: string;
let repo: string;
let calls = 0;

const env = (more: Record<string, string> = {}): NodeJS.ProcessEnv => {
  const e: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    TMPDIR: base,
    NODE9_NO_AUTO_DAEMON: '1',
    NODE9_TESTING: '1',
    GIT_CONFIG_NOSYSTEM: '1',
    ...more,
  };
  for (const k of Object.keys(e))
    if (/^(?:GIT_(?!CONFIG_NOSYSTEM)|GH_|XDG_CONFIG_HOME|CLAUDE_PROJECT_DIR|NODE9_API_KEY)/.test(k))
      if (!(k in more)) delete e[k];
  return e;
};
function config(mode: string, checks: Record<string, string> = {}): void {
  fs.writeFileSync(
    path.join(home, '.node9', 'config.json'),
    JSON.stringify({ version: '2', mode, checks, approvals: { channels: [], timeoutSeconds: 0 } })
  );
}
function node9(args: string[], opts: { cwd?: string; env?: Record<string, string> } = {}) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    cwd: opts.cwd ?? repo,
    env: env(opts.env),
    encoding: 'utf8',
    timeout: 30_000,
  });
  expect(r.error).toBeUndefined();
  expect(r.status).not.toBeNull();
  return r;
}
function hook(
  command: string,
  o: {
    tool?: string;
    input?: unknown;
    session?: string;
    cwd?: string;
    processCwd?: string;
    root?: string;
    codex?: boolean;
    post?: boolean;
    id?: string;
  } = {}
) {
  const payload = {
    session_id: o.session ?? 's1',
    hook_event_name: o.post ? 'PostToolUse' : 'PreToolUse',
    tool_name: o.tool ?? 'Bash',
    tool_input: o.input ?? { command },
    tool_use_id: o.id ?? `t${++calls}`,
    cwd: o.cwd ?? repo,
    ...(o.post && { tool_response: { stdout: 'ok' } }),
    ...(o.codex && { turn_id: 'turn', model: 'gpt-x' }),
  };
  const r = node9(
    [o.post ? 'log' : 'check', ...(o.codex ? ['--agent', 'codex'] : []), JSON.stringify(payload)],
    {
      cwd: o.processCwd ?? repo,
      env: o.codex ? {} : { CLAUDE_PROJECT_DIR: o.root ?? repo },
    }
  );
  let out: { permissionDecision?: string; permissionDecisionReason?: string } = {};
  try {
    out = (JSON.parse(r.stdout.trim().split('\n').pop() || '{}').hookSpecificOutput ??
      {}) as typeof out;
  } catch {
    /* no answer: allowed */
  }
  return {
    decision: out.permissionDecision ?? (r.status === 0 ? 'allow' : `exit ${r.status}`),
    text: `${out.permissionDecisionReason ?? ''}${r.stderr}`,
  };
}
const rows = (): { checkedBy: string; checkId?: string; decision: string; ruleName?: string }[] =>
  fs
    .readFileSync(path.join(home, '.node9', 'audit.log'), 'utf8')
    .trim()
    .split('\n')
    .map((l) => JSON.parse(l))
    .filter((r) => r.checkId === 'actions.outside-project');

beforeEach(() => {
  base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'n9out-')));
  home = path.join(base, 'home');
  repo = path.join(base, 'lib');
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.mkdirSync(repo);
  const git = (...a: string[]) => execFileSync('git', ['-C', repo, ...a], { env: env() });
  git('init', '-q');
  git('remote', 'add', 'origin', 'https://github.com/acme/lib.git');
  git('remote', 'add', 'upstream', 'https://github.com/them/lib.git');
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

describe('actions.outside-project at the hook', () => {
  it('Soft records and does not ask, and so does any level where the user chose log', () => {
    config('soft');
    expect(hook(CREATE).decision).toBe('allow');
    config('strict', { 'actions.outside-project': 'log' });
    expect(hook(CREATE).decision).toBe('allow');
    config('standard', { 'actions.outside-project': 'off' });
    expect(hook(CREATE).decision).toBe('allow');
    expect(rows()).toMatchObject([
      { checkedBy: 'outside-project', decision: 'allow', ruleName: 'outside-project' },
      { checkedBy: 'outside-project', decision: 'allow', ruleName: 'outside-project' },
    ]);
  });

  it('a body bash cannot read: the project is still named, and the syntax is asked about too', () => {
    const r = hook(CREATE_UNREADABLE);
    expect(r.decision).toBe('ask');
    expect(r.text).toContain('open a pull request in them/lib');
    expect(r.text).toContain('not shell syntax node9 can read');
    // In the user's own copy only the syntax question is left.
    const own = hook(`${CREATE_UNREADABLE} --repo acme/lib`);
    expect(own.decision).toBe('ask');
    expect(own.text).not.toContain('them/lib');
    expect(own.text).toContain('not shell syntax node9 can read');
  });

  it('asks, word for word, with no settings at all, at Standard and at Strict', () => {
    for (const set of [() => {}, () => config('standard'), () => config('strict')]) {
      set();
      const r = hook(CREATE);
      expect(r.decision).toBe('ask');
      expect(r.text).toBe(
        `Node9 flagged this for your review: ${TEXT}. Approve to proceed, or deny to cancel.`
      );
    }
  });

  it('the copy named, or the saved default, asks nothing', () => {
    config('strict');
    expect(hook(`${CREATE} --repo acme/lib`).decision).toBe('allow');
    execFileSync('git', ['-C', repo, 'config', 'remote.origin.gh-resolved', 'base'], {
      env: env(),
    });
    expect(hook(CREATE).decision).toBe('allow');
    expect(fs.existsSync(path.join(home, '.node9', 'audit.log')) ? rows() : []).toEqual([]);
  });

  it('cannot tell: recorded at Standard, asked at Strict', () => {
    const cmd = 'gh issue create -R "$REPO" --title a --body b';
    config('standard');
    expect(hook(cmd).decision).toBe('allow');
    expect(rows()).toMatchObject([{ ruleName: 'outside-project-unknown' }]);
    config('strict');
    expect(hook(cmd).text).toContain('node9 cannot tell in which project');
  });

  it('Audit records what would be blocked, and block blocks with the way out', () => {
    config('audit', { 'actions.outside-project': 'block' });
    expect(hook(CREATE).decision).toBe('allow');
    expect(rows()[0].checkedBy).toBe('observe-mode-outside-project-would-block');
    config('standard', { 'actions.outside-project': 'block' });
    const r = hook(CREATE);
    expect(r.decision).not.toBe('allow');
    expect(r.text).toContain('--repo acme/lib');
  });

  it('a yes lasts for the session, for this project', () => {
    config('standard');
    expect(hook(CREATE, { id: 'yes' }).decision).toBe('ask');
    hook(CREATE, { id: 'yes', post: true });
    expect(hook(CREATE).decision).toBe('allow');
    expect(hook(`${CREATE} --repo third/lib`).decision).toBe('ask');
    expect(hook(CREATE, { session: 's2' }).decision).toBe('ask');
  });

  it('an unanswered question is not a yes', () => {
    config('standard');
    expect(hook(CREATE).decision).toBe('ask');
    expect(hook(CREATE).decision).toBe('ask');
  });

  it('the GitHub MCP tools', () => {
    config('standard');
    const mcp = (tool: string, owner: string, more = {}) =>
      hook('', {
        tool: `mcp__github__${tool}`,
        input: { owner, repo: 'lib', title: 'a', ...more },
      });
    expect(mcp('create_pull_request', 'them').text).toContain('Your copy is acme/lib. If the');
    expect(mcp('issue_write', 'them', { method: 'create' }).decision).toBe('ask');
    expect(mcp('issue_write', 'them', { method: 'update' }).decision).toBe('allow');
    expect(mcp('create_issue', 'acme').decision).toBe('allow');
  });

  it('Codex: stopped with the reason when nobody can answer', () => {
    config('standard');
    const r = hook(CREATE, { codex: true });
    expect(r.decision).not.toBe('allow');
    expect(r.text).toContain('Node9 blocked: `them/lib` does not look like your project');
    expect(r.text).toContain('--repo acme/lib');
    expect(r.text).toContain('open it there');
  });

  it("Codex: the command's folder in the payload, the session's as the process", () => {
    config('standard');
    const dep = path.join(base, 'dep');
    fs.mkdirSync(dep);
    for (const a of [
      ['init', '-q'],
      ['remote', 'add', 'origin', 'https://github.com/x/dep'],
    ])
      execFileSync('git', ['-C', dep, ...a], { env: env() });
    const issue = 'gh issue create --title a --body b';
    expect(hook(issue, { codex: true, cwd: dep, processCwd: repo }).text).toContain('x/dep');
  });

  it('the agent cannot trust a project', () => {
    config('standard');
    const add = 'node9 trust project add them/lib --from acme/lib';
    expect(hook(add).decision).toBe('ask');
    expect(hook(`npx ${add}`).decision).toBe('ask');
  });

  // The protected-file gate does not run on Windows (src/policy/file-access.ts).
  it.skipIf(process.platform === 'win32')('nor write the list itself', () => {
    config('standard');
    expect(hook(`echo '{}' > ~/.node9/trusted-projects.json`).decision).not.toBe('allow');
    expect(
      hook('', {
        tool: 'Write',
        input: { file_path: path.join(home, '.node9', 'trusted-projects.json'), content: '{}' },
      }).decision
    ).not.toBe('allow');
  });

  it('trusted by the user for one copy', () => {
    config('standard');
    expect(node9(['trust', 'project', 'add', 'nope']).status).toBe(1);
    // This folder's origin itself: the source must be named.
    expect(node9(['trust', 'project', 'add', 'acme/lib']).status).toBe(1);
    expect(node9(['trust', 'project', 'add', 'them/lib']).stdout).toContain(
      'them/lib is trusted for work from acme/lib'
    );
    expect(node9(['trust', 'project', 'list']).stdout).toContain('for work from acme/lib');
    expect(hook(CREATE).decision).toBe('allow');
    expect(hook(`${CREATE} --repo third/lib`).decision).toBe('ask');
    expect(node9(['trust', 'project', 'remove', 'them/lib']).status).toBe(0);
    expect(hook(CREATE).decision).toBe('ask');
  });
});

// A person who works in a fork and opens pull requests in the original every
// day, on a plain install. The check must cost one question a session, or none.
describe('work from a fork to the original project', () => {
  /** The person runs in a terminal; git's own trace of a push is on disk. */
  const forked = (): void => {
    const log = path.join(repo, '.git', 'logs', 'refs', 'remotes', 'origin');
    fs.mkdirSync(log, { recursive: true });
    const id = '1'.repeat(40);
    fs.writeFileSync(path.join(log, 'fix'), `${id} ${id} A <a@b.c> 1 +0000\tupdate by push\n`);
  };
  /** One call that a person allows and that runs. */
  const allowed = (command: string, session = 's1'): string => {
    const id = `w${++calls}`;
    const r = hook(command, { id, session });
    hook(command, { id, session, post: true });
    return r.decision;
  };

  it('a working session asks once for the project, whatever it opens there', () => {
    forked();
    const day = [
      'git push -u origin fix',
      CREATE,
      'gh pr create --repo them/lib --title "Second" --body b',
      'gh issue create -R them/lib --title a --body b',
      'gh api repos/them/lib/issues -f title=a',
      'cd . && gh pr create --fill',
      'gh pr view 5 -R them/lib',
      'gh pr comment 5 -R them/lib --body thanks',
    ];
    expect(day.map((c) => allowed(c))).toEqual([
      'allow',
      'ask',
      ...Array.from({ length: 6 }, () => 'allow'),
    ]);
    // Their own copy is never a question.
    expect(allowed('gh pr create -R acme/lib --fill', 's2')).toBe('allow');
  });

  it('trusted once, it never asks again: other sessions, other folders of the copy', () => {
    forked();
    expect(node9(['trust', 'project', 'add', 'them/lib']).status).toBe(0);
    for (const session of ['a', 'b', 'c']) expect(hook(CREATE, { session }).decision).toBe('allow');
    const sub = path.join(repo, 'src');
    fs.mkdirSync(sub);
    expect(hook(CREATE, { session: 'd', cwd: sub }).decision).toBe('allow');
    expect(hook(CREATE, { session: 'e', codex: true }).decision).toBe('allow');
    // One project was trusted, not every project.
    expect(hook(`${CREATE} --repo third/lib`, { session: 'a' }).decision).toBe('ask');
  });

  it('nobody there: the agent is stopped with a reason, and trusted work goes on', () => {
    // No approver is reachable, and the wait for one is cut to nothing.
    config('standard');
    forked();
    const r = hook(CREATE, { codex: true });
    expect(r.decision).not.toBe('allow');
    expect(r.text).toContain('--repo acme/lib');
    // It is not remembered as a yes.
    expect(hook(CREATE, { codex: true }).decision).not.toBe('allow');
    node9(['trust', 'project', 'add', 'them/lib']);
    expect(hook(CREATE, { codex: true }).decision).toBe('allow');
  });
});

describe('what is not a question about somebody else', () => {
  it('the own organization, from a session whose folder is gone', () => {
    const log = path.join(repo, '.git', 'logs', 'refs', 'remotes', 'origin');
    fs.mkdirSync(log, { recursive: true });
    const id = '1'.repeat(40);
    fs.writeFileSync(path.join(log, 'main'), `${id} ${id} A <a@b.c> 1 +0000\tupdate by push\n`);
    // One push, no pull request; then the folder is deleted.
    hook('git push', { post: true });
    fs.rmSync(repo, { recursive: true });
    fs.mkdirSync(repo);
    expect(hook('gh pr create -R acme/other --fill', { session: 's2' }).decision).toBe('allow');
    expect(hook('gh pr create -R them/lib --fill', { session: 's2' }).decision).toBe('ask');
  });

  it('a folder of repositories: a first pull request from one of them', () => {
    const work = path.join(base, 'work');
    const api = path.join(work, 'api');
    fs.mkdirSync(api, { recursive: true });
    const git = (...a: string[]) => execFileSync('git', ['-C', api, ...a], { env: env() });
    git('init', '-q');
    git('remote', 'add', 'origin', 'https://github.com/team/api.git');
    const run = (c: string) => hook(c, { cwd: work, processCwd: work, root: work }).decision;
    expect(run('cd api && git push -u origin fix && gh pr create --fill')).toBe('allow');
    // A branch of another copy can be offered with no right to write there.
    expect(run('cd api && gh pr create --head me:fix --fill')).toBe('ask');
    // A branch of the project itself, named with --head, may be anybody's.
    expect(run('cd api && gh pr create --head release --fill')).toBe('ask');
    // The command makes a copy first: the branch goes there, not to team/api.
    expect(
      run(
        'cd api && gh repo fork --remote && git push -u origin fix && gh pr create -R team/api --fill'
      )
    ).toBe('ask');
    expect(run('cd api && gh issue create --title a --body b')).toBe('ask');
    // In a fork the original is one of two remotes: still a question.
    git('remote', 'add', 'upstream', 'https://github.com/them/api.git');
    expect(run('cd api && gh pr create --fill')).toBe('ask');
  });

  it('nothing here shows who the user is: recorded, and asked at Strict', () => {
    fs.rmSync(path.join(repo, '.git'), { recursive: true });
    const input = { owner: 'someone', repo: 'lib', title: 'a' };
    const mcp = () => hook('', { tool: 'mcp__github__create_issue', input });
    config('standard');
    expect(mcp().decision).toBe('allow');
    expect(rows()).toMatchObject([{ ruleName: 'outside-project-unknown', decision: 'allow' }]);
    config('strict');
    expect(mcp().text).toContain('someone/lib');
    // A value the user chose stays, at Standard too.
    config('standard', { 'actions.outside-project': 'review' });
    expect(mcp().decision).toBe('ask');
    // gh with a token from the environment and no login file: still asked.
    config('standard');
    expect(hook('gh issue create -R someone/lib --title a --body b').decision).toBe('ask');
  });
});
