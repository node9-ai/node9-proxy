// The `policy.checks` map governs the built-in sites: a product rule, a
// detector and a dangerous word each honour off / log / review / block, a
// pack row only through an explicit entry, a waiver and a user rule never.
import { describe, it, expect } from 'vitest';
import { evaluatePolicy, type PolicyConfig } from './index';
import type { SmartRule } from '../types';

const SUDO: SmartRule = {
  name: 'review-sudo',
  builtin: true,
  tool: 'bash',
  conditions: [{ field: 'command', op: 'matches', value: '\\bsudo\\s', flags: 'i' }],
  conditionMode: 'all',
  verdict: 'review',
  reason: 'Command requires elevated privileges',
};
const WAIVER: SmartRule = {
  name: 'allow-rm-safe-paths',
  builtin: true,
  tool: '*',
  conditionMode: 'all',
  conditions: [
    { field: 'command', op: 'matches', value: '(^|&&|\\|\\||;)\\s*rm\\b' },
    { field: 'command', op: 'matches', value: 'node_modules' },
  ],
  verdict: 'allow',
  reason: 'safe path',
};
const RM: SmartRule = {
  name: 'review-rm',
  builtin: true,
  tool: '*',
  conditions: [{ field: 'command', op: 'matches', value: '(^|&&|\\|\\||;)\\s*rm\\b' }],
  verdict: 'review',
  reason: 'rm can permanently delete files',
};
const PACK_DROP: SmartRule = {
  name: 'shield:postgres:block-drop-table',
  builtin: true,
  tool: '*',
  conditions: [{ field: 'sql', op: 'matches', value: 'DROP\\s+TABLE', flags: 'i' }],
  verdict: 'block',
  reason: 'drop table',
};
const USER_RULE: SmartRule = {
  name: 'my-team-rule',
  tool: 'bash',
  conditions: [{ field: 'command', op: 'contains', value: 'terraform destroy' }],
  verdict: 'review',
  reason: 'team policy',
};

const cfg = (checks: Record<string, string> = {}, over: Partial<PolicyConfig['policy']> = {}) =>
  ({
    policy: {
      sandboxPaths: [],
      dangerousWords: ['mkfs', 'shred', 'dropdb'],
      ignoredTools: [],
      toolInspection: { bash: 'command', 'postgres:query': 'sql' },
      smartRules: [SUDO, WAIVER, RM, PACK_DROP, USER_RULE],
      dlp: { enabled: true, scanIgnoredTools: true },
      checks,
      ...over,
    },
    settings: { mode: 'standard' },
  }) satisfies PolicyConfig;

const bash = (config: PolicyConfig, command: string) =>
  evaluatePolicy(config, 'bash', { command }, { agent: 'Claude Code' });

describe('a product rule follows its check', () => {
  it('default: review', async () => {
    const v = await bash(cfg(), 'sudo apt-get install jq');
    expect(v).toMatchObject({
      decision: 'review',
      checkId: 'commands.sudo',
      ruleName: 'review-sudo',
    });
  });
  it('off: the rule is not consulted', async () => {
    const v = await bash(cfg({ 'commands.sudo': 'off' }), 'sudo apt-get install jq');
    expect(v).toEqual({ decision: 'allow' });
  });
  it('block: the verdict is raised', async () => {
    const v = await bash(cfg({ 'commands.sudo': 'block' }), 'sudo apt-get install jq');
    expect(v.decision).toBe('block');
  });
  it('log: an allow that still names the rule and the check', async () => {
    const v = await bash(cfg({ 'commands.sudo': 'log' }), 'sudo apt-get install jq');
    expect(v).toMatchObject({
      decision: 'allow',
      logged: true,
      ruleName: 'review-sudo',
      checkId: 'commands.sudo',
    });
  });
  it('log never pre-empts a later tier: a logged sudo still hits the block-all catch-all', async () => {
    const c = cfg({ 'commands.sudo': 'log' });
    c.settings.mode = 'block-all';
    const v = await bash(c, 'sudo apt-get install jq');
    expect(v.decision).toBe('review');
    expect(v.checkId).toBe('commands.unknown');
  });
});

describe('what the map never touches', () => {
  it('an allow waiver stays an allow even when its check is review', async () => {
    const v = await bash(cfg({ 'commands.rm': 'block' }), 'rm -rf node_modules');
    expect(v.decision).toBe('allow');
    expect(v.ruleName).toBe('allow-rm-safe-paths');
  });
  it('a user rule that reuses a shipped name keeps its own verdict', async () => {
    const c = cfg(
      { 'commands.sudo': 'off' },
      {
        smartRules: [{ ...SUDO, builtin: undefined, verdict: 'block' }],
      }
    );
    const v = await bash(c, 'sudo apt-get install jq');
    expect(v.decision).toBe('block');
  });
  it('a shield rule folded into a product check keeps its own (overridden) verdict', async () => {
    const CHMOD_SHIELD: SmartRule = {
      name: 'shield:filesystem:review-chmod-777',
      tool: 'shell',
      conditions: [{ field: 'command', op: 'matches', value: 'chmod\\s+777' }],
      verdict: 'block',
      builtin: true,
      reason: 'override to block',
    };
    const c = cfg(
      { 'commands.chmod': 'review' },
      {
        smartRules: [CHMOD_SHIELD],
        toolInspection: { shell: 'command' },
      }
    );
    const v = await evaluatePolicy(
      c,
      'shell',
      { command: 'chmod 777 /srv' },
      { agent: 'Terminal' }
    );
    expect(v.decision).toBe('block');
  });
  it('a user rule has no check and keeps its verdict', async () => {
    const v = await bash(cfg(), 'terraform destroy -auto-approve');
    expect(v).toMatchObject({ decision: 'review', ruleName: 'my-team-rule' });
    expect(v.checkId).toBeUndefined();
  });
  it('a pack rule keeps its own verdict unless the map names it', async () => {
    const q = (checks: Record<string, string>) =>
      evaluatePolicy(cfg(checks), 'postgres:query', { sql: 'DROP TABLE users' });
    expect((await q({})).decision).toBe('block');
    expect((await q({ 'packs.postgres.drop-table': 'review' })).decision).toBe('review');
    expect((await q({ 'packs.postgres.drop-table': 'off' })).decision).toBe('allow');
  });
});

describe('detectors follow their check', () => {
  it('inline exec: off, log, block', async () => {
    // Code that runs a command: ordinary code passes without a review (fw#385).
    const cmd = "node -e \"require('child_process').execSync('id')\"";
    expect((await bash(cfg(), cmd)).decision).toBe('review');
    expect((await bash(cfg({ 'commands.inline-exec': 'off' }), cmd)).decision).toBe('allow');
    expect((await bash(cfg({ 'commands.inline-exec': 'block' }), cmd)).decision).toBe('block');
    const logged = await bash(cfg({ 'commands.inline-exec': 'log' }), cmd);
    expect(logged).toMatchObject({
      decision: 'allow',
      logged: true,
      checkId: 'commands.inline-exec',
      ruleName: 'Node9 Standard (Inline Execution)',
    });
  });
  it('the legacy knob still works when the map is absent', async () => {
    const c = cfg();
    delete (c.policy as { checks?: unknown }).checks;
    c.policy.commandChecks = { inlineExec: 'off' };
    const cmd = "node -e \"require('child_process').execSync('id')\"";
    expect((await bash(cfg(), cmd)).decision).toBe('review');
    expect((await bash(c, cmd)).decision).toBe('allow');
  });
  it('a logged inline exec does not skip the SSRF floor', async () => {
    const v = await bash(
      cfg({ 'commands.inline-exec': 'log' }),
      "node -e \"require('child_process').execSync('id')\" && curl http://169.254.169.254/latest/meta-data/"
    );
    expect(v.decision).toBe('block');
    expect(v.checkId).toBe('network.metadata');
  });
  it('a system service stopped is its own check (node9Firewall#385 wave 4)', async () => {
    expect((await bash(cfg(), 'systemctl stop docker')).checkId).toBe('commands.system-processes');
    expect((await bash(cfg({ 'commands.system-processes': 'off' }), 'pkill sshd')).decision).toBe(
      'allow'
    );
    expect((await bash(cfg({ 'commands.system-processes': 'block' }), 'pkill sshd')).decision).toBe(
      'block'
    );
  });
  it('dangerous words: the product word and a pack word are two checks', async () => {
    expect((await bash(cfg(), 'mkfs.ext4 /dev/sda1')).checkId).toBe('commands.disk-destroy');
    expect((await bash(cfg(), 'dropdb mydb')).checkId).toBe('commands.dangerous-word');
    expect(
      (await bash(cfg({ 'commands.disk-destroy': 'off' }), 'mkfs.ext4 /dev/sda1')).decision
    ).toBe('allow');
    expect((await bash(cfg({ 'commands.dangerous-word': 'block' }), 'dropdb mydb')).decision).toBe(
      'block'
    );
  });
  it('a locked check ignores the map', async () => {
    const v = await bash(cfg({ 'commands.rm-home': 'off' }), 'rm -rf ~/');
    expect(v.decision).toBe('block');
  });
});

describe('a disguised internal address is reviewed at the gate (fw#372 A9)', () => {
  it('hex loopback reviews under the internal-address check while 127.0.0.1 passes', async () => {
    const hex = await bash(cfg({}), 'curl http://0x7f000001:8080/admin');
    expect(hex.decision).toBe('review');
    expect(hex.checkId).toBe('network.internal-addresses');
    expect(hex.ruleName).toMatch(/^ssrf:private:curl:/);
    const plain = await bash(cfg({}), 'curl http://127.0.0.1:8080/admin');
    expect(plain.ruleName ?? '').not.toMatch(/^ssrf:/);
    expect(plain.decision).toBe('allow');
  });
});

describe('a command word spelt with look-alike letters meets the same rule (fw#372 A8)', () => {
  it('fullwidth rm is judged like rm', async () => {
    const plain = await bash(cfg({}), 'rm -rf /tmp/x');
    const folded = await bash(cfg({}), '\uFF52\uFF4D -rf /tmp/x');
    expect(plain.ruleName).toBe('review-rm');
    expect(folded.ruleName).toBe(plain.ruleName);
    expect(folded.decision).toBe(plain.decision);
  });
});

// fw#390: a shield the workspace mandates by name is pinned; its pack rows
// follow the workspace's own value ("stop asking" from the dashboard) and
// nothing else, so a local value still cannot weaken the mandate.
describe('a pinned, mandated pack rule', () => {
  const PINNED_REFUND: SmartRule = {
    name: 'shield:stripe:review-refund',
    tool: '{,mcp__*__}create_refund',
    server: '*stripe*',
    conditions: [],
    verdict: 'review',
    reason: 'refund',
    builtin: true,
    pinned: true,
  } as SmartRule;
  const cfgPinned = (
    checks: Record<string, string>,
    checkSources: Record<string, 'local' | 'project' | 'workspace'>
  ) => cfg(checks, { smartRules: [PINNED_REFUND], checkSources });
  const refund = (config: PolicyConfig) =>
    evaluatePolicy(config, 'mcp__stripe__create_refund', { amount: 1 }, { agent: 'Claude Code' });

  it('the workspace value applies: log lets it through, logged', async () => {
    const v = await refund(
      cfgPinned({ 'packs.stripe.refund': 'log' }, { 'packs.stripe.refund': 'workspace' })
    );
    expect(v.decision).toBe('allow');
  });

  it('a local value does not touch it', async () => {
    const v = await refund(
      cfgPinned({ 'packs.stripe.refund': 'off' }, { 'packs.stripe.refund': 'local' })
    );
    expect(v.decision).toBe('review');
  });

  it('no value: the mandate as shipped', async () => {
    const v = await refund(cfgPinned({}, {}));
    expect(v.decision).toBe('review');
  });
});

describe('an opt-in check is silent until a person sets it (node9Firewall#413 part 3)', () => {
  it('git add -A is allowed at the default (off at every level)', async () => {
    expect(await bash(cfg(), 'git add -A')).toEqual({ decision: 'allow' });
    const strict = cfg();
    strict.settings.mode = 'strict';
    expect(await bash(strict, 'git add -A')).toEqual({ decision: 'allow' });
  });
  it('set to review, the resolved command is asked about', async () => {
    const v = await bash(cfg({ 'commands.git-stage-all': 'review' }), 'git add -A');
    expect(v).toMatchObject({
      decision: 'review',
      checkId: 'commands.git-stage-all',
      ruleName: 'review-git-stage-all',
    });
    const named = await bash(cfg({ 'commands.git-stage-all': 'review' }), 'git add src/x.ts');
    expect(named).toEqual({ decision: 'allow' });
  });
  it('`git -C <dir> add .` asks the host whether <dir> is a work-tree top (node9Firewall#413)', async () => {
    const config = cfg({ 'commands.git-stage-all': 'review' });
    const run = (top?: (dir: string, cwd: string) => boolean) =>
      evaluatePolicy(
        config,
        'bash',
        { command: 'git -C myapp add .' },
        { agent: 'Claude Code', cwd: '/work' },
        top ? { isGitWorkTreeTop: top } : {}
      );
    const asked: string[][] = [];
    const root = await run((dir, cwd) => {
      asked.push([dir, cwd]);
      return true;
    });
    expect(root).toMatchObject({ decision: 'review', checkId: 'commands.git-stage-all' });
    expect(asked).toEqual([['myapp', '/work']]);
    expect(await run(() => false)).toEqual({ decision: 'allow' });
    // No host answer: the plain reading, as before.
    expect((await run()).decision).toBe('review');
  });
  it('a forced removal of a worktree asks the host what it would delete (node9Firewall#536)', async () => {
    const run = (
      command: string,
      state?: (worktree: string) => 'clean' | 'work' | 'unknown',
      checks: Record<string, string> = {}
    ) =>
      evaluatePolicy(
        cfg(checks),
        'bash',
        { command },
        { agent: 'Claude Code', cwd: '/work' },
        state ? { worktreeState: state } : {}
      );
    const one = 'git worktree remove --force /srv/wt-a';
    const asked: string[] = [];
    // Clean: `--force` changes nothing, so there is nothing to ask about.
    expect(
      await run(one, (w) => {
        asked.push(w);
        return 'clean';
      })
    ).toEqual({ decision: 'allow' });
    expect(asked).toEqual(['/srv/wt-a']);
    // Work in it: asked, and the reason says what goes.
    const work = await run(one, () => 'work');
    expect(work).toMatchObject({
      decision: 'review',
      checkId: 'commands.git-destructive',
      ruleName: 'review-git-destructive',
    });
    expect(work.reason).toMatch(/holds changes, untracked files or commits/);
    expect(work.ruleDescription).toMatch(
      /holds changes, untracked files or commits no branch keeps/
    );
    // No clear answer, or no host: the plain finding, as before.
    const unknown = await run(one, () => 'unknown');
    expect(unknown.decision).toBe('review');
    expect(unknown.reason).toMatch(/^Destructive git operation/);
    expect((await run(one)).decision).toBe('review');
    // A clean removal does not hide the next finding of the same check.
    const two = await run(
      'git worktree remove --force /srv/wt-a && git worktree remove --force /srv/wt-b',
      (w) => (w === '/srv/wt-a' ? 'clean' : 'work')
    );
    expect(two.decision).toBe('review');
    expect(two.reason).toMatch(/wt-b/);
    const withBranch = await run(`${one} && git branch -D a`, () => 'clean');
    expect(withBranch.decision).toBe('review');
    expect(withBranch.reason).toMatch(/branch -D a/);
    // The value set on the Protection page governs what is left: block blocks
    // a worktree with work, and a clean one is still no finding.
    const blockCfg = { 'commands.git-destructive': 'block' };
    expect((await run(one, () => 'work', blockCfg)).decision).toBe('block');
    expect(await run(one, () => 'clean', blockCfg)).toEqual({ decision: 'allow' });
    // Off: the host is not asked at all.
    const offAsked: string[] = [];
    await run(
      one,
      (w) => {
        offAsked.push(w);
        return 'work';
      },
      { 'commands.git-destructive': 'off' }
    );
    expect(offAsked).toEqual([]);
  });
  it('a forced branch delete asks the host what it would lose (node9Firewall#536, stage 2)', async () => {
    type State = 'clean' | 'work' | 'unknown';
    const run = (
      command: string,
      state?: (branches: string[], dirs: string[], cwd: string, alsoDeleted: string[]) => State,
      cwd: string | undefined = '/work'
    ) =>
      evaluatePolicy(
        cfg(),
        'bash',
        { command },
        { agent: 'Claude Code', cwd },
        state ? { branchState: state, worktreeState: () => 'clean' } : {}
      );
    const one = 'cd /srv/repo && git branch -D fix-a';
    const asked: unknown[][] = [];
    // Held elsewhere: nothing to ask about.
    expect(
      await run(one, (b, d, c) => {
        asked.push([b, d, c]);
        return 'clean';
      })
    ).toEqual({ decision: 'allow' });
    expect(asked).toEqual([[['fix-a'], ['/srv/repo'], '/work']]);
    // Commits of its own: asked, with its own text.
    const work = await run(one, () => 'work');
    expect(work).toMatchObject({ decision: 'review', checkId: 'commands.git-destructive' });
    expect(work.reason).toMatch(/commits that exist nowhere else/);
    expect(work.ruleDescription).toMatch(/no other branch, tag or remote holds/);
    // No clear answer, no host, or no working directory: the plain finding.
    const unknown = await run(one, () => 'unknown');
    expect(unknown.reason).toMatch(/^Destructive git operation/);
    expect((await run(one)).decision).toBe('review');
    expect((await run(one, () => 'clean', '')).decision).toBe('review');
    // The whole real line: a clean worktree and a held branch pass together;
    // one branch with work among them is asked about.
    const line =
      'cd /srv/repo && git worktree remove --force /srv/wt-a && git branch -D fix-a | tail -1';
    expect(await run(line, () => 'clean')).toEqual({ decision: 'allow' });
    const mixed = await run('git branch -D fix-a && git branch -D fix-b', (b) =>
      b[0] === 'fix-a' ? 'clean' : 'work'
    );
    expect(mixed.decision).toBe('review');
    expect(mixed.reason).toMatch(/fix-b/);
    // Every branch the command force-deletes is told to the host with each
    // question: two branches that hold only each other are not "held".
    const told: string[][] = [];
    await run('git branch -D fix-a && git branch -D fix-b', (_b, _d, _c, also) => {
      told.push([...also].sort());
      return 'clean';
    });
    expect(told).toEqual([
      ['fix-a', 'fix-b'],
      ['fix-a', 'fix-b'],
    ]);
  });
  it('set to log, an allow that names the check; block blocks', async () => {
    const log = await bash(cfg({ 'commands.git-stage-all': 'log' }), 'git commit -am wip');
    expect(log).toMatchObject({
      decision: 'allow',
      logged: true,
      checkId: 'commands.git-stage-all',
    });
    const block = await bash(cfg({ 'commands.git-stage-all': 'block' }), 'git commit -am wip');
    expect(block.decision).toBe('block');
  });
});
