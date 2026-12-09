// fw#550 phase 0: a machine whose owner is the workspace's only member keeps
// its local policy after login. Driven through the REAL merge (getConfig) and
// the REAL engine (evaluatePolicy): credentials.json makes the machine
// connected, rules-cache.json is what the sync wrote, config.json is the
// person's own file.
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';

vi.mock('../shields', async () => {
  const actual = await vi.importActual<typeof import('../shields')>('../shields');
  return { ...actual, readActiveShields: () => [], readShieldOverrides: () => ({}) };
});

import { getConfig, _resetConfigCache, DEFAULT_CONFIG } from '../config';
import { cacheFromSyncBody } from '../daemon/sync';
import { policyChangeLines } from '../daemon/policy-change';
import { evaluatePolicy } from '../policy';
import { writeCredentialsAndConfig } from '../credentials';

let home: string;
let origHome: string | undefined;
let origUserprofile: string | undefined;

beforeAll(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-sole-'));
  origHome = process.env.HOME;
  origUserprofile = process.env.USERPROFILE;
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
});
afterAll(() => {
  process.env.HOME = origHome;
  process.env.USERPROFILE = origUserprofile;
  _resetConfigCache();
  fs.rmSync(home, { recursive: true, force: true });
});

const n9 = (f: string) => path.join(home, '.node9', f);
const connect = (extra: Record<string, unknown> = {}) =>
  fs.writeFileSync(
    n9('credentials.json'),
    JSON.stringify({ default: { apiKey: 'n9_test_sole', ...extra } })
  );
const cache = (body: Record<string, unknown>) => {
  fs.writeFileSync(
    n9('rules-cache.json'),
    JSON.stringify({ fetchedAt: '2026-12-09T00:00:00Z', rules: [], ...body })
  );
  _resetConfigCache();
};
const rule = (name: string, verdict: 'allow' | 'review' | 'block', extra = {}) => ({
  name,
  tool: '*',
  conditions: [{ field: 'command', op: 'matches', value: 'zzdeploy' }],
  verdict,
  ...extra,
});
const ownRules = (rules: unknown[]) => {
  fs.writeFileSync(n9('config.json'), JSON.stringify({ policy: { smartRules: rules } }));
  _resetConfigCache();
};
const decide = async () =>
  (await evaluatePolicy('bash', { command: 'zzdeploy prod' }, 'Claude Code')).decision;

beforeEach(() => {
  for (const f of fs.readdirSync(n9(''))) fs.rmSync(n9(f), { force: true });
  _resetConfigCache();
});

describe('single-member workspace keeps the local policy (fw#550 phase 0)', () => {
  it('a team machine ignores the local rule (today, unchanged)', async () => {
    connect();
    ownRules([rule('my-block', 'block')]);
    cache({});
    expect(getConfig().policySource).toBe('workspace');
    expect(await decide()).not.toBe('block');
    expect(getConfig().localPolicy).toEqual({ connected: true, kept: false, ownRules: 1 });
  });

  it('the only member keeps the local rule', async () => {
    connect();
    ownRules([rule('my-block', 'block')]);
    cache({ soleMember: true });
    const c = getConfig();
    expect(c.policySource).toBe('local');
    expect(c.localPolicy).toEqual({ connected: true, kept: true, ownRules: 1 });
    expect(await decide()).toBe('block');
  });

  it('only a literal true counts', async () => {
    connect();
    ownRules([rule('my-block', 'block')]);
    for (const junk of ['true', 1, {}, null]) {
      cache({ soleMember: junk });
      expect(getConfig().localPolicy?.kept).toBe(false);
      expect(await decide()).not.toBe('block');
    }
  });

  it('a logged-out machine with a leftover cache is plain local, not "kept"', () => {
    ownRules([rule('my-block', 'block')]);
    cache({ soleMember: true });
    expect(getConfig().localPolicy).toEqual({ connected: false, kept: false, ownRules: 1 });
  });

  it("the owner's rule beats an unpinned workspace rule (decision 1)", async () => {
    connect();
    ownRules([rule('my-review', 'review')]);
    cache({ soleMember: true, rules: [rule('org:ws-allow', 'allow')] });
    expect(await decide()).toBe('review');
  });

  it('on `login --local` the order stays as it was: the workspace rule first', async () => {
    connect({ localOnly: true });
    ownRules([rule('my-review', 'review')]);
    cache({ rules: [rule('org:ws-allow', 'allow')] });
    expect(await decide()).toBe('allow');
  });

  it('a workspace rule the owner pinned beats the local rule', async () => {
    connect();
    ownRules([rule('my-allow', 'allow')]);
    cache({ soleMember: true, rules: [rule('org:ws-pinned', 'block', { pinned: true })] });
    expect(await decide()).toBe('block');
    // The mark itself still never survives into the policy (the cache is writable).
    const merged = getConfig().policy.smartRules.find((r) => r.name === 'org:ws-pinned');
    expect(merged?.pinned).toBeUndefined();
  });

  it('shipped block rules still come first', () => {
    connect();
    ownRules([rule('my-allow', 'allow')]);
    cache({ soleMember: true, rules: [rule('org:ws-pinned', 'block', { pinned: true })] });
    const names = getConfig().policy.smartRules.map((r) => r.name);
    const firstShippedBlock = DEFAULT_CONFIG.policy.smartRules.find(
      (r) => r.verdict === 'block'
    )?.name;
    if (firstShippedBlock)
      expect(names.indexOf(firstShippedBlock)).toBeLessThan(names.indexOf('org:ws-pinned'));
    expect(names.indexOf('org:ws-pinned')).toBeLessThan(names.indexOf('my-allow'));
  });

  it('the connection stays on: dashboard approvals', () => {
    connect();
    ownRules([rule('my-block', 'block')]);
    cache({ soleMember: true });
    expect(getConfig().settings.approvers.cloud).toBe(true);
  });

  it("a repository's allow rule does not beat a workspace rule (code review)", async () => {
    connect();
    const project = path.join(home, 'repo-550');
    fs.mkdirSync(project, { recursive: true });
    fs.writeFileSync(
      path.join(project, 'node9.config.json'),
      JSON.stringify({ policy: { smartRules: [rule('repo-allow', 'allow')] } })
    );
    cache({ soleMember: true, rules: [rule('org:ws-block', 'block')] });
    const v = await evaluatePolicy('bash', { command: 'zzdeploy prod' }, 'Claude Code', project);
    expect(v.decision).toBe('block');
  });

  it("a repository's block rule still tightens", async () => {
    connect();
    const project = path.join(home, 'repo-550b');
    fs.mkdirSync(project, { recursive: true });
    fs.writeFileSync(
      path.join(project, 'node9.config.json'),
      JSON.stringify({ policy: { smartRules: [rule('repo-block', 'block')] } })
    );
    cache({ soleMember: true, rules: [rule('org:ws-allow', 'allow')] });
    const v = await evaluatePolicy('bash', { command: 'zzdeploy prod' }, 'Claude Code', project);
    expect(v.decision).toBe('block');
  });

  it('a new login forgets the flag (and the etag) until its own sync says so', () => {
    cache({ soleMember: true, etag: 'abc', workspaceId: 'ws-solo' });
    writeCredentialsAndConfig('n9_test_other', { homeDir: home });
    _resetConfigCache();
    const raw = JSON.parse(fs.readFileSync(n9('rules-cache.json'), 'utf8')) as Record<
      string,
      unknown
    >;
    expect('soleMember' in raw).toBe(false);
    expect('etag' in raw).toBe(false);
    expect(raw.workspaceId).toBe('ws-solo');
    expect(getConfig().localPolicy?.kept).toBe(false);
  });

  it('a shipped rule the person changed counts as theirs', () => {
    const shipped = DEFAULT_CONFIG.policy.smartRules[0];
    ownRules([shipped, { ...shipped, verdict: shipped.verdict === 'block' ? 'review' : 'block' }]);
    expect(getConfig().localPolicy?.ownRules).toBe(1);
  });

  it('counts only the rules the person wrote, not seeded defaults', () => {
    const seeded = DEFAULT_CONFIG.policy.smartRules.slice(0, 3);
    ownRules([...seeded, rule('mine-1', 'block'), rule('mine-2', 'review')]);
    expect(getConfig().localPolicy?.ownRules).toBe(2);
  });
});

describe('the sync keeps the flag', () => {
  it('stores only a literal true', () => {
    expect(cacheFromSyncBody({ soleMember: true }).soleMember).toBe(true);
    expect('soleMember' in cacheFromSyncBody({ soleMember: 'true' })).toBe(false);
    expect('soleMember' in cacheFromSyncBody({})).toBe(false);
  });

  it('`node9 policy sync` says when the local policy turns off or on', () => {
    expect(policyChangeLines({ soleMember: true }, {})).toContain(
      'Your local policy: on → off (the workspace has another member)'
    );
    expect(policyChangeLines({}, { soleMember: true })).toContain(
      'Your local policy: off → on (you are the only member of the workspace)'
    );
    expect(policyChangeLines({ soleMember: true }, { soleMember: true })).toEqual([]);
  });
});
