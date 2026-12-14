// fw#550 step B: the snapshot carries the person's own rules, and the
// dashboard's answer says how many it does not have and where to add them.
import { describe, it, expect, afterEach } from 'vitest';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import type { AddressInfo } from 'net';
import { DEFAULT_CONFIG, readOwnLocalRules } from '../config';
import { localRulesPendingLine } from '../local-policy-notice';
import {
  parseLocalRulesAnswer,
  shipPolicySnapshotWithAnswer,
  FIELDS_A_SERVER_MAY_NOT_KNOW,
} from '../policy-snapshot/ship';
import type { PolicySnapshotBody } from '../policy-snapshot/build';

const cleanup: Array<() => void> = [];
afterEach(() => {
  for (const f of cleanup.splice(0)) f();
});

const URL_OK = 'https://app.example.test/platform/import-rules?machine=k1&workspace=w1';

describe('parseLocalRulesAnswer', () => {
  it('reads a well-formed answer', () => {
    expect(
      parseLocalRulesAnswer({
        ok: true,
        localRules: { pending: 2, canImport: true, reviewUrl: URL_OK },
      })
    ).toEqual({ pending: 2, canImport: true, reviewUrl: URL_OK });
  });

  it('drops anything else: no answer, bad numbers, a link that is not a web page', () => {
    const bad = [
      { ok: true },
      null,
      { localRules: { pending: -1, canImport: true, reviewUrl: URL_OK } },
      { localRules: { pending: 1.5, canImport: true, reviewUrl: URL_OK } },
      { localRules: { pending: 1, canImport: 'yes', reviewUrl: URL_OK } },
      { localRules: { pending: 1, canImport: true, reviewUrl: 'file:///etc/passwd' } },
      { localRules: { pending: 1, canImport: true, reviewUrl: 'javascript:alert(1)' } },
      { localRules: { pending: 1, canImport: true, reviewUrl: 'not a url' } },
    ];
    for (const b of bad) expect(parseLocalRulesAnswer(b)).toBeUndefined();
  });
});

describe('localRulesPendingLine', () => {
  it('nothing to say when nothing is pending', () => {
    expect(localRulesPendingLine(undefined)).toBeNull();
    expect(localRulesPendingLine({ pending: 0, canImport: true, reviewUrl: URL_OK })).toBeNull();
  });

  it('admin: the link; member: only an admin can add them', () => {
    expect(localRulesPendingLine({ pending: 1, canImport: true, reviewUrl: URL_OK })).toBe(
      `1 local rule is not in the dashboard. Review and add it: ${URL_OK}`
    );
    expect(localRulesPendingLine({ pending: 4, canImport: false, reviewUrl: URL_OK })).toBe(
      'Your 4 local rules do not apply in this workspace. Only a workspace admin can add them, from Machines in the dashboard.'
    );
  });

  it('no em dash in the copy', () => {
    for (const canImport of [true, false])
      expect(localRulesPendingLine({ pending: 2, canImport, reviewUrl: URL_OK })).not.toContain(
        '—'
      );
  });
});

describe('readOwnLocalRules', () => {
  const homeWith = (config: unknown | string) => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-own-rules-'));
    cleanup.push(() => fs.rmSync(home, { recursive: true, force: true }));
    fs.mkdirSync(path.join(home, '.node9'));
    if (config !== undefined)
      fs.writeFileSync(
        path.join(home, '.node9', 'config.json'),
        typeof config === 'string' ? config : JSON.stringify(config)
      );
    return home;
  };
  const mine = {
    name: 'my-deploy-block',
    tool: 'Bash',
    conditions: [{ field: 'command', op: 'matches', value: 'zzdeploy' }],
    verdict: 'block',
  };

  it('the rules the person wrote, as written, without the shipped ones node9 init copied in', () => {
    const shipped = DEFAULT_CONFIG.policy.smartRules[0];
    const home = homeWith({ policy: { smartRules: [shipped, mine] } });
    expect(readOwnLocalRules(home)).toEqual([mine]);
  });

  it('a shipped name the person changed is theirs', () => {
    const shipped = DEFAULT_CONFIG.policy.smartRules[0];
    const changed = { ...shipped, verdict: shipped.verdict === 'block' ? 'review' : 'block' };
    const home = homeWith({ policy: { smartRules: [changed] } });
    expect(readOwnLocalRules(home)).toEqual([changed]);
  });

  it('no file, no rules, or an unreadable file: nothing', () => {
    expect(readOwnLocalRules(homeWith(undefined))).toEqual([]);
    expect(readOwnLocalRules(homeWith({ settings: {} }))).toEqual([]);
    expect(readOwnLocalRules(homeWith('{ not json'))).toEqual([]);
  });

  it('at most 500', () => {
    const many = Array.from({ length: 520 }, (_, i) => ({ ...mine, name: `r${i}` }));
    expect(readOwnLocalRules(homeWith({ policy: { smartRules: many } }))).toHaveLength(500);
  });
});

describe('shipPolicySnapshotWithAnswer', () => {
  async function dashboard(status: (b: Record<string, unknown>) => number, answer: string) {
    const seen: Array<Record<string, unknown>> = [];
    const server = http.createServer((req, res) => {
      let raw = '';
      req.on('data', (c) => (raw += c));
      req.on('end', () => {
        const body = JSON.parse(raw) as Record<string, unknown>;
        seen.push(body);
        res.statusCode = status(body);
        res.end(answer);
      });
    });
    cleanup.push(() => server.close());
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address() as AddressInfo;
    return { seen, creds: { apiKey: 'k', apiUrl: `http://127.0.0.1:${port}/policies/sync` } };
  }
  const body = {
    mode: 'standard',
    activeShields: [],
    localRules: [{ name: 'x' }],
  } as unknown as PolicySnapshotBody;

  it('returns what the dashboard said about the rules', async () => {
    const d = await dashboard(
      () => 201,
      JSON.stringify({ ok: true, localRules: { pending: 1, canImport: true, reviewUrl: URL_OK } })
    );
    expect(await shipPolicySnapshotWithAnswer(body, d.creds)).toEqual({
      ok: true,
      localRules: { pending: 1, canImport: true, reviewUrl: URL_OK },
    });
    expect(d.seen[0].localRules).toEqual([{ name: 'x' }]);
  });

  it('a dashboard that does not know the field: sent again without it, still shipped', async () => {
    expect(FIELDS_A_SERVER_MAY_NOT_KNOW).toContain('localRules');
    const d = await dashboard((b) => ('localRules' in b ? 400 : 201), '{"ok":true}');
    expect(await shipPolicySnapshotWithAnswer(body, d.creds)).toEqual({ ok: true });
    expect(d.seen).toHaveLength(2);
    expect('localRules' in d.seen[1]).toBe(false);
  });

  it('an answer that is not JSON is still a shipped snapshot', async () => {
    const d = await dashboard(() => 201, 'OK');
    expect(await shipPolicySnapshotWithAnswer(body, d.creds)).toEqual({ ok: true });
  });
});
