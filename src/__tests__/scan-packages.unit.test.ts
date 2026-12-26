// The history lookup goes out in batches: one that fails costs its own names.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { ScanResult } from '../cli/commands/scan';
import {
  HISTORY_BATCH,
  HISTORY_QUERY_CAP,
  resolveHistoryPackages,
} from '../cli/commands/scan-packages';
import type { OnlineQuery } from '../supply-chain/osv-online';
import { _resetRegistryCache } from '../supply-chain/registries';
import { heldKey } from '../cli/commands/scan-judge';

let home: string;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-scan-batch-'));
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
});
afterEach(() => {
  vi.unstubAllEnvs();
  fs.rmSync(home, { recursive: true, force: true });
});

function scanWith(n: number): ScanResult {
  return {
    findings: [],
    pendingPackages: Array.from({ length: n }, (_, i) => ({
      queries: [{ ecosystem: 'npm', name: `node9-canary-${i}`, version: '1.0.0' }],
      publicOnly: true,
      call: {
        agent: 'claude',
        toolName: 'Bash',
        input: { command: `npm install node9-canary-${i}@1.0.0` },
        timestamp: new Date().toISOString(),
        sessionId: 's',
        project: 'p',
        cwd: home,
      },
    })),
  } as unknown as ScanResult;
}

describe('resolveHistoryPackages: batches', () => {
  it('keeps the answers of the batches that came back', async () => {
    const sizes: number[] = [];
    const query = async (qs: OnlineQuery[]) => {
      sizes.push(qs.length);
      if (sizes.length === 2) throw new Error('timeout');
      return qs.map(() => []);
    };
    const r = await resolveHistoryPackages([scanWith(HISTORY_BATCH * 2 + 5)], { query });
    expect(sizes).toEqual([HISTORY_BATCH, HISTORY_BATCH, 5]);
    expect(r).toMatchObject({
      answered: HISTORY_BATCH + 5,
      notChecked: HISTORY_BATCH,
      reason: 'no-answer',
    });
  });

  it('sends no more than the cap, and says the rest was over it', async () => {
    let sent = 0;
    const query = async (qs: OnlineQuery[]) => {
      sent += qs.length;
      return qs.map(() => []);
    };
    const r = await resolveHistoryPackages([scanWith(HISTORY_QUERY_CAP + 3)], { query });
    expect(sent).toBe(HISTORY_QUERY_CAP);
    expect(r).toMatchObject({ notChecked: 3, reason: 'over-cap' });
  });
});

// A name that may belong to a private registry stays on the machine; the
// other names of the same command are still asked about.
describe('resolveHistoryPackages: names of a private registry', () => {
  const OWN: OnlineQuery = { ecosystem: 'npm', name: '@node9-canary-corp/core', version: '1.0.0' };
  const PUB: OnlineQuery = { ecosystem: 'npm', name: 'node9-canary-pub', version: '1.0.0' };
  const pending = (over: object): ScanResult =>
    ({
      findings: [],
      pendingPackages: [
        {
          queries: [OWN, PUB],
          publicOnly: true,
          call: {
            agent: 'claude',
            toolName: 'Bash',
            input: { command: 'npm install @node9-canary-corp/core@1.0.0 node9-canary-pub@1.0.0' },
            timestamp: new Date().toISOString(),
            sessionId: 's',
            project: 'p',
            cwd: home,
          },
          ...over,
        },
      ],
    }) as unknown as ScanResult;
  const run = async (scan: ScanResult) => {
    const sent: string[] = [];
    const r = await resolveHistoryPackages([scan], {
      query: async (qs) => {
        sent.push(...qs.map((q) => q.name));
        return qs.map(() => []);
      },
    });
    return { sent, r };
  };
  beforeEach(() => _resetRegistryCache());

  it('a scope the registries map now: only the other name is sent', async () => {
    fs.writeFileSync(
      path.join(home, '.npmrc'),
      '@node9-canary-corp:registry=https://npm.corp.example.test/\n'
    );
    const { sent, r } = await run(pending({}));
    expect(sent).toEqual(['node9-canary-pub']);
    expect(r).toMatchObject({ notChecked: 1, reason: 'private-registry' });
  });

  it('a name held back on the first reading stays held back', async () => {
    const { sent, r } = await run(pending({ publicOnly: false, heldBack: [heldKey(OWN)] }));
    expect(sent).toEqual(['node9-canary-pub']);
    expect(r).toMatchObject({ notChecked: 1, reason: 'private-registry' });
  });

  it('an entry cached before names were told apart sends nothing of the call', async () => {
    const { sent, r } = await run(pending({ publicOnly: false }));
    expect(sent).toEqual([]);
    expect(r).toMatchObject({ notChecked: 1, reason: 'private-registry' });
  });

  it('no private registry: both names are sent and the call is checked', async () => {
    const { sent, r } = await run(pending({}));
    expect(sent.sort()).toEqual(['@node9-canary-corp/core', 'node9-canary-pub']);
    expect(r).toMatchObject({ notChecked: 0 });
  });
});
