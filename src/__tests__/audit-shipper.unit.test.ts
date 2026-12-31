// Outbox shipper — delivery-guarantee tests.
// The contract under test: a row written to the local logbook WILL reach the
// SaaS exactly once (at-least-once delivery + eid dedup server-side), no
// matter how the shipper fails between ticks.
import { describe, it, expect, beforeEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  buildWireRows,
  shipOnce,
  readWatermark,
  shipLagBytes,
  buildBatchEndpoint,
  _resetOwaspWireFields,
  OWASP_FIELDS_RETRY_MS,
} from '../daemon/audit-shipper';
import { generateEventId, buildArgsPreview } from '../audit';
import { sensitivePathMatch } from '@node9/policy-engine';

// The real host: buildBatchEndpoint runs the apiUrl pin, which refuses any
// other https host. The old fixture (api.example.com) passed only while the
// shipper imported a scheme-only twin of validateApiUrl.
const CREDS = { apiKey: 'n9_live_test', apiUrl: 'https://api.node9.ai/api/v1/intercept' };

function row(over: Record<string, unknown> = {}): string {
  return (
    JSON.stringify({
      eid: generateEventId(),
      ts: '2026-06-07T10:00:00.000Z',
      tool: 'Bash',
      args: { command: 'ls' },
      decision: 'allow',
      checkedBy: 'local-policy',
      agent: 'Claude Code',
      hostname: 'test-host',
      ...over,
    }) + '\n'
  );
}

function makeFetch(failTimes = 0) {
  const calls: Array<{ url: string; rows: unknown[] }> = [];
  let fails = failTimes;
  const impl = (async (url: unknown, init?: { body?: unknown }) => {
    if (fails > 0) {
      fails--;
      throw new Error('network down');
    }
    calls.push({
      url: String(url),
      rows: (JSON.parse(String(init?.body)) as { rows: unknown[] }).rows,
    });
    return { ok: true, status: 200 } as Response;
  }) as typeof fetch;
  return { impl, calls };
}

describe('buildWireRows', () => {
  it('parses complete lines only — a torn tail line waits for the writer', () => {
    const full = row() + row();
    const torn = '{"eid":"truncated-no-newline","ts":"2026';
    const { rows, consumed } = buildWireRows(Buffer.from(full + torn));
    expect(rows).toHaveLength(2);
    expect(consumed).toBe(Buffer.byteLength(full));
  });

  it('skips rows the SaaS must not receive', () => {
    const content =
      row() + // ships
      row({ eid: undefined }) + // pre-shipper history: no eid
      row({ testRun: true }) + // test noise
      row({ checkedBy: 'ignored' }) + // read/grep noise — never synced
      row({ checkedBy: 'cloud' }) + // legacy: no cloudRequestId → BE row can't be linked
      row({ ts: undefined }) + // malformed: no event time — skip, don't fabricate
      'not-json at all\n'; // corrupt line must not wedge the shipper
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows).toHaveLength(1);
    expect(rows[0].checkedBy).toBe('local-policy');
  });

  it('ships the inline-review outcome row; still skips the raw post-hook row (v2)', () => {
    // Inline-ask v2: the dev's inline approve must reach the dashboard. log.ts
    // writes a standard decision row (eid + allow + checkedBy:'inline-review');
    // the legacy post-hook row (decision:'allowed', no eid) stays local-only.
    const content =
      row({ checkedBy: 'inline-review', ruleName: '⚠️ Smart Rule (review-git-push)' }) +
      JSON.stringify({
        ts: '2026-07-25T00:00:00Z',
        tool: 'bash',
        args: { command: 'git push' },
        decision: 'allowed', // post-hook shape — not a wire decision
        source: 'inline-review-approved',
      }) +
      '\n';
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows).toHaveLength(1);
    expect(rows[0].checkedBy).toBe('inline-review');
    expect(rows[0].ruleName).toBe('⚠️ Smart Rule (review-git-push)');
  });

  it('ships cloud-linked rows WITH cloudRequestId so the BE enriches its origin row', () => {
    // Any request that opened a pending cloud entry already has a BE-origin
    // AuditLog row. Shipping the local row with its cloudRequestId lets the
    // BE ENRICH that row (set clientEventId) instead of inserting a
    // duplicate — regardless of which racer ultimately decided:
    const content =
      row({ checkedBy: 'cloud', cloudRequestId: 'req-cloud-won' }) + // cloud resolved it
      row({ checkedBy: 'native', cloudRequestId: 'req-local-won' }); // native popup won the race
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      checkedBy: 'cloud',
      cloudRequestId: 'req-cloud-won',
    });
    expect(rows[1]).toMatchObject({
      checkedBy: 'native',
      cloudRequestId: 'req-local-won',
    });
  });

  it('carries attribution: ruleName, dlp pattern + sample, argsHash', () => {
    const content = row({
      args: undefined,
      argsHash: 'h123',
      decision: 'deny',
      checkedBy: 'dlp-block',
      ruleName: 'shield:x',
      dlpPattern: 'GitHub Token',
      dlpSample: 'ghp_****',
    });
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows[0]).toMatchObject({
      argsHash: 'h123',
      decision: 'deny',
      checkedBy: 'dlp-block',
      ruleName: 'shield:x',
      dlpPattern: 'GitHub Token',
      dlpSample: 'ghp_****',
    });
    expect(rows[0].args).toBeUndefined();
  });

  // The read of outside content ships beside the held send that names it, so
  // the dashboard can say where the text came from. The server keeps read rows
  // out of its counts (they used to stay local for that reason, fw#318 F2).
  it('fw#318: ships the read row, the edge and the count; drops a malformed count', () => {
    const content =
      row({
        eid: 'evt-read-1',
        checkedBy: 'exposure-source',
        exposure: { kind: 'source', destinations: 2 },
      }) +
      row({ checkedBy: 'inline-review', ruleName: 'exposure', exposureFromEid: 'evt-read-1' }) +
      row({ exposure: { kind: 'logged', destinations: 1 } }) +
      row({ exposure: { kind: 'bogus', destinations: 'x' } });
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows).toHaveLength(4);
    expect(rows[0]).toMatchObject({
      eid: 'evt-read-1',
      checkedBy: 'exposure-source',
      exposure: { kind: 'source', destinations: 2 },
    });
    expect(rows[1]).toMatchObject({ exposureFromEid: 'evt-read-1' });
    expect(rows[2]).toMatchObject({ exposure: { kind: 'logged', destinations: 1 } });
    expect(rows[3].exposure).toBeUndefined();
  });

  // node9Firewall#536 (redirect design R5): a memory write handed back to the
  // agent is a `deny` row that is not a block. The dashboard counts every
  // stop as one, so the row stays in the local log.
  it('fw#536: keeps a memory redirect row out of the batch', () => {
    const content =
      row({ decision: 'deny', checkedBy: 'memory-redirect', exposureFromEid: 'evt-read-1' }) +
      row({ decision: 'deny', checkedBy: 'smart-rule-block' });
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows).toHaveLength(1);
    expect(rows[0].checkedBy).toBe('smart-rule-block');
  });

  // Approval cards: who decided reaches the dashboard. Only the known values:
  // the ingest's schema is a closed vocabulary and rejects the whole batch.
  it('forwards decidedBy and channel; drops a value outside the vocabulary', () => {
    const content =
      row({
        checkedBy: 'local-decision',
        decision: 'deny',
        decidedBy: 'person',
        channel: 'monitor',
      }) +
      row({ checkedBy: 'timeout', decision: 'deny', decidedBy: 'timer' }) +
      row({ decidedBy: 'someone', channel: 'email' });
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows[0]).toMatchObject({ decidedBy: 'person', channel: 'monitor' });
    expect(rows[1]).toMatchObject({ decidedBy: 'timer' });
    expect(rows[1].channel).toBeUndefined();
    expect(rows[2].decidedBy).toBeUndefined();
    expect(rows[2].channel).toBeUndefined();
  });

  // fw#318 review P1: rows written before the audit writer masked personal
  // data are masked on the way out.
  it('fw#318: masks personal data in args and previews already in the log', () => {
    const content =
      row({ args: { to: 'dana@acme.example', body: 'hi' } }) +
      row({ args: undefined, argsHash: 'h1', argsPreview: 'mail dana@acme.example' });
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows[0].args).toEqual({ to: 'd***@acme.example', body: 'hi' });
    expect(rows[1].argsPreview).toBe('mail d***@acme.example');
  });

  it('carries the redacted preview for hash-mode rows (dashboard readability)', () => {
    const content = row({
      args: undefined,
      argsHash: 'h456',
      argsPreview: 'npm run build',
    });
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows[0]).toMatchObject({ argsHash: 'h456', argsPreview: 'npm run build' });
  });

  it('carries context fields: workingDir, platform, shellType', () => {
    const content = row({
      workingDir: '/home/nadav/node9',
      platform: 'linux',
      shellType: 'zsh',
    });
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows[0]).toMatchObject({
      workingDir: '/home/nadav/node9',
      platform: 'linux',
      shellType: 'zsh',
    });
  });

  it('carries Phase B detail: editFilePath, loopCount, transcriptPath', () => {
    const content = row({
      editFilePath: '/home/nadav/.aws/credentials',
      loopCount: 17,
      transcriptPath: '/home/nadav/.claude/projects/x/sess.jsonl',
    });
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows[0]).toMatchObject({
      editFilePath: '/home/nadav/.aws/credentials',
      loopCount: 17,
      transcriptPath: '/home/nadav/.claude/projects/x/sess.jsonl',
    });
  });

  it('omits Phase B fields when an older audit.log row lacks them', () => {
    const { rows } = buildWireRows(Buffer.from(row({})));
    expect('editFilePath' in rows[0]).toBe(false);
    expect('loopCount' in rows[0]).toBe(false);
    expect('transcriptPath' in rows[0]).toBe(false);
  });

  it('carries Phase D2 taint provenance (taintFromEid, taintSource)', () => {
    const content = row({
      checkedBy: 'taint-egress-block',
      taintFromEid: 'eid-src',
      taintSource: 'DLP:AWSKey',
    });
    const { rows } = buildWireRows(Buffer.from(content));
    expect(rows[0]).toMatchObject({
      taintFromEid: 'eid-src',
      taintSource: 'DLP:AWSKey',
    });
  });
});

describe('buildWireRows: the turn of a call', () => {
  const wire = (over: Record<string, unknown>) =>
    buildWireRows(Buffer.from(row(over))).rows[0] as unknown as Record<string, unknown>;

  it('forwards a turn number', () => {
    expect(wire({ turn: 14 }).turn).toBe(14);
  });

  it('a row without one ships without one', () => {
    expect('turn' in wire({})).toBe(false);
  });

  it('drops anything that is not a count the server accepts', () => {
    for (const turn of [0, -1, 1.5, 100001, '14', null, { n: 1 }]) {
      expect('turn' in wire({ turn }), JSON.stringify(turn)).toBe(false);
    }
  });
});

// The cloud gets a sensitive file as its last two segments, never the full
// path with the home folder name.
describe('buildWireRows: the sample of a sensitive file', () => {
  const wire = (over: Record<string, unknown>) =>
    buildWireRows(Buffer.from(row(over))).rows[0] as unknown as Record<string, unknown>;
  // What the gate writes: the engine's own match for the path the agent read.
  const hit = sensitivePathMatch('/home/alice/.ssh/id_rsa');

  it('ships the last two segments of the path', () => {
    expect(wire({ dlpPattern: hit.patternName, dlpSample: hit.redactedSample }).dlpSample).toBe(
      '.ssh/id_rsa'
    );
    expect(
      wire({ dlpPattern: hit.patternName, dlpSample: 'C:\\Users\\alice\\.aws\\credentials' })
        .dlpSample
    ).toBe('.aws/credentials');
  });

  it('leaves a masked secret sample as it is', () => {
    expect(wire({ dlpPattern: 'GitHub Token', dlpSample: 'ghp_****jgfd' }).dlpSample).toBe(
      'ghp_****jgfd'
    );
  });
});

// Cases-session stage 2, change 7: the repository the call ran in.
describe('buildWireRows: the project root of a call', () => {
  const wire = (over: Record<string, unknown>) =>
    buildWireRows(Buffer.from(row(over))).rows[0] as unknown as Record<string, unknown>;

  it('forwards a root that is the working folder or above it', () => {
    expect(wire({ workingDir: '/r/repo/be', projectRoot: '/r/repo' }).projectRoot).toBe('/r/repo');
    expect(wire({ workingDir: '/r/repo', projectRoot: '/r/repo' }).projectRoot).toBe('/r/repo');
  });

  it('drops a root that is not above the working folder, or has no folder', () => {
    expect(wire({ workingDir: '/r/repo/be', projectRoot: '/elsewhere' })).not.toHaveProperty(
      'projectRoot'
    );
    // Shares a prefix, not a folder.
    expect(wire({ workingDir: '/r/repo2/be', projectRoot: '/r/repo' })).not.toHaveProperty(
      'projectRoot'
    );
    expect(wire({ projectRoot: '/r/repo' })).not.toHaveProperty('projectRoot');
    expect(
      wire({ workingDir: '/r/' + 'x'.repeat(1100), projectRoot: '/r/' + 'x'.repeat(1100) })
    ).not.toHaveProperty('projectRoot');
  });
});

describe('buildWireRows: the outcome of a flagged call', () => {
  const FLAGGED = generateEventId();
  const outcome = (over: Record<string, unknown> = {}) =>
    row({ args: undefined, checkedBy: 'ran-after-flag', source: 'ran-after-flag', ...over });

  it('forwards the flagged rows it names', () => {
    const { rows } = buildWireRows(Buffer.from(outcome({ refEids: [FLAGGED] })));
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ checkedBy: 'ran-after-flag', refEids: [FLAGGED] });
  });

  it('an outcome that names no valid row is not shipped: alone it reads as a call', () => {
    for (const refEids of [undefined, [], ['not an id'], 'x', [42]]) {
      const { rows, consumed } = buildWireRows(Buffer.from(outcome({ refEids })));
      expect(rows, JSON.stringify(refEids)).toHaveLength(0);
      expect(consumed).toBeGreaterThan(0);
    }
  });

  it('keeps the valid ids and at most four', () => {
    const ids = [1, 2, 3, 4, 5].map(() => generateEventId());
    const { rows } = buildWireRows(Buffer.from(outcome({ refEids: ['bad', ...ids] })));
    expect(rows[0].refEids).toEqual(ids.slice(0, 4));
  });

  it('no other row carries the field', () => {
    const { rows } = buildWireRows(Buffer.from(row({ refEids: [FLAGGED] })));
    expect('refEids' in rows[0]).toBe(false);
  });

  it('forwards the tracked-run mark of a flagged row, and only the value 1', () => {
    const ship = (tracksRun: unknown) =>
      buildWireRows(Buffer.from(row({ checkedBy: 'observe-mode-would-block', tracksRun })))
        .rows[0] as unknown as Record<string, unknown>;
    expect(ship(1).tracksRun).toBe(1);
    for (const v of [true, 2, '1', null]) expect('tracksRun' in ship(v)).toBe(false);
  });
});

describe('buildWireRows: the facts of a call', () => {
  const wire = (over: Record<string, unknown>) =>
    buildWireRows(Buffer.from(row(over))).rows[0] as unknown as Record<string, unknown>;

  it('forwards the marker and the well-formed facts', () => {
    const w = wire({
      facts: 1,
      out: [
        { k: 'upload', t: 'evil.example' },
        { k: 'push', t: 'git push' },
      ],
      risk: [{ c: 'secret-read', r: '.ssh/id_rsa' }, { c: 'egress' }],
    });
    expect(w.facts).toBe(1);
    expect(w.out).toEqual([
      { k: 'upload', t: 'evil.example' },
      { k: 'push', t: 'git push' },
    ]);
    expect(w.risk).toEqual([{ c: 'secret-read', r: '.ssh/id_rsa' }, { c: 'egress' }]);
  });

  it('a row with the marker and no facts ships the marker alone', () => {
    const w = wire({ facts: 1 });
    expect(w.facts).toBe(1);
    expect('out' in w).toBe(false);
    expect('risk' in w).toBe(false);
  });

  it('drops what the closed vocabulary does not know, and bounds the rest', () => {
    const w = wire({
      facts: 1,
      out: [
        { k: 'teleport', t: 'x' },
        { k: 'net', t: 'h'.repeat(500) },
        { k: 'net', t: 7 },
        { k: 'net', t: 'ok.example', extra: 'no' },
        ...Array.from({ length: 20 }, (_, i) => ({ k: 'net', t: `h${i}.example` })),
      ],
      risk: [{ c: 'made-up' }, { c: 'egress', r: 'r'.repeat(500) }],
    });
    const out = w.out as Array<Record<string, unknown>>;
    expect(out.length).toBeLessThanOrEqual(8);
    expect(out[0]).toEqual({ k: 'net', t: 'ok.example' });
    expect(out.every((o) => Object.keys(o).join() === 'k,t')).toBe(true);
    expect(w.risk).toEqual([{ c: 'egress' }]);
  });

  it('without the marker nothing is forwarded (a row an older writer wrote)', () => {
    const w = wire({ out: [{ k: 'net', t: 'x.example' }] });
    expect('facts' in w).toBe(false);
    expect('out' in w).toBe(false);
  });
});

describe('buildWireRows: OWASP report fields (node9Firewall#320)', () => {
  it('carries the check id the local row names', () => {
    const { rows } = buildWireRows(
      Buffer.from(row({ checkId: 'data.credential-files', decision: 'deny' }) + row())
    );
    expect(rows[0].checkId).toBe('data.credential-files');
    expect(rows[1].checkId).toBeUndefined();
  });

  it('drops a check id that is not a catalog id, so the strict server never sees it', () => {
    for (const bad of ['', 'nonsense', 'Data.secrets', 'data.', 'x'.repeat(80), 42]) {
      const { rows } = buildWireRows(Buffer.from(row({ checkId: bad })));
      expect(rows[0].checkId, String(bad)).toBeUndefined();
    }
  });

  it('a decoy hit ships as a flag and a kind, never its id, path, hash or view', () => {
    const { rows } = buildWireRows(
      Buffer.from(
        row({
          decision: 'deny',
          checkedBy: 'dlp-canary-block',
          checkId: 'data.canary',
          canaryId: 'c-1',
          canaryHash: 'a'.repeat(64),
          canaryKind: 'ssh-key',
          canaryPath: '/home/u/.ssh/id_rsa_backup',
          canaryView: 'raw',
          canaryRetired: true,
        })
      )
    );
    const r = rows[0] as unknown as Record<string, unknown>;
    expect(r.canary).toBe(true);
    expect(r.canaryKind).toBe('ssh-key');
    for (const k of ['canaryId', 'canaryHash', 'canaryPath', 'canaryView', 'canaryRetired'])
      expect(r[k], k).toBeUndefined();
    expect(JSON.stringify(r)).not.toContain('id_rsa_backup');
  });

  it('an unknown canary kind ships the flag without a kind', () => {
    const { rows } = buildWireRows(Buffer.from(row({ canaryId: 'c-2', canaryKind: 'gpg-key' })));
    expect(rows[0].canary).toBe(true);
    expect(rows[0].canaryKind).toBeUndefined();
  });
});

describe('buildBatchEndpoint', () => {
  it('builds the batch URL from the raw intercept base', () => {
    expect(buildBatchEndpoint('https://api.node9.ai/api/v1/intercept')).toBe(
      'https://api.node9.ai/api/v1/intercept/audit/batch'
    );
  });

  it('strips the /policies/sync suffix readCredentials() appends for the sync route', () => {
    // REGRESSION: the shipper reuses sync.ts readCredentials(), which
    // rewrites the stored apiUrl to its OWN route (…/intercept →
    // …/intercept/policies/sync). The first release shipped to
    // …/policies/sync/audit/batch and 404'd on every tick — found live on
    // the founder's machine; unit tests missed it because deps.creds was
    // always injected.
    expect(buildBatchEndpoint('https://api.node9.ai/api/v1/intercept/policies/sync')).toBe(
      'https://api.node9.ai/api/v1/intercept/audit/batch'
    );
  });

  it('returns null for invalid/unsafe URLs', () => {
    expect(buildBatchEndpoint('http://evil.example.com/intercept')).toBeNull();
    expect(buildBatchEndpoint('not a url')).toBeNull();
  });
});

describe('buildArgsPreview', () => {
  it('prefers the primary field and redacts secrets', () => {
    expect(buildArgsPreview({ command: 'npm test' })).toBe('npm test');
    expect(buildArgsPreview({ file_path: '/tmp/a.txt' })).toBe('/tmp/a.txt');
    expect(
      buildArgsPreview({ command: 'curl -H "authorization: bearer abc123def456" https://x' })
    ).toContain('********');
  });

  it('caps the preview at 120 chars', () => {
    expect(buildArgsPreview({ command: 'x'.repeat(500) })?.length).toBe(120);
  });

  it('does not split a Unicode character at the preview boundary', () => {
    const preview = buildArgsPreview({ command: 'x'.repeat(119) + '😀' + 'tail' });
    expect(preview).toBe('x'.repeat(119));
  });

  it('preserves a complete surrogate pair that fits within the limit', () => {
    expect(buildArgsPreview({ command: 'x'.repeat(118) + '\u{1f600}' + 'tail' })).toBe(
      'x'.repeat(118) + '\u{1f600}'
    );
  });

  it('keeps emoji-heavy previews within the API UTF-16 length limit', () => {
    const preview = buildArgsPreview({ command: '\u{1f600}'.repeat(120) });
    expect(preview).toBe('\u{1f600}'.repeat(60));
    expect(preview?.length).toBeLessThanOrEqual(120);
  });
});

describe('shipOnce', () => {
  let dir: string;
  let auditLogPath: string;
  let watermarkPath: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-ship-'));
    auditLogPath = path.join(dir, 'audit.log');
    watermarkPath = path.join(dir, 'audit-ship.json');
  });

  const deps = (fetchImpl: typeof fetch) => ({
    auditLogPath,
    watermarkPath,
    fetchImpl,
    cloudEnabled: true,
    creds: CREDS,
  });

  it('ships the backlog to /audit/batch and advances the watermark', async () => {
    fs.writeFileSync(auditLogPath, row() + row() + row());
    const { impl, calls } = makeFetch();

    const res = await shipOnce(deps(impl));

    expect(res).toEqual({ status: 'shipped', shipped: 3 });
    expect(calls[0].url).toBe('https://api.node9.ai/api/v1/intercept/audit/batch');
    expect(calls[0].rows).toHaveLength(3);
    const wm = readWatermark(watermarkPath);
    expect(wm?.offset).toBe(fs.statSync(auditLogPath).size);
    expect(shipLagBytes(auditLogPath, watermarkPath)).toBe(0);
  });

  it('ships already queued oversized previews without changing the local log', async () => {
    const content = row({ args: undefined, argsPreview: '\u{1f600}'.repeat(120) });
    fs.writeFileSync(auditLogPath, content);
    const fetchImpl = (async (_url: unknown, init?: { body?: unknown }) => {
      const body = JSON.parse(String(init?.body)) as { rows: { argsPreview: string }[] };
      // The backend validates string length in UTF-16 code units before ingestion.
      const valid = body.rows.every((r) => r.argsPreview.length <= 160);
      return { ok: valid, status: valid ? 200 : 400 } as Response;
    }) as typeof fetch;

    expect(await shipOnce(deps(fetchImpl))).toEqual({ status: 'shipped', shipped: 1 });
    expect(shipLagBytes(auditLogPath, watermarkPath)).toBe(0);
    expect(fs.readFileSync(auditLogPath, 'utf8')).toBe(content);
  });

  it('is incremental: a second pass ships only new rows', async () => {
    fs.writeFileSync(auditLogPath, row());
    const { impl, calls } = makeFetch();
    await shipOnce(deps(impl));

    fs.appendFileSync(auditLogPath, row({ checkedBy: 'loop-detected', decision: 'deny' }));
    const res = await shipOnce(deps(impl));

    expect(res.shipped).toBe(1);
    expect(calls[1].rows).toHaveLength(1);
    expect((calls[1].rows[0] as { checkedBy: string }).checkedBy).toBe('loop-detected');
  });

  it('does NOT advance the watermark on failure — rows re-ship on recovery (nothing lost)', async () => {
    fs.writeFileSync(auditLogPath, row() + row());
    const failing = makeFetch(99);

    const res = await shipOnce(deps(failing.impl));
    expect(res.status).toBe('error');
    expect(readWatermark(watermarkPath)).toBeNull();

    const ok = makeFetch();
    const retry = await shipOnce(deps(ok.impl));
    expect(retry).toEqual({ status: 'shipped', shipped: 2 });
  });

  // Release order (node9Firewall#320): a proxy that sends checkId/canary to a
  // server that does not know them yet gets a 400 on the strict schema. The
  // shipper resends the chunk once without them, advances, and stops sending
  // them for the rest of the process, so it never wedges.
  it('on a 400 resends the chunk without the OWASP fields, advances, and stops sending them', async () => {
    _resetOwaspWireFields();
    fs.writeFileSync(
      auditLogPath,
      row({ checkId: 'commands.rm', decision: 'deny' }) +
        row({ checkId: 'data.canary', canaryId: 'c', canaryKind: 'env-file', decision: 'deny' })
    );
    const bodies: Array<Array<Record<string, unknown>>> = [];
    const impl = (async (_url: unknown, init?: { body?: unknown }) => {
      const rows = (JSON.parse(String(init?.body)) as { rows: Array<Record<string, unknown>> })
        .rows;
      bodies.push(rows);
      const rejects = rows.some((r) => 'checkId' in r || 'canary' in r || 'canaryKind' in r);
      return { ok: !rejects, status: rejects ? 400 : 200 } as Response;
    }) as typeof fetch;

    const res = await shipOnce(deps(impl));
    expect(res).toEqual({ status: 'shipped', shipped: 2 });
    expect(bodies).toHaveLength(2);
    expect(bodies[0][0].checkId).toBe('commands.rm');
    for (const r of bodies[1]) {
      expect('checkId' in r).toBe(false);
      expect('canary' in r).toBe(false);
      expect('canaryKind' in r).toBe(false);
    }
    expect(readWatermark(watermarkPath)?.offset).toBe(fs.statSync(auditLogPath).size);

    // Later rows in the same process go out stripped on the first try.
    fs.appendFileSync(auditLogPath, row({ checkId: 'commands.sudo' }));
    await shipOnce(deps(impl));
    expect(bodies).toHaveLength(3);
    expect('checkId' in bodies[2][0]).toBe(false);
    _resetOwaspWireFields();
  });

  it('tries the OWASP fields again after the retry window, so a long-running daemon picks up a deployed server', async () => {
    _resetOwaspWireFields();
    let clock = 1_000_000;
    let serverKnowsFields = false;
    const bodies: Array<Array<Record<string, unknown>>> = [];
    const impl = (async (_url: unknown, init?: { body?: unknown }) => {
      const rows = (JSON.parse(String(init?.body)) as { rows: Array<Record<string, unknown>> })
        .rows;
      bodies.push(rows);
      const rejects = !serverKnowsFields && rows.some((r) => 'checkId' in r);
      return { ok: !rejects, status: rejects ? 400 : 200 } as Response;
    }) as typeof fetch;
    const at = () => ({ ...deps(impl), now: () => clock });

    fs.writeFileSync(auditLogPath, row({ checkId: 'commands.rm' }));
    await shipOnce(at()); // 400, then the stripped resend lands
    expect(bodies).toHaveLength(2);

    serverKnowsFields = true; // the server is deployed
    clock += OWASP_FIELDS_RETRY_MS - 1;
    fs.appendFileSync(auditLogPath, row({ checkId: 'commands.sudo' }));
    await shipOnce(at()); // still inside the window: stripped
    expect('checkId' in bodies[2][0]).toBe(false);

    clock += 2;
    fs.appendFileSync(auditLogPath, row({ checkId: 'commands.chmod' }));
    await shipOnce(at()); // window over: sent with the field, accepted
    expect(bodies[3][0].checkId).toBe('commands.chmod');
    _resetOwaspWireFields();
  });

  // The call's facts (cases-session-stage2 design): a second group of fields
  // an older server answers 400 to. The newest group is stripped first, so a
  // server that knows the OWASP fields keeps them.
  const FACTS = { facts: 1, out: [{ k: 'push', t: 'git push' }], risk: [{ c: 'egress' }] };
  const hasFacts = (r: Record<string, unknown>) => 'facts' in r || 'out' in r || 'risk' in r;
  const recording = (rejects: (rows: Array<Record<string, unknown>>) => boolean) => {
    const bodies: Array<Array<Record<string, unknown>>> = [];
    const impl = (async (_url: unknown, init?: { body?: unknown }) => {
      const rows = (JSON.parse(String(init?.body)) as { rows: Array<Record<string, unknown>> })
        .rows;
      bodies.push(rows);
      const no = rejects(rows);
      return { ok: !no, status: no ? 400 : 200 } as Response;
    }) as typeof fetch;
    return { impl, bodies };
  };

  it('a server that predates the facts loses the facts and keeps the check id and the rows', async () => {
    _resetOwaspWireFields();
    fs.writeFileSync(auditLogPath, row({ checkId: 'commands.rm', ...FACTS }) + row(FACTS));
    const { impl, bodies } = recording((rows) => rows.some(hasFacts));

    const res = await shipOnce(deps(impl));
    expect(res).toEqual({ status: 'shipped', shipped: 2 });
    expect(bodies).toHaveLength(2);
    expect(bodies[0][0].out).toEqual([{ k: 'push', t: 'git push' }]);
    expect(bodies[1].some(hasFacts)).toBe(false);
    expect(bodies[1][0].checkId).toBe('commands.rm');
    expect(readWatermark(watermarkPath)?.offset).toBe(fs.statSync(auditLogPath).size);

    // Later rows go out without the facts on the first try, check id intact.
    fs.appendFileSync(auditLogPath, row({ checkId: 'commands.sudo', ...FACTS }));
    await shipOnce(deps(impl));
    expect(bodies).toHaveLength(3);
    expect(hasFacts(bodies[2][0])).toBe(false);
    expect(bodies[2][0].checkId).toBe('commands.sudo');
    _resetOwaspWireFields();
  });

  it('a server that predates the project root loses that field first and keeps the facts', async () => {
    _resetOwaspWireFields();
    fs.writeFileSync(
      auditLogPath,
      row({ workingDir: '/r/repo/be', projectRoot: '/r/repo', ...FACTS })
    );
    const { impl, bodies } = recording((rows) => rows.some((r) => 'projectRoot' in r));
    const res = await shipOnce(deps(impl));
    expect(res).toEqual({ status: 'shipped', shipped: 1 });
    expect(bodies).toHaveLength(2);
    expect(bodies[0][0].projectRoot).toBe('/r/repo');
    expect('projectRoot' in bodies[1][0]).toBe(false);
    expect(hasFacts(bodies[1][0])).toBe(true);
    _resetOwaspWireFields();
  });

  it('a server that predates both groups gets the rows after two resends', async () => {
    _resetOwaspWireFields();
    fs.writeFileSync(auditLogPath, row({ checkId: 'commands.rm', ...FACTS }));
    const { impl, bodies } = recording((rows) => rows.some((r) => hasFacts(r) || 'checkId' in r));

    const res = await shipOnce(deps(impl));
    expect(res).toEqual({ status: 'shipped', shipped: 1 });
    expect(bodies).toHaveLength(3);
    expect(hasFacts(bodies[2][0])).toBe(false);
    expect('checkId' in bodies[2][0]).toBe(false);
    expect(bodies[2][0].tool).toBe('Bash');
    _resetOwaspWireFields();
  });

  it('a server that predates the turn loses the turn and keeps the facts', async () => {
    _resetOwaspWireFields();
    fs.writeFileSync(auditLogPath, row({ checkId: 'commands.rm', turn: 3, ...FACTS }));
    const { impl, bodies } = recording((rows) => rows.some((r) => 'turn' in r));

    const res = await shipOnce(deps(impl));
    expect(res).toEqual({ status: 'shipped', shipped: 1 });
    expect(bodies).toHaveLength(2);
    expect(bodies[0][0].turn).toBe(3);
    expect('turn' in bodies[1][0]).toBe(false);
    expect(bodies[1][0]).toMatchObject(FACTS);
    expect(bodies[1][0].checkId).toBe('commands.rm');

    // Later rows go out without the turn on the first try.
    fs.appendFileSync(auditLogPath, row({ turn: 4, ...FACTS }));
    await shipOnce(deps(impl));
    expect(bodies).toHaveLength(3);
    expect('turn' in bodies[2][0]).toBe(false);
    expect(bodies[2][0]).toMatchObject(FACTS);
    _resetOwaspWireFields();
  });

  it('a server that predates the outcome record never gets it, and keeps every call', async () => {
    _resetOwaspWireFields();
    const flagged = generateEventId();
    fs.writeFileSync(
      auditLogPath,
      row({ eid: flagged, checkedBy: 'observe-mode-would-block', turn: 2, tracksRun: 1 }) +
        row({ args: undefined, checkedBy: 'ran-after-flag', refEids: [flagged], turn: 2 })
    );
    const { impl, bodies } = recording((rows) => rows.some((r) => 'refEids' in r));

    const res = await shipOnce(deps(impl));
    expect(res).toEqual({ status: 'shipped', shipped: 1 });
    expect(bodies).toHaveLength(2);
    expect(bodies[0]).toHaveLength(2);
    // The record left with its field, not as a bare allowed call; the
    // flagged row kept its turn.
    expect(bodies[1]).toHaveLength(1);
    expect(bodies[0][0].tracksRun).toBe(1);
    expect(bodies[1][0]).toMatchObject({ eid: flagged, turn: 2 });
    expect('tracksRun' in bodies[1][0]).toBe(false);
    _resetOwaspWireFields();
  });

  it('a server that knows the facts gets them on the first try', async () => {
    _resetOwaspWireFields();
    fs.writeFileSync(auditLogPath, row(FACTS));
    const { impl, bodies } = recording(() => false);
    await shipOnce(deps(impl));
    expect(bodies).toHaveLength(1);
    expect(bodies[0][0]).toMatchObject(FACTS);
  });

  it('a 400 on a chunk with no OWASP fields is a plain failure: no resend, no advance', async () => {
    _resetOwaspWireFields();
    fs.writeFileSync(auditLogPath, row());
    let calls = 0;
    const impl = (async () => {
      calls++;
      return { ok: false, status: 400 } as Response;
    }) as typeof fetch;
    const res = await shipOnce(deps(impl));
    expect(res.status).toBe('error');
    expect(calls).toBe(1);
    expect(readWatermark(watermarkPath)).toBeNull();
  });

  it('a 500 is a plain failure even with OWASP fields: the fields stay on for the retry', async () => {
    _resetOwaspWireFields();
    fs.writeFileSync(auditLogPath, row({ checkId: 'commands.rm' }));
    const seen: Array<Record<string, unknown>> = [];
    let first = true;
    const impl = (async (_url: unknown, init?: { body?: unknown }) => {
      seen.push(
        (JSON.parse(String(init?.body)) as { rows: Array<Record<string, unknown>> }).rows[0]
      );
      if (first) {
        first = false;
        return { ok: false, status: 500 } as Response;
      }
      return { ok: true, status: 200 } as Response;
    }) as typeof fetch;
    expect((await shipOnce(deps(impl))).status).toBe('error');
    expect(seen).toHaveLength(1);
    expect((await shipOnce(deps(impl))).status).toBe('shipped');
    expect(seen[1].checkId).toBe('commands.rm');
    _resetOwaspWireFields();
  });

  it('detects rotation (file signature change) and re-ships from the top', async () => {
    fs.writeFileSync(auditLogPath, row());
    const { impl, calls } = makeFetch();
    await shipOnce(deps(impl));

    // Rotation: a brand-new file with different first bytes.
    fs.writeFileSync(auditLogPath, row({ checkedBy: 'smart-rule-block', decision: 'deny' }));
    const res = await shipOnce(deps(impl));

    expect(res.shipped).toBe(1);
    expect((calls[1].rows[0] as { checkedBy: string }).checkedBy).toBe('smart-rule-block');
  });

  it('respects the gates: shipper disabled / not logged in', async () => {
    fs.writeFileSync(auditLogPath, row());
    const { impl, calls } = makeFetch();

    expect(await shipOnce({ ...deps(impl), cloudEnabled: false })).toEqual({
      status: 'disabled',
      shipped: 0,
    });
    expect(await shipOnce({ ...deps(impl), creds: null })).toEqual({
      status: 'no-creds',
      shipped: 0,
    });
    expect(calls).toHaveLength(0);
  });
});
