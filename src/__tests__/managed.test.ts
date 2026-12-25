import { describe, it, expect } from 'vitest';
import {
  modeRank,
  resolveManagedMode,
  applyManagedEgress,
  applyManagedDlp,
  applyManagedApprovers,
  applyManagedCommandChecks,
  type ManagedCommandChecks,
} from '../config/managed';
import { extractManagedConfig } from '../daemon/sync';

const localEgress = (
  over: Partial<{
    enabled: boolean;
    mode: string;
    allow: string[];
    deny: string[];
    allowPrivate: boolean;
  }> = {}
) => ({
  enabled: false,
  mode: 'review',
  allow: ['local.example.com'],
  deny: [],
  allowPrivate: true,
  ...over,
});

const localDlp = (over: Partial<{ enabled: boolean; pii: string; reviewAction: string }> = {}) => ({
  enabled: true,
  scanIgnoredTools: true,
  pii: 'off' as string,
  ...over,
});

describe('managed mode (baseline+lock)', () => {
  it('ranks modes weakest→strictest', () => {
    expect(modeRank('observe')).toBeLessThan(modeRank('audit'));
    expect(modeRank('audit')).toBeLessThan(modeRank('standard'));
    expect(modeRank('standard')).toBeLessThan(modeRank('strict'));
    expect(modeRank('nonsense')).toBe(-1);
  });

  describe('baseline (unlocked) — cloud is a floor a dev can only tighten', () => {
    it('raises a weaker local mode up to the cloud floor', () => {
      // dev=observe, org=standard → bumped to standard
      expect(resolveManagedMode('observe', 'standard', false)).toBe('standard');
    });
    it('keeps a stricter local mode (a careful dev stays safer)', () => {
      // dev=strict, org=standard → keeps strict (the Ben case)
      expect(resolveManagedMode('strict', 'standard', false)).toBe('strict');
    });
    it('equal local stays put', () => {
      expect(resolveManagedMode('standard', 'standard', false)).toBe('standard');
    });
  });

  describe('locked — cloud wins outright', () => {
    it('forces a stricter local mode down to the locked value', () => {
      // dev=strict, org=standard, LOCKED → forced to standard
      expect(resolveManagedMode('strict', 'standard', true)).toBe('standard');
    });
    it('forces a weaker local mode up to the locked value', () => {
      expect(resolveManagedMode('observe', 'standard', true)).toBe('standard');
    });
  });

  it('ignores an unrankable cloud value (never weakens/breaks enforcement)', () => {
    expect(resolveManagedMode('strict', 'garbage', false)).toBe('strict');
    expect(resolveManagedMode('strict', 'garbage', true)).toBe('strict');
  });
});

describe('managed egress (baseline+lock) — M2b', () => {
  it('enabled is force-on: a managed true turns egress on', () => {
    const out = applyManagedEgress(localEgress({ enabled: false }), { enabled: true }, []);
    expect(out.enabled).toBe(true);
  });

  it('enabled force-on never turns a locally-enabled egress off', () => {
    // managed enabled omitted → local stays; managed true → stays on
    expect(applyManagedEgress(localEgress({ enabled: true }), { enabled: true }, []).enabled).toBe(
      true
    );
  });

  it('egress mode: raises a weaker local mode up to the cloud floor', () => {
    const out = applyManagedEgress(localEgress({ mode: 'off' }), { mode: 'review' }, []);
    expect(out.mode).toBe('review');
  });

  it('egress mode: keeps a stricter local mode (dev can be safer)', () => {
    const out = applyManagedEgress(localEgress({ mode: 'block' }), { mode: 'review' }, []);
    expect(out.mode).toBe('block');
  });

  it('egress mode: a locked value wins outright over a stricter local', () => {
    const out = applyManagedEgress(localEgress({ mode: 'block' }), { mode: 'review' }, [
      'egressMode',
    ]);
    expect(out.mode).toBe('review');
  });

  it('egress mode: absent-local (dev never set mode) takes the org value verbatim — even a weaker off', () => {
    // localModeUserSet=false: the seeded default 'review' is not a real choice,
    // so a managed 'off' must apply (the /code-review wf_0ff1bc3d floor bug).
    const out = applyManagedEgress(localEgress({ mode: 'review' }), { mode: 'off' }, [], false);
    expect(out.mode).toBe('off');
  });

  it("egress mode: a dev's real choice still floors over the org value (localModeUserSet=true)", () => {
    const out = applyManagedEgress(localEgress({ mode: 'block' }), { mode: 'off' }, [], true);
    expect(out.mode).toBe('block'); // stricter dev choice preserved
  });

  it('leaves untouched local fields (allow/deny) intact', () => {
    const out = applyManagedEgress(localEgress(), { enabled: true, mode: 'block' }, []);
    expect(out.allow).toEqual(['local.example.com']);
    expect(out.deny).toEqual([]);
    expect(out.allowPrivate).toBe(true);
  });

  it('ignores an unrankable managed egress mode', () => {
    const out = applyManagedEgress(localEgress({ mode: 'block' }), { mode: 'garbage' }, []);
    expect(out.mode).toBe('block');
  });

  it('allow: a managed allowlist REPLACES the local one (org owns it)', () => {
    const out = applyManagedEgress(localEgress(), { allow: ['api.node9.ai'] }, []);
    expect(out.allow).toEqual(['api.node9.ai']);
  });

  it('allow: an empty managed allowlist leaves the local one untouched', () => {
    const out = applyManagedEgress(localEgress(), { allow: [] }, []);
    expect(out.allow).toEqual(['local.example.com']);
  });

  it('deny: a managed denylist UNIONS with the local one (tightens)', () => {
    const out = applyManagedEgress(
      localEgress({ deny: ['bad.local'] }),
      { deny: ['evil.example.com', 'bad.local'] },
      []
    );
    expect(out.deny.sort()).toEqual(['bad.local', 'evil.example.com']);
  });

  it('allowPrivate: a managed false forces private access off', () => {
    const out = applyManagedEgress(
      localEgress({ allowPrivate: true }),
      { allowPrivate: false },
      []
    );
    expect(out.allowPrivate).toBe(false);
  });

  it('allowPrivate: a managed true leaves a stricter local false', () => {
    const out = applyManagedEgress(
      localEgress({ allowPrivate: false }),
      { allowPrivate: true },
      []
    );
    expect(out.allowPrivate).toBe(false);
  });

  it('allowPrivate: a locked value wins outright', () => {
    const out = applyManagedEgress(localEgress({ allowPrivate: false }), { allowPrivate: true }, [
      'egressAllowPrivate',
    ]);
    expect(out.allowPrivate).toBe(true);
  });
});

describe('managed dlp (baseline+lock) — M2c', () => {
  it('enabled is force-on', () => {
    expect(applyManagedDlp(localDlp({ enabled: false }), { enabled: true }, []).enabled).toBe(true);
  });

  it('pii: raises off → block (the cloud floor)', () => {
    expect(applyManagedDlp(localDlp({ pii: 'off' }), { pii: 'block' }, []).pii).toBe('block');
  });

  it('pii: keeps a stricter local block over a cloud off (dev can be safer)', () => {
    expect(applyManagedDlp(localDlp({ pii: 'block' }), { pii: 'off' }, []).pii).toBe('block');
  });

  it('pii: a locked value wins over a stricter local', () => {
    expect(applyManagedDlp(localDlp({ pii: 'block' }), { pii: 'off' }, ['dlpPii']).pii).toBe('off');
  });

  it('leaves untouched local fields (scanIgnoredTools) intact', () => {
    const out = applyManagedDlp(localDlp(), { enabled: true, pii: 'block' }, []);
    expect(out.scanIgnoredTools).toBe(true);
  });

  it('ignores an unrankable managed pii', () => {
    expect(applyManagedDlp(localDlp({ pii: 'block' }), { pii: 'garbage' }, []).pii).toBe('block');
  });

  // reviewAction (inline-ask v2): floor over review<block — the org's 'block'
  // can't be loosened locally; a member may tighten a cloud 'review' to block.
  it('reviewAction: raises review → block (the cloud floor)', () => {
    expect(applyManagedDlp(localDlp(), { reviewAction: 'block' }, []).reviewAction).toBe('block');
  });

  it('reviewAction: keeps a stricter local block over a cloud review', () => {
    expect(
      applyManagedDlp(localDlp({ reviewAction: 'block' }), { reviewAction: 'review' }, [])
        .reviewAction
    ).toBe('block');
  });

  it('reviewAction: a locked value wins over a stricter local', () => {
    expect(
      applyManagedDlp(localDlp({ reviewAction: 'block' }), { reviewAction: 'review' }, [
        'dlpReviewAction',
      ]).reviewAction
    ).toBe('review');
  });

  it('reviewAction: ignores an unrankable managed value', () => {
    expect(
      applyManagedDlp(localDlp({ reviewAction: 'block' }), { reviewAction: 'garbage' }, [])
        .reviewAction
    ).toBe('block');
  });
});

describe('managed approvers (Preferences)', () => {
  const local = { native: true, browser: false, cloud: false, terminal: true };

  it('replaces present managed fields, keeps the rest (org owns the surface)', () => {
    const out = applyManagedApprovers(local, { cloud: true, terminal: false });
    expect(out).toEqual({ native: true, browser: false, cloud: true, terminal: false });
  });

  it('an empty managed object leaves local untouched', () => {
    expect(applyManagedApprovers(local, {})).toEqual(local);
  });

  it('a managed false forces a surface off', () => {
    expect(applyManagedApprovers(local, { terminal: false }).terminal).toBe(false);
  });
});

// The daemon's extractor is a strict allowlist: a field it does not name is
// dropped here and never reaches the config merge, however correct the merge
// is. That makes this the seam where a dashboard control silently dies.
describe('extractManagedConfig — the SSRF floor knobs survive the cache seam', () => {
  it('keeps ssrfStrict (both values) and ssrfAllow', () => {
    const on = extractManagedConfig({
      managedConfig: { egress: { ssrfStrict: true, ssrfAllow: ['100.64.0.1'] }, locked: [] },
    });
    expect(on?.egress?.ssrfStrict).toBe(true);
    expect(on?.egress?.ssrfAllow).toEqual(['100.64.0.1']);
    // A managed false is an admin decision, not "unset".
    const off = extractManagedConfig({
      managedConfig: { egress: { ssrfStrict: false }, locked: [] },
    });
    expect(off?.egress?.ssrfStrict).toBe(false);
  });

  it('an EMPTY ssrfAllow survives the seam (it is a revocation, not silence)', () => {
    // The extractor used to drop an empty list, which made "the admin cleared
    // the exemptions" indistinguishable from "the admin never set any" — the
    // hole stayed open on every machine forever.
    const out = extractManagedConfig({
      managedConfig: { egress: { ssrfAllow: [] }, locked: [] },
    });
    expect(out?.egress?.ssrfAllow).toEqual([]);
  });

  it('an ABSENT ssrfAllow stays absent (silence is not a revocation)', () => {
    const out = extractManagedConfig({
      managedConfig: { egress: { ssrfStrict: true }, locked: [] },
    });
    expect(out?.egress?.ssrfAllow).toBeUndefined();
  });

  it('an SSRF field ALONE still produces an egress block', () => {
    const out = extractManagedConfig({
      managedConfig: { egress: { ssrfAllow: ['100.64.0.1'] }, locked: [] },
    });
    expect(out?.egress).toBeDefined();
  });

  it('drops junk types instead of passing them through', () => {
    const out = extractManagedConfig({
      managedConfig: { egress: { ssrfStrict: 'yes', ssrfAllow: [1, {}] }, locked: [] },
    } as Parameters<typeof extractManagedConfig>[0]);
    expect(out?.egress?.ssrfStrict).toBeUndefined();
    // A junk ARRAY is present-but-unusable: every element is dropped, which
    // leaves an empty list, and an empty list revokes. That is the tighter
    // direction, and the right one for a floor: garbage on the wire must not
    // silently keep an exemption alive.
    expect(out?.egress?.ssrfAllow).toEqual([]);
  });

  it('carries the lock key through', () => {
    const out = extractManagedConfig({
      managedConfig: { egress: { ssrfStrict: false }, locked: ['egressSsrfStrict'] },
    });
    expect(out?.locked).toContain('egressSsrfStrict');
  });
});

describe('extractManagedConfig: the workspace agents switch survives the cache seam (#522 phase 4b)', () => {
  // The body the backend sends when the switch is on and nothing else is
  // managed (be/src/policy-sync/sync.service.ts: appended last).
  it('keeps agentAutoWire: true, also as the only managed thing', () => {
    expect(
      extractManagedConfig({ managedConfig: { locked: [], agentAutoWire: true } } as never)
    ).toEqual({ locked: [], agentAutoWire: true });
  });

  it('keeps nothing for any other value: the workspace only turns it on', () => {
    for (const value of [false, 'true', 1, null, { on: true }]) {
      expect(
        extractManagedConfig({ managedConfig: { locked: [], agentAutoWire: value } } as never)
      ).toBeUndefined();
    }
  });
});

describe('extractManagedConfig — reviewChannel + approvalTimeoutMs (Preferences v2)', () => {
  it('keeps a valid reviewChannel + numeric timeout', () => {
    const out = extractManagedConfig({
      managedConfig: { reviewChannel: 'ask', approvalTimeoutMs: 30000, locked: [] },
    });
    expect(out?.reviewChannel).toBe('ask');
    expect(out?.approvalTimeoutMs).toBe(30000);
  });

  it('keeps dlp.reviewAction only when it is a legal value (inline-ask v2)', () => {
    const out = extractManagedConfig({
      managedConfig: { dlp: { reviewAction: 'block' }, locked: [] },
    });
    expect(out?.dlp?.reviewAction).toBe('block');
    const junk = extractManagedConfig({
      managedConfig: { dlp: { reviewAction: 'nuke-it' }, locked: [] },
    });
    expect(junk?.dlp?.reviewAction).toBeUndefined();
  });

  it('keeps commandChecks only for legal per-key values (junk + Class-B off dropped)', () => {
    const out = extractManagedConfig({
      managedConfig: {
        commandChecks: {
          inlineExec: 'block',
          chmod: 'off',
          evalDynamic: 'off', // Class B — illegal at the wire
          sqlDdl: 'nuke', // junk
        },
        locked: [],
      },
    });
    expect(out?.commandChecks).toEqual({ inlineExec: 'block', chmod: 'off' });
  });

  it('keeps a valid injectionScan (coerced to known fields)', () => {
    const out = extractManagedConfig({
      managedConfig: {
        injectionScan: { enabled: true, minConfidence: 'high', allow: ['Bash'] },
        locked: [],
      },
    });
    expect(out?.injectionScan).toEqual({
      enabled: true,
      minConfidence: 'high',
      allow: ['Bash'],
    });
  });

  it('keeps trustedHosts (string-filtered)', () => {
    const out = extractManagedConfig({
      managedConfig: {
        trustedHosts: ['*.corp.com', 42 as unknown as string, 'api.corp.com', '*.com'],
        locked: [],
      },
    });
    // *.com dropped (too broad); non-strings dropped
    expect(out?.trustedHosts).toEqual(['*.corp.com', 'api.corp.com']);
  });

  it('keeps jailPaths (coerced, empty-path + junk-verdict handled)', () => {
    const out = extractManagedConfig({
      managedConfig: {
        jailPaths: [
          { path: '~/.secrets', verdict: 'review' },
          { path: '  ', verdict: 'block' },
          { path: '~/.aws', verdict: 'bogus' },
        ],
        locked: [],
      },
    });
    expect(out?.jailPaths).toEqual([
      { path: '~/.secrets', verdict: 'review' },
      { path: '~/.aws', verdict: 'block' },
    ]);
  });

  it('keeps loopDetection + skillPinning (coerced)', () => {
    const out = extractManagedConfig({
      managedConfig: {
        loopDetection: { enabled: true, threshold: 99999, windowSeconds: 0 },
        skillPinning: { enabled: true, mode: 'bogus', roots: ['a', ' ', 'b'] },
        locked: [],
      },
    });
    expect(out?.loopDetection).toEqual({
      enabled: true,
      threshold: 1000,
      windowSeconds: 1,
    });
    expect(out?.skillPinning).toEqual({
      enabled: true,
      mode: 'warn',
      roots: ['a', ' ', 'b'], // string-filtered only; BE resolver dedupes/trims
    });
  });

  it('keeps packageCheck per field; the 2.27.0 registrySignals:false reads as both off', () => {
    const out = extractManagedConfig({
      managedConfig: {
        packageCheck: {
          enabled: true,
          onMalicious: 'review',
          installScript: 'maybe',
          maxAgeHours: 24,
          allow: ['@acme/*', 7],
          internal: ['@acme/*', 'acme-*', 7, ''],
        },
        locked: [],
      },
    });
    expect(out?.packageCheck).toEqual({
      enabled: true,
      onMalicious: 'review',
      maxAgeHours: 24,
      allow: ['@acme/*'],
      internal: ['@acme/*', 'acme-*'],
    });
    const legacy = extractManagedConfig({
      managedConfig: { packageCheck: { registrySignals: false, newPackage: 'review' }, locked: [] },
    });
    expect(legacy?.packageCheck).toEqual({
      newPackage: 'review',
      installScript: 'off',
      lookalike: 'off',
    });
    expect(
      extractManagedConfig({ managedConfig: { packageCheck: { enabled: 'yes' }, locked: [] } })
    ).toBeUndefined();
  });

  it('drops an invalid reviewChannel and a negative timeout', () => {
    const out = extractManagedConfig({
      managedConfig: { reviewChannel: 'bogus', approvalTimeoutMs: -1, locked: [] },
    });
    expect(out).toBeUndefined();
  });

  // Review fix #1 — 0 is rejected (a stored 0 auto-denies every daemon card:
  // `0 ?? DEFAULT === 0`). Only a positive timeout is accepted; 0 → unset → default.
  it('drops approvalTimeoutMs of 0 (would auto-deny every card)', () => {
    const out = extractManagedConfig({
      managedConfig: { approvalTimeoutMs: 0, locked: [] },
    });
    expect(out).toBeUndefined();
  });

  // Review fix #3 — a present-but-EMPTY trustedHosts list is cached (it's a valid
  // REPLACE that clears local trust); dropping it would make "clear" a silent no-op.
  it('caches an empty trustedHosts list (clear), not just non-empty', () => {
    const out = extractManagedConfig({
      managedConfig: { trustedHosts: [], locked: [] },
    });
    expect(out?.trustedHosts).toEqual([]);
  });
});

// Command-checks governance — same floor/lock model as dlp, six keys at once.
describe('managed commandChecks (floor + per-key locks)', () => {
  it('raises review → block (the cloud floor) and leaves unset keys alone', () => {
    const out = applyManagedCommandChecks({} as ManagedCommandChecks, { inlineExec: 'block' }, []);
    expect(out.inlineExec).toBe('block');
    expect(out.chmod).toBeUndefined();
  });

  // Founder QA 2026-07-26: the dashboard said inlineExec=off, the gate stayed
  // at review. The floor compared the admin value against the DEFAULT ('review')
  // as if the dev had chosen it, and off < review, so every admin 'off' was
  // silently discarded. An absent local opinion must not out-rank the org.
  it("an admin 'off' APPLIES when the device has no local opinion", () => {
    const out = applyManagedCommandChecks({} as ManagedCommandChecks, { inlineExec: 'off' }, []);
    expect(out.inlineExec).toBe('off');
  });

  it("an explicit local 'review' still out-ranks an admin 'off' (real floor)", () => {
    const out = applyManagedCommandChecks(
      { inlineExec: 'review' } as ManagedCommandChecks,
      { inlineExec: 'off' },
      []
    );
    expect(out.inlineExec).toBe('review');
  });

  it("a LOCKED admin 'off' beats even an explicit local 'review'", () => {
    const out = applyManagedCommandChecks(
      { inlineExec: 'review' } as ManagedCommandChecks,
      { inlineExec: 'off' },
      ['commandChecksInlineExec']
    );
    expect(out.inlineExec).toBe('off');
  });

  it("keeps a stricter local 'block' over a cloud 'review'", () => {
    const out = applyManagedCommandChecks({ sqlDdl: 'block' }, { sqlDdl: 'review' }, []);
    expect(out.sqlDdl).toBe('block');
  });

  it("cloud 'review' floors a local 'off' (off < review)", () => {
    const out = applyManagedCommandChecks(
      { chmod: 'off' } as ManagedCommandChecks,
      { chmod: 'review' },
      []
    );
    expect(out.chmod).toBe('review');
  });

  it('a per-key lock forces the exact value over a stricter local', () => {
    const out = applyManagedCommandChecks({ inlineExec: 'block' }, { inlineExec: 'review' }, [
      'commandChecksInlineExec',
    ]);
    expect(out.inlineExec).toBe('review');
  });

  it("Class-B keys can NEVER land 'off' — even a hostile locked cloud value", () => {
    const out = applyManagedCommandChecks(
      { evalDynamic: 'block' } as ManagedCommandChecks,
      { evalDynamic: 'off', pipeChainHigh: 'off' },
      ['commandChecksEvalDynamic', 'commandChecksPipeChainHigh']
    );
    expect(out.evalDynamic).toBe('block'); // untouched
    expect(out.pipeChainHigh).toBeUndefined();
  });

  it('ignores an unrankable managed value', () => {
    const out = applyManagedCommandChecks(
      { rmAdvisory: 'block' } as ManagedCommandChecks,
      { rmAdvisory: 'garbage' },
      []
    );
    expect(out.rmAdvisory).toBe('block');
  });
});

describe('extractManagedConfig: the monthly budget status (node9Firewall#427)', () => {
  it('keeps a valid status and drops a malformed one', () => {
    const status = {
      month: '2026-11',
      level: 90,
      limitUSD: 150,
      coveredProviders: ['OPENAI', 'x'],
    };
    const ok = extractManagedConfig({ managedConfig: { spendBudget: status } } as never);
    expect(ok?.spendBudget).toEqual({ ...status, coveredProviders: ['OPENAI'] });
    const bad = extractManagedConfig({
      managedConfig: { spendBudget: { ...status, level: 50 } },
    } as never);
    expect(bad?.spendBudget).toBeUndefined();
  });
});

describe('extractManagedConfig: the approved list of add-ons (node9Firewall#376)', () => {
  it('keeps the list a sync carries, so the cache holds it', () => {
    const addons = {
      unapproved: 'review',
      mcp: { 'npm:@acme/db-mcp': 'blocked' },
      skills: { deploy: { decision: 'approved', hashes: ['a'.repeat(64)] } },
      plugins: {},
    };
    expect(extractManagedConfig({ managedConfig: { addons } } as never)?.addons).toEqual(addons);
  });

  it('drops it when the sync carries none (a downgrade), and keeps nothing malformed', () => {
    expect(extractManagedConfig({ managedConfig: { mode: 'standard' } } as never)?.addons).toBe(
      undefined
    );
    expect(extractManagedConfig({ managedConfig: { addons: 'block' } } as never)).toBeUndefined();
  });
});
