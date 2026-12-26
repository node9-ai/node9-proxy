// Unit tests for the posture checks + scoring.
//
// Covers: egress verdict logic, score mapping, and the secrets check against
// a planted fake secret in an isolated temp HOME — including the invariant
// that the secret VALUE is never surfaced in a finding.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  evaluateEgressConfig,
  checkEgress,
  checkEgressFloor,
  sandboxEgressWallActive,
} from '../egress';
import { ALLOWED_DOMAINS_PATH } from '../../sandbox/templates';
import { scorePosture, openHeadroom } from '../score';
import { checkSecrets } from '../secrets';
import { parseListeners, classifyListener, buildNetworkFix } from '../inbound';
import { checkSupplyChain, isNode9Managed } from '../supply-chain';
import { checkCoverage } from '../coverage';
import { deriveHeadline } from '../headline';
import { renderPosture } from '../render';
import { runChecks, dropEnforcementRedundant } from '../index';
import { coverageFromVerdict, annotateCoverage, egressCoverage } from '../enforcement';
import type { CheckContext, Finding, PostureCheck, PostureResult, Severity } from '../types';

// Compact finding builder for headline tests.
const f = (category: string, severity: Severity = 'high'): Finding => ({
  category,
  severity,
  title: `${category} finding`,
  detail: [],
  fix: `fix ${category}`,
});

// A fake token assembled at runtime — matches the DLP "GitHub Token" pattern
// once joined, but no secret-shaped literal appears in this source file.
// Checksum-valid canary (src/__tests__/helpers/github-token.ts): the GitHub
// pattern verifies the CRC32 suffix, so a shape-only string would not fire.
import { FAKE_GH_TOKEN as FAKE_TOKEN } from '../../__tests__/helpers/github-token';

describe('evaluateEgressConfig', () => {
  it('flags HIGH when egress is disabled', () => {
    const f = evaluateEgressConfig({ enabled: false, mode: 'off' });
    expect(f?.severity).toBe('high');
    expect(f?.category).toBe('Egress');
  });

  it('flags HIGH when enabled but mode is off', () => {
    const f = evaluateEgressConfig({ enabled: true, mode: 'off' });
    expect(f?.severity).toBe('high');
  });

  // ── The SSRF floor in the posture narrative ────────────────────────────
  // The floor is the one protection that is on for every machine whatever the
  // config says, so the report must state it as a WIN and must not describe an
  // open egress as fully open when it is not.

  it('P2 the floor row is stated even when the egress policy is off', () => {
    const rows = checkEgressFloor({
      enabled: false,
      mode: 'off',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'local',
    });
    const floor = rows.find((r) => /metadata/i.test(r.title));
    expect(floor, 'the win holds regardless of the egress policy').toBeDefined();
    // Coverage is PROBED at the real gate, never asserted here: the floor runs
    // inside evaluatePolicy, so a machine with no hooks wired is not covered by
    // it, whatever the config says.
    expect(floor?.coverageProbe).toMatchObject({ kind: 'command' });
    expect((floor?.coverageProbe as { command: string }).command).toContain('169.254.169.254');
  });

  it('P2b an unenforced machine does not see the floor under "node9 is enforcing"', () => {
    const rows = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: true,
      ssrfAllow: [],
      policySource: 'local',
    });
    const floor = rows[0];
    floor.coverage = { state: 'open' }; // what the probe returns when not in-path
    const kept = dropEnforcementRedundant([floor, f('Coverage')]);
    expect(kept.map((r) => r.title)).not.toContain(floor.title);
  });

  it('P7 the floor row states its real reach, and does not invert it', () => {
    // 2026-09-08: this row said "blocked on this machine" while WebFetch and
    // the MCP fetch tools reached the metadata endpoint unchecked, so the row
    // was narrowed to "shell commands". 438cd16 closed that gap the SAME DAY,
    // and the narrowed wording then understated the product for two weeks.
    //
    // The old assertion was /WebFetch|fetch tool/ on detail, which matched
    // "not covered: WebFetch ... reach a URL without this gate" and its
    // correction equally. It could not tell a claim from its opposite, which
    // is exactly how the inversion survived. Measured: ssrf-pins.spec.ts has
    // WebFetch to the metadata endpoint denied.
    const r = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'local',
    })[0];
    const body = `${r.what} ${r.detail.join(' ')}`;

    // The TITLE is the line most readers stop at, so it carries its own limit.
    expect(r.title, 'the title alone must not claim the machine').not.toMatch(
      /on this machine|every machine/i
    );
    expect(body, 'shell is covered').toMatch(/shell command/i);
    expect(body, 'a declared URL is covered too').toMatch(/declare a URL|WebFetch/i);
    expect(body, 'must not claim a URL-fetching tool bypasses the floor').not.toMatch(
      /(WebFetch|fetch tool)[^.]*\b(not pass|bypass|unchecked|without this gate|never reach)/i
    );
    expect(body, 'the real gap is the interpreter one-liner').toMatch(
      /node -e|python3 -c|interpreter/i
    );
  });

  it('P7b the floor row does not list CGNAT as always blocked', () => {
    // Measured on a default install: `curl http://100.64.0.5/` is ALLOWED.
    // CGNAT is overridable and sits in STRICT_TIERS, so it belongs in the
    // strict-tier detail line, never beside metadata.
    const r = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'local',
    })[0];
    // detail[1] is the always-blocked companion to detail[0] (the metadata
    // endpoint); the strict-tier line that follows is where CGNAT belongs.
    expect(r.detail[1], 'the always-blocked line must not name CGNAT').not.toMatch(
      /100\.64|CGNAT/i
    );
    expect(r.detail.join(' '), 'but it is still disclosed').toMatch(/100\.64|CGNAT/i);
  });

  it('P8 the floor row is severity advisory, so a working floor is never a gap', () => {
    // P4 could not see this: it filtered on a title that never matches.
    const r = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'local',
    })[0];
    expect(r.severity).toBe('advisory');
  });

  it('P9 the open-egress row does not claim protection on an unwired machine', () => {
    // Replaces P1, which pulled the other way. P1 asked this row to mention the
    // floor so it would not overstate the exposure; review then found the row
    // has no coverage probe, so on an unwired machine it rendered "node9 blocks
    // these on every machine" four lines above "node9 is not in-path for any
    // agent". The floor claim belongs to the floor row, which IS probed.
    const f = evaluateEgressConfig({ enabled: false, mode: 'off' });
    expect(f.what).not.toMatch(/every machine|node9 blocks/i);
  });

  it('P10 the strict-tier advice is dropped on a workspace-governed machine', () => {
    // cliGuardPolicyWrite refuses `node9 egress strict on` with exit 1 whenever
    // the workspace governs policy, so advising it there sends the reader into
    // a wall. Point at the dashboard instead.
    const managed = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'workspace',
    })[0];
    expect(managed.detail.join(' ')).not.toMatch(/node9 egress strict on/);
    expect(managed.detail.join(' '), 'says where it CAN be changed').toMatch(/dashboard/i);
    const own = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'local',
    })[0];
    expect(own.detail.join(' ')).toMatch(/node9 egress strict on/);
  });

  it('P3 the floor row names the attack, not the mechanism', () => {
    const rows = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'local',
    });
    expect(rows[0].who, 'what would have happened').toMatch(/credential|key/i);
  });

  it('P3b detail[0] is the noun phrase the covered-row renderer needs', () => {
    // The renderer prints "<via> is blocking <detail[0]>"; a detail written as
    // a standalone sentence rendered as "… is blocking Strict tier off: loopback…".
    const d0 = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'local',
    })[0].detail[0];
    expect(d0[0], 'lowercase noun phrase, not a sentence').toBe(d0[0].toLowerCase());
    expect(d0).toMatch(/metadata/i);
  });

  it('P4 strict OFF is not reported as a gap', () => {
    // Loopback is normal, wanted development traffic. Calling it a gap on every
    // machine would be exactly the over-reporting the report is judged on.
    const rows = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'local',
    });
    expect(
      rows.filter((r) => r.severity !== 'advisory' && /loopback|internal/i.test(r.title))
    ).toEqual([]);
  });

  it('P5 the strict tier, when on, is stated in the same row', () => {
    const on = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: true,
      ssrfAllow: [],
      policySource: 'local',
    });
    expect(on[0].detail.join(' ')).toMatch(/strict tier is on/i);
    const off = checkEgressFloor({
      enabled: true,
      mode: 'block',
      ssrfStrict: false,
      ssrfAllow: [],
      policySource: 'local',
    });
    expect(off[0].detail.join(' ')).toMatch(/strict tier is off/i);
  });

  it('review mode emits a covered-candidate finding (approval-gated when enforcing)', () => {
    // Review approval-gates outbound at runtime, so like the block finding it's
    // a coverage-probed candidate that drops when open (not-enforcing) — never a
    // standalone "logged but not blocked" red row.
    const f = evaluateEgressConfig({ enabled: true, mode: 'review' });
    expect(f?.severity).toBe('medium');
    expect(f.coverageProbe).toEqual({ kind: 'egress' });
    expect(f.redundantWhenOpen).toBe(true);
  });

  it('emits a covered-candidate finding when locked to block (consistency fix)', () => {
    // Always returns a finding now; coverage (annotateCoverage) decides
    // covered-vs-open so a locked + enforcing egress renders 🟢 covered.
    const f = evaluateEgressConfig({ enabled: true, mode: 'block' });
    expect(f.category).toBe('Egress');
    expect(f.coverageProbe).toEqual({ kind: 'egress' });
    expect(f.owner).toBe('node9');
  });

  it('carries plain-language what/why/who (Phase B)', () => {
    const f = evaluateEgressConfig({ enabled: false, mode: 'off' });
    expect(f?.what).toBeTruthy();
    expect(f?.why).toBeTruthy();
    expect(f?.who).toBeTruthy();
  });
});

describe('checkEgress — sandbox kernel wall', () => {
  afterEach(() => vi.restoreAllMocks());

  it('detects the wall via the allowlist marker file', () => {
    vi.spyOn(fs, 'existsSync').mockImplementation((p) => p === ALLOWED_DOMAINS_PATH);
    expect(sandboxEgressWallActive()).toBe(true);
  });

  it('credits egress as COVERED inside a sandbox (no false "Egress open")', () => {
    // Regression: in-box posture used to read node9 config only and miss the
    // kernel ipset wall, wrongly scoring the box "At risk".
    vi.spyOn(fs, 'existsSync').mockImplementation((p) => p === ALLOWED_DOMAINS_PATH);
    const [f] = checkEgress({ home: '/h', cwd: '/c' } as CheckContext);
    expect(f.category).toBe('Egress');
    expect(f.coverage?.state).toBe('covered');
    expect(f.coverage?.via).toContain('sandbox');
    // It must NOT carry an egress probe — annotateCoverage would re-open it from
    // the (minimal) in-box config and clobber the kernel-wall credit.
    expect(f.coverageProbe).toBeUndefined();
  });

  it('P6 checkEgress actually SHIPS the floor row into the report', () => {
    // Mutation found this gap: every P-row above called checkEgressFloor
    // directly, so deleting the call site left the report with no floor row and
    // nothing turned red. This row pins the wiring, not the wording.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'posture-floor-'));
    const rows = checkEgress({ home: dir, cwd: dir } as CheckContext);
    expect(rows.some((r) => /metadata/i.test(r.title))).toBe(true);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('falls back to the config-based check off the host (no marker file)', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'posture-egress-'));
    const [f] = checkEgress({ home: dir, cwd: dir } as CheckContext);
    expect(f.category).toBe('Egress');
    // Not the kernel-wall credit — the normal config path (coverage left for
    // annotateCoverage to decide).
    expect(f.coverage?.via).not.toBe('sandbox egress wall');
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe('scorePosture', () => {
  const mk = (severity: Finding['severity']): Finding => ({
    category: 'X',
    severity,
    title: 't',
    detail: [],
  });

  it('a clean run (no findings) scores 100/good', () => {
    expect(scorePosture([], 3)).toEqual({ score: 100, tier: 'good' });
  });

  it('any critical finding lands in the critical tier', () => {
    const { tier } = scorePosture([mk('critical')], 3);
    expect(tier).toBe('critical');
  });

  it('a single high finding lands at-risk (not critical)', () => {
    const { tier } = scorePosture([mk('high')], 3);
    expect(tier).toBe('at-risk');
  });

  it('advisory findings do not deduct', () => {
    expect(scorePosture([mk('advisory')], 3)).toEqual({ score: 100, tier: 'good' });
  });
});

describe('scorePosture — additive hardening weights', () => {
  const hardening = (category: string, scoreWeight: number): Finding => ({
    category,
    severity: 'advisory',
    title: 't',
    detail: [],
    owner: 'os',
    node9Reduces: true,
    scoreWeight,
  });

  it('an open scoreWeight deducts that many points (Isolation 12 → 88)', () => {
    // The core "100-with-issues" fix: a fully-covered-but-unsandboxed host is no
    // longer a perfect 100.
    expect(scorePosture([hardening('Isolation', 12)], 8)).toEqual({ score: 88, tier: 'good' });
  });

  it('multiple weights are additive (Isolation 12 + DB 4 → 84)', () => {
    const { score } = scorePosture(
      [hardening('Isolation', 12), hardening('Network exposure', 4)],
      8
    );
    expect(score).toBe(84);
  });

  it('a covered hardening finding stops deducting (sandbox adopted → +12 back)', () => {
    const covered: Finding = { ...hardening('Isolation', 12), coverage: { state: 'covered' } };
    expect(scorePosture([covered], 8)).toEqual({ score: 100, tier: 'good' });
  });

  it('a weighted finding is NOT also counted in the severity bucket (no double-count)', () => {
    // medium severity + scoreWeight must deduct ONLY the weight, not a bucket hit.
    const weightedMedium: Finding = { ...hardening('X', 12), severity: 'medium' };
    expect(scorePosture([weightedMedium], 8).score).toBe(88);
  });

  it('a genuine critical still dominates the tier despite hardening weights', () => {
    const crit: Finding = { category: 'Secrets', severity: 'critical', title: 't', detail: [] };
    expect(scorePosture([crit, hardening('Isolation', 12)], 8).tier).toBe('critical');
  });

  it('openHeadroom sums open weights and ignores covered/cant-fix', () => {
    const covered: Finding = { ...hardening('Isolation', 12), coverage: { state: 'covered' } };
    const cantFix: Finding = { ...hardening('Ports', 5), coverage: { state: 'cant-fix' } };
    expect(openHeadroom([hardening('A', 12), hardening('B', 4), covered, cantFix])).toBe(16);
  });
});

describe('checkSecrets', () => {
  let home: string;

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'posture-secrets-'));
  });

  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('flags a plaintext secret in a .env file as critical', () => {
    fs.writeFileSync(path.join(home, '.env'), `GITHUB_TOKEN=${FAKE_TOKEN}\n`);
    const findings = checkSecrets({ home, cwd: home });
    const crit = findings.find((f) => f.severity === 'critical');
    expect(crit).toBeDefined();
    expect(crit?.category).toBe('Secrets');
  });

  it('never leaks the secret value into the finding', () => {
    fs.writeFileSync(path.join(home, '.env'), `GITHUB_TOKEN=${FAKE_TOKEN}\n`);
    const findings = checkSecrets({ home, cwd: home });
    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain(FAKE_TOKEN);
  });

  // fw#421 P3: the env-var check reads the environment it is given, so the
  // daemon (env: {}) never grades its own shell, and no value ever leaks.
  it('reports a secret environment variable by name and pattern, from the given env', () => {
    const findings = checkSecrets({ home, cwd: home, env: { MY_TOKEN: FAKE_TOKEN } });
    const f = findings.find((x) => /environment variable/.test(x.title));
    expect(f?.severity).toBe('high');
    expect(f?.detail.join(' ')).toContain('MY_TOKEN');
    expect(JSON.stringify(findings)).not.toContain(FAKE_TOKEN);
  });

  it('with an empty env (the daemon) no env-var finding is produced', () => {
    const findings = checkSecrets({ home, cwd: home, env: {} });
    expect(findings.some((x) => /environment variable/.test(x.title))).toBe(false);
  });

  it('flags credential material (~/.ssh/id_rsa) as high', () => {
    fs.mkdirSync(path.join(home, '.ssh'));
    // Existence is what's checked; contents are irrelevant (and kept innocuous).
    fs.writeFileSync(path.join(home, '.ssh', 'id_rsa'), 'placeholder');
    const findings = checkSecrets({ home, cwd: home });
    const high = findings.find((f) => f.severity === 'high');
    expect(high).toBeDefined();
    expect(high?.title).toContain('credential file');
  });

  it('returns no findings on a clean home', () => {
    // env: {} — the check reads the environment it is given; the real one
    // holds a publish token on the release runner (the 2.46.0 publish failed
    // on exactly this case).
    const findings = checkSecrets({ home, cwd: home, env: {} });
    expect(findings).toEqual([]);
  });
});

describe('parseListeners', () => {
  // Real /proc/net/tcp columns: sl local rem st tx:rx tr:tm retr uid timeout inode
  const row = (local: string, st: string, inode: string) =>
    `   0: ${local} 00000000:0000 ${st} 00000000:00000000 00:00000000 00000000  1000        0 ${inode} 1 ...`;

  it('extracts {port, inode} for 0.0.0.0 LISTEN sockets only', () => {
    const text = [
      '  sl  local_address rem_address   st ...',
      row('00000000:1F90', '0A', '54321'), // 0.0.0.0:8080 LISTEN → kept
      row('0100007F:0050', '0A', '11111'), // 127.0.0.1:80 LISTEN → loopback excluded
      row('00000000:0016', '01', '22222'), // 0.0.0.0:22 ESTABLISHED → not LISTEN excluded
    ].join('\n');
    expect(parseListeners(text)).toEqual([{ port: 8080, inode: '54321' }]); // 0x1F90
  });

  it('handles the tcp6 all-zero address form', () => {
    const text = ['header', row('00000000000000000000000000000000:13A4', '0A', '99999')].join('\n');
    expect(parseListeners(text)).toEqual([{ port: 5028, inode: '99999' }]); // 0x13A4
  });

  it('returns [] on empty or malformed input', () => {
    expect(parseListeners('')).toEqual([]);
    expect(parseListeners('header only\nshort line')).toEqual([]);
  });
});

describe('classifyListener', () => {
  it('labels a known service port even when the process is unknown', () => {
    expect(classifyListener(5432, null)).toEqual({ kind: 'service', label: 'PostgreSQL on :5432' });
    expect(classifyListener(6379, null)).toEqual({ kind: 'service', label: 'Redis on :6379' });
  });

  it('labels a DB by process name on a non-standard port', () => {
    const c = classifyListener(7777, { comm: 'postgres', cmdline: '/usr/bin/postgres' });
    expect(c).toEqual({ kind: 'service', label: 'PostgreSQL on :7777' });
  });

  it('claims "agent" only when a listener ties to the named agent', () => {
    const proc = { comm: 'python3', cmdline: 'python3 /opt/hermes/bot.py --webhook' };
    expect(classifyListener(8443, proc, 'hermes').kind).toBe('agent');
    // same process, no agent name → not an agent claim
    expect(classifyListener(8443, proc).kind).toBe('unknown');
  });

  it('does not over-claim agent for a short/generic --agent name', () => {
    const node = { comm: 'node', cmdline: 'node server.js' };
    // 'js' is < 4 chars → too generic to attribute
    expect(classifyListener(3000, node, 'js').kind).not.toBe('agent');
  });

  it('requires a word/path boundary, not a bare substring, to attribute', () => {
    const thermal = { comm: 'thermald', cmdline: '/usr/sbin/thermald' };
    // 'herm' is inside 'thermald' but not a token boundary → no agent claim
    expect(classifyListener(7000, thermal, 'herm').kind).not.toBe('agent');
  });

  it('falls back to unknown (no pilot claim) for an unrecognized listener', () => {
    const c = classifyListener(9999, { comm: 'myserver', cmdline: 'myserver' });
    expect(c).toEqual({ kind: 'unknown', label: 'myserver on :9999' });
  });
});

describe('buildNetworkFix', () => {
  it('surfaces the db-shield command + rebind line for a shielded service, and flags reduces', () => {
    const { fix, reduces } = buildNetworkFix(['PostgreSQL on :5432', 'Redis on :6379']);
    expect(reduces).toBe(true);
    expect(fix).toContain('node9 shield enable postgres');
    expect(fix).toContain('node9 shield enable redis');
    expect(fix).toContain("listen_addresses='localhost'");
    expect(fix).toContain('bind 127.0.0.1');
  });

  it('does NOT flag reduces for bare dev servers node9 has no shield for', () => {
    const { fix, reduces } = buildNetworkFix(['node on :3000', 'node on :4000']);
    expect(reduces).toBe(false);
    expect(fix).not.toContain('shield enable');
    expect(fix).toContain('Bind to 127.0.0.1'); // plain rebind only
  });

  it('dedupes a shield when the same service is exposed twice', () => {
    const { fix } = buildNetworkFix(['PostgreSQL on :5432', 'PostgreSQL on :5433']);
    expect(fix.match(/shield enable postgres/g)).toHaveLength(1);
  });
});

describe('checkSupplyChain', () => {
  let home: string;
  // claude's MCP config path (from the agent-wiring registry).
  const mcpFile = () => path.join(home, '.claude.json');

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'posture-mcp-'));
  });
  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('flags an unmanaged MCP server (runs outside node9) as medium', () => {
    fs.writeFileSync(
      mcpFile(),
      JSON.stringify({ mcpServers: { weather: { command: 'node', args: ['s.js'] } } })
    );
    const findings = checkSupplyChain({ home, cwd: home });
    const f = findings.find((x) => x.category === 'Supply chain' && x.severity === 'medium');
    expect(f).toBeDefined();
    expect(f?.title).toContain('run outside node9');
  });

  it('does not flag a node9-wrapped MCP server', () => {
    fs.writeFileSync(
      mcpFile(),
      JSON.stringify({ mcpServers: { safe: { command: 'node9', args: ['mcp-wrap'] } } })
    );
    expect(checkSupplyChain({ home, cwd: home })).toEqual([]);
  });

  it('does not flag an absolute-path or npx node9 wrap as unmanaged', () => {
    fs.writeFileSync(
      mcpFile(),
      JSON.stringify({
        mcpServers: {
          abs: { command: '/usr/local/bin/node9', args: ['mcp-wrap'] },
          viaNpx: { command: 'npx', args: ['node9', 'mcp-gateway', '--upstream', 'npx a'] },
        },
      })
    );
    // The wrapped upstream runs a registry package and this home has no
    // malicious-package index, so its "not checked" advisory is the one row.
    const findings = checkSupplyChain({ home, cwd: home });
    expect(findings.filter((f) => f.severity !== 'advisory')).toEqual([]);
    expect(findings.some((f) => f.title.includes('run outside node9'))).toBe(false);
  });

  // One reading with the inventory (mcp-entry.ts): the hook shim used as an
  // MCP command is node9's, and a runner is node9's only when it runs the
  // node9 package, not when some argument merely ends in "node9".
  it('reads the entries the way the inventory does', () => {
    fs.writeFileSync(
      mcpFile(),
      JSON.stringify({
        mcpServers: {
          node9: { command: path.join(home, '.node9', 'bin', 'hook'), args: ['mcp-server'] },
          launcher: {
            command: path.join(home, '.node9', 'bin', 'node9'),
            args: ['mcp-gateway', '--config-name', 'a', '--upstream', 'npx a'],
          },
          lookalike: { command: 'npx', args: ['some-tool', '--config', '/x/node9'] },
        },
      })
    );
    const findings = checkSupplyChain({ home, cwd: home });
    const f = findings.find((x) => /run outside node9/.test(x.title));
    expect(f?.title).toContain('1 of 3');
    expect(f?.detail).toEqual(['lookalike (Claude Code)']);
  });

  it('flags a server launched from an untrusted path (/tmp) as high', () => {
    fs.writeFileSync(
      mcpFile(),
      JSON.stringify({ mcpServers: { sketchy: { command: '/tmp/mcp-server' } } })
    );
    const findings = checkSupplyChain({ home, cwd: home });
    expect(findings.some((f) => f.severity === 'high' && /untrusted path/.test(f.title))).toBe(
      true
    );
  });

  it('returns no findings when no MCP servers are configured', () => {
    expect(checkSupplyChain({ home, cwd: home })).toEqual([]);
  });
});

describe('deriveHeadline', () => {
  it('narrates the exfiltration chain when secrets + egress are both open', () => {
    const h = deriveHeadline([f('Secrets', 'critical'), f('Egress'), f('Isolation', 'advisory')]);
    expect(h).not.toBeNull();
    expect(h?.risk).toMatch(/read the credentials/i);
    expect(h?.risk).toMatch(/send them to any host/i);
    expect(h?.risk).toMatch(/no container/i); // isolation woven in
  });

  it('makes egress the first action, derived from the Egress finding (close the exit breaks the chain)', () => {
    const h = deriveHeadline([f('Secrets', 'critical'), f('Egress')]);
    // The action comes from the EGRESS finding (ladder order), not the secrets one…
    expect(h?.action).toContain('fix Egress');
    // …and keeps the chain rationale the ladder is built on.
    expect(h?.action).toContain('exfiltration chain');
  });

  it("egress action carries the finding's real command + the chain rationale", () => {
    const egress: Finding = {
      category: 'Egress',
      severity: 'high',
      title: 'Egress is open',
      detail: [],
      fix: 'Fix it now: run `node9 egress watch` (or `node9 egress lock` to hard-block).',
    };
    const h = deriveHeadline([egress]);
    expect(h?.action).toContain('node9 egress watch');
    expect(h?.action).toContain('exfiltration chain');
    expect(h?.action).not.toMatch(/fix it now:/i);
  });

  it('egress falls back to the allowlist generic when the finding has no fix', () => {
    const h = deriveHeadline([
      { category: 'Egress', severity: 'high', title: 'Egress is open', detail: [] },
    ]);
    expect(h?.action).toMatch(/lock egress to an allowlist/i);
  });

  it("gate action carries the finding's real command", () => {
    const gate: Finding = {
      category: 'Approval gate',
      severity: 'critical',
      title: 'No approval gate is active — destructive commands run unchecked',
      detail: [],
      fix:
        'Turn on the gate: run `node9 shield enable bash-safe` (or add a smart rule). ' +
        "node9 then blocks dangerous commands and the negotiation loop tells the agent what's allowed.",
    };
    const h = deriveHeadline([gate]);
    expect(h?.action).toContain('Turn on the gate');
    expect(h?.action).toContain('node9 shield enable bash-safe');
  });

  it('gate falls back to a command-bearing generic when the finding has no fix', () => {
    const h = deriveHeadline([
      { category: 'Approval gate', severity: 'critical', title: 'No approval gate', detail: [] },
    ]);
    expect(h?.action).toContain('destructive-command blocking');
    expect(h?.action).toContain('node9 shield enable bash-safe');
  });

  it('prioritizes "node9 init" when node9 is not wired, over any other fix', () => {
    const h = deriveHeadline([f('Secrets', 'critical'), f('Egress'), f('Coverage', 'critical')]);
    expect(h?.action).toMatch(/node9 init/i);
  });

  it('calls out observe mode as the action when node9 only watches', () => {
    const h = deriveHeadline([f('Egress'), f('Coverage', 'high')]);
    expect(h?.action).toMatch(/enforcing mode/i);
  });

  it('returns null when only advisory findings exist (no scary chain)', () => {
    expect(
      deriveHeadline([f('Isolation', 'advisory'), f('Network exposure', 'advisory')])
    ).toBeNull();
  });

  it('returns null for a clean run', () => {
    expect(deriveHeadline([])).toBeNull();
  });

  // ── P1: the action derives from the FINDING, never a canned exemplar ──────
  // Repro 2026-07-23: the secrets branch printed hardcoded "~/.ssh, ~/.aws"
  // while the actual finding was a DB connection string in ~/.claude.json.
  const plaintextSecret = (over: Partial<Finding> = {}): Finding => ({
    category: 'Secrets',
    severity: 'critical',
    title: '1 plaintext secret on disk',
    detail: ['Database Connection String in ~/.claude.json'],
    fix: 'Fix it now: run `node9 shield enable project-jail` (blocks credential-file reads in-path).',
    ...over,
  });

  it("secrets action carries the finding's own command + location, not a canned path list", () => {
    const h = deriveHeadline([plaintextSecret()]);
    expect(h?.action).toContain('node9 shield enable project-jail');
    expect(h?.action).toContain('~/.claude.json');
    expect(h?.action).not.toContain('~/.ssh'); // the canned exemplar must be gone
  });

  it('strips the "Fix it now:" prefix so render\'s "Do this first:" composes cleanly', () => {
    const h = deriveHeadline([plaintextSecret()]);
    expect(h?.action).not.toMatch(/fix it now:/i);
  });

  it('caps locations at the first + a count, never the full list', () => {
    const h = deriveHeadline([
      plaintextSecret({ detail: ['A in ~/.claude.json', 'B in ~/.env', 'C in ~/x'] }),
    ]);
    expect(h?.action).toContain('A in ~/.claude.json');
    expect(h?.action).toContain('and 2 more');
    expect(h?.action).not.toContain('B in ~/.env');
  });

  it('falls back to a command-bearing generic — with NO path claims — when the finding has no fix', () => {
    const h = deriveHeadline([plaintextSecret({ fix: undefined, detail: [] })]);
    expect(h?.action).toContain('node9 shield enable project-jail');
    expect(h?.action).not.toContain('~/.ssh'); // a fallback may not assert specifics
  });

  it('the worstFinding fallback branch also normalizes the prefix', () => {
    // A category outside every ladder branch → the fallback path.
    const other: Finding = {
      category: 'Supply chain',
      severity: 'high',
      title: 's',
      detail: [],
      fix: 'Fix it now: run `node9 mcp gateway --all`.',
    };
    const h = deriveHeadline([other]);
    expect(h?.action).toContain('node9 mcp gateway --all');
    expect(h?.action).not.toMatch(/fix it now:/i);
  });

  it('a same-severity fallback pick is deterministic regardless of input order', () => {
    const a: Finding = {
      category: 'Supply chain',
      severity: 'high',
      title: 'a',
      detail: [],
      fix: 'fix a',
    };
    const b: Finding = {
      category: 'Tool governance',
      severity: 'high',
      title: 'b',
      detail: [],
      fix: 'fix b',
    };
    expect(deriveHeadline([a, b])?.action).toBe(deriveHeadline([b, a])?.action);
  });
});

describe('renderPosture grouping', () => {
  const result = (findings: Finding[]): PostureResult => ({
    agent: 'agent on this host',
    findings,
    passedCategories: [],
    erroredCategories: [],
    headline: deriveHeadline(findings),
    score: 50,
    tier: 'at-risk',
    checksRun: 8,
  });

  it('shows the headroom note when scored hardening is open, not otherwise', () => {
    // The "why 100/100 with warnings?" fix — a scored hardening finding (a
    // scoreWeight) means the number has visible headroom; say so under the score.
    const withHeadroom = renderPosture(
      result([
        {
          category: 'Isolation',
          severity: 'advisory',
          title: 'i',
          detail: [],
          owner: 'os',
          node9Reduces: true,
          scoreWeight: 12,
        },
      ])
    );
    expect(withHeadroom).toContain('pts of headroom');

    // No scoreWeight → no headroom note (a genuine exposure isn't "headroom").
    const noHeadroom = renderPosture(
      result([{ category: 'Egress', severity: 'high', title: 'e', detail: [], owner: 'node9' }])
    );
    expect(noHeadroom).not.toContain('pts of headroom');
  });

  it('every row names its OWASP risk: open, covered and passed rows (node9Firewall#320)', () => {
    const r = result([
      {
        category: 'Egress',
        severity: 'high',
        title: 'Egress is open',
        detail: [],
        owner: 'node9',
        owasp: 'ASI02',
      },
      {
        category: 'Secrets',
        severity: 'high',
        title: 'creds',
        detail: ['~/.ssh/id_rsa'],
        owasp: 'ASI03',
        coverage: { state: 'covered', level: 'block', via: 'node9 DLP' },
      },
    ]);
    r.passedCategories = ['Instruction files'];
    const lines = renderPosture(r).split('\n');
    const row = (needle: string) => lines.find((l) => l.includes(needle)) ?? '';
    expect(row('Egress is open')).toMatch(/ASI02\S*\s*$/);
    expect(row('node9 DLP is blocking')).toMatch(/ASI03\S*\s*$/);
    expect(row('Instruction files')).toMatch(/no issues found.*ASI06/);
  });

  it('a finding with no OWASP tag renders no tag, and the detail lines never carry one', () => {
    const out = renderPosture(
      result([{ category: 'Egress', severity: 'high', title: 'e', detail: ['d1'], owner: 'node9' }])
    );
    expect(out).not.toMatch(/ASI\d\d/);
  });

  it('ends with a tracked signup CTA and drops the stale app.node9.ai/posture link (Phase-1 capture)', () => {
    const out = renderPosture(
      result([{ category: 'Egress', severity: 'high', title: 'e', detail: [], owner: 'node9' }])
    );
    expect(out).toContain('https://node9.ai/auth/signup?ref=cli_posture');
    expect(out).toContain('Track this across your fleet');
    // The old link pointed at a route that doesn't exist (/posture) — must be gone.
    expect(out).not.toContain('app.node9.ai/posture');
  });

  // ── P3: D3 collision labels + D4 headroom copy ────────────────────────────
  // The new headroom sentence word-wraps, so phrase assertions run on a
  // whitespace-flattened copy to avoid straddling a line break.
  const flat = (s: string) => s.replace(/\s+/g, ' ');

  it('a category both covered and open gets (guarded)/(exposed) + names what is guarded', () => {
    const out = renderPosture(
      result([
        {
          category: 'Secrets',
          severity: 'high',
          title: '2 credential files readable by the agent',
          detail: ['~/.ssh/id_rsa', '~/.aws/credentials'],
          coverage: { state: 'covered', level: 'block', via: 'node9 DLP' },
          coverageProbe: { kind: 'fileRead', paths: ['/x'] },
        },
        {
          category: 'Secrets',
          severity: 'critical',
          title: '1 plaintext secret on disk',
          detail: ['Database Connection String in ~/.claude.json'],
          owner: 'node9',
          fix: 'Fix it now: run `node9 shield enable project-jail`.',
        },
      ])
    );
    expect(out).toContain('Secrets (guarded)');
    expect(out).toContain('Secrets (exposed)');
    expect(out).toContain('reads of ~/.ssh/id_rsa and 1 more');
  });

  it('a covered-only category keeps its bare label (no qualifier outside a collision)', () => {
    const out = renderPosture(
      result([
        {
          category: 'Egress',
          severity: 'high',
          title: 'e',
          detail: [],
          coverage: { state: 'covered', level: 'review', via: 'node9 egress' },
        },
      ])
    );
    expect(out).not.toContain('(guarded)');
    expect(out).not.toContain('(exposed)');
  });

  it('a covered row without detail falls back to "…this"', () => {
    const out = renderPosture(
      result([
        {
          category: 'Egress',
          severity: 'high',
          title: 'e',
          detail: [],
          coverage: { state: 'covered', level: 'review', via: 'node9 egress' },
        },
      ])
    );
    expect(out).toContain('node9 egress is approval-gating this');
  });

  it('headroom line names both buckets when genuine exposures are open', () => {
    const out = flat(
      renderPosture(
        result([
          { category: 'Egress', severity: 'high', title: 'e', detail: [], owner: 'node9' },
          {
            category: 'Isolation',
            severity: 'advisory',
            title: 'i',
            detail: [],
            owner: 'os',
            node9Reduces: true,
            scoreWeight: 12,
          },
        ])
      )
    );
    expect(out).toContain('Of the gap to 100');
    expect(out).toContain('the rest is the open findings');
  });

  it('headroom line stays single-bucket when only optional hardening is open', () => {
    const out = flat(
      renderPosture(
        result([
          {
            category: 'Isolation',
            severity: 'advisory',
            title: 'i',
            detail: [],
            owner: 'os',
            node9Reduces: true,
            scoreWeight: 12,
          },
        ])
      )
    );
    expect(out).toContain('pts of headroom');
    expect(out).not.toContain('the rest is');
  });

  it('advisory-only exposures do not trigger the both-buckets variant (advisories never deduct)', () => {
    const out = flat(
      renderPosture(
        result([
          {
            category: 'Network exposure',
            severity: 'advisory',
            title: 'n',
            detail: [],
            owner: 'os',
          },
          {
            category: 'Isolation',
            severity: 'advisory',
            title: 'i',
            detail: [],
            owner: 'os',
            node9Reduces: true,
            scoreWeight: 12,
          },
        ])
      )
    );
    expect(out).toContain('pts of headroom');
    expect(out).not.toContain('the rest is');
  });

  it('the rendered headline composes ONE prefix — never "Do this first: Fix it now:"', () => {
    const out = renderPosture(
      result([
        {
          category: 'Secrets',
          severity: 'critical',
          title: '1 plaintext secret on disk',
          detail: ['Database Connection String in ~/.claude.json'],
          owner: 'node9',
          fix: 'Fix it now: run `node9 shield enable project-jail` (blocks credential-file reads in-path).',
        },
      ])
    );
    expect(out).toContain('Do this first: run');
    expect(out).not.toMatch(/do this first: fix it now/i);
  });

  it('groups open findings by owner — node9-fixable before only-you', () => {
    const out = renderPosture(
      result([
        { category: 'Egress', severity: 'high', title: 'e', detail: [], owner: 'node9' },
        { category: 'Isolation', severity: 'advisory', title: 'i', detail: [], owner: 'os' },
      ])
    );
    expect(out).toContain('node9 can fix these');
    expect(out).toContain('YOUR PART');
    // The node9 group renders before the only-you group.
    expect(out.indexOf('node9 can fix these')).toBeLessThan(out.indexOf('YOUR PART'));
  });

  it('puts an unset-owner finding in the "only you" bucket (conservative, no false node9 claim)', () => {
    const out = renderPosture(result([f('Mystery')])); // f() sets no owner
    expect(out).toContain('YOUR PART');
    expect(out).not.toContain('node9 can fix these');
  });

  it('renders the 🔒 middle tier for an os-owned finding node9 can reduce, between fix-it and only-you', () => {
    const out = renderPosture(
      result([
        { category: 'Egress', severity: 'high', title: 'e', detail: [], owner: 'node9' },
        {
          category: 'Isolation',
          severity: 'advisory',
          title: 'i',
          detail: [],
          owner: 'os',
          node9Reduces: true,
        },
        { category: 'Mystery', severity: 'advisory', title: 'm', detail: [], owner: 'os' },
      ])
    );
    expect(out).toContain('AVAILABLE');
    // order: 🔧 fix-it < 🔒 AVAILABLE < 🧱 your-part
    expect(out.indexOf('node9 can fix these')).toBeLessThan(out.indexOf('AVAILABLE'));
    expect(out.indexOf('AVAILABLE')).toBeLessThan(out.indexOf('YOUR PART'));
  });

  it('shows +N and the gain/cost tradeoff for an AVAILABLE hardening finding', () => {
    const out = renderPosture(
      result([
        {
          category: 'Isolation',
          severity: 'advisory',
          title: 'no container',
          detail: [],
          owner: 'os',
          node9Reduces: true,
          scoreWeight: 12,
          gain: 'jailed container',
          cost: 'works inside /workspace',
        },
      ])
    );
    expect(out).toContain('+12');
    expect(out).toContain('gain:');
    expect(out).toContain('jailed container');
    expect(out).toContain('cost:');
    expect(out).toContain('works inside /workspace');
  });

  it('preserves explicit line breaks in a multi-line fix (bulleted options stay on their own lines)', () => {
    const out = renderPosture(
      result([
        {
          category: 'Isolation',
          severity: 'advisory',
          title: 'i',
          detail: [],
          owner: 'os',
          node9Reduces: true,
          fix: 'First line\n  • bullet one\n  • bullet two',
        },
      ])
    );
    const lines = out.split('\n');
    // The two bullets land on separate output lines (not collapsed into one wrap).
    expect(lines.filter((l) => l.includes('• bullet one'))).toHaveLength(1);
    expect(lines.filter((l) => l.includes('• bullet two'))).toHaveLength(1);
    expect(lines.some((l) => l.includes('• bullet one') && l.includes('• bullet two'))).toBe(false);
  });

  it('renders the "already protecting you" section and keeps covered out of the open list', () => {
    const out = renderPosture(
      result([
        {
          category: 'Secrets',
          severity: 'critical',
          title: 'SCARY SECRETS TITLE',
          detail: [],
          coverage: { state: 'covered', via: 'node9 DLP', level: 'block' },
        },
        f('Egress'),
      ])
    );
    expect(out).toContain('ON NOW');
    expect(out).toContain('node9 DLP is blocking this');
    // The scary title is suppressed for a covered finding.
    expect(out).not.toContain('SCARY SECRETS TITLE');
  });
});

describe('coverageFromVerdict', () => {
  const enf = { enforcing: true, egressBlocking: false, egressReviewing: false };

  it('block + enforcing → covered (block)', () => {
    expect(coverageFromVerdict('block', enf, 'project-jail shield')).toEqual({
      state: 'covered',
      level: 'block',
      via: 'project-jail shield',
    });
  });

  it('review + enforcing → covered (review = approval-gated, still covered)', () => {
    expect(coverageFromVerdict('review', enf).state).toBe('covered');
    expect(coverageFromVerdict('review', enf).level).toBe('review');
  });

  it('allow → open', () => {
    expect(coverageFromVerdict('allow', enf)).toEqual({ state: 'open' });
  });

  it('NOT enforcing → open even on a block verdict (observe mode = false green guard)', () => {
    expect(
      coverageFromVerdict('block', {
        enforcing: false,
        egressBlocking: false,
        egressReviewing: false,
      })
    ).toEqual({
      state: 'open',
    });
  });
});

describe('egressCoverage', () => {
  it('block + enforcing → covered (blocking)', () => {
    expect(
      egressCoverage({ enforcing: true, egressBlocking: true, egressReviewing: false })
    ).toEqual({ state: 'covered', level: 'block', via: 'node9 egress' });
  });

  it('review + enforcing → covered (approval-gating) — watch is NOT "open"', () => {
    // The bug this fixes: review mode approval-gates outbound to unknown hosts
    // at runtime, exactly like a review-verdict command, so it must be covered.
    expect(
      egressCoverage({ enforcing: true, egressBlocking: false, egressReviewing: true })
    ).toEqual({ state: 'covered', level: 'review', via: 'node9 egress' });
  });

  it('review but NOT enforcing → open (gate has no effect until node9 is wired)', () => {
    expect(
      egressCoverage({ enforcing: false, egressBlocking: false, egressReviewing: true })
    ).toEqual({ state: 'open' });
  });

  it('off (neither blocking nor reviewing) → open', () => {
    expect(
      egressCoverage({ enforcing: true, egressBlocking: false, egressReviewing: false })
    ).toEqual({ state: 'open' });
  });
});

describe('annotateCoverage (enforcement gate)', () => {
  let home: string;
  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'posture-cov-'));
  });
  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('egress: NOT covered when block-mode is set but node9 is not wired (no false green)', async () => {
    // Project config locks egress, but no agent is wired in this temp home.
    fs.writeFileSync(
      path.join(home, 'node9.config.json'),
      JSON.stringify({ policy: { egress: { enabled: true, mode: 'block' } } })
    );
    const findings: Finding[] = [
      {
        category: 'Egress',
        severity: 'high',
        title: 't',
        detail: [],
        coverageProbe: { kind: 'egress' },
      },
    ];
    await annotateCoverage(findings, { home, cwd: home });
    expect(findings[0].coverage?.state).toBe('open'); // not enforcing → open, not covered
  });

  it('marks cantFix as cant-fix, and gates command/fileRead to OPEN when node9 is not wired', async () => {
    const findings: Finding[] = [
      {
        category: 'Isolation',
        severity: 'advisory',
        title: 't',
        detail: [],
        coverageProbe: { kind: 'cantFix' },
      },
      {
        category: 'Privilege',
        severity: 'medium',
        title: 't',
        detail: [],
        coverageProbe: { kind: 'command', command: 'sudo chmod 777 /etc/passwd' },
      },
    ];
    // Bare temp home → no agent wired → not enforcing → covered downgrades to open.
    await annotateCoverage(findings, { home, cwd: home });
    expect(findings[0].coverage).toEqual({ state: 'cant-fix' });
    expect(findings[1].coverage?.state).toBe('open');
  });
});

describe('scorePosture (coverage-aware)', () => {
  it('excludes a covered finding from the score', () => {
    const covered: Finding = {
      category: 'Secrets',
      severity: 'critical',
      title: 't',
      detail: [],
      coverage: { state: 'covered' },
    };
    expect(scorePosture([covered], 8)).toEqual({ score: 100, tier: 'good' });
  });

  it('still counts an open finding', () => {
    const open: Finding = {
      category: 'Egress',
      severity: 'high',
      title: 't',
      detail: [],
      coverage: { state: 'open' },
    };
    expect(scorePosture([open], 8).tier).toBe('at-risk');
  });
});

describe('deriveHeadline (coverage-aware)', () => {
  it('does not chain a COVERED Secrets — no "read your credentials" story', () => {
    const h = deriveHeadline([
      {
        category: 'Secrets',
        severity: 'critical',
        title: 't',
        detail: [],
        coverage: { state: 'covered' },
      },
      { category: 'Egress', severity: 'high', title: 't', detail: [], coverage: { state: 'open' } },
    ]);
    expect(h?.risk).not.toMatch(/credentials/i);
    expect(h?.risk).toMatch(/any host/i); // egress-only story
  });
});

describe('dropEnforcementRedundant', () => {
  const redundantOpen: Finding = {
    category: 'Egress',
    severity: 'high',
    title: 'locked but not enforcing',
    detail: [],
    coverage: { state: 'open' },
    redundantWhenOpen: true,
  };
  const coverage: Finding = {
    category: 'Coverage',
    severity: 'high',
    title: 'observe mode',
    detail: [],
    coverage: { state: 'open' },
  };

  it('drops the redundant-open finding when Coverage is present', () => {
    const out = dropEnforcementRedundant([redundantOpen, coverage]);
    expect(out.map((f) => f.category)).toEqual(['Coverage']);
  });

  it("keeps it when Coverage is NOT present (don't lose the only signal)", () => {
    const out = dropEnforcementRedundant([redundantOpen]);
    expect(out).toHaveLength(1);
  });

  it('keeps a redundant finding that is COVERED (not open)', () => {
    const covered: Finding = { ...redundantOpen, coverage: { state: 'covered' } };
    const out = dropEnforcementRedundant([covered, coverage]);
    expect(out).toHaveLength(2);
  });
});

describe('runChecks (error isolation)', () => {
  const ctx: CheckContext = { home: '/tmp', cwd: '/tmp' };

  it('records a throwing check without crashing; other checks still run', async () => {
    const checks: PostureCheck[] = [
      {
        category: 'Good',
        run: () => [{ category: 'Good', severity: 'high', title: 't', detail: [] }],
      },
      {
        category: 'Boom',
        run: () => {
          throw new Error('kaboom');
        },
      },
      { category: 'Clean', run: () => [] },
    ];
    const res = await runChecks(checks, ctx);
    expect(res.findings).toHaveLength(1);
    expect(res.passedCategories).toEqual(['Clean']);
    expect(res.erroredCategories).toEqual(['Boom']);
  });

  it('isolates an async (rejected promise) check too', async () => {
    const checks: PostureCheck[] = [
      { category: 'AsyncBoom', run: async () => Promise.reject(new Error('async fail')) },
      { category: 'Clean', run: () => [] },
    ];
    const res = await runChecks(checks, ctx);
    expect(res.erroredCategories).toEqual(['AsyncBoom']);
    expect(res.passedCategories).toEqual(['Clean']);
  });
});

describe('isNode9Managed', () => {
  it('treats the bare and absolute-path node9 binary as managed', () => {
    expect(isNode9Managed('node9', ['mcp-wrap'])).toBe(true);
    expect(isNode9Managed('/usr/local/bin/node9', [])).toBe(true);
  });

  it('treats an npx node9 wrapper as managed', () => {
    expect(isNode9Managed('npx', ['node9', 'mcp-gateway', '--upstream', 'npx a'])).toBe(true);
    expect(isNode9Managed('npx', ['-y', 'node9-ai@2.66.3', 'mcp-server'])).toBe(true);
  });

  it('asks a runner for the node9 package and a node9 MCP subcommand', () => {
    // 2.66.3 took any argument whose last segment is "node9".
    expect(isNode9Managed('npx', ['some-tool', '--config', '/x/node9'])).toBe(false);
    // `mcp-wrap` was never a node9 subcommand: such an entry does not start.
    expect(isNode9Managed('npx', ['node9', 'mcp-wrap'])).toBe(false);
  });

  it('treats the node9 shims as managed', () => {
    expect(isNode9Managed('/home/u/.node9/bin/hook', ['mcp-server'])).toBe(true);
    expect(isNode9Managed('/home/u/.node9/bin/node9', ['mcp-server'])).toBe(true);
  });

  it('does not treat an unrelated binary as managed', () => {
    expect(isNode9Managed('node', ['server.js'])).toBe(false);
    expect(isNode9Managed(undefined)).toBe(false);
  });

  // 2.66.2 reported node9's own server as "outside node9" when the entry
  // pinned a Node in front of the node9 script.
  it('treats a Node runtime in front of the node9 script as managed', () => {
    const bin = '/home/u/.nvm/versions/node/v25.9.0/bin';
    expect(isNode9Managed(`${bin}/node`, [`${bin}/node9`, 'mcp-server'])).toBe(true);
    expect(
      isNode9Managed('node', [
        '/usr/lib/node_modules/node9-ai/node_modules/@node9/proxy/dist/cli.js',
        'mcp-gateway',
        '--upstream',
        'npx some-server',
      ])
    ).toBe(true);
    expect(
      isNode9Managed('/work/node9-proxy/../node', ['/work/node9-proxy/dist/cli.js', 'mcp-server'])
    ).toBe(true);
    expect(
      isNode9Managed('C:\\Program Files\\nodejs\\node.exe', [
        'C:\\Users\\u\\AppData\\Roaming\\npm\\node9.cmd',
        'mcp-server',
      ])
    ).toBe(true);
  });

  it('does not wave through a script that only looks like node9', () => {
    // no node9 subcommand
    expect(isNode9Managed('node', ['/usr/bin/node9', 'serve'])).toBe(false);
    expect(isNode9Managed('node', ['/usr/bin/node9'])).toBe(false);
    // a folder named node9 is not the node9 script
    expect(isNode9Managed('node', ['/srv/node9/app.js', 'mcp-server'])).toBe(false);
    expect(isNode9Managed('node', ['/srv/mynode9', 'mcp-server'])).toBe(false);
    // the subcommand must be the script's own first argument
    expect(isNode9Managed('node', ['server.js', '/usr/bin/node9', 'mcp-server'])).toBe(false);
  });
});

describe('checkCoverage', () => {
  let home: string;
  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'posture-cov-'));
  });
  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('reports critical when node9 is not in-path for any agent', () => {
    const findings = checkCoverage({ home, cwd: home });
    expect(findings).toHaveLength(1);
    expect(findings[0].category).toBe('Coverage');
    expect(findings[0].severity).toBe('critical');
  });
});
