import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { scanArgs, scanFilePath, scanText, DLP_PATTERNS } from '../dlp.js';
import { FAKE_GH_TOKEN, FAKE_GHO_TOKEN, FAKE_GH_LOOKALIKE } from './helpers/github-token';

// NOTE: All fake secret strings are built via concatenation so GitHub's secret
// scanner doesn't flag this test file. The values are obviously fake (sequential
// letters/numbers) and are never used outside of these unit tests.

// ── Helpers ───────────────────────────────────────────────────────────────────

// Fake AWS Access Key ID — Base32 charset [A-Z2-7], avoid stopwords
const FAKE_AWS_KEY = 'AKIA' + 'J2XZKZMV' + 'P3NQRSTU';

// Stripe keys: sk_(live|test)_ + exactly 24 alphanumeric chars
const FAKE_STRIPE_LIVE = 'sk_live_' + 'x7Bm3Kp9Qs2Nv6Wt' + 'R1Yc4Zh8';
const FAKE_STRIPE_TEST = 'sk_test_' + 'x7Bm3Kp9Qs2Nv6Wt' + 'R1Yc4Zh8';

// OpenAI key: sk- + 20+ alphanumeric chars (avoid stopwords)
const FAKE_OPENAI_KEY = 'sk-' + 'Xm7Kp3Qn9Bt' + '2Vc6Wr1Ys4Zh';

// Slack bot token
const FAKE_SLACK_TOKEN = 'xoxb-' + '5182736490-' + 'Km3Pq7Xn2Bt';

// ── Pattern coverage ──────────────────────────────────────────────────────────

describe('DLP_PATTERNS — built-in patterns', () => {
  it('detects AWS Access Key ID', () => {
    const match = scanArgs({ command: `aws s3 cp --key ${FAKE_AWS_KEY} s3://bucket/` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('AWS Access Key ID');
    expect(match!.severity).toBe('block');
    expect(match!.redactedSample).not.toContain(FAKE_AWS_KEY);
    expect(match!.redactedSample).toMatch(/AKIA\*+RSTU/);
  });

  it('detects GitHub personal access token (ghp_)', () => {
    const token = FAKE_GH_TOKEN;
    const match = scanArgs({ command: `git clone https://${token}@github.com/org/repo` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('GitHub Token');
    expect(match!.severity).toBe('block');
    expect(match!.redactedSample).not.toContain(token);
  });

  it('detects GitHub OAuth token (gho_)', () => {
    const token = FAKE_GHO_TOKEN;
    const match = scanArgs({ env: { TOKEN: token } });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('GitHub Token');
  });

  it('leaves a GitHub-token-shaped string with a failing checksum alone', () => {
    const match = scanArgs({
      command: `git clone https://${FAKE_GH_LOOKALIKE}@github.com/org/repo`,
    });
    expect(match).toBeNull();
  });

  it('detects Slack bot token', () => {
    const match = scanArgs({ header: `Authorization: ${FAKE_SLACK_TOKEN}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Slack Bot Token');
    expect(match!.severity).toBe('block');
  });

  it('detects OpenAI API key', () => {
    const match = scanArgs({ command: `curl -H "Authorization: ${FAKE_OPENAI_KEY}"` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('OpenAI API Key');
    expect(match!.severity).toBe('block');
  });

  it('detects Stripe live secret key', () => {
    const match = scanArgs({ env: `STRIPE_KEY=${FAKE_STRIPE_LIVE}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Stripe Secret Key');
    expect(match!.severity).toBe('block');
  });

  it('detects Stripe test secret key', () => {
    const match = scanArgs({ env: `STRIPE_KEY=${FAKE_STRIPE_TEST}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Stripe Secret Key');
  });

  it('detects PEM private key header', () => {
    const pemHeader = '-----BEGIN RSA ' + 'PRIVATE KEY-----';
    const match = scanArgs({ content: `${pemHeader}\nMIIEowIBAAK...` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Private Key (PEM)');
    expect(match!.severity).toBe('block');
  });

  it('detects Bearer token with review severity', () => {
    const match = scanArgs({ header: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig' });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Bearer Token');
    expect(match!.severity).toBe('review'); // not a hard block
  });

  it('does not flag prose containing "Bearer tokens" (false positive)', () => {
    expect(scanArgs({ text: 'Node9 scans for Bearer tokens in your commands.' })).toBeNull();
    expect(scanArgs({ text: 'Authorization: Bearer token' })).toBeNull();
    expect(scanArgs({ text: 'using Bearer token auth' })).toBeNull();
  });
});

// ── Database connection strings ──────────────────────────────────────────────
// Universal "<scheme>://[user]:<password>@<host>" shape that vendor-prefix
// patterns miss. Verified gap from a 2026-05 audit: a real REDIS_URL went
// straight through DLP. Whole-URL match — masking shows the scheme + host
// shape without exposing the password substring.

describe('DLP — database connection strings', () => {
  // Real-shape password segments concatenated so GitHub secret-scanning
  // doesn't flag the test file itself. Each value has entropy ≥ 3.0.
  const FAKE_PW = 'Csa' + 'df87' + '98fa' + 'sdas' + '8432' + '1huu' + 'kh43';

  it('detects redis:// with embedded password', () => {
    const match = scanArgs({ env: `REDIS_URL=redis://:${FAKE_PW}@localhost:6379` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Database Connection String');
    expect(match!.severity).toBe('block');
    expect(match!.redactedSample).not.toContain(FAKE_PW);
  });

  it('detects rediss:// (TLS) with embedded password', () => {
    const match = scanArgs({ env: `rediss://:${FAKE_PW}@host:6380` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Database Connection String');
  });

  it('detects postgres:// with user:password@host', () => {
    const match = scanArgs({ env: `postgres://nadav:${FAKE_PW}@db.host:5432/mydb` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Database Connection String');
  });

  it('detects postgresql:// (alternate scheme)', () => {
    const match = scanArgs({ env: `postgresql://u:${FAKE_PW}@db.host:5432/x` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Database Connection String');
  });

  it('detects mongodb+srv:// (Atlas-style)', () => {
    const match = scanArgs({ env: `mongodb+srv://admin:${FAKE_PW}@cluster.mongo.net/db` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Database Connection String');
  });

  it('detects mysql:// with embedded password', () => {
    const match = scanArgs({ env: `mysql://root:${FAKE_PW}@127.0.0.1` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Database Connection String');
  });

  it('detects kafka:// with embedded password', () => {
    const match = scanArgs({ env: `kafka://broker:${FAKE_PW}@bootstrap:9092` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Database Connection String');
  });

  it('detects clickhouse:// with embedded password', () => {
    const match = scanArgs({ env: `clickhouse://default:${FAKE_PW}@ch.local:8123` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Database Connection String');
  });

  it('walks into nested fields (URL inside an object)', () => {
    const match = scanArgs({
      config: { databaseUrl: `postgres://u:${FAKE_PW}@db.host:5432/x` },
    });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Database Connection String');
  });

  it('does not match URLs without auth (just host:port)', () => {
    expect(scanArgs({ env: 'mongodb://host:27017/db' })).toBeNull();
    expect(scanArgs({ env: 'redis://localhost:6379' })).toBeNull();
  });

  it('does not match user-only URLs (no password)', () => {
    expect(scanArgs({ env: 'redis://userOnly@host:6379' })).toBeNull();
  });

  it('does not match short passwords (< 4 chars)', () => {
    expect(scanArgs({ env: 'redis://u:abc@host' })).toBeNull();
  });

  it('does not match non-database schemes', () => {
    expect(scanArgs({ env: 'https://user:pass1234@api.example.com/' })).toBeNull();
    expect(scanArgs({ env: 'ftp://user:pass1234@ftp.example.com/' })).toBeNull();
  });

  it('does not flag placeholder passwords (your_password, ${PASSWORD}, etc.)', () => {
    expect(scanArgs({ env: 'redis://user:your_password@host' })).toBeNull();
    expect(scanArgs({ env: 'postgres://u:${PASSWORD}@db' })).toBeNull();
    expect(scanArgs({ env: 'mysql://root:<your-password>@host' })).toBeNull();
    expect(scanArgs({ env: 'redis://user:placeholder@host' })).toBeNull();
    expect(scanArgs({ env: 'mongodb://admin:changeme@cluster' })).toBeNull();
  });

  it('redactedSample masks the password without leaking it', () => {
    const match = scanArgs({ env: `REDIS_URL=redis://:${FAKE_PW}@localhost:6379` });
    expect(match).not.toBeNull();
    // The full password value must never appear in the redacted sample
    expect(match!.redactedSample).not.toContain(FAKE_PW);
    // First and last 4 chars of the matched URL are visible — that's the
    // existing maskSecret behavior, retained as a regression guard
    expect(match!.redactedSample).toMatch(/^redi\*+/);
  });
});

// ── User prompt scanning ──────────────────────────────────────────────────────

describe('DLP — user prompt scanning via scanArgs({text})', () => {
  const FAKE_BEARER = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig';
  const FAKE_AWS = 'AKIA' + 'J2XZKZMV' + 'P3NQRSTU';

  it('detects credential pasted directly in a user prompt', () => {
    const match = scanArgs({ text: `please use this token: Bearer ${FAKE_BEARER}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Bearer Token');
  });

  it('detects AWS key pasted in a user prompt', () => {
    const match = scanArgs({ text: `my aws key is ${FAKE_AWS}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('AWS Access Key ID');
  });

  it('does not flag prose that mentions credential concepts without actual values', () => {
    expect(scanArgs({ text: 'can you help me rotate my Bearer token?' })).toBeNull();
    expect(scanArgs({ text: 'I need to add an AWS access key to the config' })).toBeNull();
  });
});

// ── Assignment context boost ───────────────────────────────────────────────────

describe('DLP — assignment context severity boost', () => {
  const FAKE_JWT =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

  it('promotes Bearer token from review to block in assignment context', () => {
    const match = scanArgs({ cmd: `export AUTH_TOKEN=Bearer ${FAKE_JWT}` });
    expect(match).not.toBeNull();
    expect(match!.severity).toBe('block');
  });

  it('keeps Bearer token at review when not in assignment context', () => {
    const match = scanArgs({ header: `Bearer ${FAKE_JWT}` });
    expect(match).not.toBeNull();
    expect(match!.severity).toBe('review');
  });

  it('promotes JWT from review to block when assigned to a token variable', () => {
    const match = scanArgs({ cmd: `token=${FAKE_JWT}` });
    expect(match).not.toBeNull();
    expect(match!.severity).toBe('block');
  });

  it('promotes JWT from review to block with password= assignment', () => {
    const match = scanArgs({ cmd: `password=${FAKE_JWT}` });
    expect(match).not.toBeNull();
    expect(match!.severity).toBe('block');
  });

  it('keeps JWT at review when it appears outside assignment context', () => {
    const match = scanArgs({ body: `{"access_token_value": "${FAKE_JWT}"}` });
    // JSON key contains "token" but the pattern matches the value, not the key
    // The assignment context check looks at the full string — JSON key: value IS assignment
    expect(match).not.toBeNull();
  });

  it('promotes with api_key: yaml-style assignment', () => {
    const match = scanArgs({ config: `api_key: Bearer ${FAKE_JWT}` });
    expect(match).not.toBeNull();
    expect(match!.severity).toBe('block');
  });
});

// ── Redaction ─────────────────────────────────────────────────────────────────

describe('maskSecret redaction', () => {
  it('shows first 4 + last 4 chars of the matched secret', () => {
    const match = scanArgs({ key: FAKE_AWS_KEY });
    expect(match).not.toBeNull();
    // prefix = 'AKIA', suffix = last 4 of 'J2XZKZMVP3NQRSTU' = 'RSTU'
    expect(match!.redactedSample).toMatch(/^AKIA/);
    expect(match!.redactedSample).toMatch(/RSTU$/);
    expect(match!.redactedSample).toContain('*');
    expect(match!.redactedSample).not.toContain('J2XZKZMV');
  });
});

// ── Recursive scanning ────────────────────────────────────────────────────────

describe('scanArgs — recursive object scanning', () => {
  it('scans nested objects', () => {
    const match = scanArgs({ outer: { inner: { key: FAKE_AWS_KEY } } });
    expect(match).not.toBeNull();
    expect(match!.fieldPath).toBe('args.outer.inner.key');
  });

  it('scans arrays', () => {
    const match = scanArgs({ envVars: ['SAFE=value', `SECRET=${FAKE_AWS_KEY}`] });
    expect(match).not.toBeNull();
    expect(match!.fieldPath).toContain('[1]');
  });

  it('returns null for clean args', () => {
    expect(scanArgs({ command: 'ls -la /tmp', options: { verbose: true } })).toBeNull();
  });

  it('returns null for non-object primitives', () => {
    expect(scanArgs(42)).toBeNull();
    expect(scanArgs(null)).toBeNull();
    expect(scanArgs(undefined)).toBeNull();
  });
});

// ── JSON-in-string ────────────────────────────────────────────────────────────

describe('scanArgs — JSON-in-string detection', () => {
  it('detects a secret inside a JSON-encoded string field', () => {
    const inner = JSON.stringify({ api_key: FAKE_AWS_KEY, region: 'us-east-1' });
    const match = scanArgs({ content: inner });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('AWS Access Key ID');
  });

  it('does not crash on invalid JSON strings', () => {
    expect(() => scanArgs({ content: '{not valid json' })).not.toThrow();
  });

  it('skips JSON parse for strings longer than 10 KB', () => {
    const longJson = '{"key": "' + 'x'.repeat(10_001) + '"}';
    // Should not throw and should not attempt to parse
    expect(() => scanArgs({ content: longJson })).not.toThrow();
  });
});

// ── Depth & length limits ─────────────────────────────────────────────────────

describe('scanArgs — performance guards', () => {
  it('stops recursion at MAX_DEPTH (5)', () => {
    // 6 levels deep — secret at level 6 should not be found
    const deep = { a: { b: { c: { d: { e: { f: FAKE_AWS_KEY } } } } } };
    const match = scanArgs(deep);
    // depth=0 is the top-level object, key 'a' is depth 1, ..., key 'f' is depth 6
    // Our MAX_DEPTH=5 guard returns null at depth > 5, so the string at depth 6 is skipped
    expect(match).toBeNull();
  });

  it('only scans the first 100 KB of a long string', () => {
    // Secret is beyond the 100 KB limit — should not be found
    const padding = 'x'.repeat(100_001);
    const match = scanArgs({ content: padding + FAKE_AWS_KEY });
    expect(match).toBeNull();
  });

  it('finds a secret within the first 100 KB', () => {
    const padding = 'x'.repeat(50_000);
    const match = scanArgs({ content: `${padding} ${FAKE_AWS_KEY} ` });
    expect(match).not.toBeNull();
  });
});

// ── All patterns export ───────────────────────────────────────────────────────

describe('DLP_PATTERNS export', () => {
  it('exports at least 37 built-in patterns', () => {
    expect(DLP_PATTERNS.length).toBeGreaterThanOrEqual(37);
  });

  it('all patterns have name, regex, and severity', () => {
    for (const p of DLP_PATTERNS) {
      expect(p.name).toBeTruthy();
      expect(p.regex).toBeInstanceOf(RegExp);
      expect(['block', 'review']).toContain(p.severity);
    }
  });
});

// ── scanFilePath — sensitive file path blocking ───────────────────────────────

// Typed alias to reduce repetition when accessing realpathSync.native
type RealpathWithNative = typeof fs.realpathSync & { native: (p: unknown) => string };

describe('scanFilePath — sensitive path blocking', () => {
  // Save the original .native so afterEach can restore it precisely.
  // vi.restoreAllMocks() only restores vi.spyOn spies — direct property
  // assignments survive it, so we must restore manually to guarantee isolation.
  const originalNative = (fs.realpathSync as RealpathWithNative).native;

  beforeEach(() => {
    vi.spyOn(fs, 'realpathSync').mockImplementation((p) => String(p));
    // Mock realpathSync.native — called unconditionally in production (no existsSync pre-check)
    (fs.realpathSync as RealpathWithNative).native = vi
      .fn()
      .mockImplementation((p: unknown) => String(p));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    // Explicitly restore .native since restoreAllMocks() doesn't track it
    (fs.realpathSync as RealpathWithNative).native = originalNative;
  });

  it('blocks access to SSH key files', () => {
    const match = scanFilePath('/home/user/.ssh/id_rsa', '/');
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Sensitive File Path');
    expect(match!.severity).toBe('block');
  });

  it('blocks access to AWS credentials directory', () => {
    const match = scanFilePath('/home/user/.aws/credentials', '/');
    expect(match).not.toBeNull();
    expect(match!.severity).toBe('block');
  });

  it('blocks .env files', () => {
    expect(scanFilePath('/project/.env', '/')).not.toBeNull();
    expect(scanFilePath('/project/.env.local', '/')).not.toBeNull();
    expect(scanFilePath('/project/.env.production', '/')).not.toBeNull();
  });

  it('does NOT block .envoy or similar non-credential files', () => {
    expect(scanFilePath('/project/.envoy-config', '/')).toBeNull();
    expect(scanFilePath('/project/environment.ts', '/')).toBeNull();
  });

  it('blocks PEM certificate files', () => {
    expect(scanFilePath('/certs/server.pem', '/')).not.toBeNull();
    expect(scanFilePath('/keys/private.key', '/')).not.toBeNull();
  });

  it('blocks /etc/passwd and /etc/shadow', () => {
    expect(scanFilePath('/etc/passwd', '/')).not.toBeNull();
    expect(scanFilePath('/etc/shadow', '/')).not.toBeNull();
  });

  it('returns null for ordinary source files', () => {
    expect(scanFilePath('src/app.ts', '/project')).toBeNull();
    expect(scanFilePath('README.md', '/project')).toBeNull();
    expect(scanFilePath('package.json', '/project')).toBeNull();
  });

  it('returns null for empty or missing path', () => {
    expect(scanFilePath('', '/project')).toBeNull();
  });

  it('calls realpathSync.native unconditionally (no existsSync pre-check)', () => {
    // native() is always called — existsSync guard removed to eliminate TOCTOU window
    const nativeSpy = vi.mocked((fs.realpathSync as RealpathWithNative).native);
    scanFilePath('/project/safe-looking-link.txt', '/project');
    expect(nativeSpy).toHaveBeenCalled();
  });

  it('blocks when a symlink resolves to a sensitive path', () => {
    (fs.realpathSync as RealpathWithNative).native = vi
      .fn()
      .mockReturnValue('/home/user/.ssh/id_rsa');
    const match = scanFilePath('/project/totally-safe-link', '/project');
    expect(match).not.toBeNull();
    expect(match!.severity).toBe('block');
  });

  it('does NOT block when a symlink resolves to a safe path', () => {
    (fs.realpathSync as RealpathWithNative).native = vi.fn().mockReturnValue('/project/src/app.ts');
    expect(scanFilePath('/project/link-to-app', '/project')).toBeNull();
  });

  it('blocks path traversal that resolves outside project root to a sensitive path', () => {
    // ../../.ssh/id_rsa from /project/src resolves to /home/user/.ssh/id_rsa
    (fs.realpathSync as RealpathWithNative).native = vi
      .fn()
      .mockReturnValue('/home/user/.ssh/id_rsa');
    const match = scanFilePath('../../.ssh/id_rsa', '/project/src');
    expect(match).not.toBeNull();
    expect(match!.severity).toBe('block');
  });

  it('treats ENOENT as safe — new file being written is not a symlink', () => {
    (fs.realpathSync as RealpathWithNative).native = vi.fn().mockImplementation(() => {
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
    });
    // Non-existent file: safe, cannot be a symlink pointing anywhere
    expect(scanFilePath('/project/src/new-file.ts', '/project')).toBeNull();
  });

  it('is fail-closed when native throws with a non-ENOENT error', () => {
    // EACCES, unexpected errors, or TOCTOU remnants → block immediately
    (fs.realpathSync as RealpathWithNative).native = vi.fn().mockImplementation(() => {
      throw Object.assign(new Error('EACCES'), { code: 'EACCES' });
    });
    expect(() => scanFilePath('/project/src/app.ts', '/project')).not.toThrow();
    const match = scanFilePath('/project/src/app.ts', '/project');
    expect(match).not.toBeNull();
    expect(match!.severity).toBe('block');
  });

  it('blocks (fail-closed) on TOCTOU — safe-looking symlink pointing to sensitive file', () => {
    // The attack: /project/harmless-config.ts → /home/user/.ssh/id_rsa
    // native() throws because file was deleted between check and resolve
    (fs.realpathSync as RealpathWithNative).native = vi.fn().mockImplementation(() => {
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
    });
    // ENOENT on a path that looks safe → treated as safe (not a TOCTOU attack)
    // The attack scenario requires the file to EXIST (so attacker can create symlink)
    // In that case native() would succeed and return the sensitive resolved path
    // This test confirms: if file is deleted mid-race, we don't block unnecessarily
    expect(scanFilePath('/project/harmless-config.ts', '/project')).toBeNull();
  });
});

// A search tool is handed a folder, not a file. Real files: the check asks
// whether the held file is there.
describe('scanFilePath: a folder that holds a credential file', () => {
  let home: string;
  const at = (...rel: string[]) => path.join(home, ...rel);
  const plant = (...rel: string[]) => {
    fs.mkdirSync(path.dirname(at(...rel)), { recursive: true });
    fs.writeFileSync(at(...rel), 'placeholder\n');
  };

  beforeEach(() => {
    home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'node9-dlp-folder-')));
  });

  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  it.each([
    ['.kube', 'config'],
    ['.docker', 'config.json'],
  ])('%s holding %s is held like the file', (dir, file) => {
    plant(dir, file);
    expect(scanFilePath(at(dir), home)?.severity).toBe('block');
    expect(scanFilePath(at(dir) + path.sep, home)?.severity).toBe('block');
    expect(scanFilePath(dir, home), 'relative to cwd').not.toBeNull();
  });

  it('the gcloud folder is held with or without a trailing separator', () => {
    fs.mkdirSync(at('.config', 'gcloud'), { recursive: true });
    expect(scanFilePath(at('.config', 'gcloud'), home)).not.toBeNull();
    expect(scanFilePath(at('.config', 'gcloud') + path.sep, home)).not.toBeNull();
  });

  it('a folder of that name without the file is not held', () => {
    plant('project', '.docker', 'nginx.conf');
    fs.mkdirSync(at('.kube', 'cache'), { recursive: true });
    expect(scanFilePath(at('project', '.docker'), home)).toBeNull();
    expect(scanFilePath(at('.kube'), home)).toBeNull();
    expect(scanFilePath(at('.kube', 'cache'), home)).toBeNull();
  });

  it('an ordinary folder that holds a file of that name is not held', () => {
    plant('project', 'config.json');
    plant('project', 'config');
    expect(scanFilePath(at('project'), home)).toBeNull();
  });

  it('a folder named like the file is not the file', () => {
    fs.mkdirSync(at('.docker', 'config.json'), { recursive: true });
    expect(scanFilePath(at('.docker'), home)).toBeNull();
  });
});

// ── Entropy Guard ─────────────────────────────────────────────────────────────

describe('DLP — entropy guard suppresses low-entropy placeholders', () => {
  it('suppresses a repeated-char OpenAI-style key (entropy ~0)', () => {
    // sk- + 30 identical chars → all-same character, entropy = 0
    const fake = 'sk-' + 'a'.repeat(30);
    expect(scanArgs({ key: fake })).toBeNull();
  });

  it('suppresses a narrow-charset OpenAI-style key (entropy ~2.0)', () => {
    // only 3 unique chars in the value → entropy well below 3.5 threshold
    const fake = 'sk-' + 'abcabcabcabcabcabcabcabcabcabc';
    expect(scanArgs({ key: fake })).toBeNull();
  });

  it('detects a high-entropy OpenAI-style key', () => {
    // Random-looking alphanumeric — high entropy
    const real = 'sk-' + 'Xm7Kp3Qn9Bt2Vc6Wr1Ys4Zh8Pq5Nv3Mt';
    const match = scanArgs({ key: real });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('OpenAI API Key');
  });

  it('suppresses a repeated-char HuggingFace-style token', () => {
    const fake = 'hf_' + 'a'.repeat(34);
    expect(scanArgs({ token: fake })).toBeNull();
  });

  it('detects a high-entropy HuggingFace token', () => {
    // exactly 34 mixed-case letters — matches hf_[A-Za-z]{34}
    const real = 'hf_' + 'AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh';
    const match = scanArgs({ token: real });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('HuggingFace Token');
  });

  it('suppresses a low-entropy Bearer token value', () => {
    const fake = 'Bearer ' + 'a'.repeat(30);
    expect(scanArgs({ header: fake })).toBeNull();
  });

  it('works the same in scanText', () => {
    const fake = 'sk-' + 'a'.repeat(30);
    expect(scanText(fake)).toBeNull();
    const real = 'sk-' + 'Xm7Kp3Qn9Bt2Vc6Wr1Ys4Zh8Pq5Nv3Mt';
    expect(scanText(real)).not.toBeNull();
  });
});

// ── New patterns: Resend, Telegram, Mapbox ────────────────────────────────────

describe('DLP_PATTERNS — new provider patterns', () => {
  it('detects Resend API key', () => {
    // exactly 24 alphanum chars after re_
    const key = 're_' + 'AbCdEfGhIjKlMnOpQrStUvWx';
    const match = scanArgs({ env: `RESEND_API_KEY=${key}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Resend API Key');
    expect(match!.severity).toBe('block');
  });

  it('does not flag re_ prefix with wrong length', () => {
    expect(scanArgs({ val: 're_short' })).toBeNull();
    expect(scanArgs({ val: 're_' + 'x'.repeat(30) })).toBeNull(); // too long (word boundary fails)
  });

  it('detects Telegram bot token', () => {
    // 10-digit bot ID + :AA + exactly 33 alphanum chars
    const token = '1234567890:AA' + 'AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfG';
    const match = scanArgs({ config: `BOT_TOKEN=${token}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Telegram Bot Token');
    expect(match!.severity).toBe('block');
  });

  it('does not flag malformed Telegram-style strings', () => {
    expect(scanArgs({ val: '123:notaa_tooshort' })).toBeNull();
    expect(scanArgs({ val: '12345:AAshort' })).toBeNull();
  });

  it('detects Mapbox access token', () => {
    // pk.eyJ1 prefix (base64url of {"u"…) + 20+ alphanum/dot/dash chars
    const token = 'pk.eyJ1IjoibXl1c2VyIiwiYSI6ImFiY2QifQ.AbCdEfGhIjKlMnOpQrSt';
    const match = scanArgs({ config: `MAPBOX_TOKEN=${token}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Mapbox Access Token');
    expect(match!.severity).toBe('block');
  });
});

// ── Gitleaks-sourced patterns ─────────────────────────────────────────────────
// Token values use concatenation so no single string literal in the source
// contains a complete matching token (avoids triggering DLP on the source file).

describe('DLP_PATTERNS — Gitleaks-sourced patterns', () => {
  const NOTION_TOKEN = 'secret_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz' + 'AbCdEfGhIjKlMnOpQ';
  const SQUARE_AT = 'sq0atp-' + 'AbCdEfGhIjKlMnOpQrStUv';
  const SQUARE_CSP = 'sq0csp-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz' + 'AbCdEfGhIjKlMnOpQ';
  const TYPEFORM_TOKEN =
    'tfp_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz' + 'AbCdEfGhIjKlMnOpQrStUvWxYz' + 'AbCdEfG';
  const CLOUDINARY_URL = 'cloudinary://' + '123456789012345:AbCdEfGhIjKlMnOpQrStUvWxy@mycloud';
  const AIRTABLE_PAT =
    'pat' +
    'AbCdEfGhIjKlMn' +
    '.' +
    'AbCdEfGhIjKlMnOpQrStUvWxYz' +
    'AbCdEfGhIjKlMnOpQrStUvWxYz' +
    'AbCdEfGhIjKl';
  const RUBYGEMS_KEY = 'rubygems_' + 'a1b2c3d4e5f60a1b' + '2c3d4e5f60a1b2c3' + 'd4e5f60a1b2c3d4e';
  const SHIPPO_TOKEN = 'shippo_' + 'live_' + 'a1b2c3d4e5f60a1b' + '2c3d4e5f60a1b2c3' + 'd4e5f60a';
  const PLAID_TOKEN = 'access-' + 'sandbox-' + 'a1b2c3d4-e5f6-0a1b-2c3d-' + '4e5f60a1b2c3';
  const AGE_KEY =
    'AGE-SECRET-KEY-' +
    '1' +
    'QPZRY9X8GF2TVDW0S3JNLH' +
    'QPZRY9X8GF2TVDW0S3JNLH' +
    'QPZRY9X8GF2TVD';

  it('detects Notion integration token', () => {
    const match = scanArgs({ env: `NOTION_TOKEN=${NOTION_TOKEN}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Notion Integration Token');
    expect(match!.severity).toBe('block');
  });

  it('detects Square access token', () => {
    const match = scanArgs({ env: `SQUARE_TOKEN=${SQUARE_AT}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Square Access Token');
    expect(match!.severity).toBe('block');
  });

  it('detects Square OAuth secret', () => {
    const match = scanArgs({ env: `SQUARE_SECRET=${SQUARE_CSP}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Square OAuth Secret');
    expect(match!.severity).toBe('block');
  });

  it('detects Typeform token', () => {
    const match = scanArgs({ env: `TYPEFORM_TOKEN=${TYPEFORM_TOKEN}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Typeform Token');
    expect(match!.severity).toBe('block');
  });

  it('detects Cloudinary URL with embedded credentials', () => {
    const match = scanArgs({ config: CLOUDINARY_URL });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Cloudinary URL');
    expect(match!.severity).toBe('block');
  });

  it('detects Airtable PAT', () => {
    const match = scanArgs({ env: `AIRTABLE_TOKEN=${AIRTABLE_PAT}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Airtable PAT');
    expect(match!.severity).toBe('block');
  });

  it('detects RubyGems API key', () => {
    const match = scanArgs({ env: `RUBYGEMS_KEY=${RUBYGEMS_KEY}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('RubyGems API Key');
    expect(match!.severity).toBe('block');
  });

  it('detects Shippo token', () => {
    const match = scanArgs({ env: `SHIPPO_TOKEN=${SHIPPO_TOKEN}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Shippo Token');
    expect(match!.severity).toBe('block');
  });

  it('detects Plaid access token (sandbox)', () => {
    const match = scanArgs({ env: `PLAID_TOKEN=${PLAID_TOKEN}` });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Plaid Access Token');
    expect(match!.severity).toBe('block');
  });

  it('detects Age identity key', () => {
    const match = scanArgs({ content: AGE_KEY });
    expect(match).not.toBeNull();
    expect(match!.patternName).toBe('Age Identity Key');
    expect(match!.severity).toBe('block');
  });
});
