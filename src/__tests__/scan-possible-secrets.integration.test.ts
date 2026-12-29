// `node9 scan` keeps two groups of credential matches: a value with the format
// of a key is a leak, a value that only a name (or a key file's header) calls
// a secret is a possible one. Spawned against the built CLI on a clean HOME.
//
// Requires `npm run build` (the `pretest` script does it).
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { keySafeEnv } from './helpers/env';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
// Assembled at run time; none of these is a real credential.
const AWS = ['AKIA', 'J2XZKZMV', 'P3NQRSTU'].join('');
const NAMED = ['hT7', 'kq2', 'Vn9', 'xR4', 'pL8', 'wZ3'].join('');
const HEADER = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
const BODY = Array.from({ length: 64 }, (_, i) => String.fromCharCode(65 + ((i * 7) % 26))).join(
  ''
);
const TYPE = '{"type": "service_account", "private_key": "test"}';

const COMMANDS = {
  key: `echo ${AWS} > notes.txt`,
  named: `./run --config db_password=${NAMED}`,
  gcpFixture: `cat > fixture.json <<'EOF'\n${TYPE}\nEOF`,
  header: `grep -rn "${HEADER}" src`,
  realPem: `cat > k.pem <<'EOF'\n${HEADER}\n${BODY}\nEOF`,
  besideFixture: `cat > both.json <<'EOF'\n${TYPE}\n${AWS.replace(/STU$/, 'XYZ')}\nEOF`,
};

let home: string;
const run = (...args: string[]) => {
  const r = spawnSync(process.execPath, [CLI, 'scan', '--days=30', ...args], {
    env: {
      ...keySafeEnv(),
      HOME: home,
      USERPROFILE: home,
      NODE9_TESTING: '1',
      NODE9_NO_AUTO_DAEMON: '1',
      NO_COLOR: '1',
      COLUMNS: '200',
    },
    encoding: 'utf8',
    timeout: 60_000,
  });
  expect(r.error).toBeUndefined();
  expect(r.status, r.stderr).toBe(0);
  return r.stdout;
};

interface Json {
  totals: { leaks: number; possibleSecrets: number };
  summary: {
    leaks: Array<{ patternName: string }>;
    possibleSecrets: Array<{ patternName: string; redactedSample: string }>;
  };
}

describe('scan tells a key from a possible secret', () => {
  beforeAll(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-possible-'));
    const dir = path.join(home, '.claude', 'projects', '-tmp-proj');
    fs.mkdirSync(dir, { recursive: true });
    const lines = Object.values(COMMANDS).map((command, i) =>
      JSON.stringify({
        type: 'assistant',
        timestamp: new Date(Date.now() - 3600_000 + i * 1000).toISOString(),
        cwd: '/tmp/proj',
        message: { content: [{ type: 'tool_use', id: `t${i}`, name: 'Bash', input: { command } }] },
      })
    );
    fs.writeFileSync(path.join(dir, 's1.jsonl'), lines.join('\n') + '\n');
  });
  afterAll(() => fs.rmSync(home, { recursive: true, force: true }));

  it('--json: only values with the format of a key are leaks, the rest stay visible', () => {
    // The second run reads the per-file cache and must say the same.
    for (let i = 0; i < 2; i++) {
      const json = JSON.parse(run('--json')) as Json;
      expect(json.summary.leaks.map((l) => l.patternName).sort()).toEqual([
        'AWS Access Key ID',
        'AWS Access Key ID',
        'Private Key (PEM)',
      ]);
      expect(json.summary.possibleSecrets.map((l) => l.patternName).sort()).toEqual([
        'Assigned Secret',
        'GCP Service Account',
        'Private Key (PEM)',
      ]);
      expect(json.totals.leaks).toBe(3);
      expect(json.totals.possibleSecrets).toBe(3);
      expect(JSON.stringify(json)).not.toContain(NAMED);
    }
  });

  it('every text view says the second group in one line, outside the leak count', () => {
    const flat = (s: string) => s.replace(/\s+/g, ' ');
    for (const view of [[], ['--classic'], ['--compact'], ['--narrative']]) {
      const out = flat(run(...view));
      expect(out, view.join()).toContain('3 possible secrets, worth a look');
      expect(out, view.join()).not.toMatch(/6 (secrets|credential leaks)/);
      expect(out).not.toContain(NAMED);
    }
  });

  it('--drill-down lists them, masked', () => {
    const out = run('--drill-down');
    const at = out.indexOf('3 possible secrets, worth a look');
    expect(at).toBeGreaterThan(0);
    expect(out.slice(at)).toContain('Assigned Secret');
    expect(out).not.toContain(NAMED);
  });

  it('a key file header in a shell config file is a possible secret too', () => {
    const other = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-shell-'));
    fs.writeFileSync(path.join(other, '.bashrc'), `alias k='grep -rn "${HEADER}" .'\n`);
    const keep = home;
    home = other;
    try {
      const json = JSON.parse(run('--json')) as Json;
      expect(json.totals).toMatchObject({ leaks: 0, possibleSecrets: 1 });
      expect(json.summary.possibleSecrets[0].patternName).toBe('Private Key (PEM)');
    } finally {
      home = keep;
      fs.rmSync(other, { recursive: true, force: true });
    }
  });

  it('names every agent it reads when there is no history', () => {
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-empty-'));
    const keep = home;
    home = empty;
    try {
      expect(run()).toMatch(/No session history found[\s\S]*Codex \(~\/\.codex\/sessions\/\)/);
    } finally {
      home = keep;
      fs.rmSync(empty, { recursive: true, force: true });
    }
  });
});
