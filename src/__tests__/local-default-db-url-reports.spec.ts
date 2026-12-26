// A database URL for this machine with a default password is not a secret in
// posture's plaintext and environment rows, nor in the blast environment row.
// A real key beside it, a real password and a remote host stay findings.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { checkSecrets } from '../posture/secrets';
import { runBlast } from '../cli/commands/blast';
import { FAKE_GH_TOKEN } from './helpers/github-token';

// Built from parts so no connection string sits in this file as one token.
const url = (user: string, password: string, host: string) =>
  `${'postgres' + 'ql'}://${user}:${password}@${host}/app`;
const LOCAL_DEFAULT = url('postgres', 'postgres', 'localhost:5432');
const REAL_PASSWORD = ['Xk9v2', 'LmQp8', 'Rt4w'].join('');
const DB_PATTERN = 'Database Connection String';

let home: string;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-local-db-'));
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

const plaintext = (env: Record<string, string> = {}) =>
  checkSecrets({ home, cwd: home, env }).find((f) => /plaintext secret/.test(f.title));
const envRow = (env: Record<string, string>) =>
  checkSecrets({ home, cwd: home, env }).find((f) => /environment variable/.test(f.title));

describe('posture: plaintext secrets on disk', () => {
  it('a .env holding only a local default database URL is not a finding', () => {
    fs.writeFileSync(path.join(home, '.env'), `DATABASE_URL=${LOCAL_DEFAULT}\nPORT=3000\n`);
    expect(checkSecrets({ home, cwd: home, env: {} })).toEqual([]);
  });

  it('a real key beside the URL is the finding, named by its own pattern', () => {
    fs.writeFileSync(
      path.join(home, '.env'),
      `DATABASE_URL=${LOCAL_DEFAULT}\nGITHUB_TOKEN=${FAKE_GH_TOKEN}\n`
    );
    const f = plaintext();
    expect(f?.severity).toBe('critical');
    expect(f?.title).toBe('1 plaintext secret on disk');
    expect(f?.detail.join(' ')).toContain('GitHub Token');
    expect(f?.detail.join(' ')).not.toContain(DB_PATTERN);
  });

  it.each([
    ['a real password on this machine', url('app', REAL_PASSWORD, 'localhost:5432')],
    ['a default password on a remote host', url('postgres', 'postgres', 'db.example-corp.test')],
  ])('%s is still a finding', (_name, value) => {
    fs.writeFileSync(path.join(home, '.env'), `DATABASE_URL=${value}\n`);
    expect(plaintext()?.detail.join(' ')).toContain(DB_PATTERN);
  });
});

describe('posture: secrets in the environment', () => {
  it('a variable holding a local default database URL is not a finding', () => {
    expect(envRow({ DATABASE_URL: LOCAL_DEFAULT })).toBeUndefined();
  });

  it('a variable holding a real password is', () => {
    const f = envRow({ DATABASE_URL: url('app', REAL_PASSWORD, 'localhost:5432') });
    expect(f?.detail.join(' ')).toContain(`DATABASE_URL (${DB_PATTERN})`);
  });
});

describe('blast: the environment row', () => {
  const KEYS = ['NODE9_TEST_LOCAL_DB', 'NODE9_TEST_REAL_DB'];
  afterEach(() => {
    for (const k of KEYS) delete process.env[k];
  });

  it('counts a real password and leaves out a local default database URL', () => {
    const before = runBlast();
    process.env.NODE9_TEST_LOCAL_DB = LOCAL_DEFAULT;
    const withLocal = runBlast();
    expect(withLocal.envFindings.map((e) => e.key)).not.toContain('NODE9_TEST_LOCAL_DB');
    expect(withLocal.score).toBe(before.score);

    process.env.NODE9_TEST_REAL_DB = url('app', REAL_PASSWORD, 'localhost:5432');
    const withReal = runBlast();
    expect(withReal.envFindings).toContainEqual({
      key: 'NODE9_TEST_REAL_DB',
      patternName: DB_PATTERN,
    });
  });
});
