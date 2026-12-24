// A database URL for this machine with a default password is left out of the
// secrets the history report counts. Everything else stays a finding.
import { describe, it, expect } from 'vitest';
import { isLocalDefaultDbUrl, scrubLocalDefaultDbUrls } from '../cli/commands/scan-local-defaults';
import { scanArgs } from '../dlp';
import { FAKE_GH_TOKEN } from './helpers/github-token';

// Built from parts so no connection string sits in this file as one token.
const url = (scheme: string, user: string, password: string, host: string, rest = '/app') =>
  `${scheme}://${user}:${password}@${host}${rest}`;
const PG = 'postgres' + 'ql';
const REAL_PASSWORD = ['Xk9v2', 'LmQp8', 'Rt4w'].join('');

describe('which database URLs are a local default', () => {
  it.each([
    ['postgres', 'postgres', 'localhost'],
    ['root', 'root', '127.0.0.1'],
    ['app', 'app', '127.8.0.1'],
    ['guest', 'guest', '[::1]'],
    ['user', 'pass', '0.0.0.0'],
    ['admin', 'ADMIN', 'LOCALHOST'],
    ['app', 'postgres', 'host.docker.internal'],
    ['', 'redis', 'localhost'],
  ])('%s:%s@%s is one', (user, password, host) => {
    expect(isLocalDefaultDbUrl(user, password, host)).toBe(true);
  });

  it.each([
    ['a real password on this machine', 'app', REAL_PASSWORD, 'localhost'],
    ['a default password on a remote host', 'postgres', 'postgres', 'db.example-corp.test'],
    ['a default password on a compose service name', 'postgres', 'postgres', 'db'],
    ['a default password on a private address', 'root', 'root', '10.0.0.5'],
    ['a host that only starts like this machine', 'root', 'root', 'localhost.example.test'],
    ['an empty user with a real password', '', REAL_PASSWORD, 'localhost'],
  ])('%s is not', (_name, user, password, host) => {
    expect(isLocalDefaultDbUrl(user, password, host)).toBe(false);
  });
});

describe('scrubbing before the leak scan', () => {
  const local = url(PG, 'postgres', 'postgres', 'localhost:5432');

  it('the DLP scan reads a local default URL as a credential until it is scrubbed', () => {
    // The premise: without the scrub this text is a finding.
    expect(scanArgs({ text: `DATABASE_URL=${local}` })?.patternName).toBe(
      'Database Connection String'
    );
    expect(scanArgs(scrubLocalDefaultDbUrls({ text: `DATABASE_URL=${local}` }))).toBeNull();
  });

  it('keeps the text around the URL and leaves a marker in its place', () => {
    const out = scrubLocalDefaultDbUrls({ text: `a ${local} b` }).text;
    expect(out.startsWith('a postgres [local-default-db-url]')).toBe(true);
    expect(out.endsWith(' b')).toBe(true);
    expect(out).not.toContain('postgres:postgres');
  });

  it('a real key beside a local default URL is still found', () => {
    const text = `DATABASE_URL=${local}\nGH_TOKEN=${FAKE_GH_TOKEN}`;
    expect(scanArgs(scrubLocalDefaultDbUrls({ text }))?.patternName).toBe('GitHub Token');
  });

  it('a token written in the user part of a local default URL is still found', () => {
    const text = url(PG, FAKE_GH_TOKEN, 'postgres', 'localhost:5432');
    expect(scanArgs(scrubLocalDefaultDbUrls({ text }))?.patternName).toBe('GitHub Token');
  });

  it('a real password on this machine stays a finding', () => {
    const text = url(PG, 'app', REAL_PASSWORD, 'localhost:5432');
    expect(scanArgs(scrubLocalDefaultDbUrls({ text }))?.patternName).toBe(
      'Database Connection String'
    );
  });

  it('a default password on a remote host stays a finding', () => {
    const text = url(PG, 'postgres', 'postgres', 'db.example-corp.test:5432');
    expect(scanArgs(scrubLocalDefaultDbUrls({ text }))?.patternName).toBe(
      'Database Connection String'
    );
  });

  it('reads nested arguments, and other schemes', () => {
    const input = {
      command: `redis-cli -u ${url('redis', 'default', 'redis', '127.0.0.1:6379', '/0')}`,
      env: [{ value: url('mysql', 'root', 'root', 'localhost:3306') }],
    };
    expect(scanArgs(scrubLocalDefaultDbUrls(input))).toBeNull();
  });

  it('one real URL among local defaults is still found', () => {
    const input = {
      a: local,
      b: url(PG, 'app', REAL_PASSWORD, 'db.example-corp.test'),
    };
    const out = scrubLocalDefaultDbUrls(input);
    expect(out.a).toBe('postgres [local-default-db-url]:5432/app');
    expect(out.b).toBe(input.b);
    expect(scanArgs(out)?.patternName).toBe('Database Connection String');
  });

  it('text with no such URL comes back as it was', () => {
    const input = { command: 'ls -la', nested: [{ n: 1, ok: true, none: null }] };
    expect(scrubLocalDefaultDbUrls(input)).toEqual(input);
  });
});
