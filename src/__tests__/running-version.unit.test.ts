/**
 * A running daemon reports the version it started with, not the version on
 * disk at the moment it reports.
 *
 * Homebrew deletes the old version's folder on upgrade. The daemon that was
 * still running from it read its version at every heartbeat, found no
 * package.json, and reported 0.0.0; its policy pull dropped the version
 * header. An npm upgrade in place is the opposite lie: the same path holds
 * the NEW package.json while the old code keeps running.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import fs from 'fs';
import path from 'path';
import { buildHeartbeatBody } from '../daemon/heartbeat';
import { buildPolicyPullHeaders, cacheFromSyncBody, safeNode9Version } from '../daemon/sync';

const STARTED_AS = (
  JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../package.json'), 'utf-8')) as {
    version: string;
  }
).version;

const realRead = fs.readFileSync;

/** From here on, every package.json reads as `content` (null: it is gone). */
function packageJsonBecomes(content: string | null): void {
  vi.spyOn(fs, 'readFileSync').mockImplementation(((
    file: fs.PathOrFileDescriptor,
    ...rest: unknown[]
  ) => {
    if (typeof file === 'string' && path.basename(file) === 'package.json') {
      if (content === null) {
        throw Object.assign(new Error(`ENOENT: ${file}`), { code: 'ENOENT' });
      }
      return content;
    }
    return (realRead as (...a: unknown[]) => unknown)(file, ...rest);
  }) as typeof fs.readFileSync);
}

const reported = () => ({
  heartbeat: buildHeartbeatBody(() => ({})).cliVersion,
  header: buildPolicyPullHeaders('n9_live_abc', undefined, safeNode9Version())['X-Node9-Version'],
  // The next build syncs in full when another version wrote the cache.
  cache: cacheFromSyncBody({ rules: [] } as unknown as Parameters<typeof cacheFromSyncBody>[0])
    .writtenBy,
});
const asStarted = { heartbeat: STARTED_AS, header: STARTED_AS, cache: STARTED_AS };

afterEach(() => vi.restoreAllMocks());

describe('the version a running daemon reports', () => {
  it('is its own while its folder exists', () => {
    expect(reported()).toEqual(asStarted);
  });

  it('stays its own after the upgrade deleted its folder', () => {
    packageJsonBecomes(null);
    expect(reported()).toEqual(asStarted);
  });

  it('stays its own after an upgrade in place put a newer package.json there', () => {
    packageJsonBecomes(JSON.stringify({ name: '@node9/proxy', version: '99.0.0' }));
    expect(reported()).toEqual(asStarted);
  });
});
