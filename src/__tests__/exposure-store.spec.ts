// Design 4.1, test row T1: the session exposure store.
import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  SessionExposureStore,
  MAX_SOURCES,
  MAX_VALUES,
  SESSION_EXPOSURE_TTL_MS,
} from '../daemon/exposure-store';

afterEach(() => vi.useRealTimers());

describe('SessionExposureStore', () => {
  it('is exposed only after a source was read; mentions alone do not expose', () => {
    const s = new SessionExposureStore();
    s.mention('a', ['email:dani@example.com']);
    expect(s.check('a')).toBeNull();
    expect(s.list()).toEqual([]);
    s.mark('a', { tool: 'WebFetch', at: 1, eid: 'evt-read-1' }, ['host:evil.test']);
    const r = s.check('a');
    expect(r?.sources.map((x) => x.tool)).toEqual(['WebFetch']);
    // fw#318 2b: the read's audit eid rides with the source, for the edge.
    expect(r?.sources[0].eid).toBe('evt-read-1');
    expect(r?.destinations).toEqual(['host:evil.test']);
    expect(r?.userMentioned).toEqual(['email:dani@example.com']);
  });

  it('merges destinations across reads and caps them', () => {
    const s = new SessionExposureStore();
    s.mark('a', { tool: 'mcp__gmail__get_message', server: 'gmail', at: 1 }, ['email:x@y.z']);
    s.mark('a', { tool: 'mcp__gmail__get_message', server: 'gmail', at: 2 }, [
      'email:x@y.z',
      'iban:GB1',
    ]);
    expect(s.check('a')?.destinations.sort()).toEqual(['email:x@y.z', 'iban:GB1']);
    s.mark(
      'a',
      { tool: 'WebFetch', at: 3 },
      Array.from({ length: 500 }, (_, i) => `host:h${i}.x`)
    );
    expect(s.check('a')?.destinations.length).toBe(MAX_VALUES);
  });

  it('keeps the newest sources only', () => {
    const s = new SessionExposureStore();
    for (let i = 0; i < MAX_SOURCES + 5; i++) s.mark('a', { tool: `t${i}`, at: i });
    const r = s.check('a')!;
    expect(r.sources.length).toBe(MAX_SOURCES);
    expect(r.sources[0].tool).toBe('t5');
  });

  it('approve records keys; a dead session cannot be approved', () => {
    const s = new SessionExposureStore();
    expect(s.approve('a', ['x|y'])).toBe(false);
    s.mark('a', { tool: 'WebFetch', at: 1 });
    expect(s.approve('a', ['mcp__gmail__send_email|email:x@y.z'])).toBe(true);
    expect(s.check('a')?.approved).toEqual(['mcp__gmail__send_email|email:x@y.z']);
  });

  it('expires on the TTL and refreshes on every read', () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_000_000);
    const s = new SessionExposureStore();
    s.mark('a', { tool: 'WebFetch', at: 1 });
    vi.setSystemTime(1_000_000 + SESSION_EXPOSURE_TTL_MS - 1000);
    expect(s.check('a')).not.toBeNull();
    s.mark('a', { tool: 'WebFetch', at: 2 });
    vi.setSystemTime(1_000_000 + SESSION_EXPOSURE_TTL_MS + 1000);
    expect(s.check('a')).not.toBeNull();
    vi.setSystemTime(1_000_000 + 2 * SESSION_EXPOSURE_TTL_MS + 1000);
    expect(s.check('a')).toBeNull();
    expect(s.list()).toEqual([]);
  });

  it('fw#536: the own-repositories list is kept once, from the first read on', () => {
    const s = new SessionExposureStore();
    // not exposed yet (a mention alone): nothing to attach a list to
    s.mention('a', ['email:dani@example.com']);
    expect(s.setOwnRepos('a', ['github.com/o/api'])).toBe(false);
    // the first read says so; later reads do not
    expect(s.mark('a', { tool: 'WebFetch', at: 1 })).toBe(true);
    expect(s.check('a')?.ownRepos).toBeUndefined();
    expect(s.mark('a', { tool: 'WebFetch', at: 2 })).toBe(false);
    expect(s.setOwnRepos('a', ['github.com/o/api', 'github.com/o/api', ''])).toBe(true);
    expect(s.check('a')?.ownRepos).toEqual(['github.com/o/api']);
    // a repository cloned after the read cannot join the list
    expect(s.setOwnRepos('a', ['github.com/o/api', 'github.com/attacker/x'])).toBe(false);
    expect(s.check('a')?.ownRepos).toEqual(['github.com/o/api']);
    expect(s.list()[0].ownRepos).toEqual(['github.com/o/api']);
    // an empty list is a list: nothing is the user's own, and it stays so
    expect(s.mark('b', { tool: 'WebFetch', at: 1 })).toBe(true);
    expect(s.setOwnRepos('b', [])).toBe(true);
    expect(s.setOwnRepos('b', ['github.com/o/api'])).toBe(false);
    expect(s.check('b')?.ownRepos).toEqual([]);
    expect(s.setOwnRepos('unknown', ['github.com/o/api'])).toBe(false);
    expect(s.mark('', { tool: 'WebFetch', at: 1 })).toBe(false);
  });

  it('fw#536: a record that expired starts again with a new list', () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_000_000);
    const s = new SessionExposureStore();
    expect(s.mark('a', { tool: 'WebFetch', at: 1 })).toBe(true);
    s.setOwnRepos('a', ['github.com/o/api']);
    vi.setSystemTime(1_000_000 + SESSION_EXPOSURE_TTL_MS + 1000);
    expect(s.mark('a', { tool: 'WebFetch', at: 2 })).toBe(true);
    expect(s.check('a')?.ownRepos).toBeUndefined();
    expect(s.setOwnRepos('a', ['github.com/o/web'])).toBe(true);
  });

  it('clear and empty ids', () => {
    const s = new SessionExposureStore();
    s.mark('', { tool: 'WebFetch', at: 1 });
    expect(s.list()).toEqual([]);
    s.mark('a', { tool: 'WebFetch', at: 1 });
    expect(s.clearSession('a')).toBe(true);
    expect(s.clearSession('a')).toBe(false);
  });
});
