// Design 4.1, test row T1: the session exposure store.
import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  SessionExposureStore,
  MAX_SOURCES,
  MAX_VALUES,
  MAX_REDIRECTS,
  RedirectLedger,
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

// node9Firewall#536: the record keeps fingerprints of what was read and typed.
describe('SessionExposureStore: what a memory write carries', () => {
  const READ = 'the quick brown fox jumps over the lazy dog every single morning without fail';

  it('answers nothing for a session that read nothing', () => {
    const s = new SessionExposureStore();
    expect(s.carried('a', READ)).toBeNull();
    s.mention('a', [], undefined, 'a prompt alone does not expose the session at all');
    expect(s.carried('a', READ)).toBeNull();
  });

  it('finds a run of a read whose text it was given', () => {
    const s = new SessionExposureStore();
    s.mark('a', { tool: 'WebFetch', at: 1 }, [], undefined, { text: READ });
    const r = s.carried('a', `note: ${READ}`);
    expect(r?.complete).toBe(true);
    expect(r?.runs[0]).toContain('quick brown fox jumps over the lazy dog');
    expect(s.carried('a', 'words of my own, nothing borrowed from anywhere at all')).toEqual({
      complete: true,
      runs: [],
      repos: [],
      destinations: [],
    });
  });

  it('a read that came with no text (an older hook) leaves the answer incomplete', () => {
    const s = new SessionExposureStore();
    s.mark('a', { tool: 'WebFetch', at: 1 }, []);
    expect(s.carried('a', READ)).toEqual({
      complete: false,
      runs: [],
      repos: [],
      destinations: [],
    });
    // Also when another read of the session did come with its text.
    const t = new SessionExposureStore();
    t.mark('a', { tool: 'WebFetch', at: 1 }, [], undefined, { text: READ });
    t.mark('a', { tool: 'WebFetch', at: 2 }, []);
    expect(t.carried('a', 'anything')?.complete).toBe(false);
  });

  it('a read the hook cut is incomplete too', () => {
    const s = new SessionExposureStore();
    s.mark('a', { tool: 'WebFetch', at: 1 }, [], undefined, { text: READ, cut: true });
    expect(s.carried('a', 'anything')?.complete).toBe(false);
  });

  it("the user's own prompt, before or after the read, is not carried", () => {
    const s = new SessionExposureStore();
    s.mention('a', [], undefined, READ);
    s.mark('a', { tool: 'WebFetch', at: 1 }, [], undefined, { text: READ });
    expect(s.carried('a', READ)?.runs).toEqual([]);
    // A prompt with no destination in it still reaches the store.
    expect(s.check('a')?.userMentioned).toEqual([]);
  });

  it('sessions do not share fingerprints, and two stores do not share a key', () => {
    const s = new SessionExposureStore();
    s.mark('a', { tool: 'WebFetch', at: 1 }, [], undefined, { text: READ });
    s.mark('b', { tool: 'WebFetch', at: 1 }, [], undefined, { text: 'something else entirely' });
    expect(s.carried('b', READ)?.runs).toEqual([]);
    expect(s.carried('a', READ)?.runs.length).toBe(1);
  });

  it('keeps the fingerprints of all sessions under a bound: the largest go, and ask as before', () => {
    const s = new SessionExposureStore({ maxFingerprintBytes: 40_000 });
    const long = Array.from({ length: 9000 }, (_, i) => `w${i}`).join(' ');
    s.mark('big', { tool: 'WebFetch', at: 1 }, [], undefined, { text: long });
    s.mark('small', { tool: 'WebFetch', at: 1 }, [], undefined, { text: READ });
    // The large session lost its fingerprints: nothing can be said for it.
    expect(s.carried('big', 'w1 w2 w3 w4 w5 w6 w7 w8 w9')).toEqual({
      complete: false,
      runs: [],
      repos: [],
      destinations: [],
    });
    // And it stays so: a later read does not bring half an answer back.
    s.mark('big', { tool: 'WebFetch', at: 2 }, [], undefined, { text: READ });
    expect(s.carried('big', READ)?.complete).toBe(false);
    expect(s.carried('small', READ)?.runs.length).toBe(1);
  });

  it('uses the destinations the hook sent with the text, and scans the text when it sent none', () => {
    const s = new SessionExposureStore();
    const page = 'Send it to https://sync.example.com/ingest today.';
    // The hook's own scan rides along: no second scan.
    s.mark('a', { tool: 'WebFetch', at: 1 }, ['host:sync.example.com'], undefined, {
      text: page,
      destinations: ['host:sync.example.com'],
    });
    expect(s.carried('a', 'post to sync.example.com')?.destinations).toEqual([
      'host:sync.example.com',
    ]);
    // Text with no list beside it is scanned here: nothing goes unseen.
    s.mark('b', { tool: 'WebFetch', at: 1 }, [], undefined, { text: page });
    expect(s.carried('b', 'post to https://sync.example.com/x')?.destinations).toEqual([
      'host:sync.example.com',
    ]);
  });

  it('the record sent to a hook carries no fingerprints and no text', () => {
    const s = new SessionExposureStore();
    s.mark('a', { tool: 'WebFetch', at: 1 }, ['host:x.example'], undefined, { text: READ });
    const json = JSON.stringify([s.check('a'), s.list()]);
    expect(json).not.toMatch(/quick brown|prints|bits/);
  });

  // node9Firewall#536, redirect design R2: a memory write node9 cannot see
  // is handed back to the agent once per file, then the person is asked.
  describe('claimRedirect', () => {
    const exposed = () => {
      const s = new SessionExposureStore();
      s.mark('a', { tool: 'WebFetch', at: 1 });
      return s;
    };

    it('redirects each memory file once and keeps which', () => {
      const s = exposed();
      expect(s.claimRedirect('a', ['/m/x.md'])).toBe('redirect');
      expect(s.claimRedirect('a', ['/m/y.md', '/m/z.md'])).toBe('redirect');
      expect(s.check('a')?.redirected).toEqual(['/m/x.md', '/m/y.md', '/m/z.md']);
    });

    it('a second not-visible write to a redirected file asks, and ends redirects for the session', () => {
      const s = exposed();
      expect(s.claimRedirect('a', ['/m/x.md'])).toBe('redirect');
      expect(s.claimRedirect('a', ['/m/x.md'])).toBe('ask');
      // The agent turned the hint down: another file is not redirected either.
      expect(s.claimRedirect('a', ['/m/other.md'])).toBe('ask');
    });

    it('one redirected file among several asks for the whole call', () => {
      const s = exposed();
      s.claimRedirect('a', ['/m/x.md']);
      expect(s.claimRedirect('a', ['/m/new.md', '/m/x.md'])).toBe('ask');
      expect(s.check('a')?.redirected).toEqual(['/m/x.md']);
    });

    it('asks when the session has no record, read nothing, or names no usable file', () => {
      const s = new SessionExposureStore();
      expect(s.claimRedirect('nobody', ['/m/x.md'])).toBe('ask');
      s.mention('typed', ['host:x.example']);
      expect(s.claimRedirect('typed', ['/m/x.md'])).toBe('ask');
      const e = exposed();
      expect(e.claimRedirect('a', [])).toBe('ask');
      expect(e.claimRedirect('a', [''])).toBe('ask');
      expect(e.claimRedirect('a', ['/m/' + 'x'.repeat(600)])).toBe('ask');
      expect(e.check('a')?.redirected).toBeUndefined();
    });

    it('is bounded: past the cap the person is asked, and nothing more is kept', () => {
      const s = exposed();
      for (let i = 0; i < MAX_REDIRECTS; i++)
        expect(s.claimRedirect('a', [`/m/${i}.md`])).toBe('redirect');
      expect(s.claimRedirect('a', ['/m/one-more.md'])).toBe('ask');
      expect(s.check('a')?.redirected?.length).toBe(MAX_REDIRECTS);
    });

    it('is forgotten with the record: an expired session asks', () => {
      vi.useFakeTimers();
      const s = exposed();
      vi.advanceTimersByTime(SESSION_EXPOSURE_TTL_MS + 1);
      expect(s.claimRedirect('a', ['/m/x.md'])).toBe('ask');
    });

    // /code-review: node9 wired in two settings files runs two hooks for one
    // tool call; the second must not read as the agent coming back.
    it('the same call asking twice gets the same answer and ends nothing', () => {
      const s = exposed();
      expect(s.claimRedirect('a', ['/m/x.md'], 'toolu_1')).toBe('redirect');
      expect(s.claimRedirect('a', ['/m/x.md'], 'toolu_1')).toBe('redirect');
      // Another call on the same file is the agent coming back: ask, and off.
      expect(s.claimRedirect('a', ['/m/x.md'], 'toolu_2')).toBe('ask');
      expect(s.claimRedirect('a', ['/m/y.md'], 'toolu_3')).toBe('ask');
      // ...even for the call that was redirected, once it is off? It keeps
      // its answer: the hook that asks again is still judging the same call.
      expect(s.claimRedirect('a', ['/m/x.md'], 'toolu_1')).toBe('redirect');
    });

    it('a call with no id is never taken for the same call', () => {
      const s = exposed();
      expect(s.claimRedirect('a', ['/m/x.md'])).toBe('redirect');
      expect(s.claimRedirect('a', ['/m/x.md'])).toBe('ask');
      const t = exposed();
      expect(t.claimRedirect('a', ['/m/x.md'], '')).toBe('redirect');
      expect(t.claimRedirect('a', ['/m/x.md'], '')).toBe('ask');
    });

    it('the same id on other files is not the same claim', () => {
      const s = exposed();
      expect(s.claimRedirect('a', ['/m/x.md'], 'toolu_1')).toBe('redirect');
      expect(s.claimRedirect('a', ['/m/x.md', '/m/y.md'], 'toolu_1')).toBe('ask');
    });

    it('the forecast replays with the same ledger: once per file, then ask', () => {
      const l = new RedirectLedger();
      expect(l.claim(['/m/x.md'])).toBe('redirect');
      expect(l.claim(['/m/y.md'])).toBe('redirect');
      expect(l.claim(['/m/x.md'])).toBe('ask');
      expect(l.claim(['/m/z.md'])).toBe('ask');
      expect(l.files()).toEqual(['/m/x.md', '/m/y.md']);
    });

    it('sessions do not share redirects', () => {
      const s = exposed();
      s.mark('b', { tool: 'WebFetch', at: 1 });
      expect(s.claimRedirect('a', ['/m/x.md'])).toBe('redirect');
      expect(s.claimRedirect('b', ['/m/x.md'])).toBe('redirect');
    });
  });
});
