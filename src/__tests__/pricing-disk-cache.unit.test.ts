// Regression: pricingFor read ONLY the async-primed memCache + the bundled
// snapshot — never the on-disk LiteLLM cache. So the synchronous `node9 report`
// CLI (which doesn't prime) fell back to bundled, where a model absent from the
// snapshot (e.g. gpt-5.4-mini) prefix-matches plain gpt-5 and is mispriced —
// while the cloud (primed) used the real rate. Manual testing against the cloud
// Report caught exactly this. pricingFor now reads the on-disk cache (the SAME
// table the cloud uses) once, synchronously, so local prices match the cloud.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { pricingFor, _resetPricingCache } from '../pricing/litellm';

let tmpHome: string;

beforeEach(() => {
  tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-pricing-disk-'));
  vi.spyOn(os, 'homedir').mockReturnValue(tmpHome);
  _resetPricingCache();
});

afterEach(() => {
  vi.restoreAllMocks();
  _resetPricingCache();
  fs.rmSync(tmpHome, { recursive: true, force: true });
});

function writeCache(prices: Record<string, [number, number, number, number]>, ageMs = 0): void {
  const dir = path.join(tmpHome, '.node9');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'model-pricing.json'),
    JSON.stringify({ fetchedAt: new Date(Date.now() - ageMs).toISOString(), prices })
  );
}

function cacheFile(): string {
  return path.join(tmpHome, '.node9', 'model-pricing.json');
}

describe('pricingFor — reads the on-disk cache on the sync path (local == cloud)', () => {
  it('keeps exact lookup independent of memoized prefix lookup', () => {
    expect(pricingFor('gpt-5-unknown')).not.toBeNull();
    expect(pricingFor('gpt-5-unknown', { exact: true })).toBeNull();
    expect(pricingFor('gpt-5-unknown')).not.toBeNull();
  });

  it('prefers a refreshed disk rate over the bundled Codex rate', () => {
    writeCache({ 'gpt-5.4-mini': [0.8e-6, 4.8e-6, 0, 0.08e-6] });
    const p = pricingFor('gpt-5.4-mini');
    expect(p).toEqual([0.8e-6, 4.8e-6, 0, 0.08e-6]);
    expect(p![0]).not.toBe(1.25e-6); // the bundled gpt-5 fallback ($1.25/M)
  });

  it('uses the current bundled Codex rate when there is no disk cache', () => {
    const p = pricingFor('gpt-5.4-mini');
    expect(p![0]).toBe(0.75e-6); // exact bundled gpt-5.4-mini rate
  });

  it('USES a stale disk cache rather than reaching past it for something older', () => {
    // This used to assert the opposite, and that assertion was the bug.
    //
    // On 2026-09-01 the cache was 29h old — one TTL past. The sync CLI path
    // discarded it and fell back to BUNDLED_PRICING, a hand-maintained table
    // that stops at claude-opus-4-7. Every opus-5 and fable-5 row then priced
    // at nothing: 30 days of spend read $466 instead of $10,504. Same machine,
    // same data, same code, 95% of the money gone with no warning.
    //
    // A day-old LiteLLM snapshot is a slightly dated price. The bundled table
    // is a table that has never heard of the model. Preferring the second is
    // strictly worse, and the TTL should govern WHEN TO REFETCH, not whether
    // what we already have is usable.
    //
    // Safe because only ensurePricingLoaded (async — daemon and upload paths)
    // enforces the TTL, and it refetches when it trips. Fresh prices are
    // always on their way.
    writeCache({ 'gpt-5.4-mini': [0.8e-6, 4.8e-6, 0, 0.08e-6] }, 2 * 24 * 60 * 60 * 1000);
    const p = pricingFor('gpt-5.4-mini');
    expect(p![0]).toBe(0.8e-6); // stale disk value differs from the bundled rate
    expect(p![0]).not.toBe(1.25e-6);
  });

  it('still falls back to bundled when the cache is unreadable', () => {
    // Stale is usable; corrupt is not. The distinction has to survive.
    writeCache({ 'gpt-5.4-mini': [0.75e-6, 4.5e-6, 0, 0.075e-6] }, 0);
    fs.writeFileSync(cacheFile(), 'not json{{{');
    const p = pricingFor('gpt-5.4-mini');
    expect(p![0]).toBe(0.75e-6);
  });
});

// A first `npx node9-ai scan` has no disk cache: the bundled table is the only
// price source, so it has to carry the models people run today.
describe('bundled table covers the current Claude models', () => {
  // [model id as a transcript writes it, input USD/token, output USD/token, cache read USD/token]
  const CURRENT: Array<[string, number, number, number]> = [
    ['claude-opus-4-8', 5e-6, 25e-6, 0.5e-6],
    ['claude-opus-5', 5e-6, 25e-6, 0.5e-6],
    ['claude-opus-5-5', 4e-6, 20e-6, 0.2e-6],
    ['claude-opus-5-6', 4e-6, 20e-6, 0.2e-6],
    ['claude-sonnet-5', 2e-6, 10e-6, 0.2e-6],
    ['claude-sonnet-5-5', 2e-6, 10e-6, 0.1e-6],
    ['claude-sonnet-5-6', 2e-6, 10e-6, 0.1e-6],
    ['claude-haiku-4-5-20251001', 1e-6, 5e-6, 0.1e-6],
    ['claude-haiku-5-5', 0.1e-6, 0.5e-6, 0.01e-6],
    ['claude-fable-5', 10e-6, 50e-6, 1e-6],
    ['claude-fable-5-1', 10e-6, 50e-6, 0.25e-6],
    ['claude-fable-5-2', 8e-6, 40e-6, 0.2e-6],
    ['claude-mythos-5', 10e-6, 50e-6, 1e-6],
    ['claude-mythos-5-1', 10e-6, 50e-6, 0.25e-6],
    ['claude-mythos-5-2', 8e-6, 40e-6, 0.2e-6],
  ];

  it.each(CURRENT)('%s is priced with no disk cache', (model, input, output, cacheRead) => {
    expect(fs.existsSync(cacheFile())).toBe(false);
    const p = pricingFor(model);
    expect(p).not.toBeNull();
    expect(p![0]).toBeCloseTo(input, 12);
    expect(p![1]).toBeCloseTo(output, 12);
    expect(p![3]).toBeCloseTo(cacheRead, 12);
  });

  it('prices a cache write at 1.25x the input price for every current model', () => {
    for (const [model] of CURRENT) {
      const p = pricingFor(model)!;
      expect(p[2]).toBeCloseTo(p[0] * 1.25, 12);
    }
  });
});

describe('an exact bundled key beats a prefix guess from the disk cache', () => {
  it('prices a model the cache does not carry yet from its own bundled row', () => {
    // The cache knows the older sibling only. Prefix matching inside the cache
    // used to answer first and price the new model as the old one.
    writeCache({ 'claude-opus-5': [5e-6, 25e-6, 6.25e-6, 0.5e-6] });
    expect(pricingFor('claude-opus-5-6')).toEqual([4e-6, 20e-6, 5e-6, 0.2e-6]);
  });

  it('still lets an exact cache key win over the bundled row', () => {
    writeCache({ 'claude-opus-5-6': [3e-6, 15e-6, 3.75e-6, 0.15e-6] });
    expect(pricingFor('claude-opus-5-6')).toEqual([3e-6, 15e-6, 3.75e-6, 0.15e-6]);
  });

  it('still prefix-matches inside the cache when no source has the exact key', () => {
    writeCache({ 'claude-newfamily-9': [7e-6, 35e-6, 8.75e-6, 0.7e-6] });
    expect(pricingFor('claude-newfamily-9-1')).toEqual([7e-6, 35e-6, 8.75e-6, 0.7e-6]);
  });
});

// Opus 4 and 4.1 cost three times what Opus 4.5 and later cost (Anthropic's
// pricing page, read 2026-12-25). LiteLLM no longer lists the two under their
// plain names, so the bundled row is their price with or without a cache.
describe('Opus 4 and 4.1 keep their own price', () => {
  const FIRST_OPUS_4 = [15e-6, 75e-6, 18.75e-6, 1.5e-6];

  it.each([
    'claude-opus-4',
    'claude-opus-4-20250514',
    'claude-opus-4-1',
    'claude-opus-4-1-20250805',
  ])('%s is priced at 15 / 75 USD per million tokens with no disk cache', (model) => {
    expect(pricingFor(model)).toEqual(FIRST_OPUS_4);
  });

  it('is priced the same when the cache carries only the later models', () => {
    writeCache({ 'claude-opus-4-5': [5e-6, 25e-6, 6.25e-6, 0.5e-6] });
    expect(pricingFor('claude-opus-4-1-20250805')).toEqual(FIRST_OPUS_4);
    expect(pricingFor('claude-opus-4-20250514')).toEqual(FIRST_OPUS_4);
  });

  it.each(['claude-opus-4-5', 'claude-opus-4-6', 'claude-opus-4-7-20260416', 'claude-opus-4-8'])(
    '%s stays at 5 / 25 USD per million tokens',
    (model) => {
      expect(pricingFor(model)).toEqual([5e-6, 25e-6, 6.25e-6, 0.5e-6]);
    }
  );
});

// Copilot and Cursor write a Claude version with a dot. Read as written, the
// name only prefix-matches the family's first row, which is another model.
describe('a Claude version written with a dot is priced as its dashed name', () => {
  it.each([
    ['claude-opus-4.5', 'claude-opus-4-5'],
    ['claude-opus-4.7', 'claude-opus-4-7'],
    ['claude-sonnet-4.6', 'claude-sonnet-4-6'],
    ['claude-haiku-4.5', 'claude-haiku-4-5'],
    ['claude-opus-5.6', 'claude-opus-5-6'],
    ['claude-3.5-sonnet', 'claude-3-5-sonnet'],
  ])('%s has the price of %s', (dotted, dashed) => {
    expect(pricingFor(dotted)).not.toBeNull();
    expect(pricingFor(dotted)).toEqual(pricingFor(dashed));
  });

  it('claude-opus-4.5 is not priced as Opus 4', () => {
    expect(pricingFor('claude-opus-4.5')![0]).toBe(5e-6);
  });

  it('claude-haiku-4.5 is priced as Haiku 4.5', () => {
    expect(pricingFor('claude-haiku-4.5')).toEqual([1e-6, 5e-6, 1.25e-6, 0.1e-6]);
  });

  it('takes the cache row of the dashed name when the cache has one', () => {
    writeCache({ 'claude-haiku-4-5': [1.1e-6, 5.5e-6, 1.375e-6, 0.11e-6] });
    expect(pricingFor('claude-haiku-4.5')).toEqual([1.1e-6, 5.5e-6, 1.375e-6, 0.11e-6]);
  });

  it('a name the cache carries with its dot is read as written', () => {
    writeCache({ 'claude-haiku-4.5': [2e-6, 9e-6, 2.5e-6, 0.2e-6] });
    expect(pricingFor('claude-haiku-4.5')).toEqual([2e-6, 9e-6, 2.5e-6, 0.2e-6]);
  });

  it('leaves the dot of another vendor alone', () => {
    expect(pricingFor('gpt-5.4-mini')![0]).toBe(0.75e-6);
    expect(pricingFor('gpt-5.4-mini', { exact: true })![0]).toBe(0.75e-6);
  });
});
