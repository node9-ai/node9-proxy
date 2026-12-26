// src/pricing/litellm.ts
//
// Model pricing source: LiteLLM's community-maintained JSON. Free, MIT-
// licensed, ~600 models covered. Updated by LiteLLM contributors within
// hours of provider price changes — much more accurate than hardcoded
// tables that drift every time Anthropic / OpenAI / Google ship a new
// model.
//
// Strategy:
//   1. Cache: ~/.node9/model-pricing.json with 1-day TTL.
//   2. On miss/expired: fetch from LiteLLM, validate via Zod, atomic-
//      write to cache.
//   3. On any fetch failure: fall back to BUNDLED_PRICING below — a
//      small static snapshot covering the major models. Means the
//      proxy works offline + on first run before fetch completes.
//
// The pricingFor(model) function used by costSync remains the public
// API; the underlying source is just smarter now.

import fs from 'fs';
import path from 'path';
import os from 'os';
import { HOOK_DEBUG_LOG } from '../audit/index.js';

const LITELLM_URL =
  'https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json';

/** USD-per-token tuple: [input, output, cacheWrite, cacheRead]. */
export type PricingTuple = readonly [number, number, number, number];

/**
 * Bundled fallback. Used when LiteLLM fetch fails AND the local cache
 * is missing/expired. Small, hand-curated snapshot of the most common
 * models the proxy will see — enough to compute *some* cost on a fresh
 * install before the first fetch lands. Values match LiteLLM's June
 * 2026 snapshot.
 *
 * Keys are LiteLLM-style model identifiers (no Anthropic date suffix).
 * Values are [in, out, cacheWrite, cacheRead] in USD-per-token.
 */
// Pricing source: LiteLLM (https://github.com/BerriAI/litellm) —
// direct-Anthropic-API entries, not Bedrock-marked-up.
//
// Opus 4 and 4.1 are $15/$75 per million tokens; Opus 4.5 and later are
// $5/$25 (Anthropic's pricing page, read 2026-12-25). LiteLLM no longer lists
// the first two under their plain names, so these rows are their only price.
const BUNDLED_PRICING: Record<string, PricingTuple> = {
  // Anthropic
  'claude-opus-4': [15e-6, 75e-6, 18.75e-6, 1.5e-6],
  'claude-opus-4-1': [15e-6, 75e-6, 18.75e-6, 1.5e-6],
  'claude-opus-4-5': [5e-6, 25e-6, 6.25e-6, 0.5e-6],
  'claude-opus-4-6': [5e-6, 25e-6, 6.25e-6, 0.5e-6],
  'claude-opus-4-7': [5e-6, 25e-6, 6.25e-6, 0.5e-6],
  'claude-sonnet-4': [3e-6, 15e-6, 3.75e-6, 0.3e-6],
  'claude-sonnet-4-5': [3e-6, 15e-6, 3.75e-6, 0.3e-6],
  'claude-sonnet-4-6': [3e-6, 15e-6, 3.75e-6, 0.3e-6],
  'claude-haiku-4': [0.8e-6, 4e-6, 1e-6, 0.08e-6],
  'claude-haiku-4-5': [1e-6, 5e-6, 1.25e-6, 0.1e-6],
  // The 4.8 and 5.x rows: Anthropic's pricing page (base input, output, 5-minute
  // cache write, cache hit), read 2026-12-24, and equal to the LiteLLM table for
  // every key LiteLLM carried that day. A first `npx` run has no disk cache, so
  // a model missing here has no price at all; pricing-disk-cache.unit.test.ts
  // pins this list. Haiku 5.5 is the price for prompts up to 100,000 tokens.
  'claude-opus-4-8': [5e-6, 25e-6, 6.25e-6, 0.5e-6],
  'claude-opus-5': [5e-6, 25e-6, 6.25e-6, 0.5e-6],
  'claude-opus-5-5': [4e-6, 20e-6, 5e-6, 0.2e-6],
  'claude-opus-5-6': [4e-6, 20e-6, 5e-6, 0.2e-6],
  'claude-sonnet-5': [2e-6, 10e-6, 2.5e-6, 0.2e-6],
  'claude-sonnet-5-5': [2e-6, 10e-6, 2.5e-6, 0.1e-6],
  'claude-sonnet-5-6': [2e-6, 10e-6, 2.5e-6, 0.1e-6],
  'claude-haiku-5-5': [0.1e-6, 0.5e-6, 0.125e-6, 0.01e-6],
  'claude-fable-5': [10e-6, 50e-6, 12.5e-6, 1e-6],
  'claude-fable-5-1': [10e-6, 50e-6, 12.5e-6, 0.25e-6],
  'claude-fable-5-2': [8e-6, 40e-6, 10e-6, 0.2e-6],
  'claude-mythos-5': [10e-6, 50e-6, 12.5e-6, 1e-6],
  'claude-mythos-5-1': [10e-6, 50e-6, 12.5e-6, 0.25e-6],
  'claude-mythos-5-2': [8e-6, 40e-6, 10e-6, 0.2e-6],
  'claude-3-7-sonnet': [3e-6, 15e-6, 3.75e-6, 0.3e-6],
  'claude-3-5-sonnet': [3e-6, 15e-6, 3.75e-6, 0.3e-6],
  'claude-3-5-haiku': [0.8e-6, 4e-6, 1e-6, 0.08e-6],
  'claude-3-haiku': [0.25e-6, 1.25e-6, 0.3e-6, 0.03e-6],
  // OpenAI. gpt-5 family + o-series copied from the live LiteLLM table
  // (verified 2026-06-14) — the bundled gpt-5 was stale at $10/$30 vs the real
  // $1.25/$10, and Codex models (gpt-5-codex etc.) were absent, so the offline
  // fallback mispriced every Codex session. See cost-codex.codexPriceFor.
  'gpt-4o': [5e-6, 15e-6, 0, 2.5e-6],
  'gpt-4o-mini': [0.15e-6, 0.6e-6, 0, 0.075e-6],
  'gpt-5': [1.25e-6, 10e-6, 0, 0.125e-6],
  'gpt-5-codex': [1.25e-6, 10e-6, 0, 0.125e-6],
  'gpt-5-mini': [0.25e-6, 2e-6, 0, 0.025e-6],
  // Codex offline rates checked against official OpenAI model pages, 2026-09-11.
  'gpt-5.1-codex': [1.25e-6, 10e-6, 0, 0.125e-6],
  'gpt-5.1-codex-max': [1.25e-6, 10e-6, 0, 0.125e-6],
  'gpt-5.1-codex-mini': [0.25e-6, 2e-6, 0, 0.025e-6],
  'gpt-5.2-codex': [1.75e-6, 14e-6, 0, 0.175e-6],
  'gpt-5.3-codex': [1.75e-6, 14e-6, 0, 0.175e-6],
  'gpt-5.4': [2.5e-6, 15e-6, 0, 0.25e-6],
  'gpt-5.4-mini': [0.75e-6, 4.5e-6, 0, 0.075e-6],
  'gpt-5.5': [5e-6, 30e-6, 0, 0.5e-6],
  'gpt-5.6-sol': [4e-6, 20e-6, 5e-6, 0.4e-6],
  'gpt-5.6-terra': [2e-6, 12e-6, 2.5e-6, 0.2e-6],
  'gpt-6-astra': [10e-6, 50e-6, 12.5e-6, 1e-6],
  o3: [2e-6, 8e-6, 0, 0.5e-6],
  'o4-mini': [1.1e-6, 4.4e-6, 0, 0.275e-6],
  // Google. Values copied from the live LiteLLM table (verified 2026-06-14)
  // so the bundled fallback prices the current Gemini tiers correctly offline
  // — the local cost readers were carrying a stale hardcoded copy where
  // gemini-2.5-flash read $0.15/$0.60 vs the real $0.30/$2.50 (~4× under on
  // output). See cost-gemini.geminiPriceFor (the single Gemini price source).
  'gemini-2.5-pro': [1.25e-6, 10e-6, 0, 0.125e-6],
  'gemini-2.5-flash': [0.3e-6, 2.5e-6, 0, 0.03e-6],
  'gemini-2.0-flash': [0.075e-6, 0.3e-6, 0, 0],
  'gemini-1.5-pro': [1.25e-6, 5e-6, 0, 0],
};

const CACHE_FILE = () => path.join(os.homedir(), '.node9', 'model-pricing.json');
const TTL_MS = 24 * 60 * 60 * 1000; // 1 day

/** Cache file shape — fetchedAt for TTL, prices keyed by LiteLLM model name. */
interface PricingCache {
  fetchedAt: string;
  prices: Record<string, PricingTuple>;
}

/**
 * In-memory cache populated on first call. Saves repeated fs reads on
 * the hot path (every cost-sync run hits pricingFor multiple times).
 */
let memCache: Record<string, PricingTuple> | null = null;
let memCacheAt = 0;
// Whether pricingFor has already tried the on-disk cache this process. Lets the
// synchronous CLI path read the live LiteLLM table once without re-stat'ing the
// file on every model lookup.
let diskChecked = false;

/**
 * Strip the date suffix Anthropic appends to model IDs (e.g. `-20251101`)
 * and lowercase. Same normalisation costSync used before — kept so model
 * IDs match LiteLLM's keys.
 */
export function normalizeModel(raw: string): string {
  return raw.replace(/-\d{8}$/, '').toLowerCase();
}

/**
 * Read the cache file if fresh enough. Returns null on any error or if
 * older than TTL_MS. Silent failure: pricing is non-critical — we'd
 * rather fall back to bundled defaults than throw.
 */
function readCache(opts: { requireFresh: boolean }): Record<string, PricingTuple> | null {
  try {
    const raw = JSON.parse(fs.readFileSync(CACHE_FILE(), 'utf-8')) as PricingCache;
    if (
      typeof raw.fetchedAt !== 'string' ||
      typeof raw.prices !== 'object' ||
      raw.prices === null
    ) {
      return null;
    }
    const ageMs = Date.now() - new Date(raw.fetchedAt).getTime();
    // A clock skewed into the future means we cannot reason about age at all.
    if (!Number.isFinite(ageMs) || ageMs < 0) return null;
    if (opts.requireFresh && ageMs > TTL_MS) return null;
    return raw.prices;
  } catch {
    return null;
  }
}

/** Atomic write: tmpfile + rename. Same pattern as scan-watermark. */
function writeCache(prices: Record<string, PricingTuple>): void {
  try {
    const target = CACHE_FILE();
    const dir = path.dirname(target);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const tmp = target + '.tmp';
    const body: PricingCache = {
      fetchedAt: new Date().toISOString(),
      prices,
    };
    fs.writeFileSync(tmp, JSON.stringify(body) + '\n', 'utf-8');
    fs.renameSync(tmp, target);
  } catch (err) {
    try {
      fs.appendFileSync(
        HOOK_DEBUG_LOG,
        `[pricing] cache write failed: ${(err as Error).message}\n`
      );
    } catch {
      /* ignore */
    }
  }
}

/**
 * Convert LiteLLM's JSON shape into our [in, out, cacheWrite, cacheRead]
 * tuple. LiteLLM uses field names like `input_cost_per_token` and
 * `cache_creation_input_token_cost`. We map and fall back to 0 for any
 * missing field (cheaper-than-string-typed-flow approach).
 *
 * Exported for unit testing — pure function over the JSON entry.
 */
export function tupleFromLiteLLM(entry: unknown): PricingTuple | null {
  if (!entry || typeof entry !== 'object') return null;
  const e = entry as Record<string, unknown>;
  const num = (v: unknown): number =>
    typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0;
  const inCost = num(e.input_cost_per_token);
  const outCost = num(e.output_cost_per_token);
  // Either field is enough to consider the entry valid pricing.
  if (inCost === 0 && outCost === 0) return null;
  return [
    inCost,
    outCost,
    num(e.cache_creation_input_token_cost),
    num(e.cache_read_input_token_cost),
  ];
}

/**
 * Fetch LiteLLM JSON, parse, write to cache. Returns the parsed map or
 * null on any error. Network failures, malformed JSON, schema drift —
 * all silently fall back to the bundled snapshot via the caller.
 *
 * Exported for unit testing; internal callers use ensurePricingLoaded().
 */
export async function fetchLiteLLMPricing(): Promise<Record<string, PricingTuple> | null> {
  try {
    const res = await fetch(LITELLM_URL, {
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as Record<string, unknown>;
    if (!json || typeof json !== 'object') return null;
    const out: Record<string, PricingTuple> = {};
    for (const [key, value] of Object.entries(json)) {
      const tuple = tupleFromLiteLLM(value);
      if (tuple) out[key.toLowerCase()] = tuple;
    }
    if (Object.keys(out).length < 10) {
      // Suspicious — LiteLLM publishes ~600 models. If we got <10 the
      // schema probably drifted. Fall back rather than persist garbage.
      return null;
    }
    return out;
  } catch {
    return null;
  }
}

/**
 * Load pricing into the in-memory cache. Order:
 *   1. Already loaded → return memCache.
 *   2. Fresh on-disk cache → use it.
 *   3. Try LiteLLM fetch → if good, cache + use it.
 *   4. Fall back to bundled snapshot.
 *
 * Idempotent. Safe to call from many places — the actual fetch happens
 * at most once per process per day.
 */
export async function ensurePricingLoaded(): Promise<void> {
  if (memCache !== null && Date.now() - memCacheAt < TTL_MS) return;

  const fromDisk = readCache({ requireFresh: true });
  if (fromDisk && Object.keys(fromDisk).length > 0) {
    memCache = fromDisk;
    memCacheAt = Date.now();
    lookupCache.clear();
    return;
  }

  const fetched = await fetchLiteLLMPricing();
  if (fetched && Object.keys(fetched).length > 0) {
    memCache = fetched;
    memCacheAt = Date.now();
    writeCache(fetched);
    lookupCache.clear();
    return;
  }

  // Bundled fallback. Always non-empty.
  memCache = { ...BUNDLED_PRICING };
  memCacheAt = Date.now();
  lookupCache.clear();
}

/**
 * Look up pricing for a model. Tries an exact match in the in-memory cache
 * and then in the bundled snapshot, and only then a longest-prefix match
 * (so `claude-sonnet-4-5-v2` resolves to `claude-sonnet-4-5`), again cache
 * first. The bundled snapshot covers a model LiteLLM does not carry yet.
 *
 * Returns null when no match exists in either source. Caller must handle
 * the "unknown model — skip cost calc" path.
 *
 * Memoised: the prefix-match loop is O(N keys) (memCache can hold ~600
 * model names from LiteLLM). costSync's parseJSONLFile calls this for
 * every assistant entry — tens of thousands per session walk. Caching
 * by normalised model name turns the dashboard's mount-time JSONL walk
 * from ~30 s into ~2 s on a heavy install.
 */
const lookupCache = new Map<string, PricingTuple | null>();

/**
 * The keys a normalised model name is looked up by: the name as written, then,
 * for a Claude name, the same name with its version dots as dashes. Copilot and
 * Cursor write `claude-haiku-4.5`; both tables key it `claude-haiku-4-5`. Read
 * only as written, the name prefix-matches the family's first row
 * (`claude-haiku-4`), which is another model at another price.
 *
 * The lookup key only: the name a cost row shows and uploads is not changed.
 */
function lookupKeys(norm: string): string[] {
  if (!norm.startsWith('claude-')) return [norm];
  const dashed = norm.replace(/(\d)\.(?=\d)/g, '$1-');
  return dashed === norm ? [norm] : [norm, dashed];
}

export function pricingFor(model: string, options: { exact?: boolean } = {}): PricingTuple | null {
  const norm = normalizeModel(model);
  const lookupKey = options.exact ? `exact:${norm}` : norm;
  const cached = lookupCache.get(lookupKey);
  if (cached !== undefined) return cached;

  // If the async prime (ensurePricingLoaded) hasn't run — e.g. the synchronous
  // `node9 report` CLI path — read the on-disk LiteLLM cache ONCE, synchronously.
  // It's the SAME table the upload/cloud path uses, so local prices match the
  // cloud instead of falling back to the (lagging) bundled snapshot. readCache
  // is TTL-checked, so a stale/missing cache just leaves us on bundled.
  if (memCache === null && !diskChecked) {
    diskChecked = true;
    // requireFresh: false. An EXPIRED cache is still vastly better than the
    // bundled table, and discarding it was a live bug: on 2026-09-01 the cache
    // was 29h old, the CLI fell back to BUNDLED_PRICING (which stops at
    // claude-opus-4-7), and every opus-5 / fable-5 row priced at nothing —
    // $10,504 of 30-day spend reported as $466. Same data, same code, 95% gone.
    //
    // Only ensurePricingLoaded (async, daemon + upload path) enforces the TTL,
    // and it refetches when it trips. So the freshest thing on disk is always
    // on its way; the synchronous CLI should read what is there rather than
    // reach past it for something older still.
    const disk = readCache({ requireFresh: false });
    if (disk && Object.keys(disk).length > 0) {
      memCache = disk;
      memCacheAt = Date.now();
    }
  }

  const sources: Array<Record<string, PricingTuple>> = [];
  if (memCache) sources.push(memCache);
  sources.push(BUNDLED_PRICING);

  // Exact in every source first, prefix second. A prefix hit is a guess at the
  // family's price (`claude-opus-5-6` read as `claude-opus-5`); a source that
  // names the model exactly knows better, whichever source it is.
  const keys = lookupKeys(norm);
  const exactHit = (): PricingTuple | null => {
    for (const key of keys) {
      for (const source of sources) {
        const hit = source[key];
        if (hit) return hit;
      }
    }
    return null;
  };
  let resolved = exactHit();
  if (!resolved && !options.exact) {
    // The dashed form when there is one: a dotted name has no family prefix of
    // its own (`claude-opus-4.5` would land on `claude-opus-4`).
    const name = keys[keys.length - 1]!;
    for (const source of sources) {
      let best: string | null = null;
      for (const key of Object.keys(source)) {
        if (name.startsWith(key.toLowerCase()) && (best === null || key.length > best.length)) {
          best = key;
        }
      }
      if (best) {
        resolved = source[best]!;
        break;
      }
    }
  }
  lookupCache.set(lookupKey, resolved);
  return resolved;
}

/** Test-only — reset the in-memory cache so tests don't pollute each other. */
export function _resetPricingCache(): void {
  memCache = null;
  memCacheAt = 0;
  diskChecked = false;
  lookupCache.clear();
}

/** Test-only — read the bundled fallback directly. */
export function _bundledPricing(): Record<string, PricingTuple> {
  return BUNDLED_PRICING;
}
