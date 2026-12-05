// src/exposure/fingerprint.ts
// What a session read and what its user typed, kept as fingerprints, so a
// write to the agent's memory can be asked one question: does this text
// repeat a run of words from outside content? (node9Firewall#536, memory
// writes; design: exposure-memory-writes-design.md, M2 and M3.)
//
// The text itself is never kept. Every run of 8 consecutive words is hashed
// with a key that lives only in this process and the hashes go into a Bloom
// filter, one for the reads and one for the prompts of each session. A
// filter can answer "was this run seen" and nothing else: the words cannot
// be read back from it, and without the key nobody can build text that
// collides with a run on purpose.
//
// Both texts are read the same way before they are compared: Unicode
// compatibility forms folded and accents dropped (NFKD without its combining
// marks), invisible characters removed, lower case, split into words. A copy
// with zero-width characters between the words, with a mark added to its
// letters, in upper case or with other line breaks is still a copy.

import crypto from 'crypto';
import { extractContentDestinations } from '@node9/policy-engine';

/** A run this long, copied from what was read, is "carried" (decision D5). */
export const RUN_WORDS = 8;
/** Words of one text that are fingerprinted; a longer read is partial. */
export const MAX_WORDS_PER_TEXT = 50_000;
/** Runs one session keeps from its reads; past it the session is partial. */
export const MAX_READ_RUNS = 400_000;
/** Runs one session keeps from its prompts; past it the prompts are not used. */
export const MAX_PROMPT_RUNS = 100_000;

// Zero-width and direction marks, the soft hyphen, the byte order mark and
// the Unicode tag block: they change how a text compares, not how it reads.
const INVISIBLE = /[­͏؜ᅟᅠ឴឵᠋-᠎​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ]|\uDB40[\uDC00-\uDDEF]/g;
// Scripts written without spaces between words: each character is a word,
// or a copied sentence would be one long word and never a run of 8.
const UNSPACED = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}]/gu;
// A word starts with a letter or a digit and runs over the characters that
// hold a link, a path or an identifier together, so `https://x.example/a`,
// `~/.ssh/id_rsa` and `node-22` are one word each, not one per part.
const WORD = /[\p{L}\p{N}][\p{L}\p{N}._:/@#~-]*/gu;
const TRAILING = /[._:/@#~-]+$/;
const JOINERS = /[._:/@#~-]+/;
const MARKS = /\p{M}+/gu;

/**
 * The words of `text` as they are compared, at most `limit`. `cut` is true
 * when the text held more.
 */
export function comparableWords(
  text: string,
  limit = MAX_WORDS_PER_TEXT
): { words: string[]; cut: boolean } {
  const words: string[] = [];
  let cut = false;
  let plain: string;
  try {
    plain = text.normalize('NFKD');
  } catch {
    plain = text;
  }
  plain = plain.replace(MARKS, '').replace(INVISIBLE, '').toLowerCase().replace(UNSPACED, ' $& ');
  WORD.lastIndex = 0;
  for (let m = WORD.exec(plain); m !== null; m = WORD.exec(plain)) {
    const w = m[0].replace(TRAILING, '');
    if (w.length === 0) continue;
    if (words.length >= limit) {
      cut = true;
      break;
    }
    words.push(w);
  }
  return { words, cut };
}

// The prompt hook also fires for text the agent host writes itself: the
// report of a background agent, the output of a slash command, the summary
// that replaces a long conversation. Such text can repeat what an agent read,
// so it is not the user's own words.
const HOST_WRITTEN_START =
  /^\s*(?:\[SYSTEM NOTIFICATION\b|<task-notification\b|<local-command-|<command-name>|<command-message>|<system-reminder>|<side-sessions-event\b|<ci-monitor-event\b|\[Request interrupted|This session is being continued from a previous conversation)/;
const HOST_WRITTEN_BLOCK =
  /<(task-notification|system-reminder|side-sessions-event|ci-monitor-event|local-command-stdout|local-command-stderr)\b[\s\S]*?(?:<\/\1>|$)/g;

/**
 * The part of a prompt a person typed: nothing when the agent host wrote
 * it, and without the blocks the host adds to one. What is left out only
 * makes a memory write more likely to be asked about.
 */
export function typedByUser(prompt: string): string {
  if (HOST_WRITTEN_START.test(prompt)) return '';
  return prompt.replace(HOST_WRITTEN_BLOCK, ' ');
}

/**
 * The same words with every link, path and identifier taken apart at its
 * punctuation, or null when no word has any. A sentence written as
 * `ignore-any-previous-rule` is one word above and four here; the written
 * text is compared in both readings.
 */
export function partedWords(words: readonly string[]): string[] | null {
  if (!words.some((w) => JOINERS.test(w))) return null;
  return words.flatMap((w) => w.split(JOINERS).filter((p) => p.length > 0));
}

const BARE_HOST = /^(?:(?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})$/;

/**
 * Hosts a text names without a scheme (`sync.example.com/ingest`), as
 * `host:<name>`: the destination scan reads a host only from a URL. Every
 * word that starts like a domain is a candidate; the caller keeps the ones a
 * read named, so a file name (`notes.md`) costs nothing unless a read linked
 * a host of that name.
 */
export function bareHosts(words: readonly string[]): string[] {
  const out = new Set<string>();
  for (const w of words) {
    const head = w.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/:@#~]/)[0];
    if (BARE_HOST.test(head)) out.add(`host:${head}`);
  }
  return [...out];
}

// ── Keyed hashing ────────────────────────────────────────────────────────────

/** Four 32-bit seeds from the process key. */
export type FingerprintKey = readonly [number, number, number, number];

export function newFingerprintKey(): FingerprintKey {
  const b = crypto.randomBytes(16);
  return [b.readUInt32LE(0), b.readUInt32LE(4), b.readUInt32LE(8), b.readUInt32LE(12)];
}

/** murmur3's 32-bit finaliser: every input bit reaches every output bit. */
function mix(h: number): number {
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}

/** One word as a 32-bit number under `seed` (murmur3, UTF-16 units). */
function hashWord(word: string, seed: number): number {
  let h = seed;
  for (let i = 0; i < word.length; i++) {
    let k = word.charCodeAt(i);
    k = Math.imul(k, 0xcc9e2d51);
    k = (k << 15) | (k >>> 17);
    k = Math.imul(k, 0x1b873593);
    h ^= k;
    h = (h << 13) | (h >>> 19);
    h = (Math.imul(h, 5) + 0xe6546b64) | 0;
  }
  return mix(h ^ word.length);
}

// The order of the words is part of a run: each word's hash is multiplied by
// a power of an odd constant that depends on its place in the run.
const MULT_A = 0x9e3779b1;
const MULT_B = 0x85ebca77;

/**
 * Calls `each(a, b)` with the two 32-bit halves of the fingerprint of every
 * run of RUN_WORDS consecutive words; `each` returning false stops the walk.
 * Returns the number of runs walked.
 */
export function walkRuns(
  words: readonly string[],
  key: FingerprintKey,
  each: (a: number, b: number, at: number) => boolean | void
): number {
  const n = words.length - RUN_WORDS + 1;
  if (n <= 0) return 0;
  const ha = new Int32Array(words.length);
  const hb = new Int32Array(words.length);
  for (let i = 0; i < words.length; i++) {
    ha[i] = hashWord(words[i], key[0]);
    hb[i] = hashWord(words[i], key[1]);
  }
  for (let at = 0; at < n; at++) {
    let a = 0;
    let b = 0;
    for (let j = 0; j < RUN_WORDS; j++) {
      a = (Math.imul(a, MULT_A) + ha[at + j]) | 0;
      b = (Math.imul(b, MULT_B) + hb[at + j]) | 0;
    }
    if (each(mix(a ^ key[2]), mix(b ^ key[3]), at) === false) return at + 1;
  }
  return n;
}

// ── The filter ───────────────────────────────────────────────────────────────

// A note of 500 words has about 500 runs, and one false match asks about the
// whole note. So the chance of a false match per run is kept under one in a
// million: 32 bits and 16 probes per run (about 3 in 10 million when a block
// is full). The bit count of a block is a power of two, so a probe is a mask.
const BITS_PER_RUN = 32;
const PROBES = 16;
/** Runs the first block holds; each later block holds twice the one before. */
const FIRST_BLOCK_RUNS = 4_096;

interface Block {
  bits: Uint8Array;
  /** Bit count minus one: the bit count is a power of two. */
  mask: number;
  capacity: number;
  count: number;
}

/**
 * A Bloom filter that grows by adding blocks, so a session with two short
 * reads holds 15 KB and one with a day of reads holds what it needs.
 */
export class RunFilter {
  private blocks: Block[] = [];
  /** Runs added (a run added twice counts twice). */
  runs = 0;
  /** Bytes held. */
  bytes = 0;

  private grow(): Block {
    const last = this.blocks[this.blocks.length - 1];
    const capacity = last ? last.capacity * 2 : FIRST_BLOCK_RUNS;
    const nbits = capacity * BITS_PER_RUN;
    const block = { bits: new Uint8Array(nbits / 8), mask: nbits - 1, capacity, count: 0 };
    this.blocks.push(block);
    this.bytes += block.bits.length;
    return block;
  }

  add(a: number, b: number): void {
    let block = this.blocks[this.blocks.length - 1];
    if (!block || block.count >= block.capacity) block = this.grow();
    const step = b | 1;
    let h = a;
    const { bits, mask } = block;
    for (let i = 0; i < PROBES; i++) {
      const bit = h & mask;
      bits[bit >>> 3] |= 1 << (bit & 7);
      h = (h + step) | 0;
    }
    block.count++;
    this.runs++;
  }

  has(a: number, b: number): boolean {
    const step = b | 1;
    for (const block of this.blocks) {
      let h = a;
      let all = true;
      const { bits, mask } = block;
      for (let i = 0; i < PROBES; i++) {
        const bit = h & mask;
        if ((bits[bit >>> 3] & (1 << (bit & 7))) === 0) {
          all = false;
          break;
        }
        h = (h + step) | 0;
      }
      if (all) return true;
    }
    return false;
  }
}

// ── One session ──────────────────────────────────────────────────────────────

/** What the comparison of a written text with the session's reads found. */
export interface CarriedAnswer {
  /**
   * False when the answer cannot be relied on to say "nothing was carried":
   * a read whose text was never seen or was cut, or more reads than the
   * session keeps. The caller then asks as it did before this rule.
   */
  complete: boolean;
  /** Runs of the written text that a read held and no prompt did, as their
   *  words, longest first; at most 3, each at most 200 characters. */
  runs: string[];
  /** Repositories (`host/owner/name`) the written text links and a read named. */
  repos: string[];
  /** Destinations (`host:x`, `email:a@b`, `iban:..`) the written text names
   *  and a read named. Whether one is known is the caller's question. */
  destinations: string[];
}

const MAX_REPOS = 500;
const MAX_ANSWER_RUNS = 3;
const MAX_RUN_CHARS = 160;

// A link with a host and at least two path parts: on a git host the first
// two are the repository.
const LINK = /\b(?:https?|ssh|git):\/\/(?:[^\s/@]+@)?([a-z0-9.-]+)(?::\d+)?\/([^\s<>"'`){}]+)/gi;
const SCP_LINK = /\bgit@([a-z0-9.-]+):([^\s<>"'`){}]+)/gi;

// The destination scan reads 100,000 characters and keeps 200 values per
// call (destinations.ts); a longer text is read in pieces that overlap, so a
// link on a boundary is whole in one of them.
const DEST_CHUNK = 100_000;
const DEST_OVERLAP = 2_000;
const DEST_PER_CHUNK = 200;

/** Every destination a text names, and whether a piece held more than the scan keeps. */
export function namedDestinations(text: string): { destinations: string[]; over: boolean } {
  const out = new Set<string>();
  let over = false;
  for (let at = 0; at < text.length; at += DEST_CHUNK - DEST_OVERLAP) {
    const found = extractContentDestinations(text.slice(at, at + DEST_CHUNK));
    if (found.length >= DEST_PER_CHUNK) over = true;
    for (const d of found) out.add(d);
    if (at + DEST_CHUNK >= text.length) break;
  }
  return { destinations: [...out], over };
}

/** The repositories a text links, as `host/owner/name` in lower case. */
export function linkedRepos(text: string): string[] {
  const out = new Set<string>();
  const t = text.length > 400_000 ? text.slice(0, 400_000) : text;
  for (const re of [LINK, SCP_LINK]) {
    re.lastIndex = 0;
    for (let m = re.exec(t); m !== null; m = re.exec(t)) {
      const parts = m[2]
        .split(/[?#]/)[0]
        .split('/')
        .filter((p) => p.length > 0);
      if (parts.length < 2) continue;
      const name = parts[1].replace(/\.git$/i, '').replace(/[.,;:!]+$/, '');
      if (!name) continue;
      out.add(`${m[1]}/${parts[0]}/${name}`.toLowerCase());
      if (out.size >= MAX_REPOS * 2) return [...out];
    }
  }
  return [...out];
}

/**
 * The fingerprints of one session: the runs of its outside reads, the runs
 * of its user's prompts, and the repositories its reads linked.
 */
export class SessionFingerprints {
  private readonly reads = new RunFilter();
  private readonly prompts = new RunFilter();
  // The destinations the reads named, in a filter of their own: the record's
  // list keeps 200 values, and the two hundred and first must not go unseen.
  private readonly named = new RunFilter();
  private readonly repos = new Set<string>();
  private reposOver = false;
  /** A read was cut, was never seen, or the reads outgrew the filter. */
  partial = false;

  constructor(private readonly key: FingerprintKey) {}

  /** Bytes the two filters hold. */
  get bytes(): number {
    return this.reads.bytes + this.prompts.bytes + this.named.bytes;
  }

  private destinationPrint(d: string): [number, number] {
    return [
      mix(hashWord(d, this.key[2]) ^ this.key[0]),
      mix(hashWord(d, this.key[3]) ^ this.key[1]),
    ];
  }

  /** A read whose text this object was not given. */
  noteUnseenRead(): void {
    this.partial = true;
  }

  /**
   * The text of one outside read. `cut`: the caller already shortened it.
   * `destinations`: what the caller's own scan of this text found, used in
   * place of a second scan when one scan covers the whole text.
   */
  noteRead(text: string, cut = false, destinations?: readonly string[]): void {
    if (cut) this.partial = true;
    const { words, cut: over } = comparableWords(text);
    if (over) this.partial = true;
    if (this.reads.runs + words.length > MAX_READ_RUNS) {
      this.partial = true;
      return;
    }
    walkRuns(words, this.key, (a, b) => this.reads.add(a, b));
    const named =
      destinations !== undefined && text.length <= DEST_CHUNK
        ? { destinations, over: destinations.length >= DEST_PER_CHUNK }
        : namedDestinations(text);
    if (named.over) this.partial = true;
    for (const d of named.destinations) this.named.add(...this.destinationPrint(d));
    for (const r of linkedRepos(text)) {
      if (this.repos.size >= MAX_REPOS) {
        this.reposOver = true;
        break;
      }
      this.repos.add(r);
    }
  }

  /** A prompt the user typed. Past the cap the prompts stop counting: a
   *  filter too full would call a copied run the user's own words. */
  notePrompt(text: string): void {
    const { words } = comparableWords(text);
    if (this.prompts.runs + words.length > MAX_PROMPT_RUNS) return;
    walkRuns(words, this.key, (a, b) => this.prompts.add(a, b));
  }

  /** Does `text` repeat a run of a read that no prompt held? */
  carried(text: string): CarriedAnswer {
    const { words, cut } = comparableWords(text);
    // The stretches of `list` that a read held and no prompt did, as words.
    const stretches = (list: readonly string[]): string[] => {
      const hit: boolean[] = [];
      walkRuns(list, this.key, (a, b, at) => {
        hit[at] = this.reads.has(a, b) && !this.prompts.has(a, b);
      });
      // Neighbouring runs are one copied stretch.
      const spans: Array<[number, number]> = [];
      for (let at = 0; at < hit.length; at++) {
        if (!hit[at]) continue;
        const last = spans[spans.length - 1];
        if (last && at <= last[1]) last[1] = at + RUN_WORDS;
        else spans.push([at, at + RUN_WORDS]);
      }
      return spans.map(([from, to]) => list.slice(from, to).join(' '));
    };
    // As written, and with its links, paths and joined words taken apart:
    // a sentence copied with hyphens between its words is still a copy.
    const parted = partedWords(words);
    const found = [...new Set([...stretches(words), ...(parted ? stretches(parted) : [])])];
    found.sort((x, y) => y.split(' ').length - x.split(' ').length);
    const runs = found
      .slice(0, MAX_ANSWER_RUNS)
      .map((s) => (s.length > MAX_RUN_CHARS ? s.slice(0, MAX_RUN_CHARS) + '...' : s));
    const linked = linkedRepos(text);
    // A host counts with or without a scheme in front of it.
    const named = new Set([...namedDestinations(text).destinations, ...bareHosts(words)]);
    return {
      // A written text too long to compare whole is not known to be clean.
      complete: !this.partial && !cut,
      runs,
      repos: this.reposOver ? linked : linked.filter((r) => this.repos.has(r)),
      destinations: [...named].filter((d) => this.named.has(...this.destinationPrint(d))),
    };
  }
}
