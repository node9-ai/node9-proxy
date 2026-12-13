// packages/policy-engine/src/egress/git-config.ts
// git configuration text, parsed as git reads it (git-config(1),
// "CONFIGURATION FILE"). Pure: the host reads the files
// (src/policy/git-remotes.ts) and the engine reads the text a command writes
// to one (egress/git.ts), with this one parser, so the two cannot read the
// same text differently.

/** One `key = value` of a config file, names as git compares them. */
export interface ConfigEntry {
  /** Lowercased section (`remote`, `url`, `branch`). */
  section: string;
  /** The subsection as written (`backup`, `https://host/`), or null. */
  subsection: string | null;
  /** Lowercased key (`url`, `pushurl`, `insteadof`). */
  key: string;
  /** The value, unquoted and unescaped; 'true' for a bare key. */
  value: string;
}

/**
 * Parse git config text (git-config(1), "CONFIGURATION FILE"): sections
 * `[section]`, `[section "subsection"]` and the old `[section.subsection]`,
 * `key = value` with quotes, escapes, comments and line continuations, a
 * bare key as true. Lines that do not parse are skipped.
 */
export function parseGitConfig(text: string): ConfigEntry[] {
  const out: ConfigEntry[] = [];
  let section: string | null = null;
  let subsection: string | null = null;
  const src = text.replace(/^﻿/, '');
  let i = 0;
  const n = src.length;
  const skipBlank = (): void => {
    while (i < n && (src[i] === ' ' || src[i] === '\t' || src[i] === '\r')) i++;
  };
  const skipLine = (): void => {
    while (i < n && src[i] !== '\n') i++;
    i++;
  };
  while (i < n) {
    skipBlank();
    if (i >= n) break;
    const c = src[i];
    if (c === '\n') {
      i++;
      continue;
    }
    if (c === '#' || c === ';') {
      skipLine();
      continue;
    }
    if (c === '[') {
      const close = src.indexOf(']', i);
      const eol = src.indexOf('\n', i);
      if (close < 0 || (eol >= 0 && eol < close)) {
        section = null;
        skipLine();
        continue;
      }
      // A quoted subsection may hold `]`: read it char by char.
      const header = readHeader(src, i + 1);
      if (!header) {
        section = null;
        skipLine();
        continue;
      }
      section = header.section;
      subsection = header.subsection;
      i = header.end;
      continue; // a key may follow on the same line
    }
    // key [= value]
    const km = /^[A-Za-z][A-Za-z0-9-]*/.exec(src.slice(i, i + 256));
    if (!km || section === null) {
      skipLine();
      continue;
    }
    const key = km[0].toLowerCase();
    i += km[0].length;
    skipBlank();
    if (i >= n || src[i] === '\n' || src[i] === '#' || src[i] === ';') {
      out.push({ section, subsection, key, value: 'true' });
      skipLine();
      continue;
    }
    if (src[i] !== '=') {
      skipLine();
      continue;
    }
    i++;
    const { value, end } = readValue(src, i);
    i = end;
    out.push({ section, subsection, key, value });
  }
  return out;
}

function readHeader(
  src: string,
  start: number
): { section: string; subsection: string | null; end: number } | null {
  let i = start;
  let name = '';
  while (i < src.length && /[A-Za-z0-9.-]/.test(src[i])) name += src[i++];
  if (!name) return null;
  while (src[i] === ' ' || src[i] === '\t') i++;
  if (src[i] === ']') {
    const dot = name.indexOf('.');
    // `[section.subsection]`: the old form, subsection lowercased.
    if (dot > 0) {
      return {
        section: name.slice(0, dot).toLowerCase(),
        subsection: name.slice(dot + 1).toLowerCase(),
        end: i + 1,
      };
    }
    return { section: name.toLowerCase(), subsection: null, end: i + 1 };
  }
  if (src[i] !== '"') return null;
  i++;
  let sub = '';
  while (i < src.length && src[i] !== '"') {
    if (src[i] === '\n') return null;
    if (src[i] === '\\' && i + 1 < src.length) i++;
    sub += src[i++];
  }
  if (src[i] !== '"') return null;
  i++;
  while (src[i] === ' ' || src[i] === '\t') i++;
  if (src[i] !== ']') return null;
  return { section: name.toLowerCase(), subsection: sub, end: i + 1 };
}

function readValue(src: string, start: number): { value: string; end: number } {
  let i = start;
  let out = '';
  let pendingSpace = '';
  let quoted = false;
  let begun = false;
  while (i < src.length) {
    const c = src[i];
    if (c === '\n') {
      if (!quoted) break;
      break; // an unterminated quote ends at the line, as git rejects it
    }
    if (!quoted && (c === '#' || c === ';')) {
      while (i < src.length && src[i] !== '\n') i++;
      break;
    }
    if (c === '\\') {
      const d = src[i + 1];
      if (d === '\n') {
        i += 2; // continuation
        continue;
      }
      if (d === '\r' && src[i + 2] === '\n') {
        i += 3;
        continue;
      }
      const esc: Record<string, string> = { n: '\n', t: '\t', b: '\b', '"': '"', '\\': '\\' };
      out += pendingSpace + (d !== undefined && d in esc ? esc[d] : (d ?? ''));
      pendingSpace = '';
      begun = true;
      i += 2;
      continue;
    }
    if (c === '"') {
      quoted = !quoted;
      out += pendingSpace;
      pendingSpace = '';
      begun = true;
      i++;
      continue;
    }
    if (!quoted && (c === ' ' || c === '\t' || c === '\r')) {
      if (begun) pendingSpace += c === '\r' ? '' : c;
      i++;
      continue;
    }
    out += pendingSpace + c;
    pendingSpace = '';
    begun = true;
    i++;
  }
  if (src[i] === '\n') i++;
  return { value: out, end: i };
}
