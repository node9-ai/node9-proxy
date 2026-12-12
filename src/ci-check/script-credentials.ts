// src/ci-check/script-credentials.ts
// A credential committed inside a script an agent runs: a hook script, a skill's script, a
// plugin hook script (node9Firewall#481 A16). The value is in the repository's history for
// everyone who can read it, whoever runs the script.
//
// Read with the gate's own matcher (`matchArgumentText`: every vendor pattern with its checksum
// and placeholder rules), one physical line at a time, comments and here-document bodies
// included: a secret in a comment is still committed.
//
// Counted before it was written (2026-12-12): the matcher over the 9,583 scripts the scan reads
// in 1,517 repositories accepts 134 lines in 49 files, and none is a leaked secret. 105 are
// test data of guards (a redactor's own tests hold vendor-shaped keys on purpose); the rest are
// a local database URL with a default password, a pattern inside a secret scanner, an
// environment reference under a key-like name, a public analytics key. So the rule keeps only
// what was never wrong there and is unambiguous when it does appear:
//   - a token in a vendor's own format (`block` by the pattern itself, not by an assignment
//     around a name, and not a pattern that starts from a keyword);
//   - a private key header followed by key material, not the header alone (a scanner's regex);
//   - outside test, fixture and example paths.
// A database URL is left out: in scripts it is a local default (`postgres:postgres@localhost`)
// or a template, and a pattern cannot tell those from a production host.

import { DLP_PATTERNS, DLP_SCAN_LIMITS, matchArgumentText } from '@node9/policy-engine';
import { isTestDataPath } from './harmless';

export interface ScriptCredential {
  /** The engine's pattern name: "GitHub Token". */
  patternName: string;
  /** The engine's masked sample. Never the value, never the line. */
  redactedSample: string;
  line: number;
}

const PEM = 'Private Key (PEM)';
const LEFT_OUT = new Set(['Database Connection String']);
/** Patterns that are a vendor's own token format: sure by shape, wherever they stand. */
const VENDOR_FORMATS: ReadonlySet<string> = new Set(
  DLP_PATTERNS.filter(
    (p) => p.severity === 'block' && !p.contextBoost && !p.argumentsOnly && !LEFT_OUT.has(p.name)
  ).map((p) => p.name)
);
// The shortest vendor token is longer than this; a shorter line is skipped unread.
const MIN_LINE = 16;
// Key material under a PEM header: one base64 line, as `openssl` writes it (64 per line), or
// the same inside a quoted string.
const PEM_BODY_RE = /^\s*["'`]?[A-Za-z0-9+/]{40,}={0,2}(?:\\n)?["'`,+\s]*$/;
// The same on one line, as a string with escaped line breaks.
const PEM_INLINE_RE = /PRIVATE KEY-----(?:\\r)?\\n[A-Za-z0-9+/]{40,}/;

/** The first committed credential in a script, or null. `lines` are the physical lines. Never
 *  throws; linear in the script's size (each line is cut at the gate's own length limit). */
export function findScriptCredential(
  path: string,
  lines: readonly string[]
): ScriptCredential | null {
  if (isTestDataPath(path)) return null;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (raw.length < MIN_LINE) continue;
    const text =
      raw.length > DLP_SCAN_LIMITS.maxStringBytes
        ? raw.slice(0, DLP_SCAN_LIMITS.maxStringBytes)
        : raw;
    const hit = matchArgumentText(text, `line ${i + 1}`);
    if (!hit || hit.severity !== 'block' || !VENDOR_FORMATS.has(hit.patternName)) continue;
    if (
      hit.patternName === PEM &&
      !PEM_BODY_RE.test(lines[i + 1] ?? '') &&
      !PEM_INLINE_RE.test(text)
    )
      continue;
    return { patternName: hit.patternName, redactedSample: hit.redactedSample, line: i + 1 };
  }
  return null;
}
