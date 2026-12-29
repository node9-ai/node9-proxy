// What a credential match rests on, for a report (`node9 scan`).
//
// Most patterns recognise the VALUE: a vendor prefix, a fixed layout, a
// checksum. A few have nothing in the value to go on and read what stands
// beside it: a name (`token=`, `password:`), a query key, an SQL clause. And
// two recognise the wrapper of a key file, not a key: the `service_account`
// type line and the PEM header, which documentation, test fixtures and grep
// patterns carry with no key behind them.
//
// The gate treats all of them as before. A report that shows them side by
// side reads as if each were a leaked key, so it asks here first.

/** `format`: the value has the format of a key. `name`: only what stands
 *  beside or around it says secret. */
export type SecretEvidence = 'format' | 'name';

/** Patterns whose value has no format of its own. */
export const NAME_ONLY_PATTERNS: ReadonlySet<string> = new Set([
  'Assigned Secret',
  'Inline Secret Assignment',
  'Credential in URL Query',
  'SQL Account Password',
  'Cipher Key Literal',
  'OTP Secret',
  'Dropbox App Secret',
]);

/** Patterns that match the wrapper of a private key, not the key. */
export const KEY_WRAPPER_PATTERNS: ReadonlySet<string> = new Set([
  'GCP Service Account',
  'Private Key (PEM)',
]);

const PEM_HEADER_RE = /-----BEGIN [A-Z ]{0,20}PRIVATE KEY(?: BLOCK)?-----/g;
// The quotes may be escaped: the scanners read JSON inside a JSON text too.
const GCP_TYPE_RE = /\\*"type\\*"\s*:\s*\\*"service_account\\*"/g;
/** Base64 characters of the shortest private key (Ed25519 in PKCS#8: 64). */
const MIN_KEY_CHARS = 60;
const KEY_WINDOW = 2000;

/** Whether `text` holds a private key, not only its header: lines of base64
 *  after the header (real or escaped line breaks), up to the footer. */
function holdsPrivateKey(text: string): boolean {
  for (const m of text.matchAll(PEM_HEADER_RE)) {
    const from = m.index + m[0].length;
    const body = text.slice(from, from + KEY_WINDOW).split('-----')[0];
    const key = body
      .replace(/\\+[nr]/g, '\n')
      .split(/[\s"'`,]+/)
      .filter((word) => /^[A-Za-z0-9+/=]{16,}$/.test(word))
      .join('');
    if (key.length >= MIN_KEY_CHARS && new Set(key).size >= 10) return true;
  }
  return false;
}

/** `value` with every key wrapper taken out of its texts. A scan reports the
 *  first pattern that matches: with the wrapper gone, a key that stands beside
 *  one is found (`node9 scan`, which would otherwise show the wrapper alone). */
export function withoutKeyWrappers<T>(value: T, depth = 0): T {
  if (typeof value === 'string')
    return value.replace(PEM_HEADER_RE, ' ').replace(GCP_TYPE_RE, ' ') as T;
  if (!value || typeof value !== 'object' || depth > 6) return value;
  if (Array.isArray(value)) return value.map((v) => withoutKeyWrappers(v, depth + 1)) as T;
  return Object.fromEntries(
    Object.entries(value).map(([k, v]) => [k, withoutKeyWrappers(v, depth + 1)])
  ) as T;
}

function anyText(value: unknown, test: (text: string) => boolean, depth = 0): boolean {
  if (typeof value === 'string') return test(value);
  if (!value || typeof value !== 'object' || depth > 6) return false;
  return Object.values(value).some((v) => anyText(v, test, depth + 1));
}

/** What the match of `patternName` in `scanned` (a text, or a tool call's
 *  arguments) rests on. Never throws. */
export function secretEvidence(patternName: string, scanned: unknown): SecretEvidence {
  if (NAME_ONLY_PATTERNS.has(patternName)) return 'name';
  if (KEY_WRAPPER_PATTERNS.has(patternName))
    return anyText(scanned, holdsPrivateKey) ? 'format' : 'name';
  return 'format';
}
