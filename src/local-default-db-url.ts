// A database URL that points at this machine and carries a default password is
// not a secret: everyone who installed that database knows the password, and
// the address opens nothing from anywhere else. The reports leave it out of
// the secrets they count: the history scan, posture's plaintext and
// environment rows, and the blast environment row.
//
// This runs on the RAW text, before the DLP scan, and removes exactly the one
// shape it names. Everything else in the same text is still scanned, so a real
// key beside a local default URL is still found. (An earlier demotion worked on
// the masked sample after the scan and dropped real credentials; see the note
// at the tool-result scan in scan.ts.)
//
// Reports only. The runtime gate does not use this.

/** What a removed URL is replaced with. A marker, not an empty string:
 *  deleting the bytes could join the neighbouring text into a new match. */
const MARKER = '[local-default-db-url]';

// The same schemes the DLP pattern reads. Groups: user, password, host.
const DB_URL_RE =
  /\b(?:redis|postgres|mongodb|mysql|mariadb|amqp|kafka|clickhouse|cassandra)[a-z0-9+]*:\/\/([^:/\s@]*):([^@\s]+)@(\[[0-9a-f:.]+\]|[^\s/?#:"'`<>)\]},;\\]+)/gi;

const DEFAULT_PASSWORDS = new Set([
  'postgres',
  'password',
  'passwd',
  'pass',
  'root',
  'toor',
  'admin',
  'secret',
  'example',
  'changeme',
  'test',
  'testing',
  'dev',
  'development',
  'local',
  'docker',
  'user',
  'guest',
  'mysql',
  'mariadb',
  'redis',
  'mongo',
  'mongodb',
  'rabbitmq',
  'kafka',
  'clickhouse',
  'cassandra',
  '1234',
  '12345',
  '123456',
  '12345678',
]);

/** This machine, by the names a connection string uses for it. */
function isThisMachine(host: string): boolean {
  const h = host.toLowerCase();
  if (h === 'localhost' || h === '0.0.0.0' || h === '[::1]' || h === 'host.docker.internal')
    return true;
  return /^127(?:\.\d{1,3}){3}$/.test(h);
}

function isDefaultPassword(user: string, password: string): boolean {
  const p = password.toLowerCase();
  return (user !== '' && p === user.toLowerCase()) || DEFAULT_PASSWORDS.has(p);
}

/** Exported for tests: one URL's verdict, from its three parts. */
export function isLocalDefaultDbUrl(user: string, password: string, host: string): boolean {
  return isThisMachine(host) && isDefaultPassword(user, password);
}

function scrubText(text: string): string {
  if (!text.includes('://')) return text;
  // The user part stays in the text: whatever was written there is still read
  // by the leak scan. Only the URL shape, the password and the host go.
  return text.replace(DB_URL_RE, (match, user: string, password: string, host: string) =>
    isLocalDefaultDbUrl(user, password, host) ? (user ? `${user} ${MARKER}` : MARKER) : match
  );
}

function walk(v: unknown, depth: number, onString: (s: string) => string): unknown {
  if (depth > 6) return v;
  if (typeof v === 'string') return onString(v);
  if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1, onString));
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, child] of Object.entries(v as Record<string, unknown>))
      out[k] = walk(child, depth + 1, onString);
    return out;
  }
  return v;
}

/** The subject with every local default database URL replaced by a marker. */
export function scrubLocalDefaultDbUrls<T>(subject: T): T {
  return walk(subject, 0, scrubText) as T;
}
