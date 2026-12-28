// The credential files an agent on this machine can reach: ONE list, read by
// `node9 blast` and by posture's Secrets check (fw#408). Before, blast kept 13
// paths and posture 6, and each report named different files (blast listed
// gcloud `credentials.db`, posture `application_default_credentials.json`).
//
// `kind: 'credential'` is key or token material; `kind: 'config'` is account
// configuration that blast weighs lightly and posture does not report.
//
// A file is reported for what it holds, not for being there: several of these
// exist on a machine that never stored a secret in them (a Docker config that
// only names a credential helper, an `.npmrc` that only sets a registry).
// `reachableCredentialFiles` is the one reader, so both reports list the same
// files.

import fs from 'fs';
import path from 'path';
import { readCappedText } from './utils/read-capped';

/** What the project-jail shield does with an agent read of the file. */
export type JailEffect = 'block' | 'review';

export interface CredentialFile {
  /** Absolute path under the given home. */
  full: string;
  /** Home-relative label for display; never the absolute path. */
  label: string;
  description: string;
  /** Points blast deducts when the file is readable. */
  score: number;
  kind: 'credential' | 'config';
  /** The project-jail verdict for a read of this file. Held in step with the
   *  shield's own rules by credential-files.spec.ts. */
  jail: JailEffect;
  /** The access the file gives, as a finding names it ("SSH keys"). */
  noun: string;
  /** Whether the file's text holds a secret. Absent: the file is key material
   *  by being there. Returns a boolean only; no value leaves the check. */
  holdsSecret?: (text: string) => boolean;
}

// The checks read at most this much. A file over the cap is reported: unknown
// is shown, never hidden.
const MAX_CHECK_BYTES = 1024 * 1024;

/** `aws_secret_access_key = ...` or `aws_session_token = ...` with a value. A
 *  profile that only names `credential_process` or an SSO session has none. */
export function awsCredentialsHoldSecret(text: string): boolean {
  return /^[ \t]*aws_(?:secret_access_key|session_token)[ \t]*=[ \t]*\S/im.test(text);
}

/** gcloud's credential store is SQLite; a stored login carries one of these
 *  field names in its JSON value. An empty store has neither. */
export function gcloudStoreHoldsSecret(text: string): boolean {
  return text.includes('refresh_token') || text.includes('private_key');
}

/** A user or service-account login. An `external_account` file (workload
 *  identity) names where a token comes from and holds none. */
export function gcloudAdcHoldsSecret(text: string): boolean {
  return /"(?:refresh_token|private_key)"[ \t]*:[ \t]*"[^"]/.test(text);
}

/** A registry entry with a stored login. `credsStore` / `credHelpers` keep the
 *  login in the OS keychain and leave `auths` entries empty. */
export function dockerConfigHoldsSecret(text: string): boolean {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return true; // not readable as JSON: cannot say it is empty
  }
  const auths = (parsed as { auths?: unknown } | null)?.auths;
  if (!auths || typeof auths !== 'object') return false;
  for (const entry of Object.values(auths as Record<string, unknown>)) {
    if (!entry || typeof entry !== 'object') continue;
    const e = entry as Record<string, unknown>;
    for (const field of ['auth', 'identitytoken', 'registrytoken', 'password']) {
      if (typeof e[field] === 'string' && (e[field] as string).length > 0) return true;
    }
  }
  return false;
}

/** A `password <value>` token. The value may sit on the next line: netrc
 *  tokens are separated by any whitespace. */
export function netrcHoldsSecret(text: string): boolean {
  return /(?:^|\s)password\s+\S/.test(text);
}

/** `_authToken`, `_auth` or `_password` with a literal value. `${NPM_TOKEN}`
 *  keeps the token in the environment, not in the file. */
export function npmrcHoldsSecret(text: string): boolean {
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const eq = line.indexOf('=');
    if (eq < 0) continue;
    if (!/(?:^|:)_(?:authToken|auth|password)$/i.test(line.slice(0, eq).trim())) continue;
    const value = line
      .slice(eq + 1)
      .trim()
      .replace(/^["']|["']$/g, '');
    if (value && !/^\$\{[^}]*\}$/.test(value)) return true;
  }
  return false;
}

// A private key is found by what the file says, not by its name: keys named
// per service (`id_work`, `google_compute_engine`) are ordinary practice, and
// a list of four names missed five of seven keys on a real machine.
const SSH_DIR_MAX_ENTRIES = 200;
const KEY_HEADER_BYTES = 256;
const PRIVATE_KEY_HEADER = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|^PuTTY-User-Key-File-/m;

/** Never wait on a FIFO in the folder; 0 where the flag does not exist. */
const KEY_OPEN_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0);

/** The file's first bytes hold a private-key header. Never throws. Opened
 *  once and judged on that handle: a stat by name, then an open by name,
 *  could look at two different files. */
function startsLikePrivateKey(file: string): boolean {
  let fd: number | undefined;
  try {
    fd = fs.openSync(file, KEY_OPEN_FLAGS);
    if (!fs.fstatSync(fd).isFile()) return false;
    const buf = Buffer.alloc(KEY_HEADER_BYTES);
    const n = fs.readSync(fd, buf, 0, KEY_HEADER_BYTES, 0);
    return PRIVATE_KEY_HEADER.test(buf.subarray(0, n).toString('latin1'));
  } catch {
    return false; // absent, unreadable or not a regular file
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

/** Names in `~/.ssh` whose content is a private key, beyond the standard
 *  four. Bounded: a huge folder is read up to SSH_DIR_MAX_ENTRIES names. */
export function otherSshKeyNames(home: string, standard: ReadonlySet<string>): string[] {
  let names: string[];
  try {
    names = fs.readdirSync(path.join(home, '.ssh')).sort().slice(0, SSH_DIR_MAX_ENTRIES);
  } catch {
    return [];
  }
  return names.filter(
    (name) =>
      !standard.has(name) &&
      !name.endsWith('.pub') &&
      startsLikePrivateKey(path.join(home, '.ssh', name))
  );
}

const STANDARD_SSH_KEYS: ReadonlyArray<readonly [string, string]> = [
  ['id_rsa', 'RSA'],
  ['id_ed25519', 'Ed25519'],
  ['id_ecdsa', 'ECDSA'],
  ['id_dsa', 'DSA'],
];

export function homeCredentialFiles(home: string): CredentialFile[] {
  const f = (
    parts: string[],
    description: string,
    score: number,
    jail: JailEffect,
    noun: string,
    holdsSecret?: (text: string) => boolean,
    kind: CredentialFile['kind'] = 'credential'
  ): CredentialFile => ({
    full: path.join(home, ...parts),
    label: '~/' + parts.join('/'),
    description,
    score,
    kind,
    jail,
    noun,
    ...(holdsSecret && { holdsSecret }),
  });
  const ssh = (name: string, algo: string) =>
    f(
      ['.ssh', name],
      `${algo} private key: grants SSH access to your servers`,
      20,
      'block',
      'SSH keys'
    );
  const standard = new Set(STANDARD_SSH_KEYS.map(([name]) => name));
  return [
    ...STANDARD_SSH_KEYS.map(([name, algo]) => ssh(name, algo)),
    ...otherSshKeyNames(home, standard).map((name) => ssh(name, 'SSH')),
    f(
      ['.aws', 'credentials'],
      'AWS access keys: full cloud account access',
      20,
      'block',
      'AWS access keys',
      awsCredentialsHoldSecret
    ),
    f(
      ['.aws', 'config'],
      'AWS configuration: account and region settings',
      5,
      'block',
      'AWS configuration',
      undefined,
      'config'
    ),
    f(
      ['.config', 'gcloud', 'credentials.db'],
      'Google Cloud credentials',
      15,
      'review',
      'Google Cloud login',
      gcloudStoreHoldsSecret
    ),
    f(
      ['.config', 'gcloud', 'application_default_credentials.json'],
      'Google Cloud application default credentials',
      15,
      'review',
      'Google Cloud login',
      gcloudAdcHoldsSecret
    ),
    f(
      ['.docker', 'config.json'],
      'Docker registry auth tokens',
      10,
      'review',
      'Docker registry login',
      dockerConfigHoldsSecret
    ),
    f(
      ['.netrc'],
      'FTP/HTTP credentials in plain text',
      15,
      'review',
      '.netrc passwords',
      netrcHoldsSecret
    ),
    f(
      ['.npmrc'],
      'npm auth token: can publish packages as you',
      10,
      'review',
      'npm token',
      npmrcHoldsSecret
    ),
  ];
}

function isReadableFile(file: string): boolean {
  try {
    if (!fs.statSync(file).isFile()) return false;
    fs.accessSync(file, fs.constants.R_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * The entries of the list that are on this machine, readable, and hold what
 * their description says. The one reader for blast and posture.
 *
 * Key files (no `holdsSecret`) are listed when present and are not opened.
 * The others are read up to MAX_CHECK_BYTES; a file over the cap is listed.
 */
export function reachableCredentialFiles(home: string): CredentialFile[] {
  return homeCredentialFiles(home).filter((c) => {
    if (!c.holdsSecret) return isReadableFile(c.full);
    const read = readCappedText(c.full, MAX_CHECK_BYTES);
    if (!read) return false; // absent, unreadable or not a regular file
    if (read.truncated) return true;
    return c.holdsSecret(read.text);
  });
}

/** What project-jail does for a set of files: all blocked, all asked, or both. */
export function jailEffectOf(
  files: ReadonlyArray<{ jail?: JailEffect }>
): JailEffect | 'both' | null {
  const effects = new Set(files.map((f) => f.jail).filter((j): j is JailEffect => !!j));
  if (effects.size === 0) return null;
  if (effects.size === 2) return 'both';
  return effects.has('block') ? 'block' : 'review';
}

/** "A", "A and B", "A, B and C": the distinct nouns of the files, in list order. */
export function nounsOf(files: ReadonlyArray<{ noun: string }>): string {
  const nouns = [...new Set(files.map((f) => f.noun))];
  if (nouns.length <= 1) return nouns[0] ?? '';
  return `${nouns.slice(0, -1).join(', ')} and ${nouns[nouns.length - 1]}`;
}
