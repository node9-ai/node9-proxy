// packages/policy-engine/src/shell/compose-config.ts
// `docker compose config` read from one command's words (node9Firewall#583).
//
// `docker compose config` prints the project's resolved model: every `${VAR}`
// interpolated from `./.env` (or each `--env-file`), and with `--environment`
// the variables themselves. It reaches the `.env` file without naming a reader
// the credential jail knows. This module only says WHICH files a call prints
// the values of; the jail judges those files as it judges `cat FILE`, so an
// exempt name (`.env.example`) stays readable.
//
// The forms that print no value are not reads: `--no-interpolate` (the model
// as written), `-q` (validate only) and the name listings (`--services`,
// `--images`, `--profiles`, `--volumes`, `--networks`, `--hash`).
//
// Not covered: `docker compose run/exec app env`, which prints a container's
// environment, a runtime question rather than a file read.

import { trimTrailingSlashes } from './slashes';

const base = (w: string | null | undefined): string =>
  (w ?? '')
    .split(/[\\/]/)
    .pop()
    ?.toLowerCase()
    .replace(/\.(?:exe|cmd)$/, '') ?? '';

/** docker's own global options that take the next word as their value. */
const DOCKER_VALUE_OPTIONS = new Set([
  '--config',
  '-c',
  '--context',
  '-H',
  '--host',
  '-l',
  '--log-level',
  '--tlscacert',
  '--tlscert',
  '--tlskey',
]);

/** compose's global options that take the next word as their value
 *  (docker compose v2 and docker-compose v1). */
const COMPOSE_VALUE_OPTIONS = new Set([
  '-f',
  '--file',
  '-p',
  '--project-name',
  '--project-directory',
  '--env-file',
  '--profile',
  '--ansi',
  '--parallel',
  '--progress',
  '-c',
  '--context',
  '-H',
  '--host',
  '--log-level',
  '--tlscacert',
  '--tlscert',
  '--tlskey',
]);

/** `config` options after which nothing interpolated is printed. */
const NO_VALUE_FLAGS = new Set([
  '--no-interpolate',
  '-q',
  '--quiet',
  '--services',
  '--images',
  '--profiles',
  '--volumes',
  '--networks',
  '--hash',
  '-h',
  '--help',
]);

/**
 * Where compose's own arguments start (its global options, then the
 * subcommand), or -1 when `words[head]` is not compose. `head` is the command
 * head, wrappers already skipped.
 */
function composeArgsStart(words: (string | null)[], head: number): number {
  const name = base(words[head]);
  if (name === 'docker-compose') return head + 1;
  if (name !== 'docker') return -1;
  for (let i = head + 1; i < words.length; i++) {
    const w = words[i];
    if (w === null) return -1;
    if (w === 'compose') return i + 1;
    if (!w.startsWith('-')) return -1;
    if (DOCKER_VALUE_OPTIONS.has(w)) i++;
  }
  return -1;
}

/** The directory part of a compose file's path, or null for one in the current directory. */
function dirOf(file: string): string | null {
  const at = file.lastIndexOf('/');
  if (at < 0) return null;
  return at === 0 ? '/' : file.slice(0, at);
}

/**
 * The env files a `docker compose config` call prints values from, or null
 * when the call is not one (another subcommand, a no-value form). A null
 * entry is a file name that is not literal; the default `.env` is named as
 * `.env` when its directory is not literal, so the jail still sees the name.
 */
export function readComposeConfig(
  words: (string | null)[],
  head: number
): (string | null)[] | null {
  const start = composeArgsStart(words, head);
  if (start < 0) return null;
  const envFiles: (string | null)[] = [];
  let projectDir: string | null | undefined;
  let firstFile: string | null | undefined;
  let i = start;
  for (; i < words.length; i++) {
    const w = words[i];
    if (w === null) return null;
    if (!w.startsWith('-')) break;
    const eq = w.startsWith('--') ? w.indexOf('=') : -1;
    const name = eq > 0 ? w.slice(0, eq) : w;
    if (!COMPOSE_VALUE_OPTIONS.has(name)) continue;
    const value = eq > 0 ? w.slice(eq + 1) : words[i + 1];
    if (eq < 0) i++;
    if (value === undefined) return null;
    if (name === '--env-file') envFiles.push(value);
    else if (name === '--project-directory') projectDir = value;
    else if ((name === '-f' || name === '--file') && firstFile === undefined) firstFile = value;
  }
  const sub = words[i];
  if (sub !== 'config' && sub !== 'convert') return null;
  // `--environment` and `--variables` print what interpolation reads even
  // next to a no-value form (`--no-interpolate --environment`).
  const names = words
    .slice(i + 1)
    .filter((w): w is string => w !== null)
    .map((w) => (w.startsWith('--') && w.includes('=') ? w.slice(0, w.indexOf('=')) : w));
  const printsValues = names.some((n) => n === '--environment' || n === '--variables');
  if (!printsValues && names.some((n) => NO_VALUE_FLAGS.has(n))) return null;
  if (envFiles.length > 0) return envFiles;
  // The default env file sits in the project directory: `--project-directory`,
  // else the first compose file's directory, else the current directory.
  const dir =
    projectDir !== undefined
      ? projectDir
      : firstFile !== undefined && firstFile !== '-'
        ? firstFile === null
          ? null
          : dirOf(firstFile)
        : null;
  return [dir === null ? '.env' : `${trimTrailingSlashes(dir)}/.env`];
}
