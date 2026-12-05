// src/utils/unattended.ts
// Two things about writing an agent's config file that setup.ts and
// mcp-wrap.ts share. Pure fs.
//
// 1. A config file that is on disk and cannot be read as a config is never
//    replaced, in any run. Setup used to read such a file as absent, start
//    from an empty config and write that back: one comment in the file cost
//    the user everything else in it. The readers in setup.ts throw
//    ConfigLeftAloneError, and the setup stops.
//
// 2. Unattended setup (node9-proxy#522 phase 4): the daemon runs `node9 agents
//    add <id>` by itself for an agent installed after node9, with
//    NODE9_UNATTENDED=1. Nobody asked for this run, so a file is also copied
//    to `<file>.node9-auto-bak` before node9 first writes it.
import fs from 'fs';
import os from 'os';
import path from 'path';

export function isUnattended(): boolean {
  return process.env.NODE9_UNATTENDED === '1';
}

/**
 * The unattended run that only puts node9's own hooks back on an agent that
 * lost them (phase 4c). It changes none of the user's own entries: every
 * question setup would ask a person ("Wrap these MCP servers?") is answered no.
 */
export function isUnattendedRestore(): boolean {
  return isUnattended() && process.env.NODE9_UNATTENDED_RESTORE === '1';
}

export const UNATTENDED_BACKUP_SUFFIX = '.node9-auto-bak';

/**
 * Before an unattended write: keep the file as it was, once. The first backup
 * is the one from before node9 touched the file, so a later write never
 * replaces it, and a link someone left at the backup name is not followed
 * (COPYFILE_EXCL). No backup, no write: the caller's write does not happen.
 * A no-op in a run a person started, and for a file that is not there yet.
 */
export function backupBeforeUnattendedWrite(filePath: string): void {
  if (!isUnattended() || !fs.existsSync(filePath)) return;
  try {
    fs.copyFileSync(filePath, filePath + UNATTENDED_BACKUP_SUFFIX, fs.constants.COPYFILE_EXCL);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return;
    throw new Error(
      `node9 unattended setup: could not back up ${filePath}, so it was not changed`,
      { cause: err }
    );
  }
}

export type ConfigFormat = 'JSON' | 'TOML';

/** The path as a person writes it: `~/.cursor/mcp.json`. */
function shownPath(filePath: string): string {
  const home = os.homedir();
  return filePath.startsWith(home + path.sep) ? `~${filePath.slice(home.length)}` : filePath;
}

/**
 * A config file that is on disk and cannot be used as a config. Thrown by the
 * readers of a file node9 is about to change; nothing has been written to that
 * file when it is thrown.
 */
export class ConfigLeftAloneError extends Error {
  constructor(
    readonly filePath: string,
    readonly format: ConfigFormat,
    options?: ErrorOptions
  ) {
    super(`${shownPath(filePath)} could not be read as ${format}, so node9 left it alone`, options);
    this.name = 'ConfigLeftAloneError';
  }
}

/**
 * Read a config file node9 is about to change. null: no file, or an empty one
 * (an agent that creates its config as a 0-byte file, like Antigravity's
 * mcp_config.json, has nothing in it to lose), and the caller starts from an
 * empty config. Anything else that is not a config object throws.
 */
export function readConfigToChange<T>(
  filePath: string,
  format: ConfigFormat,
  parse: (text: string) => unknown
): T | null {
  if (!fs.existsSync(filePath)) return null;
  let text: string;
  try {
    text = fs.readFileSync(filePath, 'utf-8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw new ConfigLeftAloneError(filePath, format, { cause: err });
  }
  if (text.trim() === '') return null;
  let parsed: unknown;
  try {
    parsed = parse(text);
  } catch (err) {
    throw new ConfigLeftAloneError(filePath, format, { cause: err });
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ConfigLeftAloneError(filePath, format);
  }
  return parsed as T;
}

/**
 * For a read that only looks (a teardown, a migration): attended, a file that
 * does not parse reads as absent and nothing is written to it. Unattended, the
 * run stops at the first file it cannot read.
 */
export function refuseUnparseableInUnattended(filePath: string, format: ConfigFormat): void {
  if (!isUnattended()) return;
  let text: string;
  try {
    text = fs.readFileSync(filePath, 'utf-8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
    throw new ConfigLeftAloneError(filePath, format, { cause: err });
  }
  if (text.trim() === '') return;
  throw new ConfigLeftAloneError(filePath, format);
}
