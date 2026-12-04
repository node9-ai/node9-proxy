// src/utils/unattended.ts
// Unattended setup (node9-proxy#522 phase 4): the daemon runs `node9 agents add
// <id>` by itself for an agent installed after node9, with NODE9_UNATTENDED=1.
// Nobody asked for this run, so it holds itself to two rules a person at the
// terminal is not held to:
//   - a config file that is there and does not parse is never replaced (the
//     readers in setup.ts throw, and the setup stops);
//   - a file is copied to `<file>.node9-auto-bak` before node9 first writes it.
// Pure fs: setup.ts and mcp-wrap.ts both write agent configs and both call this.
import fs from 'fs';

export function isUnattended(): boolean {
  return process.env.NODE9_UNATTENDED === '1';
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

/**
 * A config file read during an unattended run that is there and cannot be used.
 * An empty file is not that: an agent that creates its config as a 0-byte file
 * (Antigravity's mcp_config.json) has nothing in it to lose.
 */
export function refuseUnparseableInUnattended(filePath: string): void {
  if (!isUnattended()) return;
  let text: string;
  try {
    text = fs.readFileSync(filePath, 'utf-8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
    throw new Error(`node9 unattended setup: ${filePath} could not be read, so it was left alone`, {
      cause: err,
    });
  }
  if (text.trim() === '') return;
  throw new Error(`node9 unattended setup: ${filePath} does not parse, so it was left alone`);
}
