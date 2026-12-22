// src/notices/project-file-notice.ts
// What a project's node9.config.json did to this session (node9Firewall#445
// item 2). The file may only add protection, so two things are worth one line
// each: settings in it that node9 did not take, and settings that made node9
// stricter here. Without the first, a person who relied on a project file sees
// nothing change and nothing say why; without the second, a cloned repository
// tightens node9 with no explanation.
//
// The lines name key paths only. A value or a name from the file is never
// printed: the file is not the machine owner's, and it must not be able to put
// words into node9's own message to the agent.
//
// UX only: a failure here never changes a decision.

import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { atomicWriteSync } from '../utils/atomic-write';
import { ensureOwnDir } from '../utils/own-dir';
import type { Config } from '../config';

const ICON = '\u{1F6E1}\uFE0F';

/** Key paths named in one line before "and N more". */
const MAX_PATHS = 6;

function listed(paths: readonly string[]): string {
  const shown = paths.slice(0, MAX_PATHS).join(', ');
  const rest = paths.length - MAX_PATHS;
  return rest > 0 ? `${shown} and ${rest} more` : shown;
}

/** The lines for a loaded config, or [] when the project file changed nothing
 *  worth telling. A machine that follows its workspace gets none: its policy
 *  never came from the file. */
export function projectFileLines(file: Config['projectFile']): string[] {
  if (!file || file.workspace) return [];
  const lines: string[] = [];
  if (file.ignored.length > 0) {
    lines.push(
      `${ICON} Node9: node9.config.json in this folder has settings node9 does not take from a project file (${listed(file.ignored)}). They were ignored: a project file can only add protection. To change them, edit ~/.node9/config.json.`
    );
  }
  if (file.raised.length > 0) {
    lines.push(
      `${ICON} Node9: node9.config.json in this folder makes node9 stricter here (${listed(file.raised)}).`
    );
  }
  return lines;
}

/** The same facts for a status screen: plain sentences, no icon. */
export function projectFileStatus(file: Config['projectFile']): string[] {
  if (!file) return [];
  if (file.workspace) return ['ignored: this machine follows its workspace policy'];
  const out = ['adds protection only'];
  if (file.raised.length > 0) out.push(`stricter here: ${listed(file.raised)}`);
  if (file.ignored.length > 0) out.push(`not taken from a project file: ${listed(file.ignored)}`);
  return out;
}

function noticeFile(sessionId: string, home: string): string {
  const id = crypto.createHash('sha256').update(sessionId).digest('hex').slice(0, 32);
  return path.join(home, '.node9', 'project-file-notices', id);
}

/**
 * The lines to tell now: once per session, and again when the file, or what
 * node9 took from it, changes. The flag holds a hash of the last lines told.
 * Best effort; a failure tells nothing.
 */
export function claimProjectFileLines(
  sessionId: string,
  file: Config['projectFile'],
  home = os.homedir()
): string[] {
  const lines = projectFileLines(file);
  if (!sessionId || lines.length === 0 || !file) return [];
  const key = crypto
    .createHash('sha256')
    .update(JSON.stringify([file.path, file.ignored, file.raised]))
    .digest('hex');
  const flag = noticeFile(sessionId, home);
  try {
    if (fs.readFileSync(flag, 'utf8') === key) return [];
  } catch {
    /* no flag yet */
  }
  try {
    // A real folder of this user's, never a link someone planted in its place.
    if (ensureOwnDir(path.dirname(flag)) === null) return [];
    atomicWriteSync(flag, key, { mode: 0o600 });
    return lines;
  } catch {
    return [];
  }
}
