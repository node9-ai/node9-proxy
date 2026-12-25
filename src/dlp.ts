// src/dlp.ts
// Thin host wrapper over @node9/policy-engine's DLP module.
//
// Most of the DLP logic (patterns, scanArgs, scanText, redactText,
// matchSensitivePath) is pure and lives in the engine. This file only
// keeps the I/O wrapper for scanFilePath, which resolves symlinks via
// fs.realpathSync.native — that's the only filesystem touch in the
// scanner pipeline and the reason it can't be in the engine.

import fs from 'fs';
import path from 'path';
import {
  matchSensitivePath,
  sensitivePathMatch,
  jailedGlobTarget,
  type DlpMatch,
} from '@node9/policy-engine';

// Re-exports so existing import paths (`from '../dlp'`) keep working.
export type { DlpMatch, PiiPattern } from '@node9/policy-engine';
export {
  DLP_PATTERNS,
  DLP_SCAN_LIMITS,
  scanArgs,
  scanArgumentSecrets,
  inspectArgumentSecrets,
  scanText,
  redactText,
  scanInjection,
  detectArgsPii,
  REALTIME_PII_PATTERNS,
  matchCanary,
  matchCanaryArgs,
} from '@node9/policy-engine';
export type { CanaryValue, CanaryHit, CanaryView } from '@node9/policy-engine';
export type { InjectionMatch, InjectionContext, InjectionConfidence } from '@node9/policy-engine';

/** Search tools whose glob argument selects the files they read. */
const SEARCH_TOOLS = new Set(['grep', 'grep_search']);
const SEARCH_GLOB_KEYS = ['glob', 'include'];

/**
 * The paths of a tool call the sensitive-path scan reads: the file or
 * directory the call names (`file_path`, `path`, `filename`), and for a search
 * tool with a glob, the file that glob names under it. `Grep { path: DIR,
 * glob: ".env" }` reads `DIR/.env` as surely as `Grep { path: "DIR/.env" }`;
 * a glob that also selects ordinary names (`*.ts`) adds nothing
 * (jailedGlobTarget). One reader for the hook and for `node9 explain`.
 */
export function toolScanPaths(toolName: string, args: unknown): string[] {
  const argsObj =
    args && typeof args === 'object' && !Array.isArray(args)
      ? (args as Record<string, unknown>)
      : {};
  const named = String(argsObj.file_path ?? argsObj.path ?? argsObj.filename ?? '');
  const paths = named ? [named] : [];
  if (!SEARCH_TOOLS.has(toolName.toLowerCase())) return paths;
  for (const key of SEARCH_GLOB_KEYS) {
    const glob = argsObj[key];
    if (typeof glob !== 'string') continue;
    const target = jailedGlobTarget(glob);
    if (target) paths.push(named ? path.join(named, target) : target);
  }
  return paths;
}

/** File names the sensitive-path list holds only inside their folder
 *  (`.kube/config`, `.docker/config.json`). */
const HELD_WITH_FOLDER = ['config', 'config.json'];

/** Whether the held file is there. A folder that cannot be looked into is
 *  read as holding it, the answer scanFilePath gives for a path it cannot
 *  resolve. */
function holdsFile(file: string): boolean {
  try {
    return fs.statSync(file).isFile();
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code;
    return code !== 'ENOENT' && code !== 'ENOTDIR';
  }
}

/**
 * Checks whether a file path argument targets a sensitive credential file.
 * Resolves symlinks (if the file exists) before checking, to prevent symlink
 * escape attacks where a safe-looking path points to a protected file.
 *
 * Returns a DlpMatch if the path is sensitive, null if clean.
 */
export function scanFilePath(
  filePath: string,
  cwd = process.cwd(),
  options: {
    systemAccessHandled?: boolean;
    /** The call only reads the file: public material under `.ssh` is then
     *  not sensitive (node9Firewall#308). Decided on the RESOLVED path, so a
     *  `*.pub` symlink to a private key is still the private key. */
    readOnly?: boolean;
  } = {}
): DlpMatch | null {
  if (!filePath) return null;

  let resolved: string;
  try {
    const absolute = path.resolve(cwd, filePath);
    // Call native() unconditionally — no existsSync pre-check.
    // Skipping existsSync eliminates the TOCTOU window between the check and
    // the native() call. Missing files throw ENOENT, which is caught below and
    // treated as unresolvable (safe — a non-existent file can't be read).
    resolved = fs.realpathSync.native(absolute);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      // File doesn't exist yet (e.g. new file being written) — use raw path.
      // A non-existent file can't be a symlink, so no symlink escape is possible.
      resolved = path.resolve(cwd, filePath);
    } else {
      // Any other error (EACCES, unexpected throw, possible TOCTOU remnant) —
      // fail-closed: block rather than risk allowing a sensitive file.
      return sensitivePathMatch(filePath);
    }
  }

  const named = matchSensitivePath(resolved, filePath, options);
  if (named) return named;
  // A folder that holds a held file (`~/.kube` holds `config`): a search aimed
  // at the folder reads that file. The same pattern list decides, so only the
  // folders it knows count, and only when the file is there.
  for (const name of HELD_WITH_FOLDER) {
    const child = path.join(resolved, name);
    if (matchSensitivePath(child, filePath, options) && holdsFile(child))
      return sensitivePathMatch(filePath);
  }
  return null;
}
