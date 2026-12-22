// src/mcp-choice.ts
// MCP entries whose wrapping is settled: the user unwrapped the server, said no
// when setup asked, or the daemon already wrapped it once by itself. The daemon
// wraps none of them again. Kept by config file and server name, not by the
// command, so an edited argument does not reopen the question.
import fs from 'fs';
import path from 'path';
import os from 'os';
import { appendToLog, HOOK_DEBUG_LOG } from './audit/index.js';
import { atomicWriteSync } from './utils/atomic-write';

const settledFile = (): string => path.join(os.homedir(), '.node9', 'mcp-wrap-settled.json');

const settledKey = (mcpFile: string, name: string): string => `${path.resolve(mcpFile)}#${name}`;

/** The settled keys, or null when the file is there and cannot be read: the
 *  caller must then not wrap anything on its own. */
function loadSettled(): Set<string> | null {
  let text: string;
  try {
    text = fs.readFileSync(settledFile(), 'utf-8');
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? new Set() : null;
  }
  try {
    const raw = JSON.parse(text) as unknown;
    return Array.isArray(raw)
      ? new Set(raw.filter((v): v is string => typeof v === 'string'))
      : null;
  } catch {
    return null;
  }
}

/** True when the daemon must leave the entry as it is. */
export function isWrapSettled(mcpFile: string, name: string): boolean {
  const settled = loadSettled();
  return settled === null || settled.has(settledKey(mcpFile, name));
}

/** Returns whether it was recorded. */
export function settleWrap(mcpFile: string, names: string[]): boolean {
  try {
    // An unreadable list is started over by a user's choice; the daemon never
    // gets here with one (isWrapSettled is true for every entry).
    const settled = loadSettled() ?? new Set<string>();
    for (const name of names) settled.add(settledKey(mcpFile, name));
    const file = settledFile();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    atomicWriteSync(file, JSON.stringify([...settled], null, 2), { mode: 0o600 });
    return true;
  } catch (err) {
    appendToLog(HOOK_DEBUG_LOG, {
      event: 'mcp-wrap-settle-failed',
      error: (err as Error)?.message,
    });
    return false;
  }
}
