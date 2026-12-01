// src/cursor-hooks.ts
// Grok Build (formerly Cursor) hook files, read from the hook itself.
//
// A Cursor call can reach `node9 check` twice: through node9's native entry in
// ~/.cursor/hooks.json (`--agent cursor`) and through the Claude Code hooks the
// app imports from ~/.claude/settings.json ("Third-Party Imports", on by
// default). The app runs every matching hook and lets any deny win, so the
// imported call can step aside when a working native entry exists: one
// verdict, one audit row, one approval prompt per call.
import fs from 'fs';
import os from 'os';
import path from 'path';
import { isNode9Hook, isStaleHookCommand } from './hook-command';

/** The flag node9 writes on its native Cursor hook entries. */
export const CURSOR_AGENT_FLAG = '--agent cursor';

/** The hook files the app reads for every project of this user: the user's
 *  own, and the machine-wide one IT installs (Grok Build hooks docs). */
export function cursorHookFiles(
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform
): string[] {
  const files = [path.join(home, '.cursor', 'hooks.json')];
  if (platform === 'darwin') files.push('/Library/Application Support/Cursor/hooks.json');
  else if (platform === 'win32') files.push('C:\\ProgramData\\Cursor\\hooks.json');
  else files.push('/etc/cursor/hooks.json');
  return files;
}

/** True when the command is a node9 native Cursor hook entry. */
export function isNode9CursorHookCommand(command: unknown): boolean {
  return (
    typeof command === 'string' &&
    isNode9Hook(command) &&
    /(?:^|\s)--agent(?:\s+|=)cursor(?:\s|$)/.test(command)
  );
}

/**
 * True when a native node9 entry for this Cursor event is in one of the hook
 * files and still points at a node9 that exists. A stale entry does not count:
 * the app would fail to run it, and the imported call must then check.
 * Never throws: an unreadable file counts as no entry.
 */
export function nativeCursorHookWired(
  event: string,
  home: string = os.homedir(),
  platform: NodeJS.Platform = process.platform
): boolean {
  for (const file of cursorHookFiles(home, platform)) {
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(file, 'utf-8'));
      const hooks = (parsed as { hooks?: unknown } | null)?.hooks;
      if (!hooks || typeof hooks !== 'object') continue;
      const entries = (hooks as Record<string, unknown>)[event];
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        const command = (entry as { command?: unknown } | null)?.command;
        if (isNode9CursorHookCommand(command) && !isStaleHookCommand(command as string)) {
          return true;
        }
      }
    } catch {
      /* missing or unreadable: no native entry in this file */
    }
  }
  return false;
}
