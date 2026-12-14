// src/daemon/idle.ts
// What the daemon does when it has been idle for 12 hours (fw#572).
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawn } from 'child_process';

export interface IdleTimeoutDeps {
  /** A dashboard machine (isDashboardMachine), read at fire time. */
  dashboard: () => boolean;
  /** Ask the installed node9 to replace this daemon if it is an older build. */
  refresh: () => void;
  /** Re-arm the idle timer. */
  keepRunning: () => void;
  /** The old idle exit. */
  exit: () => void;
}

/**
 * A dashboard machine's daemon is its heartbeat, policy sync and audit
 * shipper. Exiting after 12 quiet hours left two Windows machines offline with
 * a stale policy, because their logon Startup entry does not bring a daemon
 * back until the next logon. So such a daemon stays up. The idle exit used to
 * be what replaced a daemon after an npm upgrade on a quiet machine; staying up
 * instead, it asks the installed build to refresh it (a no-op when it is
 * already current). Other machines keep the old exit.
 */
export function onIdleTimeout(deps: IdleTimeoutDeps): void {
  let dashboard = false;
  try {
    dashboard = deps.dashboard();
  } catch {
    /* unreadable credentials: keep the old idle exit */
  }
  if (!dashboard) {
    deps.exit();
    return;
  }
  try {
    deps.refresh();
  } catch {
    /* best effort: the next hook call also asks for a refresh */
  }
  deps.keepRunning();
}

/**
 * Start `node9 daemon refresh` from the script this daemon was started with.
 * After an npm upgrade that path holds the new build, whose refresh replaces
 * this daemon only when it is older. Detached, output discarded, never throws.
 */
export function spawnDaemonRefresh(script: string | undefined = process.argv[1]): void {
  if (process.env.NODE9_TESTING === '1') return;
  if (!script || !path.isAbsolute(script) || !fs.existsSync(script)) return;
  const child = spawn(process.execPath, [script, 'daemon', 'refresh'], {
    detached: true,
    stdio: 'ignore',
    cwd: os.homedir(),
  });
  child.on('error', () => {
    /* the next hook call asks again */
  });
  child.unref();
}
