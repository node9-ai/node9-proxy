// src/telemetry-switch.ts
// The on/off switch for the anonymous usage ping (fw#503), and the once-a-day
// check the hook runs. Kept apart from src/telemetry.ts on purpose: `check`
// imports this on every tool call, so it must not load setup.ts, the HTTP
// client or anything else heavy. See src/telemetry.ts for what is sent.

import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawn } from 'child_process';
import { atomicWriteSync } from './utils/atomic-write';
import { isCI } from './cli/interactive';
import { ownLauncher, INJECTING_ENV } from './cli/daemon-starter';

export type TelemetryChoice = 'on' | 'off';

import { telemetryDisabled } from './telemetry-env';

export { telemetryDisabled };

/**
 * Where the choice lives: ~/.node9/telemetry.json, `{"choice":"on"|"off"}`.
 * Its own file, not a key in config.json, because setup treats a machine with
 * no config.json as fresh (and picks its default protection from that): the
 * notice records its choice before setup writes the config, and must not
 * change what setup sees. Only the home directory is read, so a project file
 * or a cloud policy cannot turn the ping on.
 */
export function telemetryChoiceFile(): string {
  return path.join(os.homedir(), '.node9', 'telemetry.json');
}

/** The recorded choice, or null when none was ever made. */
export function readTelemetryChoice(): TelemetryChoice | null {
  try {
    const raw = JSON.parse(fs.readFileSync(telemetryChoiceFile(), 'utf8')) as unknown;
    const v = raw && typeof raw === 'object' ? (raw as Record<string, unknown>).choice : null;
    return v === 'on' || v === 'off' ? v : null;
  } catch {
    // Missing or unreadable is not a yes.
    return null;
  }
}

export function writeTelemetryChoice(choice: TelemetryChoice): void {
  const file = telemetryChoiceFile();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  atomicWriteSync(file, JSON.stringify({ choice }) + '\n', { mode: 0o600 });
}

export type TelemetryStatus =
  { on: true } | { on: false; reason: 'env' | 'ci' | 'off' | 'never-shown' };

/** Whether a ping may be sent from this process, and if not, why. */
export function telemetryStatus(env: NodeJS.ProcessEnv = process.env): TelemetryStatus {
  if (telemetryDisabled(env)) return { on: false, reason: 'env' };
  if (isCI(env)) return { on: false, reason: 'ci' };
  const choice = readTelemetryChoice();
  if (choice === 'on') return { on: true };
  return { on: false, reason: choice === 'off' ? 'off' : 'never-shown' };
}

/**
 * Whether `node9 scan` counts its run (src/scan-count.ts). Every off switch
 * applies. A machine with no recorded choice is counted: the scan prints its own
 * line, before it starts, on every run that is counted.
 */
export function scanCountOn(env: NodeJS.ProcessEnv = process.env): boolean {
  return !telemetryDisabled(env) && !isCI(env) && readTelemetryChoice() !== 'off';
}

// The notice for an install that never saw one (fw#503, B1)

/**
 * Printed once to a person at a terminal on a machine with no recorded choice:
 * mostly installs from before the first-run notice (2.79.0), which otherwise
 * stayed off for good. No em dash: it is product copy.
 */
export const TELEMETRY_UPGRADE_NOTICE =
  'node9 now sends anonymous usage counts once a day it runs: a random install ID, OS, version and detected agents. No code, commands or paths. Turn off: node9 telemetry off, or set NODE9_NO_TELEMETRY=1';

/**
 * Whether a person is at this process's terminal: stdin and stderr both TTYs.
 * A coding agent runs commands without a TTY, and what it reads is not what
 * the person read, so an agent's run must never count as having shown the
 * notice. stderr, not stdout: the notice goes there, and `node9 x | less`
 * still has a person in front of it.
 */
export function personAtTerminal(
  stdin: { isTTY?: boolean } = process.stdin,
  stderr: { isTTY?: boolean } = process.stderr
): boolean {
  return !!stdin.isTTY && !!stderr.isTTY;
}

/**
 * Whether this machine was set up before: a config file or a stored login.
 * A machine with neither is new, and the wizard, `node9 init` and `node9
 * login` show it the first-run notice instead (same rule as readFirstRunEnv).
 */
export function existingInstall(home: string = os.homedir()): boolean {
  const dir = path.join(home, '.node9');
  return (
    fs.existsSync(path.join(dir, 'config.json')) ||
    fs.existsSync(path.join(dir, 'credentials.json'))
  );
}

/**
 * Called before every CLI command except the hooks and `node9 telemetry`.
 * When a person is at the terminal and this machine never recorded a choice,
 * records `on` and prints the notice once (to stderr, so stdout stays clean
 * for JSON and MCP output). An earlier `off`, the env off switches and CI win.
 * The choice is written FIRST, so a machine that cannot store it is never told
 * it is on. Never throws.
 */
export function showTelemetryNoticeToPerson(
  person: boolean,
  print: (line: string) => void = (line) => console.error(line),
  env: NodeJS.ProcessEnv = process.env
): void {
  try {
    if (!person || telemetryDisabled(env) || isCI(env)) return;
    if (readTelemetryChoice() !== null) return;
    writeTelemetryChoice('on');
    print(TELEMETRY_UPGRADE_NOTICE);
  } catch {
    /* a notice must never stop a command */
  }
}

// daily_active, from the hook

const DAY_STAMP = 'telemetry-day';

function today(now: Date): string {
  return now.toISOString().slice(0, 10);
}

/**
 * Called from `check` on every tool call. With telemetry off by env it costs
 * nothing; otherwise one read of a 10-byte stamp file. On the first call of a
 * UTC day it writes the stamp FIRST (so a failure can never turn into a retry
 * on every call), then, if telemetry is on, starts `node9 telemetry ping`
 * detached and returns at once. The hook never waits for the network.
 * Never throws.
 */
export function maybeSendDailyActive(
  now: Date = new Date(),
  env: NodeJS.ProcessEnv = process.env
): void {
  try {
    if (telemetryDisabled(env) || isCI(env)) return;
    const dir = path.join(os.homedir(), '.node9');
    const stamp = path.join(dir, DAY_STAMP);
    const day = today(now);
    try {
      if (fs.readFileSync(stamp, 'utf8').trim() === day) return;
    } catch {
      /* no stamp yet */
    }
    if (!fs.existsSync(dir)) return; // not set up: nothing to count
    fs.writeFileSync(stamp, day + '\n', { mode: 0o600 });
    if (readTelemetryChoice() !== 'on') return;
    const script = ownLauncher();
    if (!script) return;
    const childEnv = { ...env };
    for (const key of INJECTING_ENV) delete childEnv[key];
    const child = spawn(process.execPath, [script, 'telemetry', 'ping'], {
      detached: true,
      stdio: 'ignore',
      // Without it Windows opens a console window for the detached child.
      windowsHide: true,
      env: childEnv,
      cwd: os.homedir(),
    });
    // spawn() reports exec failures on this event; without a listener it
    // would be an uncaught exception in the hook.
    child.on('error', () => {});
    child.unref();
  } catch {
    /* never fail a tool call over a usage count */
  }
}
