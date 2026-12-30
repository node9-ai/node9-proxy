// src/telemetry.ts
// The anonymous usage ping (fw#503): one switch, one notice, two events. The
// count of `node9 scan` runs (src/scan-count.ts) is sent from here too, under the
// same switch and with a line of its own.
//
// What it answers: how many machines start the setup wizard (and which path
// they pick), and how many machines run node9 on a given day. Nothing else.
//
// What a ping carries: the random install id from ~/.node9/machine-id, the OS,
// the node9 version, the agents detected on the machine, the event name and,
// for `wizard_started`, the path chosen (local or dashboard), and for
// `login_finished`, how the browser login ended. Never a path, a command, a
// repository name, a hostname or account data.
//
// When it is on: only after this machine has shown a notice (or the user ran
// `node9 telemetry on`). A new machine sees the first-run notice in the wizard,
// `node9 init` or `node9 login`. An install with no recorded choice (mostly
// from before 2.79.0, whose old stats question never stored its answer) sees
// TELEMETRY_UPGRADE_NOTICE the next time a person runs a node9 command at a
// terminal (telemetry-switch.ts); until then it stays off. Founder decision
// 2026-12-09 (fw#503 B1): opt-out for existing installs too, with a notice.
//
// Always off with NODE9_NO_TELEMETRY=1, DO_NOT_TRACK=1, under NODE9_TESTING,
// and in CI. `node9 telemetry off|on` records the choice in
// ~/.node9/telemetry.json (see telemetry-switch.ts for why it is not a key in
// config.json); a project file or a cloud policy cannot turn it on.

import { getMachineId } from './machine-id';
import { node9Version, detectAgents } from './setup';
import { isCI } from './cli/interactive';
import { sendScanRepoPing } from './ci-check/usage-ping';
import type { PingTarget } from './ci-check/usage-ping';
import { telemetryTarget } from './telemetry-env';
import {
  readTelemetryChoice,
  telemetryDisabled,
  scanCountOn,
  telemetryStatus,
  writeTelemetryChoice,
} from './telemetry-switch';
import type { ScanRunVia } from './scan-count';

export {
  readTelemetryChoice,
  telemetryDisabled,
  telemetryStatus,
  writeTelemetryChoice,
} from './telemetry-switch';
export type { TelemetryChoice, TelemetryStatus } from './telemetry-switch';
export { telemetryTarget } from './telemetry-env';

export type TelemetryEvent = 'wizard_started' | 'daily_active' | 'login_started' | 'login_finished';
export type WizardChoice = 'local' | 'dashboard';
/** How a browser login ended: the BrowserLoginOutcome kinds (fw#503 B3). */
export type LoginResult = 'connected' | 'partial' | 'failed' | 'cancelled';

export interface TelemetryPing {
  event: TelemetryEvent;
  machine_id: string;
  os: string;
  node9_version: string;
  agents_detected: string[];
  /** `wizard_started` only. */
  choice?: WizardChoice;
  /** `login_finished` only. */
  result?: LoginResult;
}

/** Printed once, on the first run of a fresh machine. */
export const TELEMETRY_NOTICE =
  'node9 sends anonymous usage counts when setup starts and once a day it runs (a random install ID, OS, version and detected agents; no code, commands or paths). Turn off: node9 telemetry off, or set NODE9_NO_TELEMETRY=1';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * The first-run notice. On a fresh machine (no config, no credentials before
 * this run) it prints the notice once and records `on`, which is what lets the
 * pings below go out. On any other machine it does nothing: an existing
 * install keeps whatever it had, which for one that never saw the notice is
 * off. Never throws.
 */
export function showTelemetryNoticeOnce(
  fresh: boolean,
  print: (line: string) => void = console.log,
  env: NodeJS.ProcessEnv = process.env
): void {
  try {
    if (!fresh || telemetryDisabled(env) || isCI(env)) return;
    if (readTelemetryChoice() !== null) return;
    writeTelemetryChoice('on');
    print(TELEMETRY_NOTICE);
  } catch {
    /* a notice must never stop setup */
  }
}

export function buildTelemetryPing(
  event: TelemetryEvent,
  choice?: WizardChoice,
  result?: LoginResult
): TelemetryPing {
  const detected = detectAgents();
  const ping: TelemetryPing = {
    event,
    machine_id: getMachineId(),
    os: process.platform,
    node9_version: node9Version(),
    agents_detected: (Object.keys(detected) as Array<keyof typeof detected>).filter(
      (k) => detected[k]
    ),
  };
  if (choice) ping.choice = choice;
  if (result) ping.result = result;
  return ping;
}

/**
 * Send one ping if telemetry is on. Best effort: resolves within `timeoutMs`
 * whatever the network does, never throws, never writes to stdout.
 */
export async function sendTelemetry(
  event: TelemetryEvent,
  choice?: WizardChoice,
  opts: SendOptions = {},
  result?: LoginResult
): Promise<void> {
  try {
    // Checked before the body is built: detecting agents reads the disk.
    if (!telemetryStatus().on) return;
    await post(buildTelemetryPing(event, choice, result), opts);
  } catch {
    /* best effort */
  }
}

/** `login_finished` with how the browser login ended (fw#503 B3). */
export function sendLoginFinished(result: LoginResult, opts: SendOptions = {}): Promise<void> {
  return sendTelemetry('login_finished', undefined, opts, result);
}

/**
 * POST a ping body to /api/v1/telemetry when telemetry is on. Shared by every
 * install-side event, so all of them follow the one switch. Never throws.
 */
export async function postTelemetry(
  body: { machine_id: string },
  opts: SendOptions = {}
): Promise<void> {
  try {
    if (!telemetryStatus().on) return;
    await post(body, opts);
  } catch {
    /* best effort */
  }
}

/** One `node9 scan` run (src/scan-count.ts). These six fields and nothing else. */
export interface ScanPing {
  event: 'scan';
  machine_id: string;
  os: string;
  node9_version: string;
  run_via: ScanRunVia;
  finished: boolean;
}

export function buildScanPing(run_via: ScanRunVia, finished: boolean): ScanPing {
  return {
    event: 'scan',
    machine_id: getMachineId(),
    os: process.platform,
    node9_version: node9Version(),
    run_via,
    finished,
  };
}

/**
 * Send one `scan` ping. Not `telemetryStatus()`: the scan says it is counted on
 * the run itself, so it needs no earlier notice. The switches are read again
 * here, so `node9 telemetry off` during the scan holds. Never throws.
 */
export async function sendScanCount(
  via: ScanRunVia,
  finished: boolean,
  opts: SendOptions = {}
): Promise<void> {
  try {
    if (!scanCountOn()) return;
    await post(buildScanPing(via, finished), opts);
  } catch {
    /* best effort */
  }
}

interface SendOptions {
  timeoutMs?: number;
  target?: PingTarget;
}

/** No machine id, no ping. The scan-repo sender: cancellable DNS, a hard cap, no output. */
async function post(body: { machine_id: string }, opts: SendOptions): Promise<void> {
  if (!UUID_RE.test(body.machine_id)) return;
  await sendScanRepoPing(body, opts.timeoutMs ?? 1500, opts.target ?? telemetryTarget());
}
