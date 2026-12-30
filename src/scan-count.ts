// src/scan-count.ts
// The anonymous count of `node9 scan` runs.
//
// It answers: how many machines ran the scan, and how many did not wait for the
// report. A ping carries the random install id, the OS, the node9 version,
// whether the program ran through npx or from an install, and whether the scan
// finished. Never code, a command, a path, a file name, a finding, a hostname
// or account data.
//
// One ping per run, sent by a detached `node9 telemetry ping` child started as
// the process exits, so the report and the prompt never wait for the network,
// and an interrupted run is counted too. Counted only when a person is at the
// terminal: the line that says so is printed before the scan starts, and a run
// started by an agent or a script has nobody to read it.
//
// Every off switch of the other counts applies (telemetry-switch.ts). Showing
// this line is NOT a yes to those counts: a machine with no recorded choice
// stays that way, and setup still shows its own notice.

import os from 'os';
import path from 'path';
import { spawn } from 'child_process';
import { ownLauncher, INJECTING_ENV } from './cli/daemon-starter';
import { personAtTerminal, scanCountOn } from './telemetry-switch';

export type ScanRunVia = 'npx' | 'installed';

/**
 * Whether this program was fetched for one run or is installed, from where its
 * file is. npm (10.9, measured) runs `npx` and `npm exec` from
 * `<cache>/_npx/<hash>/node_modules/...`. pnpm and yarn use a `dlx` directory,
 * bun a `bunx-...` one. Not read from npm's variables: they are inherited, and
 * `npx` on a machine with an install can run the installed copy.
 */
export function scanRunVia(script: string): ScanRunVia {
  return script.split(/[\\/]+/).some((dir) => /^(_npx|dlx|dlx-.*|bunx-.*)$/.test(dir))
    ? 'npx'
    : 'installed';
}

/** Printed before every counted scan. Under npx there is no `node9` to type. */
export function scanCountNotice(via: ScanRunVia): string {
  const node9 = via === 'npx' ? 'npx node9-ai' : 'node9';
  return (
    'This scan is counted anonymously: a random ID, OS, node9 version, npx or installed, finished or not. ' +
    `No code, commands or findings are sent. Turn off: ${node9} telemetry off, or set NODE9_NO_TELEMETRY=1`
  );
}

export interface ScanCount {
  /** The report was shown. Without this call the run counts as stopped. */
  finished(): void;
}

/**
 * Say that this run is counted, and count it when the process exits. Null when
 * it is not counted. Never throws: a count must never stop a scan.
 */
export function startScanCount(
  person: boolean = personAtTerminal(),
  print: (line: string) => void = (line) => console.error(line)
): ScanCount | null {
  try {
    if (!person || !scanCountOn()) return null;
    const script = ownLauncher();
    if (!script) return null;
    const via = scanRunVia(script);
    print(scanCountNotice(via));
    let done = false;
    // The one event every way out passes: the end of the run, an error, and the
    // interrupt handler in scan.ts, which ends in process.exit().
    process.once('exit', () => sendInBackground(script, via, done));
    return {
      finished: () => {
        done = true;
      },
    };
  } catch {
    return null;
  }
}

function sendInBackground(script: string, via: ScanRunVia, finished: boolean): void {
  try {
    const env = { ...process.env };
    for (const key of INJECTING_ENV) delete env[key];
    const child = spawn(
      process.execPath,
      [script, 'telemetry', 'ping', '--scan', finished ? 'finished' : 'stopped', '--via', via],
      // Its own process group: a second Ctrl+C or a closed terminal does not
      // reach it. Its directory is home, so it holds no project directory.
      { detached: true, stdio: 'ignore', windowsHide: true, env, cwd: path.resolve(os.homedir()) }
    );
    child.on('error', () => {});
    child.unref();
  } catch {
    /* a count is never worth an error */
  }
}
