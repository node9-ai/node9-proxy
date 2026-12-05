// Shared installation steps and the script-compatible init command.
import type { Command } from 'commander';
import { legacyToV2 } from '../../config/v2';
import { writeConfigFile } from '../../config/write';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { DEFAULT_CONFIG, _resetConfigCache } from '../../config';
import { setupAgents, detectAgents, node9Version } from '../../setup';
import { getMachineId } from '../../machine-id';
import { atomicWriteSync } from '../../utils/atomic-write';
import { invalidConfig, isInteractive, isPromptCancellation, SetupError } from '../interactive';

export interface TelemetryPayload {
  event: 'init_completed';
  agents_detected: string[];
  os: string;
  node9_version: string;
  first_install: boolean;
  /**
   * The machine's durable UUID from ~/.node9/machine-id -- the SAME id login
   * binds the machine by, not a second telemetry-only one.
   *
   * Without it the ping has no identity, so the server can only count init
   * runs and `first_install` has to guess from whether a config file exists.
   * With it, a machine that runs `init` twice counts once, and an install can
   * later be recognised as the machine that logged in.
   *
   * Random, never derived from hostname or user, so it says nothing about the
   * machine by itself.
   */
  machine_id: string;
}

/**
 * Build the install-telemetry payload. Exported so the unit test can
 * pin the shape — including that `node9_version` resolves to a real
 * version string, not the literal 'unknown' (which is what the prior
 * `process.env.npm_package_version` read returned for global CLI
 * installs, since npm only populates that env var for `npm run …`).
 */
export function buildTelemetryPayload(agents: string[], firstInstall: boolean): TelemetryPayload {
  return {
    event: 'init_completed',
    agents_detected: agents,
    os: process.platform,
    node9_version: node9Version(),
    first_install: firstInstall,
    machine_id: getMachineId(),
  };
}

/**
 * The `init_completed` ping after local setup. It used to wait for a yes to a
 * stats question; it now follows the one telemetry switch (fw#503): on after
 * the first-run notice, off with `node9 telemetry off`, NODE9_NO_TELEMETRY,
 * DO_NOT_TRACK, in CI and in tests.
 */
export async function sendInstallPing(agents: string[], firstInstall: boolean): Promise<void> {
  const { postTelemetry } = await import('../../telemetry.js');
  await postTelemetry(buildTelemetryPayload(agents, firstInstall));
}

export function ensureConfig(mode?: string, force = false): { firstInstall: boolean } {
  const file = path.join(os.homedir(), '.node9', 'config.json');
  const firstInstall = !fs.existsSync(file);
  if (firstInstall || force) {
    // A new machine gets the v2 file, holding only what departs from the
    // shipped defaults: a mode, when one was chosen, and nothing else.
    const body = legacyToV2(
      mode !== undefined && mode !== DEFAULT_CONFIG.settings.mode
        ? { settings: { mode: mode as 'standard' } }
        : {}
    );
    atomicWriteSync(file, JSON.stringify(body, null, 2) + '\n', { mode: 0o600 });
  } else if (mode !== undefined) {
    try {
      writeConfigFile(file, (config) => {
        if (config.settings?.mode === mode) return;
        config.settings = { ...config.settings, mode: mode as 'standard' };
      });
    } catch {
      throw invalidConfig();
    }
  }
  _resetConfigCache();
  return { firstInstall };
}

/**
 * Wire every agent found on the machine. `leftAlone` names each agent that was
 * skipped because one of its config files could not be read (that file is not
 * changed), with the reason.
 */
export async function wireDetectedAgents(): Promise<{ wired: string[]; leftAlone: string[] }> {
  const detected = detectAgents();
  const found = (Object.keys(detected) as Array<keyof typeof detected>).filter((k) => detected[k]);
  const previous = process.env.NODE9_NONINTERACTIVE;
  process.env.NODE9_NONINTERACTIVE = '1';
  try {
    return await setupAgents(found);
  } finally {
    if (previous === undefined) delete process.env.NODE9_NONINTERACTIVE;
    else process.env.NODE9_NONINTERACTIVE = previous;
  }
}

export function registerInitCommand(program: Command): void {
  program
    .command('init')
    .description('Set up Node9: create config and wire all detected AI agents')
    .option('--force', 'Overwrite existing config')
    .option('-m, --mode <mode>', 'Protection level: audit | soft | standard | strict | block-all')
    .option('--skip-setup', 'Only configure protection; do not wire agents or install a service')
    .option('--recommended', 'Enable recommended protection without asking any questions')
    .action(
      async (options: {
        mode?: string;
        force?: boolean;
        skipSetup?: boolean;
        recommended?: boolean;
      }) => {
        try {
          const { runLocalSetup, renderSummary } = await import('../local-setup.js');
          const summary = await runLocalSetup({ ...options, interactive: isInteractive() });
          console.log(renderSummary(summary));
        } catch (error) {
          if (error instanceof SetupError) {
            console.error(`✗ ${error.message}`);
            process.exitCode = 1;
            return;
          }
          if (!isPromptCancellation(error)) throw error;
          console.log('Setup cancelled. Run node9 setup to continue.');
          process.exitCode = 130;
        }
      }
    );
}
