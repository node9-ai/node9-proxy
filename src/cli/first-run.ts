import fs from 'fs';
import os from 'os';
import path from 'path';
import { getCredentials } from '../config';
import { getAgentWiring } from '../agent-wiring';
import { isUnwired } from '../agent-verdict';
import { loginViaBrowser } from '../auth/browser-login';
import { renderOnboardOutcome } from '../onboarding';
import { disconnectMachine } from './commands/logout';
import { runLocalSetup, renderSummary } from './local-setup';
import { isCI, isInteractive, isPromptCancellation, SetupError } from './interactive';
import { safeMessage } from '../utils/safe-text';
import { sendTelemetry, showTelemetryNoticeOnce } from '../telemetry';

export interface FirstRunEnv {
  stdinTTY: boolean;
  stdoutTTY: boolean;
  ci: boolean;
  hasConfig: boolean;
  hasCredentials: boolean;
}
export function readFirstRunEnv(): FirstRunEnv {
  return {
    stdinTTY: !!process.stdin.isTTY,
    stdoutTTY: !!process.stdout.isTTY,
    ci: isCI() || process.env.NODE9_NONINTERACTIVE === '1',
    hasConfig: fs.existsSync(path.join(os.homedir(), '.node9/config.json')),
    // Any stored profile means this is not a never-configured machine. Treat
    // malformed credential files conservatively and leave repair to explicit setup.
    hasCredentials:
      !!getCredentials() || fs.existsSync(path.join(os.homedir(), '.node9/credentials.json')),
  };
}
export function shouldOfferFirstRun(env: FirstRunEnv): boolean {
  return env.stdinTTY && env.stdoutTTY && !env.ci && !env.hasConfig && !env.hasCredentials;
}

/**
 * The usage notice and the dashboard-path ping for a plain `node9 login`, the
 * command the home page gives after `npm install -g node9-ai`. Without this, a
 * machine set up that way never saw the notice and stayed off for good, its
 * daily count included (fw#503, measured 2026-12-09). Same rule as the wizard:
 * only a fresh machine (no config, no stored login) is turned on, and only a
 * fresh machine counts as a new dashboard start. Call it BEFORE the login
 * writes credentials, or every machine reads as not fresh. The returned
 * promise is capped at 1.5 s and never rejects.
 */
export function startLoginTelemetry(
  env: Pick<FirstRunEnv, 'hasConfig' | 'hasCredentials'> = readFirstRunEnv(),
  print: (line: string) => void = console.log
): Promise<void> {
  const fresh = !env.hasConfig && !env.hasCredentials;
  showTelemetryNoticeOnce(fresh, print);
  return fresh ? sendTelemetry('wizard_started', 'dashboard') : Promise.resolve();
}
export function unwiredAgentHint(home: string = os.homedir()): string {
  const unwired = getAgentWiring(home).filter((a) => isUnwired(a, home));
  return unwired.length
    ? `\nDetected agents not configured: ${unwired.map((a) => a.label).join(', ')}. Run node9 setup.\n`
    : '';
}
export async function runSetupWizard(opts: { version: string }): Promise<void> {
  if (!isInteractive()) {
    console.log('Interactive setup needs a terminal. For scripts, run: node9 init --recommended');
    return;
  }
  try {
    // Read before anything below writes a config or a credential: only a
    // machine that had neither is fresh, and only a fresh machine turns the
    // usage ping on (by showing the notice). An existing install keeps its
    // choice, which is off when it never saw the notice.
    const first = readFirstRunEnv();
    showTelemetryNoticeOnce(!first.hasConfig && !first.hasCredentials);
    const { select, confirm } = await import('@inquirer/prompts');
    const choice = await select({
      message: 'How would you like to set up Node9?',
      choices: [
        {
          name: 'Connect to dashboard',
          value: 'dashboard',
          description: 'Central policy, approvals, and cloud audit.',
        },
        {
          name: 'Protect this machine locally',
          value: 'local',
          description: 'Local protection without an account.',
        },
      ],
    });
    // Not awaited: the wizard goes on while it is sent, and it is capped at
    // 1.5 s, so it never holds the process open longer than that.
    void sendTelemetry('wizard_started', choice === 'dashboard' ? 'dashboard' : 'local');
    if (choice === 'dashboard') {
      // Device onboarding writes the default profile. Env keys and named profiles
      // would make sync operate under a different identity than the browser login.
      if (
        process.env.NODE9_API_KEY ||
        (process.env.NODE9_PROFILE && process.env.NODE9_PROFILE !== 'default')
      ) {
        console.log(
          'Unset NODE9_API_KEY and NODE9_PROFILE before browser setup. Your current connection was not changed.'
        );
        process.exitCode = 1;
        return;
      }
      let result = await loginViaBrowser({ cliVersion: opts.version });
      while (result.kind === 'partial') {
        console.log(renderOnboardOutcome(result.outcome, { workspaceName: result.workspaceName }));
        const action = await select({
          message: 'Connection is incomplete. What next?',
          choices: [
            { name: 'Retry', value: 'retry' },
            { name: 'Disconnect and continue locally', value: 'local' },
            { name: 'Keep connected, fix later', value: 'keep' },
          ],
        });
        if (action === 'retry') {
          result = await result.retry();
          continue;
        }
        if (action === 'keep') {
          console.log('Connection kept. Run node9 sync to retry.');
          return;
        }
        const disconnected = await disconnectMachine({
          resetCloudApprover: true,
          profile: 'default',
        });
        if (disconnected.outcome === 'unreachable') {
          console.log(
            `Disconnected locally. Cloud revocation was not confirmed: ${safeMessage(disconnected.detail)}. Disconnect this machine in the dashboard.`
          );
        } else if (disconnected.outcome === 'unreadable') {
          console.log(
            'Disconnected locally. The credentials file could not be read, so the key was not revoked; it was moved aside. Disconnect this machine in the dashboard.'
          );
        }
        console.log(renderSummary(await runLocalSetup({ interactive: true })));
        return;
      }
      if (result.kind === 'connected') {
        console.log(renderOnboardOutcome(result.outcome, { workspaceName: result.workspaceName }));
        return;
      }
      console.log(safeMessage(result.reason));
      if (getCredentials()) {
        console.log('Your existing connection was kept. Run node9 setup to manage it.');
        return;
      }
      if (!(await confirm({ message: 'Continue with local protection?', default: true }))) return;
    }
    if (getCredentials()) {
      console.log(
        'This machine already has a connection. It will be kept; use node9 logout to disconnect. Workspace-managed policy is read-only here.'
      );
    }
    console.log(renderSummary(await runLocalSetup({ interactive: true })));
  } catch (error) {
    if (error instanceof SetupError) {
      console.error(`✗ ${error.message}`);
      process.exitCode = 1;
      return;
    }
    if (!isPromptCancellation(error)) throw error;
    console.log('Setup cancelled. Completed steps were kept; run node9 setup to continue.');
    process.exitCode = 130;
  }
}
