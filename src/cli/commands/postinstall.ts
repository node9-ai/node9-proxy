// src/cli/commands/postinstall.ts
// `node9 postinstall` (hidden): the last step of the one-line installer
// (install/install.sh, install/install.ps1), fw#572 phase 3.
//
// 1. Points what this machine already runs at THIS install:
//    - the hook shim and MCP launcher in ~/.node9/bin (POSIX). Setup is the
//      only other writer, so without this, a machine whose earlier node9 was
//      not on PATH (an nvm install in a shell that no longer loads nvm) would
//      keep running the earlier install.
//    - the login service, when it names another install.
// 2. Hands off: a machine never set up gets the first-run wizard; a machine
//    already set up gets its daemon moved to the new version.
import chalk from 'chalk';
import fs from 'fs';
import os from 'os';
import { ensureShims, pinnedNode, pinsNode, shimPath } from '../../node9-shim';
import {
  installDaemonService,
  installDaemonServiceForNextLogin,
  isDaemonServiceInstalled,
  resolveNode9Binary,
  serviceUnitNamesBinary,
} from '../../daemon/service';
import { describeRefresh, runDaemonRefresh } from '../../daemon/refresh';
import { readFirstRunEnv, shouldOfferFirstRun, runSetupWizard } from '../first-run';

export interface PostinstallDeps {
  platform: NodeJS.Platform;
  home: string;
  nodeExec: string;
  cliScript: string | undefined;
  print: (line: string) => void;
  /** Rewrites both shims toward nodeExec + cliScript; returns whether it wrote. */
  ensureShims: (home: string, nodeExec: string, cliScript: string) => boolean;
  serviceInstalled: () => boolean;
  /** True when the installed unit/plist starts `binary`. */
  serviceNamesBinary: (binary: string) => boolean;
  resolveBinary: () => string | null;
  /** Rewrites and restarts the service with this install (linux/darwin). */
  reinstallService: () => { ok: boolean };
  /** Rewrites the Windows startup entry with this install, starts nothing. */
  rewriteWindowsStartup: () => { ok: boolean };
  offerFirstRun: () => boolean;
  isSetUp: () => boolean;
  runWizard: () => Promise<void>;
  refreshDaemon: () => Promise<{ ok: boolean; text: string }>;
}

export type PostinstallOutcome = 'wizard' | 'not-set-up' | 'refreshed';

export async function runPostinstall(d: PostinstallDeps): Promise<PostinstallOutcome> {
  // 1a. Shims. Only when setup already wrote them: on a new machine setup
  // writes them itself, and nothing reads them before that.
  if (
    d.platform !== 'win32' &&
    d.cliScript &&
    pinsNode(d.nodeExec, d.cliScript) &&
    (fs.existsSync(shimPath('hook', d.home)) || fs.existsSync(shimPath('node9', d.home)))
  ) {
    if (d.ensureShims(d.home, pinnedNode(d.nodeExec, d.cliScript), d.cliScript)) {
      d.print(chalk.gray('  Agent hooks now run this install.'));
    }
  }

  // 1b. The login service.
  if (d.serviceInstalled()) {
    if (d.platform === 'win32') {
      d.rewriteWindowsStartup();
    } else {
      const binary = d.resolveBinary();
      if (binary && !d.serviceNamesBinary(binary)) {
        const r = d.reinstallService();
        d.print(
          r.ok
            ? chalk.gray('  The background service now runs this install.')
            : chalk.yellow('  Could not update the background service. Run: node9 daemon install')
        );
      }
    }
  }

  // 2. Hand off.
  if (d.offerFirstRun()) {
    await d.runWizard();
    return 'wizard';
  }
  if (!d.isSetUp()) {
    d.print('');
    d.print('  Next, connect this machine to your dashboard:  node9 login');
    d.print('  Or set it up without a dashboard:              node9 init --recommended');
    return 'not-set-up';
  }
  const r = await d.refreshDaemon();
  if (!r.ok) d.print(chalk.yellow(`  ${r.text}`));
  return 'refreshed';
}

/** The command's action. cli.ts imports this module only when the command
 *  runs: it pulls in the first-run wizard, which hooks must not load. */
export async function postinstallAction(version: string): Promise<void> {
  const home = os.homedir();
  await runPostinstall({
    platform: process.platform,
    home,
    nodeExec: process.execPath,
    cliScript: process.argv[1],
    print: (line) => console.log(line),
    ensureShims,
    serviceInstalled: isDaemonServiceInstalled,
    serviceNamesBinary: (binary) => serviceUnitNamesBinary(binary),
    resolveBinary: resolveNode9Binary,
    reinstallService: installDaemonService,
    rewriteWindowsStartup: installDaemonServiceForNextLogin,
    offerFirstRun: () => shouldOfferFirstRun(readFirstRunEnv()),
    isSetUp: () => {
      const env = readFirstRunEnv();
      return env.hasConfig || env.hasCredentials;
    },
    runWizard: () => runSetupWizard({ version }),
    refreshDaemon: async () => describeRefresh(await runDaemonRefresh()),
  });
}
