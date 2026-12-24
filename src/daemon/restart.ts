// src/daemon/restart.ts
// `node9 daemon restart` on a Mac whose login service is loaded.
//
// The plist has KeepAlive: launchd starts a daemon again whenever one exits.
// Stopping the daemon and then asking launchd to restart the job raced with
// that. The request did not go through, a plain daemon was started, and
// launchd's own was up at the same moment: from then on it started one every
// 10 s that found the port held and left. So the job is taken out first.
import chalk from 'chalk';
import { isDaemonReachable, isDaemonRunning, probeDaemonHealth } from '../auth/daemon';
import { CURRENT_BUILD } from './build-id';
import {
  isDaemonServiceEnabled,
  launchdJobPid,
  loadDaemonService,
  mayUseServiceManager,
  repairStaleUnit,
  resolveNode9Binary,
  restartDaemonService,
  serviceTarget,
  unloadDaemonService,
} from './service';

/** Longer than launchd's 10 s between two starts of one job. */
const JOB_UP_MS = 15_000;

/**
 * not-loaded:     no job to go through (another platform, no login service).
 *                 Nothing was done.
 * service:        the job's own daemon serves.
 * start-directly: the daemon is stopped and no job will start one now: the
 *                 caller starts a plain daemon.
 * failed:         launchd kept the job and its daemon does not serve. A plain
 *                 daemon would bring back the pair this file exists to avoid.
 */
export type LaunchdRestart = 'not-loaded' | 'service' | 'start-directly' | 'failed';

async function until(pred: () => Promise<boolean>, ms: number): Promise<boolean> {
  const deadline = Date.now() + ms;
  for (;;) {
    if (await pred()) return true;
    if (Date.now() >= deadline) return false;
    await new Promise((r) => setTimeout(r, 250));
  }
}

/**
 * Who holds the port, once that is settled: `job` is the process launchd runs,
 * `stranger` any other daemon (an answer alone proves nothing: a plain daemon
 * gives one too), `nobody` when the time ran out.
 */
async function settledHolder(): Promise<'job' | 'stranger' | 'nobody'> {
  let strangerSince: number | null = null;
  let mute: { job: number; since: number } | null = null;
  let found: 'job' | 'stranger' | 'nobody' = 'nobody';
  await until(async () => {
    const probe = await probeDaemonHealth();
    const job = launchdJobPid();
    if (probe.kind === 'health' && typeof probe.health.pid === 'number') {
      if (probe.health.pid === job) found = 'job';
      else {
        // Not at once: the daemon that was stopped may still be on its way out.
        strangerSince ??= Date.now();
        if (Date.now() - strangerSince >= 1000) found = 'stranger';
      }
    } else if (probe.kind !== 'unreachable' && job !== null) {
      // The service of an older node9, which does not say its pid. A job that
      // finds the port held leaves at once, so one that stays is the holder.
      if (mute?.job !== job) mute = { job, since: Date.now() };
      if (Date.now() - mute.since >= 2000) found = 'job';
    }
    return found !== 'nobody';
  }, JOB_UP_MS);
  return found;
}

/** The daemon launchd runs holds the port. A hook that finds no daemon starts
 *  a plain one, and it can be faster than launchd: that one is stopped. */
async function jobTakesOver(stop: () => void): Promise<boolean> {
  for (let attempt = 0; ; attempt++) {
    const holder = await settledHolder();
    if (holder !== 'stranger' || attempt === 2) return holder === 'job';
    console.log(chalk.gray('   Another daemon took the port meanwhile; replacing it.'));
    if (isDaemonRunning()) stop();
    restartDaemonService(true); // not after launchd's 10 s pause
  }
}

/** Ctrl-C or a closed terminal must not end the command while the job is out
 *  of launchd: nothing would load it again before the next login. */
async function uninterrupted<T>(work: () => Promise<T>): Promise<T> {
  const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
  const hold = () => {};
  for (const s of signals) process.on(s, hold);
  try {
    return await work();
  } finally {
    for (const s of signals) process.off(s, hold);
  }
}

/** `stop` stops the daemon the pid file names. */
export async function restartThroughLaunchd(stop: () => void): Promise<LaunchdRestart> {
  if (process.platform !== 'darwin' || !mayUseServiceManager() || !isDaemonServiceEnabled()) {
    return 'not-loaded';
  }
  console.log(chalk.gray('Restarting the background service (this can take half a minute)...'));

  // A service that names a deleted node9 (repointDaemonService) is pointed at
  // this one while it is down anyway.
  const binary = resolveNode9Binary();
  const stale = binary !== null && serviceTarget(binary) === 'stale';
  const repair = repairStaleUnit(CURRENT_BUILD.version);

  const job = await uninterrupted(async (): Promise<'loaded' | 'kept' | 'out'> => {
    const unloaded = unloadDaemonService();
    // launchd still holds the old definition: file and job must agree.
    if (!unloaded) repair?.restore();

    if (isDaemonRunning()) stop();
    else console.log(chalk.green('✅ Stopped.')); // it left with its job

    if (!unloaded) return 'kept';
    await until(async () => !(await isDaemonReachable(300)), 3000);
    return loadDaemonService() ? 'loaded' : 'out';
  });

  if (job === 'out') {
    console.error(
      chalk.yellow(
        '⚠ launchd did not load the background service; starting the daemon directly. The service starts again at the next login.'
      )
    );
    return 'start-directly';
  }
  // launchd starts the daemon again by itself; this only hurries it, and its
  // answer says nothing (it is refused while such a start is under way).
  if (job === 'kept') restartDaemonService(true);
  if (await jobTakesOver(stop)) return 'service';

  // `stale`: the job that stayed names a node9 that is gone and cannot start
  // a daemon next to a plain one.
  if (job === 'loaded' ? unloadDaemonService() : stale) {
    console.error(
      chalk.yellow('⚠ The background service did not bring the daemon up; starting it directly')
    );
    return 'start-directly';
  }
  return 'failed';
}
