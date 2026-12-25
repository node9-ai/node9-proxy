// src/daemon/service.ts
// Install / uninstall the node9 daemon as a login service.
// macOS   → launchd user agent    ~/Library/LaunchAgents/ai.node9.daemon.plist
// Linux   → systemd user unit     ~/.config/systemd/user/node9-daemon.service
// Windows → Task Scheduler task   "Node9Daemon" (ONLOGON, via a hidden-window
//           VBS launcher at ~/.node9/daemon-launcher.vbs)
// Other   → unsupported (no-op with warning)
import fs from 'fs';
import path from 'path';
import os from 'os';
import { spawnSync, execFileSync } from 'child_process';
import { DAEMON_STARTUP_LOG, capStartupLog } from './startup-log';
import { HOST_ALLOW_ENV } from '../auth/api-url';
import { isCI } from '../cli/interactive';
import { atomicWriteSync } from '../utils/atomic-write';
import { isLastingInstall, isTemporaryPath } from '../install-method';

// ── Paths ──────────────────────────────────────────────────────────────────

const LAUNCHD_LABEL = 'ai.node9.daemon';
const LAUNCHD_PLIST = path.join(os.homedir(), 'Library', 'LaunchAgents', `${LAUNCHD_LABEL}.plist`);
const SYSTEMD_UNIT_DIR = path.join(os.homedir(), '.config', 'systemd', 'user');
const SYSTEMD_UNIT = path.join(SYSTEMD_UNIT_DIR, 'node9-daemon.service');

// ── Binary resolution ──────────────────────────────────────────────────────

/**
 * Resolve the absolute path to the node9 CLI binary.
 * Tries (in order): process.argv[1], PATH lookup via `which`/`where`.
 */
export function resolveNode9Binary(): string | null {
  // argv[1] is the currently running script — most reliable
  try {
    const script = process.argv[1];
    if (typeof script === 'string' && path.isAbsolute(script) && fs.existsSync(script)) {
      return fs.realpathSync(script);
    }
  } catch {
    /* fall through */
  }

  // Fall back to PATH lookup
  try {
    const cmd = process.platform === 'win32' ? 'where' : 'which';
    const r = spawnSync(cmd, ['node9'], { encoding: 'utf8', timeout: 3000 });
    if (r.status === 0 && r.stdout.trim()) {
      return r.stdout.trim().split('\n')[0].trim();
    }
  } catch {
    /* fall through */
  }

  return null;
}

/** `p` resolved, or null when it cannot be. */
function realOrNull(p: string): string | null {
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

/** Homebrew's fixed name for a path inside one version's folder:
 *  <prefix>/Cellar/node9/2.101.0/libexec/x -> <prefix>/opt/node9/libexec/x.
 *  Null for any other path. */
function homebrewOptPath(p: string): string | null {
  const m = /^(.*)\/Cellar\/([^/]+)\/[^/]+\/(.+)$/.exec(p);
  return m ? `${m[1]}/opt/${m[2]}/${m[3]}` : null;
}

/**
 * The path to write into a service unit for `p`. Homebrew installs each
 * version in a folder of its own and deletes the old one on upgrade, so a unit
 * that names the folder starts nothing at the next login; `opt/<formula>`
 * always leads to the current version. Used only when it leads to `p` now.
 * It matters for the node binary as much as for node9: `process.execPath` is
 * the resolved Cellar path, and `brew upgrade node` deletes it while node9
 * itself has not changed.
 */
export function stableServicePath(p: string): string {
  const viaOpt = homebrewOptPath(p);
  if (viaOpt === null) return p;
  const target = realOrNull(viaOpt);
  return target !== null && target === realOrNull(p) ? viaOpt : p;
}

// ── macOS launchd ──────────────────────────────────────────────────────────

/** Escape characters that are special in XML string content. */
function xmlEscape(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** Inverse of xmlEscape. `&amp;` last, or `&amp;lt;` would decode twice. */
function xmlUnescape(s: string): string {
  return s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

/**
 * Environment the service-launched daemon runs with. launchd, systemd and the
 * Windows startup script do not inherit the installing shell, so anything the
 * daemon needs from the environment has to be written into the unit here.
 *
 * NODE9_API_HOST_ALLOW is the self-hosted escape hatch for the apiUrl pin
 * (auth/api-url). The pin runs inside the daemon too (daemon/sync.ts
 * readCredentials), so without this a self-hosted operator's daemon rejects
 * its own host and ships the device key to api.node9.ai on every tick while
 * the hooks, which inherit the shell, keep working. Captured at
 * `node9 daemon install`; changing it means reinstalling, the same lifecycle
 * as everything else in the unit.
 */
export function daemonServiceEnv(): Record<string, string> {
  const env: Record<string, string> = { NODE9_AUTO_STARTED: '1' };
  const allow = process.env[HOST_ALLOW_ENV]?.trim();
  // A suffix list is letters, digits, dots, commas, wildcards and spaces.
  // Anything else is not a hostname and must not reach a unit file, a plist
  // or a VBS string literal.
  if (allow && /^[A-Za-z0-9.*,_ -]+$/.test(allow)) env[HOST_ALLOW_ENV] = allow;
  return env;
}

export function launchdPlist(binaryPath: string): string {
  const logDir = path.join(os.homedir(), '.node9');
  // Use the Node.js runtime + script path form so the plist works correctly
  // when node9 is installed via nvm, volta, or any version manager that doesn't
  // put the binary on a system-wide PATH available to launchd at boot.
  const nodePath = xmlEscape(stableServicePath(process.execPath));
  const scriptPath = xmlEscape(stableServicePath(binaryPath));
  const outLog = xmlEscape(path.join(logDir, 'daemon.log'));
  const errLog = xmlEscape(path.join(logDir, 'daemon-error.log'));
  const envEntries = Object.entries(daemonServiceEnv())
    .map(([k, v]) => `        <key>${xmlEscape(k)}</key>\n        <string>${xmlEscape(v)}</string>`)
    .join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>${nodePath}</string>
        <string>${scriptPath}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>StandardOutPath</key>
    <string>${outLog}</string>
    <key>StandardErrorPath</key>
    <string>${errLog}</string>
    <key>EnvironmentVariables</key>
    <dict>
${envEntries}
    </dict>
</dict>
</plist>
`;
}

function installLaunchd(binaryPath: string): void {
  const dir = path.dirname(LAUNCHD_PLIST);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(LAUNCHD_PLIST, launchdPlist(binaryPath), 'utf-8');
  // Unload any old version first — ignore errors (may not be loaded)
  spawnSync('launchctl', ['unload', LAUNCHD_PLIST], { encoding: 'utf8' });
  const r = spawnSync('launchctl', ['load', '-w', LAUNCHD_PLIST], {
    encoding: 'utf8',
    timeout: 5000,
  });
  if (r.status !== 0) {
    throw new Error(`launchctl load failed: ${r.stderr || r.stdout || 'unknown error'}`);
  }
}

function uninstallLaunchd(): void {
  if (fs.existsSync(LAUNCHD_PLIST)) {
    spawnSync('launchctl', ['unload', '-w', LAUNCHD_PLIST], { encoding: 'utf8', timeout: 5000 });
    fs.unlinkSync(LAUNCHD_PLIST);
  }
}

function isLaunchdInstalled(): boolean {
  return fs.existsSync(LAUNCHD_PLIST);
}

// ── Linux systemd ──────────────────────────────────────────────────────────

// DO NOT add `StandardError=append:%h/.node9/daemon-startup.log` to the unit below.
// It looks like the systemd equivalent of the auto-start path's stderr capture, but
// systemd opens that file ITSELF and does not create parent directories: with
// ~/.node9 absent (e.g. after the documented `rm -rf ~/.node9` reset) the unit fails
// with status=222/STDERR *before exec*, and Restart=on-failure then crash-loops it to
// the start limit and leaves it permanently dead. That is precisely the
// silent-stale-policy incident this diagnostic exists to prevent — caused by the
// diagnostic. Verified on systemd 255, 2026-07-18. A module-load crash under systemd
// goes to the journal instead: `journalctl --user -u node9-daemon`.
export function systemdUnit(binaryPath: string): string {
  // Use the Node.js runtime + script path explicitly so the unit works correctly
  // when node9 is installed via nvm, volta, or any version manager whose shims
  // are not available in the systemd user session PATH.
  const envLines = Object.entries(daemonServiceEnv())
    .map(([k, v]) => `Environment="${k}=${v}"`)
    .join('\n');
  return `[Unit]
Description=node9 approval daemon
After=network.target

[Service]
Type=simple
ExecStart=${stableServicePath(process.execPath)} ${stableServicePath(binaryPath)} daemon
Restart=on-failure
RestartSec=10s
${envLines}

[Install]
WantedBy=default.target
`;
}

/** Write the unit and make systemd read it. Starts nothing. */
function writeSystemdUnit(binaryPath: string): void {
  if (!fs.existsSync(SYSTEMD_UNIT_DIR)) {
    fs.mkdirSync(SYSTEMD_UNIT_DIR, { recursive: true });
  }
  fs.writeFileSync(SYSTEMD_UNIT, systemdUnit(binaryPath), 'utf-8');
  const reload = spawnSync('systemctl', ['--user', 'daemon-reload'], {
    encoding: 'utf8',
    timeout: 5000,
  });
  if (reload.status !== 0) {
    throw new Error(`systemctl daemon-reload failed: ${reload.stderr}`);
  }
}

function installSystemd(binaryPath: string): void {
  // Enable lingering so the service starts without a full login (useful in CI/servers)
  try {
    execFileSync('loginctl', ['enable-linger', os.userInfo().username], { timeout: 3000 });
  } catch {
    /* non-fatal — linger not available in all envs */
  }
  writeSystemdUnit(binaryPath);
  // Stop any manually-started daemon so the service becomes the sole owner.
  // If this fails (e.g. not running), that's fine — ignore the error.
  spawnSync('systemctl', ['--user', 'stop', 'node9-daemon'], { encoding: 'utf8', timeout: 3000 });
  const enable = spawnSync('systemctl', ['--user', 'enable', '--now', 'node9-daemon'], {
    encoding: 'utf8',
    timeout: 5000,
  });
  if (enable.status !== 0) {
    throw new Error(`systemctl enable failed: ${enable.stderr}`);
  }
}

function uninstallSystemd(): void {
  if (fs.existsSync(SYSTEMD_UNIT)) {
    spawnSync('systemctl', ['--user', 'disable', '--now', 'node9-daemon'], {
      encoding: 'utf8',
      timeout: 5000,
    });
    spawnSync('systemctl', ['--user', 'daemon-reload'], { encoding: 'utf8', timeout: 5000 });
    fs.unlinkSync(SYSTEMD_UNIT);
  }
}

function isSystemdInstalled(): boolean {
  return fs.existsSync(SYSTEMD_UNIT);
}

// ── Windows logon startup ──────────────────────────────────────────────────
// The per-user Startup folder, NOT Task Scheduler.
//
// schtasks was the first attempt and it is the wrong tool: `schtasks /Create`
// writes to the root task folder, which requires elevation. On a normal user
// account every install failed with `ERROR: Access is denied.` — reproduced
// on a founder machine with a bare `/TR notepad.exe`, so it was the mechanism,
// not our arguments (2026-08-29). Asking a developer to run an elevated shell
// to make logging work is not an onboarding step we are willing to ship.
//
// The Startup folder needs no privileges at all and is the true analogue of a
// launchd USER agent / `systemd --user` unit: per-user, at interactive logon.
// The trade is no restart-on-failure — acceptable, because the agent hooks
// already respawn a dead daemon on the next tool call.
//
// A .vbs there (rather than a .cmd or a shortcut to node) is what keeps the
// daemon INVISIBLE: a console app launched at logon parks a console window in
// the taskbar for the whole session. `Wscript.Shell.Run … , 0` starts it hidden.

const STARTUP_FILE = 'node9-daemon.vbs';

/**
 * Turn a failed spawnSync into a sentence a user can act on.
 *
 * The first Windows install reported `schtasks /Create failed: unknown error`
 * because the message only read stderr/stdout — but a command that never RAN
 * (missing binary, blocked, timed out) leaves both empty and reports itself in
 * `.error` / `.status: null`. A diagnostic that can print "unknown error" is
 * not a diagnostic. Exported for tests.
 */
export function describeSpawnFailure(
  what: string,
  r: {
    status: number | null;
    signal?: NodeJS.Signals | null;
    stdout?: string;
    stderr?: string;
    error?: Error;
  }
): string {
  const parts: string[] = [];
  const out = `${r.stderr ?? ''}${r.stdout ?? ''}`.trim();
  if (out) parts.push(out);
  if (r.error) {
    const code = (r.error as NodeJS.ErrnoException).code;
    parts.push(
      code === 'ENOENT' ? `${what.split(' ')[0]} not found on this machine` : r.error.message
    );
  }
  if (r.signal) parts.push(`killed by ${r.signal}`);
  if (!parts.length) {
    parts.push(
      r.status === null
        ? 'the command did not run (timed out or was blocked)'
        : `exit code ${r.status}`
    );
  }
  return `${what} failed: ${parts.join(' — ')}`;
}

/** The per-user Startup folder. Honours APPDATA (roaming/redirected profiles)
 *  before falling back to the conventional location. */
export function windowsStartupDir(homeDir: string = os.homedir()): string {
  // `||`, not `??` (repo rule): an APPDATA set to "" passes a ?? guard and
  // yields a RELATIVE path — the Startup entry would land somewhere random
  // and autostart would silently never happen. Caught by the unit test below.
  const appData = process.env.APPDATA || path.join(homeDir, 'AppData', 'Roaming');
  return path.join(appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup');
}

const WIN_LAUNCHER = () => path.join(windowsStartupDir(), STARTUP_FILE);

/**
 * The hidden-window launcher.
 *
 * ASCII ONLY. Windows Script Host reads a .vbs as ANSI unless it carries a
 * UTF-16 BOM, so a UTF-8 em dash in the first version rendered as `â€"` on the
 * founder's machine. It was only a comment that time; in a path it would have
 * broken the launch outright.
 *
 * VBS escapes a quote by doubling it. Windows paths cannot legally contain `"`,
 * so embedding them is safe — the guard is for a corrupted argv reaching us.
 * NODE9_AUTO_STARTED rides the launcher's process environment, matching what
 * the plist and the systemd unit set.
 */
export function windowsLauncherVbs(nodePath: string, scriptPath: string): string {
  for (const p of [nodePath, scriptPath]) {
    if (p.includes('"')) throw new Error(`Illegal quote in path: ${p}`);
  }
  return [
    "' Auto-generated by node9 - starts the approval daemon with no console window.",
    "' Recreated by `node9 daemon install`; removed by `node9 daemon uninstall`.",
    'Set sh = CreateObject("Wscript.Shell")',
    // Values are vetted by daemonServiceEnv: no double quote can reach here.
    ...Object.entries(daemonServiceEnv()).map(
      ([k, v]) => `sh.Environment("PROCESS")("${k}") = "${v}"`
    ),
    `sh.Run """${nodePath}"" ""${scriptPath}"" daemon", 0, False`,
    '',
  ].join('\r\n');
}

/** Write the Startup entry only. Windows runs it at the next logon. */
function writeWindowsLauncher(binaryPath: string): string {
  const target = WIN_LAUNCHER();
  const dir = path.dirname(target);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(target, windowsLauncherVbs(process.execPath, binaryPath), 'utf-8');
  return target;
}

function installWindowsStartup(binaryPath: string): void {
  const target = writeWindowsLauncher(binaryPath);
  // Start it now — parity with systemd's `enable --now` and launchd's `load`.
  // Best-effort: the logon entry is installed either way.
  spawnSync('wscript.exe', ['//B', target], { encoding: 'utf8', timeout: 10_000 });
}

function uninstallWindowsStartup(): void {
  const target = WIN_LAUNCHER();
  if (fs.existsSync(target)) fs.unlinkSync(target);
}

/** Installed and enabled are the same thing here: the file is in Startup or it
 *  is not. There is no disabled-but-present state to detect, unlike a systemd
 *  unit or a scheduled task. */
function isWindowsStartupInstalled(): boolean {
  return fs.existsSync(WIN_LAUNCHER());
}

// ── Public API ─────────────────────────────────────────────────────────────

export type ServiceInstallResult =
  | { ok: true; platform: 'launchd' | 'systemd' | 'startup-folder'; alreadyInstalled: boolean }
  | { ok: false; reason: string; unsupported?: boolean };

/**
 * Stop any manually-started daemon process so the service becomes the sole owner.
 * Reads the PID file and sends SIGTERM if the process is alive.
 */
function stopRunningDaemon(): void {
  const pidFile = path.join(os.homedir(), '.node9', 'daemon.pid');
  if (!fs.existsSync(pidFile)) return;
  try {
    const data = JSON.parse(fs.readFileSync(pidFile, 'utf-8')) as Record<string, unknown>;
    const pid = data.pid;
    const MAX_PID = 4_194_304;
    if (typeof pid === 'number' && Number.isInteger(pid) && pid > 0 && pid <= MAX_PID) {
      try {
        process.kill(pid, 'SIGTERM');
        // Give it a moment to shut down cleanly. Portable wait: the previous
        // `sh -c 'while kill -0 …'` poll assumed a POSIX shell and silently
        // did nothing on Windows. process.kill(pid, 0) probes liveness
        // everywhere; Atomics.wait is a sleep that needs no shell at all.
        const deadline = Date.now() + 3000;
        const sleeper = new Int32Array(new SharedArrayBuffer(4));
        while (Date.now() < deadline) {
          try {
            process.kill(pid, 0);
          } catch {
            break; // gone
          }
          Atomics.wait(sleeper, 0, 0, 100);
        }
      } catch {
        /* already dead */
      }
    }
    try {
      fs.unlinkSync(pidFile);
    } catch {
      /* non-fatal */
    }
  } catch {
    /* parse error — ignore */
  }
}

/**
 * Install the daemon as a login service for the current user.
 * Idempotent — safe to call again if already installed (reinstalls to pick up new binary path).
 */
export function installDaemonService(): ServiceInstallResult {
  const binary = resolveNode9Binary();
  if (!binary) {
    return { ok: false, reason: 'Could not locate the node9 binary. Is it in your PATH?' };
  }

  // Stop any manually-started daemon so the service becomes the sole authority.
  stopRunningDaemon();

  try {
    if (process.platform === 'darwin') {
      const alreadyInstalled = isLaunchdInstalled();
      installLaunchd(binary);
      return { ok: true, platform: 'launchd', alreadyInstalled };
    }

    if (process.platform === 'linux') {
      // Check systemd is available
      const check = spawnSync('systemctl', ['--user', '--version'], {
        encoding: 'utf8',
        timeout: 2000,
      });
      if (check.status !== 0) {
        return {
          ok: false,
          reason: 'systemd not available. Start the daemon manually with: node9 daemon start',
        };
      }
      const alreadyInstalled = isSystemdInstalled();
      installSystemd(binary);
      return { ok: true, platform: 'systemd', alreadyInstalled };
    }

    if (process.platform === 'win32') {
      const alreadyInstalled = isWindowsStartupInstalled();
      installWindowsStartup(binary);
      return { ok: true, platform: 'startup-folder', alreadyInstalled };
    }

    return {
      ok: false,
      reason: `Automatic service install is not supported on ${process.platform}. Start the daemon manually with: node9 daemon start`,
    };
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Install the login service for the NEXT login, without stopping or starting
 * anything now. The running daemon calls this on itself (fw#572): the full
 * `installDaemonService()` stops the running daemon from its pid file and
 * starts the unit, which from inside the daemon would kill the caller or start
 * a second daemon on the same port. Here the files are written and enabled
 * only; the current process keeps running until the next reboot or login,
 * when the service manager starts the daemon. Never throws.
 */
export function installDaemonServiceForNextLogin(): ServiceInstallResult {
  const binary = resolveNode9Binary();
  if (!binary) {
    return { ok: false, reason: 'Could not locate the node9 binary. Is it in your PATH?' };
  }
  try {
    if (process.platform === 'linux') {
      const check = spawnSync('systemctl', ['--user', '--version'], {
        encoding: 'utf8',
        timeout: 2000,
      });
      // No user systemd (WSL, containers): this machine can never have the
      // unit, which is not a failure to retry (fw#572 review).
      if (check.status !== 0)
        return { ok: false, reason: 'systemd not available', unsupported: true };
      writeSystemdUnit(binary);
      const enable = spawnSync('systemctl', ['--user', 'enable', 'node9-daemon'], {
        encoding: 'utf8',
        timeout: 5000,
      });
      if (enable.status !== 0) {
        return { ok: false, reason: `systemctl enable failed: ${enable.stderr}` };
      }
      return { ok: true, platform: 'systemd', alreadyInstalled: false };
    }
    if (process.platform === 'win32') {
      writeWindowsLauncher(binary);
      return { ok: true, platform: 'startup-folder', alreadyInstalled: false };
    }
    // macOS: see autostartRepairDecision. Login installs and loads the agent.
    return { ok: false, reason: `not supported on ${process.platform}`, unsupported: true };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

// ── Opt-out of the login service ────────────────────────────────────────────
// `settings.autoStartDaemon` cannot carry this: false there also stops the hook
// from starting the daemon on agent activity. A marker file records only "do
// not install the login service for me": written by `node9 daemon uninstall`,
// removed by `node9 daemon install`.

export function loginServiceOptOutPath(homeDir: string = os.homedir()): string {
  return path.join(homeDir, '.node9', 'login-service-off');
}

export function isLoginServiceOptedOut(homeDir?: string): boolean {
  try {
    return fs.existsSync(loginServiceOptOutPath(homeDir));
  } catch {
    return false;
  }
}

/** Best effort: a failed write leaves the previous choice in place. */
export function setLoginServiceOptOut(optedOut: boolean, homeDir?: string): void {
  const file = loginServiceOptOutPath(homeDir);
  try {
    if (optedOut) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(
        file,
        'Written by `node9 daemon uninstall`. node9 will not install its login service while this file exists. `node9 daemon install` removes it.\n',
        'utf-8'
      );
    } else if (fs.existsSync(file)) {
      fs.unlinkSync(file);
    }
  } catch {
    /* best effort */
  }
}

/**
 * May the running daemon install a missing login service on this machine?
 * Only a machine a person connected to the dashboard (credentials file, not a
 * local-only key), outside CI and env-key automation, that has not opted out.
 * A dashboard machine whose daemon dies at reboot shows a stale policy and
 * ships nothing until an agent happens to run (fw#572), and a login prompt
 * skipped once was never asked again.
 */
export function shouldInstallMissingAutostart(opts: {
  env: NodeJS.ProcessEnv;
  credentials: { localOnly?: boolean } | null;
  optedOut: boolean;
}): boolean {
  if (opts.env.NODE9_TESTING === '1') return false;
  if (opts.optedOut) return false;
  return isDashboardMachine(opts.env, opts.credentials);
}

/**
 * A machine a person connected to the dashboard: a credentials file with a
 * key that is not local-only, outside CI and env-key automation. Its daemon
 * carries the heartbeat, the policy sync and the audit shipper, so it is meant
 * to run all the time, not only around agent activity.
 */
export function isDashboardMachine(
  env: NodeJS.ProcessEnv,
  credentials: { localOnly?: boolean } | null
): boolean {
  if (env.NODE9_API_KEY) return false; // env-key machines are automation
  if (isCI(env)) return false;
  return !!credentials && !credentials.localOnly;
}

/**
 * Remove the daemon login service. Does not stop the currently running daemon process.
 */
export function uninstallDaemonService(): ServiceInstallResult {
  try {
    if (process.platform === 'darwin') {
      uninstallLaunchd();
      return { ok: true, platform: 'launchd', alreadyInstalled: false };
    }
    if (process.platform === 'linux') {
      uninstallSystemd();
      return { ok: true, platform: 'systemd', alreadyInstalled: false };
    }
    if (process.platform === 'win32') {
      uninstallWindowsStartup();
      return { ok: true, platform: 'startup-folder', alreadyInstalled: false };
    }
    return {
      ok: false,
      reason: `Service management not supported on ${process.platform}.`,
    };
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Returns whether the daemon login service is currently installed.
 */
export function isDaemonServiceInstalled(): boolean {
  if (process.platform === 'darwin') return isLaunchdInstalled();
  if (process.platform === 'linux') return isSystemdInstalled();
  if (process.platform === 'win32') return isWindowsStartupInstalled();
  return false;
}

/** Pure decision for the self-heal. `repair` = re-enable an already-installed but
 *  DISABLED unit (the incident state). A missing unit is installed (`install`)
 *  only when the caller says this machine may get one (`installMissing`: the
 *  running daemon of a dashboard-connected machine, fw#572). `init` and local
 *  machines never pass it: a local user was surprised by a service they did
 *  not ask for. No I/O — testable. */
export function autostartRepairDecision(opts: {
  installed: boolean;
  enabled: boolean;
  autoStartDaemon: boolean;
  installMissing?: boolean;
}): 'ok' | 'repair' | 'install' | 'skip' | 'unsupported' {
  if (!opts.autoStartDaemon) return 'skip'; // user opted out — never touch the service
  if (
    process.platform !== 'linux' &&
    process.platform !== 'darwin' &&
    process.platform !== 'win32'
  ) {
    return 'unsupported';
  }
  // Not on macOS: a plist written but not loaded reads as "installed but
  // disabled" until the next login, and loading it from inside the running
  // daemon starts a second one (RunAtLoad + KeepAlive) on the same port. There,
  // login installs the agent, and launchd restarts it after any exit.
  if (!opts.installed)
    return opts.installMissing && process.platform !== 'darwin' ? 'install' : 'skip';
  return opts.enabled ? 'ok' : 'repair'; // installed-but-disabled → re-enable
}

/**
 * Re-enable an already-installed autostart unit for next boot, WITHOUT stopping or
 * restarting the currently-running daemon. Unlike `installDaemonService()` (which
 * stops + `enable --now`), this is non-disruptive — safe to call from `login`.
 * Linux: `systemctl --user enable node9-daemon` (no `--now`). Darwin: launchd units
 * installed via `load -w` are already persistent, so a no-op. Never throws.
 */
function enableDaemonServiceQuiet(): boolean {
  try {
    if (process.platform === 'linux') {
      const r = spawnSync('systemctl', ['--user', 'enable', 'node9-daemon'], {
        encoding: 'utf8',
        timeout: 10_000,
      });
      return r.status === 0;
    }
    if (process.platform === 'win32') {
      // Nothing to re-enable: the Startup entry is present or absent, and
      // installing a missing one is not this function's job
      // (see autostartRepairDecision's `install`).
      return isWindowsStartupInstalled();
    }
    // darwin: `load -w` (done at install) already sets RunAtLoad persistently.
    return process.platform === 'darwin';
  } catch {
    return false;
  }
}

/** `failed`: the unit needed a repair and the enable did not go through
 *  (distinct from `skipped`, where nothing was to be done). */
export type HealResult = 'ok' | 'repaired' | 'installed' | 'skipped' | 'failed' | 'unsupported';

/**
 * Best-effort, NON-DISRUPTIVE self-heal called from `init`/`login`: if autostart is
 * wanted and the service is installed-but-DISABLED (the state that silently staled
 * policy for 6 days), re-enable it for next boot without restarting the running
 * daemon. With `installMissing`, a missing unit is installed for the next login
 * (`installDaemonServiceForNextLogin`); it never stops a live daemon. Respects
 * the `autoStartDaemon` opt-out. Never throws. Returns what happened.
 */
export function ensureAutostartHealthy(
  autoStartDaemon: boolean,
  opts: { installMissing?: boolean } = {}
): HealResult {
  const decision = autostartRepairDecision({
    installed: isDaemonServiceInstalled(),
    enabled: isDaemonServiceEnabled(),
    autoStartDaemon,
    installMissing: opts.installMissing,
  });
  if (decision === 'repair') return enableDaemonServiceQuiet() ? 'repaired' : 'failed';
  if (decision === 'install') {
    const r = installDaemonServiceForNextLogin();
    return r.ok ? 'installed' : r.unsupported ? 'unsupported' : 'failed';
  }
  return decision === 'ok' ? 'ok' : decision === 'unsupported' ? 'unsupported' : 'skipped';
}

/** How often the running daemon re-checks its own autostart unit. */
export const AUTOSTART_HEAL_INTERVAL_MS = 24 * 60 * 60 * 1000;
/** How soon a failed repair is tried again (fw#421 item 10): twice, then
 *  daily. The probe is a blocking systemctl call inside the daemon, so a unit
 *  that can never be enabled (masked, static) must not cost one every few
 *  minutes forever. */
export const AUTOSTART_HEAL_RETRY_MS = [10 * 60 * 1000, 60 * 60 * 1000];

/** One line per repair or failure in daemon-startup.log, the file `doctor`
 *  points at. `ok` and `skipped` write nothing: a daily line on every healthy
 *  machine is noise. Never throws. */
function logAutostartHeal(result: HealResult): void {
  if (result !== 'repaired' && result !== 'installed' && result !== 'failed') return;
  try {
    const file = DAEMON_STARTUP_LOG();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    capStartupLog(file);
    fs.appendFileSync(file, `[${new Date().toISOString()}] [autostart-heal] ${result}\n`);
  } catch {
    /* the log is best effort */
  }
}

/**
 * The running daemon keeps its autostart healthy (fw#409): once shortly after
 * start and once a day, re-enable an installed-but-DISABLED unit for the next
 * boot, without touching the running process. Before, the repair ran only at
 * `login` / `connect`, so a unit disabled later stayed disabled until a reboot
 * silently left the policy stale. The daemon passes a `heal` that also installs
 * a missing unit for the next login on a dashboard machine (fw#572,
 * `shouldInstallMissingAutostart`). Never runs under test, timers are unref'd.
 */
export function scheduleAutostartSelfHeal(
  autoStartDaemon: () => boolean,
  heal: (autoStartDaemon: boolean) => HealResult = ensureAutostartHealthy
): void {
  if (process.env.NODE9_TESTING === '1') return;
  let failures = 0;
  const run = () => {
    let result: HealResult = 'skipped';
    try {
      result = heal(autoStartDaemon());
    } catch {
      /* never let the heal touch the daemon */
    }
    logAutostartHeal(result);
    // A failed enable (systemctl slow or absent for a moment) is retried
    // soon, not tomorrow: one missed attempt used to leave the unit disabled
    // until the next daemon start (seen 2026-10-31).
    failures = result === 'failed' ? failures + 1 : 0;
    const next =
      failures > 0 && failures <= AUTOSTART_HEAL_RETRY_MS.length
        ? AUTOSTART_HEAL_RETRY_MS[failures - 1]
        : AUTOSTART_HEAL_INTERVAL_MS;
    setTimeout(run, next).unref();
  };
  setTimeout(run, 60_000).unref();
}

interface ServiceFiles {
  systemd: string;
  launchd: string;
}
const SERVICE_FILES: ServiceFiles = { systemd: SYSTEMD_UNIT, launchd: LAUNCHD_PLIST };

/** The file that holds this platform's unit; null where no service manager
 *  can restart it (the Windows startup entry). */
function serviceFile(platform: NodeJS.Platform, files: ServiceFiles): string | null {
  return platform === 'linux' ? files.systemd : platform === 'darwin' ? files.launchd : null;
}

/** The start command as `systemdUnit` / `launchdPlist` write it, in three
 *  parts: before the node path, between it and the script, after the script. */
const SYSTEMD_COMMAND = /^(ExecStart=)(\/\S+)( )(\/.+)( daemon)$/m;
const LAUNCHD_COMMAND =
  /(<key>ProgramArguments<\/key>\s*<array>\s*<string>)([^<]*)(<\/string>\s*<string>)([^<]*)(<\/string>\s*<string>daemon<\/string>\s*<\/array>)/;

/** What a unit starts, or null for a unit node9 did not write in this form
 *  (edited by hand, a binary plist): it is not ours to judge or rewrite. */
export function readServiceCommand(
  text: string,
  platform: NodeJS.Platform
): { node: string; script: string } | null {
  const m = (platform === 'darwin' ? LAUNCHD_COMMAND : SYSTEMD_COMMAND).exec(text);
  if (!m) return null;
  return platform === 'darwin'
    ? { node: xmlUnescape(m[2]), script: xmlUnescape(m[4]) }
    : { node: m[2], script: m[4] };
}

/** The same unit with another node and script, every other byte kept. The
 *  unit is never rendered again here: the rest of it was captured from the
 *  shell that ran `node9 daemon install` (daemonServiceEnv), and the hook that
 *  got us here may not have that environment. Null: see readServiceCommand. */
export function withServiceCommand(
  text: string,
  platform: NodeJS.Platform,
  command: { node: string; script: string }
): string | null {
  if (!readServiceCommand(text, platform)) return null;
  const darwin = platform === 'darwin';
  const enc = darwin ? xmlEscape : (s: string) => s;
  return text.replace(
    darwin ? LAUNCHD_COMMAND : SYSTEMD_COMMAND,
    (_all, before: string, _node, between: string, _script, after: string) =>
      `${before}${enc(command.node)}${between}${enc(command.script)}${after}`
  );
}

/** Only "there is no such file". Any other error (a directory this process
 *  may not read) says nothing about the install. */
function isGone(p: string): boolean {
  try {
    fs.statSync(p);
    return false;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'ENOENT' || code === 'ENOTDIR';
  }
}

/**
 * What the installed login service starts, seen from the install at `binary`:
 *
 * none:  there is no unit (or no service manager: Windows).
 * this:  this install (also in a unit edited by hand).
 * stale: nothing that can stay: a node9 that is no longer on disk (Homebrew
 *        removed the old version's folder, an nvm version was uninstalled), an
 *        older version of this same Homebrew formula that is waiting for its
 *        clean-up, or this install on a node that is gone.
 * other: another install that is still there, or a hand-edited unit that does
 *        not name this one.
 */
export type ServiceTarget = 'none' | 'this' | 'stale' | 'other';

/** Never throws. */
export function serviceTarget(
  binary: string,
  platform: NodeJS.Platform = process.platform,
  files: ServiceFiles = SERVICE_FILES
): ServiceTarget {
  const file = serviceFile(platform, files);
  if (file === null) return 'none';
  let text: string;
  try {
    text = fs.readFileSync(file, 'utf-8');
  } catch {
    return 'none';
  }
  const mine = realOrNull(binary);
  const command = readServiceCommand(text, platform);
  if (!command) {
    // Edited by hand: only whether it names this install can be told.
    const names = [binary, mine, stableServicePath(binary)].filter((p) => p !== null);
    const named = names.some((p) =>
      platform === 'darwin'
        ? text.includes(`<string>${xmlEscape(p)}</string>`)
        : text.split('\n').some((l) => l.startsWith('ExecStart=') && l.split(/\s+/).includes(p))
    );
    return named ? 'this' : 'other';
  }
  const leadsHere = (p: string | null): boolean =>
    p !== null && (p === binary || (mine !== null && realOrNull(p) === mine));
  if (leadsHere(command.script)) return isGone(command.node) ? 'stale' : 'this';
  if (isGone(command.script) || leadsHere(homebrewOptPath(command.script))) return 'stale';
  return 'other';
}

/**
 * Does the installed login service name `binary` (this install's cli.js), by
 * any path that leads to it? False when there is no unit, on Windows (its
 * startup entry cannot be restarted through a service manager), or when the
 * unit names another install: a global node9 under another Node after an nvm
 * switch. Never throws.
 */
export function serviceUnitNamesBinary(
  binary: string,
  platform: NodeJS.Platform = process.platform,
  files: ServiceFiles = SERVICE_FILES
): boolean {
  return serviceTarget(binary, platform, files) === 'this';
}

/** Blocking wait: this runs in the refresh helper, which does nothing else. */
function waitUntil(pred: () => boolean, ms: number): boolean {
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  const deadline = Date.now() + ms;
  for (;;) {
    if (pred()) return true;
    if (Date.now() >= deadline) return false;
    Atomics.wait(sleeper, 0, 0, 250);
  }
}

/** Null when launchctl did not answer: neither loaded nor not loaded. */
function launchdJobLoaded(): boolean | null {
  const r = spawnSync('launchctl', ['list', LAUNCHD_LABEL], { encoding: 'utf8', timeout: 3000 });
  return r.status === null ? null : r.status === 0;
}

/** Never through a real service manager under test: HOME is a temp dir there,
 *  but systemctl and launchctl answer for the real user.
 *  NODE9_TEST_SERVICE_MANAGER=1: the test put a stand-in for them on PATH. */
export function mayUseServiceManager(): boolean {
  return process.env.NODE9_TESTING !== '1' || process.env.NODE9_TEST_SERVICE_MANAGER === '1';
}

/** The pid of the daemon launchd runs for the job; null when it runs none. */
export function launchdJobPid(): number | null {
  const r = spawnSync('launchctl', ['list', LAUNCHD_LABEL], { encoding: 'utf8', timeout: 3000 });
  const m = r.status === 0 ? /"PID"\s*=\s*(\d+)/.exec(r.stdout) : null;
  return m ? Number(m[1]) : null;
}

/** Take the job out of launchd, which stops its daemon. launchctl's own exit
 *  code is 0 for some failures, so the answer is what launchd lists. */
function unloadLaunchdJob(): boolean {
  const r = spawnSync('launchctl', ['unload', LAUNCHD_PLIST], {
    encoding: 'utf8',
    timeout: 10_000,
  });
  // launchd gives a job 20 s to exit before it kills it. An unload that was
  // accepted must not be read as refused before that: the caller would put the
  // old plist back for a job that is about to be gone.
  const refused = r.status !== null && !!r.stderr.trim();
  return waitUntil(() => launchdJobLoaded() === false, refused ? 2000 : 22_000);
}

/** Without `-w`: a job the user disabled stays disabled. */
function loadLaunchdJob(): boolean {
  for (let attempt = 0; attempt < 3; attempt++) {
    // launchd refuses a load while the old job is still being taken down.
    spawnSync('launchctl', ['load', LAUNCHD_PLIST], { encoding: 'utf8', timeout: 5000 });
    if (waitUntil(() => launchdJobLoaded() === true, 1000)) return true;
  }
  return false;
}

/** macOS: take the job out, so a daemon can be stopped or a plain one run
 *  without launchd starting its own. The plist stays for the next login.
 *  False when the job may still be there. */
export function unloadDaemonService(): boolean {
  if (process.platform !== 'darwin') return false;
  try {
    return unloadLaunchdJob();
  } catch {
    return false;
  }
}

/** macOS: load the job from its plist, which starts its daemon. */
export function loadDaemonService(): boolean {
  if (process.platform !== 'darwin') return false;
  try {
    return loadLaunchdJob();
  } catch {
    return false;
  }
}

/** Does this node9 start with this node and report `version`? The proof that
 *  what goes into the unit is complete: an upgrade may still be unpacking it,
 *  or may just have deleted the node this process runs on. */
function installStarts(command: { node: string; script: string }, version: string): boolean {
  const r = spawnSync(command.node, [command.script, '--version'], {
    encoding: 'utf8',
    timeout: 15_000,
    cwd: os.homedir(),
  });
  return r.status === 0 && r.stdout.trim() === version;
}

/** May the login service be pointed at `binary` without the user asking: this
 *  node9 and the Node it runs on are both installed to stay. */
export function mayOwnLoginService(binary: string): boolean {
  return isLastingInstall(binary) && !isTemporaryPath(process.execPath);
}

/**
 * Write this install into a `stale` unit file. Nothing is reloaded. Throws
 * when the file cannot be read or written, with the old file still in place.
 * `restore` puts the old text back.
 */
function repointUnitFile(
  binary: string,
  version: string
): { ok: true; restore: () => void } | { ok: false; reason: string } {
  const platform = process.platform;
  const named = serviceFile(platform, SERVICE_FILES);
  if (named === null) return { ok: false, reason: 'no login service on this platform' };
  const command = {
    node: stableServicePath(process.execPath),
    script: stableServicePath(binary),
  };
  if (!installStarts(command, version)) {
    return {
      ok: false,
      reason: 'this node9 install does not start yet (an upgrade may still be running)',
    };
  }
  // Asked again after the probe: another node9 may have repaired the unit,
  // or the install it names may be back (npm replaces a folder in two steps).
  if (serviceTarget(binary) !== 'stale') {
    return { ok: false, reason: 'the login service changed meanwhile; it was left as it is' };
  }
  const file = fs.realpathSync(named); // a dotfiles manager may link it
  // Both from one open file, so the mode is that of the text that was read.
  const fd = fs.openSync(file, 'r');
  let mode: number;
  let before: string;
  try {
    mode = fs.fstatSync(fd).mode & 0o777;
    before = fs.readFileSync(fd, 'utf-8');
  } finally {
    fs.closeSync(fd);
  }
  const after = withServiceCommand(before, platform, command);
  if (after === null) return { ok: false, reason: 'the login service file is not one node9 wrote' };
  atomicWriteSync(file, after, { mode });
  return { ok: true, restore: () => atomicWriteSync(file, before, { mode }) };
}

/** For `node9 daemon restart`: the unit file repaired when it is stale and
 *  this install may own it, with a way back; null when nothing was changed.
 *  Never throws, nor does `restore`. */
export function repairStaleUnit(version: string): { restore: () => void } | null {
  try {
    const binary = resolveNode9Binary();
    if (binary === null || serviceTarget(binary) !== 'stale' || !mayOwnLoginService(binary)) {
      return null;
    }
    const r = repointUnitFile(binary, version);
    if (!r.ok) return null;
    return {
      restore: () => {
        try {
          r.restore();
        } catch {
          /* the new text stays, which is right for the next login */
        }
      },
    };
  } catch {
    return null;
  }
}

export type RepointResult =
  | { ok: true }
  /** `serviceStopped` (macOS): the old job is out of launchd, and with it any
   *  daemon it ran. False there means that file and job are as they were. On
   *  Linux the unit may already be rewritten; it is right for the next login. */
  | { ok: false; reason: string; serviceStopped: boolean };

/**
 * Point a `stale` login service at this install and restart the daemon through
 * it. `kickstart` / `restart` alone cannot do it: launchd keeps the definition
 * it loaded at login and would start the deleted path.
 *
 * The order keeps the machine from ending up worse than it was:
 *  1. this install must start, from the exact paths that will be written;
 *  2. the file is replaced whole. A disk that refuses the write stops here,
 *     with the old daemon still running;
 *  3. the old job is unloaded. If launchd keeps it, the old file goes back, so
 *     that file and job agree and no later restart starts from a mismatch;
 *  4. the new job is loaded. If launchd refuses, the new file stays: launchd
 *     reads it at the next login, and the caller starts a daemon now.
 * Never throws.
 */
export function repointDaemonService(binary: string, version: string): RepointResult {
  const failed = (reason: string, serviceStopped = false): RepointResult => ({
    ok: false,
    reason,
    serviceStopped,
  });
  try {
    const unit = repointUnitFile(binary, version);
    if (!unit.ok) return failed(unit.reason);
    if (process.platform === 'darwin') {
      if (!unloadLaunchdJob()) {
        unit.restore();
        return failed('launchctl did not unload the old login service');
      }
      return loadLaunchdJob()
        ? { ok: true }
        : failed('launchctl did not load the updated login service', true);
    }
    const reload = spawnSync('systemctl', ['--user', 'daemon-reload'], {
      encoding: 'utf8',
      timeout: 5000,
    });
    if (reload.status !== 0 || !restartDaemonService(true)) {
      return failed('systemctl did not restart the updated login service');
    }
    return { ok: true };
  } catch (err) {
    return failed(err instanceof Error ? err.message : String(err));
  }
}

/**
 * Restart the daemon through the service manager when its unit is enabled, so
 * the new process is the one systemd / launchd supervises (fw#409). Returns
 * false when no enabled unit exists, or the restart failed: the caller then
 * spawns the daemon itself, as before. A caller that has just asked
 * `isDaemonServiceEnabled()` passes the answer, so the blocking probe runs
 * once. Never throws.
 */
export function restartDaemonService(enabled: boolean = isDaemonServiceEnabled()): boolean {
  try {
    if (!enabled) return false;
    if (process.platform === 'linux') {
      const r = spawnSync('systemctl', ['--user', 'restart', 'node9-daemon'], {
        encoding: 'utf8',
        timeout: 10_000,
      });
      return r.status === 0;
    }
    if (process.platform === 'darwin') {
      const uid = process.getuid?.() ?? 0;
      const r = spawnSync('launchctl', ['kickstart', '-k', `gui/${uid}/${LAUNCHD_LABEL}`], {
        encoding: 'utf8',
        timeout: 10_000,
      });
      return r.status === 0;
    }
  } catch {
    /* fall back to the plain spawn */
  }
  return false;
}

/** Advice line for the daemon-autostart health, rendered by `doctor` and `status`.
 *  Pure (no I/O) so it's testable without the host's real systemd state. */
export type AutostartAdvice = { level: 'warn'; message: string; hint: string } | null;

/**
 * Decide what to surface about daemon autostart. This advice is entirely about
 * CLOUD-POLICY freshness, so it only applies when cloud policy is enforced
 * (`cloudEnabled`) and autostart is actually installable on this platform —
 * a privacy-mode user never syncs, so they should not be nagged. Returns null
 * (say nothing) otherwise.
 */
/** The per-platform way to make the daemon survive reboots. ONE definition —
 *  doctor's stale-policy hint used to hardcode systemctl and sent a Windows
 *  founder a Linux command (QA 2026-08-28). */
export function autostartInstallHint(): string {
  return process.platform === 'linux'
    ? 'Run: systemctl --user enable --now node9-daemon   (or: node9 daemon install)'
    : 'Run: node9 daemon install';
}

export function autostartAdvice(opts: {
  installed: boolean;
  enabled: boolean;
  cloudEnabled: boolean;
}): AutostartAdvice {
  const installable =
    process.platform === 'linux' || process.platform === 'darwin' || process.platform === 'win32';
  if (!opts.cloudEnabled || !installable) return null;
  const installHint = autostartInstallHint();
  if (opts.installed && !opts.enabled) {
    return {
      level: 'warn',
      message:
        'Daemon autostart is INSTALLED but DISABLED — it will NOT survive a reboot, so cloud policy can silently go stale.',
      hint: installHint,
    };
  }
  if (!opts.installed) {
    return {
      level: 'warn',
      message:
        'No daemon autostart installed — the daemon only runs when an agent happens to spawn it; cloud policy may lag.',
      hint: installHint,
    };
  }
  return null;
}

/**
 * Is the autostart service ENABLED (will start on boot/login)? The state that
 * silently staled policy for 6 days is INSTALLED but not enabled — a unit file on
 * disk that never runs. `isDaemonServiceInstalled()` alone can't see it.
 *
 * Linux: `systemctl --user is-enabled node9-daemon` prints "enabled" / exits 0 only
 * when DURABLY enabled. Deliberately strict — "enabled-runtime" exits 0 too but does
 * NOT survive a reboot (the exact failure mode), and "static"/"indirect" aren't
 * durable either, so we require the literal "enabled".
 * Darwin: `launchctl list <label>` exits 0 iff the agent is loaded.
 * Never throws.
 */
export function isDaemonServiceEnabled(): boolean {
  try {
    if (process.platform === 'linux') {
      const r = spawnSync('systemctl', ['--user', 'is-enabled', 'node9-daemon'], {
        encoding: 'utf8',
        timeout: 3000,
      });
      return r.status === 0 && (r.stdout ?? '').trim() === 'enabled';
    }
    if (process.platform === 'darwin') {
      const r = spawnSync('launchctl', ['list', LAUNCHD_LABEL], {
        encoding: 'utf8',
        timeout: 3000,
      });
      return r.status === 0;
    }
    if (process.platform === 'win32') {
      return isWindowsStartupInstalled();
    }
  } catch {
    /* probe failure → treat as not-enabled; never throw */
  }
  return false;
}

/** Installed files alone do not prove the service will run after login. */
export function autostartState(): 'enabled' | 'disabled' | 'absent' | 'unsupported' {
  if (!['linux', 'darwin', 'win32'].includes(process.platform)) return 'unsupported';
  if (!isDaemonServiceInstalled()) return 'absent';
  return isDaemonServiceEnabled() ? 'enabled' : 'disabled';
}
