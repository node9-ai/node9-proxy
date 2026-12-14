/**
 * A3 (Commit 2 liveness): autostartRepairDecision() — the pure core of the
 * self-heal that runs on init/login. Decides whether to re-enable a disabled
 * autostart service. Pure (no systemctl) so the branching is testable; the thin
 * ensureAutostartHealthy() wrapper does the actual install.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { describe, it, expect, afterEach } from 'vitest';
import {
  autostartRepairDecision,
  installDaemonServiceForNextLogin,
  isDashboardMachine,
  isLoginServiceOptedOut,
  setLoginServiceOptOut,
  shouldInstallMissingAutostart,
  windowsStartupDir,
} from '../daemon/service';

const origPlatform = Object.getOwnPropertyDescriptor(process, 'platform')!;
const setPlatform = (p: NodeJS.Platform) =>
  Object.defineProperty(process, 'platform', { value: p, configurable: true });
afterEach(() => Object.defineProperty(process, 'platform', origPlatform));

describe('autostartRepairDecision', () => {
  it("skips when autoStartDaemon is off (user opted out — don't force a service)", () => {
    setPlatform('linux');
    expect(
      autostartRepairDecision({ installed: false, enabled: false, autoStartDaemon: false })
    ).toBe('skip');
  });

  it('win32 is a supported platform since the schtasks backend', () => {
    setPlatform('win32');
    // Not installed and not allowed to install → skip, same law as
    // linux/darwin. Installed-but-disabled → repair, also same law.
    expect(
      autostartRepairDecision({ installed: false, enabled: false, autoStartDaemon: true })
    ).toBe('skip');
    expect(
      autostartRepairDecision({ installed: true, enabled: false, autoStartDaemon: true })
    ).toBe('repair');
  });

  it('unsupported on a platform with no service backend (freebsd)', () => {
    setPlatform('freebsd');
    expect(
      autostartRepairDecision({ installed: false, enabled: false, autoStartDaemon: true })
    ).toBe('unsupported');
  });

  it('ok when already installed AND enabled (nothing to do)', () => {
    setPlatform('linux');
    expect(autostartRepairDecision({ installed: true, enabled: true, autoStartDaemon: true })).toBe(
      'ok'
    );
  });

  it('repairs when installed but DISABLED (the incident state)', () => {
    setPlatform('linux');
    expect(
      autostartRepairDecision({ installed: true, enabled: false, autoStartDaemon: true })
    ).toBe('repair');
  });

  it('does NOT install a missing unit unless the caller allows it — skip', () => {
    setPlatform('darwin');
    expect(
      autostartRepairDecision({ installed: false, enabled: false, autoStartDaemon: true })
    ).toBe('skip');
  });

  it('installs a missing unit when the caller allows it, except on macOS (fw#572)', () => {
    setPlatform('darwin');
    expect(
      autostartRepairDecision({
        installed: false,
        enabled: false,
        autoStartDaemon: true,
        installMissing: true,
      })
    ).toBe('skip');
    for (const p of ['linux', 'win32'] as const) {
      setPlatform(p);
      expect(
        autostartRepairDecision({
          installed: false,
          enabled: false,
          autoStartDaemon: true,
          installMissing: true,
        })
      ).toBe('install');
    }
  });

  it('installMissing never overrides the autoStartDaemon opt-out or an unsupported platform', () => {
    setPlatform('linux');
    expect(
      autostartRepairDecision({
        installed: false,
        enabled: false,
        autoStartDaemon: false,
        installMissing: true,
      })
    ).toBe('skip');
    setPlatform('freebsd');
    expect(
      autostartRepairDecision({
        installed: false,
        enabled: false,
        autoStartDaemon: true,
        installMissing: true,
      })
    ).toBe('unsupported');
  });
});

describe('shouldInstallMissingAutostart (fw#572)', () => {
  const dashboard = { localOnly: false };
  it('yes for a dashboard machine with a credentials file', () => {
    expect(
      shouldInstallMissingAutostart({ env: {}, credentials: dashboard, optedOut: false })
    ).toBe(true);
  });
  it('no without credentials, for a local-only key, or after an opt-out', () => {
    expect(shouldInstallMissingAutostart({ env: {}, credentials: null, optedOut: false })).toBe(
      false
    );
    expect(
      shouldInstallMissingAutostart({ env: {}, credentials: { localOnly: true }, optedOut: false })
    ).toBe(false);
    expect(shouldInstallMissingAutostart({ env: {}, credentials: dashboard, optedOut: true })).toBe(
      false
    );
  });
  it.each([
    { CI: 'true' },
    { GITHUB_ACTIONS: 'true' },
    { NODE9_API_KEY: 'n9_live_env' },
    { NODE9_TESTING: '1' },
  ])('no under automation: %o', (env) => {
    expect(shouldInstallMissingAutostart({ env, credentials: dashboard, optedOut: false })).toBe(
      false
    );
  });
});

describe('login service opt-out marker', () => {
  it('uninstall writes it, install removes it', () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-optout-'));
    try {
      expect(isLoginServiceOptedOut(home)).toBe(false);
      setLoginServiceOptOut(true, home);
      expect(isLoginServiceOptedOut(home)).toBe(true);
      setLoginServiceOptOut(false, home);
      expect(isLoginServiceOptedOut(home)).toBe(false);
      setLoginServiceOptOut(false, home); // removing twice is fine
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});

describe('installDaemonServiceForNextLogin on Windows (fw#572)', () => {
  it('writes the Startup entry and starts nothing', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-startup-'));
    const origAppData = process.env.APPDATA;
    process.env.APPDATA = dir;
    setPlatform('win32');
    try {
      const result = installDaemonServiceForNextLogin();
      expect(result).toMatchObject({ ok: true, platform: 'startup-folder' });
      const entries = fs.readdirSync(windowsStartupDir());
      expect(entries).toHaveLength(1);
      const vbs = fs.readFileSync(path.join(windowsStartupDir(), entries[0]), 'utf-8');
      expect(vbs).toContain(' daemon"');
    } finally {
      if (origAppData === undefined) delete process.env.APPDATA;
      else process.env.APPDATA = origAppData;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('isDashboardMachine (fw#572: no idle exit)', () => {
  it('a credentials-file key that is not local-only', () => {
    expect(isDashboardMachine({}, { localOnly: false })).toBe(true);
    expect(isDashboardMachine({}, {})).toBe(true);
  });
  it('not local-only, not without credentials, not CI or env keys', () => {
    expect(isDashboardMachine({}, { localOnly: true })).toBe(false);
    expect(isDashboardMachine({}, null)).toBe(false);
    expect(isDashboardMachine({ CI: 'true' }, {})).toBe(false);
    expect(isDashboardMachine({ NODE9_API_KEY: 'k' }, {})).toBe(false);
  });
});

describe('installDaemonServiceForNextLogin on macOS (fw#572 review)', () => {
  it('is unsupported, not a failure to retry', () => {
    setPlatform('darwin');
    expect(installDaemonServiceForNextLogin()).toMatchObject({ ok: false, unsupported: true });
  });
});
