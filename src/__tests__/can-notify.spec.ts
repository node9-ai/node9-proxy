// canShowDesktopNotification: node9 changes a config by itself only where the
// user can be told (fw#598).
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { canShowDesktopNotification } from '../ui/native';

describe('canShowDesktopNotification', () => {
  let dir: string;
  const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
  const on = (value: string) => Object.defineProperty(process, 'platform', { ...platform, value });

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-notify-'));
    for (const k of ['NODE_ENV', 'VITEST', 'CI', 'NODE9_TESTING', 'XDG_RUNTIME_DIR'])
      vi.stubEnv(k, '');
    vi.stubEnv('DBUS_SESSION_BUS_ADDRESS', 'unix:path=/x');
    vi.stubEnv('PATH', dir);
  });
  afterEach(() => {
    Object.defineProperty(process, 'platform', platform);
    vi.unstubAllEnvs();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('is false on Windows, true on macOS', () => {
    on('win32');
    expect(canShowDesktopNotification()).toBe(false);
    on('darwin');
    expect(canShowDesktopNotification()).toBe(true);
  });

  it('on Linux needs notify-send and a session bus', () => {
    on('linux');
    expect(canShowDesktopNotification()).toBe(false);
    fs.writeFileSync(path.join(dir, 'notify-send'), '');
    expect(canShowDesktopNotification()).toBe(true);
    vi.stubEnv('DBUS_SESSION_BUS_ADDRESS', '');
    expect(canShowDesktopNotification()).toBe(false);
  });
});
