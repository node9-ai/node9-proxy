// Where node9's native approval popup can show (G3: headless boxes).
import { describe, it, expect } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { nativePopupCanShow } from '../ui/popup-display';

describe('nativePopupCanShow', () => {
  it('macOS and Windows always can', () => {
    expect(nativePopupCanShow('darwin', {})).toBe(true);
    expect(nativePopupCanShow('win32', {})).toBe(true);
  });

  it('Linux with no display cannot, whatever is installed', () => {
    expect(nativePopupCanShow('linux', { PATH: '/usr/bin:/bin' })).toBe(false);
  });

  it('Linux with a display needs zenity on PATH', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-zenity-'));
    try {
      expect(nativePopupCanShow('linux', { DISPLAY: ':0', PATH: dir })).toBe(false);
      const bin = path.join(dir, 'zenity');
      fs.writeFileSync(bin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
      expect(nativePopupCanShow('linux', { DISPLAY: ':0', PATH: dir })).toBe(true);
      expect(nativePopupCanShow('linux', { WAYLAND_DISPLAY: 'wayland-0', PATH: dir })).toBe(true);
      // A relative PATH entry is never searched.
      expect(nativePopupCanShow('linux', { DISPLAY: ':0', PATH: 'rel' })).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
