// src/ui/popup-display.ts
// Can node9's native approval popup be shown on this machine at all?
//
// On Linux the popup is zenity on the desktop session. A box with no display
// (a VM, a container, an SSH session) or no zenity cannot show it: zenity
// fails to start or exits at once, and that answer reads as "Block". As a
// racer in the approval race it then won before anyone could answer in
// `node9 tail` or the cloud, and the reason said a person clicked Block.
// Kept apart from native.ts, which tests replace wholesale with mocks.
import fs from 'fs';
import path from 'path';

/** True when `name` is an executable file in one of the PATH directories. */
function onPath(name: string, envPath: string | undefined): boolean {
  for (const dir of (envPath ?? '').split(path.delimiter)) {
    if (!dir || !path.isAbsolute(dir)) continue;
    try {
      fs.accessSync(path.join(dir, name), fs.constants.X_OK);
      return true;
    } catch {
      /* not here */
    }
  }
  return false;
}

/**
 * macOS and Windows always have a desktop to show the dialog on. Linux needs
 * a display (X11 or Wayland) and zenity on PATH.
 */
export function nativePopupCanShow(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  if (platform === 'darwin' || platform === 'win32') return true;
  if (!(env.DISPLAY || env.WAYLAND_DISPLAY)) return false;
  return onPath('zenity', env.PATH);
}
