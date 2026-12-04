/**
 * node9-proxy#522 review: a desktop notification on a machine with no notifier
 * binary must be dropped, not end the process. spawn() reports a missing
 * binary on the child's 'error' event, after it returned; with no listener
 * Node throws it as an uncaught exception, and the daemon died on a Linux
 * machine without `notify-send` the first time it had something to say.
 *
 * The function is off under tests, so it runs in a child process with the
 * test markers removed and a PATH that holds no notifier.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import { pathToFileURL } from 'url';
import fs from 'fs';
import os from 'os';
import path from 'path';

const root = path.resolve(__dirname, '../..');
// Linux and macOS are the platforms with a notifier branch.
const itNotifier = it.skipIf(process.platform !== 'linux' && process.platform !== 'darwin');

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-notify-'));
  fs.mkdirSync(path.join(dir, 'empty-path'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('sendDesktopNotification without a notifier binary', () => {
  itNotifier('drops the notification and the process lives on', () => {
    const script = path.join(dir, 'notify.mts');
    fs.writeFileSync(
      script,
      `import { sendDesktopNotification } from ${JSON.stringify(pathToFileURL(path.join(root, 'src/ui/native.ts')).href)};
sendDesktopNotification('node9 test', 'no notifier on this PATH');
// Long enough for the child's 'error' event to arrive.
setTimeout(() => console.log('alive'), 500);`
    );
    const result = spawnSync(
      process.execPath,
      [path.join(root, 'node_modules/tsx/dist/cli.mjs'), script],
      {
        cwd: dir,
        encoding: 'utf8',
        timeout: 30000,
        // No VITEST / NODE_ENV / CI / NODE9_TESTING: the real code path.
        env: {
          PATH: path.join(dir, 'empty-path'),
          HOME: dir,
          USERPROFILE: dir,
          NODE_DISABLE_COMPILE_CACHE: '1',
        },
      }
    );
    expect(result.error).toBeUndefined();
    expect(result.stderr).not.toContain('ENOENT');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('alive');
  });
});
