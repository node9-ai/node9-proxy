// `node9 postinstall`, the installer's last step (fw#572 phase 3).
import { describe, it, expect, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { runPostinstall, type PostinstallDeps } from '../cli/commands/postinstall';

let tmp = '';
afterEach(() => {
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
  tmp = '';
});

function deps(over: Partial<PostinstallDeps> = {}): PostinstallDeps & {
  printed: string[];
  calls: string[];
} {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-postinstall-'));
  const printed: string[] = [];
  const calls: string[] = [];
  return {
    printed,
    calls,
    platform: 'linux',
    home: tmp,
    nodeExec: '/h/.node9/runtime/node/bin/node',
    cliScript: '/h/.node9/runtime/pkg/lib/node_modules/@node9/proxy/dist/cli.js',
    print: (l) => printed.push(l),
    ensureShims: (_h, node, cli) => {
      calls.push(`shims ${node} ${cli}`);
      return true;
    },
    serviceInstalled: () => false,
    serviceNamesBinary: () => true,
    resolveBinary: () => '/h/.node9/runtime/pkg/lib/node_modules/@node9/proxy/dist/cli.js',
    reinstallService: () => {
      calls.push('reinstall-service');
      return { ok: true };
    },
    rewriteWindowsStartup: () => {
      calls.push('rewrite-startup');
      return { ok: true };
    },
    offerFirstRun: () => false,
    isSetUp: () => true,
    runWizard: async () => {
      calls.push('wizard');
    },
    refreshDaemon: async () => {
      calls.push('refresh');
      return { ok: true, text: 'Daemon refreshed' };
    },
    ...over,
  };
}

function writeShim(home: string): void {
  fs.mkdirSync(path.join(home, '.node9', 'bin'), { recursive: true });
  fs.writeFileSync(path.join(home, '.node9', 'bin', 'hook'), '#!/bin/sh\n');
}

describe('runPostinstall', () => {
  it('points existing shims at this install (an earlier install was not on PATH)', async () => {
    const d = deps();
    writeShim(d.home);
    await runPostinstall(d);
    expect(d.calls[0]).toBe(`shims ${d.nodeExec} ${d.cliScript}`);
    expect(d.printed.join('\n')).toContain('Agent hooks now run this install.');
  });

  it('writes no shims on a machine that never ran setup', async () => {
    const d = deps();
    await runPostinstall(d);
    expect(d.calls.some((c) => c.startsWith('shims'))).toBe(false);
  });

  it('writes no shims on Windows, where hooks call the launcher on PATH', async () => {
    const d = deps({ platform: 'win32' });
    writeShim(d.home);
    await runPostinstall(d);
    expect(d.calls.some((c) => c.startsWith('shims'))).toBe(false);
  });

  it('reinstalls a login service that starts another install', async () => {
    const d = deps({ serviceInstalled: () => true, serviceNamesBinary: () => false });
    await runPostinstall(d);
    expect(d.calls).toContain('reinstall-service');
    expect(d.printed.join('\n')).toContain('The background service now runs this install.');
  });

  it('leaves a login service that already starts this install', async () => {
    const d = deps({ serviceInstalled: () => true, serviceNamesBinary: () => true });
    await runPostinstall(d);
    expect(d.calls).not.toContain('reinstall-service');
  });

  it('says how to fix a service it could not update', async () => {
    const d = deps({
      serviceInstalled: () => true,
      serviceNamesBinary: () => false,
      reinstallService: () => ({ ok: false }),
    });
    await runPostinstall(d);
    expect(d.printed.join('\n')).toContain('node9 daemon install');
  });

  it('rewrites the Windows startup entry when one exists', async () => {
    const d = deps({ platform: 'win32', serviceInstalled: () => true });
    await runPostinstall(d);
    expect(d.calls).toContain('rewrite-startup');
    expect(d.calls).not.toContain('reinstall-service');
  });

  it('runs the first-run wizard on a new machine with a terminal', async () => {
    const d = deps({ offerFirstRun: () => true, isSetUp: () => false });
    expect(await runPostinstall(d)).toBe('wizard');
    expect(d.calls).toContain('wizard');
    expect(d.calls).not.toContain('refresh');
  });

  it('prints the next command on a new machine without a terminal', async () => {
    const d = deps({ offerFirstRun: () => false, isSetUp: () => false });
    expect(await runPostinstall(d)).toBe('not-set-up');
    expect(d.printed.join('\n')).toContain('node9 login');
    expect(d.calls).not.toContain('wizard');
  });

  it('moves the daemon of a machine already set up to the new version', async () => {
    const d = deps();
    expect(await runPostinstall(d)).toBe('refreshed');
    expect(d.calls).toContain('refresh');
  });

  it('shows a failed refresh', async () => {
    const d = deps({
      refreshDaemon: async () => ({ ok: false, text: 'Daemon not refreshed: timeout' }),
    });
    await runPostinstall(d);
    expect(d.printed.join('\n')).toContain('Daemon not refreshed: timeout');
  });
});
