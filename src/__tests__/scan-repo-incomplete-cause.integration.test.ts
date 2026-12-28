/**
 * Integration: what `node9 scan-repo` prints and exits with for a local folder it cannot read
 * whole (an oversized file), and for one with a symlink it does not follow, which is only noted.
 * No network is involved, so the output must not blame one.
 *
 * Requires `npm run build` (the `pretest` script does it).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync, execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
let root = '';
const git = (...a: string[]) => execFileSync('git', ['-C', root, ...a], { stdio: 'ignore' });

function scan(...extra: string[]) {
  const env: NodeJS.ProcessEnv = { ...process.env, NODE9_TESTING: '1', NO_COLOR: '1' };
  delete env.GITHUB_BASE_REF;
  delete env.GITHUB_EVENT_NAME;
  delete env.FORCE_COLOR;
  const r = spawnSync(process.execPath, [CLI, 'scan-repo', root, '--no-package-check', ...extra], {
    encoding: 'utf8',
    env,
    timeout: 60_000,
  });
  expect(r.error).toBeUndefined();
  return r;
}

describe.skipIf(process.platform === 'win32')('scan-repo on a local folder', () => {
  beforeAll(() => {
    expect(fs.existsSync(CLI), 'dist/cli.js missing: run npm run build').toBe(true);
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-incomplete-int-'));
    fs.mkdirSync(path.join(root, '.github/workflows'), { recursive: true });
    fs.mkdirSync(path.join(root, 'docs'));
    fs.writeFileSync(
      path.join(root, '.github/workflows/ci.yml'),
      'on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n'
    );
    git('init', '-q');
    git('config', 'user.email', 't@e.test');
    git('config', 'user.name', 't');
    git('add', '-A');
    git('commit', '-qm', 'base');
    fs.symlinkSync('/etc/hostname', path.join(root, 'docs/outside.md'));
    git('add', '-A');
    git('commit', '-qm', 'a symlink');
  });
  afterAll(() => {
    if (root) fs.rmSync(root, { recursive: true, force: true });
  });

  // Before the oversized file is written: only the symlink is there, in the head and the base.
  it.each([
    ['alone', []],
    ['with a base', ['--base', 'HEAD']],
  ])('symlink, %s: exit 0, clean, and the link is noted', (_name, args) => {
    const r = scan(...args);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/agent-security: clean/);
    expect(r.stdout).toMatch(/note: 1 symlink\(s\) .*docs\/outside\.md/);
    expect(r.stdout).not.toMatch(/INCOMPLETE|scan was incomplete/);
  });

  it.each([
    ['terminal', []],
    ['markdown', ['--markdown']],
    ['terminal with a base', ['--base', 'HEAD']],
    ['markdown with a base', ['--markdown', '--base', 'HEAD']],
  ])('oversized file, %s: exit 3, it is the cause, no network and no re-run', (_name, args) => {
    fs.writeFileSync(path.join(root, 'CLAUDE.md'), 'x'.repeat(4 * 1024 * 1024 + 1));
    const r = scan(...args);
    expect(r.status).toBe(3);
    expect(r.stdout).toMatch(/NOT a clean bill of health/);
    expect(r.stdout).toMatch(/^\s*[•-] .*CLAUDE\.md is larger than 4 MiB/m);
    expect(r.stdout).not.toMatch(/network|re-run|✅/i);
  });
});
