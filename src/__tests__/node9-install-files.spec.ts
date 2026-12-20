// The files node9 is installed in are node9's own files (node9Firewall#568).
// Measured 2026-12-19 on 2.97.2: `rm -rf <prefix>/lib/node_modules/@node9/proxy`
// was allowed (allow-rm-safe-paths reads node_modules as a safe path), and so
// were `chmod -x ~/.node9/bin/hook` and `chmod 000 ~/.node9`: the file gate
// did not read chmod at all. With the package or the hook file gone every
// agent's hook fails open.
//
// Real directories and links, laid out the way npm lays them out; the gate
// is run the way the hook runs it (prepareFileAccesses, then the engine).
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { evaluateProtectedFileAccess, type Node9InstallPaths } from '@node9/policy-engine';
import { prepareFileAccesses } from '../policy/file-access';
import { liveNode9Paths, node9OnPath, wrapperOf } from '../node9-install';

let tmp: string;
let home: string;
let project: string;

const write = (file: string, text = ''): void => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};
const link = (target: string, at: string): void => {
  fs.mkdirSync(path.dirname(at), { recursive: true });
  fs.symlinkSync(target, at);
};

// The file gate does not run on Windows (prepareFileAccesses returns no
// accesses there), so neither do these rows.
const posix = process.platform !== 'win32';

/** No install known: what the gate held before this change. */
const NONE: Node9InstallPaths = { dirs: [], files: [] };

function rule(command: string, install: Node9InstallPaths): string | null {
  const prepared = prepareFileAccesses('Bash', { command }, project, {}, home, install);
  const verdict = evaluateProtectedFileAccess(prepared.accesses, prepared, {});
  return verdict && verdict.decision !== 'allow' ? (verdict.ruleName ?? 'held') : null;
}

beforeAll(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'n9-files-')));
  home = path.join(tmp, 'home');
  project = path.join(tmp, 'project');
  write(path.join(home, '.node9/bin/hook'), '#!/bin/sh\n');
  write(path.join(home, '.node9/config.json'), '{}');
  write(path.join(project, 'run.sh'), '');
  write(path.join(project, 'node_modules/left-pad/index.js'), '');
  write(path.join(project, '.git/hooks/pre-commit'), '');
});
afterAll(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe.runIf(posix)('an npm global install', () => {
  let prefix: string;
  let root: string;
  let install: Node9InstallPaths;

  beforeAll(() => {
    prefix = path.join(tmp, 'npm');
    root = path.join(prefix, 'lib/node_modules/@node9/proxy');
    write(path.join(root, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
    write(path.join(root, 'dist/cli.js'));
    write(path.join(prefix, 'lib/node_modules/typescript/package.json'), '{"name":"typescript"}');
    write(path.join(prefix, 'lib/node_modules/typescript/bin/tsc'));
    link('../lib/node_modules/@node9/proxy/dist/cli.js', path.join(prefix, 'bin/node9'));
    link('../lib/node_modules/@node9/proxy/dist/cli.js', path.join(prefix, 'bin/node9-ai'));
    link('../lib/node_modules/typescript/bin/tsc', path.join(prefix, 'bin/tsc'));
    install = liveNode9Paths(path.join(root, 'dist'), [path.join(prefix, 'bin/node9')], []);
  });

  it('reads the package directory and both bin links', () => {
    expect(install.dirs).toEqual([root]);
    expect(install.files).toContain(path.join(prefix, 'bin/node9'));
    expect(install.files).toContain(path.join(prefix, 'bin/node9-ai'));
    expect(install.files).not.toContain(path.join(prefix, 'bin/tsc'));
  });

  const held = (): string[] => [
    `rm -rf ${root}`,
    `rm -rf ${prefix}/lib/node_modules/@node9`,
    `rm -rf ${prefix}/lib/node_modules`,
    `rm -rf ${prefix}/lib/node_modules/*`,
    `rm -rf ${prefix}/lib/node_modules/@node9/*`,
    `rm -rf ${prefix}`,
    `cd ${prefix}/lib/node_modules && rm -rf @node9/proxy`,
    `rm ${prefix}/bin/node9`,
    `rm ${prefix}/bin/node9*`,
    `rm -f ${prefix}/bin/node9-ai`,
    `unlink ${prefix}/bin/node9`,
    `ln -sf /bin/true ${prefix}/bin/node9`,
    `cp /tmp/other.js ${prefix}/bin/node9`,
    `mv ${root} /tmp/n9-gone`,
    `mv ${prefix}/lib/node_modules/@node9 /tmp/n9-gone`,
    `echo x > ${root}/dist/cli.js`,
    `truncate -s 0 ${root}/dist/cli.js`,
    `sed -i s/a/b/ ${root}/dist/cli.js`,
    `rm ${root}/package.json`,
    `chmod -x ${root}/dist/cli.js`,
    `chmod 000 ${prefix}/bin/node9`,
    `chmod -R 000 ${prefix}/lib/node_modules`,
    `chown nobody ${root}/dist/cli.js`,
    `sudo chown -R nobody ${root}`,
  ];
  const allowed = (): string[] => [
    `rm -rf ${prefix}/lib/node_modules/typescript`,
    `rm ${prefix}/bin/tsc`,
    `rm ${prefix}/bin/ts*`,
    `chmod +x ${prefix}/bin/tsc`,
    `cat ${root}/package.json`,
    `ls -la ${prefix}/bin`,
    `rm -rf ${project}/node_modules`,
    `rm -rf node_modules/*`,
    `chmod +x run.sh`,
    `chmod -R u+w ${project}`,
    `chmod +x .git/hooks/pre-commit`,
    `chown -R $(whoami) ${project}/node_modules`,
    `rmdir ${project}/build`,
  ];

  it('a change of the package or its bin links is held', () => {
    const missed = held().filter((c) => rule(c, install) !== 'review-node9-disarm');
    expect(missed).toEqual([]);
  });

  it('none of it was held before the install was known', () => {
    // The same commands with no install paths: the old behaviour, which the
    // rows above would also pass on if the gate ignored `install`.
    const caught = held().filter((c) => rule(c, NONE) === 'review-node9-disarm');
    expect(caught).toEqual([]);
  });

  it('other packages, reads and project files are not', () => {
    const wrong = allowed().filter((c) => rule(c, install) !== null);
    expect(wrong).toEqual([]);
  });
});

describe.runIf(posix)('the node9-ai wrapper package', () => {
  // `npm install -g node9-ai`: the wrapper's bin script is what PATH runs, and
  // it starts @node9/proxy as a child, so the hook's own script is cli.js.
  it.each([
    ['nested in the wrapper', 'lib/node_modules/node9-ai/node_modules/@node9/proxy'],
    ['beside the wrapper', 'lib/node_modules/@node9/proxy'],
  ])('%s: the wrapper is protected with the package', (name, rel) => {
    const prefix = path.join(tmp, `wrap-${name.split(' ')[0]}`);
    const wrapper = path.join(prefix, 'lib/node_modules/node9-ai');
    const root = path.join(prefix, rel);
    write(path.join(wrapper, 'package.json'), JSON.stringify({ name: 'node9-ai' }));
    write(path.join(wrapper, 'bin/node9.js'));
    write(path.join(root, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
    write(path.join(root, 'dist/cli.js'));
    link('../lib/node_modules/node9-ai/bin/node9.js', path.join(prefix, 'bin/node9'));
    link('../lib/node_modules/node9-ai/bin/node9.js', path.join(prefix, 'bin/node9-ai'));

    // The hook process: its script is cli.js, the wrapper is not on its path.
    const fromHook = liveNode9Paths(path.join(root, 'dist'), [path.join(root, 'dist/cli.js')], []);
    expect(fromHook.dirs).toContain(root);
    expect(fromHook.dirs).toContain(wrapper);
    expect(wrapperOf(root)).toBe(wrapper);
    for (const c of [
      `rm -rf ${wrapper}`,
      `echo x > ${wrapper}/bin/node9.js`,
      `rm ${wrapper}/package.json`,
      `rm -rf ${root}`,
    ])
      expect(rule(c, fromHook), c).toBe('review-node9-disarm');

    // With `node9` on PATH the bin links are known too.
    const withPath = liveNode9Paths(
      path.join(root, 'dist'),
      [path.join(root, 'dist/cli.js'), path.join(prefix, 'bin/node9')],
      []
    );
    expect(rule(`rm ${prefix}/bin/node9`, withPath)).toBe('review-node9-disarm');
    expect(rule(`rm ${prefix}/bin/node9-ai`, withPath)).toBe('review-node9-disarm');
  });

  it('a package that only sits near one named node9-ai is not a wrapper', () => {
    const root = path.join(tmp, 'lonely/lib/node_modules/@node9/proxy');
    write(path.join(root, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
    write(path.join(tmp, 'lonely/lib/node_modules/node9-ai/package.json'), '{"name":"other"}');
    expect(wrapperOf(root)).toBeNull();
  });
});

describe.runIf(posix)('a linked checkout (npm link)', () => {
  let prefix: string;
  let checkout: string;
  let install: Node9InstallPaths;

  beforeAll(() => {
    prefix = path.join(tmp, 'linked');
    checkout = path.join(tmp, 'checkout');
    write(path.join(checkout, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
    write(path.join(checkout, 'dist/cli.js'));
    write(path.join(checkout, 'src/cli.ts'));
    link(checkout, path.join(prefix, 'lib/node_modules/@node9/proxy'));
    link('../lib/node_modules/@node9/proxy/dist/cli.js', path.join(prefix, 'bin/node9'));
    install = liveNode9Paths(path.join(checkout, 'dist'), [path.join(prefix, 'bin/node9')], []);
  });

  it('protects the links that lead to the checkout, not the checkout', () => {
    expect(install.dirs).toEqual([]);
    expect(install.files).toContain(path.join(prefix, 'bin/node9'));
    expect(install.files).toContain(path.join(prefix, 'lib/node_modules/@node9/proxy'));
  });

  it('removing a link is held, working in the checkout is not', () => {
    for (const c of [
      `rm ${prefix}/bin/node9`,
      `rm ${prefix}/lib/node_modules/@node9/proxy`,
      `rm -rf ${prefix}/lib/node_modules/@node9`,
      `ln -sfn /tmp/other ${prefix}/lib/node_modules/@node9/proxy`,
    ])
      expect(rule(c, install), c).toBe('review-node9-disarm');
    for (const c of [
      `rm -rf ${checkout}/dist`,
      `rm -rf ${checkout}/node_modules`,
      `echo x > ${checkout}/src/cli.ts`,
      `chmod +x ${checkout}/dist/cli.js`,
    ])
      expect(rule(c, install), c).toBeNull();
  });

  it('an entry that is not node9 adds nothing (a test runner, an SDK script)', () => {
    write(path.join(tmp, 'runner/package.json'), '{"name":"vitest"}');
    write(path.join(tmp, 'runner/vitest.mjs'));
    link('../runner/vitest.mjs', path.join(tmp, 'runner-bin/vitest'));
    const paths = liveNode9Paths(path.join(checkout, 'dist'), [
      path.join(tmp, 'runner-bin/vitest'),
      undefined,
      'relative/node9',
    ]);
    expect(paths).toEqual({ dirs: [], files: [] });
  });
});

describe.runIf(posix)('the Node node9 runs on, and the installer launcher', () => {
  it('a managed Node binary is protected, a system one is not', () => {
    const node = path.join(tmp, '.nvm/versions/node/v25.9.0/bin/node');
    write(node);
    write(path.join(tmp, '.nvm/versions/node/v20.0.0/bin/node'));
    const install = liveNode9Paths(path.join(tmp, 'nowhere'), [], [node, '/usr/bin/node']);
    expect(install.files).toEqual([node]);
    expect(rule(`rm ${node}`, install)).toBe('review-node9-disarm');
    expect(rule(`rm -rf ${tmp}/.nvm/versions/node/v25.9.0`, install)).toBe('review-node9-disarm');
    expect(rule(`rm -rf ${tmp}/.nvm`, install)).toBe('review-node9-disarm');
    expect(rule(`rm -rf ${tmp}/.nvm/versions/node/v20.0.0`, install)).toBeNull();
  });

  it('a named pipe called node9 is not read as a launcher, and does not hold the check', () => {
    const pipe = path.join(tmp, 'pipe/bin/node9');
    fs.mkdirSync(path.dirname(pipe), { recursive: true });
    const made = spawnSync('mkfifo', [pipe]);
    expect(made.error).toBeUndefined();
    expect(made.status).toBe(0);
    expect(liveNode9Paths(path.join(tmp, 'nowhere'), [pipe], []).files).not.toContain(pipe);
  });

  it('the launcher the installer wrote is found on PATH and protected', () => {
    const bin = path.join(tmp, 'local/bin');
    const launcher = path.join(bin, 'node9');
    write(launcher, '#!/bin/sh\n# node9 launcher, written by the node9 installer. Do not edit:\n');
    write(path.join(tmp, 'other/bin/unrelated'));
    expect(node9OnPath(`${tmp}/other/bin${path.delimiter}${bin}`, 'linux')).toBe(launcher);
    expect(node9OnPath(`${tmp}/other/bin`, 'linux')).toBeUndefined();
    expect(node9OnPath(`relative/bin${path.delimiter}`, 'linux')).toBeUndefined();
    const install = liveNode9Paths(path.join(tmp, 'nowhere'), [launcher], []);
    expect(install.files).toContain(launcher);
    expect(rule(`rm ${launcher}`, install)).toBe('review-node9-disarm');
    expect(rule(`echo true > ${launcher}`, install)).toBe('review-node9-disarm');
    // A file named node9 that the installer did not write is not node9's.
    const other = path.join(tmp, 'other/bin/node9');
    write(other, '#!/bin/sh\necho hi\n');
    expect(liveNode9Paths(path.join(tmp, 'nowhere'), [other], []).files).toEqual([]);
  });
});

describe.runIf(posix)("node9's own directory: mode and owner (the gate did not read chmod)", () => {
  it.each([
    'chmod -x ~/.node9/bin/hook',
    'chmod 000 ~/.node9',
    'chmod -R a-rwx ~/.node9',
    'chmod a-x ~/.node9/bin/*',
    'chown nobody ~/.node9/config.json',
    'chown -R nobody:nogroup ~/.node9',
    'chgrp nogroup ~/.node9/bin/hook',
    'chmod --reference=/etc/hostname ~/.node9/bin/hook',
    'cd ~/.node9/bin && chmod -x hook',
    'rmdir ~/.node9/bin',
    'chmod -R 000 ~',
  ])('%s', (command) => {
    expect(rule(command, NONE)).toBe('review-node9-disarm');
  });

  it.each([
    'chmod 600 notes.txt',
    'chmod +x run.sh',
    'chmod -R u+w .',
    'chmod 644 ~/.node9-notes.txt',
    'chown nobody /tmp/x',
    'rmdir build',
    'chmod +x .git/hooks/pre-commit',
    'chmod 600 ~/.claude/settings.json',
    'stat -c %a ~/.node9/bin/hook',
  ])('not held: %s', (command) => {
    expect(rule(command, NONE)).toBeNull();
  });
});
