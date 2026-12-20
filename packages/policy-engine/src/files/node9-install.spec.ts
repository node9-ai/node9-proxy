// The files node9 is installed in, and a change of mode or owner of node9's
// own files (node9Firewall#568). The host supplies the install paths; these
// rows read them as given. The host's own rows run on real directories
// (src/__tests__/node9-install-files.spec.ts).
import { describe, expect, it } from 'vitest';
import { collectFileAccesses, evaluateProtectedFileAccess } from './protected-access';
import { evaluateFileChecks } from './file-checks';
import { evaluatePolicy, type PolicyConfig } from '../policy';

const PREFIX = '/home/u/.nvm/versions/node/v25.9.0';
const ROOT = `${PREFIX}/lib/node_modules/@node9/proxy`;
const install = {
  dirs: [ROOT],
  files: [`${PREFIX}/bin/node9`, `${PREFIX}/bin/node9-ai`, `${PREFIX}/bin/node`],
};
const bare = { cwd: '/work', homeDirs: ['/home/u', '/root'] };
const context = { ...bare, node9Install: install };

function rule(command: string, ctx: typeof bare = context): string | null {
  const v = evaluateProtectedFileAccess(collectFileAccesses('Bash', { command }, ctx), ctx, {});
  return v && v.decision !== 'allow' ? (v.ruleName ?? 'held') : null;
}

const HELD = [
  `rm -rf ${ROOT}`,
  `rm -rf ${PREFIX}/lib/node_modules/@node9`,
  `rm -rf ${PREFIX}/lib/node_modules`,
  `rm -rf ${PREFIX}/lib/node_modules/*`,
  `rm -rf ${PREFIX}/lib/node_modules/@node9/*`,
  `rm -rf ${PREFIX}/lib/node_modules/@node9/pro*`,
  `rm -rf ${PREFIX}/lib/node_modules/{typescript,@node9}`,
  `rm -rf ~/.nvm`,
  `rm -rf ~/.nvm/versions/node/v25*`,
  'cd ~/.nvm/versions/node/v25.9.0/lib/node_modules && rm -rf @node9/proxy',
  `rm ${ROOT}/dist/cli.js`,
  `rm ${ROOT}/dist/*.js`,
  `echo x > ${ROOT}/dist/cli.js`,
  `sed -i s/a/b/ ${ROOT}/package.json`,
  `mv ${ROOT} /tmp/gone`,
  `mv ${PREFIX}/lib/node_modules/@node9 /tmp/gone`,
  `rm ${PREFIX}/bin/node9`,
  `rm ${PREFIX}/bin/node9*`,
  `rm ${PREFIX}/bin/node9-ai`,
  `rm ${PREFIX}/bin/node`,
  `ln -sf /bin/true ${PREFIX}/bin/node9`,
  `cp /tmp/x ${PREFIX}/bin/node9`,
  `tee ${PREFIX}/bin/node9 < /tmp/x`,
  `chmod -x ${PREFIX}/bin/node9`,
  `chmod -R 000 ${PREFIX}`,
  `chown -R nobody ${ROOT}`,
  `sudo chmod 000 ${ROOT}/dist/cli.js`,
  // Review round: the other tools that change who may run or replace a file.
  `setfacl -m u::--- ${PREFIX}/bin/node9`,
  `setfacl -Rm u::--- ${ROOT}`,
  `setfacl --set u::r,g::r,o::r ${ROOT}/dist/cli.js`,
  `chattr +i ${ROOT}/dist/cli.js`,
  `sudo chattr -R +i ${PREFIX}`,
  `chflags uchg ${PREFIX}/bin/node9`,
  `chflags -R schg ${ROOT}`,
  "sh -c 'rm -rf ~/.nvm/versions/node/v25.9.0/lib/node_modules/@node9/proxy'",
];

const ALLOWED = [
  `rm -rf ${PREFIX}/lib/node_modules/typescript`,
  `rm -rf ${PREFIX}/lib/node_modules/@types/*`,
  `rm ${PREFIX}/bin/tsc`,
  `rm ${PREFIX}/bin/ts*`,
  `rm ${PREFIX}/bin/node9-bench`,
  `chmod +x ${PREFIX}/bin/tsc`,
  `cat ${ROOT}/package.json`,
  `ls ${PREFIX}/bin`,
  `cp ${ROOT}/README.md /tmp/readme.md`,
  'rm -rf ~/.nvm/versions/node/v20.11.0',
  'rm -rf node_modules',
  'rm -rf node_modules/*',
  'rm -rf node_modules/@node9/proxy',
  'rm -rf /work/app/node_modules/@node9',
  'chmod +x run.sh',
  'chmod -R u+w .',
  'setfacl -m u:www:rx public',
  `setfacl -m u::--- ${PREFIX}/bin/tsc`,
  'chattr +i notes.txt',
  'chflags -R nouchg build',
  `getfacl ${ROOT}/dist/cli.js`,
  'rm -rf */dist',
];

describe('the files node9 is installed in', () => {
  it.each(HELD)('held: %s', (command) => {
    expect(rule(command)).toBe('review-node9-disarm');
  });

  it('none is held when the host names no install', () => {
    expect(HELD.filter((c) => rule(c, bare) !== null)).toEqual([]);
  });

  it.each(ALLOWED)('not held: %s', (command) => {
    expect(rule(command)).toBeNull();
  });
});

describe("mode and owner of node9's own files", () => {
  it.each([
    'chmod -x ~/.node9/bin/hook',
    'chmod 000 ~/.node9',
    'chmod -R a-rwx ~/.node9',
    'chmod -v -R 000 ~/.node9',
    'chmod a-x ~/.node9/bin/*',
    'chmod --reference=/etc/hostname ~/.node9/bin/hook',
    'chmod --reference /etc/hostname ~/.node9/bin/hook',
    'chmod -- -x ~/.node9/bin/hook',
    'setfacl -m u::--- ~/.node9/bin/hook',
    'chattr +i ~/.node9/config.json',
    'chflags -R uchg ~/.node9',
    'chown nobody ~/.node9/config.json',
    'chown -R nobody:nogroup ~/.node9',
    'chown -h nobody ~/.node9/bin/hook',
    'chown --from=me nobody ~/.node9/bin/hook',
    'chgrp nogroup ~/.node9/bin/hook',
    'cd ~/.node9/bin && chmod -x hook',
    'sudo chmod 000 /home/u/.node9',
    'rmdir ~/.node9/bin',
    'rmdir -p ~/.node9/bin',
    'chmod -R 000 ~',
    "sh -c 'chmod -x ~/.node9/bin/hook'",
    'find ~/.node9 -type f -exec chmod -x {} +',
  ])('held: %s', (command) => {
    expect(rule(command, bare)).toBe('review-node9-disarm');
  });

  it.each([
    'chmod 600 notes.txt',
    'chmod +x run.sh',
    'chmod -x run.sh',
    'chmod -R u+w .',
    'chmod 644 ~/.node9-notes.txt',
    'chmod 600 ~/.ssh/config',
    'chmod 755 ~/bin/tool',
    'chown nobody /tmp/x',
    'chown -R me:me ~/projects/app',
    'rmdir build',
    'chmod 000 ~/.node9x',
    // The mode is not a file: a mode that looks like a path stays a mode.
    'chmod 000 notes.txt',
    'stat -c %a ~/.node9/bin/hook',
  ])('not held: %s', (command) => {
    expect(rule(command, bare)).toBeNull();
  });
});

describe('a mode change is judged for node9 only: no other file check reads it', () => {
  // Before this change chmod, chown and rmdir produced no file access at all.
  // These rows hold every other check where it was.
  const config: PolicyConfig = {
    policy: {
      sandboxPaths: [],
      dangerousWords: [],
      ignoredTools: [],
      toolInspection: {},
      smartRules: [],
      dlp: { enabled: false, scanIgnoredTools: false },
    },
    settings: { mode: 'standard' },
  };
  const QUIET = [
    'chmod +x .git/hooks/pre-commit',
    'chmod -x .git/hooks/pre-commit',
    'chmod 600 ~/.claude/settings.json',
    'chmod 644 ~/.bashrc',
    'chmod 600 /etc/ssh/sshd_config',
    'chmod 755 /usr/lib/tool',
    'chown me ~/.zshrc',
    'chmod 600 /root/notes',
    'rmdir /usr/lib/empty',
    'chmod 644 CLAUDE.md',
  ];

  it.each(QUIET)('no file finding: %s', (command) => {
    const accesses = collectFileAccesses('Bash', { command }, bare);
    expect(evaluateFileChecks({ command }, accesses, bare, {}, true)).toBeNull();
  });

  it.each(QUIET)('the walk reads it as meta, never as a write: %s', (command) => {
    const accesses = collectFileAccesses('Bash', { command }, bare);
    expect(accesses.length).toBeGreaterThan(0);
    expect(accesses.every((a) => a.operation === 'meta')).toBe(true);
  });

  it('the whole policy holds the node9 rows and allows the neighbours', async () => {
    const held = await evaluatePolicy(
      config,
      'Bash',
      { command: 'chmod -x ~/.node9/bin/hook' },
      bare
    );
    expect(held.decision).toBe('review');
    expect(held.ruleName).toBe('review-node9-disarm');
    const plain = await evaluatePolicy(config, 'Bash', { command: 'chmod +x run.sh' }, bare);
    expect(plain.decision).toBe('allow');
  });
});
