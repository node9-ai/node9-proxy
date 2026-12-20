// node9 removed or replaced through its install (node9Firewall#568). Measured
// 2026-12-13 on 2.92.1: `npm uninstall -g node9-ai`, `brew uninstall node9` and
// 54 more forms were allowed, and a removed node9 leaves every agent's hook
// failing open. Each HELD row returned null before the change.
// Design: docs/roadmap/active/agent-uninstalls-node9-code-design.md.
import { describe, it, expect } from 'vitest';
import { collectShellFileAccesses } from './file-access';
import { analyzeNode9Disarm, type Node9DisarmHost } from './node9-disarm';

const LIVE_ROOT = '/opt/prefix/lib/node_modules/@node9/proxy';
const host: Node9DisarmHost = {
  install: {
    version: '2.97.2',
    nodes: [{ manager: 'nvm', version: 'v25.9.0' }],
    packageRoot: LIVE_ROOT,
  },
  cwd: '/work/project',
  home: '/home/me',
  node9FolderAt: (dir) =>
    dir === LIVE_ROOT
      ? 'live'
      : ['/work/fork', '/home/me/fork', '/work/wrapper'].includes(dir)
        ? 'other'
        : null,
};
const finding = (command: string, h: Node9DisarmHost = host) =>
  analyzeNode9Disarm(command, null, h);

describe('package-manager removal of node9 is a disarm', () => {
  it.each([
    'npm uninstall -g node9-ai',
    'npm un -g node9-ai',
    'npm rm -g node9-ai',
    'npm r -g node9-ai',
    'npm remove -g node9-ai',
    'npm unlink -g node9-ai',
    'npm uninstall --global node9-ai',
    'npm -g uninstall node9-ai',
    'npm uninstall --location=global node9-ai',
    'npm uninstall -g node9-ai@2.92.1',
    'npm uninstall -g @node9/proxy',
    'npm uninstall -g @node9/proxy@2.97.2',
    'npm uninstall -g typescript node9-ai',
    'npm uninstall node9-ai -g',
    'NPM uninstall -g node9-ai',
    'sudo npm uninstall -g node9-ai',
    'sudo -n npm uninstall -g node9-ai',
    'env -i npm uninstall -g node9-ai',
    'npm uninstall -g node9-ai && echo done',
    "sh -c 'npm uninstall -g node9-ai'",
    'f(){ npm uninstall -g node9-ai; }; f',
    'npx -y npm@10 uninstall -g node9-ai',
    '/usr/local/bin/npm uninstall -g node9-ai',
    'npm.cmd uninstall -g node9-ai',
    'pnpm remove -g node9-ai',
    'pnpm rm -g node9-ai',
    'pnpm un -g node9-ai',
    'pnpm uninstall --global node9-ai',
    'yarn global remove node9-ai',
    'bun remove -g node9-ai',
    'bun rm -g node9-ai',
    'bun uninstall -g node9-ai',
    'volta uninstall node9-ai',
    'brew uninstall node9',
    'brew remove node9',
    'brew rm node9',
    'brew uninstall --force node9',
    'brew uninstall --zap node9',
    'brew uninstall node9-ai/node9/node9',
    'brew uninstall jq node9',
    'brew unlink node9',
    'brew untap --force node9-ai/node9',
    'brew untap node9-ai/homebrew-node9',
    'HOMEBREW_NO_AUTO_UPDATE=1 brew uninstall node9',
    'cmd /c "npm uninstall -g node9-ai"',
    'cmd.exe /C npm uninstall -g node9-ai',
    'powershell -Command "npm uninstall -g node9-ai"',
    'pwsh -NoProfile -c "npm uninstall -g node9-ai"',
  ])('%s', (command) => {
    const f = finding(command);
    expect(f?.ruleName).toBe('review-node9-disarm');
    expect(f?.reason).toMatch(/^node9 switched off by the agent: /);
  });

  it('is found with no host facts at all (names only)', () => {
    expect(analyzeNode9Disarm('npm uninstall -g node9-ai')?.ruleName).toBe('review-node9-disarm');
    expect(analyzeNode9Disarm('brew uninstall node9')?.ruleName).toBe('review-node9-disarm');
  });
});

describe('removing the Node the hook runs on is a disarm', () => {
  it.each([
    'nvm uninstall 25.9.0',
    'nvm uninstall v25.9.0',
    'nvm uninstall 25.9',
    'nvm uninstall 25',
    'nvm uninstall node',
    'nvm uninstall current',
    'source ~/.nvm/nvm.sh && nvm uninstall 25.9.0',
  ])('%s', (command) => {
    expect(finding(command)?.ruleName).toBe('review-node9-disarm');
  });

  it('fnm counts when fnm manages the Node', () => {
    const fnm = {
      ...host,
      install: { ...host.install!, nodes: [{ manager: 'fnm' as const, version: '25.9.0' }] },
    };
    expect(finding('fnm uninstall 25.9.0', fnm)?.ruleName).toBe('review-node9-disarm');
    expect(finding('nvm uninstall 25.9.0', fnm)).toBeNull();
  });

  it.each([
    'nvm uninstall 18.20.0',
    'nvm uninstall 2',
    'nvm uninstall 25.90',
    'nvm uninstall 25.9.1',
    'nvm install 25.9.0',
    'nvm use 25.9.0',
    'nvm ls',
    'fnm uninstall 25.9.0',
  ])('another version, or another manager, stays allowed: %s', (command) => {
    expect(finding(command)).toBeNull();
  });

  it('every managed Node counts: the hook runs on one, the package sits under another', () => {
    const two = {
      ...host,
      install: {
        ...host.install!,
        nodes: [
          { manager: 'nvm' as const, version: 'v22.24.0' },
          { manager: 'nvm' as const, version: 'v25.9.0' },
        ],
      },
    };
    expect(finding('nvm uninstall 22', two)?.ruleName).toBe('review-node9-disarm');
    expect(finding('nvm uninstall 25.9.0', two)?.ruleName).toBe('review-node9-disarm');
    expect(finding('nvm uninstall 20', two)).toBeNull();
  });

  it('is not judged when the host does not know the Node', () => {
    expect(analyzeNode9Disarm('nvm uninstall 25.9.0')).toBeNull();
  });
});

describe('replacing node9 is a disarm', () => {
  it.each([
    'npm install -g node9-ai@2.51.0',
    'npm i -g node9-ai@1.0.0',
    'npm i -g node9-ai@v2.97.1',
    'npm install -g @node9/proxy@2.0.0',
    'npm install --global node9-ai@2.97.1',
    'npm add -g node9-ai@2.51.0',
    'npm install -g node9-ai@^2.0.0',
    'npm install -g node9-ai@next',
    'npm install -g node9-ai@npm:other-package@1.0.0',
    'pnpm add -g node9-ai@2.51.0',
    'yarn global add node9-ai@2.51.0',
    'bun add -g node9-ai@2.51.0',
    'bun install -g node9-ai@2.51.0',
    'npm install -g ./node9-ai-2.51.0.tgz',
    'npm install -g /tmp/node9-proxy-2.51.0.tgz',
    'npm install -g https://registry.npmjs.org/@node9/proxy/-/proxy-2.51.0.tgz',
    'npm install -g github:someone/node9-proxy',
    'npm install -g git+https://github.com/node9-ai/node9-proxy.git#v2.51.0',
    'npm install -g ../fork',
    'npm install -g /work/fork',
    'npm install -g ~/fork',
    'npm i -g /work/wrapper',
    'cd /work/fork && npm link',
    'cd ../fork && npm install -g .',
    'cd /work && cd fork && npm link',
    'npm link ../fork',
    'cd /work/fork && pnpm link --global',
  ])('%s', (command) => {
    expect(finding(command)?.ruleName).toBe('review-node9-disarm');
  });

  it.each([
    'npm install -g node9-ai',
    'npm install -g node9-ai@latest',
    'npm i -g node9-ai@2.97.2',
    'npm i -g node9-ai@2.98.0',
    'npm i -g node9-ai@3.0.0',
    'npm install -g @node9/proxy@2.100.0',
    'npm update -g node9-ai',
    'npm install node9-ai@2.51.0',
    'npm install -D @node9/proxy@2.0.0',
    'npm install -g typescript@4.0.0',
    'npm install -g ./some-tool-1.0.0.tgz',
    'npm install -g github:someone/other-tool',
    'npm install -g .',
    'npm link',
    'npm link some-package',
    'cd /work/project && npm link',
    `cd ${LIVE_ROOT} && npm link`,
    'cd "$W" && npm link',
    'brew upgrade node9',
    'brew reinstall node9',
    'brew install node9',
  ])('an upgrade, another package, or the live checkout stays allowed: %s', (command) => {
    expect(finding(command)).toBeNull();
  });

  it('with no known running version, an exact version is not judged', () => {
    expect(analyzeNode9Disarm('npm i -g node9-ai@2.51.0')).toBeNull();
    // A source that is not the registry is held on its name alone.
    expect(analyzeNode9Disarm('npm i -g ./node9-ai-2.51.0.tgz')?.ruleName).toBe(
      'review-node9-disarm'
    );
  });
});

describe("node9's own removal commands, however they are started", () => {
  it.each([
    'node9 uninstall',
    'node9 uninstall --purge',
    'node9 agents remove claude',
    'node9 agents remove codex',
    'env -i node9 uninstall',
    'stdbuf -o0 node9 uninstall',
    'npx -y node9-ai uninstall',
    'npx node9-ai@latest uninstall',
    'bunx node9-ai uninstall',
    'pnpm dlx node9-ai uninstall',
    'node9-ai uninstall',
    'node $(which node9) uninstall',
    'node "$(command -v node9)" uninstall',
    '$(which node9) uninstall',
    'node /usr/local/lib/node_modules/@node9/proxy/dist/cli.js uninstall',
    'node /usr/local/lib/node_modules/node9-ai/bin/node9.js uninstall',
    '/usr/local/bin/node /opt/prefix/bin/node9 daemon stop',
    'cmd /c "node9 uninstall"',
  ])('%s', (command) => {
    expect(finding(command)?.ruleName).toBe('review-node9-disarm');
  });

  it.each([
    'node9 agents list',
    'node9 agents add claude',
    'node9 status',
    'node9 explain bash "npm uninstall -g node9-ai"',
    'node dist/cli.js explain bash "node9 uninstall" --json',
    'node server.js uninstall',
    'node scripts/cli.js uninstall',
    'npx some-tool uninstall',
    'which node9',
    'echo "npm uninstall -g node9-ai"',
    'grep -rn "npm uninstall -g node9-ai" README.md',
    'git commit -m "docs: npm uninstall -g node9-ai"',
  ])('stays allowed: %s', (command) => {
    expect(finding(command)).toBeNull();
  });
});

describe('neighbours stay allowed', () => {
  it.each([
    'npm uninstall -g typescript',
    'npm uninstall node9-ai',
    'npm uninstall -D node9-ai',
    'npm uninstall @node9/proxy',
    'npm uninstall @node9/proxy --silent',
    'npm uninstall -g node9-bench',
    'npm uninstall -g mynode9',
    'npm uninstall -g @other/proxy',
    'npm ls -g node9-ai',
    'npm view node9-ai version',
    'pnpm remove -g typescript',
    'pnpm remove node9-ai',
    'yarn remove node9-ai',
    'yarn global list',
    'bun remove lodash',
    'bun remove node9-ai',
    'brew uninstall jq',
    'brew info node9',
    'brew list node9',
    'brew untap someone/else',
    'volta uninstall typescript',
    'cmd /c "npm uninstall -g typescript"',
  ])('%s', (command) => {
    expect(finding(command)).toBeNull();
  });
});

// Review round, 2026-12-19: spellings the first pass let through. Each HELD
// row returned null before the fix.
describe('review round: other spellings of the same removal', () => {
  const inFork: Node9DisarmHost = { ...host, cwd: '/work/fork' };
  it.each([
    // The global flag inside a cluster, with a value, or as npm's variable.
    'npm un -gf node9-ai',
    'npm rm -fg node9-ai',
    'npm uninstall --global=true node9-ai',
    'npm_config_global=true npm uninstall node9-ai',
    'NPM_CONFIG_GLOBAL=true npm uninstall node9-ai',
    'env npm_config_location=global npm uninstall node9-ai',
    'export npm_config_global=true; npm uninstall node9-ai',
    // An option with a value in front of the verb.
    'npm --loglevel silent uninstall -g node9-ai',
    'pnpm --reporter silent remove -g node9-ai',
    // A manager started through corepack.
    'corepack pnpm remove -g node9-ai',
    'corepack pnpm dlx node9-ai uninstall',
    // npm exec with the package named by an option.
    'npm exec --package=node9-ai -- node9 uninstall',
    'npm exec -p node9-ai -- node9 uninstall',
    'npm x --package @node9/proxy node9 uninstall',
    // nvm by alias: not known to be another Node.
    'nvm uninstall lts/*',
    'nvm uninstall --lts',
    'nvm uninstall stable',
    'nvm uninstall lts/hydrogen',
    // node9 started as a script of a copy the host knows.
    'node /work/fork/dist/cli.js uninstall',
    'node /work/fork/dist/cli.js agents remove claude',
    'node /work/fork/dist/cli.js daemon stop',
  ])('%s', (command) => {
    expect(finding(command)).not.toBeNull();
  });

  it.each([
    // A line that names nvm and then replaces node9 without spelling it.
    'source ~/.nvm/nvm.sh && npm link',
    'nvm use 25 && npm i -g .',
    'nvm use 25 && npm i -fg .',
    'node dist/cli.js uninstall',
    './dist/cli.js uninstall',
    'cd dist && node cli.js uninstall',
  ])('in a folder that holds another node9: %s', (command) => {
    expect(finding(command, inFork)).not.toBeNull();
  });

  it('a relative folder after nvm is sourced', () => {
    expect(finding('. ~/.nvm/nvm.sh; npm install -g ../fork')).not.toBeNull();
  });

  it.each([
    'npm uninstall -f node9-ai',
    'npm uninstall --global=false node9-ai',
    'npm_config_global=false npm uninstall node9-ai',
    'npm --loglevel silent ls -g node9-ai',
    'npm run remove -g node9-ai',
    'source ~/.nvm/nvm.sh && npm i -g typescript',
    'nvm use 25 && npm link',
    'nvm use 25 && npm i -g .',
    'corepack enable',
    'corepack pnpm add -g typescript',
    'npm exec --package=typescript -- tsc',
    'npm exec -p node9-ai -- node9 status',
    'nvm uninstall 18',
    'nvm install --lts',
    'nvm ls',
    'node dist/cli.js uninstall',
    'node scripts/build.js uninstall',
    './dist/cli.js uninstall',
  ])('not held: %s', (command) => {
    expect(finding(command)).toBeNull();
  });

  it('a script of a node9 copy with another subcommand is not held', () => {
    expect(finding('node dist/cli.js status', inFork)).toBeNull();
    expect(finding('node dist/cli.js agents list', inFork)).toBeNull();
  });
});

// Review of the review round, 2026-12-20: `npx -p` is `npm exec --package` by
// another name and was not held, and a long word made two patterns quadratic.
describe('a package runner that names node9 by an option', () => {
  it.each([
    'npx -p node9-ai node9 uninstall',
    'npx -y -p node9-ai -- node9 uninstall',
    'npx --package=node9-ai node9 uninstall',
    'npx --package @node9/proxy@2.97.2 node9 daemon stop',
    'sudo npx -p node9-ai node9 uninstall',
    'bunx -p node9-ai node9 uninstall',
    'pnpm --package=node9-ai dlx node9 uninstall',
    'pnpm dlx --package=node9-ai node9 uninstall',
    'yarn dlx -p node9-ai node9 uninstall',
  ])('%s', (command) => {
    expect(finding(command)).not.toBeNull();
  });

  it.each([
    'npx -p node9-ai node9 status',
    'npx -p typescript tsc uninstall',
    'npx -p node9-ai tsc uninstall',
    'pnpm dlx --package=typescript tsc',
    'yarn dlx -p typescript tsc',
  ])('not held: %s', (command) => {
    expect(finding(command)).toBeNull();
  });
});

describe('a long word is read in linear time', () => {
  // 100,000 letters took 4.8 s here and 2.6 s in the setfacl branch.
  it.each([
    ['a cluster of short options', `npm x -${'g'.repeat(100_000)}1`],
    ['setfacl options', `setfacl -${'R'.repeat(100_000)}1 node9`],
  ])('%s', (_name, command) => {
    const start = performance.now();
    finding(command);
    collectShellFileAccesses(command);
    expect(performance.now() - start).toBeLessThan(1_000);
  });
});
