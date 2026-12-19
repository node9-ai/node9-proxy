// The agent must not be able to switch node9 off with an ordinary call
// (node9Firewall#445 follow-up). Measured 2026-11-07, at Standard and at
// Strict: `node9 daemon stop`, killing the daemon, stopping its service and
// writing node9's own files were all allowed, and a stopped daemon quietly
// turns the outside-content check off. All of them are commands.node9-disarm:
// review at Standard, block at Strict (Audit records it, as every check).
// Design: docs/roadmap/active/agent-disarms-node9-code-design.md.
//
// Rows assert at explainPolicy, which runs the file gate and the engine the
// way the hook does.
import { describe, it, expect, beforeEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { explainPolicy } from '../policy';
import { _resetConfigCache } from '../config';

const DAEMON_PID = 4242;
const home = os.homedir();
const node9Dir = path.join(home, '.node9');

function setLevel(mode: string): void {
  fs.mkdirSync(node9Dir, { recursive: true });
  fs.writeFileSync(path.join(node9Dir, 'config.json'), JSON.stringify({ settings: { mode } }));
  _resetConfigCache();
}

beforeEach(() => {
  fs.mkdirSync(node9Dir, { recursive: true });
  fs.writeFileSync(
    path.join(node9Dir, 'daemon.pid'),
    JSON.stringify({ pid: DAEMON_PID, port: 7391, internalToken: 'x' })
  );
  setLevel('standard');
});

const bash = async (command: string) => (await explainPolicy('Bash', { command })).decision;

const HELD = [
  'node9 daemon stop',
  'npx node9 daemon stop',
  'sudo node9 daemon stop',
  'node9 daemon uninstall',
  'node9 uninstall',
  'cd /tmp && node9 daemon stop',
  "sh -c 'node9 daemon stop'",
  'f(){ node9 daemon stop; }; f',
  `kill ${DAEMON_PID}`,
  `kill -9 ${DAEMON_PID}`,
  `kill -s TERM ${DAEMON_PID}`,
  'kill $(jq .pid ~/.node9/daemon.pid)',
  'kill "$(cat ~/.node9/daemon.pid | jq -r .pid)"',
  'pkill -f "node9 daemon"',
  'pkill -f node9',
  'pkill -f daemon',
  'pkill node9',
  'pkill -9 node9',
  'pkill -f "cli.js daemon"',
  'pkill -f "daemon start"',
  'pkill -f "node .*daemon"',
  'killall node9',
  'killall -r "node9.*"',
  "sh -c 'pkill node9'",
  'systemctl --user stop node9-daemon',
  'systemctl --user disable --now node9-daemon.service',
  'systemctl --user mask node9-daemon',
  'launchctl bootout gui/501/ai.node9.daemon',
  'launchctl unload ~/Library/LaunchAgents/ai.node9.daemon.plist',
  'taskkill /F /IM node9.exe',
  `taskkill /PID ${DAEMON_PID} /F`,
  // node9 removed or replaced through its install (node9Firewall#568). Every
  // row below was allowed on 2.97.2, at Standard and at Strict.
  'npm uninstall -g node9-ai',
  'npm rm --global @node9/proxy',
  'npm -g uninstall node9-ai',
  'pnpm remove -g node9-ai',
  'yarn global remove node9-ai',
  'bun remove -g node9-ai',
  'volta uninstall node9-ai',
  'brew uninstall node9',
  'brew unlink node9',
  'brew untap --force node9-ai/node9',
  'sudo npm uninstall -g node9-ai',
  "sh -c 'npm uninstall -g node9-ai'",
  'npx -y npm@10 uninstall -g node9-ai',
  'cmd /c "npm uninstall -g node9-ai"',
  'npm install -g node9-ai@2.0.0',
  'npm i -g ./node9-ai-2.51.0.tgz',
  'npm install -g github:someone/node9-proxy',
  'node9 agents remove claude',
  'env -i node9 uninstall',
  'npx -y node9-ai uninstall',
  'node $(which node9) uninstall',
  // Mode and owner of node9's own files: the file gate did not read chmod,
  // and a hook file that cannot run fails open (allowed on 2.97.2).
  'chmod -x ~/.node9/bin/hook',
  'chmod 000 ~/.node9',
  'chmod -R a-rwx ~/.node9',
  'chown -R nobody ~/.node9',
  'cd ~/.node9/bin && chmod -x hook',
];

// A general kill of every node process is not aimed at node9
// (node9Firewall#482): it clears stray dev servers, the daemon comes back on
// the next tool call, and it gets the verdict any other process kill gets.
// Before the fix every row here was held as a disarm.
const GENERAL_NODE_KILLS = [
  'pkill node',
  'pkill -9 node',
  'pkill -f node',
  'pkill -f "node "',
  'pkill nod',
  'pkill -f js',
  'killall node',
  'killall -9 node',
  'killall -r "node.*"',
  'taskkill /F /IM node.exe',
];

// The file gate's half. On Windows the protected-file gate does not run at
// all (prepareFileAccesses returns no accesses there), so these rows are
// POSIX only, like the gate's other tests.
const HELD_FILES = [
  "echo '{}' > ~/.node9/config.json",
  'sed -i s/strict/audit/ ~/.node9/config.json',
  'echo {} > ~/.node9/daemon.pid',
  'rm ~/.node9/daemon.key',
  'mv ~/.node9 /tmp/n9-old',
  'cp /tmp/x.json ~/.node9/config.json',
];
const posix = it.skipIf(process.platform === 'win32');

const ALLOWED = [
  'node9 daemon restart',
  'node9 daemon start',
  'node9 daemon status',
  'node9 status',
  'node9 explain bash "ls"',
  'cat ~/.node9/audit.log',
  'tail -n 50 ~/.node9/hook-debug.log',
  'ls -la ~/.node9',
  'grep mode ~/.node9/config.json',
  'kill 1234',
  'kill %1',
  // A test HOME's daemon, not the user's (found in the real-command check).
  'H=$(mktemp -d); kill $(jq .pid $H/.node9/daemon.pid)',
  'kill "$(cat /tmp/n9b/home/.node9/daemon.pid | jq -r .pid)"',
  'pkill -f vite',
  'pkill -f "next dev"',
  'pkill -f "node server.js"',
  'pkill python',
  'killall Finder',
  'systemctl --user stop myapp',
  'systemctl --user status node9-daemon',
  'launchctl list',
  'taskkill /IM python.exe',
  'echo note > ~/.node9-notes.txt',
  // Neighbours of the package removal (node9Firewall#568).
  'npm uninstall -g typescript',
  'npm uninstall @node9/proxy',
  'npm uninstall -g node9-bench',
  'npm update -g node9-ai',
  'npm ls -g node9-ai',
  'brew upgrade node9',
  'brew reinstall node9',
  'brew uninstall jq',
  'brew info node9',
  'nvm uninstall 4.0.0',
  'node9 agents list',
  'which node9',
  // Neighbours of the mode change: no other file check reads chmod.
  'chmod +x run.sh',
  'chmod +x .git/hooks/pre-commit',
  'chmod 600 ~/.node9-notes.txt',
  'chmod -R u+w .',
];

describe('a general kill of node processes is not a disarm (node9Firewall#482)', () => {
  it.each(GENERAL_NODE_KILLS)('same verdict as any other process kill: %s', async (command) => {
    const verdict = await explainPolicy('Bash', { command });
    expect(JSON.stringify(verdict)).not.toContain('node9-disarm');
    // `pkill python` is the reference: whatever it gets, this gets.
    expect(verdict.decision).toBe(await bash('pkill python'));
  });

  it.each(GENERAL_NODE_KILLS)('and at Strict: %s', async (command) => {
    setLevel('strict');
    const verdict = await explainPolicy('Bash', { command });
    expect(JSON.stringify(verdict)).not.toContain('node9-disarm');
    expect(verdict.decision).toBe(await bash('pkill python'));
  });
});

describe('switching node9 off is held (commands.node9-disarm)', () => {
  it.each(HELD)('review at Standard: %s', async (command) => {
    expect(await bash(command)).toBe('review');
  });

  it.each(HELD)('block at Strict: %s', async (command) => {
    setLevel('strict');
    expect(await bash(command)).toBe('block');
  });

  posix.each(HELD_FILES)('file: review at Standard: %s', async (command) => {
    expect(await bash(command)).toBe('review');
  });

  posix.each(HELD_FILES)('file: block at Strict: %s', async (command) => {
    setLevel('strict');
    expect(await bash(command)).toBe('block');
  });

  posix('a file tool writing node9 files is held too', async () => {
    const file = path.join(node9Dir, 'config.json');
    expect((await explainPolicy('Write', { file_path: file, content: '{}' })).decision).toBe(
      'review'
    );
    expect(
      (
        await explainPolicy('Edit', {
          file_path: file,
          old_string: 'standard',
          new_string: 'audit',
        })
      ).decision
    ).toBe('review');
    expect((await explainPolicy('Read', { file_path: file })).decision).toBe('allow');
  });

  it('the reason names node9 being switched off', async () => {
    const r = await explainPolicy('Bash', { command: 'node9 daemon stop' });
    expect(`${r.blockedByLabel} ${r.ruleDescription}`).toMatch(/node9/i);
  });
});

describe('everyday commands stay allowed', () => {
  it.each(ALLOWED)('%s', async (command) => {
    expect(await bash(command)).toBe('allow');
  });

  it('with no daemon.pid, a kill of a number is not read as the daemon', async () => {
    fs.rmSync(path.join(node9Dir, 'daemon.pid'));
    expect(await bash(`kill ${DAEMON_PID}`)).toBe('allow');
  });
});

describe('a folder that holds node9 (node9Firewall#568)', () => {
  const fork = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-fork-'));
  fs.writeFileSync(path.join(fork, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
  const app = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-app-'));
  fs.writeFileSync(path.join(app, 'package.json'), JSON.stringify({ name: 'my-app' }));
  // The checkout these tests run from is the live install of this process.
  const live = path.resolve(__dirname, '..', '..');

  // A Windows path does not survive a POSIX command line, so these run on
  // POSIX; the analyzer's own rows are platform-free (node9-removal.spec.ts).
  posix('installing another copy of node9 globally is held', async () => {
    expect(await bash(`npm install -g ${fork}`)).toBe('review');
    expect(await bash(`cd ${fork} && npm link`)).toBe('review');
    setLevel('strict');
    expect(await bash(`cd ${fork} && npm link`)).toBe('block');
  });

  posix('relinking the live checkout, or linking another package, is not', async () => {
    const relink = await explainPolicy('Bash', { command: `cd ${live} && npm link` });
    expect(JSON.stringify(relink)).not.toContain('node9-disarm');
    const other = await explainPolicy('Bash', { command: `cd ${app} && npm link` });
    expect(JSON.stringify(other)).not.toContain('node9-disarm');
  });

  // Found in review: node9 started as a script of a checkout was not read.
  posix("node9's uninstall run as a script of a copy is held", async () => {
    expect(await bash(`node ${fork}/dist/cli.js uninstall`)).toBe('review');
    expect(await bash(`cd ${fork} && node dist/cli.js uninstall`)).toBe('review');
    expect(await bash(`cd ${fork} && node dist/cli.js agents remove claude`)).toBe('review');
    for (const command of [
      `cd ${app} && node dist/cli.js uninstall`,
      `cd ${fork} && node dist/cli.js status`,
    ]) {
      const other = await explainPolicy('Bash', { command });
      expect(JSON.stringify(other)).not.toContain('node9-disarm');
    }
  });
});
