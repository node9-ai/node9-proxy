// A delete of an ordinary folder in the home directory is asked about, not
// blocked as a delete of the home directory (fw#536, design:
// rm-home-folder-rule-design.md).
//
// Two lists, and both are the contract: what takes the home directory,
// everything in it, or a hidden or personal folder is blocked; any other folder
// directly in it is the delete review, and never less. Rows run through
// evaluatePolicy with the shipped rules, the way the hook asks.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { evaluatePolicy } from '../core.js';
import { _resetConfigCache, DEFAULT_CONFIG } from '../config';
import {
  evaluateSmartConditions,
  extractCanonicalFindings,
  validateRegex,
  type SmartRule,
} from '@node9/policy-engine';

let home: string;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-rmhome-'));
  vi.spyOn(os, 'homedir').mockReturnValue(home);
  _resetConfigCache();
});
afterEach(() => {
  vi.restoreAllMocks();
  _resetConfigCache();
  fs.rmSync(home, { recursive: true, force: true });
});

const decide = async (command: string, cwd?: string): Promise<string> => {
  const v = await evaluatePolicy('Bash', { command }, 'Claude Code', cwd);
  return `${v.decision}:${v.ruleName ?? ''}`;
};
const BLOCK = 'block:block-rm-rf-home';
const REVIEW = 'review:review-rm';

function useConfig(config: Record<string, unknown>): void {
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.writeFileSync(path.join(home, '.node9', 'config.json'), JSON.stringify(config));
  _resetConfigCache();
}

describe('blocked: the home directory, everything in it, a hidden or personal folder', () => {
  it.each([
    'rm -rf ~',
    'rm -rf ~/',
    'rm -rf ~/.',
    'rm -rf ~/./',
    'rm -rf "$HOME"',
    'rm -rf "$HOME/"',
    'rm -rf ${HOME}/',
    'rm -rf /home/user',
    'rm -rf "/home/user/"',
    'rm -rf /root',
    'rm -rf /Users/user',
    'rm -rf ~/*',
    'rm -rf "$HOME"/*',
    'rm -rf ~/.*',
    'rm -rf ~/?*',
    'rm -rf ~/old-project/..',
    'rm -rf ~/old-project/../*',
    'rm -rf /home/*',
    'cd ~ && rm -rf *',
    'cd ~ && rm -rf .',
    'cd ~/old-project && rm -rf ..',
    'cd ~/old-project && rm -rf ../*',
    'D=~; rm -rf "$D"',
    'D=$HOME; rm -rf $D/*',
    'rm -rf ~/.ssh',
    'rm -rf ~/.aws',
    'rm -rf ~/.config',
    'rm -rf ~/.claude',
    'rm -rf ~/.s*',
    'rm -rf ~/Documents',
    'rm -rf ~/documents/*',
    'rm -rf ~/Library',
    'rm -rf ~/D*',
    'rm -rf ~/Docum*',
    'rm -rf ~/*-old',
    'rm -rf ~/a*',
    'rm -rf ~/{,old}',
    'rm -rf ~/{old-project,.ssh}',
    'rm -rf ~/old-project ~/.ssh',
    'rm -rf ~/old-project ~',
    'rm -rf ~/old-project; rm -rf ~',
    'rm -rf ~/old-project /',
    'sudo rm -rf ~',
    "sh -c 'rm -rf ~/*'",
    "ssh host 'rm -rf ~'",
    "ssh host 'rm -rf ~/old-project; rm -rf ~'",
    // A credential finding on the remote line does not end the reading there.
    "ssh host 'cat ~/.ssh/id_rsa; rm -rf ~ /tmp/x'",
    // Read only in part: the fallback pattern is the reader of the delete.
    'echo ${a b}; rm -rf ~>/dev/null',
    'if x; rm -rf ~/Documents>/dev/null',
    "ssh host 'if x; rm -rf ~/Desktop>/dev/null'",
  ])('%s', async (command) => {
    expect((await decide(command)).split(':')[0]).toBe('block');
  });

  it('everything in the home directory the agent is in', async () => {
    expect(await decide('rm -rf *', '/home/user')).toBe(BLOCK);
  });
  it('another blocked action in the same command is not hidden by the folder review', async () => {
    expect((await decide('rm -rf ~/old-project && cat ~/.ssh/id_rsa')).split(':')[0]).toBe('block');
  });
});

describe('asked about: any other folder directly in home', () => {
  const FOLDERS = [
    '~/old-project',
    '~/old-project/',
    '"$HOME/old-project"',
    '${HOME}/old-project',
    '/home/user/old-project',
    '"/home/user/old project"',
    '/Users/user/old-project',
    '/root/app',
    '~/./old-project',
    '~/a/../old-project',
    '~/old-project/*',
    '~/wt-*',
    '~/old-project ~/other-project',
  ];
  it.each(FOLDERS)('rm -rf %s', async (target) => {
    expect(await decide(`rm -rf ${target}`)).toBe(REVIEW);
  });

  // Each of these held the block before. The review must hold wherever it did:
  // the `review-rm` pattern alone reads only some of them.
  it.each([
    'rm -fr ~/old-project',
    'rm -r -f ~/old-project',
    'rm --recursive --force ~/old-project',
    'timeout 5 rm -rf ~/old-project',
    '/bin/rm -rf ~/old-project',
    '\\rm -rf ~/old-project',
    '(rm -rf ~/old-project)',
    'if true; then rm -rf ~/old-project; fi',
    'cd ~ && rm -rf old-project',
    'cd ~/old-project && rm -rf *',
    'D=~/old-project; rm -rf "$D"',
    "sh -c 'rm -rf ~/old-project'",
    "bash <<'EOF'\nrm -rf ~/old-project\nEOF",
    "ssh host 'rm -rf ~/old-project'",
    'true\nrm -rf ~/old-project',
  ])('%s', async (command) => {
    expect(await decide(command)).toBe(REVIEW);
  });

  // The other finding on the remote line is about a file of that machine, so it
  // is not used; the delete beside it still is.
  it.each([
    "ssh host 'rm -rf ~/old-project; cp ~/.ssh/id_rsa /tmp/k'",
    "ssh host 'cp ~/.ssh/id_rsa /tmp/k; rm -rf ~/old-project'",
    "ssh host 'rm -rf ~/old-project /tmp/x; cat ~/.ssh/id_rsa'",
    "ssh host 'rm -rf ~/old-project /tmp/x; cat ~/.npmrc'",
  ])('a credential file on the same remote line does not hide it: %s', async (command) => {
    expect(await decide(command)).toBe(REVIEW);
  });

  it('with sudo it is asked about, under the sudo rule', async () => {
    expect(await decide('sudo rm -rf ~/old-project')).toBe('review:review-sudo');
  });

  // The safe-path waiver reads the whole command text.
  it.each([
    'rm -rf ~/old-project /tmp/x',
    'rm -rf ~/old-project; rm -rf dist',
    'cd /tmp && rm -rf ~/old-project',
    'rm -rf ~/old-project ~/dev/app/node_modules',
    'rm -rf ~/node_modules',
    'rm -rf ~/tmp',
  ])('a build or temp name in the command does not answer for it: %s', async (command) => {
    expect(await decide(command)).toBe(REVIEW);
  });
});

describe('not this check: what was allowed or reviewed before stays so', () => {
  it.each([
    ['rm -rf /home/user/dev/app/node_modules', 'allow'],
    ['rm -rf ~/dev/app/dist', 'allow'],
    ['rm -rf ~/.cache', 'allow'],
    ['rm -rf /tmp/scratch', 'allow'],
    ['rm -rf ~/dev/app/src', 'review'],
    ['echo "rm -rf ~/old-project"', 'allow'],
    ['git commit -m "stop blocking rm -rf ~/old-project"', 'allow'],
  ])('%s: %s', async (command, expected) => {
    expect((await decide(command)).split(':')[0]).toBe(expected);
  });
});

describe('the folder review follows the delete check, the block does not', () => {
  it('Relaxed records the folder and still blocks the home directory', async () => {
    useConfig({ settings: { mode: 'soft' } });
    expect(await decide('rm -rf ~/old-project')).toBe('allow:review-rm');
    expect(await decide('rm -rf ~')).toBe(BLOCK);
  });
  it('deletes set to block: the folder is blocked', async () => {
    useConfig({ policy: { commandChecks: { rmAdvisory: 'block' } } });
    expect((await decide('rm -rf ~/old-project')).split(':')[0]).toBe('block');
  });
  it.each([
    ['rm -rf ~/old-project /tmp/x; cp ~/.ssh/id_rsa /tmp/k', undefined],
    ['cp ~/.ssh/id_rsa /tmp/k; rm -rf ~/old-project /tmp/x', undefined],
    ['rm -rf ~/old-project /tmp/x; cat ~/.npmrc', undefined],
    ['rm -rf old-project /tmp/x; cat ~/.npmrc', '/home/user'],
  ])('deletes set to block: a credential review does not lower it: %s', async (command, cwd) => {
    useConfig({ policy: { commandChecks: { rmAdvisory: 'block' } } });
    expect(await decide(command, cwd)).toBe(REVIEW.replace('review:', 'block:'));
  });
  it('a credential block beside a blocked folder keeps its own name', async () => {
    useConfig({ policy: { commandChecks: { rmAdvisory: 'block' } } });
    expect(await decide('rm -rf ~/old-project; cat ~/.ssh/id_rsa')).toBe(
      'block:shield:project-jail:block-read-ssh'
    );
  });
  it('deletes set to off: no question, and another review in the command still speaks', async () => {
    useConfig({ policy: { commandChecks: { rmAdvisory: 'off' } } });
    expect((await decide('rm -rf ~/old-project')).split(':')[0]).toBe('allow');
    expect((await decide('rm -rf ~/old-project; cp ~/.ssh/id_rsa /tmp/k')).split(':')[0]).not.toBe(
      'allow'
    );
    expect(await decide('rm -rf ~')).toBe(BLOCK);
  });
  it('a permissive user rule for rm does not silence it', async () => {
    useConfig({
      policy: {
        smartRules: [
          {
            name: 'my-rm',
            tool: 'bash',
            conditions: [{ field: 'command', op: 'matches', value: '^rm ' }],
            verdict: 'allow',
          },
        ],
      },
    });
    expect(await decide('rm -rf ~/old-project')).toBe(REVIEW);
  });
});

describe('the scan names it once, as the delete review', () => {
  const REVIEW_RM = {
    name: 'review-rm',
    tool: '*',
    conditions: [{ field: 'command', op: 'matches', value: '(^|&&|\\|\\||;)\\s*rm\\b' }],
    verdict: 'review',
    reason: 'rm',
  } as SmartRule;
  const findings = (command: string, rules: SmartRule[]) =>
    extractCanonicalFindings(
      { toolName: 'bash', args: { command }, timestamp: '2026-12-30T10:00:00Z' },
      {
        sessionId: 's',
        lineIndex: 0,
        project: 'p',
        agent: 'claude',
        rules: rules.map((rule) => ({ rule, sourceType: 'default', shieldLabel: 'Default' })),
        toolInspection: { bash: 'command' },
        dlpEnabled: false,
      } as Parameters<typeof extractCanonicalFindings>[1]
    )
      // `destructive-op` is a separate count of every forced delete.
      .filter((f) => f.type !== 'destructive-op')
      .map((f) => `${f.ruleName}:${f.verdict}`);

  it('with the rule loaded, and where only the parsed reader sees the delete', () => {
    expect(findings('rm -rf ~/old-project', [REVIEW_RM])).toEqual(['review-rm:review']);
    expect(findings('(rm -rf ~/old-project)', [])).toEqual(['review-rm:review']);
    expect(findings('rm -rf ~', [])).toEqual(['block-rm-rf-home:block']);
  });
});

// The rule's own pattern answers where the parsed reader does not: a command
// read only in part, and `node9 <command>` typed at a terminal.
describe('the fallback pattern of block-rm-rf-home', () => {
  const rule = DEFAULT_CONFIG.policy.smartRules.find(
    (r) => r.name === 'block-rm-rf-home'
  ) as SmartRule;
  const fires = (target: string): boolean =>
    evaluateSmartConditions({ command: `rm -rf ${target}` }, rule);

  it('is one the engine accepts (length and ReDoS limits)', () => {
    for (const c of rule.conditions) expect(validateRegex(String(c.value), c.flags)).toBeNull();
  });
  it.each([
    '~',
    '~/',
    '$HOME',
    '"$HOME"',
    '"$HOME"/*',
    '${HOME}/',
    '/home/u',
    '/root/',
    '/home/*',
    '/Users/u',
    '~/*',
    '~/.*',
    // Globs that reach a personal folder.
    '~/doc*',
    '~/Des*',
    '~/Docu*',
    '~/..',
    '~/a/..',
    '~/.ssh/',
    '~/Documents',
    '~/D*',
    '~/*-old',
    '~name',
    '~/{a,b}',
    '~>/dev/null',
    '~/.ssh>/dev/null',
    '/home/u</dev/null',
    '~`',
  ])('matches %s', (target) => {
    expect(fires(target)).toBe(true);
  });
  it.each([
    '~/old-project',
    '/home/u/old-project/',
    '~/old-project/*',
    '"$HOME/my old"',
    '/root/app',
    '~/dev/app/node_modules',
    '/homework',
    '~/old-project>/dev/null',
    './node_modules',
  ])('does not match %s', (target) => {
    expect(fires(target)).toBe(false);
  });
  it('stays linear on long input', () => {
    const t = Date.now();
    for (const s of ['~/' + '*'.repeat(50_000) + 'x', '~'.repeat(50_000), '/home/'.repeat(9_000)])
      fires(s);
    expect(Date.now() - t).toBeLessThan(2_000);
  });
});
