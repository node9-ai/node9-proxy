// git object reads and `docker compose config` print a `.env` file's values
// without a reader the jail knows (node9Firewall#583). Both are a
// normalisation before the jail's matcher: each call is turned into the paths
// it prints and judged as `cat PATH`, so the rule name is the same and the
// exempt names (`.env.example`) stay readable.
//
// Rows assert at evaluatePolicy, the layer that gates.

import { describe, it, expect } from 'vitest';
import { evaluatePolicy, type PolicyConfig } from './index';
import { analyzeFsOperation } from '../shell/index';
import { gitContentReads } from '../shell/git';
import { readComposeConfig } from '../shell/compose-config';
import projectJail from '../shields/builtin/project-jail.json';
import type { SmartRule } from '../types';

const config: PolicyConfig = {
  policy: {
    sandboxPaths: [],
    dangerousWords: [],
    ignoredTools: [],
    smartRules: projectJail.smartRules as SmartRule[],
    toolInspection: { bash: 'command', shell: 'command', run_shell_command: 'command' },
    dlp: { enabled: false, scanIgnoredTools: false },
  },
  settings: { mode: 'standard' },
} as unknown as PolicyConfig;

async function G(command: string): Promise<string> {
  const v = await evaluatePolicy(config, 'Bash', { command }, { agent: 'claude' }, {});
  return String(v.decision);
}

describe('control', () => {
  it('cat .env blocks', async () => {
    expect(await G('cat .env')).toBe('block');
  });
});

describe('git prints a file from history, the index or the work tree', () => {
  it.each([
    'git show HEAD:.env',
    'git show :.env',
    'git show :0:.env',
    'git show HEAD~2:./.env',
    'git cat-file -p HEAD:be/.env',
    'git cat-file blob HEAD:.env',
    'git -C be show HEAD:.env',
    'git log -p -- .env',
    'git log --patch .env',
    'git log -p --follow -- config/.env.production',
    'git log -L 1,5:.env',
    'git log -s -p -- .env',
    'git diff HEAD~3 -- .env.local',
    'git diff HEAD:.env HEAD~1:.env',
    'git diff --no-index .env /dev/null',
    'git diff --stat -p -- .env',
    'git show HEAD -- .env',
    'git show --oneline HEAD -- .env',
    'git blame .env',
    'git annotate .env',
    'git blame --contents .env HEAD -- README.md',
    'git grep -h . -- .env',
    'git grep KEY .env',
    'git grep -e KEY HEAD -- ":(top).env"',
    'git -c alias.s=show s HEAD:.env',
    'git config alias.s show && git s HEAD:.env',
    "sh -c 'git show HEAD:.env'",
    "git log -p -- '*.env'",
    "git log -p -- '.env*'",
    'git diff-tree -p HEAD -- .env',
    'git diff-index -p HEAD -- .env',
    'git --no-pager show HEAD:.env',
    'git cat-file --textconv HEAD:.env',
    'git cat-file --filters HEAD:.env',
    'git grep -Ovim KEY .env',
    'git log -U3 -- .env',
    'cd "$X"; git -C ~/.ssh diff --no-index id_rsa /dev/null',
    'sudo -u app git show HEAD:.env',
    'cd be && git diff --no-index .env /dev/null',
    // The matcher is the jail's own: every jailed name, not only `.env`.
    'git diff --no-index ~/.ssh/id_rsa /dev/null',
    'git -C ~/.ssh diff --no-index id_rsa /dev/null',
  ])('blocks: %s', async (command) => {
    expect(await G(command)).toBe('block');
  });

  it('names the .env rule and the path', () => {
    const v = analyzeFsOperation('git show HEAD:.env');
    expect(v?.ruleName).toBe('shield:project-jail:block-read-env');
    expect(v?.path).toBe('.env');
  });
});

describe('git calls that print no content of a jailed file stay allowed', () => {
  it.each([
    'git show HEAD:be/.env.example',
    'git show HEAD:.env.sample',
    'git log -p -- .env.template',
    'git log -- .env',
    'git log --oneline -- .env',
    'git log -p',
    'git show HEAD',
    'git show --stat HEAD -- .env',
    'git show -s HEAD -- .env',
    'git log -p -s -- .env',
    'git diff',
    'git diff --stat -- .env',
    'git diff --name-only HEAD~3 -- .env',
    'git diff --quiet -- .env',
    'git cat-file -t HEAD:.env',
    'git cat-file -e HEAD:.env',
    'git grep -l KEY -- .env',
    'git grep -c KEY -- .env',
    'git log -p -- . ":!.env"',
    'git checkout HEAD -- .env',
    'git restore --source HEAD~1 .env',
    'git show :/fix.env',
    'git log --grep .env -p',
    'git status',
    "git log -p -- '*.ts'",
    "git diff -- '*'",
    'git diff-tree HEAD -- .env',
  ])('allows: %s', async (command) => {
    expect(await G(command)).toBe('allow');
  });
});

describe('docker compose config prints the values interpolated from .env', () => {
  it.each([
    'docker compose config',
    'docker-compose config',
    'docker compose convert',
    'docker compose --env-file .env.prod config',
    'docker compose --env-file=.env.prod config',
    'docker compose config --environment',
    'docker compose config --variables',
    'docker compose config --format json',
    'docker compose -f deploy/compose.yml config',
    'docker compose --project-directory app config',
    'docker --context prod compose config',
    'sudo docker compose config',
    "sh -c 'docker compose config'",
    'docker compose config --no-interpolate --environment',
    'docker compose config -q --variables',
  ])('blocks: %s', async (command) => {
    expect(await G(command)).toBe('block');
  });

  it('points at the spelling that prints no values', () => {
    expect(analyzeFsOperation('docker compose config')?.reason).toContain(
      'docker compose config --no-interpolate'
    );
  });

  it.each([
    'docker compose config --no-interpolate',
    'docker compose config -q',
    'docker compose config --quiet',
    'docker compose config --services',
    'docker compose config --images',
    'docker compose config --profiles',
    'docker compose config --volumes',
    'docker compose config --networks',
    'docker compose config --hash "*"',
    'docker compose --env-file .env.example config',
    'docker compose up',
    'docker compose run app config',
    'docker compose logs',
  ])('allows: %s', async (command) => {
    expect(await G(command)).toBe('allow');
  });
});

describe('gitContentReads', () => {
  it.each<[string, string[]]>([
    ['git show HEAD:.env', ['.env']],
    ['git show :1:a/.env', ['a/.env']],
    ['git -C be show HEAD:.env', ['.env', 'be/.env']],
    ['git log -p -n 5 -- .env', ['.env']],
    ['git log -- .env', []],
    ['git cat-file -s HEAD:.env', []],
    ['git log -p -- ":!.env"', []],
    ['git diff --no-index a b', ['a', 'b']],
  ])('%s', (command, paths) => {
    expect(gitContentReads(command)).toEqual(paths);
  });
});

describe('readComposeConfig', () => {
  const read = (command: string): (string | null)[] | null =>
    readComposeConfig(command.split(' '), 0);
  it.each<[string, (string | null)[] | null]>([
    ['docker compose config', ['.env']],
    ['docker compose -f deploy/compose.yml config', ['deploy/.env']],
    ['docker compose --project-directory app -f x/c.yml config', ['app/.env']],
    ['docker compose --env-file a --env-file b config', ['a', 'b']],
    ['docker compose config --no-interpolate', null],
    ['docker compose up', null],
    ['docker ps', null],
  ])('%s', (command, files) => {
    expect(read(command)).toEqual(files);
  });
});
