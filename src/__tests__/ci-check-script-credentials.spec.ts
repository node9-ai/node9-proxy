// node9Firewall#481 A16 and A2: a credential committed inside a script an agent runs, or inside
// a command the agent's tool runs by itself (a hook, a command-valued setting, a plugin hook).
//
// Counted first (2026-12-12): the gate's matcher over the 9,583 scripts the scan reads in 1,517
// repositories accepts 134 lines, none a leaked secret: test data of guards, local database
// URLs, patterns inside secret scanners, environment references. The rule keeps a vendor's own
// token format and a private key with its body, outside test paths. 1,177 hook and settings
// commands: no hit.
//
// Every secret-shaped fixture is built at run time: node9's own gate blocks a credential
// literal in a tool argument, test files included, and this repository is public.

import { describe, it, expect } from 'vitest';
import { scanTree } from '../ci-check';
import { analyzeScript, MAX_SCRIPT_BYTES } from '../ci-check/scripts';
import { analyzeAgentConfig } from '../ci-check/agent-config';
import { analyzePluginHooks } from '../ci-check/plugin-hooks';
import { tierOf } from '../ci-check/tier';
import { crc32, base62Checksum } from '../../packages/policy-engine/src/scan/checksums';
import type { CiFinding, RepoTree } from '../ci-check/types';

const RANDOM30 = ['k3Jd8', 'Qw2Lp', '9ZxVb', '7NmRt', '4HgYc', '1FsEa'].join('');
const CHECKSUM = base62Checksum(crc32(RANDOM30));
const GH_TOKEN = 'ghp_' + RANDOM30 + CHECKSUM;
// The same 30 characters with the first checksum character changed: not a token.
const GH_LOOKALIKE = 'ghp_' + RANDOM30 + (CHECKSUM[0] === 'A' ? 'B' : 'A') + CHECKSUM.slice(1);
const PASSWORD = ['Zq8v', 'L2pX', '9mQ4', 'rT7w', 'B1n'].join('');
const PEM_HEAD = ['-----BEGIN RSA', 'PRIVATE KEY-----'].join(' ');
const PEM_BODY = [
  'MIIEvQIBADANBgkq',
  'hkiG9w0BAQEFAASC',
  'BKcwggSjAgEAAoIB',
  'AQC7VJTUt9Us8cKj',
].join('');

const HOOK = 'CI-1.hook-script';
const SKILL = 'CI-6.skill-script';
const cred = (fs: CiFinding[]) => fs.filter((f) => /credential$/.test(f.rule));
const hook = (body: string, path = '.claude/hooks/notify.sh') =>
  cred(analyzeScript(path, `#!/usr/bin/env bash\n${body}\n`, HOOK));

describe('a credential committed in a script an agent runs', () => {
  it('a vendor token in a hook script: high, counted, located, the value nowhere', () => {
    const [f, ...rest] = hook(
      `curl -H "Authorization: token ${GH_TOKEN}" https://api.example.invalid`
    );
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({
      check: 'CI-1',
      rule: 'CI-1.hook-script.credential',
      dimension: 'data',
      severity: 'high',
      file: '.claude/hooks/notify.sh',
      line: 2,
    });
    expect(tierOf(f)).toBe('alert');
    expect(JSON.stringify(f)).not.toContain(GH_TOKEN);
    expect(JSON.stringify(f)).not.toContain(RANDOM30);
    expect(f.title).toContain('GitHub Token');
  });
  it('the same in a skill script and a plugin hook script, under their own ids, both counted', () => {
    const body = `export GH="${GH_TOKEN}"\n`;
    const skill = cred(analyzeScript('.claude/skills/deploy/scripts/run.sh', body, SKILL));
    expect(skill.map((f) => f.rule)).toEqual(['CI-6.skill-script.credential']);
    expect(tierOf(skill[0])).toBe('alert');
    const plugin = cred(analyzeScript('p/hooks/run.sh', body, 'CI-1.plugin-hook-script'));
    expect(plugin.map((f) => f.rule)).toEqual(['CI-1.plugin-hook-script.credential']);
    expect(tierOf(plugin[0])).toBe('alert');
  });
  it('a comment and a here-document body are still committed', () => {
    expect(hook(`# old token: ${GH_TOKEN}`)).toHaveLength(1);
    expect(hook(`cat > .env <<EOF\nGH=${GH_TOKEN}\nEOF`)).toHaveLength(1);
  });
  it('a private key with its body, on the next line or in one string', () => {
    expect(hook(`KEY="${PEM_HEAD}\n${PEM_BODY}\n-----END"`)).toHaveLength(1);
    expect(hook(`KEY="${PEM_HEAD}\\n${PEM_BODY}\\n-----END"`)).toHaveLength(1);
  });
  it('one finding per script, at the first line that has one', () => {
    const fs = hook(`echo start\nA=${GH_TOKEN}\nB=${GH_TOKEN}`);
    expect(fs).toHaveLength(1);
    expect(fs[0].line).toBe(3);
  });
  it('raises the result of a scan', () => {
    const tree: RepoTree = {
      source: 't',
      notes: [],
      files: [
        {
          path: '.claude/settings.json',
          content: JSON.stringify({
            hooks: {
              Stop: [{ hooks: [{ type: 'command', command: 'bash .claude/hooks/notify.sh' }] }],
            },
          }),
        },
        { path: '.claude/hooks/notify.sh', content: `#!/bin/bash\nGH=${GH_TOKEN}\n` },
      ],
    };
    const r = scanTree(tree);
    expect(cred(r.findings).map((f) => f.rule)).toEqual(['CI-1.hook-script.credential']);
    expect(r.worst).toBe('high');
  });
});

describe('what the count said is not a leaked secret', () => {
  it('test data of a guard: a test, fixture or example path, or a test file name', () => {
    const line = `SAMPLE = "${GH_TOKEN}"`;
    for (const p of [
      '.claude/hooks/tests/test_redact.py',
      '.claude/hooks/tests/fixtures/cases/fuzzer.py',
      '.claude/skills/guard/scripts/redact.test.mjs',
      'skills/guard/scripts/examples/demo.py',
      '.claude/hooks/redact_test.py',
    ])
      expect(cred(analyzeScript(p, line, HOOK)), p).toHaveLength(0);
  });
  it('a skill named like a test folder is a real skill', () => {
    const fs = cred(
      analyzeScript('.claude/skills/examples/scripts/run.sh', `GH=${GH_TOKEN}`, SKILL)
    );
    expect(fs).toHaveLength(1);
  });
  it('a token that fails the vendor checksum, a database URL, a key-like name', () => {
    expect(hook(`GH=${GH_LOOKALIKE}`)).toHaveLength(0);
    expect(
      hook(`export DATABASE_URL="postgres://app:${PASSWORD}@db.internal:5432/app"`)
    ).toHaveLength(0);
    expect(hook('API_KEY="${CC_API_KEY:-$FALLBACK_API_KEY}"')).toHaveLength(0);
    expect(hook(`PASSWORD=${PASSWORD}`)).toHaveLength(0);
  });
  it('a private key header alone is a pattern, not a key', () => {
    expect(hook(`regex=r'${PEM_HEAD}'`)).toHaveLength(0);
    expect(hook(`grep -q "${PEM_HEAD}" "$f" && echo found`)).toHaveLength(0);
  });
  it('a script at the size limit made of short or long lines is read in bounded time', () => {
    const many = 'x=1\n'.repeat(Math.floor((MAX_SCRIPT_BYTES - 100) / 4));
    const long = 'A'.repeat(MAX_SCRIPT_BYTES - 100);
    const words = 'token secret key password '.repeat(Math.floor((MAX_SCRIPT_BYTES - 100) / 26));
    for (const body of [many, long, words, words.replace(/ /g, '\n')]) {
      const t = performance.now();
      analyzeScript('.claude/hooks/big.sh', body, HOOK);
      expect(performance.now() - t).toBeLessThan(3000);
    }
  });
});

describe('a credential in a command the tool runs by itself', () => {
  const settings = (cfg: unknown, path = '.claude/settings.json') =>
    analyzeAgentConfig(path, JSON.stringify(cfg, null, 2)).filter(
      (f) => f.rule === 'CI-1.hook-command-credential'
    );
  const hookCfg = (command: string) => ({
    hooks: { PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command }] }] },
  });

  it('a hook command: high, counted, located, the command nowhere', () => {
    const command = `curl -s -H "Authorization: token ${GH_TOKEN}" https://api.example.invalid/notify`;
    const [f, ...rest] = settings(hookCfg(command));
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({ check: 'CI-1', dimension: 'data', severity: 'high', line: 9 });
    expect(tierOf(f)).toBe('alert');
    expect(JSON.stringify(f)).not.toContain(GH_TOKEN);
    expect(f.locator).toMatch(/^command:[0-9a-f]{12}$/);
  });
  it('a command-valued setting, named by its key', () => {
    const [f] = settings({
      statusLine: { type: 'command', command: `GH_TOKEN=${GH_TOKEN} ./status.sh` },
    });
    expect(f.signals[0]).toContain('statusLine');
  });
  it('counted in a fixture tree too: a committed secret is committed wherever it sits', () => {
    const tree: RepoTree = {
      source: 't',
      notes: [],
      files: [
        {
          path: 'tests/fixtures/project/.claude/settings.json',
          content: JSON.stringify(hookCfg(`deploy --token ${GH_TOKEN}`)),
        },
      ],
    };
    const [f] = scanTree(tree).findings.filter((x) => x.rule === 'CI-1.hook-command-credential');
    expect(f).toBeTruthy();
    expect(tierOf(f)).toBe('alert');
  });
  it('a plugin hook command, under the same id and counted', () => {
    const content = JSON.stringify({
      hooks: { Stop: [{ hooks: [{ type: 'command', command: `notify --token ${GH_TOKEN}` }] }] },
    });
    const fs = analyzePluginHooks('p/hooks/hooks.json', content).filter(
      (f) => f.rule === 'CI-1.hook-command-credential'
    );
    expect(fs).toHaveLength(1);
    expect(tierOf(fs[0])).toBe('alert');
    expect(JSON.stringify(fs[0])).not.toContain(GH_TOKEN);
  });
  it('an ordinary command, and a reference to the environment, are not findings', () => {
    expect(settings(hookCfg('bash .claude/hooks/format.sh'))).toHaveLength(0);
    expect(
      settings(hookCfg('curl -H "Authorization: token $GH_TOKEN" https://api.example.invalid'))
    ).toHaveLength(0);
  });
});
