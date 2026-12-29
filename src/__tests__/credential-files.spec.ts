// fw#408: blast and posture read ONE list of credential files, the gate covers
// every credential entry of it, and posture's advice matches the shield state
// and the mode.
import { describe, it, expect, beforeEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  awsCredentialsHoldSecret,
  dockerConfigHoldsSecret,
  gcloudAdcHoldsSecret,
  gcloudStoreHoldsSecret,
  homeCredentialFiles,
  netrcHoldsSecret,
  npmrcHoldsSecret,
  reachableCredentialFiles,
} from '../credential-files';
import { BUILTIN_SHIELDS } from '@node9/policy-engine';
import { runBlast } from '../cli/commands/blast';
import { plantKind } from '../canary/plant';
import { deriveHeadline } from '../posture/headline';
import { scanFilePath } from '../dlp';
import { checkSecrets } from '../posture/secrets';
import { annotateCoverage } from '../posture/enforcement';
import { _resetConfigCache } from '../config';
import type { CheckContext } from '../posture/types';

const home = () => os.homedir();

function plant(rel: string[], content = 'placeholder'): string {
  const p = path.join(home(), ...rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, content);
  return p;
}

// File contents in the shape each tool writes, with values that are plainly
// not real. Docker Desktop's own default keeps the login in the OS keychain.
const DOCKER_DESKTOP_DEFAULT = JSON.stringify({ auths: {}, credsStore: 'desktop' }, null, 2);
const DOCKER_WITH_LOGIN = JSON.stringify({
  auths: { 'registry.example.test': { auth: 'Zml4dHVyZTpmaXh0dXJl' } },
});
const GCLOUD_ADC_USER = JSON.stringify({ type: 'authorized_user', refresh_token: 'fixture-value' });
const GCLOUD_STORE = 'SQLite format 3\u0000...{"refresh_token": "fixture-value"}';
const NPMRC_WITH_TOKEN = '//registry.example.test/:_authToken=fixture-token-value\n';
const NETRC_WITH_LOGIN = 'machine example.test login someone password fixture-value\n';
const AWS_WITH_KEY = '[default]\naws_access_key_id = FIXTUREID\naws_secret_access_key = fixture\n';

function writeConfig(v2: Record<string, unknown>): void {
  fs.mkdirSync(path.join(home(), '.node9'), { recursive: true });
  fs.writeFileSync(
    path.join(home(), '.node9', 'config.json'),
    JSON.stringify({ version: '2', ...v2 })
  );
  _resetConfigCache();
}

beforeEach(() => {
  for (const d of ['.ssh', '.aws', '.config', '.docker', '.node9'])
    fs.rmSync(path.join(home(), d), { recursive: true, force: true });
  for (const f of ['.netrc', '.npmrc']) fs.rmSync(path.join(home(), f), { force: true });
});

describe('one list of credential files', () => {
  it('holds both gcloud files and the token files blast already named', () => {
    const labels = homeCredentialFiles('/h').map((c) => c.label);
    expect(labels).toEqual(
      expect.arrayContaining([
        '~/.config/gcloud/credentials.db',
        '~/.config/gcloud/application_default_credentials.json',
        '~/.npmrc',
        '~/.netrc',
        '~/.docker/config.json',
        '~/.ssh/id_dsa',
      ])
    );
    const root = path.join('/h') + path.sep;
    for (const c of homeCredentialFiles('/h')) expect(c.full.startsWith(root)).toBe(true);
  });

  it('the DLP gate recognises a read of every credential entry', () => {
    const uncovered = homeCredentialFiles(home())
      .filter((c) => c.kind === 'credential')
      .filter((c) => scanFilePath(c.full) === null)
      .map((c) => c.label);
    expect(uncovered).toEqual([]);
  });

  it('posture reports the files blast reports (both gcloud files, .npmrc)', () => {
    plant(['.config', 'gcloud', 'credentials.db'], GCLOUD_STORE);
    plant(['.config', 'gcloud', 'application_default_credentials.json'], GCLOUD_ADC_USER);
    plant(['.npmrc'], NPMRC_WITH_TOKEN);
    plant(['.aws', 'config']);
    const ctx = { home: home(), cwd: home() } as CheckContext;
    const row = checkSecrets(ctx).find((f) => f.title.includes('credential file'));
    expect(row?.detail).toEqual(
      expect.arrayContaining([
        path.join('~', '.config', 'gcloud', 'credentials.db'),
        path.join('~', '.config', 'gcloud', 'application_default_credentials.json'),
        path.join('~', '.npmrc'),
      ])
    );
    // Account configuration is not key material.
    expect(row?.detail).not.toContain(path.join('~', '.aws', 'config'));
  });
});

describe('posture advice follows the state', () => {
  const ctx = () => ({ home: home(), cwd: home() }) as CheckContext;

  it('standard mode with no agent wired: the advice is not about the mode', async () => {
    plant(['.ssh', 'id_rsa']);
    writeConfig({ mode: 'standard' });
    const findings = checkSecrets(ctx());
    await annotateCoverage(findings, ctx());
    const row = findings.find((f) => f.title.includes('credential file'));
    expect(row?.fix).not.toContain('set mode to');
  });

  it('audit mode: the files are recognised, the advice is the mode, not the shield', async () => {
    plant(['.ssh', 'id_rsa']);
    writeConfig({ mode: 'audit' });
    const findings = checkSecrets(ctx());
    await annotateCoverage(findings, ctx());
    const row = findings.find((f) => f.title.includes('credential file'));
    expect(row?.coverage?.state).toBe('open');
    expect(row?.fix).not.toContain('shield enable project-jail');
    expect(row?.fix).toContain('audit mode');
    expect(row?.fix).toContain('standard');
    // The fix string ships to the dashboard: never a path in it.
    expect(row?.fix).not.toContain('.ssh');
  });

  it('a config that still says observe gets the same audit wording (fw#421)', async () => {
    plant(['.ssh', 'id_rsa']);
    writeConfig({ mode: 'observe' });
    const findings = checkSecrets(ctx());
    await annotateCoverage(findings, ctx());
    const row = findings.find((f) => f.title.includes('credential file'));
    expect(row?.fix).toContain('audit mode');
    expect(row?.fix).not.toContain('observe');
  });
});

describe('a credential file is reported for what it holds', () => {
  it.each([
    ['aws: a secret key line', awsCredentialsHoldSecret, AWS_WITH_KEY, true],
    [
      'aws: a session token line',
      awsCredentialsHoldSecret,
      '[p]\n  aws_session_token=fixture\n',
      true,
    ],
    [
      'aws: a profile that runs a helper',
      awsCredentialsHoldSecret,
      '[p]\ncredential_process = /usr/bin/helper\n',
      false,
    ],
    ['gcloud store: a stored login', gcloudStoreHoldsSecret, GCLOUD_STORE, true],
    [
      'gcloud store: an empty store',
      gcloudStoreHoldsSecret,
      'SQLite format 3\u0000 CREATE TABLE',
      false,
    ],
    ['gcloud default login: a user login', gcloudAdcHoldsSecret, GCLOUD_ADC_USER, true],
    [
      'gcloud default login: a service account key',
      gcloudAdcHoldsSecret,
      JSON.stringify({ type: 'service_' + 'account', private_key: 'fixture' }),
      true,
    ],
    [
      'gcloud default login: workload identity',
      gcloudAdcHoldsSecret,
      '{"type":"external_account","credential_source":{"file":"/var/run/token"}}',
      false,
    ],
    ['docker: the Docker Desktop default', dockerConfigHoldsSecret, DOCKER_DESKTOP_DEFAULT, false],
    [
      'docker: a registry entry a helper fills',
      dockerConfigHoldsSecret,
      '{"auths":{"https://index.docker.io/v1/":{}},"credsStore":"osxkeychain"}',
      false,
    ],
    ['docker: a stored login', dockerConfigHoldsSecret, DOCKER_WITH_LOGIN, true],
    [
      'docker: an identity token',
      dockerConfigHoldsSecret,
      '{"auths":{"r.example.test":{"identitytoken":"fixture"}}}',
      true,
    ],
    ['docker: not JSON', dockerConfigHoldsSecret, '{"auths": ', true],
    ['netrc: a password', netrcHoldsSecret, NETRC_WITH_LOGIN, true],
    [
      'netrc: a password on its own line',
      netrcHoldsSecret,
      'machine example.test\n  login someone\n  password\n  fixture-value\n',
      true,
    ],
    [
      'netrc: a machine with no password',
      netrcHoldsSecret,
      'machine example.test login someone\n',
      false,
    ],
    ['npmrc: a token', npmrcHoldsSecret, NPMRC_WITH_TOKEN, true],
    ['npmrc: a legacy _auth value', npmrcHoldsSecret, '_auth = Zml4dHVyZQ==\n', true],
    [
      'npmrc: a token read from the environment',
      npmrcHoldsSecret,
      '//registry.example.test/:_authToken=${NPM_TOKEN}\n',
      false,
    ],
    [
      'npmrc: a registry and nothing else',
      npmrcHoldsSecret,
      'registry=https://r.example.test/\n',
      false,
    ],
    [
      'npmrc: a commented token',
      npmrcHoldsSecret,
      '# //r.example.test/:_authToken=fixture\n',
      false,
    ],
  ] as Array<[string, (t: string) => boolean, string, boolean]>)(
    '%s',
    (_name, check, text, expected) => {
      expect(check(text)).toBe(expected);
    }
  );

  const labels = () => reachableCredentialFiles(home()).map((c) => c.label);

  it('lists nothing for files that hold no secret', () => {
    plant(['.docker', 'config.json'], DOCKER_DESKTOP_DEFAULT);
    plant(['.npmrc'], 'registry=https://r.example.test/\n');
    plant(['.netrc'], 'machine example.test login someone\n');
    plant(['.aws', 'credentials'], '[p]\ncredential_process = /usr/bin/helper\n');
    expect(labels()).toEqual([]);
  });

  it('lists each file that holds one, and a key file by being there', () => {
    plant(['.docker', 'config.json'], DOCKER_WITH_LOGIN);
    plant(['.npmrc'], NPMRC_WITH_TOKEN);
    plant(['.netrc'], NETRC_WITH_LOGIN);
    plant(['.aws', 'credentials'], AWS_WITH_KEY);
    plant(['.ssh', 'id_ed25519']);
    expect(labels()).toEqual([
      '~/.ssh/id_ed25519',
      '~/.aws/credentials',
      '~/.docker/config.json',
      '~/.netrc',
      '~/.npmrc',
    ]);
  });

  it('lists a file too large to read whole: unknown is shown, not hidden', () => {
    plant(['.npmrc'], 'registry=https://r.example.test/\n' + '#'.repeat(1024 * 1024 + 10));
    expect(labels()).toEqual(['~/.npmrc']);
  });

  it('does not list a directory that has a credential file name', () => {
    fs.mkdirSync(path.join(home(), '.npmrc'), { recursive: true });
    fs.mkdirSync(path.join(home(), '.ssh', 'id_rsa'), { recursive: true });
    try {
      expect(labels()).toEqual([]);
    } finally {
      fs.rmSync(path.join(home(), '.npmrc'), { recursive: true, force: true });
    }
  });
});

describe('posture and blast agree on the Docker Desktop default', () => {
  const ctx = () => ({ home: home(), cwd: home(), env: {} }) as CheckContext;
  const credRow = () => checkSecrets(ctx()).find((f) => f.title.includes('credential file'));

  it('no credential finding, and no "can read the credentials" headline from it', () => {
    plant(['.docker', 'config.json'], DOCKER_DESKTOP_DEFAULT);
    const findings = checkSecrets(ctx());
    expect(findings.filter((f) => f.category === 'Secrets')).toEqual([]);
    // The headline's secrets story needs a Secrets finding; with egress open
    // and nothing else it must not say the agent can read credentials.
    const egress = { category: 'Egress', severity: 'high', title: 'Egress is open', detail: [] };
    const headline = deriveHeadline([...findings, egress as never]);
    expect(headline?.risk).not.toContain('read the credentials');
    expect(runBlast().reachable.map((r) => r.label)).not.toContain('~/.docker/config.json');
  });

  it('a stored registry login is reported by both, in its own words', () => {
    plant(['.docker', 'config.json'], DOCKER_WITH_LOGIN);
    const row = credRow();
    expect(row?.title).toBe('1 credential file readable by the agent');
    expect(row?.what).toBe('Your Docker registry login can be read by programs you run.');
    expect(row?.why).toBe('The file sits unlocked in your home folder.');
    expect(row?.who).toBe('An unsandboxed agent could read it and act with your access.');
    expect(row?.what).not.toContain('SSH');
    const blast = runBlast().reachable.find((r) => r.label === '~/.docker/config.json');
    expect(blast).toMatchObject({ description: 'Docker registry auth tokens', jail: 'review' });
  });

  it('names every kind found, once', () => {
    plant(['.ssh', 'id_rsa']);
    plant(['.ssh', 'id_ed25519']);
    plant(['.aws', 'credentials'], AWS_WITH_KEY);
    plant(['.npmrc'], NPMRC_WITH_TOKEN);
    const row = credRow();
    expect(row?.what).toBe(
      'Your SSH keys, AWS access keys and npm token can be read by programs you run.'
    );
    expect(row?.why).toBe('The files sit unlocked in your home folder.');
    expect(row?.who).toBe('An unsandboxed agent could read them and act with your access.');
  });
});

// The key node9 plants as a decoy has a real key's header, so it is found by
// content too. It opens nothing: neither report may call it the user's key.
describe('a decoy node9 planted is not an exposed credential', () => {
  const labels = () => runBlast().reachable.map((r) => r.label);

  beforeEach(() => {
    fs.rmSync(path.join(home(), '.env.bak'), { force: true });
  });

  it('planting the SSH and AWS decoys adds nothing to blast and costs no points', () => {
    const before = runBlast();
    expect(plantKind('ssh-key', home()).action).toBe('created');
    expect(plantKind('aws-profile', home()).action).toBe('created');
    const after = runBlast();
    expect(after.reachable).toEqual(before.reachable);
    expect(after.score).toBe(before.score);
  });

  it('a real key beside the decoy is still listed', () => {
    plantKind('ssh-key', home());
    plant(['.ssh', 'id_work'], '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----\nplaceholder\n');
    expect(labels()).toEqual(['~/.ssh/id_work']);
  });

  it('the same file name with no decoy on record is listed', () => {
    plant(['.ssh', 'id_rsa_backup'], '-----BEGIN ' + 'RSA PRIVATE KEY-----\nplaceholder\n');
    expect(labels()).toEqual(['~/.ssh/id_rsa_backup']);
  });

  it('a decoy file that now holds something else is listed by blast and posture', () => {
    const aws = plantKind('aws-profile', home()).path as string;
    fs.writeFileSync(aws, AWS_WITH_KEY); // what `aws configure` does
    expect(labels()).toEqual(['~/.aws/credentials']);
    const ctx = { home: home(), cwd: home(), env: {} } as CheckContext;
    const row = checkSecrets(ctx).find((f) => f.title.includes('credential file readable'));
    expect(row?.title).toBe('1 credential file readable by the agent');
  });

  it('a registry that cannot be read hides nothing and breaks nothing', () => {
    plantKind('ssh-key', home());
    fs.writeFileSync(path.join(home(), '.node9', 'canaries.json'), '{ not json');
    expect(labels()).toEqual(['~/.ssh/id_rsa_backup']);
  });
});

// A key is found by what the file says, not by its name: on a real machine
// five of seven private keys had a name outside the standard four.
describe('SSH private keys with any name', () => {
  const HEADER = (kind: string) => '-----BEGIN ' + kind + 'PRIVATE KEY-----\nplaceholder\n';

  beforeEach(() => {
    fs.rmSync(path.join(home(), '.ssh'), { recursive: true, force: true });
    plant(['.ssh', 'id_work'], HEADER('OPENSSH '));
    plant(['.ssh', 'google_compute_engine'], HEADER('RSA '));
    plant(['.ssh', 'id_work.pub'], 'ssh-ed25519 AAAA placeholder');
    plant(['.ssh', 'known_hosts'], 'example.test ssh-ed25519 AAAA placeholder');
    plant(['.ssh', 'config'], 'Host example.test\n  IdentityFile ~/.ssh/id_work\n');
    plant(['.ssh', 'notes.txt'], 'the word PRIVATE KEY in a sentence is not a key');
  });

  const sshLabels = () =>
    reachableCredentialFiles(home())
      .map((c) => c.label)
      .filter((l) => l.startsWith('~/.ssh/'));

  it('lists the key files and nothing else in the folder', () => {
    expect(sshLabels().sort()).toEqual(['~/.ssh/google_compute_engine', '~/.ssh/id_work']);
  });

  it('a standard name is listed once, beside the others', () => {
    plant(['.ssh', 'id_ed25519'], HEADER('OPENSSH '));
    expect(sshLabels().sort()).toEqual([
      '~/.ssh/google_compute_engine',
      '~/.ssh/id_ed25519',
      '~/.ssh/id_work',
    ]);
  });

  it('posture names them in the credential row', () => {
    const row = checkSecrets({ home: home(), cwd: home(), env: {} } as CheckContext).find((f) =>
      f.title.includes('credential file')
    );
    expect(row?.title).toBe('2 credential files readable by the agent');
    expect(row?.what).toBe('Your SSH keys can be read by programs you run.');
    expect(row?.detail).toEqual(expect.arrayContaining([path.join('~', '.ssh', 'id_work')]));
  });

  it('the gate and the project-jail shield cover them like the standard names', () => {
    const rules = BUILTIN_SHIELDS['project-jail'].smartRules.filter((r) => r.tool === '*');
    for (const c of reachableCredentialFiles(home())) {
      expect(scanFilePath(c.full), c.label).not.toBeNull();
      const posix = '/home/u/' + c.label.slice(2);
      const hit = rules.filter((r) =>
        (r.conditions ?? []).every(
          (cond) =>
            cond.op === 'matches' && new RegExp(String(cond.value), cond.flags ?? '').test(posix)
        )
      );
      expect(
        hit.map((r) => r.verdict),
        c.label
      ).toEqual([c.jail]);
    }
  });

  it('no ~/.ssh folder: nothing, and no throw', () => {
    fs.rmSync(path.join(home(), '.ssh'), { recursive: true, force: true });
    expect(sshLabels()).toEqual([]);
  });
});

describe('the fix line says what project-jail does for the files found', () => {
  const ctx = () => ({ home: home(), cwd: home(), env: {} }) as CheckContext;
  const fix = () => checkSecrets(ctx()).find((f) => f.title.includes('credential file'))?.fix;

  it('each entry of the list carries the verdict of the shield rule that matches it', () => {
    const rules = BUILTIN_SHIELDS['project-jail'].smartRules.filter((r) => r.tool === '*');
    expect(rules.length).toBeGreaterThan(0);
    for (const c of homeCredentialFiles('/home/u')) {
      const posix = '/home/u/' + c.label.slice(2);
      const hit = rules.filter((r) =>
        (r.conditions ?? []).every(
          (cond) =>
            cond.op === 'matches' && new RegExp(String(cond.value), cond.flags ?? '').test(posix)
        )
      );
      expect(
        hit.map((r) => r.verdict),
        c.label
      ).toEqual([c.jail]);
    }
  });

  it('key files: the shield blocks', () => {
    plant(['.ssh', 'id_rsa']);
    expect(fix()).toBe(
      'Fix it now: run `node9 shield enable project-jail` (blocks agent reads of this file).'
    );
  });

  it('token files: the shield asks, and the line does not say it blocks', () => {
    plant(['.docker', 'config.json'], DOCKER_WITH_LOGIN);
    plant(['.npmrc'], NPMRC_WITH_TOKEN);
    expect(fix()).toBe(
      'Fix it now: run `node9 shield enable project-jail` ' +
        '(the agent then needs your approval to read these files).'
    );
    expect(fix()).not.toContain('blocks');
  });

  it('both kinds: which are blocked is named from the files found', () => {
    plant(['.ssh', 'id_rsa']);
    plant(['.docker', 'config.json'], DOCKER_WITH_LOGIN);
    expect(fix()).toBe(
      'Fix it now: run `node9 shield enable project-jail` ' +
        '(blocks agent reads of SSH keys, and the agent then needs your approval ' +
        'to read the other file).'
    );
    // The fix ships to the dashboard: no path in it.
    expect(fix()).not.toContain('.ssh');
    expect(fix()).not.toContain('.docker');
  });
});
