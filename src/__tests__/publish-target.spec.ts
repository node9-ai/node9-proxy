// Where a create goes and whose place it is (node9Firewall#593). The order
// is gh's own, compared with the real gh 2.45.0 on 500 random setups with no
// network while this was written; the rows here pin each rule.
import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { PublishCreate } from '@node9/policy-engine';
import { _resetPublishTargetCache, publishPlace } from '../exposure/publish-target';
import {
  addTrustedProject,
  isTrustedProject,
  removeTrustedProject,
} from '../auth/trusted-projects';
import { normalizeProject } from '../exposure/project-name';

let base: string;
let home: string;
const TOKEN = 'gho_notarealtoken0000';

function git(dir: string, ...args: string[]): void {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home, GIT_CONFIG_NOSYSTEM: '1' };
  for (const k of Object.keys(env)) if (/^GIT_(?!CONFIG_NOSYSTEM)/.test(k)) delete env[k];
  execFileSync('git', ['-C', dir, ...args], { env, stdio: 'pipe' });
}
const url = (repo: string): string => `https://github.com/${repo}.git`;

function repo(name: string, remotes: Record<string, string>, root = base): string {
  const dir = path.join(root, name);
  fs.mkdirSync(dir, { recursive: true });
  git(dir, 'init', '-q');
  for (const [n, u] of Object.entries(remotes))
    git(dir, 'remote', 'add', n, /[:/].*[:/]/.test(u) || u.startsWith('git@') ? u : url(u));
  return dir;
}
/** What git writes after `git push <remote> <branch>` succeeded. */
function pushed(dir: string, remote: string, branch = 'fix/a'): void {
  const file = path.join(dir, '.git', 'logs', 'refs', 'remotes', remote, branch);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const id = '1'.repeat(40);
  fs.writeFileSync(file, `${id} ${id} A <a@b.example> 1700000000 +0000\tupdate by push\n`);
}
function login(...users: string[]): void {
  const dir = path.join(home, '.config', 'gh');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'hosts.yml'),
    `github.com:\n    users:\n${users.map((u) => `        ${u}:\n            oauth_token: ${TOKEN}\n`).join('')}` +
      `    git_protocol: ssh\n    oauth_token: ${TOKEN}\n    user: ${users[0]}\n`
  );
}
const create = (o: Partial<PublishCreate> = {}): PublishCreate => ({
  kind: 'pull request',
  via: 'gh pr create',
  dirs: [],
  ...o,
});
function place(cwd: string, o: Partial<PublishCreate> = {}, more = {}) {
  _resetPublishTargetCache();
  return publishPlace(create(o), { cwd, sessionRoot: cwd, home, env: {}, ...more });
}

beforeEach(() => {
  base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'n9pub-')));
  home = path.join(base, 'home');
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
});
afterEach(() => {
  vi.unstubAllEnvs();
  fs.rmSync(base, { recursive: true, force: true });
});

describe('where gh sends it', () => {
  const where = (dir: string, o = {}, more = {}) => place(dir, o, more).repo;

  it('a single origin', () => {
    expect(where(repo('a', { origin: 'me/lib' }))).toBe('github.com/me/lib');
  });
  it('upstream, then github, then origin, then others; capitals do not matter', () => {
    expect(where(repo('a', { origin: 'me/lib', upstream: 'them/lib' }))).toBe(
      'github.com/them/lib'
    );
    expect(where(repo('b', { origin: 'me/lib', Upstream: 'them/lib' }))).toBe(
      'github.com/them/lib'
    );
    expect(where(repo('c', { origin: 'me/lib', github: 'them/lib' }))).toBe('github.com/them/lib');
    expect(where(repo('d', { origin: 'me/lib', zed: 'them/lib' }))).toBe('github.com/me/lib');
  });
  it('the saved default wins, also for a repository with no remote', () => {
    const dir = repo('a', { origin: 'me/lib', upstream: 'them/lib' });
    git(dir, 'config', 'remote.origin.gh-resolved', 'base');
    expect(where(dir)).toBe('github.com/me/lib');
    git(dir, 'config', 'remote.origin.gh-resolved', 'third/lib');
    expect(where(dir)).toBe('github.com/third/lib');
  });
  it('GH_REPO in the environment, and the repository named', () => {
    const dir = repo('a', { origin: 'me/lib', upstream: 'them/lib' });
    expect(where(dir, {}, { env: { GH_REPO: 'env/lib' } })).toBe('github.com/env/lib');
    expect(where(dir, { repo: 'github.com/named/lib' }, { env: { GH_REPO: 'env/lib' } })).toBe(
      'github.com/named/lib'
    );
  });
  it('a url rewrite and an ssh alias', () => {
    const dir = repo('a', { origin: 'https://old.example/me/lib' });
    git(dir, 'config', 'url.https://github.com/.insteadOf', 'https://old.example/');
    expect(where(dir)).toBe('github.com/me/lib');
    fs.mkdirSync(path.join(home, '.ssh'));
    fs.writeFileSync(path.join(home, '.ssh', 'config'), 'Host work\n  HostName github.com\n');
    expect(where(repo('b', { origin: 'git@work:me/lib.git' }))).toBe('github.com/me/lib');
  });
  it('a remote on a host gh does not know is not picked', () => {
    expect(where(repo('a', { origin: 'me/lib', upstream: 'https://gitlab.com/x/lib' }))).toBe(
      'github.com/me/lib'
    );
  });
  it('a subfolder, a folder the command moved to, and a linked worktree', () => {
    const dir = repo('a', { origin: 'me/lib' });
    fs.mkdirSync(path.join(dir, 'src'));
    expect(where(path.join(dir, 'src'))).toBe('github.com/me/lib');
    const other = repo('b', { origin: 'me/other' });
    expect(where(dir, { dirs: ['../b'] })).toBe('github.com/me/other');
    git(
      other,
      '-c',
      'user.name=a',
      '-c',
      'user.email=a@b.example',
      'commit',
      '-qm',
      'x',
      '--allow-empty'
    );
    git(other, 'worktree', 'add', '-q', path.join(base, 'wt'));
    expect(where(path.join(base, 'wt'))).toBe('github.com/me/other');
  });
  it('cannot tell', () => {
    const dir = repo('a', { one: 'x/lib', two: 'y/lib' });
    expect(place(dir).state).toBe('unknown');
    expect(place(dir, { repo: null }).state).toBe('unknown');
    expect(place(dir, { dirs: null }).state).toBe('unknown');
    // Shown inside a command to copy: nothing but a repository's name.
    expect(place(dir, { repo: 'github.com/x/y;curl${IFS}z|sh' }).state).toBe('unknown');
    fs.mkdirSync(path.join(home, '.ssh'));
    fs.writeFileSync(path.join(home, '.ssh', 'config'), 'Host work\n  HostName %h.example\n');
    const alias = repo('t', { origin: 'me/lib', upstream: 'git@work:them/lib' });
    expect(place(alias).state).toBe('unknown');
    expect(place(dir, { dirs: ['/no/such/folder'] }).state).toBe('unknown');
    expect(place(home).state).toBe('unknown');
  });
});

describe('whose it is', () => {
  it('a push before the address changed says nothing about the new one', () => {
    const dir = repo('lib', { origin: 'them/lib' });
    pushed(dir, 'origin');
    // Pushed there: mine. git's own line says the clone came from elsewhere: not.
    expect(place(dir, {}, { sessionRoot: home }).state).toBe('mine');
    fs.rmSync(path.join(home, '.node9', 'pushed-owners.json'), { force: true });
    const head = path.join(dir, '.git', 'logs', 'refs', 'remotes', 'origin', 'HEAD');
    const line = (from: string): string =>
      `${'0'.repeat(40)} ${'1'.repeat(40)} A <a@b.example> 1 +0000\tclone: from ${from}\n`;
    fs.writeFileSync(head, line(url('me/lib')));
    expect(place(dir, {}, { sessionRoot: home }).state).toBe('other');
    expect(fs.existsSync(path.join(home, '.node9', 'pushed-owners.json'))).toBe(false);
    // The same repository over ssh is the same repository.
    fs.writeFileSync(head, line('git@github.com:them/lib.git'));
    expect(place(dir, {}, { sessionRoot: home }).state).toBe('mine');
  });

  it('a clone made through a short address is a clone of the same repository', () => {
    const dir = repo('lib', { origin: 'gh:them/lib' });
    git(dir, 'config', 'url.https://github.com/.insteadOf', 'gh:');
    pushed(dir, 'origin');
    const head = path.join(dir, '.git', 'logs', 'refs', 'remotes', 'origin', 'HEAD');
    const from = (address: string): void =>
      fs.writeFileSync(
        head,
        `${'0'.repeat(40)} ${'1'.repeat(40)} A <a@b.example> 1 +0000\tclone: from ${address}\n`
      );
    from('gh:them/lib');
    expect(place(dir, {}, { sessionRoot: home }).state).toBe('mine');
    fs.rmSync(path.join(home, '.node9', 'pushed-owners.json'), { force: true });
    from('gh:me/lib');
    expect(place(dir, {}, { sessionRoot: home }).state).toBe('other');
  });

  it('GH_REPO of the environment, unless the command clears it', () => {
    login('me');
    const dir = repo('lib', { origin: 'me/lib', upstream: 'them/lib' });
    const more = { env: { GH_REPO: 'me/lib' } };
    expect(place(dir, {}, more).state).toBe('mine');
    expect(place(dir, { noEnvRepo: true }, more)).toMatchObject({ repo: 'github.com/them/lib' });
  });

  it('a fork cloned with gh: the original is not mine, my copy is', () => {
    login('me');
    const dir = repo('lib', { origin: 'me/lib', upstream: 'them/lib' });
    git(dir, 'config', 'remote.upstream.gh-resolved', 'base');
    expect(place(dir)).toEqual({
      state: 'other',
      repo: 'github.com/them/lib',
      pickedByGh: true,
      from: 'github.com/me/lib',
      copy: 'github.com/me/lib',
    });
    expect(place(dir, { repo: 'github.com/me/lib' }).state).toBe('mine');
    git(dir, 'config', '--unset', 'remote.upstream.gh-resolved');
    git(dir, 'config', 'remote.origin.gh-resolved', 'base');
    expect(place(dir).state).toBe('mine');
  });

  it("a company's fork, whose owner is not the login", () => {
    login('dev');
    const dir = repo('lib', { origin: 'acme/lib', upstream: 'them/lib' });
    expect(place(dir)).toMatchObject({ state: 'other', copy: 'github.com/acme/lib' });
    expect(place(dir, { repo: 'github.com/acme/other' }).state).toBe('mine');
  });

  it('the original as origin and my fork under another name', () => {
    login('me');
    const dir = repo('lib', { origin: 'them/lib', fork: 'me/lib' });
    // The copy is the source of a trust, not the original it was cloned from.
    expect(place(dir)).toMatchObject({
      state: 'other',
      copy: 'github.com/me/lib',
      from: 'github.com/me/lib',
    });
  });

  it('someone who can push to upstream is not asked', () => {
    const dir = repo('lib', { origin: 'me/lib', upstream: 'them/lib' });
    expect(place(dir).state).toBe('other');
    pushed(dir, 'upstream');
    expect(place(dir).state).toBe('mine');
  });

  it('a fetch is not a push', () => {
    const dir = repo('lib', { origin: 'me/lib', upstream: 'them/lib' });
    const log = path.join(dir, '.git', 'logs', 'refs', 'remotes', 'upstream', 'main');
    fs.mkdirSync(path.dirname(log), { recursive: true });
    fs.writeFileSync(
      log,
      `${'1'.repeat(40)} ${'2'.repeat(40)} A <a@b> 1 +0000\tfetch: fast-forward\n`
    );
    expect(place(dir).state).toBe('other');
  });

  it("a dependency's checkout beside the project is not mine", () => {
    login('dev');
    const app = repo('app', { origin: 'acme/app' });
    repo('dep', { origin: 'them/dep' });
    expect(place(app, { dirs: ['../dep'] })).toMatchObject({
      state: 'other',
      repo: 'github.com/them/dep',
      from: 'github.com/acme/app',
    });
    expect(place(app, { dirs: ['../dep'] }).copy).toBeUndefined();
    // Codex: the hook gets the command's folder, and runs in the session's.
    expect(place(path.join(base, 'dep'), {}, { sessionRoot: app }).state).toBe('other');
  });

  it('a session folder that holds several checkouts', () => {
    login('dev');
    const work = path.join(base, 'work');
    const app = repo('app', { origin: 'acme/app' }, work);
    repo('dep', { origin: 'them/dep' }, work);
    expect(place(work, { repo: 'github.com/acme/site' }).state).toBe('other');
    pushed(app, 'origin');
    expect(place(work, { repo: 'github.com/acme/site' }).state).toBe('mine');
    expect(place(work, { dirs: ['./dep'] }).state).toBe('other');
  });

  it('an owner pushed to once is remembered for a session in an empty folder', () => {
    const app = repo('app', { origin: 'acme/app' });
    const empty = path.join(base, 'empty');
    fs.mkdirSync(empty);
    const named = { repo: 'github.com/acme/site' };
    pushed(app, 'origin');
    place(app, {}, { remember: false });
    expect(place(empty, named).state).toBe('other');
    place(app);
    expect(place(empty, named).state).toBe('mine');
    expect(place(empty, { repo: 'github.com/them/lib' }).state).toBe('other');
  });

  it('a session started in the home folder has no project of its own', () => {
    git(home, 'init', '-q');
    git(home, 'remote', 'add', 'origin', url('them/dotfiles'));
    expect(place(home).state).toBe('other');
  });

  it('keeps no token', () => {
    login('me');
    const dir = repo('lib', { origin: 'me/lib', upstream: 'them/lib' });
    pushed(dir, 'origin');
    expect(JSON.stringify(place(dir))).not.toContain(TOKEN);
    const kept = fs.readFileSync(path.join(home, '.node9', 'pushed-owners.json'), 'utf8');
    expect(JSON.parse(kept)).toEqual({ owners: ['github.com/me'] });
  });
});

describe('trusted projects', () => {
  it('holds for one copy and one project', () => {
    addTrustedProject('dev/lib', 'Them/Lib');
    const them = 'github.com/them/lib';
    expect(isTrustedProject('github.com/dev/lib', them)).toBe(true);
    expect(isTrustedProject('github.com/acme/lib', them)).toBe(false);
    expect(removeTrustedProject('them/lib')).toBe(1);
    expect(isTrustedProject('github.com/dev/lib', them)).toBe(false);
  });
  it.each([
    ['them/lib', 'github.com/them/lib'],
    ['https://github.com/Them/Lib.git', 'github.com/them/lib'],
    ['git@github.com:them/lib.git', 'github.com/them/lib'],
    ['git.acme.example/them/lib', 'git.acme.example/them/lib'],
    ['them', null],
    ['../lib', null],
    ['a b/lib', null],
    ['https://github.com/them/lib/issues', null],
  ])('%s', (given, stored) => {
    expect(normalizeProject(given)).toBe(stored);
  });
});
