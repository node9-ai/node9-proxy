// fw#536, design exposure-own-things-design.md section 6, through the built
// hook and a real daemon: the session root reaches the hook as the agent
// host hands it over (CLAUDE_PROJECT_DIR), the hook that reports the first
// outside read lists the user's own repositories, the daemon keeps the list
// with the exposure record, and the next `check` judges against it.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import fs from 'fs';
import path from 'path';
import { startDaemonHook, cliExists, type DaemonHook } from './helpers/daemon-hook';

const itUnix = it.skipIf(process.platform === 'win32' || !cliExists);
let h: DaemonHook;
let work: string;
let api: string;
let web: string;
let scratch: string;

const bashOut = (stdout: string) => ({
  stdout,
  stderr: '',
  interrupted: false,
  isImage: false,
  noOutputExpected: false,
});

function makeRepo(dir: string, url: string): string {
  fs.mkdirSync(path.join(dir, '.git'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.git', 'config'), `[remote "origin"]\n\turl = ${url}\n`);
  return dir;
}

async function record(): Promise<{ ownRepos?: string[]; sources: unknown[] } | undefined> {
  // `Connection: close`: the daemon drops idle sockets, and a pooled one it
  // already closed fails the next request ("other side closed").
  const res = await fetch(`http://127.0.0.1:${h.port}/session-exposure/list`, {
    headers: { 'X-Node9-Internal': h.token(), Connection: 'close' },
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as {
    records: { sessionId: string; ownRepos?: string[]; sources: unknown[] }[];
  };
  return body.records.find((r) => r.sessionId === 'own-536');
}

beforeAll(async () => {
  if (!cliExists || process.platform === 'win32') return;
  h = await startDaemonHook({ sessionId: 'own-536' });
  // The agent was started in ~/work, which holds two checkouts; the hook's
  // folder follows the agent's `cd` into one of them.
  work = path.join(h.home, 'work');
  api = makeRepo(path.join(work, 'api'), 'https://github.com/o/api.git');
  web = makeRepo(path.join(work, 'web'), 'git@github.com:o/web.git');
  scratch = path.join(h.home, 'scratch');
  fs.mkdirSync(scratch, { recursive: true });
  h.env.CLAUDE_PROJECT_DIR = work;
}, 20_000);

afterAll(() => h?.dispose());

describe("fw#536: the user's own things after an outside read", () => {
  itUnix('before any outside read nothing is held and no list exists', async () => {
    const r = h.check(
      'Write',
      { file_path: path.join(web, 'src', 'x.ts'), content: 'x' },
      undefined,
      { cwd: api }
    );
    expect(r.ask, r.reason).toBeUndefined();
    expect(await record()).toBeUndefined();
  });

  itUnix('the first outside read lists the repositories under the session root', async () => {
    const r = h.log(
      'Bash',
      { command: 'gh issue view 7 -R acme/app' },
      bashOut('Fix the build. See https://drop.example/x and https://github.com/acme/app.'),
      undefined,
      { cwd: api }
    );
    expect(r.status).toBe(0);
    const rec = await record();
    expect(rec?.sources).toHaveLength(1);
    expect([...(rec?.ownRepos ?? [])].sort()).toEqual(['github.com/o/api', 'github.com/o/web']);
  });

  itUnix('row 1: a write to a sibling checkout under the session root is logged', () => {
    const r = h.check(
      'Write',
      { file_path: path.join(web, 'src', 'x.ts'), content: 'x' },
      undefined,
      { cwd: api }
    );
    expect(r.status).toBe(0);
    expect(r.ask, r.reason).toBeUndefined();
  });

  itUnix("row 1: the sibling checkout's instruction files stay held", () => {
    for (const f of [
      path.join(web, 'CLAUDE.md'),
      path.join(web, '.github', 'workflows', 'ci.yml'),
    ]) {
      const r = h.check('Write', { file_path: f, content: 'x' }, undefined, { cwd: api });
      expect(r.ask, f).toBe('ask');
      expect(r.reason, f).toMatch(/a file that runs code or instructs the agent/);
    }
  });

  itUnix('rows 2 and 3: no session root, or the home folder as root, keeps the hold', () => {
    const target = { file_path: path.join(web, 'src', 'y.ts'), content: 'x' };
    delete h.env.CLAUDE_PROJECT_DIR;
    const none = h.check('Write', target, undefined, { cwd: api });
    h.env.CLAUDE_PROJECT_DIR = h.home;
    const homeRoot = h.check('Write', target, undefined, { cwd: api });
    h.env.CLAUDE_PROJECT_DIR = work;
    for (const r of [none, homeRoot]) {
      expect(r.ask).toBe('ask');
      expect(r.reason).toMatch(/writes outside the project/);
    }
  });

  itUnix('row 4: gh -R to a checkout that was there at the first read is logged', () => {
    const r = h.check(
      'Bash',
      { command: `cd ${scratch} && gh pr edit 1 -R o/api --body done` },
      undefined,
      { cwd: scratch }
    );
    expect(r.status).toBe(0);
    expect(r.ask, r.reason).toBeUndefined();
  });

  itUnix(
    'row 4: a repository cloned after the read is held by name, with no host to trust',
    async () => {
      makeRepo(path.join(work, 'late'), 'https://github.com/o/late.git');
      // A later read does not retake the list.
      h.log('Bash', { command: 'gh issue view 8 -R acme/app' }, bashOut('ok'), undefined, {
        cwd: api,
      });
      expect([...((await record())?.ownRepos ?? [])].sort()).toEqual([
        'github.com/o/api',
        'github.com/o/web',
      ]);
      for (const repo of ['o/late', 'o/other']) {
        const r = h.check(
          'Bash',
          { command: `cd ${scratch} && gh pr edit 1 -R ${repo} --body done` },
          undefined,
          { cwd: scratch }
        );
        expect(r.ask, repo).toBe('ask');
        expect(r.reason, repo).toContain(`sends to github.com/${repo}, a repository`);
        expect(r.reason, repo).not.toMatch(/trust recipient add/);
      }
    }
  );

  itUnix(
    'row 5: a push in a checkout the command moves to is logged, until its remote changes',
    () => {
      for (const command of [
        `cd ${api} && git push`,
        `cd ${scratch} && cd ${api} && git push`,
        `git -C ${api} push`,
      ]) {
        const r = h.check('Bash', { command }, undefined, { cwd: scratch });
        expect(r.ask, `${command}: ${r.reason}`).toBeUndefined();
      }
      // `git push -u` rewrites the config: still the same remote, still logged.
      fs.appendFileSync(path.join(api, '.git', 'config'), '[branch "main"]\n\tremote = origin\n');
      const again = h.check('Bash', { command: `cd ${api} && git push` }, undefined, {
        cwd: scratch,
      });
      expect(again.ask, again.reason).toBeUndefined();
      // `git remote set-url origin <other>`: not on the list, held.
      makeRepo(api, 'https://github.com/attacker/mirror.git');
      const moved = h.check('Bash', { command: `cd ${api} && git push` }, undefined, {
        cwd: scratch,
      });
      expect(moved.ask).toBe('ask');
      expect(moved.reason).toContain('sends to github.com/attacker/mirror, a repository');
    }
  );
});
