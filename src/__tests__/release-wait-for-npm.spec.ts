import { afterEach, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { parse } from 'yaml';

/**
 * node9-ai pins the @node9/proxy version published seconds before it. npm
 * serves a new version minutes after it accepts it, so `npm install node9-ai`
 * failed for everyone in between (2.62.0, 2.98.0). The wrapper now waits.
 */
const root = join(__dirname, '..', '..');
const script = join(root, 'scripts', 'wait-for-npm.sh');

let server: Server | undefined;
afterEach(() => {
  server?.close();
  server = undefined;
});

/** A registry that lists the version, and serves its file, from the nth round. */
async function registry(listedFrom: number, fileFrom: number) {
  const asked: string[] = [];
  let round = 0;
  server = createServer((req, res) => {
    const url = req.url ?? '';
    asked.push(url);
    const file = url.endsWith('.tgz');
    if (!file) round++;
    res.statusCode = round >= (file ? fileFrom : listedFrom) ? 200 : 404;
    res.end();
  });
  await new Promise<void>((done) => server!.listen(0, '127.0.0.1', done));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, asked };
}
function wait(url: string, seconds: string) {
  return new Promise<{ status: number | null; out: string }>((done, fail) => {
    const child = spawn('bash', [script, '@node9/proxy', '9.9.9'], {
      env: {
        ...process.env,
        NPM_REGISTRY_URL: url,
        WAIT_FOR_NPM_SECONDS: seconds,
        WAIT_FOR_NPM_PAUSE: '0.1',
      },
    });
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (out += d));
    child.on('error', fail);
    child.on('close', (status) => done({ status, out }));
  });
}

// The release job runs on Linux.
describe.skipIf(process.platform === 'win32')('scripts/wait-for-npm.sh', () => {
  it('waits until the version is listed and its file is served', async () => {
    const r = await registry(2, 4);
    const { status, out } = await wait(r.url, '20');
    expect(status, out).toBe(0);
    expect(out).toContain('version: 404, file: 404');
    expect(out).toContain('version: 200, file: 404');
    expect(r.asked.slice(-2)).toEqual(['/@node9/proxy/9.9.9', '/@node9/proxy/-/proxy-9.9.9.tgz']);
  });

  it('fails when the file never comes', async () => {
    const { status, out } = await wait((await registry(1, Infinity)).url, '1');
    expect(status).toBe(1);
    expect(out).toContain('is still not on npm');
  });

  it('fails, and does not stop early, when the registry cannot be reached', async () => {
    const { status, out } = await wait('http://127.0.0.1:1', '1');
    expect(status).toBe(1);
    expect(out).toContain('version: 000');
  });
});

describe('the release workflow', () => {
  it('publishes node9-ai only after @node9/proxy can be installed', () => {
    const release = parse(
      readFileSync(join(root, '.github', 'workflows', 'release.yml'), 'utf8')
    ) as { jobs: { release: { steps: { name?: string; run?: string }[] } } };
    const run = release.jobs.release.steps.find((s) =>
      s.name?.includes('publish wrapper (node9-ai)')
    )?.run;
    expect(run).toBeDefined();
    const at = (text: string) => {
      const i = run!.indexOf(text);
      expect(i, text).toBeGreaterThan(-1);
      return i;
    };
    // A failure has to stop the step, and leave the wrapper untouched.
    expect(at('set -euo pipefail')).toBeLessThan(at('scripts/wait-for-npm.sh'));
    const waits = at('bash scripts/wait-for-npm.sh @node9/proxy "$VERSION"');
    expect(waits).toBeGreaterThan(at('skipping wrapper publish'));
    expect(waits).toBeLessThan(at('git clone'));
    expect(waits).toBeLessThan(at('publish /tmp/node9-wrapper'));
  });
});
