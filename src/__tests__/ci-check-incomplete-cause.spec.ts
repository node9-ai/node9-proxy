// The report of an incomplete scan names what actually left it incomplete.
//
// It used to know two causes, a rate limit and "a network error", so a local folder with one
// symlink said the network had failed and asked for a re-run that could never help. The law:
//   1. Every cause is named; none hides another.
//   2. A re-run is advised only where it can change the answer.
//   3. An incomplete scan stays incomplete: exit code 3, never the word "clean".

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { MockAgent, setGlobalDispatcher, getGlobalDispatcher, type Dispatcher } from 'undici';
import { scanTree } from '../ci-check';
import { diffScans } from '../ci-check/diff';
import { fetchGitHubTree, readLocalTree } from '../ci-check/fetch';
import { exitCodeFor, renderScan, renderScanMarkdown } from '../ci-check/render';
import type { RepoFile, ScanResult } from '../ci-check/types';

const posix = process.platform !== 'win32';
const WF = 'on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n';
const LINKS =
  '22 symlink(s) outside the agent folders are not followed (e.g. a, b, c): results may be INCOMPLETE.';
const BUDGET =
  'the scan stopped at its GitHub budget (1000 requests, 64 MiB): results may be INCOMPLETE.';
const CAPPED =
  'repo tree is large: some agent-surface files may be INCOMPLETE (scanned 200 of 300 nested files).';
const MCP = '{"mcpServers":{"a":{"command":"npx","args":["-y","@acme/a-mcp"]}}}';
const tooLarge = (p: string) => `${p} is larger than 4 MiB: not read; results may be INCOMPLETE.`;

const scan = (notes: string[], files: RepoFile[] = []): ScanResult =>
  scanTree({ source: '/r', files, notes });
/** The report without the full notes at its end, which always carried every cause. */
const summary = (r: ScanResult): string =>
  renderScan(r)
    .split('\n')
    .filter((l) => !/^\s*note: /.test(l))
    .join('\n');

function expectNotClean(r: ScanResult): void {
  expect(r.incomplete).toBe(true);
  expect(exitCodeFor(r)).toBe(3);
  for (const out of [renderScan(r), renderScanMarkdown(r)]) {
    expect(out).toMatch(/NOT a clean bill of health/);
    expect(out).not.toMatch(/agent-security: clean|✅/);
  }
}

describe('a local folder', () => {
  let root = '';
  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-incomplete-'));
    fs.mkdirSync(path.join(root, '.github/workflows'), { recursive: true });
    fs.writeFileSync(path.join(root, '.github/workflows/ci.yml'), WF);
  });
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

  it.runIf(posix)('names the symlinks, not the network, and asks for no re-run', () => {
    fs.mkdirSync(path.join(root, 'docs'));
    fs.symlinkSync('/etc/hostname', path.join(root, 'docs/outside.md'));
    const r = scanTree(readLocalTree(root));
    expectNotClean(r);
    for (const out of [summary(r), renderScanMarkdown(r)]) {
      expect(out).toMatch(/1 symlink\(s\) outside the agent folders .*docs\/outside\.md/);
      expect(out).not.toMatch(/network|rate limit|re-run/i);
    }
    // The Action reads the same tree by the same rule: it is no cure for a skipped symlink.
    expect(renderScan(r)).not.toMatch(/complete check/i);
  });
});

describe('a GitHub repository', () => {
  let prev: Dispatcher;
  let agent: MockAgent;
  const env: Record<string, string | undefined> = {};
  beforeEach(() => {
    prev = getGlobalDispatcher();
    agent = new MockAgent();
    agent.disableNetConnect();
    setGlobalDispatcher(agent);
    for (const k of ['GITHUB_TOKEN', 'GH_TOKEN']) env[k] = process.env[k];
    process.env.GITHUB_TOKEN = 'test-token';
  });
  afterEach(async () => {
    setGlobalDispatcher(prev);
    await agent.close();
    for (const [k, v] of Object.entries(env))
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
  });
  const api = () => agent.get('https://api.github.com');

  it('a rate limit asks for a token and a re-run', async () => {
    api()
      .intercept({ path: () => true })
      .reply(403, {})
      .persist();
    const r = scanTree(await fetchGitHubTree('o', 'r'));
    expectNotClean(r);
    for (const out of [summary(r), renderScanMarkdown(r)]) {
      expect(out).toMatch(/rate limit.*GITHUB_TOKEN.*re-run/i);
      expect(out).not.toMatch(/network/i);
    }
    expect(renderScan(r)).toMatch(/complete check on every PR/);
  });

  it('a real network failure says so and asks for a re-run', async () => {
    api()
      .intercept({ path: () => true })
      .replyWithError(new Error('socket hang up'))
      .persist();
    const r = scanTree(await fetchGitHubTree('o', 'r'));
    expectNotClean(r);
    for (const out of [summary(r), renderScanMarkdown(r)]) {
      expect(out).toMatch(/network error.*re-run/i);
      expect(out).not.toMatch(/rate limit/i);
    }
  });

  it('a tree that cannot be listed is not called a network error', async () => {
    api()
      .intercept({ path: () => true })
      .reply(404, {})
      .persist();
    const r = scanTree(await fetchGitHubTree('o', 'r'));
    expectNotClean(r);
    expect(summary(r)).toMatch(/tree could not be listed.*access.*re-run/i);
    expect(summary(r)).not.toMatch(/network/i);
  });
});

describe('several causes', () => {
  const RATE =
    'GitHub rate limit hit: results may be INCOMPLETE (a missing file could be unread, not absent). Set GITHUB_TOKEN or run `gh auth login`.';
  const NETWORK =
    'A network error/timeout occurred: results may be INCOMPLETE (some files were not fetched).';

  it('names each one, whatever the order', () => {
    for (const notes of [
      [LINKS, RATE, NETWORK, BUDGET],
      [BUDGET, NETWORK, RATE, LINKS],
    ])
      for (const out of [summary(scan(notes)), renderScanMarkdown(scan(notes))]) {
        expect(out).toMatch(/22 symlink\(s\)/);
        expect(out).toMatch(/rate limit/i);
        expect(out).toMatch(/network error/i);
        expect(out).toMatch(/GitHub budget/);
      }
  });

  it('many files of one kind take one line and leave the others in view', () => {
    const notes = [...Array.from({ length: 300 }, (_, i) => tooLarge(`s${i}/SKILL.md`)), RATE];
    const out = summary(scan(notes));
    expect(out).toMatch(/s0\/SKILL\.md is larger than 4 MiB: not read, and 299 more/);
    expect(out).not.toMatch(/s1\/SKILL\.md/);
    expect(out).toMatch(/rate limit/i);
  });

  it('a file name cannot pass for another cause', () => {
    const out = summary(scan([tooLarge('docs/rate limit/network error/SKILL.md')]));
    expect(out).not.toMatch(/GITHUB_TOKEN|re-run/);
  });

  it('a cause the renderer does not know is quoted, not guessed', () => {
    const out = summary(scan(['a new limit was reached: results may be INCOMPLETE.']));
    expect(out).toMatch(/a new limit was reached/);
    expect(out).not.toMatch(/network|re-run/i);
  });

  it('a cap of the GitHub reader points at a clone, not at a re-run', () => {
    for (const note of [BUDGET, CAPPED]) {
      const out = summary(scan([note]));
      expect(out).toMatch(/\)\. Clone/);
      expect(out).not.toMatch(/re-run/i);
    }
  });

  it('a finding in the headline does not hide why the scan is incomplete', () => {
    const r = scan([LINKS], [{ path: '.mcp.json', content: MCP }]);
    expect(r.worst).toBe('medium');
    expect(summary(r)).toMatch(/22 symlink\(s\)/);
    expect(renderScanMarkdown(r)).toMatch(/22 symlink\(s\)/);
  });

  it('a long path does not push the reason out of the line', () => {
    const r = scan([tooLarge(`${'d/'.repeat(900)}SKILL.md`), tooLarge('b/SKILL.md')]);
    for (const out of [summary(r), renderScanMarkdown(r)])
      expect(out).toMatch(/SKILL\.md is larger than 4 MiB: not read, and 1 more/);
  });

  it('a file name stays inert in the Markdown report', () => {
    const md = renderScanMarkdown(scan([tooLarge('a`\n### ✅ clean @team <!-- /SKILL.md')]));
    const line = md.split('\n').find((l) => l.includes('is larger than'));
    expect(line).toMatch(/^- `[^`]*@team <!-- [^`]*`/);
    expect(md).not.toMatch(/^### ✅/m);
  });
});

describe('a diff', () => {
  it('an incomplete head is not reported as a change that introduced nothing', () => {
    const head = scan([LINKS]);
    const diff = diffScans(scan([]), head);
    for (const out of [renderScan(head, diff), renderScanMarkdown(head, diff)]) {
      expect(out).not.toMatch(/✅|introduced nothing|introduces no/);
      expect(out).toMatch(/nothing new in what was read/i);
      expect(out).toMatch(/22 symlink\(s\)/);
    }
  });

  it('a finding in a file that was not read is not called fixed', () => {
    const base = scan([], [{ path: '.mcp.json', content: MCP }]);
    const head = scan([tooLarge('.mcp.json')]);
    const diff = diffScans(base, head);
    expect(diff.removed.length).toBeGreaterThan(0);
    for (const out of [renderScan(head, diff), renderScanMarkdown(head, diff)]) {
      expect(out).not.toMatch(/fixe[sd]/i);
      expect(out).toMatch(/earlier finding\(s\) not seen/);
    }
  });

  it('an incomplete base says why, when the head was read whole', () => {
    const head = scan([]);
    const diff = diffScans(scan([LINKS]), head);
    for (const out of [renderScan(head, diff), renderScanMarkdown(head, diff)])
      expect(out).toMatch(/22 symlink\(s\)/);
  });

  it('a cause both sides share is listed once', () => {
    const head = scan([LINKS]);
    const diff = diffScans(scan([LINKS]), head);
    expect(summary(head)).toMatch(/22 symlink\(s\)/);
    for (const out of [renderScan(head, diff), renderScanMarkdown(head, diff)])
      expect(out.split('\n').filter((l) => /^\s*[•-] .*22 symlink/.test(l))).toHaveLength(1);
  });

  it('a complete diff still reads as before', () => {
    const head = scan([]);
    const diff = diffScans(scan([]), head);
    expect(renderScan(head, diff)).toMatch(/✅ this change introduced nothing/);
    expect(renderScanMarkdown(head, diff)).toMatch(/introduces no agent-security findings/);
  });
});
