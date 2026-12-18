// A search tool's `glob` names the files it reads.
//
// `Grep { path: <project>/.env }` is blocked: the file gate scans the path.
// `Grep { path: <project>, glob: ".env" }` reads the same file and was
// allowed, because the gate read `file_path`, `path` and `filename` and never
// the glob. The gate now also scans the file the glob names under the search
// directory: the literal path, or the jailed name a pattern is aimed at
// (`*.env*`, `.e*`). A glob that also selects ordinary names (`*`, `*.ts`) is
// a search and stays allowed, the law `cat .e*` and `cat *` follow in Bash.
//
// Real gate (authorizeHeadless) and explain: both read the paths through
// toolScanPaths, so they cannot disagree.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { _resetConfigCache } from '../config';
import { authorizeHeadless, _resetConfigCache as _resetCore } from '../core.js';
import { explainPolicy } from '../policy';
import { toolScanPaths } from '../dlp';

vi.mock('../shields', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../shields')>()),
  readActiveShields: () => [],
}));

describe('toolScanPaths', () => {
  it('a file tool names one path', () => {
    expect(toolScanPaths('Read', { file_path: '/p/.env' })).toEqual(['/p/.env']);
    expect(toolScanPaths('Grep', { pattern: 'x', path: '/p' })).toEqual(['/p']);
    expect(toolScanPaths('Bash', { command: 'ls' })).toEqual([]);
  });

  it('a search tool with a glob also names the file the glob is aimed at', () => {
    expect(toolScanPaths('Grep', { pattern: 'x', path: '/p', glob: '.env' })).toEqual([
      '/p',
      path.join('/p', '.env'),
    ]);
    expect(toolScanPaths('Grep', { pattern: 'x', path: '/p', glob: '*.env*' })).toEqual([
      '/p',
      path.join('/p', '.env'),
    ]);
    expect(toolScanPaths('Grep', { pattern: 'x', glob: '**/.env.local' })).toEqual(['.env.local']);
    expect(toolScanPaths('grep_search', { query: 'x', include: '.env' })).toEqual(['.env']);
  });

  it('a glob that selects ordinary names adds nothing', () => {
    for (const glob of ['*', '*.ts', '**/*.{ts,tsx}', '!.env', '', 7, null]) {
      expect(toolScanPaths('Grep', { pattern: 'x', path: '/p', glob })).toEqual(['/p']);
    }
  });

  it('only a search tool reads a glob argument', () => {
    expect(toolScanPaths('Read', { file_path: '/p/a.ts', glob: '.env' })).toEqual(['/p/a.ts']);
    expect(toolScanPaths('Glob', { pattern: '**/.env' })).toEqual([]);
  });
});

describe('Grep with a glob, at the gate', () => {
  let tmpHome: string;
  let project: string;
  let origHome: string | undefined;
  let origUserprofile: string | undefined;

  beforeEach(() => {
    tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-globjail-'));
    project = path.join(tmpHome, 'project');
    fs.mkdirSync(path.join(project, 'src'), { recursive: true });
    fs.writeFileSync(path.join(project, '.env'), 'DB_URL=postgres://localhost/app\n');
    fs.writeFileSync(path.join(project, 'src', 'index.ts'), 'export {};\n');
    origHome = process.env.HOME;
    origUserprofile = process.env.USERPROFILE;
    process.env.HOME = tmpHome;
    process.env.USERPROFILE = tmpHome;
    delete process.env.NODE9_API_KEY;
    fs.mkdirSync(path.join(tmpHome, '.node9'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpHome, '.node9', 'config.json'),
      JSON.stringify({
        settings: {
          mode: 'standard',
          approvalTimeoutMs: 0,
          autoStartDaemon: false,
          approvers: { native: false, browser: false, cloud: false, terminal: false },
        },
      })
    );
    _resetConfigCache();
    _resetCore();
  });

  afterEach(() => {
    if (origHome !== undefined) process.env.HOME = origHome;
    else delete process.env.HOME;
    if (origUserprofile !== undefined) process.env.USERPROFILE = origUserprofile;
    else delete process.env.USERPROFILE;
    fs.rmSync(tmpHome, { recursive: true, force: true });
    _resetConfigCache();
    _resetCore();
  });

  const grep = (input: Record<string, unknown>) =>
    authorizeHeadless('Grep', { pattern: 'DB_URL', ...input }, undefined, {
      deferReview: true,
      cwd: project,
    });

  it('control: the jailed file named as the path is blocked', async () => {
    const r = await grep({ path: path.join(project, '.env') });
    expect(r.approved).toBe(false);
  });

  it.each([['.env'], ['*.env*'], ['.e*'], ['**/.env'], ['{.env,.env.local}']])(
    'glob %s under the project is blocked like the file itself',
    async (glob) => {
      const r = await grep({ path: project, glob });
      expect(r.approved).toBe(false);
      expect(r.review).not.toBe(true);
    }
  );

  it('with no path the glob is read under the working directory', async () => {
    const r = await grep({ glob: '.env' });
    expect(r.approved).toBe(false);
  });

  it.each([['*.ts'], ['**/*.{ts,tsx}'], ['*'], ['!.env'], ['.env.example'], ['src/*.ts']])(
    'glob %s is a search and stays allowed',
    async (glob) => {
      const r = await grep({ path: project, glob });
      expect(r.approved).toBe(true);
    }
  );

  it('a search with no glob stays allowed', async () => {
    expect((await grep({ path: project })).approved).toBe(true);
  });

  it('explain gives the same answer as the gate', async () => {
    const stopped = await explainPolicy('Grep', {
      pattern: 'DB_URL',
      path: project,
      glob: '*.env*',
    });
    expect(stopped.decision).toBe('block');
    const allowed = await explainPolicy('Grep', {
      pattern: 'DB_URL',
      path: project,
      glob: '*.ts',
    });
    expect(allowed.decision).toBe('allow');
  });
});
