// What the user is told about a project's node9.config.json
// (node9Firewall#445 item 2): one line for settings node9 did not take, one
// for settings that made it stricter, once per session and again on a change.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  claimProjectFileLines,
  projectFileLines,
  projectFileStatus,
} from '../notices/project-file-notice';

const file = (over: object = {}) => ({
  path: '/work/app/node9.config.json',
  ignored: [] as string[],
  raised: [] as string[],
  ...over,
});

describe('projectFileLines', () => {
  it('says nothing without a file, or for a file that changed nothing', () => {
    expect(projectFileLines(undefined)).toEqual([]);
    expect(projectFileLines(file())).toEqual([]);
  });

  it('names the ignored settings and where to change them', () => {
    const [line, ...rest] = projectFileLines(
      file({ ignored: ['settings.mode', 'policy.ignoredTools'] })
    );
    expect(rest).toEqual([]);
    expect(line).toContain('(settings.mode, policy.ignoredTools)');
    expect(line).toContain('They were ignored');
    expect(line).toContain('~/.node9/config.json');
  });

  it('names what made node9 stricter', () => {
    const lines = projectFileLines(file({ raised: ['settings.mode'] }));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('makes node9 stricter here (settings.mode)');
  });

  it('gives both lines when both happened, ignored first', () => {
    const lines = projectFileLines(
      file({ ignored: ['settings.mode'], raised: ['policy.dlp.pii'] })
    );
    expect(lines).toHaveLength(2);
    expect(lines[0]).toContain('ignored');
    expect(lines[1]).toContain('stricter');
  });

  it('names at most six settings, then counts the rest', () => {
    const ignored = Array.from({ length: 9 }, (_, i) => `settings.k${i}`);
    const [line] = projectFileLines(file({ ignored }));
    expect(line).toContain('settings.k5 and 3 more');
    expect(line).not.toContain('settings.k6');
  });

  it('says nothing on a machine that follows its workspace', () => {
    expect(projectFileLines(file({ ignored: ['settings.mode'], workspace: true }))).toEqual([]);
  });

  it('uses no em dash and stays on one line', () => {
    for (const line of projectFileLines(file({ ignored: ['a'], raised: ['b'] }))) {
      expect(line).not.toMatch(/[\u2014\n]/);
    }
  });
});

describe('projectFileStatus', () => {
  it('describes the file for a status screen', () => {
    expect(projectFileStatus(undefined)).toEqual([]);
    expect(projectFileStatus(file())).toEqual(['adds protection only']);
    expect(
      projectFileStatus(file({ ignored: ['settings.mode'], raised: ['policy.dlp.pii'] }))
    ).toEqual([
      'adds protection only',
      'stricter here: policy.dlp.pii',
      'not taken from a project file: settings.mode',
    ]);
    expect(projectFileStatus(file({ workspace: true }))).toEqual([
      'ignored: this machine follows its workspace policy',
    ]);
  });
});

describe('claimProjectFileLines', () => {
  let home: string;
  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-project-notice-'));
  });
  afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

  it('tells once per session, and again when the file says something else', () => {
    const first = file({ ignored: ['settings.mode'] });
    expect(claimProjectFileLines('s1', first, home)).toHaveLength(1);
    expect(claimProjectFileLines('s1', first, home)).toEqual([]);
    // Another session is told too.
    expect(claimProjectFileLines('s2', first, home)).toHaveLength(1);
    // The agent edits the file mid-session: told again.
    const second = file({ ignored: ['settings.mode', 'policy.ignoredTools'] });
    expect(claimProjectFileLines('s1', second, home)).toHaveLength(1);
    expect(claimProjectFileLines('s1', second, home)).toEqual([]);
  });

  it('writes no flag when there is nothing to tell or no session', () => {
    expect(claimProjectFileLines('s1', file(), home)).toEqual([]);
    expect(claimProjectFileLines('', file({ ignored: ['settings.mode'] }), home)).toEqual([]);
    expect(fs.existsSync(path.join(home, '.node9', 'project-file-notices'))).toBe(false);
  });

  it('tells nothing through a link planted as the flag folder', () => {
    const elsewhere = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-elsewhere-'));
    try {
      fs.mkdirSync(path.join(home, '.node9'));
      fs.symlinkSync(elsewhere, path.join(home, '.node9', 'project-file-notices'));
      expect(claimProjectFileLines('s1', file({ ignored: ['settings.mode'] }), home)).toEqual([]);
      expect(fs.readdirSync(elsewhere)).toEqual([]);
    } finally {
      fs.rmSync(elsewhere, { recursive: true, force: true });
    }
  });

  it('keeps the flag private to the user', () => {
    claimProjectFileLines('s1', file({ raised: ['settings.mode'] }), home);
    const dir = path.join(home, '.node9', 'project-file-notices');
    const [name] = fs.readdirSync(dir);
    expect(name).toMatch(/^[0-9a-f]{32}$/);
    // Windows has no owner-only mode bits to read back.
    if (process.platform !== 'win32') {
      expect(fs.statSync(path.join(dir, name)).mode & 0o077).toBe(0);
    }
  });
});
