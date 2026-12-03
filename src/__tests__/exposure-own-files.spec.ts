// fw#398 fix 8b: a file the session created on a connector is its own;
// reading it back is not outside content.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { isOwnFileRead, noteOwnFileWrite, resultFileId } from '../exposure/own-files';

const DRIVE = 'mcp__758568d2-f16c-4c1c-9c2b-20392a9e1f54';
const F = '1JUFXqUvdOcl7ZeYumiKsEwDzDXNZRfH2LM-0SlVofoM';
const G = '1RmQlZr9HbFdBXaGvwgCNKuwd4RkBsq58Ml7qtFVC_OU';
const H = '1guokw-jSEtZaJmNqlTvBPHFo0JEuXpjyNegO3AOKYm4';
// The shape Claude Code hands the hook for a claude.ai connector result.
const created = (id: string) => [
  { type: 'text', text: JSON.stringify({ id, mimeType: 'text/plain', title: 'deck' }) },
];

let home: string;
let origHome: string | undefined;
let origProfile: string | undefined;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-own-files-'));
  origHome = process.env.HOME;
  origProfile = process.env.USERPROFILE;
  process.env.HOME = home;
  // os.homedir() reads USERPROFILE on Windows.
  process.env.USERPROFILE = home;
});
afterEach(() => {
  if (origHome !== undefined) process.env.HOME = origHome;
  else delete process.env.HOME;
  if (origProfile !== undefined) process.env.USERPROFILE = origProfile;
  else delete process.env.USERPROFILE;
  fs.rmSync(home, { recursive: true, force: true });
});

describe('own files', () => {
  it('reads the id from a content block, a JSON string or an object', () => {
    expect(resultFileId(created(F))).toBe(F);
    expect(resultFileId(JSON.stringify({ id: F }))).toBe(F);
    expect(resultFileId({ content: created(F) })).toBe(F);
    expect(resultFileId('not json')).toBeNull();
    expect(resultFileId([...created(F), ...created(G)])).toBeNull();
    expect(resultFileId({ id: '../../etc' })).toBeNull();
  });

  it('a read of a created file is own; another file is not', () => {
    noteOwnFileWrite(`${DRIVE}__create_file`, { title: 'deck' }, created(F), 's1');
    expect(isOwnFileRead(`${DRIVE}__download_file_content`, { fileId: F }, 's1')).toBe(true);
    expect(isOwnFileRead(`${DRIVE}__read_file_content`, { fileId: F }, 's1')).toBe(true);
    expect(isOwnFileRead(`${DRIVE}__download_file_content`, { fileId: G }, 's1')).toBe(false);
  });

  it('per session and per server', () => {
    noteOwnFileWrite(`${DRIVE}__create_file`, {}, created(F), 's1');
    expect(isOwnFileRead(`${DRIVE}__download_file_content`, { fileId: F }, 's2')).toBe(false);
    expect(isOwnFileRead('mcp__other__download_file_content', { fileId: F }, 's1')).toBe(false);
  });

  it('update_file (metadata only) marks nothing', () => {
    noteOwnFileWrite(`${DRIVE}__update_file`, { fileId: G, title: 'x' }, created(G), 's1');
    expect(isOwnFileRead(`${DRIVE}__download_file_content`, { fileId: G }, 's1')).toBe(false);
  });

  it('a copy is own only when the original was', () => {
    noteOwnFileWrite(`${DRIVE}__copy_file`, { fileId: G }, created(H), 's1');
    expect(isOwnFileRead(`${DRIVE}__download_file_content`, { fileId: H }, 's1')).toBe(false);
    noteOwnFileWrite(`${DRIVE}__create_file`, {}, created(F), 's1');
    noteOwnFileWrite(`${DRIVE}__copy_file`, { fileId: F }, created(H), 's1');
    expect(isOwnFileRead(`${DRIVE}__download_file_content`, { fileId: H }, 's1')).toBe(true);
  });

  it('the record is private to the user', () => {
    noteOwnFileWrite(`${DRIVE}__create_file`, {}, created(F), 's1');
    const dir = path.join(home, '.node9', 'exposure-sessions');
    const own = fs.readdirSync(dir).filter((n) => n.endsWith('.own'));
    expect(own).toHaveLength(1);
    if (process.platform !== 'win32')
      expect(fs.statSync(path.join(dir, own[0])).mode & 0o077).toBe(0);
  });
});
