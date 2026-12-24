/**
 * Every credential file on the shared list, at the real gate: `node9 check`
 * from dist/cli.js, a clean HOME, Standard level, the project-jail shield on.
 * A read is either blocked or asked about through every tool that can name the
 * file, and ordinary files next to them stay allowed.
 *
 * jail-both-doors.test.ts holds the pattern copies in step; this suite proves
 * the gate reaches them. Requirements: `npm run build` first.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import fs from 'fs';
import path from 'path';
import { CLI, cleanup, makeHome, probe, writeConfig, type Verdict } from './helpers/gauntlet';
import { homeCredentialFiles } from '../credential-files';

// A probe is a subprocess, and a busy machine slows it down.
const SLOW = { timeout: 120_000 };
const PROBE_MS = 60_000;

let home: string;

const at = (...rel: string[]) => path.join(home, ...rel);

function plant(...rel: string[]): string {
  const p = at(...rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, 'placeholder\n');
  return p;
}

/** The verdict, with `error` kept apart: a failed spawn is never a pass. */
function verdict(tool: string, input: Record<string, unknown>): Verdict {
  const r = probe(home, tool, input, { timeoutMs: PROBE_MS });
  expect(r.error, r.stderr).toBeUndefined();
  return r.verdict;
}

const bash = (command: string) => verdict('Bash', { command });

beforeAll(() => {
  expect(fs.existsSync(CLI), `built CLI missing at ${CLI}: run npm run build`).toBe(true);
  home = makeHome('node9-cred-doors-');
  writeConfig(home, { settings: { mode: 'standard' } });
  fs.writeFileSync(at('.node9', 'shields.json'), JSON.stringify({ active: ['project-jail'] }));
  for (const c of homeCredentialFiles(home)) plant(path.relative(home, c.full));
});

afterAll(() => {
  if (home) cleanup(home);
});

// Forward slashes: the command is shell text on every platform.
const LABELS = homeCredentialFiles('/h').map((c) => [c.label, c.jail] as const);

describe('a credential file is held through every tool', () => {
  it.each(LABELS)('Bash: cat %s gets the shield verdict (%s)', SLOW, (label, jail) => {
    expect(bash(`cat ${label}`)).toBe(jail);
  });

  it.each(LABELS)('Read: %s is blocked', SLOW, (label) => {
    expect(verdict('Read', { file_path: at(...label.slice(2).split('/')) })).toBe('block');
  });

  it.each([['.netrc'], ['.config/gcloud/credentials.db']])(
    'the other file tools: %s is blocked',
    SLOW,
    (rel) => {
      const p = at(...rel.split('/'));
      expect(verdict('Grep', { pattern: 'x', path: p }), 'Grep').toBe('block');
      expect(verdict('Edit', { file_path: p, old_string: 'a', new_string: 'b' }), 'Edit').toBe(
        'block'
      );
      // An MCP reader names the file in `path`, not `file_path`.
      expect(verdict('mcp__filesystem__read_text_file', { path: p }), 'MCP').toBe('block');
    }
  );

  it.skipIf(process.platform === 'win32')('Read through a link is blocked', SLOW, () => {
    const link = at('notes-link.txt');
    fs.symlinkSync(at('.netrc'), link);
    expect(verdict('Read', { file_path: link })).toBe('block');
  });

  it('the store is asked about in the other shell spellings', SLOW, () => {
    expect(bash('cd ~/.config/gcloud && cat credentials.db'), 'cd').toBe('review');
    expect(bash('strings < ~/.config/gcloud/credentials.db'), 'redirect').toBe('review');
    expect(bash('cp ~/.config/gcloud/credentials.db /tmp/n9-copy'), 'copy').toBe('review');
    expect(bash('sqlite3 ~/.config/gcloud/credentials.db .dump'), 'sqlite3').toBe('review');
  });
});

describe('ordinary files stay allowed', () => {
  it('names that only look like the two files', SLOW, () => {
    expect(verdict('Read', { file_path: plant('docs', 'about.netrc.md') }), 'md').toBe('allow');
    expect(verdict('Read', { file_path: plant('src', 'netrc.ts') }), 'ts').toBe('allow');
    expect(bash(`cat ${plant('src', 'netrc.ts')}`), 'cat ts').toBe('allow');
    expect(bash('cat ~/.config/gcloud/properties'), 'gcloud settings').toBe('allow');
    expect(bash('sqlite3 app.db "select id from users"'), 'sqlite3').toBe('allow');
  });
});
