// Shared loader for fixtures/command-shapes.json: one action, many spellings.
// See the fixture's `about` for what a case is.
import fs from 'fs';
import os from 'os';
import path from 'path';

export interface ShapeCase {
  id: string;
  shape: string;
  /** A Bash command, or an agent tool call (`tool` + `input`). */
  command?: string;
  tool?: string;
  input?: Record<string, unknown>;
  /** The decision at Standard with the shipped defaults. */
  expect: 'allow' | 'review' | 'block';
  /** Why a case that stays allowed is allowed. Required when expect is allow. */
  open?: string;
}

const FIXTURE = path.join(__dirname, '..', 'fixtures', 'command-shapes.json');

/** The fixture's cases with PROJECT and HOMEDIR replaced. */
export function loadShapeCases(project: string, home: string): ShapeCase[] {
  const text = fs.readFileSync(FIXTURE, 'utf-8');
  const doc = JSON.parse(text) as { cases: ShapeCase[] };
  const fill = (v: unknown): unknown =>
    typeof v === 'string' ? v.split('PROJECT').join(project).split('HOMEDIR').join(home) : v;
  return doc.cases.map((c) => ({
    ...c,
    ...(c.input
      ? { input: Object.fromEntries(Object.entries(c.input).map(([k, v]) => [k, fill(v)])) }
      : {}),
  }));
}

/** A small project the cases run in: a jailed file, an agent settings file,
 *  a source directory and an ordinary file. Not a git repository. */
export function makeShapeProject(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-shapes-'));
  fs.writeFileSync(path.join(dir, '.env'), 'DB_URL=postgres://localhost/app\n');
  fs.writeFileSync(path.join(dir, 'README.md'), '# app\n');
  fs.mkdirSync(path.join(dir, 'src'));
  fs.writeFileSync(path.join(dir, 'src', 'index.ts'), 'export {};\n');
  fs.mkdirSync(path.join(dir, '.claude'));
  fs.writeFileSync(path.join(dir, '.claude', 'settings.json'), '{}\n');
  return dir;
}
