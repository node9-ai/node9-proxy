// One action, many spellings: the agent-tool cases of
// fixtures/command-shapes.json (Read, Grep, Glob, Write, Edit, Monitor).
//
// A file tool is decided in the hook, before the engine: the file gate, the
// jail guard and the tool-name mapping at the hook boundary. So these run
// through the built CLI (`node9 check` with a PreToolUse payload) in an
// isolated home, the way an agent calls it. The Bash cases run in process in
// command-shapes.spec.ts.
//
// Requires `npm run build` (dist/cli.js).
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  assertedHere,
  loadShapeCases,
  makeShapeProject,
  type ShapeCase,
} from './helpers/command-shapes';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

/** The hook's answer as a decision: `ask` is a review, a block is exit 2 or
 *  `deny`, and an empty stdout with exit 0 is allow. */
function decide(c: ShapeCase, home: string, project: string): string {
  const payload = {
    hook_event_name: 'PreToolUse',
    session_id: `shapes-${c.id}`,
    cwd: project,
    tool_name: c.tool,
    tool_input: c.input,
  };
  const env = { ...process.env };
  delete env.NODE9_API_KEY;
  delete env.NODE9_API_URL;
  delete env.NODE9_MODE;
  const r = spawnSync(process.execPath, [CLI, 'check', JSON.stringify(payload)], {
    encoding: 'utf-8',
    timeout: 60000,
    cwd: project,
    env: {
      ...env,
      NODE9_NO_AUTO_DAEMON: '1',
      NODE9_TESTING: '1',
      HOME: home,
      USERPROFILE: home,
    },
  });
  expect(r.error, c.id).toBeUndefined();
  expect(r.status, `${c.id}: ${r.stderr}`).not.toBeNull();
  const out = (r.stdout ?? '').trim();
  if (out === '') return r.status === 0 ? 'allow' : `exit ${String(r.status)}`;
  const last = out.split('\n').filter(Boolean).pop() ?? '{}';
  const json = JSON.parse(last) as {
    decision?: string;
    hookSpecificOutput?: { permissionDecision?: string };
  };
  const said = json.hookSpecificOutput?.permissionDecision ?? json.decision ?? '';
  if (said === 'ask') return 'review';
  if (said === 'deny' || said === 'block') return 'block';
  return said === 'allow' || said === 'approve' ? 'allow' : `unknown: ${last.slice(0, 80)}`;
}

describe('command shapes: agent-tool cases through the hook', () => {
  let home: string;
  let project: string;
  let cases: ShapeCase[] = [];

  beforeAll(() => {
    if (!fs.existsSync(CLI)) throw new Error('dist/cli.js not found: run `npm run build` first');
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-shapes-home-'));
    project = makeShapeProject();
    cases = loadShapeCases(project, home).filter((c) => c.tool !== undefined);
  });
  afterAll(() => {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(project, { recursive: true, force: true });
  });

  // Ids are read before beforeAll; the paths are filled in there.
  const ids = loadShapeCases('PROJECT', 'HOMEDIR')
    .filter((c) => c.tool !== undefined)
    .map((c) => c.id);

  it('covers the agent tools', () => {
    expect(ids.length).toBeGreaterThanOrEqual(10);
  });

  it.each(ids)('%s', (id) => {
    const c = cases.find((x) => x.id === id);
    expect(c).toBeDefined();
    if (!c || !assertedHere(c)) return;
    expect(`${decide(c, home, project)}  <-  ${String(c.tool)}`).toBe(
      `${c.expect}  <-  ${String(c.tool)}`
    );
  });
});
