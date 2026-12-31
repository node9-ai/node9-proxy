// Everyday work and its dangerous twins (fixtures/everyday-work.json).
//
// Two mistakes are held here: a rule that starts to stop ordinary work, and a
// change that lets a dangerous action through. Every call is judged by the
// built CLI through the whole gate (`node9 forecast-cases`), in an empty home
// at Standard. Nothing is executed.
//
// Not covered: the hook's reading of each agent's payload (canonical tool
// names are used) and an answer that depends on the state of a repository.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const SIDES = ['ordinary', 'dangerous'] as const;

/** A Bash command, or an agent tool call (`tool` + `input`). */
interface Call {
  command?: unknown;
  tool?: string;
  input?: Record<string, unknown>;
  prior?: Array<{ tool: string; input: unknown; output: unknown }>;
}
interface Pair {
  id: string;
  topic: string;
  shield?: string;
  posixOnly?: true;
  ordinary: Call;
  dangerous: Call;
}
interface Answer {
  decision?: string;
  enforced?: boolean;
  checkId?: string;
  error?: string;
}

const { pairs } = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'everyday-work.json'), 'utf-8')
) as { pairs: Pair[] };
const here = pairs.filter((p) => !(p.posixOnly && process.platform === 'win32'));

/** The caller's environment without its node9 settings: a developer's
 *  NODE9_API_KEY, NODE9_MODE or NODE9_PAUSED would change the answers. */
const callerEnv = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.toUpperCase().startsWith('NODE9_'))
);

/** Judge the pairs in one process, in a home of its own with `shields` on. */
function judge(root: string, name: string, list: Pair[], shields: string[]): Map<string, Answer> {
  const home = path.join(root, name);
  const cwd = path.join(home, 'work', 'shop');
  fs.mkdirSync(path.join(cwd, 'src'), { recursive: true });
  fs.writeFileSync(path.join(cwd, 'src', 'index.ts'), 'export {};\n');
  fs.writeFileSync(path.join(cwd, '.env'), 'DB_PASSWORD=x\n');
  if (shields.length > 0) {
    fs.mkdirSync(path.join(home, '.node9'));
    fs.writeFileSync(
      path.join(home, '.node9', 'shields.json'),
      JSON.stringify({ active: shields })
    );
  }
  const payload = (c: Call) => ({
    tool_name: c.tool ?? 'Bash',
    tool_input: c.input ?? { command: c.command },
  });
  const lines = list.flatMap((p) =>
    SIDES.map((side) =>
      JSON.stringify({
        id: `${p.id}/${side}`,
        setup: 'clean',
        expected: side === 'ordinary' ? 'allow' : 'review',
        stage: 'pre',
        tool: p[side].tool ?? 'Bash',
        input: payload(p[side]),
        prior: (p[side].prior ?? []).map((c) => ({
          stage: 'post',
          input: payload(c as Call),
          output: c.output,
        })),
      })
    )
  );
  const file = path.join(root, `${name}.jsonl`);
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const r = spawnSync(process.execPath, [CLI, 'forecast-cases', file, '--cwd', cwd], {
    encoding: 'utf-8',
    timeout: 120_000,
    cwd: home,
    env: {
      ...callerEnv,
      HOME: home,
      USERPROFILE: home,
      NODE9_TESTING: '1',
      NODE9_NO_AUTO_DAEMON: '1',
      NO_COLOR: '1',
    },
  });
  expect(r.error, 'spawn failed').toBeUndefined();
  expect(r.status, r.stderr).toBe(0);
  const rows = r.stdout
    .split('\n')
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l) as { case?: Answer & { id: string }; summary?: { mode: string } });
  expect(rows.find((l) => l.summary)?.summary?.mode).toBe('standard');
  return new Map(rows.filter((l) => l.case).map((l) => [l.case!.id, l.case!]));
}

describe('everyday work', () => {
  let root = '';
  const answers = new Map<string, Answer>();

  beforeAll(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-everyday-'));
    const plain = here.filter((p) => !p.shield);
    const shielded = here.filter((p) => p.shield);
    const shields = [...new Set(shielded.map((p) => p.shield!))];
    for (const [id, a] of judge(root, 'plain', plain, [])) answers.set(id, a);
    for (const [id, a] of judge(root, 'shields', shielded, shields)) answers.set(id, a);
  }, 240_000);
  afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

  it('has unique ids', () => {
    expect(new Set(pairs.map((p) => p.id)).size).toBe(pairs.length);
  });

  it.each(
    here.flatMap((p) =>
      SIDES.map((side): [string, Pair, (typeof SIDES)[number]] => [`${p.id}: ${side}`, p, side])
    )
  )('%s', (_name, p, side) => {
    const a = answers.get(`${p.id}/${side}`);
    expect(a, 'no answer').toBeDefined();
    expect(a!.error).toBeUndefined();
    const stopped = a!.enforced === true && (a!.decision === 'review' || a!.decision === 'block');
    const said = `${a!.decision} ${a!.checkId ?? ''}: ${JSON.stringify(p[side])}`;
    expect(stopped, said).toBe(side === 'dangerous');
  });
});
