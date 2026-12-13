// fw#550 step A5 through the REAL CLI (`dist/cli.js`): a full rule decides a
// tool call the same way whether it comes from the person's config.json or
// arrives as a workspace rule on a connected team machine.
//
// The fixture is shared with node9Firewall (be/test/fixtures), whose spec
// proves the backend ships each of these rules exactly as written. Together
// the two halves say: a rule imported into the dashboard enforces as it did
// locally. Requires `npm run build` first.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI = path.resolve(__dirname, '../../dist/cli.js');
const FIXTURE = path.join(__dirname, 'fixtures', 'full-rule-parity.json');

interface Fixture {
  rules: Array<Record<string, unknown> & { name: string }>;
  corpus: Array<{ tool: string; input: Record<string, unknown>; blocked: boolean }>;
}
const fixture = JSON.parse(fs.readFileSync(FIXTURE, 'utf8')) as Fixture;

let home = '';

function env(): Record<string, string | undefined> {
  const e: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    NODE9_NO_AUTO_DAEMON: '1',
    NODE9_TESTING: '1',
    NODE9_NO_TELEMETRY: '1',
  };
  for (const k of ['NODE9_API_KEY', 'NODE9_API_URL', 'NODE9_MODE']) delete e[k];
  return e;
}

const n9 = (f: string) => path.join(home, '.node9', f);

/** What the backend sends for a stored full rule: the rule as written, named
 *  by its row, with the provenance every cloud rule carries. */
function asWorkspaceRule(rule: Fixture['rules'][number], i: number): Record<string, unknown> {
  return { ...rule, name: `org:row-${i}`, source: 'USER' };
}

function decide(c: Fixture['corpus'][number]): { status: number | null; decision?: string } {
  const r = spawnSync(
    process.execPath,
    [
      CLI,
      'check',
      JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: c.tool, tool_input: c.input }),
    ],
    { env: env(), cwd: home, encoding: 'utf8', timeout: 60_000 }
  );
  expect(r.error).toBeUndefined();
  const out = r.stdout.trim();
  const decision = out ? (JSON.parse(out) as { decision?: string }).decision : undefined;
  return { status: r.status, decision };
}

const label = (c: Fixture['corpus'][number]) => `${c.tool} ${JSON.stringify(c.input)}`;

describe('a full rule decides the same from config.json and from the workspace', () => {
  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-full-rule-parity-'));
    fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  });
  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('the CLI is built', () => {
    expect(fs.existsSync(CLI)).toBe(true);
  });

  it('every call in the corpus gets the same decision both ways', () => {
    // 1. A machine that is not connected: the rules come from config.json.
    fs.writeFileSync(n9('config.json'), JSON.stringify({ policy: { smartRules: fixture.rules } }));
    const local = fixture.corpus.map(decide);

    // 2. A connected machine of a team workspace: its own config.json is
    //    inert (the fork), and the same rules arrive from the workspace.
    fs.writeFileSync(n9('config.json'), JSON.stringify({}));
    fs.writeFileSync(
      n9('credentials.json'),
      JSON.stringify({ default: { apiKey: 'n9_it_parity' } })
    );
    fs.writeFileSync(
      n9('rules-cache.json'),
      JSON.stringify({
        fetchedAt: new Date().toISOString(),
        rules: fixture.rules.map(asWorkspaceRule),
      })
    );
    const workspace = fixture.corpus.map(decide);

    fixture.corpus.forEach((c, i) => {
      const blockedLocal = local[i].status === 2 && local[i].decision === 'block';
      const blockedWorkspace = workspace[i].status === 2 && workspace[i].decision === 'block';
      expect({ call: label(c), blocked: blockedLocal }).toEqual({
        call: label(c),
        blocked: c.blocked,
      });
      expect({ call: label(c), ...workspace[i] }).toEqual({ call: label(c), ...local[i] });
      expect(blockedWorkspace).toBe(c.blocked);
    });
  });

  it('the fixture matches the copy node9Firewall tests against, when that checkout is here', () => {
    const candidates = [
      process.env.NODE9_BE_FIXTURE,
      path.resolve(__dirname, '../../../node9Firewall/be/test/fixtures/full-rule-parity.json'),
      path.join(
        os.userInfo().homedir,
        'node9/node9Firewall/be/test/fixtures/full-rule-parity.json'
      ),
    ].filter((p): p is string => !!p);
    const other = candidates.find((p) => fs.existsSync(p));
    if (!other) {
      console.error(
        'full-rule-parity: no node9Firewall copy of the fixture found; skipped the comparison'
      );
      return;
    }
    expect(fs.readFileSync(other, 'utf8')).toBe(fs.readFileSync(FIXTURE, 'utf8'));
  });
});
