// What the first-contact reports print must be what was found. These tests
// drive the history scan on a synthetic transcript in the isolated HOME and
// render the default (Ink) scorecard from its result.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  agentLoops,
  detectLoops,
  renderCompactScorecard,
  renderNarrativeScorecard,
  renderPanelScorecard,
  scanClaudeHistory,
  stripTerminalEscapes,
  type CompactInput,
  type ScanResult,
} from '../cli/commands/scan';
import { buildScanJson } from '../cli/render/scan-json';
import { buildScanSummary } from '../scan-summary';
import { _resetPricingCache } from '../pricing/litellm';
import { FAKE_GH_TOKEN } from './helpers/github-token';

const home = () => os.homedir();
const HOUR_AGO = Date.now() - 3600_000;
const at = (offsetSec: number) => new Date(HOUR_AGO + offsetSec * 1000).toISOString();

interface Row {
  name: string;
  input: Record<string, unknown>;
  result?: string;
  offsetSec?: number;
  model?: string;
}

/** One Claude session file, in the shape Claude Code writes. */
function writeSession(rows: Row[], model = 'claude-opus-5-6'): void {
  const proj = path.join(home(), '.claude', 'projects', '-tmp-proj');
  fs.mkdirSync(proj, { recursive: true });
  const lines: string[] = [];
  rows.forEach((r, i) => {
    const timestamp = at(r.offsetSec ?? i);
    lines.push(
      JSON.stringify({
        type: 'assistant',
        timestamp,
        sessionId: 's1',
        cwd: '/tmp/proj',
        message: {
          id: `m${i}`,
          role: 'assistant',
          model: r.model ?? model,
          usage: {
            input_tokens: 1000,
            output_tokens: 2000,
            cache_creation_input_tokens: 5000,
            cache_read_input_tokens: 100_000,
          },
          content: [{ type: 'tool_use', id: `t${i}`, name: r.name, input: r.input }],
        },
      })
    );
    lines.push(
      JSON.stringify({
        type: 'user',
        timestamp,
        sessionId: 's1',
        cwd: '/tmp/proj',
        message: {
          role: 'user',
          content: [{ type: 'tool_result', tool_use_id: `t${i}`, content: r.result ?? 'ok' }],
        },
      })
    );
  });
  fs.writeFileSync(path.join(proj, 's1.jsonl'), lines.join('\n') + '\n');
}

function inputFor(scan: ScanResult, blast?: CompactInput['blast']): CompactInput {
  const summary = buildScanSummary([{ id: 'claude', label: 'Claude', icon: 'c', scan }]);
  const b = blast ?? { reachable: [], envFindings: [], score: 100 };
  return {
    scan,
    summary,
    blast: b,
    blastExposures: b.reachable.length + b.envFindings.length,
    blockedCount: summary.byVerdict.blocked,
    reviewCount: summary.byVerdict.supervised,
  };
}

const ORIG_COLUMNS = process.stdout.columns;

async function scorecard(input: CompactInput): Promise<string> {
  const { render } = await import('ink-testing-library');
  const { StaticScorecard } = await import('../cli/render/ink/StaticScorecard.js');
  const React = await import('react');
  const { lastFrame } = render(
    React.createElement(StaticScorecard, { input, rangeLabel: 'last 30 days', now: new Date() })
  );
  return stripTerminalEscapes(lastFrame() ?? '');
}

beforeEach(() => {
  fs.rmSync(path.join(home(), '.claude'), { recursive: true, force: true });
  fs.rmSync(path.join(home(), '.node9'), { recursive: true, force: true });
  _resetPricingCache();
  Object.defineProperty(process.stdout, 'columns', { value: 100, configurable: true });
});

afterEach(() => {
  Object.defineProperty(process.stdout, 'columns', { value: ORIG_COLUMNS, configurable: true });
  _resetPricingCache();
});

describe('cost: a model with no price is "not priced", never $0', () => {
  const READ = { name: 'Read', input: { file_path: '/tmp/proj/a.md' } };

  it('prices a current model with no disk cache', async () => {
    writeSession([READ, READ], 'claude-opus-5-6');
    const r = await scanClaudeHistory(null);
    // Per row: 1000 in + 2000 out + 5000 cache write + 100000 cache read.
    const perRow = 1000 * 4e-6 + 2000 * 20e-6 + 5000 * 5e-6 + 100_000 * 0.2e-6;
    expect(r.totalCostUSD).toBeCloseTo(2 * perRow, 9);
    expect(r.unpricedTokens).toBeUndefined();
    const out = await scorecard(inputFor(r));
    expect(out).not.toContain('not priced');
    expect(out).toMatch(/Total\s+\$0\.18/);
  });

  it('records the tokens of a model no table knows', async () => {
    writeSession([READ, READ], 'claude-newfamily-9');
    const r = await scanClaudeHistory(null);
    expect(r.totalCostUSD).toBe(0);
    expect(r.unpricedTokens).toEqual({ 'claude-newfamily-9': 2 * 108_000 });
  });

  it('says "not priced" and names the model in the cost panel', async () => {
    writeSession([READ, READ], 'claude-newfamily-9');
    const out = await scorecard(inputFor(await scanClaudeHistory(null)));
    expect(out).toMatch(/Total\s+not priced/);
    expect(out).toMatch(/Claude\s+not priced/);
    expect(out).toContain('Not priced: claude-newfamily-9');
    expect(out).toContain('216K tokens are not in the total');
    expect(out).toMatch(/Cost \/ session\s+n\/a/);
    expect(out).not.toMatch(/Total\s+\$0/);
  });

  it('keeps the priced total and adds the line when only part is unpriced', async () => {
    writeSession([READ, { ...READ, model: 'claude-newfamily-9' }], 'claude-opus-5-6');
    const r = await scanClaudeHistory(null);
    expect(r.totalCostUSD).toBeGreaterThan(0);
    expect(r.unpricedTokens).toEqual({ 'claude-newfamily-9': 108_000 });
    const out = await scorecard(inputFor(r));
    expect(out).toMatch(/Total\s+\$0\.09/);
    expect(out).toContain('Not priced: claude-newfamily-9');
    expect(out).toContain('108K tokens are not in the total');
  });

  it('counts several unpriced models instead of naming them', async () => {
    writeSession(
      [
        { ...READ, model: 'claude-newfamily-9' },
        { ...READ, model: 'claude-otherfamily-2' },
      ],
      'claude-opus-5-6'
    );
    const out = await scorecard(inputFor(await scanClaudeHistory(null)));
    expect(out).toContain('Not priced: 2 models');
    expect(out).toContain('216K tokens are not in the total');
  });

  it('follows the scan window: a day outside it brings no unpriced tokens', async () => {
    writeSession([READ, READ], 'claude-newfamily-9');
    const inWindow = await scanClaudeHistory(new Date(Date.now() - 2 * 86_400_000));
    expect(inWindow.unpricedTokens).toEqual({ 'claude-newfamily-9': 216_000 });
    const after = await scanClaudeHistory(new Date(Date.now() + 2 * 86_400_000));
    expect(after.unpricedTokens).toBeUndefined();
  });
});

describe('loops: a repeat is the same call again, not another edit of one file', () => {
  const FILE = '/tmp/proj/proposal.md';
  const edit = (i: number, offsetSec: number): Row => ({
    name: 'Edit',
    input: { file_path: FILE, old_string: `para ${i}`, new_string: `new text ${i}` },
    offsetSec,
  });

  it('38 different edits of one file inside three minutes are not a loop', async () => {
    writeSession(Array.from({ length: 38 }, (_, i) => edit(i, i * 4)));
    const r = await scanClaudeHistory(null);
    expect(r.loopFindings.filter((l) => l.kind !== 'long-iteration')).toEqual([]);
    // The file is still known as one that took sustained work.
    expect(r.loopFindings).toHaveLength(1);
    expect(r.loopFindings[0]).toMatchObject({ kind: 'long-iteration', count: 38 });
    const out = await scorecard(inputFor(r));
    expect(out).not.toContain('AGENT LOOPS');
    expect(out).not.toContain('loop');
    expect(out).not.toContain('Top stuck');
  });

  it('the same edits spread over hours are not a loop in the default view either', async () => {
    writeSession(Array.from({ length: 38 }, (_, i) => edit(i, i * 60)));
    const out = await scorecard(inputFor(await scanClaudeHistory(null)));
    expect(out).not.toContain('AGENT LOOPS');
    expect(out).not.toMatch(/\d+ loop/);
  });

  it('the same content written four times in a minute is a loop of four', async () => {
    const write = (offsetSec: number): Row => ({
      name: 'Write',
      input: { file_path: '/tmp/proj/out.json', content: '{"a":1}' },
      offsetSec,
    });
    writeSession([write(0), write(15), write(30), write(45), edit(1, 50), edit(2, 55)]);
    const r = await scanClaudeHistory(null);
    const loops = r.loopFindings.filter((l) => l.kind !== 'long-iteration');
    expect(loops).toHaveLength(1);
    expect(loops[0]).toMatchObject({ toolName: 'Write', count: 4, kind: 'loop' });
    const out = await scorecard(inputFor(r));
    expect(out).toContain('1 loop · 3 repeat calls');
    expect(out).toContain('AGENT LOOPS');
    expect(out).toMatch(/×4\s+\/tmp\/proj\/out\.json/);
  });

  it('identical edits among different ones: only the identical ones are the loop', async () => {
    const same: Row = {
      name: 'Edit',
      input: { file_path: FILE, old_string: 'x', new_string: 'y' },
    };
    writeSession([
      edit(1, 0),
      { ...same, offsetSec: 5 },
      edit(2, 10),
      { ...same, offsetSec: 15 },
      edit(3, 20),
      { ...same, offsetSec: 25 },
    ]);
    const r = await scanClaudeHistory(null);
    const loops = r.loopFindings.filter((l) => l.kind !== 'long-iteration');
    expect(loops).toHaveLength(1);
    expect(loops[0].count).toBe(3);
    // The three different edits are the file's sustained work, counted apart.
    const iteration = r.loopFindings.filter((l) => l.kind === 'long-iteration');
    expect(iteration).toHaveLength(1);
    expect(iteration[0].count).toBe(3);
  });

  it('a shell command run three times in a minute is still a loop', async () => {
    const run = (offsetSec: number): Row => ({
      name: 'Bash',
      input: { command: 'npm run lint', description: `try ${offsetSec}` },
      offsetSec,
    });
    writeSession([run(0), run(20), run(40)]);
    const r = await scanClaudeHistory(null);
    expect(r.loopFindings).toHaveLength(1);
    expect(r.loopFindings[0]).toMatchObject({ toolName: 'Bash', count: 3, kind: 'loop' });
  });
});

describe('blast radius footer: what project-jail does for the paths listed', () => {
  const empty = async () => scanClaudeHistory(null);
  const row = (label: string, jail?: 'block' | 'review') => ({
    full: '/h/' + label,
    label,
    description: 'd',
    score: 10,
    ...(jail && { jail }),
  });
  const card = async (reachable: ReturnType<typeof row>[], envs: string[] = []) =>
    scorecard(
      inputFor(await empty(), {
        reachable,
        envFindings: envs.map((key) => ({ key, patternName: 'p' })),
        score: 50,
      })
    );

  it('key files only: blocks', async () => {
    const out = await card([row('~/.ssh/id_rsa', 'block')]);
    expect(out).toContain('project-jail shield blocks agent reads of these paths');
  });

  it('token files only: asks, and does not say it blocks', async () => {
    const out = await card([row('~/.docker/config.json', 'review'), row('~/.npmrc', 'review')]);
    expect(out).toContain('project-jail shield asks you before the agent reads these paths');
    expect(out).not.toContain('blocks');
  });

  it('both kinds: blocks or asks', async () => {
    const out = await card([row('~/.ssh/id_rsa', 'block'), row('~/.npmrc', 'review')]);
    expect(out).toContain(
      'project-jail shield blocks or asks you before the agent reads these paths'
    );
  });

  it('environment variables only: no jail line, the shield does not cover them', async () => {
    const out = await card([], ['SOME_TOKEN']);
    expect(out).toContain('BLAST RADIUS');
    expect(out).not.toContain('project-jail shield');
  });

  it('a result built before the field existed keeps the old wording', async () => {
    const out = await card([row('~/.ssh/id_rsa')]);
    expect(out).toContain('project-jail shield blocks agent reads of these paths');
  });
});

describe('secrets: a local default database URL is not one', () => {
  // Built from parts so no connection string sits in this file as one token.
  const dbUrl = (user: string, password: string, host: string) =>
    'postgres' + 'ql' + '://' + user + ':' + password + '@' + host + ':5432/app';
  const LOCAL_DEFAULT = dbUrl('postgres', 'postgres', 'localhost');
  const REAL = dbUrl('app', ['Xk9v2', 'LmQp8', 'Rt4w'].join(''), 'db.example-corp.test');
  const cat = (result: string): Row => ({
    name: 'Bash',
    input: { command: 'cat docker-compose.yml' },
    result,
  });

  it('in a tool result: no finding, no Critical band', async () => {
    writeSession([cat(`DATABASE_URL=${LOCAL_DEFAULT}`)]);
    const r = await scanClaudeHistory(null);
    expect(r.dlpFindings).toEqual([]);
    expect(r.sessionsWithEarlySecrets).toBe(0);
    const out = await scorecard(inputFor(r));
    expect(out).not.toContain('Critical');
    expect(out).not.toContain('SECRETS IN AGENT HISTORY');
  });

  it('in a command the agent ran: no finding either', async () => {
    writeSession([{ name: 'Bash', input: { command: `psql ${LOCAL_DEFAULT} -c 'select 1'` } }]);
    const r = await scanClaudeHistory(null);
    expect(r.dlpFindings).toEqual([]);
    expect(r.sessionsWithEarlySecrets).toBe(0);
  });

  it('a real connection string in a tool result is a finding, in the new words', async () => {
    writeSession([cat(`DATABASE_URL=${REAL}`)]);
    const r = await scanClaudeHistory(null);
    expect(r.dlpFindings.map((d) => d.patternName)).toEqual(['Database Connection String']);
    const out = await scorecard(inputFor(r));
    expect(out).toContain('Critical (1 secret in agent history)');
    expect(out).toContain('SECRETS IN AGENT HISTORY');
    expect(out).not.toContain('leaked');
    expect(out).not.toContain('CREDENTIAL LEAKS');
  });

  it('a real key in the same tool result as a local default URL is still found', async () => {
    writeSession([cat(`DATABASE_URL=${LOCAL_DEFAULT}\nGH_TOKEN=${FAKE_GH_TOKEN}`)]);
    const r = await scanClaudeHistory(null);
    expect(r.dlpFindings.map((d) => d.patternName)).toEqual(['GitHub Token']);
  });

  it('a real key in the same command as a local default URL is still found', async () => {
    writeSession([
      {
        name: 'Bash',
        input: { command: `GH_TOKEN=${FAKE_GH_TOKEN} psql ${LOCAL_DEFAULT} -c 'select 1'` },
      },
    ]);
    const r = await scanClaudeHistory(null);
    expect(r.dlpFindings.map((d) => d.patternName)).toEqual(['GitHub Token']);
  });

  it('a command that meets a rule is still reported when it carries a local default URL', async () => {
    const risky = `psql ${LOCAL_DEFAULT} -c 'select 1' && git push --force origin main`;
    writeSession([{ name: 'Bash', input: { command: risky } }]);
    const r = await scanClaudeHistory(null);
    expect(r.dlpFindings).toEqual([]);
    expect(r.findings.map((f) => f.input.command)).toEqual([risky]);
    // The premise: the same command without the URL is reported the same way.
    expect(r.findings[0].layer).not.toBe('dlp');
  });

  it('plural band label', async () => {
    writeSession([cat(`A=${REAL}`), cat(`GH_TOKEN=${FAKE_GH_TOKEN}`)]);
    const out = await scorecard(inputFor(await scanClaudeHistory(null)));
    expect(out).toContain('Critical (2 secrets in agent history)');
  });
});

// A shell command is told from another by all of it. Most agent commands are
// longer than the 200 characters the report prints, and many open the same
// way: a variable holding a long path, an ssh line with its options.
describe('loops: the same command is the whole command, not how it starts', () => {
  const OPENING = 'S=/tmp/proj/scratch/' + 'a'.repeat(240) + '; cd /tmp/proj && ';
  const call = (toolName: string, input: Record<string, unknown>, offsetSec: number) => ({
    toolName,
    input,
    timestamp: at(offsetSec),
  });
  const loops = (calls: ReturnType<typeof call>[]) => detectLoops(calls, 'proj', 's1', 'claude');

  it('three different commands that open the same way are not a loop', () => {
    expect(
      loops([
        call('Bash', { command: OPENING + 'npm test' }, 0),
        call('Bash', { command: OPENING + 'npm run lint' }, 20),
        call('Bash', { command: OPENING + 'git status' }, 40),
      ])
    ).toEqual([]);
  });

  it('the same long command four times in a minute is one loop of four', () => {
    const found = loops(
      [0, 15, 30, 45].map((s) => call('Bash', { command: OPENING + 'npm test' }, s))
    );
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ toolName: 'Bash', count: 4, kind: 'loop' });
    // What is printed is still the start of the command.
    expect(found[0].commandPreview.length).toBeLessThanOrEqual(80);
  });

  it('the same command under three descriptions is still one command', () => {
    const found = loops(
      [0, 20, 40].map((s) =>
        call('Bash', { command: OPENING + 'npm test', description: `try ${s}` }, s)
      )
    );
    expect(found).toHaveLength(1);
    expect(found[0].count).toBe(3);
  });

  it('spacing alone does not make another command', () => {
    const found = loops([
      call('Bash', { command: 'npm  run lint' }, 0),
      call('Bash', { command: 'npm run lint\n' }, 20),
      call('Bash', { command: 'npm run lint' }, 40),
    ]);
    expect(found).toHaveLength(1);
    expect(found[0].count).toBe(3);
  });

  it('a tool with no command field is told apart by its whole input', () => {
    const different = loops([
      call('exec_command', { cmd: OPENING + 'npm test' }, 0),
      call('exec_command', { cmd: OPENING + 'npm run lint' }, 20),
      call('exec_command', { cmd: OPENING + 'git status' }, 40),
    ]);
    expect(different).toEqual([]);
    const same = loops(
      [0, 20, 40].map((s) => call('exec_command', { cmd: OPENING + 'npm test' }, s))
    );
    expect(same).toHaveLength(1);
  });
});

// One number for "loops" wherever the report prints it. Sustained work on one
// file is kept in the result (kind: long-iteration) and is not a loop.
describe('loops: every view counts the same findings', () => {
  const FILE = '/tmp/proj/proposal.md';
  const edits: Row[] = Array.from({ length: 6 }, (_, i) => ({
    name: 'Edit',
    input: { file_path: FILE, old_string: `para ${i}`, new_string: `new text ${i}` },
    offsetSec: i * 5,
  }));
  const lint: Row[] = [40, 50, 60].map((offsetSec) => ({
    name: 'Bash',
    input: { command: 'npm run lint' },
    offsetSec,
  }));

  let printed: string[];
  beforeEach(() => {
    printed = [];
    vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
      printed.push(args.map(String).join(' '));
    });
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });
  const out = () => stripTerminalEscapes(printed.join('\n'));

  it('the premise: one loop and one file of sustained work', async () => {
    writeSession([...edits, ...lint]);
    const r = await scanClaudeHistory(null);
    expect(r.loopFindings.map((l) => [l.toolName, l.kind, l.count])).toEqual([
      ['Edit', 'long-iteration', 6],
      ['Bash', 'loop', 3],
    ]);
    expect(agentLoops(r.loopFindings)).toHaveLength(1);
  });

  it('the summary and --json totals count the loop only', async () => {
    writeSession([...edits, ...lint]);
    const r = await scanClaudeHistory(null);
    const input = inputFor(r);
    expect(input.summary.byVerdict.loops).toBe(1);
    // The full list, with its kinds, stays in the result for a reader that wants it.
    expect(input.summary.loops).toHaveLength(2);
    const json = buildScanJson({
      scan: r,
      summary: input.summary,
      blast: input.blast,
      isWired: false,
      generatedAt: new Date().toISOString(),
    });
    expect(json.totals.loops).toBe(1);
    expect(input.summary.byAgent[0].findings).toBe(1);
  });

  it('--narrative counts the loop only', async () => {
    writeSession([...edits, ...lint]);
    renderNarrativeScorecard(inputFor(await scanClaudeHistory(null)));
    expect(out()).toContain('1 agent loop (2 repeat calls');
    expect(out()).not.toMatch(/2 agent loops/);
  });

  it('--classic counts the loop only, in its top line and its panel', async () => {
    writeSession([...edits, ...lint]);
    renderPanelScorecard(inputFor(await scanClaudeHistory(null)));
    expect(out()).toContain('1 agent loop detected');
    expect(out()).toContain('(Bash dominates, 2 repeat calls');
    expect(out()).toContain('AGENT LOOPS  ·  1 pattern  ·  2 repeat calls');
    expect(out()).not.toContain('proposal.md');
  });

  it('sustained work alone: no loop line in --narrative or --classic', async () => {
    writeSession(edits);
    const input = inputFor(await scanClaudeHistory(null));
    expect(input.summary.byVerdict.loops).toBe(0);
    renderNarrativeScorecard(input);
    renderPanelScorecard(input);
    expect(out()).not.toMatch(/agent loop/i);
  });

  it('--compact says the two apart, in plain punctuation', async () => {
    writeSession([...edits, ...lint]);
    renderCompactScorecard(inputFor(await scanClaudeHistory(null)));
    expect(out()).toMatch(/1\s+agent loops/);
    expect(out()).toMatch(/1\s+long iterations\s+\(sustained work, not counted as loops\)/);
  });
});
