// What the first-contact reports print must be what was found. These tests
// drive the history scan on a synthetic transcript in the isolated HOME and
// render the default (Ink) scorecard from its result.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  scanClaudeHistory,
  stripTerminalEscapes,
  type CompactInput,
  type ScanResult,
} from '../cli/commands/scan';
import { buildScanSummary } from '../scan-summary';
import { _resetPricingCache } from '../pricing/litellm';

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
