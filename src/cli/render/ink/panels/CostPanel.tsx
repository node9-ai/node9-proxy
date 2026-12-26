// src/cli/render/ink/panels/CostPanel.tsx
//
// Spend rollup panel for the new Ink-rendered scan scorecard. Sits
// in the top "Spend & activity" band, paired side-by-side with the
// ACTIVITY panel (added in commit #2).
//
// Data sources (all from ScanSummary):
//   - summary.stats.totalCostUSD — total spend across all agents
//   - summary.byAgent[].costUSD — per-agent breakdown (Claude/Codex/Gemini/...)
//   - summary.loopWastedUSD — estimated wasted dollars on agent loops
//
// Width is fixed at 30 columns for the spike (commit #1). Commit #2
// will let the parent flexbox row decide width when ACTIVITY joins it.

import React from 'react';
import { Box, Text } from 'ink';

import type { ScanSummary } from '../../../../scan-summary.js';
import { formatCost } from '../../../../tui/dashboard/format.js';
import { COST_LABEL, NOT_PRICED, costNoteLines, unpricedLines } from './cost-note.js';

interface Props {
  summary: ScanSummary;
  width: number;
  /** Whether this machine follows a workspace (decides the note). The CLI
   *  passes the config's answer; absent = not connected, which is also what
   *  keeps snapshot fixtures hermetic (no config read inside a render). */
  keyed?: boolean;
}

const LABEL_W = 16;

export function CostPanel({ summary, width, keyed }: Props): React.ReactElement {
  const total = summary.stats.totalCostUSD;
  // Tokens no table prices are not in the total. $0 beside real usage reads
  // as "this cost nothing", so the row says what it is and two lines name the
  // model and the size.
  const unpriced = unpricedLines(summary.stats.unpricedTokens);
  return (
    <Box borderStyle="round" borderColor="gray" paddingX={1} flexDirection="column" width={width}>
      {/* "based on API value", not "spend": this is tokens x list price. A
          user on a flat monthly plan pays their plan, not this. The CLI has
          no concept of a plan on purpose — a plan is a fact about a person,
          and only the cloud knows who is behind a key — so the panel says
          what its number is and where the exact one lives (cost-note.ts). */}
      <Text bold>{COST_LABEL}</Text>

      <Box>
        <Box width={LABEL_W}>
          <Text>Total</Text>
        </Box>
        <Text bold>{total === 0 && unpriced ? NOT_PRICED : formatCost(total)}</Text>
      </Box>

      {summary.byAgent.map((agent) => (
        <Box key={agent.id}>
          <Box width={LABEL_W}>
            <Text>{agent.label}</Text>
          </Box>
          <Text>
            {agent.costUSD === 0 && (agent.unpricedTokens ?? 0) > 0
              ? NOT_PRICED
              : formatCost(agent.costUSD)}
          </Text>
        </Box>
      ))}

      {(unpriced ?? []).map((line) => (
        <Text key={line} dimColor wrap="truncate-end">
          {line}
        </Text>
      ))}

      {summary.loopWastedUSD > 0 ? (
        <Box>
          <Box width={LABEL_W}>
            <Text dimColor>Wasted on loops</Text>
          </Box>
          <Text color="yellow">{'~' + formatCost(summary.loopWastedUSD)}</Text>
        </Box>
      ) : null}

      {costNoteLines(keyed ?? false).map((line) => (
        <Text key={line} dimColor wrap="truncate-end">
          {line}
        </Text>
      ))}
    </Box>
  );
}
