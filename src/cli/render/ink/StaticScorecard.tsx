// src/cli/render/ink/StaticScorecard.tsx
//
// Entry point for the new Ink-based scan scorecard renderer.
//
// Architecture (per the scan-redesign plan):
//   - `renderToString(<StaticScorecard ... />)` lays the tree out with
//     Yoga and returns the frame as a string, written to stdout once.
//   - Not `render()` + `unmount()`: on a TTY shorter than the report,
//     Ink 8 redraws a viewport-filling frame on unmount after erasing
//     only the visible rows, so the part already in scrollback stayed
//     and the user saw the report twice.
//
// Why Ink for a static CLI output (rather than chalk + manual box-
// drawing):
//   - Side-by-side panel rows are trivial via <Box flexDirection="row">
//   - Emoji / CJK / combining-mark widths handled natively by Yoga —
//     no string-width + VS-16 dance like the old renderPanelScorecard
//   - Same Ink components can later compose into the monitor [2]
//     Report view, removing the dual-rendering-system duplication
//
// Default renderer for `node9 scan`. Pass --classic to fall back to
// the chalk-based renderPanelScorecard layout instead.

import React from 'react';
import { Box, Text, renderToString } from 'ink';

import type { CompactInput } from '../../commands/scan.js';
import { SeverityBand } from './SeverityBand.js';
import { Header } from './panels/Header.js';
import { CostPanel } from './panels/CostPanel.js';
import { ActivityPanel } from './panels/ActivityPanel.js';
import { LeaksPanel } from './panels/LeaksPanel.js';
import { DecoyPanel } from './panels/DecoyPanel.js';
import { BlockedPanel } from './panels/BlockedPanel.js';
import { BlastRadiusPanel } from './panels/BlastRadiusPanel.js';
import { ReviewQueuePanel } from './panels/ReviewQueuePanel.js';
import { AgentLoopsPanel } from './panels/AgentLoopsPanel.js';
import { ShieldsPanel } from './panels/ShieldsPanel.js';
import { computeLoopWaste } from '../scan-derive.js';
import { agentLoops } from '../../../agent-loops.js';
import { quietLine } from '../../../scan-summary.js';

interface Props {
  input: CompactInput;
  rangeLabel: string;
  /** Reference time for any panel that renders relative dates. Defaults
   *  to wall clock; tests inject a fixed value for stable snapshots. */
  now?: Date;
}

/** Cap the scorecard's render width so it doesn't expand to fill
 *  ultra-wide terminals (was hitting 180+ cols on the maintainer's
 *  machine, panels looked empty). 90 is the comfortable upper bound
 *  for a CLI scorecard — matches monitor [2]'s footprint. */
const MAX_WIDTH = 90;
function renderWidth(): number {
  const term = process.stdout.columns ?? MAX_WIDTH;
  return Math.min(term, MAX_WIDTH);
}

/** The React tree itself — pure, no I/O. Exported separately so
 *  unit tests can use ink-testing-library to capture rendered
 *  output without going through the full render+unmount dance.
 *
 *  No Header component during the migration window — the chalk hero
 *  block in scan.ts already prints sessions / score / stat-card /
 *  spend BEFORE this Ink renderer runs. Adding an Ink Header now
 *  would duplicate it. When the chalk hero block is itself migrated
 *  (eventually a HeaderPanel later in the stack), we'll restore an
 *  Ink Header here and drop the chalk one. */
export function StaticScorecard({ input, rangeLabel, now }: Props): React.ReactElement {
  const { summary, blockedCount } = input;
  const width = renderWidth();
  // For side-by-side panel rows: each panel takes half the width minus
  // the gap. Computed once so all rows share the same column widths.
  const halfWidth = Math.floor((width - 1) / 2);

  // Critical band shows only when there's something critical to show.
  // Hide-when-empty matches the locked design — no "0 leaks" placeholders.
  const leakCount = summary.leaks.length;
  // A tripped decoy has no false-positive class, so it leads the band label
  // and renders above LEAKS (doc/roadmap/active/canary-design.md 4.4).
  const decoyCount = summary.canaries.length;
  const hasCritical = decoyCount > 0 || leakCount > 0 || blockedCount > 0;
  const criticalLabel = (() => {
    const parts: string[] = [];
    if (decoyCount > 0) {
      parts.push(`${decoyCount} decoy${decoyCount !== 1 ? 's' : ''} tripped`);
    }
    if (leakCount > 0) {
      // "in agent history", not "leaked": the scan knows the secret was in the
      // agent's conversation. It does not know that it went anywhere else.
      parts.push(`${leakCount} secret${leakCount !== 1 ? 's' : ''} in agent history`);
    }
    if (blockedCount > 0) {
      // "would be blocked", never "blocked": the panel beneath is WOULD HAVE
      // BLOCKED (shields not yet enabled). The header must not claim an action
      // node9 did not take.
      parts.push(
        `${blockedCount} action${blockedCount !== 1 ? 's' : ''} ${summary.policy?.recordOnly ? 'logged only' : 'would be blocked'}`
      );
    }
    return `Critical (${parts.join(' + ')})`;
  })();

  return (
    <Box flexDirection="column" paddingTop={1} width={width}>
      <Header rangeLabel={rangeLabel} />

      <SeverityBand label="Spend & activity" width={width} />
      <Box flexDirection="row" gap={1}>
        <CostPanel summary={summary} width={halfWidth} keyed={input.keyed} />
        <ActivityPanel summary={summary} scan={input.scan} width={halfWidth} />
      </Box>

      {hasCritical ? (
        <>
          <SeverityBand label={criticalLabel} width={width} />
          {decoyCount > 0 ? (
            <Box flexDirection="row" gap={1}>
              <DecoyPanel summary={summary} width={halfWidth} now={now} />
            </Box>
          ) : null}
          <Box flexDirection="row" gap={1}>
            <LeaksPanel summary={summary} width={blockedCount > 0 ? halfWidth : width} now={now} />
            <BlockedPanel
              summary={summary}
              width={leakCount > 0 ? halfWidth : width}
              isWired={input.isWired}
              savedSettings={input.savedSettings}
            />
          </Box>
        </>
      ) : null}

      {input.blastExposures > 0 ? (
        <>
          <SeverityBand
            label={(() => {
              // blastExposures = paths + env vars; calling the sum "paths" made
              // the band disagree with the panel's row groups. Name each part.
              const paths = input.blast.reachable.length;
              const envs = input.blast.envFindings.length;
              const pathPart = `${paths} path${paths !== 1 ? 's' : ''}`;
              const envPart = envs > 0 ? ` + ${envs} env var${envs !== 1 ? 's' : ''}` : '';
              return `High (${pathPart}${envPart} reachable)`;
            })()}
            width={width}
          />
          <BlastRadiusPanel
            blast={input.blast}
            blastExposures={input.blastExposures}
            width={width}
          />
        </>
      ) : null}

      {(() => {
        const reviewCount = input.reviewCount;
        // Sustained work on one file (kind: long-iteration) is not a loop: the
        // band and the panel count repeats only.
        const loops = agentLoops(input.scan.loopFindings);
        const loopCount = loops.length;
        if (reviewCount === 0 && loopCount === 0) return null;
        const { wastePct, wastedCalls } = computeLoopWaste(loops, input.scan.totalToolCalls);
        const parts: string[] = [];
        if (reviewCount > 0)
          parts.push(
            input.summary.policy?.recordOnly
              ? `${reviewCount} action${reviewCount !== 1 ? 's' : ''} logged only`
              : `would ask you ${reviewCount} time${reviewCount !== 1 ? 's' : ''}`
          );
        if (loopCount > 0)
          // loops = repeated PATTERNS; repeat calls = the repeats inside them.
          // The % is a share of ALL TOOL CALLS: never render it as a cost share.
          parts.push(
            `${loopCount} loop${loopCount !== 1 ? 's' : ''}${
              wastedCalls > 0 ? ` · ${wastedCalls} repeat calls (${wastePct}% of all calls)` : ''
            }`
          );
        return (
          <>
            <SeverityBand label={`Medium (${parts.join(' · ')})`} width={width} />
            <Box flexDirection="row" gap={1}>
              <ReviewQueuePanel summary={input.summary} width={loopCount > 0 ? halfWidth : width} />
              <AgentLoopsPanel loopFindings={loops} width={reviewCount > 0 ? halfWidth : width} />
            </Box>
          </>
        );
      })()}

      {/* Neither leaks (the value has no key's format) nor reviews (nobody
          was asked): one line, outside every count above. */}
      {quietLine(input.summary) ? <Text dimColor>{'·  ' + quietLine(input.summary)}</Text> : null}

      <SeverityBand label="Recommended action" width={width} />
      <ShieldsPanel
        summary={input.summary}
        width={width}
        enabledShields={input.enabledShields}
        isWired={input.isWired}
        savedSettings={input.savedSettings}
      />
    </Box>
  );
}

/**
 * Render the scorecard once and write it to stdout in a single write.
 * No live Ink instance, so nothing redraws or erases the terminal: the
 * report appears exactly once whatever the terminal height.
 */
export function renderScanScorecardInk(input: CompactInput, rangeLabel: string): void {
  const output = renderToString(<StaticScorecard input={input} rangeLabel={rangeLabel} />, {
    columns: process.stdout.columns ?? 80,
  });
  process.stdout.write(output + '\n');
}
