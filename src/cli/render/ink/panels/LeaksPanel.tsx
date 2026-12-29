// src/cli/render/ink/panels/LeaksPanel.tsx
//
// First panel under the "Critical" band. Lists the top-N secrets found in
// agent history (a prompt, a tool call, a tool result) with relative-date
// framing. The title says where they were seen, which is all the scan knows.
//
// Returns null entirely when there are no leaks — the design decision
// is to hide empty bands rather than show "0 leaks" placeholders.
//
// Data: ScanSummary.leaks (LeakRef[]) — already sorted desc by
// timestamp by the summary builder; we slice to top-N for display.

import React from 'react';
import { Box, Text } from 'ink';

import type { ScanSummary } from '../../../../scan-summary.js';
import { relativeDate } from '../../scan-derive.js';
import { leakLabel, leakSample } from '../../plain-checks.js';
import { topOf } from './title-count.js';

interface Props {
  summary: ScanSummary;
  width: number;
  /** Reference time for relativeDate(). Defaults to wall clock — tests
   *  inject a fixed value so snapshots don't drift as days pass since
   *  the fixture was authored. */
  now?: Date;
}

/** Max leak rows shown individually. 4 keeps the panel tight against
 *  BLOCKED in the side-by-side Critical band. Overflow is signalled in
 *  the panel TITLE (`· top 4 of N`, see title-count.ts) — a `+N more`
 *  row was tried and removed to save vertical space. */
const ROW_LIMIT = 4;

export function LeaksPanel({ summary, width, now = new Date() }: Props): React.ReactElement | null {
  const leaks = summary.leaks;
  if (leaks.length === 0) return null;

  return (
    <Box borderStyle="round" borderColor="red" paddingX={1} flexDirection="column" width={width}>
      <Text bold color="red">
        SECRETS IN AGENT HISTORY
        <Text dimColor>{topOf(Math.min(leaks.length, ROW_LIMIT), leaks.length)}</Text>
      </Text>

      {leaks.slice(0, ROW_LIMIT).map((leak, i) => (
        <Box key={i} flexDirection="column">
          <Box>
            <Box flexGrow={1} paddingRight={1}>
              <Text color="red" bold wrap="truncate-end">
                {leakLabel(leak.patternName)}
              </Text>
            </Box>
            <Box flexShrink={0}>
              <Text dimColor>{relativeDate(leak.timestamp, now)}</Text>
            </Box>
          </Box>
          {/* The sample is masked by the detector (for a file, its path). */}
          <Text dimColor wrap="truncate-end">
            {`  ${[leakSample(leak.redactedSample), `${leak.agent}, ${leak.toolName}`].filter(Boolean).join('  ')}`}
          </Text>
        </Box>
      ))}

      {/* No `… +N more` row — the subset signal lives in the panel
       *  title (`· top 4 of N`) so the panel stays one row tighter.
       *  The severity band above carries the total as well. */}
      <Text dimColor wrap="truncate-end">
        {'→ node9 mask removes them from history'}
      </Text>
    </Box>
  );
}
