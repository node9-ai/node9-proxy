// src/cli/render/ink/panels/ReviewQueuePanel.tsx
//
// Left half of the "Medium" band: the actions node9 would have stopped at to
// ask the person, in plain words, with the newest call behind each row.
// Nothing here waits in a queue: these calls ran.
//
// Returns null when there are no review-verdict findings.

import React from 'react';
import { Box, Text } from 'ink';

import type { ScanSummary } from '../../../../scan-summary.js';
import { plainRows } from '../../plain-checks.js';
import { ActionRows } from './ActionRows.js';
import { topOf } from './title-count.js';
import { levelOf } from '@node9/policy-engine';

interface Props {
  summary: ScanSummary;
  width: number;
}

const ROW_LIMIT = 5;

export function ReviewQueuePanel({ summary, width }: Props): React.ReactElement | null {
  const all = plainRows(summary.sections, 'review');
  const rows = all.slice(0, ROW_LIMIT);
  if (rows.length === 0) return null;
  const recordOnly = summary.policy?.recordOnly === true;

  return (
    <Box borderStyle="round" borderColor="gray" paddingX={1} flexDirection="column" width={width}>
      <Text bold wrap="truncate-end">
        {recordOnly ? 'LOGGED ONLY (nobody was asked)' : 'NODE9 WOULD HAVE ASKED YOU'}
        <Text dimColor>{topOf(rows.length, all.length)}</Text>
      </Text>
      <ActionRows rows={rows} />
      <Text dimColor wrap="truncate-end">
        {recordOnly
          ? `→ ${levelOf(summary.policy?.mode)} mode: logged, not stopped`
          : '→ you approve or deny before it runs'}
      </Text>
      {!recordOnly && (summary.byVerdict.askedOnce ?? 0) > 0 ? (
        <Text dimColor wrap="truncate-end">
          {'  each site, repo or folder: once a session'}
        </Text>
      ) : null}
    </Box>
  );
}
