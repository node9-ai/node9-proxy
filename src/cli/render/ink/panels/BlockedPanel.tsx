// src/cli/render/ink/panels/BlockedPanel.tsx
//
// Second panel under the "Critical" band: what node9 would have stopped, in
// plain words, with the newest call behind each row. The scan replays the
// gate with this machine's settings (the defaults when node9 is not
// installed), so every row is a check that is on: no row asks for a shield.
//
// Returns null when there are no block-verdict findings (per the
// "hide empty bands" design decision).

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
  /** node9's hooks are in place here. Absent = not installed. */
  isWired?: boolean;
  /** The scan judged with settings found on the machine, not the defaults. */
  savedSettings?: boolean;
}

/** Cap on rows, two lines each. Overflow is signalled in the panel title
 *  (`· top N of M`, see title-count.ts) rather than a `+N more` row. */
const ROW_LIMIT = 6;

export function BlockedPanel({
  summary,
  width,
  isWired,
  savedSettings,
}: Props): React.ReactElement | null {
  const all = plainRows(summary.sections, 'block');
  const rows = all.slice(0, ROW_LIMIT);
  if (rows.length === 0) return null;

  // A machine in observe / audit mode enforces nothing (fw#399): the title
  // and the footer say so, in the words `node9 posture` uses.
  const recordOnly = summary.policy?.recordOnly === true;
  const footer = recordOnly
    ? `→ ${levelOf(summary.policy?.mode)} mode: logged, not stopped`
    : isWired
      ? '→ blocked with your current settings'
      : savedSettings
        ? '→ blocked with your saved settings'
        : '→ blocked by default once node9 is on';

  return (
    <Box borderStyle="round" borderColor="red" paddingX={1} flexDirection="column" width={width}>
      <Text bold color="red" wrap="truncate-end">
        {recordOnly ? 'LOGGED ONLY (not enforced)' : 'NODE9 WOULD HAVE BLOCKED'}
        <Text dimColor>{topOf(rows.length, all.length)}</Text>
      </Text>
      <ActionRows rows={rows} bold />
      <Text dimColor wrap="truncate-end">
        {footer}
      </Text>
    </Box>
  );
}
