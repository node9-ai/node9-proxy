// src/cli/render/ink/panels/ShieldsPanel.tsx
//
// "Recommended action" band panel. The scan replays the gate with the shields
// that are ON: a shield that is off is never run over the history, so nothing
// here says what it would catch, nor that it has "no hits".
//
//   not installed: the one step that turns on everything the report shows.
//   installed:     the shields that are on, and the names of the others.

import React from 'react';
import { Box, Text } from 'ink';

import type { ScanSummary } from '../../../../scan-summary.js';
import { INSTALL_COMMAND, rollupByShield, settingsNote, shieldsNotRun } from '../../scan-derive.js';

interface Props {
  summary: ScanSummary;
  width: number;
  /** Gate testimony (policy.appliedShields, N6). Empty/omitted = no shield
   *  is on. */
  enabledShields?: string[];
  /** node9's hooks are in place here. Absent = not installed. */
  isWired?: boolean;
  /** The scan judged with settings found on the machine, not the defaults. */
  savedSettings?: boolean;
}

export function ShieldsPanel({
  summary,
  width,
  enabledShields = [],
  isWired,
  savedSettings,
}: Props): React.ReactElement {
  const enabled = new Set(enabledShields);
  const hits = rollupByShield(summary.sections).filter(
    (i) => i.totalCatches > 0 && enabled.has(i.shieldName)
  );
  const hitNames = new Set(hits.map((i) => i.shieldName));
  const quiet = [...enabled].filter((name) => !hitNames.has(name)).sort();
  const notRun = shieldsNotRun(enabled, isWired === true);

  return (
    <Box borderStyle="round" borderColor="cyan" paddingX={1} flexDirection="column" width={width}>
      <Text bold color="cyan">
        {isWired ? 'SHIELDS' : 'TURN ON NODE9'}
      </Text>

      {isWired ? null : (
        <>
          <Text bold color="cyan" wrap="truncate-end">{`→ ${INSTALL_COMMAND}`}</Text>
          <Text dimColor wrap="truncate-end">
            {'  ' + settingsNote(savedSettings === true)}
          </Text>
        </>
      )}

      {hits.map((impact) => (
        // Tense honesty (N6): `✓ enabled` is about now. Whether PAST events
        // were blocked is report's claim, not scan's.
        <Box key={impact.shieldName}>
          <Box width={16}>
            <Text bold color="cyan">
              {impact.shieldName}
            </Text>
          </Box>
          <Box width={24}>
            <Text
              dimColor
            >{`catches ${impact.totalCatches} action${impact.totalCatches !== 1 ? 's' : ''}`}</Text>
          </Box>
          <Text bold color="green">{`✓ enabled`}</Text>
        </Box>
      ))}

      {quiet.length > 0 ? (
        <Text dimColor wrap="truncate-end">
          {'✓ active: ' + quiet.join(' · ') + '  (no hits in this history)'}
        </Text>
      ) : null}

      {notRun.length > 0 ? (
        <Text dimColor>{'  Optional, not scanned: ' + notRun.join(' · ')}</Text>
      ) : null}
    </Box>
  );
}
