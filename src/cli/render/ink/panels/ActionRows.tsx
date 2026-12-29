// src/cli/render/ink/panels/ActionRows.tsx
//
// The rows of the "would have blocked" and "would have asked you" panels: the
// action in plain words with its count, and under it the newest call that
// did it (a file, a site or a command, masked by exampleOf).

import React from 'react';
import { Box, Text } from 'ink';

import type { PlainRow } from '../../plain-checks.js';

interface Props {
  rows: PlainRow[];
  color?: string;
  bold?: boolean;
}

export function ActionRows({ rows, color, bold }: Props): React.ReactElement {
  return (
    <Box flexDirection="column">
      {rows.map((row, i) => (
        <Box key={i} flexDirection="column">
          <Box>
            <Box flexGrow={1} paddingRight={1}>
              <Text color={color} bold={bold} wrap="truncate-end">
                {row.label}
              </Text>
            </Box>
            <Box flexShrink={0}>
              <Text bold>{`×${row.count}`}</Text>
            </Box>
          </Box>
          {row.example ? <Text dimColor wrap="truncate-end">{`  ${row.example}`}</Text> : null}
        </Box>
      ))}
    </Box>
  );
}
