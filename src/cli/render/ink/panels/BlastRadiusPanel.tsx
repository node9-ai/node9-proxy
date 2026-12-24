// src/cli/render/ink/panels/BlastRadiusPanel.tsx
//
// Panel under the "High" band. Lists sensitive files an AI agent on
// this machine can read right now (filesystem-readable by the user's
// process). The machine score lives in `node9 posture` (fw#421); this
// panel lists facts only.
//
// Description is split on em-dash and only the noun phrase kept —
// blast.ts packs "RSA private key — grants SSH access to your
// servers" but the second clause overflows the column. Same fix the
// chalk renderPanelScorecard ships (commit 34320f6).

import React from 'react';
import { Box, Text } from 'ink';

import type { CompactInput } from '../../../commands/scan.js';
import { jailEffectOf } from '../../../../credential-files.js';
import { topOf } from './title-count.js';

// CompactInput.blast carries the BlastResult shape (envFindings is an
// array, not a count). Don't use BlastSnapshot — that's a separate
// dashboard-side type where envFindings is a number.
type BlastInput = CompactInput['blast'];

interface Props {
  blast: BlastInput;
  blastExposures: number;
  width: number;
}

/** Max path rows shown individually. 4 keeps the panel tight; typical
 *  dev machines have ≤5 paths. Overflow is signalled in the panel TITLE
 *  (`· top N of M`, see title-count.ts) — a `+N more` row was tried and
 *  removed to save vertical space. Env rows carry their own cap below. */
const ROW_LIMIT = 4;
/** Max env-var rows (matches the slice(0, 3) in the render). */
const ENV_ROW_LIMIT = 3;

/** What the shield does for the paths listed: it blocks key files and `.env`,
 *  and asks before token files. A result with no `jail` on its rows (built
 *  before the field existed) keeps the old wording. */
export function jailFooter(blast: BlastInput): string | null {
  if (blast.reachable.length === 0) return null; // env vars only: no path to jail
  const effect = jailEffectOf(blast.reachable);
  if (effect === 'review') return ' shield asks you before the agent reads these paths';
  if (effect === 'both') return ' shield blocks or asks you before the agent reads these paths';
  return ' shield blocks agent reads of these paths';
}

export function BlastRadiusPanel({
  blast,
  blastExposures,
  width,
}: Props): React.ReactElement | null {
  if (blastExposures === 0) return null;

  const shown =
    Math.min(blast.reachable.length, ROW_LIMIT) + Math.min(blast.envFindings.length, ENV_ROW_LIMIT);
  const footer = jailFooter(blast);

  return (
    <Box borderStyle="round" borderColor="yellow" paddingX={1} flexDirection="column" width={width}>
      <Text bold color="yellow">
        BLAST RADIUS
        <Text dimColor>{topOf(shown, blastExposures)}</Text>
      </Text>

      {blast.reachable.slice(0, ROW_LIMIT).map((path, i) => {
        const desc = path.description.split(' — ')[0].split(/—|--/)[0].trim();
        return (
          <Box key={i}>
            <Box width={3}>
              <Text color="red">✗</Text>
            </Box>
            <Box width={36}>
              <Text>{path.label}</Text>
            </Box>
            <Text dimColor>{desc}</Text>
          </Box>
        );
      })}

      {blast.envFindings.slice(0, 3).map((env, i) => (
        <Box key={`env-${i}`}>
          <Box width={3}>
            <Text color="yellow">⚠</Text>
          </Box>
          <Text>{env.key}</Text>
          <Text dimColor>{` (${env.patternName})`}</Text>
        </Box>
      ))}

      {/* No `… +N more` row — the subset signal lives in the panel
       *  title (`· top N of M`) so the panel stays one row tighter.
       *  The severity band above carries the totals as well. */}
      {footer ? (
        <Box>
          <Text dimColor>{'→ '}</Text>
          <Text bold color="cyan">
            project-jail
          </Text>
          <Text dimColor>{footer}</Text>
        </Box>
      ) : null}
    </Box>
  );
}
