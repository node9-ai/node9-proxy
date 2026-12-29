// src/cli/render/scan-json.ts
//
// Machine-readable output for `node9 scan --json`.
//
// Reuses src/scan-summary.ts ScanSummary (the same shape the daemon
// browser endpoint already serves) so we don't introduce a fourth
// data shape. Adds a thin envelope: a stable schemaVersion, a
// generated-at timestamp, the score band, and a top-level `totals`
// block hoisted for jq-friendly one-liners.
//
// Pure: no I/O, no chalk. Safe to unit-test.

import type { ScanResult } from '../commands/scan';
import type { ScanSummary } from '../../scan-summary';
import type { BlastResult } from '../commands/blast';
import type { AddonStanding } from '../../addons/standing-report';
import type { HistoryPackages } from '../commands/scan-packages';

/**
 * Wire schema for `node9 scan --json`. schemaVersion is locked at 1;
 * additive changes to ScanSummary or BlastResult propagate through
 * automatically. A breaking rename or removal must bump schemaVersion.
 */
export interface ScanJsonOutput {
  /** 2 since fw#421 P3: `score`, `band` and `blast.score` are gone; the
   *  machine score is `node9 posture --json`. */
  schemaVersion: 2;
  generatedAt: string; // ISO 8601
  isWired: boolean; // node9 hooks installed in any agent's settings
  /** Convenience block — same numbers as summary.byVerdict, hoisted. */
  totals: {
    blocked: number;
    review: number;
    /** Calls the gate recorded and let through. Not part of `review`. */
    noted: number;
    leaks: number;
    /** Values that only a name beside them calls a secret. Not in `leaks`. */
    possibleSecrets: number;
    canaries: number;
    loops: number;
    blastExposures: number;
  };
  /** Full scan summary — sections, agents, leaks, loops, etc. */
  summary: ScanSummary;
  /** Reachable credentials + env findings the user has on disk. */
  blast: {
    reachable: BlastResult['reachable'];
    envFindings: BlastResult['envFindings'];
  };
  /** The add-ons installed now, what the add-on checks found for them and
   *  what nobody checked (addons/standing-report.ts). Not from the history.
   *  Additive; absent when the caller has no reading of them. */
  addons?: AddonStanding;
  /** Installs in history the local malicious-package index could not settle:
   *  how many, how many distinct packages the advisory service answered for,
   *  and how many calls stayed unchecked. Absent when history had none. */
  packageInstalls?: HistoryPackages;
}

export interface BuildScanJsonInput {
  scan: ScanResult;
  summary: ScanSummary;
  blast: BlastResult;
  addons?: AddonStanding;
  packageInstalls?: HistoryPackages;
  isWired: boolean;
  /** ISO 8601. Injected for testability. */
  generatedAt: string;
}

export function buildScanJson(input: BuildScanJsonInput): ScanJsonOutput {
  const { summary, blast, isWired, generatedAt } = input;
  return {
    schemaVersion: 2,
    generatedAt,
    isWired,
    totals: {
      blocked: summary.byVerdict.blocked,
      review: summary.byVerdict.supervised,
      noted: summary.byVerdict.noted ?? 0,
      leaks: summary.byVerdict.leaks,
      possibleSecrets: summary.byVerdict.possibleSecrets ?? 0,
      canaries: summary.byVerdict.canaries,
      loops: summary.byVerdict.loops,
      blastExposures: blast.reachable.length + blast.envFindings.length,
    },
    summary,
    blast: {
      reachable: blast.reachable,
      envFindings: blast.envFindings,
    },
    ...(input.addons ? { addons: input.addons } : {}),
    ...(input.packageInstalls ? { packageInstalls: input.packageInstalls } : {}),
  };
}
