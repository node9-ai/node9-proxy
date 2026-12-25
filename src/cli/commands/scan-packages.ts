// The installs in history the local malicious-package index could not settle.
//
// `node9 scan` judges history offline, so on a machine with no index (the
// first `npx node9-ai scan`) every past install went unchecked, and nothing in
// the report said so. After the walk the scan now asks the advisory service
// once for each distinct package it found, judges those calls again with the
// answers, and says how many installs it still could not check.
//
// What leaves the machine is what the install gate's own online lookup sends:
// registry package names and pinned versions. It follows the gate's switches
// (`policy.packageCheck.enabled`, `onlineFallback`), per project. A name that
// may belong to a private registry is not sent (check.ts, `privateNames`);
// the other names of the same command are. That is read again at the moment
// of sending: the answer stored with a cached transcript is as old as the
// entry, and a registry may have been configured since.
//
// A cached file keeps its pending installs, so the next run asks about them
// again without reading the transcript. An index synced later drops the cache
// (scan-cache.ts hashes its metadata) and the walk itself settles them.

import { indexSettles, privateNames } from '../../supply-chain/check';
import { queryOsvMalicious, type OnlineQuery } from '../../supply-chain/osv-online';
import { HistoryJudge, findingDedupKey, heldKey, type PendingPackageCall } from './scan-judge';
import type { ScanResult } from './scan';

/** At most this many distinct packages in one run. */
export const HISTORY_QUERY_CAP = 1000;
/** Names per request. The requests go out together, and one that fails costs
 *  its own names only. Measured 2026-12-25 for 1,000 names: 14.3 s in one
 *  request; in ten side by side, 4 to 5 s each with one at 14.4 s. */
export const HISTORY_BATCH = 100;
/** The hook's own limits (2.5 s, 1 MiB) are for one install. */
const HISTORY_LIMITS = { timeoutMs: 15_000, maxBytes: 8 * 1024 * 1024 };

export type NotCheckedReason =
  'lookup-off' | 'private-registry' | 'over-cap' | 'not-stored' | 'no-answer';

export interface HistoryPackages {
  /** Install calls the local index could not settle on the first reading. */
  pending: number;
  /** Distinct packages the advisory service answered for. */
  answered: number;
  /** Install calls still not checked against the malicious-package list. */
  notChecked: number;
  /** Install calls the second reading turned into a finding. */
  found: number;
  /** Why the rest was not checked, when one reason covers all of it. */
  reason?: NotCheckedReason;
}

const keyOf = (q: OnlineQuery): string => `${q.ecosystem}\0${q.name}\0${q.version ?? ''}`;

function forget(counts: Record<string, number> | undefined): void {
  if (!counts?.['package-registry']) return;
  if (--counts['package-registry'] <= 0) delete counts['package-registry'];
}

/**
 * Settle the pending installs of a run. `scans`: the per-agent results,
 * before they are merged; findings are added to the scan they belong to.
 * Null when history had no such install. Never throws: a failed request
 * leaves the installs "not checked".
 */
export async function resolveHistoryPackages(
  scans: ScanResult[],
  opts: { query?: typeof queryOsvMalicious } = {}
): Promise<HistoryPackages | null> {
  const total = scans.reduce((n, s) => n + (s.pendingPackages?.length ?? 0), 0);
  if (total === 0) return null;
  const judge = new HistoryJudge();
  const lookupOn = (cwd: string | undefined): boolean => {
    const cfg = judge.configFor(cwd).policy.packageCheck;
    return !!cfg?.enabled && cfg.onlineFallback;
  };

  // Per call: which of its names a public service may be asked about. Held
  // back when the first reading said so, or when the registries say so now.
  const sendable = new Map<PendingPackageCall, (q: OnlineQuery) => boolean>();
  const canSend = (p: PendingPackageCall, q: OnlineQuery): boolean => !!sendable.get(p)?.(q);

  // The distinct queries worth sending: allowed for their project, public,
  // and not something the local index settles by now.
  const wanted = new Map<string, OnlineQuery>();
  for (const scan of scans)
    for (const p of scan.pendingPackages ?? []) {
      if (!p.call.input || !lookupOn(p.call.cwd)) continue;
      if (p.publicOnly || p.heldBack) {
        const held = new Set(p.heldBack ?? []);
        const isPrivate = await privateNames(
          typeof p.call.input.command === 'string' ? p.call.input.command : '',
          p.call.cwd,
          judge.configFor(p.call.cwd).policy.packageCheck?.internal
        );
        sendable.set(p, (q) => !held.has(heldKey(q)) && !isPrivate(q.ecosystem, q.name));
      }
      for (const q of p.queries) if (!indexSettles(q) && canSend(p, q)) wanted.set(keyOf(q), q);
    }
  const sent = [...wanted.values()].slice(0, HISTORY_QUERY_CAP);
  const sentKeys = new Set(sent.map(keyOf));
  const answers = new Map<string, string[]>();
  const batches: OnlineQuery[][] = [];
  for (let i = 0; i < sent.length; i += HISTORY_BATCH)
    batches.push(sent.slice(i, i + HISTORY_BATCH));
  const replies = await Promise.allSettled(
    batches.map((b) => (opts.query ?? queryOsvMalicious)(b, HISTORY_LIMITS))
  );
  replies.forEach((r, n) => {
    // No answer: those installs stay "not checked", and the report says so.
    if (r.status !== 'fulfilled' || !r.value) return;
    r.value.forEach((ids, i) => answers.set(keyOf(batches[n][i]), ids));
  });

  const out: HistoryPackages = {
    pending: total,
    answered: answers.size,
    notChecked: 0,
    found: 0,
  };
  const reasons = new Set<NotCheckedReason>();
  for (const scan of scans) {
    const seen = new Set(scan.findings.map(findingDedupKey));
    for (const p of scan.pendingPackages ?? []) {
      const r = await judge.rejudgePackages(p, (q) => answers.get(keyOf(q)), scan, seen);
      if (r.found) out.found++;
      // Checked when every query it needs has an answer, from the service or
      // from an index that arrived since the file was judged.
      if (p.queries.every((q) => answers.has(keyOf(q)) || indexSettles(q))) {
        // No longer an input the forecast could not reproduce.
        if (!r.unknown) {
          forget(scan.unknownInputs);
          forget(scan.policy?.unknownInputs);
        }
        continue;
      }
      out.notChecked++;
      reasons.add(
        !p.call.input
          ? 'not-stored'
          : !lookupOn(p.call.cwd)
            ? 'lookup-off'
            : p.queries.some((q) => !answers.has(keyOf(q)) && !indexSettles(q) && !canSend(p, q))
              ? 'private-registry'
              : p.queries.some((q) => wanted.has(keyOf(q)) && !sentKeys.has(keyOf(q)))
                ? 'over-cap'
                : 'no-answer'
      );
    }
  }
  if (reasons.size === 1) out.reason = [...reasons][0];
  return out;
}
