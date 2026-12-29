// src/ci-check/types.ts
// Types for `node9 scan-repo` / `node9 ci-check` — the repo agent-security scan.
//
// This scans a repo's AGENT-SECURITY SURFACE (committed .claude/.mcp.json/agentic
// workflows), NOT the machine (a CI runner is ephemeral). Config-only + static:
// it never fetches or executes repo *content*, only parses committed config.
//
// Severity mirrors the posture Severity so renderers/consumers stay consistent.

import type { Severity } from '../posture/types';
import type { Route } from './route';
import type { Tier } from './tier';

export type { Severity };

/** The six governed dimensions (same taxonomy as PolicyStudio / posture). */
export type Dimension = 'workflows' | 'toolRules' | 'mcp' | 'data' | 'files' | 'instructions';

export interface CiFinding {
  /** Which check produced it, e.g. 'CI-2'. */
  check: string;
  /** Stable rule id, e.g. 'CI-3.mcp-unpinned'. Unlike `check` this is granular enough
   *  to identify ONE finding kind, and unlike `title` it never changes with severity or
   *  wording — so it is the half of the identity that survives a rewrite of the copy.
   *  CI-5 diffing, suppression and any external report format key off this. */
  rule: string;
  dimension: Dimension;
  severity: Severity;
  /** One-line headline naming the exposure, e.g.
   *  'Injectable agent workflow — untrusted PR head checked out to root'. */
  title: string;
  /** Repo-relative file the finding anchors to. */
  file: string;
  /** 1-indexed line, when known. */
  line?: number;
  /** The signals that fired + the mitigations seen — the "why this severity"
   *  transparency that makes the nuance auditable (the anti-cry-wolf record). */
  signals: string[];
  mitigations?: string[];
  /** The concrete fix. */
  fix: string;
  /** What this finding points at WITHIN the file — an MCP server name, a hook command.
   *  Empty for a file-level finding (one per file). Together with `rule` and `file` this
   *  is the finding's identity across two scans. MUST be derived from repo content only:
   *  a blob SHA, a PR number or a run id would break the identity on rebase and would not
   *  port to a non-GitHub host. */
  locator?: string;
  /** Disambiguates two findings that are otherwise identical within one file (e.g. the
   *  same hook command registered twice). 0 for the first occurrence; assigned by the
   *  scan, never by a check. */
  ordinal?: number;
  /** Set when a committed `.node9-ignore.json` entry covers this finding. The finding stays
   *  in the output and the comment (marked, counted) and is excluded from `worst` and the
   *  gate. `key` is the entry's readable identity, so a diff can ask whether the suppression
   *  existed in the base. */
  suppressed?: { reason: string; key: string; expires?: string };
  /** Whether it counts (tier.ts): `alert` sets the result; `review` is listed under "Worth a look";
   *  `note` is information. Not part of the finding's identity. */
  tier?: Tier;
  /** The worse form of the same statement at one severity: a broad allow list with no deny
   *  backstop, a full-access Codex sandbox. Both forms are medium since fw#481 S1, so severity
   *  no longer tells them apart; CI-5 reads plain -> widened on the same finding as guardrail
   *  erosion, as it did when the worse form was high. Not part of the finding's identity. */
  widened?: boolean;
  /** The config file sits under a test, fixture or example tree (fw#481 S2): no agent loads it
   *  when the repository root is opened, so the finding is listed for review, not counted.
   *  Not part of the finding's identity. */
  fixtureTree?: boolean;
  /** The finding in plain words (explain.ts), for the kinds most readers meet. `signals` stay
   *  the technical record. Not part of the finding's identity or its evidence. */
  explain?: Explain;
  /** The family of the check in plain words ("Agent settings"), shown beside the rule id.
   *  Not part of the finding's identity. */
  family?: string;
  /** For a review item: the one question that tells a reader what to confirm (tier.ts).
   *  Not part of the finding's identity. */
  question?: string;
}

/** What a finding means, in plain words. Repository text appears only inside code spans. */
export interface Explain {
  headline: string;
  happens: string;
  saw: string[];
  fix: string[];
  /** Who the finding applies to, in one sentence. */
  applies?: string;
  /** Why the finding has the severity it has, in one or two sentences. */
  severity?: string;
  /** A block the reader can paste, built from the file. `code` is repository text and is
   *  only ever shown as code. */
  fixCode?: { title: string; code: string; note?: string };
}

/** How one finding relates to the base scan. `escalated` is a finding that already
 *  existed and got WORSE — guardrail erosion, which is the thing CI-5 was designed to
 *  catch and which neither `added` nor `unchanged` describes. */
export type DiffStatus = 'added' | 'removed' | 'unchanged' | 'escalated';

export interface EscalatedFinding {
  finding: CiFinding;
  from: Severity;
  to: Severity;
}

/** Whether the base side of a diff is trustworthy. `incomplete` (the base scan ran but
 *  could not read every file) and `did-not-run` are NOT the same as a clean base: both
 *  make every unseen finding look introduced, so both degrade to the absolute answer. */
export type BaseState = 'ok' | 'incomplete' | 'did-not-run';

export interface ScanDiff {
  base: BaseState;
  added: CiFinding[];
  removed: CiFinding[];
  unchanged: CiFinding[];
  escalated: EscalatedFinding[];
  /** Worst severity this PR is answerable for — the gate input. Worst of `added` +
   *  `escalated` when the base is trustworthy; the HEAD's absolute worst otherwise, so a
   *  base that could not run can never be rendered as "nothing new". */
  worstIntroduced: Severity | null;
  /** True when EITHER side could not read every file. A severity cannot express "we did
   *  not finish looking" — `worstIntroduced: null` on an incomplete scan is a statement
   *  about what we read, not about the change — so the third state is carried separately
   *  and no consumer may render an incomplete diff as a pass. */
  incomplete: boolean;
  /** Why the base scan was incomplete (its own notes); set only when `base` is `incomplete`. */
  baseUnread?: string[];
  /** Every head finding as the GATE must see it: a suppression added in the same change is
   *  dropped (introduced or escalated findings), and none is honoured when the base could not
   *  be read. The CLI replaces the result's findings with this view. */
  honoured: CiFinding[];
  /** Worst over `honoured` minus what is still suppressed — the DEFAULT gate's input
   *  (`fail-on-scope: all`). `worstIntroduced` is the narrow gate's. */
  worstAll: Severity | null;
}

/** A fetched agent-surface file. `content` is the raw text (never executed). */
export interface RepoFile {
  path: string;
  content: string;
  /** The check the reader routed this path to (route.ts), decided over the whole plan. Absent
   *  on hand-built trees; scanTree then routes by path itself. */
  route?: Route | null;
}

/** A symlink where agent configuration can live that the scan does not follow (K.4): it is
 *  absolute, climbs above the repository root, points at a folder that contains it, or leads
 *  into a dependency directory or another repository. The agent may load content no reviewer
 *  sees, so it is reported as a finding, not skipped. */
export interface UnfollowedLink {
  /** The path the agent opens. */
  path: string;
  /** The link that is not followed (the path itself, or a link on the way). */
  link: string;
  /** Its exact text. */
  text: string;
  why: string;
}

/** The subset of a repo we fetch — config only, never source. */
export interface RepoTree {
  /** github "owner/repo" or a local path label, for display. */
  source: string;
  files: RepoFile[];
  /** Non-fatal fetch notes (rate-limit, missing dir) — surfaced, never thrown. */
  notes: string[];
  /** Every blob path in the listing the surface was chosen from, when the reader had one
   *  (local walk, git ref, GitHub Trees). Lets a check decide "this hook names a file that
   *  is not committed" without a filesystem call. Absent on the root-list fallback. */
  paths?: string[];
  /** True only when `paths` is the WHOLE listing. A path missing from a truncated or
   *  capped listing is unknown, not absent, and no check may call it "missing". */
  pathsComplete?: boolean;
  /** Links where agent configuration can live that were not followed — each one a finding. */
  unfollowed?: UnfollowedLink[];
  /** The GitHub owner (user or org), when known: a source the same owner controls is not a
   *  third party (T.3). */
  owner?: string;
  /** The GitHub repository name, when known: a reusable workflow called by its full path
   *  (`<owner>/<repo>/.github/workflows/<f>@<ref>`) is in this tree when both match (gap 1). */
  repo?: string;
  /** C6-c: the agent jobs' GitHub environments that require a reviewer, when the reader asked
   *  GitHub (hosted scan, CLI by URL, the Action). Absent = not read. */
  environments?: { protected: string[] };
  /** fw#481 A9 part 2: scripts a start-up trigger runs that are over LARGE_STARTUP_SCRIPT, by
   *  path, with their size in bytes. The readers size them from the listing and never read or
   *  download them; the start-up check judges them by size. */
  largeScripts?: Record<string, number>;
}

export interface ScanResult {
  source: string;
  findings: CiFinding[];
  /** Files we actually inspected (so a clean result isn't confused with "didn't look"). */
  inspected: string[];
  notes: string[];
  /** Worst severity present, or null when clean. Drives exit code + headline. */
  worst: Severity | null;
  /** True when a note says something was not read (a limit, an unreadable file, a failed
   *  fetch: see incomplete.ts) — the scan did NOT look at everything, so `worst: null` must
   *  NOT be presented as "clean" (false assurance). */
  incomplete: boolean;
  /** Active entries from the repo's `.node9-ignore.json`, so a diff can compare them
   *  against the base's. Absent when there was no file. */
  suppressions?: {
    rule: string;
    file: string;
    locator?: string;
    reason: string;
    expires?: string;
  }[];
  /** How many findings above are marked suppressed. `worst` is computed over the rest. */
  suppressedCount?: number;
  /** A1: how many registry packages the agent surfaces name and how many were checked. Absent
   *  when the package step did not run (offline unit scans, `--no-package-check`). */
  packages?: {
    names: number;
    checked: number;
    capped: number;
    failed: number;
    /** Why `capped` names were left out when the scan meant to ask them. */
    stopped?: 'time' | 'failures' | 'limit';
    /** PR mode: names this change adds that got no answer from the registry. */
    unanswered?: string[];
  };
  /** PR mode: dependencies this change adds that got no answer from the registry. */
  unansweredDeps?: string[];
}

/** Severity rank for comparison / worst-of. Higher = worse. */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  advisory: 1,
};
