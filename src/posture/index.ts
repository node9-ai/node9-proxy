// src/posture/index.ts
// Orchestrates `node9 posture`: run all checks → score → assemble result.
// Phase 0 checks: secrets · egress · gate-bypass self-test.

import { postureCategoryOwasp } from '@node9/policy-engine';
import os from 'os';
import { checkSecrets } from './secrets';
import { checkEgress } from './egress';
import { checkGate } from './gate';
import { checkAgentPermissions } from './agent-permissions';
import { checkOutsideContent } from './outside-content';
import { checkAgentToAgent } from './agent-to-agent';
import { checkInstructionFiles } from './instruction-files';
import { checkSupplyChain } from './supply-chain';
import { checkPrivilege } from './privilege';
import { checkContainment } from './containment';
import { checkInbound } from './inbound';
import { checkCoverage } from './coverage';
import {
  checkData,
  checkApprovalConfig,
  checkToolGovernance,
  checkFiles,
  checkCost,
} from './governance';
import { scorePosture } from './score';
import { deriveHeadline } from './headline';
import { policySourceOf } from './remedy';
import { annotateCoverage } from './enforcement';
import { isUnguarded, machineView } from './first-run';
import type { CheckContext, Finding, PostureCheck, PostureResult } from './types';

export const POSTURE_CHECKS: PostureCheck[] = [
  { category: 'Secrets', run: checkSecrets },
  { category: 'Egress', run: checkEgress },
  { category: 'Approval gate', run: checkGate },
  { category: 'Agent permissions', run: checkAgentPermissions },
  { category: 'Outside content', run: checkOutsideContent },
  { category: 'Agent-to-agent', run: checkAgentToAgent },
  { category: 'Supply chain', run: checkSupplyChain },
  { category: 'Instruction files', run: checkInstructionFiles },
  { category: 'Privilege', run: checkPrivilege },
  { category: 'Isolation', run: checkContainment },
  { category: 'Inbound', run: checkInbound },
  // Report UI v2 · P3 — the governed-config dimensions (mirror PolicyStudio).
  { category: 'Data', run: checkData },
  { category: 'Approvals', run: checkApprovalConfig },
  { category: 'Tool governance', run: checkToolGovernance },
  { category: 'Files', run: checkFiles },
  { category: 'Cost', run: checkCost },
  { category: 'Coverage', run: checkCoverage },
];

export interface RunPostureOptions {
  home?: string;
  cwd?: string;
  agent?: string;
  /** See CheckContext.env. */
  env?: NodeJS.ProcessEnv;
}

/**
 * Drop findings flagged `redundantWhenOpen` that ended up OPEN — but only when
 * a Coverage finding is present to carry the "node9 isn't enforcing" message.
 * Avoids double-surfacing the same root cause (e.g. egress locked but not
 * wired → Coverage already reports the enforcement gap). Exported for tests.
 */
export function dropEnforcementRedundant(findings: Finding[]): Finding[] {
  const coveragePresent = findings.some((f) => f.category === 'Coverage');
  if (!coveragePresent) return findings;
  return findings.filter((f) => !(f.redundantWhenOpen && f.coverage?.state === 'open'));
}

/**
 * Run a set of checks with per-check isolation: a check that throws is recorded
 * in `erroredCategories` and never crashes the report. Exported so the
 * isolation is directly testable.
 */
export async function runChecks(
  checks: PostureCheck[],
  ctx: CheckContext
): Promise<{ findings: Finding[]; passedCategories: string[]; erroredCategories: string[] }> {
  const findings: Finding[] = [];
  const passedCategories: string[] = [];
  const erroredCategories: string[] = [];

  for (const check of checks) {
    try {
      const result = await check.run(ctx);
      if (result.length === 0) passedCategories.push(check.category);
      else findings.push(...result);
    } catch (err) {
      // One bad check (e.g. a malformed config reaching the policy engine)
      // must not nuke the whole scorecard — the report is the product.
      erroredCategories.push(check.category);
      if (process.env.NODE9_DEBUG) {
        console.error(`[posture] check "${check.category}" failed:`, (err as Error)?.message);
      }
    }
  }

  return { findings, passedCategories, erroredCategories };
}

export async function runPosture(opts: RunPostureOptions = {}): Promise<PostureResult> {
  const ctx: CheckContext = {
    home: opts.home ?? os.homedir(),
    cwd: opts.cwd ?? process.cwd(),
    agent: opts.agent,
    env: opts.env,
  };

  const {
    findings: rawFindings,
    passedCategories,
    erroredCategories,
  } = await runChecks(POSTURE_CHECKS, ctx);

  // Decide what node9 is already enforcing — at the real gating layer.
  // Best-effort: this runs OUTSIDE runChecks' per-check catch, so guard it — a
  // stranger's box (npx, no config) must get a scorecard, never a stack trace.
  try {
    await annotateCoverage(rawFindings, ctx);
  } catch {
    /* coverage stays unannotated; the rest of the scorecard still renders */
  }

  // Drop findings that are open ONLY because node9 isn't enforcing (Coverage
  // already reports that gap) — no double-surfacing.
  const guarded = dropEnforcementRedundant(rawFindings);
  // node9 was never set up here: only the rows that are true without it are
  // scored and shown (first-run.ts). Everyone else gets the full report.
  // The key is read from the process too: the daemon passes an empty `env`
  // for the checks and ships what this returns.
  const view = isUnguarded(guarded, ctx.home, { ...process.env, ...ctx.env })
    ? machineView(
        guarded,
        passedCategories,
        POSTURE_CHECKS.map((c) => c.category),
        ctx.home
      )
    : null;
  const findings = view?.findings ?? guarded;
  // Every finding names its OWASP risk, from the one table the catalog uses
  // (node9Firewall#320): `node9 owasp` and the dashboard group rows by it.
  for (const f of findings) f.owasp ??= postureCategoryOwasp(f.category);

  const { score, tier } = scorePosture(findings, POSTURE_CHECKS.length);
  const policySource = policySourceOf(ctx.cwd);

  return {
    agent: opts.agent ? `${opts.agent} on this host` : 'agent on this host',
    findings,
    passedCategories: view?.passedCategories ?? passedCategories,
    erroredCategories,
    headline: deriveHeadline(findings, policySource),
    score,
    tier,
    checksRun: POSTURE_CHECKS.length,
    policySource,
    ...(view && { unguarded: view.unguarded }),
  };
}

export type { PostureResult, Finding } from './types';
