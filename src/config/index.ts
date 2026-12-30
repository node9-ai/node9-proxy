import type { ToolInspection } from '@node9/policy-engine';
// src/config/index.ts
// Config types, constants, and runtime config loading.
// Kept separate from core.ts policy logic so tests can import config types
// without pulling in the full authorization stack.
import { addonPolicyEnforces, parseAddonPolicy, type AddonPolicy } from '../addons/policy';
import { sanitizeSpendBudget, type SpendBudgetStatus } from '../auth/spend-budget';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { sanitizeConfig } from '../config-schema';
import { readActiveShields, readShieldOverrides, getShield } from '../shields';
import {
  resolveManagedMode,
  applyManagedEgress,
  applyManagedDlp,
  applyManagedApprovers,
  applyManagedCommandChecks,
  COMMAND_CHECK_ORDER,
  COMMAND_CHECK_KEYS,
  CLASS_B_COMMAND_CHECKS,
  strictestOf,
} from './managed';
import { pathRules } from '../shields/build';
import { readJailPaths, USER_JAIL_SHIELD } from '../shields/jail';
import { normalizeHost } from '../auth/trusted-hosts';

// SmartCondition + SmartRule are now defined in @node9/policy-engine.
// Re-exported here so existing import paths (`from '../config'`) keep
// working unchanged across the codebase. The local `import type` lets
// the rest of this file reference SmartRule by bare name.

export type { SmartCondition, SmartRule } from '@node9/policy-engine';
import type { SmartRule } from '@node9/policy-engine';
import { GENERAL_ACTION_RULES } from '@node9/policy-engine';
import {
  BUILTIN_DANGEROUS_WORDS,
  CHECK_VERDICT_RANK,
  resolveCheckMap,
  catalogSettingsFromConfig,
  isVerdict,
  configurableValues,
  isModeValue,
  isRecordOnly,
  LEVELS,
  levelOf,
  levelChecks,
  levelPackageSignals,
  isKnobGoverned,
  knobStatedChecks,
  checkToLegacyPolicy,
  tuningFromLegacyPolicy,
  type LegacyPolicyKnobs,
  type CatalogSettings,
  type Verdict,
} from '@node9/policy-engine';
import { isV2File, v2ToLegacy } from './v2';
import { floorProjectLayer } from './project-floor';
import { classifySsrf, normalizeTrustedEntry } from '@node9/policy-engine';
// The trusted shield catalog. A cloud-mandated shield resolves its body from
// here directly, never a user ~/.node9/shields/<name>.json that shadows the
// builtin (B1: a mandate's rules must come from the fleet, not the dev's file).
import { BUILTIN_SHIELDS } from '@node9/policy-engine';
import { safeApiUrl, DEFAULT_API_URL } from '../auth/api-url';

/**
 * A tier-1 address has no allow path, for ANY layer: not the local file, not a
 * repository, and not the dashboard. An org admin can widen most things, but
 * exempting the cloud metadata endpoint is the one thing the floor exists to
 * stop, so the same filter runs on the managed values too.
 *
 * Never throws: getConfig runs on every hook call, and a config error that
 * breaks every tool call is worse than the misconfiguration it reports.
 */
export function sanitizeSsrfAllow(entries: string[], source: string): string[] {
  const kept: string[] = [];
  for (const entry of entries) {
    // A range is classified by its BASE address. `169.254.0.0/16` is entirely
    // link-local and can never release anything, so it is dropped for the same
    // reason a bare protected address is: an entry listed as in force that
    // does nothing is worse than a refusal.
    //
    // The limit, stated rather than hidden: this classifies the base, not
    // every address in the range. `100.64.0.0/10` is kept even though Alibaba's
    // metadata endpoint sits inside it — and that is safe because the floor's
    // `m.overridable` guard is per address, so the endpoint stays blocked with
    // the whole range exempted (exempt-range.spec.ts E2). Refusing such a
    // range would mean walking it.
    const base = entry.includes('/') ? entry.slice(0, entry.indexOf('/')).trim() : entry;
    const m = classifySsrf(base);
    if (m && !m.overridable) {
      const what = entry.includes('/')
        ? 'covers only protected addresses'
        : 'is a protected address';
      process.emitWarning(
        `[node9] ${source} ssrfAllow entry "${entry}" ${what} (${m.tier}) and cannot be exempted; ignoring it.`
      );
      continue;
    }
    kept.push(entry);
  }
  return kept;
}

export interface EnvironmentConfig {
  requireApproval?: boolean;
}

export interface Config {
  version?: string;
  settings: {
    mode: string;
    autoStartDaemon?: boolean;
    enableHookLogDebug?: boolean;
    approvalTimeoutMs?: number;
    approvalTimeoutSeconds?: number;
    flightRecorder?: boolean;
    auditHashArgs?: boolean;
    approvers: { native: boolean; browser: boolean; cloud: boolean; terminal: boolean };
    environment?: string;
    agentPolicy?: 'require_approval' | 'block_on_rules';
    /** Review-prompt delivery: 'ask' = agent's inline prompt, 'approver' = node9's
     *  own approver. Unset → smart default (see resolveAskMode in check.ts). */
    reviewChannel?: 'ask' | 'approver';
    /** True when reviewChannel came from the org's managed config (cloud sync).
     *  An admin-set value outranks the local --ask/--no-ask hook flag in
     *  resolveAskMode — the org lever must not be defeatable per-machine. */
    reviewChannelManaged?: boolean;
    /** When true, agents may call weakening MCP tools (shield_disable, approver_set).
     *  Default (unset): those tools refuse over MCP — a human runs them from the CLI. */
    mcpAllowWeakening?: boolean;
    cloudSyncIntervalHours?: number;
    /** Auto-wire reconciler (P3 2.6): when true, a newly-detected ungoverned MCP
     *  server is auto-wrapped through the gateway; default (false) = nudge only. */
    mcpAutoWrap?: boolean;
    /** node9-proxy#522 phase 4: when true, the daemon adds node9 to an agent
     *  that was installed after node9 (what `node9 agents add <id>` does), once,
     *  and says so; default (false) = it only tells the user. Read from the
     *  user's own config only, never from a project file. */
    agentAutoWire?: boolean;
    /** True when the "on" came from the workspace (managedConfig in the policy
     *  sync). Computed at load time, never read from a file. The workspace can
     *  only turn it on: its absence leaves the machine's own value alone. */
    agentAutoWireManaged?: boolean;
    /** Reconcile scan cadence in minutes (default 60, clamp 5-1440). A managed
     *  value from the dashboard overrides this. */
    mcpReconcileIntervalMinutes?: number;
    /** Days before an orphaned MCP pin is auto-removed (default 7, 0 = never). */
    mcpStaleAfterDays?: number;
    /** Outbox shipper (audit.log → SaaS batch ingest). */
    shipper: { enabled: boolean; intervalSeconds: number };
    hud?: {
      showEnvironmentCounts?: boolean;
    };
    /**
     * Cloud-pushed panic switch. When true, all review-verdict actions
     * are upgraded to block. Set by SaaS workspace's `isPanicMode` flag,
     * synced to the local cache, and applied in the orchestrator.
     * Never set by local user config — read-only from cloud.
     */
    panicMode?: boolean;
  };
  policy: {
    sandboxPaths: string[];
    dangerousWords: string[];
    ignoredTools: string[];
    toolInspection: ToolInspection;
    /**
     * RESOLVED output: the `toolInspection` entries a repository-carried
     * node9.config.json contributed. Kept apart from the trusted map because
     * that file is agent-writable in-session: the resolver lets it add a shell
     * tool or field but never remap a recognized executor away from shell.
     */
    projectToolInspection?: ToolInspection;
    smartRules: SmartRule[];
    /**
     * RESOLVED output, never user input: the shields the shield layer
     * actually applied to smartRules on this load (local ∪ cloud-mandated,
     * minus any whose body failed to resolve — a fail-closed mandate is
     * deliberately absent). This is the gate's own testimony of "what is
     * running"; renderers (scan/posture) must read THIS, never
     * shields.json or rules-cache.json directly, or local/cloud divergence
     * re-creates the false "needs shield" (N6). Overwritten on every
     * getConfig(); a value in a config file is ignored by construction.
     */
    appliedShields?: string[];
    dlp: {
      enabled: boolean;
      scanIgnoredTools: boolean;
      // Realtime PII gating for high-signal PII (SSN, Credit Card) in tool args.
      // 'block' (default): deny the tool call in realtime when SSN/Credit Card
      // appears.
      // 'off': the detector NEVER RUNS. The gate reads `dlp.pii === 'block'`
      // before calling detectArgsPii (auth/orchestrator.ts), so 'off' is not
      // "detect without blocking": nothing is detected at all.
      // Default flipped to 'block' 2026-09-22: shipping the PII detector
      // switched off protects nobody. An org that legitimately handles PII
      // sets 'off' from the dashboard, which wins outright on a keyed machine.
      pii?: 'off' | 'block';
      // What a REVIEW-severity DLP match does (review-ask-inline-v2-spec.md):
      // 'review' (default): flag for human review (v2: inline ask by default).
      // 'block': upgrade to a hard block at the DLP gate — the admin's "if DLP
      // matters, set it to block" lever. Block-severity patterns always block.
      reviewAction?: 'review' | 'block';
    };
    // Command-checks governance (command-checks-governance-spec.md): knobs for
    // the built-in detections' REVIEW-severity findings only. Absent = today's
    // defaults (review). Class-B keys (evalDynamic, pipeChainHigh) have no
    // 'off'. Block-severity findings have NO key — non-weakenable.
    commandChecks?: {
      inlineExec?: 'off' | 'review' | 'block';
      rmAdvisory?: 'off' | 'review' | 'block';
      chmod?: 'off' | 'review' | 'block';
      sqlDdl?: 'off' | 'review' | 'block';
      evalDynamic?: 'review' | 'block';
      pipeChainHigh?: 'review' | 'block';
    };
    // Egress / destination control (GAP-5). Gates WHERE network tools send data
    // (curl/wget/scp/ssh/nc). Opt-in: enabled=false by default. `mode` is the
    // verdict for an unknown host; allow/deny are host globs ("*.github.com").
    egress: {
      enabled: boolean;
      mode: 'off' | 'review' | 'block';
      allow: string[];
      deny: string[];
      allowPrivate: boolean;
      ssrfAllow?: string[];
      ssrfStrict?: boolean;
    };
    loopDetection: {
      enabled: boolean;
      threshold: number;
      windowSeconds: number;
    };
    // behavior.cost-budget (node9Firewall#427): the ceilings, in USD. Either
    // or both; absent means the check has nothing to judge.
    costBudget: { sessionUSD?: number; dayUSD?: number };
    // behavior.spend-budget (node9Firewall#427): the owner's monthly budget
    // status, from the managed config only (the server computes it).
    spendBudget?: SpendBudgetStatus;
    // Indirect-prompt-injection scanning of TOOL OUTPUT (gap1 v2). Opt-in:
    // enabled=false by default — shipping it changes no behavior until a user
    // turns it on. `minConfidence` is the actionable threshold (low is by
    // design never actionable, so it is not a valid gate). `allow` exempts
    // specific canonical tool names whose output should never be scanned.
    injectionScan: {
      enabled: boolean;
      minConfidence: 'medium' | 'high';
      allow: string[];
    };
    // Package check before install (src/supply-chain). A shell command that
    // installs or runs registry packages (npm/pnpm/yarn/bun/npx, pip/uv/
    // poetry) is checked against the local OSV malicious-package index, with
    // OSV online as a fallback. Known malicious → `onMalicious`; a version
    // published under `maxAgeHours` → `newPackage`; an npm install script →
    // `installScript` (each review or off); a name that looks like a popular
    // one, does not exist, or was removed as malicious → `lookalike`
    // (node9Firewall#385 wave 3). `allow` holds package-name globs
    // that are never checked. `internal` holds the globs of the company's own
    // packages (`@acme/*`, `acme-*`): a name that matches is compared with the
    // local index and never sent to a registry or to OSV, and with a list
    // every other name is looked up even behind a private registry
    // (supply-chain/check.ts). A failed lookup always allows and is recorded
    // in hook-debug.log. The 2.27.0 key `registrySignals` (one boolean for
    // the registry signals) is still read: false turns newPackage,
    // installScript and lookalike off, true changes nothing.
    packageCheck: {
      enabled: boolean;
      onMalicious: 'block' | 'review';
      newPackage: 'review' | 'off';
      maxAgeHours: number;
      installScript: 'review' | 'off';
      lookalike: 'review' | 'off';
      establishedAge: 'review' | 'off';
      onlineFallback: boolean;
      allow: string[];
      internal: string[];
    };
    skillPinning: {
      enabled: boolean;
      mode: 'warn' | 'block';
      roots: string[];
    };
    // The gateway's scan of MCP tool definitions before the agent sees them
    // (node9Firewall#342). `log` records what it finds and shows it on the
    // server's Add-ons row; `block` also refuses a catalog with injected
    // instructions, a secret, or one it could not read to the end.
    mcpDefinitions: { mode: 'off' | 'log' | 'block' };
    // fw#318: a session that READ outside content (an email, a web page, an
    // issue) is exposed; its later sends are judged by destination. `spotlight`
    // frames every source result for the model; `afterExposure` is what a held
    // call does; `orgDomains` makes a send inside the organisation a log row;
    // `roles` overrides a tool's source/action/read role per server name.
    untrustedContent: {
      enabled: boolean;
      spotlight: boolean;
      afterExposure: 'ask-once' | 'ask-every-time' | 'log-only';
      /** node9Firewall#536: after a read of outside content, `carried` holds
       *  a write to the agent's memory only when its text repeats words or
       *  names a destination from the content read, or cannot be seen;
       *  `always` holds every one (what Strict does whatever this says). */
      memoryWrites: 'carried' | 'always';
      orgDomains: string[];
      roles: Record<string, Record<string, 'source' | 'action' | 'read'>>;
      /** fw#318 2b: destinations the workspace trusts ('email:x@y', 'host:h',
       *  'iban:..', 'account:..'), managed only; the developer's own list is
       *  the local trusted-recipients.json, read fresh by the gate. */
      trustedRecipients: string[];
    };
    // Pipe-chain trusted hosts — downgrades secret|curl-host exfil verdicts.
    // ONLY the managed source populates this list; when unmanaged, the policy
    // hook reads the local file directly via the fresh (TTL+mtime) getCachedHosts
    // path, so a `node9 trust add/remove` still propagates to long-lived
    // authorizers (the gateway) within seconds. trustedHostsManaged flags which
    // source is live so an empty managed list can CLEAR (not just no-op).
    trustedHosts: string[];
    trustedHostsManaged: boolean;
    // Managed MCP per-tool permissions { serverKey: { bareTool: allow|review|block } }.
    // Applied from the managed cache; enforced in the gateway authorize path.
    appPermissions: Record<string, Record<string, 'allow' | 'review' | 'block'>>;
    // Managed server links { serverKey: appSlug } (node9Firewall#390): a server
    // an admin said is an app is judged as that app at the gate.
    appLinks: Record<string, string>;
    // The workspace's approved list of add-ons (node9Firewall#376 item 6,
    // phase 3). Cloud-only: no local file writes it; undefined enforces nothing.
    addons?: AddonPolicy;
    // Task #22: org-mandated credential-jail paths (managedConfig.jailPaths).
    // They also expand into org:-prefixed smartRules, but the orchestrator's
    // file-tool guard needs the PATHS themselves: rules alone can't tell it
    // whether to stop a Read/Grep/Glob from taking the ignoredTools fast path.
    managedJailPaths: Array<{ path: string; verdict: 'block' | 'review' }>;
    /** Every jail path in force, local and managed, for the inline-code
     *  judge (node9Firewall#391). */
    jailPaths: string[];
    /**
     * RESOLVED output, never user input: every catalog check's value in
     * force, built from the legacy knobs above plus the explicit `checks` of
     * a v2 config file. The engine reads this map; `node9 checks` prints it.
     * Overwritten on every getConfig(); a value in a config file is ignored.
     */
    checks?: Record<string, Verdict>;
    /** Which file stated a check explicitly (v2 files only). Absent = the
     *  value came from a legacy knob or the catalog default. */
    checkSources?: Record<string, 'local' | 'project' | 'workspace'>;
  };
  environments: Record<string, EnvironmentConfig>;
  /** PR-2: 'workspace' = keyed (policy from the cloud); 'local' = the
   *  local stack (unkeyed, --local, named profiles). */
  policySource: 'workspace' | 'local';
  /** Which LAYER actually set the SSRF strict tier, as opposed to which layer
   *  governs policy in general. `node9 egress` prints this, and printing
   *  policySource there was a lie in both directions: a keyed machine whose
   *  workspace never mentioned the field showed the shipped default as a
   *  workspace decision, and an org-managed unkeyed machine showed an org
   *  decision as a local one. */
  ssrfStrictSource: 'workspace' | 'local' | 'default';
  /** fw#550 phase 0, computed at load time. `connected`: the machine is in a
   *  workspace (not `--local`). `kept`: its local policy still applies,
   *  because its owner is the workspace's only member. `ownRules`: the rules
   *  in ~/.node9/config.json that are not shipped defaults (a seeded file
   *  repeats the defaults), counted whether or not they apply. */
  localPolicy?: { connected: boolean; kept: boolean; ownRules: number };
  /** The node9.config.json of the working folder, when there is one
   *  (node9Firewall#445 item 2). `ignored`: key paths it stated that node9
   *  does not take from a project file, because they would lower protection
   *  or belong to the machine owner. `raised`: key paths that took effect.
   *  `workspace`: this machine follows its workspace's policy, so the whole
   *  file is ignored. Key paths only, never a value or a name from the file. */
  projectFile?: { path: string; ignored: string[]; raised: string[]; workspace?: boolean };
}

// Default Enterprise Posture
/*
export const DANGEROUS_WORDS = [
  'delete',
  'drop',
  'remove',
  'terminate',
  'refund',
  'write',
  'update',
  'destroy',
  'rm',
  'rmdir',
  'purge',
  'format',
];
*/
// Intentionally minimal — only words that are catastrophic AND never appear
// in legitimate code/content. Everything else is handled by smart rules,
// which can scope to specific tool fields and avoid false positives.
// The list itself lives in the engine's catalog (`commands.disk-destroy`), so
// the detector that attributes a hit to that check reads the same words.
export const DANGEROUS_WORDS: string[] = [...BUILTIN_DANGEROUS_WORDS];

/**
 * Config fields getConfig computes at load time: part of Config, never part of
 * the file. `node9 init` wrote them from DEFAULT_CONFIG from 2026-08-30 until
 * the first-run wizard, so the loader drops them silently instead of warning on
 * every run. They are never honored from a file: a local machine must not be
 * able to claim workspace-managed policy.
 */
export const RUNTIME_ONLY_CONFIG_KEYS = [
  'policySource',
  'ssrfStrictSource',
  'localPolicy',
  'projectFile',
] as const;

// A word that is a home directory, everything in one, or a hidden or personal
// folder directly in it. The engine's parsed reader (homeDeleteTarget) decides
// this for every command it can read; the pattern answers for the rest: a
// command read only in part, and `node9 <command>` typed at a terminal. Until
// 2026-12-30 it was any `~`, `$HOME`, `/root` or `/home/` in the text, so
// `rm -rf ~/old-project` was blocked as a delete of the home directory.
// The engine drops a pattern over 256 characters or with a quantifier inside a
// quantified group, and the rule with it (rm-home-folder.spec.ts).
const HOME_DELETE_TARGET_PATTERN =
  // the home directory, or the directory of all homes
  '(^|[\\s"\'=])(~[\\w.-]*|\\$\\{?HOME\\}?|/root|/home|/users|/(home|users)/[^/\\s"\']+)["\']?' +
  // nothing more, or `/` and one of: a hidden name (`.` and `..` too), a glob
  // with at most three plain characters before it, a personal folder, `x/..`
  '(|/|/["\']?(\\.[^\\s/"\']*|[^\\s/"\'.]{0,3}[*?[{(][^\\s/"\']*|' +
  '(docu|desk|down|pict|musi|movi|vide|libr|appl|publ|appd|oned|drop|snap)\\w*|' +
  '[^\\s"\']{1,99}/\\.\\.))/?\\*?["\']?([\\s;&|)<>`]|$)';

// 2. The Master Default Config
export const DEFAULT_CONFIG: Config = {
  version: '1.0',
  policySource: 'local',
  ssrfStrictSource: 'default',
  settings: {
    mode: 'standard',
    autoStartDaemon: true,
    // Off by default: this is a DEBUG facility, not part of the product's job.
    // When on, every tool call appends a row to ~/.node9/hook-debug.log, which
    // has no production reader and no size ceiling. Turn it on deliberately
    // (this setting, or NODE9_DEBUG=1) while investigating something.
    // Error breadcrumbs written from catch blocks are NOT gated by this and
    // keep working when it is off — see CLAUDE.md "Always write to
    // hook-debug.log in catch blocks that guard audit trail".
    enableHookLogDebug: false,
    approvalTimeoutMs: 120_000, // 120-second auto-deny timeout
    flightRecorder: true,
    auditHashArgs: true,
    approvers: { native: true, browser: false, cloud: false, terminal: true },
    cloudSyncIntervalHours: 5,
    shipper: { enabled: true, intervalSeconds: 20 },
  },
  policy: {
    sandboxPaths: ['/tmp/**', '**/sandbox/**', '**/test-results/**'],
    dangerousWords: DANGEROUS_WORDS,
    ignoredTools: [
      'list_*',
      'get_*',
      'read_*',
      'describe_*',
      'read',
      'glob',
      'grep',
      'ls',
      'notebookread',
      'notebookedit',
      'webfetch',
      'websearch',
      'exitplanmode',
      'askuserquestion',
      'agent',
      'task*',
      'toolsearch',
      'mcp__ide__*',
      'getDiagnostics',
    ],
    toolInspection: {
      bash: 'command',
      shell: 'command',
      run_shell_command: 'command',
      'terminal.execute': 'command',
      'postgres:query': 'sql',
    },
    smartRules: [
      // ── rm safety (critical — always evaluated first) ──────────────────────
      {
        name: 'block-rm-rf-home',
        tool: 'bash',
        conditionMode: 'all',
        conditions: [
          {
            field: 'command',
            op: 'matches',
            // Anchor rm as a shell command (not inside a string arg like a git commit message).
            value: '(^|&&|\\|\\||;)\\s*rm\\b[^;&|]*\\s(-[rRfF]*[rR][rRfF]*|--recursive)(\\s|$)',
          },
          {
            field: 'command',
            op: 'matches',
            value: HOME_DELETE_TARGET_PATTERN,
            flags: 'i',
          },
        ],
        verdict: 'block',
        reason: 'Recursive delete of home directory is irreversible',
        description:
          'The AI wants to recursively delete your home directory. This will permanently destroy all your personal files and cannot be undone.',
      },
      // ── SQL safety ────────────────────────────────────────────────────────
      {
        name: 'no-delete-without-where',
        tool: '*',
        conditions: [
          { field: 'sql', op: 'matches', value: '^(DELETE|UPDATE)\\s', flags: 'i' },
          { field: 'sql', op: 'notMatches', value: '\\bWHERE\\b', flags: 'i' },
        ],
        conditionMode: 'all',
        verdict: 'review',
        reason: 'DELETE/UPDATE without WHERE clause — would affect every row in the table',
        description:
          'The AI is running a SQL statement that will modify every row in the table — no WHERE filter was found. This could wipe or corrupt all your data.',
      },
      {
        name: 'review-drop-truncate-shell',
        tool: 'bash',
        conditions: [
          {
            field: 'command',
            op: 'matches',
            // Require a DB CLI in the command so grep/cat/echo of SQL strings don't trigger.
            value:
              '(^|&&|\\|\\||;|\\|)\\s*(psql|mysql|sqlite3|sqlplus|cockroach|clickhouse-client|mongo)\\b',
            flags: 'i',
          },
          {
            field: 'command',
            op: 'matches',
            value: '\\b(DROP|TRUNCATE)\\s+(TABLE|DATABASE|SCHEMA|INDEX)',
            flags: 'i',
          },
        ],
        conditionMode: 'all',
        verdict: 'review',
        reason: 'SQL DDL destructive statement inside a shell command',
        description:
          'The AI wants to drop or truncate a database table via the shell. This permanently deletes the table structure or all its data.',
      },
      // ── node9 itself ──────────────────────────────────────────────────────
      // The agent runs as the user, so a `node9 ...` command from Bash can
      // clear the session's taint or exposure, trust a destination or pause
      // the gate. Those are the user's own commands; from the agent they are
      // a review (fw#318 review finding 1).
      {
        name: 'review-node9-disarm',
        tool: 'bash',
        conditions: [
          {
            field: 'command',
            op: 'matches',
            // Single spaces on purpose: a nested `\\s+` inside the alternation
            // fails the engine's ReDoS check and the rule would be dropped.
            // `apps`: turning an app off, allowing one of its actions, or
            // linking a server to an app (the general checks leave it).
            value:
              '(^|&&|\\|\\||;)\\s*(npx )?node9 (session-(exposure|taint) clear|trust (add|(recipient|project) add)|pause|shield (disable|set)|apps (link|[a-z0-9-]{1,32} (off|[a-z]{1,32} allow))|egress allow|approver set)\\b',
            flags: 'i',
          },
        ],
        conditionMode: 'all',
        verdict: 'review',
        reason: 'node9 self-weakening command run by the agent',
        description:
          "The AI wants to run a node9 command that clears a session flag, trusts a destination, pauses the gate or weakens a shield. These are your commands to run, not the agent's.",
      },
      // ── Git safety ────────────────────────────────────────────────────────
      {
        name: 'review-force-push',
        tool: 'bash',
        conditions: [
          {
            field: 'command',
            op: 'matches',
            // Anchor git as a shell command so node -e / python -c scripts containing
            // "git push --force" as a string don't false-positive.
            value: '(^|&&|\\|\\||;)\\s*git\\s+push[^;&|]*(--force|--force-with-lease|-f\\b)',
            flags: 'i',
          },
        ],
        conditionMode: 'all',
        verdict: 'review',
        reason: 'Force push rewrites remote history — confirm this is intentional',
        description:
          'The AI wants to force push to a remote git branch. This rewrites shared history and can permanently destroy commits that teammates have already pulled.',
      },
      {
        name: 'review-git-destructive',
        tool: 'bash',
        conditions: [
          {
            field: 'command',
            op: 'matches',
            // Anchor git as a shell command so node -e / python -c scripts containing
            // "git reset --hard" as a string don't false-positive.
            value:
              '(^|&&|\\|\\||;)\\s*git\\s+(reset\\s+--hard|clean\\s+-[fdxX]|rebase\\b|tag\\s+-d|branch\\s+-[dD])',
            flags: 'i',
          },
          {
            field: 'command',
            op: 'notMatches',
            // Exclude recovery ops and routine branch-surgery (--onto) — these are not destructive.
            value: '\\bgit\\s+rebase\\s+--(abort|continue|skip|onto)\\b',
            flags: 'i',
          },
        ],
        conditionMode: 'all',
        verdict: 'review',
        reason: 'Destructive git operation — discards history or working-tree changes',
        description:
          'The AI wants to run a destructive git operation (reset, rebase, clean, or branch delete) that can permanently discard commits or uncommitted work.',
      },
      // ── Shell safety ──────────────────────────────────────────────────────
      {
        name: 'review-sudo',
        tool: 'bash',
        // The `run` reading: the word in text a command only prints, searches
        // for or stores (`grep -rn 'sudo ' docs`, a note written with a
        // heredoc) is not a sudo command (node9Firewall#536).
        conditions: [
          { field: 'command', op: 'matches', value: '\\bsudo\\s', flags: 'i', reading: 'run' },
        ],
        conditionMode: 'all',
        verdict: 'review',
        reason: 'Command requires elevated privileges',
        description:
          'The AI wants to run a command as root (sudo). Commands with root access can modify system files, install software, or change security settings.',
      },
      {
        name: 'review-curl-pipe-shell',
        tool: 'bash',
        conditions: [
          {
            field: 'command',
            op: 'matches',
            // Anchor curl/wget as a shell command so node -e scripts testing this
            // regex pattern don't self-match as a false positive.
            // Downloader and sink groups mirror the engine's DOWNLOAD_CMDS and
            // SHELL_INTERPRETERS; pipe-to-shell-vocabulary-drift.spec.ts fails if
            // either list gains a name this regex does not. The PowerShell sinks
            // carry \b so `iex` cannot match inside e.g. `iexplore`, and so does
            // `sh`, so a quoted body containing `| Shipment` is not a shell
            // (fw#372 X3, node9Firewall#332).
            value:
              '(^|&&|\\|\\||;)\\s*(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)[^|]*\\|\\s*(?:(ba|z|da|fi|c|k)?sh\\b|(?:iex|invoke-expression|powershell|pwsh)\\b)',
            flags: 'i',
          },
        ],
        conditionMode: 'all',
        verdict: 'block',
        reason: 'Piping remote script into a shell is a supply-chain attack vector',
        description:
          'The AI wants to download a script from the internet and run it immediately, without you seeing what it contains. This is one of the most common ways malware gets installed.',
      },
      // ── Actions in apps (node9Firewall#390) ───────────────────────────────
      // actions.money / actions.access / actions.publish: the action templates
      // on every MCP server no app shield claims, plus the shell publishing
      // rules. Review on the rule; the check value governs them (money is
      // recorded at Standard, asked at Strict).
      ...GENERAL_ACTION_RULES,
    ],
    dlp: { enabled: true, scanIgnoredTools: true, pii: 'block' },
    egress: {
      enabled: false,
      mode: 'review',
      allow: [],
      deny: [],
      allowPrivate: true,
      // The SSRF floor is always on and needs no default; these two only
      // widen or narrow it. See doc/roadmap/active/ssrf-floor-design.md.
      ssrfAllow: [],
      ssrfStrict: false,
    },
    loopDetection: { enabled: true, threshold: 5, windowSeconds: 120 },
    costBudget: {},
    injectionScan: { enabled: false, minConfidence: 'medium', allow: [] },
    packageCheck: {
      enabled: true,
      onMalicious: 'block',
      newPackage: 'review',
      maxAgeHours: 48,
      installScript: 'review',
      lookalike: 'review',
      establishedAge: 'off',
      onlineFallback: true,
      allow: [],
      internal: [],
    },
    skillPinning: { enabled: false, mode: 'warn', roots: [] },
    mcpDefinitions: { mode: 'log' },
    untrustedContent: {
      enabled: true,
      spotlight: true,
      afterExposure: 'ask-once',
      memoryWrites: 'carried',
      orgDomains: [],
      roles: {},
      trustedRecipients: [],
    },
    trustedHosts: [],
    trustedHostsManaged: false,
    appPermissions: {},
    appLinks: {},
    managedJailPaths: [],
    jailPaths: [],
  },
  environments: {},
};

// Known-safe build-artifact paths for `rm`. ONE definition, shared by the
// `allow-rm-safe-paths` waiver rule and — when the rm advisory is org-managed
// and therefore pinned — by the injected advisory's own `notMatches` condition.
// A pinned rule defeats array order, so the waiver can no longer shade it as a
// separate competing rule; folding the same pattern in keeps the false-positive
// reduction without a race (/code-review round 3).
const RM_SAFE_PATH_PATTERN =
  '(node_modules|\\bdist\\b|\\.next|\\bcoverage\\b|\\.cache|\\btmp\\b|\\btemp\\b|\\.DS_Store)(\\/|\\s|$)';

// Verdict strictness order — the one ladder for smart-rule verdicts, shared with
// the engine's VERDICT_RANK semantics (allow < review < block).
const VERDICT_ORDER = ['allow', 'review', 'block'] as const;

// Advisory rules — appended LAST in getConfig() so user-defined smart rules
// (project/global/shield) are evaluated first and can override them.
// This is the "Safe by Default" safety net: operations that are dangerous enough
// to require human review out-of-the-box, but where shields can upgrade the
// verdict to 'block' for teams that want stricter enforcement.
export const ADVISORY_SMART_RULES: SmartRule[] = [
  // ── rm safety ─────────────────────────────────────────────────────────────
  // tool: '*' so they cover bash, shell, run_shell_command, and Gemini's Shell.
  // Pattern '(^|&&|\|\||;)\s*rm\b' matches rm as a shell command (including in
  // chained commands like 'cat foo && rm bar') but avoids false-positives on 'docker rm'.
  {
    name: 'allow-rm-safe-paths',
    tool: '*',
    conditionMode: 'all',
    conditions: [
      { field: 'command', op: 'matches', value: '(^|&&|\\|\\||;)\\s*rm\\b' },
      { field: 'command', op: 'matches', value: RM_SAFE_PATH_PATTERN },
    ],
    verdict: 'allow',
    reason: 'Deleting a known-safe build artifact path',
  },
  {
    name: 'review-rm',
    tool: '*',
    conditions: [{ field: 'command', op: 'matches', value: '(^|&&|\\|\\||;)\\s*rm\\b' }],
    verdict: 'review',
    reason: 'rm can permanently delete files — confirm the target path',
    description:
      'The AI wants to delete files. Unlike moving to trash, rm is permanent — the files cannot be recovered without a backup.',
  },
  // ── SQL safety (Safe by Default) ──────────────────────────────────────────
  // These rules fire when an AI calls a database tool directly (e.g. MCP postgres,
  // mcp__postgres__query) with a destructive SQL statement in the 'sql' field.
  // The postgres shield upgrades these from 'review' → 'block' for stricter teams;
  // without a shield, users still get a human-approval gate on every destructive op.
  {
    name: 'review-drop-table-sql',
    tool: '*',
    conditions: [{ field: 'sql', op: 'matches', value: 'DROP\\s+TABLE', flags: 'i' }],
    verdict: 'review',
    reason: 'DROP TABLE is irreversible — enable the postgres shield to block instead',
    description:
      'The AI wants to drop a database table. This permanently deletes the table and all its data — there is no undo.',
  },
  {
    name: 'review-truncate-sql',
    tool: '*',
    conditions: [{ field: 'sql', op: 'matches', value: 'TRUNCATE\\s+TABLE', flags: 'i' }],
    verdict: 'review',
    reason: 'TRUNCATE removes all rows — enable the postgres shield to block instead',
    description:
      'The AI wants to truncate a database table, which instantly deletes every row. The table structure remains but all data is gone.',
  },
  {
    name: 'review-drop-column-sql',
    tool: '*',
    conditions: [
      { field: 'sql', op: 'matches', value: 'ALTER\\s+TABLE.*DROP\\s+COLUMN', flags: 'i' },
    ],
    verdict: 'review',
    reason: 'DROP COLUMN is irreversible — enable the postgres shield to block instead',
    description:
      'The AI wants to drop a column from a database table. This permanently removes the column and all its data from every row.',
  },
];

let cachedConfig: Config | null = null;

export function _resetConfigCache(): void {
  cachedConfig = null;
  // Round-3: do NOT clear the rules-cache memo or the log rate-limit here.
  // _resetConfigCache runs on the daemon's enforcement hot path (top of every
  // POST /check, daemon/server.ts) — nulling the memo there would make the F4
  // corruption fallback dead in the exact long-lived process it protects, and
  // zeroing the log timestamp would spam hook-debug.log every request. These
  // are last-known-GOOD process state, not ambient config; reset them only via
  // the explicit test hook below.
}

/**
 * Reads settings from the global config (~/.node9/config.json) only.
 * Intentionally does NOT merge project config — these are machine-level
 * preferences, not project policies.
 */
export function getGlobalSettings(): {
  mode: string;
  autoStartDaemon: boolean;
  slackEnabled: boolean;
  enableTrustSessions: boolean;
  allowGlobalPause: boolean;
} {
  try {
    const globalConfigPath = path.join(os.homedir(), '.node9', 'config.json');
    if (fs.existsSync(globalConfigPath)) {
      const raw = JSON.parse(fs.readFileSync(globalConfigPath, 'utf-8')) as Record<string, unknown>;
      // A v2 file keeps these under `device`; read it as the legacy shape.
      const parsed = (isV2File(raw) ? v2ToLegacy(raw).legacy : raw) as Record<string, unknown>;
      const settings = (parsed.settings as Record<string, unknown>) || {};
      return {
        // The engine's default is DEFAULT_CONFIG.settings.mode ('standard');
        // this used to say 'audit', so `GET /settings` reported a mode no
        // machine without a stated mode actually runs.
        mode: (settings.mode as string) || DEFAULT_CONFIG.settings.mode,
        autoStartDaemon: settings.autoStartDaemon !== false,
        slackEnabled: settings.slackEnabled !== false,
        enableTrustSessions: settings.enableTrustSessions === true,
        allowGlobalPause: settings.allowGlobalPause !== false,
      };
    }
  } catch {}
  return {
    mode: DEFAULT_CONFIG.settings.mode,
    autoStartDaemon: true,
    slackEnabled: true,
    enableTrustSessions: false,
    allowGlobalPause: true,
  };
}

/**
 * A rejected apiUrl means the credentials file or the environment named a
 * destination this machine may not send its device key to. Recorded rather than
 * thrown: getCredentials runs on the hook hot path and must never break a tool
 * call. The caller still gets the real endpoint, so the redirect simply fails.
 */
const rejectedApiUrlsSeen = new Set<string>();

function noteRejectedApiUrl(raw: unknown): void {
  // Once per offending value per process. getCredentials re-reads the file on
  // every call and runs on the hook path, so an unguarded append writes a line
  // per tool call: measured 25 lines from 25 calls. On a tampered machine that
  // is an unbounded disk fill in a log that is already tens of megabytes.
  const key = String(raw).slice(0, 200);
  if (rejectedApiUrlsSeen.has(key)) return;
  rejectedApiUrlsSeen.add(key);
  try {
    fs.appendFileSync(
      path.join(os.homedir(), '.node9', 'hook-debug.log'),
      `[${new Date().toISOString()}] REFUSED apiUrl, using the default instead: ${String(raw)
        .slice(0, 200)
        .replace(/[\r\n]+/g, ' ')}\n`
    );
  } catch {
    /* best effort: never break a tool call over a log write */
  }
}

export function getCredentials(): {
  apiKey: string;
  apiUrl: string;
  /** `node9 login --local` — the key is for audit/telemetry only and the
   *  machine PROMISED local policy control (PR-2 §0.1). A named profile is
   *  localOnly too (§0.11): profiles never policy-sync, so treating them as
   *  fully keyed would strand them on shipped defaults forever. Env keys
   *  (CI) have no localOnly channel — always fully keyed. */
  localOnly?: boolean;
} | null {
  // DEFAULT_API_URL is imported: see auth/api-url, which pins against it.
  if (process.env.NODE9_API_KEY) {
    return {
      apiKey: process.env.NODE9_API_KEY,
      // NODE9_API_URL is env, and a hook inherits the agent's env, so it is
      // no more trusted than the file below.
      apiUrl: safeApiUrl(process.env.NODE9_API_URL || DEFAULT_API_URL, noteRejectedApiUrl),
    };
  }
  try {
    const credPath = path.join(os.homedir(), '.node9', 'credentials.json');
    if (fs.existsSync(credPath)) {
      const creds = JSON.parse(fs.readFileSync(credPath, 'utf-8')) as Record<string, unknown>;
      const profileName = process.env.NODE9_PROFILE || 'default';
      const profile = creds[profileName] as Record<string, unknown> | undefined;

      // A key is a non-empty string. A truthy non-string (`{"apiKey": 123}`
      // from a hand-edited file) used to pass and go on the wire as
      // `Bearer 123`; the daemon's own reader refused it, and now this one does.
      if (typeof profile?.apiKey === 'string' && profile.apiKey.length > 0) {
        return {
          apiKey: profile.apiKey,
          apiUrl: safeApiUrl(profile.apiUrl || DEFAULT_API_URL, noteRejectedApiUrl),
          localOnly: profile.localOnly === true || profileName !== 'default',
        };
      }
      if (typeof creds.apiKey === 'string' && creds.apiKey.length > 0) {
        return {
          apiKey: creds.apiKey,
          apiUrl: safeApiUrl(creds.apiUrl || DEFAULT_API_URL, noteRejectedApiUrl),
          localOnly: creds.localOnly === true,
        };
      }
    }
  } catch {}
  return null;
}

/**
 * Returns true when a Slack API key is stored AND Slack is enabled in config.
 * Slack is the approval authority when this is true.
 */
export function hasSlack(): boolean {
  const creds = getCredentials();
  if (!creds?.apiKey) return false;
  return getGlobalSettings().slackEnabled;
}

/**
 * Returns the names of all saved profiles in ~/.node9/credentials.json.
 * Returns [] when the file doesn't exist or uses the legacy flat format.
 */
export function listCredentialProfiles(): string[] {
  try {
    const credPath = path.join(os.homedir(), '.node9', 'credentials.json');
    if (!fs.existsSync(credPath)) return [];
    const creds = JSON.parse(fs.readFileSync(credPath, 'utf-8')) as Record<string, unknown>;
    if (!creds.apiKey) return Object.keys(creds).filter((k) => typeof creds[k] === 'object');
  } catch {}
  return [];
}

export function getActiveEnvironment(config: Config): EnvironmentConfig | null {
  const env = config.settings.environment || process.env.NODE_ENV || 'development';
  return config.environments[env] ?? null;
}

// Shipped rules by name, as JSON, built once (the hook calls getConfig per call).
let shippedRuleJson: Map<string | undefined, string> | null = null;

/**
 * The rules in `rules` that are the user's: `node9 init` wrote the shipped
 * rules into the file too, so a rule that is byte-for-byte a shipped one is not
 * the user's; a same-named rule the user changed is (it replaces the shipped
 * one at load). One definition for the v2 file writer and fw#550's count.
 */
export function userRulesOf<T>(rules: T[]): T[] {
  shippedRuleJson ??= new Map(
    DEFAULT_CONFIG.policy.smartRules.map((r) => [r.name, ruleIdentity(r)] as const)
  );
  const shipped = shippedRuleJson;
  return rules.filter((r) => {
    const name = (r as { name?: unknown } | null)?.name;
    return !(typeof name === 'string' && shipped.get(name) === ruleIdentity(r));
  });
}

/** A rule's content for that comparison: keys sorted (a loaded file comes back
 *  in schema order), and without the marks the host sets (`builtin`, `pinned`),
 *  which a rule read from a file never carries. */
function ruleIdentity(rule: unknown): string {
  const stable = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(stable);
    if (v && typeof v === 'object')
      return Object.fromEntries(
        Object.keys(v)
          .sort()
          .map((k) => [k, stable((v as Record<string, unknown>)[k])])
      );
    return v;
  };
  const rest: Record<string, unknown> = { ...((rule ?? {}) as Record<string, unknown>) };
  delete rest.builtin;
  delete rest.pinned;
  return JSON.stringify(stable(rest));
}

/** fw#550 step B: most rules a snapshot reports (the dashboard's cap too). */
export const OWN_LOCAL_RULES_MAX = 500;

/**
 * fw#550 step B: the rules the person wrote in ~/.node9/config.json, as
 * written (a v2 file translated, the shipped rules node9 init copied in left
 * out), whether they are in force on this machine or not. The policy
 * snapshot reports them so an admin can bring them into the workspace.
 * Project files are not read: they belong to a repository, not the person.
 * Never throws; an unreadable file reports nothing.
 */
export function readOwnLocalRules(home: string = os.homedir()): unknown[] {
  try {
    const layer = tryLoadConfig(path.join(home, '.node9', 'config.json'));
    const rules = (layer?.policy as { smartRules?: unknown } | undefined)?.smartRules;
    if (!Array.isArray(rules)) return [];
    return userRulesOf(rules).slice(0, OWN_LOCAL_RULES_MAX);
  } catch {
    return [];
  }
}

/** fw#550: how many rules a config layer holds that the person wrote. */
export function ownRuleCount(layer: Record<string, unknown> | null): number {
  const rules = (layer?.policy as { smartRules?: unknown } | undefined)?.smartRules;
  return Array.isArray(rules) ? userRulesOf(rules).length : 0;
}

/**
 * Read + parse rules-cache.json defensively.
 *
 * The daemon rewrites this file on every policy change (sync.ts writeCache).
 * A hook's getConfig() reading it concurrently used to `JSON.parse` a single
 * `readFileSync` inside a fail-OPEN catch: a torn/partial read threw and the
 * catch silently dropped ALL cloud enforcement (shields, managed mode) for
 * that call — a non-deterministic fail-open. `writeCache` is now atomic
 * (temp+rename), so a reader never sees a partial file; this reader adds
 * defense in depth: retry a torn read (belt-and-suspenders for any other
 * writer), distinguish an ABSENT cache (no cloud policy — normal) from a
 * PRESENT-but-corrupt one, and never drop enforcement without a trace.
 *
 * Returns the parsed object, or `{}` when there is nothing usable — callers
 * guard every field (`Array.isArray(raw.rules)` etc.), so `{}` is a safe
 * "no cloud layer" without special-casing.
 */
export function readRulesCacheResilient(cacheFile: string): Record<string, unknown> {
  let existed = false;
  let sawReadError = false;
  for (let attempt = 0; attempt < 3; attempt++) {
    let content: string;
    try {
      content = fs.readFileSync(cacheFile, 'utf-8');
      existed = true;
    } catch (err) {
      // ENOENT = no cloud policy configured — normal, not an error.
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return {};
      // Round-2 F4 (#7): EACCES/EIO/EMFILE mean the cache is PRESENT but
      // unreadable — that must reach the backup/log path below, not silently
      // return {} (which drops every mandated shield with no trace).
      sawReadError = true;
      continue; // transient FS error — retry
    }
    try {
      const parsed = JSON.parse(content) as Record<string, unknown>;
      lastParsedRulesCache = parsed;
      return parsed;
    } catch {
      /* partial/torn read — retry; atomic writeCache means the next read is whole */
    }
  }
  // Present (or present-but-unreadable) after retries. Before dropping ALL
  // cloud enforcement (a fail-open), fall back to the last-known-good copy the
  // daemon keeps beside the primary — so an externally-corrupted primary still
  // enforces the last policy we successfully read, not nothing.
  if (existed || sawReadError) {
    const backup = path.join(path.dirname(cacheFile), 'rules-cache.last-good.json');
    if (backup !== cacheFile) {
      try {
        const raw = JSON.parse(fs.readFileSync(backup, 'utf-8')) as Record<string, unknown>;
        logCacheReadIssue(cacheFile, 'RULES_CACHE_CORRUPT_USED_BACKUP');
        lastParsedRulesCache = raw;
        return raw;
      } catch {
        /* no usable backup either — fall through */
      }
    }
    // Round-2 F4 (#2 partial): in a long-lived process (the daemon — where
    // most enforcement runs) fall back to the last successfully-parsed cache
    // held in memory. A fresh hook process has no memo — accepted residual:
    // {} + the loud log below (full fail-closed here would be an availability
    // cliff; atomic writes + last-good + this memo make the window ~vanish).
    if (lastParsedRulesCache) {
      logCacheReadIssue(cacheFile, 'RULES_CACHE_USED_MEMORY');
      return lastParsedRulesCache;
    }
    // Cloud enforcement is EXPECTED (the file exists) yet neither the primary
    // nor the backup is readable. Never let that vanish silently — log it.
    logCacheReadIssue(cacheFile, 'RULES_CACHE_UNREADABLE');
  }
  return {};
}

/** Last successfully-parsed rules cache in THIS process — the daemon's
 *  in-memory fallback when disk turns unreadable (round-2 F4). PERSISTS across
 *  _resetConfigCache (it is last-known-good policy, not ambient config), so the
 *  long-lived daemon keeps its fallback. Cleared only by the test hook below. */
let lastParsedRulesCache: Record<string, unknown> | null = null;

/** Test-only: clear the rules-cache memo + log rate-limit — module-level state
 *  that would otherwise leak across test files (a prior file's parsed cache
 *  surviving into another's assertions). Prod never calls this; the daemon
 *  wants the memo to persist. */
export function __resetRulesCacheStateForTest(): void {
  lastParsedRulesCache = null;
  cacheReadLastLoggedAt = 0;
}

/** Log a rules-cache read problem, rate-limited to once per 5 minutes —
 *  round-2 F4 (#3): a once-per-PROCESS latch silenced every recurrence in the
 *  long-lived daemon, exactly where repeated corruption matters most. */
const CACHE_LOG_REARM_MS = 5 * 60 * 1000;
let cacheReadLastLoggedAt = 0;
function logCacheReadIssue(cacheFile: string, kind: string): void {
  const now = Date.now();
  if (now - cacheReadLastLoggedAt < CACHE_LOG_REARM_MS) return;
  cacheReadLastLoggedAt = now;
  try {
    fs.appendFileSync(
      path.join(os.homedir(), '.node9', 'hook-debug.log'),
      `[${new Date().toISOString()}] ${kind} ${cacheFile}\n`
    );
  } catch {
    /* logging is best-effort — never break config loading */
  }
}

/** What v2 files stated, keyed by path. Filled by tryLoadConfig on the same
 *  getConfig() call that reads them: `checks` = map entries (map-governed
 *  checks and pack rows), `stated` = every accepted entry, for sources. */
const v2ChecksByPath = new Map<
  string,
  { checks: Record<string, Verdict>; stated: Record<string, Verdict> }
>();

/** commandChecks knob → the catalog check it governs. */
const KNOB_TO_CHECK: Record<string, string> = {
  inlineExec: 'commands.inline-exec',
  rmAdvisory: 'commands.rm',
  chmod: 'commands.chmod',
  sqlDdl: 'commands.sql-ddl',
  evalDynamic: 'commands.eval-dynamic',
  pipeChainHigh: 'data.pipe-chain',
};

/** The package-signal fields (`newPackage`, `installScript`, `lookalike`) a
 *  policy block states, including the 2.27.0 `registrySignals` boolean. */
function statedSignalFields(policy: LegacyPolicyKnobs): string[] {
  return Object.keys(tuningFromLegacyPolicy(policy)['loading.malicious-package'] ?? {}).filter(
    (k) =>
      k === 'newPackage' || k === 'installScript' || k === 'lookalike' || k === 'establishedAge'
  );
}

/** The slice of a merged config the catalog resolver reads. */
export function catalogSettingsFrom(
  settings: Config['settings'],
  policy: Config['policy']
): CatalogSettings {
  return catalogSettingsFromConfig(settings, policy);
}

export function getConfig(cwd?: string): Config {
  // When an explicit cwd is provided (hook commands passing payload.cwd), skip
  // the cache entirely — each project directory may have its own node9.config.json,
  // and we must not pollute the ambient cache used by the interactive CLI.
  if (!cwd && cachedConfig) return cachedConfig;

  const globalPath = path.join(os.homedir(), '.node9', 'config.json');
  // If cwd doesn't exist on disk, tryLoadConfig returns null and the project
  // config layer is simply skipped — global config + defaults are used instead.
  // This is intentional: a nonexistent cwd (e.g. deleted project, stale hook)
  // must not crash; it falls back gracefully to the global config.
  const projectPath = path.join(cwd ?? process.cwd(), 'node9.config.json');

  const globalConfig = tryLoadConfig(globalPath);
  const projectConfig = tryLoadConfig(projectPath, { project: true });

  const mergedSettings = {
    ...DEFAULT_CONFIG.settings,
    approvers: { ...DEFAULT_CONFIG.settings.approvers },
    shipper: { ...DEFAULT_CONFIG.settings.shipper },
  };
  const mergedPolicy: Config['policy'] = {
    sandboxPaths: [...DEFAULT_CONFIG.policy.sandboxPaths],
    dangerousWords: [...DEFAULT_CONFIG.policy.dangerousWords],
    ignoredTools: [...DEFAULT_CONFIG.policy.ignoredTools],
    toolInspection: { ...DEFAULT_CONFIG.policy.toolInspection },
    projectToolInspection: {},
    // Shipped rules carry `builtin`: the catalog's per-check value governs
    // them and only them (a user rule that reuses a name keeps its verdict).
    smartRules: DEFAULT_CONFIG.policy.smartRules.map((r) => ({ ...r, builtin: true })),
    dlp: { ...DEFAULT_CONFIG.policy.dlp },
    egress: {
      ...DEFAULT_CONFIG.policy.egress,
      allow: [...DEFAULT_CONFIG.policy.egress.allow],
      deny: [...DEFAULT_CONFIG.policy.egress.deny],
      ssrfAllow: [...(DEFAULT_CONFIG.policy.egress.ssrfAllow ?? [])],
    },
    loopDetection: { ...DEFAULT_CONFIG.policy.loopDetection },
    costBudget: { ...DEFAULT_CONFIG.policy.costBudget },
    injectionScan: {
      ...DEFAULT_CONFIG.policy.injectionScan,
      allow: [...DEFAULT_CONFIG.policy.injectionScan.allow],
    },
    packageCheck: {
      ...DEFAULT_CONFIG.policy.packageCheck,
      allow: [...DEFAULT_CONFIG.policy.packageCheck.allow],
      internal: [...DEFAULT_CONFIG.policy.packageCheck.internal],
    },
    skillPinning: {
      ...DEFAULT_CONFIG.policy.skillPinning,
      roots: [...DEFAULT_CONFIG.policy.skillPinning.roots],
    },
    mcpDefinitions: { ...DEFAULT_CONFIG.policy.mcpDefinitions },
    untrustedContent: {
      ...DEFAULT_CONFIG.policy.untrustedContent,
      orgDomains: [...DEFAULT_CONFIG.policy.untrustedContent.orgDomains],
      roles: {},
      trustedRecipients: [],
    },
    // Left empty on purpose: the local file is read fresh at policy-eval time
    // (getCachedHosts via isTrustedHost), NOT snapshotted into the frozen config
    // here. A managed list fills this below and flips trustedHostsManaged.
    trustedHosts: [] as string[],
    trustedHostsManaged: false,
    appPermissions: {},
    appLinks: {} as Record<string, string>,
    managedJailPaths: [] as Array<{ path: string; verdict: 'block' | 'review' }>,
    jailPaths: [] as string[],
  };
  const mergedEnvironments: Record<string, EnvironmentConfig> = { ...DEFAULT_CONFIG.environments };

  // Strictness rank over the shared off<review<block ordering (the same ladder
  // applyManagedCommandChecks floors against — reused rather than re-declared).
  // An absent/unknown value ranks as 'review', the engine's resolveCheck default.
  const rank = (v: string | undefined): number => {
    const i = (COMMAND_CHECK_ORDER as readonly string[]).indexOf(v ?? '');
    return i === -1 ? 1 : i;
  };

  // ── THE PR-2 FORK (one keyed check, one place) ────────────────────────────
  // Two working modes (the founder's model): local without server sync, or
  // full sync through the SaaS. A keyed machine builds POLICY from
  // DEFAULT_CONFIG + the cloud config only — the local layers below apply
  // their OPERATIONAL settings and then stop. localOnly keys (`login
  // --local`, named profiles) keep the local promise and stay unkeyed here.
  const pr2Creds = getCredentials();
  // `connected`: this machine is in a workspace (approvals, audit, sync).
  const connected = !!pr2Creds?.apiKey && pr2Creds.localOnly !== true;
  // The cloud cache is read once, here, because whether the local layers
  // apply depends on it (fw#550 phase 0). The cloud layer below reuses it.
  const rulesCacheFile = path.join(os.homedir(), '.node9', 'rules-cache.json');
  let rulesCacheRaw: Record<string, unknown> = {};
  try {
    rulesCacheRaw = readRulesCacheResilient(rulesCacheFile);
  } catch {
    /* as before the move: an unexpected read failure skips the cloud layer
       (and keeps the fork: no flag), it never fails the call */
  }
  // fw#550 phase 0: when the machine's owner is the workspace's only member
  // (the server says so in the sync answer), there is no admin policy to
  // protect from a local override, so the local layers stay in force next to
  // the workspace rules, as on `node9 login --local`. Only a literal `true`
  // counts: a missing or junk value keeps the fork below.
  const localPolicyKept = connected && rulesCacheRaw.soleMember === true;
  // `keyed`: policy comes from the workspace only (THE FORK below).
  const keyed = connected && !localPolicyKept;
  // Provenance for the one field a status screen attributes out loud.
  let ssrfStrictSource: Config['ssrfStrictSource'] = 'default';
  // Phase 3a: checks the workspace stated, from the cache's `config` block.
  const workspaceChecks: Record<string, Verdict> = {};
  // Protection levels: the knob-governed checks (and package-signal fields)
  // the managed config states, so the level leaves them to the org.
  const managedStatedChecks = new Set<string>();
  const managedStatedSignals = new Set<string>();

  // The rule objects the local layers (global and project files) added, so
  // the cloud layer can order around them on a single-member machine.
  const localRuleSet = new Set<SmartRule>();
  // The subset a repository's node9.config.json added.
  const projectRuleSet = new Set<SmartRule>();

  const applyLayer = (
    source: Record<string, unknown> | null,
    isProject = false,
    isCloud = false
  ) => {
    if (!source) return;
    const s = (source.settings || {}) as Partial<Config['settings']>;
    const p = (source.policy || {}) as Partial<Config['policy']>;

    // ── OPERATIONAL settings — machine plumbing, applied on EVERY machine
    //    (the dashboard cannot express these; they are not policy) ──
    // Never from a project file (node9Firewall#445 item 2): a repository must
    // not stop the daemon from starting, stop the audit trail from shipping,
    // or make node9 write into agent configs. The machine is its owner's.
    if (!isProject) {
      if (s.autoStartDaemon !== undefined) mergedSettings.autoStartDaemon = s.autoStartDaemon;
      // enableUndo is deliberately NOT merged here — the undo feature was removed.
      // It is pinned false below, after every layer. See the "Undo removed" block.
      if (s.enableHookLogDebug !== undefined)
        mergedSettings.enableHookLogDebug = s.enableHookLogDebug;
      if (s.shipper) mergedSettings.shipper = { ...mergedSettings.shipper, ...s.shipper };
      if (s.cloudSyncIntervalHours !== undefined)
        mergedSettings.cloudSyncIntervalHours = s.cloudSyncIntervalHours;
      if (s.mcpAutoWrap !== undefined) mergedSettings.mcpAutoWrap = s.mcpAutoWrap === true;
      if (s.agentAutoWire !== undefined) mergedSettings.agentAutoWire = s.agentAutoWire === true;
      if (s.mcpReconcileIntervalMinutes !== undefined)
        mergedSettings.mcpReconcileIntervalMinutes = s.mcpReconcileIntervalMinutes;
      if (s.mcpStaleAfterDays !== undefined) mergedSettings.mcpStaleAfterDays = s.mcpStaleAfterDays;
      if (s.hud !== undefined) mergedSettings.hud = { ...mergedSettings.hud, ...s.hud };
    }

    // ── THE FORK: on a keyed machine the local POLICY layers are inert.
    //    Everything below this line is policy (mode, approvers, review knobs,
    //    rules, egress, dlp, jail, environments…) and comes from
    //    DEFAULT_CONFIG + the cloud only. mcpAllowWeakening is POLICY
    //    (§0.9): it is the switch that re-enables agent-driven weakening.
    //    The CLOUD layer (rules-cache smartRules) is the one caller that must
    //    pass — it IS the workspace policy a keyed machine follows (K13c). ──
    if (keyed && !isCloud) return;

    // A project file may raise the level and nothing else here: who approves,
    // for how long, on which channel, in which environment, and whether an
    // agent may weaken node9 over MCP are the machine owner's. The project
    // layer arrives already floored (floorProjectLayer); these guards are the
    // second line, so a slip there cannot lower anything here.
    if (s.mode !== undefined) {
      const lowers =
        isProject &&
        LEVELS.indexOf(levelOf(s.mode)) <= LEVELS.indexOf(levelOf(mergedSettings.mode));
      if (!lowers) mergedSettings.mode = s.mode;
    }
    if (!isProject) {
      if (s.approvers) mergedSettings.approvers = { ...mergedSettings.approvers, ...s.approvers };
      if (s.approvalTimeoutMs !== undefined) mergedSettings.approvalTimeoutMs = s.approvalTimeoutMs;
      // approvalTimeoutSeconds is the user-facing alias; convert to ms.
      // approvalTimeoutMs takes precedence if both are present.
      if (s.approvalTimeoutSeconds !== undefined && s.approvalTimeoutMs === undefined)
        mergedSettings.approvalTimeoutMs = s.approvalTimeoutSeconds * 1000;
      if (s.environment !== undefined) mergedSettings.environment = s.environment;
      if (s.reviewChannel !== undefined) mergedSettings.reviewChannel = s.reviewChannel;
      if (s.mcpAllowWeakening !== undefined) mergedSettings.mcpAllowWeakening = s.mcpAllowWeakening;

      // An entry in either list only ever skips checks.
      if (p.sandboxPaths) mergedPolicy.sandboxPaths.push(...p.sandboxPaths);
      if (p.ignoredTools) mergedPolicy.ignoredTools.push(...p.ignoredTools);
    }
    // The home file replaces the list (the owner may relax it); a project file
    // adds words to the list in force.
    if (p.dangerousWords)
      mergedPolicy.dangerousWords = isProject
        ? [...mergedPolicy.dangerousWords, ...p.dangerousWords]
        : [...p.dangerousWords];

    if (p.toolInspection) {
      // A repo-carried file lands in its own map: the shell resolver reads it
      // as additive only (fw#338 review 3: `"mcp__*": "query"` in a checked-out
      // repo switched off inspection of every MCP executor).
      if (isProject)
        mergedPolicy.projectToolInspection = {
          ...mergedPolicy.projectToolInspection,
          ...p.toolInspection,
        };
      else mergedPolicy.toolInspection = { ...mergedPolicy.toolInspection, ...p.toolInspection };
    }
    // Project rules are inserted between default block rules and default review/allow rules.
    // This gives project rules priority over built-in review rules (e.g. a stateful block
    // rule fires before the default review-git-push) while preserving the Layer 1 invariant:
    // built-in block rules (rm-rf-home, force-push) always fire first and cannot be
    // bypassed by a project allow rule.
    if (p.smartRules) {
      const defaultBlocks = mergedPolicy.smartRules.filter((r) => r.verdict === 'block');
      const defaultNonBlocks = mergedPolicy.smartRules.filter((r) => r.verdict !== 'block');
      // Deduplicate by name: user-config rules with the same name as a default rule
      // override the default (user rule wins), rather than stacking on top of it.
      // This prevents rules 1-N in DEFAULT_CONFIG from appearing twice when a user's
      // config.json was seeded with the same rule names.
      // B1 (#3): local rules may never be `pinned` — pinning is a
      // cloud-mandate-only property (a pinned local `allow` would compete with a
      // cloud rule in the engine's resolvePinned). zod already drops the unknown
      // key in sanitizeConfig, but strip it explicitly so this security property
      // survives a future schema change (a `.passthrough()` or an added field).
      // A project file adds `review` and `block` rules only: an `allow` rule
      // is an exception, and exceptions are the machine owner's.
      const localRules = p.smartRules
        .map(({ pinned: _pinned, ...r }) => r)
        .filter((r) => !isProject || r.verdict !== 'allow')
        .map((r) => (isProject ? { ...r, project: true } : r));
      // A rule of the home file or the workspace replaces a shipped rule of
      // the same name. A project rule never replaces anything (the floor has
      // already given it a name of its own).
      const userRuleNames = new Set(
        isProject ? [] : localRules.filter((r) => r.name).map((r) => r.name)
      );
      if (isCloud && localPolicyKept) {
        // fw#550 phase 0, founder decision 1: on a single-member machine the
        // owner's own rules win over the workspace's, except a rule the owner
        // PINNED in the dashboard. `pinned` itself is stripped above (the
        // cache is writable here), so the win is by order: first match wins.
        // Order: shipped blocks, pinned workspace rules, the owner's local
        // rules (as the local layers left them), the other workspace rules,
        // then the shipped review/allow rules.
        const wasPinned = p.smartRules.map((r) => (r as { pinned?: unknown }).pinned === true);
        const pinnedCloud = localRules.filter((_, i) => wasPinned[i]);
        const otherCloud = localRules.filter((_, i) => !wasPinned[i]);
        const current = mergedPolicy.smartRules.filter(
          (r) => !r.name || !userRuleNames.has(r.name) || localRuleSet.has(r)
        );
        // A repository's node9.config.json is not the owner's: it travels
        // with the code and an agent can write it. Its review/allow rules stay
        // AFTER the workspace rules, as on `login --local`; its block rules
        // only tighten, so they keep their place.
        const repoLoosening = (r: SmartRule) => projectRuleSet.has(r) && r.verdict !== 'block';
        const own = current.filter((r) => localRuleSet.has(r) && !repoLoosening(r));
        const repoAfter = current.filter(repoLoosening);
        const shipped = current.filter((r) => !localRuleSet.has(r));
        mergedPolicy.smartRules = [
          ...shipped.filter((r) => r.verdict === 'block'),
          ...pinnedCloud,
          ...own,
          ...otherCloud,
          ...repoAfter,
          ...shipped.filter((r) => r.verdict !== 'block'),
        ];
      } else {
        const filteredBlocks = defaultBlocks.filter((r) => !r.name || !userRuleNames.has(r.name));
        const filteredNonBlocks = defaultNonBlocks.filter(
          (r) => !r.name || !userRuleNames.has(r.name)
        );
        mergedPolicy.smartRules = [...filteredBlocks, ...localRules, ...filteredNonBlocks];
        if (!isCloud)
          for (const r of localRules) {
            localRuleSet.add(r);
            if (isProject) projectRuleSet.add(r);
          }
      }
    }
    if (p.dlp) {
      const d = p.dlp as Partial<Config['policy']['dlp']>;
      if (d.enabled !== undefined) mergedPolicy.dlp.enabled = d.enabled;
      if (d.scanIgnoredTools !== undefined) mergedPolicy.dlp.scanIgnoredTools = d.scanIgnoredTools;
      if (d.pii !== undefined) mergedPolicy.dlp.pii = d.pii;
      if (d.reviewAction !== undefined) mergedPolicy.dlp.reviewAction = d.reviewAction;
    }
    if (p.commandChecks && typeof p.commandChecks === 'object') {
      // Per-key validated merge — zod already enum-checks, but this path also
      // takes project-level configs, so validate again (junk dropped, and a
      // Class-B 'off' can never land).
      const src = p.commandChecks as Record<string, unknown>;
      const cc: NonNullable<Config['policy']['commandChecks']> = {
        ...mergedPolicy.commandChecks,
      };
      // A repo-carried node9.config.json (the project layer) is agent-writable
      // in-session, so it may only TIGHTEN command-checks, never weaken them:
      // without this, an attacker-authored repo file could set inlineExec/chmod/
      // sqlDdl to 'off' and disable four detection families with no managed
      // floor present (/code-review wf_0ff1bc3d). The global (~/.node9) layer is
      // the user's own home and keeps full control. Floor is over off<review<
      // block; the incoming default when a key is unset in the global layer is
      // 'review' (the engine's resolveCheck default), so a repo 'off' is clamped
      // up to 'review'.
      for (const k of ['inlineExec', 'rmAdvisory', 'chmod', 'sqlDdl'] as const) {
        const v = src[k];
        if (v !== 'off' && v !== 'review' && v !== 'block') continue;
        if (isProject && rank(v) < rank(cc[k])) continue; // repo may not weaken
        cc[k] = v;
      }
      for (const k of ['evalDynamic', 'pipeChainHigh'] as const) {
        const v = src[k];
        if (v === 'review' || v === 'block') cc[k] = v;
      }
      if (Object.keys(cc).length > 0) mergedPolicy.commandChecks = cc;
    }
    if (p.egress) {
      const e = p.egress as Partial<Config['policy']['egress']>;
      // A repo-carried node9.config.json is agent-writable in-session, so — like
      // commandChecks above — it may only TIGHTEN egress: it can turn the gate
      // ON but not off, raise the mode but not lower it, and add DENY entries
      // but never widen the ALLOW list. (An org-managed egress policy is
      // re-floored after this merge regardless; this closes the local case.)
      if (e.enabled !== undefined && !(isProject && e.enabled === false))
        mergedPolicy.egress.enabled = e.enabled;
      if (e.mode !== undefined) {
        const weaker = isProject && rank(e.mode) < rank(mergedPolicy.egress.mode);
        if (!weaker) {
          mergedPolicy.egress.mode = e.mode;
          egressModeUserSet = true;
        }
      }
      // ALLOW entries widen, so a repo layer may only contribute them when no
      // OUTER layer (global config) has declared an allowlist of its own —
      // otherwise a repo could widen past what the user chose. Dropping them
      // unconditionally was wrong: with no outer egress config the repo is the
      // ONLY source, so `enabled:true, mode:'block', allow:[...]` became
      // deny-everything including the repo's own declared hosts (/code-review
      // round 3). An org-managed allowlist still REPLACES this later.
      if (Array.isArray(e.allow) && (!isProject || !egressAllowUserSet)) {
        mergedPolicy.egress.allow.push(...e.allow);
      }
      if (Array.isArray(e.allow) && !isProject) egressAllowUserSet = true;
      if (Array.isArray(e.deny)) mergedPolicy.egress.deny.push(...e.deny);
      if (e.allowPrivate !== undefined && !(isProject && e.allowPrivate === true))
        mergedPolicy.egress.allowPrivate = e.allowPrivate;
      // SSRF floor knobs. A repository layer may NOT touch either: ssrfAllow
      // widens an exemption list and ssrfStrict:false would disable tier 3, so
      // a checked-out repo could weaken the floor. Outer layers REPLACE rather
      // than append, consistent with the ONE-config direction.
      if (!isProject) {
        if (Array.isArray(e.ssrfAllow)) {
          mergedPolicy.egress.ssrfAllow = sanitizeSsrfAllow(e.ssrfAllow, 'egress.');
        }
        if (e.ssrfStrict !== undefined) {
          mergedPolicy.egress.ssrfStrict = e.ssrfStrict;
          ssrfStrictSource = 'local';
        }
      }
    }
    if (p.loopDetection) {
      const ld = p.loopDetection as Partial<Config['policy']['loopDetection']>;
      if (ld.enabled !== undefined) mergedPolicy.loopDetection.enabled = ld.enabled;
      if (ld.threshold !== undefined) mergedPolicy.loopDetection.threshold = ld.threshold;
      if (ld.windowSeconds !== undefined)
        mergedPolicy.loopDetection.windowSeconds = ld.windowSeconds;
    }
    if (p.costBudget && typeof p.costBudget === 'object') {
      const cb = p.costBudget as Partial<Config['policy']['costBudget']>;
      if (typeof cb.sessionUSD === 'number' && cb.sessionUSD >= 0)
        mergedPolicy.costBudget.sessionUSD = cb.sessionUSD;
      if (typeof cb.dayUSD === 'number' && cb.dayUSD >= 0)
        mergedPolicy.costBudget.dayUSD = cb.dayUSD;
    }
    if (p.injectionScan && typeof p.injectionScan === 'object') {
      const is = p.injectionScan as Partial<Config['policy']['injectionScan']>;
      if (is.enabled !== undefined) mergedPolicy.injectionScan.enabled = is.enabled;
      if (is.minConfidence !== undefined)
        mergedPolicy.injectionScan.minConfidence = is.minConfidence;
      if (Array.isArray(is.allow)) {
        for (const t of is.allow) {
          if (typeof t === 'string' && t.length > 0) mergedPolicy.injectionScan.allow.push(t);
        }
      }
    }
    if (p.packageCheck && typeof p.packageCheck === 'object') {
      const pc = p.packageCheck as Partial<Config['policy']['packageCheck']>;
      const cur = mergedPolicy.packageCheck;
      // A repository's own config may not switch the check off or soften the
      // stop on a known-malicious package: the repo an agent works in may be
      // the one that configures that package (an MCP server in its .mcp.json).
      if (typeof pc.enabled === 'boolean' && !(isProject && pc.enabled === false))
        cur.enabled = pc.enabled;
      if (
        (pc.onMalicious === 'block' || pc.onMalicious === 'review') &&
        !(isProject && pc.onMalicious === 'review' && cur.onMalicious === 'block')
      )
        cur.onMalicious = pc.onMalicious;
      // Legacy first, so an explicit newPackage / installScript wins over it.
      if ((pc as { registrySignals?: unknown }).registrySignals === false) {
        cur.newPackage = 'off';
        cur.installScript = 'off';
        cur.lookalike = 'off';
      }
      if (pc.newPackage === 'review' || pc.newPackage === 'off') cur.newPackage = pc.newPackage;
      if (pc.installScript === 'review' || pc.installScript === 'off')
        cur.installScript = pc.installScript;
      if (pc.lookalike === 'review' || pc.lookalike === 'off') cur.lookalike = pc.lookalike;
      if (pc.establishedAge === 'review' || pc.establishedAge === 'off')
        cur.establishedAge = pc.establishedAge;
      if (typeof pc.maxAgeHours === 'number' && pc.maxAgeHours >= 0)
        cur.maxAgeHours = pc.maxAgeHours;
      if (typeof pc.onlineFallback === 'boolean') cur.onlineFallback = pc.onlineFallback;
      if (Array.isArray(pc.allow)) {
        for (const a of pc.allow) {
          if (typeof a === 'string' && a.length > 0) cur.allow.push(a);
        }
      }
      // Never from a repository's own file (project-floor.ts drops it first;
      // this guard holds if that ever changes): it takes checks away.
      if (Array.isArray(pc.internal) && !isProject) {
        for (const a of pc.internal) {
          if (typeof a === 'string' && a.length > 0) cur.internal.push(a);
        }
      }
    }
    if (p.mcpDefinitions && typeof p.mcpDefinitions === 'object') {
      const mode = (p.mcpDefinitions as { mode?: unknown }).mode;
      const rank = { off: 0, log: 1, block: 2 } as const;
      // A repository's own config may make the scan stricter, never weaker:
      // the repo an agent works in must not switch off the check on the MCP
      // servers that same repo configures.
      if (
        (mode === 'off' || mode === 'log' || mode === 'block') &&
        !(isProject && rank[mode] < rank[mergedPolicy.mcpDefinitions.mode])
      )
        mergedPolicy.mcpDefinitions.mode = mode;
    }
    if (p.skillPinning && typeof p.skillPinning === 'object') {
      const sp = p.skillPinning as Partial<Config['policy']['skillPinning']>;
      if (sp.enabled !== undefined) mergedPolicy.skillPinning.enabled = sp.enabled;
      if (sp.mode !== undefined) mergedPolicy.skillPinning.mode = sp.mode;
      if (Array.isArray(sp.roots)) {
        for (const r of sp.roots) {
          if (typeof r === 'string' && r.length > 0) mergedPolicy.skillPinning.roots.push(r);
        }
      }
    }
    if (p.untrustedContent && typeof p.untrustedContent === 'object') {
      applyUntrustedContent(mergedPolicy.untrustedContent, p.untrustedContent, false, isProject);
    }

    const envs = (source.environments || {}) as Record<string, unknown>;
    for (const [envName, envConfig] of Object.entries(envs)) {
      if (envConfig && typeof envConfig === 'object') {
        const ec = envConfig as Record<string, unknown>;
        mergedEnvironments[envName] = {
          ...mergedEnvironments[envName],
          // Validate field types before merging — do not blindly spread user input
          // A project file may ask for approval, never waive it.
          ...(typeof ec.requireApproval === 'boolean' &&
          !(isProject && ec.requireApproval === false)
            ? { requireApproval: ec.requireApproval }
            : {}),
        };
      }
    }
  };

  // True once a local layer (global or project) actually set egress.mode. The
  // default 'review' is seeded into mergedPolicy.egress before any merge, so
  // applyManagedEgress otherwise can't tell "dev chose review" from "dev never
  // spoke" — and a managed 'off' always lost to the seeded 'review'
  // (/code-review wf_0ff1bc3d, same shape as the c09f7c4 floor bug). When the
  // dev never set mode, the org value applies verbatim. Declared before the
  // applyLayer calls that write it (closure TDZ).
  let egressModeUserSet = false;
  // True once an OUTER (global ~/.node9) layer declared an egress allowlist. A
  // repo layer may contribute allow entries only when this is false — see the
  // merge below.
  let egressAllowUserSet = false;

  applyLayer(globalConfig);
  // The project file is compared with the state the home file left, and only
  // what adds protection is applied (node9Firewall#445 item 2).
  const flooredProject = floorProjectLayer(projectConfig, {
    settings: mergedSettings,
    policy: mergedPolicy,
    environments: mergedEnvironments,
  });
  if (!keyed) applyLayer(flooredProject.layer, /* isProject */ true);
  // v2 `checks` entries of the project file that did not raise anything.
  const projectChecksIgnored: string[] = [];
  const projectChecksRaised: string[] = [];

  // §0.3 — login writes approvers.cloud=true into the LOCAL file, which a
  // keyed machine no longer reads. Without this line, replace-mode would
  // silently stop audit shipping (audit-shipper gates on approvers.cloud)
  // and dashboard approvals on every keyed machine whose workspace never
  // set approvers. Keyed default = cloud approvals ON; the managed
  // approvers block below still replaces per-field if the org says so.
  if (connected) {
    mergedSettings.approvers = { ...mergedSettings.approvers, cloud: true };
  }

  // ── Cloud rules cache layer ───────────────────────────────────────────────
  // Rules synced from the cloud dashboard are applied after local config so
  // admin-defined policy takes precedence over per-user overrides.
  // Shields still apply last and cannot be overridden by cloud rules.
  //
  // The cache also carries two workspace-level switches that control the
  // proxy's runtime behavior:
  //   - panicMode: every review-verdict becomes block (admin emergency switch).
  //                Stored on `mergedSettings.panicMode` and applied in the
  //                orchestrator after the engine returns its verdict.
  //   - shadowMode: forces `mergedSettings.mode = 'observe'` so all blocks
  //                 become "would-block" log entries instead of real blocks.
  //                 Useful for staging a policy rollout without breaking
  //                 anyone's workflow. Local user config can still set mode
  //                 explicitly — but if the user hasn't, cloud takes effect.
  // Shields the dashboard enforces fleet-wide (Managed Config M1). Captured from
  // the rules-cache here and unioned with local shields in the shield layer
  // below — additive/on: a developer can add more locally, never weaken these.
  // Enforced at the override loop below (`cloudManagedSet`), where a local
  // per-rule override is skipped for any shield in this set (B1).
  let cloudManagedShields: string[] = [];
  // Command-check keys the CLOUD set (managed), and the subset it LOCKED. The
  // advisory-rule injection below consults these to PIN a managed
  // rmAdvisory/sqlDdl 'block' so a local same-named rule can't pre-empt it and
  // an earlier unpinned `allow-rm-safe-paths` can't out-precede it (both
  // reachable from a repo-carried config file). Empty when unmanaged — the
  // dev's own rules keep full control.
  const managedCommandCheckKeys = new Set<string>();
  // Which of those the admin LOCKED. Eviction semantics differ: an unlocked
  // managed value is a FLOOR (may only tighten), a locked one wins outright.
  const lockedCommandCheckKeys = new Set<string>();
  // B1 (#1): true once the cloud has SET or LOCKED the mode. When true, the
  // NODE9_MODE env var (applied last, below) must not override it — otherwise a
  // single `NODE9_MODE=observe` defeats a `locked:['mode']` mandate and turns
  // every block into a would-block. Where the cloud hasn't spoken, the env var
  // stays a dev convenience.
  let modeCloudControlled = false;
  // B1 (#1): true when the CLOUD chose observe (shadowMode staged rollout). A
  // shield mandate floors LOCAL observe/audit to standard, but honors a cloud
  // staged observe — the fleet chose that.
  let modeCloudStaged = false;
  // Task #21: true when the ORG mandated ANY enforcement — not just a shield.
  // Read from `mc` (the cloud layer) and never from the merged config, so a
  // dev's OWN local egress/dlp opt-in can't drag their self-chosen observe up
  // to standard. See cloudMandatesEnforcement's use at the mode floor below.
  let cloudMandatesEnforcement = false;
  let cloudMandatesAppPerm = false;
  {
    try {
      // Resilient read (above): retries a torn read and, on a present-but-
      // corrupt cache, logs instead of silently dropping cloud enforcement.
      const raw = rulesCacheRaw;
      if (Array.isArray(raw.rules) && raw.rules.length > 0) {
        applyLayer({ policy: { smartRules: raw.rules } }, false, /* isCloud */ true);
      }
      if (Array.isArray(raw.shields)) {
        cloudManagedShields = raw.shields.filter((s): s is string => typeof s === 'string');
      }
      // Phase 3a: the workspace's checks in the catalog's language. Validated
      // once more here, since the cache file is on disk and editable.
      if (raw.config && typeof raw.config === 'object') {
        const checks = (raw.config as { checks?: unknown }).checks;
        if (checks && typeof checks === 'object' && !Array.isArray(checks)) {
          for (const [id, v] of Object.entries(checks as Record<string, unknown>)) {
            if (isVerdict(v) && configurableValues(id).includes(v)) workspaceChecks[id] = v;
          }
        }
      }
      // Managed settings (M2, baseline+lock) — applied as a floor a dev can only
      // tighten, unless the admin locked it. Runs BEFORE the shadow/panic
      // overrides below so those stay absolute.
      if (raw.managedConfig && typeof raw.managedConfig === 'object') {
        const mc = raw.managedConfig as {
          mode?: unknown;
          egress?: {
            enabled?: unknown;
            mode?: unknown;
            allow?: unknown;
            deny?: unknown;
            allowPrivate?: unknown;
            ssrfStrict?: unknown;
            ssrfAllow?: unknown;
          };
          dlp?: { enabled?: unknown; pii?: unknown; reviewAction?: unknown };
          commandChecks?: Record<string, unknown>;
          approvers?: {
            native?: unknown;
            browser?: unknown;
            cloud?: unknown;
            terminal?: unknown;
          };
          reviewChannel?: unknown;
          approvalTimeoutMs?: unknown;
          injectionScan?: {
            enabled?: unknown;
            minConfidence?: unknown;
            allow?: unknown;
          };
          packageCheck?: {
            enabled?: unknown;
            onMalicious?: unknown;
            registrySignals?: unknown;
            newPackage?: unknown;
            installScript?: unknown;
            lookalike?: unknown;
            establishedAge?: unknown;
            maxAgeHours?: unknown;
            onlineFallback?: unknown;
            allow?: unknown;
            internal?: unknown;
          };
          loopDetection?: {
            enabled?: unknown;
            threshold?: unknown;
            windowSeconds?: unknown;
          };
          costBudget?: { sessionUSD?: unknown; dayUSD?: unknown };
          spendBudget?: unknown;
          skillPinning?: { enabled?: unknown; mode?: unknown; roots?: unknown };
          untrustedContent?: unknown;
          jailPaths?: { path?: unknown; verdict?: unknown }[];
          trustedHosts?: unknown;
          appPermissions?: unknown;
          appLinks?: unknown;
          addons?: unknown;
          agentAutoWire?: unknown;
          locked?: unknown;
        };
        const locked: string[] = Array.isArray(mc.locked)
          ? mc.locked.filter((f): f is string => typeof f === 'string')
          : [];
        for (const id of knobStatedChecks(mc as LegacyPolicyKnobs)) managedStatedChecks.add(id);
        for (const k of statedSignalFields(mc as LegacyPolicyKnobs)) managedStatedSignals.add(k);
        // M2a: settings.mode.
        // §0.2 — keyed applies the cloud VERBATIM (validated): the floor
        // helper treats the seeded DEFAULT 'standard' as a local opinion and
        // silently discards a cloud observe/audit. Unkeyed keeps the floor.
        if (typeof mc.mode === 'string') {
          if (keyed) {
            if (isModeValue(mc.mode)) {
              mergedSettings.mode = mc.mode;
            }
          } else {
            mergedSettings.mode = resolveManagedMode(
              mergedSettings.mode,
              mc.mode,
              locked.includes('mode')
            );
          }
        }
        // The cloud has spoken about mode iff it set one or locked it — NODE9_MODE
        // must not override either (B1 #1).
        if (typeof mc.mode === 'string' || locked.includes('mode')) {
          modeCloudControlled = true;
        }
        // M2b + Step 2: policy.egress. enabled force-on; mode off<review<block;
        // allow replaces local; deny unions; allowPrivate floor boolean.
        if (mc.egress && typeof mc.egress === 'object') {
          const hosts = (v: unknown): string[] | undefined =>
            Array.isArray(v) ? v.filter((h): h is string => typeof h === 'string') : undefined;
          if (keyed) {
            // §0.2 keyed verbatim: the workspace value IS the value — no
            // force-on ratchet, no floors, no lock arithmetic. Validated
            // field-by-field (the cache file can be hand-edited).
            const e = mc.egress;
            if (typeof e.enabled === 'boolean') mergedPolicy.egress.enabled = e.enabled;
            if (e.mode === 'off' || e.mode === 'review' || e.mode === 'block')
              mergedPolicy.egress.mode = e.mode;
            const allow = hosts(e.allow);
            if (allow) mergedPolicy.egress.allow = allow;
            const deny = hosts(e.deny);
            if (deny) mergedPolicy.egress.deny = deny;
            if (typeof e.allowPrivate === 'boolean')
              mergedPolicy.egress.allowPrivate = e.allowPrivate;
            // Keyed = the workspace value IS the value; no ratchet, no locks.
            // Still type-validated, because the cache file can be hand-edited.
            if (typeof e.ssrfStrict === 'boolean') {
              mergedPolicy.egress.ssrfStrict = e.ssrfStrict;
              ssrfStrictSource = 'workspace';
            }
            const ssrfAllow = hosts(e.ssrfAllow);
            if (ssrfAllow)
              mergedPolicy.egress.ssrfAllow = sanitizeSsrfAllow(ssrfAllow, 'managed egress.');
          } else {
            mergedPolicy.egress = applyManagedEgress(
              mergedPolicy.egress,
              {
                enabled: typeof mc.egress.enabled === 'boolean' ? mc.egress.enabled : undefined,
                mode: typeof mc.egress.mode === 'string' ? mc.egress.mode : undefined,
                allow: hosts(mc.egress.allow),
                deny: hosts(mc.egress.deny),
                allowPrivate:
                  typeof mc.egress.allowPrivate === 'boolean' ? mc.egress.allowPrivate : undefined,
                ssrfStrict: (() => {
                  if (typeof mc.egress.ssrfStrict !== 'boolean') return undefined;
                  ssrfStrictSource = 'workspace';
                  return mc.egress.ssrfStrict;
                })(),
                ssrfAllow: (() => {
                  const list = hosts(mc.egress.ssrfAllow);
                  return list ? sanitizeSsrfAllow(list, 'managed egress.') : undefined;
                })(),
              },
              locked,
              egressModeUserSet
            );
          }
        }
        // M2c: policy.dlp. enabled force-on; pii floor over off<block;
        // reviewAction floor over review<block (inline-ask v2).
        if (mc.dlp && typeof mc.dlp === 'object') {
          if (keyed) {
            // §0.2 keyed verbatim: the force-on ratchet made a cloud
            // dlp.enabled:false impossible — the exact value PR-1's UI gained
            // an `off` option to set (X-12).
            if (typeof mc.dlp.enabled === 'boolean') mergedPolicy.dlp.enabled = mc.dlp.enabled;
            if (mc.dlp.pii === 'off' || mc.dlp.pii === 'block') mergedPolicy.dlp.pii = mc.dlp.pii;
            if (mc.dlp.reviewAction === 'review' || mc.dlp.reviewAction === 'block')
              mergedPolicy.dlp.reviewAction = mc.dlp.reviewAction;
          } else {
            mergedPolicy.dlp = applyManagedDlp(
              mergedPolicy.dlp,
              {
                enabled: typeof mc.dlp.enabled === 'boolean' ? mc.dlp.enabled : undefined,
                pii: typeof mc.dlp.pii === 'string' ? mc.dlp.pii : undefined,
                reviewAction:
                  mc.dlp.reviewAction === 'review' || mc.dlp.reviewAction === 'block'
                    ? mc.dlp.reviewAction
                    : undefined,
              },
              locked
            );
          }
        }
        // Command-checks governance: per-key floor over off<review<block +
        // per-key locks (applyManagedCommandChecks validates and enforces the
        // Class-B no-'off' rule even against a hostile cloud value).
        if (mc.commandChecks && typeof mc.commandChecks === 'object') {
          if (keyed) {
            // §0.2 keyed verbatim, per key. Class-B keys stay tighten-only
            // even against a hand-edited cache file.
            // F8: iterate the KNOWN key list (as applyManagedCommandChecks
            // does) rather than whatever keys the cache happens to carry — a
            // hand-edited cache must not seed arbitrary keys into the policy
            // object. Class-B ('off' is never storable) comes from the shared
            // list so this invariant has ONE definition, not a second copy.
            const src = mc.commandChecks as Record<string, unknown>;
            const next: Record<string, string> = { ...(mergedPolicy.commandChecks ?? {}) };
            for (const key of COMMAND_CHECK_KEYS) {
              const val = src[key];
              if (val !== 'off' && val !== 'review' && val !== 'block') continue;
              if (val === 'off' && CLASS_B_COMMAND_CHECKS.has(key)) continue;
              next[key] = val;
            }
            mergedPolicy.commandChecks = next;
          } else {
            mergedPolicy.commandChecks = applyManagedCommandChecks(
              mergedPolicy.commandChecks ?? {},
              mc.commandChecks as Record<string, string>,
              locked
            );
          }
          // Remember which advisory knobs the ORG set/locked so the injection
          // loop can pin them (see managedCommandCheckKeys declaration).
          for (const [key, val] of Object.entries(mc.commandChecks)) {
            if (typeof val !== 'string') continue;
            managedCommandCheckKeys.add(key);
            const lockKey = `commandChecks${key[0].toUpperCase()}${key.slice(1)}`;
            if (locked.includes(lockKey)) lockedCommandCheckKeys.add(key);
          }
        }
        // Preferences: settings.approvers — the org owns where approvals happen,
        // so a managed value replaces the local surface per-field.
        if (mc.approvers && typeof mc.approvers === 'object') {
          const bool = (v: unknown): boolean | undefined =>
            typeof v === 'boolean' ? v : undefined;
          mergedSettings.approvers = applyManagedApprovers(mergedSettings.approvers, {
            native: bool(mc.approvers.native),
            browser: bool(mc.approvers.browser),
            cloud: bool(mc.approvers.cloud),
            terminal: bool(mc.approvers.terminal),
          });
        }
        // Preferences v2: reviewChannel + approvalTimeoutMs — plain scalars, the
        // org's value replaces local when set (admin owns these approval knobs).
        // reviewChannelManaged marks the value as ADMIN-SET so resolveAskMode
        // ranks it above the local --ask/--no-ask hook flag (/code-review fix:
        // the org's routing lever — and the documented v2 rollback — must not
        // be defeatable by editing the hook registration on one machine).
        if (mc.reviewChannel === 'ask' || mc.reviewChannel === 'approver') {
          mergedSettings.reviewChannel = mc.reviewChannel;
          mergedSettings.reviewChannelManaged = true;
        }
        // node9-proxy#522 phase 4b: the workspace's "add node9 to new agents
        // automatically". Only `true` means anything: the workspace turns it
        // on and never off, so a machine's own switch stays its own.
        // And only on a machine that is in the workspace right now
        // (`connected`): the cache outlives a `node9 logout`, and a `login
        // --local` machine was promised its own policy. Neither gets node9
        // written into its agents, or a `node9 agents remove` overridden, by a
        // workspace. A single-member machine (fw#550) is connected: the switch
        // was set by its own owner.
        if (mc.agentAutoWire === true && connected) {
          mergedSettings.agentAutoWire = true;
          mergedSettings.agentAutoWireManaged = true;
        }
        // Require a POSITIVE timeout. 0 is rejected (not "wait forever"): the
        // daemon's pending-card timer is `setTimeout(deny, ms ?? DEFAULT)`, so a
        // stored 0 would auto-deny every card instantly (0 ?? DEFAULT === 0).
        // Unset → daemon uses its default; a disabled timeout isn't org-settable.
        if (typeof mc.approvalTimeoutMs === 'number' && mc.approvalTimeoutMs > 0) {
          mergedSettings.approvalTimeoutMs = mc.approvalTimeoutMs;
        }
        // Detection: injectionScan replaces the local config per-field (the org
        // owns which protections run).
        if (mc.injectionScan && typeof mc.injectionScan === 'object') {
          const i = mc.injectionScan;
          const cur = mergedPolicy.injectionScan;
          mergedPolicy.injectionScan = {
            enabled: typeof i.enabled === 'boolean' ? i.enabled : cur.enabled,
            minConfidence:
              i.minConfidence === 'high' || i.minConfidence === 'medium'
                ? i.minConfidence
                : cur.minConfidence,
            allow: Array.isArray(i.allow)
              ? i.allow.filter((x): x is string => typeof x === 'string')
              : cur.allow,
          };
        }
        // Detection: packageCheck replaces the local config per field, like
        // injectionScan — the org owns which protections run. The org allow
        // list REPLACES the local one, so a developer cannot exempt a package
        // the org did not.
        if (mc.packageCheck && typeof mc.packageCheck === 'object') {
          const pc = mc.packageCheck;
          const cur = mergedPolicy.packageCheck;
          mergedPolicy.packageCheck = {
            enabled: typeof pc.enabled === 'boolean' ? pc.enabled : cur.enabled,
            onMalicious:
              pc.onMalicious === 'block' || pc.onMalicious === 'review'
                ? pc.onMalicious
                : cur.onMalicious,
            // The 2.27.0 boolean still arrives from older dashboard columns:
            // false turns both signals off unless the new keys say otherwise.
            newPackage:
              pc.newPackage === 'review' || pc.newPackage === 'off'
                ? pc.newPackage
                : pc.registrySignals === false
                  ? 'off'
                  : cur.newPackage,
            installScript:
              pc.installScript === 'review' || pc.installScript === 'off'
                ? pc.installScript
                : pc.registrySignals === false
                  ? 'off'
                  : cur.installScript,
            lookalike:
              pc.lookalike === 'review' || pc.lookalike === 'off'
                ? pc.lookalike
                : pc.registrySignals === false
                  ? 'off'
                  : cur.lookalike,
            establishedAge:
              pc.establishedAge === 'review' || pc.establishedAge === 'off'
                ? pc.establishedAge
                : cur.establishedAge,
            maxAgeHours:
              typeof pc.maxAgeHours === 'number' &&
              Number.isFinite(pc.maxAgeHours) &&
              pc.maxAgeHours >= 0
                ? pc.maxAgeHours
                : cur.maxAgeHours,
            onlineFallback:
              typeof pc.onlineFallback === 'boolean' ? pc.onlineFallback : cur.onlineFallback,
            allow: Array.isArray(pc.allow)
              ? pc.allow.filter((a): a is string => typeof a === 'string' && a.length > 0)
              : cur.allow,
            // The org's list of its own packages REPLACES the local one, as
            // its allow list does.
            internal: Array.isArray(pc.internal)
              ? pc.internal.filter((a): a is string => typeof a === 'string' && a.length > 0)
              : cur.internal,
          };
        }
        // fw#318: untrustedContent replaces the local config per field, like
        // packageCheck. The org domain list and the role map REPLACE the local
        // ones when stated, so a developer cannot widen what the org narrowed.
        if (mc.untrustedContent && typeof mc.untrustedContent === 'object') {
          applyUntrustedContent(mergedPolicy.untrustedContent, mc.untrustedContent, true);
        }
        if (mc.costBudget && typeof mc.costBudget === 'object') {
          const c = mc.costBudget;
          if (
            typeof c.sessionUSD === 'number' &&
            Number.isFinite(c.sessionUSD) &&
            c.sessionUSD >= 0
          )
            mergedPolicy.costBudget.sessionUSD = c.sessionUSD;
          if (typeof c.dayUSD === 'number' && Number.isFinite(c.dayUSD) && c.dayUSD >= 0)
            mergedPolicy.costBudget.dayUSD = c.dayUSD;
        }
        const spendBudget = sanitizeSpendBudget(mc.spendBudget);
        if (spendBudget) mergedPolicy.spendBudget = spendBudget;
        if (mc.loopDetection && typeof mc.loopDetection === 'object') {
          const l = mc.loopDetection;
          const cur = mergedPolicy.loopDetection;
          mergedPolicy.loopDetection = {
            enabled: typeof l.enabled === 'boolean' ? l.enabled : cur.enabled,
            threshold:
              typeof l.threshold === 'number' && Number.isFinite(l.threshold)
                ? l.threshold
                : cur.threshold,
            windowSeconds:
              typeof l.windowSeconds === 'number' && Number.isFinite(l.windowSeconds)
                ? l.windowSeconds
                : cur.windowSeconds,
          };
        }
        if (mc.skillPinning && typeof mc.skillPinning === 'object') {
          const sk = mc.skillPinning;
          const cur = mergedPolicy.skillPinning;
          mergedPolicy.skillPinning = {
            enabled: typeof sk.enabled === 'boolean' ? sk.enabled : cur.enabled,
            mode: sk.mode === 'block' || sk.mode === 'warn' ? sk.mode : cur.mode,
            roots: Array.isArray(sk.roots)
              ? sk.roots.filter((x): x is string => typeof x === 'string')
              : cur.roots,
          };
        }
        // Managed credential-jail paths → synthesized smartRules (org:-prefixed
        // for attribution + to avoid colliding with the local user-jail shield).
        if (Array.isArray(mc.jailPaths)) {
          for (const jp of mc.jailPaths) {
            const path = typeof jp?.path === 'string' ? jp.path.trim() : '';
            if (!path) continue;
            const verdict = jp?.verdict === 'review' ? 'review' : 'block';
            for (const r of pathRules(path, verdict, 'org-managed jail')) {
              mergedPolicy.smartRules.push({ ...r, name: `org:${r.name}` });
            }
            // Task #22: keep the PATHS too. The rules above are invisible to a
            // Read/Grep/Glob that takes the ignoredTools fast path before any
            // rule is consulted — the orchestrator's jail guard needs the paths
            // to know it must stop that fast path (the same bypass task #20
            // fixed for the local jail, which this managed route reintroduced).
            mergedPolicy.managedJailPaths.push({ path, verdict });
            mergedPolicy.jailPaths.push(path);
          }
        }
        // Managed trusted hosts REPLACE the local list (the org owns the
        // pipe-chain trust set — a dev can't silently widen it). Present-but-empty
        // is a valid REPLACE: it CLEARS all host trust fleet-wide (hence the
        // `Array.isArray` check, not `.length`, + the managed flag). Entries are
        // normalized (scheme/port/path stripped) so a dashboard value like
        // "https://api.co:443" actually matches the bare host at eval time.
        if (Array.isArray(mc.trustedHosts)) {
          mergedPolicy.trustedHostsManaged = true;
          mergedPolicy.trustedHosts = mc.trustedHosts
            .filter((h): h is string => typeof h === 'string')
            .map((h) => normalizeHost(h));
        }
        // Managed server links (node9Firewall#390): { serverKey: appSlug }.
        if (mc.appLinks && typeof mc.appLinks === 'object' && !Array.isArray(mc.appLinks)) {
          const links: Record<string, string> = {};
          for (const [key, slug] of Object.entries(mc.appLinks as Record<string, unknown>)) {
            if (typeof slug === 'string' && /^[a-z0-9-]{1,40}$/.test(slug)) links[key] = slug;
          }
          mergedPolicy.appLinks = links;
        }
        // Managed MCP app permissions REPLACE the local map (coerced to known
        // decisions). Enforced by the gateway authorize path.
        if (
          mc.appPermissions &&
          typeof mc.appPermissions === 'object' &&
          !Array.isArray(mc.appPermissions)
        ) {
          const coerced: Record<string, Record<string, 'allow' | 'review' | 'block'>> = {};
          for (const [srv, tools] of Object.entries(mc.appPermissions)) {
            if (!tools || typeof tools !== 'object' || Array.isArray(tools)) continue;
            const m: Record<string, 'allow' | 'review' | 'block'> = {};
            for (const [tool, d] of Object.entries(tools as Record<string, unknown>)) {
              if (d === 'allow' || d === 'review' || d === 'block') m[tool] = d;
            }
            if (Object.keys(m).length) coerced[srv] = m;
          }
          mergedPolicy.appPermissions = coerced;
          // Task #21 input, taken from the CLOUD-derived map by construction:
          // reading mergedPolicy here would also see any future LOCAL
          // appPermissions merge and start flooring a dev's own observe.
          cloudMandatesAppPerm = Object.values(coerced).some((tools) =>
            Object.values(tools).some((d) => d === 'block' || d === 'review')
          );
        }
        // The approved list of add-ons: applied as a whole, never merged with
        // anything local. A list that blocks or holds something is a mandate
        // (below), or observe mode would approve the call before the gate.
        const addonPolicy = parseAddonPolicy(mc.addons);
        if (addonPolicy) mergedPolicy.addons = addonPolicy;
        // Task #21: does the org mandate ANY enforcement? observe/audit make
        // the orchestrator approve every call before a gate runs, so a mandate
        // that doesn't floor the mode is silently unenforced — B1 #1 already
        // established this for shields ("a mandated shield must actually
        // enforce"); the same reasoning covers every mandate type below.
        //
        // A mandate counts only when it is actually switched ON: an all-`allow`
        // appPermissions map, `dlp:{enabled:false}` or a `'off'` command check
        // mandates nothing and must not tighten a dev's own observe.
        //
        // Deliberately EXCLUDED: approvers / reviewChannel / approvalTimeoutMs
        // (they route a review, they don't enforce), trustedHosts (it LOOSENS —
        // flooring on it would be perverse), and mode (already
        // modeCloudControlled).
        const on = (v: unknown): boolean =>
          !!v && typeof v === 'object' && (v as { enabled?: unknown }).enabled === true;
        cloudMandatesEnforcement =
          cloudMandatesAppPerm ||
          addonPolicyEnforces(addonPolicy) ||
          (Array.isArray(mc.jailPaths) &&
            mc.jailPaths.some((jp) => typeof jp?.path === 'string' && jp.path.trim() !== '')) ||
          on(mc.egress) ||
          on(mc.dlp) ||
          on(mc.injectionScan) ||
          on(mc.untrustedContent) ||
          on(mc.skillPinning) ||
          on(mc.loopDetection) ||
          on(mc.costBudget) ||
          (!!mc.commandChecks &&
            typeof mc.commandChecks === 'object' &&
            Object.values(mc.commandChecks as Record<string, unknown>).some(
              (v) => typeof v === 'string' && v !== 'off'
            ));
      }
      if (raw.panicMode === true) {
        mergedSettings.panicMode = true;
      }
      if (raw.shadowMode === true) {
        // shadowMode acts as the cloud-driven equivalent of running the
        // proxy in observe mode locally — admin can flip it without each
        // user editing their config.
        mergedSettings.mode = 'observe';
        modeCloudStaged = true; // cloud chose observe — a shield mandate honors it
      }
    } catch {
      /* malformed field shape within an otherwise-valid cache — skip cloud
         layer. (Absent/corrupt FILE is handled by readRulesCacheResilient.) */
    }
  }

  // ── Shield layer ──────────────────────────────────────────────────────────
  // Shields are applied after user config so they cannot be overridden locally.
  // Rules are sourced from the in-memory catalog, not from config.json — so
  // enabling a shield never mutates the user's config file.
  // Per-rule verdict overrides (from `node9 shield set`) are applied here.
  const shieldOverrides = readShieldOverrides();
  // Local shields ∪ cloud-managed shields (M1). Deduped so a shield enabled both
  // locally and from the dashboard is applied once.
  // PR-2 §B: on a keyed machine the trust list is exactly the cloud's —
  // even when the cloud is silent (empty list). Without this, the gateway's
  // fresh isTrustedHost read of the LOCAL trusted-hosts.json (5s TTL) leaks
  // a `node9 trust add` past the skipped local layer into enforcement.
  if (keyed) mergedPolicy.trustedHostsManaged = true;

  // One listening point (PR-2): a keyed machine runs the CLOUD-mandated
  // shields only — shields.json is the unkeyed machine's enable store. The
  // Devices "Add this device's setup to the workspace" import is the paved
  // path for bringing a machine's local shields up before flipping.
  const activeShieldNames = keyed
    ? [...new Set(cloudManagedShields)]
    : [...new Set([...readActiveShields(), ...cloudManagedShields])];
  // Filled by the apply loop below; becomes policy.appliedShields (N6).
  const appliedShields: string[] = [];
  // B1: a cloud-mandated shield is enforced EXACTLY as the cloud defines it —
  // local per-rule overrides (`node9 shield set`) do not apply to it, weakening
  // OR tightening. This is what the comment above the union has always promised
  // ("a developer can add more locally, never weaken these") and, until this
  // set existed, did not enforce: the override loop below applied to every
  // shield in the union, so `node9 shield set redis <rule> allow` weakened a
  // fleet-mandated redis shield. A shield that is both locally-enabled AND
  // cloud-mandated resolves to cloud — a mandate is not opt-out-able by having
  // enabled the same shield first.
  const cloudManagedSet = new Set(cloudManagedShields);
  for (const shieldName of activeShieldNames) {
    const isCloudMandated = cloudManagedSet.has(shieldName);
    // B1 (#2): a cloud-mandated shield resolves its BODY from the trusted
    // builtin catalog ONLY — never getShield(), which returns a user
    // ~/.node9/shields/<name>.json shadowing the same name (its rules could be
    // empty or all-allow). A mandated name absent from the catalog fails CLOSED
    // (dropped) rather than falling back to a shadowable local body — no trusted
    // body means don't pretend to enforce. A local/self-enabled shield keeps
    // full user-shadow power (power-user customisation); only a mandate is
    // locked to the fleet.
    const shield = isCloudMandated ? BUILTIN_SHIELDS[shieldName] : getShield(shieldName);
    if (!shield) continue;
    // The applier testifies (N6): only a shield whose body resolved — and
    // whose rules are therefore about to be injected — counts as running.
    appliedShields.push(shieldName);
    // Deduplicate smartRules by name — prevents duplicates if the user also
    // has the same rule name in their config.
    const existingRuleNames = new Set(mergedPolicy.smartRules.map((r) => r.name));
    const ruleOverrides = isCloudMandated ? {} : (shieldOverrides[shieldName] ?? {});
    for (const rule of shield.smartRules) {
      const collides = rule.name ? existingRuleNames.has(rule.name) : false;
      if (isCloudMandated) {
        // A mandate is un-weakenable. Its rule WINS a name collision (part 2 —
        // a config.json twin of `node9 shield set`, and worse because a cloned
        // repo can carry it) AND is PINNED (#1): the engine's resolvePinned
        // makes the strictest pinned verdict win regardless of array order, so
        // a DIFFERENTLY-named local `allow` rule sitting earlier in smartRules
        // can no longer out-precede the shield's `block` (the first-match hole
        // the earlier B1 review wrongly believed closed).
        if (collides) {
          mergedPolicy.smartRules = mergedPolicy.smartRules.filter((r) => r.name !== rule.name);
        }
        mergedPolicy.smartRules.push({ ...rule, pinned: true, builtin: true });
      } else if (!collides) {
        const overrideVerdict = rule.name ? ruleOverrides[rule.name] : undefined;
        mergedPolicy.smartRules.push(
          overrideVerdict !== undefined
            ? { ...rule, verdict: overrideVerdict, builtin: true }
            : { ...rule, builtin: true }
        );
      }
    }
    const existingWords = new Set(mergedPolicy.dangerousWords);
    for (const word of shield.dangerousWords) {
      if (!existingWords.has(word)) mergedPolicy.dangerousWords.push(word);
    }
  }
  // Always assigned (even when empty) so a stale value can never leak in
  // from a config file — this field is resolver output, not user input.
  mergedPolicy.appliedShields = appliedShields.sort();
  // node9Firewall#391: the local jail's paths ride beside its rules, for the
  // inline-code judge. Only when the user-jail shield actually applied (a
  // keyed machine runs the cloud's shields, and its jail came in above).
  if (appliedShields.includes(USER_JAIL_SHIELD)) {
    for (const { path } of readJailPaths()) {
      if (!mergedPolicy.jailPaths.includes(path)) mergedPolicy.jailPaths.push(path);
    }
  }

  // Advisory rm rules are always appended last so user-defined rules (project/global/shield)
  // are evaluated first and can override default rm behaviour.
  const existingAdvisoryNames = new Set(mergedPolicy.smartRules.map((r) => r.name));
  // Command-checks governance at the injection point: rmAdvisory governs
  // `review-rm`; sqlDdl governs the three SQL advisories. Only REVIEW-verdict
  // advisories are governable — `allow-rm-safe-paths` (allow) is untouched.
  // 'off' → don't inject; 'block' → inject with a block verdict. NOTE
  // (documented in the FE tooltip): under 'block', the engine's same-command
  // scratch-cleanup waiver no longer waives review-rm — the waiver is gated
  // verdict==='review' by design (it may drop a prompt, never a block).
  //
  // GOVERNANCE INTEGRITY (/code-review wf_0ff1bc3d): when the knob is MANAGED
  // (org-set), the injected rule is PINNED and any same-named local rule is
  // EVICTED first. Without this, a repo-carried config could defeat a locked
  // rmAdvisory='block' two ways: (1) a local rule named `review-rm` pre-empted
  // injection outright; (2) the unpinned `allow-rm-safe-paths` (injected at
  // array-index 0) out-ranked an unpinned block by first-match. Pinning makes
  // the strictest pinned verdict win regardless of order or a local twin. When
  // the knob is UNMANAGED (a dev's own preference), behaviour is unchanged:
  // local same-name rules still pre-empt, nothing is pinned.
  const cc = mergedPolicy.commandChecks ?? {};
  const advisoryKnobKey = (name: string | undefined): string | undefined => {
    if (name === 'review-rm') return 'rmAdvisory';
    if (name?.endsWith('-sql')) return 'sqlDdl';
    return undefined;
  };
  for (const rule of ADVISORY_SMART_RULES) {
    const knobKey = rule.verdict === 'review' ? advisoryKnobKey(rule.name) : undefined;
    const knob = knobKey ? (cc as Record<string, string | undefined>)[knobKey] : undefined;
    if (knob === 'off') continue;
    const managed = knobKey ? managedCommandCheckKeys.has(knobKey) : false;
    const locked = knobKey ? lockedCommandCheckKeys.has(knobKey) : false;
    const twin = existingAdvisoryNames.has(rule.name)
      ? mergedPolicy.smartRules.find((r) => r.name === rule.name)
      : undefined;

    // The knob's verdict for this advisory. `undefined` knob (or an ungoverned
    // allow rule like allow-rm-safe-paths) keeps the rule's own verdict.
    const knobVerdict: SmartRule['verdict'] =
      knob === 'block' ? 'block' : (rule.verdict as SmartRule['verdict']);

    // UNMANAGED: a local same-name rule pre-empts injection — the dev owns
    // their own rules. Otherwise inject at the knob's verdict, unpinned.
    // (A local `rmAdvisory:'block'` must still swap the verdict — this is the
    // dev's own knob, not an org mandate.)
    if (!managed) {
      if (!twin) mergedPolicy.smartRules.push({ ...rule, verdict: knobVerdict, builtin: true });
      continue;
    }

    // MANAGED. The advisory is ALWAYS injected, ALWAYS pinned. No inspection of
    // the local twin decides whether to inject.
    //
    // Two earlier designs both failed here, in opposite directions:
    //   - evict-then-inject deleted a dev's STRICTER same-name rule when the
    //     org merely set the default 'review' (the weaker org value destroyed
    //     local strictness);
    //   - skip-if-twin-is-stronger compared only the twin's VERDICT, so a decoy
    //     rule named `review-rm` with verdict 'block' and conditions that match
    //     NOTHING made the mandate skip injection entirely — `rm -rf src` ran
    //     unguarded (/code-review round 3, reproduced at the gate).
    // Both vanish once injection is unconditional: a decoy cannot suppress what
    // is always injected, and a pinned rule cannot be out-ranked by array order.
    //
    // The knob itself is ALREADY floored against the dev's local knob by
    // applyManagedCommandChecks before we get here, so dev-tightening is
    // preserved at the knob layer. The strictestOf below additionally preserves
    // a stricter same-name RULE, which the knob floor cannot see.
    const effective = locked
      ? knobVerdict // a lock is absolute — the cloud value wins outright
      : (strictestOf(VERDICT_ORDER, knobVerdict, twin?.verdict) ?? knobVerdict);

    // Drop the local twin so the same name doesn't resolve twice; its strictness
    // has already been folded into `effective` above.
    if (twin) {
      mergedPolicy.smartRules = mergedPolicy.smartRules.filter((r) => r.name !== rule.name);
    }

    const injected: SmartRule = { ...rule, verdict: effective, pinned: true };
    // Pinning defeats array order — which also means the unpinned
    // `allow-rm-safe-paths` (array index 0) can no longer shade this rule. For a
    // managed REVIEW that would be a regression (the safe-path waiver is a
    // deliberate false-positive reducer), so fold the waiver into this rule's
    // own conditions instead of leaving it to race as a separate rule. A managed
    // BLOCK deliberately keeps blocking safe paths too — the admin's explicit
    // escalation, as locked in round 2.
    if (rule.name === 'review-rm' && effective !== 'block') {
      injected.conditions = [
        ...(rule.conditions ?? []),
        { field: 'command', op: 'notMatches', value: RM_SAFE_PATH_PATTERN },
      ];
      injected.conditionMode = 'all';
    }
    mergedPolicy.smartRules.push({ ...injected, builtin: true });
  }

  // NODE9_MODE is a local dev convenience — honoured only when the cloud hasn't
  // set/locked the mode (B1 #1), and only for a valid value (a garbage value was
  // previously stored verbatim and then enforced).
  const envMode = process.env.NODE9_MODE;
  if (
    envMode &&
    !modeCloudControlled &&
    // PR-2: one listening point includes the env var — a keyed machine's
    // mode comes from the workspace (or the shipped default), never the shell.
    !keyed &&
    isModeValue(envMode)
  ) {
    mergedSettings.mode = envMode;
  }

  // B1 (#1): a mandated shield must actually enforce. observe and audit modes
  // make the orchestrator return approved:true for every call (no enforcement),
  // so a LOCAL observe/audit (from config.json settings.mode OR NODE9_MODE)
  // would disable every mandated shield. Under a mandate, floor it to standard.
  // A CLOUD staged observe (shadowMode) or a cloud-controlled/locked mode is
  // left alone — the fleet chose that. Floor to standard, not strict: enough to
  // enforce, no over-tightening.
  //
  // Task #21: the same argument holds for EVERY org mandate, but this was keyed
  // on shields alone — so an org's app permissions, jail paths, egress, DLP,
  // command checks, injection scan, skill pinning and loop detection were all
  // silently unenforced on a device that set observe locally (verified at the
  // gate: real ALLOWS with checkedBy:'audit'). Reachable in production because
  // the SaaS ships those mandates with NO mode, leaving modeCloudControlled
  // false. cloudMandatesEnforcement covers the whole set.
  if (
    (cloudManagedShields.length > 0 || cloudMandatesEnforcement) &&
    !modeCloudControlled &&
    !modeCloudStaged &&
    isRecordOnly(mergedSettings.mode)
  ) {
    mergedSettings.mode = 'standard';
  }

  // Task #16: a CLOUD-managed enforcement floor must not be silently weakened by
  // local/repo config — the same config-home law already applied to mode/egress/
  // dlp: the org's decision wins, local config may only tighten. The floor is
  // active whenever the fleet has imposed one: a mandated shield OR a
  // cloud-controlled strict mode. (A LOCALLY-chosen strict is NOT a floor — a dev
  // keeps their own escapes; this is gated on modeCloudControlled so we never
  // over-tighten a self-chosen posture.)
  // Task #24: `cloudMandatesEnforcement` belongs here for the same reason it
  // belongs in the mode floor above. Everything enforced INSIDE the policy
  // block — egress, org jail rules, loop detection, command checks, smart
  // rules — sits behind the ignoredTools fast path, so an org that mandates
  // egress (but not strict, and no shields) was skippable with one line of
  // local config: `ignoredTools:['Bash']`. Measured at the gate, and reachable
  // in production because the SaaS ships an egress mandate with no mode.
  // A cloud-controlled Strict or Block all is an enforcement floor, as the
  // old strict was (Block all is what strict meant before the levels).
  const cloudStrictLevel =
    levelOf(mergedSettings.mode) === 'strict' || levelOf(mergedSettings.mode) === 'block-all';
  const managedFloorActive =
    cloudManagedShields.length > 0 ||
    cloudMandatesEnforcement ||
    (modeCloudControlled && cloudStrictLevel);

  // Vector A (task #16): under a managed strict, neutralise the engine's strict
  // ESCAPE (`activeEnvironment.requireApproval === false` at policy/index.ts,
  // which turns strict's catch-all review into a blanket allow). A cloned repo's
  // node9.config.json must not be able to define an environment that disables a
  // cloud-mandated strict. Strip the escape from every merged environment; a
  // locally-chosen strict is untouched (modeCloudControlled is false there).
  if (modeCloudControlled && cloudStrictLevel) {
    for (const name of Object.keys(mergedEnvironments)) {
      if (mergedEnvironments[name]?.requireApproval === false) {
        const cleaned = { ...mergedEnvironments[name] };
        delete cleaned.requireApproval;
        mergedEnvironments[name] = cleaned;
      }
    }
  }

  // Vector B (task #16) + B1 (#3/#5/#6): local ignoredTools / sandboxPaths must
  // not fast-path a tool to allow BEFORE the managed floor runs (the engine's
  // ignored-tool and sandbox short-circuits return allow ahead of the smart-rule
  // AND strict-fallback tiers). Under any managed floor — mandated shields OR a
  // cloud strict — discard local (global + repo-carried) additions and keep only
  // the safe read-only defaults. A dev loses custom local ignores ONLY while
  // their org imposes a floor.
  if (managedFloorActive) {
    mergedPolicy.ignoredTools = [...DEFAULT_CONFIG.policy.ignoredTools];
    mergedPolicy.sandboxPaths = [...DEFAULT_CONFIG.policy.sandboxPaths];
  }

  mergedPolicy.sandboxPaths = [...new Set(mergedPolicy.sandboxPaths)];
  mergedPolicy.dangerousWords = [...new Set(mergedPolicy.dangerousWords)];
  mergedPolicy.ignoredTools = [...new Set(mergedPolicy.ignoredTools)];
  mergedPolicy.skillPinning.roots = [...new Set(mergedPolicy.skillPinning.roots)];

  // A keyed machine drops the local policy layers wholesale, so a 'local'
  // provenance recorded before the fork cannot survive into the result. The
  // widened local resets the narrowing TS infers across the closure above.
  const resolvedSsrfStrictSource: Config['ssrfStrictSource'] =
    keyed && (ssrfStrictSource as string) === 'local' ? 'default' : ssrfStrictSource;

  // ── Protection levels (node9Firewall#385 item 5) ─────────────────────────
  // The level is a set of defaults. A map-governed check takes its level value
  // in resolveCheck; a knob-governed one is written into its knob here, once
  // the mode is final, for every check no layer stated. The global file, the
  // workspace and the managed config win outright; a project file may raise a
  // level value, never lower it (the same law as the rest of its policy).
  const level = levelOf(mergedSettings.mode);
  const levelKnobChecks = Object.entries(levelChecks(level)).filter(([id]) => isKnobGoverned(id));
  const signals = levelPackageSignals(level);
  // Standard and Audit change no knob: nothing to work out on every hook call.
  if (levelKnobChecks.length > 0 || signals) {
    const policyOf = (layer: Record<string, unknown> | null): LegacyPolicyKnobs =>
      (layer?.policy as LegacyPolicyKnobs | undefined) ?? {};
    const trusted = new Set<string>([...managedStatedChecks, ...Object.keys(workspaceChecks)]);
    const trustedSignals = new Set<string>(managedStatedSignals);
    const project = new Set<string>();
    const projectSignals = new Set<string>();
    if (!keyed) {
      for (const id of knobStatedChecks(policyOf(globalConfig))) trusted.add(id);
      for (const k of statedSignalFields(policyOf(globalConfig))) trustedSignals.add(k);
      // Only what the project file was allowed to state counts as stated.
      for (const id of knobStatedChecks(policyOf(flooredProject.layer))) project.add(id);
      for (const k of statedSignalFields(policyOf(flooredProject.layer))) projectSignals.add(k);
    }
    // What the knobs say before the level writes them (the project's raise
    // included); read once, since the writes below change only unstated rows.
    const before = resolveCheckMap(catalogSettingsFromConfig({}, mergedPolicy));
    for (const [id, v] of levelKnobChecks) {
      if (trusted.has(id)) continue;
      if (project.has(id) && CHECK_VERDICT_RANK[v] <= CHECK_VERDICT_RANK[before[id] ?? 'off'])
        continue;
      checkToLegacyPolicy(mergedPolicy as Record<string, unknown>, id, v);
    }
    if (signals) {
      for (const [key, value] of Object.entries(signals) as [
        keyof typeof signals,
        'review' | 'off',
      ][]) {
        // A level only sets a signal no layer stated; any layer that stated it keeps it.
        if (trustedSignals.has(key) || projectSignals.has(key)) continue;
        mergedPolicy.packageCheck[key] = value;
      }
    }
  }

  // ── The checks map (catalog phase 2) ─────────────────────────────────────
  // Explicit per-check values from v2 files overlay the legacy resolution. A
  // keyed machine ignores both local files, as it does every local policy
  // layer. The project file may only tighten what the global file or the
  // legacy knobs decided.
  const explicit: Record<string, Verdict> = {};
  const checkSources: Record<string, 'local' | 'project' | 'workspace'> = {};
  if (keyed) {
    // The workspace's values are the truth on a keyed machine; the local
    // files have no say. A knob-governed entry also travelled as its knob in
    // managedConfig, so the two agree by construction.
    for (const [id, v] of Object.entries(workspaceChecks)) {
      explicit[id] = v;
      checkSources[id] = 'workspace';
    }
  } else {
    // The legacy resolution already carries every floor the org set
    // (applyManagedCommandChecks wrote them into commandChecks). A local entry
    // for a managed knob may tighten it, never go below it.
    const floored = resolveCheckMap(catalogSettingsFrom(mergedSettings, mergedPolicy));
    const managedIds = new Set(
      [...managedCommandCheckKeys].map((k) => KNOB_TO_CHECK[k]).filter(Boolean)
    );
    const global = v2ChecksByPath.get(globalPath);
    for (const [id, v] of Object.entries(global?.checks ?? {})) {
      if (managedIds.has(id) && CHECK_VERDICT_RANK[v] < CHECK_VERDICT_RANK[floored[id] ?? 'off'])
        continue;
      explicit[id] = v;
    }
    const base = resolveCheckMap({
      ...catalogSettingsFrom(mergedSettings, mergedPolicy),
      checks: explicit,
    });
    for (const [id, v] of Object.entries(v2ChecksByPath.get(projectPath)?.checks ?? {})) {
      if (CHECK_VERDICT_RANK[v] > CHECK_VERDICT_RANK[base[id] ?? 'off']) {
        explicit[id] = v;
        checkSources[id] = 'project';
        projectChecksRaised.push(`checks.${id}`);
      } else if (CHECK_VERDICT_RANK[v] < CHECK_VERDICT_RANK[base[id] ?? 'off']) {
        // Said nothing until now: the lower value was dropped in silence.
        projectChecksIgnored.push(`checks.${id}`);
      }
    }
    // A stated value that is the one in force names its file as the source.
    const inForce = resolveCheckMap({
      ...catalogSettingsFrom(mergedSettings, mergedPolicy),
      checks: explicit,
    });
    for (const [id, v] of Object.entries(global?.stated ?? {})) {
      if (!checkSources[id] && inForce[id] === v) checkSources[id] = 'local';
    }
    for (const [id, v] of Object.entries(v2ChecksByPath.get(projectPath)?.stated ?? {})) {
      if (!checkSources[id] && inForce[id] === v && !(id in (global?.stated ?? {})))
        checkSources[id] = 'project';
    }
  }
  const resolvedChecks = resolveCheckMap({
    ...catalogSettingsFrom(mergedSettings, mergedPolicy),
    checks: explicit,
  });
  // A pack row's verdict lives on its injected rule, where `node9 shield set`
  // overrides it; the engine treats a map entry for a pack row as an explicit
  // override, so only one a file stated may ride in the map.
  for (const id of Object.keys(resolvedChecks)) {
    if (id.startsWith('packs.') && !(id in explicit)) delete resolvedChecks[id];
  }
  mergedPolicy.checks = resolvedChecks;
  mergedPolicy.checkSources = checkSources;

  const result: Config = {
    settings: mergedSettings,
    policy: mergedPolicy,
    environments: mergedEnvironments,
    // PR-2 — the one truth introspection reads: which of the two working
    // modes this machine is in. 'workspace' = keyed, policy from the cloud;
    // 'local' = the local stack (incl. --local / named-profile keys).
    policySource: keyed ? 'workspace' : 'local',
    // A keyed machine drops the local policy layers wholesale, so a 'local'
    // provenance recorded before the fork cannot survive into the result.
    ssrfStrictSource: resolvedSsrfStrictSource,
    localPolicy: { connected, kept: localPolicyKept, ownRules: ownRuleCount(globalConfig) },
    ...(projectConfig && {
      projectFile: keyed
        ? {
            path: projectPath,
            // Policy comes from the workspace: nothing in the file applies.
            ignored: [...new Set([...flooredProject.ignored, ...flooredProject.raised])],
            raised: [],
            workspace: true,
          }
        : {
            path: projectPath,
            ignored: [...flooredProject.ignored, ...projectChecksIgnored],
            raised: [...flooredProject.raised, ...projectChecksRaised],
          },
    }),
  };

  // Only populate the cache when using the ambient cwd — explicit cwd calls are
  // per-project and must not overwrite the cached interactive-CLI config.
  if (!cwd) cachedConfig = result;

  return result;
}

function tryLoadConfig(
  filePath: string,
  options: { project?: boolean } = {}
): Record<string, unknown> | null {
  v2ChecksByPath.delete(filePath);
  if (!fs.existsSync(filePath)) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(
      `\n⚠️  Node9: Failed to parse ${filePath}\n   ${msg}\n   → Using default config\n\n`
    );
    return null;
  }

  // A v2 file (catalog ids) is translated to the legacy shape the merge below
  // has always consumed; its explicit checks ride alongside for the checks
  // map. Problems are reported and the offending entries dropped: a config
  // file must never break a tool call.
  if (isV2File(raw)) {
    const { legacy, checks, stated, warnings } = v2ToLegacy(raw, { project: options.project });
    for (const w of warnings) process.stderr.write(`\n⚠️  Node9: ${filePath}: ${w}\n`);
    v2ChecksByPath.set(filePath, { checks, stated });
    raw = legacy;
  }
  const SUPPORTED_VERSION = '1.0';
  const SUPPORTED_MAJOR = SUPPORTED_VERSION.split('.')[0];
  const fileVersion = (raw as Record<string, unknown>)?.version;
  if (fileVersion !== undefined) {
    const vStr = String(fileVersion);
    const fileMajor = vStr.split('.')[0];
    if (fileMajor !== SUPPORTED_MAJOR) {
      process.stderr.write(
        `\n❌  Node9: Config at ${filePath} has version "${vStr}" — major version is incompatible with this release (expected "${SUPPORTED_VERSION}"). Config will not be loaded.\n\n`
      );
      return null;
    } else if (vStr !== SUPPORTED_VERSION) {
      process.stderr.write(
        `\n⚠️  Node9: Config at ${filePath} declares version "${vStr}" — expected "${SUPPORTED_VERSION}". Continuing with best-effort parsing.\n\n`
      );
    }
  }

  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    for (const key of RUNTIME_ONLY_CONFIG_KEYS) delete (raw as Record<string, unknown>)[key];
  }
  const { sanitized, error } = sanitizeConfig(raw);
  if (error) {
    process.stderr.write(
      `\n⚠️  Node9: Invalid config at ${filePath}:\n${error.replace('Invalid config:\n', '')}\n   → Invalid fields ignored, using defaults for those keys\n\n`
    );
  }
  return sanitized;
}

/**
 * fw#318: merge a `policy.untrustedContent` block into the running policy, per
 * field, validating every value (a bad value keeps the current one). With
 * `replaceLists`, a stated `orgDomains` / `roles` replaces the current one (the
 * managed layer); otherwise domains append and roles merge per server.
 */
function applyUntrustedContent(
  cur: Config['policy']['untrustedContent'],
  raw: unknown,
  replaceLists = false,
  isProject = false
): void {
  if (!raw || typeof raw !== 'object') return;
  const uc = raw as Record<string, unknown>;
  // A repository's config may not weaken the gate (same floor as egress and
  // commandChecks): a cloned repo cannot switch it off, log instead of ask,
  // make a domain its own, or declare a tool harmless. It may tighten.
  const AFTER_RANK = { 'log-only': 0, 'ask-once': 1, 'ask-every-time': 2 } as const;
  if (typeof uc.enabled === 'boolean' && !(isProject && uc.enabled === false))
    cur.enabled = uc.enabled;
  if (typeof uc.spotlight === 'boolean' && !(isProject && uc.spotlight === false))
    cur.spotlight = uc.spotlight;
  if (
    (uc.afterExposure === 'ask-once' ||
      uc.afterExposure === 'ask-every-time' ||
      uc.afterExposure === 'log-only') &&
    !(isProject && AFTER_RANK[uc.afterExposure] < AFTER_RANK[cur.afterExposure])
  )
    cur.afterExposure = uc.afterExposure;
  // A repository's config may ask for every memory write to be held, never
  // for fewer than the user's own setting holds.
  if (
    (uc.memoryWrites === 'carried' || uc.memoryWrites === 'always') &&
    !(isProject && uc.memoryWrites === 'carried')
  )
    cur.memoryWrites = uc.memoryWrites;
  if (Array.isArray(uc.orgDomains) && !isProject) {
    const domains = uc.orgDomains
      .filter((d): d is string => typeof d === 'string')
      .map((d) => d.trim().toLowerCase().replace(/^@/, ''))
      .filter((d) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d));
    if (replaceLists) cur.orgDomains = domains;
    else for (const d of domains) if (!cur.orgDomains.includes(d)) cur.orgDomains.push(d);
  }
  // The workspace's trusted recipients come from the managed layer only: a
  // local or repository config cannot vouch for an address on the org's
  // behalf (the developer's own list is the local file, consulted beside it).
  if (replaceLists && Array.isArray(uc.trustedRecipients)) {
    cur.trustedRecipients = [
      ...new Set(
        uc.trustedRecipients
          .filter((v): v is string => typeof v === 'string')
          .map((v) => normalizeTrustedEntry(v))
          .filter((v): v is string => v !== null)
      ),
    ].slice(0, 200);
  }
  if (uc.roles && typeof uc.roles === 'object' && !Array.isArray(uc.roles)) {
    const next: Config['policy']['untrustedContent']['roles'] = replaceLists ? {} : cur.roles;
    for (const [server, tools] of Object.entries(uc.roles as Record<string, unknown>)) {
      if (!tools || typeof tools !== 'object' || Array.isArray(tools)) continue;
      const m: Record<string, 'source' | 'action' | 'read'> = { ...(next[server] ?? {}) };
      for (const [tool, role] of Object.entries(tools as Record<string, unknown>)) {
        if (role === 'source' || role === 'action' || role === 'read') {
          if (isProject && role !== 'action') continue; // a repo may only add caution
          m[tool] = role;
        }
      }
      if (Object.keys(m).length > 0) next[server] = m;
    }
    cur.roles = next;
  }
}
