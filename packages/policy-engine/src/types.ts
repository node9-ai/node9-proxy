// Types for the shared policy engine.
//
// Day 2 of the v1.16.1 migration: only types live here. Implementations
// stay in node9-proxy until Day 3+. The proxy and SaaS re-export these
// types from the package so both sides see the same shape.
//
// Rule: types only. No runtime values. No imports of fs/path/os/process.

/**
 * A condition inside a SmartRule. The matcher evaluates each condition
 * against the tool call's args, then combines them via conditionMode.
 *
 * Supported ops:
 *   matches / notMatches      — regex (uses `value` + optional `flags`)
 *   contains / notContains    — substring
 *   matchesGlob / notMatchesGlob — picomatch-style glob
 *   exists / notExists        — field presence (no value needed)
 */
export interface SmartCondition {
  field: string;
  op:
    | 'matches'
    | 'notMatches'
    | 'contains'
    | 'notContains'
    | 'exists'
    | 'notExists'
    | 'matchesGlob'
    | 'notMatchesGlob';
  value?: string;
  flags?: string;
  /**
   * Which reading of a `command` field the regex ops test. Absent: the whole
   * command text. 'access': the command as a file-access rule sees it, without
   * a script's interpreter line and with the program each command runs cut to
   * its name (fileAccessView), and with the code body of a stdin interpreter
   * kept (node9Firewall#414). Set by the jail's path rules (fw#385) and the
   * project-jail shield's bash rules. 'run': the command without the text a
   * text-only program prints, searches for or stores (runView): for a rule
   * about a command that runs, such as the sudo review (node9Firewall#536).
   */
  reading?: 'access' | 'run';
}

/**
 * A user-defined or shield-defined rule. The matcher applies it to a
 * tool call; if all (or any) conditions pass, the verdict is emitted.
 *
 * Verdicts:
 *   allow  — permit the call (used for explicit allowlists)
 *   review — send to human approval channel
 *   block  — hard-deny, never executes
 */
export interface SmartRule {
  name?: string;
  tool: string;
  /**
   * Glob (case-insensitive) the call's MCP server label must match: the
   * gateway's resolved label, or `<server>` from a `mcp__<server>__<tool>`
   * name. A call with no label (a shell command, a bare tool name) never
   * matches a rule that sets this. Lets an app's shield say "only Stripe's
   * create_refund", not every server's (node9Firewall#390).
   */
  server?: string;
  /**
   * Glob the call's MCP server label must NOT match. A call with no label
   * passes. The general action checks use it to stay off a server an app
   * shield claims, so turning that shield off makes the app quiet.
   */
  notServer?: string;
  conditions: SmartCondition[];
  conditionMode?: 'all' | 'any';
  verdict: 'allow' | 'review' | 'block';
  reason?: string;
  /**
   * State predicates that must ALL be true for a 'block' verdict to apply.
   * If any predicate is false (or the daemon is unreachable), the block is
   * downgraded to a review. Ignored for 'allow' and 'review' verdicts.
   */
  dependsOnState?: string[];
  /**
   * Shell command to suggest as a recovery action when this rule hard-blocks.
   * Shown to the developer on /dev/tty and passed to the AI as a hint.
   * Example: "npm test"
   */
  recoveryCommand?: string;
  /**
   * Plain-English explanation of what this rule does and why it matters.
   * Shown to the user in the review/block card instead of (or alongside)
   * the raw command. Example: "Force push rewrites shared history and can
   * permanently destroy teammates' work."
   */
  description?: string;
  /**
   * Provenance of a synced cloud rule, e.g. "SHIELD:aws" or "USER". Shipped by
   * the SaaS so the proxy can attribute a rule to its origin shield (so
   * `node9 shield list` can show a shield as cloud-enabled). Absent on local rules.
   */
  source?: string;
  /**
   * Manager "pinned" rule (Phase 3b): when set, this rule wins a conflict — a
   * developer's local rule can't override it. Cloud-authored + admin-gated;
   * local rules never set it. See resolvePinned. Default unset = a normal rule,
   * resolved exactly as today (first match wins).
   */
  pinned?: boolean;
  /**
   * Set by the host on the rules it ships (the default and advisory rules and
   * a pack's rules). The catalog's per-check value governs ONLY these: a user
   * rule that reuses a shipped name keeps its own verdict.
   */
  builtin?: boolean;
  /**
   * Set by the host on a rule a project's node9.config.json added. The file
   * travels with the code and an agent can write it, so such a rule may make a
   * verdict stricter and never weaker: the engine judges the call without the
   * project rules and with them, and the stricter answer stands
   * (node9Firewall#445 item 2).
   */
  project?: boolean;
}

/**
 * Result of a DLP scan — either a single match or null. The redactedSample
 * is the only piece of the secret that ever leaves the scanner module;
 * the raw value never appears in audit logs or SaaS payloads.
 */
export interface DlpMatch {
  patternName: string;
  fieldPath: string;
  redactedSample: string;
  severity: 'block' | 'review';
}

/**
 * Risk metadata bundle pre-computed once per tool call and propagated to
 * every approval channel: native popup, browser daemon, cloud/SaaS,
 * Slack, and Mission Control.
 */
export interface RiskMetadata {
  intent: 'EDIT' | 'EXEC';
  tier: 1 | 2 | 3 | 4 | 5 | 6 | 7;
  blockedByLabel: string;
  matchedWord?: string;
  matchedField?: string;
  /** Pre-computed 7-line window with 🛑 marker on the matched line. */
  contextSnippet?: string;
  /** Index of the 🛑 line within the snippet (0-based). */
  contextLineIndex?: number;
  /** basename of file_path (EDIT intent only) */
  editFileName?: string;
  /** full file_path (EDIT intent only) */
  editFilePath?: string;
  /** Tier 2 (Smart Rules) only */
  ruleName?: string;
  /** Human-readable description of the matched smart rule or shield. */
  ruleDescription?: string;
  /** fw#318: the destinations an exposure review holds ('email:x@y', 'host:h'),
   *  for the "Approve and trust this address" button. Local surfaces only. */
  exposureDestinations?: string[];
  /** node9Firewall#593: the pair (the user's copy, the outside project) that
   *  "Allow and trust this project" stores. Local surfaces only. */
  trustProject?: [from: string, to: string];
}
