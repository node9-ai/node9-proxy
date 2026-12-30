// @node9/policy-engine — shared policy evaluation engine.
//
// Goal: a pure-function library both node9-proxy and node9Firewall import,
// so DLP patterns, AST shell parsing, smart-rule matching, and shield
// definitions live in exactly one place. No fs/process/os imports at
// runtime — host code passes paths and state in.
//
// Day 3: DLP module moved here. Path-resolving I/O lives in the proxy's
// scanFilePath wrapper since that's filesystem access.

/** Engine version stamped on audit entries for future drift detection. */
export const ENGINE_VERSION = '1.4.0';

export type { SmartCondition, SmartRule, DlpMatch, RiskMetadata } from './types';
export { derivedWrites, pipelineTexts, type DerivedWrite } from './shell/derived-writes';
export type { Node9Install, Node9DisarmHost } from './shell/node9-removal';
export { shellFileOps, type ShellFileOp, type ShellFileOps } from './shell/text-writes';
export { trimTrailingSlashes } from './shell/slashes';
export {
  collectFileAccesses,
  evaluateProtectedFileAccess,
  fileToolOperation,
  incompleteFileVerdict,
} from './files/protected-access';
export type { ProtectedFileVerdict } from './files/protected-access';
export {
  normalizeFilePath,
  isLegacySystemPath,
  isPasswordHashPath,
  SYSTEM_AUTH_FILES,
  SYSTEM_AUTH_DIRS,
  STARTUP_NAMES,
  AGENT_INSTRUCTION_FILES,
  AGENT_INSTRUCTION_DIRS,
  isAgentInstructionPath,
  isAgentMemoryPath,
  isInside,
  isPublicSshMaterial,
  PUBLIC_SSH_NAME_SOURCE,
} from './files/paths';
export type { FileAccess, FileAccessContext, Node9InstallPaths } from './files/paths';

// DLP — pure scanners. Path-resolving I/O wraps matchSensitivePath in the proxy.
export {
  DLP_PATTERNS,
  DLP_SCAN_LIMITS,
  scanArgs,
  matchArgumentText,
  scanText,
  redactText,
  scanInjection,
  matchSensitivePath,
  sensitivePathMatch,
  SENSITIVE_PATH_REGEXES,
} from './dlp';
export type { InjectionMatch, InjectionContext, InjectionConfidence } from './dlp';
export {
  secretEvidence,
  withoutKeyWrappers,
  KEY_WRAPPER_PATTERNS,
  NAME_ONLY_PATTERNS,
} from './dlp/evidence';
export type { SecretEvidence } from './dlp/evidence';
export {
  stripInvisible,
  foldHomoglyphs,
  normalizeForScan,
  decodeEmbeddedBase64,
  decodeEmbeddedHex,
  scanViews,
} from './dlp';
export type { ScanView } from './dlp';

// What stands between a hook command and the package runner it names (scan-repo).
export { packageRunnerCalls } from './shell/hook-guards';
export type { RunnerCall, RunnerCalls, RunnerGuard } from './shell/hook-guards';

// Shell — AST-based detectors (mvdan-sh). Pure: input is a string, output is a verdict.
export type {
  ShellCommandAnalysis,
  FsOpVerdict,
  ShellDestination,
  InlineExecReview,
} from './shell';
export {
  normalizeCommandForPolicy,
  fileAccessView,
  detectDangerousShellExec,
  downloadRunByShell,
  detectDangerousEval,
  analyzeShellCommand,
  analyzeFsOperation,
  jailedGlobTarget,
  analysisBudgetSpent,
  onUnreadText,
  parseableCommand,
  unreadSyntaxOf,
  beginAnalysisBudget,
  endAnalysisBudget,
  MAX_UNWRAP_DEPTH,
  readingsPastLimit,
  isProtectedHomePath,
  BASH_TOOL_NAMES,
  isBashTool,
  isShellShapedTool,
  inspectionEntry,
  inspectionLayers,
  resolveShellInput,
  shellRuleArgs,
  toolMatchesRule,
  detectInlineExec,
  inlineExecReview,
  inlineExecReason,
  inlineExecDescription,
  AST_FS_REGEX_RULES,
  FS_READ_TOOLS,
  COMMAND_WRAPPERS,
  SHELL_INTERPRETERS,
  baseWord,
  handsCommandOn,
  NET_BINARIES,
  positionedArgs,
  PATTERN_VERB_NAMES,
  patternShapeOf,
  fileOperandFlagsOf,
  COPY_VERBS,
  sampleCopyCommand,
  type PositionedArg,
  unwrapCommandHead,
  extractShellDestinations,
  shellScriptOperands,
  parseDestHost,
} from './shell';

// The agent's own instruction and memory files (node9Firewall#413 part 4).
export { agentFileKind, type AgentFileKind } from './files/agent-files';
export { scanInstructionWrite } from './dlp/instruction-write';
// Its own module, not re-exported through dlp/index.ts: that file is one of
// the extractor's hashed sources, and this scanner is not part of the extractor.
export { scanToolDefinitionText, MAX_DEFINITION_CHARS } from './dlp/tool-definition';
export type { DefinitionMatch, DefinitionConfidence } from './dlp/tool-definition';

// Git, read from the parsed command (node9Firewall#413).
export {
  analyzeGit,
  gitInvocations,
  type GitAnalysis,
  type GitFinding,
  type GitInvocation,
} from './shell/git';

// Outbound actions read from the parsed command (node9Firewall#415 items 1, 3).
export {
  analyzeOutbound,
  type OutboundAnalysis,
  type OutboundFinding,
  type OutboundCheckId,
} from './shell/outbound';

// Registries an install names on its command line (node9Firewall#415 item 4).
export {
  extractRegistryOverrides,
  registryHost,
  isPublicRegistryHost,
  type RegistryOverride,
} from './shell/package-registry';

// Package-install extraction (supply-chain check; the host does the lookups).
export {
  extractPackageInstalls,
  extractMcpLaunchInstalls,
  mcpLaunchCommandLine,
  mcpServerLaunches,
  normalizePyPiName,
  type McpLaunch,
  type PackageInstallRequest,
  type PackageEcosystem,
} from './shell/package-install';

// Checks catalog — the one list of what node9 checks, and the resolver over
// today's config shape. The dashboard, the local file and `node9 checks` derive
// from it.
export {
  CHECKS,
  CHECK_BY_ID,
  CHECK_GROUPS,
  VERDICTS,
  CHECK_VERDICT_RANK,
  BUILTIN_DANGEROUS_WORDS,
  getCheck,
  isVerdict,
  isLockedCheck,
  checkIdForRule,
  checkIdForCheckedBy,
  ssrfCheckId,
  resolveCheck,
  resolveAllChecks,
  checkValue,
  resolveCheckMap,
  catalogSettingsFromConfig,
} from './catalog';
export type {
  Verdict,
  CheckGroup,
  CheckDef,
  CatalogSettings,
  CheckSource,
  ResolvedCheck,
} from './catalog';
export { CHECK_TEXT, type CheckText } from './catalog-text';

// OWASP Top 10 for Agentic Applications: the risk each check, posture
// category and scan-repo rule falls under (node9Firewall#320 phase 1).
export {
  ASI,
  ASI_IDS,
  isAsiId,
  packRowOwasp,
  POSTURE_CATEGORY_OWASP,
  postureCategoryOwasp,
  scanRepoRuleOwasp,
  SCAN_REPO_RULES_WITHOUT_RISK,
} from './owasp';
export type { AsiId } from './owasp';
export {
  TUNING_FIELDS,
  tuningFromLegacyPolicy,
  tuningToLegacyPolicy,
  checksFromLegacyPolicy,
  checkToLegacyPolicy,
  knobStatedChecks,
  MAP_GOVERNED,
  KNOB_GOVERNED,
  isKnobGoverned,
  configurableValues,
  CONFIGURABLE_CHECK_IDS,
} from './catalog-knobs';
export type { LegacyPolicyKnobs, TuningField } from './catalog-knobs';

// Protection levels (node9Firewall#385 item 5): what `settings.mode` names.
export {
  LEVELS,
  MODE_VALUES,
  isModeValue,
  levelOf,
  isRecordOnly,
  reviewsEveryInline,
  holdsSendsWithoutDaemon,
  holdsEveryMemoryWrite,
  boostsHandoffAfterExposure,
  isBlockAll,
  levelCheckValue,
  levelChecks,
  levelPackageSignals,
} from './levels';
export type { Level, ModeValue } from './levels';

// Egress / destination policy (GAP-5).
export type { EgressPolicy, EgressVerdict, Destination } from './egress';
export { evaluateEgress, isPrivateHost, hostMatches, DEFAULT_EGRESS_ALLOWLIST } from './egress';
export {
  gitEgress,
  gitEgressDestinations,
  gitUrlHost,
  isGitConfigPath,
  type GitEgress,
  isGitUrlShaped,
  type GitRemoteQuery,
  type GitRemoteResolver,
} from './egress/git';
export { parseGitConfig, type ConfigEntry } from './egress/git-config';
export { commandEgress, evaluateCommandEgress, type CommandEgress } from './egress/command';

// Policy — pure shell sub-helpers (pipe-chain, ssh, flag tables) + stateless evaluator.
export type { PipeChainAnalysis } from './policy/pipe-chain';
export { analyzePipeChain } from './policy/pipe-chain';
export { extractAllSshHosts, parseAllSshHostsFromCommand } from './policy/ssh-parser';
export {
  FLAGS_WITH_VALUES,
  extractPositionalArgs,
  extractNetworkTargets,
} from './policy/flag-tables';
export type {
  PolicyConfig,
  PolicyContext,
  PolicyHostHooks,
  PolicyVerdict,
  ProvenanceLookup,
  ProvenanceTrust,
} from './policy';
export { evaluatePolicy, resolvePinned, isIgnoredTool, checkDangerousSql } from './policy';

// Exposure — destinations in content and in call arguments, for the gate
// that judges a send after the session read outside content.
export type { DestinationKind } from './exposure/destinations';
export {
  extractContentDestinations,
  extractArgDestinations,
  destinationDomain,
  destinationKind,
  destinationValue,
  isDestructiveToolName,
  isLoopbackHost,
  gitRepoPath,
  MAX_DESTINATIONS,
} from './exposure/destinations';
// Personal data outside the machine: masked destinations, their hashes, the
// trusted-entry form, and masking inside free text (fw#318 review F4/P1).
export {
  normalizeDestination,
  maskDestination,
  isMaskedKind,
  hashDestination,
  isHashedEntry,
  trustedEntryOf,
  matchesTrustedEntry,
  matchesTrustedList,
  normalizeRecipient,
  normalizeTrustedEntry,
  entryDisplay,
  maskPersonalData,
  maskPersonalValue,
} from './exposure/mask';
export type { ShellExposure, ShellCall } from './exposure/shell';
export {
  classifyShellExposure,
  classifyShellCalls,
  onlyTextWriters,
  shellCallHeads,
  shellCallList,
} from './exposure/shell';
export type { ShellCallWords } from './exposure/shell';
export type { PublishCreate } from './publish/creates';
export { shellPublishCreates, shellPublicUploads, mcpPublishCreate } from './publish/creates';
export type { PublicUpload } from './publish/uploads';
export { gistOfUrl, mcpPublicUpload } from './publish/uploads';
export { sedLiteralEdits } from './shell/file-access';
export type {
  CallFacts,
  CallFactsOptions,
  OutFact,
  OutKind,
  RiskFact,
  RiskCategory,
  McpToolKind,
} from './facts';
export {
  callFacts,
  shellFacts,
  mcpToolKind,
  MAX_OUT_FACTS,
  MAX_RISK_FACTS,
  MAX_FACT_TEXT,
  UNKNOWN_HOST,
  OUT_KINDS,
  RISK_CATEGORIES,
} from './facts';

// Smart rules — tool-name pattern match + condition evaluator.
export {
  matchesPattern,
  getNestedValue,
  evaluateSmartConditions,
  mcpServerFromToolName,
  ruleServerMatches,
} from './rules';

// Regex utilities — ReDoS-safe validation + LRU-cached compilation.
export { validateRegex, getCompiledRegex } from './utils/regex';
export {
  validateSmartRule,
  SMART_RULE_LIMITS,
  STATE_PREDICATES,
  type SmartRuleValidation,
} from './rules/validate';

// Control-character / terminal-escape sanitizers. One home for what used to be
// nine copies of three regexes across the proxy and the engine. Three
// functions, not one: see the module header for why flattening them corrupts
// scan previews.
export { stripTerminalEscapes, stripControlChars, safeMessage } from './utils/safe-text';

// Shields — 11 builtin definitions + pure validators (no fs).
// Tune from the event (node9Firewall#390): suggestions from repeated approvals.
export { suggestFromApprovals, unwrapRuleLabel } from './suggest';
export type { ApprovalRow, Suggestion, SuggestOptions } from './suggest';
export type { ShieldDefinition, ShieldVerdict, ShieldOverrides } from './shields';
export {
  APP_SHIELD_SPECS,
  APP_SHIELD_NAMES,
  APP_SERVER_GLOB,
  ACTION_CHECKS,
  ACTION_TEMPLATES,
  GENERAL_ACTION_RULES,
  REPLACED_SHIELDS,
} from './shields/apps';
export type { ActionTemplateName } from './shields/apps';
export {
  BUILTIN_SHIELDS,
  isShieldVerdict,
  validateShieldDefinition,
  validateOverrides,
} from './shields';

// Loop detection — pure sliding-window math; host wraps with persistence.
export type { ToolCallRecord, LoopWindowEvaluation, StuckLoopEvaluation } from './loop';
export { LOOP_MAX_RECORDS, computeArgsHash, evaluateLoopWindow, evaluateStuckLoop } from './loop';

// Severity classification & risk scoring — single source of truth for
// "how bad is this?" used by both proxy `scan --narrative` and the SaaS
// /report aggregation endpoint.
export type { Severity, ScoreTier, AuditEntryForClassify } from './severity';
export {
  classifyRuleSeverity,
  narrativeRuleLabel,
  classifyAuditEntry,
  computeSecurityScore,
  classifyScanSignal,
  computeBlendedSecurityScore,
  computeAgentDeviceScore,
} from './severity';

// Blast summarization — per-machine "what's reachable on disk" reduced to
// a network-safe summary the proxy pushes to the SaaS on every policy-sync
// tick. Pure: host code does the I/O, engine sanitises + sorts.
export type { BlastFinding, BlastEnvFinding, BlastResult, BlastSummary } from './blast';
export { summarizeBlast, truncateBlastPath, MAX_BLAST_PATH } from './blast';

// Scan summarization — forward-only watermark scanner output, reduced to
// counts-only summary the proxy pushes to the SaaS on every policy-sync
// tick. Privacy invariant: NEVER carries prompt text, tool args, or file
// paths. Pure: host code reads JSONL deltas + runs extractors, engine
// aggregates the resulting findings into a network-safe summary.
export type { ScanFinding, ScanSignals, ScanSummary } from './scan';
export {
  summarizeScan,
  computeScanScore,
  SCAN_SIGNAL_WEIGHTS,
  LOOP_THRESHOLD_FOR_WASTE,
  COST_PER_LOOP_ITER_USD,
} from './scan';

// Regex detectors for destructive ops / privilege escalation / sensitive
// paths. Used by the daemon watermark scanner and the canonical extractor.
export {
  DESTRUCTIVE_OP_RE,
  PRIVILEGE_ESCALATION_RE,
  SENSITIVE_PATH_RE,
  FILE_TOOLS,
} from './scan/destructive-regex';

// PII detection — pure regex over a string. One source of truth for both the
// daemon watermark and the canonical extractor.
export type { PiiPattern } from './scan/pii';
export { argumentLeavesText } from './scan/pii';
export { isSpawnTool, isSubagentSpawn } from './spawn-tools';
export { detectPii, detectArgsPii, REALTIME_PII_PATTERNS } from './scan/pii';

// Canonical extractor — single detection pipeline every JSONL-scanning
// consumer (CLI scan, daemon watermark, --upload-history backfill) calls so
// they all produce identical findings on identical input.
export type {
  CanonicalFinding,
  CanonicalFindingType,
  CanonicalAgent,
  CanonicalSourceType,
  ToolCallEntry,
  ExtractContext,
  SessionExtractContext,
  SessionToolCall,
} from './scan/canonical';
export {
  extractCanonicalFindings,
  extractSessionLevelFindings,
  dedupeCanonicalFindings,
  toScanFinding,
  previewArgs,
  LONG_OUTPUT_THRESHOLD_BYTES,
  CANONICAL_EXTRACTOR_VERSION,
  CANONICAL_EXTRACTOR_HASH,
} from './scan/canonical';

// Canary (decoy credential) matcher; pure. Registry and planting live in the proxy.
export { matchCanary, matchCanaryArgs, CANARY_MIN_LENGTH } from './dlp/canary';
export type { CanaryValue, CanaryHit, CanaryView } from './dlp/canary';

// SSRF floor: protected addresses, checked before and independently of the
// egress policy. See doc/roadmap/active/ssrf-floor-design.md.
export {
  normalizeIpLiteral,
  classifySsrf,
  ssrfFloor,
  isStrictGatedTier,
  ssrfReason,
  ssrfExemptMatches,
  SSRF_MAX_HOST,
} from './egress/ssrf';
export {
  ssrfDestinationFloor,
  extractToolDestinations,
  DESTINATION_ARGS,
} from './egress/destinations';
export type { SsrfTier, SsrfMatch, SsrfVerdict, SsrfFloorOptions } from './egress/ssrf';
export { extractShellDestTokens } from './shell/index';
export type { ShellDestToken } from './shell/index';

export type {
  ToolInspection,
  ToolInspectionEntry,
  InspectionLayers,
  InspectionInput,
  ShellInputResolution,
} from './shell/tool-input';

export { inspectArgumentSecrets, scanArgumentSecrets, ARGUMENT_SCAN_LIMITS } from './dlp/arguments';
export type { ArgumentInspectionResult } from './dlp/arguments';
