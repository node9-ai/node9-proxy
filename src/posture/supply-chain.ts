// src/posture/supply-chain.ts
// Check 4 — Supply chain (MCP servers).
//
// Enumerates every MCP server configured across all known agents and reports
// the attack surface: servers that run OUTSIDE node9 (so their tool calls
// aren't gated — tool-poisoning / rug-pull risk) and any launched from an
// untrusted path (provenance via the same `checkProvenance` the gate uses).
//
// Config inspection only — no MCP server is launched or contacted.

import os from 'os';
import { parse as parseToml } from 'smol-toml';
import { checkProvenance } from '../utils/provenance';
import { checkValue } from '@node9/policy-engine';
import { getConfig, catalogSettingsFrom } from '../config';
import { defaultSkillRootEntries, readSkillPinsSafe } from '../skill-pin';
import { AGENT_SPECS, type McpFormat } from '../agent-wiring';
import type { CheckContext, Finding } from './types';
import { isCodexAppManagedServer } from '../setup';
import { policySourceOf, remedy } from './remedy';
import { readCappedText } from '../utils/read-capped';
import { parseNode9Launch } from '../mcp-entry';
import { addonStanding, type AddonFinding } from '../addons/standing-report';
import { MALICIOUS_RULE } from '../addons/standing-file';
import { registryRouting } from '../supply-chain/registries';
import { INDEX_FRESH_MS, readMeta } from '../supply-chain/osv-index';

interface McpEntry {
  name: string;
  command?: string;
  args?: string[];
  agent: string;
  /** Written and rewritten by the agent's own app; node9 does not wrap it. */
  appManaged: boolean;
}

interface McpServerConfig {
  command?: string;
  args?: string[];
  env?: Record<string, unknown>;
}

/**
 * True when a server is launched THROUGH node9 (so its calls are gated), or
 * is node9's own MCP server. The reading itself is parseNode9Launch, the one
 * the inventory uses: this file had its own copy, and the two disagreed
 * (2.66.2 reported node9's own server, entered as `node <path>/node9
 * mcp-server`, as "runs outside node9"; the inventory still called it
 * ungoverned after posture was fixed).
 */
export function isNode9Managed(command?: string, args: string[] = []): boolean {
  return parseNode9Launch({ command, args }) !== null;
}

// Agent config files are normally small, but Claude's `.claude.json` (its MCP
// file) accrues history/project state and can reach several MB. Cap the read
// so a pathological file can't make every posture run parse hundreds of MB.
const MAX_CONFIG_BYTES = 10 * 1024 * 1024;

/** Parse an agent's MCP config into server entries. Malformed/absent → []. */
function readServers(file: string, format: McpFormat, agent: string): McpEntry[] {
  try {
    // Cap enforced by the read; see read-capped.ts.
    const capped = readCappedText(file, MAX_CONFIG_BYTES);
    if (!capped || capped.truncated) return [];
    const text = capped.text;
    const map = (
      format === 'toml'
        ? (parseToml(text) as { mcp_servers?: Record<string, McpServerConfig> })?.mcp_servers
        : (JSON.parse(text) as { mcpServers?: Record<string, McpServerConfig> })?.mcpServers
    ) as Record<string, McpServerConfig> | undefined;
    if (!map || typeof map !== 'object') return [];
    return Object.entries(map).map(([name, v]) => ({
      name,
      command: v?.command,
      args: Array.isArray(v?.args) ? v.args : undefined,
      agent,
      // Only Codex's config carries such entries (the ChatGPT desktop app's own).
      appManaged: format === 'toml' && isCodexAppManagedServer(name, v),
    }));
  } catch {
    return [];
  }
}

export function checkSupplyChain(ctx: CheckContext): Finding[] {
  const home = ctx.home || os.homedir();

  const servers: McpEntry[] = [];
  for (const spec of AGENT_SPECS) {
    if (!spec.mcpFile || spec.mcpInventory === false) continue;
    servers.push(...readServers(spec.mcpFile(home), spec.mcpFormat ?? 'json', spec.label));
  }
  const findings: Finding[] = [...pluginsAndPackages(ctx, home), ...addonFindings(ctx, home)];
  if (servers.length === 0) return findings;

  // node9-wrapped servers are gated; anything else runs direct (bypasses node9).
  // Not the servers an agent's own app manages: `node9 init` refuses to wrap them
  // (setup.ts, isCodexAppManagedServer: wrapped, the app's server failed to start
  // and the app rewrote the entry), and the hook still judges their tool calls.
  // Counting one as "outside node9" offered a wrap node9 itself will not do.
  const wrappable = servers.filter((s) => !s.appManaged);
  const unmanaged = wrappable.filter((s) => s.command && !isNode9Managed(s.command, s.args));

  // Launch binaries in /tmp or world-writable dirs = anyone on the box can swap them.
  const suspect = unmanaged.filter(
    (s) => checkProvenance(s.command as string, ctx.cwd).trustLevel === 'suspect'
  );

  if (suspect.length > 0) {
    findings.push({
      category: 'Supply chain',
      severity: 'high',
      title: `${suspect.length} MCP server${suspect.length === 1 ? '' : 's'} launched from an untrusted path`,
      what: 'An MCP tool-server runs from an untrusted location.',
      why: 'Its binary lives in /tmp or a world-writable directory.',
      who: 'Anything on the machine could swap that binary for malware the agent then runs.',
      detail: suspect.map((s) => `${s.name} → ${s.command} (${s.agent})`),
      owner: 'node9',
      fix: 'node9 can pin + provenance-check MCP servers before they run.',
      withoutNode9: {
        fix: "Move the server's program to a folder only you can write to, or remove the server.",
      },
    });
  }

  if (unmanaged.length > 0) {
    findings.push({
      category: 'Supply chain',
      severity: 'medium',
      title: `${unmanaged.length} of ${wrappable.length} MCP server${wrappable.length === 1 ? '' : 's'} run outside node9`,
      what: 'Some MCP tool-servers run without node9 watching their tool calls.',
      why: "They're launched directly, not wrapped by node9.",
      who: 'A poisoned or silently-updated server could act freely (tool-poisoning / rug-pull).',
      detail: unmanaged.slice(0, 5).map((s) => `${s.name} (${s.agent})`),
      owner: 'node9',
      needsGuard: true,
      fix: 'Run `node9 init`: it wraps each MCP server, so every tool call is judged and its tool definitions are pinned.',
    });
  }

  return findings;
}

// ── Plugins and packages (OWASP ASI04, node9Firewall#320 phase 1) ───────────
//
// Skills and plugins the agent loads are code that runs with the agent's
// rights. node9 pins each plugin root by content hash (`loading.skill-tamper`,
// `node9 skill-pin`); a root with no pin is loaded unverified. The package
// check (`loading.malicious-package`) is the other door into the supply chain.

/** Installed plugin roots and which of them have a pin. Exported for tests. */
export function pluginPinState(home: string): { roots: string[]; unpinned: string[] } {
  const entries = defaultSkillRootEntries(home);
  // The pins of the same home the roots came from.
  const pins = readSkillPinsSafe(home);
  const pinned = pins.ok ? pins.pins.roots : {};
  return {
    roots: entries.map((r) => r.path),
    unpinned: entries.filter((r) => !pinned[r.key]).map((r) => r.path),
  };
}

function pluginsAndPackages(ctx: CheckContext, home: string): Finding[] {
  const findings: Finding[] = [];
  const config = getConfig(ctx.cwd);
  const settings = catalogSettingsFrom(config.settings, config.policy);
  const { roots, unpinned } = pluginPinState(home);
  const tamper = checkValue(settings, 'loading.skill-tamper');
  // Advisory, not medium: the check is off by default, so every machine with
  // a plugin would otherwise open a medium finding on install (fw#320 review).
  if (roots.length > 0 && tamper === 'off') {
    findings.push({
      category: 'Supply chain',
      severity: 'advisory',
      title: `${roots.length} installed plugin${roots.length === 1 ? '' : 's'} load${roots.length === 1 ? 's' : ''} unverified`,
      what: 'Plugins and skills the agent loads are code that runs with its rights, and no content hash is kept for them.',
      why: 'The check loading.skill-tamper is off, so node9 does not pin them.',
      who: 'An update or a tampered file runs with the agent on the next session, unnoticed.',
      detail: roots.slice(0, 6).map((r) => (r.startsWith(home) ? '~' + r.slice(home.length) : r)),
      owner: 'node9',
      needsGuard: true,
      fix: `Set loading.skill-tamper to block (${remedy.checkWhere(policySourceOf(ctx.cwd), 'loading.skill-tamper')}); node9 pins each plugin the first time it loads.`,
    });
  } else if (unpinned.length > 0) {
    findings.push({
      category: 'Supply chain',
      severity: 'advisory',
      title: `${unpinned.length} of ${roots.length} installed plugin${roots.length === 1 ? '' : 's'} ${unpinned.length === 1 ? 'has' : 'have'} no pin yet`,
      what: 'A plugin the agent can load has no recorded content hash yet.',
      why: 'node9 pins a plugin the first time it loads; these have not loaded since pinning was turned on.',
      who: 'Until the first load, a changed file in one of them is not noticed.',
      detail: unpinned
        .slice(0, 6)
        .map((r) => (r.startsWith(home) ? '~' + r.slice(home.length) : r)),
      owner: 'node9',
      needsGuard: true,
      fix: 'Run `node9 skill pin list` to see the pins; the next session that loads a plugin pins it.',
    });
  }
  const pkg = checkValue(settings, 'loading.malicious-package');
  const unlisted =
    pkg === 'off'
      ? []
      : privateWithoutList(ctx, home, (config.policy.packageCheck?.internal ?? []).length > 0);
  if (unlisted.length > 0) {
    findings.push({
      category: 'Supply chain',
      severity: 'advisory',
      title: "Your company's own packages are not checked against the malicious-package list",
      what: 'node9 does not send the name of a package to npm, PyPI or OSV when it can come from a private registry or is on your list of own packages. It compares the name with the malicious-package list on this machine.',
      why: `This machine has no up-to-date copy of that list for ${unlisted.join(' and ')}.`,
      who: 'A listed package installed under such a name would not be stopped.',
      detail: [],
      owner: 'node9',
      needsGuard: true,
      fix: 'Run `node9 package-index sync`. The node9 daemon keeps the list current once it runs.',
    });
  }
  if (pkg === 'off') {
    findings.push({
      category: 'Supply chain',
      severity: 'medium',
      title: 'Package installs are not checked against the malicious-package index',
      what: 'An install of a package the index flags goes through unnoticed.',
      why: 'The check loading.malicious-package is off.',
      who: "A typosquat or a compromised release installs with the agent's rights.",
      detail: [],
      owner: 'node9',
      needsGuard: true,
      fix: `Set loading.malicious-package to block (${remedy.checkWhere(policySourceOf(ctx.cwd), 'loading.malicious-package')}).`,
    });
  }
  return findings;
}

/**
 * The registries (npm, PyPI) for which a private registry is configured here,
 * or a list of own packages is set (`policy.packageCheck.internal`), and the
 * local malicious-package list is missing or out of date. A name that
 * can come from a private registry is asked of no public service
 * (supply-chain/check.ts, `privateNames`), so the local list is its only check.
 */
function privateWithoutList(ctx: CheckContext, home: string, ownList: boolean): string[] {
  const routing = registryRouting(ctx.cwd, ctx.env ?? process.env, home);
  const stale = (eco: 'npm' | 'PyPI'): boolean => {
    const meta = readMeta(eco);
    return !meta || !(Date.now() - Date.parse(meta.syncedAt) < INDEX_FRESH_MS);
  };
  const out: string[] = [];
  if ((ownList || routing.npm || routing.npmScopes.size > 0) && stale('npm')) out.push('npm');
  if ((ownList || routing.pypi) && stale('PyPI')) out.push('PyPI');
  return out;
}

// ── What the add-on checks found (docs: installed-addons-in-reports-design) ──
//
// node9 already checks the package behind each MCP server, the tool
// definitions of a server behind the gateway and the domains a skill names;
// the results went to the dashboard's Add-ons page only. Here they are rows of
// this report, by the rule ids and severities that page shows. Read from disk
// (addons/standing-report.ts): no lookup happens while the report runs.
//
// Names stay in `detail`, which never leaves the machine (ship.ts): the title
// and the prose say what kind of thing was found, not which.

interface AddonRuleText {
  /** What follows "N MCP servers" / "N skills" in the title, by count. */
  predicate: (n: number) => string;
  what: string;
  why: string;
  who: string;
  fix: string;
}

const runs = (n: number, rest: string): string => `${n === 1 ? 'runs' : 'run'} ${rest}`;
const has = (n: number, rest: string): string => `${n === 1 ? 'has' : 'have'} ${rest}`;

const ADDON_RULES: Record<string, AddonRuleText> = {
  'mcp.package-malicious': {
    predicate: (n) => runs(n, 'a package on the malicious-package list'),
    what: 'An MCP server configured for an agent here starts a package that the malicious-package list names.',
    why: 'Its launch command names that package, at a version the record covers.',
    who: "The package's code runs with the agent's rights each time the agent starts the server.",
    fix: "Remove the server from the agent's MCP config, and treat every credential it could reach as exposed: rotate them.",
  },
  'mcp.package-malicious-record': {
    predicate: (n) =>
      runs(n, 'a package that has a malicious-package record (version in use not known)'),
    what: 'An MCP server starts a package of which some versions are on the malicious-package list.',
    why: 'Its launch command pins no version, so node9 cannot tell which one runs.',
    who: "If the version that runs is a listed one, its code runs with the agent's rights.",
    fix: "Pin the server's package to a version the record does not cover, or remove the server.",
  },
  'mcp.package-lookalike': {
    predicate: (n) => runs(n, 'a package whose name is a near miss of a popular one'),
    what: 'An MCP server starts a package whose name is one slip away from a much more used one.',
    why: 'The name in its launch command differs from a popular package by a letter, a separator or a scope.',
    who: 'A look-alike name is how a planted package gets installed in place of the real one.',
    fix: "Check the name against the package you meant; correct it in the agent's MCP config or remove the server.",
  },
  'mcp.package-absent': {
    predicate: (n) => runs(n, 'a package the registry has nothing to install for'),
    what: 'An MCP server starts a package name the registry has nothing to install for.',
    why: 'The name in its launch command was never published, was taken down, or is quarantined by the registry.',
    who: 'Whoever holds the name, or registers it later, decides what the agent runs once something is published under it.',
    fix: "Point the server at the package you meant, or remove it from the agent's MCP config.",
  },
  'mcp.package-removed': {
    predicate: (n) => runs(n, 'a package the registry removed for security'),
    what: 'An MCP server starts a package the registry took down as malicious.',
    why: 'Its launch command still names the removed package.',
    who: 'A copy installed before the removal may still run on this machine.',
    fix: "Remove the server from the agent's MCP config, and treat every credential it could reach as exposed: rotate them.",
  },
  'mcp.package-new': {
    predicate: (n) => runs(n, 'a package first published in the last 7 days'),
    what: 'An MCP server starts a package that is days old.',
    why: 'The registry shows its first release inside the last week.',
    who: 'A package this new has no track record, and planted packages are found in their first days.',
    fix: 'Check who published the package before the agent keeps running it.',
  },
  'mcp.definition-injection': {
    predicate: (n) => has(n, 'a tool definition that carries instructions for the agent'),
    what: 'A tool description this MCP server sends reads as an order to the agent, not as a description of the tool.',
    why: 'The node9 gateway scanned the definitions the server handed over.',
    who: 'The agent reads tool descriptions as trusted text and may act on what they say.',
    fix: 'Remove the server unless you know why its tool descriptions give orders; a tool description is text the agent obeys.',
  },
  'mcp.definition-secret': {
    predicate: (n) => has(n, 'a tool definition that contains a secret'),
    what: 'A tool definition this MCP server sends holds a credential.',
    why: 'The node9 gateway scanned the definitions the server handed over.',
    who: 'Tool definitions go to the model with every request, and the credential goes with them.',
    fix: "Rotate the credential and take it out of the server's configuration or code.",
  },
  'mcp.definition-suspicious': {
    predicate: (n) => has(n, 'tool definition text worth a look'),
    what: 'A tool description this MCP server sends has wording that may be addressed to the agent.',
    why: 'The node9 gateway scanned the definitions the server handed over; this match is a weak one.',
    who: 'If it is an instruction, the agent may act on it.',
    fix: "Read the server's tool descriptions once; remove the server if they say more than what the tools do.",
  },
  'skill.host-unregistered': {
    predicate: (n) => `${n === 1 ? 'sends' : 'send'} the agent to a domain nobody has registered`,
    what: 'A skill tells the agent to fetch from, or send to, an internet domain that does not exist.',
    why: 'The skill names the domain in a command or a request, and DNS has no such domain.',
    who: 'Whoever registers the domain first receives what the agent sends there, and serves what it fetches.',
    fix: 'Take that line out of the skill, or remove the skill.',
  },
};

const agentLabel = (id: string): string =>
  AGENT_SPECS.find((s) => String(s.id) === id)?.label ?? id;

function addonDetail(f: AddonFinding): string {
  if (f.kind === 'skill') return `${f.name}: ${(f.domains ?? []).join(', ')}`;
  const who = `${f.name} (${f.agents.map(agentLabel).join(', ')})`;
  if (!f.pkg) return who;
  const pkg = `${f.pkg.ecosystem} ${f.pkg.name}${f.pkg.version ? `@${f.pkg.version}` : ''}`;
  return `${who}: ${[pkg, ...(f.advisories ?? [])].join(', ')}`;
}

const MAX_ADDON_DETAIL = 8;

function addonFindings(ctx: CheckContext, home: string): Finding[] {
  const standing = addonStanding(home, ctx.env ?? process.env);
  const config = getConfig(ctx.cwd);
  const settings = catalogSettingsFrom(config.settings, config.policy);
  // The gateway does not start a server whose package is on the list, under
  // the same setting (mcp-gateway/index.ts). `review` starts it and asks later.
  const gate = config.policy.packageCheck;
  const gatewayStops = gate?.enabled !== false && gate?.onMalicious === 'block';
  const isStopped = (f: AddonFinding): boolean =>
    f.rule === MALICIOUS_RULE && f.governed === true && gatewayStops;
  const out: Finding[] = [];
  // One row per rule, in the order the rules were first met. Servers node9
  // refuses to start are a row of their own: their code does not run.
  const byRule = new Map<string, AddonFinding[]>();
  for (const f of standing.findings) {
    const key = `${f.rule}\0${isStopped(f)}`;
    byRule.set(key, [...(byRule.get(key) ?? []), f]);
  }
  for (const rows of byRule.values()) {
    const { rule } = rows[0];
    const stopped = isStopped(rows[0]);
    const n = rows.length;
    const subject =
      rows[0].kind === 'skill'
        ? `${n} skill${n === 1 ? '' : 's'}`
        : `${n} MCP server${n === 1 ? '' : 's'}`;
    const text = ADDON_RULES[rule];
    out.push({
      category: 'Supply chain',
      // The severity the check gave it (the worst, should rows differ).
      severity: rows.some((r) => r.severity === 'critical')
        ? 'critical'
        : rows.some((r) => r.severity === 'high')
          ? 'high'
          : 'medium',
      // A rule this build has no words for still shows, by its id.
      title: text ? `${subject} ${text.predicate(n)}` : `${subject} flagged by ${rule}`,
      ...(text ? { what: text.what, why: text.why, who: text.who, fix: text.fix } : {}),
      ...(stopped
        ? {
            who: 'The node9 gateway refuses to start the server, so its code does not run.',
            coverage: { state: 'covered' as const, level: 'block' as const, via: 'node9 gateway' },
          }
        : {}),
      detail: rows.slice(0, MAX_ADDON_DETAIL).map(addonDetail),
      // Taking a server or a skill out is the user's step.
      owner: 'os',
    });
  }

  // Silence must not read as "clean": servers nobody could look up are named.
  // Not when the user switched the package check off: that row says so.
  const unchecked = standing.notChecked.packageList;
  if (unchecked.length > 0 && checkValue(settings, 'loading.malicious-package') !== 'off') {
    const n = unchecked.length;
    out.push({
      category: 'Supply chain',
      severity: 'advisory',
      title: `${n} MCP server${n === 1 ? '' : 's'} not checked against the malicious-package list`,
      what: 'node9 could not look up the package these MCP servers run.',
      why: 'This machine has no up-to-date copy of the malicious-package list, and no recent check by the node9 daemon covers these servers.',
      who: 'A server that runs a listed package would not be named in this report.',
      detail: unchecked.slice(0, MAX_ADDON_DETAIL),
      owner: 'node9',
      // What this report did not check is said on every machine. The command
      // runs without an install.
      withoutNode9: {
        why: 'This machine has no copy of the malicious-package list.',
        fix: 'Run `npx node9-ai package-index sync`, then this report again.',
      },
      fix: 'Run `node9 package-index sync`. The node9 daemon keeps the list current once it runs.',
    });
  }
  return out;
}
