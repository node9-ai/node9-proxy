// src/addons/standing-report.ts
// What node9's add-on checks found on this machine, read for a CLI report
// (`node9 posture`, and the add-ons band of `node9 scan`). The dashboard's
// Add-ons page shows the same findings per machine; before this reader no
// command on the machine did.
//
// It reads what is already on disk and asks nobody:
//   the package behind each configured MCP server: the result the daemon
//       stored (standing-file.ts), else the local malicious-package index
//   the tool definitions of a server behind the gateway: the scan the gateway
//       stored (definitions-file.ts)
//   the domains a skill sends the agent to: the cached DNS answers
//       (host-lookup.ts), never a new question
//
// So every check has a "not checked" count beside its findings: a report must
// not print silence as "clean". Skill text findings (CI-6) are a list of their
// own (`skillText`), not findings: posture's Instruction files row grades that
// text by its own rules, and a second grade here would count it twice.
//
// Synchronous, no network, never throws. Not for the hook bundle: it reads
// through collect.ts. The stored results are read from `home`; the index is
// the one under the process home (osv-index.ts), as for the gateway.

import os from 'os';
import { normalizePyPiName } from '@node9/policy-engine';
import { entryCovers, INDEX_FRESH_MS, lookupIndex } from '../supply-chain/osv-index';
import { collectAddonsDetail, configuredMcpDetail, type McpDetail } from './collect';
import { readDefinitionScans } from './definitions-file';
import { cachedDomainAnswers } from './host-lookup';
import type { McpPackage } from './identity';
import { MALICIOUS_RULE, readStanding } from './standing-file';

/** A malicious record exists for the package, for a version node9 cannot tell
 *  is the one in use (package-standing.ts gives the same rule). */
const MALICIOUS_RECORD_RULE = 'mcp.package-malicious-record';
/** The scan could not read the catalog to the end: a check that did not
 *  finish, not something found. */
const DEFINITION_INCOMPLETE_RULE = 'mcp.definition-incomplete';
const HOST_RULE = 'skill.host-unregistered';
/** Weaker text matches are advice for the skill's author, not a warning. */
const TEXT_SEVERITIES = new Set(['critical', 'high', 'medium']);

export interface AddonFinding {
  kind: 'mcp' | 'skill';
  /** The rule id the dashboard row carries for the same finding. */
  rule: string;
  severity: 'critical' | 'high' | 'medium';
  /** The server's name in the agent config, or the skill's name. */
  name: string;
  /** Agent ids (`claude`, `codex`) that load it. */
  agents: string[];
  /** mcp: the server runs behind the node9 gateway, which refuses to start
   *  one whose package is on the malicious list (mcp-gateway/index.ts). */
  governed?: boolean;
  /** mcp: the registry package the server runs, when it runs one. */
  pkg?: McpPackage;
  /** Advisory ids (`MAL-2026-1234`), for a package finding that has them. */
  advisories?: string[];
  /** skill: the unregistered domains the skill sends the agent to. */
  domains?: string[];
}

export interface AddonStanding {
  /** What is installed: configured MCP servers (not the ones seen only in
   *  calls), skills, Claude Code plugins. */
  counts: { mcp: number; skills: number; plugins: number };
  findings: AddonFinding[];
  /** Skills whose text the instruction check flagged at medium or above. */
  skillText: Array<{
    name: string;
    agents: string[];
    rules: Array<{ rule: string; severity: string }>;
  }>;
  notChecked: {
    /** Servers whose package was not looked up in a current list: no stored
     *  result for this version, and no local index or an old one. By config
     *  name. */
    packageList: string[];
    /** Servers looked up in the local index only: the registry questions
     *  (look-alike name, absent, removed, new) wait for the daemon. */
    registry: number;
    /** Servers reached by URL: no package to look up, no definitions seen. */
    remote: number;
    /** Local servers that run no registry package (a program, an image). */
    noPackage: number;
    /** Local servers with no stored scan of their tool definitions: outside
     *  the gateway, or not started through it yet. */
    definitions: number;
    /** Servers whose catalog the scan could not read to the end. */
    definitionsIncomplete: number;
    /** Skills that name a domain with no cached answer. */
    skillHosts: number;
    /** Servers in no config, seen only in the calls the hook audited. */
    seenOnly: number;
  };
}

function empty(): AddonStanding {
  return {
    counts: { mcp: 0, skills: 0, plugins: 0 },
    findings: [],
    skillText: [],
    notChecked: {
      packageList: [],
      registry: 0,
      remote: 0,
      noPackage: 0,
      definitions: 0,
      definitionsIncomplete: 0,
      skillHosts: 0,
      seenOnly: 0,
    },
  };
}

type LocalLookup =
  { status: 'unavailable' | 'clean' } | { status: 'malicious' | 'record'; advisories: string[] };

/** The local index's answer for one package. `malicious`: a record covers the
 *  pinned version, or every version. `record`: no version is pinned and a
 *  record covers some. */
function lookupLocal(pkg: McpPackage): LocalLookup {
  const name = pkg.ecosystem === 'PyPI' ? normalizePyPiName(pkg.name) : pkg.name;
  const hit = lookupIndex(pkg.ecosystem, name);
  if (hit.status === 'unavailable') return { status: 'unavailable' };
  // An old index still counts for what it lists, but "not listed" in it is no
  // answer: the install gate asks online there (check.ts maliciousFor).
  if (hit.status === 'clean') return { status: hit.fresh ? 'clean' : 'unavailable' };
  const ids = (want: true | 'unknown'): string[] => [
    ...new Set(hit.entries.filter((e) => entryCovers(e, pkg.version) === want).map((e) => e.id)),
  ];
  const covered = ids(true);
  if (covered.length > 0) return { status: 'malicious', advisories: covered.slice(0, 5) };
  const maybe = ids('unknown');
  if (maybe.length > 0) return { status: 'record', advisories: maybe.slice(0, 5) };
  return { status: 'clean' };
}

/** The two rules that answer for one version of a package. */
const isVersionRule = (rule: string): boolean =>
  rule === MALICIOUS_RULE || rule === MALICIOUS_RECORD_RULE;

function isRecent(checkedAt: string): boolean {
  const age = Date.now() - Date.parse(checkedAt);
  return age >= 0 && age < INDEX_FRESH_MS;
}

function mcpStanding(out: AddonStanding, servers: McpDetail[], home: string): void {
  const standing = readStanding(home).entries;
  const definitions = readDefinitionScans(home);
  for (const { entry, pkg } of servers) {
    const base = {
      kind: 'mcp' as const,
      name: entry.name,
      agents: [...entry.agents],
      ...(entry.state === 'governed' ? { governed: true } : {}),
    };
    if (entry.state === 'remote') {
      out.notChecked.remote++;
      continue;
    }
    // ── The package ────────────────────────────────────────────────────────
    if (!pkg) {
      out.notChecked.noPackage++;
    } else {
      const stored = standing[entry.identity];
      // The identity carries no version, so a result about another version (the
      // user pinned a safe one since, or a second server pins its own) says
      // nothing about this server's place on the malicious list.
      const sameVersion = !!stored && (stored.version ?? '') === (pkg.version ?? '');
      let found = (stored?.findings ?? []).filter((f) => sameVersion || !isVersionRule(f.rule));
      // The local index is read as well: it syncs more often than the daemon
      // asks about a server again, so a record added since the stored result
      // must not wait for the next round (the gateway reads both, too).
      const local = lookupLocal(pkg);
      if (local.status === 'malicious' && !found.some((f) => f.rule === MALICIOUS_RULE))
        // It answers the "version in use not known" of an older record.
        found = [
          { rule: MALICIOUS_RULE, severity: 'critical', advisories: local.advisories },
          ...found.filter((f) => f.rule !== MALICIOUS_RECORD_RULE),
        ];
      else if (local.status === 'record' && !found.some((f) => isVersionRule(f.rule)))
        found = [
          { rule: MALICIOUS_RECORD_RULE, severity: 'high', advisories: local.advisories },
          ...found,
        ];
      for (const f of found)
        out.findings.push({
          ...base,
          rule: f.rule,
          severity: f.severity,
          pkg,
          ...(f.advisories?.length ? { advisories: f.advisories } : {}),
        });
      const listRead =
        local.status !== 'unavailable' ||
        found.some((f) => isVersionRule(f.rule)) ||
        (sameVersion && stored.registry && isRecent(stored.checkedAt));
      if (!listRead) out.notChecked.packageList.push(entry.name);
      else if (!stored?.registry) out.notChecked.registry++;
    }
    // ── The tool definitions ───────────────────────────────────────────────
    // Only a server that runs through the gateway is scanned; a record left
    // from before it was unwrapped says nothing about what it serves now.
    const scan = entry.state === 'governed' ? definitions.get(entry.identity) : undefined;
    if (!scan) {
      out.notChecked.definitions++;
      continue;
    }
    for (const f of scan.findings) {
      if (f.rule === DEFINITION_INCOMPLETE_RULE) out.notChecked.definitionsIncomplete++;
      else
        out.findings.push({ ...base, rule: f.rule, severity: f.severity, ...(pkg ? { pkg } : {}) });
    }
  }
}

/**
 * The add-ons on this machine and what the checks found for them. `env` is
 * the environment the agent configs are read under (collect.ts).
 */
export function addonStanding(
  home: string = os.homedir(),
  env: NodeJS.ProcessEnv = process.env
): AddonStanding {
  const out = empty();
  try {
    const servers = configuredMcpDetail(home, env);
    out.counts.mcp = servers.length;
    mcpStanding(out, servers, home);
  } catch {
    /* an unreadable config lists no servers */
  }
  try {
    const detail = collectAddonsDetail(home, env);
    out.counts.skills = detail.report.skills.length;
    out.counts.plugins = detail.report.plugins.length;
    out.notChecked.seenOnly = detail.report.mcp.filter((m) => m.state === 'seen').length;
    const answers = cachedDomainAnswers(
      [...detail.hosts.values()].flat().map((h) => h.domain),
      home
    );
    for (const skill of detail.report.skills) {
      const rules = skill.findings.filter((f) => TEXT_SEVERITIES.has(f.severity));
      if (rules.length > 0) out.skillText.push({ name: skill.name, agents: [skill.agent], rules });
      const hosts = detail.hosts.get(skill) ?? [];
      if (hosts.some((h) => typeof answers.get(h.domain) !== 'boolean'))
        out.notChecked.skillHosts++;
      // A domain the skill has the agent send to or fetch from. One that is
      // only linked is the dashboard's low row, not a finding here.
      const gone = hosts.filter((h) => h.action && answers.get(h.domain) === false);
      if (gone.length > 0)
        out.findings.push({
          kind: 'skill',
          rule: HOST_RULE,
          severity: 'high',
          name: skill.name,
          agents: [skill.agent],
          domains: gone.map((h) => h.domain).slice(0, 5),
        });
    }
  } catch {
    /* an unreadable skills folder lists no skills */
  }
  return out;
}
