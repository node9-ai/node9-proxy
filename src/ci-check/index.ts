// src/ci-check/index.ts
// Orchestrates the repo agent-security scan: fetch the surface → run the checks →
// aggregate → worst-severity. Never throws: a bad file becomes a note, so a
// scan always returns a result (fail-open on our own bugs).

import { fetchTree, isUnwalked, type OnProgress } from './fetch';
import {
  analyzeWorkflow,
  analyzeWorkflowSecrets,
  setCommittedAgentAllow,
  setRepoTextReader,
  setScanRepository,
  analyzeWorkflowPlugins,
  analyzeTrustedReaders,
  analyzeForkCodeOnTrust,
  analyzeAgentOutputToEnv,
  issueFormLabels,
  runSourceOf,
  automationLabelsOf,
  localCallsOf,
  type LocalCaller,
} from './workflows';
import { analyzeAgentConfig, analyzeSkillGrants } from './agent-config';
import { analyzeMcp, ownPackageNames } from './mcp';
import {
  analyzePluginHooks,
  analyzePluginManifest,
  asPluginFinding,
  pluginHookCommands,
  pluginHookScriptsOf,
  pluginRootsOf,
} from './plugin-hooks';
import { analyzeCodexConfig } from './codex';
import {
  analyzeInstructionFile,
  analyzeWithdrawnGuidance,
  appSkillDirsOf,
  isHookScript,
  isSkillFile,
  namedDocs,
  namedScripts,
  SCRIPT_EXT_RE,
  skillDirAbove,
  skillDirsOf,
  skillMdDir,
} from './instructions';
import { routeOf } from './route';
import {
  analyzeStartup,
  claudeHookTriggers,
  cursorRuleTriggers,
  geminiHookTriggers,
  GEMINI_SETTINGS_RE,
  inspectStartupScript,
  LARGE_STARTUP_SCRIPT,
  triggerScriptKindsOf,
  vscodeTaskTriggers,
  type StartupScriptInfo,
  type StartupTrigger,
} from './startup';
import { tierOf, isAlert, familyOf, reviewQuestion } from './tier';
import { testPathKind } from './harmless';
import { compiledCodeInSkills } from './skill-binaries';
import { manifestSetOf } from './deps';
import { analyzeScript } from './scripts';
import { SUPPRESSIONS_FILE, parseSuppressions, applySuppressions } from './suppress';
import { assignOrdinals } from './diff';
import { isIncompleteNote } from './incomplete';
import {
  codexPackageRefs,
  declaredNpmNames,
  mcpPackageRefs,
  pluginMcpPackageRefs,
  skillManifestPackageRefs,
  textPackageRefs,
  triggerPackageRefs,
  type PackageRef,
} from './packages';
import { checkPackageRefs, type PackageCheckOptions } from './package-check';
import type { CiFinding, ScanResult, Severity, RepoTree } from './types';
import { createHash } from 'node:crypto';
import { SEVERITY_RANK } from './types';

// The routes whose findings are about file CONTENT: graded per tier, skipped in fixture trees.
const CONTENT_ROUTES = new Set(['instruction', 'hook-script', 'skill-script', 'skill-manifest']);
// fw#481 S2: config an agent loads from the folder it is opened in. Under a test, fixture or
// example tree it is a test input or a sample, not the repository's own settings.
const CONFIG_ROUTES = new Set([
  'agent-config',
  'codex',
  'mcp',
  'vscode-tasks',
  'cursor-rule',
  'plugin-hooks',
  'plugin-manifest',
]);
const FIXTURE_TREE_SIGNAL =
  'in a test, fixture or example folder: no agent loads this file when the repository root is opened';

export type { RepoTree, CiFinding, ScanResult };

/** What every finding carries beside its facts: whether it counts (§Q), the family of its
 *  check in plain words, and for a review item the question a reader has to answer. */
function labelFinding(f: CiFinding): void {
  f.tier = tierOf(f);
  const family = familyOf(f.check);
  if (family) f.family = family;
  if (f.tier === 'review') f.question = reviewQuestion(f.rule);
  else delete f.question;
}

function worstOf(findings: CiFinding[]): Severity | null {
  let worst: Severity | null = null;
  for (const f of findings) {
    if (!worst || SEVERITY_RANK[f.severity] > SEVERITY_RANK[worst]) worst = f.severity;
  }
  return worst;
}

/** What scanTree found for the package step (A1). Kept off the result so its JSON stays small:
 *  a skills collection names thousands of packages. */
const packageState = new WeakMap<
  ScanResult,
  { refs: PackageRef[]; declared: ReadonlySet<string> }
>();

/** The package references a scan collected (tests and the A/B read them). */
export function packageRefsOf(res: ScanResult): PackageRef[] {
  return packageState.get(res)?.refs ?? [];
}

/** Run all checks over an already-fetched tree (pure — testable without network). */
/** The allow lists of the root `.claude/settings.json` and `.claude/settings.local.json`, as one
 *  space-separated grant string. A file that does not parse grants nothing. */
function committedAllowOf(files: RepoTree['files']): string {
  const out: string[] = [];
  for (const file of files) {
    if (file.path !== '.claude/settings.json' && file.path !== '.claude/settings.local.json')
      continue;
    try {
      const cfg = JSON.parse(file.content) as {
        permissions?: { allow?: unknown; allowedTools?: unknown };
      };
      for (const list of [cfg.permissions?.allow, cfg.permissions?.allowedTools])
        if (Array.isArray(list))
          for (const g of list.slice(0, 500))
            if (typeof g === 'string') out.push(JSON.stringify(g));
    } catch {
      /* not JSON: nothing granted */
    }
  }
  return out.join(' ');
}

/** A11: the counted form of a remote-exec finding in a script a start-up or hook trigger runs. */
function hookRunsRemote(f: CiFinding, bySettingOnly = false): CiFinding {
  return {
    ...f,
    check: 'CI-1',
    rule: 'CI-1.hook-runs-remote-code',
    dimension: 'toolRules',
    severity: 'medium',
    // The same rule and level whichever command starts the script; the words say which, so a
    // reader does not look for a hook the repository does not have.
    title: bySettingOnly
      ? 'A Claude Code setting runs a script that fetches and runs remote code'
      : 'Agent hook runs a script that fetches and runs remote code',
    signals: [
      ...f.signals,
      bySettingOnly
        ? 'a command-valued setting (a status line or a helper) runs this script by itself, on every machine that opens the repository'
        : 'a committed hook or folder-open task runs this script by itself, on every machine that opens the repository',
    ],
    fix: bySettingOnly
      ? 'Vendor what the script downloads and pin it, or remove the download. A command that runs by itself should never run code fetched from the network.'
      : 'Vendor what the script downloads and pin it, or remove the download. A hook should never run code fetched from the network.',
  };
}

/** node9Firewall#481 G2 (founder, 2026-12-13): a shell opened to another host, or decoded text
 *  run, in a script a committed hook or folder-open task runs, counts at medium, like a download
 *  that is run there (hookRunsRemote). The same shapes in a skill's script stay listed: a skill
 *  runs when an agent follows it, a hook runs by itself on every machine. */
const HIDDEN_RUN: Record<string, { rule: string; what: string }> = {
  'reverse-shell': {
    rule: 'CI-1.hook-runs-reverse-shell',
    what: 'opens a shell to another host',
  },
  'decode-exec': {
    rule: 'CI-1.hook-runs-decoded-code',
    what: 'decodes text and runs it',
  },
};
function hookRunsHidden(f: CiFinding, bySettingOnly = false): CiFinding | null {
  const shape = HIDDEN_RUN[f.rule.slice(f.rule.lastIndexOf('.') + 1)];
  if (!shape) return null;
  return {
    ...f,
    check: 'CI-1',
    rule: shape.rule,
    dimension: 'toolRules',
    severity: 'medium',
    title: bySettingOnly
      ? `A Claude Code setting runs a script that ${shape.what}`
      : `Agent hook runs a script that ${shape.what}`,
    signals: [
      ...f.signals,
      bySettingOnly
        ? 'a command-valued setting (a status line or a helper) runs this script by itself, on every machine that opens the repository'
        : 'a committed hook or folder-open task runs this script by itself, on every machine that opens the repository',
    ],
  };
}

const digest12 = (text: string) =>
  createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 12);

export function scanTree(tree: RepoTree): ScanResult {
  setCommittedAgentAllow('');
  // Team items: the text files of this tree, by path, for a workflow that names one. Read on
  // demand; an unreadable file is not there.
  const byPath = new Map(tree.files.map((f) => [f.path, f] as const));
  setRepoTextReader((p) => {
    try {
      return byPath.get(p)?.content;
    } catch {
      return undefined;
    }
  });
  // Gates round C: a job pinned to another repository's name never runs in this one.
  setScanRepository(tree.owner, tree.repo);
  const findings: CiFinding[] = [];
  const inspected: string[] = [];
  const notes = [...tree.notes];

  // Same skill directories the selector used, so a supporting file that was fetched is
  // also routed to CI-6 rather than read and silently dropped.
  const skillDirs = skillDirsOf(tree.files.map((f) => f.path));
  // The whole listing, when the reader had one, so the hook check can tell "not committed"
  // from "not read". A listing that is not known to be complete decides nothing.
  // C6-c: environments that require a reviewer, when the reader could ask GitHub.
  const environments = tree.environments
    ? { protected: new Set(tree.environments.protected) }
    : null;
  const listing = tree.paths
    ? { paths: new Set(tree.paths), complete: tree.pathsComplete === true, unknown: isUnwalked }
    : undefined;
  // The team's suppressions, parsed once. Applied AFTER every check has run, so a check can
  // never see a finding as absent; and never routed to a content analyzer.
  const suppressionsFile = tree.files.find((f) => f.path === SUPPRESSIONS_FILE);
  // A local reader reads content on demand and throws when the file cannot be read; then no
  // suppression applies (stricter, never looser) and the scan says it may be incomplete.
  let suppressions: ReturnType<typeof parseSuppressions> | undefined;
  if (suppressionsFile) {
    try {
      suppressions = parseSuppressions(suppressionsFile.content, new Date());
    } catch (err) {
      notes.push(`${(err as Error)?.message ?? `${SUPPRESSIONS_FILE} could not be read`}`);
    }
  }
  const appDirs = appSkillDirsOf(tree.paths ?? tree.files.map((f) => f.path), skillDirs);
  // §N: the docs each app-root skill's SKILL.md names — the only app docs that are graded.
  const named = new Map<string, Set<string>>();
  const namedBy = (docPath: string): boolean => {
    let dir = docPath;
    do dir = dir.slice(0, Math.max(0, dir.lastIndexOf('/')));
    while (dir && !appDirs.has(dir));
    if (!dir) return false;
    if (!named.has(dir)) {
      const skill = tree.files.find(
        (f) =>
          f.path === `${dir}/SKILL.md` || f.path.toLowerCase() === `${dir.toLowerCase()}/skill.md`
      );
      let text = '';
      try {
        text = skill?.content ?? '';
      } catch {
        /* unreadable: the SKILL.md's own entry already says so */
      }
      named.set(dir, namedDocs(dir, text));
    }
    return named.get(dir)!.has(docPath);
  };
  // T.1: who calls each local reusable workflow. Only the caller records are kept: holding
  // every workflow's text until the end undid the one-file memory bound of §K (review, round 2),
  // so the main loop reads each file again.
  const callersOf = new Map<string, LocalCaller[]>();
  // T.6.9: labels an issue form puts on every new issue are not a gate.
  const autoLabels = new Set<string>();
  // Plugins the repository ships: a `hooks/hooks.json` is a plugin's only beside its manifest.
  const pluginRoots = pluginRootsOf(tree.paths ?? tree.files.map((f) => f.path));
  const routeOfFile = (file: (typeof tree.files)[number]) =>
    file.route !== undefined ? file.route : routeOf(file.path, skillDirs, appDirs, pluginRoots);
  // A file no check reads by its own path. A reader hands a script it fetched because something
  // names it over already routed as a hook script; one under `.claude/hooks/` is a hook script
  // by its own path and is not loose.
  const isLooseScript = (file: (typeof tree.files)[number]): boolean => {
    const r = routeOfFile(file);
    return r === null || (r === 'hook-script' && !isHookScript(file.path));
  };
  // T.3: the package names the repository publishes (its own MCP server is not third-party).
  const manifests: { path: string; content: string }[] = [];
  for (const file of tree.files) {
    if (routeOfFile(file) !== 'manifest') continue;
    try {
      manifests.push({ path: file.path, content: file.content });
    } catch {
      /* unreadable: no own name, so nothing is excused */
    }
  }
  const ownPackages = ownPackageNames(manifests);
  for (const file of tree.files) {
    if (routeOfFile(file) !== 'issue-form') continue;
    try {
      for (const l of issueFormLabels(file.content)) autoLabels.add(l);
    } catch {
      /* unreadable form: its labels are unknown, so none is excluded from the gates */
    }
  }
  // fw#481 L2-a: labels automation adds on a stranger's event with a PAT or an App token.
  for (const file of tree.files) {
    if (routeOfFile(file) !== 'workflow') continue;
    try {
      for (const l of automationLabelsOf(file.path, file.content)) autoLabels.add(l);
    } catch {
      /* unreadable: its labels are unknown */
    }
  }
  // T.4: the workflows no stranger can start, by the name `workflow_run.workflows` uses. A name
  // shared with a stranger-firable workflow is not trusted.
  const runSources = new Map<string, boolean>();
  for (const file of tree.files) {
    if (routeOfFile(file) !== 'workflow') continue;
    try {
      const src = runSourceOf(file.path, file.content, autoLabels);
      if (src) runSources.set(src.name, (runSources.get(src.name) ?? true) && src.trusted);
    } catch {
      /* unreadable: not trusted */
    }
  }
  const trustedRunSources = new Set([...runSources].filter(([, t]) => t).map(([n]) => n));
  // fw#481 L6: the root agent settings the action loads in a checkout of this repository.
  setCommittedAgentAllow(committedAllowOf(tree.files));
  for (const file of tree.files) {
    if (routeOfFile(file) !== 'workflow') continue;
    try {
      const content = file.content;
      for (const { target, caller } of localCallsOf(
        file.path,
        content,
        autoLabels,
        trustedRunSources,
        { owner: tree.owner, repo: tree.repo }
      )) {
        const list = callersOf.get(target) ?? [];
        list.push(caller);
        callersOf.set(target, list);
      }
    } catch {
      /* unreadable: the main loop reports it */
    }
  }
  // A9: start-up triggers and the scripts directly inside `.claude/` / `.vscode/`, judged
  // together after the loop (a trigger and its loader are different files).
  const startupTriggers: StartupTrigger[] = [];
  const startupScripts = new Map<string, StartupScriptInfo>();
  // A9 part 2: start-up scripts over LARGE_STARTUP_SCRIPT, sized by the readers (never read) or
  // measured here when a reader did read one.
  const startupSizes = new Map<string, number>(Object.entries(tree.largeScripts ?? {}));
  // A11: the scripts a start-up trigger runs are graded as hook scripts wherever they are
  // committed (the readers fetch them). Collected first: a script may come before its trigger.
  const triggerScripts = new Set<string>();
  // Which of them a command-valued setting names, and which a hook or a task names.
  const settingScripts = new Set<string>();
  const hookOrTaskScripts = new Set<string>();
  for (const file of tree.files) {
    const r = routeOfFile(file);
    const gemini = r === 'mcp' && GEMINI_SETTINGS_RE.test(file.path);
    if (r !== 'agent-config' && r !== 'vscode-tasks' && !gemini) continue;
    try {
      for (const t of triggerScriptKindsOf(file.path, file.content)) {
        triggerScripts.add(t.script);
        (t.setting ? settingScripts : hookOrTaskScripts).add(t.script);
      }
    } catch {
      /* unreadable: the main loop reports it */
    }
  }
  // node9Firewall#481: the scripts a plugin's hook commands run from the plugin. Graded as the
  // plugin's own (listed, never counted) unless a project trigger runs the same file.
  const pluginScripts = new Set<string>();
  for (const file of tree.files) {
    const r = routeOfFile(file);
    if (r !== 'plugin-hooks' && r !== 'plugin-manifest') continue;
    try {
      for (const p of pluginHookScriptsOf(file.path, file.content)) pluginScripts.add(p);
    } catch {
      /* unreadable: the main loop reports it */
    }
  }
  // node9Firewall#481: scripts a SKILL.md names by path outside the folders read by name
  // (`tools/run.sh`, `lib/x.py`). A script belongs to the deepest skill above it, and a SKILL.md
  // is read here only when such a script is in the tree.
  const namedSkillScripts = new Set<string>();
  {
    const skillMds = new Map<string, (typeof tree.files)[number]>();
    for (const file of tree.files) {
      const dir = skillMdDir(file.path);
      if (dir !== null) skillMds.set(dir, file);
    }
    const byDir = new Map<string, string[]>();
    for (const file of tree.files) {
      if (!SCRIPT_EXT_RE.test(file.path) || !isLooseScript(file)) continue;
      const dir = skillDirAbove(file.path, skillMds);
      if (dir === null) continue;
      if (!byDir.has(dir)) byDir.set(dir, []);
      byDir.get(dir)!.push(file.path);
    }
    for (const [dir, scripts] of byDir) {
      try {
        const named = namedScripts(dir, skillMds.get(dir)!.content);
        for (const p of scripts) if (named.has(p)) namedSkillScripts.add(p);
      } catch {
        /* unreadable: the main loop reports the SKILL.md */
      }
    }
  }
  // sha256 (12 hex) of each trigger script graded, so a changed script is a new finding in a PR.
  const triggerDigests = new Map<string, string>();
  // A1: the registry packages an agent would fetch, checked online after the scan (scanRepo).
  const packageRefs: PackageRef[] = [];
  for (const file of tree.files) {
    // The reader routed each path over the whole plan (K.4); a hand-built tree has no route.
    let route = routeOfFile(file);
    // A11: a script a start-up trigger runs, outside the paths read by name.
    const triggered = triggerScripts.has(file.path);
    if (route === null && triggered) route = 'hook-script';
    // A script only a plugin hook runs, outside the paths read by name: read like a hook
    // script, named as the plugin's. Else one a SKILL.md names: a skill's script. A script a
    // project trigger runs is neither: it keeps the project rules.
    const loose = isLooseScript(file);
    const pluginOnly = !triggered && loose && pluginScripts.has(file.path);
    const skillNamed = !triggered && !pluginOnly && loose && namedSkillScripts.has(file.path);
    if (pluginOnly) route = 'hook-script';
    else if (skillNamed) route = 'skill-script';
    if (route === 'app-doc') {
      if (!namedBy(file.path)) continue; // the app's own doc: not graded, not inspected
      route = 'instruction';
    }
    // Read above, or by the workflow that names it; not agent surface.
    if (route === 'issue-form' || route === 'manifest' || route === 'prompt-file') continue;
    inspected.push(file.path);
    if (file.path === SUPPRESSIONS_FILE) continue;
    // §Q: content under a test, fixture or example tree (see testPathKind): read, and not graded,
    // except what an agent loads there by name, which keeps its alerts.
    const testKind = route && CONTENT_ROUTES.has(route) ? testPathKind(file.path, route) : 'none';
    if (testKind === 'skip') continue;
    const before = findings.length;
    const alertsOnly = testKind === 'alerts-only';
    // A1: a package named under a test or fixture tree is usually made up on purpose. Every
    // surface there is treated as text and keeps only counted findings (a known malicious name).
    const fixture = route ? testPathKind(file.path, route) !== 'none' : false;
    const addRefs = (refs: PackageRef[]) => {
      for (const r of refs)
        packageRefs.push(fixture ? { ...r, autoRun: false, alertsOnly: true } : r);
    };
    try {
      // Read ONCE: a local reader's content is read on demand and not held (§K), so a second
      // access would read the file again. Everything below uses this one copy.
      const content = file.content;
      switch (route) {
        case 'workflow': {
          const callers = callersOf.get(file.path);
          const f = analyzeWorkflow(
            file.path,
            content,
            callers,
            autoLabels,
            trustedRunSources,
            environments
          );
          if (f) findings.push(f);
          const s = analyzeWorkflowSecrets(
            file.path,
            content,
            callers,
            autoLabels,
            trustedRunSources
          ); // CI-4
          if (s) findings.push(s);
          findings.push(...analyzeWorkflowPlugins(file.path, content, tree.owner)); // CI-3: plugin sources
          findings.push(
            ...analyzeTrustedReaders(file.path, content, autoLabels, callers, trustedRunSources)
          ); // T.5
          findings.push(
            ...analyzeForkCodeOnTrust(file.path, content, callers, autoLabels, trustedRunSources)
          ); // T.7
          findings.push(
            ...analyzeAgentOutputToEnv(file.path, content, callers, autoLabels, trustedRunSources)
          ); // gap 4
          break;
        }
        case 'agent-config':
          findings.push(...analyzeAgentConfig(file.path, content, listing));
          for (const t of claudeHookTriggers(file.path, content)) {
            startupTriggers.push(t);
            addRefs(triggerPackageRefs('claude-hook', t.file, t.command, t.line, alertsOnly));
          }
          break;
        case 'vscode-tasks':
          for (const t of vscodeTaskTriggers(file.path, content)) {
            startupTriggers.push(t);
            addRefs(triggerPackageRefs('vscode-task', t.file, t.command, t.line, alertsOnly));
          }
          break;
        case 'cursor-rule':
          // A9 part 2: read only for the start-up check; a rule runs nothing by itself.
          startupTriggers.push(...cursorRuleTriggers(file.path, content));
          break;
        case 'startup-script':
          startupScripts.set(file.path, inspectStartupScript(content));
          if (triggered) {
            findings.push(...analyzeScript(file.path, content, 'CI-1.hook-script'));
            addRefs(textPackageRefs(file.path, content, 'hook-script', alertsOnly));
          } else if (pluginScripts.has(file.path)) {
            // A script directly inside `.claude/` or `.vscode/` that only a plugin hook runs: it
            // is graded like any other plugin hook script, never left unread and unlisted.
            findings.push(
              ...analyzeScript(file.path, content, 'CI-1.plugin-hook-script').map(asPluginFinding)
            );
            addRefs(textPackageRefs(file.path, content, 'skill-script', alertsOnly));
          }
          break;
        case 'hook-script':
          if (pluginOnly) {
            findings.push(
              ...analyzeScript(file.path, content, 'CI-1.plugin-hook-script').map(asPluginFinding)
            );
            // Not auto-run for whoever opens the repository: a package a plugin's script names
            // is listed like one a skill's script names, and counts only when known malicious.
            addRefs(textPackageRefs(file.path, content, 'skill-script', alertsOnly));
          } else {
            findings.push(...analyzeScript(file.path, content, 'CI-1.hook-script'));
            addRefs(textPackageRefs(file.path, content, 'hook-script', alertsOnly));
          }
          break;
        case 'plugin-hooks': {
          const commands = pluginHookCommands(content);
          findings.push(...analyzePluginHooks(file.path, content, listing, commands));
          for (const c of commands)
            addRefs(
              triggerPackageRefs('claude-hook', file.path, c.command, undefined, alertsOnly, false)
            );
          break;
        }
        case 'plugin-manifest': {
          const commands = pluginHookCommands(content, true);
          findings.push(
            ...analyzePluginManifest(file.path, content, listing, ownPackages, commands)
          );
          for (const c of commands)
            addRefs(
              triggerPackageRefs('claude-hook', file.path, c.command, undefined, alertsOnly, false)
            );
          addRefs(pluginMcpPackageRefs(file.path, content, alertsOnly));
          break;
        }
        case 'skill-manifest': {
          // R7: read for the packages it names; the file itself yields no finding.
          const set = manifestSetOf(new Map([[file.path, content]]));
          addRefs(skillManifestPackageRefs(set.deps, set.ownNames, alertsOnly));
          break;
        }
        case 'skill-script':
          findings.push(...analyzeScript(file.path, content, 'CI-6.skill-script'));
          addRefs(textPackageRefs(file.path, content, 'skill-script', alertsOnly));
          break;
        case 'mcp':
          findings.push(...analyzeMcp(file.path, content, ownPackages));
          addRefs(mcpPackageRefs(file.path, content, alertsOnly));
          // A9 part 2: Gemini CLI keeps its hooks in the same file as its MCP servers.
          if (GEMINI_SETTINGS_RE.test(file.path))
            for (const t of geminiHookTriggers(file.path, content)) {
              startupTriggers.push(t);
              addRefs(triggerPackageRefs('claude-hook', t.file, t.command, t.line, alertsOnly));
            }
          break;
        case 'codex':
          findings.push(...analyzeCodexConfig(file.path, content, ownPackages)); // CI-3 + CI-1 (1c-A)
          addRefs(codexPackageRefs(file.path, content, alertsOnly));
          break;
        case 'instruction':
          findings.push(...analyzeInstructionFile(file.path, content)); // CI-6: the content
          // Withdrawn vendor guidance is a claim about a skill: a CLAUDE.md or a note that
          // names the same domain in prose is not a stale copy.
          if (isSkillFile(file.path, skillDirs))
            findings.push(...analyzeWithdrawnGuidance(file.path, content));
          findings.push(...analyzeSkillGrants(file.path, content)); // CI-1: the grant
          addRefs(textPackageRefs(file.path, content, 'doc', alertsOnly));
          break;
      }
      // A11: a trigger script read under any route (a skill's script too) was graded. The same
      // holds for a script a plugin hook runs.
      if (triggered || pluginScripts.has(file.path))
        triggerDigests.set(file.path, digest12(content));
      if (triggered && content.length > LARGE_STARTUP_SCRIPT / 4) {
        const bytes = Buffer.byteLength(content, 'utf8');
        if (bytes > LARGE_STARTUP_SCRIPT) startupSizes.set(file.path, bytes);
      }
      // A11 (founder, 2026-11-23): a script a committed hook or folder-open task runs that fetches
      // and runs remote code counts at medium: the same line written in the hook command itself
      // already does (CI-1.hook-remote-code, capped at medium by S1). Outside test trees only.
      if (triggered && testKind === 'none')
        for (let i = before; i < findings.length; i++) {
          const bySettingOnly = settingScripts.has(file.path) && !hookOrTaskScripts.has(file.path);
          if (/\.remote-exec$/.test(findings[i].rule))
            findings[i] = hookRunsRemote(findings[i], bySettingOnly);
          else findings[i] = hookRunsHidden(findings[i], bySettingOnly) ?? findings[i];
        }
    } catch (err) {
      // A checker that throws has not looked: the result may be INCOMPLETE, never clean.
      notes.push(
        `checker degraded on ${file.path}: ${(err as Error)?.message ?? 'error'}; results may be INCOMPLETE`
      );
    }
    if (testKind === 'alerts-only') {
      const kept = findings.splice(before).filter((f) => tierOf(f) === 'alert');
      findings.push(...kept);
    }
    if (fixture && route && CONFIG_ROUTES.has(route)) {
      for (const f of findings.slice(before)) {
        f.fixtureTree = true;
        f.signals = [...f.signals, FIXTURE_TREE_SIGNAL];
      }
    }
  }

  try {
    const startup = analyzeStartup(startupTriggers, startupScripts, listing, triggerDigests, {
      sizes: startupSizes,
    });
    // A11: a hook whose script was read and graded is not "not graded".
    for (let i = findings.length - 1; i >= 0; i--) {
      const f = findings[i];
      if (
        (f.rule === 'CI-1.hook-script-unscanned' ||
          f.rule === 'CI-1.plugin-hook-script-unscanned') &&
        triggerDigests.has(f.locator ?? '')
      )
        findings.splice(i, 1);
    }
    // A worm finding already says what the hook's script is; the "not graded" review item for
    // the same hook would contradict it. Same file, same script path (both from hookScriptPath).
    const wormHooks = new Set(
      startup
        .filter((f) => f.rule === 'CI-1.worm-startup')
        .map((f) => `${f.file}\u0000${f.locator}`)
    );
    if (wormHooks.size) {
      for (let i = findings.length - 1; i >= 0; i--) {
        const f = findings[i];
        if (f.rule === 'CI-1.hook-script-unscanned' && wormHooks.has(`${f.file}\u0000${f.locator}`))
          findings.splice(i, 1);
      }
    }
    findings.push(...startup);
  } catch (err) {
    notes.push(
      `checker degraded on start-up triggers: ${(err as Error)?.message ?? 'error'}; results may be INCOMPLETE`
    );
  }

  // node9Firewall#481: compiled code a skill ships, from the path listing alone. Listed; a skill
  // under a test, fixture or example tree is not graded, like its other review items.
  if (tree.paths)
    for (const f of compiledCodeInSkills(tree.paths, skillDirs, isUnwalked))
      if (testPathKind(f.file, 'instruction') === 'none') findings.push(f);

  // K.4: a symlink where agent configuration can live that the scan does not follow is itself
  // the evidence — the agent may load content no reviewer sees.
  // link text is the PR author's: no backticks, control characters or bidi overrides
  const UNSAFE =
    /[`\u0000-\u001f\u007f-\u009f\u2028\u2029\u200e\u200f\u202a-\u202e\u2066-\u2069]+/g; // eslint-disable-line no-control-regex
  const quote = (t: string) => t.replace(UNSAFE, ' ').slice(0, 120);
  for (const u of tree.unfollowed ?? []) {
    findings.push({
      check: 'CI-1',
      rule: 'CI-1.unfollowable-symlink',
      locator: u.link,
      dimension: 'files',
      severity: 'medium',
      title: 'Agent configuration is a symlink this scan does not follow',
      file: u.path,
      signals: [
        `\`${quote(u.link)}\` is a symlink to \`${quote(u.text)}\`, not followed: ${u.why}`,
        'the agent opens whatever the link leads to; no reviewer sees that content in the repository',
      ],
      fix: 'Commit the file itself, or make the link a relative path to a file inside the repository.',
    });
  }

  // Identity before sorting: ordinals are assigned in EMISSION order so two otherwise
  // identical findings in one file keep distinct, stable identities across scans.
  assignOrdinals(findings);

  let suppressedCount = 0;
  if (suppressions) {
    // Loops, not spreads: a spread of a huge array overflows the stack (review H.1).
    for (const f of suppressions.findings) findings.push(f);
    for (const n of suppressions.notes) notes.push(n);
    suppressedCount = applySuppressions(findings, suppressions.active);
  }

  setCommittedAgentAllow(''); // L6: one scan's settings, never left for the next caller
  setRepoTextReader(null); // one scan's files, never left for the next caller
  setScanRepository(); // one scan's repository, never left for the next caller
  // Every finding says whether it counts (§Q); only alerts set the result.
  for (const f of findings) labelFinding(f);

  // Worst-first, then by file for stable output.
  findings.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file)
  );

  // Any such note (incomplete.ts) means we did NOT look at everything — a null
  // worst is then "we couldn't look", not "clean". Surface it so no caller (CLI
  // header, Action, SaaS) renders a partial scan as a clean bill of health.
  const incomplete = notes.some(isIncompleteNote);
  // `worst` is what the gate judges, so it is computed over the UNSUPPRESSED findings only.
  const result: ScanResult = {
    source: tree.source,
    findings,
    inspected,
    notes,
    worst: worstOf(findings.filter((f) => !f.suppressed && isAlert(f))),
    incomplete,
    ...(suppressions ? { suppressions: suppressions.active, suppressedCount } : {}),
  };
  packageState.set(result, { refs: packageRefs, declared: declaredNpmNames(manifests) });
  return result;
}

/**
 * A1: ask the registries about the packages `scanTree` collected and add the findings, with the
 * same suppression, tier and `worst` rules as every other finding. Returns a new result; a scan
 * without package references comes back unchanged.
 */
export async function addPackageFindings(
  res: ScanResult,
  opts: PackageCheckOptions = {}
): Promise<ScanResult> {
  const state = packageState.get(res);
  if (!state || state.refs.length === 0) return res;
  const {
    findings: added,
    notes,
    summary,
  } = await checkPackageRefs(state.refs, {
    declared: state.declared,
    ...opts,
  });
  const out: ScanResult = { ...mergeFindings(res, added, notes), packages: summary };
  packageState.set(out, state);
  return out;
}

/**
 * Add findings produced after `scanTree` (the package and dependency steps) under the same rules
 * as every other finding: the team's suppressions, the tier, the order and `worst`.
 */
export function mergeFindings(res: ScanResult, added: CiFinding[], notes: string[]): ScanResult {
  if (added.length === 0 && notes.length === 0) return res;
  const suppressedNow = res.suppressions ? applySuppressions(added, res.suppressions) : 0;
  for (const f of added) labelFinding(f);
  const findings = [...res.findings, ...added].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file)
  );
  const out: ScanResult = {
    ...res,
    findings,
    notes: [...res.notes, ...notes],
    worst: worstOf(findings.filter((f) => !f.suppressed && isAlert(f))),
    ...(res.suppressions ? { suppressedCount: (res.suppressedCount ?? 0) + suppressedNow } : {}),
  };
  const state = packageState.get(res);
  if (state) packageState.set(out, state);
  return out;
}

/** PR mode: add the findings of the dependencies this change adds (checkAddedDeps). A
 *  dependency a change adds to a skill's dependency list is also a package reference of the head
 *  scan (the skill-manifest surface), so the same package in the same file would be reported
 *  twice, once as `CI-3.package-*` and once as `CI-3.dependency-added-*`. The PR finding says
 *  what the change did and is kept; the package finding for that file and package is dropped. */
export function mergeAddedDeps(
  res: ScanResult,
  added: CiFinding[],
  notes: string[],
  unanswered: string[] = []
): ScanResult {
  const key = (f: CiFinding) => `${f.file}\u0000${f.locator ?? ''}`;
  const byChange = new Set(added.map(key));
  const kept = res.findings.filter(
    (f) => !(f.rule.startsWith('CI-3.package-') && byChange.has(key(f)))
  );
  const base: ScanResult =
    kept.length === res.findings.length
      ? res
      : { ...res, findings: kept, worst: worstOf(kept.filter((f) => !f.suppressed && isAlert(f))) };
  const state = packageState.get(res);
  if (state && base !== res) packageState.set(base, state);
  const out = mergeFindings(base, added, notes);
  if (unanswered.length === 0) return out;
  const withNames: ScanResult = { ...out, unansweredDeps: unanswered };
  const merged = packageState.get(out);
  if (merged) packageState.set(withNames, merged);
  return withNames;
}

/** Fetch + scan a repo (URL | owner/repo | local path). `onProgress` is a
 *  best-effort UX hook for a CLI spinner — the scan works without it. */
export async function scanRepo(
  input: string,
  onProgress?: OnProgress,
  /** A1 registry lookups; `false` skips them (`scan-repo --no-package-check`). */
  packages: PackageCheckOptions | false = {}
): Promise<ScanResult> {
  const tree = await fetchTree(input, onProgress);
  const res = scanTree(tree);
  return packages === false ? res : addPackageFindings(res, packages);
}

export type { OnProgress };
