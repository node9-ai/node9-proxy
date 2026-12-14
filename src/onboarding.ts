import chalk from 'chalk';
import { globalConfigPath, writeConfigFile } from './config/write';
import { writeCredentialsAndConfig } from './credentials';
import { setupDetectedAgents } from './setup';
import { AGENT_SPECS } from './agent-wiring';
import { runCloudSync, runPolicyPush } from './daemon/sync';
import {
  ensureAutostartHealthy,
  autostartState,
  installDaemonService,
  isLoginServiceOptedOut,
} from './daemon/service';
import { isInteractive, isCI, mayChangeService } from './cli/interactive';
import { isDaemonRunning } from './auth/daemon';
import { isTestingMode } from './cli/daemon-starter';
import { getConfig, _resetConfigCache } from './config';
import {
  localPolicyLoginLine,
  localRulesPendingLine,
  type PendingLocalRules,
} from './local-policy-notice';

// THE machine-onboarding routine (login-v2 design §2.1 step 8). Every way a
// machine gets connected to the cloud ends here: `node9 connect` (token),
// `node9 login` (raw key), and the upcoming device-auth login. One routine so
// the flows can never drift apart again — the old split is exactly what let
// `login` leave machines invisible while `connect` printed a ✅ it never
// verified.
//
// Interactive onboarding is LOUD (per-step results, rendered as a scorecard by
// the caller); only background daemon loops get to be silent-resilient.
// Overall `ok` is claimed ONLY when the cloud acked the policy snapshot — that
// snapshot row is what makes the machine exist in the dashboard.

export interface OnboardStep {
  name: 'credentials' | 'agents' | 'policy-sync' | 'register' | 'daemon';
  ok: boolean;
  detail: string;
}

export interface OnboardOutcome {
  /** True only when credentials were written AND the cloud acked sync + snapshot. */
  ok: boolean;
  steps: OnboardStep[];
  /** Agent names wired by setup (empty when none detected). */
  wired: string[];
  /** Warnings the agent wiring printed (setup ran quietly), shown after the
   *  scorecard. Absent from callers that built an outcome themselves. */
  warnings?: string[];
  /** fw#550 step B: the dashboard's answer about the person's own rules. */
  localRules?: PendingLocalRules;
}

/**
 * Runs `fn` with console.log captured instead of printed, and returns what it
 * printed. The agent setup routines narrate every hook they add (tens of
 * lines for a few agents); during a login that buried the one line about the
 * person's own rules (fw#550). console.error is left alone.
 */
export async function withCapturedLog<T>(
  fn: () => Promise<T>
): Promise<{ result: T; out: string[] }> {
  const out: string[] = [];
  const original = console.log;
  console.log = (...args: unknown[]) => {
    out.push(args.map((a) => (typeof a === 'string' ? a : String(a))).join(' '));
  };
  try {
    return { result: await fn(), out };
  } finally {
    console.log = original;
  }
}

/* eslint-disable no-control-regex */
const ANSI = /\x1b\[[0-9;]*m/g;
/* eslint-enable no-control-regex */

/**
 * The warnings in captured setup output: a line with ⚠️ and the indented
 * lines that continue it (a wrapped sentence), up to a blank line or the next
 * ✅ / 🛡️ / 💡 / 💬 line. Repeats are dropped (two Gemini-family agents print
 * the same notice).
 */
export function warningBlocks(out: string[]): string[] {
  const lines = out.flatMap((chunk) => chunk.split('\n'));
  const blocks: string[] = [];
  let current: string[] | null = null;
  const close = () => {
    if (current) blocks.push(current.join('\n'));
    current = null;
  };
  for (const line of lines) {
    const plain = line.replace(ANSI, '');
    if (plain.includes('⚠️')) {
      close();
      current = [line];
    } else if (current && /^\s{3,}\S/.test(plain) && !/[✅🛡💡💬]/u.test(plain)) {
      current.push(line);
    } else {
      close();
    }
  }
  close();
  const seen = new Set<string>();
  return blocks.filter((b) => {
    const key = b.replace(ANSI, '').replace(/\s+/g, ' ').trim();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export async function onboardMachine(
  apiKey: string,
  opts: { profileName?: string } = {}
): Promise<OnboardOutcome> {
  const steps: OnboardStep[] = [];
  const wired: string[] = [];
  const warnings: string[] = [];
  const namedProfile = !!opts.profileName && opts.profileName !== 'default';
  let localRules: PendingLocalRules | undefined;

  // 1. Credentials + config (single approvers seed, cloud on — credentials.ts).
  try {
    writeCredentialsAndConfig(apiKey, { profileName: opts.profileName });
    steps.push({ name: 'credentials', ok: true, detail: 'saved to ~/.node9' });
  } catch (e) {
    steps.push({
      name: 'credentials',
      ok: false,
      detail: e instanceof Error ? e.message : String(e),
    });
    // Nothing downstream can work without credentials.
    return { ok: false, steps, wired };
  }

  // 2. Wire detected agents. Non-interactive (curl|sh and CI shells have no
  //    TTY). Best-effort: a machine with no agents installed yet is still a
  //    valid connection, so a wiring failure doesn't fail the onboarding.
  const previousNoninteractive = process.env.NODE9_NONINTERACTIVE;
  process.env.NODE9_NONINTERACTIVE = '1';
  try {
    // Quietly: the scorecard names the wired agents in one line, and only the
    // warnings among the per-hook narration are shown (renderOnboardOutcome).
    const { result, out } = await withCapturedLog(() => setupDetectedAgents());
    wired.push(...result);
    warnings.push(...warningBlocks(out).filter((b) => !b.includes(CLAUDE_DESKTOP_HOOK_NOTE)));
    steps.push({
      name: 'agents',
      ok: true,
      detail: wired.length
        ? `wired: ${wired.join(', ')}`
        : 'none detected yet: run `node9 init` after installing one',
    });
  } catch (e) {
    steps.push({ name: 'agents', ok: false, detail: e instanceof Error ? e.message : String(e) });
  } finally {
    if (previousNoninteractive === undefined) delete process.env.NODE9_NONINTERACTIVE;
    else process.env.NODE9_NONINTERACTIVE = previousNoninteractive;
  }

  // 3+4. Cloud: policy pull, then the ACKED snapshot push. The cloud steps use
  //    the default profile's credentials (readCredentials), so for a named
  //    profile they'd verify the wrong key — skip them. Named profiles are on a
  //    deprecation path (login-v2 §6).
  if (namedProfile || isTestingMode()) {
    const why = namedProfile ? 'skipped (named profile)' : 'skipped (testing mode)';
    steps.push({ name: 'policy-sync', ok: true, detail: why });
    steps.push({ name: 'register', ok: true, detail: why });
  } else {
    const sync = await runCloudSync();
    steps.push(
      sync.ok
        ? {
            name: 'policy-sync',
            ok: true,
            detail: `${sync.rules} cloud rule${sync.rules === 1 ? '' : 's'} active`,
          }
        : { name: 'policy-sync', ok: false, detail: sync.reason }
    );

    // runCloudSync fetches rules only; the blast/scan/posture pushes come from
    // the daemon's first sync tick (step 5 starts it). runPolicyPush ships the
    // mirror here because its 2xx is the registration ack: the dashboard
    // machines list is keyed off this snapshot row. Claiming "Connected"
    // blind — ignoring this exact failure — was the old connect bug.
    const push = await runPolicyPush();
    if (push.ok && push.localRules) localRules = push.localRules;
    steps.push(
      push.ok
        ? { name: 'register', ok: true, detail: 'machine visible in the dashboard' }
        : { name: 'register', ok: false, detail: push.reason }
    );

    // 5. Daemon autostart self-heal (moved here from `login`): (re)enable the
    //    service the moment the machine becomes cloud-enabled so policy keeps
    //    syncing across reboots. Informational — never fails the onboarding.
    const healed = ensureAutostartHealthy(!!getConfig().settings.autoStartDaemon);
    let detail =
      healed === 'repaired'
        ? 'autostart re-enabled (survives reboot)'
        : isDaemonRunning()
          ? 'running'
          : healed === 'unsupported'
            ? 'no background service on this platform: starts on agent activity'
            : 'starts on agent activity (make it survive reboots: node9 daemon install)';
    let daemonOk = true;
    // fw#572: a dashboard machine gets the login service without a question.
    // Asked once, a skipped or declined prompt was never asked again, and the
    // machine then showed a stale policy after every reboot. A person who
    // removed it with `node9 daemon uninstall` (the opt-out marker) or turned
    // the daemon off (`autoStartDaemon: false`) is left alone.
    if (
      sync.ok &&
      push.ok &&
      isInteractive() &&
      mayChangeService({ stdoutTTY: !!process.stdout.isTTY, ci: isCI() }) &&
      getConfig().settings.autoStartDaemon !== false &&
      !isLoginServiceOptedOut() &&
      autostartState() === 'absent'
    ) {
      try {
        const installed = installDaemonService();
        if (installed.ok)
          writeConfigFile(globalConfigPath(), (config) => {
            config.settings ??= {};
            config.settings.autoStartDaemon = true;
          });
        daemonOk = installed.ok;
        detail = installed.ok
          ? 'background service installed (starts at login; turn off: node9 daemon uninstall)'
          : `${installed.reason} (retry: node9 daemon install)`;
      } catch {
        // A config.json that cannot be written must not fail a login whose
        // credentials are already saved: the service step reports it instead.
        daemonOk = false;
        detail = 'Background service setup failed; run node9 daemon install';
      }
    }
    steps.push({ name: 'daemon', ok: daemonOk, detail });
  }

  const required: OnboardStep['name'][] = ['credentials', 'policy-sync', 'register'];
  const ok = steps.filter((s) => required.includes(s.name)).every((s) => s.ok);
  return {
    ok,
    steps,
    wired,
    ...(warnings.length ? { warnings } : {}),
    ...(localRules ? { localRules } : {}),
  };
}

const STEP_LABELS: Record<OnboardStep['name'], string> = {
  credentials: 'Credentials',
  agents: 'Agents',
  'policy-sync': 'Cloud policy',
  register: 'Registered',
  daemon: 'Daemon',
};

/** The Claude Desktop setup note. Its two lines say nothing a non-developer can
 *  act on; `coverageLines` says what the Claude app is covered for instead. */
const CLAUDE_DESKTOP_HOOK_NOTE = 'does not support pre-execution hooks';

/**
 * What node9 sees after this login, in words a non-developer can check against
 * what they do (fw#572: a Mac where the only use was the Claude app's Chat tab
 * looked fully green and showed nothing in Mission Control).
 */
export function coverageLines(wired: string[]): string[] {
  const byId = new Map<string, (typeof AGENT_SPECS)[number]>(AGENT_SPECS.map((s) => [s.id, s]));
  const seesToolCalls = wired
    .map((id) => byId.get(id))
    .filter((s): s is NonNullable<typeof s> => !!s && (s.hookEvents.length > 0 || !!s.shimFile))
    // Codex runs a hook only after the user trusts it, and this login just
    // rewrote hooks.json, so it is not protected yet: its own line says so.
    .filter((s) => s.id !== 'codex')
    .map((s) =>
      s.id === 'claude' ? "Claude Code (terminal and the Claude app's Code tab)" : s.label
    );
  const lines: string[] = [];
  if (seesToolCalls.length) {
    lines.push(`Protected: ${seesToolCalls.join(', ')}.`);
    lines.push('Mission Control shows their actions (commands, file reads and edits), not chat.');
  }
  if (wired.includes('codex')) {
    lines.push(
      'Codex: protected after you approve node9 once. Open Codex and choose "Trust all and continue".'
    );
  }
  if (wired.includes('claudeDesktop')) {
    lines.push(
      'Claude app: only its Code tab and local MCP servers run through node9, not Chat or Cowork.'
    );
  }
  return lines;
}

/** Render the onboarding scorecard. The headline claims success only when the
 *  routine verified it; every failed line carries its reason. */
export function renderOnboardOutcome(
  out: OnboardOutcome,
  opts: { workspaceName?: string } = {}
): string {
  // "Connected to Laptop" read as a machine name; it is the workspace (fw#572).
  const suffix = opts.workspaceName ? ` to workspace "${opts.workspaceName}"` : '';
  const lines: string[] = [
    out.ok ? chalk.green(`✅ Connected${suffix}`) : chalk.red(`✗ Connection incomplete${suffix}`),
  ];
  // fw#550: whether the person's own rules still apply, right under the
  // headline where it is read, not after the scorecard. Read fresh: the login
  // just wrote credentials and the policy cache.
  if (out.ok) {
    try {
      _resetConfigCache();
      const lp = getConfig().localPolicy;
      // fw#550 step B: rules the workspace does not have yet. A member's line
      // replaces the "do not apply" line (one line to read, not two).
      const pending = localRulesPendingLine(out.localRules);
      const memberPending = !!pending && out.localRules?.canImport === false;
      const line = memberPending ? null : localPolicyLoginLine(lp);
      if (line || pending) lines.push('');
      if (line)
        lines.push(lp?.kept ? chalk.green(`   ${line}`) : chalk.yellow.bold(`   ⚠ ${line}`));
      if (pending)
        lines.push(
          memberPending ? chalk.yellow.bold(`   ⚠ ${pending}`) : chalk.cyan(`   ${pending}`)
        );
      if (line || pending) lines.push('');
    } catch {
      /* a status line must never fail a login */
    }
  }
  for (const s of out.steps) {
    const mark = s.ok ? chalk.green('✓') : chalk.red('✗');
    lines.push(`   ${mark} ${STEP_LABELS[s.name]}: ${s.detail}`);
  }
  if (!out.ok) {
    lines.push(chalk.yellow('   Fix the failed step, then verify with: node9 sync'));
  }
  if (out.ok) {
    const coverage = coverageLines(out.wired);
    if (coverage.length) lines.push('', ...coverage.map((l) => chalk.cyan(`   ${l}`)));
  }
  if (out.warnings?.length) lines.push('', ...out.warnings);
  return lines.join('\n');
}
