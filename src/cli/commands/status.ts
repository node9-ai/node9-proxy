// src/cli/commands/status.ts
// Registered as `node9 status` by cli.ts.
import type { Command } from 'commander';
import chalk from 'chalk';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { getCredentials, getConfig, checkPause } from '../../core';
import { evidenceOn } from '../../evidence/store';
import { projectFileStatus } from '../../notices/project-file-notice';
import { localRulesInertLine } from '../../local-policy-notice';
import { isDaemonRunning, probeDaemonHealth, DAEMON_PORT } from '../../auth/daemon';
import { CURRENT_BUILD, describeBuildDrift } from '../../daemon/build-id';
import { getAgentWiring } from '../../agent-wiring';
import {
  agentVerdict,
  NOTHING_TO_CHECK_LABEL,
  uncheckedLabel,
  wiringView,
} from '../../agent-verdict';
import { readSyncHealth, isPolicyStale } from '../../daemon/sync';
import {
  isDaemonServiceInstalled,
  isDaemonServiceEnabled,
  autostartAdvice,
} from '../../daemon/service';
import { agoLabel } from '../../lib/relative-time';
import { undoLeftoverPaths } from '../../utils/undo-leftovers';
import { runPosture } from '../../posture';
import { levelLabel } from '../render/level-label';

// Renders one agent's wiring: a header, ✓/✗ rows for each hook event, and the
// MCP-proxied server list (omitted when the agent has no MCP surface). Hook +
// MCP data come from the shared agent-wiring registry.
function printAgentSection(
  label: string,
  hookPairs: Array<{ name: string; present: boolean }>,
  wrapped: string[] | null // null = agent has no MCP surface → omit the line
): void {
  console.log(chalk.bold(`  ${label}`));
  for (const { name, present } of hookPairs) {
    if (present) {
      console.log(chalk.green(`    ✓ ${name}`));
    } else {
      console.log(chalk.red(`    ✗ ${name}`) + chalk.gray(' (not wired)'));
    }
  }
  if (wrapped === null) return;
  if (wrapped.length > 0) {
    console.log(chalk.cyan(`    MCP proxied:`));
    for (const entry of wrapped) {
      console.log(chalk.gray(`      • ${entry}`));
    }
  } else {
    console.log(chalk.gray(`    MCP proxied: none`));
  }
}

export function registerStatusCommand(program: Command): void {
  program
    .command('status')
    .description('Show current Node9 mode, policy source, and persistent decisions')
    .action(async () => {
      const creds = getCredentials();
      const daemonRunning = isDaemonRunning();

      // Grab the fully resolved waterfall config!
      const mergedConfig = getConfig();
      const settings = mergedConfig.settings;

      console.log('');

      // ── Policy authority ────────────────────────────────────────────────────
      if (creds && settings.approvers.cloud) {
        console.log(
          chalk.green('  ● Agent mode') +
            chalk.gray(
              mergedConfig.localPolicy?.kept
                ? // fw#550 phase 0: the owner is the workspace's only member.
                  ' · your local policy + workspace rules enforced'
                : ' — cloud team policy enforced'
            )
        );
        // Policy-sync freshness: a stale/failing sync means this machine may be
        // enforcing an out-of-date cloud policy. Surfacing it is the whole point
        // of the sync-health fix (policy-sync-fix-spec.md D3).
        const health = readSyncHealth();
        if (isPolicyStale(Date.now(), health)) {
          const when = health.lastCheckedAt
            ? `last synced ${agoLabel(health.lastCheckedAt)}`
            : 'never synced';
          const fails =
            health.consecutiveFailures > 0
              ? ` · ${health.consecutiveFailures} failed attempt${
                  health.consecutiveFailures === 1 ? '' : 's'
                }${health.lastError ? ` (${health.lastError})` : ''}`
              : '';
          console.log(chalk.yellow('    ⚠ Policy sync STALE') + chalk.gray(` — ${when}${fails}`));
          console.log(chalk.gray('      the cached policy is still enforced — run: node9 doctor'));
        } else if (health.lastCheckedAt) {
          console.log(chalk.gray(`    ↳ policy synced ${agoLabel(health.lastCheckedAt)}`));
        }
        if (evidenceOn())
          console.log(
            chalk.gray(
              '    ↳ evidence is on: the last three prompts and the full command of a flagged call are sent to your workspace, masked'
            )
          );
      } else if (creds && !settings.approvers.cloud) {
        console.log(
          chalk.blue('  ● Privacy mode 🛡️') + chalk.gray(' — all decisions stay on this machine')
        );
      } else {
        console.log(
          chalk.yellow('  ○ Privacy mode 🛡️') + chalk.gray(' — no API key (Local rules only)')
        );
      }

      // ── Daemon & Architecture ────────────────────────────────────────────────
      console.log('');
      if (daemonRunning) {
        console.log(
          chalk.green('  ● Daemon running') + chalk.gray(` → http://127.0.0.1:${DAEMON_PORT}/`)
        );
        // Build drift (task #18) — same inference as doctor: a serving daemon
        // that predates the installed build is enforcing OLD code.
        const probe = await probeDaemonHealth();
        const drift = describeBuildDrift(
          probe.kind === 'health' ? probe.health : probe.kind === 'no-health' ? 'no-health' : null,
          CURRENT_BUILD
        );
        if (drift) {
          console.log(chalk.yellow(`    ⚠ ${drift}`) + chalk.gray(' — run: node9 doctor'));
        }
      } else {
        console.log(chalk.gray('  ○ Daemon stopped'));
      }
      // Autostart health — same DECISION as doctor (autostartAdvice: gated on
      // cloud + installable platform), rendered compactly here to avoid drift.
      const autostart = autostartAdvice({
        installed: isDaemonServiceInstalled(),
        enabled: isDaemonServiceEnabled(),
        cloudEnabled: !!(creds && settings.approvers.cloud),
      });
      if (autostart) {
        console.log(
          chalk.yellow('    ⚠ daemon autostart not active') +
            chalk.gray(" — won't survive reboot; run: node9 doctor")
        );
      }

      // The undo feature is removed, so there is no engine line to print. The
      // only reason to mention it at all is leftover data: a user whose disk is
      // full needs to be told where it went. A machine that never enabled the
      // feature has no leftovers and sees nothing — silence is correct there,
      // because "off" would imply a switch that no longer exists.
      if (undoLeftoverPaths().length > 0) {
        console.log(
          chalk.gray('  ○ Undo Engine') +
            chalk.gray('    → removed — old snapshot files remain (node9 undo --purge)')
        );
      }

      // ── Configuration State ──────────────────────────────────────────────────
      console.log('');
      const modeLabel = levelLabel(settings.mode);
      console.log(`  Mode:    ${modeLabel}`);
      // The one machine score (fw#421): the same number `node9 posture`
      // prints. About a second; on any failure the line is simply absent.
      const posture = await runPosture().catch(() => null);
      if (posture) {
        const tier =
          posture.tier === 'good'
            ? chalk.green('Good')
            : posture.tier === 'at-risk'
              ? chalk.yellow('At risk')
              : chalk.red('Critical');
        console.log(
          `  Score:   ${chalk.bold(`${posture.score}/100`)} (${tier})` +
            chalk.gray('  · node9 posture for the breakdown')
        );
      }

      // I1: on a keyed machine the local config files are present but INERT
      // for policy — saying "Active" here would be a lie the user acts on.
      const wsGoverned = mergedConfig.policySource === 'workspace';
      const localPolicy = mergedConfig.localPolicy;
      if (wsGoverned) {
        console.log(`  Policy:  ${chalk.cyan('Workspace config (app.node9.ai)')}`);
        const inert = localRulesInertLine(localPolicy);
        if (inert) console.log(`           ${chalk.yellow(inert)}`);
      } else if (localPolicy?.kept) {
        // fw#550 phase 0: the owner is the workspace's only member.
        console.log(
          `  Policy:  ${chalk.cyan('Your local config + workspace rules (you are the only member)')}`
        );
      }
      const ignoredLabel = chalk.gray('Present — ignored (workspace config governs)');
      const projectConfig = path.join(process.cwd(), 'node9.config.json');
      const globalConfig = path.join(os.homedir(), '.node9', 'config.json');
      console.log(
        `  Local:   ${
          fs.existsSync(projectConfig)
            ? wsGoverned
              ? ignoredLabel
              : chalk.green('Active, adds protection only (node9.config.json)')
            : chalk.gray('Not present')
        }`
      );
      // node9Firewall#445 item 2: what the project file did, by key path.
      if (!wsGoverned) {
        for (const line of projectFileStatus(getConfig().projectFile).slice(1))
          console.log(`           ${chalk.gray(line)}`);
      }
      console.log(
        `  Global:  ${
          fs.existsSync(globalConfig)
            ? wsGoverned
              ? ignoredLabel
              : chalk.green('Active (~/.node9/config.json)')
            : chalk.gray('Not present')
        }`
      );

      if (mergedConfig.policy.sandboxPaths.length > 0) {
        console.log(
          `  Sandbox: ${chalk.green(`${mergedConfig.policy.sandboxPaths.length} safe zones active`)}`
        );
      }

      // ── Agent wiring ─────────────────────────────────────────────────────────
      // Sourced from the shared agent-wiring registry (src/agent-wiring.ts) so
      // status and doctor can't drift. Show every agent with a footprint on the
      // machine (config file / install dir); render its hook events + MCP surface.
      const wiring = getAgentWiring(os.homedir()).filter((a) => a.present);

      if (wiring.length > 0) {
        console.log('');
        console.log(chalk.bold('  Agent Wiring:'));
        console.log('');
        for (const a of wiring) {
          // A present-but-unparseable config must not silently vanish the
          // section — that's exactly when the user needs to see it's unwired.
          if (a.wireState === 'invalid') {
            console.error(
              chalk.yellow(
                `  ⚠️  ${a.label} config at ${a.settingsPath} is not valid ${a.configFormat} — showing as unwired.`
              )
            );
          }
          printAgentSection(
            a.label,
            a.hooks.map((h) => ({ name: h.label, present: h.wired })),
            a.mcpServers
          );
          // The rule every wiring screen uses (agent-verdict.ts): an agent
          // with no hooks is checked only through its MCP servers, so the
          // list above is not the whole answer (node9-proxy#534).
          const view = wiringView(a);
          if (view.state === 'nothing-to-check') {
            console.log(chalk.gray(`    ${NOTHING_TO_CHECK_LABEL}`));
          } else if (view.unchecked > 0) {
            console.log(
              chalk.yellow(`    ⚠️  ${uncheckedLabel(view.unchecked)}. Run: ${a.setupCommand}`)
            );
          }
          // The same verdict doctor and the dashboard use (agent-verdict.ts).
          const t = agentVerdict(a, os.homedir()).codexTrust;
          if (t) {
            // A ✓ above means the hook is in hooks.json — not that Codex runs
            // it. Codex skips any hook the user has not trusted, trust is keyed
            // to the file's content, and node9 rewrites that file on every
            // init/add/self-heal. This screen showed a clean ✓ on a machine
            // where Codex was running every command unchecked (2026-09-22).
            // Say what is actually known; never a tick for what is not.
            if (t.state === 'observed') {
              console.log(
                chalk.green(
                  `    trusted — Codex activity seen ${agoLabel(t.lastCodexActivityAt as string)}, after the hooks were written`
                )
              );
            } else if (t.state === 'disabled') {
              console.log(
                chalk.red('    hooks DISABLED in ~/.codex/config.toml ([features].hooks = false)')
              );
            } else if (t.state === 'never-trusted') {
              console.log(
                chalk.red('    NOT trusted by Codex yet — hooks will not run; see `node9 doctor`')
              );
            } else {
              console.log(
                chalk.yellow(
                  `    trust unverified — hooks written ${
                    t.hooksWrittenAt ? agoLabel(t.hooksWrittenAt) : 'unknown'
                  }, no Codex activity since; see \`node9 doctor\``
                )
              );
            }
          }
          console.log('');
        }
      }

      // ── Pause state ──────────────────────────────────────────────────────────
      const pauseState = checkPause();
      if (pauseState.paused) {
        const expiresAt = pauseState.expiresAt
          ? new Date(pauseState.expiresAt).toLocaleTimeString()
          : 'indefinitely';
        console.log('');
        console.log(
          chalk.yellow(`  ⏸  PAUSED until ${expiresAt}`) + chalk.gray(' — all tool calls allowed')
        );
      }

      console.log('');
    });
}
