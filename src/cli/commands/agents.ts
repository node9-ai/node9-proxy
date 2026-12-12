// src/cli/commands/agents.ts
// Registered as `node9 agents` by cli.ts.
import type { Command } from 'commander';
import chalk from 'chalk';
import { NOTHING_TO_CHECK_LABEL, uncheckedLabel, wiringView } from '../../agent-verdict';
import {
  setupClaude,
  setupGemini,
  setupAntigravity,
  setupCopilot,
  setupCursor,
  setupCodex,
  setupWindsurf,
  setupVSCode,
  setupClaudeDesktop,
  setupOpencode,
  setupPi,
  setupHermes,
  teardownClaude,
  teardownGemini,
  teardownAntigravity,
  teardownCopilot,
  teardownCursor,
  teardownCodex,
  teardownWindsurf,
  teardownVSCode,
  teardownClaudeDesktop,
  teardownOpencode,
  teardownPi,
  teardownHermes,
  moveMcpEntriesToLauncher,
  runSetupCommand,
  isUnattended,
  type AgentName,
} from '../../setup';
import { getAgentWiring, hooksFileGroup } from '../../agent-wiring';
import {
  clearUnwiredMarks,
  forgetHookBaseline,
  forgetHookReadds,
  recordDeclined,
  recordHookBaseline,
} from '../../daemon/hook-baseline';

const SETUP_FN: Record<AgentName, () => Promise<void> | void> = {
  claude: setupClaude,
  gemini: setupGemini,
  antigravity: setupAntigravity,
  copilot: setupCopilot,
  cursor: setupCursor,
  codex: setupCodex,
  windsurf: setupWindsurf,
  vscode: setupVSCode,
  claudeDesktop: setupClaudeDesktop,
  opencode: setupOpencode,
  pi: setupPi,
  hermes: setupHermes,
};

const TEARDOWN_FN: Record<AgentName, () => void> = {
  claude: teardownClaude,
  gemini: teardownGemini,
  antigravity: teardownAntigravity,
  copilot: teardownCopilot,
  cursor: teardownCursor,
  codex: teardownCodex,
  windsurf: teardownWindsurf,
  vscode: teardownVSCode,
  claudeDesktop: teardownClaudeDesktop,
  opencode: teardownOpencode,
  pi: teardownPi,
  hermes: teardownHermes,
};

const AGENT_NAMES = Object.keys(SETUP_FN) as AgentName[];

/**
 * Normalise user-typed agent names — `agy` is Antigravity's binary name.
 * Matched without regard to case against the real keys: lowercasing the input
 * and using it as the key made `claudeDesktop`, the name the help text prints,
 * an "Unknown agent", so Claude Desktop could not be added or removed here.
 */
function resolveAgentName(agent: string): AgentName {
  const lower = agent.toLowerCase();
  if (lower === 'agy') return 'antigravity';
  return (AGENT_NAMES.find((name) => name.toLowerCase() === lower) ?? lower) as AgentName;
}

export function registerAgentsCommand(program: Command): void {
  const agents = program.command('agents').description('List and manage AI agent integrations');

  // ── list ──────────────────────────────────────────────────────────────────
  agents
    .command('list')
    .description('Show all supported agents and their Node9 status')
    .action(() => {
      // One registry for every "is it wired" question (fw#421 P3): the same
      // rows status, doctor and posture read.
      const statuses = getAgentWiring().map((a) => ({
        name: a.id,
        label: a.label,
        installed: a.installed,
        // The one rule every screen uses (agent-verdict.ts): an app with
        // nothing to check is neither wired nor a gap, and an agent with no
        // hooks is wired only when every server it starts runs through node9.
        ...wiringView(a),
        mode: a.installed ? a.protection : null,
        setupCommand: a.setupCommand,
      }));
      const anyInstalled = statuses.some((s) => s.installed);

      console.log('');
      // 16 columns: the longest labels (GitHub Copilot, Claude Desktop) are 14.
      console.log(`  ${'Agent'.padEnd(16)}${'Installed'.padEnd(11)}${'Wired'.padEnd(8)}Mode`);
      console.log('  ' + '─'.repeat(46));

      for (const s of statuses) {
        const installed = s.installed ? chalk.green('✓') : chalk.gray('✗');
        const wired =
          s.state === 'not-installed' || s.state === 'nothing-to-check'
            ? chalk.gray('—')
            : s.state === 'wired'
              ? chalk.green('✓')
              : chalk.yellow(s.state === 'partly' ? '~' : '✗');
        const mode = s.mode ? chalk.gray(s.mode) : chalk.gray('—');
        const hint =
          s.state === 'nothing-to-check'
            ? chalk.gray(`  ${NOTHING_TO_CHECK_LABEL}`)
            : s.state === 'partly' || s.state === 'unwired'
              ? chalk.gray(
                  `  ← ${s.setupCommand}` +
                    (s.unchecked > 0 ? `  (${uncheckedLabel(s.unchecked)})` : '')
                )
              : '';
        // Use fixed-width columns without padEnd on colored strings (escape codes break alignment)
        console.log(`  ${s.label.padEnd(16)}${installed}          ${wired}       ${mode}${hint}`);
      }

      console.log('');

      if (!anyInstalled) {
        console.log(
          chalk.gray(
            '  No AI agents detected. Install Claude Code, Gemini CLI, Grok Build (Cursor),\n'
          ) + chalk.gray('  Windsurf, VSCode, or Codex then run: node9 agents list\n')
        );
        return;
      }

      // `agents add` takes one agent, so every agent gets its own command.
      // An agent node9 is on, with servers it does not check, is not "not yet
      // wired": it gets a block of its own. The command is the same.
      const closingBlock = (rows: typeof statuses, one: string, many: string) => {
        if (rows.length === 1) {
          console.log(chalk.yellow(`  ${one} Run: `) + chalk.white(rows[0].setupCommand) + '\n');
        } else if (rows.length > 1) {
          console.log(chalk.yellow(`  ${rows.length} ${many} Run:`));
          for (const s of rows) console.log(chalk.white(`    ${s.setupCommand}`));
          console.log('');
        }
      };
      const needsAdd = statuses.filter((s) => s.state === 'unwired' || s.state === 'partly');
      closingBlock(
        needsAdd.filter((s) => s.unchecked === 0),
        '1 agent not yet wired.',
        'agents not yet wired.'
      );
      closingBlock(
        needsAdd.filter((s) => s.unchecked > 0),
        '1 agent has MCP servers node9 does not check.',
        'agents have MCP servers node9 does not check.'
      );

      // Gemini CLI consumer/free tiers stop serving 2026-06-18 (replaced
      // by Antigravity). Surface the migration whenever gemini is present.
      if (statuses.some((s) => s.name === 'gemini' && s.installed)) {
        console.log(
          chalk.yellow(
            '  ⚠️  Gemini CLI stops serving AI Pro/Ultra and free tiers on 2026-06-18.\n'
          ) +
            chalk.gray('     Migrate to Antigravity: ') +
            chalk.white('node9 agents add antigravity') +
            '\n'
        );
      }
    });

  // ── add ───────────────────────────────────────────────────────────────────
  agents
    .command('add')
    .description('Wire Node9 into an agent')
    .argument('<agent>', `Agent to wire: ${AGENT_NAMES.join(' | ')}`)
    .action(async (agent: string) => {
      const name = resolveAgentName(agent);
      const fn = SETUP_FN[name];
      if (!fn) {
        console.error(chalk.red(`Unknown agent: "${agent}". Supported: ${AGENT_NAMES.join(', ')}`));
        process.exit(1);
      }
      // A config file that could not be read stops the setup and is said
      // (exit code 1). What follows still runs: it reads what is on disk now.
      if (await runSetupCommand(fn)) moveMcpEntriesToLauncher();
      // The same bookkeeping `node9 init` does (setupAgent), and only when the
      // agent really ended up wired: the daemon then reports its hooks if they
      // are lost, and stops treating it as removed or never wired.
      if (getAgentWiring().find((a) => a.id === name)?.isProtected) {
        recordHookBaseline(name, Date.now());
        clearUnwiredMarks(name);
        // A person added node9: the daemon's count of the times it put the
        // hooks back by itself starts over. Not when the daemon is the one
        // running this (it is counting exactly these runs).
        // An agent that loads the same hooks file shares the count.
        if (!isUnattended()) for (const id of hooksFileGroup(name)) forgetHookReadds(id);
      }
    });

  // ── remove ────────────────────────────────────────────────────────────────
  agents
    .command('remove')
    .description('Remove Node9 from an agent')
    .argument('<agent>', `Agent to unwire: ${AGENT_NAMES.join(' | ')}`)
    .action((agent: string) => {
      const name = resolveAgentName(agent);
      const fn = TEARDOWN_FN[name];
      if (!fn) {
        console.error(chalk.red(`Unknown agent: "${agent}". Supported: ${AGENT_NAMES.join(', ')}`));
        process.exit(1);
      }
      // Read before the teardown: some agents are only "installed" through a
      // file node9 itself wrote.
      const onMachine = getAgentWiring().find((a) => a.id === name)?.installed === true;
      console.log(chalk.cyan(`\n🛡️  Node9: removing from ${name}...\n`));
      fn();
      // The user's choice: the daemon neither reports this agent's hooks as
      // lost nor reminds them that it is not checked (node9-proxy#522). Only
      // for an agent that is here: removing one that is not installed says
      // nothing about a later install of it.
      forgetHookBaseline(name);
      if (onMachine) recordDeclined(name);
      console.log(chalk.gray('\n  Restart the agent for changes to take effect.'));
    });
}
