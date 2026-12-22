// src/cli/commands/mcp-pin.ts
// CLI commands for managing MCP tool definition pins (rug pull defense).
// Registered under `node9 mcp pin` by cli.ts.
import type { Command } from 'commander';
import chalk from 'chalk';
import {
  readMcpPins,
  readMcpPinsSafe,
  removePin,
  writeMcpPins,
  clearAllPins,
  findPinsFilePath,
  promotePin,
  type PinEntry,
} from '../../mcp-pin';
import fs from 'fs';
import { registerMcpGatewayCommand } from './mcp-gateway-cmd';
import { inventoryMcp, inventoryServerKeys } from '../../mcp-wrap';
import {
  approvePending,
  clearAllDefinitions,
  pendingCount,
  readDefinitions,
  removeDefinitions,
  serversWithPending,
} from '../../mcp-definitions';
import { changeKinds, showText, showValue, valueChanges } from '../../mcp-definition-diff';
import { readMcpToolsConfig } from '../../daemon/mcp-tools';

/** The display name the gateway recorded for a server, if any. */
function serverName(serverKey: string): string | undefined {
  const name = readMcpToolsConfig()[serverKey]?.name;
  return typeof name === 'string' && name ? name : undefined;
}

/**
 * The server key a person meant: the 16-character key itself, or the name the
 * server has in the agent's config (as the gateway recorded it). Exits with a
 * sentence when the name fits no server, or more than one.
 */
function resolveServerArg(arg: string): string {
  if (/^[0-9a-f]{16}$/.test(arg)) return arg;
  const wanted = arg.toLowerCase();
  const keys = Object.entries(readMcpToolsConfig())
    .filter(([, cfg]) => typeof cfg?.name === 'string' && cfg.name.toLowerCase() === wanted)
    .map(([key]) => key);
  if (keys.length === 1) return keys[0];
  console.error(
    chalk.red(
      keys.length === 0
        ? `\n❌ No MCP server named "${showText(arg, 80)}".`
        : `\n❌ More than one MCP server is named "${showText(arg, 80)}": ${keys.join(', ')}. Use the key.`
    )
  );
  console.error(`Run ${chalk.cyan('node9 mcp pin list')} to see pinned servers.\n`);
  process.exit(1);
}

/** Print what waits for a review on one server. */
function printPending(serverKey: string): void {
  const store = readDefinitions(serverKey);
  const name = serverName(serverKey);
  console.log(`  ${chalk.cyan(serverKey)}${name ? `  ${chalk.gray(showText(name, 80))}` : ''}`);
  for (const tool of Object.keys(store.pending).sort()) {
    const waiting = store.pending[tool];
    const approved = Object.prototype.hasOwnProperty.call(store.approved, tool)
      ? store.approved[tool]
      : null;
    const label = JSON.stringify(showText(tool, 80));
    if (!approved) {
      console.log(
        `\n    ${chalk.white(label)}  ${chalk.yellow('new tool, or no approved text on record')}`
      );
    } else {
      const kinds = changeKinds(approved, waiting.definitions);
      console.log(
        `\n    ${chalk.white(label)}  ${chalk.yellow(`changed: ${kinds.join(', ') || 'the definition'}`)}`
      );
    }
    if (!waiting.definitions) {
      console.log(
        chalk.gray('      The new definition is too large to keep; only its hash is on record.')
      );
      continue;
    }
    for (const change of valueChanges(approved, waiting.definitions)) {
      console.log(chalk.gray(`      ${showText(change.path, 200)}`));
      if (change.before !== undefined)
        console.log(chalk.red(`        - ${showValue(change.before)}`));
      if (change.after !== undefined)
        console.log(chalk.green(`        + ${showValue(change.after)}`));
    }
  }
  console.log('');
  console.log(chalk.gray('   Approve one tool, or everything that waits on this server:'));
  console.log(chalk.cyan(`     node9 mcp pin approve ${serverKey} <tool>`));
  console.log(chalk.cyan(`     node9 mcp pin approve ${serverKey}`));
  console.log('');
}

export function registerMcpPinCommand(program: Command): void {
  const pinCmd = program
    .command('mcp')
    .description('Manage MCP servers — governance (gateway) + tool-definition pinning');

  // `node9 mcp gateway|ungateway|status` — attach to the same `mcp` parent.
  registerMcpGatewayCommand(pinCmd);

  const pinSubCmd = pinCmd.command('pin').description('Manage pinned MCP server tool definitions');

  pinSubCmd
    .command('list')
    .description('Show all pinned MCP servers and their tool definition hashes')
    .action(() => {
      // Merge repo + home per-server (#179): repo wins for keys it has,
      // home fills the gaps. Track which file authored each visible entry
      // so we can annotate output with [repo] / [home] tags.
      const found = findPinsFilePath(process.cwd());
      const homeResult = readMcpPinsSafe();
      let repoEntries: Record<string, PinEntry> = {};
      let repoCorrupt = false;
      if (found.source === 'repo') {
        try {
          const raw = fs.readFileSync(found.path, 'utf-8');
          const parsed = JSON.parse(raw) as { servers?: Record<string, PinEntry> };
          repoEntries = parsed.servers ?? {};
        } catch {
          repoCorrupt = true;
        }
      }
      if (repoCorrupt) {
        console.error(chalk.red(`\n❌ Repo pin file at ${found.path} is corrupt or unreadable.`));
        process.exit(1);
      }
      if (!homeResult.ok && homeResult.reason === 'corrupt') {
        console.error(chalk.red(`\n❌ Home pin file is corrupt: ${homeResult.detail}`));
        console.error(chalk.yellow('   Run: node9 mcp pin reset\n'));
        process.exit(1);
      }
      const homeEntries = homeResult.ok ? homeResult.pins.servers : {};

      // Merge: repo overrides home per-server.
      const merged = new Map<string, { entry: PinEntry; source: 'repo' | 'home' }>();
      for (const [key, entry] of Object.entries(homeEntries)) {
        merged.set(key, { entry, source: 'home' });
      }
      for (const [key, entry] of Object.entries(repoEntries)) {
        merged.set(key, { entry, source: 'repo' });
      }

      if (merged.size === 0) {
        console.log(chalk.gray('\nNo MCP servers are pinned yet.'));
        console.log(
          chalk.gray('Pins are created automatically when the MCP gateway first connects.\n')
        );
        return;
      }

      console.log(chalk.bold('\n🔒 Pinned MCP Servers\n'));
      // Only show source tags when a repo file is in play — keeps the
      // common case (home only) visually identical to before.
      const showSource = found.source === 'repo';
      for (const [key, { entry, source }] of merged) {
        const tag = showSource ? ` ${chalk.yellow(`[${source}]`)}` : '';
        console.log(`  ${chalk.cyan(key)}${tag}  ${chalk.gray(entry.label)}`);
        console.log(`    Tools (${entry.toolCount}): ${chalk.white(entry.toolNames.join(', '))}`);
        console.log(`    Hash:  ${chalk.gray(entry.toolsHash.slice(0, 16))}...`);
        console.log(`    Pinned: ${chalk.gray(entry.pinnedAt)}`);
        const waiting = pendingCount(key);
        if (waiting > 0)
          console.log(
            chalk.yellow(`    ${waiting} tool(s) waiting for review: `) +
              chalk.cyan(`node9 mcp pin review ${key}`)
          );
        console.log('');
      }
      if (showSource) {
        console.log(chalk.gray(`   [repo] entries come from ${found.path}`));
        console.log(chalk.gray('   [home] entries come from ~/.node9/mcp-pins.json\n'));
      }
    });

  pinSubCmd
    .command('review [server]')
    .description(
      'Show the tools an MCP server changed or added since it was approved, and what changed'
    )
    .action((server: string | undefined) => {
      const keys = server ? [resolveServerArg(server)] : serversWithPending();
      const waiting = keys.filter((key) => pendingCount(key) > 0);
      if (waiting.length === 0) {
        console.log(chalk.gray('\nNothing is waiting for review.\n'));
        return;
      }
      console.log(chalk.bold('\n🔎 MCP tools waiting for review\n'));
      console.log(
        chalk.gray(
          '   These tools are held: the agent is not shown the new definition and cannot call\n' +
            '   them. The text below is what the server sent; read it as untrusted.\n'
        )
      );
      for (const key of waiting) printPending(key);
    });

  pinSubCmd
    .command('approve <server> [tool]')
    .description(
      'Approve the change that was reviewed: one tool, or everything that waits on the server'
    )
    .action((server: string, tool: string | undefined) => {
      const serverKey = resolveServerArg(server);
      try {
        const { approved } = approvePending(serverKey, { tool, cwd: process.cwd() });
        console.log(
          chalk.green(
            `\n✅ Approved ${approved.length} tool(s) of ${chalk.cyan(serverKey)}: ` +
              approved.map((name) => JSON.stringify(showText(name, 80))).join(', ')
          )
        );
        console.log(chalk.gray('   The next connection serves the new definition.'));
        if (findPinsFilePath(process.cwd()).source === 'repo') {
          console.log(
            chalk.gray('   This project pins its servers in the repository. To share the approval:')
          );
          console.log(chalk.cyan(`     node9 mcp pin promote ${serverKey}`));
        }
        console.log('');
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.error(chalk.red(`\n❌ ${msg}\n`));
        process.exit(1);
      }
    });

  pinSubCmd
    .command('promote <serverKey>')
    .description(
      'Copy a pin from ~/.node9/mcp-pins.json into <repo>/.node9/mcp-pins.json so teammates share the same vetted baseline'
    )
    .action((serverKey: string) => {
      try {
        const { repoPath, created } = promotePin(serverKey, process.cwd());
        if (created) {
          console.log(
            chalk.green(
              `\n✅ Created ${repoPath} with the promoted pin for ${chalk.cyan(serverKey)}.`
            )
          );
        } else {
          console.log(chalk.green(`\n✅ Promoted ${chalk.cyan(serverKey)} into ${repoPath}.`));
        }
        console.log(chalk.gray('   Review the change and commit it:'));
        console.log(chalk.cyan(`     git add ${repoPath}`));
        console.log(chalk.cyan(`     git commit -m "pin ${serverKey} (node9)"`));
        console.log('');
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.error(chalk.red(`\n❌ ${msg}\n`));
        process.exit(1);
      }
    });

  pinSubCmd
    .command('update <serverKey>')
    .description(
      'Remove a pin so the next gateway connection re-pins with current tool definitions'
    )
    .action((serverKey: string) => {
      let pins;
      try {
        pins = readMcpPins();
      } catch {
        console.error(chalk.red('\n❌ Pin file is corrupt.'));
        console.error(chalk.yellow('   Run: node9 mcp pin reset\n'));
        process.exit(1);
      }
      if (!pins.servers[serverKey]) {
        console.error(chalk.red(`\n❌ No pin found for server key "${serverKey}"\n`));
        console.error(`Run ${chalk.cyan('node9 mcp pin list')} to see pinned servers.\n`);
        process.exit(1);
      }

      // With changes waiting, "update" accepts them: the pin and every other
      // approval stay. Without any it removes the pin, as it always did.
      if (pendingCount(serverKey) > 0) {
        try {
          const { approved } = approvePending(serverKey, { cwd: process.cwd() });
          console.log(
            chalk.green(
              `\n✅ Approved ${approved.length} changed or new tool(s) of ${chalk.cyan(serverKey)}: ` +
                approved.map((name) => JSON.stringify(showText(name, 80))).join(', ')
            )
          );
          console.log(chalk.gray('   The next connection serves the new definitions.\n'));
          return;
        } catch {
          // A pin that cannot take a per-tool approval is removed instead.
        }
      }

      const label = pins.servers[serverKey].label;
      removePin(serverKey);
      removeDefinitions(serverKey);
      console.log(chalk.green(`\n🔓 Pin removed for ${chalk.cyan(serverKey)}`));
      console.log(chalk.gray(`   Server: ${label}`));
      console.log(chalk.gray('   Next connection will re-pin with current tool definitions.\n'));
    });

  pinSubCmd
    .command('reset')
    .description('Clear all MCP pins (next connection to each server will re-pin)')
    .action(() => {
      const result = readMcpPinsSafe();
      if (!result.ok && result.reason === 'missing') {
        console.log(chalk.gray('\nNo pins to clear.\n'));
        return;
      }
      const count = result.ok ? Object.keys(result.pins.servers).length : '?'; // corrupt — clear anyway
      clearAllPins();
      clearAllDefinitions();
      console.log(chalk.green(`\n🔓 Cleared ${count} MCP pin(s).`));
      console.log(chalk.gray('   Next connection to each server will re-pin.\n'));
    });

  // ── node9 mcp forget ────────────────────────────────────────────────────────
  pinCmd
    .command('forget [serverKey]')
    .option('--stale', 'Remove all stale (orphaned) servers at once')
    .description('Remove a server pin that is no longer configured in any agent')
    .action((serverKey: string | undefined, opts: { stale?: boolean }) => {
      if (opts.stale) {
        forgetAllStale();
        return;
      }
      if (!serverKey) {
        console.error(
          chalk.red('\n❌ Please provide a server key, or use --stale to remove all orphans.\n')
        );
        process.exit(1);
      }

      let pins;
      try {
        pins = readMcpPins();
      } catch {
        console.error(chalk.red('\n❌ Pin file is corrupt.'));
        console.error(chalk.yellow('   Run: node9 mcp pin reset\n'));
        process.exit(1);
      }
      if (!pins.servers[serverKey]) {
        console.error(chalk.red(`\n❌ No pin found for server key "${serverKey}"\n`));
        console.error(`Run ${chalk.cyan('node9 mcp pin list')} to see pinned servers.\n`);
        process.exit(1);
      }

      // Guard: refuse to forget a server still in an agent config.
      const inv = inventoryMcp();
      const liveKeys = inventoryServerKeys(inv);

      if (liveKeys.has(serverKey)) {
        const agent = 'an agent config';
        console.error(chalk.red(`\n❌ Server "${serverKey}" is still configured in ${agent}.`));
        console.error(
          chalk.yellow(
            `   Remove it from the agent config first, then run: node9 mcp forget ${serverKey}\n`
          )
        );
        process.exit(1);
      }

      const label = pins.servers[serverKey].label;
      removePin(serverKey);
      removeDefinitions(serverKey);
      console.log(chalk.green(`\n✓ Forgot server ${chalk.cyan(serverKey)}`));
      console.log(chalk.gray(`   Was: ${label}`));
      console.log(chalk.gray('   Pin removed — server will no longer appear in the dashboard.\n'));
    });
}

// Exported for unit testing (A1 empty-inventory guard + B1 single write).
export function forgetAllStale(): void {
  let pins;
  try {
    pins = readMcpPins();
  } catch {
    console.error(chalk.red('\n❌ Pin file is corrupt.'));
    console.error(chalk.yellow('   Run: node9 mcp pin reset\n'));
    process.exit(1);
  }

  const inv = inventoryMcp();
  const liveKeys = inventoryServerKeys(inv);

  // A1: refuse to mass-remove when NO live server is detected. An empty
  // inventory can't distinguish "no servers configured" from "every agent
  // config was missing/unreadable", and a wrongly-forgotten pin silently
  // re-pins to whatever tools the server presents next — resetting the rug-pull
  // baseline. Fail closed: keep the pins, tell the user, remove one at a time.
  if (liveKeys.size === 0) {
    console.error(chalk.red('\n❌ No live MCP servers detected — refusing to remove every pin.'));
    console.error(
      chalk.yellow(
        '   This usually means an agent config is missing or unreadable, not that\n' +
          '   every server is gone. Check your agent configs, or remove one at a\n' +
          '   time: node9 mcp forget <key>\n'
      )
    );
    process.exit(1);
  }

  const stale = Object.entries(pins.servers).filter(([sk]) => !liveKeys.has(sk));
  if (stale.length === 0) {
    console.log(chalk.gray('\nNo stale servers to remove.\n'));
    return;
  }

  // B1: one read-modify-write, not N removePin() calls (each re-reads the file
  // and re-writes it — N windows for a concurrent gateway/daemon write to lose).
  for (const [sk, pin] of stale) {
    delete pins.servers[sk];
    removeDefinitions(sk);
    console.log(chalk.green(`  ✓ ${chalk.cyan(sk)}  ${chalk.gray(pin.label)}`));
  }
  writeMcpPins(pins);
  console.log(chalk.green(`\nRemoved ${stale.length} stale server(s).\n`));
}
