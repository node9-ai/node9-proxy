// src/cli/commands/trust.ts
// node9 trust add/remove/list — manage the trusted-host allowlist.
// Trusted hosts reduce pipe-chain exfiltration decisions:
//   critical (block) → review   high (review) → allow
import { type Command } from 'commander';
import chalk from 'chalk';
import {
  readTrustedHosts,
  addTrustedHost,
  removeTrustedHost,
  normalizeHost,
} from '../../auth/trusted-hosts.js';
import { cliGuardPolicyWrite } from '../../config/keyed-guard';
import {
  readTrustedRecipients,
  addTrustedRecipient,
  removeTrustedRecipient,
} from '../../auth/trusted-recipients.js';
import {
  addTrustedProject,
  NO_REPOSITORY,
  readTrustedProjects,
  removeTrustedProject,
} from '../../auth/trusted-projects.js';
import { originRepo } from '../../exposure/publish-target.js';
import { normalizeProject, showProject } from '../../exposure/project-name.js';

/** Loose hostname validator: FQDN or wildcard glob (*.example.com). */
function isValidHost(host: string): boolean {
  return /^(\*\.)?[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(host);
}

export function registerTrustCommand(program: Command): void {
  const trustCmd = program
    .command('trust')
    .description('Manage trusted network hosts (reduces approval friction for known destinations)');

  // ── trust add ──────────────────────────────────────────────────────────────
  trustCmd
    .command('add <host>')
    .description('Add a trusted host — pipe-chain blocks targeting this host are downgraded')
    .action((host: string) => {
      if (!cliGuardPolicyWrite(`trust add ${host}`)) return;
      const normalized = normalizeHost(host.trim());
      if (!isValidHost(normalized)) {
        console.error(
          chalk.red(`\n❌ Invalid host: "${host}"\n`) +
            chalk.gray('   Use an FQDN like api.mycompany.com or *.mycompany.com\n')
        );
        process.exit(1);
      }
      addTrustedHost(normalized);
      console.log(chalk.green(`\n✅ ${normalized} added to trusted hosts.`));
      console.log(
        chalk.gray('   Pipe-chain blocks to this host: critical → review, high → allow\n')
      );
    });

  // ── trust remove ───────────────────────────────────────────────────────────
  trustCmd
    .command('remove <host>')
    .description('Remove a trusted host')
    .action((host: string) => {
      if (!cliGuardPolicyWrite(`trust remove ${host}`)) return;
      const normalized = normalizeHost(host.trim());
      const removed = removeTrustedHost(normalized);
      if (!removed) {
        console.error(chalk.yellow(`\n⚠️  "${normalized}" is not in the trusted hosts list.\n`));
        process.exit(1);
      }
      console.log(chalk.green(`\n✅ ${normalized} removed from trusted hosts.\n`));
    });

  // ── trust list ─────────────────────────────────────────────────────────────
  trustCmd
    .command('list')
    .description('Show all trusted hosts')
    .action(() => {
      const hosts = readTrustedHosts();
      if (hosts.length === 0) {
        console.log(chalk.gray('\n  No trusted hosts configured.\n'));
        console.log(`  Add one: ${chalk.cyan('node9 trust add api.mycompany.com')}\n`);
        return;
      }
      console.log(chalk.bold('\n🔓 Trusted Hosts\n'));
      for (const entry of hosts) {
        const date = new Date(entry.addedAt).toLocaleDateString();
        console.log(`  ${chalk.cyan(entry.host.padEnd(40))} ${chalk.gray(`added ${date}`)}`);
      }
      console.log('');
    });

  // ── trust recipient (fw#318) ───────────────────────────────────────────────
  // Destinations a send may reach after the session read outside content
  // without being held: an exact address, host or IBAN. A domain belongs in
  // policy.untrustedContent.orgDomains.
  const rec = trustCmd
    .command('recipient')
    .description(
      'Manage trusted recipients (sends to them after reading outside content are not held)'
    );

  rec
    .command('add <value>')
    .description('Trust an address, host or IBAN exactly (x@y.z, api.example, GB..)')
    .action((value: string) => {
      if (!cliGuardPolicyWrite(`trust recipient add ${value}`)) return;
      const stored = addTrustedRecipient(value, 'user');
      if (!stored) {
        console.error(
          chalk.red(`\n❌ Not a destination: "${value}"\n`) +
            chalk.gray('   Use an email address, a hostname or URL, or an IBAN.\n')
        );
        process.exit(1);
      }
      console.log(chalk.green(`\n✅ ${stored} added to trusted recipients.\n`));
    });

  rec
    .command('remove <value>')
    .description('Remove a trusted recipient')
    .action((value: string) => {
      if (!cliGuardPolicyWrite(`trust recipient remove ${value}`)) return;
      if (!removeTrustedRecipient(value)) {
        console.error(chalk.yellow(`\n⚠️  "${value}" is not in the trusted recipients list.\n`));
        process.exit(1);
      }
      console.log(chalk.green(`\n✅ ${value} removed from trusted recipients.\n`));
    });

  rec
    .command('list')
    .description('Show all trusted recipients')
    .action(() => {
      const entries = readTrustedRecipients();
      if (entries.length === 0) {
        console.log(chalk.gray('\n  No trusted recipients.\n'));
        console.log(`  Add one: ${chalk.cyan('node9 trust recipient add partner@example.com')}\n`);
        return;
      }
      console.log(chalk.bold('\n🔓 Trusted Recipients\n'));
      for (const e of entries) {
        const date = new Date(e.addedAt).toLocaleDateString();
        console.log(
          `  ${chalk.cyan(e.value.padEnd(44))} ${chalk.gray(`added ${date} (${e.addedBy})`)}`
        );
      }
      console.log('');
    });

  // ── trust project (node9Firewall#593) ──────────────────────────────────────
  // A project of someone else's where the agent may open pull requests and
  // issues without a question, for work that comes from one repository: a
  // personal fork is trusted without a company's copy of the same library.
  const project = trustCmd
    .command('project')
    .description(
      "Manage other people's projects where the agent may open pull requests and issues without asking"
    );

  project
    .command('add <project>')
    .description('Trust a project (OWNER/NAME) for work from the repository of this folder')
    .option('--from <repository>', 'The repository the work comes from (OWNER/NAME)')
    .action((value: string, opts: { from?: string }) => {
      if (!cliGuardPolicyWrite(`trust project add ${value}`)) return;
      const from = opts.from ?? originRepo(process.cwd()) ?? NO_REPOSITORY;
      const bad =
        normalizeProject(value) === null
          ? value
          : from !== NO_REPOSITORY && normalizeProject(from) === null
            ? from
            : null;
      if (bad === null && opts.from === undefined && normalizeProject(value) === from) {
        console.error(
          chalk.yellow(`\n⚠️  This folder is a clone of ${showProject(from)} itself.\n`) +
            chalk.gray('   Name your copy: node9 trust project add OWNER/NAME --from YOU/NAME\n')
        );
        process.exit(1);
      }
      const stored = bad === null ? addTrustedProject(from, value) : null;
      if (!stored) {
        console.error(
          chalk.red(`\n❌ Not a repository: "${bad ?? value}"\n`) +
            chalk.gray('   Use OWNER/NAME, HOST/OWNER/NAME or its URL.\n')
        );
        process.exit(1);
      }
      console.log(
        chalk.green(
          `\n✅ ${showProject(stored.to)} is trusted for work from ${source(stored.from)}.`
        )
      );
      console.log(
        chalk.gray('   The agent opens pull requests and issues there without asking.\n')
      );
    });

  project
    .command('remove <project>')
    .description('Stop trusting a project')
    .action((value: string) => {
      if (!cliGuardPolicyWrite(`trust project remove ${value}`)) return;
      if (removeTrustedProject(value) === 0) {
        console.error(chalk.yellow(`\n⚠️  "${value}" is not in the trusted projects list.\n`));
        process.exit(1);
      }
      console.log(chalk.green(`\n✅ ${value} removed from trusted projects.\n`));
    });

  project
    .command('list')
    .description('Show all trusted projects')
    .action(() => {
      const entries = readTrustedProjects();
      if (entries.length === 0) {
        console.log(chalk.gray('\n  No trusted projects.\n'));
        console.log(`  Add one: ${chalk.cyan('node9 trust project add OWNER/NAME')}\n`);
        return;
      }
      console.log(chalk.bold('\n🔓 Trusted Projects\n'));
      for (const e of entries) {
        const date = new Date(e.addedAt).toLocaleDateString();
        console.log(
          `  ${chalk.cyan(showProject(e.to).padEnd(44))} ${chalk.gray(`for work from ${source(e.from)}, added ${date} (${e.addedBy})`)}`
        );
      }
      console.log('');
    });
}

const source = (from: string): string =>
  from === NO_REPOSITORY ? 'a folder with no repository' : showProject(from);
