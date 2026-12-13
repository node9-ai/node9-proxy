// packages/policy-engine/src/egress/command.ts
// The destinations of one shell command, for every caller that judges them.
//
// Two places judge where a command sends data: the policy's egress block
// (policy/index.ts) and the host's taint x egress check (the orchestrator's
// Phase 4, which hardens a tainted file's upload into a block). They used to
// list destinations each on their own, and when git joined the policy's list
// the taint check kept judging curl alone (fix 3 of the git egress review).
// Both now ask this module, so a carrier added here reaches both.

import { extractShellDestinations } from '../shell';
import { evaluateEgress, type Destination, type EgressPolicy, type EgressVerdict } from './index';
import { gitEgress, type GitRemoteResolver } from './git';

/** What a command reaches: the hosts, and what node9 cannot read (gitEgress). */
export interface CommandEgress {
  destinations: Destination[];
  unknown: string[];
}

/**
 * Every destination a shell command reaches: the network tools' hosts
 * (extractShellDestinations) and git's (gitEgress). `resolve` is the host's
 * reader of git configuration; without it only URLs written in the command
 * are judged.
 */
export function commandEgress(command: string, resolve?: GitRemoteResolver): CommandEgress {
  const git = gitEgress(command, resolve);
  return {
    destinations: [...extractShellDestinations(command), ...git.destinations],
    unknown: git.unknown,
  };
}

/**
 * The egress verdict for a shell command. A destination's verdict comes
 * first (a deny entry, an unknown host under `block`, an unknown host under
 * `review`): it names a host, which the taint x egress check needs to turn a
 * flagged upload into a block. Only when no destination speaks, a
 * destination node9 cannot read is a review, in `review` and `block` mode
 * alike: it names no host to block, and measured on real history it is a
 * handful of commands (git egress review, fixes 1 and 2).
 */
export function evaluateCommandEgress(
  command: string,
  policy: EgressPolicy,
  resolve?: GitRemoteResolver
): EgressVerdict | null {
  if (!policy.enabled) return null;
  const { destinations, unknown } = commandEgress(command, resolve);
  const eg = destinations.length > 0 ? evaluateEgress(destinations, policy) : null;
  if (eg) return eg;
  if (unknown.length > 0 && policy.mode !== 'off') {
    return {
      verdict: 'review',
      host: 'unreadable',
      binary: 'git',
      reason: `git reaches a remote node9 cannot read (${unknown[0]}). Approve this command?`,
      unreadable: true,
    };
  }
  return null;
}
