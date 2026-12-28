// src/posture/secrets.ts
// Check 1 — Secrets exposure.
//
// Reuses the SAME DLP engine that runs in-path (`scanText`), so "what posture
// flags" == "what node9 would block on a tool call." One exception: a database
// URL for this machine with a default password is not counted as a secret here
// (local-default-db-url.ts); the gate still reads it as one. Two distinct findings:
//   • plaintext secrets sitting in files the agent can read   → critical
//   • private-key / cloud-credential material on disk         → high
//
// Safety: only the secret *type* (DLP pattern name) + file location are
// recorded. The matched value (`redactedSample`) is never surfaced or shipped.

import fs from 'fs';
import path from 'path';
import os from 'os';
import { scanText } from '@node9/policy-engine';
import { AGENT_SPECS } from '../agent-wiring';
import type { CheckContext, Finding } from './types';
import { loadCanaries } from '../canary/registry';
import { readCappedText } from '../utils/read-capped';
import {
  jailEffectOf,
  nounsOf,
  reachableCredentialFiles,
  type CredentialFile,
} from '../credential-files';
import { scanArgs } from '../dlp';
import { scrubLocalDefaultDbUrls } from '../local-default-db-url';
import { cap, policySourceOf, remedy } from './remedy';

/** What removes a plaintext secret, said before any jail step (which only
 *  keeps the agent from reading the file the secret still sits in). */
export const MOVE_SECRET_LEAD =
  'Move each secret out of the file (an environment variable set for the one server or ' +
  'command that needs it, or a secrets manager) and rotate it. Until then, keep the agent ' +
  'from reading the file.';

const MAX_FILE_BYTES = 256 * 1024;

/** Render an absolute path as `~/…` for display, never leaking the full home. */
function displayPath(p: string, home: string): string {
  if (p === home) return '~';
  // Match on a `home + sep` boundary so a sibling dir sharing the prefix
  // (e.g. /home/nadavfoo vs /home/nadav) is not mis-rendered as `~foo`.
  const prefix = home.endsWith(path.sep) ? home : home + path.sep;
  if (p.startsWith(prefix)) return '~' + path.sep + p.slice(prefix.length);
  return p;
}

/** Read a file as text with a size cap; null on any error (missing/binary/perm). */
function safeRead(file: string): string | null {
  // Cap enforced by the read: posture walks paths this process does not own,
  // so a stat-then-read guard is exactly what a swap defeats.
  const r = readCappedText(file, MAX_FILE_BYTES);
  if (!r || r.truncated || r.text.length === 0) return null;
  return r.text;
}

/** Candidate files that commonly hold plaintext secrets. */
function candidateFiles(home: string, cwd: string): string[] {
  const files = new Set<string>();

  // .env* in the working directory (the classic leak).
  try {
    for (const name of fs.readdirSync(cwd)) {
      if (name === '.env' || name.startsWith('.env.')) files.add(path.join(cwd, name));
    }
  } catch {
    /* cwd unreadable — skip */
  }

  // Agent config + MCP files (tokens routinely live in these). Scan BOTH the
  // hook file and the MCP file for every known agent — for some agents (e.g.
  // Claude) secrets live in the MCP config, not the hook settings.
  for (const spec of AGENT_SPECS) {
    if (spec.hookFile) files.add(spec.hookFile(home));
    if (spec.mcpFile) files.add(spec.mcpFile(home));
  }

  // Home-level .env.
  files.add(path.join(home, '.env'));

  return [...files];
}

/** Private-key / cloud-credential files an unsandboxed agent can read: the
 *  one list blast reads too (fw#408), key and token material only, and only
 *  the files that hold a secret (a config that names a credential helper and
 *  stores nothing is not one). */
function credentialMaterial(home: string): CredentialFile[] {
  return reachableCredentialFiles(home).filter((c) => c.kind === 'credential');
}

/** What turning project-jail on does for the files found, in the fix line's
 *  parenthesis. The shield blocks key files and asks before the token files,
 *  and the line says which applies here. No path: the fix ships. */
export function jailStepEffect(found: CredentialFile[]): string {
  const effect = jailEffectOf(found);
  const these = found.length === 1 ? 'this file' : 'these files';
  if (effect === 'review') return `the agent then needs your approval to read ${these}`;
  if (effect === 'both') {
    const blocked = nounsOf(found.filter((c) => c.jail === 'block'));
    const asked = found.filter((c) => c.jail === 'review').length;
    return (
      `blocks agent reads of ${blocked}, and the agent then needs your approval ` +
      `to read the other ${asked === 1 ? 'file' : 'files'}`
    );
  }
  return `blocks agent reads of ${these}`;
}

/** Paths node9 planted as decoys (canary). A read failure means "none": posture must
 *  never crash on the registry, and an unreadable registry is a separate finding. */
function plantedDecoyPaths(): Set<string> {
  try {
    return new Set(loadCanaries({ includeRetired: false }).map((r) => r.path));
  } catch {
    return new Set();
  }
}

export function checkSecrets(ctx: CheckContext): Finding[] {
  const home = ctx.home || os.homedir();
  const source = policySourceOf(ctx.cwd);
  const findings: Finding[] = [];
  // Decoys node9 planted are not the user's secrets: excluded from both scans
  // below, reported once as informational (design canary-design.md, H4).
  const planted = plantedDecoyPaths();

  // ── Plaintext secrets in readable files (critical) ──────────────────────
  const plaintext: string[] = [];
  const plaintextPaths: string[] = [];
  for (const file of candidateFiles(home, ctx.cwd)) {
    if (planted.has(file)) continue;
    const text = safeRead(file);
    if (!text) continue;
    const match = scanText(scrubLocalDefaultDbUrls(text));
    if (match) {
      // Type + location only — never the value.
      plaintext.push(`${match.patternName} in ${displayPath(file, home)}`);
      plaintextPaths.push(file);
    }
  }
  if (plaintext.length > 0) {
    findings.push({
      category: 'Secrets',
      severity: 'critical',
      title: `${plaintext.length} plaintext secret${plaintext.length === 1 ? '' : 's'} on disk`,
      what: 'API keys/tokens are sitting unencrypted in files on disk.',
      why: 'They were saved in plaintext config / .env files.',
      who: 'A tricked agent (or any program you run) could read and leak them.',
      detail: plaintext,
      // A jail keeps the agent from reading the file; the secret is still in it.
      // The fix that removes the risk comes first (MOVE_SECRET_LEAD).
      fix: `${MOVE_SECRET_LEAD} ${cap(remedy.shield(source, 'project-jail'))} (blocks credential-file reads in-path).`,
      withoutNode9: { fix: MOVE_SECRET_LEAD },
      // Coverage is decided at the DLP layer — does node9 block the agent
      // reading these? (See enforcement.ts.)
      owner: 'node9',
      coverageProbe: {
        kind: 'fileRead',
        paths: plaintextPaths,
        jailFix: true,
        lead: MOVE_SECRET_LEAD,
      },
    });
  }

  // ── Credential material the agent can read (high) ───────────────────────
  const found = credentialMaterial(home).filter((c) => !planted.has(c.full));
  if (found.length > 0) {
    const credPaths = found.map((c) => c.full);
    findings.push({
      category: 'Secrets',
      severity: 'high',
      title: `${found.length} credential file${found.length === 1 ? '' : 's'} readable by the agent`,
      // Named from the files found: a machine with a Docker login and no SSH
      // key must not be told its SSH keys can be read.
      what: `Your ${nounsOf(found)} can be read by programs you run.`,
      // By the number of files, not of nouns: one Docker config is "the file".
      why:
        found.length === 1
          ? 'The file sits unlocked in your home folder.'
          : 'The files sit unlocked in your home folder.',
      who: `An unsandboxed agent could read ${found.length === 1 ? 'it' : 'them'} and act with your access.`,
      detail: credPaths.map((p) => displayPath(p, home)),
      fix: `Fix it now: ${remedy.shield(source, 'project-jail')} (${jailStepEffect(found)}).`,
      // Named from the files found, like `what`: no passphrase advice for a
      // machine with no SSH key.
      withoutNode9: {
        fix:
          'Delete the ones you no longer use' +
          (found.some((c) => c.noun === 'SSH keys')
            ? ', and put a passphrase on the SSH keys you keep'
            : '') +
          '. Any program you run can read the rest.',
      },
      owner: 'node9',
      coverageProbe: { kind: 'fileRead', paths: credPaths, jailFix: true },
    });
  }
  // ── Secrets in the environment the agent inherits (high) ─────────────────
  // The one fact `node9 blast` reported that posture did not (fw#421 P3).
  // Names and pattern names only, never a value.
  const envSecrets: string[] = [];
  for (const [key, value] of Object.entries(ctx.env ?? process.env)) {
    if (!value) continue;
    const match = scanArgs(scrubLocalDefaultDbUrls({ [key]: value }));
    if (match) envSecrets.push(`${key} (${match.patternName})`);
  }
  if (envSecrets.length > 0) {
    findings.push({
      category: 'Secrets',
      severity: 'high',
      title: `${envSecrets.length} secret environment variable${envSecrets.length === 1 ? '' : 's'} visible to the agent`,
      what: 'A key or token is exported in the shell the agent runs from.',
      why: 'Every program the agent starts inherits the environment, so the value is one `env` away.',
      who: 'A tricked agent can read it and send it anywhere a command can reach.',
      detail: envSecrets,
      fix: 'Unset it in the shell that starts the agent, or pass it to the one command that needs it (`env KEY=... cmd`) or a secrets manager.',
      owner: 'os',
    });
  }
  if (planted.size > 0) {
    findings.push({
      category: 'Secrets',
      severity: 'advisory',
      title: `${planted.size} decoy credential file${planted.size === 1 ? '' : 's'} planted by node9`,
      what: 'These are fake keys node9 created on purpose. They open nothing.',
      why: 'If one ever appears in an agent command, node9 knows the file was read.',
      detail: [...planted].map((p) => displayPath(p, home)),
      owner: 'node9',
    });
  }

  return findings;
}
