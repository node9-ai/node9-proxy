#!/usr/bin/env node
// Verify that CANONICAL_EXTRACTOR_HASH in the engine matches the hash of
// the detector-source files. If the source changed without a hash bump,
// the daemon won't trigger its watermark migration on user upgrade and
// findings already in the SaaS stay frozen with the old detector's
// verdicts — silent corruption, hard to diagnose later.
//
// Run modes:
//   node scripts/check-extractor-version.mjs         → check (CI gate)
//   node scripts/check-extractor-version.mjs --bump  → write the new hash
//                                                       into canonical.ts
//
// Bumping the HASH alone is fine for purely cosmetic edits. If the
// edits change detector OUTPUT, also bump CANONICAL_EXTRACTOR_VERSION
// (a string like 'canonical-v2'). The hash check ensures the bump is a
// conscious act, not a forgotten one.

import { createHash } from 'crypto';
import { readFileSync, writeFileSync } from 'fs';
import { fileURLToPath } from 'url';
import path from 'path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

// Detector-source files. Adding a new file here means future canonical-
// extractor changes there are also gated by this check.
const SOURCES = [
  'packages/policy-engine/src/scan/canonical.ts',
  // canonical.ts runs evaluateSmartConditions (rules/index.ts), which resolves
  // the command through shell/index.ts. A change in either alters smart-rule
  // scan verdicts, so both must trip this gate — the three-file set let the
  // 2026-08-20 matcher change through with no version bump.
  'packages/policy-engine/src/rules/index.ts',
  'packages/policy-engine/src/shell/index.ts',
  // Every detector reads the AST through plain-tree.ts (fw#410): its field
  // table decides which children and scalars exist. Dropping `Hdoc` there
  // would silently blind the heredoc detectors with this gate still green.
  'packages/policy-engine/src/shell/plain-tree.ts',
  // The credential jail reads indirect names and a script on a shell's stdin
  // through the structural walk (node9Firewall#300): a change there changes
  // jail verdicts in a history scan.
  'packages/policy-engine/src/shell/file-access.ts',
  // The jail's inline-code and dotenv readings (node9Firewall#440, #443).
  'packages/policy-engine/src/shell/inline-code.ts',
  'packages/policy-engine/src/shell/dotenv-cli.ts',
  // `docker compose config` (node9Firewall#583).
  'packages/policy-engine/src/shell/compose-config.ts',
  // The slash trim the walk, the jail, git and compose readings share.
  'packages/policy-engine/src/shell/slashes.ts',
  // A file written and run in one command, read as the pipe it amounts to.
  'packages/policy-engine/src/shell/write-then-run.ts',
  // Which word a shell runs: the jail and the regex readings both ask it.
  'packages/policy-engine/src/shell/shell-program.ts',
  'packages/policy-engine/src/shell/stdin-script.ts',
  'packages/policy-engine/src/shell/tool-input.ts',
  // canonical.ts:297 runs scanArgs (dlp/index.ts) over tool args and ships the
  // result as a 'dlp' extractor finding, so DLP_PATTERNS changes alter output
  // and must trip this gate too.
  'packages/policy-engine/src/dlp/index.ts',
  // scanArgs drops a match that dlp/placeholder.ts calls a placeholder
  // (node9Firewall#301): a change there changes what the extractor reports.
  'packages/policy-engine/src/dlp/placeholder.ts',
  // canonical.ts:478 runs analyzePipeChain (policy/pipe-chain.ts), whose
  // SOURCE_COMMANDS and SENSITIVE_PATTERNS decide the `risk` that ships in the
  // scan output. Proven absent 2026-09-10: appending a line to that file left
  // this check green, the same silent-drift class the header warns about.
  'packages/policy-engine/src/policy/pipe-chain.ts',
  'packages/policy-engine/src/files/paths.ts',
  // canonical.ts runs matchCanaryArgs (dlp/canary.ts) over tool args; the
  // fixtures and spec beside it stay OUT (the hash must not depend on tests).
  'packages/policy-engine/src/dlp/canary.ts',
  'packages/policy-engine/src/scan/pii.ts',
  'packages/policy-engine/src/scan/checksums.ts',
  'packages/policy-engine/src/scan/destructive-regex.ts',
  // canonical.ts runs analyzeGit (node9Firewall#413 part 1) and the gate's
  // file checks for file tools (files/file-checks.ts, #413 review finding 5).
  // The checks' values come from the catalog and the levels, the content
  // rule of files.agent-instructions from dlp/instruction-write.ts and the
  // injection signals it reads, and the finding severity from severity/.
  'packages/policy-engine/src/shell/git.ts',
  'packages/policy-engine/src/files/file-checks.ts',
  'packages/policy-engine/src/files/protected-access.ts',
  'packages/policy-engine/src/files/git-hooks.ts',
  'packages/policy-engine/src/files/agent-files.ts',
  'packages/policy-engine/src/files/written-texts.ts',
  'packages/policy-engine/src/files/patch.ts',
  'packages/policy-engine/src/dlp/instruction-write.ts',
  'packages/policy-engine/src/dlp/injection.ts',
  'packages/policy-engine/src/dlp/normalize.ts',
  'packages/policy-engine/src/catalog.ts',
  'packages/policy-engine/src/levels.ts',
  'packages/policy-engine/src/severity/index.ts',
  // canonical.ts runs analyzeOutbound (node9Firewall#415): the reverse-shell
  // and environment-sent-out findings.
  'packages/policy-engine/src/shell/outbound.ts',
  // The line a command runs on another machine (`ssh HOST CMD`): the text
  // rules, git, SQL, chmod and the home-delete readers all ask it.
  'packages/policy-engine/src/shell/remote-command.ts',
  // It reads the script a command wrote to a file before handing it to a
  // remote shell (`cat > job.sh <<EOF ... ; ssh HOST bash < job.sh`).
  'packages/policy-engine/src/shell/text-writes.ts',
  'packages/policy-engine/src/shell/derived-writes.ts',
];

const VERSION_FILE = path.join(ROOT, 'packages/policy-engine/src/scan/canonical.ts');
const HASH_LINE_RE = /export const CANONICAL_EXTRACTOR_HASH = '([^']*)';/;

function computeHash() {
  const h = createHash('sha256');
  for (const rel of SOURCES) {
    const abs = path.join(ROOT, rel);
    const src = readFileSync(abs, 'utf8');
    // Strip the hash declaration line itself before hashing — otherwise
    // every bump would invalidate its own hash. Also strip the version
    // constant's value so cosmetic version-string-only edits (e.g.
    // canonical-v1 → canonical-v2) don't trip the hash check by
    // themselves; the version bump is a separate decision logged in the
    // commit. Detector output is what we're hashing.
    const stripped = src
      .replace(HASH_LINE_RE, "export const CANONICAL_EXTRACTOR_HASH = '';")
      .replace(/CANONICAL_EXTRACTOR_VERSION = '[^']*';/, "CANONICAL_EXTRACTOR_VERSION = '';");
    h.update(stripped);
    h.update('\0'); // file separator so concatenation tricks fail
  }
  return h.digest('hex').slice(0, 16);
}

function readEmbeddedHash() {
  const src = readFileSync(VERSION_FILE, 'utf8');
  const m = HASH_LINE_RE.exec(src);
  if (!m) {
    console.error('error: CANONICAL_EXTRACTOR_HASH constant not found in canonical.ts');
    process.exit(2);
  }
  return m[1];
}

function writeEmbeddedHash(newHash) {
  const src = readFileSync(VERSION_FILE, 'utf8');
  if (!HASH_LINE_RE.test(src)) {
    console.error('error: CANONICAL_EXTRACTOR_HASH constant not found in canonical.ts');
    process.exit(2);
  }
  const next = src.replace(HASH_LINE_RE, `export const CANONICAL_EXTRACTOR_HASH = '${newHash}';`);
  writeFileSync(VERSION_FILE, next, 'utf8');
}

const mode = process.argv[2];

if (mode === '--bump') {
  const fresh = computeHash();
  writeEmbeddedHash(fresh);
  console.log(`✓ CANONICAL_EXTRACTOR_HASH bumped to '${fresh}'.`);
  console.log(
    '  If your edit changed detector OUTPUT, also bump CANONICAL_EXTRACTOR_VERSION\n' +
      '  (e.g. canonical-v1 → canonical-v2). The hash bump alone preserves the\n' +
      '  current version string.'
  );
  process.exit(0);
}

const expected = readEmbeddedHash();
const actual = computeHash();

if (expected === '__PLACEHOLDER__') {
  // First-time setup — embed the hash without complaint.
  writeEmbeddedHash(actual);
  console.log(`✓ Initialized CANONICAL_EXTRACTOR_HASH to '${actual}'.`);
  process.exit(0);
}

if (expected === actual) {
  console.log(`✓ CANONICAL_EXTRACTOR_HASH matches: '${actual}'.`);
  process.exit(0);
}

console.error('✗ CANONICAL_EXTRACTOR_HASH mismatch.');
console.error(`  embedded: ${expected}`);
console.error(`  computed: ${actual}`);
console.error('');
console.error('Detector source has changed. To resolve:');
console.error('  1. If the change preserves detector output (cosmetic, refactor):');
console.error('       npm run bump-extractor-version');
console.error('  2. If the change alters detector output (new finding type, new');
console.error('     severity classification, dedupe rule change, etc.):');
console.error("       a. bump CANONICAL_EXTRACTOR_VERSION in canonical.ts (e.g. 'canonical-v2')");
console.error('       b. npm run bump-extractor-version');
console.error('     Daemons on user machines will detect the version change on');
console.error('     next start and re-scan history through the new pipeline.');
process.exit(1);
