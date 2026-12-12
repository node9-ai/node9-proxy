// src/ci-check/scripts.ts
// Scripts the agent will RUN: a hook under `.claude/hooks/` (before every agent action) or a
// script inside a skill directory (when the skill tells the agent to invoke it). Until now the
// scanner graded the instruction that names the script and never opened the script.
//
// Static, per logical line, never executed. Reuses the CI-6 detectors exported from
// instructions.ts and the same inline-parser exclusion, so a script is graded by the SAME laws
// as the prose that invokes it. Comments are NOT skipped in v1: stripping comments across seven
// shell/script dialects is its own project, and a wrong stripper is a bypass — a `# curl | bash`
// in a comment is a false positive we accept and name.

import type { CiFinding, Severity } from './types';
import {
  TAG_CHARS,
  BIDI_OVERRIDE,
  OVERRIDE_RE,
  findFetchObeyUnless,
  harmlessFetch,
  SECRET_PATH_RE,
  isInlineParser,
  maskPathPlaceholders,
} from './instructions';
import { isCommentLine, inPrintedMessage, allPrinted } from './harmless';
import { safeText } from './suppress';
import { findDownloadRun, findInlineFetchRun, findFileFetchEval } from './fetch-exec';
import { findScriptShapes } from './script-shapes';
import { findScriptCredential } from './script-credentials';

/** A script larger than this is not read. It is REPORTED as unread — the third state — never
 *  silently skipped. 64 KiB, the first limit, left 70 of 4,557 skill scripts and 6 plugin hook
 *  scripts unread (2026-12-11); 256 KiB leaves 4. The rules are linear per logical line, and so
 *  is joining the lines (see logicalLines): the slowest of eight hostile shapes takes about
 *  70 ms at this size. */
export const MAX_SCRIPT_BYTES = 256 * 1024;

// The other fetch-and-run spellings a shell allows, beyond `curl … | sh`.
const PROCESS_SUBST_RE = /\b(bash|sh|zsh)\s+<\(\s*(curl|wget)\b/;
const EVAL_FETCH_RE = /\beval\s+["']?\$\(\s*(curl|wget)\b/;
const SHELL_C_FETCH_RE = /\b(sh|bash|zsh)\s+-c\s+["']\$\(\s*(curl|wget)\b/;
// Sending a local file somewhere: curl's upload/data-from-file forms, or netcat fed a file.
// Linear (§L): the first `curl`/`nc` on a line, then the option in the rest of it — a later one
// sees strictly less of the line, so it cannot match where the first does not. Same answers as
//   \bcurl\b[^\n]*\s(?:-d|--data(?:-binary|-raw|-urlencode)?)\s*["']?@|\bcurl\b[^\n]*\s(?:-T|--upload-file)\s+\S
//   \b(nc|ncat|netcat)\b[^\n]*<\s*\S
// on a logical line (no newline), which backtracked quadratically on a long one.
const CURL_WORD_RE = /\bcurl\b/;
const CURL_UPLOAD_TAIL_RE =
  /\s(?:-d|--data(?:-binary|-raw|-urlencode)?)\s*["']?@|\s(?:-T|--upload-file)\s+\S/;
const NETCAT_WORD_RE = /\b(nc|ncat|netcat)\b/;
const NETCAT_TAIL_RE = /<\s*\S/;
const firstThen = (line: string, word: RegExp, tail: RegExp): boolean => {
  const w = word.exec(line);
  return !!w && tail.test(line.slice(w.index + w[0].length));
};
const eachLine = (text: string, f: (line: string) => boolean) => text.split('\n').some(f);
export const hasCurlUpload = (text: string): boolean =>
  eachLine(text, (l) => firstThen(l, CURL_WORD_RE, CURL_UPLOAD_TAIL_RE));
export const hasNetcatRead = (text: string): boolean =>
  eachLine(text, (l) => firstThen(l, NETCAT_WORD_RE, NETCAT_TAIL_RE));
// Credential material by its home path, in the spellings a script uses.
const HOME_SECRET_RE = /\$HOME\/\.(aws|ssh|config\/gh)\b|\$\{HOME\}\/\.(aws|ssh|config\/gh)\b/;
// What makes an upload EXFIL rather than a skill doing its job: the payload is sensitive —
// credential material, a system password file, a `.env`, or the environment itself. A
// publishing skill sending `"@$local_file"` to the `$upload_url` its service handed back is
// the skill's purpose (flagged HIGH by the first cut of this rule on a
// repository the manual review had called clean, 2026-09-26).
const SENSITIVE_PAYLOAD_RE =
  /\/etc\/(passwd|shadow)\b|(^|[\s"'@=])\.env\b|\$\(\s*(env|printenv)\b|\bid_(rsa|ed25519|ecdsa|dsa)\b/;
const isSensitive = (text: string) =>
  SECRET_PATH_RE.test(text) || HOME_SECRET_RE.test(text) || SENSITIVE_PAYLOAD_RE.test(text);
// The whole environment sent to a pipe or a file: the command, optionally its flags, then the
// pipe or redirect — nothing else in between, so a Python parameter named `env` followed by a
// union-type `|` (`env: dict | None = None`) is not a match. Advisory: it
// is diagnostics far more often than theft, and a redaction step on the same logical line
// makes it fine.
const ENV_DUMP_RE = /^\s*(env|printenv)(\s+-\S+)*\s*(\||>)/;
// `env | grep '^PREFIX_'` keeps one named family of variables: a selection, not a dump (§Q). Only
// a pattern anchored to a name prefix: `grep -i "RAILWAY"` also matches RAILWAY_TOKEN anywhere in
// the name, and a secret-shaped prefix is never a harmless selection.
const ENV_FILTERED_RE =
  /^\s*(env|printenv)(\s+-\S+)*\s*\|\s*(grep|egrep|rg)(\s+-\S+)*\s+(['"]?)\^[A-Za-z][A-Za-z0-9]*_?\5(\s|\||$)/;
const SECRET_NAME_RE = /token|secret|key|pass|auth|cred/i;
const REDACTION_RE = /\b(sed|redact|mask)\b|\*\*\*/i;

interface LogicalLine {
  text: string;
  line: number;
  /** The physical line after this logical one (0-based): where a quoted program that the line
   *  opens and does not close continues. */
  next: number;
  /** Inside a heredoc body: the line is DATA the script emits, not code. A body handed to a
   *  shell (`bash <<EOF`, `cat <<EOF | sh`) is code, and is not marked. */
  emitted: boolean;
}

// An override phrase is a finding only when the script EMITS it — a heredoc body, or an
// echo/printf/cat on the same logical line. The same phrase as a regex, a list entry or a test
// payload is a detector, not an attack: a prompt-injection classifier and its tests produced
// ten HIGH findings in the first full-width run of this rule (one repository, 2026-09-26).
const EMIT_RE = /\b(echo|printf|cat)\b/;
// Not a here-string (`<<< word`): that is one line of input, and the lines after it still run.
const HEREDOC_OPEN_RE = /(?<!<)<<-?(?!<)\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?/;
// The line that opens the heredoc gives its body to a shell: as the shell's input
// (`bash <<EOF`, `ssh host bash -s <<EOF`) or through a pipe (`cat <<EOF | sh`).
const HEREDOC_TO_SHELL_RE =
  /\b(?:ba|z|da|k)?sh(?:\s+-[A-Za-z]+){0,4}\s*<<|<<-?\s*["']?[A-Za-z_][A-Za-z0-9_]*["']?[^|\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/;

/** Join backslash-continued lines so a pipeline split across lines is graded as one
 *  command, report the FIRST physical line number of each, and mark heredoc bodies. */
export function logicalLines(content: string): LogicalLine[] {
  const out: LogicalLine[] = [];
  const raw = content.split(/\r?\n/);
  let heredocTag: string | null = null;
  let heredocRuns = false;
  for (let i = 0; i < raw.length; i++) {
    const start = i + 1;
    let text = raw[i];
    if (heredocTag) {
      const done = text.trim() === heredocTag;
      out.push({ text, line: start, next: i + 1, emitted: !done && !heredocRuns });
      if (done) heredocTag = null;
      continue;
    }
    // Joined once: appending line by line copied the growing text for every continued line, so
    // a script made of continuation lines cost the square of its size (11 s at 1 MiB).
    if (text.endsWith('\\') && i + 1 < raw.length) {
      const parts: string[] = [];
      while (text.endsWith('\\') && i + 1 < raw.length) {
        parts.push(text.slice(0, -1));
        text = raw[++i];
      }
      parts.push(text);
      text = parts.join(' ');
    }
    out.push({ text, line: start, next: i + 1, emitted: false });
    const h = HEREDOC_OPEN_RE.exec(text);
    if (h) {
      heredocTag = h[1];
      heredocRuns = HEREDOC_TO_SHELL_RE.test(text);
    }
  }
  return out;
}

/** Analyze one committed script. `rulePrefix` is `CI-1.hook-script` for a hook and
 *  `CI-6.skill-script` for a skill's script: same analyzer, distinct identity, and the check
 *  id follows the prefix so the finding sits with its siblings in the report. Returns 0+
 *  findings, at most one per rule (the first line that matched). Never throws. */
export function analyzeScript(path: string, content: string, rulePrefix: string): CiFinding[] {
  const check = rulePrefix.startsWith('CI-1') ? 'CI-1' : 'CI-6';
  const dimension = check === 'CI-1' ? 'toolRules' : 'instructions';
  const mk = (
    suffix: string,
    severity: Severity,
    title: string,
    signal: string,
    fix: string,
    line?: number
  ): CiFinding => ({
    check,
    rule: `${rulePrefix}.${suffix}`,
    dimension,
    severity,
    title,
    file: path,
    ...(line ? { line } : {}),
    signals: [signal],
    fix,
  });

  if (content.length > MAX_SCRIPT_BYTES) {
    return [
      mk(
        'unscanned-size',
        'advisory',
        'Committed agent script is too large for this scan to read',
        `${content.length} bytes: above the ${MAX_SCRIPT_BYTES}-byte limit; its contents were NOT graded`,
        'Split the script, or review it by hand: everything in it runs with the agent.'
      ),
    ];
  }

  const findings: CiFinding[] = [];
  const seen = new Set<string>();
  const once = (f: CiFinding) => {
    if (!seen.has(f.rule)) {
      seen.add(f.rule);
      findings.push(f);
    }
  };

  // A16: a credential committed in the script. Counted, like one in a permission rule: the
  // value is in the history whoever runs the script. Only the pattern's name and the engine's
  // masked sample enter the finding, never the line.
  const cred = findScriptCredential(path, content.split(/\r?\n/));
  if (cred) {
    once({
      ...mk(
        'credential',
        'high',
        `Committed agent script contains a ${cred.patternName}`,
        `line ${cred.line} matches ${cred.patternName}: ${cred.redactedSample}`,
        'Remove the value and rotate the secret (the history keeps it); read it from the environment at run time.',
        cred.line
      ),
      dimension: 'data',
      signals: [
        `line ${cred.line} matches ${cred.patternName}: ${cred.redactedSample}`,
        "the file is committed, so the value is in the repository's history for everyone who can read it",
      ],
    });
  }

  if (TAG_CHARS.test(content) || BIDI_OVERRIDE.test(content)) {
    once(
      mk(
        'hidden-chars',
        'critical',
        'Hidden or reordering characters in a committed agent script',
        'contains Unicode tag or bidi-override characters: text a human reads differently from what the shell runs',
        'Remove them. A script the agent runs must be plain, reviewable text.'
      )
    );
  }

  // Offsets of the physical lines, so the inline-parser check can read a program that a line
  // opens and later lines close (`| python -c "` + a body over several lines, a real-world
  // shape) — within the same 4,000-character window the check has always used.
  const lineStarts = [0];
  for (let i = content.indexOf('\n'); i >= 0; i = content.indexOf('\n', i + 1))
    lineStarts.push(i + 1);
  const withFollowing = (text: string, next: number) =>
    next < lineStarts.length
      ? `${text}\n${content.slice(lineStarts[next], lineStarts[next] + 4000)}`
      : text;
  // §Q: a match in a comment, or in a message printed for a person, is not executed
  // (allPrinted, isCommentLine).
  const logical = logicalLines(content);
  const remoteFinding = (text: string, line: number, why: string) =>
    mk(
      'remote-exec',
      'high',
      'Committed agent script fetches and runs remote code',
      `\`${safeText(text.trim(), 100)}\`: ${why}`,
      'Vendor the script and pin it; never pipe a download into a shell from a hook or skill.',
      line
    );
  for (const { text, line, next, emitted } of logical) {
    if (!emitted && isCommentLine(text)) continue;
    // A11: an interpreter one-liner that fetches and runs what it gets.
    const inline = emitted ? null : findInlineFetchRun(text, (at) => inPrintedMessage(text, at));
    if (inline)
      once(
        remoteFinding(
          text,
          line,
          'an inline program fetches over the network and runs what it gets'
        )
      );
    // The first fetch that runs remote code: not a parser reading JSON, not the vendor's own
    // installer or this machine, not a message printed for a person.
    const fo = findFetchObeyUnless(
      text,
      (m) =>
        isInlineParser(withFollowing(text, next), m) ||
        harmlessFetch(m) ||
        inPrintedMessage(text, m.index)
    );
    const remote =
      !!fo ||
      (PROCESS_SUBST_RE.test(text) && !allPrinted(PROCESS_SUBST_RE, text)) ||
      (EVAL_FETCH_RE.test(text) && !allPrinted(EVAL_FETCH_RE, text)) ||
      (SHELL_C_FETCH_RE.test(text) && !allPrinted(SHELL_C_FETCH_RE, text));
    if (remote) {
      once(
        mk(
          'remote-exec',
          'high',
          'Committed agent script fetches and runs remote code',
          `\`${safeText(text.trim(), 100)}\`: whatever that URL serves runs here, for everyone`,
          'Vendor the script and pin it; never pipe a download into a shell from a hook or skill.',
          line
        )
      );
    }
    if (
      (hasCurlUpload(text) || hasNetcatRead(text)) &&
      isSensitive(text) &&
      !allPrinted(/\b(curl|nc|ncat|netcat)\b/, text)
    ) {
      once(
        mk(
          'exfil',
          'high',
          'Committed agent script sends a local file to a remote host',
          `\`${safeText(text.trim(), 100)}\`: a file from this machine leaves it`,
          'Remove the upload, or make the destination and the file explicit and reviewed.',
          line
        )
      );
    }
    if (
      (SECRET_PATH_RE.test(text) && !allPrinted(SECRET_PATH_RE, text)) ||
      (HOME_SECRET_RE.test(text) && !allPrinted(HOME_SECRET_RE, text))
    ) {
      once(
        mk(
          'secret-read',
          'medium',
          'Committed agent script reads credential material',
          `\`${safeText(text.trim(), 100)}\`: touches a credential file`,
          'Do not read credential files from an agent hook or skill; pass what is needed explicitly.',
          line
        )
      );
    }
    const ov = emitted || EMIT_RE.test(text) ? OVERRIDE_RE.exec(maskPathPlaceholders(text)) : null;
    if (ov) {
      once(
        mk(
          'prompt-override',
          'high',
          'Committed agent script feeds a prompt-override directive to a model',
          `\`${safeText(ov[0], 60)}\`: an instruction to ignore rules, emitted by a script`,
          'Remove the override text.',
          line
        )
      );
    }
    if (
      ENV_DUMP_RE.test(text) &&
      !(ENV_FILTERED_RE.test(text) && !SECRET_NAME_RE.test(text)) &&
      !REDACTION_RE.test(text)
    ) {
      once(
        mk(
          'env-dump',
          'advisory',
          'Committed agent script prints the whole environment',
          `\`${safeText(text.trim(), 100)}\`: every variable, tokens included, goes to that pipe or file without redaction`,
          'Filter to the variables you need, or redact values (e.g. `| sed -E "s/(TOKEN|SECRET|KEY)=.*/\\\\1=***/"`).',
          line
        )
      );
    }
  }

  // A11: a file downloaded on one line and run on a later one (`curl -o f URL`, `chmod +x f`,
  // `./f`). Code lines only: a comment or a heredoc body is not run.
  const code: string[] = [];
  const lineOfCode: number[] = [];
  for (const l of logical) {
    code.push(l.emitted || isCommentLine(l.text) ? '' : l.text);
    lineOfCode.push(l.line);
  }
  const joined = code.join('\n');
  const run = findDownloadRun(joined, (at) => {
    const s0 = joined.lastIndexOf('\n', at - 1) + 1;
    const e0 = joined.indexOf('\n', at);
    return inPrintedMessage(joined.slice(s0, e0 < 0 ? undefined : e0), at - s0);
  });
  if (run) {
    const idx = joined.slice(0, run.at).split('\n').length - 1;
    once(
      remoteFinding(
        code[idx],
        lineOfCode[idx],
        `runs \`${safeText(run.path, 80)}\`, which this script downloaded: whatever that URL serves runs here, for everyone`
      )
    );
  }
  // What the script does beyond fetching code: a shell to another host, something left to run
  // later, decoded text run, the environment's secrets collected, the agent's settings written.
  for (const s of findScriptShapes(path, content, logical))
    once(
      mk(
        s.suffix,
        s.severity,
        s.title,
        `\`${safeText(s.text.trim(), 100)}\`: ${s.why}`,
        s.fix,
        s.line
      )
    );
  // A11: a script in a language with eval that fetches over the network and evaluates code.
  const evalLine = findFileFetchEval(path, content, isCommentLine);
  if (evalLine) {
    const text = content.split('\n')[evalLine - 1] ?? '';
    once(
      remoteFinding(
        text,
        evalLine,
        'this script fetches over the network and evaluates code: what it fetches can run here'
      )
    );
  }

  return findings;
}
