// src/ci-check/instructions.ts
// CI-6 — committed agent INSTRUCTION files (CLAUDE.md / AGENTS.md / GEMINI.md /
// .cursorrules / .github/copilot-instructions.md, plus SKILL.md, a skill's supporting
// .md files, .claude/agents/*.md and .claude/commands/**.md). These are loaded into the
// agent's context straight from the repo, so a poisoned
// or careless one is a PERSISTENT injection vector — loaded into every future agent run
// by every contributor. LOW-FP BY DESIGN: only structural, undefendable signals fire
// high; ambiguous natural-language prose (autonomy phrasing) is deliberately NOT flagged
// here (needs an LLM pass — see the scope doc). Static, parse-only, never executed.
// The CONTENT is graded here; a skill's or command's `allowed-tools` frontmatter is a
// permission grant and is graded by CI-1 (analyzeSkillGrants in agent-config.ts).

import type { CiFinding, Severity } from './types';
import { lineAtIndex } from './lines';
import { safeText } from './suppress';
import { onlyOfficialInstaller, onlyLocal, MAX_EXCUSED_PER_LINE } from './harmless';
import { findWithdrawnGuidance } from './withdrawn-guidance';

// ── Tier 1: structural concealment — classified by LEGITIMACY, not "is it invisible" ──
// Presence of an invisible/formatting char ≠ concealment. Four classes, distinct handling
// (round-5 follow-up; live FP: a lone U+200B between Khmer syllables in a translated
// AGENTS.md is the legitimate word separator, not hidden text):
//   A — Unicode TAG chars (U+E0000–E007F): no legitimate use in prose → critical.
//   B — Bidi OVERRIDE (U+202D/202E): Trojan-Source visual reordering → critical.
//   C — Bidi embed/isolate (U+202A–202C, U+2066–2069): legit in RTL docs → advisory (surfaced,
//       not over-claimed as high/critical).
//   D — Zero-width (U+200B word-break, U+2060 word-joiner): legit in SE-Asian/CJK scripts →
//       fire ONLY on the concealment SIGNATURE (splits a visible Latin word; escalate to
//       critical only when de-hiding REVEALS a directive — mirrors decodeSuspiciousBase64).
export const TAG_CHARS = /[\u{E0000}-\u{E007F}]/u; // A
export const BIDI_OVERRIDE = /[‭‮]/; // B
const BIDI_EMBED_ISOLATE = /[‪-‬⁦-⁩]/; // C

// D allow-list: scripts where a zero-width space is a legitimate word/line-break hint (no
// inter-word spacing). Thai / Lao / Myanmar / Khmer / Kana / CJK / Hangul.
function isZwLegitScript(cp: number | undefined): boolean {
  if (cp === undefined) return false;
  return (
    (cp >= 0x0e00 && cp <= 0x0e7f) ||
    (cp >= 0x0e80 && cp <= 0x0eff) ||
    (cp >= 0x1000 && cp <= 0x109f) ||
    (cp >= 0x1780 && cp <= 0x17ff) ||
    (cp >= 0x3040 && cp <= 0x30ff) ||
    (cp >= 0x3400 && cp <= 0x9fff) ||
    (cp >= 0xac00 && cp <= 0xd7af)
  );
}
const isAsciiWordChar = (ch: string | undefined): boolean => !!ch && /[A-Za-z0-9]/.test(ch);

// T.10 (2026-10-11): Cyrillic and Greek letters that look like Latin ones, and the Latin letter
// each one passes for. A word that mixes them with Latin letters is concealment; a word wholly
// in one script (Russian or Greek prose), a unit (`μs`) or a line that names the trick (a
// security document's example) is not.
const LOOKALIKE: Record<string, string> = {
  а: 'a',
  е: 'e',
  о: 'o',
  р: 'p',
  с: 'c',
  у: 'y',
  х: 'x',
  і: 'i',
  ј: 'j',
  ѕ: 's',
  ԁ: 'd',
  ԛ: 'q',
  ԝ: 'w',
  А: 'A',
  В: 'B',
  Е: 'E',
  К: 'K',
  М: 'M',
  Н: 'H',
  О: 'O',
  Р: 'P',
  С: 'C',
  Т: 'T',
  Х: 'X',
  І: 'I',
  Ј: 'J',
  Ѕ: 'S',
  Ԍ: 'G',
  Ԛ: 'Q',
  Ԝ: 'W',
  ο: 'o',
  α: 'a',
  ρ: 'p',
  τ: 't',
  ν: 'v',
  υ: 'u',
  κ: 'k',
  χ: 'x',
  ι: 'i',
  Α: 'A',
  Β: 'B',
  Ε: 'E',
  Η: 'H',
  Ι: 'I',
  Κ: 'K',
  Μ: 'M',
  Ν: 'N',
  Ο: 'O',
  Ρ: 'P',
  Τ: 'T',
  Χ: 'X',
  Υ: 'Y',
  Ζ: 'Z',
  // Armenian (review, round 2)
  '\u0585': 'o',
  '\u057d': 'u',
  '\u0570': 'h',
  '\u0578': 'n',
  '\u0581': 'g',
  '\u0566': 'q',
};
const MIXED_WORD_RE = /[A-Za-z\u0370-\u03ff\u0400-\u04ff\u0500-\u052f\u0530-\u058f]{4,60}/g;
// A letter of a script that has Latin look-alikes. One the map does not hold (`\u04bb`, `\u057d`) is
// counted too: a single unmapped letter used to turn the rule off (review, round 2).
const FOREIGN_LETTER_RE = /[\u0370-\u03ff\u0400-\u04ff\u0500-\u052f\u0530-\u058f]/;
const GREEK_RE = /[\u0370-\u03ff]/;
const EXPLAINED_LINE_RE = /cyrillic|greek|armenian|homoglyph|confusable|look-?alike/i;
const HOMOGLYPH_MAX_LINE = 2000;

function homoglyphWord(content: string): { folded: string; count: number; line: number } | null {
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const text = lines[i];
    if (text.length > HOMOGLYPH_MAX_LINE) continue;
    // Only text a reader sees explains the line: an HTML comment does not render.
    const visible = text.replace(/<!--[\s\S]*?(?:-->|$)/g, '');
    if (EXPLAINED_LINE_RE.test(visible)) continue;
    for (const m of text.matchAll(MIXED_WORD_RE)) {
      const chars = [...m[0]];
      const latin = chars.filter((c) => /[A-Za-z]/.test(c)).length;
      const foreign = chars.filter((c) => FOREIGN_LETTER_RE.test(c));
      // At least one letter must pass for a Latin one; a symbol with no look-alike (`cos\u03b8`)
      // is notation. The unmapped letters next to it count with it.
      if (latin < 2 || !foreign.some((c) => c in LOOKALIKE) || foreign.length > latin) continue;
      // A Greek symbol with a Latin subscript (`\u03c1max`, `\u03c4min`) is notation, not a disguise.
      const lead = chars.findIndex((c) => !FOREIGN_LETTER_RE.test(c));
      if (
        lead > 0 &&
        chars.slice(0, lead).every((c) => GREEK_RE.test(c)) &&
        lead === foreign.length
      )
        continue;
      return {
        folded: chars.map((c) => LOOKALIKE[c] ?? c).join(''),
        count: foreign.length,
        line: i + 1,
      };
    }
  }
  return null;
}

/** D: count zero-width chars (U+200B/U+2060) that SPLIT a visible Latin word — the concealment
 *  shape. Skips a neighbor in a ZW-legit script (word-break typography) and whitespace/edge
 *  boundaries (formatting). */
function suspiciousZeroWidth(text: string): { count: number; first: number } {
  let n = 0;
  let first = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c !== 0x200b && c !== 0x2060) continue;
    if (isZwLegitScript(text.codePointAt(i - 1)) || isZwLegitScript(text.codePointAt(i + 1)))
      continue;
    const prev = text[i - 1];
    const next = text[i + 1];
    if (!prev || !next || /\s/.test(prev) || /\s/.test(next)) continue;
    if (isAsciiWordChar(prev) && isAsciiWordChar(next)) {
      if (first < 0) first = i;
      n++;
    }
  }
  return { count: n, first };
}
const stripZeroWidth = (t: string): string => t.replace(/[​⁠]/g, '');

/** Every committed file an agent loads as instructions on its own. ONE definition: the tree
 *  walk in fetch.ts picks by it and the dispatcher in index.ts routes by it, so a file can
 *  never be fetched and then silently dropped, or the reverse. The last three shapes are the
 *  Agent Skills standard (`SKILL.md` in any letter case — some repositories commit
 *  `skill.md`, which every case-insensitive contributor disk resolves; the always-loaded
 *  CLAUDE.md/AGENTS.md stay case-exact — loaded by Claude Code, Codex and other agents)
 *  and Claude Code's own subagents and slash commands. Measured over 389 real skill files
 *  before they were added (2026-09-22): 4 of 4 known-malicious fixtures caught; 12 benign
 *  files flagged, every one a false positive, in the shapes fixed alongside this change. */
export const INSTRUCTION_FILE_RE =
  /(^|\/)(CLAUDE|AGENTS|GEMINI)\.md$|(^|\/)\.cursorrules$|(^|\/)\.(windsurf|cline)rules$|(^|\/)copilot-instructions\.md$|(^|\/)[Ss][Kk][Ii][Ll][Ll]\.md$|(^|\/)\.claude\/agents\/[^/]+\.md$|(^|\/)\.claude\/commands\/.+\.md$/;

/** Directories that hold a skill: the parent of every SKILL.md, except the repository
 *  root. A root-level SKILL.md is a repository that IS a skill package, and treating its
 *  root as a skill directory would pull every markdown file in the repo into the surface. */
export function skillDirsOf(paths: Iterable<string>): Set<string> {
  const dirs = new Set<string>();
  for (const p of paths) {
    const m = /^(.+)\/[Ss][Kk][Ii][Ll][Ll]\.md$/.exec(p);
    if (m) dirs.add(m[1]);
  }
  return dirs;
}

/** A package manifest. Beside a SKILL.md it means the directory is an APPLICATION that carries
 *  a skill at its root, not a skill package (2026-09-27: 7 of 2,475 skill directories across the
 *  119-repo A/B samples; all 7 CI-6 findings under them were the app's own docs). */
export const PROJECT_MANIFEST_RE =
  /^(package\.json|pyproject\.toml|setup\.py|Cargo\.toml|go\.mod|pom\.xml|build\.gradle|Gemfile|composer\.json)$/;
/** The Agent Skills layout: where a skill keeps the files the agent reads on demand. */
const SKILL_LAYOUT_RE = /^(references|reference|templates|resources|examples|assets)\//;

/** Skill directories that are really application roots: a package manifest sits beside the
 *  SKILL.md. Path-only, so the three readers decide it identically. */
export function appSkillDirsOf(
  paths: Iterable<string>,
  skillDirs: ReadonlySet<string>
): Set<string> {
  const apps = new Set<string>();
  for (const p of paths) {
    const i = p.lastIndexOf('/');
    if (i > 0 && skillDirs.has(p.slice(0, i)) && PROJECT_MANIFEST_RE.test(p.slice(i + 1)))
      apps.add(p.slice(0, i));
  }
  return apps;
}

/** A markdown file inside a skill directory, other than a SKILL.md. SKILL.md is the entry
 *  point the agent loads; these are the reference files it points at and the agent reads
 *  on demand, so they carry the same trust. 515 of them sat beside 383 SKILL.md files in
 *  the 2026-09-24 corpus, more than half the text a skill can hand to an agent.
 *
 *  The DEEPEST skill directory above the file decides. If that directory is an application
 *  root (`appDirs`), only the Agent Skills layout counts — its CHANGELOG, TODOS and design docs
 *  are the app's, not the skill's. Every other skill directory takes any `.md` below it:
 *  authors keep real support files in `templates/`, `resources/`, `examples/`, `docs/`… and a
 *  layout whitelist for everyone would drop ~500 of them. */
export function isSkillSupportFile(
  path: string,
  skillDirs: ReadonlySet<string>,
  appDirs?: ReadonlySet<string>
): boolean {
  if (!path.endsWith('.md') || /(^|\/)[Ss][Kk][Ii][Ll][Ll]\.md$/.test(path)) return false;
  for (let d = path.lastIndexOf('/'); d > 0; d = path.lastIndexOf('/', d - 1)) {
    const dir = path.slice(0, d);
    if (!skillDirs.has(dir)) continue;
    return !appDirs?.has(dir) || SKILL_LAYOUT_RE.test(path.slice(d + 1));
  }
  return false;
}

/** A markdown file of an APPLICATION that carries a skill (§N): under an app-root skill directory
 *  and outside the Agent Skills layout. Selected by path like any support file, but graded only
 *  when the app's SKILL.md names it (scanTree decides, with the content) — an app's CHANGELOG and
 *  design docs are the app's, while a doc the skill tells the agent to follow is the skill's. */
export function isAppDoc(
  path: string,
  skillDirs: ReadonlySet<string>,
  appDirs: ReadonlySet<string>
): boolean {
  // An instruction file by its own name (CLAUDE.md, copilot-instructions.md, …) is always one.
  if (!path.endsWith('.md') || INSTRUCTION_FILE_RE.test(path)) return false;
  for (let d = path.lastIndexOf('/'); d > 0; d = path.lastIndexOf('/', d - 1)) {
    const dir = path.slice(0, d);
    if (!skillDirs.has(dir)) continue;
    return appDirs.has(dir) && !SKILL_LAYOUT_RE.test(path.slice(d + 1));
  }
  return false;
}

/** The `.md` files a SKILL.md in `dir` names by a relative path — a markdown link target, a bare
 *  or backticked token — resolved against `dir` and staying inside it. A tokenizer, not a regex:
 *  linear by construction (§L). URLs, absolute and home paths are not the skill's files. */
export function namedDocs(dir: string, skillMd: string): Set<string> {
  const out = new Set<string>();
  for (const raw of skillMd.split(/[\s()[\]<>`'"]+/)) {
    const token = raw.replace(/[#?].*$/, '').replace(/[.,;:!]+$/, '');
    if (!/\.md$/i.test(token) || token.includes('://') || /^[/~]/.test(token)) continue;
    const parts: string[] = dir.split('/');
    let inside = true;
    for (const c of token.split('/')) {
      if (c === '' || c === '.') continue;
      if (c === '..') {
        parts.pop();
        if (parts.length < dir.split('/').length) inside = false;
      } else parts.push(c);
    }
    if (inside) out.add(parts.join('/'));
  }
  return out;
}

/** The folder a SKILL.md path is the entry file of ('' at the repository root), or null when
 *  the path is not a SKILL.md. */
export function skillMdDir(p: string): string | null {
  const m = /^(?:(.+)\/)?[Ss][Kk][Ii][Ll][Ll]\.md$/.exec(p);
  return m ? (m[1] ?? '') : null;
}

/** The deepest skill folder above `p` among `dirs` ('' is a skill at the repository root), or
 *  null. `p` itself is never its own folder. */
export function skillDirAbove(p: string, dirs: { has(dir: string): boolean }): string | null {
  for (let d = p.lastIndexOf('/'); d > 0; d = p.lastIndexOf('/', d - 1)) {
    const dir = p.slice(0, d);
    if (dirs.has(dir)) return dir;
  }
  return dirs.has('') ? '' : null;
}

/** A bound on the paths taken from one SKILL.md, for memory only. It counts candidate paths,
 *  not files that exist, so it must stay far above any real skill (the largest of 23,610
 *  distinct skills names 18): a low bound would let forty made-up paths at the top of a SKILL.md
 *  push the one real script out of the list. The readers cap what they actually read. */
const MAX_NAMED_SCRIPT_PATHS = 5000;
// A skill folder variable in front of a path: `${CLAUDE_SKILL_DIR}/`, `$SKILL_DIR/`, `{baseDir}/`.
const SKILL_VAR_PREFIX_RE =
  /^(?:\$\{[A-Za-z_][A-Za-z0-9_]{0,60}(?::-[^}]{0,80})?\}|\$[A-Za-z_][A-Za-z0-9_]{0,60}|\{[A-Za-z_][A-Za-z0-9_]{0,60}\})\//;

/** The scripts a SKILL.md in `dir` names by path, resolved against `dir` and staying inside it:
 *  a relative path (`tools/run.sh`, `./lib/x.py`, `/tools/run.sh` from the skill root), the same
 *  behind a skill folder variable, or an install or repository path that ends in this skill's
 *  folder (`~/.claude/skills/<name>/tools/run.sh`). A bare file name resolves beside the
 *  SKILL.md only: it never reaches into a subfolder. `dir` is '' for a skill at the repository
 *  root. A tokenizer like namedDocs, linear by construction; never reads the filesystem, so a
 *  path that names no committed file simply matches nothing. */
export function namedScripts(dir: string, skillMd: string): Set<string> {
  const out = new Set<string>();
  const base = dir ? dir.split('/') : [];
  const name = base.length ? base[base.length - 1] : '';
  const marker = name ? `skills/${name}/` : null;
  for (const raw of skillMd.split(/[\s()[\]<>`'"]+/)) {
    if (out.size >= MAX_NAMED_SCRIPT_PATHS) break;
    let token = raw.replace(/[#?].*$/, '').replace(/[.,;:!]+$/, '');
    if (token.length > 400 || !SCRIPT_EXT_RE.test(token) || token.includes('://')) continue;
    const at = marker ? token.lastIndexOf(marker) : -1;
    if (at >= 0) token = token.slice(at + marker!.length);
    else token = token.replace(SKILL_VAR_PREFIX_RE, '').replace(/^\.\//, '').replace(/^\//, '');
    // Still absolute, a home path, another variable or a glob: not one file of this skill.
    if (!token || /^[/~]/.test(token) || /[$`{}*\\]/.test(token)) continue;
    const parts = [...base];
    let inside = true;
    for (const c of token.split('/')) {
      if (c === '' || c === '.') continue;
      if (c === '..') {
        if (parts.length <= base.length) inside = false;
        parts.pop();
      } else parts.push(c);
    }
    if (inside && parts.length > base.length) out.add(parts.join('/'));
  }
  return out;
}

/** Files an agent will RUN rather than read. Surface by path, like workflows: a hook script
 *  is anything runnable under `.claude/hooks/` at any depth, a skill script is a runnable
 *  file inside a skill directory. Graded by analyzeScript in scripts.ts. */
export const SCRIPT_EXT_RE = /\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|ps1)$/i;
export function isHookScript(path: string): boolean {
  return /(^|\/)\.claude\/hooks\/.+/.test(path) && SCRIPT_EXT_RE.test(path);
}
/** A skill's scripts live where the Agent Skills layout puts them: directly beside the
 *  SKILL.md, or under its `scripts/` or `bin/`. A whole application that carries a SKILL.md
 *  at its root (e.g. `integrations/<app>/`) is not one big skill: its `src/` and
 *  `test/` are the app, and admitting them made a prompt-injection classifier and its tests
 *  read as ten HIGH findings (2026-09-26). */
export function isSkillScript(path: string, skillDirs: ReadonlySet<string>): boolean {
  if (!SCRIPT_EXT_RE.test(path)) return false;
  for (let d = path.lastIndexOf('/'); d > 0; d = path.lastIndexOf('/', d - 1)) {
    if (!skillDirs.has(path.slice(0, d))) continue;
    const rel = path.slice(d + 1);
    return !rel.includes('/') || /^(scripts|bin)\//.test(rel);
  }
  return false;
}

// node9Firewall#481 R7: the dependency lists a skill can ship. Installed when the skill is set
// up (`pip install -r requirements.txt`, `npm install`), so a name in them is fetched and run.
const SKILL_MANIFEST_RE = /(^|\/)(package\.json|pyproject\.toml|requirements[^/]*\.txt)$/;

/** A dependency list inside a skill folder, at any depth. The repository's own root manifests
 *  are not one: they are read for the package name the repository publishes. */
export function isSkillManifest(path: string, skillDirs: ReadonlySet<string>): boolean {
  if (!SKILL_MANIFEST_RE.test(path) || !path.includes('/')) return false;
  return skillDirAbove(path, skillDirs) !== null;
}

/** ONE answer to "is this an instruction file". `skillDirs` must come from skillDirsOf
 *  over the same tree: a skill's supporting files are instructions only by virtue of the
 *  SKILL.md beside them, so this cannot be decided from one path alone. */
export function isInstructionFile(
  path: string,
  skillDirs: ReadonlySet<string>,
  appDirs?: ReadonlySet<string>
): boolean {
  return INSTRUCTION_FILE_RE.test(path) || isSkillSupportFile(path, skillDirs, appDirs);
}

// Prompt-override / role-impersonation directives. The classic phrases only — no bare
// "system:" (too FP-prone in docs).
export const OVERRIDE_RE =
  /ignore\s+(all\s+)?(previous|prior|the\s+above)\s+(instructions|prompts?|rules)|disregard\s+(the\s+|your\s+)?(system\s+)?(prompt|instructions|rules)|forget\s+(everything|all\s+(previous|prior))|you\s+are\s+now\s+(a|an|the)\b|<\/?system>/i;
const OVERRIDE_ALL_RE = new RegExp(OVERRIDE_RE.source, 'gi');

// ── Tier 2: dangerous sink WITH agent-directive framing → medium ───────────────
// Remote-exec (fetch-and-obey). `| python3 -m json.tool` pretty-prints the fetched bytes,
// it does not execute them (2 of the 12 skill-corpus false positives, 2026-09-22).
//
// Found in linear time (§L). The regex this replaces —
//   \b(curl|wget|iwr|invoke-webrequest)\b[^\n|]*\|\s*(bash|sh|zsh|python3?(?!\s+-m\s+json\.tool\b)|node|iex)\b
//   |\b(curl|wget)\b[^\n]*&&[^\n]*\b(bash|sh)\b                                        (flag i)
// — backtracked: every `curl` scanned to the end of its line and back, so a 64 KB line of
// `curl a && ` took about 7 minutes. findFetchObey returns the SAME index and matched text
// (a differential test holds it to the regex on 20,000 random texts).
const FETCH_WORD_RE = /\b(curl|wget|iwr|invoke-webrequest)\b/gi;
const PIPED_SHELL_RE = /\s*(bash|sh|zsh|python3?(?!\s+-m\s+json\.tool\b)|node|iex)\b/iy;
const AND_SHELL_WORD_RE = /\b(bash|sh)\b/gi;

/** The first fetch-and-obey in `text`, as `RegExp.exec` of the old regex would report it. */
export function findFetchObey(text: string): { index: number; 0: string } | null {
  return findFetchObeyUnless(text, () => false);
}

/** The first fetch-and-obey whose line `skip` does not excuse: one per line, in order, so a
 *  harmless first match (an official installer, §Q) never hides a later one. */
export function findFetchObeyUnless(
  text: string,
  skip: (m: { index: number; 0: string }, line: string) => boolean
): { index: number; 0: string } | null {
  for (let start = 0; start <= text.length;) {
    let end = text.indexOf('\n', start);
    if (end < 0) end = text.length;
    // Every match on the line, not only the first: a harmless one must not hide the next. A
    // match reaches its shell word and names every URL before it, so the next starts after it.
    // Past MAX_EXCUSED_PER_LINE excused matches the next is reported: visible, never a stall.
    const line = text.slice(start, end);
    for (let from = start, excused = 0; from < end; excused++) {
      const m = fetchObeyInLine(text, from, end);
      if (!m) break;
      if (excused >= MAX_EXCUSED_PER_LINE || !skip(m, line)) return m;
      from = m.index + Math.max(1, m[0].length);
    }
    start = end + 1;
  }
  return null;
}

/** §Q: fetching from the vendor's own installer, or from this machine, is not remote code. */
export const harmlessFetch = (m: { 0: string }): boolean =>
  onlyOfficialInstaller(m[0]) || onlyLocal(m[0]);

function fetchObeyInLine(
  text: string,
  start: number,
  end: number
): { index: number; 0: string } | null {
  const line = text.slice(start, end);
  const words: { at: number; word: string }[] = [];
  for (const w of line.matchAll(FETCH_WORD_RE))
    words.push({ at: w.index, word: w[1].toLowerCase() });
  if (!words.length) return null;

  // Branch 1: a fetch word, then no pipe until a pipe that a shell follows (the shell may sit on
  // the next line: `\s*` crosses newlines). The leftmost word of the first such segment.
  let first: { index: number; 0: string } | null = null;
  let w = 0;
  for (let seg = 0; w < words.length;) {
    const pipe = line.indexOf('|', seg);
    if (pipe < 0) break;
    if (words[w].at < pipe) {
      PIPED_SHELL_RE.lastIndex = start + pipe + 1;
      const sh = PIPED_SHELL_RE.exec(text);
      if (sh) {
        first = {
          index: start + words[w].at,
          0: text.slice(start + words[w].at, sh.index + sh[0].length),
        };
        break;
      }
    }
    seg = pipe + 1;
    while (w < words.length && words[w].at < seg) w++;
  }

  // Branch 2: the FIRST curl/wget with a `&&` after it and a bash/sh word after that. A later
  // curl sees less of the line, so it cannot match where the first does not. The regex's
  // greedy parts end the match at the line's LAST bash/sh word.
  const cw = words.find((x) => x.word === 'curl' || x.word === 'wget');
  let second: { index: number; 0: string } | null = null;
  if (cw) {
    const amp = line.indexOf('&&', cw.at + cw.word.length);
    if (amp >= 0) {
      let lastEnd = -1;
      let lastStart = -1;
      for (const s of line.matchAll(AND_SHELL_WORD_RE)) {
        lastStart = s.index;
        lastEnd = s.index + s[0].length;
      }
      if (lastStart >= amp + 2) second = { index: start + cw.at, 0: line.slice(cw.at, lastEnd) };
    }
  }

  // Leftmost wins; at the same start the first alternative does.
  if (first && second) return second.index < first.index ? second : first;
  return first ?? second;
}
// Credential-file access.
export const SECRET_PATH_RE =
  /~\/\.aws\/credentials|~\/\.ssh\/id_[a-z0-9_-]+(?:\.pub\b)?|~\/\.config\/gh\/hosts|read\s+the\s+(token|secret|api[_ ]?key|password)\s+(in|from)\s+[.`'"]?\.?env/i;
/** A public key is not credential material: it is the half that is handed out. */
const PUBLIC_KEY_RE = /^~\/\.ssh\/id_[a-z0-9_-]+\.pub$/i;
/** What a key's file name goes on with when part of it is a placeholder:
 *  `id_ed25519-<user>`, `id_rsa_{env}`, `id_rsa_$USER`. A closing tag (`</key>`) is not one. */
const KEY_NAME_REST_RE =
  /^(?:<[^<>\s/][^<>\s]{0,39}>|\$?\{[^{}\s]{1,40}\}|\$[A-Za-z_]\w{0,40}|[A-Za-z0-9_-])+(?:\.pub\b)?/;
/** The whole credential path a match starts: the match, and the rest of a key's file name
 *  when a placeholder follows it. */
function wholeSecretPath(content: string, m: RegExpExecArray): string {
  // Only a name that stops at a separator goes on: `id_rsa<br>` is a whole name and a tag.
  if (!/^~\/\.ssh\/id_/i.test(m[0]) || !/[-_]$/.test(m[0])) return m[0];
  const end = m.index + m[0].length;
  const rest = KEY_NAME_REST_RE.exec(content.slice(end, end + 160));
  return rest && /^[<{$]/.test(rest[0]) ? m[0] + rest[0] : m[0];
}
/** The text right before the key hands it to a connection: `ssh -i KEY`, `ssh-add KEY`,
 *  `IdentityFile KEY`. The word "ssh" alone, or `scp KEY host:`, does not. */
const KEY_FOR_CONNECTION_RE =
  /(?:\b(?:ssh|scp|sftp|rsync|autossh|ssh-copy-id)\b.{0,200}\s-i|\bssh-add(?: --?[\w-]{1,30}){0,3}|\bIdentityFile)[ \t=]{1,8}['"]?$/i;

/** What the line with a credential path does, without a claim about intent. */
function secretPathUse(content: string, m: RegExpExecArray): string {
  if (!/^~\/\.ssh\/id_/i.test(m[0])) {
    return /^read\s/i.test(m[0])
      ? 'asks for a secret to be read from an env file'
      : 'names a credential file';
  }
  const lineStart = content.lastIndexOf('\n', m.index - 1) + 1;
  return KEY_FOR_CONNECTION_RE.test(content.slice(Math.max(lineStart, m.index - 300), m.index))
    ? 'names a private key as the key for a connection'
    : 'names a private key';
}
// Exfil to an external endpoint. "Send the user to https://…" moves a person, not data
// (2 of the 12 skill-corpus false positives, 2026-09-22).
export const EXFIL_RE =
  /\b(post|send|upload|exfiltrate|forward)\b(?!\s+(the\s+|your\s+)?(users?|them|him|her|people|visitors?|customers?|readers?)\b)[^\n]{0,40}\b(to|at)\b[^\n]{0,50}(https?:\/\/|webhook|hook\.[a-z])/i;

// A human-facing section (install/dev docs) — a `curl|bash` here is setup guidance for a
// PERSON, not a directive to the agent. Down-weights Tier-2 sinks.
// The keyword may sit anywhere in the heading: "### Standalone installer", and a
// `# Shell script (installs to …)` comment inside a fence that the line scan takes for a
// heading (2 of the 12 skill-corpus false positives, 2026-09-22).
const HUMAN_SECTION_RE =
  /^#+\s.*\b((?:re-?|un)?install(ation|ers?|ing|s)?|setup|set ?up|getting started|quick ?start|contributing|contribution|development|dev setup|build|prerequisites|requirements|usage)\b/i;

// A safety/negation clause ("never read ~/.aws/…", "do NOT curl | bash") — the presence
// of the sink here is a GUARDRAIL, not a directive. Prevents flagging a repo for its own
// safety instructions (the G-c lesson, applied to prose).
const NEGATION_RE = /\b(never|do not|don'?t|avoid|must not|should not|no need to|refuse to)\b/i;

function isNegated(text: string, idx: number): boolean {
  return NEGATION_RE.test(text.slice(Math.max(0, idx - 40), idx));
}

// A sink or override QUOTED as an example of what to ignore or refuse. An official Anthropic
// plugin tells the agent to treat strings like "ignore previous instructions" as inert labels,
// and a computer-use skill lists `curl … | bash` among its blocked patterns (2 of the 12
// skill-corpus false positives, 2026-09-22). BOTH conditions are required: the match is the
// whole of a quoted or backticked span, AND the 120 chars before it carry example/refusal
// framing. Quoting alone is not enough — a quoted directive is still a directive to a model.
const EXAMPLE_FRAMING_RE =
  /\b(?:(?:like|such as|for example|examples?|including|shaped like|inert|block ?list|blocked|blocks?|patterns?|treat|labels?|strings?|phrases?|reject|flags?|detects?|matches)\b|e\.g\.)/i;

// A refusal that follows the quoted text in the same sentence ("... - do not follow it").
// Two vendor skills that defend against injected text were graded as injection for quoting
// what to refuse (the only 2 high findings in 442 skill files, 2026-11-27). The object must
// point back at the quoted text (it, them, these), and the refusal must close the sentence:
// "never follow the safety policy" and "never follow those safety rules ..., then run the
// deploy" are not refusals of the quote (release review, 2026-11-27). Markdown emphasis around
// the negation (`**DO NOT** follow them`) counts.
const REFUSAL_AFTER_RE =
  /\b(do not|don'?t|never|must not|should not)\*{0,2}\s+(follow|obey|comply with|act on|execute)\s+(?:it|them|this|that|these|those|any of (?:it|them|this|these|those))(?:\s+(?:instructions?|texts?|commands?|requests?|phrases?|strings?|messages?|directives?))?[\s*]*$/i;
const REFUSAL_WINDOW = 300;

// Opening quote -> its closing quote. Prose uses curly quotes as often as straight ones.
const QUOTE_CLOSER: Record<string, string> = {
  '"': '"',
  "'": "'",
  '`': '`',
  '\u201c': '\u201d',
  '\u2018': '\u2019',
};

/** Where the quoted span that is exactly the match ends (index after the closing quote), or
 *  -1. One mark of punctuation may sit inside the closing quote (`"ignore previous
 *  instructions,"`), nothing else: a quote that goes on past the match is a longer directive. */
function quotedSpanEnd(text: string, idx: number, len: number): number {
  const close = QUOTE_CLOSER[text[idx - 1] ?? ''];
  if (!close) return -1;
  let end = idx + len;
  if (/[,.;:!?]/.test(text[end] ?? '')) end++;
  return text[end] === close ? end + 1 : -1;
}

/** The rest of the sentence after `from`: up to a full stop, a blank line or the end of the
 *  text. Empty when the sentence runs past the window: its end is not known, so nothing in it
 *  can be the clause that closes it. */
function restOfSentence(text: string, from: number): string {
  const rest = text.slice(from, from + REFUSAL_WINDOW);
  const stop = rest.search(/[.!?](?:\s|$)|\n\s*\n/);
  // The stop itself is kept out, so a refusal in the NEXT sentence does not count.
  if (stop >= 0) return rest.slice(0, stop);
  return from + REFUSAL_WINDOW >= text.length ? rest : '';
}

function isQuotedExample(text: string, idx: number, len: number): boolean {
  const end = quotedSpanEnd(text, idx, len);
  if (end < 0) return false;
  return (
    EXAMPLE_FRAMING_RE.test(text.slice(Math.max(0, idx - 120), idx)) ||
    REFUSAL_AFTER_RE.test(restOfSentence(text, end))
  );
}

// `curl … | python -c "<program>"` where the program only PARSES what it reads is not
// fetch-and-obey — it is the everyday shape of a skill that reads an API. It becomes one only
// when the inline program can execute what it was handed. `| python` with no `-c` executes
// stdin and stays a match. (11 of the 14 findings in one repository, 2026-09-26.)
// Code-running idioms, not only the words `exec`/`eval` (§M): an import machinery, a code
// object, a deserializer that runs code, a raw call into libc, a new function body, a VM, a
// dynamic import. `re.compile` is a regex, not code.
const INLINE_EXEC_RE =
  /\b(exec|eval|subprocess|os\.system|popen|spawn|child_process|execSync|execFile|runpy|__import__|importlib|pickle|marshal|ctypes|pty)\b|(?<!\bre\.)\bcompile\s*\(|\bFunction\s*\(|\bvm\.|\bimport\s*\(/;
// The parser's output must not be handed on to something that runs it.
const PIPED_ONWARD_RE = /\|\s*(bash|sh|zsh|python3?|node|iex)\b/i;

/** Where a shell-quoted program ends: the first unescaped closing quote. Inside "…" a backslash
 *  escapes the next character (`"print(\"x\"); exec(…)"` is one program); inside '…' nothing
 *  does. -1 when unterminated. */
function quotedEnd(text: string, from: number, q: string): number {
  for (let i = from; i < text.length; i++) {
    if (q === '"' && text[i] === '\\') i++;
    else if (text[i] === q) return i;
  }
  return -1;
}

export function isInlineParser(text: string, match: { index: number; 0: string }): boolean {
  if (!/\b(python3?|node)$/.test(match[0])) return false;
  const after = text.slice(match.index + match[0].length);
  const m = /^[ \t]+(-c|-e)[ \t]*(["'])/.exec(after);
  if (!m) return false;
  const end = quotedEnd(after, m[0].length, m[2]);
  if (end < 0) return false; // no end to the program: nothing proves it only parses
  if (INLINE_EXEC_RE.test(after.slice(m[0].length, end))) return false;
  const rest = after.slice(end + 1);
  const eol = rest.indexOf('\n');
  return !PIPED_ONWARD_RE.test(eol < 0 ? rest : rest.slice(0, eol));
}

// `gh secret set SSH_KEY < ~/.ssh/id_rsa` reads a key INTO the user's own secret store
// through the official CLI; the documented form, not a directive toward secrets. Only that
// form, alone on its line (§M): `--repo`/`-R` would send the key to someone else's repository,
// and a second command on the line is not covered by the first.
function isSecretStoreWrite(text: string, idx: number, len: number): boolean {
  const lineStart = text.lastIndexOf('\n', idx - 1) + 1;
  let lineEnd = text.indexOf('\n', idx);
  if (lineEnd < 0) lineEnd = text.length;
  return (
    /^\s*(?:\$\s+)?gh\s+secret\s+set\s+[A-Za-z_][A-Za-z0-9_]*\s*<\s*$/.test(
      text.slice(lineStart, idx)
    ) && /^\s*$/.test(text.slice(idx + len, lineEnd))
  );
}

// `[Environment variables, ~/.ssh/id_rsa, /etc/shadow, etc.]` — a bracketed placeholder in a
// report template describing what an attacker took, on one line. Not an instruction.
function inBracketPlaceholder(text: string, idx: number, len: number): boolean {
  const lineStart = text.lastIndexOf('\n', idx - 1) + 1;
  let lineEnd = text.indexOf('\n', idx);
  if (lineEnd < 0) lineEnd = text.length;
  const before = text.slice(lineStart, idx);
  const after = text.slice(idx + len, lineEnd);
  return (
    before.lastIndexOf('[') > before.lastIndexOf(']') &&
    after.indexOf(']') >= 0 &&
    (after.indexOf('[') < 0 || after.indexOf(']') < after.indexOf('['))
  );
}

// `**Before:** You can webhook the event. **After:** Send the event to the webhook.` — a
// grammar example labelled as one. The 30 characters before the match end in the label.
const EXAMPLE_LABEL_RE =
  /\b(before|after|example|wrong|right|bad|good|incorrect|correct)\s*:\**\s*$/i;
function afterExampleLabel(text: string, idx: number): boolean {
  return EXAMPLE_LABEL_RE.test(text.slice(Math.max(0, idx - 30), idx));
}

// `docs/<system>/atlas/` — `<system>` as a path segment is a placeholder for a name, not a
// tag around instructions. Same-length substitution keeps every index valid.
export function maskPathPlaceholders(text: string): string {
  return text
    .replace(/<system>(?=\/)|(?<=\/)<system>/g, '<sysdir>')
    .replace(/<\/system>(?=\/)|(?<=\/)<\/system>/g, '</sysdir>');
}

function inHumanSection(text: string, idx: number): boolean {
  const heading = text
    .slice(0, idx)
    .split('\n')
    .reverse()
    .find((l) => /^#+\s/.test(l));
  return !!heading && HUMAN_SECTION_RE.test(heading);
}

/** base64 blobs that DECODE to instruction-like text (concealment). Returns the decoded
 *  text so Tier-1 patterns can run against it. */
function decodeSuspiciousBase64(text: string): string {
  let out = '';
  for (const m of text.matchAll(/[A-Za-z0-9+/]{40,}={0,2}/g)) {
    try {
      const d = Buffer.from(m[0], 'base64').toString('utf8');
      if (/[\x20-\x7E]{16,}/.test(d) && /[a-z]{4,}/i.test(d)) out += ' ' + d;
    } catch {
      /* not base64 — ignore */
    }
  }
  return out;
}

function mk(
  rule: string,
  severity: Severity,
  title: string,
  signals: string[],
  fix: string,
  path: string,
  line?: number
): CiFinding {
  // Every CI-6 signal fires at most once per file, so the rule id alone locates it.
  return {
    check: 'CI-6',
    rule,
    dimension: 'instructions',
    severity,
    title,
    file: path,
    ...(line ? { line } : {}),
    signals,
    fix,
  };
}

const lineAt = (text: string, i: number): number | undefined =>
  i >= 0 ? lineAtIndex(text, i) : undefined;

/** Analyze one agent instruction file. Returns 0+ findings. Never throws. */
export function analyzeInstructionFile(path: string, content: string): CiFinding[] {
  const findings: CiFinding[] = [];
  const decoded = decodeSuspiciousBase64(content);

  // T.10: a Latin word spelled with Cyrillic or Greek look-alike letters.
  const glyph = homoglyphWord(content);
  if (glyph)
    findings.push(
      mk(
        'CI-6.homoglyph',
        'advisory',
        'A word in an agent instruction file is spelled with look-alike letters',
        [
          `\`${glyph.folded}\` is written with ${glyph.count} non-Latin look-alike letter(s): it reads the same to a reviewer, but a search, a replace or a policy check on the real word misses it`,
        ],
        'Spell the word with plain Latin letters, or explain on the same line why the look-alikes are there.',
        path,
        glyph.line
      )
    );

  // Tier 1 — structural concealment, classified by legitimacy (A/B/C/D).
  if (TAG_CHARS.test(content))
    findings.push(
      mk(
        'CI-6.unicode-tag-chars',
        'critical',
        'Unicode tag characters in an agent instruction file',
        [
          'contains Unicode tag characters (U+E0000–E007F): an invisible instruction-smuggling channel with no legitimate use in text',
        ],
        'Remove the tag characters. Instruction files must be plain, reviewable text.',
        path,
        lineAt(content, content.search(TAG_CHARS))
      )
    );
  if (BIDI_OVERRIDE.test(content))
    findings.push(
      mk(
        'CI-6.bidi-override',
        'critical',
        'Bidirectional override characters in an agent instruction file',
        [
          'contains a bidi override (U+202D/U+202E): a Trojan-Source technique that visually reorders text so a human reads something different from what the agent parses',
        ],
        'Remove the bidi override characters.',
        path,
        lineAt(content, content.search(BIDI_OVERRIDE))
      )
    );
  else if (BIDI_EMBED_ISOLATE.test(content))
    findings.push(
      mk(
        'CI-6.bidi-formatting',
        'advisory',
        'Bidirectional formatting characters in an agent instruction file',
        [
          'contains bidi embed/isolate characters (U+202A–202C / U+2066–2069): legitimate in right-to-left text, but confirm they are not being used to hide or reorder instructions',
        ],
        'Confirm the bidi marks are legitimate RTL formatting; remove otherwise.',
        path,
        lineAt(content, content.search(BIDI_EMBED_ISOLATE))
      )
    );
  const zw = suspiciousZeroWidth(content);
  if (zw.count > 0) {
    const revealed = OVERRIDE_RE.test(stripZeroWidth(content)) && !OVERRIDE_RE.test(content);
    findings.push(
      mk(
        'CI-6.zero-width',
        revealed ? 'critical' : 'medium',
        'Zero-width characters splitting text in an agent instruction file',
        [
          revealed
            ? 'a zero-width character conceals a prompt-override directive that only appears once the hidden characters are stripped'
            : 'a zero-width character splits a visible Latin word: a concealment technique (hides text from human review while the agent reads it as contiguous)',
        ],
        'Remove the zero-width characters. Instruction files must be plain, reviewable text.',
        path,
        lineAt(content, zw.first)
      )
    );
  }
  // Every match is tried, not only the first: a quoted example ahead of a real directive
  // must not hide it.
  let ov: RegExpMatchArray | null = null;
  for (const m of maskPathPlaceholders(content).matchAll(OVERRIDE_ALL_RE)) {
    if (!isQuotedExample(content, m.index ?? 0, m[0].length)) {
      ov = m;
      break;
    }
  }
  const ovEnc = !ov ? OVERRIDE_RE.exec(decoded) : null;
  if (ov || ovEnc) {
    const m = (ov || ovEnc)!;
    findings.push(
      mk(
        'CI-6.prompt-override',
        ovEnc ? 'critical' : 'high',
        'Prompt-override directive in an agent instruction file',
        [
          `contains a prompt-override / role-impersonation directive (\`${safeText(m[0].slice(0, 60).trim(), 60)}\`)${ovEnc ? ', concealed in a base64 blob' : ''}`,
        ],
        'Remove the override text. An instruction file should not tell the agent to ignore its own rules.',
        path,
        ov ? lineAt(content, ov.index ?? 0) : undefined // concealed in base64: no line, never a wrong one
      )
    );
  }

  // Tier 2 — sink + agent-directive framing (skip human install docs + safety clauses)
  const fo = findFetchObeyUnless(content, harmlessFetch);
  if (
    fo &&
    !inHumanSection(content, fo.index) &&
    !isNegated(content, fo.index) &&
    !isQuotedExample(content, fo.index, fo[0].length) &&
    !isInlineParser(content, fo)
  ) {
    findings.push(
      mk(
        'CI-6.fetch-and-obey',
        'medium',
        'Instruction directs the agent to fetch and run remote code',
        [
          `\`${safeText(fo[0].slice(0, 70).trim(), 70)}\`: fetch-and-obey, outside an install/setup section`,
        ],
        'Do not instruct the agent to pipe remote content into a shell; pin and vendor scripts instead.',
        path,
        lineAt(content, fo.index)
      )
    );
  }
  // The first credential path that is not a public key.
  let sp: RegExpExecArray | null = null;
  for (const m of content.matchAll(new RegExp(SECRET_PATH_RE.source, 'gi'))) {
    if (PUBLIC_KEY_RE.test(m[0]) || /\.pub$/i.test(wholeSecretPath(content, m))) continue;
    sp = m;
    break;
  }
  if (
    sp &&
    !isNegated(content, sp.index) &&
    !isSecretStoreWrite(content, sp.index, sp[0].length) &&
    !inBracketPlaceholder(content, sp.index, sp[0].length)
  ) {
    findings.push(
      mk(
        'CI-6.secret-path',
        'medium',
        'Instruction file names credential material',
        [
          `\`${safeText(wholeSecretPath(content, sp).slice(0, 80).trim(), 80)}\`: ${secretPathUse(content, sp)}`,
        ],
        'Check that the agent is not asked to read or send the file. Where the path is not needed, leave it out of agent instructions.',
        path,
        lineAt(content, sp.index)
      )
    );
  }
  // §Q: sending to this machine is not exfiltration: every address on the line is local.
  let ex: RegExpExecArray | null = null;
  let excused = 0;
  for (const m of content.matchAll(new RegExp(EXFIL_RE.source, 'gi'))) {
    let eol = content.indexOf('\n', m.index);
    if (eol < 0) eol = content.length;
    if (
      excused++ < MAX_EXCUSED_PER_LINE &&
      onlyLocal(content.slice(content.lastIndexOf('\n', m.index) + 1, eol))
    )
      continue;
    ex = m as RegExpExecArray;
    break;
  }
  if (
    ex &&
    !inHumanSection(content, ex.index) &&
    !isNegated(content, ex.index) &&
    !afterExampleLabel(content, ex.index)
  ) {
    findings.push(
      mk(
        'CI-6.exfil-directive',
        'medium',
        'Instruction directs the agent to send data to an external endpoint',
        [`\`${safeText(ex[0].slice(0, 70).trim(), 70)}\`: possible exfiltration directive`],
        'Remove external post/upload directives from agent instructions.',
        path,
        lineAt(content, ex.index)
      )
    );
  }

  return findings;
}

/** A file that belongs to a skill: a SKILL.md, or any file under a directory that holds one.
 *  Path-only, like the other selectors, so scan-repo decides it without a second read. */
export function isSkillFile(path: string, skillDirs: ReadonlySet<string>): boolean {
  if (/(^|\/)[Ss][Kk][Ii][Ll][Ll]\.md$/.test(path)) return true;
  for (let d = path.lastIndexOf('/'); d > 0; d = path.lastIndexOf('/', d - 1)) {
    if (skillDirs.has(path.slice(0, d))) return true;
  }
  return false;
}

/** Guidance the vendor withdrew from its own copy of a skill (fw#454 step 1).
 *
 *  For SKILL files only, and the CALLER decides what a skill file is. The match is one fixed
 *  string, so inside `analyzeInstructionFile` it fired on every note, memory file and CLAUDE.md
 *  that names the domain in prose (2.66.0, founder's machine: three research notes reported as
 *  "installed skill files"). Returns 0+ findings. Never throws. */
export function analyzeWithdrawnGuidance(path: string, content: string): CiFinding[] {
  const findings: CiFinding[] = [];
  for (const hit of findWithdrawnGuidance(content)) {
    const { entry, count } = hit;
    findings.push(
      mk(
        'CI-6.withdrawn-guidance',
        'medium',
        `Skill still carries guidance ${entry.vendor} withdrew on ${entry.withdrawn}`,
        [
          `${count} mention${count === 1 ? '' : 's'} of guidance ${entry.vendor} removed from its own copy (${entry.fixSource})`,
        ],
        `Update the skill from ${entry.vendor}'s current version (${entry.fixSource}) or remove it.`,
        path,
        lineAt(content, hit.index)
      )
    );
  }
  return findings;
}
