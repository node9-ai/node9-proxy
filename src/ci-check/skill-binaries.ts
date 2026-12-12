// src/ci-check/skill-binaries.ts
// Compiled code shipped inside a skill (node9Firewall#481): bytecode, a native library, an
// executable, a WebAssembly or JVM module. A reviewer reads the skill's Markdown and scripts;
// this is code in the same folder that cannot be read, and that the scripts can load.
//
// Found from the path listing alone: nothing is opened. Listed, never counted, like the rest of
// a skill's content: most of it is a build left in by mistake (`__pycache__`).
//
// Counted before it was written (2026-12-12), over 39,345 skill folders in 1,517 repositories:
// `.pyc` 8 files in 3 repositories, `.wasm` 4 in 1. Archives (`.zip` 39, `.gz` 12) and data
// files are left out: a packaged copy of the skill and compressed data are not code by
// themselves, and a pattern cannot tell what an archive holds without opening it.

import type { CiFinding } from './types';
import { skillDirAbove } from './instructions';
import { safeText } from './suppress';

const COMPILED_RE = /\.(pyc|pyo|so|dylib|dll|exe|wasm|class|jar|node)$/i;
/** How many skills get a finding in one scan, and how many files one finding names. */
const MAX_SKILLS = 50;
const MAX_NAMED = 3;

/** One listed finding per skill that ships compiled code, from the tree's path listing.
 *  `skillDirs` is skillDirsOf over the same listing. Never throws. */
export function compiledCodeInSkills(
  paths: Iterable<string>,
  skillDirs: { has(dir: string): boolean },
  /** Paths no reader walks (a dependency tree inside the skill): not the skill's own files. */
  skip: (p: string) => boolean = () => false
): CiFinding[] {
  const bySkill = new Map<string, string[]>();
  const notListed = new Set<string>();
  for (const p of paths) {
    if (!COMPILED_RE.test(p) || skip(p)) continue;
    const dir = skillDirAbove(p, skillDirs);
    if (dir === null) continue;
    const list = bySkill.get(dir);
    if (list) list.push(p);
    else if (bySkill.size < MAX_SKILLS) bySkill.set(dir, [p]);
    else if (notListed.size < MAX_SKILLS * 20) notListed.add(dir);
  }
  const findings: CiFinding[] = [];
  for (const [dir, files] of bySkill) {
    files.sort();
    const names = files
      .slice(0, MAX_NAMED)
      .map((f) => `\`${safeText(f.slice(dir ? dir.length + 1 : 0), 120)}\``)
      .join(', ');
    const more = files.length > MAX_NAMED ? ` and ${files.length - MAX_NAMED} more` : '';
    findings.push({
      check: 'CI-6',
      rule: 'CI-6.skill-compiled-code',
      locator: dir,
      dimension: 'instructions',
      severity: 'advisory',
      title: 'A skill ships compiled code that cannot be read in review',
      file: dir ? `${dir}/SKILL.md` : 'SKILL.md',
      signals: [
        `${files.length} compiled file${files.length === 1 ? '' : 's'} in the skill folder: ${names}${more}`,
        "the skill's scripts can load it, and this scan cannot read it: what it does is not graded",
      ],
      fix: 'Remove build output from the skill (`__pycache__`, compiled libraries), or ship the source and build it at install time.',
    });
  }
  // Past the limit the rest are counted, never dropped in silence.
  if (notListed.size && findings.length)
    findings[findings.length - 1].signals.push(
      `${notListed.size}${notListed.size >= MAX_SKILLS * 20 ? ' or more' : ''} more skills in this repository ship compiled code and are not listed`
    );
  return findings;
}
