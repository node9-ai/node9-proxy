// packages/policy-engine/src/files/patch.ts
// The apply_patch format (Codex, VS Code's Copilot agent), read per file:
//
//   *** Begin Patch
//   *** Add File: path        every following `+line` is the new file
//   *** Update File: path     hunks: `@@ ...`, then ` context`, `-old`, `+new`
//   *** Move to: other        (optional, right after Update File) a rename
//   *** Delete File: path
//   *** End Patch
//
// A hunk is read the way an Edit is: the old text is its context and `-`
// lines, the new text its context and `+` lines.

export interface PatchSection {
  path: string;
  kind: 'add' | 'update' | 'delete';
  /** The new path of an Update File that moves the file. */
  moveTo?: string;
  /** An Add File's whole new content. */
  whole?: string;
  /** An Update File's hunks, each as the text it replaces and its new text. */
  pairs: Array<{ from: string; to: string }>;
  /** An Update File's added lines, per hunk: what it writes that was not there. */
  added: string[];
}

// The rest of the line is taken whole and trimmed in code: a lazy group
// before `\s*$` is polynomial on a long run of spaces (CodeQL
// js/polynomial-redos).
const HEADER = /^\*\*\* (Add File|Update File|Delete File|Move to): (.*)$/;

/** Is this text a patch in the apply_patch format? */
export function isPatchText(text: unknown): text is string {
  return typeof text === 'string' && text.trimStart().startsWith('*** Begin Patch');
}

/** The files a patch names, with what it writes to each, in order. */
export function patchSections(patch: string): PatchSection[] {
  const out: PatchSection[] = [];
  let section: PatchSection | null = null;
  let added: string[] = [];
  let from: string[] = [];
  let to: string[] = [];
  let plus: string[] = [];
  let inHunk = false;

  const closeHunk = (): void => {
    if (section && inHunk && (from.length > 0 || to.length > 0)) {
      section.pairs.push({ from: from.join('\n'), to: to.join('\n') });
      section.added.push(plus.join('\n'));
    }
    from = [];
    to = [];
    plus = [];
    inHunk = false;
  };
  const closeSection = (): void => {
    closeHunk();
    if (section?.kind === 'add') section.whole = added.join('\n');
    added = [];
    section = null;
  };

  for (const line of patch.split(/\r?\n/)) {
    const header = HEADER.exec(line);
    if (header) {
      const p = header[2].trimEnd();
      if (header[1] === 'Move to') {
        if (section?.kind === 'update' && p) section.moveTo = p;
        continue;
      }
      closeSection();
      if (!p) continue;
      const kind =
        header[1] === 'Add File' ? 'add' : header[1] === 'Update File' ? 'update' : 'delete';
      section = { path: p, kind, pairs: [], added: [] };
      out.push(section);
      continue;
    }
    if (line.startsWith('*** ')) {
      // `*** End Patch`, `*** End of File`, or a marker this reader does not
      // know: it ends the hunk; only End Patch ends the file.
      if (line.startsWith('*** End Patch')) closeSection();
      else closeHunk();
      continue;
    }
    // TypeScript narrows `section` to null inside the closures above.
    const s = section as PatchSection | null;
    if (!s) continue;
    if (s.kind === 'add') {
      if (line.startsWith('+')) added.push(line.slice(1));
      continue;
    }
    if (s.kind !== 'update') continue;
    if (line.startsWith('@@')) {
      closeHunk();
      inHunk = true;
      continue;
    }
    // A hunk may start without an `@@` line.
    inHunk = true;
    if (line.startsWith('-')) from.push(line.slice(1));
    else if (line.startsWith('+')) {
      to.push(line.slice(1));
      plus.push(line.slice(1));
    } else {
      // Context, or an empty line the patch left unprefixed.
      const text = line.startsWith(' ') ? line.slice(1) : line;
      from.push(text);
      to.push(text);
    }
  }
  closeSection();
  return out;
}

/** The patch text a call carries in `input`; null when it carries none. The
 *  hook gives Codex's `command` spelling that name (canonicalToolInput). */
export function patchOf(args: unknown): string | null {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return null;
  const input = (args as Record<string, unknown>).input;
  return isPatchText(input) ? input : null;
}
