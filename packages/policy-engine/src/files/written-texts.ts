import { patchOf, patchSections } from './patch';

export interface WrittenTexts {
  whole: string[];
  edits: string[];
  /** The call changes the file but its new content cannot be read from the
   *  call: a patch that deletes it, or moves it away or onto it. */
  unseen?: boolean;
}

// The strings a file tool is about to put on disk, by the argument names the
// tools use: a whole file (Write, create) or the new text of an edit (Edit,
// MultiEdit, str_replace). Shared by the hook-file and agent-file checks.
// A patch (apply_patch) names several files: `path` selects the one an access
// is about, so each file is judged by what is written to it.
export function writtenTexts(args: unknown, path?: string): WrittenTexts {
  const whole: string[] = [];
  const edits: string[] = [];
  if (!args || typeof args !== 'object') return { whole, edits };
  const patch = patchOf(args);
  if (patch !== null) {
    let unseen = false;
    for (const s of patchSections(patch)) {
      if (path !== undefined && s.path !== path && s.moveTo !== path) continue;
      if (s.kind === 'add') whole.push(s.whole ?? '');
      else if (s.kind === 'delete' || s.moveTo !== undefined) unseen = true;
      // The added lines only: context lines are already in the file.
      else edits.push(...s.added);
    }
    return unseen ? { whole, edits, unseen } : { whole, edits };
  }
  const a = args as Record<string, unknown>;
  for (const k of ['content', 'contents', 'file_text']) {
    if (typeof a[k] === 'string') whole.push(a[k] as string);
  }
  for (const k of ['new_string', 'new_str']) {
    if (typeof a[k] === 'string') edits.push(a[k] as string);
  }
  if (Array.isArray(a.edits)) {
    for (const e of a.edits) {
      if (
        e &&
        typeof e === 'object' &&
        typeof (e as Record<string, unknown>).new_string === 'string'
      )
        edits.push((e as Record<string, unknown>).new_string as string);
    }
  }
  return { whole, edits };
}

/** The hunks a patch applies to `path` in place, each as old and new text;
 *  null when the call is not a patch. */
export function patchEditPairs(
  args: unknown,
  path: string
): Array<{ from: string; to: string }> | null {
  const patch = patchOf(args);
  if (patch === null) return null;
  return patchSections(patch)
    .filter((s) => s.kind === 'update' && s.path === path && s.moveTo === undefined)
    .flatMap((s) => s.pairs);
}
