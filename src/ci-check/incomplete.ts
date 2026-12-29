// src/ci-check/incomplete.ts
// Why a scan is incomplete, in the words of the notes that made it so.
//
// A reader or a check that did not look at everything leaves a note carrying INCOMPLETE. The
// report states each such note as it is; only the ADVICE is looked up here, and a note no rule
// knows is quoted without any. So a new kind of note can never be reported as another one.

/** The marker of a note that makes a scan incomplete. comment.js looks for the same words. */
export const INCOMPLETE = 'may be INCOMPLETE';

export const RATE_LIMIT_NOTE =
  'GitHub rate limit hit: results may be INCOMPLETE (a missing file could be unread, not absent). Set GITHUB_TOKEN or run `gh auth login`.';
export const NETWORK_NOTE =
  'A network error/timeout occurred: results may be INCOMPLETE (some files were not fetched).';

/** Whether this note says something was not read or not checked. */
export const isIncompleteNote = (note: string): boolean => /may be INCOMPLETE/i.test(note);

export interface IncompleteCause {
  /** What was not read, and why. May hold file names of the scanned repository. */
  text: string;
  /** What to do about it. Asks for a re-run only where one can change the answer. */
  advice?: string;
  /** The GitHub API was the limit: a scan of a checked-out copy does not meet it. */
  remote?: boolean;
}

interface Rule extends Omit<IncompleteCause, 'text'> {
  /** A string matches the whole note, so no file name in another note can pass for it. */
  match: string | RegExp;
  /** Replaces the note's own words. */
  text?: string;
}

const CLONE = 'Clone the repository and scan the folder: that does not use the GitHub API.';
const RETRY = 'A re-run may read what is missing.';

const RULES: Rule[] = [
  {
    match: RATE_LIMIT_NOTE,
    text: 'GitHub rate limit hit, so some files were not read',
    advice: 'Set GITHUB_TOKEN (or run gh auth login) and re-run.',
    remote: true,
  },
  {
    match: NETWORK_NOTE,
    text: 'a network error or timeout left some files unread',
    advice: 'Check the connection and re-run.',
    remote: true,
  },
  { match: /^\d+ file\(s\) could not be fetched from GitHub \(/, advice: RETRY, remote: true },
  { match: /^fetch degraded \(/, advice: RETRY, remote: true },
  {
    match: /^the repository tree could not be listed;/,
    advice: 'Check the repository name and your access to it, then re-run.',
    remote: true,
  },
  { match: /^the scan stopped at its GitHub budget \(/, advice: CLONE, remote: true },
  { match: /^\d+ file\(s\) missing from the repository archive /, advice: CLONE, remote: true },
  { match: /^repo tree is large: /, advice: CLONE, remote: true },
  { match: /^repo tree is large\/truncated: /, advice: CLONE, remote: true },
  // One note per file: files of one kind share a line. No advice, a re-run reads the same bytes.
  { match: / is larger than \d+ MiB: not read; results may be INCOMPLETE/ },
  {
    match: / could not be read \((?:EACCES|EPERM)\): results may be INCOMPLETE/,
    advice: 'Make it readable for this user and re-run.',
  },
  {
    match: / could not be read \(object missing from this clone\): results may be INCOMPLETE/,
    advice: 'Fetch the missing objects (a partial clone leaves them out) and re-run.',
  },
  { match: / could not be read \([^()]*\): results may be INCOMPLETE/, advice: RETRY },
  { match: /^checker degraded on / },
];

const matches = (r: Rule, note: string): boolean =>
  typeof r.match === 'string' ? r.match === note : r.match.test(note);

/** The note without the words every one of them ends with. A long one loses its middle: a note
 *  starts with a file's path and ends with the reason, and a long path must not hide it. */
function bare(note: string): string {
  const t = note.replace(/(?:[:;.]{1,2} results may be INCOMPLETE)*\.?$/, '');
  return t.length > 300 ? `${t.slice(0, 150)}…${t.slice(-150)}` : t;
}

/** Every distinct cause among a scan's notes, in the order they were met. Several notes of one
 *  kind (a note per oversized file) become one cause, so they cannot push another out of view. */
export function incompleteCauses(notes: readonly string[]): IncompleteCause[] {
  const groups = new Map<Rule | string, { note: string; more: number }>();
  for (const note of new Set(notes.filter(isIncompleteNote))) {
    const key = RULES.find((r) => matches(r, note)) ?? note;
    const seen = groups.get(key);
    if (seen) seen.more++;
    else groups.set(key, { note, more: 0 });
  }
  return [...groups].map(([key, { note, more }]) => {
    const rule = typeof key === 'string' ? undefined : key;
    return {
      text: (rule?.text ?? bare(note)) + (more ? `, and ${more} more` : ''),
      ...(rule?.advice ? { advice: rule.advice } : {}),
      ...(rule?.remote ? { remote: true } : {}),
    };
  });
}
