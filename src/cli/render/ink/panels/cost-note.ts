// The CLI prices from tokens x list price and knows nothing about plans —
// on purpose: a plan is a fact about a PERSON, and only the cloud knows who
// is behind a key. For a machine that never connected this is the only
// report there is, so the panel must say what its number is and where the
// exact one lives. A connected machine is pointed at the dashboard instead
// of being told to connect.
//
// Two explicit lines rather than one wrapped sentence: the half-width panel
// is ~40 columns and a wrap would split "dashboard → Report" mid-phrase.
import { isKeyedForPolicy } from '../../../../config/keyed-guard.js';
import { formatTokens } from '../../../../tui/dashboard/format.js';

export const COST_LABEL = 'COST · based on API value';

export function costNoteLines(keyed: boolean): [string, string] {
  return keyed
    ? ['Your plan and exact spend:', 'dashboard → Report']
    : ['To see your plan or exact spend, connect:', 'node9 login (for free)'];
}

/** Live (non-test) callers that have no explicit flag ask the config. */
export function costNoteLinesForThisMachine(): [string, string] {
  return costNoteLines(isKeyedForPolicy());
}

/** What a cost cell shows when usage exists and no table prices it. */
export const NOT_PRICED = 'not priced';

/** The two lines under the cost rows for tokens no table prices; null when
 *  every row was priced. One model is named, several are counted. Two short
 *  lines, like the note above: the half-width panel is ~40 columns. */
export function unpricedLines(
  unpriced: Record<string, number> | undefined
): [string, string] | null {
  const models = Object.entries(unpriced ?? {}).filter(([, n]) => n > 0);
  if (models.length === 0) return null;
  const tokens = formatTokens(models.reduce((s, [, n]) => s + n, 0));
  const who = models.length === 1 ? models[0][0] : `${models.length} models`;
  return [`Not priced: ${who}`, `${tokens} tokens are not in the total`];
}
