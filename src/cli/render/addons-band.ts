// src/cli/render/addons-band.ts
// The "Installed add-ons" band of `node9 scan`.
//
// The scan replays history: it says what node9 would have caught. It said
// nothing about the skills, plugins and MCP servers installed now, and that
// silence read as "checked, clean". The band gives three facts in counts:
// what is installed, what the add-on checks found, what nobody checked. The
// list itself (which server, which package, which advisory) is `node9
// posture`, read from the same function (addons/standing-report.ts), so the
// two reports cannot disagree.
//
// Pure: `addonsBand` reads its argument and nothing else.

import chalk from 'chalk';
import type { AddonStanding } from '../../addons/standing-report';
import type { HistoryPackages, NotCheckedReason } from '../commands/scan-packages';

const MALICIOUS_RULE = 'mcp.package-malicious';
const LABEL = 'Installed add-ons';
const LABEL_COLUMN = 22;
const WIDTH = 78;

export interface AddonsBand {
  /** `3 MCP servers, 19 skills, 2 plugins`: only the kinds there are. */
  counts: string;
  /** Add-ons with findings, the ones on the malicious-package list first. */
  findings: string;
  tone: 'bad' | 'warn' | 'ok';
  /** What no check covered, one phrase each. */
  notChecked: string[];
  /** Whether `node9 posture` has a list to show for this band. */
  pointer: boolean;
}

const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

/** The band's content, or null on a machine with no add-on at all. */
export function addonsBand(s: AddonStanding): AddonsBand | null {
  const { mcp, skills, plugins } = s.counts;
  if (mcp + skills + plugins === 0) return null;
  const counts = [
    mcp > 0 ? plural(mcp, 'MCP server') : '',
    skills > 0 ? plural(skills, 'skill') : '',
    plugins > 0 ? plural(plugins, 'plugin') : '',
  ]
    .filter(Boolean)
    .join(', ');

  // Add-ons, not findings: a server with two findings is one server.
  const key = (f: { kind: string; name: string }) => `${f.kind}\0${f.name}`;
  const listed = new Set(s.findings.filter((f) => f.rule === MALICIOUS_RULE).map(key));
  const others = new Set(s.findings.map(key).filter((k) => !listed.has(k)));
  const parts: string[] = [];
  if (listed.size > 0) parts.push(`${listed.size} on the malicious-package list`);
  if (others.size > 0)
    parts.push(`${others.size} with ${listed.size > 0 ? 'other findings' : 'findings'}`);
  // Read from the skill's text, and not in posture's list: named in --json.
  const text = s.skillText.length;
  const pointer = parts.length > 0 || s.notChecked.packageList.length > 0;
  if (text > 0)
    parts.push(
      `the text of ${plural(text, 'skill')} ${text === 1 ? 'needs' : 'need'} a look (named in node9 scan --json)`
    );

  const n = s.notChecked;
  const notChecked: string[] = [];
  if (n.packageList.length > 0)
    notChecked.push(
      `the package of ${plural(n.packageList.length, 'MCP server')} (no current malicious-package list on this machine)`
    );
  if (n.remote > 0) notChecked.push(`${plural(n.remote, 'MCP server')} reached by URL`);
  if (n.definitions > 0)
    notChecked.push(`the tool definitions of ${plural(n.definitions, 'MCP server')}`);
  if (n.skillHosts > 0)
    notChecked.push(
      `the domains ${plural(n.skillHosts, 'skill')} ${n.skillHosts === 1 ? 'names' : 'name'}`
    );
  // No check reads the code a plugin brings (its hooks and commands; its
  // skills are read as skills), or what a skill's bundled scripts do.
  if (plugins > 0) notChecked.push('plugin code');
  if (skills > 0) notChecked.push('skill scripts');

  return {
    counts,
    findings: parts.length > 0 ? parts.join(', ') : 'no findings in what was checked',
    tone: listed.size > 0 ? 'bad' : others.size > 0 || text > 0 ? 'warn' : 'ok',
    notChecked,
    pointer,
  };
}

/** Break at spaces so no line passes `width`. */
function wrap(text: string, width: number): string[] {
  const out: string[] = [];
  let line = '';
  for (const word of text.split(' ')) {
    if (line && line.length + 1 + word.length > width) {
      out.push(line);
      line = word;
    } else line = line ? `${line} ${word}` : word;
  }
  if (line) out.push(line);
  return out;
}

/** The band as printed lines: the label on the first, the rest under its text
 *  column. Empty on a machine with no add-on. */
export function addonsBandLines(s: AddonStanding, opts: { color?: boolean } = {}): string[] {
  const band = addonsBand(s);
  if (!band) return [];
  const color = opts.color !== false;
  const paint = (text: string, how: (t: string) => string): string => (color ? how(text) : text);
  const pad = ' '.repeat(LABEL_COLUMN);
  const room = WIDTH - LABEL_COLUMN;
  const tone = band.tone === 'bad' ? chalk.red : band.tone === 'warn' ? chalk.yellow : chalk.dim;
  const lines: string[] = [];
  wrap(band.counts, room).forEach((l, i) =>
    lines.push((i === 0 ? paint(LABEL.padEnd(LABEL_COLUMN), chalk.dim) : pad) + l)
  );
  for (const l of wrap(band.findings, room)) lines.push(pad + paint(l, tone));
  if (band.notChecked.length > 0)
    for (const l of wrap(`not checked: ${band.notChecked.join(', ')}`, room))
      lines.push(pad + paint(l, chalk.dim));
  if (band.pointer)
    lines.push(
      pad +
        paint('run ', chalk.dim) +
        paint('node9 posture', chalk.cyan) +
        paint(' for the list', chalk.dim)
    );
  return lines;
}

const REASON: Record<NotCheckedReason, string> = {
  'lookup-off': 'the online lookup is switched off',
  'private-registry': 'a private registry is in use, so the names are not sent',
  'over-cap': 'too many packages for one lookup',
  'not-stored': 'named in a file write or beside a credential, which the scan does not store',
  'no-answer': 'the online lookup did not answer',
};

/**
 * The installs in history nobody could check against the malicious-package
 * list: a line above the band, in the same two columns. Empty when every
 * install was checked. The fix is the local list: with it the scan needs no
 * lookup, and the next run reads the history again against it.
 */
export function historyPackagesLines(p: HistoryPackages, opts: { color?: boolean } = {}): string[] {
  if (p.notChecked === 0) return [];
  const color = opts.color !== false;
  const paint = (text: string, how: (t: string) => string): string => (color ? how(text) : text);
  const pad = ' '.repeat(LABEL_COLUMN);
  const text =
    `${p.notChecked} in history not checked against the malicious-package list` +
    (p.reason ? ` (${REASON[p.reason]})` : '');
  const lines = wrap(text, WIDTH - LABEL_COLUMN).map(
    (l, i) =>
      (i === 0 ? paint('Package installs'.padEnd(LABEL_COLUMN), chalk.dim) : pad) +
      paint(l, chalk.yellow)
  );
  lines.push(
    pad +
      paint('run ', chalk.dim) +
      paint('node9 package-index sync', chalk.cyan) +
      paint(' to check them', chalk.dim)
  );
  return lines;
}

/** The same fact as one note, for the end of the first screen: it is about
 *  what the scan could not do, not about what the agent did. */
export function historyPackagesNote(p: HistoryPackages, bin = 'node9'): string[] {
  if (p.notChecked === 0) return [];
  const n = p.notChecked;
  return wrap(
    `Note: ${n} package install${n === 1 ? '' : 's'} in history ${n === 1 ? 'was' : 'were'} not checked ` +
      `for malware${p.reason ? ` (${REASON[p.reason]})` : ''}. To check: ${bin} package-index sync`,
    WIDTH
  );
}
