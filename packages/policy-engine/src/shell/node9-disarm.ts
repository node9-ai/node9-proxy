// packages/policy-engine/src/shell/node9-disarm.ts
// The agent switching node9 off from the shell (commands.node9-disarm, the
// node9Firewall#445 follow-up). The regex rule `review-node9-disarm` covers
// node9's weakening subcommands (pause, trust, shield disable); this walk
// covers what stops node9 altogether, read from the parsed command so
// wrappers, functions and `sh -c` payloads count:
//   - `node9 daemon stop|uninstall`, `node9 uninstall`
//   - kill / taskkill of the daemon's pid (the host passes it from
//     ~/.node9/daemon.pid), or of a pid read from that file
//   - pkill / killall / taskkill by a name or pattern AIMED at the daemon.
//     A general kill of every node process (`pkill node`, `killall node`) is
//     not one: it is how stray dev servers are cleared, the daemon comes back
//     on the next tool call, and commands.system-processes judges it like any
//     other process kill (node9Firewall#482).
//   - systemctl / launchctl stopping the node9 service
//   - node9's package removed or replaced through a package manager, and the
//     Node it runs on removed (shell/node9-removal.ts, node9Firewall#568)
// Writes to ~/.node9 and to the installed files are the file gate's half
// (files/protected-access.ts).

import { normalizeFilePath } from '../files/paths';
import {
  literalShellPayload,
  commandSlotPayload,
  readStdinScripts,
  unwrapCommandHead,
  walkCommandScope,
} from './index';
import { argumentWords, callArguments } from './stdin-script';
import {
  cmdPayload,
  directoryAfter,
  node9ArgsStart,
  removesNode9,
  setsGlobalByEnv,
  toolName,
  type Node9DisarmHost,
} from './node9-removal';

export type { Node9DisarmHost, Node9Install } from './node9-removal';

export interface Node9DisarmFinding {
  ruleName: string;
  reason: string;
  description: string;
}

const RULE_NAME = 'review-node9-disarm';
const DESCRIPTION =
  "The AI wants to stop node9, remove or replace it, or change its own files. These are your commands to run, not the agent's: with the daemon stopped the outside-content and taint checks are off, and with node9 removed nothing is checked at all.";

/** How the daemon's process looks to pkill -f (full command line) and to a
 *  name match (process name), lower case. */
const DAEMON_CMDLINES = [
  'node /usr/lib/node_modules/@node9/proxy/dist/cli.js daemon start',
  'node9 daemon start',
];
const DAEMON_NAMES = ['node', 'node9'];
/** An exact process name that is the daemon's and nobody else's. */
const KILLALL_NAMES = new Set(['node9', 'node9.exe']);
/** How an ORDINARY node process looks to the same two matchers. A pattern
 *  that selects one of these as well is a general kill, not one aimed at
 *  node9. */
const ORDINARY_NODE_CMDLINES = ['node server.js'];
const ORDINARY_NODE_NAMES = ['node'];

const STOP_SYSTEMCTL = new Set(['stop', 'disable', 'mask', 'kill']);
const STOP_LAUNCHCTL = new Set(['unload', 'bootout', 'remove', 'stop', 'kill', 'disable']);
const PKILL_VALUE_FLAGS = new Set([
  '-u',
  '-U',
  '-g',
  '-G',
  '-P',
  '-s',
  '-t',
  '-F',
  '--signal',
  '--euid',
  '--uid',
  '--pgroup',
  '--group',
  '--parent',
  '--session',
  '--terminal',
  '--pidfile',
  '--ns',
  '--nslist',
]);
const NAME_PRESCREEN_RE = /node9|kill|systemctl|launchctl|daemon/i;
// A removal or a replacement that does not spell "node9": `nvm uninstall 25`,
// `npm link` in node9's folder, `npm i -g ../fork`.
/** Two plain tests, not one pattern with a gap between the words: a gap is
 *  quadratic on a long line that repeats the first word. */
function namesManagerChange(plain: string): boolean {
  if (/\b(?:nvm|fnm)\b/i.test(plain) && /\buninstall\b/i.test(plain)) return true;
  // node9 started as a script of a checkout: `node dist/cli.js uninstall`.
  if (/\.[cm]?[jt]s\b/i.test(plain) && /\buninstall\b|\bagents\b/i.test(plain)) return true;
  // The global flag alone, in a cluster of short options (`-gf`), or as npm's
  // variable. The cluster is a lookahead and one run of letters: two runs
  // around the `g` are quadratic on a long word.
  return (
    /\b(?:npm|pnpm|yarn|bun)\b/i.test(plain) &&
    /\blink\b|(?:^|\s)-(?=[a-z]*g)[a-z]+\b|--global\b|--location\b|\bglobal\b|npm_config_/i.test(
      plain
    )
  );
}

/** True when every literal piece of a pkill pattern occurs in one of
 *  `targets`: the pattern can select the daemon. Never builds a RegExp from
 *  the agent's text. */
function patternSelects(pattern: string, targets: readonly string[]): boolean {
  const pieces = pattern
    .toLowerCase()
    .split(/[\\^$.*+?()[\]{}|]+/)
    .filter(Boolean);
  if (pieces.length === 0) return false;
  return targets.some((t) => pieces.every((p) => t.includes(p)));
}

/** A pattern that can select the daemon and would not select an ordinary
 *  node process just as well: `node9`, `cli.js daemon`, `node .*daemon` are
 *  aimed; `node`, `nod`, `js` are general. */
function aimedAtDaemon(pattern: string, full: boolean): boolean {
  // Each alternative of `a|b` is a pattern of its own: `node9|zzz` selects the
  // daemon through its first one. patternSelects alone asks for EVERY piece,
  // which read an alternation as a conjunction and let it through
  // (/code-review). A `|` inside a group is split the same way: the pieces
  // only get shorter, which errs toward holding the command.
  return pattern
    .split('|')
    .some(
      (alternative) =>
        patternSelects(alternative, full ? DAEMON_CMDLINES : DAEMON_NAMES) &&
        !patternSelects(alternative, full ? ORDINARY_NODE_CMDLINES : ORDINARY_NODE_NAMES)
    );
}

/** The text of a word, from the parser's byte offsets. */
function sourceText(bytes: Uint8Array, pos: unknown, end: unknown): string {
  if (typeof pos !== 'number' || typeof end !== 'number' || pos < 0 || end < pos) return '';
  return new TextDecoder().decode(bytes.subarray(pos, end));
}

const base = (w: string | null): string =>
  (w ?? '')
    .split(/[\\/]/)
    .pop()
    ?.toLowerCase()
    .replace(/\.(?:exe|cmd)$/, '') ?? '';

/** The first operand after `from` that is not a flag. */
function nextOperand(words: (string | null)[], from: number): number {
  for (let i = from; i < words.length; i++) {
    const w = words[i];
    if (w !== null && w.startsWith('-')) continue;
    return i;
  }
  return -1;
}

function node9Command(
  words: (string | null)[],
  texts: string[],
  h: number,
  scriptIsNode9: (script: string) => boolean
): string | null {
  const start = node9ArgsStart(words, texts, h, scriptIsNode9);
  if (start < 0) return null;
  const s = nextOperand(words, start);
  const sub = s < 0 ? '' : (words[s] ?? '').toLowerCase();
  if (sub === 'uninstall') return 'node9 uninstall';
  if (sub !== 'daemon' && sub !== 'agents') return null;
  const a = nextOperand(words, s + 1);
  const action = a < 0 ? '' : (words[a] ?? '').toLowerCase();
  // `agents remove <agent>` takes node9's hooks out of that agent.
  if (sub === 'agents') return action === 'remove' ? 'node9 agents remove' : null;
  return action === 'stop' || action === 'uninstall' ? `node9 daemon ${action}` : null;
}

/** The daemon's own pid file under a home directory (`~`, `$HOME`,
 *  `/home/<u>`, `/Users/<u>`, `/root`), not a test HOME's (`$H/.node9`). */
const HOME_PID_FILE_RE =
  /(?:^|[\s"'(=`])(?:~|\$HOME|\$\{HOME\}|\/home\/[^/\s]+|\/Users\/[^/\s]+|\/root)\/\.node9\/daemon\.pid/;

function killsDaemon(
  words: (string | null)[],
  texts: string[],
  h: number,
  daemonPid: number | null
): string | null {
  const head = base(words[h]);
  const args = words.slice(h + 1);
  if (head === 'kill') {
    for (let i = 0; i < args.length; i++) {
      const w = args[i];
      if (w === '-s' || w === '-n') {
        i++;
        continue;
      }
      if (w !== null && w.startsWith('-')) continue;
      if (w === null) {
        // `kill $(jq .pid ~/.node9/daemon.pid)`: a pid read from the daemon's file.
        if (HOME_PID_FILE_RE.test(texts[h + 1 + i] ?? '')) return 'kill of the pid in daemon.pid';
        continue;
      }
      if (daemonPid !== null && w === String(daemonPid)) return `kill ${w} (the node9 daemon)`;
    }
    return null;
  }
  if (head === 'pkill') {
    let full = false;
    let pattern: string | null = null;
    for (let i = 0; i < args.length; i++) {
      const w = args[i];
      if (w === null) continue;
      if (PKILL_VALUE_FLAGS.has(w)) {
        i++;
        continue;
      }
      if (w === '--full') full = true;
      else if (/^-[a-zA-Z]+$/.test(w) && w.includes('f')) full = true;
      if (w.startsWith('-')) continue;
      pattern = w;
    }
    if (pattern === null) return null;
    return aimedAtDaemon(pattern, full) ? `pkill ${full ? '-f ' : ''}${pattern}` : null;
  }
  if (head === 'killall') {
    const regex = args.some((w) => w === '-r' || w === '--regexp');
    for (const w of args) {
      if (w === null || w.startsWith('-')) continue;
      if (regex ? aimedAtDaemon(w, false) : KILLALL_NAMES.has(w.toLowerCase()))
        return `killall ${w}`;
    }
    return null;
  }
  if (head === 'taskkill' || head === 'taskkill.exe') {
    for (let i = 0; i < args.length - 1; i++) {
      const flag = (args[i] ?? '').toLowerCase();
      const value = (args[i + 1] ?? '').toLowerCase();
      if ((flag === '/im' || flag === '-im') && KILLALL_NAMES.has(value))
        return `taskkill /IM ${value}`;
      if ((flag === '/pid' || flag === '-pid') && daemonPid !== null && value === String(daemonPid))
        return `taskkill /PID ${value} (the node9 daemon)`;
    }
  }
  return null;
}

function stopsService(words: (string | null)[], h: number): string | null {
  const head = base(words[h]);
  const args = words.slice(h + 1).map((w) => (w ?? '').toLowerCase());
  if (head === 'systemctl') {
    const action = args.find((w) => STOP_SYSTEMCTL.has(w));
    if (action && args.some((w) => /^node9-daemon(\.service)?$/.test(w)))
      return `systemctl ${action} node9-daemon`;
  }
  if (head === 'launchctl') {
    const action = args.find((w) => STOP_LAUNCHCTL.has(w));
    if (action && args.some((w) => w.includes('ai.node9.daemon')))
      return `launchctl ${action} ai.node9.daemon`;
  }
  return null;
}

/**
 * The first way this command switches node9 off, or null. `daemonPid` is the
 * live daemon's pid when the host knows it (null: a numeric kill is not read
 * as the daemon). `host` is what the host knows about the running node9 (see
 * Node9DisarmHost); without it the name-based findings still apply.
 * Depth-bounded through `sh -c` payloads.
 */
export function analyzeNode9Disarm(
  command: string,
  daemonPid: number | null = null,
  host: Node9DisarmHost = {},
  depth = 0
): Node9DisarmFinding | null {
  if (depth > 3) return null;
  const plain = command.replace(/[\\'"]/g, '');
  if (!NAME_PRESCREEN_RE.test(plain) && !namesManagerChange(plain)) return null;
  let shown = null as string | null;
  const home = host.home ?? '~';
  // The directory the next call runs in, followed through literal `cd`s.
  let dir: string | null = host.cwd ? normalizeFilePath(host.cwd, '', home) : null;
  const globalEnv = setsGlobalByEnv(plain);
  // Is `script` a file of a copy of node9 the host knows? Its package folder
  // is at most a few levels above the entry script.
  const scriptIsNode9 = (script: string): boolean => {
    if (!host.node9FolderAt) return false;
    if (dir === null && !/^[/~]/.test(script)) return false;
    let at = normalizeFilePath(script, dir ?? '', home);
    for (let i = 0; i < 4; i++) {
      const parent = at.slice(0, at.lastIndexOf('/'));
      if (!parent || parent === at) return false;
      at = parent;
      if (host.node9FolderAt(at) !== null) return true;
    }
    return false;
  };
  const bytes = new TextEncoder().encode(command);
  /** A command line handed to a shell as text, run where the walk stands. */
  const readInner = (code: string): void => {
    if (!code || shown !== null) return;
    const inner = analyzeNode9Disarm(
      code,
      daemonPid,
      { ...host, cwd: dir ?? undefined },
      depth + 1
    );
    if (inner) shown = inner.reason.replace(/^node9 switched off by the agent: /, '');
  };
  try {
    walkCommandScope(command, (node: unknown) => {
      if (shown !== null) return false;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const n = node as any;
      readStdinScripts(n, readInner);
      if (shown !== null) return false;
      if (!n || n.kind !== 'CallExpr') return true;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const words: (string | null)[] = callArguments(n);
      if (words.length === 0) return true;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const texts: string[] = (n.Args || []).flatMap((a: any) => {
        const text = sourceText(bytes, a.pos, a.end);
        const given = argumentWords(a);
        return given.length === 1 ? [text] : given.map((w) => w ?? text);
      });
      let h = unwrapCommandHead(words);
      // corepack runs the package manager named after it.
      if (toolName(words[h]) === 'corepack' && h + 1 < words.length)
        h += 1 + unwrapCommandHead(words.slice(h + 1));
      shown =
        node9Command(words, texts, h, scriptIsNode9) ??
        killsDaemon(words, texts, h, daemonPid) ??
        stopsService(words, h) ??
        removesNode9(words, h, dir, host, globalEnv);
      dir = directoryAfter(words, h, dir, home);
      if (shown === null) {
        // The payload of `sh -c`, and a command inside an option or an inline
        // variable (`GIT_SSH_COMMAND='node9 ...'`).
        for (const payload of [
          literalShellPayload(words, base(words[0])),
          commandSlotPayload(words, n.Assigns),
          cmdPayload(words, h),
        ])
          if (payload) readInner(payload);
      }
      return true;
    });
  } catch {
    /* a walker error keeps what was found */
  }
  if (shown === null) return null;
  return {
    ruleName: RULE_NAME,
    reason: `node9 switched off by the agent: ${shown}`,
    description: DESCRIPTION,
  };
}
