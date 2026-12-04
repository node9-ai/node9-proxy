// src/notices/unwired-agent-notice.ts
// node9-proxy#522: an agent installed after node9, which node9 was never wired
// into, is also named once in the next agent chat. The daemon's hook-heal pass
// leaves the agent ids in a small file; the hook of an agent node9 IS wired
// into shows one line with the next session notice (session-notice.ts), which
// already knows how to ask the agent for a line and how to close that ask.
//
// The file holds agent ids and nothing else, and it sits under ~/.node9, which
// an agent can write to. So the hook never shows what it reads: it keeps the
// ids it knows and builds the sentence itself.
//
// Loaded by the hook: fs/os/path only, never the setup or registry code.
// UX only: any failure drops the line and nothing else.

import fs from 'fs';
import os from 'os';
import path from 'path';
import { atomicWriteSync } from '../utils/atomic-write';

const ICON = '\u{1F6E1}\uFE0F';

/**
 * The agents a line can name: id (what `node9 agents add` takes) to the name
 * the user knows. Kept equal to AGENT_SPECS by unwired-agent-notice.integration.test.ts;
 * not imported from there, because the registry loads the setup code and the
 * hook must not.
 */
export const AGENT_LABELS: Readonly<Record<string, string>> = {
  claude: 'Claude Code',
  gemini: 'Gemini CLI',
  codex: 'Codex',
  antigravity: 'Antigravity',
  copilot: 'GitHub Copilot',
  cursor: 'Cursor',
  windsurf: 'Windsurf',
  vscode: 'VSCode',
  claudeDesktop: 'Claude Desktop',
  hermes: 'Hermes Agent',
  opencode: 'OpenCode',
  pi: 'Pi',
};

const PENDING_NAME = 'unwired-agents-notice.json';
/** The pending file while one hook reads it: renamed first, so of two hooks
 *  that start a session at the same moment only one shows the line. */
const CLAIMED_NAME = 'unwired-agents-notice.claimed.json';
/** Twelve short ids fit many times over; anything larger is not ours. */
const MAX_BYTES = 1024;

const pendingFile = (home: string): string => path.join(home, '.node9', PENDING_NAME);

function knownIds(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const v of raw) {
    if (
      typeof v !== 'string' ||
      !Object.prototype.hasOwnProperty.call(AGENT_LABELS, v) ||
      out.includes(v)
    )
      continue;
    out.push(v);
  }
  return out;
}

function readPending(home: string): string[] {
  try {
    return knownIds(JSON.parse(fs.readFileSync(pendingFile(home), 'utf-8')));
  } catch {
    return [];
  }
}

function writePending(home: string, ids: string[]): void {
  try {
    if (ids.length === 0) fs.rmSync(pendingFile(home), { force: true });
    else atomicWriteSync(pendingFile(home), JSON.stringify(ids), { mode: 0o600 });
  } catch {
    /* the desktop notification was sent; the chat line is a second channel */
  }
}

/** Daemon: these agents were just reported; name them in the next chat too. */
export function addPendingUnwiredNotice(ids: string[], home: string = os.homedir()): void {
  const have = readPending(home);
  const next = knownIds([...have, ...ids]);
  if (next.length !== have.length) writePending(home, next);
}

/** Daemon: keep only the agents the line would still be true for. */
export function keepPendingUnwiredNotice(
  stillOpen: (id: string) => boolean,
  home: string = os.homedir()
): void {
  if (!fs.existsSync(pendingFile(home))) return;
  const have = readPending(home);
  const next = have.filter(stillOpen);
  if (next.length !== have.length) writePending(home, next);
}

/** node9 was wired into the agent, or the user removed it: nothing to say. */
export function dropPendingUnwiredNotice(agentId: string, home: string = os.homedir()): void {
  keepPendingUnwiredNotice((id) => id !== agentId, home);
}

/** `node9 uninstall`: forget the pending line. */
export function clearPendingUnwiredNotice(home: string = os.homedir()): void {
  for (const name of [PENDING_NAME, CLAIMED_NAME]) {
    try {
      fs.rmSync(path.join(home, '.node9', name), { force: true });
    } catch {
      /* ignore */
    }
  }
}

/** "A", "A and B", "A, B and C". */
export function listWords(items: string[]): string {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

/** The line for these agent ids; null when none of them is a known agent. */
export function unwiredAgentLine(ids: string[]): string | null {
  const known = knownIds(ids);
  if (known.length === 0) return null;
  const one = known.length === 1;
  return (
    `${ICON} Node9: ${listWords(known.map((id) => AGENT_LABELS[id]))} ` +
    `${one ? 'is' : 'are'} installed on this machine and node9 does not check ` +
    `${one ? 'it' : 'them'}. To protect ${one ? 'it' : 'them'}, run: ` +
    known.map((id) => `node9 agents add ${id}`).join(', ')
  );
}

/**
 * Hook: the line to show with this session's notice, or null. Takes the
 * pending file, so the line is shown by one session, once.
 *
 * The file is renamed before it is read (two hooks cannot both take it), then
 * opened without following a link and without blocking, checked on the open
 * descriptor, and removed. A link, a FIFO or a large file planted under the
 * pending name is removed unread.
 */
export function claimUnwiredAgentLine(home: string = os.homedir()): string | null {
  const dir = path.join(home, '.node9');
  const claimed = path.join(dir, CLAIMED_NAME);
  try {
    fs.renameSync(path.join(dir, PENDING_NAME), claimed);
  } catch {
    return null; // nothing pending (the usual case), or another hook took it
  }
  let text: string | null = null;
  try {
    const c = fs.constants;
    const fd = fs.openSync(claimed, c.O_RDONLY | (c.O_NOFOLLOW ?? 0) | (c.O_NONBLOCK ?? 0));
    try {
      const st = fs.fstatSync(fd);
      if (st.isFile() && st.nlink === 1 && st.size <= MAX_BYTES) {
        const buf = Buffer.alloc(MAX_BYTES);
        text = buf.toString('utf8', 0, fs.readSync(fd, buf, 0, MAX_BYTES, 0));
      }
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    /* a link or an unreadable file: removed below, nothing shown */
  }
  try {
    // Whatever was under the name, a directory included: a leftover would
    // block every later claim. A link is removed, never followed.
    fs.rmSync(claimed, { recursive: true, force: true });
  } catch {
    /* best effort */
  }
  if (text === null) return null;
  try {
    return unwiredAgentLine(JSON.parse(text) as string[]);
  } catch {
    return null;
  }
}
