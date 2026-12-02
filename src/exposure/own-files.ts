// src/exposure/own-files.ts
// Files a session created on a connector (fw#398 fix 8b). Reading back a
// file the session itself just wrote is not outside content: the content is
// the agent's own. So the PostToolUse hook and the MCP gateway remember the
// id a `create_file` returned, and a later read of that id (on the same
// server, in the same session) is not recorded as an exposure source.
//
// Only content the session wrote counts. Drive's `update_file` changes
// metadata (title, folder, lock), not content, so it marks nothing; a
// `copy_file` result is the session's own only when the file it copied was.
//
// The set lives in a per-session file next to the exposure marker
// (`<hash>.own`, 0600), at most MAX_IDS lines of `server<TAB>id`; the
// marker's day-old cleanup removes it. Best-effort: any failure to read it
// answers "not own", so the read stays a source (today's behaviour).
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { splitMcpToolName } from './roles';
import { forecastRun } from '../auth/forecast-context';

const MAX_IDS = 500;
const ID_RE = /^[A-Za-z0-9_-]{10,200}$/;

/** Tools whose result is a file the session just wrote. */
const CREATE_TOOLS = new Set(['create_file']);
/** Tools that copy a file: the copy is own only when the original is. */
const COPY_TOOLS = new Set(['copy_file']);
/** Tools that return a file's content (or what it holds). */
const READ_TOOLS = new Set(['download_file_content', 'read_file_content', 'get_file_metadata']);

function file(sessionId: string): string {
  const id = crypto.createHash('sha256').update(sessionId).digest('hex').slice(0, 32);
  return path.join(os.homedir(), '.node9', 'exposure-sessions', `${id}.own`);
}

function readSet(sessionId: string): Set<string> {
  try {
    return new Set(fs.readFileSync(file(sessionId), 'utf8').split('\n').filter(Boolean));
  } catch {
    return new Set();
  }
}

function argFileId(args: unknown): string | null {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return null;
  const v = (args as Record<string, unknown>).fileId;
  return typeof v === 'string' && ID_RE.test(v) ? v : null;
}

/**
 * The `id` of the file a tool result describes: the result itself, or a
 * JSON text inside it (an MCP content block, a string). Null when there is
 * not exactly one top-level id.
 */
export function resultFileId(response: unknown, depth = 0): string | null {
  if (depth > 4 || response === null || response === undefined) return null;
  if (typeof response === 'string') {
    const t = response.trim();
    if (!t.startsWith('{')) return null;
    try {
      return resultFileId(JSON.parse(t), depth + 1);
    } catch {
      return null;
    }
  }
  if (Array.isArray(response)) {
    const ids = response.map((r) => resultFileId(r, depth + 1)).filter((x) => x !== null);
    return ids.length === 1 ? ids[0] : null;
  }
  if (typeof response === 'object') {
    const o = response as Record<string, unknown>;
    if (typeof o.id === 'string') return ID_RE.test(o.id) ? o.id : null;
    if (o.type === 'text' && typeof o.text === 'string') return resultFileId(o.text, depth + 1);
    if (Array.isArray(o.content)) return resultFileId(o.content, depth + 1);
  }
  return null;
}

/** Remember the file a create (or a copy of an own file) returned. Never throws. */
export function noteOwnFileWrite(
  toolName: string,
  args: unknown,
  response: unknown,
  sessionId: string
): void {
  if (!sessionId || forecastRun()) return;
  const mcp = splitMcpToolName(toolName);
  if (!mcp) return;
  const bare = mcp.bare.toLowerCase();
  if (!CREATE_TOOLS.has(bare) && !COPY_TOOLS.has(bare)) return;
  try {
    const server = mcp.server.toLowerCase();
    if (COPY_TOOLS.has(bare)) {
      const from = argFileId(args);
      if (!from || !readSet(sessionId).has(`${server}\t${from}`)) return;
    }
    const id = resultFileId(response);
    if (!id) return;
    const set = readSet(sessionId);
    const key = `${server}\t${id}`;
    if (set.has(key)) return;
    const lines = [...set, key].slice(-MAX_IDS);
    const f = file(sessionId);
    fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
    const tmp = `${f}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, lines.join('\n') + '\n', { mode: 0o600 });
    fs.renameSync(tmp, f);
  } catch {
    /* best-effort: a missed id only keeps the later read a source */
  }
}

/** Is this call a read of a file this session created on the same server? */
export function isOwnFileRead(toolName: string, args: unknown, sessionId: string): boolean {
  // A forecast replays a recorded session: no own-file record, every read a source.
  if (!sessionId || forecastRun()) return false;
  const mcp = splitMcpToolName(toolName);
  if (!mcp || !READ_TOOLS.has(mcp.bare.toLowerCase())) return false;
  const id = argFileId(args);
  if (!id) return false;
  return readSet(sessionId).has(`${mcp.server.toLowerCase()}\t${id}`);
}
