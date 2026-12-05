// src/exposure/source.ts
// One way to record that a session read outside content (fw#318 review F3).
//
// Every path that sees a source result (the PostToolUse hook in Mode A and
// Mode B, the MCP gateway) calls this, so each read leaves the same trail:
// an informational audit row with an eid (the source of the edge a held send
// draws back to this read), the per-session marker the hot path checks, and
// the daemon's exposure record with the destinations the content named.
//
// The row stays in the local audit log; the shipper skips it (review F2).
// Best-effort, never throws: a failed record must not fail the hook or the
// gateway's forward.

import { appendLocalAudit, appendToLog, HOOK_DEBUG_LOG } from '../audit';
import { notifyOwnRepos, notifySessionExposure } from '../auth/daemon';
import { markSessionExposed } from './marker';
import { listOwnRepos } from './own';

export interface ExposureSourceRead {
  /** The tool as node9 names it (canonical, or the gateway's bare name). */
  tool: string;
  args: unknown;
  sessionId: string;
  /** The MCP server the read came through, for the prompt's "through X". */
  server?: string;
  /** What was read ('web page', 'issue'), when the tool name does not say. */
  word?: string;
  destinations: string[];
  /**
   * The text read, as the caller scanned it. The daemon fingerprints it and
   * drops it, so a later write to the agent's memory can be compared with
   * what was read (node9Firewall#536). `cut`: the caller's scan bound left
   * part of the result out. It is never written to the audit row.
   */
  text?: string;
  cut?: boolean;
  agent?: string;
  agentToolName?: string;
  mcpServer?: string;
  hashArgs: boolean;
  /**
   * The folders of the session, when the caller is a hook that knows them:
   * the hook's own folder and the session root the agent host reported. At
   * the session's first read they name the user's own repositories (fw#536).
   */
  folders?: { cwd?: string; sessionRoot?: string };
}

/** Record a read of outside content; returns the row's eid, or undefined. */
export async function recordExposureSource(read: ExposureSourceRead): Promise<string | undefined> {
  if (!read.sessionId) return undefined;
  let eid: string | undefined;
  try {
    eid = appendLocalAudit(
      read.tool,
      read.args,
      'allow',
      'exposure-source',
      {
        ...(read.agent ? { agent: read.agent } : {}),
        ...(read.mcpServer ? { mcpServer: read.mcpServer } : {}),
        sessionId: read.sessionId,
        ...(read.agentToolName && read.agentToolName !== read.tool
          ? { agentToolName: read.agentToolName }
          : {}),
        exposure: { kind: 'source', destinations: read.destinations.length },
      },
      read.hashArgs
    );
  } catch (err) {
    // The marker and the daemon record below still mark the session, but the
    // held send loses its edge to this read: say so (CLAUDE.md, audit trail).
    appendToLog(HOOK_DEBUG_LOG, {
      ts: new Date().toISOString(),
      event: 'exposure-source-row-fail',
      tool: read.tool,
      error: err instanceof Error ? err.message : String(err),
    });
  }
  markSessionExposed(read.sessionId);
  const first = await notifySessionExposure(
    read.sessionId,
    {
      tool: read.tool,
      ...(read.server ? { server: read.server } : {}),
      ...(read.word ? { word: read.word } : {}),
      ...(eid ? { eid } : {}),
    },
    read.destinations,
    read.text !== undefined ? { text: read.text, cut: read.cut === true } : undefined
  );
  // The one directory listing of the session: only at its first read.
  if (first && read.folders) {
    await notifyOwnRepos(read.sessionId, listOwnRepos(read.folders.sessionRoot, read.folders.cwd));
  }
  return eid;
}
