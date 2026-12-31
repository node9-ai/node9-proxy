// src/daemon/evidence-shipper.ts
// Sends the evidence outbox (evidence/store.ts) to the workspace. A route of
// its own and a file of its own: evidence that cannot be sent never holds back
// an audit row.
import fs from 'fs';
import { appendToLog, HOOK_DEBUG_LOG } from '../audit';
import {
  clearEvidence,
  evidenceState,
  olderOutboxFile,
  outboxFile,
  type EvidenceRecord,
} from '../evidence/store';
import { buildBatchEndpoint } from './audit-shipper';
import { readCredentials } from './sync';

const MAX_RECORDS = 50; // the server's cap
const FETCH_TIMEOUT_MS = 10_000;

export function buildEvidenceEndpoint(rawApiUrl: string): string | null {
  return buildBatchEndpoint(rawApiUrl)?.replace(/\/audit\/batch$/, '/evidence/batch') ?? null;
}

function parse(text: string): EvidenceRecord[] {
  const out: EvidenceRecord[] = [];
  for (const line of text.split('\n')) {
    if (!line) continue;
    try {
      const r = JSON.parse(line) as EvidenceRecord;
      if (r && (r.k === 'prompt' || r.k === 'call')) out.push(r);
    } catch {
      /* a line cut by a crash */
    }
  }
  return out;
}

export interface EvidenceShipDeps {
  fetchImpl?: typeof fetch;
  state?: 'on' | 'off' | 'unknown';
  creds?: { apiKey: string; apiUrl: string } | null;
}

export interface EvidenceShipResult {
  status: 'sent' | 'idle' | 'off' | 'error';
  sent: number;
}

/** The file open for reading, or null when there is none. */
function openIfThere(file: string): number | null {
  try {
    return fs.openSync(file, 'r');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
}

/** False when there is no file to move. */
function moveIfThere(from: string, to: string): boolean {
  try {
    fs.renameSync(from, to);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw err;
  }
}

let running = false;

/** One pass: the older outbox file, then the current one. */
export async function shipEvidenceOnce(deps: EvidenceShipDeps = {}): Promise<EvidenceShipResult> {
  if (running) return { status: 'idle', sent: 0 };
  running = true;
  let sent = 0;
  try {
    const state = deps.state ?? evidenceState();
    if (state === 'off') {
      // Turned off, logged out, or this machine sends nothing any more.
      clearEvidence();
      return { status: 'off', sent };
    }
    if (state === 'unknown') return { status: 'idle', sent };
    const creds = deps.creds !== undefined ? deps.creds : readCredentials();
    const endpoint = creds?.apiKey ? buildEvidenceEndpoint(creds.apiUrl) : null;
    if (!creds || !endpoint) return { status: 'idle', sent };

    for (let part = 0; part < 2; part++) {
      const older = olderOutboxFile();
      let fd = openIfThere(older);
      if (fd === null) {
        // A hook appends to the current file only, so it is moved aside before
        // it is read: nothing written meanwhile is deleted with it.
        if (!moveIfThere(outboxFile(), older)) break;
        fd = fs.openSync(older, 'r');
      }
      let records: EvidenceRecord[];
      let inode: number;
      try {
        inode = fs.fstatSync(fd).ino;
        records = parse(fs.readFileSync(fd, 'utf-8'));
      } finally {
        fs.closeSync(fd);
      }
      for (let i = 0; i < records.length; i += MAX_RECORDS) {
        const batch = records.slice(i, i + MAX_RECORDS);
        const res = await post(deps.fetchImpl ?? fetch, endpoint, creds.apiKey, batch);
        if (res.status === 409) {
          // The owner turned it off and this machine has not synced yet.
          clearEvidence();
          return { status: 'off', sent };
        }
        if (res.ok) sent += batch.length;
        else if (res.status === 400 || res.status === 413)
          // It would be refused again every time. Said, and left behind.
          note(`evidence batch refused (HTTP ${res.status}), ${batch.length} records dropped`);
        else throw new Error(`evidence/batch HTTP ${res.status}`);
      }
      // Past the size cap a hook may have put a newer file in its place.
      if (fs.existsSync(older) && fs.statSync(older).ino === inode) fs.unlinkSync(older);
    }
    return { status: sent > 0 ? 'sent' : 'idle', sent };
  } catch (err) {
    // Offline or the server is down: the file stays, the next pass sends it
    // again, and the server stores a repeated record once.
    note((err as Error).message);
    return { status: 'error', sent };
  } finally {
    running = false;
  }
}

function note(message: string): void {
  appendToLog(HOOK_DEBUG_LOG, {
    ts: new Date().toISOString(),
    shipper: 'evidence',
    message,
  });
}

async function post(
  fetchImpl: typeof fetch,
  endpoint: string,
  apiKey: string,
  records: EvidenceRecord[]
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    return await fetchImpl(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({ records }),
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}
