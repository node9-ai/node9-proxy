// src/policy-snapshot/ship.ts
// POST the effective-policy snapshot to the SaaS (/intercept/policy/snapshot).
// Mirrors src/posture/ship.ts: derive the URL from the policies/sync base, POST
// with the Bearer API key, fire-and-forget + timeout. Returns true on 2xx.

import http from 'http';
import https from 'https';
import { URL } from 'url';
import type { PolicySnapshotBody } from './build.js';

export interface ShipCreds {
  apiKey: string;
  apiUrl: string;
}

export function policySnapshotUrlFrom(apiUrl: string): string | null {
  return apiUrl.endsWith('/policies/sync')
    ? apiUrl.replace(/\/policies\/sync$/, '/policy/snapshot')
    : null;
}

/**
 * Fields newer than some dashboards. The dashboard validates the snapshot
 * strictly and answers 400 to a field it does not know, which would reject
 * the WHOLE snapshot (config mirror, drift, device info) whenever the proxy
 * is newer than the dashboard. On a 400 the snapshot is sent once more
 * without these (fw#390: `apps` reached the proxy one release before the
 * dashboard that reads it; fw#376 `addons` the same way).
 */
export const FIELDS_A_SERVER_MAY_NOT_KNOW = ['apps', 'addons', 'localRules'] as const;

/** fw#550 step B: the dashboard's answer about the person's own rules. */
export interface LocalRulesAnswer {
  /** Rules an import would add to the workspace or change in it. */
  pending: number;
  /** The machine's owner is a workspace admin (a sole member is one). */
  canImport: boolean;
  /** The dashboard page where an admin reviews and adds them. */
  reviewUrl: string;
}

/** The answer, or undefined when it is absent or not what we expect. */
export function parseLocalRulesAnswer(raw: unknown): LocalRulesAnswer | undefined {
  const a = (raw as { localRules?: unknown } | null)?.localRules as
    Record<string, unknown> | undefined;
  if (!a || typeof a !== 'object') return undefined;
  const { pending, canImport, reviewUrl } = a;
  if (typeof pending !== 'number' || !Number.isInteger(pending) || pending < 0) return undefined;
  if (typeof canImport !== 'boolean') return undefined;
  if (typeof reviewUrl !== 'string' || reviewUrl.length > 2000) return undefined;
  let u: URL;
  try {
    u = new URL(reviewUrl);
  } catch {
    return undefined;
  }
  // Printed and maybe opened: a web page only.
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return undefined;
  return { pending, canImport, reviewUrl };
}

/** POST the snapshot. Resolves true on a 2xx, false on any failure/timeout. */
export async function shipPolicySnapshot(
  body: PolicySnapshotBody,
  creds: ShipCreds
): Promise<boolean> {
  return (await shipPolicySnapshotWithAnswer(body, creds)).ok;
}

/** The same POST, with what the dashboard said about the person's own rules. */
export async function shipPolicySnapshotWithAnswer(
  body: PolicySnapshotBody,
  creds: ShipCreds
): Promise<{ ok: boolean; localRules?: LocalRulesAnswer }> {
  const url = policySnapshotUrlFrom(creds.apiUrl);
  if (!url) return { ok: false };
  const first = await postSnapshot(url, body, creds);
  if (is2xx(first.status)) return answerOf(first.body);
  const newer = FIELDS_A_SERVER_MAY_NOT_KNOW.filter((f) => f in body);
  if (first.status !== 400 || newer.length === 0) return { ok: false };
  const older: PolicySnapshotBody = { ...body };
  for (const f of newer) delete older[f];
  const retry = await postSnapshot(url, older, creds);
  return is2xx(retry.status) ? answerOf(retry.body) : { ok: false };
}

function is2xx(status: number | null): boolean {
  return status !== null && status >= 200 && status < 300;
}

function answerOf(text: string): { ok: true; localRules?: LocalRulesAnswer } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: true };
  }
  const localRules = parseLocalRulesAnswer(parsed);
  return localRules ? { ok: true, localRules } : { ok: true };
}

/** Most of an answer we read; the dashboard's is a few hundred bytes. */
const MAX_ANSWER_BYTES = 64 * 1024;

/** One POST; resolves the HTTP status (null on a network error/timeout) and
 *  the start of the answer. */
function postSnapshot(
  url: string,
  body: PolicySnapshotBody,
  creds: ShipCreds
): Promise<{ status: number | null; body: string }> {
  const payload = JSON.stringify(body);
  const parsed = new URL(url);
  const transport = parsed.protocol === 'http:' ? http : https;

  return new Promise<{ status: number | null; body: string }>((resolve) => {
    const req = transport.request(
      {
        hostname: parsed.hostname,
        port: parsed.port ? parseInt(parsed.port, 10) : undefined,
        path: parsed.pathname + parsed.search,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
          Authorization: `Bearer ${creds.apiKey}`,
        },
        timeout: 10_000,
      },
      (res) => {
        const status = res.statusCode ?? null;
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          if (text.length < MAX_ANSWER_BYTES) text += chunk;
        });
        res.on('end', () => resolve({ status, body: text }));
        res.on('error', () => resolve({ status: null, body: '' }));
      }
    );
    req.on('error', () => resolve({ status: null, body: '' }));
    req.on('timeout', () => {
      req.destroy();
      resolve({ status: null, body: '' });
    });
    req.write(payload);
    req.end();
  });
}
