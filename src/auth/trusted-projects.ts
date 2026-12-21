// src/auth/trusted-projects.ts
// Projects of other people where the user wants an agent to open pull
// requests and issues without being asked (node9Firewall#593).
//
// An entry is a PAIR: from one of the user's repositories to one project. A
// person who contributes to a library from a personal fork says so once; the
// same person working in a company's copy of that library is still asked,
// which is the case the question exists for.
//
// Written by `node9 trust project add|remove` and by the approval button.
// Same file shape and write discipline as trusted-recipients.ts.

import fs from 'fs';
import path from 'path';
import os from 'os';
import { normalizeProject } from '../exposure/project-name';

export interface TrustedProjectEntry {
  /** `host/owner/name` the work comes from, or NO_REPOSITORY. */
  from: string;
  /** `host/owner/name` of the other project. */
  to: string;
  addedAt: number;
  addedBy: 'user' | 'approval';
}

/** `from` for a session that runs in no repository. */
export const NO_REPOSITORY = 'no-repository';

export function getTrustedProjectsPath(home: string = os.homedir()): string {
  return path.join(home, '.node9', 'trusted-projects.json');
}

export function readTrustedProjects(home?: string): TrustedProjectEntry[] {
  try {
    const parsed = JSON.parse(fs.readFileSync(getTrustedProjectsPath(home), 'utf8')) as {
      entries?: unknown;
    };
    return Array.isArray(parsed.entries)
      ? parsed.entries.filter(
          (e): e is TrustedProjectEntry =>
            !!e && typeof e.from === 'string' && typeof e.to === 'string'
        )
      : [];
  } catch {
    return [];
  }
}

function writeTrustedProjects(entries: TrustedProjectEntry[]): void {
  const file = getTrustedProjectsPath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.node9-tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ entries }, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/** Trust `to` for work that comes from `from`. Null when `to` is no repository. */
export function addTrustedProject(
  from: string,
  to: string,
  addedBy: 'user' | 'approval' = 'user'
): TrustedProjectEntry | null {
  const project = normalizeProject(to);
  const source = from === NO_REPOSITORY ? from : normalizeProject(from);
  if (project === null || source === null) return null;
  const entries = readTrustedProjects();
  const known = entries.find((e) => e.from === source && e.to === project);
  if (known) return known;
  const entry: TrustedProjectEntry = { from: source, to: project, addedAt: Date.now(), addedBy };
  writeTrustedProjects([...entries, entry]);
  return entry;
}

/** Remove every entry for a project. The number removed. */
export function removeTrustedProject(to: string): number {
  const project = normalizeProject(to);
  const entries = readTrustedProjects();
  const next = entries.filter((e) => e.to !== project);
  if (next.length !== entries.length) writeTrustedProjects(next);
  return entries.length - next.length;
}

export function isTrustedProject(from: string, to: string, home?: string): boolean {
  return readTrustedProjects(home).some((e) => e.from === from && e.to === to);
}
