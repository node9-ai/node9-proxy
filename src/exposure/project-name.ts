// src/exposure/project-name.ts
// One spelling for a repository, `host/owner/name` in lower case, from the
// ways a person and a tool write it.
import { gitRepoPath } from '@node9/policy-engine';

const PART = /^[A-Za-z0-9._-]+$/;

/** `owner/name`, `host/owner/name` or a url, as `host/owner/name`; else null. */
export function normalizeProject(value: string): string | null {
  const v = value.trim();
  if (/:\/\/|@/.test(v)) {
    const repo = gitRepoPath(v);
    return repo !== null && repo.split('/').length === 3 ? repo : null;
  }
  const parts = v.replace(/\.git$/i, '').split('/');
  if (parts.length === 2) parts.unshift('github.com');
  if (parts.length !== 3 || !parts.every((p) => PART.test(p) && !/^\.+$/.test(p))) return null;
  return parts.join('/').toLowerCase();
}

/** `host/owner` of a repository. */
export function ownerOf(repo: string): string {
  return repo.split('/').slice(0, 2).join('/');
}

/** How a person reads it: `owner/name`, with the host only when it is not github.com. */
export function showProject(repo: string): string {
  return repo.startsWith('github.com/') ? repo.slice('github.com/'.length) : repo;
}
