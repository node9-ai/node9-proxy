// packages/policy-engine/src/shell/slashes.ts
// Slash trimming for paths that come from the command being checked.

/** `s` without its trailing slashes. A loop: `/\/+$/` takes quadratic time on
 *  a long run of slashes that does not end the string, and these strings are
 *  words of a command (CodeQL js/polynomial-redos). */
export function trimTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47) end--;
  return s.slice(0, end);
}
