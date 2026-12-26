// Which findings the reports call a loop. No imports: the scan command, the
// summary and the Ink scorecard bundle all read it.

/**
 * The findings that are an agent loop: the same call again, in a burst.
 * Sustained work on one target (`kind: 'long-iteration'`) is kept in the
 * result and is not a loop. Every number the report calls "loops" counts
 * these, so the views agree with each other.
 */
export function agentLoops<T extends { kind?: 'loop' | 'long-iteration' }>(findings: T[]): T[] {
  return findings.filter((l) => l.kind !== 'long-iteration');
}
