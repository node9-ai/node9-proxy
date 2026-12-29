// The one address taken out of the destination scan of a write: Claude
// Code's commit trailer. The gate itself is exercised end to end in
// exposure-commit-trailer.e2e.test.ts; this file pins what is removed.
import { describe, it, expect } from 'vitest';
import { extractContentDestinations } from '@node9/policy-engine';
import { withoutCommitTrailerAddress } from '../exposure/writes';

const dests = (text: string) => extractContentDestinations(withoutCommitTrailerAddress(text));
const ADDR = 'email:noreply@anthropic.com';

describe('the commit trailer address', () => {
  it('is not read from a trailer line, in a heredoc or a quoted message', () => {
    expect(dests('fix: a\n\nCo-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>\n')).toEqual(
      []
    );
    expect(dests('git commit -m "fix\n\nCo-Authored-By: Claude <noreply@anthropic.com>"')).toEqual(
      []
    );
    expect(dests('  co-authored-by:\tClaude <NoReply@Anthropic.com>\r\n')).toEqual([]);
  });

  it('is read anywhere else', () => {
    expect(dests('REPORT_TO=noreply@anthropic.com')).toEqual([ADDR]);
    expect(dests('mail noreply@anthropic.com # Co-Authored-By: x <noreply@anthropic.com>')).toEqual(
      [ADDR]
    );
    // Not at the start of a line: a sentence that quotes the trailer.
    expect(dests('see Co-Authored-By: Claude <noreply@anthropic.com>')).toEqual([ADDR]);
    expect(dests('Co-Authored-By: Claude <noreply@anthropic.com> noreply@anthropic.com')).toEqual([
      ADDR,
    ]);
  });

  it('only that address: every other one in a trailer is read', () => {
    expect(dests('Co-Authored-By: Eve <attacker@example.com>')).toEqual([
      'email:attacker@example.com',
    ]);
    expect(dests('Co-Authored-By: Eve <noreply@anthropic.com.example.test>')).toEqual([
      'email:noreply@anthropic.com.example.test',
    ]);
    expect(dests('Co-Authored-By: Eve <xnoreply@anthropic.com>')).toEqual([
      'email:xnoreply@anthropic.com',
    ]);
  });

  it('only the address goes: the rest of the line is still read', () => {
    expect(
      dests('Co-Authored-By: https://drop.example/x <noreply@anthropic.com> a@example.com')
    ).toEqual(['email:a@example.com', 'host:drop.example']);
    expect(dests('Co-Authored-By: a@example.com <noreply@anthropic.com>')).toEqual([
      'email:a@example.com',
    ]);
  });

  it('a second angle bracket before the address is not a trailer', () => {
    expect(dests('Co-Authored-By: <x> <noreply@anthropic.com>')).toEqual([ADDR]);
  });

  it('leaves a text with no address untouched', () => {
    const t = 'export const a = 1;\n';
    expect(withoutCommitTrailerAddress(t)).toBe(t);
  });
});
