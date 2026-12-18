import { describe, it, expect } from 'vitest';
import { patchSections } from './patch';
import { writtenTexts } from './written-texts';

const patch = (...lines: string[]) => ['*** Begin Patch', ...lines, '*** End Patch'].join('\n');

describe('patchSections', () => {
  it('reads an added file whole', () => {
    expect(patchSections(patch('*** Add File: a.txt', '+one', '+two'))).toEqual([
      { path: 'a.txt', kind: 'add', pairs: [], added: [], whole: 'one\ntwo' },
    ]);
  });
  it('reads each hunk of an update as old and new text, context on both sides', () => {
    const [s] = patchSections(
      patch('*** Update File: b.txt', '@@ fn', ' keep', '-old', '+new', '@@', '-x', '+y')
    );
    expect(s.pairs).toEqual([
      { from: 'keep\nold', to: 'keep\nnew' },
      { from: 'x', to: 'y' },
    ]);
  });
  it('reads a hunk with no @@ line, and an unprefixed empty line as context', () => {
    const [s] = patchSections(patch('*** Update File: b.txt', '-a', '', '+b'));
    expect(s.pairs).toEqual([{ from: 'a\n', to: '\nb' }]);
  });
  it('reads a move, a delete, and several files in order', () => {
    const out = patchSections(
      patch(
        '*** Update File: a',
        '*** Move to: b',
        '@@',
        '-1',
        '+2',
        '*** End of File',
        '*** Delete File: c',
        '*** Add File: d',
        '+x'
      )
    );
    expect(out.map((s) => [s.path, s.kind, s.moveTo])).toEqual([
      ['a', 'update', 'b'],
      ['c', 'delete', undefined],
      ['d', 'add', undefined],
    ]);
  });
  it('reads CRLF lines and trims trailing spaces of a header path', () => {
    const [s] = patchSections('*** Begin Patch\r\n*** Add File: a.txt   \r\n+x\r\n*** End Patch');
    expect(s.path).toBe('a.txt');
    expect(s.whole).toBe('x');
  });
});

describe('writtenTexts of a patch', () => {
  const input = patch(
    '*** Add File: new.md',
    '+hello',
    '*** Update File: old.md',
    '@@',
    '-a',
    '+b',
    '*** Delete File: gone.md'
  );
  it('selects the file an access is about', () => {
    expect(writtenTexts({ input }, 'new.md')).toEqual({ whole: ['hello'], edits: [] });
    expect(writtenTexts({ input }, 'old.md')).toEqual({ whole: [], edits: ['b'] });
    expect(writtenTexts({ input }, 'gone.md')).toEqual({ whole: [], edits: [], unseen: true });
  });
  it('without a path, takes every file', () => {
    expect(writtenTexts({ input })).toEqual({ whole: ['hello'], edits: ['b'], unseen: true });
  });
  it('is not read from a field other than input', () => {
    expect(writtenTexts({ command: input }, 'new.md')).toEqual({ whole: [], edits: [] });
  });
});
