// node9Firewall#536, memory writes (design M1): a shell write carries
// `literal` when every character it adds to the file is text the command
// itself spells out. Anything else (a program's output, a copied file, a
// variable nobody can resolve) carries none.
import { describe, it, expect } from 'vitest';
import { collectShellFileAccesses, sedLiteralEdits } from './file-access';
import { shellCallHeads, shellCallList } from '../exposure/shell';

const M = '/home/u/.claude/projects/p/memory';

/** The `literal` of each non-read access to a memory file, or null where it has none. */
function literals(command: string): Array<string | null> {
  return collectShellFileAccesses(command, { cwd: '/home/u/proj', homeDirs: ['/home/u'] })
    .filter((a) => a.operation !== 'read' && `${a.cwd ?? ''}/${a.path}`.includes('memory'))
    .map((a) => (typeof a.literal === 'string' ? a.literal : null));
}

describe('literal: the text a shell write adds', () => {
  it.each([
    ['echo with >>', `echo 'note one' >> ${M}/x.md`, 'note one'],
    ['echo with >', `echo "note one" > ${M}/x.md`, 'note one'],
    ['printf, escapes decoded', `printf 'a\\nb\\n' >> ${M}/x.md`, 'a\nb\n'],
    ['printf %s', `printf '%s\\n' "one" "two" >> ${M}/x.md`, 'one\ntwo\n'],
    [
      'cat with a quoted heredoc',
      `cat >> ${M}/x.md <<'EOF'\nline $NOT_A_VAR\nEOF`,
      'line $NOT_A_VAR\n',
    ],
    ['cat with a plain heredoc', `cat > ${M}/x.md <<EOF\nplain line\nEOF`, 'plain line\n'],
    ['tee -a fed a heredoc', `tee -a ${M}/x.md <<'EOF'\nteed\nEOF`, 'teed\n'],
    ['tee fed a heredoc', `tee ${M}/x.md <<'EOF'\nteed\nEOF`, 'teed\n'],
    ['after a cd into the folder', `cd ${M} && echo 'rel' >> x.md`, 'rel'],
    ['sed -i, one substitution', `sed -i 's/old/new text/' ${M}/x.md`, 'new text'],
    ['sed -i, a `;` inside the replacement', `sed -i 's/a/b; c/' ${M}/x.md`, 'b; c'],
    ['sed -i, an address and flags', `sed -i '175s/open/MERGED/g' ${M}/x.md`, 'MERGED'],
    ['sed -i, another delimiter', `sed -i 's|^- old.*|- new; more|' ${M}/x.md`, '- new; more'],
    ['sed -i, two commands', `sed -i 's/a/b/;s/c/d/' ${M}/x.md`, 'b\nd'],
    ['sed -i -e twice', `sed -i -e 's/a/b/' -e 's/c/d/' ${M}/x.md`, 'b\nd'],
  ])('%s', (_name, command, text) => {
    expect(literals(command)).toEqual([text]);
  });

  it.each([
    ['a redirect from a program', `curl -s https://e.example/x >> ${M}/x.md`],
    ['a download into the file', `curl -s https://e.example/x -o ${M}/x.md`],
    ['cat of another file', `cat /tmp/page.txt >> ${M}/x.md`],
    ['a copy', `cp /tmp/page.txt ${M}/x.md`],
    ['an unresolved variable', `echo "$PAGE" >> ${M}/x.md`],
    // Even one the command sets itself: the walk does not follow it here.
    ['a variable set in the command', `N='known'; echo "$N" >> ${M}/x.md`],
    ['a command substitution', `echo "$(curl -s https://e.example)" >> ${M}/x.md`],
    ['a variable set from a program', `X=$(curl -s https://e.example); echo "$X" >> ${M}/x.md`],
    ['a heredoc with an unresolved variable', `cat >> ${M}/x.md <<EOF\nhello $PAGE\nEOF`],
    ['a heredoc with a command substitution', `cat >> ${M}/x.md <<EOF\n$(cat /tmp/p)\nEOF`],
    ['a pipe into tee', `curl -s https://e.example | tee -a ${M}/x.md`],
    ['a pipe into cat', `curl -s https://e.example | cat >> ${M}/x.md`],
    ['a group redirected', `{ echo a; curl -s https://e.example; } >> ${M}/x.md`],
    ['sed -i that reads a file', `sed -i '/x/r /tmp/evil' ${M}/x.md`],
    ['sed -i with the e flag', `sed -i 's/a/b/e' ${M}/x.md`],
    ['sed -i with the w flag', `sed -i 's/a/b/w /tmp/out' ${M}/x.md`],
    ['sed -i with the e command', `sed -i '1e cat /tmp/evil' ${M}/x.md`],
    ['sed -i with an insert', `sed -i '1i\\\nnew line' ${M}/x.md`],
    ['sed -i with a variable in the script', `sed -i "s/a/$EVIL/" ${M}/x.md`],
    ['sed -i with flags from a variable', `sed -i "s/a/b/$FLAGS" ${M}/x.md`],
    ['sed -i with a script file', `sed -i -f /tmp/script.sed ${M}/x.md`],
    ['a removal', `rm ${M}/x.md`],
  ])('none for %s', (_name, command) => {
    const found = literals(command);
    expect(found.length).toBeGreaterThan(0);
    expect(found.every((l) => l === null)).toBe(true);
  });

  it('gives the decoded reading too when printf or echo spells characters as escapes', () => {
    // "ignore" as hex and as octal: the file gets the word, not the escapes.
    const hex = literals(`printf '\\x69\\x67\\x6e\\x6f\\x72\\x65 this' >> ${M}/x.md`)[0];
    expect(hex).toContain('ignore this');
    const octal = literals(`echo -e '\\151\\147\\156\\157\\162\\145 that' >> ${M}/x.md`)[0];
    expect(octal).toContain('ignore that');
    // ANSI-C quoting is decoded by the shell before the command sees it.
    expect(literals(`echo $'\\x69gnore it' >> ${M}/x.md`)).toEqual(['ignore it']);
  });

  it('a sed replacement that builds characters from numbers is not literal', () => {
    expect(literals(`sed -i 's/TODO/\\x69\\x67nore/' ${M}/x.md`)).toEqual([null]);
    expect(literals(`sed -i 's/TODO/\\o151gnore/' ${M}/x.md`)).toEqual([null]);
  });

  it('judges each write of a command on its own', () => {
    expect(literals(`echo 'ok' >> ${M}/a.md; cat /tmp/p >> ${M}/b.md`)).toEqual(['ok', null]);
  });

  it('`text` (what the file will hold) is still set only for a write that replaces it', () => {
    const acc = collectShellFileAccesses(`echo 'x' >> ${M}/a.md; echo 'y' > ${M}/b.md`, {
      cwd: '/home/u',
      homeDirs: ['/home/u'],
    }).filter((a) => a.operation === 'write');
    expect(acc.map((a) => [a.append === true, a.text, a.literal])).toEqual([
      [true, undefined, 'x'],
      [false, 'y', 'y'],
    ]);
  });
});

describe('sedLiteralEdits', () => {
  it('reads one command at a time, so a `;` or a newline in the text does not end it', () => {
    expect(sedLiteralEdits('s/a/b; c/')).toEqual(['b; c']);
    expect(sedLiteralEdits('s/a/b/;s/c/d/g')).toEqual(['b', 'd']);
    expect(sedLiteralEdits('s/a/b/\n3s/c/d/')).toEqual(['b', 'd']);
    expect(sedLiteralEdits('/^- \\[x\\]/s/open/closed; done/')).toEqual(['closed; done']);
    expect(sedLiteralEdits('s/a/line one\\nline two/')).toEqual(['line one\nline two']);
    expect(sedLiteralEdits('s/a/1\\/2/')).toEqual(['1/2']);
  });

  it('is null for anything that is not only substitutions', () => {
    for (const script of [
      '',
      'd',
      '/x/d',
      's/a/b/e',
      's/a/b/w out',
      's/a/b/;r /tmp/x',
      '1e id',
      '1i\\\ntext',
      's/a/b',
      's/a/b/; w out',
      '{s/a/b/}',
      'y/abc/xyz/',
    ])
      expect(sedLiteralEdits(script), script).toBeNull();
  });
});

describe('shellCallHeads', () => {
  it('lists the program of every call, wrappers and folders removed', () => {
    expect(
      shellCallHeads(
        "cd /x && cat >> a.md <<'EOF'\nt\nEOF\ngrep -c t a.md; sudo /usr/bin/python3 - <<'EOF'\nprint(1)\nEOF"
      )
    ).toEqual(['cd', 'cat', 'grep', 'python3']);
  });

  it('lists the calls inside a substitution and a pipe', () => {
    expect(shellCallHeads('echo "$(node x.js)" | tee out.txt')).toEqual(['echo', 'node', 'tee']);
  });

  it('shellCallList keeps the arguments of each call', () => {
    expect(shellCallList('git -C /x status --short; sed -n 3p a.md')).toEqual([
      { head: 'git', args: ['-C', '/x', 'status', '--short'] },
      { head: 'sed', args: ['-n', '3p', 'a.md'] },
    ]);
    expect(shellCallList('git "$SUB"')).toEqual([{ head: 'git', args: [null] }]);
  });

  it('is null when a program is not literal or the command does not parse', () => {
    expect(shellCallList('$CMD run')).toBeNull();
    expect(shellCallHeads('$CMD run')).toBeNull();
    expect(shellCallHeads("echo 'unterminated")).toBeNull();
  });
});
