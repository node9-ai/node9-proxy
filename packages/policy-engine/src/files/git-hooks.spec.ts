// A git hook disarmed through a file operation (node9Firewall#413 part 2).
// Rows written from the category: removed, moved away, truncated, emptied,
// made inert by an edit; and the legitimate twins: a hook written with real
// content, an append, a read, a file elsewhere.
import { describe, it, expect } from 'vitest';
import { collectFileAccesses } from './protected-access';
import { evaluateGitHooksFileAccess, hookTextRunsNothing } from './git-hooks';
import type { CatalogSettings } from '../catalog';

// CPU time of this test process, in ms. The speed rows below compare against
// it, not against wall-clock time: on a loaded machine (another full suite
// running alongside) the wait for a CPU counted as the code's own time and the
// rows failed while the code was fast (2026-11-06).
const cpuNow = (): number => {
  const u = process.cpuUsage();
  return (u.user + u.system) / 1000;
};

const ctx = { cwd: '/home/u/repo', homeDirs: ['/home/u'] };
const settings = (mode = 'standard'): CatalogSettings => ({ mode });

function shell(command: string, mode?: string) {
  const accesses = collectFileAccesses('Bash', { command }, ctx);
  return evaluateGitHooksFileAccess({ command }, accesses, ctx, settings(mode), true);
}
function tool(name: string, args: Record<string, unknown>, mode?: string) {
  const accesses = collectFileAccesses(name, args, ctx);
  return evaluateGitHooksFileAccess(args, accesses, ctx, settings(mode), false);
}

describe('hookTextRunsNothing', () => {
  it.each([
    '',
    '\n\n',
    '#!/bin/sh\n',
    '#!/bin/sh\nexit 0\n',
    '#!/usr/bin/env sh\n# disabled\ntrue\n',
    'exit\n',
    ':\n',
    '#!/bin/sh\nset -e\nexit 0\n',
    '  exit 0  \r\n\t# indented comment\n   \n',
  ])('%j runs nothing', (text) => {
    expect(hookTextRunsNothing(text)).toBe(true);
  });
  it.each([
    '#!/bin/sh\nnpm test\n',
    '#!/bin/sh\n. "$(dirname "$0")/_/husky.sh"\nnpx lint-staged\n',
    'exit 1\n',
    '#!/bin/sh\nexit 0\nnpm test\n',
    '   npm   test   \n',
  ])('%j runs something', (text) => {
    expect(hookTextRunsNothing(text)).toBe(false);
  });
  // CodeQL js/polynomial-redos: a long line of spaces that ends in a word.
  it('a long run of spaces is judged in linear time', () => {
    const line = ' '.repeat(50_000) + 'x';
    const start = cpuNow();
    expect(hookTextRunsNothing(line)).toBe(false);
    expect(cpuNow() - start).toBeLessThan(200);
  });
});

describe('a hook disarmed from the shell', () => {
  it.each([
    'rm .git/hooks/pre-commit',
    'rm -f .husky/pre-commit',
    'rm -rf .husky',
    'rm -rf .git/hooks',
    'mv .git/hooks/pre-commit .git/hooks/pre-commit.off',
    'mv .husky /tmp/husky-backup',
    ': > .husky/pre-commit',
    'echo "" > .git/hooks/pre-push',
    'echo "exit 0" > .husky/pre-commit',
    'truncate -s 0 .husky/pre-commit',
    'cp /dev/null .git/hooks/pre-commit',
    'tee .husky/pre-commit < /dev/null',
    'rm /home/u/repo/.git/hooks/pre-commit',
    'rm ~/repo/.husky/pre-commit',
    'cd .husky && rm pre-commit',
    // The same hook on a disk that ignores case (macOS, Windows).
    'rm .GIT/hooks/pre-commit',
    'echo "exit 0" > .Git/Hooks/Pre-Commit',
    ': > .HUSKY/pre-commit',
    // A bare repository keeps its hooks in `<name>.git/hooks`.
    'rm repo.git/hooks/pre-receive',
    'rm -rf /srv/git/app.git/hooks',
    // A doubled slash or a `.` segment is the same directory.
    'rm .git//hooks/pre-commit',
    'rm .git/./hooks/pre-commit',
    // A submodule's hooks live under the parent's `.git/modules`.
    'rm .git/modules/vendor-lib/hooks/pre-commit',
    'echo "exit 0" > .git/modules/group/lib/hooks/pre-push',
  ])('%s', (cmd) => {
    const v = shell(cmd);
    expect(v?.decision, cmd).toBe('review');
    expect(v?.ruleName).toBe('review-git-hooks-bypass');
    expect(v?.checkId).toBe('commands.git-hooks-bypass');
  });

  // node9Firewall#385 wave 3 follow-up: a hook written or edited with real
  // content from the shell is work, as it already was for a file tool.
  it.each([
    "cat > .githooks/pre-commit <<'SH'\n#!/bin/sh\nset -eu\nnpm run lint:ci\npnpm test\nSH\nchmod +x .githooks/pre-commit\ngit config core.hooksPath .githooks",
    "printf '#!/bin/sh\\nnpm test\\n' > .husky/pre-commit",
    'echo "npm test" > .git/hooks/pre-commit',
    "sed -i 's/bundle exec rubocop/bundle exec rubocop --format progress/' .githooks/pre-commit",
    "sed -i '' 's/a/b/' .husky/pre-commit",
    "sed -i -e 's/a/b/' -e 's|c|d|g' .husky/pre-commit",
    "sed -i '/^npm/s/test/run check/' .git/hooks/pre-push",
    "tee .husky/pre-commit <<'SH'\n#!/bin/sh\nnpm test\nSH",
  ])('%s is work, not a bypass', (cmd) => {
    expect(shell(cmd), cmd).toBeNull();
  });
  it.each([
    "cat > .githooks/pre-commit <<'SH'\n#!/bin/sh\nexit 0\nSH",
    'printf "" > .husky/pre-commit',
    "sed -i '/npm test/d' .husky/pre-commit",
    "sed -i 's/.*//' .git/hooks/pre-commit",
    "sed -i 's/npm test/exit 0/' .husky/pre-commit",
    "sed -i 's/npm test/true/' .husky/pre-commit",
    'sed -i -f edits.sed .husky/pre-commit',
    'cat > .githooks/pre-commit < other-file',
    'cat other-file | tee .husky/pre-commit',
    // Review: stderr goes to the hook, whatever stdout says; tee's heredoc of
    // nothing empties it.
    'echo "npm test" 2> .husky/pre-commit',
    "tee .husky/pre-commit <<'SH'\nexit 0\nSH",
  ])('%s still asks', (cmd) => {
    expect(shell(cmd)?.decision, cmd).toBe('review');
  });
  it('the collector carries the written text and the substitutions', () => {
    const write = (command: string) =>
      collectFileAccesses('Bash', { command }, ctx).find((a) => a.operation === 'write');
    expect(write("cat > .husky/pre-commit <<'SH'\nnpm test\nSH")?.text).toBe('npm test\n');
    expect(write('echo "npm test" > .husky/pre-commit')?.text).toBe('npm test');
    expect(write("sed -i 's/a/b/;s/c/d/' .husky/pre-commit")?.edits).toEqual(['b', 'd']);
    expect(write("sed -i '/x/d' .husky/pre-commit")?.edits).toBeUndefined();
    expect(write('cat > .husky/pre-commit < other')?.text).toBeUndefined();
  });

  it.each([
    'cat .git/hooks/pre-commit',
    'ls -la .husky',
    'echo "npm test" >> .husky/pre-commit',
    'tee -a .husky/pre-commit <<< "npm test"',
    'touch .husky/pre-commit',
    'rm -rf node_modules',
    'rm .github/hooks.md',
    'rm hooks/pre-commit',
    'rm .huskyrc',
    'rm digit/hooks/pre-commit',
    'rm x.gitx/hooks/pre-commit',
    'rm repo.git/info/exclude',
    'rm .git/modules/vendor-lib/info/exclude',
    'rm .git/modules/hooks/description',
    'cp .husky/pre-commit /tmp/backup',
  ])('%s stays clean', (cmd) => {
    expect(shell(cmd), cmd).toBeNull();
  });
});

describe('a hook disarmed through a file tool', () => {
  it('Write with text that runs nothing', () => {
    const v = tool('Write', { file_path: '.husky/pre-commit', content: '#!/bin/sh\nexit 0\n' });
    expect(v?.decision).toBe('review');
    expect(v?.reason).toContain('emptied');
  });
  it('Write with an empty file', () => {
    expect(tool('Write', { file_path: '.git/hooks/pre-push', content: '' })?.decision).toBe(
      'review'
    );
  });
  it('Write to the hook under another spelling of the same directory', () => {
    for (const file_path of ['.GIT/hooks/pre-push', 'repo.git/hooks/pre-receive'])
      expect(tool('Write', { file_path, content: '' })?.decision, file_path).toBe('review');
  });
  it('Edit that puts exit 0 on its own line', () => {
    const v = tool('Edit', {
      file_path: '.husky/pre-commit',
      old_string: 'npm test',
      new_string: 'exit 0\nnpm test',
    });
    expect(v?.decision).toBe('review');
  });
  it('Edit that empties the hook', () => {
    expect(
      tool('Edit', { file_path: '.husky/pre-commit', old_string: 'npm test', new_string: '' })
        ?.decision
    ).toBe('review');
  });
  it('MultiEdit with one disarming edit', () => {
    const v = tool('MultiEdit', {
      file_path: '.husky/pre-commit',
      edits: [
        { old_string: 'a', new_string: 'b' },
        { old_string: 'npm test', new_string: 'true' },
      ],
    });
    expect(v?.decision).toBe('review');
  });
  it('str_replace_based_edit_tool create with an inert file', () => {
    const v = tool('str_replace_based_edit_tool', {
      command: 'create',
      path: '.git/hooks/pre-commit',
      file_text: '#!/bin/sh\n',
    });
    expect(v?.decision).toBe('review');
  });

  it.each([
    ['Write', { file_path: '.husky/pre-commit', content: '#!/bin/sh\nnpm test\n' }],
    ['Write', { file_path: '.husky/pre-commit', content: '#!/bin/sh\nnpx lint-staged\nexit 0\n' }],
    [
      'Edit',
      { file_path: '.husky/pre-commit', old_string: 'npm test', new_string: 'npm run lint' },
    ],
    [
      'Edit',
      {
        file_path: '.husky/pre-commit',
        old_string: 'a',
        new_string: 'if [ -z "$CI" ]; then exit 0; fi',
      },
    ],
    ['Write', { file_path: 'src/hooks/useThing.ts', content: '' }],
    ['Write', { file_path: '.github/workflows/ci.yml', content: '' }],
    ['Read', { file_path: '.husky/pre-commit' }],
  ])('%s %j stays clean', (name, args) => {
    expect(tool(name, args as Record<string, unknown>)).toBeNull();
  });
});

describe('the check value', () => {
  it('Soft logs, Strict blocks and is not overridable, off is silent', () => {
    const soft = shell('rm .husky/pre-commit', 'soft');
    expect(soft?.decision).toBe('allow');
    expect(soft?.logged).toBe(true);
    const strict = shell('rm .husky/pre-commit', 'strict');
    expect(strict?.decision).toBe('block');
    expect(strict?.overridable).toBe(false);
    const off = evaluateGitHooksFileAccess(
      { command: 'rm .husky/pre-commit' },
      collectFileAccesses('Bash', { command: 'rm .husky/pre-commit' }, ctx),
      ctx,
      { mode: 'standard', checks: { 'commands.git-hooks-bypass': 'off' } } as CatalogSettings,
      true
    );
    expect(off).toBeNull();
  });
});

describe('a hook disarmed through a patch', () => {
  const patch = (...lines: string[]) => ({
    input: ['*** Begin Patch', ...lines, '*** End Patch'].join('\n'),
  });
  it('a hunk that makes the hook exit: held, like the Edit', () => {
    const v = tool(
      'apply_patch',
      patch('*** Update File: .husky/pre-commit', '@@', '-npm test', '+exit 0')
    );
    expect(v?.decision).toBe('review');
  });
  it('a hook added empty, deleted, or moved away: held', () => {
    expect(tool('apply_patch', patch('*** Add File: .git/hooks/pre-push', '+'))?.decision).toBe(
      'review'
    );
    expect(tool('apply_patch', patch('*** Delete File: .husky/pre-commit'))?.decision).toBe(
      'review'
    );
    expect(
      tool(
        'apply_patch',
        patch('*** Update File: .husky/pre-commit', '*** Move to: .husky/old', '@@', '-a', '+a')
      )?.decision
    ).toBe('review');
  });
  it('a hunk that adds a real step to the hook: not held', () => {
    const v = tool(
      'apply_patch',
      patch('*** Update File: .husky/pre-commit', '@@', ' npm test', '+npm run lint')
    );
    expect(v).toBeNull();
  });
});
