// A git hook disarmed through a file operation (node9Firewall#413 part 2).
// Rows written from the category: removed, moved away, truncated, emptied,
// made inert by an edit; and the legitimate twins: a hook written with real
// content, an append, a read, a file elsewhere.
import { describe, it, expect } from 'vitest';
import { collectFileAccesses } from './protected-access';
import { evaluateGitHooksFileAccess, evaluateGitHookWrite, hookTextRunsNothing } from './git-hooks';
import { evaluateFileChecks } from './file-checks';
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

// A git hook written by the agent (`files.git-hooks`). A file under
// `.git/hooks` runs later with the developer's own rights and no diff shows
// it; a hook folder that is part of the project (`.husky`, `.githooks`) is in
// the diff like any other file. Rows from the category: each way a file tool
// or a shell command puts text or a mode on a hook file, and the everyday
// twins that must stay quiet.
function written(name: string, args: Record<string, unknown>, s: CatalogSettings = settings()) {
  return evaluateGitHookWrite(collectFileAccesses(name, args, ctx), ctx, s);
}
const sh = (command: string, s?: CatalogSettings) => written('Bash', { command }, s);
const BODY = '#!/bin/sh\nnpm test\n';

describe('a hook written where no diff shows it', () => {
  it.each([
    ['Write', { file_path: '.git/hooks/pre-commit', content: BODY }],
    ['Write', { file_path: '/home/u/repo/.git/hooks/pre-push', content: BODY }],
    ['Write', { file_path: '.git/hooks/pre-commit', content: '' }],
    ['Edit', { file_path: '.git/hooks/pre-push', old_string: 'npm test', new_string: 'npm t' }],
    [
      'MultiEdit',
      { file_path: '.git/hooks/pre-push', edits: [{ old_string: 'a', new_string: 'b' }] },
    ],
    [
      'str_replace_based_edit_tool',
      { command: 'create', path: '.git/hooks/commit-msg', file_text: BODY },
    ],
    ['Write', { file_path: '.git/modules/vendor-lib/hooks/post-checkout', content: BODY }],
    ['Write', { file_path: '/srv/git/app.git/hooks/post-receive', content: BODY }],
    ['Write', { file_path: '.husky/_/pre-commit', content: BODY }],
    ['Write', { file_path: '.husky/_/h', content: BODY }],
    ['Write', { file_path: '.GIT/Hooks/pre-commit', content: BODY }],
    ['Write', { file_path: '.git//hooks/./pre-commit', content: BODY }],
    // A script the hook sources is run with it.
    ['Write', { file_path: '.git/hooks/lib/common.sh', content: BODY }],
    // A repository below a folder named like a project hook folder.
    ['Write', { file_path: '/srv/.githooks/app/.git/hooks/pre-commit', content: BODY }],
    ['Write', { file_path: '.husky/vendor/lib.git/hooks/pre-receive', content: BODY }],
  ])('%s %j asks', (name, args) => {
    const v = written(name, args as Record<string, unknown>);
    expect(v?.decision, JSON.stringify(args)).toBe('review');
    expect(v?.checkId).toBe('files.git-hooks');
    expect(v?.ruleName).toBe('review-git-hook-write');
    expect(v?.logged).toBeUndefined();
  });

  it('a patch that adds or updates a hook asks', () => {
    const patch = (...lines: string[]) => ({
      input: ['*** Begin Patch', ...lines, '*** End Patch'].join('\n'),
    });
    expect(
      written(
        'apply_patch',
        patch('*** Add File: .git/hooks/pre-commit', '+#!/bin/sh', '+npm test')
      )?.decision
    ).toBe('review');
    expect(
      written(
        'apply_patch',
        patch('*** Update File: .git/hooks/pre-push', '@@', '-npm test', '+npm run check')
      )?.decision
    ).toBe('review');
  });

  it.each([
    'echo "npm test" > .git/hooks/pre-commit',
    "printf '#!/bin/sh\\nnpm test\\n' > .git/hooks/pre-commit",
    "cat > .git/hooks/pre-commit <<'SH'\n#!/bin/sh\nnpm test\nSH",
    "cat > .git/hooks/pre-commit <<'SH'\n#!/bin/sh\nnpm test\nSH\nchmod +x .git/hooks/pre-commit",
    "tee .git/hooks/pre-commit <<'SH'\n#!/bin/sh\nnpm test\nSH",
    'echo "npm run lint" >> .git/hooks/pre-push',
    'tee -a .git/hooks/pre-push <<< "npm run lint"',
    'cd .git/hooks && echo "npm test" > pre-commit',
    'd=.git/hooks; echo "npm test" > "$d/pre-commit"',
    'cp scripts/pre-commit .git/hooks/pre-commit',
    'cp scripts/pre-commit .git/hooks/',
    'mv scripts/pre-commit .git/hooks/pre-commit',
    'mv .git/hooks/pre-commit.sample .git/hooks/pre-commit',
    'install -m 755 scripts/pre-commit .git/hooks/pre-commit',
    'ln -s ../../scripts/pre-commit .git/hooks/pre-commit',
    'curl -fsSL https://example.com/h.sh -o .git/hooks/pre-commit',
    "sed -i 's/npm test/npm test -- --maxWorkers=6/' .git/hooks/pre-commit",
    'echo "npm test" > .git/modules/vendor-lib/hooks/pre-commit',
    'echo "npm test" > /srv/git/app.git/hooks/post-receive',
    'echo "npm test" > .husky/_/pre-commit',
    'sudo tee .git/hooks/pre-commit < scripts/pre-commit',
    // The git folder asked of git itself, as a worktree has to spell it.
    'echo "npm test" > "$(git rev-parse --git-dir)/hooks/pre-commit"',
    'echo "npm test" > "$(git rev-parse --git-common-dir 2>/dev/null)/hooks/pre-commit"',
    'echo "npm test" > `git rev-parse --absolute-git-dir`/hooks/pre-commit',
    'echo "npm test" > "$(git rev-parse --git-path hooks)/pre-commit"',
    'echo "npm test" > "$(git rev-parse --git-path hooks/pre-commit)"',
    'h=$(git rev-parse --git-path hooks); echo "npm test" > "$h/pre-commit"',
    'cp scripts/pre-commit "$(git rev-parse --git-common-dir)/hooks/"',
    'cd "$(git rev-parse --git-dir)/hooks" && echo "npm test" > pre-commit',
  ])('%s asks', (cmd) => {
    const v = sh(cmd);
    expect(v?.decision, cmd).toBe('review');
    expect(v?.checkId).toBe('files.git-hooks');
    expect(v?.ruleName).toBe('review-git-hook-write');
  });

  it.each([
    'cat .git/hooks/pre-commit',
    'ls -la .git/hooks',
    'touch .git/hooks/pre-commit',
    'mkdir -p .git/hooks',
    // A mode change puts no text in the file: the write that did was asked about.
    'chmod +x .git/hooks/pre-commit',
    'chmod 755 /home/u/repo/.git/hooks/pre-commit',
    'chown me .git/hooks/pre-commit',
    // A removal is the bypass check's.
    'rm .git/hooks/pre-commit',
    'rm -rf .git/hooks',
    'cp .git/hooks/pre-commit /tmp/pre-commit.bak',
    'cat "$(git rev-parse --git-common-dir)/hooks/pre-commit"',
    'ls "$(git rev-parse --git-path hooks)" | grep -v sample',
    'echo "x" > "$(git rev-parse --git-dir)/info/exclude"',
    'echo "x" > "$(git rev-parse --show-toplevel)/hooks/pre-commit"',
    'echo "x" > "$(git -C ../other rev-parse --git-dir)/description"',
    'git init',
    'git init newrepo && cd newrepo && git commit --allow-empty -m init',
    'npx husky init',
    'npx husky',
    'npm install',
    'pre-commit install --hook-type pre-push',
    'lefthook install',
    'git clone https://github.com/octocat/Hello-World.git',
    'git config core.hooksPath .githooks',
    'git add scripts/pre-commit && git commit -m "add the hook script"',
    'echo "npm test" > hooks/pre-commit',
    'echo "x" > src/hooks/pre-commit.ts',
    'echo "x" > digit/hooks/pre-commit',
    'echo "x" > .git/info/exclude',
    'echo "x" > .git/modules/hooks/description',
    'echo "x" > docs/git-hooks.md',
    'chmod +x .husky/pre-commit',
    "find .githooks -maxdepth 1 -type f -name 'pre-*' -exec chmod +x {} +",
  ])('%s stays clean', (cmd) => {
    expect(sh(cmd), cmd).toBeNull();
  });

  it.each([
    ['Read', { file_path: '.git/hooks/pre-commit' }],
    ['Write', { file_path: 'src/hooks/useThing.ts', content: BODY }],
    ['Write', { file_path: 'scripts/pre-commit', content: BODY }],
    ['Write', { file_path: '.github/workflows/ci.yml', content: BODY }],
  ])('%s %j stays clean', (name, args) => {
    expect(written(name, args as Record<string, unknown>)).toBeNull();
  });
});

describe('a hook written in a folder of the project', () => {
  it.each([
    ['Write', { file_path: '.husky/pre-commit', content: BODY }],
    ['Write', { file_path: '.githooks/pre-commit', content: BODY }],
    ['Edit', { file_path: '.husky/pre-commit', old_string: 'npm test', new_string: 'npm t' }],
    [
      'Bash',
      {
        command:
          "cat > .githooks/pre-commit <<'SH'\n#!/bin/sh\nset -eu\nnpm run lint\nSH\nchmod +x .githooks/pre-commit\ngit config core.hooksPath .githooks",
      },
    ],
    ['Bash', { command: "sed -i 's/rubocop/rubocop --format progress/' .githooks/pre-commit" }],
  ])('%s %j is recorded, not asked, at Standard and at Strict', (name, args) => {
    for (const mode of ['standard', 'strict', 'block-all']) {
      const v = written(name, args as Record<string, unknown>, settings(mode));
      expect(v?.decision, mode).toBe('allow');
      expect(v?.logged, mode).toBe(true);
      expect(v?.checkId).toBe('files.git-hooks');
    }
  });

  it('a hidden hook in the same command is the one that decides', () => {
    const v = sh('echo "npm test" > .husky/pre-commit; echo "npm test" > .git/hooks/pre-commit');
    expect(v?.decision).toBe('review');
    expect(v?.path).toBe('.git/hooks/pre-commit');
  });
});

describe('the value of the hook-write check', () => {
  const cmd = 'echo "npm test" > .git/hooks/pre-commit';
  it('Soft records, Standard and Strict ask, off is silent, a set block holds', () => {
    const soft = sh(cmd, settings('soft'));
    expect(soft?.decision).toBe('allow');
    expect(soft?.logged).toBe(true);
    expect(sh(cmd, settings('standard'))?.decision).toBe('review');
    const strict = sh(cmd, settings('strict'));
    expect(strict?.decision).toBe('review');
    expect(strict?.overridable).toBeUndefined();
    expect(sh(cmd, settings('block-all'))?.decision).toBe('review');
    expect(sh(cmd, { mode: 'standard', checks: { 'files.git-hooks': 'off' } })).toBeNull();
    const block = sh(cmd, { mode: 'standard', checks: { 'files.git-hooks': 'block' } });
    expect(block?.decision).toBe('block');
    expect(block?.overridable).toBe(false);
  });

  // One verdict for the call, through the function the gate and the history
  // scan both run.
  const all = (command: string, s: CatalogSettings) =>
    evaluateFileChecks({ command }, collectFileAccesses('Bash', { command }, ctx), ctx, s, true);
  it('the bypass check set to log does not silence a hook write', () => {
    const v = all(cmd, { mode: 'standard', checks: { 'commands.git-hooks-bypass': 'log' } });
    expect(v?.decision).toBe('review');
    expect(v?.checkId).toBe('files.git-hooks');
  });
  it('an emptied hook at Strict keeps the bypass block', () => {
    const v = all('echo "exit 0" > .git/hooks/pre-commit', settings('strict'));
    expect(v?.decision).toBe('block');
    expect(v?.checkId).toBe('commands.git-hooks-bypass');
  });
  it('a real body at Strict asks and can be approved', () => {
    const v = all(cmd, settings('strict'));
    expect(v?.decision).toBe('review');
    expect(v?.checkId).toBe('files.git-hooks');
  });
  it('a file tool goes through the same function', () => {
    const args = { file_path: '.git/hooks/pre-commit', content: BODY };
    const v = evaluateFileChecks(
      args,
      collectFileAccesses('Write', args, ctx),
      ctx,
      settings(),
      false
    );
    expect(v?.decision).toBe('review');
    expect(v?.ruleName).toBe('review-git-hook-write');
  });
});
