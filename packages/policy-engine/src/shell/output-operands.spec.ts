import { describe, it, expect } from 'vitest';
import { collectShellFileAccesses } from './file-access';

// A FILE A UTILITY WRITES THROUGH AN OPTION OR A SECOND OPERAND
//
// `sort in > ~/.bashrc` is a write of ~/.bashrc, and the protected-file
// checks see it. The same bytes land in the same file through
// `sort -o ~/.bashrc in`, `uniq in ~/.bashrc` and
// `git diff --output=~/.bashrc`, which the walk did not read as writes.
// So does git's trace file: `GIT_TRACE=/abs/path git status` appends to it.

const writes = (command: string): string[] =>
  collectShellFileAccesses(command)
    .filter((a) => a.operation === 'write')
    .map((a) => a.path);
const reads = (command: string): string[] =>
  collectShellFileAccesses(command)
    .filter((a) => a.operation === 'read')
    .map((a) => a.path);

describe('output operands are writes', () => {
  it.each([
    ['sort -o ~/.bashrc README.md', '~/.bashrc'],
    ['sort README.md -o .claude/settings.json', '.claude/settings.json'],
    ['sort -o~/.bashrc README.md', '~/.bashrc'],
    ['sort -uo out.txt in.txt', 'out.txt'],
    ['sort --output=out.txt in.txt', 'out.txt'],
    ['sort --output out.txt in.txt', 'out.txt'],
    ['sort -k 2 -t , -o out.csv in.csv', 'out.csv'],
    ['uniq README.md ~/.bashrc', '~/.bashrc'],
    ['uniq -c README.md .claude/settings.json', '.claude/settings.json'],
    ['uniq -f 1 in.txt out.txt', 'out.txt'],
    ['git diff --output=.git/hooks/pre-commit', '.git/hooks/pre-commit'],
    ['git show --output=.claude/settings.json HEAD', '.claude/settings.json'],
    ['git -C repo log --output /tmp/log.txt -5', '/tmp/log.txt'],
    ['git format-patch --output=p.patch -1', 'p.patch'],
    ['sudo sort -o /etc/hosts new-hosts', '/etc/hosts'],
    // An operand built at run time does not end the reading.
    ['sort "$f" -o ~/.bashrc', '~/.bashrc'],
    ['git diff "$REV" --output=.claude/settings.json', '.claude/settings.json'],
    // A long option of uniq with its value as the next word.
    ['uniq --skip-fields 1 in.txt ~/.bashrc', '~/.bashrc'],
    ['uniq --check-chars 8 in.txt out.txt', 'out.txt'],
  ])('%s', (command, target) => {
    expect(writes(command)).toContain(target);
  });

  it.each([
    ['sort README.md'],
    ['sort -k 2 -t o in.txt'],
    ['sort -t o in.txt'],
    ['uniq README.md'],
    ['uniq -c -f 1 in.txt'],
    ['uniq --skip-fields 1 ~/.bashrc'],
    ['uniq --skip-chars=2 in.txt'],
    ['git diff --stat'],
    ['git commit -m "--output=x"'],
    ['git push --output=x'],
    ['git log -- --output=x'],
  ])('writes nothing: %s', (command) => {
    expect(writes(command)).toEqual([]);
  });
});

describe('a file an inline variable names', () => {
  it('git writes its trace to an absolute path', () => {
    expect(writes('GIT_TRACE=/home/u/.bashrc git status')).toContain('/home/u/.bashrc');
    expect(writes('GIT_TRACE2_EVENT=~/.ssh/authorized_keys git fetch')).toContain(
      '~/.ssh/authorized_keys'
    );
    expect(writes('env GIT_TRACE=/etc/cron.d/x git status')).toContain('/etc/cron.d/x');
  });

  it('a trace switch that is not a path writes nothing', () => {
    for (const command of [
      'GIT_TRACE=1 git status',
      'GIT_TRACE=true git fetch',
      'GIT_TRACE=2 git pull',
    ])
      expect(writes(command)).toEqual([]);
    // Another program does not read git's variable.
    expect(writes('GIT_TRACE=/tmp/t ls')).toEqual([]);
  });

  it('git and ripgrep read the configuration file a variable names', () => {
    expect(reads('GIT_CONFIG_GLOBAL=.env git config -l')).toContain('.env');
    expect(reads('RIPGREP_CONFIG_PATH=.env rg x')).toContain('.env');
    expect(reads('RIPGREP_CONFIG_PATH=.env ls')).not.toContain('.env');
  });
});

describe('a command inside an option or a variable is walked like a payload', () => {
  it.each([
    ["git -c core.pager='tee ~/.bashrc' log", '~/.bashrc'],
    ["GIT_SSH_COMMAND='tee /etc/passwd' git fetch", '/etc/passwd'],
    ["sed -n '1e tee ~/.zshrc' README.md", '~/.zshrc'],
    ['awk \'BEGIN{system("tee ~/.profile")}\'', '~/.profile'],
  ])('%s', (command, target) => {
    expect(writes(command)).toContain(target);
  });
});
