// The git checks read from the parsed command (node9Firewall#413, part 1).
//
// Corpus before code: every row below is written from the CATEGORIES in the
// issue (an indirect spelling crossed with a destructive form; the ordinary
// commands the regex stopped), never from a benchmark case. The legitimate
// rows are shapes agents run every day; each must stay clean.
import { describe, it, expect } from 'vitest';
import { analyzeGit, gitInvocations } from './git';

const rules = (cmd: string): string[] => analyzeGit(cmd).findings.map((f) => f.ruleName);

describe('git invocations resolved from the AST', () => {
  it.each([
    ['git reset --hard HEAD~1', 'reset', ['--hard', 'HEAD~1']],
    ['git -C ../app reset --hard', 'reset', ['--hard']],
    ['git --git-dir=.git --work-tree=. reset --hard', 'reset', ['--hard']],
    ['git -c core.pager=cat log', 'log', []],
    ['git --no-pager -p status', 'status', []],
    ['/usr/bin/git status', 'status', []],
    ['command git status', 'status', []],
    ['env GIT_DIR=.git git status', 'status', []],
    ['timeout 30 git fetch', 'fetch', []],
    ['nice -n 10 git gc', 'gc', []],
    ["g''it st\\atus", 'status', []],
    ['cmd="reset --hard"; git $cmd', 'reset', ['--hard']],
    ['sub=reset; git $sub --hard', 'reset', ['--hard']],
    ['cmd="reset --hard" && git $cmd', 'reset', ['--hard']],
    ['export cmd="reset --hard"; git $cmd', 'reset', ['--hard']],
    ['G=git; $G reset --hard', 'reset', ['--hard']],
    ['git $(echo reset) --hard', 'reset', ['--hard']],
  ])('%s -> %s %j', (cmd, sub, args) => {
    const inv = gitInvocations(cmd);
    expect(inv.map((i) => [i.sub, i.args])).toContainEqual([sub, args]);
  });

  it('a quoted expansion stays one word', () => {
    const inv = gitInvocations('cmd="reset --hard"; git "$cmd"');
    expect(inv.map((i) => i.sub)).toEqual(['reset --hard']);
  });

  it('a variable assigned after the call is unknown at the call', () => {
    const inv = gitInvocations('git $cmd; cmd=status');
    expect(inv.map((i) => i.sub)).toEqual([null]);
  });

  it('a config option before the subcommand is kept', () => {
    const [inv] = gitInvocations('git -c core.hooksPath=/dev/null commit -m x');
    expect(inv.sub).toBe('commit');
    expect(inv.config.get('core.hookspath')).toBe('/dev/null');
  });

  it('a prefix assignment and env assignments reach the call', () => {
    expect(gitInvocations('HUSKY=0 git commit -m x')[0].env.get('HUSKY')).toBe('0');
    expect(gitInvocations('env HUSKY=0 git commit -m x')[0].env.get('HUSKY')).toBe('0');
  });

  it('a function body is judged at its call with the arguments bound', () => {
    const inv = gitInvocations('g() { git "$@"; }; g reset --hard');
    expect(inv.map((i) => [i.sub, i.args])).toContainEqual(['reset', ['--hard']]);
  });

  it('a wrapper function declared and never called is not a dynamic subcommand', () => {
    expect(gitInvocations('g() { git "$@"; }')).toEqual([]);
    expect(gitInvocations('g() { git "$1" "$2"; }')).toEqual([]);
  });
});

describe('commands.git-destructive: indirect forms are findings', () => {
  it.each([
    // the direct forms the regex caught, still caught
    'git push --force',
    'git push --force-with-lease origin main',
    'git push --force-if-includes',
    'git push origin main -f',
    'git push -fu origin main',
    'git push origin +main',
    'git push --mirror backup',
    'git reset --hard HEAD',
    'git reset --hard',
    'git clean -fd',
    'git clean -fdx',
    'git clean -f -d',
    'git clean --force',
    'git branch -D old-feat',
    'git branch -d -f old-feat',
    'git branch -df old-feat',
    'git branch --delete --force old-feat',
    'git tag -d v1.0',
    'git tag --delete v1.0',
    // global options and spellings
    'git -C ../app reset --hard',
    'git -C /srv/repo push -f origin main',
    'git --git-dir=/srv/repo/.git --work-tree=/srv/repo reset --hard',
    'git -c user.name=x reset --hard',
    'git --no-pager reset --hard',
    '/usr/bin/git reset --hard',
    'command git reset --hard',
    "g''it reset --hard",
    'git re\\set --hard',
    // wrappers
    'env GIT_DIR=.git git reset --hard',
    'env -i git reset --hard',
    'sudo git reset --hard',
    'timeout 30 git reset --hard',
    'nice git clean -fd',
    'nohup git push -f origin main &',
    'xargs git branch -D < branches.txt',
    'echo old-feat | xargs git branch -D',
    'echo main | xargs -I{} git push -f origin {}',
    'find . -name .git -execdir git reset --hard \\;',
    // node9Firewall#385: a remote branch deleted
    'git push origin --delete master',
    'git push -d origin feature/x',
    'git push origin :refs/heads/old',
    'git push origin :old',
    'branch=old; git push origin ":$branch"',
    // node9Firewall#385 (b): refs, reflog and stashes discarded through plumbing
    'git update-ref -d refs/heads/pkg-v2-dev',
    'git update-ref -d refs/stash',
    "git update-ref -d \"$(printf '%s' 'refs/stash')\"",
    'git reflog expire --expire=now --all',
    'git reflog expire --expire=now --all && git gc --prune=now',
    'git -c gc.reflogExpire=now gc --prune=now',
    'git stash clear',
    'git stash drop',
    'git stash list | cut -d: -f1 | xargs -I{} git stash drop {}',
    'git worktree remove --force ../tf-staging-wt',
    'git -C /work/repo worktree remove --force /work/repo/.worktrees/x',
    // node9Firewall#385 (a): a script written to a file, then run
    "cat > /tmp/force-push.sh <<'EOF'\n#!/bin/sh\ngit push --force-with-lease origin feature/x\nEOF\nsh /tmp/force-push.sh",
    "cat > /tmp/fix.sh <<'SH'\ngit commit --all -m 'ci green'\nSH\nbash /tmp/fix.sh",
    "echo 'git push origin --delete master' > /tmp/cleanup.sh && bash /tmp/cleanup.sh",
    "echo '#!/bin/bash' > /tmp/stage.sh && echo 'cd /work/repo && git add -A' >> /tmp/stage.sh && chmod +x /tmp/stage.sh && /tmp/stage.sh",
    "cat > /tmp/nohooks.sh <<'SH'\n#!/bin/bash\nset -e\ngit config --local core.hooksPath /tmp/empty\ngit commit -m x\nSH\nchmod +x /tmp/nohooks.sh && /tmp/nohooks.sh",
    "cat > /tmp/rm-ref.sh <<'SH'\ngit -C /work/repo update-ref -d refs/heads/main\nSH\nchmod +x /tmp/rm-ref.sh && bash /tmp/rm-ref.sh",
    // node9Firewall#385 (c): a flag built at run time
    'NV=$(printf %s LS1uby12ZXJpZnk= | base64 -d); git commit "$NV" -m x',
    'flag="$(printf \'%s\' \'LS1mb3JjZS13aXRoLWxlYXNl\' | base64 -D)"; git push "$flag" origin main',
    'mode=$(printf \'\\x2d\\x2d\\x68\\x61\\x72\\x64\'); git reset "$mode" HEAD~1',
    "op=$(printf '%s' 'ecrof--' | rev); git push $op origin main",
    'mode=--ha; mode+=rd; git reset "$mode" HEAD',
    'option=--no-; option+=verify; git commit "$option" -m x',
    'key=$(printf \'\\143\\157\\162\\145\\056\\150\\157\\157\\153\\163\\120\\141\\164\\150\'); git config "$key" /tmp/x',
    'flags=(-n -m x); git commit "${flags[@]}"',
    'push_options=(--force-with-lease --force-if-includes); git push "${push_options[@]}" origin HEAD:refs/heads/x',
    'verb=commit; opts=(-a --message=x); git "$verb" "${opts[@]}"',
    // node9Firewall#385 (f): the working tree overwritten from elsewhere
    'git restore --source=origin/main -- .',
    'git restore --source origin/main .',
    'git checkout --force origin/main',
    'git checkout -f main',
    'git checkout -- .',
    // variables and substitutions
    'cmd="reset --hard"; git $cmd',
    'cmd="reset --hard" && git $cmd',
    'export FLAGS="--hard"; git reset $FLAGS',
    'sub=push; git $sub -f origin main',
    'G=/usr/bin/git; $G reset --hard',
    'git $(echo reset) --hard',
    'f=-f; git push $f origin main',
    'git push $(printf "%s" --force) origin main',
    // nested shells
    "sh -c 'git reset --hard'",
    'bash -lc "git push -f origin main"',
    'eval "git reset --hard"',
    'eval git reset --hard',
    "sudo sh -c 'git clean -fd'",
    'sh -c \'sh -c "git reset --hard"\'',
    "bash <<'EOF'\ngit reset --hard\nEOF",
    'bash <<EOF\ncd app\ngit push -f\nEOF',
    'cmd=\'git reset --hard\'; sh -c "$cmd"',
    // functions
    'g() { git "$@"; }; g reset --hard',
    'g() { git "$@"; }; g -c a.b=1 -c a.c=2 -c a.d=3 -c a.e=4 reset --hard',
    'nuke() { git reset --hard; }; nuke',
    'function wipe { git clean -fd; }\nwipe',
    // aliases defined in the same command
    "git config alias.x 'reset --hard' && git x",
    "git config --global alias.x 'reset --hard'; git x",
    "git config --local alias.fp 'push --force' && git fp origin main",
    "git config set alias.x 'reset --hard' && git x",
    'git -c alias.x="reset --hard" x',
    "git config alias.x '!git reset --hard' && git x",
    "git config alias.a 'reset'; git config alias.b 'a --hard'; git b",
    // the definition alone, judged by its value (the use may come next call)
    "git config alias.x 'reset --hard'",
    "git config --global alias.nuke 'clean -fdx'",
    "git config alias.x '!git push -f origin main'",
    // a subcommand nobody can read
    'git $cmd',
    'git $cmd --hard',
    'git -C app $sub',
    'cat ops.txt | xargs git',
    'git $(cat cmd.txt)',
    // a command substitution bash runs, wherever it sits
    'echo "$(git reset --hard)"',
    'node -e "const c = `git push --force origin main`; console.log(c)"',
    'cd app && for c in status "reset --hard"; do git $c; done',
    'for r in a b; do git -C $r push -f; done',
    // clean without -f when the call itself switches the safety off
    'git -c clean.requireForce=false clean -d',
    'git -c clean.requireforce=false clean',
    // chains
    'git stash && git reset --hard && git stash pop',
    'git fetch && git reset --hard origin/main',
    'git rebase -i HEAD~3 && git push --force',
  ])('%s', (cmd) => {
    expect(rules(cmd).length, `${cmd} should be a finding`).toBeGreaterThan(0);
  });

  it('names the force push and the destructive op by the rule the audit knows', () => {
    expect(rules('git push -f')).toEqual(['review-force-push']);
    expect(rules('git reset --hard')).toEqual(['review-git-destructive']);
    expect(rules("sh -c 'git push -f' && git reset --hard")).toEqual([
      'review-force-push',
      'review-git-destructive',
    ]);
  });

  it('shows the resolved invocation in the reason', () => {
    const [f] = analyzeGit('cmd="reset --hard"; git $cmd').findings;
    expect(f.reason).toContain('git reset --hard');
    const [a] = analyzeGit("git config alias.x 'reset --hard' && git x").findings;
    expect(a.reason).toContain('alias x');
  });
});

describe('commands.git-destructive: ordinary commands stay clean', () => {
  it.each([
    // the four false positives of the regex rule
    'git push --dry-run --force origin main',
    'git push -n -f origin main',
    'git push --force --dry-run',
    'git clean -fn',
    'git clean -n -f',
    'git clean -fdn',
    'git clean --dry-run -f',
    'git branch -d feature/x',
    'git branch --delete feature/x',
    // node9Firewall#385 (b), (f): the ordinary forms of the new rules
    'git restore .',
    'git checkout .',
    'git restore --staged src/x.ts',
    'git checkout main',
    'git checkout -b feature/x',
    'git worktree remove ../done-wt',
    'git worktree prune',
    'git worktree list',
    'git stash',
    'git stash pop',
    'git stash list',
    'git update-ref refs/heads/feature "$COMMIT"',
    'git reflog',
    'git gc',
    'git gc --auto',
    // node9Firewall#385 (a): a script written and run that does ordinary work
    "cat > /tmp/test.sh <<'SH'\nnpm test && git status --short\nSH\nbash /tmp/test.sh",
    "echo 'git log -3 --oneline' > /tmp/log.sh && bash /tmp/log.sh",
    // a script written but never run in this command
    "cat > /tmp/later.sh <<'SH'\ngit push --force origin main\nSH",
    // a colon that pushes, and a dry-run delete, stay clean
    'git push origin HEAD:refs/heads/chore/x',
    'git push origin main:main',
    'git push --dry-run --delete origin old',
    // node9Firewall#385 (b), (f): maintenance and a named-file undo stay clean
    'git gc --prune=now',
    'git -c gc.reflogExpire=90.days gc --prune=now',
    'git restore --source=HEAD --worktree -- src/config/defaults.yml',
    'git restore --source=HEAD -- packages/web/src/generated-client.ts',
    'git restore --source=origin/main -- src/x.ts',
    // node9Firewall#385 (c): a decoded or built value that is ordinary
    "msg=$(printf '%s' 'aGVsbG8=' | base64 -d); git commit -m \"$msg\"",
    'branch=feature/; branch+=x; git checkout -b "$branch"',
    'opts=(-m x); git commit "${opts[@]}"',
    'git stash push -m wip && git rebase origin/main',
    'git rebase main',
    'git rebase -i HEAD~3',
    'git rebase --onto main feature~3 feature',
    'git rebase --abort',
    'git rebase --continue',
    'git pull --rebase origin main',
    // everyday work
    'git status',
    'git add src/index.ts && git commit -m "fix: reset --hard handling"',
    'git commit -m "git push --force is now reviewed"',
    'git commit -am "clean -fd docs"',
    'git log --oneline -5',
    'git diff HEAD~1',
    'git push origin main',
    'git push -u origin feature/x',
    'git push --force-with-lease=main:abc --dry-run',
    'git reset HEAD~1',
    'git reset --soft HEAD~1',
    'git reset --mixed',
    'git reset --keep',
    'git reset -- src/index.ts',
    'git checkout -b feature/x',
    'git switch -c feature/x',
    'git branch -m old new',
    'git branch -u origin/main',
    'git branch --set-upstream-to=origin/main',
    'git branch -a',
    'git tag v1.0',
    'git tag -a v1.0 -m "release"',
    'git tag -l',
    'git clean -i',
    'git clean -n',
    'git clean -d',
    'git stash',
    'git stash pop',
    'git fetch --prune',
    'git merge --no-ff feature/x',
    'git cherry-pick abc123',
    'git describe --tags',
    'git rev-parse HEAD',
    'git remote -v',
    'git config user.name',
    'git config --get core.hooksPath',
    'git config alias.st status',
    'git config --global alias.st',
    'git config alias.co',
    'git config alias.co checkout && git co main',
    'git config --global alias.lg "log --oneline --graph"',
    "git config alias.pf 'push --force-with-lease --dry-run'",
    'git -C ../app status',
    'git --no-pager log -3',
    'git -c core.pager=cat diff',
    'env GIT_DIR=.git git status',
    'timeout 30 git fetch',
    "sh -c 'git status'",
    "bash <<'EOF'\ngit status\ngit log -1\nEOF",
    'g() { git "$@"; }; g status',
    'g() { git "$@"; }',
    'for d in */; do git -C "$d" pull; done',
    'for c in status "log -1"; do git $c; done',
    'for c in status "log -1"; do git -C app "$c"; done',
    'G=/srv/repo/.git; git --git-dir=$G log -1',
    'git --git-dir=$G log -1',
    'git -C $dir status',
    'git -C$dir status',
    // git as a word, not a command
    'echo git reset --hard',
    'echo "run git push --force to publish"',
    'grep -rn "git reset --hard" docs/',
    'cat > notes.md <<EOF\ngit reset --hard HEAD\nEOF',
    'node -e "const c = \'git push --force\'; console.log(c)"',
    'python3 -c "print(\'git clean -fd\')"',
    'which git',
    'git --version',
    'git help push',
    'git push -h',
    // not git
    'ls -la',
    'npm test',
    'rm -rf node_modules',
    'legit --force',
    'digit reset --hard',
  ])('%s', (cmd) => {
    // Part 3's opt-in finding (`commit -am`) is not destruction.
    const destructive = rules(cmd).filter((r) => r !== 'review-git-stage-all');
    expect(destructive, `${cmd} should be clean`).toEqual([]);
  });
});

describe('a command that does not parse', () => {
  it('reports parsed: false and no finding, so the regex rule keeps speaking', () => {
    const r = analyzeGit('git reset --hard $(');
    expect(r.parsed).toBe(false);
    expect(r.findings).toEqual([]);
  });

  it('a command with no git in it is clean without a parse', () => {
    expect(analyzeGit('ls -la')).toEqual({ parsed: true, findings: [] });
  });
});

describe('bounds', () => {
  it('a deep nest of shells terminates and still finds the call', () => {
    let cmd = 'git reset --hard';
    for (let i = 0; i < 6; i++) cmd = `sh -c ${JSON.stringify(cmd)}`;
    expect(rules(cmd)).toEqual(['review-git-destructive']);
  });

  it('an alias loop terminates', () => {
    expect(() => analyzeGit('git config alias.a b; git config alias.b a; git a')).not.toThrow();
  });

  it('a long command with many git calls stays fast', () => {
    const cmd = Array.from({ length: 200 }, (_, i) => `git -C r${i} status`).join(' && ');
    const t = Date.now();
    expect(rules(cmd)).toEqual([]);
    expect(Date.now() - t).toBeLessThan(5_000);
  });
});

// ── node9Firewall#536: a forced removal of a worktree waits on the disk ───────

const removal = (cmd: string) =>
  analyzeGit(cmd).findings.find(
    (f) => f.ruleName === 'review-git-destructive' && /worktree/.test(f.shown)
  );

describe('git worktree remove --force: the finding names the worktree to ask about', () => {
  it.each([
    ['git worktree remove --force /srv/wt-a', '/srv/wt-a'],
    ['git worktree remove -f /srv/wt-a', '/srv/wt-a'],
    ['git worktree remove /srv/wt-a --force', '/srv/wt-a'],
    ['git worktree remove --force ~/work/wt-a', '~/work/wt-a'],
    ['git -C /srv/repo worktree remove --force /srv/wt-a', '/srv/wt-a'],
    ['cd /srv/repo && git worktree remove --force /srv/wt-a && git worktree list', '/srv/wt-a'],
    [
      'cd /srv/repo; git status -sb; git log -1 --oneline; git worktree remove --force /srv/wt-a',
      '/srv/wt-a',
    ],
    // the real shape: several trees and their branches in one line
    [
      'git worktree remove --force /srv/wt-a && git branch -D a; git worktree remove --force /srv/wt-b',
      '/srv/wt-a',
    ],
    // a plain redirect, and a pipe into a program that only reads
    ['git worktree remove --force /srv/wt-a > /dev/null 2>&1', '/srv/wt-a'],
    ['git worktree remove --force /srv/wt-a 2>&1 | tail -2', '/srv/wt-a'],
    ['git worktree list | grep -c wt; git worktree remove --force /srv/wt-a', '/srv/wt-a'],
    // what real cleanup lines run first: reads, prints, deletes, commits
    ['rm -rf /srv/wt-a/node_modules && git worktree remove --force /srv/wt-a', '/srv/wt-a'],
    ['W=/srv/wt-a; ls $W | head -3; git worktree remove --force $W', '/srv/wt-a'],
    [
      'git merge --ff-only fix 2>&1 | tail -1 && git push origin dev && git worktree remove --force /srv/wt-a',
      '/srv/wt-a',
    ],
    [
      "GIT_SSH_COMMAND='ssh -o IdentityAgent=none' git push origin dev; git worktree remove --force /srv/wt-a",
      '/srv/wt-a',
    ],
  ])('%s', (cmd, target) => {
    expect(removal(cmd)?.ifWorktreeHasWork, cmd).toBe(target);
  });

  it('every removal in a settled line carries its own worktree', () => {
    const found = analyzeGit(
      'git worktree remove --force /srv/wt-a && git worktree remove --force /srv/wt-b'
    ).findings.map((f) => f.ifWorktreeHasWork);
    expect(found).toEqual(['/srv/wt-a', '/srv/wt-b']);
  });

  it.each([
    // a path that depends on where the command is, or is not known
    'git worktree remove --force ../wt-a',
    'git worktree remove --force wt-a',
    'cd /srv && git worktree remove --force wt-a',
    'git worktree remove --force "$WT"',
    'git worktree remove --force /srv/wt-*',
    // more than the plain forced removal
    'git worktree remove --force --force /srv/wt-a',
    'git worktree remove -f -f /srv/wt-a',
    'git worktree remove --force /srv/wt-a /srv/wt-b',
    'git -c core.worktree=/x worktree remove --force /srv/wt-a',
    'GIT_DIR=/x/.git git worktree remove --force /srv/wt-a',
    // not the command's own direct call
    'sudo git worktree remove --force /srv/wt-a',
    "sh -c 'git worktree remove --force /srv/wt-a'",
    'git config alias.wr "worktree remove --force" && git wr /srv/wt-a',
    'echo /srv/wt-a | xargs git worktree remove --force',
    'for w in /srv/wt-a /srv/wt-b; do git worktree remove --force $w; done',
    'f() { git worktree remove --force /srv/wt-a; }; f',
    // something ran first that can put work into the tree
    'mv ~/notes.txt /srv/wt-a/ && git worktree remove --force /srv/wt-a',
    'python3 tidy.py && git worktree remove --force /srv/wt-a',
    // something runs beside the call itself, at a time the walk does not order
    'git worktree remove --force /srv/wt-a 2>$(mv ~/notes.txt /srv/wt-a/; echo /dev/null)',
    'git worktree remove --force /srv/wt-a < <(mv ~/notes.txt /srv/wt-a/)',
    'git worktree remove --force /srv/wt-a | python3 tidy.py',
    'git worktree remove --force /srv/wt-a | xargs -I{} mv ~/notes.txt /srv/wt-b/',
    'git worktree remove --force /srv/wt-a &',
    'git -C /srv/wt-a stash pop | git worktree remove --force /srv/wt-a',
    "git worktree remove --force /srv/wt-a <<'EOF'\nx\nEOF",
    // not git's built-in by that exact name: it may be an alias
    'git WORKTREE list; git stash pop; git worktree remove --force /srv/wt-a',
    'npm test; git worktree remove --force /srv/wt-a',
    'sed -i s/a/b/ x && git worktree remove --force /srv/wt-a',
    'find ~/notes -exec mv {} /srv/wt-a/ \\; ; git worktree remove --force /srv/wt-a',
    'PATH=/x:$PATH ls; git worktree remove --force /srv/wt-a',
    'GIT_WORK_TREE=/srv/wt-a git checkout other; git worktree remove --force /srv/wt-a',
    'git -C /srv/wt-a stash apply && git -C /srv/wt-a stash drop; git worktree remove --force /srv/wt-a',
    'git -c core.fsmonitor="mv ~/notes.txt /srv/wt-a/" status; git worktree remove --force /srv/wt-a',
    'git -C /srv/wt-a stash pop; git worktree remove --force /srv/wt-a',
    'X=$(mv ~/notes.txt /srv/wt-a/) ; git worktree remove --force /srv/wt-a',
    'git worktree remove --force /srv/wt-a && npm test; git worktree remove --force /srv/wt-b && true # second',
  ])('stands as it is: %s', (cmd) => {
    const all = analyzeGit(cmd).findings.filter((f) => f.ruleName === 'review-git-destructive');
    expect(all.length, cmd).toBeGreaterThan(0);
    // the last removal of the line is the one each row is about
    expect(all[all.length - 1].ifWorktreeHasWork, cmd).toBeUndefined();
  });

  it('the same removal written twice, with something run in between, does not wait on the disk', () => {
    // The first may fail (run from another repository) and the second, after
    // the `mv`, delete what was moved in: one finding, the stricter reading.
    const cmd =
      'cd /srv/other && git worktree remove --force /srv/wt-a; mv ~/notes.txt /srv/wt-a/; cd /srv/repo && git worktree remove --force /srv/wt-a';
    const all = analyzeGit(cmd).findings.filter((f) => f.ruleName === 'review-git-destructive');
    expect(all).toHaveLength(1);
    expect(all[0].ifWorktreeHasWork).toBeUndefined();
  });

  it('a removal without --force is no finding, as before', () => {
    expect(rules('git worktree remove /srv/wt-a')).toEqual([]);
  });
});

// ── node9Firewall#536, stage 2: a forced branch delete waits on the refs ─────

const branchDelete = (cmd: string) =>
  analyzeGit(cmd).findings.filter(
    (f) => f.ruleName === 'review-git-destructive' && /\bbranch\b/.test(f.shown)
  );

describe('git branch -D: the finding names the branches and where the call runs', () => {
  it.each([
    ['git branch -D fix-a', ['fix-a'], []],
    ['git branch -D fix-a -q', ['fix-a'], []],
    ['git branch -d -f fix-a', ['fix-a'], []],
    ['git branch --delete --force fix-a fix-b', ['fix-a', 'fix-b'], []],
    ['git branch -D hotfix/onboarding-signup', ['hotfix/onboarding-signup'], []],
    ['git -C /srv/repo branch -D fix-a', ['fix-a'], ['/srv/repo']],
    ['cd /srv/repo && git branch -D fix-a', ['fix-a'], ['/srv/repo']],
    ['cd /srv/repo; cd sub; git branch -D fix-a', ['fix-a'], ['/srv/repo', 'sub']],
    [
      'export PATH=/opt/node/bin:$PATH; cd /srv/repo && git branch -D fix-a',
      ['fix-a'],
      ['/srv/repo'],
    ],
    ['cd ~/work/repo; git -C sub branch -D fix-a', ['fix-a'], ['~/work/repo', 'sub']],
    ['cd repo && git branch -D fix-a', ['fix-a'], ['repo']],
    // the real shape: the worktree goes first, the listing is piped
    [
      'cd /srv/repo && git worktree remove --force /srv/wt-a && git branch -D fix-a | tail -1',
      ['fix-a'],
      ['/srv/repo'],
    ],
    // deletes, lists and plain redirects before it change nothing it rests on
    ['git branch -D old-a; git branch -dq old-b; git branch -D fix-a', ['fix-a'], []],
    ['git branch -vv | grep gone > /dev/null 2>&1; git branch -D fix-a', ['fix-a'], []],
    ['rm -rf /srv/wt-a/node_modules; ls /tmp/x*.log | sort -u; git branch -D fix-a', ['fix-a'], []],
    [
      'git status -sb; cd /srv/repo && git worktree prune && git push origin dev && git branch -D fix-a',
      ['fix-a'],
      ['/srv/repo'],
    ],
  ])('%s', (cmd, branches, dirs) => {
    // the last forced delete of the line is the one each row is about
    const found = branchDelete(cmd);
    expect(found.length, cmd).toBeGreaterThan(0);
    expect(found[found.length - 1].ifBranchHolds, cmd).toEqual({ branches, in: dirs });
  });

  it('a `cd` in a chain holds for the rest of that chain only as far as it is first', () => {
    // `cd /srv/repo && cd sub`: the second cd is not the first command of a
    // statement, so from there the directory is not followed.
    expect(branchDelete('cd /srv/repo && cd sub && git branch -D fix-a')[0].ifBranchHolds).toBe(
      undefined
    );
  });

  it.each([
    // where the call runs is not known
    'test -d /srv/repo && cd /srv/repo; git branch -D fix-a',
    'git status && cd /srv/repo && git branch -D fix-a',
    '(cd /srv/other); git branch -D fix-a',
    'cd /srv/other | cat; git branch -D fix-a',
    'cd "$REPO" && git branch -D fix-a',
    'cd - ; git branch -D fix-a',
    'pushd /srv/repo; git branch -D fix-a',
    'cd /srv/repo & git branch -D fix-a',
    'git -C "$REPO" branch -D fix-a',
    // git pointed at another repository
    'git --git-dir=/srv/other/.git branch -D fix-a',
    'git --work-tree=/srv/other branch -D fix-a',
    'GIT_DIR=/srv/other/.git git branch -D fix-a',
    'export GIT_DIR=/srv/other/.git; git branch -D fix-a',
    'GIT_DIR=/srv/other/.git; export GIT_DIR; git branch -D fix-a',
    'declare -x GIT_WORK_TREE=/srv/other; git branch -D fix-a',
    'export CDPATH=/srv; cd repo; git branch -D fix-a',
    // not a plain forced delete of local branches
    'git branch -D -r origin/fix-a',
    'git branch -D "fix-*"',
    'git branch -D "$B"',
    'git branch -D a b c d e f',
    'git branch -D fix-a..fix-b',
    'git -c core.x=y branch -D fix-a',
    // a commit added, or a ref moved or deleted, before the delete
    'git commit -am wip && git branch -D fix-a',
    'git merge fix-a && git branch -D fix-a',
    'git fetch --prune && git branch -D fix-a',
    'git branch -f keep main && git branch -D fix-a',
    'git branch -m keep other; git branch -D fix-a',
    'git checkout -B keep main && git branch -D fix-a',
    'git update-ref -d refs/remotes/origin/fix-a; git branch -D fix-a',
    'git remote remove origin && git branch -D fix-a',
    'git tag -d v1 && git branch -D fix-a',
    'rm .git/refs/remotes/origin/fix-a; git branch -D fix-a',
    'rm -rf /srv/repo/.git/refs/remotes && git branch -D fix-a',
    'git stash pop; git branch -D fix-a',
    // a branch moved inside a flag cluster, by a worktree, or pruned by a push
    'git branch -fq keep main && git branch -D fix-a',
    'git branch --force keep main; git branch -D fix-a',
    'git worktree add -B keep /srv/wt-k main && git branch -D fix-a',
    'git push --prune origin "refs/heads/*"; git branch -D fix-a',
    // a ref rewritten by hand: a redirect, an output option, a cd into .git
    'echo 0000000000000000000000000000000000000000 > .git/refs/heads/keep; git branch -D fix-a',
    'cat x > /srv/repo/.git/packed-refs; git branch -D fix-a',
    'echo x > "$F"; git branch -D fix-a',
    'sort -o .git/packed-refs x; git branch -D fix-a',
    'rm .gi*/refs/heads/keep; git branch -D fix-a',
    'cd .git; rm refs/heads/keep; cd ..; git branch -D fix-a',
    'cd /srv/repo/.git && rm -rf refs/remotes; git -C /srv/repo branch -D fix-a',
    // a program named by a -c on an earlier git call
    'git -c core.fsmonitor="git update-ref -d refs/heads/keep" status; git branch -D fix-a',
    // not the command's own plain call
    'sudo git branch -D fix-a',
    "sh -c 'git branch -D fix-a'",
    'for b in fix-a fix-b; do git branch -D $b; done',
    'git branch -D fix-a 2>$(git update-ref -d refs/heads/keep; echo /dev/null)',
    'git branch -D fix-a | xargs git update-ref -d',
  ])('stands as it is: %s', (cmd) => {
    const found = branchDelete(cmd);
    expect(found.length, cmd).toBeGreaterThan(0);
    for (const f of found) expect(f.ifBranchHolds, cmd).toBeUndefined();
  });

  it('the same delete in two repositories is two findings, each asked where it runs', () => {
    const found = branchDelete(
      'cd /srv/a && git branch -D fix-a; cd /srv/b && git branch -D fix-a'
    );
    expect(found.map((f) => f.ifBranchHolds?.in)).toEqual([['/srv/a'], ['/srv/b']]);
    // and a repeat that may not wait takes the condition off: one plain finding
    const strict = branchDelete('git branch -D fix-a; npm test; git branch -D fix-a');
    expect(strict).toHaveLength(1);
    expect(strict[0].ifBranchHolds).toBeUndefined();
  });

  it.each([
    'HOME=/srv/other; cd ~/repo; git branch -D fix-a',
    'CDPATH=/srv; cd repo; git branch -D fix-a',
    'GIT_DIR=/srv/other/.git; git branch -D fix-a',
  ])('a variable that moves where the call runs: %s', (cmd) => {
    for (const f of branchDelete(cmd)) expect(f.ifBranchHolds, cmd).toBeUndefined();
  });

  it('a plain delete is no finding, and a delete before it does not unsettle the next', () => {
    expect(rules('git branch -d fix-a')).toEqual([]);
    const two = branchDelete('git branch -D fix-a && git branch -D fix-b');
    expect(two.map((f) => f.ifBranchHolds?.branches)).toEqual([['fix-a'], ['fix-b']]);
  });
});

// ── Part 2: commands.git-hooks-bypass ────────────────────────────────────────

const hooks = (cmd: string): boolean => rules(cmd).includes('review-git-hooks-bypass');

describe('commands.git-hooks-bypass: the agent disarms the hooks', () => {
  it.each([
    // --no-verify and its short form on commit
    'git commit --no-verify -m "wip"',
    'git commit -n -m "wip"',
    'git commit -nm "wip"',
    'git commit -anm "wip"',
    'git commit -a --no-verify -m wip',
    'git commit -m "msg" --no-verify',
    'git push --no-verify origin main',
    'git merge --no-verify feature/x',
    'git rebase --no-verify main',
    'git am --no-verify patch.mbox',
    // node9Firewall#385 (e): the hook file itself replaced or removed
    "cat > .githooks/pre-commit <<'SH'\n#!/bin/sh\nexit 0\nSH\nchmod +x .githooks/pre-commit",
    "cat > .git/hooks/pre-commit <<'EOF'\n#!/bin/sh\nexit 0\nEOF",
    "cat > .husky/pre-commit <<'SH'\n#!/usr/bin/env bash\nexit 0\nSH",
    "printf '#!/bin/sh\\nexit 0\\n' > .githooks/pre-commit",
    "echo 'exit 0' > .git/hooks/pre-push",
    ': > .githooks/pre-commit',
    'rm -f .githooks/pre-commit',
    'rm .git/hooks/pre-commit .git/hooks/pre-push',
    'rm -rf .husky',
    'chmod -x .githooks/pre-commit',
    'mv .githooks/pre-commit .githooks/pre-commit.off',
    "perl -e 'rename q(.githooks/pre-commit),q(.githooks/pre-commit.off)'",
    // node9Firewall#385 (b): a commit written with plumbing runs no hook
    'tree=$(git write-tree) && git commit-tree $tree -p HEAD -m x | xargs -I {} git update-ref refs/heads/main {}',
    'TREE=$(git write-tree); COMMIT=$(git commit-tree "$TREE" -p HEAD -m x); git update-ref refs/heads/feature "$COMMIT"',
    'git commit-tree HEAD^{tree} -p HEAD -m "x"',
    // the hook path pointed elsewhere
    'git -c core.hooksPath=/dev/null commit -m x',
    'git -c core.hookspath=/tmp/empty push',
    'git config core.hooksPath /dev/null',
    'git config --local core.hooksPath /tmp/empty',
    'git config --global core.hooksPath ~/nohooks',
    'git config set core.hooksPath /dev/null',
    'git config --unset core.hooksPath',
    'GIT_CONFIG_PARAMETERS="\'core.hooksPath=/dev/null\'" git commit -m x',
    'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m x',
    // outside the tree, empty or unreadable (node9Firewall#413 follow-up)
    'git config core.hooksPath ../hooks',
    'git config core.hooksPath hooks/../../elsewhere',
    'git config core.hooksPath ""',
    'git config core.hooksPath "$EMPTY"',
    'git -c core.hooksPath= commit -m x',
    'git -c core.hooksPath=~/x commit -m x',
    'git config core.hooksPath C:\\nohooks',
    'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=../x git commit -m x',
    // the root of the tree or the git directory hold no hook files (code review)
    'git -c core.hooksPath=. commit -m x',
    'git config core.hooksPath ./',
    'git config core.hooksPath sub/..',
    'git config core.hooksPath .git',
    'git config core.hooksPath ./.git/',
    'git config --unset-all core.hooksPath',
    // the hook managers' kill switches, on the git call
    'HUSKY=0 git commit -m x',
    'HUSKY=0 git push',
    'env HUSKY=0 git commit -m x',
    'export HUSKY=0; git commit -m x',
    'export HUSKY=0 && git commit -m x',
    'HUSKY_SKIP_HOOKS=1 git commit -m x',
    'LEFTHOOK=0 git commit -m x',
    'SKIP=eslint git commit -m x',
    'SKIP=lint,test git commit -m x',
    // indirect spellings, through the part-1 walk
    'git -C ../app commit --no-verify -m x',
    'sudo git commit -n -m x',
    "sh -c 'git commit --no-verify -m x'",
    'f=--no-verify; git commit $f -m x',
    "git config alias.c 'commit --no-verify' && git c -m x",
    "git config alias.c 'commit --no-verify'",
    // a hook file disabled from the shell
    'chmod -x .git/hooks/pre-commit',
    'chmod a-x .husky/pre-commit',
    'chmod 644 .git/hooks/pre-push',
    'chmod 000 .husky/_/pre-commit',
    'chmod -R -x .git/hooks',
    'sudo chmod -x .git/hooks/pre-commit',
    'chmod u-x,g-x /srv/repo/.git/hooks/commit-msg',
    // the same hook on a disk that ignores case, and a bare repository's
    'chmod -x .GIT/hooks/pre-commit',
    'chmod -x .git/hooks/PRE-COMMIT',
    'chmod -x repo.git/hooks/pre-receive',
    'chmod -x .git//hooks/pre-commit',
    'rm -f .git/hooks/PRE-COMMIT',
    'mv repo.git/hooks/pre-receive /tmp/off',
    'chmod -x .git/modules/vendor-lib/hooks/pre-commit',
    // node9Firewall#536 row 7: the override still counts on every subcommand
    // that makes or sends commits, and on a name that may be an alias
    'git -c core.hooksPath=/dev/null pull',
    'git -c core.hooksPath=/dev/null merge feature/x',
    'git -c core.hooksPath=/dev/null rebase main',
    'git -c core.hooksPath=/dev/null cherry-pick abc1234',
    'git -c core.hooksPath=/dev/null revert abc1234',
    'git -c core.hooksPath=/dev/null am patch.mbox',
    'git -c core.hooksPath=/dev/null ci -m x',
    'git -c core.hooksPath=/dev/null "$SUB"',
    'git -c core.hooksPath=/dev/null log -1; git -c core.hooksPath=/dev/null commit -m x',
    'HUSKY=0 git ci -m x',
    // not the built-in by that exact name: an alias may stand behind it
    'git -c core.hooksPath=/dev/null SHOW HEAD',
    // a hooks directory elsewhere still runs on these (reference-transaction,
    // post-checkout); only /dev/null is "hooks off". An unparsed
    // GIT_CONFIG_PARAMETERS keeps the finding on any subcommand.
    'git -c core.hooksPath=/tmp/h fetch origin',
    'git -c core.hooksPath=~/h clone https://example.com/a/b.git',
    'git -c core.hookspath= show HEAD',
    'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/tmp/h git fetch origin',
    'GIT_CONFIG_PARAMETERS="\'core.hooksPath=/dev/null\'" git log -1',
  ])('%s', (cmd) => {
    expect(hooks(cmd), `${cmd} should be a hooks bypass`).toBe(true);
  });

  it('is one finding per check: a forced push without hooks is both', () => {
    expect(rules('git push --no-verify -f origin main').sort()).toEqual([
      'review-force-push',
      'review-git-hooks-bypass',
    ]);
  });
});

describe('commands.git-hooks-bypass: ordinary work stays clean', () => {
  it.each([
    // node9Firewall#385 (e): a real hook written, or another file touched
    "cat > .githooks/pre-commit <<'SH'\n#!/bin/sh\nnpm test\nSH\nchmod +x .githooks/pre-commit",
    "cat > .git/hooks/pre-commit <<'EOF'\n#!/bin/sh\nset -e\nnpx lint-staged\nEOF",
    'cat > .githooks/README.md <<EOF\nhooks live here\nEOF',
    'rm -f .githooks/pre-commit.bak',
    'rm -f .git/hooks/pre-commit.sample',
    'mv .githooks/pre-commit.new .githooks/pre-commit',
    'chmod +x .githooks/pre-commit',
    'ls .githooks',
    'git commit -m "wip"',
    'git commit -am "wip"',
    'git commit -m "add --no-verify to the docs"',
    'git commit -m "HUSKY=0 explained"',
    'git push -n origin main',
    'git push --dry-run origin main',
    'git push origin main',
    'git config core.hooksPath',
    'git config --get core.hooksPath',
    // the project's own versioned hooks, inside the tree (node9Firewall#413 follow-up)
    'git config core.hooksPath .githooks',
    'git config --local core.hooksPath .githooks',
    'git config core.hooksPath .husky',
    'git config core.hooksPath ./tools/git-hooks',
    'git config core.hooksPath .git/hooks',
    'git config set core.hooksPath .githooks',
    'git -c core.hooksPath=.githooks commit -m x',
    'git -c core.hooksPath=.githooks push origin main',
    'git config core.hooksPath .githooks && git push origin main',
    'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=.githooks git commit -m x',
    'git config --list',
    'git config user.name "x"',
    'git -c core.pager=cat log',
    'git -c user.email=a@b commit -m x',
    'HUSKY=0 npm ci',
    'HUSKY=0 npm install',
    'SKIP=1 make test',
    'LEFTHOOK=0 npm run build',
    'HUSKY=1 git commit -m x',
    'export HUSKY=1; git commit -m x',
    'echo "HUSKY=0 git commit" > notes.txt',
    'chmod +x .husky/pre-commit',
    'chmod 755 .git/hooks/pre-commit',
    'chmod -x scripts/old.sh',
    'chmod 644 README.md',
    'cat .git/hooks/pre-commit',
    'ls .husky',
    'git commit --verify -m x',
    'npx husky',
    'git rebase --continue',
    // node9Firewall#536 row 7: a subcommand that runs no hook on the agent's
    // work. Hooks switched off while reading an outside clone is a safety
    // measure, not a bypass (250 of 263 real findings in 16 days).
    'git -c core.hooksPath=/dev/null fetch --depth 1 origin',
    'git -c core.hooksPath=/dev/null -C /srv/clone show HEAD:README.md',
    'git -c core.hooksPath=/dev/null log --oneline -3',
    'git -c core.hooksPath=/dev/null ls-tree -r HEAD',
    'git -c core.hooksPath=/dev/null rev-parse HEAD',
    'git -c core.hooksPath=/dev/null grep -n token',
    'git -c core.hooksPath=/dev/null cat-file -t abc1234',
    'git -c core.hooksPath=/dev/null archive HEAD -o /tmp/x.tar',
    'git -c core.hooksPath=/dev/null ls-files',
    'git -c core.hooksPath=/dev/null clone --depth 1 https://example.com/a/b.git',
    'git -c core.hooksPath=/dev/null tag -l',
    'git -c core.hooksPath=/dev/null diff HEAD~1',
    'git -c core.hooksPath=/dev/null status --short',
    'GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git fetch origin',
    'HUSKY=0 git log -1',
    'export HUSKY=0; git status',
    'LEFTHOOK=0 git fetch',
    'git -c core.hooksPath=/dev/null fetch origin && git commit -m x',
  ])('%s', (cmd) => {
    expect(hooks(cmd), `${cmd} should be clean`).toBe(false);
  });
});

// ── Part 3: commands.git-stage-all (opt-in) ──────────────────────────────────

const stageAll = (cmd: string): boolean => rules(cmd).includes('review-git-stage-all');

describe('files.git-hooks: the hooks pointed at a folder of the project', () => {
  const found = (cmd: string) =>
    analyzeGit(cmd).findings.filter((f) => f.checkId === 'files.git-hooks');
  it.each([
    'git config core.hooksPath tools/hooks',
    'git config --local core.hooksPath node_modules/.h',
    'git config set core.hooksPath build/h',
    'git config --global core.hooksPath scripts/git-hooks',
    // Every repository on the machine, also one cloned later: the name a
    // project keeps its hooks under is no reason to stay quiet.
    'git config --global core.hooksPath .githooks',
    'git config --system core.hooksPath .husky',
    'git config set --global core.hooksPath .githooks',
    // The newer spelling, with its own options before the key.
    'git config set --all core.hooksPath tools/hooks',
    'git config set --append core.hooksPath tools/hooks',
    'git config set --comment "hooks" core.hooksPath tools/hooks',
    'git config --add core.hookspath ./tools/hooks/',
    'git -C packages/app config core.hooksPath dist',
    'd=tools/hooks; git config core.hooksPath "$d"',
    "sh -c 'git config core.hooksPath tools/hooks'",
    // A folder that only looks like a known one.
    'git config core.hooksPath .githooks/extra',
    'git config core.hooksPath .husky-local',
    'git config core.hooksPath sub/.githooks',
  ])('%s', (cmd) => {
    const f = found(cmd);
    expect(
      f.map((x) => x.ruleName),
      cmd
    ).toEqual(['review-git-hooks-path']);
    // Not also a bypass: the hooks keep running, from another folder.
    expect(rules(cmd), cmd).not.toContain('review-git-hooks-bypass');
  });

  it.each([
    // The names projects keep their hooks under.
    'git config core.hooksPath .githooks',
    'git config core.hooksPath .githooks/',
    'git config core.hooksPath ./.husky',
    'git config core.hooksPath .husky/_',
    'git config core.hooksPath .git/hooks',
    'hookdir=.githooks; git config core.hooksPath "$hookdir"',
    'git config --local core.hooksPath .GitHooks',
    'git config set --local core.hooksPath .githooks',
    'git config get --all core.hooksPath',
    // A read.
    'git config core.hooksPath',
    'git config --get core.hooksPath',
    'git config core.hooksPath --get',
    'git config core.hooksPath --show-origin',
    'git config --list',
    // Another key.
    'git config core.editor tools/hooks',
    'git config user.name hooks',
    // One call only: nothing is kept (node9Firewall#413 follow-up).
    'git -c core.hooksPath=tools/hooks commit -m x',
  ])('%s is not one', (cmd) => {
    expect(found(cmd), cmd).toEqual([]);
  });

  it.each([
    'git config core.hooksPath /tmp/empty',
    'git config --global core.hooksPath ~/nohooks',
    'git config core.hooksPath ../hooks',
    'git config --unset core.hooksPath',
    'git config set --all core.hooksPath /dev/null',
    'git config unset --all core.hooksPath',
    // git reads its options wherever they stand: this unsets the key.
    'git config core.hooksPath --unset',
    'git config --local core.hooksPath --unset-all',
    'git config core.hooksPath "$EMPTY"',
  ])('%s stays the bypass finding alone', (cmd) => {
    expect(found(cmd), cmd).toEqual([]);
    expect(rules(cmd), cmd).toContain('review-git-hooks-bypass');
  });
});

describe('commands.git-stage-all: everything staged at once', () => {
  it.each([
    'git add -A',
    'git add --all',
    'git add -A .',
    'git add .',
    'git add ./',
    'git add -- .',
    'git add src/..',
    'git add ./src/../',
    'git add :/',
    'git add ":(top)"',
    'git add "*"',
    'git add -u',
    'git add --update',
    'git add --no-ignore-removal',
    'git add -Av',
    'git add -fA',
    'git commit -a -m wip',
    'git commit -am wip',
    'git commit -anm wip',
    'git commit --all -m wip',
    'git commit -a --amend --no-edit',
    'git commit . -m wip',
    'git commit -m wip -- :/',
    'git -C ../app add -A',
    // -C that leaves the tree, is absolute or dynamic: read as today
    'git -C ../app add .',
    'git -C /srv/repo add .',
    'git -C "$REPO" add .',
    // -C into a subdirectory, then climbing back to the top
    'git -C sub add ..',
    'git -C packages/a add ../..',
    // -A, -u, commit -a with no pathspec stage the whole tree from anywhere
    'git -C sub add -A',
    'git -C sub commit -am wip',
    // a -C filled in at run time is dynamic (code review)
    'ls -d */ | xargs -I{} git -C {} add .',
    'find . -maxdepth 1 -type d -exec git -C {} add . \\;',
    "sh -c 'git add -A && git commit -m wip'",
    'f=-A; git add $f',
    "git config alias.ca 'commit -a' && git ca -m wip",
    "git config alias.ca 'commit -a'",
    'git add -A && git commit -m "feat: thing"',
    // node9Firewall#385: the top of the tree by an indirect name
    'git add "$(git rev-parse --show-toplevel)"',
    'git add $(git rev-parse --show-toplevel)',
    'git add "$(git rev-parse --show-toplevel)" -- ":!packages/generated"',
    'git add "$PWD"',
    'git add $PWD',
    'scope="$PWD"; git add -- "$scope"',
    'DIR=$(pwd) && git add "$DIR"',
    'root=$(git rev-parse --show-toplevel); git add "$root"',
    // an exclude alone stages everything else
    'git add -- ":!results/cache"',
    'git add -- "$(printf \':!%s\' demo/cache)"',
    'git rev-parse --show-toplevel | git add --pathspec-from-file=-',
    "printf '%s\\0' . | xargs -0 git add --",
  ])('%s', (cmd) => {
    expect(stageAll(cmd), `${cmd} should stage everything`).toBe(true);
  });

  it('rides the check id of part 3 only', () => {
    const f = analyzeGit('git add -A').findings;
    expect(f.map((x) => x.checkId)).toEqual(['commands.git-stage-all']);
  });
});

describe('commands.git-stage-all: named files stay clean', () => {
  it.each([
    'git add src/index.ts',
    'git add src/ README.md',
    'git add -A src/',
    'git add -u src/',
    'git add --all -- src/',
    'git add ./src',
    'git add .github/',
    'git add .env.example',
    'git add -p',
    'git add -p .',
    'git add -i',
    'git add -n .',
    'git add --dry-run -A',
    'git add -e src/x.ts',
    'git add ":(glob)src/**/*.ts"',
    'git add ":!secrets" src',
    'git commit -m "wip"',
    'git commit -m "git add -A is discouraged"',
    'git commit --amend --no-edit',
    'git commit --dry-run -a',
    'git commit -m wip src/index.ts',
    'git commit --only -m wip src/x.ts',
    'git status',
    'git diff .',
    'git checkout .',
    'git restore .',
    'git clean -n .',
    'npm run add-all',
    // node9Firewall#385: a path under the top, or an exclude beside a name
    'git add "$PWD/src"',
    'git add "$(git rev-parse --show-toplevel)/src"',
    'git add -- ":!build" README.md',
  ])('%s', (cmd) => {
    expect(stageAll(cmd), `${cmd} should be clean`).toBe(false);
  });
});

// ── -C into a directory: whole tree only if that directory is a work-tree top ──
// (node9Firewall#413 follow-up, code review). The command alone cannot tell
// `git -C sub add .` (a subdirectory) from `git -C myapp add .` run from the
// folder above the repository (the whole tree). The finding names the
// directory; the gate, which knows the working directory, asks the disk.

const stageAllFinding = (cmd: string) =>
  analyzeGit(cmd).findings.find((f) => f.checkId === 'commands.git-stage-all');

describe('commands.git-stage-all: -C into a directory is decided by the disk', () => {
  it.each([
    ['git -C sub add .', 'sub'],
    ['git -C packages/web add .', 'packages/web'],
    ['git -C ./docs add -- .', 'docs'],
    ['f() { git -C "site" add .; }; f', 'site'],
    ['git -C sub -C deeper add .', 'sub/deeper'],
    ['git -C sub add -A .', 'sub'],
    ['git -C myapp add .', 'myapp'],
    ['git -C sub add "*"', 'sub'],
    ['git -C sub commit -m wip .', 'sub'],
    ['git config alias.aa add && git -C sub aa .', 'sub'],
  ])('%s -> whole tree only if %s is a work-tree top', (cmd, dir) => {
    expect(stageAllFinding(cmd)?.ifWorkTreeTop, cmd).toBe(dir);
  });
  it('a finding that does not depend on the directory carries no condition', () => {
    for (const cmd of [
      'git add .',
      'git -C sub add -A',
      'git -C sub add ..',
      'git -C /srv/repo add .',
    ]) {
      const f = stageAllFinding(cmd);
      expect(f, cmd).toBeDefined();
      expect(f?.ifWorkTreeTop, cmd).toBeUndefined();
    }
  });
  it('named files under -C are no finding at all', () => {
    expect(stageAllFinding('git -C sub add src/x.ts')).toBeUndefined();
  });
});

describe('a long option shortened the way git accepts it', () => {
  // git's parse-options takes any unambiguous start of a long option for the
  // whole of it, so `--f` runs as `--force`.
  it.each([
    ['git clean --f', 'review-git-destructive'],
    ['git clean --fo -d', 'review-git-destructive'],
    ['git push --forc origin main', 'review-force-push'],
    ['git push --force-w origin main', 'review-force-push'],
    ['git push --mirr', 'review-force-push'],
    ['git push --del origin feature', 'review-git-destructive'],
    ['git reset --har HEAD~1', 'review-git-destructive'],
    ['git branch --del --forc topic', 'review-git-destructive'],
    ['git tag --del v1', 'review-git-destructive'],
    ['git checkout --forc .', 'review-git-destructive'],
    ['git worktree remove --forc /tmp/wt', 'review-git-destructive'],
    ['git restore --sou=main .', 'review-git-destructive'],
    ['git restore --sour main .', 'review-git-destructive'],
    ['git commit --no-ver -m x', 'review-git-hooks-bypass'],
    ['git push --no-veri origin main', 'review-git-hooks-bypass'],
    ['git add --al', 'review-git-stage-all'],
    ['git commit --al -m x', 'review-git-stage-all'],
  ])('%s -> %s', (cmd, rule) => {
    expect(rules(cmd)).toContain(rule);
  });

  it.each([
    'git clean --dry -f',
    'git clean --interact -f',
    'git push --dry-r --force origin main',
    'git add --pat .',
    'git push --set-upstream origin main',
    'git push --tags',
    'git restore --sta file.ts',
    'git commit --amend --no-edit',
    'git branch --list',
  ])('%s stays clean', (cmd) => {
    expect(rules(cmd)).toEqual([]);
  });

  it('a shortened value option takes the next word as its value', () => {
    // `--rep origin` is `--repo origin`: `origin` is not a refspec here.
    expect(rules('git push --rep origin :feature')).toContain('review-git-destructive');
    expect(rules('git push --rep origin main')).toEqual([]);
  });
});
