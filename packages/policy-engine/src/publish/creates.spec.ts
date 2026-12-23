import { describe, expect, it } from 'vitest';
import { classifyShellExposure } from '../exposure/shell';
import { mcpPublishCreate, shellPublishCreates } from './creates';

const one = (command: string) => {
  const all = shellPublishCreates(command);
  expect(all, command).toHaveLength(1);
  return all[0];
};
const REPO = 'github.com/acme/widget';

describe('shellPublishCreates: what counts', () => {
  it.each([
    ['gh pr create --fill', 'pull request'],
    ['gh pr new --fill', 'pull request'],
    ['gh issue create -t x -b y', 'issue'],
    ['gh issue new -t x -b y', 'issue'],
    ['/usr/bin/gh pr create --fill', 'pull request'],
    ['timeout 60 gh pr create --fill', 'pull request'],
    ['time gh pr create --fill', 'pull request'],
    ["bash -lc 'gh pr create --fill'", 'pull request'],
    ['url=$(gh pr create --fill)', 'pull request'],
    ['echo "opened $(gh issue create -t x -b y)"', 'issue'],
    ['if git push; then gh pr create --fill; fi', 'pull request'],
    ['git push -u origin HEAD 2>&1 | tail -1 && gh pr create --fill | cat', 'pull request'],
    ['gh pr create --draft=true --fill', 'pull request'],
    ['open_it() { gh pr create --fill; }; open_it', 'pull request'],
  ])('%s', (command, kind) => {
    const c = one(command);
    expect(c.kind).toBe(kind);
    expect(c.repo).toBeUndefined();
    expect(c.dirs).toEqual([]);
  });

  it.each([
    'gh pr view 7',
    'gh pr list -R acme/widget',
    'gh pr create --web',
    'gh pr create -fw',
    'gh pr create --dry-run --fill',
    'gh pr create --help',
    'gh issue comment 4 -b "gh pr create"',
    'echo "then run gh pr create --fill"',
    'git commit -m "gh pr create -R acme/widget"',
    "cat > notes.md <<'EOF'\ngh pr create --fill\nEOF",
    'gh repo create acme/widget --public',
    'gh release create v1',
    'gh api repos/acme/widget/pulls',
    'gh api -X GET repos/acme/widget/issues -f state=open',
    'gh api repos/acme/widget/issues/4/comments -f body=x',
    'gh api graphql -f query="{ viewer { login } }"',
    '',
  ])('nothing: %s', (command) => {
    expect(shellPublishCreates(command)).toEqual([]);
  });

  it('lists every create of a command, in order', () => {
    expect(
      shellPublishCreates('gh issue create -R a/one -t x -b y; gh pr create -R b/two --fill').map(
        (c) => c.repo
      )
    ).toEqual(['github.com/a/one', 'github.com/b/two']);
  });
});

describe('shellPublishCreates: the repository named', () => {
  it.each([
    'gh pr create -R acme/widget --fill',
    'gh pr create --repo acme/widget --fill',
    'gh pr create --repo=acme/widget --fill',
    'gh pr create -Racme/widget --fill',
    'gh pr create -R=acme/widget --fill',
    'gh pr create -dR acme/widget --fill',
    'gh pr -R acme/widget create --fill',
    'gh -R acme/widget pr create --fill',
    'gh --repo acme/widget pr create --fill',
    'gh --repo=acme/widget pr create --fill',
    'gh -Racme/widget pr create --fill',
    'GH_REPO=acme/widget gh api repos/{owner}/{repo}/issues -f title=x',
    'export GH_REPO=acme/widget; gh api repos/{owner}/{repo}/issues -f title=x',
    'R=acme/widget; (R=other/first); gh pr create -R $R --fill',
    'R=acme/widget; if [ -f x ]; then T=a; else T=b; fi; gh pr create -R $R -t $T',
    'if [ -f x ]; then R=acme/widget; gh pr create -R $R --fill; fi',
    'export GH_REPO=other/first; export GH_REPO=acme/widget; gh pr create --fill',
    "eval 'R=acme/widget'; gh pr create -R $R --fill",
    'R=other/first; f() { gh pr create -R $R --fill; }; R=acme/widget; f',
    'f() { local R=other/first; }; R=acme/widget; f; gh pr create -R $R --fill',
    'f() { gh pr create -R $R --fill; }; R=acme/widget f',
    'f() { export GH_REPO=acme/widget; }; f; gh pr create --fill',
    'sudo -E gh pr create -R acme/widget --fill',
    'f() { gh pr create --fill; }; GH_REPO=acme/widget f',
    'gh api $FLAGS repos/acme/widget/issues -f title="$T"',
    'gh pr create --repo https://github.com/Acme/Widget.git --fill',
    'gh pr create --repo github.com/acme/widget --fill',
    'gh pr create -R other/first -R acme/widget --fill',
    'gh pr create --title "-R other/first" -R acme/widget -b x',
    'GH_REPO=acme/widget gh pr create --fill',
    'env GH_REPO=acme/widget gh pr create --fill',
    'export GH_REPO=acme/widget && gh pr create --fill',
    'GH_REPO=acme/widget; export GH_REPO; gh pr create --fill',
    'GH_REPO=other/first gh pr create --fill -R acme/widget',
    'R=acme/widget; gh pr create -R "$R" --fill',
    'OWNER=acme\ngh pr create --repo $OWNER/widget --fill',
    'cd /tmp && R=acme/widget && gh pr create -R $R --fill',
    'cd /tmp && O=acme && gh pr create -R "$O/widget" --fill',
    'gh repo set-default acme/widget && gh pr create --fill',
    'gh api repos/acme/widget/pulls -f title=x -f head=b -f base=main',
    'gh api -XPOST /repos/acme/widget/pulls --input pr.json',
    'gh api https://api.github.com/repos/acme/widget/pulls -f title=x',
  ])('%s', (command) => {
    expect(one(command).repo).toBe(REPO);
  });

  it.each([
    'gh pr create -R "$(cat repo.txt)" --fill',
    'gh pr create -R "$UNSET" --fill',
    'cd /tmp && R=acme/widget && R=$(cat r) && gh pr create -R $R --fill',
    'GH_REPO=$(cat r) gh pr create --fill',
    'gh repo fork --remote && gh pr create --fill',
    'gh api "repos/$OWNER/widget/issues" -f title=x',
    'gh api repos/$REPO/pulls -f title=x -f head=b -f base=main',
    'gh api "$API/issues" -f title=x',
    'gh api -X "$M" repos/$REPO/issues',
    'gh api --hostname $H repos/acme/widget/issues -f title=x',
    'gh api graphql -f query="mutation { createIssue(input: { repositoryId: \\"$ID\\" }) { issue { id } } }"',
    'git remote add upstream https://github.com/a/b && gh pr create --fill',
    'gh pr create --fill $EXTRA',
    // Which of the values the call gets is not known.
    'if [ -f x ]; then R=a/one; else R=b/two; fi; gh pr create -R "$R" --fill',
    'R=a/one; if [ -f x ]; then R=b/two; fi; gh pr create -R $R --fill',
    '[ -f x ] || R=b/two; gh pr create -R $R --fill',
    'case $x in 1) export GH_REPO=a/one ;; esac; gh pr create --fill',
    'if [ -f x ]; then gh repo set-default a/one; fi; gh pr create --fill',
    'r=a/one; for r in b/two c/three; do gh issue create -R $r -t x; done',
    'R=a/one; read -r R < f; gh pr create -R $R --fill',
    `gh api graphql -f query='mutation { createPullRequest(input: {}) { clientMutationId } }'`,
  ])('named, not readable: %s', (command) => {
    expect(one(command).repo).toBeNull();
  });

  it.each([
    '(export GH_REPO=a/one; true); gh pr create --fill',
    'export GH_REPO=a/one; unset GH_REPO; gh pr create --fill',
    "sh -c 'export GH_REPO=a/one'; gh pr create --fill",
    'export GH_REPO=a/one | cat; gh pr create --fill',
    'export GH_REPO=a/one; env -u GH_REPO gh pr create --fill',
  ])('a value the call does not get: %s', (command) => {
    expect(one(command).repo).toBeUndefined();
  });

  it.each([
    'unset GH_REPO; gh pr create --fill',
    'env -u GH_REPO gh pr create --fill',
    'env -i gh pr create --fill',
    'GH_REPO= gh pr create --fill',
    'unset GH_REPO; gh api repos/{owner}/{repo}/issues -f title=x',
  ])('the one in the environment is cleared: %s', (command) => {
    expect(one(command)).toMatchObject({ noEnvRepo: true });
  });

  it.each([
    'gh api repos/$REPO/issues/$N/comments -f body=x',
    'gh api repos/$REPO/issues -X PATCH -f title=x',
    'gh api repos/$REPO/issues',
    'gh api "$URL" -f title=x',
    'f() { f; }; f',
  ])('opens nothing that can be named: %s', (command) => {
    expect(shellPublishCreates(command)).toEqual([]);
  });

  it('functions that call each other many times end quickly', () => {
    const names = Array.from({ length: 30 }, (_, i) => `f${i}`);
    const text = names.map((n, i) => `${n}() { f${i + 1}; f${i + 1}; }`).join('\n');
    const t0 = performance.now();
    shellPublishCreates(`${text}\nf30() { gh pr create --fill; }\nf0`);
    expect(performance.now() - t0).toBeLessThan(2000);
  });

  it('a value that cannot be read is no repository when its flag takes it', () => {
    expect(one('gh pr create --title "$T" --body "$(cat body.md)"').repo).toBeUndefined();
    expect(one('gh issue create --type "$T" -t x -b y').repo).toBeUndefined();
  });

  it('the placeholders of gh api are the repository gh picks', () => {
    expect(one('gh api repos/{owner}/{repo}/issues -f title=x').repo).toBeUndefined();
  });

  it('another host', () => {
    expect(one('GH_HOST=git.acme.example gh pr create -R acme/widget --fill')).toMatchObject({
      host: 'git.acme.example',
      repo: 'git.acme.example/acme/widget',
    });
    expect(one('gh api --hostname git.acme.example repos/acme/widget/issues -f title=x').repo).toBe(
      'git.acme.example/acme/widget'
    );
  });
});

describe('shellPublishCreates: the folder', () => {
  it.each<[string, string[] | null]>([
    ['cd /srv/app && gh pr create --fill', ['/srv/app']],
    ['cd sub && gh pr create --fill', ['./sub']],
    ['cd ../lib && cd inner; gh pr create --fill', ['../lib', './inner']],
    ['W=/srv/app; cd "$W" && gh pr create --fill', ['/srv/app']],
    ['cd ~/app && gh pr create --fill', ['~/app']],
    ['cd /srv/app || exit 1; gh pr create --fill', ['/srv/app']],
    ['cd /srv/app 2>/dev/null && gh pr create --fill', ['/srv/app']],
    ['(cd /srv/app && gh pr create --fill)', ['/srv/app']],
    ['(cd /srv/app && git push); gh pr create --fill', []],
    ['cd /srv/app & gh pr create --fill', []],
    ['U=$(cd /srv/app && gh pr create --fill)', ['/srv/app']],
    ['env -C /srv/app gh pr create --fill', ['/srv/app']],
    [`cd /srv/app && sh -c 'gh pr create --fill'`, ['/srv/app']],
    ['cd "$(mktemp -d)" && gh pr create --fill', null],
    ['test -d a || cd b; gh pr create --fill', null],
    ['if [ -d a ]; then cd a; fi; gh pr create --fill', null],
    ['cd - && gh pr create --fill', null],
    ['pushd a && popd && gh pr create --fill', null],
    ['if cd /srv/app; then gh pr create --fill; fi', ['/srv/app']],
    ['if cd a; then ls; else gh pr create --fill; fi', null],
    ['if cd a; then ls; elif true; then gh pr create --fill; fi', null],
    ['if git push; then gh pr create --fill; fi', []],
    ['while cd /srv/app; do gh pr create --fill; break; done', ['/srv/app']],
    ['until cd a; do gh pr create --fill; done', null],
    ['go() { cd /srv/app; }; go; gh pr create --fill', ['/srv/app']],
    ['go() { cd /srv/app; }; (go); gh pr create --fill', []],
    ['f() { gh pr create --fill; }; cd /srv/app; f', ['/srv/app']],
    ['f() { gh pr create --fill; }; g() { f; }; cd /srv/app && g', ['/srv/app']],
    // Which body runs, or whether one does, is not known.
    ['if [ -f x ]; then f() { cd a; }; else f() { cd b; }; fi; f; gh pr create --fill', null],
    ['f() { gh pr create --fill; }; trap f EXIT', null],
  ])('%s', (command, dirs) => {
    expect(one(command).dirs).toEqual(dirs);
  });
});

describe('shellPublishCreates: a command the parser rejects', () => {
  const body = '--body "The \\`ok\\` and `split_line()` drop the last cell"';
  it('code in backticks in the body does not hide the call', () => {
    expect(one(`gh issue create -R acme/widget --title "Fix" ${body}`).repo).toBe(REPO);
    const moved = one(`cd /srv/app && gh issue create --title "Fix" ${body}`);
    expect(moved.dirs).toEqual(['/srv/app']);
    expect(moved.repo).toBeUndefined();
    expect(one(`gh issue create --title "Fix" ${body} --repo acme/widget`).repo).toBe(REPO);
  });

  it('another syntax the parser rejects: read from the text', () => {
    const broken = 'echo ${ x}';
    expect(one(`gh pr create -R acme/widget --fill\n${broken}`).repo).toBe(REPO);
    const moved = one(`cd /x && gh pr create --fill\n${broken}`);
    expect(moved.dirs).toBeNull();
    expect(moved.repo).toBeUndefined();
    expect(one(`gh pr create --fill --repo "$X"\n${broken}`).repo).toBeNull();
    expect(shellPublishCreates(`echo "gh pr create --fill"\n${broken}`)).toEqual([]);
  });

  it('an unclosed heredoc is closed as bash closes it, and the command is read', () => {
    // node9Firewall#518: no longer a command the parser rejects.
    const moved = one('cd /x && gh pr create --fill\ncat <<EOF');
    expect(moved.dirs).toEqual(['/x']);
  });

  it('stays quick on a long body', () => {
    const long = '`a()` text '.repeat(15_000);
    const t0 = performance.now();
    expect(one(`gh issue create -R acme/widget -t x -b "${long}"`).repo).toBe(REPO);
    expect(performance.now() - t0).toBeLessThan(4_000);
  });
});

describe('shellPublishCreates: a function that hands its words on', () => {
  const THEM = 'github.com/them/lib';
  it.each([
    'gh() { command gh "$@"; }; gh pr create -R them/lib',
    'gh() { GH_TOKEN=x command gh "$@"; }; gh pr create -R them/lib',
    'retry() { for i in 1 2 3; do "$@" && return; done; }; retry gh pr create -R them/lib',
    'open_in() { gh pr create -R "$1" --fill; }; open_in them/lib',
    'mk() { gh pr create "${@:2}"; }; mk x -R them/lib',
    'a() { "$@"; }; b() { a gh "$@"; }; b pr create -R them/lib',
    // More words than $1..$9 name, with the repository last.
    'run() { "$@"; }; run gh pr create -t a -b b -B main -H x -l y -R them/lib',
    'if test -x /opt/gh; then gh() { /opt/gh "$@"; }; fi; gh pr create -R them/lib',
  ])('%s', (command) => {
    expect(shellPublishCreates(command).map((c) => c.repo)).toContain(THEM);
  });

  it('the folder a function named cd goes to', () => {
    for (const cd of ['cd() { builtin cd "$@"; }; cd', 'cd() { command cd "$1" && ls; }; cd'])
      expect(one(`${cd} /srv/them && gh pr create`).dirs).toEqual(['/srv/them']);
    expect(one('builtin cd /srv/them; gh pr create').dirs).toEqual(['/srv/them']);
  });

  it('the words belong to one call, and a body that moves them is not guessed', () => {
    const f = 'f() { gh pr create -R "$1"; };';
    const repos = (c: string) => shellPublishCreates(c).map((x) => x.repo);
    expect(repos(`${f} f a/b; f c/d`)).toEqual(['github.com/a/b', 'github.com/c/d']);
    expect(one(`${f} g() { f c/d; }; g a/b`).repo).toBe('github.com/c/d');
    expect(one('f() { shift; gh pr create -R "$1"; }; f a/b c/d').repo).toBeNull();
    expect(one('f() { :; }; f a/b; gh pr create -R "$1"').repo).toBeNull();
  });

  it('a shell started inside a function has words of its own', () => {
    const inner = 'gh pr create -R "$1"';
    for (const start of [
      `sh -c '${inner}' _ them/lib`,
      `bash -s them/lib <<'E'\n${inner}\nE\n`,
      `printf '${inner}' > up.sh; bash up.sh them/lib`,
    ])
      for (const c of shellPublishCreates(`f() { ${start}; }; f me/lib`.replace('\n;', '\n')))
        expect(c.repo, start).toBeNull();
    // `eval` and a subshell are the same shell.
    expect(one(`f() { eval '${inner}'; }; f me/lib`).repo).toBe('github.com/me/lib');
    expect(one(`f() { (${inner}); }; f me/lib`).repo).toBe('github.com/me/lib');
  });

  it('an unquoted word with spaces is several words', () => {
    const more = '"--label bug --repo them/lib"';
    expect(one(`f() { gh issue create -t "$1" $2; }; f a ${more}`).repo).toBe(
      'github.com/them/lib'
    );
    expect(one(`X=${more}; gh issue create -t a $X`).repo).toBe('github.com/them/lib');
    // Quoted, it is one: the title.
    expect(one(`T=${more}; gh issue create -t "$T"`).repo).toBeUndefined();
  });

  it('a call with no words adds none', () => {
    expect(one('f() { gh pr create "$@"; }; f').repo).toBeUndefined();
    expect(one('f() { "$@" gh pr create -R them/lib; }; f').repo).toBe('github.com/them/lib');
  });

  it('a function that runs something else opens nothing', () => {
    expect(shellPublishCreates('gh() { echo "$@"; }; gh pr create')).toEqual([]);
  });
});

describe('shellPublishCreates: a call that clears GH_REPO', () => {
  it.each([
    'env -i gh pr create',
    'env - gh pr create',
    'env -i PATH=/bin gh pr create',
    'env -u GH_REPO gh pr create',
    'env -uGH_REPO gh pr create',
    'env --unset=GH_REPO gh pr create',
    'env --unset GH_REPO gh pr create',
    'timeout 60 env -u GH_REPO gh pr create',
    'command env -i gh pr create',
  ])('%s', (command) => expect(one(command).noEnvRepo).toBe(true));

  it.each(['env -u GH_TOKEN gh pr create', 'env A=1 gh pr create', 'sudo -u GH_REPO gh pr create'])(
    'and one that does not: %s',
    (command) => expect(one(command).noEnvRepo).toBeUndefined()
  );

  it('a value set after it was cleared counts', () => {
    expect(one('env -u GH_REPO GH_REPO=them/lib gh pr create').repo).toBe('github.com/them/lib');
  });
});

describe('mcpPublishCreate', () => {
  const args = { owner: 'Acme', repo: 'widget', title: 'x' };
  it('reads the GitHub server tools', () => {
    expect(mcpPublishCreate('create_pull_request', 'github', args)).toMatchObject({
      kind: 'pull request',
      repo: REPO,
    });
    expect(mcpPublishCreate('create_issue', 'github', args)?.kind).toBe('issue');
    expect(
      mcpPublishCreate('issue_write', 'plugin_x_github', { ...args, method: 'create' })?.repo
    ).toBe(REPO);
  });
  it('leaves the rest alone', () => {
    expect(mcpPublishCreate('issue_write', 'github', { ...args, method: 'update' })).toBeNull();
    expect(mcpPublishCreate('list_issues', 'github', args)).toBeNull();
    expect(mcpPublishCreate('create_issue', 'linear', { title: 'x' })).toBeNull();
    expect(mcpPublishCreate('create_issue', 'gitea', args)).toBeNull();
    expect(mcpPublishCreate('create_issue', 'github', null)).toBeNull();
  });
});

describe('the exposure reader sees the same calls', () => {
  it('gh pr new is a send, and -Ro/n names its repository', () => {
    expect(classifyShellExposure('gh pr new --fill').sends).toBe(true);
    expect(classifyShellExposure('gh pr create -Racme/widget --fill').repos).toEqual([REPO]);
  });
});
