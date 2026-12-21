import { describe, expect, it } from 'vitest';
import { shellPublicUploads, shellPublishCreates } from './creates';
import { mcpPublicUpload, type PublicUpload } from './uploads';

const one = (command: string): PublicUpload => {
  const all = shellPublicUploads(command);
  expect(all, command).toHaveLength(1);
  return all[0];
};

describe('a new gist', () => {
  it.each<[string, boolean | null, string[]]>([
    ['gh gist create report.md --public', true, ['report.md']],
    ['gh gist create report.md -p', true, ['report.md']],
    ['gh gist create report.md --public=true', true, ['report.md']],
    ['gh gist create -wp report.md', true, ['report.md']],
    ['gh gist new report.md -p', true, ['report.md']],
    ['gh gist create report.md', false, ['report.md']],
    ['gh gist create report.md --public=false', false, ['report.md']],
    ['gh gist create -d "a public note" docs/a.md ./b.md', false, ['a.md', 'b.md']],
    ['gh gist create *.md', false, ['*.md']],
    ["bash -lc 'gh gist create a.md -p'", true, ['a.md']],
    ['sudo gh gist create a.md', false, ['a.md']],
    ['env GH_TOKEN=x gh gist create a.md', false, ['a.md']],
    ['timeout 60 gh gist create a.md', false, ['a.md']],
    ['url=$(gh gist create a.md -p)', true, ['a.md']],
    ['gh gist create a.md -d "`f()`"', false, ['a.md']],
    ['F=a.md; gh gist create "$F"', false, ['a.md']],
  ])('%s', (command, open, files) => {
    const u = one(command);
    expect(u).toMatchObject({ what: 'gist', via: 'gh gist create', public: open, files });
    expect(u.unseen).toBeUndefined();
    expect(u.piped).toBeUndefined();
  });

  it('says when the text comes from another command', () => {
    for (const c of [
      'cat notes.md | gh gist create -p -',
      'cat notes.md | gh gist create -p',
      "gh gist create -p -f a.md - <<'EOF'\nhello\nEOF",
    ])
      expect(one(c), c).toMatchObject({ public: true, files: [], piped: true });
  });

  it('says when a name cannot be read, and does not guess whether it is listed', () => {
    for (const c of [
      'for f in a.md b.md; do gh gist create "$f"; done',
      'gh gist create "$(ls | head -1)"',
      'ls *.md | xargs gh gist create',
      'find . -name "*.md" -exec gh gist create {} \\;',
      'ls | xargs -I{} gh gist create {}',
    ]) {
      const u = one(c);
      expect(u, c).toMatchObject({ files: [], unseen: true });
      expect(u.piped, c).toBeUndefined();
    }
    expect(one('gh gist create "$(ls | head -1)"').public).toBeNull();
    expect(one('gh gist create "$(ls | head -1)" --public').public).toBe(true);
  });
});

describe('an existing gist', () => {
  it.each<[string, string[]]>([
    ['gh gist edit abc123 --add report.md', ['report.md']],
    ['gh gist edit abc123 -a report.md', ['report.md']],
    ['gh gist edit abc123 --add=docs/report.md', ['report.md']],
    ['gh gist edit abc123 report.md', ['report.md']],
    ['gh gist edit https://gist.github.com/me/abc123 -f a.md report.md', ['report.md']],
  ])('%s', (command, files) => {
    expect(one(command)).toMatchObject({
      what: 'gist',
      via: 'gh gist edit',
      public: null,
      existing: true,
      gist: 'abc123',
      files,
    });
  });
});

describe('a push to a gist', () => {
  const URL = 'https://gist.github.com/abc123.git';
  it.each<[string, string[] | null]>([
    [`git push ${URL} main`, []],
    ['git push git@gist.github.com:abc123.git HEAD', []],
    [`git push --repo ${URL}`, []],
    [`git -C shots push ${URL}`, ['./shots']],
    [`cd shots && git push ${URL}`, ['./shots']],
    [
      `git clone ${URL} && cp a.png abc123/ && cd abc123 && git add . && git commit -m x && git push`,
      ['./abc123'],
    ],
    [
      `git clone ${URL} /tmp/g && cd /tmp/g && git add -A && git commit -qm x && git push origin HEAD`,
      ['/tmp/g'],
    ],
    [`git clone ${URL} g; cp *.png g/; git -C g push`, ['./g']],
    ['gh gist clone abc123 g && cd g && git push', ['./g']],
    ['gh gist clone abc123 && git -C abc123 push', ['./abc123']],
    [`T=$(mktemp -d); git clone ${URL} "$T"; cd "$T"; git push`, null],
    [`git remote add shots ${URL} && git push shots main`, []],
    [`git remote set-url origin ${URL}; git push`, []],
    [`git config remote.origin.url ${URL} && git push -u origin main`, []],
  ])('%s', (command, dirs) => {
    expect(one(command)).toEqual({
      what: 'gist',
      via: 'git push',
      public: null,
      existing: true,
      files: [],
      gist: 'abc123',
      dirs,
    });
  });

  it('leaves an address only the git settings hold to the host', () => {
    for (const c of ['git push', 'git push origin main', 'cd g && git push -u origin HEAD']) {
      const u = one(c);
      expect(u.gist, c).toBeUndefined();
      expect(u.remote, c).toBeDefined();
    }
    expect(one('cd g && git push').remote?.dirs).toEqual(['./g']);
    // A rewrite in the settings may turn any address into a gist's.
    expect(one('git push shots:abc123').remote?.urls).toEqual(['shots:abc123']);
  });

  it('is silent when the command itself says the push goes elsewhere', () => {
    for (const c of [
      `git clone ${URL} g && git clone https://github.com/acme/app.git && cd app && git push`,
      'git remote add up https://github.com/acme/app.git && git push up main',
      `git push --dry-run ${URL}`,
      `git remote add shots ${URL}`,
      `git clone ${URL}`,
      `git -C g pull ${URL}`,
    ])
      expect(shellPublicUploads(c), c).toEqual([]);
  });
});

describe('the API', () => {
  it.each<[string, Partial<PublicUpload>]>([
    [
      "gh api gists -F public=true -f 'files[a.md][content]=hi'",
      { what: 'gist', public: true, files: ['a.md'] },
    ],
    [
      "gh api /gists -f 'files[a.md][content]=hi'",
      { what: 'gist', public: false, files: ['a.md'] },
    ],
    ['gh api gists --input body.json', { what: 'gist', public: null, unseen: true }],
    [
      `gh api gists --input - <<'EOF'\n{"public":true,"files":{"a.md":{"content":"x"}}}\nEOF`,
      { what: 'gist', public: true, files: ['a.md'] },
    ],
    [
      "gh api -X PATCH gists/abc123 -f 'files[a.md][content]=hi'",
      { what: 'gist', public: null, existing: true, gist: 'abc123', files: ['a.md'] },
    ],
    [
      'curl -d @body.json https://api.github.com/gists',
      { what: 'gist', via: 'curl', public: null, unseen: true },
    ],
    [
      `curl -H "Authorization: token $T" -X POST https://api.github.com/gists -d '{"public":false,"files":{"a.md":{"content":"x"}}}'`,
      { what: 'gist', public: false, files: ['a.md'] },
    ],
    [
      'gh api user/repos -f name=widget',
      { what: 'repository', via: 'gh api', public: true, repo: 'widget' },
    ],
    [
      'gh api -X POST orgs/acme/repos -f name=widget -F private=false',
      { what: 'repository', public: true, repo: 'acme/widget' },
    ],
    ['gh api user/repos --input body.json', { what: 'repository', public: null, repo: null }],
    [
      'gh api -X PATCH repos/acme/widget -F private=false',
      { what: 'repository', public: true, existing: true, repo: 'acme/widget' },
    ],
    [
      'gh api -X PATCH repos/acme/widget -f visibility=public',
      { what: 'repository', public: true, existing: true, repo: 'acme/widget' },
    ],
    [
      `curl -X PATCH https://api.github.com/repos/acme/widget -d '{"private": false}'`,
      { what: 'repository', via: 'curl', public: true, existing: true, repo: 'acme/widget' },
    ],
    [
      `gh api graphql -f query='mutation { createRepository(input: {name: "w", visibility: PUBLIC}) { clientMutationId } }'`,
      { what: 'repository', public: true, repo: null },
    ],
    // Around a part that cannot be read, the rest is still read.
    [
      'gh api gists -F public=true -f "files[a.md][content]=$(cat a.md)"',
      { what: 'gist', public: true, files: ['a.md'] },
    ],
    [
      'gh api gists -f "files[$N][content]=x" -f public=false',
      { public: false, files: [], unseen: true },
    ],
    ['gh api gists -f "$FIELD" -f "files[a.md][content]=x"', { public: null, files: ['a.md'] }],
    [
      `curl https://api.github.com/gists -d "{\\"public\\":true,\\"files\\":{\\"a.md\\":{\\"content\\":$(jq -Rs . a.md)}}}"`,
      { what: 'gist', public: true, files: ['a.md'] },
    ],
    [
      'gh api -X PATCH repos/acme/widget -f description="$D" -F private=false',
      { what: 'repository', public: true, repo: 'acme/widget' },
    ],
    [
      'gh api -X PATCH "repos/$OWNER/$NAME" -F private=false',
      { what: 'repository', public: true, repo: null },
    ],
    // A change that may say it where node9 cannot read.
    [
      'gh api -X PATCH repos/acme/widget --input b.json',
      { what: 'repository', public: null, existing: true, repo: 'acme/widget' },
    ],
    [
      'curl -X PATCH https://api.github.com/repos/acme/widget -d @b.json',
      { what: 'repository', public: null, existing: true, repo: 'acme/widget' },
    ],
    ['gh api -X PATCH repos/acme/widget -F private="$P"', { public: null, existing: true }],
    ['gh api user/repos -f name=widget -F private="$P"', { public: null, repo: 'widget' }],
  ])('%s', (command, want) => {
    expect(one(command)).toMatchObject(want);
  });
});

describe('where the call hides', () => {
  it('every action of a find is read', () => {
    expect(one("find . -name '*.md' -exec cat {} \\; -exec gh gist create {} \\;")).toMatchObject({
      what: 'gist',
      files: [],
      unseen: true,
    });
    expect(
      shellPublicUploads(
        'find . -exec gh gist create {} -p \\; -exec bash -c "gh gist create a.md" \\;'
      )
    ).toMatchObject([{ public: true }, { public: false, files: ['a.md'] }]);
  });

  it.each([
    "printf 'gh gist create a.md -p\\n' > up.sh; bash up.sh",
    "cat > ./up.sh <<'EOF'\n#!/bin/sh\ngh gist create a.md -p\nEOF\nchmod +x up.sh && ./up.sh",
    "echo 'gh gist create a.md -p' | tee up.sh && . ./up.sh",
    "echo 'cd x' > up.sh; echo 'gh gist create a.md -p; bash up.sh' >> up.sh; sh up.sh",
  ])('a script the command writes and runs: %j', (command) => {
    expect(one(command)).toMatchObject({ what: 'gist', public: true, files: ['a.md'] });
  });

  it('a script that is only written, or another one that runs, is not read', () => {
    for (const c of [
      "printf 'gh gist create a.md -p\\n' > up.sh",
      "printf 'gh gist create a.md -p\\n' > up.sh; bash other.sh; cat up.sh",
    ])
      expect(shellPublicUploads(c), c).toEqual([]);
    // Pull requests are read from the command itself, as before.
    expect(shellPublishCreates("echo 'gh pr create -t x' > up.sh; bash up.sh")).toEqual([]);
  });

  it('the text of a flag is no --help', () => {
    expect(one('gh gist create a.md -d "--help"')).toMatchObject({ files: ['a.md'] });
    expect(one('gh repo create w --public -d --help')).toMatchObject({ repo: 'w' });
  });

  it('the server in the address of the repository decides', () => {
    expect(one('gh repo edit github.com/acme/w --visibility public').anyHost).toBeUndefined();
    expect(one('gh repo edit acme/w --visibility public').anyHost).toBe(true);
    expect(
      one('GH_HOST=git.acme.example gh repo edit github.com/acme/w --visibility public')
    ).toBeDefined();
    for (const c of [
      'gh repo edit git.acme.example/acme/w --visibility public',
      'gh repo create https://git.acme.example/acme/w --public',
      'gh api https://git.acme.example/api/v3/gists -F public=true',
    ])
      expect(shellPublicUploads(c), c).toEqual([]);
  });
});

describe('a repository made public', () => {
  it.each<[string, Partial<PublicUpload>]>([
    ['gh repo create widget --public', { repo: 'widget' }],
    ['gh repo new acme/widget --public', { repo: 'acme/widget' }],
    ['gh repo create --public --source=. --push', { repo: null, pushes: true }],
    ['gh repo create --public -s ./widget --push', { repo: 'widget', pushes: true }],
    ['gh repo edit --visibility public', { existing: true }],
    ['gh repo edit acme/widget --visibility=public', { repo: 'acme/widget', existing: true }],
    [
      'gh repo edit acme/widget --visibility public --accept-visibility-change-consequences',
      { repo: 'acme/widget', existing: true },
    ],
  ])('%s', (command, want) => {
    expect(one(command)).toMatchObject({ what: 'repository', public: true, files: [], ...want });
  });
});

describe('nothing is made public', () => {
  it.each([
    'gh gist list --public',
    'gh gist view abc123',
    'gh gist clone abc123',
    'gh gist delete abc123',
    'gh gist rename abc123 a.md b.md',
    'gh gist edit abc123 --desc "new words"',
    'gh gist edit abc123 --remove a.md',
    'gh gist create --help',
    'gh repo create widget --private',
    'gh repo create widget --internal --push -s .',
    'gh repo create widget --private -d "--public later"',
    'gh repo edit --visibility private',
    'gh repo edit --description "public"',
    'gh repo view --json visibility',
    'gh api gists',
    'gh api gists/abc123',
    'gh api -X DELETE gists/abc123',
    'gh api -X POST gists/abc123/comments -f body=hi',
    'gh api -X PATCH gists/abc123 -f description=hi',
    'gh api user/repos --paginate',
    'gh api user/repos -f name=widget -F private=true',
    'gh api orgs/acme/repos -f name=widget -f visibility=internal',
    'gh api -X PATCH repos/acme/widget -f description=x',
    'gh api -X PATCH repos/acme/widget -F private=true',
    'gh api -X PATCH repos/acme/widget/issues/3 -f state=closed',
    'curl https://api.github.com/gists/public',
    'curl -G https://api.github.com/gists -d per_page=5',
    'curl -s --get --data per_page=5 https://api.github.com/gists',
    'gh gist create --help a.md',
    'gh repo edit --help --visibility public',
    'gh api -X PATCH repos/acme/widget -f description="$D"',
    `gh api -X PATCH repos/acme/widget --input - <<'EOF'\n{"has_wiki":false}\nEOF`,
    'curl -X PATCH https://api.github.com/repos/acme/widget -d \'{"has_wiki":false}\'',
    'curl -s https://api.github.com/users/acme/gists',
    // A company's own server.
    'gh api --hostname git.acme.example gists -F public=true',
    'GH_HOST=git.acme.example gh gist create a.md -p',
    'git push https://github.com/acme/app.git main --dry-run',
    // Text about a command.
    'git commit -m "gh gist create a.md --public"',
    'echo "gh repo edit --visibility public"',
    "cat > notes.md <<'EOF'\ngh gist create a.md -p\nEOF",
    'grep -rn "gh gist create" .',
  ])('%s', (command) => {
    expect(shellPublicUploads(command)).toEqual([]);
  });
});

it('reads the text of a command no parser takes', () => {
  expect(shellPublicUploads('gh gist create a.md --public && if')).toMatchObject([
    { what: 'gist', public: true, unseen: true, dirs: null },
  ]);
});

describe('the GitHub MCP server', () => {
  it.each<[string, object, Partial<PublicUpload> | null]>([
    [
      'create_gist',
      { filename: 'a.md', content: 'x', public: true },
      { what: 'gist', public: true, files: ['a.md'] },
    ],
    ['create_gist', { filename: 'a.md', content: 'x' }, { public: false, files: ['a.md'] }],
    [
      'update_gist',
      { gist_id: 'abc123', filename: 'a.md', content: 'x' },
      { public: null, existing: true, gist: 'abc123', files: ['a.md'] },
    ],
    ['update_gist', { gist_id: 'abc123', description: 'x' }, null],
    [
      'create_repository',
      { name: 'widget', private: false, organization: 'acme' },
      { what: 'repository', public: true, repo: 'acme/widget' },
    ],
    ['create_repository', { name: 'widget' }, { public: null, repo: 'widget' }],
    ['create_repository', { name: 'widget', private: true }, null],
    ['list_gists', {}, null],
  ])('%s %j', (tool, args, want) => {
    const got = mcpPublicUpload(tool, 'github', args);
    if (want === null) expect(got).toBeNull();
    else expect(got).toMatchObject(want);
  });
  it('leaves the same names on another forge alone', () => {
    expect(mcpPublicUpload('create_repository', 'gitea', { name: 'widget' })).toBeNull();
  });
  it('a repository of a container registry or another code host is not one of GitHub', () => {
    for (const server of ['aws-ecr', 'dockerhub', 'azure-devops'])
      expect(mcpPublicUpload('create_repository', server, { name: 'widget' }), server).toBeNull();
    for (const server of ['github', 'plugin_github_github', 'GitHub-MCP', 'gh', ''])
      expect(mcpPublicUpload('create_repository', server, { name: 'w' }), server).not.toBeNull();
  });
});

describe('a long run of one character', () => {
  const N = 100_000;
  // Each of these took seconds with an expression whose
  // time grows with the square of the run.
  it.each<[string, () => unknown, unknown]>([
    [
      'slashes in a file name',
      () => shellPublicUploads(`gh gist create ${'/'.repeat(N)}x`)[0].files,
      ['x'],
    ],
    [
      'question marks in an API path',
      () => shellPublicUploads(`gh api 'gists${'?'.repeat(N)}\n' -f a=b`).length,
      1,
    ],
    [
      'spaces in a command that does not parse',
      () => shellPublicUploads(`${' '.repeat(N)}x gh gist create a.md; if`),
      [],
    ],
    [
      'the same for a pull request',
      () => shellPublishCreates(`${' '.repeat(N)}x gh pr create; if`),
      [],
    ],
  ])('%s is read in linear time', (_, read, want) => {
    const t0 = process.cpuUsage().user;
    expect(read()).toEqual(want);
    expect((process.cpuUsage().user - t0) / 1000).toBeLessThan(2000);
  });
});

describe('found in the review before the release', () => {
  const gists = (c: string) => shellPublicUploads(c).map((u) => u.gist ?? null);

  it.each([
    'git push "https://x-access-token:$(some-helper)@gist.github.com/abc.git" HEAD:main',
    'git push https://$T@gist.github.com/me/abc main',
    'git clone "https://x:$T@gist.github.com/abc.git" && cd abc && git push',
    'git remote add g "https://$T@gist.github.com/abc.git" && git push g main',
    'git remote set-url origin "https://x:$T@gist.github.com/abc.git" && git push',
    'git config remote.origin.url "https://$T@gist.github.com/abc.git" && git push',
    'git push $FLAGS https://gist.github.com/abc.git',
  ])('a part of the address known only at run time: %s', (c) => {
    expect(gists(c)).toEqual(['abc']);
  });

  it('a gist whose id cannot be read has no id on the card', () => {
    expect(gists('git push "https://gist.github.com/$ID.git" main')).toEqual([null]);
    expect(gists('git clone git@gist.github.com:$ID.git g && cd g && git push')).toEqual([null]);
  });

  it.each([
    'git push "https://$T@github.com/acme/app.git"',
    'git push "https://$HOST/acme/app"',
    'git remote add o "https://$T@github.com/acme/app.git" && git push o main',
  ])('another address stays quiet: %s', (c) => {
    expect(shellPublicUploads(c)).toEqual([]);
  });

  it.each([
    'env -i git push https://gist.github.com/abc.git',
    'sudo -E git push https://gist.github.com/abc.git',
    'sudo -E curl https://api.github.com/gists -d @a.json',
  ])('behind a wrapper flag with no value: %s', (c) => {
    expect(shellPublicUploads(c)).toHaveLength(1);
  });

  it('a user named git is not the program', () => {
    expect(shellPublicUploads('sudo -u git gh gist create a.md')).toHaveLength(1);
    expect(shellPublicUploads('sudo -u git bash -c "gh gist create a.md"')).toHaveLength(1);
  });

  it('a remote belongs to the folder it was written in', () => {
    const app = 'cd app && git remote add origin https://github.com/acme/app.git && git push';
    const [other, ...more] = shellPublicUploads(`${app}; cd ../shots && git push origin main`);
    // The host reads the settings of the second folder.
    expect(other.remote?.dirs).toEqual(['./app', '../shots']);
    expect(more).toEqual([]);
    const shots = 'cd shots && git remote add origin https://gist.github.com/abc.git && git push';
    const both = shellPublicUploads(`${shots}; cd ../app && git push origin main`);
    expect(both.map((u) => [u.gist, u.remote?.dirs])).toEqual([
      ['abc', undefined],
      [undefined, ['./shots', '../app']],
    ]);
  });

  it('a repository created through GraphQL, by gh and by curl', () => {
    const query = (v: string) =>
      `mutation{createRepository(input:{name:\\"x\\",visibility:${v}}){clientMutationId}}`;
    const curl = (v: string) => `curl https://api.github.com/graphql -d '{"query":"${query(v)}"}'`;
    expect(shellPublicUploads(curl('PUBLIC'))[0]).toMatchObject({
      what: 'repository',
      via: 'curl',
    });
    expect(shellPublicUploads(curl('PRIVATE'))).toEqual([]);
    const stdin = `gh api graphql --input - <<'E'\n{"query":"${query('PUBLIC')}"}\nE`;
    expect(shellPublicUploads(stdin)[0]).toMatchObject({ what: 'repository', via: 'gh api' });
  });
});

describe('a gist set up in one folder and pushed from below it', () => {
  const gists = (c: string) => shellPublicUploads(c).map((u) => u.gist ?? null);
  const ADD = 'git remote add g https://gist.github.com/abc.git';

  it.each([
    `${ADD} && cd docs && git push g main`,
    `${ADD}; git -C docs/img push g`,
    'git clone https://gist.github.com/abc.git . && cd img && git push',
    `cd app && ${ADD} && cd docs && git push g`,
  ])('%s', (c) => expect(gists(c)).toEqual(['abc']));

  it.each([
    `${ADD}; cd ../other && git push g main`,
    `${ADD}; cd /srv/other && git push g main`,
    `cd .. && ${ADD}; cd .. && git push g main`,
  ])('another folder is read from the disk: %s', (c) => {
    const [u, ...more] = shellPublicUploads(c);
    expect(more).toEqual([]);
    expect(u.gist).toBeUndefined();
    expect(u.remote?.names).toEqual(['g']);
  });

  it('a remote that is no gist does not speak for a repository below it', () => {
    const c = 'git remote add origin https://github.com/acme/app.git; cd shots && git push origin';
    expect(shellPublicUploads(c)[0]?.remote?.dirs).toEqual(['./shots']);
  });

  it('a repository cloned below the gist is itself', () => {
    const c = 'git clone https://github.com/acme/app.git';
    const origin = ADD.replace(' g ', ' origin ');
    expect(gists(`${origin}; ${c} && cd app && git push origin main`)).toEqual([]);
    expect(gists(`${origin}; ${c}; cd app/src && git push`)).toEqual([]);
    expect(gists(`${origin}; ${c}; git push`)).toEqual(['abc']);
    expect(gists(`${c} && cd app && ${ADD} && git push g`)).toEqual(['abc']);
    expect(gists(`${c} && cd app && ${ADD} && cd src && git push g`)).toEqual(['abc']);
  });

  it('a function called with no words uploads no file of its own', () => {
    const [u] = shellPublicUploads('f() { gh gist create a.md "$@"; }; f');
    expect(u.files).toEqual(['a.md']);
    const [none] = shellPublicUploads('f() { gh gist create "$@"; }; f');
    expect(none.files).toEqual([]);
  });

  it('git and gh behind a function of their own name', () => {
    expect(gists('git() { command git "$@"; }; git push https://gist.github.com/abc.git')).toEqual([
      'abc',
    ]);
    expect(
      gists('git() { command git "$@"; }; git push "https://x:$T@gist.github.com/abc.git" main')
    ).toEqual(['abc']);
    expect(shellPublicUploads('gh() { command gh "$@"; }; gh gist create a.md')[0]).toMatchObject({
      files: ['a.md'],
    });
  });
});
