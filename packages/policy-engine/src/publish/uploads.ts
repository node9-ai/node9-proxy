// packages/policy-engine/src/publish/uploads.ts
// The calls that put files where strangers can read them: a gist, or a
// repository made public (node9Firewall#373). Read from one call of the
// command walk (creates.ts) or from an MCP call.
//
// A "secret" gist counts: it is only unlisted, and whoever has the link opens
// it with no login. Images reach a gist by `git push` alone (gh refuses binary
// files), so a push to gist.github.com counts too; when only the git settings
// say where a push goes, the call carries the question for the host
// (`remote`), which reads them.
//
// Not counted: reading, listing or deleting a gist, a change of its
// description, a private or internal repository, a GitHub Enterprise server.
// Pure: words in, a description out, never throws.

import { callTargets, gitUrlHost, type GitRemoteQuery } from '../egress/git';
import { GLOBAL_VALUE_OPTIONS, parseOptions, type GitInvocation } from '../shell/git';
import { ghRepoArg } from '../exposure/shell';
import { API_VALUE_FLAGS, API_VALUE_LETTERS, readFlags, type Flag } from './flags';

type Words = (string | null)[];
type Dirs = string[] | null;

export interface PublicUpload {
  what: 'gist' | 'repository';
  /** What ran, in a closed shape for the audit row: never an argument. */
  via: string;
  /** Null: the call does not say, or says it where node9 cannot read. */
  public: boolean | null;
  /** The gist or the repository is there already. */
  existing?: true;
  /** Names of the files the call sends, without their folders. */
  files: string[];
  /** The call sends files whose names cannot be read. */
  unseen?: true;
  /** The text comes from another command, not from a file. */
  piped?: true;
  /** The gist's id, when the call names it. */
  gist?: string;
  /** A `gh` call that names no server: it goes to the one gh is set to. */
  anyHost?: true;
  /** The repository as the call names it. Undefined: the folder's own. Null: not readable. */
  repo?: string | null;
  /** The call also pushes the code of a local folder to it. */
  pushes?: true;
  /** The folders the command moves to before the call (see PublishCreate). */
  dirs: Dirs;
  /** A `git push` whose address only the git settings hold: the host reads
   *  them, and drops the entry when none is a gist. */
  remote?: GitRemoteQuery;
}

/** One call of the command, as the walk read it. */
export interface UploadCall {
  args: Words;
  /** The same words, with UNREAD for each part that cannot be read. */
  rough: string[];
  env: Map<string, string | null>;
  dirs: Dirs;
  /** The text on the call's stdin, spelled as `rough`; null when the command
   *  does not hold it. */
  stdin: string | null;
  /** Its operands are filled in by another program (`xargs`, `find -exec`). */
  filled: boolean;
}

/** Stands for a part of a word that only running the command would show: a
 *  character of Unicode's private range, which JSON takes inside a string. */
export const UNREAD = '\uE000';
const isUnread = (v: unknown): boolean => typeof v === 'string' && v.includes(UNREAD);

const GIST_HOST = 'gist.github.com';

const isSlash = (c: string): boolean => c === '/' || c === '\\';
/** The last name of a path. Walked by hand: `/[/\\]+$/` takes quadratic time
 *  on a long run of slashes. */
function fileName(p: string): string {
  let end = p.length;
  while (end > 0 && isSlash(p[end - 1])) end--;
  let start = end;
  while (start > 0 && !isSlash(p[start - 1])) start--;
  return p.slice(start, end) || p;
}

/** The files these operands name, as the fields of an upload. */
function named(files: Words, call: UploadCall): Pick<PublicUpload, 'files' | 'unseen' | 'piped'> {
  const read = files.filter((f): f is string => f !== null && f !== '-');
  const piped = files.includes('-');
  return {
    files: [...new Set(read.map(fileName))],
    ...((files.includes(null) || call.filled) && { unseen: true as const }),
    ...(piped && !call.filled && { piped: true as const }),
  };
}

const last = (flags: Flag[], names: string[]): Flag | undefined =>
  flags.filter((f) => names.includes(f.name)).pop();
const isOn = (flags: Flag[], names: string[]): boolean => {
  const f = last(flags, names);
  return f !== undefined && f.value !== 'false';
};
const isTrue = (v: unknown): boolean => v === true || v === 'true';

/** The host of a `gh` call; null when it cannot be read. */
function hostOf(call: UploadCall, flag?: string | null): string | null {
  const v = flag !== undefined ? flag : call.env.get('GH_HOST');
  return v === undefined || v === '' ? 'github.com' : (v?.toLowerCase() ?? null);
}
/** A company's own server is not where strangers read. */
const isPublicHost = (host: string | null): boolean => host === null || host === 'github.com';

// ── gh ──────────────────────────────────────────────────────────────────────

const GIST_NEW_LETTERS = new Set([...'df']);
const GIST_NEW_FLAGS = new Set(['--desc', '--filename']);
const GIST_EDIT_LETTERS = new Set([...'adfr']);
const GIST_EDIT_FLAGS = new Set(['--add', '--desc', '--filename', '--remove']);
const REPO_NEW_LETTERS = new Set([...'dghlrstp']);
const REPO_NEW_FLAGS = new Set([
  '--description',
  '--gitignore',
  '--homepage',
  '--license',
  '--remote',
  '--source',
  '--team',
  '--template',
]);
const REPO_EDIT_LETTERS = new Set([...'dh']);
const REPO_EDIT_FLAGS = new Set([
  '--add-topic',
  '--default-branch',
  '--description',
  '--homepage',
  '--remove-topic',
  '--visibility',
]);

/** `gh gist ...` and `gh repo ...`; `rest` starts at the subcommand. */
export function ghUpload(group: string, rest: Words, call: UploadCall): PublicUpload | null {
  const made = ghCall(group, rest, call);
  // `HOST/OWNER/NAME` and an address say the server themselves.
  const said = made?.repo ? ghRepoArg(made.repo, '').host : '';
  if (said !== '') return said === 'github.com' ? made : null;
  if (!isPublicHost(hostOf(call))) return null;
  return made && !call.env.get('GH_HOST') ? { ...made, anyHost: true } : made;
}

function ghCall(group: string, rest: Words, call: UploadCall): PublicUpload | null {
  const verb = rest[0];
  if (typeof verb !== 'string') return null;
  const { dirs } = call;
  const read = (letters: ReadonlySet<string>, long: ReadonlySet<string>) =>
    readFlags(rest.slice(1), letters, (n) => long.has(n));
  const asksHelp = (flags: Flag[]): boolean => flags.some((f) => f.name === '--help');
  if (group === 'gist' && (verb === 'create' || verb === 'new')) {
    const { flags, operands } = read(GIST_NEW_LETTERS, GIST_NEW_FLAGS);
    if (asksHelp(flags)) return null;
    const open = isOn(flags, ['-p', '--public']);
    return {
      what: 'gist',
      via: 'gh gist create',
      // A word that cannot be read may be `--public` as well as a file.
      public: open ? true : operands.includes(null) ? null : false,
      ...named(operands.length === 0 ? ['-'] : operands, call),
      dirs,
    };
  }
  if (group === 'gist' && verb === 'edit') {
    const { flags, operands } = read(GIST_EDIT_LETTERS, GIST_EDIT_FLAGS);
    if (asksHelp(flags)) return null;
    const added = flags.filter((f) => f.name === '-a' || f.name === '--add');
    const files = [...operands.slice(1), ...added.map((f) => f.value ?? null)];
    // With no file and nothing else to change, an editor or stdin gives the text.
    const other = flags.some((f) => ['-d', '--desc', '-r', '--remove'].includes(f.name));
    if (files.length === 0 && other) return null;
    return {
      what: 'gist',
      via: 'gh gist edit',
      public: null,
      existing: true,
      ...named(files.length === 0 ? ['-'] : files, call),
      ...(typeof operands[0] === 'string' && { gist: gistId(operands[0]) }),
      dirs,
    };
  }
  if (group === 'repo' && (verb === 'create' || verb === 'new')) {
    const { flags, operands } = read(REPO_NEW_LETTERS, REPO_NEW_FLAGS);
    if (asksHelp(flags) || !isOn(flags, ['--public'])) return null;
    const source = last(flags, ['-s', '--source'])?.value;
    // With no name, gh takes the one of the source folder.
    const name = operands.length > 0 ? operands[0] : source ? fileName(source) : null;
    return {
      what: 'repository',
      via: 'gh repo create',
      public: true,
      files: [],
      repo: name === '.' ? null : name,
      ...(isOn(flags, ['--push']) && { pushes: true as const }),
      dirs,
    };
  }
  if (group === 'repo' && verb === 'edit') {
    const { flags, operands } = read(REPO_EDIT_LETTERS, REPO_EDIT_FLAGS);
    if (asksHelp(flags) || last(flags, ['--visibility'])?.value?.toLowerCase() !== 'public')
      return null;
    const env = call.env.get('GH_REPO');
    const repo = operands.length > 0 ? operands[0] : env === '' ? undefined : env;
    return {
      what: 'repository',
      via: 'gh repo edit',
      public: true,
      existing: true,
      files: [],
      ...(repo !== undefined && { repo }),
      dirs,
    };
  }
  return null;
}

/** The last part of an address or an id: `git@gist.github.com:ID.git` too. */
const gistId = (word: string): string =>
  fileName(word)
    .replace(/^.*:/, '')
    .replace(/\.git$/, '');

// ── The REST API ────────────────────────────────────────────────────────────

/** What a request body says, as far as the command shows it. */
interface Body {
  /** A value that cannot be read holds UNREAD. */
  said: Record<string, unknown>;
  /** The body holds more than that: it is in a file, or a key is not readable. */
  partial: boolean;
}
const UNSEEN_BODY: Body = { said: {}, partial: true };

function parseBody(text: string | null | undefined): Body {
  if (typeof text !== 'string') return UNSEEN_BODY;
  // `{"private": $P}`: a value outside quotes.
  for (const json of [text, text.split(UNREAD).join(`"${UNREAD}"`)]) {
    try {
      const v: unknown = JSON.parse(json);
      if (v === null || typeof v !== 'object' || Array.isArray(v)) return UNSEEN_BODY;
      const said = v as Record<string, unknown>;
      return { said, partial: Object.keys(said).some(isUnread) };
    } catch {
      /* not JSON in this spelling */
    }
  }
  return UNSEEN_BODY;
}

/** Whether a repository with this body is public: null when the body may say
 *  so where node9 cannot read, undefined when it says nothing about it. */
function saysPublic({ said, partial }: Body): boolean | null | undefined {
  const { visibility } = said;
  if (isUnread(visibility) || isUnread(said.private)) return null;
  if (typeof visibility === 'string') return visibility.toLowerCase() === 'public';
  if (said.private !== undefined) return !isTrue(said.private);
  return partial ? null : undefined;
}

/** A write to the GitHub API that shows files or a repository to everyone. */
function apiUpload(
  via: string,
  method: string,
  path: string,
  body: Body,
  dirs: Dirs
): PublicUpload | null {
  const at = path.replace(/^\/+/, '').split(/[?#]/)[0].replace(/\/$/, '');
  const { said, partial } = body;
  const gist = /^gists(?:\/([^/]+))?$/i.exec(at);
  if (gist && (gist[1] === undefined ? method === 'POST' : /^(?:PATCH|POST)$/.test(method))) {
    const { files } = said;
    const keys = files && typeof files === 'object' ? Object.keys(files) : [];
    const names = keys.filter((k) => !isUnread(k));
    const unseen = partial || isUnread(files) || names.length < keys.length;
    // A change of the description sends no file.
    if (gist[1] !== undefined && !unseen && names.length === 0) return null;
    const open = said.public === undefined ? partial : isUnread(said.public);
    return {
      what: 'gist',
      via,
      public: gist[1] !== undefined || open ? null : isTrue(said.public),
      ...(gist[1] !== undefined && { existing: true as const }),
      ...(gist[1] !== undefined && !isUnread(gist[1]) && { gist: gist[1] }),
      files: names.map(fileName),
      ...((unseen || names.length === 0) && { unseen: true as const }),
      dirs,
    };
  }
  const open = saysPublic(body);
  const made = /^(?:user|orgs\/([^/]+))\/repos$/i.exec(at);
  if (made && method === 'POST') {
    if (open === false) return null;
    const name = typeof said.name === 'string' ? said.name : null;
    const repo = name !== null && made[1] ? `${made[1]}/${name}` : name;
    return {
      what: 'repository',
      via,
      // GitHub's default here is public.
      public: open === undefined ? true : open,
      files: [],
      repo: isUnread(repo) ? null : repo,
      dirs,
    };
  }
  const changed = /^repos\/([^/]+\/[^/]+|\uE000)$/i.exec(at);
  if (changed && /^(?:PATCH|POST)$/.test(method) && (open === true || open === null)) {
    const own = /^(?:\{owner\}\/\{repo\}|:owner\/:repo)$/.test(changed[1]);
    return {
      what: 'repository',
      via,
      public: open,
      existing: true,
      files: [],
      ...(!own && { repo: isUnread(changed[1]) ? null : changed[1] }),
      dirs,
    };
  }
  return null;
}

/** The `createRepository` mutation, in a query or its variables. */
function graphqlUpload(via: string, text: string | null, dirs: Dirs): PublicUpload | null {
  return text !== null && /\bcreateRepository\b/.test(text) && /\bPUBLIC\b/.test(text)
    ? { what: 'repository', via, public: true, files: [], repo: null, dirs }
    : null;
}
const GRAPHQL_RE = /^graphql(?:[?#]|$)/;

/** `gh api ...`. */
export function ghApiUpload(args: string[], call: UploadCall): PublicUpload | null {
  const { flags, operands } = readFlags(args, API_VALUE_LETTERS, (n) => API_VALUE_FLAGS.has(n));
  const endpoint = operands[0];
  if (typeof endpoint !== 'string' || flags.some((f) => f.name === '--help')) return null;
  const hostname = last(flags, ['--hostname'])?.value;
  // A whole address says the server itself.
  const address = /^https?:\/\/([^/]+)\//i.exec(endpoint)?.[1].toLowerCase();
  if (address !== undefined) {
    if (address !== 'api.github.com') return null;
  } else if (!isPublicHost(hostOf(call, isUnread(hostname) ? null : hostname))) return null;
  const path = endpoint.replace(/^https?:\/\/[^/]+\//i, '').replace(/^\/+/, '');
  const fields = flags.filter((f) => ['-f', '-F', '--raw-field', '--field'].includes(f.name));
  const input = last(flags, ['--input'])?.value;
  if (GRAPHQL_RE.test(path)) {
    const text = input === '-' ? call.stdin : fields.map((f) => f.value ?? '').join('\n');
    return graphqlUpload('gh api', text, call.dirs);
  }
  const method = last(flags, ['-X', '--method'])?.value;
  let body: Body = { said: {}, partial: false };
  if (input !== undefined) body = input === '-' ? parseBody(call.stdin) : UNSEEN_BODY;
  else
    for (const f of fields) {
      const m = /^([^=]*)=([\s\S]*)$/.exec(f.value ?? '');
      const { said } = body;
      const file = m && /^files\[([^\]]+)\]/.exec(m[1]);
      if (file) said.files = { ...((said.files as object) ?? {}), [file[1]]: true };
      // A field whose name nobody can read may say anything.
      else if (!m || isUnread(m[1])) body = { said, partial: true };
      // `-F key=@FILE` takes the value from a file.
      else said[m[1]] = /^(?:-F|--field)$/.test(f.name) && m[2].startsWith('@') ? UNREAD : m[2];
    }
  const verb = method ?? (fields.length > 0 || input !== undefined ? 'POST' : 'GET');
  const made = apiUpload('gh api', verb.toUpperCase(), path, body, call.dirs);
  const named = address !== undefined || hostname !== undefined || !!call.env.get('GH_HOST');
  return made && !named ? { ...made, anyHost: true } : made;
}

/** curl's short options that take a value, and the long ones read here. */
const CURL_LETTERS = new Set([...'AbcCdDeEFHKmoPQrtTuUwxXyYz']);
const CURL_DATA = [
  '-d',
  '--data',
  '--data-raw',
  '--data-binary',
  '--data-ascii',
  '--data-urlencode',
  '--json',
];
const CURL_FLAGS = new Set([
  ...CURL_DATA,
  '--request',
  '--url',
  '--header',
  '--user',
  '--output',
  '--upload-file',
]);

/** `curl ... https://api.github.com/...`. */
export function curlUpload(args: string[], call: UploadCall): PublicUpload | null {
  const { flags, operands } = readFlags(args, CURL_LETTERS, (n) => CURL_FLAGS.has(n));
  const url = [...operands, ...flags.filter((f) => f.name === '--url').map((f) => f.value)]
    .map((w) => /^(?:https?:\/\/)?api\.github\.com\/(.+)$/i.exec(w ?? '')?.[1])
    .find((w) => w !== undefined);
  if (url === undefined) return null;
  const data = flags.filter((f) => [...CURL_DATA, '-T', '--upload-file'].includes(f.name));
  const text = data.length === 1 && !/^(?:-T|--upload-file)$/.test(data[0].name) && data[0].value;
  let body: Body = data.length > 0 ? UNSEEN_BODY : { said: {}, partial: false };
  if (typeof text === 'string') {
    const sent = text.startsWith('@') ? (text === '@-' ? call.stdin : null) : text;
    if (GRAPHQL_RE.test(url)) return graphqlUpload('curl', sent, call.dirs);
    body = parseBody(sent);
  }
  // `-G` puts the data in the address and `-I` asks for the headers: both read.
  const reads = isOn(flags, ['-G', '--get', '-I', '--head']);
  const method =
    last(flags, ['-X', '--request'])?.value ?? (data.length > 0 && !reads ? 'POST' : 'GET');
  return apiUpload('curl', method.toUpperCase(), url, body, call.dirs);
}

// ── git ─────────────────────────────────────────────────────────────────────

/** `a/./b/../c` as one path, or null when a part of it is not known. */
function joined(dirs: Dirs): string | null {
  if (dirs === null) return null;
  let out: string[] = [];
  for (const d of dirs) {
    if (/^(?:\/|~|[A-Za-z]:[\\/])/.test(d)) out = [];
    for (const seg of d.split(/[/\\]/)) {
      if (seg === '.' || (seg === '' && out.length > 0)) continue;
      const prev = out[out.length - 1];
      if (seg === '..' && prev !== undefined && prev !== '..' && prev !== '' && prev !== '~')
        out.pop();
      else out.push(seg);
    }
  }
  return out.join('/');
}

/** Is the folder `at` the folder `of`, or below it? Both from joined(): a
 *  relative one starts where the command does, and '' is that folder. */
function within(at: string | null, of: string | null): boolean {
  if (at === null || of === null) return false;
  if (at === of) return true;
  if (of === '') return !/^(?:\/|~|\.\.(?:\/|$)|[A-Za-z]:)/.test(at);
  const rest = at.startsWith(`${of}/`) ? at.slice(of.length + 1) : null;
  return rest !== null && !/^\.\.(?:\/|$)/.test(rest);
}

/** The gist a git address names, or null for any other address. */
export function gistOfUrl(url: string): string | null {
  return gitUrlHost(url) === GIST_HOST ? gistId(url) : null;
}

/** What this command did to the git settings before a push: the disk does not
 *  show it yet when the hook reads it. */
export class GitState {
  /** The repositories the command cloned: a gist or not, and where. */
  private clones: { gist: string | null; at: string | null }[] = [];
  /** The remotes it wrote, and in which folder: the gist each names, or null. */
  private remotes: { name: string; gist: string | null; at: string | null }[] = [];

  cloned(address: string | null, folder: string | null | undefined, dirs: Dirs): void {
    const gist = address === null ? null : gistOfUrl(address);
    const named = folder === undefined ? (address === null ? null : gistId(address)) : folder;
    const name = isUnread(named) ? null : named;
    const at = name === null ? null : joined(dirs === null ? null : [...dirs, spelled(name)]);
    // A folder that is written out whole is known wherever the command is.
    const whole = name !== null && /^(?:\/|~)/.test(name) ? joined([name]) : at;
    this.clones.push({ gist, at: whole });
  }

  /** `gh gist clone ID [folder]`. */
  gistCloned(args: Words, dirs: Dirs): void {
    const operands = args.filter((w) => w === null || !w.startsWith('-'));
    const id = operands[0];
    this.cloned(
      `https://${GIST_HOST}/${typeof id === 'string' ? gistId(id) : 'gist'}`,
      operands.length > 1 ? operands[1] : typeof id === 'string' ? undefined : null,
      dirs
    );
  }

  /** One git call: what it changes, and the upload it makes, or null. */
  git(call: UploadCall): PublicUpload | null {
    // `https://$TOKEN@gist.github.com/ID.git`: the host is written out.
    const words = call.args.map((w, i) => w ?? (gistOfUrl(call.rough[i]) ? call.rough[i] : null));
    const inv = readGit(words, call);
    if (inv === null) return null;
    const dirs =
      call.dirs === null || (inv.chdir ?? []).includes(null)
        ? null
        : [...call.dirs, ...(inv.chdir as string[]).map(spelled)];
    if (inv.sub === 'clone') {
      const o = parseOptions(inv.args, 'obucj', CLONE_VALUES);
      if (o.positional.length > 0) this.cloned(o.positional[0], o.positional[1], dirs);
      return null;
    }
    if (inv.sub === 'remote' && (inv.args[0] === 'add' || inv.args[0] === 'set-url')) {
      const o = parseOptions(inv.args.slice(1), 'tm', new Set(['--track', '--master']));
      const [name, url] = o.positional;
      if (typeof name === 'string') this.remote(name, url, dirs);
      return null;
    }
    if (inv.sub === 'config') {
      const at = inv.args.findIndex((w) => w !== null && /^remote\..+\.(?:push)?url$/i.test(w));
      const url = inv.args[at + 1];
      if (at >= 0 && typeof url === 'string')
        this.remote(
          (inv.args[at] as string).replace(/^remote\.(.+)\.(?:push)?url$/i, '$1'),
          url,
          dirs
        );
      return null;
    }
    if (inv.sub !== 'push') return null;
    return this.push(inv, dirs);
  }

  private remote(name: string, url: string | null | undefined, dirs: Dirs): void {
    const gist = typeof url === 'string' ? gistOfUrl(url) : null;
    this.remotes.push({ name, gist, at: joined(dirs) });
  }

  private push(inv: GitInvocation, dirs: Dirs): PublicUpload | null {
    const o = parseOptions(inv.args, 'o', PUSH_VALUES, ['--dry-run', '--delete', '--help']);
    if (['-n', '--dry-run', '-d', '--delete', '--help', '-h'].some((f) => o.flags.has(f)))
      return null;
    const upload = (gist: string | undefined, remote?: GitRemoteQuery): PublicUpload => ({
      what: 'gist',
      via: 'git push',
      public: null,
      existing: true,
      files: [],
      ...(gist !== undefined && !isUnread(gist) && { gist }),
      dirs,
      ...(remote && { remote }),
    });
    const { query } = callTargets(inv);
    if (query === null) {
      // `git push $FLAGS https://gist...`; and `git push "$URL"`, a guess only
      // when the command holds a gist.
      const gist = [
        ...inv.args.map((w) => (w === null ? null : gistOfUrl(w))),
        ...[...this.clones, ...this.remotes].map((c) => c.gist),
      ].find(Boolean);
      return gist ? upload(gist) : null;
    }
    const direct = query.urls.map(gistOfUrl).find(Boolean);
    if (direct) return upload(direct);
    if (query.urls.length > 0) return upload(undefined, query);
    const at = joined(dirs);
    /** The last of these that holds where the push runs. */
    const here = <T extends { gist: string | null; at: string | null }>(all: T[]): T | undefined =>
      [...all]
        .reverse()
        .find((c) =>
          at === null || c.at === null
            ? at === c.at || (at === null && c.gist !== null)
            : within(at, c.at)
        );
    const clone = here(this.clones);
    for (const name of query.names.length > 0 ? query.names : ['origin']) {
      const written = here(this.remotes.filter((r) => r.name === name));
      // A repository cloned below the folder of the remote is nearer.
      if (written && clone && clone.at !== written.at && within(clone.at, written.at)) break;
      if (written?.gist) return upload(written.gist);
      // A folder below it may be a repository of its own: the disk says.
      if (written) return written.at === at ? null : upload(undefined, query);
    }
    if (clone) return clone.gist !== null ? upload(clone.gist) : null;
    return upload(undefined, query);
  }
}

const CLONE_VALUES = new Set([
  '--origin',
  '--branch',
  '--upload-pack',
  '--config',
  '--jobs',
  '--reference',
  '--reference-if-able',
  '--separate-git-dir',
  '--depth',
  '--shallow-since',
  '--shallow-exclude',
  '--template',
  '--filter',
]);
const PUSH_VALUES = new Set(['--repo', '--receive-pack', '--exec', '--push-option']);

/** A folder as the walk spells it (see PublishCreate.dirs). */
const spelled = (d: string): string => (/^(?:\/|~|\.\.?(?:\/|$)|[A-Za-z]:)/.test(d) ? d : `./${d}`);

/** The words after `git`, its own options read. */
function readGit(words: Words, call: UploadCall): GitInvocation | null {
  const chdir: Words = [];
  const configList: Array<[string, string]> = [];
  let gitDir: string | null | undefined;
  let i = 0;
  for (; i < words.length; i++) {
    const w = words[i];
    if (w === null) return null;
    if (!w.startsWith('-')) break;
    const eq = w.indexOf('=');
    const name = w.startsWith('--')
      ? eq > 0
        ? w.slice(0, eq)
        : w
      : /^-[cC]./.test(w)
        ? w.slice(0, 2)
        : w;
    if (!GLOBAL_VALUE_OPTIONS.has(name)) continue;
    const value =
      name === w ? (words[++i] ?? null) : w.startsWith('--') ? w.slice(eq + 1) : w.slice(2);
    if (name === '-C') chdir.push(value);
    else if (name === '--git-dir') gitDir = value;
    else if (name === '-c' && value !== null) {
      const at = value.indexOf('=');
      if (at > 0) configList.push([value.slice(0, at), value.slice(at + 1)]);
    }
  }
  const sub = words[i];
  if (typeof sub !== 'string') return null;
  return {
    sub,
    args: words.slice(i + 1),
    config: new Map(configList),
    env: call.env,
    shown: 'git',
    chdir,
    within: call.dirs,
    ...(gitDir !== undefined && { gitDir }),
    ...(configList.length > 0 && { configList }),
  };
}

// ── A command no reader can parse ───────────────────────────────────────────

/** The uploads its text shows where a command starts. */
export function uploadsFromText(command: string): PublicUpload[] {
  const out: PublicUpload[] = [];
  for (const line of command.split(/\r?\n|&&|\|\||[;|]/)) {
    const m =
      /^(?:(?:\(|[A-Za-z_]\w*=\$\()\s*)?gh\s+(gist\s+(?:create|new|edit)|repo\s+(?:create|new|edit))\b(.*)$/.exec(
        line.trimStart()
      );
    if (!m || /\s--help\b/.test(m[2])) continue;
    const [group, verb] = m[1].split(/\s+/);
    const open =
      group === 'gist'
        ? /\s(?:--public|-p)(?:\s|$)/.test(m[2])
        : (verb === 'edit' ? /\s--visibility[= ]public\b/ : /\s--public(?:\s|$)/).test(m[2]);
    if (group === 'repo' && !open) continue;
    out.push({
      what: group === 'gist' ? 'gist' : 'repository',
      via: `gh ${group} ${verb === 'new' ? 'create' : verb}`,
      public: open || null,
      ...(verb === 'edit' && { existing: true as const }),
      files: [],
      ...(group === 'gist' ? { unseen: true as const } : { repo: null }),
      dirs: null,
    });
  }
  return out;
}

// ── MCP ─────────────────────────────────────────────────────────────────────

/** The gist or public repository a call of the GitHub MCP server makes, or
 *  null. `update_repository` is asked about already (actions.settings). */
export function mcpPublicUpload(
  bareName: string,
  server: string,
  args: unknown
): PublicUpload | null {
  const bare = bareName.toLowerCase();
  if (!/^(?:create_gist|update_gist|create_repository)$/.test(bare)) return null;
  // The same tool names exist on other forges.
  if (/gitlab|gitea|forgejo|bitbucket|codeberg/i.test(server)) return null;
  // Container registries and other code hosts create a "repository" too, so
  // this one counts only on a server whose name says GitHub, or with no name.
  if (bare === 'create_repository' && server !== '' && !/github|^gh$/i.test(server)) return null;
  const a = (args && typeof args === 'object' ? args : {}) as Record<string, unknown>;
  const text = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);
  if (bare === 'create_repository') {
    if (isTrue(a.private) || /^(?:private|internal)$/i.test(text(a.visibility) ?? '')) return null;
    const name = text(a.name);
    const owner = text(a.organization) ?? text(a.owner);
    return {
      what: 'repository',
      via: bare,
      // Said in the call, or left to the server's own default.
      public: a.private === false || a.visibility === 'public' ? true : null,
      files: [],
      repo: name && owner ? `${owner}/${name}` : name,
      dirs: [],
    };
  }
  const names = [
    text(a.filename),
    ...(a.files && typeof a.files === 'object' && !Array.isArray(a.files)
      ? Object.keys(a.files)
      : []),
  ].filter((n): n is string => n !== null);
  // A new description alone sends no file.
  if (bare === 'update_gist' && names.length === 0 && a.content === undefined) return null;
  return {
    what: 'gist',
    via: bare,
    public: bare === 'create_gist' ? isTrue(a.public) : null,
    ...(bare === 'update_gist' && { existing: true as const }),
    files: names.map(fileName),
    ...(names.length === 0 && { unseen: true as const }),
    ...(text(a.gist_id) && { gist: text(a.gist_id) as string }),
    dirs: [],
  };
}
