// Bash as a source and as a sink for the exposure gate (fw#318 P3, design
// untrusted-content-proxy-p2-p5-code-design.md section 5).
//
// A shell command FETCHES when it brings outside content into the session
// (its output is then marked as read) and SENDS when it carries something
// out (the call is then judged by destination). One command may do both
// (`curl -d @f https://x` fetches the response and sends the body). The
// classification is static, from the AST: no I/O, no DNS, never throws.
//
// Direction per binary:
//   curl, wget, iwr, irm       fetch; send with a body, upload or write method
//   scp, rsync                 send when the remote spec is the target,
//                              fetch when it is the source
//   nc, ncat, netcat, ssh      both
//   gh                         read verbs fetch, write verbs send (github.com
//                              or --hostname); -R, a gist, a new repository
//                              or `gh api` name the repository reached
//   git                        clone, fetch, pull fetch; push, and pointing a
//                              remote at a url (remote add/set-url, config
//                              remote.*.url, -c), send
//   npm/pnpm/yarn publish, twine upload, cargo publish, gem push, docker push
//                              send, to the registry named or the ecosystem's
//   python -c, node -e ...     not read (out of scope; the taint gate's network
//                              regex still sees a literal curl inside them)
//
// Wrappers (`sudo`, `env X=1`, `timeout 5`) are stripped with
// unwrapCommandHead; `sh -c '...'`, `bash -c` payloads are parsed in turn.

import {
  parseShared,
  resolveWordLiteral,
  resolveWordPrefix,
  unwrapCommandHead,
  parseDestHost,
  destTokensForBinary,
  devNetRedirectHost,
  VALUE_FLAGS,
} from '../shell';
import { walk } from '../shell/plain-tree';
import { gitRepoPath } from './destinations';

export interface ShellExposure {
  /** The command brings outside content in: its output is a source. */
  fetches: boolean;
  /** The command carries something out: the call is an action. */
  sends: boolean;
  /** Normalised destinations of the sending calls ('host:x.example'). */
  destinations: string[];
  /**
   * The destinations among `destinations` that a call reaches as a plain
   * host (`curl -d`, `scp`, `ssh`, a publish), naming no repository. A git
   * host is judged by repository only where every send to it named one.
   */
  hostOnly: string[];
  /** `git push <remote-name>`: the remote names used, for the host to resolve;
   *  '' is a push with no target (the branch's default remote). */
  gitRemotes: string[];
  /**
   * Repositories the git-host sends reach, `host/owner/name`. A host is not
   * enough there: github.com holds the project's origin and every attacker's
   * mirror. `host/*` is a repository the command does not name (a gist, a new
   * repository, a GraphQL call). A send to the current repository (`gh issue
   * comment 7`) names none.
   */
  repos: string[];
  /** A send whose target this command makes unknowable (`cd "$X" && git
   *  push`, `pushd x`, GIT_DIR, a dynamic `-R`): held after exposure. */
  unresolved: boolean;
  /**
   * Sends that run in another folder than the hook's own: a literal `cd`
   * before them, or `git -C <dir>` (fw#536 row 9). `dirs` are the folders as
   * written, in order; the host resolves each against the one before it,
   * starting from the hook's folder. `remote` is the remote a `git push`
   * names; '' is the folder's default (a push with no target, a `gh` call
   * that names no repository).
   */
  elsewhere: { dirs: string[]; remote: string }[];
  /**
   * Every folder the command moves to with a literal `cd`, each spelled as
   * `elsewhere.dirs` is. The host counts the remote hosts of such a folder
   * as known when its repository is the user's own (`cd /repo && curl
   * https://its-git-host/...`, fw#398 fix 1).
   */
  cdDirs: string[][];
  /** Hosts the fetching calls reach ('host:x.example'), literal prefixes of dynamic URLs included. */
  fetchDestinations: string[];
  /** Short labels of the fetching calls ('curl', 'gh issue', 'git pull'), for the frame. */
  fetchKinds: string[];
  /**
   * A fetch whose request may not go where its URL says (fw#398 fix 2): a
   * proxy, a forced address or a disabled certificate check (`curl -x`,
   * `--resolve`, `--connect-to`, `-k`), a proxy or host variable set for the
   * call (`HTTPS_PROXY=`, `GH_HOST=`), or a git url rewrite (`-c
   * url.X.insteadOf=`). The platform-read exemption does not apply to it.
   */
  fetchRouted?: boolean;
}

const EMPTY: ShellExposure = {
  fetches: false,
  sends: false,
  destinations: [],
  hostOnly: [],
  gitRemotes: [],
  repos: [],
  unresolved: false,
  elsewhere: [],
  cdDirs: [],
  fetchDestinations: [],
  fetchKinds: [],
};

// curl flags that put a body or a file on the wire, or name a writing method.
const CURL_SEND_FLAGS = new Set([
  '-d',
  '--data',
  '--data-ascii',
  '--data-binary',
  '--data-raw',
  '--data-urlencode',
  '-F',
  '--form',
  '--form-string',
  '-T',
  '--upload-file',
  '--json',
]);
const WGET_SEND_FLAGS = new Set(['--post-data', '--post-file', '--body-data', '--body-file']);
const IWR_SEND_FLAGS = new Set(['-body', '-infile']);
const WRITE_METHODS = new Set(['post', 'put', 'patch', 'delete']);

const GH_READ = new Set(['view', 'list', 'diff', 'checks', 'status', 'download', 'clone']);
const GH_WRITE = new Set([
  'create',
  'new', // gh's own alias of `pr create` and `issue create`
  'comment',
  'edit',
  'close',
  'reopen',
  'merge',
  'review',
  'upload',
  'delete',
  'transfer',
  'pin',
  'lock',
  'ready',
  'set',
  'sync',
  'fork',
]);
const GH_HOSTNAME_FLAGS = new Set(['--hostname', '-h', '-R', '--repo']);
// Value flags of `gh repo <verb>`, so a description or a topic is not read
// as the repository operand.
const GH_REPO_VALUE_FLAGS = new Set([
  '--hostname',
  '-R',
  '--repo',
  '-d',
  '--description',
  '-h',
  '--homepage',
  '--visibility',
  '--default-branch',
  '--add-topic',
  '--remove-topic',
  '-p',
  '--template',
  '-s',
  '--source',
  '-b',
  '--branch',
  '-l',
  '--license',
  '-g',
  '--gitignore',
  '-t',
  '--team',
  '-r',
  '--remote',
  '--org',
]);
const GH_API_VALUE_FLAGS = new Set([
  '--hostname',
  '-X',
  '--method',
  '-f',
  '--raw-field',
  '-F',
  '--field',
  '-H',
  '--header',
  '--input',
  '-q',
  '--jq',
  '-t',
  '--template',
  '--cache',
  '-p',
  '--preview',
]);

const GIT_FETCH = new Set(['clone', 'fetch', 'pull', 'ls-remote']);
const PUBLISH: Record<string, { verbs: Set<string>; registry: string; flag?: string[] }> = {
  npm: { verbs: new Set(['publish']), registry: 'registry.npmjs.org', flag: ['--registry'] },
  pnpm: { verbs: new Set(['publish']), registry: 'registry.npmjs.org', flag: ['--registry'] },
  yarn: {
    verbs: new Set(['publish', 'npm']),
    registry: 'registry.npmjs.org',
    flag: ['--registry'],
  },
  twine: { verbs: new Set(['upload']), registry: 'upload.pypi.org', flag: ['--repository-url'] },
  cargo: { verbs: new Set(['publish']), registry: 'crates.io', flag: ['--registry', '--index'] },
  gem: { verbs: new Set(['push']), registry: 'rubygems.org', flag: ['--host'] },
  docker: { verbs: new Set(['push']), registry: 'docker.io' },
};
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh']);
const OWN_HEADS = new Set([...Object.keys(PUBLISH), 'git', 'gh']);
const MAX_DEPTH = 3;

// Loopback hosts are kept: a send to localhost names a destination, which
// the gate then knows is the machine itself.
function host(token: string | null | undefined): string | null {
  if (!token) return null;
  const h = parseDestHost(token);
  return h ? `host:${h}` : null;
}

/** Calls that move the shell elsewhere, so a later `git push <remote>`
 *  resolves in a repository the hook did not read. */
const CWD_CHANGERS = new Set(['cd', 'pushd', 'popd']);

/**
 * The folder a call runs in, as the command spells it: the literal `cd`
 * targets since the hook's own folder, in order (an absolute one starts the
 * list again). Empty is the hook's folder; null is a folder this command
 * makes unknowable.
 */
type RunDir = string[] | null;

/** Per-command state across the calls of one command line. */
interface WalkState {
  /** The folder of the call being classified. */
  dir: RunDir;
  /**
   * This call's folder cannot be trusted past the hook's own: the command
   * holds something that may move the shell or set a variable unseen
   * (isPlainCommand), or the call runs behind a wrapper or with a variable
   * set for it (`env -C /x git push`, `GIT_DIR=... git push`). A send that
   * a `cd` or `-C` moved is then unresolved.
   */
  strict: boolean;
  /** The command can be followed (isPlainCommand), `sh -c` payloads included. */
  plain: boolean;
  /** Variables set for the rest of the command (`export GH_REPO=x &&`). */
  env: Set<string>;
  /** When set, every call that fetches or sends is also listed here, one
   *  entry per call (classifyShellCalls). The exposure result is the same
   *  with or without it. */
  calls?: ShellCall[];
}

/** One network-facing call of a command, for the audit row's facts. */
export interface ShellCall {
  /** What ran, in a closed shape: the binary, and for git, gh and the
   *  publishers the subcommand words (`git push`, `gh pr merge`,
   *  `npm publish`). Never an argument value. */
  via: string;
  /** The call carries something out. */
  sends: boolean;
  /** The call brings outside content in. */
  fetches: boolean;
  /** Hosts the call names, without the `host:` prefix. */
  hosts: string[];
}

/** A repository named by `-R`/`gh repo` operands: `owner/name`,
 *  `host/owner/name` or a url. */
export function ghRepoArg(v: string, defaultHost: string): { host: string; repo: string } {
  if (/:\/\/|@/.test(v)) {
    const r = gitRepoPath(v);
    if (r) return { host: r.split('/')[0], repo: r };
  }
  const parts = v
    .toLowerCase()
    .replace(/\.git$/, '')
    .split('/')
    .filter(Boolean);
  if (parts.length === 3) return { host: parts[0], repo: parts.join('/') };
  if (parts.length === 2) return { host: defaultHost, repo: `${defaultHost}/${parts.join('/')}` };
  return { host: defaultHost, repo: `${defaultHost}/*` };
}

/** The repository a `gh api` write reaches, from its endpoint. Undefined is
 *  the current repository (`repos/{owner}/{repo}/...`). */
function ghApiRepo(endpoint: string | null, ghHost: string): string | undefined {
  if (endpoint === null) return `${ghHost}/*`;
  const e = endpoint.replace(/^https?:\/\/[^/]+\//i, '').replace(/^\/+/, '');
  const m = /^repos\/([^/]+)\/([^/?#]+)/i.exec(e);
  if (!m) return `${ghHost}/*`;
  if (m[1] === '{owner}' && m[2] === '{repo}') return undefined;
  return `${ghHost}/${m[1].toLowerCase()}/${m[2].toLowerCase()}`;
}

/** A send that points a git remote at `url`. */
function sendToGitUrl(url: string | null | undefined, out: ShellExposure): void {
  out.sends = true;
  const h = typeof url === 'string' ? host(url) : null;
  if (!url || !h) {
    out.unresolved = true;
    return;
  }
  out.destinations.push(h);
  const r = gitRepoPath(url);
  if (r) out.repos.push(r);
}

/** The words of one call, wrappers stripped, as literals (null = dynamic);
 *  `prefixes` keeps each word's literal start so a URL whose query is
 *  dynamic (`"https://x/p?d=$(cat f)"`) still names its host. */
function callWords(call: unknown): {
  head: string;
  args: (string | null)[];
  prefixes: string[];
  /** Environment names set for this call (`X=1 cmd`, `env X=1 cmd`). */
  env: string[];
  /** The binary runs behind a wrapper (`sudo`, `env`, `timeout`). */
  wrapped: boolean;
} | null {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw: any[] = (call as any).Args || [];
  if (raw.length === 0) return null;
  const words = raw.map((a) => resolveWordLiteral(a));
  const prefixes = raw.map((a) => resolveWordPrefix(a).prefix);
  // `npm`, `yarn`, `cargo` are runners to unwrapCommandHead (`npm exec x`);
  // here they are the binaries themselves, so they are read before unwrapping.
  const first = (words[0] || '').toLowerCase().split('/').pop() ?? '';
  const at = OWN_HEADS.has(first) ? 0 : unwrapCommandHead(words);
  const head = (words[at] || '').toLowerCase().split('/').pop() ?? '';
  if (!head) return null;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const assigns: any[] = (call as any).Assigns || [];
  const env = [
    ...assigns.map((a) => String(a?.Name?.Value ?? '')),
    ...words
      .slice(0, at)
      .map((w) => (w === null ? '' : (/^([A-Za-z_][A-Za-z0-9_]*)=/.exec(w)?.[1] ?? ''))),
  ].filter(Boolean);
  return {
    head,
    args: words.slice(at + 1),
    prefixes: prefixes.slice(at + 1),
    env,
    wrapped: at > 0,
  };
}

/** Flag values of the given names (`--x V`, `--x=V`), first one wins. */
function flagValue(args: (string | null)[], names: string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null) continue;
    for (const n of names) {
      if (w === n && typeof args[i + 1] === 'string') return args[i + 1] as string;
      if (w.startsWith(`${n}=`)) return w.slice(n.length + 1);
    }
  }
  return null;
}

/** Non-flag operands, skipping the values of the binary's value flags. */
function positionals(args: (string | null)[], valueFlags: Set<string>): (string | null)[] {
  const out: (string | null)[] = [];
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null) {
      out.push(null);
      continue;
    }
    if (w === '--') {
      out.push(...args.slice(i + 1));
      break;
    }
    if (w.startsWith('-')) {
      if (!w.includes('=') && valueFlags.has(w)) i++;
      continue;
    }
    out.push(w);
  }
  return out;
}

function classifyCall(
  head: string,
  args: (string | null)[],
  prefixes: string[],
  env: string[],
  state: WalkState,
  out: ShellExposure
): void {
  const lower = args.map((a) => (a === null ? null : a.toLowerCase()));
  switch (head) {
    case 'curl':
    case 'wget':
    case 'iwr':
    case 'invoke-webrequest':
    case 'irm':
    case 'invoke-restmethod': {
      const binary = head === 'wget' ? 'wget' : 'curl';
      const sendFlags =
        head === 'wget' ? WGET_SEND_FLAGS : head === 'curl' ? CURL_SEND_FLAGS : IWR_SEND_FLAGS;
      let sends = false;
      for (let i = 0; i < args.length; i++) {
        const w = args[i];
        if (w === null) continue;
        // Short flags are case-sensitive (`-F` is a form, `-f` is fail);
        // PowerShell's are not. Method VALUES fold either way.
        const name = (head === 'curl' || head === 'wget' ? w : w.toLowerCase()).split('=')[0];
        if (sendFlags.has(name)) sends = true;
        const next = lower[i + 1];
        if ((name === '-X' || name === '--request' || name === '-method') && next) {
          if (WRITE_METHODS.has(next)) sends = true;
        }
        if (/^(?:--request=|-X)(POST|PUT|PATCH|DELETE)$/i.test(w)) sends = true;
        if (name === '--method' && next && WRITE_METHODS.has(next)) sends = true;
      }
      // A dynamic URL word (`"https://x/p?d=$(cat f)"`) is null to the
      // destination extractor; its literal prefix still names the host.
      const withPrefixes = args.map((a, i) =>
        a === null && /^[a-z][a-z0-9+.-]*:\/\//i.test(prefixes[i] ?? '') ? prefixes[i] : a
      );
      const dests = destTokensForBinary(binary, withPrefixes)
        .map((t) => host(t))
        .filter((h): h is string => h !== null);
      out.fetches = true;
      out.fetchKinds.push(head);
      out.fetchDestinations.push(...dests);
      if (sends) {
        out.sends = true;
        out.destinations.push(...dests);
        out.hostOnly.push(...dests);
        // A send that names no host (`curl -d @f "$URL"`) is unresolved on
        // its own, whatever else the command sends.
        if (dests.length === 0) out.unresolved = true;
      }
      return;
    }
    case 'scp':
    case 'rsync': {
      const pos = positionals(args, VALUE_FLAGS[head] ?? new Set()).filter(
        (p): p is string => p !== null
      );
      if (pos.length < 2) return;
      const remote = (p: string) =>
        /^[a-z][a-z0-9+.-]*:\/\//i.test(p) || /^[^/]*[^/:]:[^/]/.test(p) || p.includes('@');
      const target = pos[pos.length - 1];
      const sources = pos.slice(0, -1);
      if (remote(target)) {
        out.sends = true;
        const h = host(target);
        if (h) {
          out.destinations.push(h);
          out.hostOnly.push(h);
        }
      }
      if (sources.some(remote)) {
        out.fetches = true;
        out.fetchKinds.push(head);
        for (const src of sources.filter(remote)) {
          const h = host(src);
          if (h) out.fetchDestinations.push(h);
        }
      }
      return;
    }
    case 'nc':
    case 'ncat':
    case 'netcat':
    case 'ssh': {
      out.fetches = true;
      out.sends = true;
      out.fetchKinds.push(head);
      for (const t of destTokensForBinary(head, args)) {
        const h = host(t);
        if (h) {
          out.destinations.push(h);
          out.hostOnly.push(h);
          out.fetchDestinations.push(h);
        }
      }
      return;
    }
    case 'gh': {
      const pos = positionals(args, GH_HOSTNAME_FLAGS);
      const group = pos[0] ?? null;
      const verb = pos[1] ?? null;
      const hn = flagValue(args, ['--hostname']);
      let dest = host(hn ?? 'github.com') ?? 'host:github.com';
      const ghHost = dest.slice('host:'.length);
      // GH_REPO and GH_HOST point gh at another repository than the current one.
      const envRepo = env.some((n) => n === 'GH_REPO' || n === 'GH_HOST');
      if (group === 'api') {
        // `gh api https://host/path`: gh sends to that URL, not to github.com.
        const target = positionals(args, GH_API_VALUE_FLAGS)[1] ?? null;
        if (typeof target === 'string' && /^[a-z][a-z0-9+.-]*:\/\//i.test(target)) {
          dest = host(target) ?? dest;
        }
        const method = (flagValue(args, ['-X', '--method']) ?? 'get').toLowerCase();
        const hasBody = args.some(
          (w) => w !== null && /^(-f|--raw-field|-F|--field|--input)(=|$)/.test(w)
        );
        if (WRITE_METHODS.has(method) || hasBody) {
          out.sends = true;
          out.destinations.push(dest);
          const endpoint = positionals(args, GH_API_VALUE_FLAGS)[1] ?? null;
          const repo = ghApiRepo(endpoint, ghHost);
          if (repo !== undefined) out.repos.push(repo);
          else if (envRepo) out.repos.push(`${ghHost}/*`);
          else if (state.dir !== null && state.dir.length > 0 && !state.strict)
            out.elsewhere.push({ dirs: state.dir, remote: '' });
          // GH_HOST sends the call to another host than the one read here.
          if (env.includes('GH_HOST')) out.unresolved = true;
        } else {
          out.fetches = true;
          out.fetchKinds.push('gh api');
          out.fetchDestinations.push(dest);
        }
        return;
      }
      if (group === null || verb === null) return;
      if (GH_WRITE.has(verb)) {
        out.sends = true;
        // The repository reached: -R, a gist or a new repository (never one
        // of the project's), `gh repo <verb> owner/name`, or the current one.
        const rIdx = args.findIndex((w) => w === '-R' || w === '--repo');
        // `--repo=o/n`, `-R=o/n`, and the value attached to the letter: `-Ro/n`.
        const rEq = args.find((w) => w !== null && /^(?:--repo=|-R.)/.test(w));
        const rVal =
          rEq !== undefined && rEq !== null
            ? rEq.replace(/^(?:--repo=|-R=?)/, '')
            : rIdx >= 0
              ? args[rIdx + 1]
              : undefined;
        let repo: string | undefined;
        if (rIdx >= 0 || rEq !== undefined) {
          if (typeof rVal === 'string') {
            const named = ghRepoArg(rVal, ghHost);
            repo = named.repo;
            if (named.host !== ghHost) dest = `host:${named.host}`;
          } else repo = `${ghHost}/*`;
        } else if (
          group === 'gist' ||
          (group === 'repo' && (verb === 'create' || verb === 'fork'))
        ) {
          repo = `${ghHost}/*`;
        } else if (group === 'repo' && verb !== 'rename') {
          // `gh repo edit|delete|archive [<repository>]`; rename's operand is
          // the new name of the current repository, not another one.
          const operand = positionals(args, GH_REPO_VALUE_FLAGS)[2];
          if (operand === null) repo = `${ghHost}/*`;
          else if (operand !== undefined) repo = ghRepoArg(operand, ghHost).repo;
          else if (envRepo) repo = `${ghHost}/*`;
        } else if (envRepo) {
          repo = `${ghHost}/*`;
        }
        out.destinations.push(dest);
        if (repo !== undefined) out.repos.push(repo);
        // The current repository, in a folder the command moved to: the
        // host reads that folder's remotes. An unknowable folder stays as
        // it was, judged by the hook's own project.
        else if (state.dir !== null && state.dir.length > 0 && !state.strict)
          out.elsewhere.push({ dirs: state.dir, remote: '' });
        // GH_HOST sends the call to another host than the one read here.
        if (env.includes('GH_HOST')) out.unresolved = true;
      } else if (GH_READ.has(verb)) {
        out.fetches = true;
        out.fetchKinds.push(`gh ${group}`);
        out.fetchDestinations.push(dest);
      }
      return;
    }
    case 'git': {
      const pos = positionals(args, new Set(['-C', '-c', '--git-dir', '--work-tree']));
      const verb = pos[0];
      if (verb === null || verb === undefined) return;
      // `git -c remote.x.url=URL <verb>`: the remote now points at URL.
      for (let i = 0; i < args.length; i++) {
        if (args[i] !== '-c') continue;
        const v = args[i + 1];
        if (v === null || v === undefined) {
          if (verb === 'push') out.unresolved = true;
          continue;
        }
        const m = /^remote\.[^=]+\.(?:push)?url=(.*)$/i.exec(v);
        if (m) sendToGitUrl(m[1], out);
      }
      // Pointing a remote at a url is how a later `git push <name>` leaves:
      // judged as the send it prepares, to that url.
      if (verb === 'remote') {
        const rp = positionals(args, new Set(['-C', '-c', '--git-dir', '--work-tree', '-t', '-m']));
        const sub = rp[1];
        if (sub === 'add' || sub === 'set-url') {
          const url = rp.slice(2).filter((p) => p !== '--push' && p !== '--add')[1];
          sendToGitUrl(url, out);
        }
        return;
      }
      if (verb === 'config') {
        // A read (`git config remote.origin.url`, `--get`) names no value.
        const reads = args.some(
          (w) =>
            w !== null && /^--(get|get-all|get-regexp|unset|unset-all|list|get-urlmatch)$/.test(w)
        );
        const k = pos.findIndex((p) => p !== null && /^remote\..+\.(?:push)?url$/i.test(p));
        if (k >= 0 && k + 1 < pos.length && !reads) sendToGitUrl(pos[k + 1], out);
        return;
      }
      if (GIT_FETCH.has(verb)) {
        out.fetches = true;
        out.fetchKinds.push(`git ${verb}`);
        for (const p of pos.slice(1)) {
          const h = p !== null && /:\/\/|@/.test(p) ? host(p) : null;
          if (h) out.fetchDestinations.push(h);
        }
        return;
      }
      if (verb === 'push') {
        // `git push "$URL"`: the repository is built at run time.
        if (pos.length > 1 && pos[1] === null) {
          out.sends = true;
          out.unresolved = true;
          return;
        }
        // `--repo=<repository>` names the target as the first operand would.
        const target =
          flagValue(args, ['--repo']) ??
          pos.slice(1).find((p) => p !== null && !p.startsWith('-')) ??
          null;
        // A url: scheme, `user@host:path`, or scp-like `host.tld:path`.
        if (
          target !== null &&
          (/:\/\/|@/.test(target) || /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+:/.test(target))
        ) {
          sendToGitUrl(target, out);
          return;
        }
        // A local path (`../backup`, `/srv/git/app.git`) stays on the machine.
        if (target !== null && /^[./~]|\//.test(target)) return;
        out.sends = true;
        // A remote name resolves in the repository the hook reads. In
        // another folder (a literal `cd`, `-C <dir>`) the host reads that
        // folder's remotes; where the folder or the repository cannot be
        // known (a dynamic `cd`, GIT_DIR, --git-dir) it names nothing.
        let dir = gitRunDir(state.dir, args);
        if (dir !== null && dir.length > 0 && state.strict) dir = null;
        const redirected =
          args.some((w) => w !== null && /^(--git-dir|--work-tree)(=|$)/.test(w)) ||
          env.some((n) => n === 'GIT_DIR' || n === 'GIT_WORK_TREE' || n === 'GIT_CONFIG');
        if (dir === null || redirected) out.unresolved = true;
        else if (dir.length > 0) out.elsewhere.push({ dirs: dir, remote: target ?? '' });
        else out.gitRemotes.push(target ?? '');
      }
      return;
    }
    default: {
      const pub = PUBLISH[head];
      if (!pub) return;
      const pos = positionals(args, new Set(pub.flag ?? []));
      const verb = pos[0];
      if (verb === null || verb === undefined || !pub.verbs.has(verb)) return;
      if (head === 'yarn' && verb === 'npm' && pos[1] !== 'publish') return;
      out.sends = true;
      const named = pub.flag ? flagValue(args, pub.flag) : null;
      const h = named ? host(named) : null;
      if (named && !h) return; // a registry we cannot read: no destination claimed
      if (head === 'docker') {
        const image = pos[1];
        const first = image?.split('/')[0] ?? '';
        const reg = first.includes('.') || first.includes(':') ? host(first) : null;
        out.destinations.push(reg ?? 'host:docker.io');
        out.hostOnly.push(reg ?? 'host:docker.io');
        return;
      }
      out.destinations.push(h ?? `host:${pub.registry}`);
      out.hostOnly.push(h ?? `host:${pub.registry}`);
    }
  }
}

const LABEL_WORD = /^[a-z][a-z0-9-]{0,23}$/;

/** The closed label of a call: subcommand words only when they are plain
 *  lowercase words, so a label can never carry an argument's text. */
function callLabel(head: string, args: (string | null)[]): string {
  const word = (w: string | null | undefined): string | null =>
    typeof w === 'string' && LABEL_WORD.test(w.toLowerCase()) ? w.toLowerCase() : null;
  if (head === 'gh') {
    const pos = positionals(args, GH_HOSTNAME_FLAGS);
    const group = word(pos[0]);
    if (group === 'api') return 'gh api';
    const verb = word(pos[1]);
    return group && verb ? `gh ${group} ${verb}` : 'gh';
  }
  if (head === 'git') {
    const verb = word(positionals(args, new Set(['-C', '-c', '--git-dir', '--work-tree']))[0]);
    return verb ? `git ${verb}` : 'git';
  }
  const pub = PUBLISH[head];
  if (pub) {
    const pos = positionals(args, new Set(pub.flag ?? []));
    const verb = word(pos[0]);
    if (head === 'yarn' && verb === 'npm') return 'yarn npm publish';
    return verb ? `${head} ${verb}` : head;
  }
  return LABEL_WORD.test(head) ? head : 'command';
}

const bareHosts = (dests: string[]): string[] => [
  ...new Set(dests.map((d) => (d.startsWith('host:') ? d.slice('host:'.length) : d))),
];

function fresh(): ShellExposure {
  return {
    ...EMPTY,
    destinations: [],
    hostOnly: [],
    gitRemotes: [],
    repos: [],
    elsewhere: [],
    cdDirs: [],
    fetchDestinations: [],
    fetchKinds: [],
  };
}

/** The `&&` operator as mvdan numbers it, read once from a sample. */
let andOpCache: number | null | undefined;
function andOp(): number | null {
  if (andOpCache === undefined) {
    const sample = parseShared('a && b');
    andOpCache = typeof sample === 'symbol' ? null : (sample.Stmts[0].Cmd.Op as number);
  }
  return andOpCache;
}

/** Does this call move the shell (`cd`, `pushd`, `popd`, also behind
 *  `builtin`, `command` or another wrapper)? */
function changesDir(call: unknown): boolean {
  const c = callWords(call);
  if (!c) return false;
  if (CWD_CHANGERS.has(c.head)) return true;
  if (c.head !== 'builtin' && c.head !== 'command') return false;
  const next = c.args.find((w) => w === null || !w.startsWith('-'));
  return next === null || (next !== undefined && CWD_CHANGERS.has(next));
}

/** `/x`, and a Windows drive path (`C:/x`, `C:\\x`) as Git Bash spells it. */
function isAbsoluteDir(target: string): boolean {
  return target.startsWith('/') || /^[A-Za-z]:[\\/]/.test(target);
}

/**
 * The folder after moving to `target` from `dir`, or null when it cannot be
 * known. Followed: an absolute path, `~` and `~/...` (the host reads its own
 * HOME, the one the agent's shell inherited: only a command that can be
 * followed gets here, and nothing in it sets HOME), and a relative path that
 * starts with `./` or `../`. Not followed: `~user`, and a bare relative name,
 * which `cd` looks up in CDPATH first.
 */
function afterCd(dir: RunDir, target: string): RunDir {
  if (isAbsoluteDir(target) || target === '~' || target.startsWith('~/')) return [target];
  if (dir === null || !/^\.\.?(?:\/|$)/.test(target)) return null;
  return [...dir, target];
}

/** Git options before the subcommand that cannot send a push elsewhere. */
const GIT_PLAIN_GLOBALS = new Set(['--no-pager', '-P', '-p', '--paginate', '--no-optional-locks']);

/**
 * The folder `git -C <dir> ...` runs in, each `-C` applied in turn. Null
 * when a moved folder comes with another option that may send the push
 * elsewhere (`-c url.x.insteadOf=`, `--config-env`, `--exec-path`): only
 * `-c user.*`, `-c color.*`, `-c advice.*` and the pager options are let by.
 */
function gitRunDir(dir: RunDir, args: (string | null)[]): RunDir {
  let cur = dir;
  let clean = true;
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null) {
      clean = false;
      continue;
    }
    // Global options end at the subcommand.
    if (!w.startsWith('-')) break;
    if (w === '-C') {
      const v = args[++i];
      // `~` is expanded by the shell from HOME before git reads it.
      if (typeof v !== 'string' || v === '' || (v.startsWith('~') && !/^~(?:\/|$)/.test(v)))
        return null;
      // `-C` is a plain chdir: a bare relative name is not looked up anywhere.
      cur = afterCd(cur, /^[./~]/.test(v) || isAbsoluteDir(v) ? v : `./${v}`);
      continue;
    }
    if (w === '-c') {
      const v = args[++i];
      if (typeof v !== 'string' || !/^(?:user|color|advice)\./i.test(v)) clean = false;
      continue;
    }
    if (!GIT_PLAIN_GLOBALS.has(w)) clean = false;
  }
  return cur !== null && cur.length > 0 && !clean ? null : cur;
}

/** Shell builtins that may move the shell, change what a later word means,
 *  or set a variable from data the classifier does not read. */
const OPAQUE_HEADS = new Set([
  'eval',
  'source',
  '.',
  'trap',
  'alias',
  'unalias',
  'exec',
  'enable',
  'shopt',
  'setopt',
  'read',
  'mapfile',
  'readarray',
  'getopts',
  'let',
  'unset',
  'export',
  'declare',
  'typeset',
  'readonly',
  'local',
]);

/** `ssh` options that pick a key or a timeout, never where to connect. */
const SSH_IDENTITY_OPTIONS = new Set([
  'identityagent',
  'identitiesonly',
  'identityfile',
  'batchmode',
  'connecttimeout',
  'serveraliveinterval',
  'serveralivecountmax',
]);

/**
 * Is `value` a GIT_SSH_COMMAND that only picks the key ssh offers
 * (`ssh -o IdentityAgent=none`, `ssh -i ~/.ssh/k -o IdentitiesOnly=yes`)?
 * Such a push still goes to the host its remote names. Anything else
 * (another program, `-o ProxyCommand`, `-o Hostname`, `-J`, `-F`) may not.
 */
function plainSshCommand(value: string | null): boolean {
  if (value === null) return false;
  const words = value.trim().split(/\s+/);
  if (words[0] !== 'ssh' && words[0] !== '/usr/bin/ssh') return false;
  for (let i = 1; i < words.length; i++) {
    const w = words[i];
    if (w === '-i' && i + 1 < words.length && !words[i + 1].startsWith('-')) {
      i++;
      continue;
    }
    const opt = w === '-o' ? words[++i] : w.startsWith('-o') ? w.slice(2) : null;
    const key = opt ? /^([A-Za-z]+)[= ]/.exec(opt)?.[1]?.toLowerCase() : undefined;
    if (!key || !SSH_IDENTITY_OPTIONS.has(key)) return false;
  }
  return true;
}

/** The variables set for this call alone (`X=1 cmd`) that cannot change
 *  where its send goes: only a GIT_SSH_COMMAND that picks a key. */
function harmlessCallEnv(call: unknown): boolean {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const assigns: any[] = (call as any).Assigns || [];
  return assigns.every(
    (a) =>
      a?.Name?.Value === 'GIT_SSH_COMMAND' &&
      !a.Append &&
      !a.Index &&
      !a.Array &&
      plainSshCommand(a.Value ? resolveWordLiteral(a.Value) : null)
  );
}

/**
 * Can this command's folder be followed? Not when anything in it may move
 * the shell or set a variable without the classifier seeing where or what:
 * a function, an assignment that outlives its call (`HOME=/x;`), `export`
 * and its kin, a loop variable other than one lowercase letter, arithmetic, `${X:=v}`, `eval`, `source`, `trap`,
 * `alias`, `read`, `printf -v`, or a command word built at run time. Such a
 * command keeps the hook's folder for the calls no `cd` or `-C` moved, as
 * before, and every moved send in it is unresolved.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function isPlainCommand(f: any): boolean {
  let plain = true;
  // Variables set for one call only (`X=1 cmd`): that call is judged with
  // them (WalkState.strict), the rest of the command does not see them.
  const perCall = new Set<object>();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  walk(f, (n: any) => {
    if (!plain || !n) return false;
    switch (n.kind) {
      case 'Assign':
        if (perCall.has(n)) return true;
        plain = false;
        return false;
      case 'ForClause': {
        // `for i in 1 2 3; do ... done`: a retry loop. A loop variable of
        // one lowercase letter is no variable a program reads (HOME,
        // GIT_DIR, http_proxy); any other one, or a C-style loop, is.
        const name = n.Loop?.kind === 'WordIter' ? n.Loop.Name?.Value : undefined;
        if (typeof name === 'string' && /^[a-z]$/.test(name)) return true;
        plain = false;
        return false;
      }
      case 'FuncDecl':
      case 'DeclClause':
      case 'LetClause':
      case 'ArithmCmd':
      case 'ArithmExp':
      case 'CoprocClause':
        plain = false;
        return false;
      case 'ParamExp':
        if (n.Exp) plain = false;
        return plain;
      case 'CallExpr': {
        // A bare assignment (`X=1;`) holds for the rest of the command.
        if ((n.Args || []).length === 0) {
          if ((n.Assigns || []).length > 0) plain = false;
          return plain;
        }
        for (const a of n.Assigns || []) perCall.add(a);
        const c = callWords(n);
        const first = resolveWordLiteral(n.Args[0]);
        if (c === null || first === null) {
          plain = false;
          return false;
        }
        const heads = [first.toLowerCase().split('/').pop() ?? '', c.head];
        if (heads.some((h) => OPAQUE_HEADS.has(h))) plain = false;
        // `printf -v NAME` sets a variable.
        if (c.head === 'printf' && (c.args[0] === null || c.args.includes('-v'))) plain = false;
        return plain;
      }
    }
    return true;
  });
  return plain;
}

/**
 * The folder every call of `f` runs in. A `cd <literal>` is followed only
 * in a command that can be followed (`plain`, isPlainCommand) and only
 * where it surely runs before what comes after: a statement of its own at
 * the top level, or a link of an `&&` chain there. Any other change of
 * folder (`pushd`, `cd -`, a variable, a `cd` in a pipeline, a subshell, an
 * `||` list, a loop, a background job) leaves the folder unknown until the
 * next followed `cd` to an absolute path. `sh -c` payloads start from the
 * folder of the `sh` call.
 */
function runDirs(
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  f: any,
  base: RunDir,
  plain: boolean,
  moved: string[][]
): Map<object, RunDir> {
  const at = new Map<object, RunDir>();
  let dir: RunDir = base;
  /** Give every call under `node` the folder `d`; true when one of them
   *  changes the folder (they are all unknown then). */
  const markAll = (node: unknown, d: RunDir): boolean => {
    const calls: object[] = [];
    let changer = false;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    walk(node as any, (n: any) => {
      if (n?.kind !== 'CallExpr' || (n.Args || []).length === 0) return true;
      calls.push(n);
      if (changesDir(n)) changer = true;
      return true;
    });
    for (const c of calls) at.set(c, changer ? null : d);
    return changer;
  };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const visit = (stmt: any): void => {
    const cmd = stmt?.Cmd;
    if (!cmd) return;
    // A statement that simply runs, in the foreground, with no redirect.
    const bare =
      !stmt.Background && !stmt.Negated && !stmt.Coprocess && !(stmt.Redirs || []).length;
    if (bare && cmd.kind === 'BinaryCmd' && cmd.Op === andOp()) {
      visit(cmd.X);
      visit(cmd.Y);
      return;
    }
    if (bare && cmd.kind === 'CallExpr' && (cmd.Args || []).length > 0) {
      if (changesDir(cmd)) {
        at.set(cmd, dir);
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const words = (cmd.Args as any[]).map((w) => resolveWordLiteral(w));
        const target = words[1];
        dir =
          plain &&
          words.length === 2 &&
          words[0] === 'cd' &&
          !(cmd.Assigns || []).length &&
          typeof target === 'string' &&
          target !== '' &&
          !target.startsWith('-')
            ? afterCd(dir, target)
            : null;
        if (dir !== null) moved.push(dir);
        return;
      }
    }
    // `( cd x && ... )`: a subshell's `cd` ends with it. Its calls run in a
    // folder not followed here; the command's own folder is unchanged.
    if (bare && cmd.kind === 'Subshell') {
      markAll(stmt, dir);
      return;
    }
    // Anything else runs where the command stands. A change of folder inside
    // it (in a pipeline, a loop, an `||` list) leaves the folder unknown.
    if (markAll(stmt, dir)) dir = null;
  };
  for (const stmt of f.Stmts || []) visit(stmt);
  return at;
}

function walkCalls(command: string, out: ShellExposure, depth: number, state: WalkState): void {
  const f = parseShared(command);
  if (typeof f === 'symbol' || !f) return;
  const outer = { dir: state.dir, plain: state.plain, strict: state.strict };
  state.plain = outer.plain && isPlainCommand(f);
  const dirs = runDirs(f, state.dir, state.plain, out.cdDirs);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  walk(f, (node: any) => {
    if (!node) return false;
    const type = node.kind;
    // `export GH_REPO=x && gh ...`, `declare -x GIT_DIR=...`, `GH_REPO=x; ...`:
    // the variable reaches every later call of the command.
    if (type === 'DeclClause') {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      for (const a of (node as any).Args || []) if (a?.Name?.Value) state.env.add(a.Name.Value);
      return true;
    }
    // A redirect into bash's /dev/tcp or /dev/udp pseudo-file sends whatever
    // the statement writes to that host (fw#372 A1).
    if (type === 'Stmt') {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      for (const r of (node as any).Redirs || []) {
        const h = devNetRedirectHost(r?.Word ? resolveWordLiteral(r.Word) : null);
        if (!h) continue;
        out.sends = true;
        out.destinations.push(`host:${h}`);
        out.hostOnly.push(`host:${h}`);
        state.calls?.push({ via: 'redirect', sends: true, fetches: false, hosts: [h] });
      }
      return true;
    }
    if (type !== 'CallExpr') return true;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const call = node as any;
    if ((call.Args || []).length === 0) {
      for (const a of call.Assigns || []) if (a?.Name?.Value) state.env.add(a.Name.Value);
      return true;
    }
    const c = callWords(node);
    if (!c) return true;
    state.dir = dirs.has(node) ? (dirs.get(node) as RunDir) : null;
    state.strict =
      !state.plain ||
      c.wrapped ||
      (c.env.length > 0 && !harmlessCallEnv(node)) ||
      state.env.size > 0;
    if (SHELLS.has(c.head) && depth < MAX_DEPTH) {
      // A shell behind a wrapper or with its own variables: its payload is
      // followed from an unknown folder once anything moved it.
      if (state.strict && state.dir !== null && state.dir.length > 0) state.dir = null;
      const wasPlain = state.plain;
      if (state.strict) state.plain = false;
      const i = c.args.findIndex((w) => w === '-c' || w === '-lc' || w === '-ec');
      const payload = i >= 0 ? c.args[i + 1] : null;
      if (typeof payload === 'string') walkCalls(payload, out, depth + 1, state);
      state.plain = wasPlain;
      return true;
    }
    const env = [...c.env, ...state.env];
    if (fetchRouting(c.head, c.args, env)) out.fetchRouted = true;
    if (!state.calls) {
      classifyCall(c.head, c.args, c.prefixes, env, state, out);
      return true;
    }
    // Listing the calls: this one is classified on its own, noted, and
    // folded into `out` exactly as the direct call above would have left it.
    const one = fresh();
    classifyCall(c.head, c.args, c.prefixes, env, state, one);
    out.fetches ||= one.fetches;
    out.sends ||= one.sends;
    out.unresolved ||= one.unresolved;
    out.destinations.push(...one.destinations);
    out.hostOnly.push(...one.hostOnly);
    out.gitRemotes.push(...one.gitRemotes);
    out.repos.push(...one.repos);
    out.elsewhere.push(...one.elsewhere);
    out.cdDirs.push(...one.cdDirs);
    out.fetchDestinations.push(...one.fetchDestinations);
    out.fetchKinds.push(...one.fetchKinds);
    if (one.sends || one.fetches) {
      state.calls.push({
        via: callLabel(c.head, c.args),
        sends: one.sends,
        fetches: one.fetches,
        hosts: bareHosts(one.sends ? one.destinations : one.fetchDestinations),
      });
    }
    return true;
  });
  state.dir = outer.dir;
  state.plain = outer.plain;
  state.strict = outer.strict;
}

/**
 * The network-facing calls of a command, one entry per call, in order. The
 * same walk as classifyShellExposure (wrappers stripped, `sh -c` payloads
 * read), kept per call so an audit row can say `git push` and `curl` to
 * which host instead of one merged answer. Never throws.
 */
export function classifyShellCalls(command: string): ShellCall[] {
  const calls: ShellCall[] = [];
  try {
    walkCalls(command, fresh(), 0, {
      dir: [],
      strict: false,
      plain: true,
      env: new Set(),
      calls,
    });
  } catch {
    return [];
  }
  return calls;
}

// Flags that send a fetch somewhere other than its URL's host, or let a
// stand-in answer for it (fw#398 fix 2).
const ROUTING_FLAGS: Record<string, RegExp> = {
  curl: /^(?:-x|--proxy|--preproxy|--socks4a?|--socks5(?:-hostname)?|--resolve|--connect-to|--doh-url|-k|--insecure|-K|--config)(?:=|$)|^-[a-zA-Z]*[xkK]/,
  wget: /^(?:-e|--execute|--no-check-certificate|--config|-Y|--proxy)(?:=|$)|^-[a-zA-Z]*e/,
  git: /^(?:-c|--config-env)(?:=|$)/,
  gh: /^--hostname(?:=|$)/,
};
const ROUTING_ENV =
  /proxy|^GH_HOST$|^GH_ENTERPRISE|^GIT_SSH|^GIT_CONFIG|^CURL_HOME$|^WGETRC$|^SSL_CERT|^CURL_CA/i;
const GIT_ROUTING_VALUE = /proxy|insteadof|sslverify|sslcainfo|sslcert|^http\./i;

/** Does this call's fetch possibly go elsewhere than its URL's host? */
function fetchRouting(head: string, args: (string | null)[], env: readonly string[]): boolean {
  if (env.some((n) => ROUTING_ENV.test(n))) return true;
  const re = ROUTING_FLAGS[head];
  if (!re) return false;
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null || !re.test(w)) continue;
    if (head !== 'git') return true;
    // git: only a -c that touches the transport or rewrites urls.
    const v = w.includes('=') && !w.startsWith('-c=') ? w : args[i + 1];
    if (v === null || v === undefined || GIT_ROUTING_VALUE.test(v)) return true;
  }
  return false;
}

// Commands that only put the text they are given into a file (fw#398 fix 4).
const TEXT_WRITERS = new Set(['cat', 'echo', 'printf', 'tee', 'mkdir', 'true', ':']);

/**
 * Does every call in `command` only write text it was given (`cat > f
 * <<EOF`, `echo x >> f`, `tee f`, `mkdir -p d`)? Then the files the host
 * sees written are all the command writes. Any other program (`python3 -c`,
 * `sed`, a script) may write files the host does not see. Never throws;
 * false when unsure.
 */
export function onlyTextWriters(command: string): boolean {
  try {
    const f = parseShared(command);
    if (typeof f === 'symbol' || !f) return false;
    let ok = true;
    let calls = 0;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    walk(f, (node: any) => {
      if (!ok || !node) return false;
      const kind = node.kind;
      if (kind === 'CmdSubst' || kind === 'ProcSubst') {
        ok = false;
        return false;
      }
      if (kind !== 'CallExpr') return true;
      if ((node.Args || []).length === 0) return true;
      const c = callWords(node);
      calls++;
      if (!c || !TEXT_WRITERS.has(c.head) || c.env.length > 0) ok = false;
      return true;
    });
    return ok && calls > 0;
  } catch {
    return false;
  }
}

/** One call of a command: its program and its words (null: not literal). */
export interface ShellCallWords {
  head: string;
  args: (string | null)[];
}

/**
 * Every call in `command`: its program, lower case and without its folder
 * (`/usr/bin/python3` is `python3`), wrappers removed (`sudo`, `env`,
 * `timeout`), and its arguments. Null when the command does not parse or a
 * call's program is not literal (`$CMD args`, `$(which x)`): then nobody can
 * say what runs.
 */
export function shellCallList(command: string): ShellCallWords[] | null {
  try {
    const f = parseShared(command);
    if (typeof f === 'symbol' || !f) return null;
    const heads: ShellCallWords[] = [];
    let ok = true;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    walk(f, (node: any) => {
      if (!ok || !node) return false;
      if (node.kind !== 'CallExpr') return true;
      if ((node.Args || []).length === 0) return true;
      const c = callWords(node);
      if (!c) ok = false;
      else heads.push({ head: c.head, args: c.args });
      return true;
    });
    return ok ? heads : null;
  } catch {
    return null;
  }
}

/** The program of every call in `command` (shellCallList), or null. */
export function shellCallHeads(command: string): string[] | null {
  return shellCallList(command)?.map((c) => c.head) ?? null;
}

/** Classify a shell command as a source, a sink, both or neither. Never throws. */
export function classifyShellExposure(command: string): ShellExposure {
  const out = fresh();
  try {
    walkCalls(command, out, 0, { dir: [], strict: false, plain: true, env: new Set() });
  } catch {
    return { ...EMPTY };
  }
  out.destinations = [...new Set(out.destinations)];
  out.hostOnly = [...new Set(out.hostOnly)];
  out.fetchDestinations = [...new Set(out.fetchDestinations)];
  out.gitRemotes = [...new Set(out.gitRemotes)];
  out.repos = [...new Set(out.repos)];
  out.fetchKinds = [...new Set(out.fetchKinds)];
  const seen = new Set<string>();
  const once = (k: string): boolean => (seen.has(k) ? false : (seen.add(k), true));
  out.elsewhere = out.elsewhere.filter((e) => once(JSON.stringify([e.dirs, e.remote])));
  out.cdDirs = out.cdDirs.filter((d) => once(JSON.stringify(d)));
  return out;
}
