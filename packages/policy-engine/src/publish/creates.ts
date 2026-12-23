// packages/policy-engine/src/publish/creates.ts
// The calls that open a pull request or an issue, read from the parsed
// command or from an MCP call (node9Firewall#593).
//
// The answer is what the command SAYS: the repository it names, or that it
// names none, and the folder it runs in. Which repository `gh` then picks,
// and whether it is the user's own, needs the disk: the host decides it
// (src/exposure/publish-target.ts).
//
// Counted: `gh pr create|new`, `gh issue create|new`, a `gh api` write to
// `repos/OWNER/NAME/pulls|issues`, a GraphQL createPullRequest/createIssue,
// and the GitHub MCP server's tools. Not counted, because nothing is
// published: `--web` (opens a browser), `--dry-run`, `--help`.
//
// This guards against a mistake, so it follows the ordinary ways of writing
// a command: `cd x && gh ...`, `REPO=o/n; gh ... -R "$REPO"`, `url=$(gh ...)`,
// `sh -c`. What it cannot follow it reports as unknown (null), never as a
// guess. Pure: a string in, a list out, never throws.
//
// Not seen at all: a GraphQL request read from a file, and a
// script file that calls gh.

import {
  baseWord,
  commandSlotPayload,
  findActionRanges,
  isPipeOp,
  isPlainParam,
  literalShellPayload,
  parseShared,
  rebindsPositionals,
  recordedExpansion,
  resolveWordLiteral,
  unwrapCommandHead,
  withCommandScope,
  parseSharedWhole,
} from '../shell';
import { lazy } from '../shell/mvdan';
import {
  argumentWords,
  isHandedName,
  MAX_HANDED_WORDS,
  stdinShellScripts,
} from '../shell/stdin-script';
import { walk } from '../shell/plain-tree';
import { POSIX_SHELLS, shellProgram } from '../shell/shell-program';
import { shellFileOps } from '../shell/text-writes';
import { ghRepoArg } from '../exposure/shell';
import { API_VALUE_FLAGS, API_VALUE_LETTERS, readFlags } from './flags';
import {
  curlUpload,
  ghApiUpload,
  ghUpload,
  GitState,
  UNREAD,
  uploadsFromText,
  type PublicUpload,
  type UploadCall,
} from './uploads';

export interface PublishCreate {
  kind: 'pull request' | 'issue';
  /** What ran, in a closed shape for the audit row: never an argument. */
  via: string;
  /**
   * The repository the call names, `host/owner/name`. Undefined: it names
   * none, so the tool picks one. Null: it names one that cannot be read.
   */
  repo?: string | null;
  /** The call clears GH_REPO: the one in the agent's environment is not used. */
  noEnvRepo?: true;
  /** The host set for the call (`GH_HOST`, `--hostname`), when it is not github.com. */
  host?: string;
  /**
   * The folders the command moves to before the call, in order, as
   * `resolveRunDir` reads them (absolute, `~/x`, `./x`, `../x`). Empty is the
   * hook's own folder; null is a folder that cannot be read.
   */
  dirs: string[] | null;
  /** `gh pr create` with no `--head`: the branch it offers is on a remote of
   *  its folder as the folder is now. */
  ownBranch?: true;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Node = any;

const GITHUB = 'github.com';
const MAX_DEPTH = 6;
/** The most calls listed for one command; a command with more is no mistake. */
const MAX_CREATES = 50;
/** Longer commands are not read by the text fallback. */
const MAX_FALLBACK_CHARS = 200_000;

/** Runs of scripts the command itself wrote, read in one command. */
const MAX_SCRIPT_RUNS = 8;

/** Unreadable substitutions kept as unknown values in one command. */
const MAX_MASKED = 50;

/** `gh` in any quoting, a push, or a call of the API: else nothing to read. */
const mayPublish = (text: string): boolean =>
  /gh|api\.github\.com/.test(text) || (text.includes('git') && text.includes('push'));
/** The most function bodies read for one command. */
const MAX_BODIES = 200;
/** The commands of the shell itself that this walk follows. */
const OWN_COMMANDS = new Set(['cd', 'pushd', 'popd', 'read', 'mapfile', 'readarray', 'unset']);
const CREATE_VERBS = new Set(['create', 'new']);

/** Short flags of `gh pr|issue create` that take a value. */
const CREATE_VALUE_LETTERS = new Set([...'aBbFHlmpRrTt']);
/** Long flags of `gh pr|issue create` that take none. Any other long flag
 *  takes one: gh accepts no operand here, so a word after it is its value. */
const CREATE_BOOL_FLAGS = new Set([
  '--draft',
  '--editor',
  '--fill',
  '--fill-first',
  '--fill-verbose',
  '--no-maintainer-edit',
  '--web',
  '--dry-run',
  '--help',
]);
/** A repository as `-R` and `GH_REPO` take it, or null when it is not one. */
function repoFrom(value: string | null | undefined, host: string): string | null {
  if (typeof value !== 'string') return null;
  const { repo } = ghRepoArg(value.trim(), host);
  return repo.endsWith('/*') || !/^[^/\s]+\/[^/\s]+\/[^/\s]+$/.test(repo) ? null : repo;
}

/** The commands before the call in the same line that decide where it goes. */
interface Before {
  /** `gh repo set-default o/n`: the repository later calls use. */
  chosen?: string | null;
  /** The remotes may no longer be the ones on the disk. */
  remotesChanged: boolean;
  /** `export GH_REPO=...` and its kin; null is a value that cannot be read. */
  env: Map<string, string | null>;
}

/** What turns `$x` into something computed from it. */
const PARAM_CHANGES = ['Excl', 'Length', 'Width', 'Index', 'Slice', 'Repl', 'Exp'] as const;

type Dirs = string[] | null;

/** The `||` operator as mvdan numbers it, read once from a sample. */
let orOpCache: number | undefined;
function orOp(): number {
  if (orOpCache === undefined) {
    const sample = parseShared('a || b');
    orOpCache = typeof sample === 'symbol' ? -1 : (sample.Stmts[0].Cmd.Op as number);
  }
  return orOpCache;
}

/** The folder after `cd target`, spelled for resolveRunDir. */
function afterCd(dirs: Dirs, target: string | null | undefined): Dirs {
  if (typeof target !== 'string' || target === '' || target.startsWith('-')) return null;
  if (target === '~' || target.startsWith('~/')) return [target];
  if (target.startsWith('~')) return null;
  if (target.startsWith('/') || /^[A-Za-z]:[\\/]/.test(target)) return [target];
  if (dirs === null) return null;
  return [...dirs, /^\.\.?(?:\/|$)/.test(target) ? target : `./${target}`];
}

class CreateWalk {
  readonly found: PublishCreate[] = [];
  /** Files put where strangers read them (uploads.ts). */
  readonly uploads: PublicUpload[] = [];
  private git = new GitState();
  private before: Before = { remotesChanged: false, env: new Map() };
  /** Plain assignments in the order they run (`cd x && R=o/n`): the shared
   *  table holds only the ones that surely run, which is stricter than the
   *  reading of a destination needs. */
  private vars = new Map<string, string | null>();
  private scriptRuns = 0;

  /** `scripts`: the files the command writes with text it spells out. */
  constructor(private readonly scripts: Map<string, string> = new Map()) {}

  /** A word as text, or null when it cannot be read. A variable this walk
   *  followed has its value from here; the shared table reads the rest. */
  private word(w: Node): string | null {
    const followed = (p: Node): boolean =>
      p.kind === 'ParamExp' && this.vars.has(p.Param?.Value) && !PARAM_CHANGES.some((k) => p[k]);
    const holds = (parts: Node[]): boolean =>
      (parts || []).some((p) => followed(p) || (p.kind === 'DblQuoted' && holds(p.Parts)));
    if (!holds(w?.Parts)) return resolveWordLiteral(w);
    let text = '';
    const add = (parts: Node[], wrap: (p: Node) => Node): boolean =>
      (parts || []).every((p) => {
        if (p.kind === 'DblQuoted' && holds(p.Parts))
          return add(p.Parts, (q) => wrap({ ...p, Parts: [q] }));
        const piece = followed(p)
          ? this.vars.get(p.Param.Value)
          : resolveWordLiteral({ ...w, Parts: [wrap(p)] });
        if (typeof piece !== 'string') return false;
        text += piece;
        return true;
      });
    return add(w.Parts, (p) => p) ? text : null;
  }

  /** Functions defined so far; null is one whose body depends on what ran. */
  private funcs = new Map<string, Node | null>();
  /** Every body defined, and the ones read at a call. */
  private bodies: Node[] = [];
  private bodiesRead = new Set<Node>();
  private bodyReads = 0;
  /** The values `local` hides, for the function being read. */
  private locals: Map<string, string | null | undefined> | null = null;

  /** What the function being read was handed, with UNREAD for what is not known. */
  private handed: string[] = [];

  /** The words a call's arguments become: `"$@"` is every word of the call the
   *  function was run by. */
  private argWords(args: Node[], read: (w: Node) => string | null): (string | null)[] {
    return (args || []).flatMap((a) => {
      const words = argumentWords(a, read);
      // Unquoted, a value with spaces is several words (`X="-t a"; gh ... $X`).
      if (!(a?.Parts ?? []).some((p: Node) => p.kind === 'ParamExp')) return words;
      return words.flatMap((w) => (w === null ? [w] : w.split(/[ \t\n]+/).filter(Boolean)));
    });
  }

  /** A word with UNREAD for each part that cannot be read. */
  private loose(w: Node): string {
    const whole = this.word(w);
    if (whole !== null) return whole;
    let text = '';
    const add = (parts: Node[], wrap: (p: Node) => Node): void => {
      for (const p of parts || []) {
        if (p.kind === 'DblQuoted') add(p.Parts, (q) => wrap({ ...p, Parts: [q] }));
        else
          text +=
            this.word({ ...w, Parts: [wrap(p)] }) ??
            (isPlainParam(p) ? this.handed[Number(p.Param?.Value) - 1] : undefined) ??
            UNREAD;
      }
    };
    add(w?.Parts, (p) => p);
    return text;
  }

  /** Read a child process: the values it sets end with it. What it writes to
   *  the git settings stays. */
  private child(read: () => void): void {
    const vars = new Map(this.vars);
    const env = new Map(this.before.env);
    const funcs = new Map(this.funcs);
    read();
    this.vars = vars;
    this.before.env = env;
    this.funcs = funcs;
  }

  /** Read what another shell runs (`sh -c`, a script): its `$1` and `"$@"` are
   *  its own words, not those of the function that starts it. */
  private shell(read: () => void): void {
    const handed = this.handed;
    this.child(() => {
      this.handed = [];
      for (const n of this.vars.keys()) if (isHandedName(n)) this.vars.set(n, null);
      read();
    });
    this.handed = handed;
  }

  /** Read a function's body where it is called: in this shell, from the
   *  folder and with the values of that moment, `$1` and `"$@"` being the
   *  words it is called with. The folder it leaves behind. */
  private callFunction(
    body: Node,
    call: Node,
    args: { words: (string | null)[]; loose: string[] },
    dirs: Dirs,
    depth: number,
    enter: (s: Node) => void
  ): Dirs {
    if (depth >= MAX_DEPTH || ++this.bodyReads > MAX_BODIES) return null;
    this.bodiesRead.add(body);
    const outer = this.locals;
    const locals = (this.locals = new Map<string, string | null | undefined>());
    // `R=x f`: the value is there while f runs, for what f starts as well.
    const env = new Map<string, string | null | undefined>();
    for (const a of call.Assigns || []) {
      const name: string | undefined = a?.Name?.Value;
      if (!name) continue;
      const value = a.Value ? this.word(a.Value) : '';
      if (!locals.has(name)) locals.set(name, this.vars.get(name));
      if (!env.has(name)) env.set(name, this.before.env.get(name));
      this.vars.set(name, value);
      this.before.env.set(name, value);
    }
    const outerHanded = this.handed;
    const moved = rebindsPositionals(body);
    this.handed = moved ? [] : args.loose;
    const own = args.words.slice(0, MAX_HANDED_WORDS);
    const one = own.length === 1 ? own[0] : own.length === 0 ? '' : null;
    const handed = new Map<string, string | null>([
      ...own.map((w, i): [string, string | null] => [String(i + 1), w]),
      ['@', one],
      ['*', one],
      ['#', String(args.words.length)],
    ]);
    for (const name of new Set([...this.vars.keys(), ...handed.keys()])) {
      if (!isHandedName(name)) continue;
      if (!locals.has(name)) locals.set(name, this.vars.get(name));
      this.vars.set(name, moved ? null : (handed.get(name) ?? null));
    }
    const after = this.stmt(body, dirs, depth + 1, enter);
    this.handed = outerHanded;
    for (const [now, was] of [
      [this.vars, locals],
      [this.before.env, env],
    ] as const)
      for (const [name, value] of was)
        if (value === undefined) now.delete(name);
        else now.set(name, value);
    this.locals = outer;
    return after;
  }

  /** Bodies no call here was seen to run (`trap f EXIT`, `$cmd`, or never):
   *  from which folder and with which values is not known. */
  private uncalled(since: number, depth: number, enter: (s: Node) => void): void {
    for (const body of this.bodies.slice(since)) {
      if (this.bodiesRead.has(body)) continue;
      this.bodiesRead.add(body);
      this.child(() => {
        for (const n of this.vars.keys()) this.vars.set(n, null);
        for (const n of this.before.env.keys()) this.before.env.set(n, null);
        this.stmt(body, null, depth, enter);
      });
    }
  }

  /** Read parts of which it is not known whether they ran: what one of them
   *  changed is unknown to the others and after them. */
  private maybe(reads: (() => void)[]): void {
    const vars = new Map(this.vars);
    const env = new Map(this.before.env);
    const funcs = new Map(this.funcs);
    const chosen = this.before.chosen;
    let choice = chosen;
    const redefined = new Set<string>();
    const changed = { vars: new Set<string>(), env: new Set<string>() };
    const settle = (): void => {
      for (const [now, was, names] of [
        [this.vars, vars, changed.vars],
        [this.before.env, env, changed.env],
      ] as const)
        for (const n of new Set([...now.keys(), ...was.keys()]))
          if (now.get(n) !== was.get(n)) names.add(n);
      for (const [n, body] of this.funcs) if (funcs.get(n) !== body) redefined.add(n);
      this.funcs = new Map(funcs);
      for (const n of redefined) this.funcs.set(n, null);
      if (this.before.chosen !== chosen) choice = null;
      this.vars = new Map(vars);
      this.before.env = new Map(env);
      for (const n of changed.vars) this.vars.set(n, null);
      for (const n of changed.env) this.before.env.set(n, null);
      this.before.chosen = choice;
    };
    for (const read of reads) {
      read();
      settle();
    }
  }

  /** Read one command string from `dirs`. False when it does not parse. */
  run(command: string, depth: number, dirs: Dirs): boolean {
    if (depth > MAX_DEPTH) return true;
    const read = (text: string): boolean =>
      // Whole text or nothing: the reading below for a text that does not
      // parse covers all of it, where a recovered part would drop the call.
      withCommandScope(
        text,
        (file, enter) => {
          const since = this.bodies.length;
          this.list(file.Stmts, dirs, depth, enter);
          this.uncalled(since, depth, enter);
        },
        true
      ) === 'ok';
    if (read(command)) return true;
    const plain = maskUnreadableSubstitutions(command);
    return plain !== null && read(plain);
  }

  private list(stmts: Node[], dirs: Dirs, depth: number, enter: (s: Node) => void): Dirs {
    let at = dirs;
    for (const s of stmts || []) at = this.stmt(s, at, depth, enter);
    return at;
  }

  /** Read one statement that runs in `dirs`; the folder it leaves behind. */
  private stmt(stmt: Node, dirs: Dirs, depth: number, enter: (s: Node) => void): Dirs {
    if (!stmt || this.found.length >= MAX_CREATES || this.uploads.length >= MAX_CREATES)
      return dirs;
    enter(stmt);
    for (const r of stmt.Redirs || []) this.nested([r?.Word, r?.Hdoc], dirs, depth, enter);
    for (const s of stdinShellScripts(stmt)) this.shell(() => this.run(s.code, depth + 1, dirs));
    if (stmt.Background || stmt.Coprocess) {
      this.child(() => this.cmd(stmt.Cmd, dirs, depth, enter, stmt.Redirs));
      return dirs;
    }
    return this.cmd(stmt.Cmd, dirs, depth, enter, stmt.Redirs);
  }

  private cmd(
    cmd: Node,
    dirs: Dirs,
    depth: number,
    enter: (s: Node) => void,
    redirs?: Node[]
  ): Dirs {
    if (!cmd) return dirs;
    const list = (stmts: Node[], from: Dirs): Dirs => this.list(stmts, from, depth, enter);
    const same = (a: Dirs, b: Dirs): boolean => JSON.stringify(a) === JSON.stringify(b);
    switch (cmd.kind) {
      case 'CallExpr':
        this.nested([...(cmd.Assigns || []), ...(cmd.Args || [])], dirs, depth, enter);
        return this.call(cmd, dirs, depth, enter, redirs);
      case 'DeclClause':
        this.nested(cmd.Args || [], dirs, depth, enter);
        this.declare(cmd);
        return dirs;
      case 'BinaryCmd': {
        if (isPipeOp(cmd.Op)) {
          this.child(() => this.stmt(cmd.X, dirs, depth, enter));
          this.child(() => this.stmt(cmd.Y, dirs, depth, enter));
          return dirs;
        }
        const left = this.stmt(cmd.X, dirs, depth, enter);
        // After `a && b` both are taken as run, for the folder and the values
        // alike; `b` in `a || b` runs only when `a` failed.
        if (cmd.Op !== orOp()) return this.stmt(cmd.Y, left, depth, enter);
        let right: Dirs = left;
        this.maybe([() => (right = this.stmt(cmd.Y, left, depth, enter))]);
        // `cd a || exit 1` goes on in `a`; after `cd a || cd b` or
        // `test -d a || cd b` the shell may be in either.
        return same(left, right) ? right : null;
      }
      case 'Subshell':
        this.child(() => list(cmd.Stmts, dirs));
        return dirs;
      case 'Block':
        return list(cmd.Stmts, dirs);
      case 'FuncDecl':
        if (cmd.Name?.Value && cmd.Body) {
          this.funcs.set(cmd.Name.Value, cmd.Body);
          this.bodies.push(cmd.Body);
        }
        return dirs;
      default: {
        // `if`, `for`, `while`, `case`. Which part ran is not known, so a
        // folder or a value changed inside one is not known after it.
        this.nested(ownWords(cmd), dirs, depth, enter);
        // A loop's own variable has another value each time round.
        if (cmd.Loop?.Name?.Value) this.vars.set(cmd.Loop.Name.Value, null);
        let entry: Dirs = dirs;
        let moved = false;
        const part = (cond: Node[] | undefined, body: Node[] | undefined, sure: boolean) => () => {
          // `if cd x; then` goes on in x; the next part starts where a
          // condition that failed left the shell, which may be either.
          const at = list(cond ?? [], entry);
          if (!same(list(body ?? [], sure || same(at, entry) ? at : null), dirs)) moved = true;
          if (!same(at, entry)) entry = null;
        };
        const parts: (() => void)[] = [];
        if (cmd.kind === 'IfClause')
          for (let c = cmd; c; c = c.Else === c ? null : c.Else)
            parts.push(part(c.Cond, c.Then, true));
        else if (cmd.kind === 'TimeClause') parts.push(part([], cmd.Stmt ? [cmd.Stmt] : [], true));
        else if (cmd.kind === 'CaseClause')
          for (const item of cmd.Items || []) parts.push(part([], item?.Stmts, true));
        else parts.push(part(cmd.Cond, cmd.Do, !cmd.Until));
        this.maybe(parts);
        return moved || entry === null ? null : dirs;
      }
    }
  }

  /** `$(...)`, backticks and `<(...)` inside these words: a subshell each. */
  private nested(nodes: Node[], dirs: Dirs, depth: number, enter: (s: Node) => void): void {
    for (const n of nodes) {
      if (!n) continue;
      walk(n, (x: Node) => {
        if (x?.kind !== 'CmdSubst' && x?.kind !== 'ProcSubst') return true;
        this.child(() => this.list(x.Stmts, dirs, depth, enter));
        return false;
      });
    }
  }

  /** `export GH_REPO=o/n`, `declare -x GH_HOST=h`, and `export GH_REPO`. */
  private declare(decl: Node): void {
    const hides = this.locals !== null && /^(?:local|declare|typeset)$/.test(decl.Variant?.Value);
    for (const a of decl.Args || []) {
      const name: string | undefined = a?.Name?.Value;
      if (!name) continue;
      if (hides && !this.locals!.has(name)) this.locals!.set(name, this.vars.get(name));
      if (a.Value || a.Array) this.vars.set(name, a.Value && !a.Append ? this.word(a.Value) : null);
      if (name !== 'GH_REPO' && name !== 'GH_HOST') continue;
      const value = this.vars.has(name)
        ? (this.vars.get(name) as string | null)
        : (recordedExpansion(name) ?? null);
      this.before.env.set(name, value);
    }
  }

  private call(
    call: Node,
    dirs: Dirs,
    depth: number,
    enter: (s: Node) => void,
    redirs?: Node[]
  ): Dirs {
    let words = this.argWords(call.Args, (w) => this.word(w));
    if (words.length === 0) {
      for (const a of call.Assigns || []) {
        const name: string | undefined = a?.Name?.Value;
        if (!name) continue;
        const value = a.Append || a.Index ? null : a.Value ? this.word(a.Value) : '';
        this.vars.set(name, value);
        // `GH_REPO=x;` reaches gh only when the name is exported already.
        // After it was cleared, whether it does is not known.
        const exported = this.before.env.get(name);
        if (exported !== undefined) this.before.env.set(name, exported === '' ? null : value);
      }
      return dirs;
    }
    const loose = lazy(() => this.argWords(call.Args, (w) => this.loose(w)) as string[]);
    const body = words[0] === null ? undefined : this.funcs.get(words[0]);
    if (body) {
      const args = { words: words.slice(1), loose: loose().slice(1) };
      return this.callFunction(body, call, args, dirs, depth, enter);
    }
    // Defined in a branch: it may have run, and is read as the program or the
    // command it is named after, which such a function hands its words to.
    if (body === null && !/^(?:gh|git|curl|cd|pushd)$/.test(words[0] as string)) return null;
    if (/^(?:builtin|command)$/.test(words[0] ?? '') && OWN_COMMANDS.has(words[1] ?? ''))
      words = words.slice(1);
    const first = words[0];
    if (first === 'cd' || first === 'pushd') {
      const operands = words.slice(1).filter((w) => w !== '--' && w !== '-P' && w !== '-L');
      if (operands.length === 0) return first === 'cd' ? ['~'] : null;
      return operands.length === 1 ? afterCd(dirs, operands[0]) : null;
    }
    if (first === 'popd') return null;
    if (first === 'read' || first === 'mapfile' || first === 'readarray') {
      for (const w of words.slice(1)) if (w !== null) this.vars.set(w, null);
      return dirs;
    }
    if (first === 'unset') {
      for (const w of words.slice(1)) {
        if (w === null || w.startsWith('-')) continue;
        this.vars.set(w, '');
        this.before.env.set(w, '');
      }
      return dirs;
    }

    // `find . -exec A ; -exec B ;` runs each action: one reading for each.
    const find = words.findIndex((w) => baseWord(w) === 'find');
    const actions =
      find >= 0 && find <= unwrapCommandHead(words) ? findActionRanges(words, find) : [];
    const one = (from: number[]): void =>
      this.program(
        call,
        from.map((i) => words[i]),
        () => from.map((i) => loose()[i]),
        dirs,
        depth,
        redirs
      );
    const order = words.map((_, i) => i);
    if (actions.length < 2) one(order);
    else
      for (const [from, to] of actions)
        one([...order.slice(0, find + 1), ...order.slice(from - 1, to + 1)]);
    return dirs;
  }

  /** One program a call runs, behind whatever wraps it. */
  private program(
    call: Node,
    words: (string | null)[],
    loose: () => string[],
    dirs: Dirs,
    depth: number,
    redirs: Node[] | undefined
  ): void {
    let at = unwrapCommandHead(words);
    // `env -i gh pr create`, `sudo -E gh ...`: the shared reading takes the
    // word after a wrapper's flag for the flag's value.
    if (/^(?:pr|issue|api|repo)$/.test(words[at] ?? '') && baseWord(words[at - 1]) === 'gh') at--;
    // The same for the two other programs that upload.
    const taken = words.findIndex(
      (w, i) =>
        i > 0 &&
        i < at &&
        /^(?:git|curl)$/.test(baseWord(w)) &&
        /^(?:-[EiHnSbA0]|--preserve-env|--ignore-environment)$/.test(words[i - 1] ?? '')
    );
    if (taken > 0) at = taken;
    const head = baseWord(words[at]);
    const env = new Map(this.before.env);
    let from = dirs;
    for (const a of call.Assigns || [])
      if (a?.Name?.Value) env.set(a.Name.Value, a.Value ? this.word(a.Value) : '');
    let inEnv = false; // among the words of `env`, itself behind a wrapper or not
    for (let i = 0; i < at; i++) {
      const w = words[i];
      const m = w === null ? null : /^([A-Za-z_]\w*)=(.*)$/s.exec(w);
      if (m) env.set(m[1], m[2]);
      else if (
        w !== null &&
        !w.startsWith('-') &&
        !/^(?:-[uCS]|--(?:unset|chdir))$/.test(words[i - 1] ?? '')
      )
        inEnv = baseWord(w) === 'env';
      else if (inEnv && w !== null) {
        const gone = /^(?:-u|--unset(?:=|$))(.*)$/s.exec(w);
        if (gone) env.set(gone[1] || (words[i + 1] ?? ''), '');
        else if (/^(?:-|-[0v]*i[0v]*|--ignore-environment)$/.test(w)) env.set('GH_REPO', '');
      }
      // `env -C dir gh ...`
      if ((w === '-C' || w === '--chdir') && baseWord(words[0]) === 'env')
        from = afterCd(from, words[i + 1]);
      else if (w !== null && w.startsWith('--chdir=')) from = afterCd(from, w.slice(8));
    }
    const args = words.slice(at + 1);
    if (head === 'gh' || head === 'git' || head === 'curl')
      this.upload(head, {
        args,
        rough: loose().slice(at + 1),
        env,
        dirs: from,
        ...this.inputOf(words, at, redirs),
      });
    if (head === 'gh') this.gh(args, env, from, () => loose().slice(at + 1));
    else if (head === 'git') {
      const verb = args.find((w) => w !== null && /^(?:remote|config)$/.test(w));
      const writes = args.some(
        (w) =>
          w === null || /^(?:add|set-url|rename|remove|rm|set|--add|--unset|--unset-all)$/.test(w)
      );
      if (verb === 'remote' && writes) this.before.remotesChanged = true;
      if (
        verb === 'config' &&
        args.some((w) => w !== null && /^(?:remote|url)\./i.test(w)) &&
        !args.some((w) => w !== null && /^(?:get|--get|--get-all|--get-regexp|--list|-l)$/.test(w))
      )
        this.before.remotesChanged = true;
    } else {
      const payload =
        literalShellPayload(words, baseWord(words[0])) ?? commandSlotPayload(words, undefined, env);
      if (payload !== null) {
        // `eval` runs in this shell, `sh -c` in a new one.
        if (head === 'eval') this.run(payload, depth + 1, from);
        else this.shell(() => this.run(payload, depth + 1, from));
      } else this.writtenScript(words, at, from, depth);
    }
  }

  /** `printf 'gh gist create a.md' > up.sh; bash up.sh`: the text of a script
   *  the command wrote is read where it runs. For uploads only. */
  private writtenScript(words: (string | null)[], at: number, dirs: Dirs, depth: number): void {
    if (this.scripts.size === 0) return;
    const head = baseWord(words[at]);
    const args = words.slice(at + 1);
    let file: string | null | undefined;
    if (head === '.' || head === 'source') file = args[0];
    else if (POSIX_SHELLS.has(head)) {
      const program = shellProgram(args, head);
      if (program.kind === 'script') file = args[program.at];
    } else file = words[at];
    const name = file ? scriptName(file) : '';
    const text = this.scripts.get(name);
    if (text === undefined || this.scriptRuns >= MAX_SCRIPT_RUNS) return;
    this.scriptRuns++;
    this.scripts.delete(name); // a script that runs itself is read once
    const found = this.found.length;
    this.shell(() => this.run(text, depth + 1, dirs));
    this.found.length = found;
    this.scripts.set(name, text);
  }

  /** What reaches the call from outside its words: the text on its stdin when
   *  the command holds it, and operands another program fills in. */
  private inputOf(
    words: (string | null)[],
    at: number,
    redirs: Node[] | undefined
  ): Pick<UploadCall, 'stdin' | 'filled'> {
    const doc = (redirs || []).filter((r) => r?.Hdoc).pop();
    const runner = words.slice(0, at).map((w) => baseWord(w));
    return {
      stdin: doc ? this.loose(doc.Hdoc) : null,
      filled: runner.includes('xargs') || runner[0] === 'find',
    };
  }

  /** One call that may put files where strangers read them. */
  private upload(head: string, call: UploadCall): void {
    let { args, rough } = call;
    if (call.filled) {
      // `find ... -exec gh gist create {} \;`: the name is find's to give.
      const end = args.findIndex((w) => w === ';' || w === '+');
      if (end >= 0) [args, rough] = [args.slice(0, end), rough.slice(0, end)];
      args = args.map((w) => (w?.includes('{}') ? null : w));
      rough = rough.map((w) => w.split('{}').join(UNREAD));
    }
    let made: PublicUpload | null = null;
    if (head === 'git') made = this.git.git({ ...call, args, rough });
    else if (head === 'curl') made = curlUpload(rough, call);
    else {
      const lead = leadingFlags(args);
      const group = lead === null ? null : args[lead];
      const rest = args.slice((lead ?? 0) + 1);
      if (group === 'api') made = ghApiUpload(rough.slice((lead ?? 0) + 1), call);
      else if (group === 'gist' && rest[0] === 'clone')
        this.git.gistCloned(rest.slice(1), call.dirs);
      else if (group === 'gist' || group === 'repo') made = ghUpload(group, rest, call);
    }
    if (made) this.uploads.push(made);
  }

  /** One `gh` call. */
  private gh(
    args: (string | null)[],
    env: Map<string, string | null>,
    dirs: Dirs,
    loose: () => string[]
  ): void {
    const hostEnv = env.get('GH_HOST');
    const lead = leadingFlags(args);
    if (lead === null) return;
    const group = args[lead];
    if (typeof group !== 'string') return;
    const rest = [...args.slice(0, lead), ...args.slice(lead + 1)];
    if (group === 'api') {
      const words = loose();
      this.ghApi([...words.slice(0, lead), ...words.slice(lead + 1)], env, dirs);
      return;
    }
    if (group === 'repo') {
      this.ghRepo(args.slice(lead + 1), hostEnv);
      return;
    }
    if (group !== 'pr' && group !== 'issue') return;
    const { flags, operands } = readFlags(
      rest,
      CREATE_VALUE_LETTERS,
      (n) => !CREATE_BOOL_FLAGS.has(n)
    );
    if (typeof operands[0] !== 'string' || !CREATE_VERBS.has(operands[0])) return;
    const on = (names: string[]): boolean =>
      flags.some((f) => names.includes(f.name) && f.value !== 'false');
    if (on(['--web', '-w', '--dry-run', '--help', '-h'])) return;

    const create: PublishCreate = {
      kind: group === 'pr' ? 'pull request' : 'issue',
      via: `gh ${group} create`,
      dirs,
    };
    const host = hostEnv === undefined || hostEnv === '' ? GITHUB : hostEnv;
    if (host !== null && host !== GITHUB) create.host = host.toLowerCase();
    // The last one wins, as in gh's option parser.
    const named = flags.filter((f) => f.name === '-R' || f.name === '--repo').pop();
    const envRepo = env.get('GH_REPO');
    if (named !== undefined) create.repo = host === null ? null : repoFrom(named.value, host);
    // A word that is not readable where gh takes no operand may hold `--repo`.
    else if (host === null || operands.slice(1).some((w) => w === null)) create.repo = null;
    else if (envRepo !== undefined && envRepo !== '') create.repo = repoFrom(envRepo, host);
    else if (this.before.chosen !== undefined) create.repo = this.before.chosen;
    else if (this.before.remotesChanged) create.repo = null;
    if (create.repo === undefined && envRepo === '') create.noEnvRepo = true;
    // `--head BRANCH` may name a branch somebody else pushed to the project.
    if (
      group === 'pr' &&
      !flags.some((f) => f.name === '--head' || f.name === '-H') &&
      !this.before.remotesChanged &&
      !operands.slice(1).includes(null)
    )
      create.ownBranch = true;
    this.found.push(create);
  }

  /** `gh repo set-default` and `gh repo fork` change what later calls pick. */
  private ghRepo(args: (string | null)[], hostEnv: string | null | undefined): void {
    const verb = args[0];
    if (verb === 'fork') this.before.remotesChanged = true;
    if (verb !== 'set-default') return;
    if (args.some((w) => w === '--view' || w === '-v')) return;
    const operand = args.slice(1).find((w) => w === null || !w.startsWith('-'));
    if (operand === undefined) this.before.remotesChanged = true;
    else this.before.chosen = repoFrom(operand, hostEnv || GITHUB);
  }

  /** `gh api repos/o/n/pulls -f title=...`, and the GraphQL mutations. */
  private ghApi(args: string[], env: Map<string, string | null>, dirs: Dirs): void {
    const { flags, operands } = readFlags(args, API_VALUE_LETTERS, (n) => API_VALUE_FLAGS.has(n));
    const value = (names: string[]): string | null | undefined =>
      flags.filter((f) => names.includes(f.name)).pop()?.value;
    const fields = flags.filter((f) =>
      ['-f', '-F', '--raw-field', '--field', '--input'].includes(f.name)
    );
    const method = value(['-X', '--method']);
    const posts =
      method === undefined
        ? fields.length > 0
        : method === null || method.includes(UNREAD) || method.toUpperCase() === 'POST';
    // An option in a variable (`$FLAGS`) is not the address.
    const endpoint = operands.find((o) => o !== UNREAD);
    if (!posts || typeof endpoint !== 'string') return;
    const hostname = value(['--hostname']) ?? env.get('GH_HOST');
    const host = typeof hostname === 'string' && hostname ? hostname.toLowerCase() : GITHUB;
    const path = endpoint.replace(/^https?:\/\/[^/]+\/(?:api\/v3\/)?/i, '').replace(/^\/+/, '');
    if (/^graphql(?:[?#]|$)/.test(path)) {
      for (const [re, kind] of [
        [/\bcreatePullRequest\b/, 'pull request'],
        [/\bcreateIssue\b/, 'issue'],
      ] as const)
        if (fields.some((f) => typeof f.value === 'string' && re.test(f.value)))
          this.found.push({ kind, via: 'gh api', repo: null, dirs });
      return;
    }
    // `repos/$REPO/issues`, `$API/pulls`: somewhere, and not readable where.
    const unread =
      hostname === null || hostname?.includes(UNREAD) || path.split(/[?#]/)[0].includes(UNREAD);
    if (unread) {
      const what = /(?:^repos\/.*|\uE000)\/(pulls|issues)\/?(?:[?#]|$)/i.exec(path);
      if (what)
        this.found.push({
          kind: what[1].toLowerCase() === 'pulls' ? 'pull request' : 'issue',
          via: 'gh api',
          repo: null,
          dirs,
        });
      return;
    }
    const m = /^repos\/([^/]+)\/([^/]+)\/(pulls|issues)\/?(?:[?#]|$)/i.exec(path);
    if (!m) return;
    const create: PublishCreate = {
      kind: m[3].toLowerCase() === 'pulls' ? 'pull request' : 'issue',
      via: 'gh api',
      dirs,
    };
    if (host !== GITHUB) create.host = host;
    // `{owner}/{repo}` (and the older `:owner/:repo`): the one gh picks.
    const placeholder = /^(?:\{owner\}\/\{repo\}|:owner\/:repo)$/.test(`${m[1]}/${m[2]}`);
    const envRepo = env.get('GH_REPO');
    if (!placeholder) create.repo = repoFrom(`${m[1]}/${m[2]}`, host);
    else if (envRepo !== undefined && envRepo !== '') create.repo = repoFrom(envRepo, host);
    else if (this.before.chosen !== undefined) create.repo = this.before.chosen;
    else if (this.before.remotesChanged) create.repo = null;
    if (create.repo === undefined && envRepo === '') create.noEnvRepo = true;
    this.found.push(create);
  }
}

/** How many words of a `gh` call come before its subcommand (`gh -R o/n pr
 *  create`), or null for a call that prints help. A flag written without its
 *  value takes the next word. */
function leadingFlags(args: (string | null)[]): number | null {
  let lead = 0;
  while (typeof args[lead] === 'string' && (args[lead] as string).startsWith('-')) {
    const w = args[lead] as string;
    if (w === '--help' || w === '-h' || w === '--version') return null;
    lead += w.includes('=') || (!w.startsWith('--') && w.length > 2) ? 1 : 2;
  }
  return lead;
}

const scriptName = (p: string): string => p.replace(/^(?:\.\/)+/, '');

/** The files a command writes with text it spells out, by name. */
function writtenScripts(command: string): Map<string, string> {
  const out = new Map<string, string>();
  if (!/>|\btee\b/.test(command) || command.length > MAX_FALLBACK_CHARS) return out;
  for (const op of shellFileOps(command)?.ops ?? []) {
    if (op.op !== 'text' || !mayPublish(op.text)) continue;
    const name = scriptName(op.path);
    out.set(name, op.append ? `${out.get(name) ?? ''}${op.text}` : op.text);
  }
  return out;
}

/** Words of a compound command itself: a loop's list, a case's subject. */
function ownWords(cmd: Node): Node[] {
  return [cmd.Word, ...(cmd.Loop?.Items || [])].filter(Boolean);
}

/**
 * The command with every backtick substitution the parser cannot read put
 * out of the way, or null when there is none. An agent writes Markdown in a
 * double-quoted body (`--body "the \`f()\` call drops a cell"`); bash runs that as a
 * command, prints a syntax error and goes on, but the parser rejects the
 * whole line (node9Firewall#518), and with it the call around the text.
 */
function maskUnreadableSubstitutions(command: string): string | null {
  if (!command.includes('`') || command.length > MAX_FALLBACK_CHARS) return null;
  let out = '';
  let masked = 0;
  let inDouble = false;
  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    if (c === '\\') {
      out += c + (command[++i] ?? '');
      continue;
    }
    if (c === "'" && !inDouble) {
      const end = command.indexOf("'", i + 1);
      if (end < 0) return null;
      out += command.slice(i, end + 1);
      i = end;
      continue;
    }
    if (c === '"') inDouble = !inDouble;
    if (c !== '`') {
      out += c;
      continue;
    }
    let end = i + 1;
    while (end < command.length && command[end] !== '`') end += command[end] === '\\' ? 2 : 1;
    if (end >= command.length) return null;
    const inner = command.slice(i + 1, end).replace(/\\([$`\\])/g, '$1');
    // Each one costs the parser about half a millisecond. Past the first
    // ones a long text is Markdown, and a plain `x` stands for each.
    if (masked >= MAX_MASKED && !inner.includes('gh')) out += 'x';
    else if (typeof parseSharedWhole(inner) === 'symbol') {
      out += '$_'; // a value nobody can read
      masked++;
    } else out += command.slice(i, end + 1);
    i = end;
  }
  return masked > 0 ? out : null;
}

/**
 * A command no reader can parse: the creates its text shows where a command
 * starts. The folder is known only when nothing in the text changes it.
 */
function createsFromText(command: string): PublishCreate[] {
  if (command.length > MAX_FALLBACK_CHARS) return [];
  const out: PublishCreate[] = [];
  const dirs = /\b(?:cd|pushd|popd)\s/.test(command) ? null : [];
  for (const line of command.split(/\r?\n|&&|\|\||;/)) {
    const m = /^(?:(?:\(|[A-Za-z_]\w*=\$\()\s*)?gh\s+(pr|issue)\s+(?:create|new)\b(.*)$/.exec(
      line.trimStart()
    );
    if (!m) continue;
    const rest = m[2];
    if (/\s(?:--web|-w|--dry-run|--help)(?:\s|$)/.test(rest)) continue;
    const create: PublishCreate = {
      kind: m[1] === 'pr' ? 'pull request' : 'issue',
      via: `gh ${m[1]} create`,
      dirs,
    };
    // Before the title and body only: they may talk about any repository.
    const head = rest.split(/\s(?:-t|-b|--title|--body)\b/)[0];
    const named = /\s(?:-R|--repo)[ =]?["']?([\w./:@-]+)/.exec(head);
    if (named) create.repo = repoFrom(named[1], GITHUB);
    else if (/\s(?:-R|--repo)\b/.test(rest) || /GH_REPO|GH_HOST|set-default/.test(command))
      create.repo = null;
    out.push(create);
  }
  return out;
}

interface Published {
  creates: PublishCreate[];
  uploads: PublicUpload[];
}
const NOTHING: Published = { creates: [], uploads: [] };
const cache = new Map<string, Published>();
const CACHE_MAX = 200;

/** One walk of a command, for both lists. Never throws. */
function published(command: string): Published {
  if (typeof command !== 'string' || !mayPublish(command.replace(/[\\'"]/g, ''))) return NOTHING;
  const hit = cache.get(command);
  if (hit) return hit;
  const fromText = (): Published => ({
    creates: createsFromText(command),
    uploads: command.length > MAX_FALLBACK_CHARS ? [] : uploadsFromText(command),
  });
  let found: Published;
  try {
    const w = new CreateWalk(writtenScripts(command));
    found = w.run(command, 0, []) ? { creates: w.found, uploads: w.uploads } : fromText();
  } catch {
    found = fromText();
  }
  if (cache.size >= CACHE_MAX) cache.clear();
  cache.set(command, found);
  return found;
}

/** Every pull request and issue a shell command opens, in order. Never throws. */
export function shellPublishCreates(command: string): PublishCreate[] {
  return published(command).creates;
}

/** Every call of a shell command that puts files in a gist or makes a
 *  repository public, in order. Never throws. */
export function shellPublicUploads(command: string): PublicUpload[] {
  return published(command).uploads;
}

/** The tools of the GitHub MCP server that open one, by bare name. */
const MCP_CREATES: Record<string, PublishCreate['kind']> = {
  create_pull_request: 'pull request',
  create_issue: 'issue',
  issue_write: 'issue',
};

/** The pull request or issue an MCP call opens, or null. `bare` is the tool's
 *  own name, `server` the MCP server's as the agent spells it. */
export function mcpPublishCreate(
  bareName: string,
  server: string,
  args: unknown
): PublishCreate | null {
  const bare = bareName.toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(MCP_CREATES, bare)) return null;
  // The same tool names exist on other forges, whose host is not in the call.
  if (/gitlab|gitea|forgejo|bitbucket|codeberg/i.test(server)) return null;
  if (!args || typeof args !== 'object') return null;
  const a = args as Record<string, unknown>;
  if (bare === 'issue_write' && a.method !== 'create') return null;
  if (typeof a.owner !== 'string' || typeof a.repo !== 'string') return null;
  return {
    kind: MCP_CREATES[bare],
    via: bare,
    repo: repoFrom(`${a.owner}/${a.repo}`, GITHUB),
    dirs: [],
  };
}
