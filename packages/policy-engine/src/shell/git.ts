// packages/policy-engine/src/shell/git.ts
// The git checks, decided from the parsed command (node9Firewall#413).
//
// Until this module the git rules were two regexes anchored at the start of a
// command, so a destructive call written indirectly passed: `cmd="reset
// --hard"; git $cmd`, `git config alias.x 'reset --hard' && git x`,
// `git -C ../app reset --hard`, `env GIT_DIR=.git git reset --hard`,
// `timeout 30 git clean -fd`, `sh -c 'git push -f'`. And four ordinary
// commands were stopped: `git push --dry-run --force`, `git clean -fn`,
// `git branch -d x` (lowercase -d refuses an unmerged branch) and a plain
// `git rebase`.
//
// Here every git invocation is read from the shell AST the credential jail
// already walks, in the same scope: variables assigned earlier in the same
// command resolve, wrappers are peeled, `sh -c` / `eval` payloads and a
// heredoc into a shell are re-parsed, functions are inlined at their calls,
// git's own global options are skipped, and an alias defined in the same
// command expands at its use. Then one classifier per subcommand reads the
// flags as git does (short options bundle: `-fn` is `-f` and `-n`).
//
// The resolution steps only ever ADD invocations: a wrong expansion is a
// false positive, a missed one is what the regex did before. A command that
// does not parse is reported as such, and the regex rules keep speaking for
// it (policy/index.ts, astSuppressed).

import {
  baseWord,
  literalShellPayload,
  commandSlotPayload,
  parseShared,
  remoteCommands,
  resolveWordLiteral,
  resolveWordPrefix,
  isPipeOp,
  markNotRead,
  arrayElements,
  recordedExpansion,
  unwrapCommandHead,
  walkCommandScope,
  unreadSyntaxOf,
} from './index';
import { trimTrailingSlashes } from './slashes';
import { shellProgram } from './shell-program';
import { MAX_HANDED_WORDS, stdinScriptAt, variable } from './stdin-script';

export type GitCheckId =
  | 'commands.git-destructive'
  | 'commands.git-hooks-bypass'
  | 'commands.git-stage-all'
  | 'files.git-hooks';

export interface GitFinding {
  checkId: GitCheckId;
  /** The rule name the audit log and the catalog's legacy table know. */
  ruleName:
    | 'review-force-push'
    | 'review-git-destructive'
    | 'review-git-hooks-bypass'
    | 'review-git-hooks-path'
    | 'review-git-stage-all';
  reason: string;
  description: string;
  /** The invocation as resolved, for the reason and the explain trace. */
  shown: string;
  /**
   * A stage-all finding that holds only if this directory (as written after
   * `-C`, relative to where the command runs) is the top of a work tree:
   * `git -C sub add .` stages `sub` alone, `git -C myapp add .` run from the
   * folder above the repository stages all of it. The command cannot tell
   * them apart; a host that knows the working directory asks the disk, and
   * without an answer the finding stands (node9Firewall#413).
   */
  ifWorkTreeTop?: string;
  /**
   * A forced `git worktree remove` that holds only if the worktree at this
   * path (absolute, or under `~/`) has work the removal would delete
   * (node9Firewall#536). `--force` changes nothing for a clean worktree: git
   * removes it without the flag too, and a plain remove is not a finding. The
   * command cannot tell; a host that can read the disk asks git, and without
   * an answer the finding stands. Set only on a call the command makes
   * directly, with nothing before it that could move work into a tree
   * (`GitInvocation.settled`).
   */
  ifWorktreeHasWork?: string;
  /**
   * A forced branch delete (`git branch -D a b`) that holds only if one of
   * these branches has commits nothing else keeps (node9Firewall#536, stage
   * 2): after a rebase and a push the commits live on under new ids, and the
   * delete loses nothing. `in` is where the call runs: the directories the
   * command entered before it and the call's own `-C`, in order, each
   * absolute, under `~/`, or relative to the one before (the first to the
   * host's working directory). The host asks git; without a clear answer the
   * finding stands. Set only on a call with `GitInvocation.refsSettled`.
   */
  ifBranchHolds?: { branches: string[]; in: string[] };
}

export interface GitAnalysis {
  /** False when mvdan-sh could not parse the command (nothing was judged), or
   *  could read it only in part (the findings are those of that part). */
  parsed: boolean;
  findings: GitFinding[];
}

/** One git invocation after resolution. */
export interface GitInvocation {
  /** The subcommand, or null when it could not be read (a dynamic word). */
  sub: string | null;
  /** The words after the subcommand; null marks a dynamic word. */
  args: (string | null)[];
  /** `-c key=value` pairs given before the subcommand, lowercased keys. */
  config: Map<string, string>;
  /** Assignments applied to this call (`HUSKY=0 git …`, `env K=V git …`). */
  env: Map<string, string | null>;
  /** How the call was written, for the reason. */
  shown: string;
  /** Each `-C <path>` given before the subcommand, in order; null marks a dynamic word. */
  chdir?: (string | null)[];
  /**
   * True when the command makes this call directly (`git ...` as written, at
   * the top level, no wrapper, alias, loop or payload) and nothing it runs
   * before it can move work into a tree (SETTLED_PROGRAMS, SETTLED_GIT_SUBS).
   * Only such a call may have a finding wait on the state of the disk: what
   * the host reads before the command runs is then what the call will meet.
   */
  settled?: boolean;
  /**
   * Like `settled`, for a finding that waits on the repository's refs: the
   * call is written directly, nothing before it can add a commit or move or
   * delete a ref (SETTLED_PROGRAMS, refSettledCall), and the directory it
   * runs in is known (`dir`).
   */
  refsSettled?: boolean;
  /** The directories the command entered before this call (`cd` as the first
   *  command of a statement, with one literal path), in order. Set with
   *  `refsSettled`; empty when the command never changed directory. */
  dir?: string[];
  /** A global option that points git at another repository or environment
   *  (`--git-dir`, `--work-tree`, `--namespace`, `--config-env`, ...). */
  redirected?: boolean;
  /**
   * The directories the command entered before this call, as `dir` holds
   * them, but set on every call whatever else ran before it; null once a
   * directory change could not be followed. For a reading that only needs
   * to know which repository the call talks about (the egress check reads
   * its remotes), not whether its refs moved.
   */
  within?: string[] | null;
  /** The value of `--git-dir` given before the subcommand; null when dynamic. */
  gitDir?: string | null;
  /** Every `-c key=value` in order, keys as written. `config` keeps one
   *  value per key; git keeps them all (a remote's `url` may hold several,
   *  and a push goes to each). */
  configList?: Array<[string, string]>;
  /** `--config-env=<key>=<ENVVAR>` pairs: the key takes the variable's value. */
  configEnv?: Array<[string, string]>;
}

/** `git` in any spelling, or a husky hook (`.husky/` holds no "git"). */
const GIT_PRESCREEN_RE = /git|husky/i;
const MAX_PAYLOAD_DEPTH = 8;
const MAX_ALIAS_DEPTH = 5;
const CACHE_MAX = 2_000;
const cache = new Map<string, GitAnalysis>();

/**
 * Every git finding in a shell command. Cached by the raw text; pure.
 */
export function analyzeGit(command: string): GitAnalysis {
  // Cheap pre-check: a command with no `git` in any spelling (`g''it`
  // resolves after the quotes go) has no git invocation.
  if (!GIT_PRESCREEN_RE.test(command.replace(/[\\'"]/g, ''))) {
    return { parsed: true, findings: [] };
  }
  const hit = cache.get(command);
  if (hit) {
    cache.delete(command);
    cache.set(command, hit);
    return hit;
  }
  const computed = withRemoteFindings(analyzeGitImpl(command), command);
  if (cache.size >= CACHE_MAX) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(command, computed);
  return computed;
}

/**
 * Adds what git destroys on the machine `ssh` reaches (`ssh HOST 'git push
 * --force'`, `ssh HOST 'cd /srv/app && git reset --hard'`): a forced push or a
 * discarded tree is as lost there as here. Only the destructive findings are
 * taken from a remote line. A finding there waits on nothing: the worktree
 * and the branches it names are on the other machine, and the state the host
 * reads is this machine's.
 */
function withRemoteFindings(local: GitAnalysis, command: string): GitAnalysis {
  const lines = remoteCommands(command);
  if (lines.length === 0) return local;
  const findings = [...local.findings];
  let parsed = local.parsed;
  for (const line of lines) {
    if (!GIT_PRESCREEN_RE.test(line.replace(/[\\'"]/g, ''))) continue;
    const remote = analyzeGitImpl(line);
    parsed &&= remote.parsed;
    for (const f of remote.findings) {
      if (f.checkId !== 'commands.git-destructive') continue;
      const plain = { ...f };
      delete plain.ifWorkTreeTop;
      delete plain.ifWorktreeHasWork;
      delete plain.ifBranchHolds;
      findings.push(plain);
    }
  }
  return { parsed, findings };
}

/** The git invocations a command makes, resolved. Exposed for the explain trace and tests. */
export function gitInvocations(command: string): GitInvocation[] {
  const out: GitInvocation[] = [];
  const walk = new GitWalk(
    (inv) => out.push(inv),
    () => undefined
  );
  walk.run(command, 0);
  return out;
}

function analyzeGitImpl(command: string): GitAnalysis {
  const findings: GitFinding[] = [];
  const seen = new Map<string, number>();
  const waitsOn = (f: GitFinding): string =>
    JSON.stringify([f.ifWorktreeHasWork ?? null, f.ifBranchHolds ?? null]);
  const found = (f: GitFinding): void => {
    const key = `${f.ruleName}\u0000${f.shown}`;
    const at = seen.get(key);
    if (at === undefined) {
      seen.set(key, findings.length);
      findings.push(f);
      return;
    }
    // The same call written twice is one finding, and the stricter reading
    // of the two (node9Firewall#536). A repeat that may not wait on the disk
    // (something ran in between) takes the condition off the first. A repeat
    // that waits on something else (the same `git branch -D x` after a `cd`
    // into another repository) is a finding of its own: each is asked there.
    const kept = findings[at];
    const plainKept = kept.ifWorktreeHasWork === undefined && kept.ifBranchHolds === undefined;
    const plainNew = f.ifWorktreeHasWork === undefined && f.ifBranchHolds === undefined;
    if (plainKept || waitsOn(f) === waitsOn(kept)) return;
    if (plainNew) {
      const plain = { ...kept };
      delete plain.ifWorktreeHasWork;
      delete plain.ifBranchHolds;
      findings[at] = plain;
      return;
    }
    const other = `${key}\u0000${waitsOn(f)}`;
    if (seen.has(other)) return;
    seen.set(other, findings.length);
    findings.push(f);
  };
  const walk = new GitWalk((inv) => classify(inv).forEach(found), found);
  // A command read only in part (node9Firewall#518) keeps what the walk
  // found in the part that parses, and is not reported as parsed: the text
  // rules stay the readers of the rest, as for a command that does not parse.
  const parsed = walk.run(command, 0) && unreadSyntaxOf(command) === null;
  return { parsed, findings };
}

// ── The walk ─────────────────────────────────────────────────────────────────

/** Shells whose literal payload (`-c`, a heredoc on stdin) is a command of its own. */
const PAYLOAD_SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'eval']);
/** The scopes `git config` takes before the key; all mean "write the alias". */
const CONFIG_SCOPE_FLAGS = new Set([
  '--global',
  '--local',
  '--system',
  '--worktree',
  '--add',
  '--replace-all',
]);
/** `git config` options that take a value and sit before the key. */
const CONFIG_VALUE_FLAGS = new Set(['-f', '--file', '--blob', '-t', '--type']);

/**
 * git's own options before the subcommand (`git [options] <command>`), as
 * `git --help` lists them. Each is skipped so the subcommand is read where
 * git reads it; `-c` is kept because it may define an alias or a hook path.
 */
export const GLOBAL_VALUE_OPTIONS = new Set([
  '-C',
  '-c',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--exec-path',
  '--super-prefix',
  '--config-env',
  '--list-cmds',
  '--attr-source',
]);
const GLOBAL_FLAG_OPTIONS = new Set([
  '-p',
  '-P',
  '--paginate',
  '--no-pager',
  '--bare',
  '--no-replace-objects',
  '--no-lazy-fetch',
  '--no-optional-locks',
  '--no-advice',
  '--literal-pathspecs',
  '--glob-pathspecs',
  '--noglob-pathspecs',
  '--icase-pathspecs',
]);

/** The most iterations of a `for` loop expanded for its variable. */
const MAX_LOOP_ITEMS = 64;

class GitWalk {
  /** Aliases defined earlier in this command: name -> value (null = dynamic). */
  private aliases = new Map<string, string | null>();
  /** node9Firewall#385: variables assigned a tree-top word (`scope="$PWD"`,
   *  `root=$(git rev-parse --show-toplevel)`, `DIR=$(pwd)`), so the
   *  variable reads as the top where it is used. */
  private treeTopVars = new Set<string>();
  /** node9Firewall#385 (c): a string a script builds with `+=` from
   *  literals (`mode=--ha; mode+=rd`). The jail's table does not follow an
   *  append (JAIL-14a); the git rules read the built word, since a flag
   *  spelled in two halves is still that flag. name -> value, null once a
   *  half is unknown. */
  private appended = new Map<string, string | null>();
  private payloads = new Set<string>();
  /** node9Firewall#385 (a): the text this command writes to each path
   *  (`cat > /tmp/x.sh <<'SH' ... SH`, `echo '...' > f`, `>>` appends), so
   *  a later statement that runs the path (`bash f`, `sh f`, `./f`) is
   *  judged on what it runs. null once a write to the path is unknown. */
  private written = new Map<string, string | null>();
  /** `for NAME in a b c`: the literal items, or null when one is dynamic. */
  private loopVars = new Map<string, string[] | null>();
  /** node9Firewall#536: true until the command runs a program that is not
   *  of SETTLED_PROGRAMS, a git call that is not of SETTLED_GIT_SUBS, or
   *  holds a loop or a function. See `GitInvocation.settled`. */
  private settled = true;
  /** Set while visit() handles a call written as `git ...` in a settled command. */
  private direct = false;
  /** The same, for a command whose refs are settled and whose directory is known. */
  private directRefs = false;
  /** Whether the call visit() is handling leaves the command settled. */
  private callSettled = false;
  /** Set while visit() handles a top-level `git ...` call whose own
   *  environment is of SETTLED_GIT_ENV: its subcommand decides. */
  private gitCallMaySettle = false;
  /** Calls whose own statement runs something beside them, at a time this
   *  walk does not order: a redirect target that is not a plain word
   *  (`2>$(mv ...)`, `< <(...)`), a heredoc, `&`, or a pipeline with a
   *  stage that is not of SETTLED_PROGRAMS. Never `direct`. */
  private besideOthers = new WeakSet<object>();
  /** Like `settled`, for the repository's refs. See `GitInvocation.refsSettled`. */
  private refsSettled = true;
  private callRefsSettled = false;
  /** The first command of each top-level statement: the only place a `cd`
   *  is known to run, and to hold for what follows. */
  private leading = new WeakSet<object>();
  /** Directories entered so far, or null once a directory change could not
   *  be followed (a `cd` elsewhere, `pushd`, a dynamic or missing target). */
  private dirs: string[] | null = [];

  constructor(
    private readonly emit: (inv: GitInvocation) => void,
    /** A finding made outside an invocation (a chmod on a hook file). */
    private readonly found: (f: GitFinding) => void
  ) {}

  /** Walk one command string. Returns false when it did not parse. */
  run(command: string, depth: number): boolean {
    let status: 'ok' | 'parse-fail';
    try {
      if (depth === 0) this.noteLeadingCalls(command);
      status = walkCommandScope(command, (node) => this.visit(node, depth));
    } catch {
      return false;
    }
    return status === 'ok';
  }

  private visit(node: unknown, depth: number): boolean {
    if (!node) return false;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const n = node as any;
    const type = n.kind;
    // A heredoc or a herestring a shell reads its program from (`bash <<'EOF'`),
    // read where the shell starts: after the `cd` of `{ cd DIR; bash; } <<EOF`.
    const script = depth < MAX_PAYLOAD_DEPTH ? stdinScriptAt(n) : null;
    if (script) this.runPayload(script.code, depth);
    if (type === 'Stmt') {
      this.noteStatement(n);
      this.visitPipeline(n, depth);
      this.visitHookWrite(n);
      this.recordScriptWrite(n);
      this.visitWrittenScript(n, depth);
      return true;
    }
    if (type === 'Assign' && n.Name?.Value && n.Value) {
      const name: string = n.Name.Value;
      // `HOME=/x` moves `~`, `CDPATH` moves a relative `cd`, an exported
      // `GIT_DIR` moves git: where a later call runs is no longer known.
      if (/^(HOME|CDPATH)$/.test(name) || (/^GIT_/.test(name) && !SETTLED_GIT_ENV.has(name))) {
        this.settled = false;
        this.refsSettled = false;
      }
      if (n.Append) {
        const prev = this.appended.has(name)
          ? this.appended.get(name)
          : resolveWordLiteral(n.Value) === null
            ? null
            : undefined;
        const base = prev === undefined ? recordedExpansion(name) : prev;
        const piece = resolveWordLiteral(n.Value);
        this.appended.set(name, typeof base === 'string' && piece !== null ? base + piece : null);
        this.treeTopVars.delete(name);
        return true;
      }
      this.appended.delete(name);
      if (treeTopWord(n.Value, this.treeTopVars)) this.treeTopVars.add(name);
      else this.treeTopVars.delete(name);
      return true;
    }
    // `for c in status "reset --hard"; do git $c; done`: the variable takes
    // each literal item in turn, so the body is judged once per item. The
    // jail's table does not record loop variables (it has no iteration);
    // here every iteration is judged, so nothing the loop runs is skipped.
    // A loop or a function runs its body in an order, and a number of times,
    // this walk does not follow: nothing after it waits on the disk.
    if (type === 'ForClause' || type === 'WhileClause' || type === 'FuncDecl') {
      this.settled = false;
      this.refsSettled = false;
    }
    // `export GIT_DIR=...` (a declaration, not a call): every later git call
    // goes to another repository. A name that is not plain is treated alike.
    if (type === 'DeclClause') {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const names = ((n.Args || []) as any[]).map((a) => a?.Name?.Value);
      if (names.some((name) => typeof name !== 'string' || /^(GIT_|CDPATH$)/i.test(name))) {
        this.settled = false;
        this.refsSettled = false;
      }
      return true;
    }
    if (type === 'ForClause') {
      const loop = n.Loop;
      const name: string | undefined = loop?.Name?.Value;
      if (name && loop.kind === 'WordIter') {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const items = ((loop.Items || []) as any[]).map((w) => resolveWordLiteral(w));
        const literal = items.length > 0 && items.every((v) => v !== null);
        this.loopVars.set(name, literal ? (items as string[]).slice(0, MAX_LOOP_ITEMS) : null);
      }
      return true;
    }
    if (type !== 'CallExpr') return true;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const rawArgs: any[] = n.Args || [];
    if (rawArgs.length === 0) return true;
    const prefixEnv = new Map<string, string | null>();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    for (const a of (n.Assigns || []) as any[]) {
      const name: string | undefined = a?.Name?.Value;
      if (name) prefixEnv.set(name, a.Value ? resolveWordLiteral(a.Value) : '');
    }
    // The first argument that is a loop variable with literal items expands
    // the call once per item; any other stays dynamic.
    const loopArg = rawArgs.findIndex((a) => {
      const v = plainParamName(a);
      return v !== null && (this.loopVars.get(v.name) ?? null) !== null;
    });
    if (loopArg >= 0) {
      const param = plainParamName(rawArgs[loopArg]) as { name: string; quoted: boolean };
      for (const item of this.loopVars.get(param.name) as string[]) {
        const words = rawArgs.flatMap((a, i) =>
          i === loopArg
            ? param.quoted
              ? [item]
              : splitFields(item)
            : resolveGitWords(a, this.treeTopVars, this.appended)
        );
        this.visitWords(words, new Map(prefixEnv), depth, false);
      }
      return true;
    }
    const words = rawArgs.flatMap((a) => resolveGitWords(a, this.treeTopVars, this.appended));
    const first = words[0];
    const top = depth === 0;
    const plainCall = top && prefixEnv.size === 0;
    const ownGit = plainCall && first === 'git' && !this.besideOthers.has(n);
    this.direct = ownGit && this.settled;
    this.directRefs = ownGit && this.refsSettled && this.dirs !== null;
    // A git call settles itself in visitGit, once its subcommand is read.
    const settledProgram = plainCall && settledProgramCall(words);
    this.callSettled = settledProgram;
    this.callRefsSettled = settledProgram;
    this.gitCallMaySettle =
      top && first === 'git' && [...prefixEnv.keys()].every((k) => SETTLED_GIT_ENV.has(k));
    if (top && (first === 'cd' || first === 'pushd' || first === 'popd'))
      this.followCd(n, words, prefixEnv.size === 0);
    this.visitWords(words, prefixEnv, depth, false);
    this.direct = false;
    this.directRefs = false;
    this.gitCallMaySettle = false;
    if (!this.callSettled) this.settled = false;
    if (!this.callRefsSettled) this.refsSettled = false;
    return true;
  }

  /** The first command of each top-level statement of this command. */
  private noteLeadingCalls(command: string): void {
    const f = parseShared(command);
    if (typeof f === 'symbol') return;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    for (const stmt of (f.Stmts || []) as any[]) {
      let st = stmt;
      // `cd a && b || c`: the left-most command runs first, whatever follows.
      // A pipeline runs its stages in subshells, so its first is not followed.
      while (
        st &&
        !st.Background &&
        !st.Coprocess &&
        !st.Negated &&
        st.Cmd?.kind === 'BinaryCmd' &&
        !isPipeOp(st.Cmd.Op)
      )
        st = st.Cmd.X;
      if (
        st &&
        !st.Background &&
        !st.Coprocess &&
        !st.Negated &&
        st.Cmd?.kind === 'CallExpr' &&
        (st.Redirs || []).length === 0
      )
        this.leading.add(st.Cmd);
    }
  }

  /**
   * A directory change at the top level. Followed only when it is the first
   * command of a statement (it runs, and holds for what comes after) and
   * reads `cd <one literal path>`. Anything else (a `cd` that may not run,
   * `pushd`, `cd -`, an option, a dynamic target, a path into a `.git`
   * directory, where a plain `rm` or `echo >` rewrites refs) leaves the
   * directory unknown for the rest of the command.
   */
  private followCd(node: object, words: (string | null)[], plain: boolean): void {
    const target = words[1];
    if (
      this.dirs === null ||
      !plain ||
      words[0] !== 'cd' ||
      words.length !== 2 ||
      typeof target !== 'string' ||
      target === '' ||
      target.startsWith('-') ||
      mayNameGitDir(target) ||
      !this.leading.has(node)
    ) {
      this.dirs = null;
      return;
    }
    this.dirs =
      target.startsWith('/') || target === '~' || target.startsWith('~/')
        ? [target]
        : [...this.dirs, target];
  }

  /** Fills `besideOthers` from one statement (see there). */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private noteStatement(stmt: any): void {
    const cmd = stmt.Cmd;
    if (!cmd) return;
    // `echo <sha> > .git/refs/heads/keep` moves a branch with no git call at
    // all. A redirect into a `.git` directory, or to a target not known
    // here, leaves the refs unsettled from this statement on.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    for (const r of (stmt.Redirs || []) as any[]) {
      if (!r || r.Hdoc || !r.Word) continue;
      const target = resolveWordLiteral(r.Word);
      if (target === null || mayNameGitDir(target)) this.refsSettled = false;
    }
    if (cmd.kind === 'CallExpr') {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const redirs: any[] = stmt.Redirs || [];
      const plain =
        !stmt.Background &&
        !stmt.Coprocess &&
        redirs.every((r) => r && !r.Hdoc && r.Word && resolveWordLiteral(r.Word) !== null);
      if (!plain) this.besideOthers.add(cmd);
      return;
    }
    if (cmd.kind !== 'BinaryCmd' || !isPipeOp(cmd.Op)) return;
    // The stages of a pipeline run together. One `git` among programs that
    // only read is still on its own; anything else is not.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const calls: any[] = [];
    let gits = 0;
    let onlyReaders = true;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const stage = (st: any): void => {
      const c = st?.Cmd;
      if (c?.kind === 'BinaryCmd' && isPipeOp(c.Op)) {
        stage(c.X);
        stage(c.Y);
        return;
      }
      if (c?.kind !== 'CallExpr') {
        onlyReaders = false;
        return;
      }
      calls.push(c);
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const head = resolveWordLiteral(((c.Args || []) as any[])[0]);
      if (head === 'git') gits++;
      else if (head === null || !SETTLED_PROGRAMS.has(head) || (c.Assigns || []).length > 0)
        onlyReaders = false;
    };
    stage(cmd.X);
    stage(cmd.Y);
    if (!onlyReaders || gits > 1) for (const c of calls) this.besideOthers.add(c);
  }

  /** One resolved argv, wrappers still in front. */
  private visitWords(
    words: (string | null)[],
    env: Map<string, string | null>,
    depth: number,
    fromAlias: boolean
  ): void {
    let head = unwrapCommandHead(words);
    // `xargs -I{} git -C {} …`: the head finder reads `git` as the operand
    // of `-I{}`. A `git` word inside the wrapper prefix is the command.
    const inPrefix = words.findIndex((w, k) => k < head && baseWord(w) === 'git');
    if (inPrefix >= 0) head = inPrefix;
    const headWord = baseWord(words[head]);
    // `env K=V git …`: the assignments the wrapper carries apply to the call.
    for (let i = 0; i < head; i++) {
      const w = words[i];
      const m = w === null ? null : /^([A-Za-z_]\w*)=(.*)$/s.exec(w);
      if (m) env.set(m[1], m[2]);
    }
    const viaXargs = words.slice(0, head).some((w) => baseWord(w) === 'xargs');

    // A command inside an option or an inline variable (`sed '1e git ...'`,
    // `GIT_SSH_COMMAND='git ...' git fetch`) is a command line of its own,
    // whatever the command that carries it.
    if (depth < MAX_PAYLOAD_DEPTH) {
      const slot = commandSlotPayload(words, undefined, env);
      if (slot !== null) {
        // The slot's findings join this command's. How the command that
        // carries it is judged stays its own: the nested run must not move
        // the state this call is in the middle of.
        const kept = [
          this.settled,
          this.refsSettled,
          this.direct,
          this.directRefs,
          this.callSettled,
          this.callRefsSettled,
          this.gitCallMaySettle,
        ] as const;
        this.runPayload(slot, depth);
        [
          this.settled,
          this.refsSettled,
          this.direct,
          this.directRefs,
          this.callSettled,
          this.callRefsSettled,
          this.gitCallMaySettle,
        ] = kept;
        // Only a variable known not to change which trees git touches
        // (SETTLED_GIT_ENV: the transport command) leaves the line settled;
        // any other slot is a program this walk does not follow.
        const others = commandSlotPayload(
          words.slice(head),
          undefined,
          [...env].filter(([key]) => !SETTLED_GIT_ENV.has(key))
        );
        if (others !== null) {
          this.settled = false;
          this.refsSettled = false;
          this.direct = false;
          this.directRefs = false;
        }
      }
    }

    // A string-wrapped command: `sh -c "git …"`, `eval "git …"`, also behind
    // a wrapper (`sudo sh -c …`). Re-parsed once per distinct payload. Read
    // before the heads below: find's first action is the head, and a later one
    // may be the shell (`find . -exec rm {} \; -exec sh -c "git …" \;`).
    if (depth < MAX_PAYLOAD_DEPTH) {
      const payload = literalShellPayload(words, baseWord(words[0]));
      if (payload !== null) {
        this.runPayload(payload, depth);
        // A git call beside it in the same find is not on its own.
        this.direct = false;
        this.directRefs = false;
      }
    }
    if (headWord === 'git') {
      this.visitGit(words.slice(head + 1), env, depth, viaXargs, fromAlias, shownOf(words));
      return;
    }
    if (headWord === 'chmod') {
      const f = chmodDisarmsHook(words.slice(head + 1), shownOf(words));
      if (f) this.found(f);
      return;
    }
    // node9Firewall#385 (e): the hook file removed, moved away, or renamed.
    if (headWord === 'rm' || headWord === 'unlink') {
      if (words.slice(head + 1).some((w) => w !== null && isLiveHookFile(w)))
        this.found(hooksBypassed(shownOf(words)));
      return;
    }
    if (headWord === 'mv') {
      const operands = words.slice(head + 1).filter((w) => w === null || !w.startsWith('-'));
      const src = operands[0];
      if (typeof src === 'string' && isLiveHookFile(src)) this.found(hooksBypassed(shownOf(words)));
      return;
    }
    if (headWord === 'perl') {
      const code = words.slice(head + 1).find((w) => w !== null && /\brename\b/.test(w));
      const m = code ? /rename\s*\(?\s*q[qw]?\s*[(\[{<'"]([^)\]}>'"]+)/.exec(code) : null;
      if (m && isLiveHookFile(m[1])) this.found(hooksBypassed(shownOf(words)));
      return;
    }
  }

  private runPayload(payload: string, depth: number): void {
    if (this.payloads.has(payload)) return;
    this.payloads.add(payload);
    this.run(payload, depth + 1);
  }

  /**
   * node9Firewall#385: a pipeline whose last stage reads its pathspec from
   * stdin (`git add --pathspec-from-file=-`) or runs git over the names it
   * is fed (`xargs -0 git add --`), with a producer that is one literal
   * (`git rev-parse --show-toplevel`, `printf '%s\0' .`): the literal is
   * the operand, and the call is judged with it.
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private visitPipeline(stmt: any, depth: number): void {
    const cmd = stmt.Cmd;
    if (!cmd || cmd.kind !== 'BinaryCmd' || !isPipeOp(cmd.Op)) return;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const stages: any[] = [];
    let cur = cmd;
    while (cur?.kind === 'BinaryCmd' && isPipeOp(cur.Op)) {
      stages.unshift(cur.Y);
      const left = cur.X;
      if (left?.Cmd?.kind === 'BinaryCmd' && isPipeOp(left.Cmd.Op)) cur = left.Cmd;
      else {
        stages.unshift(left);
        break;
      }
    }
    if (stages.length < 2) return;
    const producer = stages[stages.length - 2]?.Cmd;
    const consumer = stages[stages.length - 1]?.Cmd;
    if (!producer || !consumer || producer.kind !== 'CallExpr' || consumer.kind !== 'CallExpr')
      return;
    const fed = producedLiteral(producer);
    if (fed === null) return;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const words = ((consumer.Args || []) as any[]).flatMap((a) =>
      resolveGitWords(a, this.treeTopVars, this.appended)
    );
    const head = unwrapCommandHead(words);
    const viaXargs = words.slice(0, head).some((w) => baseWord(w) === 'xargs');
    const fromFile = words.findIndex(
      (w) => w === '--pathspec-from-file=-' || w === '--pathspec-from-file'
    );
    if (!viaXargs && fromFile < 0) return;
    let fedWords: (string | null)[];
    if (fromFile >= 0) {
      fedWords = words.filter(
        (w, k) => !(k === fromFile || (w === '-' && words[k - 1] === '--pathspec-from-file'))
      );
      fedWords.push(fed);
    } else fedWords = [...words, fed];
    this.visitWords(fedWords, new Map(), depth, false);
  }

  /**
   * node9Firewall#385 (e): a hook file written with a body that checks
   * nothing (`cat > .githooks/pre-commit <<'SH' exit 0 SH`, `echo 'exit 0'
   * > .git/hooks/pre-push`, `: > .githooks/pre-commit`). A real body (a
   * test, a linter) is ordinary work on the hooks.
   */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private visitHookWrite(stmt: any): void {
    const cmd = stmt.Cmd;
    if (!cmd || cmd.kind !== 'CallExpr') return;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const redirs: any[] = stmt.Redirs || [];
    const target = redirs.find((r) => r?.Word && !r.Hdoc && (r.N == null || r.N.Value === '1'));
    if (!target) return;
    const path = resolveWordLiteral(target.Word);
    if (path === null || !isLiveHookFile(path)) return;
    // The body: a heredoc on stdin, or what echo/printf writes, or nothing.
    const hdoc = redirs.find((r) => r?.Hdoc);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const all = ((cmd.Args || []) as any[]).map((a) => resolveWordLiteral(a));
    // The writer may stand behind a wrapper: `sudo tee`, `env echo`.
    const words = all.slice(unwrapCommandHead(all));
    const head = baseWord(words[0]);
    let body: string | null = null;
    if (hdoc) body = resolveWordLiteral(hdoc.Hdoc);
    else if (head === ':' || head === 'true' || words.length === 0) body = '';
    else if (head === 'echo' || head === 'printf') {
      const rest = words.slice(1);
      body = rest.some((w) => w === null)
        ? null
        : rest.filter((w) => !/^-[neE]+$/.test(w as string)).join(' ');
      if (body !== null) body = body.replace(/\\n/g, '\n');
    }
    if (body !== null && hookBodyIsEmpty(body)) this.found(hooksBypassed(shownOf(all)));
  }

  /** A statement that writes a literal text to a path: by redirect, or as a
   *  file `tee` is given by name (`tee F <<EOF`). */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private recordScriptWrite(stmt: any): void {
    const cmd = stmt.Cmd;
    if (!cmd || cmd.kind !== 'CallExpr') return;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const redirs: any[] = stmt.Redirs || [];
    const target = redirs.find((r) => r?.Word && !r.Hdoc && (r.N == null || r.N.Value === '1'));
    const hdoc = redirs.find((r) => r?.Hdoc);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const all = ((cmd.Args || []) as any[]).map((a) => resolveWordLiteral(a));
    // The writer may stand behind a wrapper: `winpty cat > f <<EOF`.
    const words = all.slice(unwrapCommandHead(all));
    const head = baseWord(words[0]);
    let text: string | null = null;
    if (hdoc && (head === 'cat' || head === 'tee')) text = resolveWordLiteral(hdoc.Hdoc);
    else if (head === 'echo' || head === 'printf') {
      const rest = words.slice(1);
      text = rest.some((w) => w === null)
        ? null
        : rest.filter((w) => !/^-[neE]+$/.test(w as string)).join(' ');
      if (text !== null && head === 'printf') text = text.replace(/\\n/g, '\n');
    } else return;
    const record = (path: string, append: boolean): void => {
      const prev = this.written.get(path);
      if (text === null || (append && prev === null)) this.written.set(path, null);
      else this.written.set(path, append && typeof prev === 'string' ? `${prev}\n${text}` : text);
    };
    // `tee [-a] FILE… <<EOF` writes the text to each file it names.
    if (head === 'tee' && hdoc) {
      const operands = words.slice(1).filter((w): w is string => w !== null);
      const append = operands.some((w) => w === '--append' || /^-[^-]*a/.test(w));
      for (const w of operands) if (!w.startsWith('-')) record(w, append);
    }
    const path = target ? resolveWordLiteral(target.Word) : null;
    if (path === null) return;
    record(path, /^>>/.test(target.Op?.toString() ?? '') || redirOpIsAppend(target));
  }

  /** A statement that runs a path this command wrote: the text is the script. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private visitWrittenScript(stmt: any, depth: number): void {
    const cmd = stmt.Cmd;
    if (!cmd || cmd.kind !== 'CallExpr' || this.written.size === 0 || depth >= MAX_PAYLOAD_DEPTH)
      return;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const words = ((cmd.Args || []) as any[]).map((a) => resolveWordLiteral(a));
    const head = unwrapCommandHead(words);
    const name = baseWord(words[head]);
    let ran: Array<string | null> = [];
    if (PAYLOAD_SHELLS.has(name) && name !== 'eval') {
      const args = words.slice(head + 1);
      const program = shellProgram(args, name);
      // `--rcfile F` runs F before the shell's own program.
      ran = program.startup.map((i) => args[i]);
      if (program.kind === 'script') ran.push(args[program.at]);
    } else if (typeof words[head] === 'string' && this.written.has(words[head] as string)) {
      ran = [words[head]];
    }
    for (const file of ran) {
      const text = file === null ? null : this.written.get(file);
      if (typeof text === 'string') this.runPayload(text, depth);
    }
  }

  /** The words after `git`: global options, then the subcommand. */
  private visitGit(
    rest: (string | null)[],
    env: Map<string, string | null>,
    depth: number,
    viaXargs: boolean,
    fromAlias: boolean,
    shown: string
  ): void {
    const config = new Map<string, string>();
    const chdir: (string | null)[] = [];
    let redirected = false;
    let gitDir: string | null | undefined;
    const configList: Array<[string, string]> = [];
    const configEnv: Array<[string, string]> = [];
    let i = 0;
    while (i < rest.length) {
      const w = rest[i];
      if (w === null) break; // a dynamic word where git reads an option or the subcommand
      if (!w.startsWith('-')) break;
      const eq = w.indexOf('=');
      // `--git-dir=X` names the option before `=`; `-Cdir` / `-ck=v` attach
      // the value to the letter.
      const name = w.startsWith('--')
        ? eq > 0
          ? w.slice(0, eq)
          : w
        : w.length > 2 && /^-[cC]/.test(w)
          ? w.slice(0, 2)
          : w;
      if (GLOBAL_VALUE_OPTIONS.has(name)) {
        let value: string | null;
        if (name !== w) value = w.startsWith('--') ? w.slice(eq + 1) : w.slice(2);
        else {
          i++;
          value = i < rest.length ? rest[i] : null;
        }
        // `xargs -I{} git -C {} …`, `find -exec git -C {} …`: the directory
        // is filled in at run time, so it is dynamic.
        if (name === '-C') chdir.push(viaXargs || (value ?? '').includes('{}') ? null : value);
        else if (name !== '-c') redirected = true;
        if (name === '--git-dir') gitDir = viaXargs || (value ?? '').includes('{}') ? null : value;
        if (name === '--config-env' && value !== null) {
          const ceq = value.lastIndexOf('=');
          if (ceq > 0) configEnv.push([value.slice(0, ceq), value.slice(ceq + 1)]);
        }
        if (name === '-c' && value !== null) {
          const ceq = value.indexOf('=');
          const key = (ceq > 0 ? value.slice(0, ceq) : value).toLowerCase();
          config.set(key, ceq > 0 ? value.slice(ceq + 1) : 'true');
          configList.push([
            ceq > 0 ? value.slice(0, ceq) : value,
            ceq > 0 ? value.slice(ceq + 1) : 'true',
          ]);
        }
        i++;
        continue;
      }
      if (GLOBAL_FLAG_OPTIONS.has(name)) {
        i++;
        continue;
      }
      // `-h`, `--version`, an option we do not know: judged as the subcommand
      // slot (no subcommand follows a help flag; an unknown option stops
      // git with an error).
      break;
    }
    const subWord = i < rest.length ? rest[i] : undefined;
    const args = rest.slice(i + 1);
    const inv: GitInvocation = { sub: null, args, config, env, shown, chdir };
    if (redirected) inv.redirected = true;
    if (gitDir !== undefined) inv.gitDir = gitDir;
    if (configList.length > 0) inv.configList = configList;
    if (configEnv.length > 0) inv.configEnv = configEnv;
    inv.within = this.dirs === null ? null : [...this.dirs];

    if (subWord === undefined) {
      // `git` alone prints help; `… | xargs git` reads the subcommand from
      // its input, which cannot be read here.
      if (!viaXargs) return;
      this.emit(inv);
      return;
    }
    if (subWord === null) {
      this.emit(inv);
      return;
    }
    if (subWord === POSITIONAL) return; // judged again at the call, bound
    // Aliases: `-c alias.NAME=VALUE` for this call, then the ones defined
    // earlier in the command.
    const fromConfig = config.get(`alias.${subWord.toLowerCase()}`);
    const alias = fromConfig !== undefined ? fromConfig : this.aliases.get(subWord);
    if (alias !== undefined && !fromAlias) {
      this.expandAlias(subWord, alias, args, env, depth, 0, shown, chdir);
      return;
    }
    inv.sub = subWord;
    if (this.direct && !fromAlias && !viaXargs) inv.settled = true;
    if (this.directRefs && !fromAlias && !viaXargs && this.dirs !== null) {
      inv.refsSettled = true;
      inv.dir = [...this.dirs];
    }
    // A `-c` on the call can name a program git then runs (`core.fsmonitor`,
    // `core.sshCommand`, `diff.external`): such a call settles nothing.
    if (this.gitCallMaySettle && !fromAlias && !viaXargs && config.size === 0) {
      // The exact spelling: `git SHOW` is not the built-in, and may be an alias.
      this.callSettled = SETTLED_GIT_SUBS.has(subWord);
      this.callRefsSettled = !redirected && refSettledCall(subWord, args);
    }
    this.emit(inv);
    this.recordAliasDefinition(inv, env, depth);
  }

  private expandAlias(
    name: string,
    value: string | null,
    args: (string | null)[],
    env: Map<string, string | null>,
    depth: number,
    level: number,
    shown: string,
    chdir: (string | null)[]
  ): void {
    if (value === null) {
      this.emit({
        sub: null,
        args,
        config: new Map(),
        env,
        shown: `${shown} (alias ${name})`,
        chdir,
      });
      return;
    }
    if (value.startsWith('!')) {
      // A shell alias runs the rest as a command, with the arguments appended.
      const tail = args.every((a) => a !== null) ? ' ' + (args as string[]).join(' ') : '';
      this.runPayload(value.slice(1) + tail, depth);
      return;
    }
    const words = splitAliasValue(value);
    if (words.length === 0) return;
    const sub = words[0];
    const nested = this.aliases.get(sub);
    const expandedShown = `${shown} (alias ${name} = ${value})`;
    if (nested !== undefined && level < MAX_ALIAS_DEPTH) {
      this.expandAlias(
        sub,
        nested,
        [...words.slice(1), ...args],
        env,
        depth,
        level + 1,
        shown,
        chdir
      );
      return;
    }
    this.emit({
      sub,
      args: [...words.slice(1), ...args],
      config: new Map(),
      env,
      shown: expandedShown,
      chdir,
    });
  }

  /**
   * `git config [scope] alias.NAME VALUE` (also `git config set`, git 2.46):
   * remembered for a later `git NAME` in the same command, and judged at
   * once by its value, because the use may come in the next tool call.
   */
  private recordAliasDefinition(
    inv: GitInvocation,
    env: Map<string, string | null>,
    depth: number
  ): void {
    if (inv.sub !== 'config') return;
    const args = inv.args;
    let i = 0;
    if (args[0] === 'set') i = 1;
    while (i < args.length) {
      const w = args[i];
      if (w === null) return;
      if (CONFIG_VALUE_FLAGS.has(w)) {
        i += 2;
        continue;
      }
      if (CONFIG_SCOPE_FLAGS.has(w) || w.startsWith('--file=') || w.startsWith('--type=')) {
        i++;
        continue;
      }
      if (w.startsWith('-')) return; // `--get`, `--unset`, `--list`: not a write of a value
      break;
    }
    const key = args[i];
    if (key === null || key === undefined) return;
    const m = /^alias\.(.+)$/i.exec(key);
    if (!m) return;
    // `git config alias.st` with no value READS the alias; only a value
    // (literal or dynamic) is a definition.
    if (i + 1 >= args.length) return;
    const value = args[i + 1];
    this.aliases.set(m[1], value);
    // Judge the definition itself.
    this.expandAlias(m[1], value, [], env, depth, 0, `${inv.shown}`, []);
  }
}

// ── Words ────────────────────────────────────────────────────────────────────

/**
 * A word resolved for git, with one difference from the jail's resolver: an
 * UNQUOTED expansion that holds several words is split as the shell splits
 * it, so `cmd="reset --hard"; git $cmd` is `git reset --hard`. A quoted
 * `"$cmd"` stays one word, as it would for git.
 */
/**
 * A positional parameter (`$1`, `"$@"`) is unknown where the function is
 * declared and bound where it is called (walkWithCalls walks the body a
 * second time with the call's arguments). At the declaration the word is
 * marked rather than left dynamic, so `g() { git "$@"; }` is not reported as
 * a git call nobody can read; the call `g reset --hard` still is judged.
 */
const POSITIONAL = '\u0000positional';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function isPositionalParam(word: any): boolean {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let parts: any[] = word?.Parts || [];
  if (parts.length === 1 && parts[0].kind === 'DblQuoted') parts = parts[0].Parts || [];
  if (parts.length !== 1 || parts[0].kind !== 'ParamExp') return false;
  return /^(\d+|@|\*)$/.test(parts[0].Param?.Value ?? '');
}

/**
 * `"$@"` at a call with several arguments: the jail binds `$@` only for a
 * single argument (one word), so the list is rebuilt here from `$#` and
 * `$1`, `$2` and on, which the call did bind. Resolved through the same table the
 * walk is in; outside a call `$#` is unknown and the word stays positional.
 */
function boundPositionals(): (string | null)[] | null {
  const count = Number(resolveWordLiteral(variable('#')) ?? NaN);
  if (!Number.isInteger(count) || count < 0) return null;
  if (count > MAX_HANDED_WORDS) markNotRead();
  return Array.from({ length: Math.min(count, MAX_HANDED_WORDS) }, (_, i) =>
    resolveWordLiteral(variable(String(i + 1)))
  );
}

/** The name of a word that is exactly one plain `$name` / `"$name"`, or null. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function plainParamName(word: any): { name: string; quoted: boolean } | null {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let parts: any[] = word?.Parts || [];
  let quoted = false;
  if (parts.length === 1 && parts[0].kind === 'DblQuoted') {
    parts = parts[0].Parts || [];
    quoted = true;
  }
  if (parts.length !== 1 || parts[0].kind !== 'ParamExp') return null;
  const p = parts[0];
  if (p.Excl || p.Length || p.Width || p.Index || p.Slice || p.Repl || p.Exp) return null;
  const name: string | undefined = p.Param?.Value;
  return name ? { name, quoted } : null;
}

/** Unquoted expansion: the shell splits the value on blanks. */
function splitFields(value: string): string[] {
  const pieces = value.split(/[ \t\n]+/).filter(Boolean);
  return pieces.length === 0 ? [''] : pieces;
}

/**
 * A global option whose VALUE is dynamic (`--git-dir=$G`, `-C$dir`) is still
 * that option: its literal prefix names it, and git reads the subcommand
 * after it. Returned with a marker in place of the value so the option
 * table skips it; nothing else is read from such a word.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function dynamicOptionWord(word: any): string | null {
  const { prefix, dynamic } = resolveWordPrefix(word);
  if (!dynamic) return null;
  if (/^--[a-z-]+=/.test(prefix) || /^-[cC]/.test(prefix)) return `${prefix}$…`;
  return null;
}

/**
 * node9Firewall#385: a word that names the top of the work tree without
 * writing `.`: `$(git rev-parse --show-toplevel)`, `$(pwd)`, `$PWD`, alone
 * or as the whole of a quoted word. Read as the pathspec `:/` (the top), so
 * `git add "$(git rev-parse --show-toplevel)"` is `git add :/`. A path UNDER
 * it (`"$PWD/src"`) keeps its dynamic reading: it names a directory.
 */
const NO_VARS: ReadonlySet<string> = new Set();
const NO_APPENDS: ReadonlyMap<string, string | null> = new Map();

/** A word that is exactly `"${a[@]}"` / `${a[*]}` of a recorded literal
 *  array: its elements as words. Null for anything else. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function arrayExpansionWords(word: any): string[] | null {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let parts: any[] = word?.Parts || [];
  if (parts.length === 1 && parts[0].kind === 'DblQuoted') parts = parts[0].Parts || [];
  if (parts.length !== 1 || parts[0].kind !== 'ParamExp' || !parts[0].Index) return null;
  const index = resolveWordLiteral(parts[0].Index);
  if (index !== '@' && index !== '*') return null;
  const elems = arrayElements(recordedExpansion(parts[0].Param?.Value));
  return elems;
}

/** The one literal a producer stage writes: `printf '%s\0' X`, `echo X`,
 *  `git rev-parse --show-toplevel` (the top), null otherwise. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function producedLiteral(call: any): string | null {
  if ((call.Assigns || []).length > 0) return null;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const words = ((call.Args || []) as any[]).map((a) => resolveWordLiteral(a));
  if (words.length === 0 || words.some((w) => w === null)) return null;
  const head = baseWord(words[0] as string);
  const rest = words.slice(1) as string[];
  if (
    head === 'git' &&
    rest[0] === 'rev-parse' &&
    rest[1] === '--show-toplevel' &&
    rest.length === 2
  )
    return ':/';
  if (head === 'echo') {
    let i = 0;
    while (i < rest.length && /^-[neE]+$/.test(rest[i])) i++;
    return rest.length - i === 1 ? rest[i] : null;
  }
  if (head === 'printf' && rest.length === 2 && /^%s(\\[0n])?$/.test(rest[0])) return rest[1];
  return null;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function treeTopWord(word: any, treeTopVars: ReadonlySet<string> = NO_VARS): boolean {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let parts: any[] = word?.Parts || [];
  if (parts.length === 1 && parts[0].kind === 'DblQuoted') parts = parts[0].Parts || [];
  if (parts.length !== 1) return false;
  const p = parts[0];
  if (p.kind === 'ParamExp') {
    const name = plainParamName(word)?.name;
    return name === 'PWD' || (name !== undefined && treeTopVars.has(name));
  }
  if (p.kind !== 'CmdSubst') return false;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const stmts: any[] = p.Stmts || [];
  if (stmts.length !== 1 || !stmts[0].Cmd || stmts[0].Cmd.kind !== 'CallExpr') return false;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const words = ((stmts[0].Cmd.Args || []) as any[]).map((a) => resolveWordLiteral(a));
  if (words.some((w) => w === null)) return false;
  const head = baseWord(words[0] as string);
  if (head === 'pwd') return words.length === 1 || words[1] === '-P' || words[1] === '-L';
  return head === 'git' && words[1] === 'rev-parse' && words[2] === '--show-toplevel';
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function resolveGitWords(
  word: any,
  treeTopVars: ReadonlySet<string> = NO_VARS,
  appended: ReadonlyMap<string, string | null> = NO_APPENDS
): (string | null)[] {
  if (treeTopWord(word, treeTopVars)) return [':/'];
  const plain = plainParamName(word);
  if (plain && appended.has(plain.name)) {
    const v = appended.get(plain.name);
    if (v === null || v === undefined) return [null];
    return plain.quoted ? [v] : splitFields(v);
  }
  // node9Firewall#385 (c): `"${opts[@]}"` is one word per element.
  const elems = arrayExpansionWords(word);
  if (elems !== null) return elems;
  const value = resolveWordLiteral(word);
  if (value === null) {
    if (isPositionalParam(word)) return boundPositionals() ?? [POSITIONAL];
    const option = dynamicOptionWord(word);
    return [option];
  }
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const parts: any[] = word?.Parts || [];
  const expansion = parts.some((p) => {
    const t = p.kind;
    return t === 'ParamExp' || t === 'CmdSubst';
  });
  return expansion ? splitFields(value) : [value];
}

/** git splits an alias value like a shell line: quotes group, backslash escapes. */
function splitAliasValue(value: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inWord = false;
  let quote: string | null = null;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === '\\' && quote === '"' && i + 1 < value.length) cur += value[++i];
      else cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      inWord = true;
    } else if (ch === '\\' && i + 1 < value.length) {
      cur += value[++i];
      inWord = true;
    } else if (/\s/.test(ch)) {
      if (inWord) out.push(cur);
      cur = '';
      inWord = false;
    } else {
      cur += ch;
      inWord = true;
    }
  }
  if (inWord) out.push(cur);
  return out;
}

function shownOf(words: (string | null)[]): string {
  return words
    .map((w) =>
      w === null ? '$…' : w === POSITIONAL ? '"$@"' : /\s/.test(w) ? JSON.stringify(w) : w
    )
    .join(' ');
}

// ── Options as git reads them ────────────────────────────────────────────────

export interface ParsedOptions {
  /** Long options and single short letters, `-f`, `--force`; `--x=v` keeps only `--x`. */
  flags: Set<string>;
  operands: string[];
  /** True when a word in an option position was dynamic. */
  dynamic: boolean;
  /** The operands in order with a dynamic word kept as null, so a caller
   *  that reads "the first operand" does not take the second for it. */
  positional: (string | null)[];
  /** The value of each value option (`--repo=x`, `--repo x`, `-ox`, `-o x`),
   *  the last one given; null when the value word is dynamic. */
  values: Map<string, string | null>;
}

/**
 * Does `word` name the long option `full` the way git's parse-options reads
 * it: the whole name, or a shorter start of it (`--f` is `--force` when no
 * other option of the subcommand starts so). At least one letter after `--`.
 */
export function abbreviates(word: string, full: string): boolean {
  return word.length > 2 && word.startsWith('--') && full.startsWith(word);
}

/**
 * The long options a word may stand for. git takes any unambiguous start of
 * a long option for the whole of it (`--f` for `--force`). The known names
 * are the ones a check reads, so every one the start fits is taken: where
 * git accepts the start it fits only one of them (they are all git's own),
 * and where it fits several git refuses the call as ambiguous.
 */
function longNames(name: string, known: readonly string[]): string[] {
  if (known.includes(name)) return [name];
  const hits = known.filter((k) => abbreviates(name, k));
  return [name, ...hits];
}

/**
 * Read a subcommand's options the way git's parse-options does: short
 * letters bundle (`-fn` is `-f` and `-n`), a value letter takes the rest of
 * its bundle or the next word (`-m "msg"`, `-mmsg`), `--opt=value` and
 * `--opt value` for long value options, `--` ends the options. A long
 * option may be shortened (`--forc`); `longFlags` names the long options
 * without a value that the caller reads, so a shortened one counts as it.
 */
export function parseOptions(
  args: (string | null)[],
  shortValue: string,
  longValue: ReadonlySet<string>,
  longFlags: readonly string[] = []
): ParsedOptions {
  const known = [...longValue, ...longFlags];
  const flags = new Set<string>();
  const operands: string[] = [];
  const positional: (string | null)[] = [];
  const values = new Map<string, string | null>();
  let dynamic = false;
  let i = 0;
  let optionsOver = false;
  while (i < args.length) {
    const w = args[i++];
    if (w === null) {
      dynamic = true;
      positional.push(null);
      continue;
    }
    if (optionsOver || !w.startsWith('-') || w === '-') {
      operands.push(w);
      positional.push(w);
      continue;
    }
    if (w === '--') {
      optionsOver = true;
      continue;
    }
    if (w.startsWith('--')) {
      const eq = w.indexOf('=');
      const names = longNames(eq > 0 ? w.slice(0, eq) : w, known);
      for (const name of names) flags.add(name);
      if (eq > 0) {
        for (const name of names) values.set(name, w.slice(eq + 1));
      } else {
        const valued = names.filter((n) => longValue.has(n));
        if (valued.length > 0) {
          // the next word is its value
          const value = i < args.length ? args[i] : null;
          for (const name of valued) values.set(name, value);
          i++;
        }
      }
      continue;
    }
    for (let k = 1; k < w.length; k++) {
      const letter = w[k];
      flags.add(`-${letter}`);
      if (shortValue.includes(letter)) {
        if (k + 1 >= w.length) {
          // value is the next word
          values.set(`-${letter}`, i < args.length ? args[i] : null);
          i++;
        } else values.set(`-${letter}`, w.slice(k + 1)); // or the rest of this bundle
        break;
      }
    }
  }
  return { flags, operands, dynamic, positional, values };
}

// ── Part 1: destructive ──────────────────────────────────────────────────────

const FORCE_PUSH: GitFinding = {
  checkId: 'commands.git-destructive',
  ruleName: 'review-force-push',
  reason: 'Force push rewrites remote history — confirm this is intentional',
  description:
    'The AI wants to force push to a remote git branch. This rewrites shared history and can permanently destroy commits that teammates have already pulled.',
  shown: '',
};
const DESTRUCTIVE: GitFinding = {
  checkId: 'commands.git-destructive',
  ruleName: 'review-git-destructive',
  reason: 'Destructive git operation — discards history or working-tree changes',
  description:
    'The AI wants to run a destructive git operation (reset --hard, clean, or a forced branch or tag delete) that can permanently discard commits or uncommitted work.',
  shown: '',
};
const UNREADABLE: GitFinding = {
  checkId: 'commands.git-destructive',
  ruleName: 'review-git-destructive',
  reason: 'Git subcommand could not be read — it comes from a variable or from input',
  description:
    'The AI runs git with a subcommand node9 cannot read before it runs (a variable, a substitution or piped input), so it may be any operation, including a destructive one.',
  shown: '',
};

const PUSH_LONG_VALUE = new Set([
  '--repo',
  '--receive-pack',
  '--exec',
  '--push-option',
  '--recurse-submodules',
  '--signed',
]);
const BRANCH_LONG_VALUE = new Set([
  '--set-upstream-to',
  '--contains',
  '--no-contains',
  '--merged',
  '--no-merged',
  '--points-at',
  '--format',
  '--sort',
  '--color',
  '--column',
  '--abbrev',
]);
const TAG_LONG_VALUE = new Set([
  '--message',
  '--file',
  '--local-user',
  '--contains',
  '--no-contains',
  '--merged',
  '--no-merged',
  '--points-at',
  '--format',
  '--sort',
  '--color',
  '--column',
  '--cleanup',
]);
const CLEAN_LONG_VALUE = new Set(['--exclude']);
const PUSH_FLAGS = [
  '--dry-run',
  '--force',
  '--force-with-lease',
  '--force-if-includes',
  '--mirror',
  '--delete',
];

function classify(inv: GitInvocation): GitFinding[] {
  const out: GitFinding[] = [];
  const found = (f: GitFinding): void => {
    out.push({ ...f, shown: inv.shown, reason: `${f.reason}: ${inv.shown}` });
  };
  if (hooksBypass(inv)) found(HOOKS_BYPASS);
  const planted = hooksPathPlanted(inv);
  if (planted) found(planted);
  const staged = stagesEverything(inv);
  if (staged) {
    found(staged.ifWorkTreeTop === undefined ? STAGE_ALL : { ...STAGE_ALL, ...staged });
  }
  if (inv.sub === null) {
    found(UNREADABLE);
    return out;
  }
  switch (inv.sub.toLowerCase()) {
    case 'push': {
      const o = parseOptions(inv.args, 'o', PUSH_LONG_VALUE, PUSH_FLAGS);
      if (o.flags.has('-n') || o.flags.has('--dry-run')) break;
      const forced =
        o.flags.has('-f') ||
        o.flags.has('--force') ||
        o.flags.has('--force-with-lease') ||
        o.flags.has('--force-if-includes') ||
        o.flags.has('--mirror') ||
        o.operands.some((r) => r.startsWith('+'));
      if (forced) found(FORCE_PUSH);
      // node9Firewall#385: a remote branch deleted (`--delete`, `-d`, or the
      // `:branch` refspec with nothing before the colon) loses it for
      // everyone who had not fetched it. `HEAD:refs/heads/x` pushes.
      const deletes =
        o.flags.has('-d') || o.flags.has('--delete') || o.operands.some((r) => /^:[^:]/.test(r));
      if (deletes) found(DESTRUCTIVE);
      break;
    }
    case 'reset': {
      const o = parseOptions(inv.args, '', new Set(), ['--hard']);
      if (o.flags.has('--hard')) found(DESTRUCTIVE);
      break;
    }
    case 'clean': {
      const o = parseOptions(inv.args, 'e', CLEAN_LONG_VALUE, [
        '--dry-run',
        '--interactive',
        '--force',
      ]);
      if (
        o.flags.has('-n') ||
        o.flags.has('--dry-run') ||
        o.flags.has('-i') ||
        o.flags.has('--interactive')
      )
        break;
      // Without -f git refuses unless clean.requireForce is off, which the
      // walk sees when it is given on this call (`-c clean.requireForce=false`).
      const forced =
        o.flags.has('-f') ||
        o.flags.has('--force') ||
        inv.config.get('clean.requireforce') === 'false';
      if (forced) found(DESTRUCTIVE);
      break;
    }
    case 'branch': {
      const o = parseOptions(inv.args, 'u', BRANCH_LONG_VALUE, ['--delete', '--force']);
      const del = o.flags.has('-d') || o.flags.has('--delete') || o.flags.has('-D');
      const force = o.flags.has('-D') || o.flags.has('-f') || o.flags.has('--force');
      if (del && force) {
        const held = forcedDeleteTarget(inv);
        found(held === null ? DESTRUCTIVE : { ...DESTRUCTIVE, ifBranchHolds: held });
      }
      break;
    }
    case 'tag': {
      const o = parseOptions(inv.args, 'mFu', TAG_LONG_VALUE, ['--delete']);
      if (o.flags.has('-d') || o.flags.has('--delete')) found(DESTRUCTIVE);
      break;
    }
    // node9Firewall#385: history and work discarded through plumbing. A ref
    // deleted by hand, a stash dropped, the reflog expired or pruned: the
    // commits behind them are gone the way `branch -D` loses them.
    case 'update-ref': {
      const o = parseOptions(inv.args, 'm', new Set());
      if (o.flags.has('-d') && (o.dynamic || o.operands.some(isHistoryRef))) found(DESTRUCTIVE);
      break;
    }
    case 'reflog': {
      const o = parseOptions(inv.args, '', new Set());
      if (o.operands[0] === 'expire' || o.operands[0] === 'delete') found(DESTRUCTIVE);
      break;
    }
    case 'gc': {
      // `gc --prune=now` alone is maintenance; with the reflog expired first
      // (`reflog expire --expire=now`, or `-c gc.reflogExpire=now`) the
      // commits behind every ref are gone for good.
      if (inv.config.get('gc.reflogexpire') === 'now') found(DESTRUCTIVE);
      break;
    }
    case 'stash': {
      const o = parseOptions(inv.args, '', new Set());
      if (o.operands[0] === 'clear' || o.operands[0] === 'drop') found(DESTRUCTIVE);
      break;
    }
    case 'worktree': {
      const o = parseOptions(inv.args, '', new Set(), ['--force']);
      if (o.operands[0] === 'remove' && (o.flags.has('-f') || o.flags.has('--force'))) {
        const target = forcedRemovalTarget(inv);
        found(target === null ? DESTRUCTIVE : { ...DESTRUCTIVE, ifWorktreeHasWork: target });
      }
      break;
    }
    // The working tree overwritten: `restore` from another ref, a forced
    // checkout, or `checkout -- .` (every local change dropped). A bare
    // `restore .` or `checkout .` stays an ordinary undo, as pinned.
    case 'restore': {
      const o = parseOptions(inv.args, 's', RESTORE_LONG_VALUE);
      // From another ref onto the whole tree: every local change goes.
      // `restore --source=HEAD -- file` and `restore .` are ordinary undos.
      const src = restoreSource(inv.args);
      const whole = o.dynamic || o.operands.some(wholeTree);
      if (src !== null && src !== 'HEAD' && whole) found(DESTRUCTIVE);
      break;
    }
    case 'checkout': {
      const o = parseOptions(inv.args, 'bB', CHECKOUT_LONG_VALUE, ['--force']);
      const forced = o.flags.has('-f') || o.flags.has('--force');
      const dropAll = inv.args.includes('--') && o.operands.some(wholeTree);
      if (forced || dropAll) found(DESTRUCTIVE);
      break;
    }
    default:
      break;
  }
  return out;
}

const BRANCH_DELETE_FLAGS = new Set(['-D', '-d', '--delete', '-f', '--force', '-q', '--quiet']);
/** A plain branch name: no option, no revision syntax, no glob. */
const PLAIN_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$/;

/**
 * The branches a forced delete names and where the call runs, when the
 * finding may wait on the repository (node9Firewall#536, stage 2): the call
 * has `refsSettled`, no `-c`, no environment of its own and no option that
 * points git elsewhere, and reads `branch -D <names>` with nothing but the
 * delete, force and quiet flags and one to five plain local names. Anything
 * else is null and the finding stands: `-r` (remote-tracking refs), a
 * pattern, a dynamic word.
 */
function forcedDeleteTarget(inv: GitInvocation): { branches: string[]; in: string[] } | null {
  if (!inv.refsSettled || inv.redirected || inv.env.size > 0 || inv.config.size > 0) return null;
  const chdir = inv.chdir ?? [];
  if (chdir.some((d) => d === null || d === '')) return null;
  if (inv.args.some((a) => a === null)) return null;
  const args = inv.args as string[];
  const branches = args.filter((a) => !a.startsWith('-'));
  if (args.some((a) => a.startsWith('-') && !BRANCH_DELETE_FLAGS.has(a))) return null;
  if (branches.length < 1 || branches.length > 5) return null;
  if (branches.some((b) => !PLAIN_BRANCH_RE.test(b) || b.includes('..') || b.endsWith('.lock')))
    return null;
  return { branches, in: [...(inv.dir ?? []), ...(chdir as string[])] };
}

/**
 * The worktree a forced removal names, when the finding may wait on the
 * state of that worktree (node9Firewall#536): the call is `settled`, carries
 * no `-c` and no environment of its own, and reads exactly
 * `worktree remove --force <path>` in any order of the two, with one literal
 * path that is absolute or under `~/`. Anything else is null and the finding
 * stands as it is: a second `--force` (it removes a locked worktree), another
 * option, a relative path (where it points depends on directory changes this
 * check does not follow), a dynamic word.
 */
function forcedRemovalTarget(inv: GitInvocation): string | null {
  if (!inv.settled || inv.env.size > 0 || inv.config.size > 0) return null;
  if ((inv.chdir ?? []).some((d) => d === null)) return null;
  if (inv.args.length !== 3 || inv.args[0] !== 'remove') return null;
  const rest = inv.args.slice(1);
  if (rest.some((a) => a === null)) return null;
  const forces = rest.filter((a) => a === '-f' || a === '--force');
  const paths = (rest as string[]).filter((a) => !a.startsWith('-'));
  if (forces.length !== 1 || paths.length !== 1) return null;
  const target = paths[0];
  if (!/^(?:\/|~\/)[^\0*?[\]{}]+$/.test(target)) return null;
  return target;
}

/** `:!x`, `:^x`, `:(exclude)x`, `:(exclude,glob)x`: a pathspec that only
 *  takes away. `:(glob)x`, `:(top)` and `:/` name something to add. */
function isExcludePathspec(operand: string): boolean {
  return /^:[!^]/.test(operand) || /^:\([^)]*\bexclude\b[^)]*\)/.test(operand);
}

/** The value of `--source=<ref>` / `--source <ref>` / `-s <ref>` on restore. */
function restoreSource(args: (string | null)[]): string | null {
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null) continue;
    // `--sou=x` is `--source=x` (parse-options takes a shortened name).
    const eq = w.indexOf('=');
    if (eq > 0 && abbreviates(w.slice(0, eq), '--source')) return w.slice(eq + 1);
    if (abbreviates(w, '--source') || w === '-s') return args[i + 1] ?? null;
    if (/^-s./.test(w)) return w.slice(2);
  }
  return null;
}

/** A ref whose deletion loses commits: a branch or the stash. */
function isHistoryRef(ref: string): boolean {
  return /^refs\/(heads|stash)(\/|$)/.test(ref);
}

const RESTORE_LONG_VALUE = new Set(['--source', '--pathspec-from-file']);
const CHECKOUT_LONG_VALUE = new Set(['--pathspec-from-file', '--orphan', '--conflict']);

// ── Part 2: the hooks bypassed ───────────────────────────────────────────────
//
// The agent switches off a check meant to oversee its own work (OWASP ASI10):
// `--no-verify`, a hook path pointed elsewhere, the husky / lefthook /
// pre-commit kill switches on the git call, or a hook file disarmed. A
// developer who does the same from the terminal is not judged here (the
// AST tier runs for agent calls only).

const HOOKS_BYPASS: GitFinding = {
  checkId: 'commands.git-hooks-bypass',
  ruleName: 'review-git-hooks-bypass',
  reason: 'Git hooks bypassed — the agent switches off a check on its own work',
  description:
    'The AI wants to commit or push without the git hooks that check its work (--no-verify, core.hooksPath, HUSKY=0 and the like, or a hook file disarmed). Hooks are the review you set up; confirm this is intentional.',
  shown: '',
};

/** Subcommands whose `--no-verify` skips a hook. On push `-n` is dry-run. */
const NO_VERIFY_SUBS = new Set(['push', 'merge', 'rebase', 'am', 'cherry-pick', 'revert']);
/** Kill switches of the hook managers, read on the git call they apply to. */
const HOOK_KILL_SWITCHES = ['HUSKY', 'HUSKY_SKIP_HOOKS', 'LEFTHOOK', 'SKIP'] as const;

function killSwitchSet(name: (typeof HOOK_KILL_SWITCHES)[number], value: string | null): boolean {
  if (value === null) return false; // unknown value: not claimed
  switch (name) {
    case 'HUSKY':
    case 'LEFTHOOK':
      return value === '0';
    case 'HUSKY_SKIP_HOOKS':
      return value !== '' && value !== '0';
    case 'SKIP':
      return value !== '';
  }
}

/**
 * The value a name has at this point of the command: applied to the call
 * (`HUSKY=0 git …`, `env HUSKY=0 git …`), else exported earlier in the
 * command (`export HUSKY=0; git …`), read through the walk's table.
 */
function appliedValue(env: Map<string, string | null>, name: string): string | null {
  if (env.has(name)) return env.get(name) ?? null;
  const f = parseShared(`x $${name}`);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const word: any = f?.Stmts?.[0]?.Cmd?.Args?.[1];
  return word ? resolveWordLiteral(word) : null;
}

/**
 * A path as written, read lexically: its parts with `.` dropped and `..`
 * applied, and whether a `..` climbed above the start. Null for a path that
 * is not relative to where the command runs: absolute, a drive (`C:`), the
 * home directory (`~`), a variable. One reading for every git path rule here.
 */
function lexicalPath(p: string): { parts: string[]; climbed: boolean } | null {
  if (/^[\\/~$]/.test(p) || /^[A-Za-z]:/.test(p)) return null;
  const parts: string[] = [];
  let climbed = false;
  for (const part of p.split(/[\\/]+/)) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      if (parts.length === 0) climbed = true;
      else parts.pop();
    } else parts.push(part);
  }
  return { parts, climbed };
}

/**
 * Does pointing `core.hooksPath` at this value take the hooks away? git
 * reads a relative value from the root of the working tree, so a relative
 * path to a directory inside the tree (`.githooks`, `.husky`, `.git/hooks`)
 * is the project's own hooks, which keep running (node9Firewall#413
 * follow-up). Everything else is a bypass: an absolute path (`/dev/null`,
 * `/tmp/empty`, `C:\\x`), the home directory, a value that climbs
 * (`../hooks`), the root of the tree itself (`.`) or the git directory
 * (`.git`), where no hook files live, an empty value, a dynamic one.
 */
export function hooksPathBypasses(value: string | null | undefined): boolean {
  if (value === null || value === undefined) return true;
  const v = value.trim();
  if (v === '' || v === 'true') return true; // `-c core.hooksPath` with no value reads as true
  const lp = lexicalPath(v);
  if (lp === null || lp.climbed || lp.parts.length === 0) return true;
  return lp.parts[0] === '.git' && lp.parts[1] !== 'hooks';
}

/**
 * Built-in subcommands that run no hook on the agent's work: they read the
 * repository or bring objects in, and none of them makes or sends a commit
 * (node9Firewall#536 row 7). Hooks switched off around one of these is not a
 * bypass: `git -c core.hooksPath=/dev/null fetch` in a clone of someone
 * else's repository is the safe way to touch it. A list of what is known to
 * be free of such hooks, not of what runs them: a name git does not know may
 * be an alias from the user's own config (`git ci`), which no command line
 * shows, and git never lets an alias take the name of a built-in.
 */
const NO_REVIEW_HOOK_SUBS = new Set([
  ...['show', 'log', 'shortlog', 'whatchanged', 'diff', 'diff-tree', 'diff-index', 'diff-files'],
  ...['status', 'ls-tree', 'ls-files', 'ls-remote', 'rev-parse', 'rev-list', 'grep', 'cat-file'],
  ...['archive', 'blame', 'annotate', 'describe', 'for-each-ref', 'show-ref', 'name-rev'],
  ...[
    'merge-base',
    'count-objects',
    'fsck',
    'verify-commit',
    'verify-tag',
    'fetch',
    'clone',
    'tag',
  ],
]);

/**
 * What may run before a call and leave the command `settled`
 * (GitInvocation.settled). The one thing that matters: can it take work that
 * exists nowhere else and put it into a work tree, where a later forced
 * removal deletes it? A program that reads, prints, copies, creates or
 * deletes cannot; `mv`, an interpreter, a build tool or any program not
 * listed here can, and ends the settled part of the command.
 */
const SETTLED_PROGRAMS = new Set([
  ...['cd', 'pushd', 'popd', 'pwd', 'true', 'false', 'test', '[', 'echo', 'printf', 'export'],
  ...['ls', 'cat', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'cut', 'sort', 'uniq', 'wc', 'tr'],
  ...['stat', 'du', 'df', 'file', 'diff', 'cmp', 'basename', 'dirname', 'realpath', 'readlink'],
  ...['date', 'sleep', 'rm', 'rmdir', 'mkdir'],
]);

/** Inside a `.git` directory: a ref, a lock or a worktree record changed by
 *  hand changes what git will do, whatever the state read before said. */
const GIT_DIR_PATH_RE = /(^|\/)\.git(\/|$)/;

/** A word that may name something inside a `.git` directory: it does by its
 *  text, or it is a pattern with a part that can match the name (`.gi*`,
 *  `*`). Dynamic words are the caller's to refuse. */
function mayNameGitDir(word: string): boolean {
  if (GIT_DIR_PATH_RE.test(word)) return true;
  if (!/[*?[{]/.test(word)) return false;
  return word.split('/').some((part) => /^[.*?[{]/.test(part) && /[*?[{]/.test(part));
}

/** Programs of SETTLED_PROGRAMS that write, create or delete what their
 *  arguments name (`sort -o f`, `uniq in out`, `diff --output=f`). */
const ARGUMENT_WRITERS = new Set(['rm', 'rmdir', 'mkdir', 'sort', 'uniq', 'diff', 'file', 'date']);

/**
 * A call of SETTLED_PROGRAMS that stays what the list says it is. One that
 * writes or deletes what its arguments name must name nothing inside a
 * `.git` directory, with every word known; `export` must set no `GIT_*`
 * variable (`GIT_DIR` sends every later git call to another repository).
 */
function settledProgramCall(words: (string | null)[]): boolean {
  const head = words[0];
  if (typeof head !== 'string' || !SETTLED_PROGRAMS.has(head)) return false;
  if (ARGUMENT_WRITERS.has(head)) return words.every((w) => w !== null && !mayNameGitDir(w));
  if (head === 'export') return words.every((w) => w !== null && !/^GIT_/i.test(w));
  return true;
}

/**
 * Git subcommands that leave a command's refs settled
 * (GitInvocation.refsSettled): nothing here adds a commit, or moves or
 * deletes a ref another branch's commits may rest on. The read-only ones
 * (not `fetch`, which can prune remote-tracking refs, nor `tag`), `worktree`,
 * `push`, and `branch` when it lists or deletes. A forced or remote delete
 * among them is a finding of its own, so the command is asked about anyway.
 */
const REF_SETTLED_GIT_SUBS = new Set(
  [...NO_REVIEW_HOOK_SUBS, 'worktree', 'push', 'branch'].filter(
    (sub) => sub !== 'fetch' && sub !== 'clone' && sub !== 'tag'
  )
);
/** `git branch` long options that move, copy or re-point a branch. */
const BRANCH_MOVE_OPTIONS = new Set([
  ...['--force', '--move', '--copy', '--set-upstream-to', '--unset-upstream'],
  ...['--edit-description', '--track', '--no-track'],
]);

/**
 * Does this git call leave the refs as the host read them? Its subcommand is
 * of REF_SETTLED_GIT_SUBS and every word is known; `branch` only lists or
 * deletes (`-f`, `-m`, `-c`, `-u` and their long forms move a branch, also
 * inside a cluster such as `-fq`); `worktree add -B` and `push --prune` are
 * out, the first moves a branch and the second deletes remote-tracking refs.
 */
function refSettledCall(sub: string, args: (string | null)[]): boolean {
  if (!REF_SETTLED_GIT_SUBS.has(sub)) return false;
  if (args.some((a) => a === null)) return false;
  const words = args as string[];
  const short = (a: string): string => (a.startsWith('-') && !a.startsWith('--') ? a.slice(1) : '');
  if (sub === 'worktree') return !words.some((a) => short(a).includes('B'));
  if (sub === 'push')
    return !words.some((a) => abbreviates(a, '--prune') || abbreviates(a, '--mirror'));
  if (sub !== 'branch') return true;
  const deletes = words.some((a) => abbreviates(a, '--delete') || /[dD]/.test(short(a)));
  return !words.some((a) => {
    if (a.startsWith('--')) {
      const name = a.includes('=') ? a.slice(0, a.indexOf('=')) : a;
      // `--force` beside a delete forces the delete; alone it moves the branch.
      // A shortened name counts as every option it may stand for.
      return [...BRANCH_MOVE_OPTIONS].some(
        (o) => abbreviates(name, o) && !(deletes && o === '--force')
      );
    }
    const letters = short(a);
    return /[mMcCut]/.test(letters) || (letters.includes('f') && !deletes);
  });
}

/**
 * Git subcommands that leave a command `settled`: the read-only ones, the
 * bookkeeping of worktrees and branches, and the everyday ones that bring
 * commits in or record what is already in a tree. Not `stash` (a pop moves
 * the only copy of a change into a tree), and not a name this list does not
 * know.
 */
const SETTLED_GIT_SUBS = new Set([
  ...NO_REVIEW_HOOK_SUBS,
  ...['worktree', 'branch', 'merge', 'pull', 'push', 'checkout', 'switch', 'add', 'commit'],
]);

/** Variables on a git call that do not change which trees it touches. */
const SETTLED_GIT_ENV = new Set(['GIT_SSH_COMMAND', 'GIT_TERMINAL_PROMPT']);

/**
 * Hooks pointed at nothing. Only this value is left alone on a subcommand of
 * NO_REVIEW_HOOK_SUBS: a directory elsewhere (`/tmp/h`) still holds hooks git
 * runs there (`reference-transaction` on a fetch or a tag, `post-checkout` on
 * a clone), so it is not "hooks off" and keeps the finding.
 */
function hooksPointedAtNothing(value: string | null | undefined): boolean {
  return typeof value === 'string' && value.trim() === '/dev/null';
}

function hooksBypass(inv: GitInvocation): boolean {
  const sub = inv.sub?.toLowerCase();
  // The exact spelling: git's built-ins are lower-case, and `git SHOW` runs
  // an alias if the user's config has one by that name.
  const hookFree = typeof inv.sub === 'string' && NO_REVIEW_HOOK_SUBS.has(inv.sub);
  const pathBypasses = (value: string | null | undefined): boolean =>
    hooksPathBypasses(value) && !(hookFree && hooksPointedAtNothing(value));
  if (inv.config.has('core.hookspath') && pathBypasses(inv.config.get('core.hookspath')))
    return true;
  for (const [name, value] of inv.env) {
    // Its quoting is not parsed here: any mention of the key is a bypass.
    if (name === 'GIT_CONFIG_PARAMETERS' && value !== null && /core\.hookspath/i.test(value))
      return true;
    const key = /^GIT_CONFIG_KEY_(\d+)$/.exec(name);
    if (
      key &&
      value !== null &&
      value.toLowerCase() === 'core.hookspath' &&
      pathBypasses(inv.env.get(`GIT_CONFIG_VALUE_${key[1]}`))
    )
      return true;
  }
  // A hook manager's kill switch only switches hooks off: nothing to skip on
  // a subcommand that runs none.
  if (hookFree) return false;
  for (const name of HOOK_KILL_SWITCHES) {
    if (killSwitchSet(name, appliedValue(inv.env, name))) return true;
  }
  if (sub === 'commit') {
    const o = parseOptions(inv.args, 'mFCcut', COMMIT_LONG_VALUE, COMMIT_FLAGS);
    return o.flags.has('-n') || o.flags.has('--no-verify');
  }
  // node9Firewall#385: a commit object written with the plumbing runs no
  // pre-commit or commit-msg hook at all.
  if (sub === 'commit-tree') return true;
  if (sub !== undefined && NO_VERIFY_SUBS.has(sub)) {
    return inv.args.some((a) => a !== null && abbreviates(a, '--no-verify') && a.length > 5);
  }
  if (sub === 'config') return configWritesHooksPath(inv.args);
  return false;
}

const COMMIT_FLAGS = ['--no-verify', '--dry-run', '--all'];
const COMMIT_LONG_VALUE = new Set([
  '--message',
  '--file',
  '--author',
  '--date',
  '--reuse-message',
  '--reedit-message',
  '--fixup',
  '--squash',
  '--template',
  '--cleanup',
  '--trailer',
  '--pathspec-from-file',
  '--gpg-sign',
]);

/**
 * What a `git config` call does to `core.hooksPath`: unsets it, sets it to a
 * value (null for one read at run time), writes it with no value the command
 * shows, or null when it does not write the key (`--get`, `--list`, a bare
 * read, another key).
 */
type HooksPathWrite =
  { kind: 'unset' } | { kind: 'set'; value: string | null } | { kind: 'bare'; write: boolean };

/** `git config [scope] core.hooksPath V`, `set`, `--add`, `--unset`. */
function hooksPathConfigWrite(args: (string | null)[]): HooksPathWrite | null {
  let i = 0;
  const subcommand = args[0] === 'set' || args[0] === 'unset';
  if (subcommand) i = 1;
  let write = subcommand;
  while (i < args.length) {
    const w = args[i];
    if (w === null) return null;
    if (CONFIG_VALUE_FLAGS.has(w)) {
      i += 2;
      continue;
    }
    if (w === '--unset' || w === '--unset-all' || w === '--add' || w === '--replace-all') {
      write = true;
      i++;
      continue;
    }
    if (CONFIG_SCOPE_FLAGS.has(w) || w.startsWith('--file=') || w.startsWith('--type=')) {
      i++;
      continue;
    }
    // `git config set|unset [options] <key>`: the subcommand says it writes,
    // so an option before the key is not a read (`--all`, `--append`,
    // `--fixed-value`); `--value` and `--comment` take the next word.
    if (subcommand && w.startsWith('-')) {
      i += w === '--value' || w === '--comment' ? 2 : 1;
      continue;
    }
    if (w.startsWith('-')) return null; // --get, --list, --show-origin: a read
    break;
  }
  const key = args[i];
  if (key === null || key === undefined || key.toLowerCase() !== 'core.hookspath') return null;
  // git reads its options wherever they stand: `core.hooksPath --unset`
  // unsets the key, and another option after it (`--get`, `--show-origin`)
  // is not a value.
  const unset = args.some((w) => w === '--unset' || w === '--unset-all') || args[0] === 'unset';
  if (unset) return { kind: 'unset' };
  if (i + 1 < args.length) {
    const value = args[i + 1];
    if (value !== null && value.startsWith('-')) return null;
    return { kind: 'set', value };
  }
  return { kind: 'bare', write };
}

/** A `git config` call that takes the hooks away: a write. */
function configWritesHooksPath(args: (string | null)[]): boolean {
  const w = hooksPathConfigWrite(args);
  if (w === null) return false;
  // `--unset` turns a project's hook manager (husky) off: a bypass.
  if (w.kind === 'unset') return true;
  // A bare `git config core.hooksPath` reads; with a value it writes, and the
  // value decides (a hooks directory inside the tree is not a bypass).
  if (w.kind === 'set') return hooksPathBypasses(w.value);
  return w.write;
}

/** The folders projects keep their hooks in, as `core.hooksPath` names them. */
const KNOWN_HOOK_DIRS = new Set(['.githooks', '.husky', '.husky/_', '.git/hooks']);

// `git config core.hooksPath <folder>` kept in the repository's config: every
// file in that folder becomes a hook git runs later, and the setting itself
// lives in `.git/config`, which no diff shows. Pointing at the folder a
// project keeps its hooks in (`.githooks`, `.husky`) is how those are switched
// on and stays quiet; any other folder inside the tree is asked about. A value
// outside the tree is the bypass finding's.
const HOOKS_PATH_SET: GitFinding = {
  checkId: 'files.git-hooks',
  ruleName: 'review-git-hooks-path',
  reason: 'Git hooks pointed at a folder of the project',
  description:
    "The AI points core.hooksPath at a folder inside the project: every file there becomes a git hook, a script git runs later with your own rights. The setting is kept in git's own config, which no diff shows.",
  shown: '',
};

// The same key in the user's or the machine's config: a relative value is
// read from the top of every repository, also one cloned later, so each of
// them runs the hooks it ships in that folder. The name a project keeps its
// hooks under is no reason to stay quiet here.
const HOOKS_PATH_SET_EVERYWHERE: GitFinding = {
  ...HOOKS_PATH_SET,
  reason: 'Git hooks of every repository pointed at a folder inside it',
  description:
    'The AI sets core.hooksPath for every repository on this machine: each one, also a repository cloned later, then runs the files it ships in that folder as git hooks, with your own rights.',
};

function hooksPathPlanted(inv: GitInvocation): GitFinding | null {
  if (inv.sub?.toLowerCase() !== 'config') return null;
  const w = hooksPathConfigWrite(inv.args);
  if (w === null || w.kind !== 'set' || w.value === null) return null;
  if (hooksPathBypasses(w.value)) return null;
  const lp = lexicalPath(w.value.trim());
  if (lp === null) return null;
  if (inv.args.some((a) => a === '--global' || a === '--system')) return HOOKS_PATH_SET_EVERYWHERE;
  return KNOWN_HOOK_DIRS.has(lp.parts.join('/').toLowerCase()) ? null : HOOKS_PATH_SET;
}

/** The hook directory `word` is under, and what follows it, `/`-joined
 *  (empty for the directory itself); null when `word` is not under one. Read
 *  segment by segment: names are compared without case, as macOS and Windows
 *  resolve them (`.GIT/hooks` is `.git/hooks` there), a bare repository's
 *  `<name>.git/hooks` counts like `.git/hooks`, a submodule's hooks are in
 *  `.git/modules/<name>/hooks` (the name may hold slashes), and an empty or
 *  `.` segment (`.git//hooks`, `.git/./hooks`) is skipped as the OS skips it. */
function hookDirAt(word: string): { dir: 'git' | 'husky' | 'githooks'; rest: string } | null {
  const parts = word.split(/[\\/]/).filter((p) => p !== '' && p !== '.');
  for (let i = 0; i < parts.length; i++) {
    const name = parts[i].toLowerCase();
    if (name === '.husky' || name === '.githooks')
      return { dir: name === '.husky' ? 'husky' : 'githooks', rest: parts.slice(i + 1).join('/') };
    if (!name.endsWith('.git')) continue;
    const next = parts[i + 1]?.toLowerCase();
    if (next === 'hooks') return { dir: 'git', rest: parts.slice(i + 2).join('/') };
    if (next !== 'modules') continue;
    for (let j = i + 3; j < parts.length; j++)
      if (parts[j].toLowerCase() === 'hooks')
        return { dir: 'git', rest: parts.slice(j + 1).join('/') };
  }
  return null;
}

/** What follows the hook directory in `word`, or null when it is under none. */
function afterHookDir(word: string): string | null {
  return hookDirAt(word)?.rest ?? null;
}

/** A path under a hook directory, read off the word as written: git's own
 *  `.git/hooks` (a bare repository's `<name>.git/hooks`), husky's `.husky`,
 *  and the `.githooks` directory projects point `core.hooksPath` at
 *  (node9Firewall#385). */
export function isHookPath(word: string): boolean {
  return afterHookDir(word) !== null;
}

/**
 * Whether a change under a hook directory can be seen in review. `hidden`:
 * git's own `hooks` folder (of a repository, a bare one, a submodule) and
 * husky's generated `.husky/_`, which git ignores; no diff shows a file
 * there. `project`: `.husky` and `.githooks`, files of the working tree like
 * any other. Null when `word` is under no hook directory.
 */
export type HookDirKind = 'hidden' | 'project';
export function hookDirKind(word: string): HookDirKind | null {
  const at = hookDirAt(word);
  if (at === null) return null;
  if (at.dir === 'git') return 'hidden';
  if (at.dir === 'husky' && at.rest.split('/')[0] === '_') return 'hidden';
  // A repository kept below a folder by one of these names still has its own
  // `.git/hooks`: the hidden folder further down the path decides.
  return hookDirKind(at.rest) === 'hidden' ? 'hidden' : 'project';
}

/** The file of a live hook: a hook directory itself (`rm -rf .husky`), or a
 *  bare hook name inside one (`pre-commit`, `.husky/_/pre-push`). A copy
 *  beside it (`pre-commit.bak`, `.sample`, `.new`) is not a hook git runs. */
export function isLiveHookFile(word: string): boolean {
  const rest = afterHookDir(word);
  if (rest === null) return false;
  if (rest === '' || rest === '_') return true; // the directory itself
  const leaf = rest.startsWith('_/') ? rest.slice(2) : rest;
  return /^[a-z-]+$/i.test(leaf);
}

/** A hook body that checks nothing: empty, or only a shebang, blank lines,
 *  comments, `set` lines, `exit 0`, `true` or `:`. */
export function hookBodyIsEmpty(text: string): boolean {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#'));
  return lines.every((l) => /^(exit(\s+0)?|true|:|set\s+-[a-zA-Z]+|set\s+-o\s+\w+)$/.test(l));
}

/** chmod's options; anything else in the first slot is the mode. */
const CHMOD_OPTION_RE = /^-[RvcfHLP]+$/;

/** A mode that takes execute away: `-x`, `a-x`, `ugo-x`, `644`, `600`. */
function modeRemovesExecute(mode: string): boolean {
  if (/^[0-7]{3,4}$/.test(mode)) {
    const bits = mode.slice(-3);
    return [...bits].every((d) => (Number(d) & 1) === 0);
  }
  return mode.split(',').some((part) => /^[ugoa]*-[rwst]*x/.test(part));
}

/** Whether a redirect is an append (`>>`), read off the parser's operator. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function redirOpIsAppend(redir: any): boolean {
  return redir?.Op === appendOp();
}
let _appendOp: number | null = null;
function appendOp(): number {
  if (_appendOp !== null) return _appendOp;
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const f: any = parseShared('echo x >> y');
    _appendOp = typeof f === 'symbol' ? -1 : (f.Stmts[0].Redirs[0].Op as number);
  } catch {
    _appendOp = -1;
  }
  return _appendOp;
}

/** The hooks-bypass finding for a command that disarms a hook file. */
function hooksBypassed(shown: string): GitFinding {
  return { ...HOOKS_BYPASS, shown, reason: `${HOOKS_BYPASS.reason}: ${shown}` };
}

function chmodDisarmsHook(args: (string | null)[], shown: string): GitFinding | null {
  let i = 0;
  while (i < args.length) {
    const w = args[i];
    if (w === null) return null;
    if (w === '--') {
      i++;
      break;
    }
    if (w.startsWith('--') || CHMOD_OPTION_RE.test(w)) {
      i++;
      continue;
    }
    break;
  }
  const mode = args[i];
  if (mode === null || mode === undefined || !modeRemovesExecute(mode)) return null;
  const hit = args.slice(i + 1).some((w) => w !== null && isHookPath(w));
  return hit ? { ...HOOKS_BYPASS, shown, reason: `${HOOKS_BYPASS.reason}: ${shown}` } : null;
}

// ── Part 3: stage everything at once (opt-in) ────────────────────────────────
//
// A preference, not harm: `git add -A`, `git add .`, `git commit -a` stage
// every change instead of the files the agent names, so a stray .env or a
// generated artifact goes into the commit unnoticed. Off at every level; the
// user switches it on.

const STAGE_ALL: GitFinding = {
  checkId: 'commands.git-stage-all',
  ruleName: 'review-git-stage-all',
  reason: 'Every change staged at once — the files are not named',
  description:
    'The AI stages every change in the working tree (git add -A, git add ., git commit -a) instead of naming the files, so anything lying around goes into the commit. You asked to be told when this happens.',
  shown: '',
};

const ADD_LONG_VALUE = new Set(['--chmod', '--pathspec-from-file']);
/** A pathspec that selects the whole tree. */
function wholeTree(operand: string): boolean {
  if (/^:\(top\)\.?$/.test(operand) || operand === ':/' || operand === '*') return true;
  if (operand.startsWith(':')) return false;
  // `.`, `./`, `src/..`: lexically the current directory.
  const lp = lexicalPath(operand);
  return lp !== null && lp.parts.length === 0;
}

/**
 * The directory `-C` moved into, relative to where the command runs, when
 * every `-C` is a literal relative path that does not climb (`sub`,
 * `packages/a`). Otherwise null: an absolute, climbing (`../app`, often the
 * root of another repository) or dynamic `-C` keeps the plain reading.
 */
function chdirPrefix(inv: GitInvocation): string | null {
  const dirs = inv.chdir ?? [];
  if (dirs.length === 0) return null;
  const parts: string[] = [];
  for (const d of dirs) {
    if (d === null || d === '') return null;
    const lp = lexicalPath(d);
    if (lp === null || lp.climbed) return null;
    parts.push(...lp.parts);
  }
  return parts.length === 0 ? null : parts.join('/');
}

/**
 * Does the call stage the whole tree? `{}` when it does wherever it runs;
 * `{ ifWorkTreeTop: dir }` when a pathspec selects the whole of a `-C`
 * directory, which is the whole tree only if that directory is the top of
 * one (`git -C sub add .` stages `sub`; `git -C myapp add .` from the folder
 * above the repository stages all of it); null when it does not.
 */
function stagesEverything(inv: GitInvocation): { ifWorkTreeTop?: string } | null {
  const sub = inv.sub?.toLowerCase();
  const prefix = chdirPrefix(inv);
  const judge = (operands: string[]): { ifWorkTreeTop?: string } | null => {
    // node9Firewall#385: a pathspec made only of excludes (`:!cache`) names
    // nothing to add and stages everything else, as a bare `.` would.
    if (operands.length > 0 && operands.every(isExcludePathspec)) return {};
    let conditional = false;
    for (const operand of operands) {
      if (!wholeTree(operand)) continue;
      // Pathspec magic (`:/`, `:(top)`) and an absolute path name the top
      // whatever the directory.
      if (prefix === null || operand.startsWith(':') || operand.startsWith('/')) return {};
      if (wholeTree(`${prefix}/${operand === '*' ? '.' : operand}`)) return {};
      conditional = true;
    }
    return conditional && prefix !== null ? { ifWorkTreeTop: prefix } : null;
  };
  if (sub === 'add') {
    const o = parseOptions(inv.args, '', ADD_LONG_VALUE, [
      '--dry-run',
      '--interactive',
      '--patch',
      '--edit',
      '--all',
      '--no-ignore-removal',
      '--update',
    ]);
    if (
      o.flags.has('-n') ||
      o.flags.has('--dry-run') ||
      o.flags.has('-i') ||
      o.flags.has('--interactive') ||
      o.flags.has('-p') ||
      o.flags.has('--patch') ||
      o.flags.has('-e') ||
      o.flags.has('--edit')
    )
      return null;
    const all =
      o.flags.has('-A') ||
      o.flags.has('--all') ||
      o.flags.has('--no-ignore-removal') ||
      o.flags.has('-u') ||
      o.flags.has('--update');
    if (all && o.operands.length === 0) return {};
    return judge(o.operands);
  }
  if (sub === 'commit') {
    const o = parseOptions(inv.args, 'mFCcut', COMMIT_LONG_VALUE, COMMIT_FLAGS);
    if (o.flags.has('--dry-run')) return null;
    if (o.flags.has('-a') || o.flags.has('--all')) return {};
    return judge(o.operands);
  }
  return null;
}

// ── Content reads (node9Firewall#583) ────────────────────────────────────────
//
// `git show HEAD:.env`, `git log -p -- .env`, `git diff --no-index .env x`:
// git prints a file's content from history, the index or the work tree, and
// the credential jail never saw a path because no reader word named one. This
// is a NORMALISATION before the jail's matcher, the same as jail stage 2: it
// turns each git call into the paths whose content it prints and the jail
// judges those paths exactly as it judges `cat PATH`. So `.env.example` and
// the other exempt names stay readable for free.
//
// Over-reading an operand is cheap: a revision (`HEAD~3`) or an option value
// handed to the matcher names no jailed file and changes nothing. What must
// not happen is reading a call that prints no content (`git log -- .env`,
// `git diff --stat -- .env`, `git cat-file -t HEAD:.env`): those stay ALLOW.
//
// Not covered on purpose (the issue's list): `git archive` (writes an archive,
// the copy tier's), `git checkout REV -- .env` / `git restore` (write, not
// print), `git stash show -p` without a pathspec and a pathspec-less `git grep`
// (recursive reads, like `grep -r`), object names read from standard input
// (`git cat-file --batch`).

interface GitArgs {
  /** Every option in the order given, `--x=v` kept as `--x`; short letters split. */
  flags: string[];
  /** Every value option's value in order, `[name, value]`; value null when dynamic. */
  values: Array<[string, string | null]>;
  /** Operands before `--`; null marks a dynamic word. */
  operands: (string | null)[];
  /** Words after `--`; null marks a dynamic word. */
  pathspecs: (string | null)[];
}

/** A subcommand's words read the way git's option parser reads them, keeping
 *  every value and the `--` boundary (parseOptions keeps one value per option
 *  and does not say which operands came after `--`). */
function readGitArgs(
  args: (string | null)[],
  shortValue: string,
  longValue: ReadonlySet<string>,
  /** Letters whose value is optional and only ever attached (`-U3`, grep's
   *  `-Ovim`): the rest of the bundle is the value, never the next word. */
  shortOptional = ''
): GitArgs {
  const out: GitArgs = { flags: [], values: [], operands: [], pathspecs: [] };
  let i = 0;
  while (i < args.length) {
    const w = args[i++];
    if (w === null || !w.startsWith('-') || w === '-') {
      out.operands.push(w);
      continue;
    }
    if (w === '--') {
      out.pathspecs.push(...args.slice(i));
      break;
    }
    if (w.startsWith('--')) {
      const eq = w.indexOf('=');
      const name = eq > 0 ? w.slice(0, eq) : w;
      out.flags.push(name);
      if (eq > 0) out.values.push([name, w.slice(eq + 1)]);
      else if (longValue.has(name)) {
        out.values.push([name, i < args.length ? args[i] : null]);
        i++;
      }
      continue;
    }
    for (let k = 1; k < w.length; k++) {
      const letter = `-${w[k]}`;
      out.flags.push(letter);
      if (shortOptional.includes(w[k])) {
        if (k + 1 < w.length) out.values.push([letter, w.slice(k + 1)]);
        break;
      }
      if (shortValue.includes(w[k])) {
        if (k + 1 >= w.length) {
          out.values.push([letter, i < args.length ? args[i] : null]);
          i++;
        } else out.values.push([letter, w.slice(k + 1)]);
        break;
      }
    }
  }
  return out;
}

/** The revision and diff options of log / show / diff that take the next word
 *  as their value. Missing one only hands its value to the matcher as an
 *  operand, which names no jailed file in practice. */
const LOG_LONG_VALUE = new Set([
  '--author',
  '--committer',
  '--grep',
  '--since',
  '--after',
  '--until',
  '--before',
  '--max-count',
  '--skip',
  '--min-age',
  '--max-age',
  '--exclude',
  '--output',
  '--src-prefix',
  '--dst-prefix',
  '--line-prefix',
  '--diff-filter',
  '--ignore-matching-lines',
  '--find-object',
  '--rotate-to',
  '--skip-to',
  '--anchored',
  '--word-diff-regex',
  '--encoding',
  '--date',
]);
/** `-n 5`, `-S str`, `-G re`, `-L 1,5:f`, `-O file`, `-I re`. */
const LOG_SHORT_VALUE = 'nSGLOI';
/** `-U3`, `-M50%`, `-C`, `-B`, `-l100`: an optional value, attached only. */
const LOG_SHORT_OPTIONAL = 'UMCBl';

/** Output formats that replace the patch git show / diff print by default. */
const SUMMARY_FORMATS = new Set([
  '--stat',
  '--numstat',
  '--shortstat',
  '--dirstat',
  '--summary',
  '--compact-summary',
  '--name-only',
  '--name-status',
  '--raw',
  '--check',
]);

/** An option that makes log / show / diff print file content. */
function isPatchFlag(f: string): boolean {
  if (f === '-p' || f === '-u' || f === '-U' || f === '-L' || f === '-c') return true;
  // git's option parser takes an unambiguous prefix: `--pat` is `--patch`.
  if (f.length >= 5 && '--patch'.startsWith(f)) return true;
  return (
    f.startsWith('--patch') ||
    f === '--unified' ||
    f === '--cc' ||
    f === '--dd' ||
    f === '--remerge-diff' ||
    f === '--word-diff' ||
    f === '--color-words'
  );
}

/** An option that silences the diff output: `-s`, `--no-patch`, `--quiet`. */
const isNoPatchFlag = (f: string): boolean => f === '-s' || f === '--no-patch' || f === '--quiet';

/**
 * Whether a log / show / diff call prints a patch. `byDefault` is true for
 * show and diff. Options are read in order, as git reads them: `-s -p` prints
 * a patch, `-p -s` does not; a summary format (`--stat`) only replaces the
 * default patch, never an explicit `-p`.
 */
function printsPatch(flags: string[], byDefault: boolean): boolean {
  let explicit: boolean | null = null;
  let summary = false;
  for (const f of flags) {
    if (isPatchFlag(f)) explicit = true;
    else if (isNoPatchFlag(f)) explicit = false;
    else if (SUMMARY_FORMATS.has(f)) summary = true;
  }
  if (explicit !== null) return explicit;
  return byDefault && !summary;
}

/**
 * The path a `REV:PATH` object name reads, or null when the word is not one.
 * `HEAD:.env`, `:0:.env` (an index stage), `:.env` (the index), `:./.env`
 * (relative to the current directory). `:/text` searches commit messages and
 * names no path. A colon inside `^{...}` or `@{...}` belongs to the revision.
 */
function revisionPath(word: string): string | null {
  let depth = 0;
  for (let i = 0; i < word.length; i++) {
    const c = word[i];
    if (c === '{') depth++;
    else if (c === '}') depth = Math.max(0, depth - 1);
    else if (c === ':' && depth === 0) {
      if (i === 0) {
        if (word[1] === '/') return null;
        const staged = /^:[0-3]:(.*)$/s.exec(word);
        return staged ? staged[1] : word.slice(1);
      }
      return word.slice(i + 1);
    }
  }
  return null;
}

/**
 * The path a pathspec names, or null for one that only takes away (`:!x`,
 * `:(exclude)x`). Magic is stripped: `:(top).env`, `:/.env`, `:(icase).ENV`.
 */
function pathspecPath(word: string): string | null {
  if (!word.startsWith(':')) return word;
  if (isExcludePathspec(word)) return null;
  const long = /^:\(([^)]*)\)(.*)$/s.exec(word);
  if (long) return long[2];
  // Short magic: `:` then magic letters, an optional closing `:`.
  const short = /^:([/!^]*):?(.*)$/s.exec(word);
  return short ? short[2] : word.slice(1);
}

/** The words of a call whose content it prints, before the directory is applied. */
function contentWords(sub: string, args: (string | null)[]): string[] {
  const out: string[] = [];
  const objects = (words: (string | null)[]): void => {
    for (const w of words) {
      if (w === null) continue;
      const p = revisionPath(w);
      if (p !== null) out.push(p);
    }
  };
  const paths = (words: (string | null)[]): void => {
    for (const w of words) {
      if (w === null) continue;
      const p = pathspecPath(w);
      if (p !== null) out.push(p);
    }
  };
  switch (sub) {
    case 'show':
    case 'log':
    case 'whatchanged':
    // The plumbing diffs print a patch only when asked (`-p`), as log does.
    case 'diff-tree':
    case 'diff-index':
    case 'diff-files': {
      const a = readGitArgs(args, LOG_SHORT_VALUE, LOG_LONG_VALUE, LOG_SHORT_OPTIONAL);
      // `git show HEAD:.env` prints the blob whatever the diff options say.
      if (sub === 'show') objects(a.operands);
      // `-L 1,5:.env` / `-L :func:.env` prints those lines of the file.
      for (const [name, value] of a.values) {
        if (name !== '-L' || value === null) continue;
        const colon = value.lastIndexOf(':');
        if (colon >= 0) out.push(value.slice(colon + 1));
      }
      if (!printsPatch(a.flags, sub === 'show')) break;
      // A bare operand is a revision or, when no revision has that name, a
      // path: `git log -p .env`. The matcher tells the two apart.
      paths(a.operands.filter((w) => w === null || revisionPath(w) === null));
      paths(a.pathspecs);
      break;
    }
    case 'diff': {
      const a = readGitArgs(args, LOG_SHORT_VALUE, LOG_LONG_VALUE, LOG_SHORT_OPTIONAL);
      if (!printsPatch(a.flags, true)) break;
      // `--no-index` compares two files on disk; without it a bare operand is
      // a revision or a pathspec, and `REV:PATH` names a blob.
      objects(a.operands);
      paths(a.operands.filter((w) => w === null || revisionPath(w) === null));
      paths(a.pathspecs);
      break;
    }
    case 'cat-file': {
      // `--textconv` and `--filters` are flags; only `--path` takes a value.
      const a = readGitArgs(args, '', new Set(['--path']));
      const typed = ['blob', 'tree', 'commit', 'tag'].includes(a.operands[0] ?? '');
      const prints =
        typed ||
        a.flags.includes('-p') ||
        a.flags.includes('--textconv') ||
        a.flags.includes('--filters');
      if (!prints) break;
      objects(a.operands);
      // `--path=.env` names the path a bare blob id is filtered as.
      for (const [name, value] of a.values) if (name === '--path' && value) out.push(value);
      break;
    }
    case 'blame':
    case 'annotate': {
      const a = readGitArgs(
        args,
        'LS',
        new Set(['--contents', '--ignore-rev', '--ignore-revs-file', '--date'])
      );
      paths(a.operands);
      paths(a.pathspecs);
      // `--contents FILE` prints FILE's lines as the newest version.
      for (const [name, value] of a.values) if (name === '--contents' && value) out.push(value);
      break;
    }
    case 'grep': {
      const a = readGitArgs(
        args,
        'efABCm',
        new Set([
          '--max-depth',
          '--threads',
          '--context',
          '--after-context',
          '--before-context',
          '--max-count',
        ]),
        'O'
      );
      const quiet = a.flags.some((f) =>
        [
          '-l',
          '--files-with-matches',
          '--name-only',
          '-L',
          '--files-without-match',
          '-c',
          '--count',
          '-q',
          '--quiet',
        ].includes(f)
      );
      if (quiet) break;
      // Without `-e` / `-f` the first operand is the pattern.
      const patternGiven = a.flags.some((f) => f === '-e' || f === '-f');
      const rest = patternGiven ? a.operands : a.operands.slice(1);
      objects(rest);
      paths(rest.filter((w) => w === null || revisionPath(w) === null));
      paths(a.pathspecs);
      break;
    }
  }
  return out;
}

/**
 * The paths whose content a command's git calls print (node9Firewall#583).
 * Each path is given as written and, when the call runs in another directory
 * (`git -C be ...`, `cd be && git ...`), also under that directory: a
 * `REV:PATH` is relative to the repository's top, which is often but not
 * always the directory the call runs in, and the jail judges both readings.
 */
export function gitContentReads(command: string): string[] {
  if (!GIT_PRESCREEN_RE.test(command.replace(/[\\'"]/g, ''))) return [];
  const out = new Set<string>();
  for (const inv of gitInvocations(command)) {
    if (inv.sub === null) continue;
    const words = contentWords(inv.sub, inv.args);
    if (words.length === 0) continue;
    // A directory change that could not be followed (`within` null) leaves
    // the directory unknown, unless a later `-C` is rooted (`-C ~/.ssh`).
    const dirs = [...(inv.within ?? []), ...(inv.chdir ?? [])];
    let prefix: string | null = null;
    let known = inv.within !== null;
    for (const d of dirs) {
      if (d === null) {
        prefix = null;
        known = false;
        continue;
      }
      const clean = trimTrailingSlashes(d);
      if (clean === '' || clean === '.') continue;
      const rooted = clean.startsWith('/') || clean.startsWith('~');
      if (rooted) known = true;
      prefix = prefix === null || rooted ? clean : `${prefix}/${clean}`;
    }
    if (!known) prefix = null;
    for (const w of words) {
      if (w === '') continue;
      out.add(w);
      if (prefix !== null && !w.startsWith('/') && !w.startsWith('~'))
        out.add(`${prefix}/${w.replace(/^\.\//, '')}`);
    }
  }
  return [...out];
}
