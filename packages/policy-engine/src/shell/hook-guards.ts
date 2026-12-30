// What stands between a hook command and the package runner it names.
//
// A committed hook that calls `npx <package>` fetches and runs a package for everyone who opens
// the repository. Two shapes read the same to a pattern and are not that:
//
//   if command -v jest >/dev/null 2>&1; then npx jest "$F"; fi
//       the runner starts only after the tool was found on the machine
//   F=$(echo $STDIN_JSON | jq -r '.tool_input.file_path'); if [[ "$F" =~ \.ts$ ]]; then npx tsc; fi
//       the condition reads a variable the agent never sets, so it is never true
//
// This module reads the command as a shell program and says, for every package-runner call,
// whether such a guard stands in front of it. It answers only what it can show: a call it does
// not recognise, a condition it cannot evaluate or a text that does not parse is "no guard".
// Pure: no I/O.

import { PARSE_FAIL, parseSharedWhole } from './index';
import { lazy } from './mvdan';
import type { PlainNode } from './plain-tree';
import { childrenOf } from './plain-tree';

export type RunnerGuard = 'installed' | 'unset-input';

export interface RunnerCall {
  /** The package the runner is asked for, without a version; null when a flag comes first. */
  name: string | null;
  /** What stands in front of the call, or null when nothing provable does. */
  guard: RunnerGuard | null;
}

export interface RunnerCalls {
  calls: RunnerCall[];
  /** Runner words inside the quoted arguments of `echo` or `printf`: text, not a call. */
  textMentions: number;
}

/** Runners that take the package as their first argument, and those that need a sub-command. */
const DIRECT_RUNNERS = new Set(['npx', 'bunx', 'uvx']);
const SUB_RUNNERS: Record<string, string> = { pnpm: 'dlx', yarn: 'dlx', bun: 'x', pipx: 'run' };
const RUNNER_WORD_RE =
  /(^|[\s;&|(`/])(npx|bunx|uvx|pnpm\s+dlx|yarn\s+dlx|bun\s+x|pipx\s+run)(?=\s|$)/gi;

/** How many times a package runner appears as a word in `text`. */
export function runnerWordCount(text: string): number {
  return [...text.matchAll(RUNNER_WORD_RE)].length;
}

// Operator numbers, read off the parser by parsing a sample of each: a new parser version
// that renumbers them cannot make this module read `||` as `&&`.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const firstCmd = (src: string): any => {
  const tree = parseSharedWhole(src);
  return tree === PARSE_FAIL ? null : tree?.Stmts?.[0]?.Cmd;
};
const OPS = lazy(() => ({
  and: firstCmd('a && b')?.Op as number | undefined,
  or: firstCmd('a || b')?.Op as number | undefined,
  pipe: firstCmd('a | b')?.Op as number | undefined,
  testAnd: firstCmd('[[ a && b ]]')?.X?.Op as number | undefined,
  testOr: firstCmd('[[ a || b ]]')?.X?.Op as number | undefined,
  testMatch: firstCmd('[[ a =~ b ]]')?.X?.Op as number | undefined,
  testEq: new Set<number | undefined>([
    firstCmd('[[ a == b ]]')?.X?.Op,
    firstCmd('[[ a = b ]]')?.X?.Op,
  ]),
  // Unary tests that are false for an empty string: "is set", and every "this file ...".
  testFalseOnEmpty: new Set<number | undefined>(
    ['-n', '-e', '-f', '-d', '-r', '-s', '-x', '-L'].map((op) => firstCmd(`[[ ${op} a ]]`)?.X?.Op)
  ),
}));

/** The text of a word made of literals only (bare, or quoted with nothing to expand), else null. */
function literalOf(word: PlainNode | null | undefined): string | null {
  if (!word || word.kind !== 'Word' || !Array.isArray(word.Parts)) return null;
  let out = '';
  for (const p of word.Parts as PlainNode[]) {
    if (p.kind === 'Lit') out += String(p.Value);
    else if (p.kind === 'SglQuoted' && !p.Dollar) out += String(p.Value);
    else if (p.kind === 'DblQuoted' && !p.Dollar) {
      for (const q of (p.Parts ?? []) as PlainNode[]) {
        if (q.kind !== 'Lit') return null;
        out += String(q.Value);
      }
    } else return null;
  }
  return out;
}

/** A plain `$NAME` or `${NAME}`: no default, no slice, no replacement, no length. */
function plainParam(p: PlainNode): string | null {
  if (p.kind !== 'ParamExp' || p.Excl || p.Length || p.Width) return null;
  if (p.Index || p.Slice || p.Repl || p.Exp) return null;
  return typeof p.Param?.Value === 'string' ? p.Param.Value : null;
}

/** True when the word expands to the empty string given that every name in `empty` is empty:
 *  one or more plain parameters of those names and nothing else, quoted or not. */
function isEmptyWord(word: PlainNode | null | undefined, empty: ReadonlySet<string>): boolean {
  if (!word || word.kind !== 'Word' || !Array.isArray(word.Parts) || !word.Parts.length)
    return false;
  const params = (parts: PlainNode[]): boolean =>
    parts.length > 0 &&
    parts.every((p) => {
      if (p.kind === 'DblQuoted' && !p.Dollar) return params((p.Parts ?? []) as PlainNode[]);
      const name = plainParam(p);
      return name !== null && empty.has(name);
    });
  return params(word.Parts as PlainNode[]);
}

const JQ_PLAIN_FLAGS = new Set(['-r', '--raw-output', '-c', '--compact-output', '-j', '-M']);

/** True when the statements of a `$( )` print nothing given the empty names: `echo $X`,
 *  `printf '%s' "$X"`, alone or piped into a plain `jq <filter>` (jq prints nothing for an
 *  empty input unless it is told to make its own). Anything else is unknown. */
function printsNothing(stmts: PlainNode[], empty: ReadonlySet<string>): boolean {
  if (stmts.length !== 1) return false;
  const stmt = stmts[0];
  if (stmt.Negated || stmt.Background || (stmt.Redirs ?? []).length) return false;
  const emitsEmpty = (s: PlainNode | null | undefined): boolean => {
    const c = s?.Cmd as PlainNode | undefined;
    if (!s || s.Negated || (s.Redirs ?? []).length) return false;
    if (!c || c.kind !== 'CallExpr' || (c.Assigns ?? []).length) return false;
    const args = (c.Args ?? []) as PlainNode[];
    const head = literalOf(args[0]);
    if (head === 'echo') return args.length === 2 && isEmptyWord(args[1], empty);
    if (head === 'printf')
      return args.length === 3 && literalOf(args[1]) === '%s' && isEmptyWord(args[2], empty);
    return false;
  };
  const cmd = stmt.Cmd as PlainNode | undefined;
  if (!cmd) return false;
  if (cmd.kind === 'CallExpr') return emitsEmpty(stmt);
  // `echo $X | jq -r '<filter>'`: one pipe, plain flags, one literal filter.
  if (cmd.kind !== 'BinaryCmd' || cmd.Op !== OPS().pipe) return false;
  if (!emitsEmpty(cmd.X as PlainNode)) return false;
  const right = cmd.Y as PlainNode | undefined;
  const jq = right?.Cmd as PlainNode | undefined;
  if (!right || right.Negated || (right.Redirs ?? []).length) return false;
  if (!jq || jq.kind !== 'CallExpr' || (jq.Assigns ?? []).length) return false;
  const jqArgs = ((jq.Args ?? []) as PlainNode[]).map(literalOf);
  if (jqArgs[0] !== 'jq' || jqArgs.some((a) => a === null)) return false;
  const rest = jqArgs.slice(1) as string[];
  const filters = rest.filter((a) => !a.startsWith('-'));
  return filters.length === 1 && rest.every((a) => !a.startsWith('-') || JQ_PLAIN_FLAGS.has(a));
}

/** True when the assigned value is empty given the empty names: `$X`, `"$X"`, or a `$( )`
 *  that prints nothing, alone in the word (quoted or not). */
function assignsEmpty(value: PlainNode | null | undefined, empty: ReadonlySet<string>): boolean {
  if (isEmptyWord(value, empty)) return true;
  if (!value || value.kind !== 'Word' || !Array.isArray(value.Parts)) return false;
  let parts = value.Parts as PlainNode[];
  if (parts.length === 1 && parts[0].kind === 'DblQuoted' && !parts[0].Dollar)
    parts = (parts[0].Parts ?? []) as PlainNode[];
  if (parts.length !== 1 || parts[0].kind !== 'CmdSubst') return false;
  return printsNothing((parts[0].Stmts ?? []) as PlainNode[], empty);
}

/** A test pattern (`==`) or a regular expression (`=~`) that cannot match the empty string. */
function cannotMatchEmpty(word: PlainNode | null | undefined, regex: boolean): boolean {
  const text = literalOf(word);
  if (text === null || text.length === 0 || text.length > 200) return false;
  if (!regex) return text.replace(/\*/g, '').length > 0 && !/[[?(|]/.test(text.replace(/\*/g, ''));
  // Bash reads an ERE: an interval (`a{,3}`) or a bracket class (`[[:alpha:]]*`) can match the
  // empty string there while the same text does not here. Such a pattern is not judged.
  if (text.includes('{') || /\[[:=.]/.test(text)) return false;
  try {
    return !new RegExp(text).test('');
  } catch {
    return false;
  }
}

/** True when the `[[ ]]` expression is false given the empty names. */
function testIsFalse(x: PlainNode | null | undefined, empty: ReadonlySet<string>): boolean {
  if (!x) return false;
  const ops = OPS();
  if (x.kind === 'ParenTest') return testIsFalse(x.X as PlainNode, empty);
  if (x.kind === 'UnaryTest')
    return ops.testFalseOnEmpty.has(x.Op) && isEmptyWord(x.X as PlainNode, empty);
  if (x.kind !== 'BinaryTest') return false;
  if (x.Op === ops.testAnd) return testIsFalse(x.X, empty) || testIsFalse(x.Y, empty);
  if (x.Op === ops.testOr) return testIsFalse(x.X, empty) && testIsFalse(x.Y, empty);
  if (!isEmptyWord(x.X as PlainNode, empty)) return false;
  if (x.Op === ops.testMatch) return cannotMatchEmpty(x.Y as PlainNode, true);
  if (ops.testEq.has(x.Op)) return cannotMatchEmpty(x.Y as PlainNode, false);
  return false;
}

/** True when the statement fails (is false as a condition) given the empty names. */
function stmtIsFalse(stmt: PlainNode | null | undefined, empty: ReadonlySet<string>): boolean {
  const cmd = stmt?.Cmd as PlainNode | undefined;
  if (!stmt || !cmd || stmt.Negated || stmt.Background) return false;
  if (cmd.kind === 'TestClause') return testIsFalse(cmd.X as PlainNode, empty);
  if (cmd.kind === 'BinaryCmd') {
    if (cmd.Op === OPS().and) return stmtIsFalse(cmd.X, empty) || stmtIsFalse(cmd.Y, empty);
    if (cmd.Op === OPS().or) return stmtIsFalse(cmd.X, empty) && stmtIsFalse(cmd.Y, empty);
  }
  return false;
}

/** The tools the statement, when it succeeds, has found on the machine:
 *  `command -v X`, `which X`, `type [-p|-P] X`, `hash X`, also joined by `&&`. */
function foundTools(stmt: PlainNode | null | undefined): string[] {
  const cmd = stmt?.Cmd as PlainNode | undefined;
  if (!stmt || !cmd || stmt.Negated || stmt.Background) return [];
  if (cmd.kind === 'BinaryCmd')
    return cmd.Op === OPS().and ? [...foundTools(cmd.X), ...foundTools(cmd.Y)] : [];
  if (cmd.kind !== 'CallExpr' || (cmd.Assigns ?? []).length) return [];
  const a = ((cmd.Args ?? []) as PlainNode[]).map(literalOf);
  if (a.some((x) => x === null)) return [];
  const [head, ...rest] = a as string[];
  if (head === 'command' && rest.length === 2 && rest[0] === '-v') return [rest[1]];
  if ((head === 'which' || head === 'hash') && rest.length === 1) return [rest[0]];
  if (head === 'type' && rest.length === 1 && !rest[0].startsWith('-')) return [rest[0]];
  if (head === 'type' && rest.length === 2 && /^-[pP]$/.test(rest[0])) return [rest[1]];
  return [];
}

/** Names `command -v`, `type` and `hash` find on every machine, because the shell itself
 *  answers to them: finding one says nothing about an installed package of that name. */
const SHELL_OWN_NAMES = new Set(
  (
    'alias bg bind break builtin caller case cd command compgen complete continue coproc ' +
    'declare dirs disown do done echo elif else enable esac eval exec exit export false fc fg ' +
    'fi for function getopts hash help history if in jobs kill let local logout mapfile popd ' +
    'printf pushd pwd read readarray readonly return select set shift shopt source suspend ' +
    'test then time times trap true type typeset ulimit umask unalias unset until wait while'
  ).split(' ')
);

/** A condition of one statement; a list of several is not read. */
const onlyStmt = (list: unknown): PlainNode | null =>
  Array.isArray(list) && list.length === 1 ? (list[0] as PlainNode) : null;

/** How many times `re` matches in `text`. */
const countOf = (text: string, re: RegExp): number => [...text.matchAll(re)].length;

/** True when every place `name` appears in `text` is a plain read (`$NAME`, `${NAME}`), apart
 *  from `assignments` places where it is assigned with `NAME=`. A name that is also read into
 *  (`read NAME`), looped over, exported, defaulted or passed in front of a command is not one
 *  whose value this reader knows. */
function onlyReadApartFrom(name: string, text: string, assignments: number): boolean {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return false;
  const all = countOf(text, new RegExp(`(?<![A-Za-z0-9_])${name}(?![A-Za-z0-9_])`, 'g'));
  const plain = countOf(text, new RegExp(`[$]${name}(?![A-Za-z0-9_])`, 'g'));
  const braced = countOf(text, new RegExp(`[$][{]${name}[}]`, 'g'));
  const assigned = countOf(text, new RegExp(`(?<![A-Za-z0-9_${'$'}{])${name}=`, 'g'));
  return assigned === assignments && all === plain + braced + assignments;
}

interface Ctx {
  /** Tools a guard in front of this point has found. */
  found: ReadonlySet<string>;
  /** A condition in front of this point is false as written, so the point is never reached. */
  unreachable: boolean;
}

/**
 * Every package-runner call in a hook command, with the guard in front of it.
 *
 * `unsetVars` are variables the agent does not set for a hook, so they are empty when it runs.
 * Returns null when the text does not parse, or when it names a runner in a place this reader
 * does not account for (inside `bash -c '...'`, after `env` or `xargs`, in a here-document): the
 * caller then treats the command as it did before.
 */
export function packageRunnerCalls(
  command: string,
  unsetVars: readonly string[] = []
): RunnerCalls | null {
  const tree = parseSharedWhole(command);
  if (tree === PARSE_FAIL || !tree) return null;
  // A variable the command sets itself (`STDIN_JSON=$(cat)`) is not unset.
  const empty = new Set(unsetVars.filter((v) => onlyReadApartFrom(v, command, 0)));
  const calls: RunnerCall[] = [];
  let textMentions = 0;
  const open: Ctx = { found: new Set(), unreachable: false };

  const under = (ctx: Ctx, cond: PlainNode | null): Ctx => {
    if (!cond) return ctx;
    const tools = foundTools(cond);
    const falseNow = stmtIsFalse(cond, empty);
    if (!tools.length && !falseNow) return ctx;
    return {
      found: new Set([...ctx.found, ...tools]),
      unreachable: ctx.unreachable || falseNow,
    };
  };

  const readCall = (cmd: PlainNode, ctx: Ctx): void => {
    const args = (cmd.Args ?? []) as PlainNode[];
    const head = literalOf(args[0]);
    if (head === null) return;
    if (head === 'echo' || head === 'printf') {
      for (const a of args.slice(1)) textMentions += runnerWordCount(literalOf(a) ?? '');
      return;
    }
    let rest: PlainNode[];
    if (DIRECT_RUNNERS.has(head)) rest = args.slice(1);
    else if (SUB_RUNNERS[head] && literalOf(args[1]) === SUB_RUNNERS[head]) rest = args.slice(2);
    else return;
    const first = literalOf(rest[0]);
    const name = first && !first.startsWith('-') ? first.replace(/(?!^)@[^/]*$/, '') || null : null;
    // The runner uses an installed copy only when it satisfies what was asked for: a call
    // that names a version or a tag (`jest@latest`) may still download. And a name the
    // shell itself answers to is found whether or not a package is installed.
    const installed =
      name !== null && first === name && ctx.found.has(name) && !SHELL_OWN_NAMES.has(name);
    const guard: RunnerGuard | null = ctx.unreachable
      ? 'unset-input'
      : installed
        ? 'installed'
        : null;
    calls.push({ name, guard });
  };

  const visit = (node: PlainNode | null | undefined, ctx: Ctx, top = false): void => {
    if (!node || typeof node !== 'object') return;
    if (node.kind === 'File') {
      for (const s of (node.Stmts ?? []) as PlainNode[]) visit(s, ctx, true);
      return;
    }
    if (node.kind === 'Stmt') {
      const cmd = node.Cmd as PlainNode | undefined;
      if (!cmd) return;
      if (cmd.kind === 'CallExpr') {
        // `V=$(echo $UNSET | jq ...)` on its own makes V empty too.
        const assigns = (cmd.Assigns ?? []) as PlainNode[];
        if (!(cmd.Args ?? []).length)
          for (const a of assigns) {
            const name = a.Name?.Value;
            if (typeof name !== 'string') continue;
            // Only a statement of the command's own top level always runs, and only a name
            // assigned once and otherwise just read has the value that assignment gave it.
            const known =
              top &&
              !node.Negated &&
              !node.Background &&
              onlyReadApartFrom(name, command, 1) &&
              assignsEmpty(a.Value as PlainNode, empty);
            if (known) empty.add(name);
            else empty.delete(name);
          }
        readCall(cmd, ctx);
        for (const c of childrenOf(cmd)) visit(c, ctx);
        return;
      }
      if (cmd.kind === 'IfClause') {
        visitIf(cmd, ctx);
        return;
      }
      if (cmd.kind === 'BinaryCmd' && (cmd.Op === OPS().and || cmd.Op === OPS().or)) {
        visit(cmd.X as PlainNode, ctx);
        // `A && B`: B runs only after A succeeded. `A || B`: nothing is known in front of B.
        visit(cmd.Y as PlainNode, cmd.Op === OPS().and ? under(ctx, cmd.X as PlainNode) : ctx);
        return;
      }
      // A function body runs where it is called, not where it is written.
      visit(cmd, cmd.kind === 'FuncDecl' ? open : ctx);
      return;
    }
    for (const c of childrenOf(node)) visit(c, ctx);
  };

  const visitIf = (clause: PlainNode, ctx: Ctx): void => {
    for (const s of (clause.Cond ?? []) as PlainNode[]) visit(s, ctx);
    const inside = under(ctx, onlyStmt(clause.Cond));
    for (const s of (clause.Then ?? []) as PlainNode[]) visit(s, inside);
    // The else branch runs when the condition failed: no guard comes from it.
    const other = clause.Else as PlainNode | undefined;
    if (!other) return;
    if (other.kind === 'IfClause' && (other.Cond ?? []).length) visitIf(other, ctx);
    else for (const c of childrenOf(other)) visit(c, ctx);
  };

  visit(tree as PlainNode, open);
  // Every runner word in the text must be one this reader placed: a call it read, or text in
  // an echo. One it cannot place may be a call it did not see.
  if (runnerWordCount(command) !== calls.length + textMentions) return null;
  return { calls, textMentions };
}
