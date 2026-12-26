// The text a command gives a shell as its program through a file descriptor:
// `bash <<'EOF' ... EOF`, `bash <<< '...'`, `{ bash; } <<EOF`,
// `source /dev/stdin <<EOF`, `bash /dev/fd/3 3<<EOF`.
//
// Redirects apply in order and the last one on a descriptor wins, so which text
// is the script depends on all of them: `bash <<A <<B` runs B, `bash <<A < f`
// runs f, and `bash 3<<A` runs neither (A is data on descriptor 3). Each rule
// here was checked against bash. The file jail and the destination reader both
// read scripts through this file.

/* eslint-disable @typescript-eslint/no-explicit-any -- mvdan-sh nodes are untyped */
import {
  grewTooLong,
  isPlainParam,
  markNotRead,
  parseShared,
  programDescriptor,
  resolveWordLiteral,
  scriptPayload,
  unwrapCommandHead,
  type ShellPayload,
} from './index';
import { lazy } from './mvdan';
import { walk } from './plain-tree';

/** Operator numbers, read off the parser on first use (fw#425). */
const OPS = lazy(() => {
  const redir = (src: string): number => (parseShared(src) as any).Stmts[0].Redirs[0].Op;
  return {
    herestring: redir('x <<< y'),
    read: new Set([redir('x < y'), redir('x <> y')]),
    dup: new Set([redir('x <& 3'), redir('x >& 3')]),
    dupIn: redir('x <& 3'),
    pipes: new Set<number>(
      ['a | b', 'a |& b'].map((src) => (parseShared(src) as any).Stmts[0].Cmd.Op)
    ),
  };
});

/** What stands in a script for a part known only at run time. Inside single
 *  quotes it is plain text there, so a reader of names must not take it for one
 *  (holdsUnresolved). */
export const UNRESOLVED_PART = '$N9_UNRESOLVED';

/** True when a name read from a script holds a part that is not known. */
export function holdsUnresolved(name: string): boolean {
  return name.toUpperCase().includes(UNRESOLVED_PART);
}

/** Descriptor to the heredoc or herestring that fills it; null when something
 *  else does (a file, a pipe, a closed descriptor). */
type Descriptors = ReadonlyMap<string, any | null>;
/** In a Descriptors value: a copy of the stdin the statement was started with
 *  (`3<&0`, `3< /dev/stdin`). On descriptor 0 itself that is no change. */
const OWN_STDIN = Symbol('stdin');
const NONE: Descriptors = new Map();

/** The descriptor a path names: `/dev/stdin`, `/dev/fd/3`, `/proc/self/fd/3`. */
export function descriptorOfPath(path: string | null | undefined): string | null {
  if (path === '/dev/stdin') return '0';
  return /^(?:\/dev|\/proc\/self)\/fd\/(\d+)$/.exec(path ?? '')?.[1] ?? null;
}

/** The expansion a word is, when it is only one (`$fd`, `"$fd"`, `"${@:2}"`). */
function onlyParam(word: any): any | null {
  const parts = word?.Parts ?? [];
  const only = parts[0]?.kind === 'DblQuoted' ? parts[0].Parts : parts;
  return parts.length === 1 && only?.length === 1 && only[0].kind === 'ParamExp' ? only[0] : null;
}

/** The variable a word is, when it is only one and nothing changes its value. */
function plainParam(word: any): string | null {
  const param = onlyParam(word);
  return param && isPlainParam(param) ? (param.Param?.Value ?? null) : null;
}

/** The literal text of a word, or null. The file walk has its own variables and
 *  passes its own; the other readers share the assignment table. */
export type ReadWord = (word: any) => string | null;

/** The word `$name`. */
export const variable = (name: string): any => ({
  Parts: [{ kind: 'ParamExp', Param: { Value: name } }],
});

/** A slice's bound when it is written as a plain number. */
function sliceNumber(bound: any): number | null {
  const text = bound?.Parts ? resolveWordLiteral(bound)?.trim() : null;
  return text && /^\d+$/.test(text) ? Number(text) : null;
}

/** The most words a call binds, as `$1`, `${10}` and so on: more than a list
 *  of files a command spells out. */
export const MAX_HANDED_WORDS = 4096;

/** A name that a call's own words are read by: `1`, `10`, `@`, `*`, `#`. */
export function isHandedName(name: string): boolean {
  return /^(?:[1-9]\d*|[@*#])$/.test(name);
}

/** The words an argument becomes: `"$@"` is one for each the caller was given,
 *  where they are known (past MAX_HANDED_WORDS the call is marked as not fully
 *  read), and a quoted
 *  `"$*"` is all of them in one word. `"${@:2}"` is the words from the second
 *  on; any other change to the words (`"${@%/}"`) is read as the words. */
export function argumentWords(word: any, read: ReadWord = resolveWordLiteral): (string | null)[] {
  const param = onlyParam(word);
  const name = param?.Param?.Value;
  if (name !== '@' && name !== '*') return [read(word)];
  const count = Number(read(variable('#')) ?? NaN);
  const slice = param.Slice;
  const oneWord = name === '*' && word.Parts[0].kind === 'DblQuoted';
  if (count === 0) return oneWord ? [''] : [];
  if (!(count > 1) && !slice) return [read(word)];
  if (!(count > 0)) return [null];
  if (count > MAX_HANDED_WORDS) markNotRead();
  let all = Array.from({ length: Math.min(count, MAX_HANDED_WORDS) }, (_, i) =>
    read(variable(String(i + 1)))
  );
  if (slice) {
    const from = sliceNumber(slice.Offset);
    const length = slice.Length ? sliceNumber(slice.Length) : count;
    if (!from || length === null) return [null];
    all = all.slice(from - 1, from - 1 + length);
  }
  if (!oneWord) return all;
  return [count > MAX_HANDED_WORDS || all.includes(null) ? null : all.join(' ')];
}

/** Every word of a call, `"$@"` as the words it stands for (argumentWords). */
export function callArguments(call: any): (string | null)[] {
  return (call?.Args ?? []).flatMap((a: any) => argumentWords(a));
}

/** Does a word of this call come from the words its function was called with? */
export function usesHandedWords(call: any): boolean {
  let found = false;
  for (const arg of call?.Args ?? [])
    walk(arg, (node: any) => {
      const name = node?.kind === 'ParamExp' ? node.Param?.Value : undefined;
      if (typeof name === 'string' && name !== '#' && isHandedName(name)) found = true;
      return !found;
    });
  return found;
}

/** The descriptors after a statement's redirects, applied left to right. */
function descriptorsAfter(stmt: any, inherited: Descriptors): Descriptors {
  const redirs: any[] = stmt?.Redirs ?? [];
  if (redirs.length === 0) return inherited;
  const ops = OPS();
  const out = new Map(inherited);
  const copy = (to: string, from: string | null | undefined): void => {
    const held = from === '0' && !out.has('0') ? OWN_STDIN : from ? (out.get(from) ?? null) : null;
    if (held === OWN_STDIN && to === '0') out.delete('0');
    else out.set(to, held);
  };
  for (const redir of redirs) {
    if (!redir) continue;
    const named: string | undefined = redir.N?.Value;
    // `{fd}<<A` opens a descriptor the shell picks and `$fd` names it.
    const viaName = out.get(`{${plainParam(redir.Word) ?? ''}}`);
    if (redir.Hdoc || redir.Op === ops.herestring) out.set(named ?? '0', redir);
    else if (viaName !== undefined) out.set(named ?? '0', viaName);
    else if (ops.read.has(redir.Op)) {
      copy(named ?? '0', descriptorOfPath(resolveWordLiteral(redir.Word)));
    } else if (ops.dup.has(redir.Op)) {
      // `<&3`, `0>&3`, `<&3-` (move). `<&-` closes; a run-time word is unknown.
      const from = /^(\d+)-?$/.exec(resolveWordLiteral(redir.Word) ?? '')?.[1];
      copy(named ?? (redir.Op === ops.dupIn ? '0' : '1'), from);
    }
  }
  return out;
}

/** The heredoc or herestring a statement's own redirects leave on its stdin. */
export function stdinRedirect(stmt: any): any | null {
  return textOnDescriptor([stmt], '0') ?? null;
}

/** The heredoc or herestring on descriptor `fd` inside nested statements,
 *  outermost first. Null when something else fills it, undefined when it is the
 *  stdin the outermost was started with. */
export function textOnDescriptor(stmts: any[], fd: string): any | null | undefined {
  const held = stmts.reduce((outer, stmt) => descriptorsAfter(stmt, outer), NONE);
  if (held.get(fd) === OWN_STDIN || (fd === '0' && !held.has('0'))) return undefined;
  return held.get(fd) ?? null;
}

/**
 * The word a statement's own redirects read its stdin from (`< FILE`,
 * `< <(CMD)`), when that is what fills it; null when it is a heredoc, a
 * herestring, another descriptor or nothing.
 */
export function stdinReadWord(stmt: any): any | null {
  const ops = OPS();
  let word: any | null = null;
  for (const redir of stmt?.Redirs ?? []) {
    if (!redir) continue;
    const input = redir.Hdoc || redir.Op === ops.herestring || ops.read.has(redir.Op);
    if ((redir.N?.Value ?? (input || redir.Op === ops.dupIn ? '0' : '1')) !== '0') continue;
    word = ops.read.has(redir.Op) ? (redir.Word ?? null) : null;
  }
  return word;
}

/**
 * The script a heredoc or herestring holds, as the shell that reads it sees
 * it. The outer shell expands an unquoted body first and takes the backslash
 * off `\$`, `` \` `` and `\\`; a part this reading cannot resolve stands as an
 * unknown variable, so one `$X` does not hide the rest of the script.
 */
export function redirectedScript(redir: any, read: ReadWord = resolveWordLiteral): string {
  if (!redir.Hdoc) return textWithUnknowns(redir.Word, read);
  // A quoted tag (`<<'A'`, `<<"A"`, `<<\A`) keeps the body as it is written.
  const quoted = (redir.Word?.Parts ?? []).some(
    (p: any) => p?.kind !== 'Lit' || (p.Value ?? '').includes('\\')
  );
  let text = '';
  for (const part of redir.Hdoc.Parts ?? []) {
    if (part?.kind === 'Lit')
      text += quoted
        ? (part.Value ?? '')
        : (part.Value ?? '').replace(/\\([$`\\\n])/g, (_: string, c: string) =>
            c === '\n' ? '' : c
          );
    else text += read({ Parts: [part] }) ?? UNRESOLVED_PART;
    if (grewTooLong(text.length)) break;
  }
  return text;
}

/** A word's text, with `$N9_UNRESOLVED` where a part is known only at run time.
 *  It stops where variables grow it past the limit (grewTooLong). */
export function textWithUnknowns(word: any, read: ReadWord = resolveWordLiteral): string {
  let text = '';
  for (const part of word?.Parts ?? []) {
    if (grewTooLong(text.length)) break;
    const literal = read({ Parts: [part] });
    if (literal !== null) text += literal;
    else if (part?.kind === 'DblQuoted' && (part.Parts ?? []).length > 1)
      // Each part on its own, still inside the quotes (they decide its escapes).
      for (const inner of part.Parts) {
        text += textWithUnknowns({ Parts: [{ ...part, Parts: [inner] }] }, read);
        if (grewTooLong(text.length)) break;
      }
    else text += UNRESOLVED_PART;
  }
  return text;
}

/**
 * The scripts a statement's own redirects give a LOCAL shell: the statement
 * itself, or a shell inside the block, subshell, list or clause the redirects
 * are on (`{ bash; } <<EOF`, `(cd x && bash) <<EOF`). Empty for a shell that
 * names its own program (`bash x.sh <<EOF`, `-c CODE`: stdin is its data), a
 * program that is not a shell (`cat <<EOF`), and a shell another program
 * starts elsewhere (`ssh HOST bash <<EOF`, `docker exec -i C sh <<EOF`). The
 * script of a shell on the machine ssh reaches is read apart from these, by
 * the checks about what a command does (remote-command.ts).
 */
export function stdinShellScripts(stmt: any, read: ReadWord = resolveWordLiteral): ShellPayload[] {
  // Nothing on this statement: an enclosing one that has a heredoc finds it.
  if (!(stmt?.Redirs ?? []).some((r: any) => r && (r.Hdoc || r.Op === OPS().herestring))) return [];
  const found: Found = { scripts: new Map(), texts: new Map(), read };
  collect(stmt, NONE, found, 0);
  return [...found.scripts.values()];
}

/** The scripts whose shell a walk has not reached yet, by the shell's call. */
const WAITING = new WeakMap<object, ShellPayload>();

/**
 * For a walk that visits every node: the script the shell at this node runs, or
 * null. The redirect is on a statement around the shell (`{ cd DIR; bash; }
 * <<EOF`), and the script runs where the shell starts, after that `cd`: the
 * statement is where it is found, the shell's own call where it is given.
 */
export function stdinScriptAt(node: any): ShellPayload | null {
  if (node?.kind === 'Stmt') holdStdinScripts(node);
  return node?.kind === 'CallExpr' ? takeStdinScript(node) : null;
}

/** Finds a statement's scripts and holds each for the call of its shell. */
export function holdStdinScripts(stmt: any, read?: ReadWord): ShellPayload[] {
  const scripts = stdinShellScripts(stmt, read);
  for (const script of scripts) if (script.call) WAITING.set(script.call, script);
  return scripts;
}

/** The script held for a shell's call. Given once. */
export function takeStdinScript(call: object | undefined): ShellPayload | null {
  const script = call ? WAITING.get(call) : undefined;
  if (call) WAITING.delete(call);
  return script ?? null;
}

const MAX_COMPOUND_DEPTH = 16;

/** What one walk gathers. A redirect's text is built once however many shells
 *  read it, and shells that read it with the same values are one script. */
interface Found {
  scripts: Map<string, ShellPayload>;
  texts: Map<any, string>;
  read: ReadWord;
}

function collect(stmt: any, inherited: Descriptors, found: Found, depth: number): void {
  const cmd = stmt?.Cmd;
  if (!cmd || depth > MAX_COMPOUND_DEPTH) return;
  const descriptors = descriptorsAfter(stmt, inherited);
  if (cmd.kind === 'CallExpr') {
    const { read, texts, scripts } = found;
    const words: (string | null)[] = (cmd.Args ?? []).flatMap((a: any) => argumentWords(a, read));
    const head = unwrapCommandHead(words);
    const from = programDescriptor(words, head);
    const redir = from === null ? null : descriptors.get(from);
    if (!redir || redir === OWN_STDIN) return;
    const text = texts.get(redir) ?? redirectedScript(redir, read);
    texts.set(redir, text);
    // `U=x bash`, and `U+=x bash`, which adds to the value the shell holds.
    const env = (cmd.Assigns ?? [])
      .filter((a: any) => typeof a?.Name?.Value === 'string')
      .map((a: any): [string, string | null] => {
        const value = a.Value ? read(a.Value) : '';
        const before = a.Append ? read(variable(a.Name.Value)) : '';
        return [a.Name.Value, value === null || before === null ? null : before + value];
      });
    const script = { ...scriptPayload(text, words, head, env), call: cmd };
    const key = `${[...texts.keys()].indexOf(redir)}${JSON.stringify([...script.values])}`;
    if (!scripts.has(key)) scripts.set(key, script);
    return;
  }
  // A pipeline's later stages read the pipe, not what the statement was given.
  if (cmd.kind === 'BinaryCmd' && OPS().pipes.has(cmd.Op)) {
    collect(cmd.X, descriptors, found, depth + 1);
    const piped = new Map(descriptors).set('0', null);
    collect(cmd.Y, piped, found, depth + 1);
    return;
  }
  walk(cmd, (node: any) => {
    if (!node) return false;
    if (node.kind === 'Stmt') {
      collect(node, descriptors, found, depth + 1);
      return false;
    }
    // A function body runs where it is called; a substitution is its own scope.
    return node.kind !== 'FuncDecl' && node.kind !== 'CmdSubst' && node.kind !== 'ProcSubst';
  });
}
