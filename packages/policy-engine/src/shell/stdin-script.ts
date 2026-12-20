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
import { parseShared, programDescriptor, resolveWordLiteral, unwrapCommandHead } from './index';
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

/** Descriptor to the heredoc or herestring that fills it; null when something
 *  else does (a file, a pipe, a closed descriptor). */
type Descriptors = ReadonlyMap<string, any | null>;
const NONE: Descriptors = new Map();

/** The descriptor a path names: `/dev/stdin`, `/dev/fd/3`, `/proc/self/fd/3`. */
export function descriptorOfPath(path: string | null | undefined): string | null {
  if (path === '/dev/stdin') return '0';
  return /^(?:\/dev|\/proc\/self)\/fd\/(\d+)$/.exec(path ?? '')?.[1] ?? null;
}

/** The descriptors after a statement's redirects, applied left to right. */
function descriptorsAfter(stmt: any, inherited: Descriptors): Descriptors {
  const redirs: any[] = stmt?.Redirs ?? [];
  if (redirs.length === 0) return inherited;
  const ops = OPS();
  const out = new Map(inherited);
  for (const redir of redirs) {
    if (!redir) continue;
    const named: string | undefined = redir.N?.Value;
    if (redir.Hdoc || redir.Op === ops.herestring) out.set(named ?? '0', redir);
    else if (ops.read.has(redir.Op)) {
      const from = descriptorOfPath(resolveWordLiteral(redir.Word));
      out.set(named ?? '0', from === null ? null : (out.get(from) ?? null));
    } else if (ops.dup.has(redir.Op)) {
      // `<&3`, `0>&3`, `<&3-` (move). `<&-` closes; a run-time word is unknown.
      const from = /^(\d+)-?$/.exec(resolveWordLiteral(redir.Word) ?? '')?.[1];
      const to = named ?? (redir.Op === ops.dupIn ? '0' : '1');
      out.set(to, from === undefined ? null : (out.get(from) ?? null));
    }
  }
  return out;
}

/** The heredoc or herestring a statement's own redirects leave on its stdin. */
export function stdinRedirect(stmt: any): any | null {
  return descriptorsAfter(stmt, NONE).get('0') ?? null;
}

/**
 * The script a heredoc or herestring holds, as the shell that reads it sees
 * it. The outer shell expands an unquoted body first; a part this reading
 * cannot resolve stands as an unknown variable, so one `$X` does not hide the
 * rest of the script.
 */
export function redirectedScript(redir: any): string {
  if (!redir.Hdoc) return textWithUnknowns(redir.Word);
  let text = '';
  for (const part of redir.Hdoc.Parts ?? [])
    text +=
      part?.kind === 'Lit'
        ? (part.Value ?? '')
        : (resolveWordLiteral({ Parts: [part] }) ?? '$N9_UNRESOLVED');
  return text;
}

/** A word's text, with `$N9_UNRESOLVED` where a part is known only at run time. */
export function textWithUnknowns(word: any): string {
  let text = '';
  for (const part of word?.Parts ?? []) {
    const literal = resolveWordLiteral({ Parts: [part] });
    if (literal !== null) text += literal;
    else if (part?.kind === 'DblQuoted' && (part.Parts ?? []).length > 1)
      // Each part on its own, still inside the quotes (they decide its escapes).
      for (const inner of part.Parts)
        text += textWithUnknowns({ Parts: [{ ...part, Parts: [inner] }] });
    else text += '$N9_UNRESOLVED';
  }
  return text;
}

/**
 * The scripts a statement's own redirects give a LOCAL shell: the statement
 * itself, or a shell inside the block, subshell, list or clause the redirects
 * are on (`{ bash; } <<EOF`, `(cd x && bash) <<EOF`). Empty for a shell that
 * names its own program (`bash x.sh <<EOF`, `-c CODE`: stdin is its data), a
 * program that is not a shell (`cat <<EOF`), and a shell another program
 * starts elsewhere (`ssh HOST bash <<EOF`, `docker exec -i C sh <<EOF`).
 */
export function stdinShellScripts(stmt: any): string[] {
  // Nothing on this statement: an enclosing one that has a heredoc finds it.
  if (!(stmt?.Redirs ?? []).some((r: any) => r && (r.Hdoc || r.Op === OPS().herestring))) return [];
  const out: string[] = [];
  collect(stmt, NONE, out, 0);
  return out;
}

const MAX_COMPOUND_DEPTH = 16;

function collect(stmt: any, inherited: Descriptors, out: string[], depth: number): void {
  const cmd = stmt?.Cmd;
  if (!cmd || depth > MAX_COMPOUND_DEPTH) return;
  const descriptors = descriptorsAfter(stmt, inherited);
  if (cmd.kind === 'CallExpr') {
    const words: (string | null)[] = (cmd.Args ?? []).map((a: any) => resolveWordLiteral(a));
    const from = programDescriptor(words, unwrapCommandHead(words));
    const redir = from === null ? null : descriptors.get(from);
    if (redir) out.push(redirectedScript(redir));
    return;
  }
  // A pipeline's later stages read the pipe, not what the statement was given.
  if (cmd.kind === 'BinaryCmd' && OPS().pipes.has(cmd.Op)) {
    collect(cmd.X, descriptors, out, depth + 1);
    const piped = new Map(descriptors).set('0', null);
    collect(cmd.Y, piped, out, depth + 1);
    return;
  }
  walk(cmd, (node: any) => {
    if (!node) return false;
    if (node.kind === 'Stmt') {
      collect(node, descriptors, out, depth + 1);
      return false;
    }
    // A function body runs where it is called; a substitution is its own scope.
    return node.kind !== 'FuncDecl' && node.kind !== 'CmdSubst' && node.kind !== 'ProcSubst';
  });
}
