// packages/policy-engine/src/shell/text-writes.ts
// What a shell command does to files, as far as its own text shows
// (node9Firewall#514). A config file can be written with no file tool at all:
// `cat > F <<EOF`, `echo '…' > F`, `printf … | tee F`, a jq or python
// one-liner, a temp file that is moved into place, a copy of a file the
// repository ships. The checks that read what a Write tool writes need the
// same from here.
//
// The answer is a list of operations in command order:
//   text    the command spells the file's new content out (a heredoc, what
//           echo or printf prints), whole or appended;
//   copy    one file's content lands in another (cp, mv, install, `cat A > B`),
//           or is added to its end (`cat A >> B`, the second file of `cat A B > C`);
//   cd      the shell's directory changes: later relative paths are under it
//           (`to` is null when the command does not spell where);
//   filter  a statement writes the file, and what it writes is computed: the
//           literal words of its pipeline are all that can be read;
//   code    an interpreter runs code given on the command line: any path the
//           code spells may be written;
//   unseen  the content comes from the network.
// Only statements that write are reported. A command that merely names a file
// or quotes its content (`grep`, `git commit -m`, `gh pr create --body`) is
// not a write, and reading it as one would stop ordinary work.
//
// Pure: no file is opened. Paths are returned as the command spells them, with
// a variable the command itself sets replaced by its value.
import { baseWord, parseShared, resolveWordLiteral, unwrapCommandHead } from './index';
import { trimTrailingSlashes } from './slashes';
import { offsetMapper } from './derived-writes';
import { lazy } from './mvdan';
import { walk } from './plain-tree';
import { POSIX_SHELLS, shellCodeAt, shellProgram } from './shell-program';

export type ShellFileOp =
  | {
      op: 'text';
      /** The file, as the command spells it. */
      path: string;
      text: string;
      /** Added to the end of the file (`>>`, `tee -a`) rather than replacing it. */
      append: boolean;
      /** The text holds an expansion, kept as written (`$HOME`, `$(…)`). */
      dynamic: boolean;
    }
  | {
      op: 'copy';
      from: string;
      to: string;
      move: boolean;
      /** Added to the end of `to` rather than replacing it. */
      append: boolean;
    }
  | { op: 'cd'; to: string | null }
  | {
      op: 'filter';
      to: string;
      /** Every literal string of the pipeline that writes the file. */
      texts: string[];
      /** The file is edited where it is (`sed -i`): its old content stays the base. */
      inPlace: boolean;
    }
  | { op: 'code'; texts: string[] }
  | { op: 'unseen'; to: string };

export interface ShellFileOps {
  ops: ShellFileOp[];
  /** A `cd` or `pushd` runs: relative paths are not relative to where the command starts. */
  changesDir: boolean;
}

/** Past this a command is not read here; the caller says so. */
export const MAX_FILE_OPS_COMMAND = 2 * 1024 * 1024;
const MAX_OPS = 2000;
/** Whole-subtree text collections per command: each costs the subtree's size. */
const MAX_SUBTREE_READS = 64;
const MAX_NESTING = 3;

/** mvdan's operator numbers, read off the parser on first use (fw#425). */
const OPS = lazy(() => {
  const redir = (sample: string): number => {
    try {
      const f = parseShared(sample);
      return typeof f === 'symbol' ? -1 : (f.Stmts[0].Redirs[0].Op as number);
    } catch {
      return -1;
    }
  };
  const pipe = new Set<number>();
  for (const sample of ['x | y', 'x |& y']) {
    try {
      const f = parseShared(sample);
      if (typeof f !== 'symbol') pipe.add(f.Stmts[0].Cmd.Op as number);
    } catch {
      /* without the parser nothing is a pipeline */
    }
  }
  const set = (...samples: string[]): Set<number> =>
    new Set(samples.map(redir).filter((op) => op >= 0));
  return {
    truncate: set('x > y', 'x >| y', 'x &> y'),
    append: set('x >> y', 'x &>> y'),
    heredoc: set('x <<E\nE', 'x <<-E\nE'),
    herestring: redir('x <<< y'),
    pipe,
  };
});

/** Verbs that put one file's bytes into another: the last operand is the target. */
const COPY_VERBS = new Set(['cp', 'mv', 'install', 'ln', 'rsync', 'scp']);
/** The flags of each copy verb that take a value, so the value is not read as a
 *  path. `-t DIR` / `--target-directory` names the target instead. */
const COPY_VALUE_FLAGS: Record<string, Set<string>> = {
  cp: new Set(['-S', '--suffix', '-t', '--target-directory']),
  mv: new Set(['-S', '--suffix', '-t', '--target-directory']),
  ln: new Set(['-S', '--suffix', '-t', '--target-directory']),
  install: new Set([
    '-m',
    '--mode',
    '-o',
    '--owner',
    '-g',
    '--group',
    '-S',
    '--suffix',
    '-t',
    '--target-directory',
  ]),
  rsync: new Set([
    '-e',
    '--rsh',
    '-f',
    '--filter',
    '--exclude',
    '--include',
    '--exclude-from',
    '--include-from',
    '--files-from',
    '--chmod',
    '--chown',
    '-B',
    '--block-size',
    '--suffix',
    '--backup-dir',
    '-T',
    '--temp-dir',
    '--partial-dir',
    '--compare-dest',
    '--copy-dest',
    '--link-dest',
    '--log-file',
    '--max-size',
    '--min-size',
    '--timeout',
    '--bwlimit',
    '--port',
    '-M',
    '--remote-option',
  ]),
  scp: new Set(['-P', '-i', '-o', '-c', '-F', '-J', '-l', '-S', '-D', '-X']),
};

/** A copy verb's sources and target, with its value flags skipped. */
function copyOperands(
  verb: string,
  words: string[],
  known: boolean[]
): { sources: string[]; target: string | null } | null {
  const valued = COPY_VALUE_FLAGS[verb] ?? new Set<string>();
  const shortValued = new Set([...valued].filter((f) => /^-[A-Za-z]$/.test(f)).map((f) => f[1]));
  const operands: string[] = [];
  let target: string | null = null;
  let flags = true;
  for (let k = 0; k < words.length; k++) {
    const w = words[k];
    if (!known[k]) {
      // A word with an expansion is an operand as written (`"$T"`): the
      // reader of the result treats such a path as one it cannot place.
      operands.push(w);
      continue;
    }
    if (flags && w === '--') {
      flags = false;
      continue;
    }
    if (flags && w.startsWith('--')) {
      const eq = w.indexOf('=');
      const name = eq < 0 ? w : w.slice(0, eq);
      const value = eq < 0 ? (valued.has(name) ? (words[++k] ?? '') : null) : w.slice(eq + 1);
      if (name === '--target-directory' && value !== null)
        target = `${trimTrailingSlashes(value)}/`;
      continue;
    }
    if (flags && w.startsWith('-') && w !== '-') {
      // A cluster (`-vt DIR`, `-m644`): the first letter that takes a value
      // takes the rest of the word, or the next word.
      for (let j = 1; j < w.length; j++) {
        if (!shortValued.has(w[j])) continue;
        const value = j + 1 < w.length ? w.slice(j + 1) : (words[++k] ?? '');
        if (w[j] === 't') target = `${trimTrailingSlashes(value)}/`;
        break;
      }
      continue;
    }
    operands.push(w);
  }
  if (target !== null) return { sources: operands, target };
  if (operands.length < 2) return null;
  return { sources: operands.slice(0, -1), target: operands[operands.length - 1] };
}
/** Interpreters, and the flags whose value is code. */
const CODE_FLAGS: Array<[RegExp, RegExp]> = [
  [/^python[\d.]*$/, /^-[A-Za-z]*c$/],
  [/^(?:node|nodejs|deno|bun|tsx)$/, /^(?:-e|-p|-pe|--eval|--print|eval)$/],
  [/^(?:ruby|perl)$/, /^-[A-Za-z0-9]*[eE]$/],
  [/^php$/, /^-r$/],
];
const STDIN_CODE = /^(?:python[\d.]*|node|nodejs|deno|bun|ruby|perl|php)$/;

interface Piece {
  text: string;
  dynamic: boolean;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Node = any;

class TooMuch extends Error {}

interface Shared {
  ops: ShellFileOp[];
  /** Variables the command sets, by name: one value, or a loop's list. */
  vars: Map<string, Piece[]>;
  changesDir: boolean;
  subtreeReads: number;
}

class Reader {
  /** Statements already read (an exact write, the stage of a pipeline read whole). */
  private readonly done = new Set<number>();
  /** The texts of the pipeline a stage belongs to, by the stage's position. */
  private readonly pipeTexts = new Map<number, string[]>();
  private readonly at: (byteOffset: number) => number;

  constructor(
    private readonly command: string,
    private readonly shared: Shared,
    private readonly depth: number
  ) {
    this.at = offsetMapper(command);
  }

  private push(op: ShellFileOp): void {
    if (this.shared.ops.length >= MAX_OPS) throw new TooMuch();
    this.shared.ops.push(op);
  }

  // ── Words ─────────────────────────────────────────────────────────────────

  /** A word's text. Literal where the shell would make it so; an expansion is
   *  replaced by the value the command gave the variable, or kept as written. */
  private piece(word: Node): Piece | null {
    if (!word) return null;
    const parts: Node[] = word.Parts || [];
    // The engine's resolver keeps `\"` inside double quotes as written; a
    // config text written with echo "…" is full of them.
    const escaped = parts.some(
      (p) =>
        p?.kind === 'DblQuoted' &&
        ((p.Parts || []) as Node[]).some(
          (q) => q?.kind === 'Lit' && String(q.Value ?? '').includes('\\')
        )
    );
    if (!escaped) {
      const literal = resolveWordLiteral(word);
      if (literal !== null) return { text: literal, dynamic: false };
    }
    return this.written(parts, false, 0);
  }

  private written(parts: Node[], quoted: boolean, depth: number): Piece | null {
    if (depth > 8) return null;
    let text = '';
    let dynamic = false;
    for (const p of parts) {
      if (!p) continue;
      if (p.kind === 'Lit') {
        const v = String(p.Value ?? '');
        text += quoted ? v.replace(/\\(["\\$`])/g, '$1') : v.replace(/\\(.)/g, '$1');
      } else if (p.kind === 'SglQuoted') {
        const v = String(p.Value ?? '');
        text += p.Dollar ? unescape(v) : v;
      } else if (p.kind === 'DblQuoted') {
        const inner = this.written(p.Parts || [], true, depth + 1);
        if (inner === null) return null;
        text += inner.text;
        dynamic = dynamic || inner.dynamic;
      } else {
        const known = p.kind === 'ParamExp' ? this.valueOf(p) : null;
        if (known && known.length === 1) {
          text += known[0].text;
          dynamic = dynamic || known[0].dynamic;
          continue;
        }
        const s = this.at(p.pos);
        const e = this.at(p.end);
        if (s < 0 || e <= s) return null;
        text += this.command.slice(s, e);
        dynamic = true;
      }
    }
    return { text, dynamic };
  }

  /** The values the command gave a plainly expanded variable (`$X`, `${X}`). */
  private valueOf(p: Node): Piece[] | null {
    if (p.Excl || p.Length || p.Width || p.Index || p.Slice || p.Repl || p.Exp) return null;
    const name = p.Param?.Value;
    return typeof name === 'string' ? (this.shared.vars.get(name) ?? null) : null;
  }

  /** A path word: one path, or one per item when it is a loop variable. */
  private paths(word: Node): Piece[] {
    const parts: Node[] = word?.Parts || [];
    const only = parts.length === 1 ? parts[0] : null;
    const inner =
      only?.kind === 'DblQuoted' && (only.Parts || []).length === 1 ? only.Parts[0] : only;
    if (inner?.kind === 'ParamExp') {
      const values = this.valueOf(inner);
      if (values && values.length > 1) return values;
    }
    const p = this.piece(word);
    return p && p.text ? [p] : [];
  }

  // ── Statements ────────────────────────────────────────────────────────────

  /** A redirect that writes a file on stdout (or on no descriptor). */
  private static writesStdout(r: Node): boolean {
    if (!r?.Word || r.Hdoc) return false;
    if (!(r.N == null || r.N.Value === '1')) return false;
    const ops = OPS();
    return ops.truncate.has(r.Op) || ops.append.has(r.Op);
  }

  /** The heredoc or herestring a statement reads on stdin, as text. */
  private stdinText(redirs: Node[]): Piece | null {
    const ops = OPS();
    for (const r of redirs) {
      if (!r || !(r.N == null || r.N.Value === '0')) continue;
      if (ops.heredoc.has(r.Op)) return r.Hdoc ? this.piece(r.Hdoc) : { text: '', dynamic: false };
      if (r.Op === ops.herestring) {
        const p = this.piece(r.Word);
        return p && { text: `${p.text}\n`, dynamic: p.dynamic };
      }
    }
    return null;
  }

  /** The words of a simple command, and where its real head is. */
  private call(stmt: Node): { pieces: (Piece | null)[]; head: number; verb: string } | null {
    const cmd = stmt?.Cmd;
    if (!cmd || cmd.kind !== 'CallExpr') return null;
    const pieces: (Piece | null)[] = ((cmd.Args || []) as Node[]).map((a) => this.piece(a));
    if (pieces.length === 0) return null;
    const words = pieces.map((p) => (p && !p.dynamic ? p.text : null));
    const head = unwrapCommandHead(words);
    return { pieces, head, verb: baseWord(words[head]) };
  }

  /** What a statement prints on stdout, when the command spells it out. */
  private printed(stmt: Node): Piece | null {
    const c = this.call(stmt);
    if (!c) return null;
    const rest = c.pieces.slice(c.head + 1);
    if (rest.some((p) => p === null)) return null;
    const words = rest as Piece[];
    const dynamic = words.some((p) => p.dynamic);
    if (c.verb === 'echo') {
      let k = 0;
      let newline = true;
      let escapes = false;
      while (k < words.length && /^-[neE]+$/.test(words[k].text)) {
        if (words[k].text.includes('n')) newline = false;
        if (words[k].text.includes('e')) escapes = true;
        k++;
      }
      let text = words
        .slice(k)
        .map((p) => p.text)
        .join(' ');
      if (escapes) text = unescape(text);
      return { text: newline ? `${text}\n` : text, dynamic };
    }
    if (c.verb === 'printf') {
      const k = words[0]?.text === '--' ? 1 : 0;
      if (k >= words.length) return null;
      return {
        text: formatted(
          words[k].text,
          words.slice(k + 1).map((p) => p.text)
        ),
        dynamic,
      };
    }
    if (c.verb === 'cat') {
      // `cat <<EOF`: with a file operand it prints that file, not the heredoc.
      if (words.some((p) => p.text !== '-' && !p.text.startsWith('-'))) return null;
      return this.stdinText(stmt.Redirs || []);
    }
    if ((c.verb === ':' || c.verb === 'true') && words.length === 0)
      return { text: '', dynamic: false };
    return null;
  }

  private text(path: Piece, text: Piece, append: boolean): void {
    this.push({
      op: 'text',
      path: path.text,
      text: text.text,
      append,
      dynamic: text.dynamic,
    });
  }

  /** The files a statement's stdout redirects write, with whether each appends. */
  private targets(stmt: Node): Array<{ path: Piece; append: boolean }> {
    const out: Array<{ path: Piece; append: boolean }> = [];
    for (const r of (stmt.Redirs || []) as Node[]) {
      if (!Reader.writesStdout(r)) continue;
      const append = OPS().append.has(r.Op);
      for (const path of this.paths(r.Word)) out.push({ path, append });
    }
    return out;
  }

  /** `… > F`, `… >> F`: every stdout redirect of the statement gets the text. */
  private redirectWrites(stmt: Node, text: Piece): boolean {
    const targets = this.targets(stmt);
    for (const t of targets) this.text(t.path, text, t.append);
    return targets.length > 0;
  }

  /** `tee [-a] F…` fed `text`: every operand gets it, and so does its own stdout. */
  private teeWrites(stmt: Node, text: Piece): boolean {
    const c = this.call(stmt);
    if (!c || c.verb !== 'tee') return false;
    const args = (stmt.Cmd.Args || []) as Node[];
    let append = false;
    let wrote = false;
    let flags = true;
    for (let k = c.head + 1; k < c.pieces.length; k++) {
      const p = c.pieces[k];
      if (!p) continue;
      if (flags && p.text === '--') flags = false;
      else if (flags && /^-/.test(p.text) && p.text !== '-') {
        if (/^-[a-z]*a/.test(p.text) || p.text === '--append') append = true;
      } else {
        for (const path of this.paths(args[k])) {
          this.text(path, text, append);
          wrote = true;
        }
      }
    }
    if (this.redirectWrites(stmt, text)) wrote = true;
    return wrote;
  }

  /** A statement that is one exact write: `echo … > F`, `cat > F <<EOF`, `tee F <<EOF`. */
  private single(stmt: Node): boolean {
    const text = this.printed(stmt);
    if (text) return this.redirectWrites(stmt, text);
    const fed = this.stdinText(stmt.Redirs || []);
    return fed ? this.teeWrites(stmt, fed) : false;
  }

  /** `echo … | tee F`, `cat <<EOF | cat > F`: a printed text and one writer of it. */
  private piped(left: Node, right: Node): boolean {
    // A left side that redirects its own stdout sends nothing down the pipe.
    if (((left.Redirs || []) as Node[]).some(Reader.writesStdout)) return false;
    const text = this.printed(left);
    if (!text) return false;
    if (this.teeWrites(right, text)) return true;
    const c = this.call(right);
    if (!c || c.verb !== 'cat' || c.pieces.length > c.head + 1) return false;
    if (this.stdinText(right.Redirs || [])) return false;
    return this.redirectWrites(right, text);
  }

  /** `{ echo a; echo b; } > F`: the texts its statements print, in order. */
  private printedBlock(stmt: Node): Piece | null {
    const cmd = stmt.Cmd;
    if (cmd.kind !== 'Block' && cmd.kind !== 'Subshell') return null;
    const inner: Node[] = cmd.Stmts || [];
    if (inner.length === 0) return null;
    let text = '';
    let dynamic = false;
    for (const s of inner) {
      if (((s.Redirs || []) as Node[]).some(Reader.writesStdout)) return null;
      const p = s.Cmd?.kind === 'CallExpr' ? this.printed(s) : null;
      if (!p) return null;
      text += p.text;
      dynamic = dynamic || p.dynamic;
    }
    for (const s of inner) this.done.add(s.pos);
    return { text, dynamic };
  }

  /** The literal strings of one simple statement: its words and its stdin text. */
  private ownTexts(stmt: Node, into: string[]): void {
    const cmd = stmt.Cmd;
    if (cmd?.kind === 'CallExpr') {
      for (const a of (cmd.Args || []) as Node[]) {
        const p = this.piece(a);
        if (p && p.text) into.push(p.text);
      }
    }
    const fed = this.stdinText(stmt.Redirs || []);
    if (fed && fed.text) into.push(fed.text);
  }

  /** The literal strings of every statement under a node. */
  private subtreeTexts(node: Node): string[] {
    if (++this.shared.subtreeReads > MAX_SUBTREE_READS) throw new TooMuch();
    const out: string[] = [];
    walk(node, (n: Node) => {
      if (n?.kind === 'Stmt') this.ownTexts(n, out);
      return true;
    });
    return out;
  }

  private textsFor(stmt: Node): string[] {
    return this.pipeTexts.get(stmt.pos) ?? this.subtreeTexts(stmt);
  }

  /** The stages of a pipeline, left to right. */
  private stages(stmt: Node): Node[] {
    const out: Node[] = [];
    const visit = (s: Node, depth: number): void => {
      const cmd = s?.Cmd;
      if (depth < 256 && cmd?.kind === 'BinaryCmd' && OPS().pipe.has(cmd.Op)) {
        this.done.add(s.pos);
        visit(cmd.X, depth + 1);
        visit(cmd.Y, depth + 1);
      } else if (s) out.push(s);
    };
    visit(stmt, 0);
    this.done.delete(stmt.pos);
    return out;
  }

  /** A script handed to a shell: read as a command of its own. */
  private nested(script: string): void {
    if (this.depth >= MAX_NESTING || !script || script.length > MAX_FILE_OPS_COMMAND) return;
    const f = parseShared(script);
    if (typeof f === 'symbol') return;
    new Reader(script, this.shared, this.depth + 1).read(f);
  }

  /** What a simple command that is not an exact write does to files. */
  private callOps(stmt: Node): void {
    const c = this.call(stmt);
    const targets = this.targets(stmt);
    if (!c) {
      for (const t of targets)
        this.push({ op: 'filter', to: t.path.text, texts: this.textsFor(stmt), inPlace: false });
      return;
    }
    const rest = c.pieces.slice(c.head + 1);
    const args = ((stmt.Cmd.Args || []) as Node[]).slice(c.head + 1);
    const words = rest.map((p) => p?.text ?? '');
    const operands = words.filter((w, k) => rest[k] && w !== '' && !w.startsWith('-'));
    const { verb } = c;
    let copied = false;

    if (verb === 'cd' || verb === 'pushd') {
      this.shared.changesDir = true;
      // `cd` alone goes home; `cd -`, a flag-only call or a word node9 cannot
      // read leaves the directory unknown.
      const where = rest.filter((p, k) => !(p && /^-[LPe@]+$/.test(words[k])));
      const p = where.length === 0 ? { text: '~', dynamic: false } : where[0];
      this.push({ op: 'cd', to: p && !p.dynamic && p.text !== '-' ? p.text : null });
    }

    if (POSIX_SHELLS.has(verb) || verb === 'eval') {
      // `bash -c '…'`, `eval "…"`, `sh <<EOF`: the script is a command.
      if (verb === 'eval') this.nested(words.join(' '));
      else {
        const known = rest.map((p) => (p && !p.dynamic ? p.text : null));
        const k = shellCodeAt(known, verb);
        if (k >= 0) this.nested(words[k] ?? '');
        else if (shellProgram(known, verb).kind === 'stdin') {
          const fed = this.stdinText(stmt.Redirs || []);
          if (fed) this.nested(fed.text);
        }
      }
    } else if (COPY_VERBS.has(verb)) {
      const known = rest.map((p) => p !== null && !p.dynamic);
      const got = copyOperands(verb, words, known);
      if (got && got.target)
        for (const from of got.sources)
          this.push({ op: 'copy', from, to: got.target, move: verb === 'mv', append: false });
    } else if (
      verb === 'cat' &&
      operands.length >= 1 &&
      targets.length > 0 &&
      operands.length === words.filter((w, k) => rest[k] && w !== '').length &&
      !operands.includes('-')
    ) {
      // `cat A > B`, `cat A >> B`, `cat A B > C`: the files, in order, unless
      // something else feeds it or a flag (`-n`) changes what is printed.
      if (!this.pipeTexts.has(stmt.pos)) {
        for (const t of targets)
          operands.forEach((from, k) =>
            this.push({
              op: 'copy',
              from,
              to: t.path.text,
              move: false,
              append: t.append || k > 0,
            })
          );
        copied = true;
      }
    } else if (verb === 'tee' || verb === 'sponge') {
      for (let k = 0; k < rest.length; k++) {
        if (!rest[k] || words[k].startsWith('-')) continue;
        for (const p of this.paths(args[k]))
          this.push({ op: 'filter', to: p.text, texts: this.textsFor(stmt), inPlace: false });
      }
    } else if (verb === 'dd') {
      for (const w of words)
        if (w.startsWith('of=') && w.length > 3)
          this.push({ op: 'filter', to: w.slice(3), texts: this.textsFor(stmt), inPlace: false });
    } else if (
      (verb === 'sed' || verb === 'gsed' || verb === 'perl') &&
      words.some((w) => /^-[A-Za-z]*i|^--in-place/.test(w))
    ) {
      const texts = this.textsFor(stmt);
      for (const to of operands) this.push({ op: 'filter', to, texts, inPlace: true });
    } else if (verb === 'curl' || verb === 'wget') {
      for (let k = 0; k < words.length - 1; k++)
        if (/^(?:-o|--output|-O|--output-document)$/.test(words[k]) && rest[k + 1])
          this.push({ op: 'unseen', to: words[k + 1] });
    } else {
      for (const [name, flag] of CODE_FLAGS) {
        if (!name.test(verb)) continue;
        const code = words.filter((_, k) => k > 0 && flag.test(words[k - 1]));
        if (code.length > 0) this.push({ op: 'code', texts: code });
      }
      if (STDIN_CODE.test(verb) && operands.every((w) => w === '-')) {
        const fed = this.stdinText(stmt.Redirs || []);
        if (fed && fed.text) this.push({ op: 'code', texts: [fed.text] });
      }
    }

    if (!copied)
      for (const t of targets)
        this.push({ op: 'filter', to: t.path.text, texts: this.textsFor(stmt), inPlace: false });
  }

  private statement(stmt: Node): void {
    if (this.done.has(stmt.pos)) return;
    const cmd = stmt.Cmd;
    if (!cmd) {
      // `> F <<EOF` with no command (zsh writes the heredoc; bash an empty file).
      const fed = this.stdinText(stmt.Redirs || []);
      if (fed) this.redirectWrites(stmt, fed);
      return;
    }
    if (cmd.kind === 'BinaryCmd' && OPS().pipe.has(cmd.Op)) {
      const stages = this.stages(stmt);
      if (
        stages.length === 2 &&
        stages.every((s) => s.Cmd?.kind === 'CallExpr') &&
        this.piped(stages[0], stages[1])
      ) {
        for (const s of stages) this.done.add(s.pos);
        return;
      }
      const texts = stages.flatMap((s) => this.subtreeTexts(s));
      for (const s of stages) this.pipeTexts.set(s.pos, texts);
      return;
    }
    if (cmd.kind === 'CallExpr') {
      if (!this.single(stmt)) this.callOps(stmt);
      return;
    }
    // A compound statement (`{ …; }`, `( … )`, a loop) with its output in a file.
    const targets = this.targets(stmt);
    if (targets.length === 0) return;
    const text = this.printedBlock(stmt);
    if (text) {
      for (const t of targets) this.text(t.path, text, t.append);
      return;
    }
    const texts = this.textsFor(stmt);
    for (const t of targets) this.push({ op: 'filter', to: t.path.text, texts, inPlace: false });
  }

  read(file: Node): void {
    walk(file, (node: Node) => {
      if (!node) return true;
      if (node.kind === 'Stmt') this.statement(node);
      else if (node.kind === 'Assign') {
        // `F=x`, `export F=x`: later words that expand it are read with the value.
        const name = node.Name?.Value;
        const value = node.Value ? this.piece(node.Value) : null;
        if (typeof name === 'string' && value) this.shared.vars.set(name, [value]);
        else if (typeof name === 'string') this.shared.vars.delete(name);
      } else if (node.kind === 'WordIter') {
        // `for f in a b`: the variable is each item in turn.
        const name = node.Name?.Value;
        const items = ((node.Items || []) as Node[])
          .map((w) => this.piece(w))
          .filter((p): p is Piece => p !== null && p.text !== '');
        if (typeof name === 'string' && items.length > 0 && items.length <= 64)
          this.shared.vars.set(name, items);
      }
      return true;
    });
  }
}

/** The escapes `echo -e` and a printf format know that matter in a config text. */
function unescape(text: string): string {
  return text.replace(/\\([ntr\\"'])/g, (_, c: string) =>
    c === 'n' ? '\n' : c === 't' ? '\t' : c === 'r' ? '\r' : c
  );
}

/** printf's output: every conversion takes the next argument, with its flags,
 *  width and precision (`%s`, `%-20s`, `%.3s`, `%*s`, `%c`, `%d`); the format is
 *  reused while arguments remain, as printf does. A number is printed as given. */
function formatted(format: string, args: string[]): string {
  let next = 0;
  // The format's own escapes first: an argument's backslashes are its content.
  const plain = unescape(format);
  const arg = (): string => args[next++] ?? '';
  const num = (spec: string | undefined): number | null =>
    spec === undefined || spec === '' ? null : spec === '*' ? Number(arg()) || 0 : Number(spec);
  const once = (): string =>
    plain.replace(
      /%([-+ #0]*)(\*|\d*)(?:\.(\*|\d*))?([a-zA-Z%])/g,
      (whole, flags: string, width: string, precision: string | undefined, c: string) => {
        if (c === '%') return '%';
        const w = num(width);
        const p = precision === undefined ? null : (num(precision) ?? 0);
        let v = arg();
        if (c === 'b') v = unescape(v);
        else if (c === 'c') v = v.slice(0, 1);
        if ((c === 's' || c === 'b' || c === 'q') && p !== null) v = v.slice(0, p);
        if (w !== null && w > v.length && w < MAX_FILE_OPS_COMMAND)
          v = flags.includes('-') ? v.padEnd(w) : v.padStart(w);
        return /[a-zA-Z]/.test(c) ? v : whole;
      }
    );
  let out = once();
  // A format that takes no argument is printed once.
  while (next > 0 && next < args.length && out.length < MAX_FILE_OPS_COMMAND) out += once();
  return out;
}

/**
 * What the command does to files, in command order. null when the command
 * does not parse or is too large to read here: the caller reports that, it is
 * not "writes nothing".
 */
export function shellFileOps(command: string): ShellFileOps | null {
  if (command.length > MAX_FILE_OPS_COMMAND) return null;
  const f = parseShared(command);
  if (typeof f === 'symbol') return null;
  const shared: Shared = { ops: [], vars: new Map(), changesDir: false, subtreeReads: 0 };
  try {
    new Reader(command, shared, 0).read(f);
  } catch {
    return null; // too much to read, or a tree shape this reader does not know
  }
  return { ops: shared.ops, changesDir: shared.changesDir };
}
