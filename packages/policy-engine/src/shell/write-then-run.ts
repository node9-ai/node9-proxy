// packages/policy-engine/src/shell/write-then-run.ts
// A file one command writes and then runs is the same as piping the writer
// into the interpreter: `echo B64 | base64 -d > f && sh f` runs what
// `echo B64 | base64 -d | sh` runs, and `curl -o f URL && sh f` what
// `curl URL | sh` runs. The pipe forms are judged (the dynamic-execution
// review, the remote-script check); this reads the file forms the same way.
//
// Only a file whose bytes the command does not show counts: a download, a
// decoder, a copy, or a value from a variable or a substitution. A file
// written from literal text (`cat > f <<EOF`, `echo 'ls' > f`) carries its
// script in the command, as `sh <<EOF` does.
//
// Within one command only: a file written by one call and run by a later one
// is not followed here.

/* eslint-disable @typescript-eslint/no-explicit-any -- mvdan-sh nodes are untyped */
import {
  baseWord,
  DOWNLOAD_CMDS,
  parseShared,
  resolveWordLiteral,
  SHELL_INTERPRETERS,
  unwrapCommandHead,
} from './index';
import { lazy } from './mvdan';
import { walk } from './plain-tree';

export type WrittenSource = 'download' | 'unseen';

/** Interpreters that run a script file named as an operand. Built on first
 *  use: this module and ./index import each other. */
const SCRIPT_RUNNERS = lazy(
  () =>
    new Set([...SHELL_INTERPRETERS, 'python', 'python2', 'python3', 'node', 'perl', 'ruby', 'php'])
);
/** Per interpreter family: the flags after which it runs inline code or a
 *  module (no file), and the flags that take the next word as their value. */
const SHELL_FLAGS = { inline: ['-c'], value: ['-o', '-O', '+o', '+O', '--rcfile', '--init-file'] };
const RUNNER_FLAGS: Record<string, { inline: string[]; value: string[] }> = {
  python: { inline: ['-c', '-m'], value: ['-W', '-X', '-Q'] },
  python2: { inline: ['-c', '-m'], value: ['-W', '-X', '-Q'] },
  python3: { inline: ['-c', '-m'], value: ['-W', '-X', '-Q'] },
  node: {
    inline: ['-e', '--eval', '-p', '--print'],
    value: ['-r', '--require', '--import', '--loader', '-C', '--conditions'],
  },
  perl: { inline: ['-e', '-E'], value: ['-I', '-M', '-m'] },
  ruby: { inline: ['-e'], value: ['-I', '-r'] },
  php: { inline: ['-r'], value: ['-c', '-d', '-z'] },
};
/** Writers whose operands are the text written. */
const LITERAL_WRITERS = new Set(['echo', 'printf', ':', 'true']);
/** Programs that turn text the command carries into other bytes: what they
 *  write cannot be read from the command. A copy or an edit of a file on disk
 *  (`cp`, `sed`, `cat file`) is not one: running the result is like running
 *  the file, which needs no review either. */
const DECODERS = new Set([
  ...['base64', 'base32', 'basenc', 'xxd', 'uudecode', 'openssl', 'gpg'],
  ...['gunzip', 'gzip', 'zcat', 'bunzip2', 'bzip2', 'bzcat', 'xz', 'unxz', 'xzcat'],
  ...['lzma', 'unlzma', 'zstd', 'unzstd', 'zstdcat', 'brotli', 'lz4', 'unzip', 'tar', '7z'],
  ...['tr', 'rev', 'iconv'],
]);
/** A backslash escape a literal writer expands (`printf '\x72\x6d'`). */
const ESCAPE_RE = /\\(?:x[0-9a-fA-F]|u[0-9a-fA-F]|U[0-9a-fA-F]|[0-7])/;

type Producer = WrittenSource | 'plain';

/** What one call writes to its output, by its program and words. */
function producerKind(verb: string, operands: (string | null)[]): Producer {
  if (DOWNLOAD_CMDS.has(verb)) return 'download';
  if (DECODERS.has(verb)) return 'unseen';
  if (LITERAL_WRITERS.has(verb)) {
    if (operands.some((w) => w === null || ESCAPE_RE.test(w))) return 'unseen';
  }
  return 'plain';
}

function stronger(a: Producer, b: Producer | undefined): Producer {
  if (a === 'download' || b === 'download') return 'download';
  if (a === 'unseen' || b === 'unseen') return 'unseen';
  return 'plain';
}

/** mvdan's operator numbers, read off the parser on first use (fw#425). */
const OPS = lazy(() => {
  const op = (src: string, pick: (f: any) => number): number | null => {
    try {
      return pick(parseShared(src));
    } catch {
      return null;
    }
  };
  const redir = (src: string) => op(src, (f) => f.Stmts[0].Redirs[0].Op as number);
  const out = new Set<number>();
  for (const src of ['x >y', 'x >>y', 'x >|y', 'x &>y', 'x &>>y']) {
    const n = redir(src);
    if (n !== null) out.add(n);
  }
  const pipes = new Set<number>();
  for (const src of ['a | b', 'a |& b']) {
    const n = op(src, (f) => f.Stmts[0].Cmd.Op as number);
    if (n !== null) pipes.add(n);
  }
  return { out, pipes };
});

/** The path a word names, compared spelling-insensitively: `./a//b` is `a/b`. */
function norm(p: string): string {
  const abs = p.startsWith('/');
  const parts: string[] = [];
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..' && parts.length > 0 && parts[parts.length - 1] !== '..') parts.pop();
    else parts.push(seg);
  }
  return (abs ? '/' : '') + parts.join('/');
}

/** The file name a download saves under when none is given (`wget URL`, `curl -O URL`). */
function remoteName(url: string): string | null {
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*\/([^?#]*)/i.exec(url);
  if (!m) return null;
  const base = m[1].split('/').pop() ?? '';
  return base ? base : null;
}

/** Where a download command saves, or [] when it writes to stdout. */
function downloadTargets(verb: string, args: (string | null)[]): (string | null)[] {
  const out: (string | null)[] = [];
  const urls: string[] = [];
  let remote = verb === 'wget';
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null) continue;
    const valueOf = (rest: string): string | null => (rest !== '' ? rest : (args[++i] ?? null));
    if (verb === 'curl') {
      if (w === '--output') out.push(valueOf(''));
      else if (w.startsWith('--output=')) out.push(w.slice('--output='.length));
      else if (w === '--remote-name' || w === '--remote-name-all') remote = true;
      else if (/^-[A-Za-z]/.test(w) && !w.startsWith('--')) {
        // A bundle (`-sSLo f`, `-sLO`): `o` takes the rest or the next word.
        const o = w.search(/o/);
        const big = w.search(/O/);
        if (big > 0 && (o < 0 || big < o)) remote = true;
        if (o > 0) out.push(valueOf(w.slice(o + 1)));
      } else if (!w.startsWith('-')) urls.push(w);
    } else if (verb === 'wget') {
      if (w === '--output-document') out.push(valueOf(''));
      else if (w.startsWith('--output-document=')) out.push(w.slice('--output-document='.length));
      else if (/^-[A-Za-z]*O/.test(w)) {
        // `-O f`, `-Of`, `-qO f`, `-qO-` (stdout).
        out.push(valueOf(w.slice(w.indexOf('O') + 1)));
      } else if (!w.startsWith('-')) urls.push(w);
    }
  }
  if (out.length > 0) return out.filter((t) => t !== '-' && t !== null);
  if (!remote) return [];
  return urls.map(remoteName).filter((n): n is string => n !== null);
}

/**
 * The strongest source of a file this command writes and then runs, or null.
 * `download` when the file came from the network, `unseen` when its bytes
 * came from anywhere else the command text does not show.
 */
export function writtenThenRun(command: string): WrittenSource | null {
  const f = parseShared(command);
  if (typeof f === 'symbol') return null;
  // The gate asks twice per command (the dynamic-exec check and the policy's
  // remote-script check); the shared parse is the same object both times.
  if (CACHE.has(f)) return CACHE.get(f) ?? null;
  const out = readWrittenThenRun(command, f);
  CACHE.set(f, out);
  return out;
}

const CACHE = new WeakMap<object, WrittenSource | null>();

function readWrittenThenRun(command: string, f: any): WrittenSource | null {
  const ops = OPS();
  // Files written so far, by key: the normalized path of a literal word, or
  // the spelling of a word with an expansion (`"$D/run.sh"`), which matches
  // only the same spelling.
  const written = new Map<string, WrittenSource>();
  let bytes: Uint8Array | null = null;
  const keyOf = (word: any): string => {
    const literal = resolveWordLiteral(word);
    if (literal !== null) return norm(literal);
    bytes ??= new TextEncoder().encode(command);
    return '$' + new TextDecoder().decode(bytes.subarray(word.pos, word.end));
  };
  // Statements fed by a pipe, with what feeds them.
  const fedBy = new WeakMap<object, Producer>();
  let result: WrittenSource | null = null;
  const ran = (src: WrittenSource): void => {
    if (result !== 'download') result = src;
  };
  const record = (key: string, src: WrittenSource): void => {
    if (written.get(key) !== 'download') written.set(key, src);
  };

  // What a pipeline's left side produces: the strongest of its calls.
  const producerOf = (node: any): Producer => {
    let out: Producer = 'plain';
    walk(node, (x: any) => {
      if (x?.kind !== 'CallExpr') return true;
      const words = (x.Args || []).map((a: any) => resolveWordLiteral(a));
      const head = unwrapCommandHead(words);
      out = stronger(out, producerKind(baseWord(words[head]), words.slice(head + 1)));
      return true;
    });
    return out;
  };

  try {
    walk(f, (node: any) => {
      if (!node || result === 'download') return false;
      if (node.kind === 'BinaryCmd' && ops.pipes.has(node.Op) && node.Y) {
        fedBy.set(node.Y, producerOf(node.X));
        return true;
      }
      if (node.kind !== 'Stmt' || !node.Cmd || node.Cmd.kind !== 'CallExpr') return true;
      const args: any[] = node.Cmd.Args || [];
      const words: (string | null)[] = args.map((a) => resolveWordLiteral(a));
      if (words.length === 0) return true;
      const head = unwrapCommandHead(words);
      const program = words[head] ?? null;
      const verb = baseWord(program);
      const operands = words.slice(head + 1);
      const operandNodes = args.slice(head + 1);
      const redirs: any[] = node.Redirs || [];
      const fed = fedBy.get(node);

      // Runs first: `sh f > f.log` runs f as it was before this statement.
      const runs: any[] = [];
      if (args[head] && (program === null || program.includes('/'))) runs.push(args[head]);
      if (verb === '.' || verb === 'source') {
        if (operandNodes[0]) runs.push(operandNodes[0]);
      } else if (SCRIPT_RUNNERS().has(verb)) {
        // The script is the first operand that is not an option; the rest are
        // its arguments. `-` (stdin), inline code and `-m` run no file.
        for (let k = 0; k < operands.length; k++) {
          const w = operands[k];
          const flags = RUNNER_FLAGS[verb] ?? SHELL_FLAGS;
          if (w === '-' || (w !== null && flags.inline.includes(w))) break;
          if (w !== null && flags.value.includes(w)) {
            k++; // its value is not the script
            continue;
          }
          if (w !== null && (w.startsWith('-') || w.startsWith('+'))) continue;
          runs.push(operandNodes[k]);
          break;
        }
      }
      for (const w of runs) {
        const src = written.get(keyOf(w));
        if (src) ran(src);
      }

      // Then what this statement writes.
      const kind = stronger(producerKind(verb, operands), fed);
      const source: WrittenSource | null = kind === 'plain' ? null : kind;
      if (source !== null) {
        for (const r of redirs) {
          if (!ops.out.has(r.Op) || !r.Word) continue;
          record(keyOf(r.Word), source);
        }
        if (verb === 'tee') {
          operandNodes.forEach((n, k) => {
            if (!operands[k]?.startsWith('-')) record(keyOf(n), source);
          });
        }
      }
      if (DOWNLOAD_CMDS.has(verb)) {
        for (const t of downloadTargets(verb, operands))
          if (t !== null) record(norm(t), 'download');
      }
      return true;
    });
  } catch {
    return null;
  }
  return result;
}
