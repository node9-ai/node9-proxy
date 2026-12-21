// packages/policy-engine/src/shell/write-then-run.ts
// A file one command writes and then runs is the same as piping the writer
// into the interpreter: `echo B64 | base64 -d > f && sh f` runs what
// `echo B64 | base64 -d | sh` runs, and `curl -o f URL && sh f` what
// `curl URL | sh` runs. The pipe forms are judged (the dynamic-execution
// review, the remote-script check); this reads the file forms the same way.
//
// Only a file whose bytes the command does not show counts: a download, the
// output of a decoder, or text built from a variable, a substitution or
// escapes. A file written from literal text (`cat > f <<EOF`, `echo 'ls' > f`)
// carries its script in the command, as `sh <<EOF` does. A copy or an edit of
// a file already on disk (`cp`, `sed`, `cat file`) does not count: running the
// result is like running that file, which needs no review either.
//
// Within one command only: a file written by one call and run by a later one
// is not followed here.

/* eslint-disable @typescript-eslint/no-explicit-any -- mvdan-sh nodes are untyped */
import {
  baseWord,
  DOWNLOAD_CMDS,
  eachStdinScript,
  MAX_UNWRAP_DEPTH,
  parseShared,
  resolveWordLiteral,
  SHELL_INTERPRETERS,
  unwrapCommandHead,
} from './index';
import { lazy } from './mvdan';
import { POSIX_SHELLS, shellProgram } from './shell-program';
import { walk } from './plain-tree';

export type WrittenSource = 'download' | 'unseen';

/** Interpreters that run a script file named as an operand. Built on first
 *  use: this module and ./index import each other. */
const SCRIPT_RUNNERS = lazy(
  () =>
    new Set([
      ...SHELL_INTERPRETERS,
      ...['python', 'python2', 'python3', 'pypy', 'pypy3', 'node', 'perl', 'ruby', 'php'],
      ...['bun', 'deno', 'tsx', 'ts-node'],
    ])
);
/** The runner family of a program name: `python3.12` is `python3`. */
function runnerOf(verb: string): string | null {
  if (SCRIPT_RUNNERS().has(verb)) return verb;
  const m = /^(python[23]?|pypy3?|perl|ruby|php|node)[\d.]+$/.exec(verb);
  return m ? m[1] : null;
}
/** Per interpreter family: the flags after which it runs inline code or a
 *  module (no file), and the flags that take the next word as their value. */
const SHELL_FLAGS = { inline: ['-c'], value: ['-o', '-O', '+o', '+O', '--rcfile', '--init-file'] };
/** Does a word name inline code: the flag itself, or a short bundle holding
 *  its letter (`bash -ec 'x'`). */
function isInline(w: string, flags: { inline: string[] }): boolean {
  if (flags.inline.includes(w)) return true;
  if (!/^-[A-Za-z]{2,}$/.test(w)) return false;
  return flags.inline.some((f) => /^-[A-Za-z]$/.test(f) && w.includes(f[1]));
}
/** Does a word take the next word as its value: the flag itself, or a short
 *  bundle ending in its letter (`bash -euo pipefail`). */
function takesValue(w: string, flags: { value: string[] }): boolean {
  if (flags.value.includes(w)) return true;
  if (!/^[-+][A-Za-z]{2,}$/.test(w)) return false;
  return flags.value.includes(w[0] + w[w.length - 1]);
}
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
  const input = new Set<number>();
  const inOp = redir('x <y');
  if (inOp !== null) input.add(inOp);
  const pipes = new Set<number>();
  for (const src of ['a | b', 'a |& b']) {
    const n = op(src, (f) => f.Stmts[0].Cmd.Op as number);
    if (n !== null) pipes.add(n);
  }
  return { out, input, pipes };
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

/** Short options of curl and wget that take a value (`-X POST`, `-XPOST`). */
const CURL_VALUE_LETTERS = 'XHdbcuAeFTwxmrEKoQtUyYzC';
const WGET_VALUE_LETTERS = 'oaeiBtOTwQPUlADRIXY';

/** Where a download command saves, or [] when it writes to stdout. */
function downloadTargets(verb: string, args: (string | null)[]): string[] {
  const out: (string | null)[] = [];
  const urls: string[] = [];
  let remote = verb === 'wget';
  let dir: string | null = null;
  const letters = verb === 'curl' ? CURL_VALUE_LETTERS : WGET_VALUE_LETTERS;
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null) continue;
    const next = (): string | null => args[++i] ?? null;
    if (verb === 'curl' && (w === '--output' || w.startsWith('--output='))) {
      out.push(w === '--output' ? next() : w.slice('--output='.length));
    } else if (verb === 'curl' && (w === '--output-dir' || w.startsWith('--output-dir='))) {
      dir = w === '--output-dir' ? next() : w.slice('--output-dir='.length);
    } else if (verb === 'curl' && (w === '--remote-name' || w === '--remote-name-all')) {
      remote = true;
    } else if (
      verb === 'wget' &&
      (w === '--output-document' || w.startsWith('--output-document='))
    ) {
      out.push(w === '--output-document' ? next() : w.slice('--output-document='.length));
    } else if (
      verb === 'wget' &&
      (w === '--directory-prefix' || w.startsWith('--directory-prefix='))
    ) {
      dir = w === '--directory-prefix' ? next() : w.slice('--directory-prefix='.length);
    } else if (/^-[A-Za-z]/.test(w) && !w.startsWith('--')) {
      // A bundle of short options, read letter by letter: a value letter
      // takes the rest of the word or the next one (`-sSLo f`, `-XPOST`).
      for (let k = 1; k < w.length; k++) {
        const ch = w[k];
        if (ch === 'O' && verb === 'curl') {
          remote = true;
          continue;
        }
        if (!letters.includes(ch)) continue;
        const value = k + 1 < w.length ? w.slice(k + 1) : next();
        if ((verb === 'curl' && ch === 'o') || (verb === 'wget' && ch === 'O')) out.push(value);
        if (verb === 'wget' && ch === 'P') dir = value;
        break;
      }
    } else if (!w.startsWith('-')) urls.push(w);
  }
  const named =
    out.length > 0
      ? out.filter((t): t is string => t !== null && t !== '-')
      : remote
        ? urls.map(remoteName).filter((n): n is string => n !== null)
        : [];
  return named.map((n) => (dir && !n.startsWith('/') ? `${dir}/${n}` : n));
}

/** Files a decoder writes through its own option or operand, not stdout:
 *  `xxd -r in out`, `openssl … -out f`, `base64 -o f` (macOS), and the
 *  file `gunzip f.gz` leaves (`f`). */
function decoderTargets(verb: string, args: (string | null)[]): string[] {
  const out: string[] = [];
  const positional: string[] = [];
  let toStdout = false;
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null) continue;
    if (
      (verb === 'openssl' && w === '-out') ||
      ((verb === 'base64' || verb === 'base32') && (w === '-o' || w === '--output'))
    ) {
      const v = args[++i];
      if (v) out.push(v);
    } else if (w === '-c' || w === '--stdout' || w === '--to-stdout') toStdout = true;
    else if (verb === 'xxd' && /^-[cglsonC]$/.test(w)) i++;
    else if (!w.startsWith('-') || w === '-') positional.push(w);
  }
  // xxd [options] [infile [outfile]]
  if (verb === 'xxd' && positional.length >= 2 && positional[1] !== '-') out.push(positional[1]);
  if (
    !toStdout &&
    [
      'gunzip',
      'gzip',
      'unxz',
      'xz',
      'bunzip2',
      'bzip2',
      'unzstd',
      'zstd',
      'unlzma',
      'lzma',
    ].includes(verb)
  ) {
    for (const p of positional) {
      const m = /^(.+)\.(gz|xz|bz2|zst|lzma|z)$/i.exec(p);
      if (m) out.push(m[1]);
    }
  }
  return out;
}

/**
 * The strongest source of a file this command writes and then runs, or null.
 * `download` when the file came from the network, `unseen` when its bytes
 * came from anywhere else the command text does not show.
 */
export function writtenThenRun(command: string, depth = 0): WrittenSource | null {
  const f = parseShared(command);
  if (typeof f === 'symbol') return null;
  // The gate asks twice per command (the dynamic-exec check and the policy's
  // remote-script check); the shared parse is the same object both times.
  if (CACHE.has(f)) return CACHE.get(f) ?? null;
  let out = readWrittenThenRun(command, f);
  // `bash <<EOF`: the script may write a file and run it as well.
  if (depth < MAX_UNWRAP_DEPTH)
    eachStdinScript(command, (code) => {
      if (out !== 'download') out = writtenThenRun(code, depth + 1) ?? out;
    });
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
      if (node.kind !== 'Stmt' || !node.Cmd) return true;
      if (node.Cmd.kind !== 'CallExpr') {
        // `{ …; } > f`, `( … ) > f`: the group's output is what its calls write.
        const kind = stronger(producerOf(node.Cmd), fedBy.get(node));
        if (kind !== 'plain') {
          for (const r of node.Redirs || []) {
            if (ops.out.has(r.Op) && r.Word) record(keyOf(r.Word), kind);
          }
        }
        return true;
      }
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
      const runner = runnerOf(verb);

      // Runs first: `sh f > f.log` runs f as it was before this statement.
      const runs: any[] = [];
      if (args[head] && (program === null || program.includes('/'))) runs.push(args[head]);
      if (verb === '.' || verb === 'source') {
        if (operandNodes[0]) runs.push(operandNodes[0]);
      } else if (runner !== null) {
        // The script is the first operand that is not an option; the rest are
        // its arguments. Inline code and `-m` run no file; with no script
        // operand, or `-`/`-s`, the script is read from stdin (`sh < f`).
        const flags = RUNNER_FLAGS[runner] ?? SHELL_FLAGS;
        let script = false;
        let inline = false;
        let k = 0;
        if (POSIX_SHELLS.has(runner)) {
          const program = shellProgram(operands, runner);
          inline = program.kind === 'code';
          script = program.kind === 'script' || program.kind === 'unknown';
          if (script) runs.push(operandNodes[program.at]);
          // `bash --rcfile f` runs f first, but `bash --rcfile f x.sh` does not.
          if (program.interactive || program.kind === 'stdin')
            for (const at of program.startup) runs.push(operandNodes[at]);
          k = operands.length;
        }
        // `bun run f`, `deno run f`.
        if ((runner === 'bun' || runner === 'deno') && operands[0] === 'run') k = 1;
        for (; k < operands.length; k++) {
          const w = operands[k];
          if (w === '-' || w === '-s') break;
          if (w !== null && isInline(w, flags)) {
            inline = true;
            break;
          }
          if (w !== null && takesValue(w, flags)) {
            k++; // its value is not the script
            continue;
          }
          if (w !== null && (w.startsWith('-') || w.startsWith('+'))) continue;
          runs.push(operandNodes[k]);
          script = true;
          break;
        }
        if (!script && !inline) {
          for (const r of redirs) if (ops.input.has(r.Op) && r.Word && !r.Hdoc) runs.push(r.Word);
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
      if (DECODERS.has(verb)) {
        for (const t of decoderTargets(verb, operands))
          record(norm(t), stronger('unseen', fed) as WrittenSource);
      }
      return true;
    });
  } catch {
    return null;
  }
  return result;
}
