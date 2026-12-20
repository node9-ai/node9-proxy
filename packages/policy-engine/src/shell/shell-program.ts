// What a POSIX shell runs, read from its own argument words.
//
// Several checks ask this: is the program on stdin (`... | bash`,
// `bash <<EOF`), which word is the `-c` code, which word is the script file.
// Each had its own short scan, and they disagreed on ordinary spellings:
// `bash -euo pipefail <<EOF` took `pipefail` for a script file, and
// `bash ./deploy.sh -c X` took the script's own `-c` for the shell's. This is
// the one reading, following bash(1) and checked against bash and dash.

/** Where a shell takes its program from. `at` indexes the argument words: the
 *  code for `code`, the file for `script`, the unreadable word for `unknown`. */
export interface ShellProgram {
  kind: 'stdin' | 'code' | 'script' | 'unknown';
  at: number;
}

/** The shells whose options this reads. fish and PowerShell have their own. */
export const POSIX_SHELLS: ReadonlySet<string> = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh']);

// bash takes its long options with one dash or two, before any short option.
// One that is a name here must not be read as a cluster of letters: `-norc`
// holds a `c` and an `o`.
const LONG_OPTION =
  /^--?(?:debug|debugger|dump-po-strings|dump-strings|help|login|noediting|noprofile|norc|posix|pretty-print|restricted|verbose|version|wordexp)$/;
const LONG_VALUE_OPTION = /^(?:--?(?:rcfile|init-file)|--emulate)$/;

/**
 * Reads a shell's options from `args[from]` on.
 *
 * - An `o` or `O` in a cluster takes a word each: `-euo pipefail`, `+o posix`.
 * - With `-c` the code is the first word after ALL the options, so
 *   `-c -e CODE`, `-c -- CODE` and `-oc pipefail CODE` are read.
 * - The first word that is not an option is the script; what follows is the
 *   script's own. `-s` keeps the program on stdin whatever follows.
 * - A word built at run time (null) may be an option or the script. Before
 *   `-c` or `-s` was seen that is `unknown`; the caller decides.
 */
export function shellProgram(args: ReadonlyArray<string | null>, from = 0): ShellProgram {
  let code = false;
  let stdin = false;
  let short = false;
  let i = from;
  for (; i < args.length; i++) {
    const arg = args[i];
    if (arg === null) {
      if (code || stdin) break;
      return { kind: 'unknown', at: i };
    }
    if (arg === '-' || arg === '--') {
      i++;
      break;
    }
    if (arg === '--command') {
      code = true;
      continue;
    }
    if (!short && LONG_VALUE_OPTION.test(arg)) {
      i++;
      continue;
    }
    if (arg.startsWith('--') || (!short && LONG_OPTION.test(arg))) continue;
    if (!/^[-+]./.test(arg)) break;
    short = true;
    for (const letter of arg.slice(1)) {
      if (letter === 'o' || letter === 'O') i++;
      else if (arg[0] === '-' && letter === 'c') code = true;
      else if (arg[0] === '-' && letter === 's') stdin = true;
    }
  }
  if (code) return { kind: 'code', at: i };
  if (stdin || i >= args.length) return { kind: 'stdin', at: i };
  return { kind: 'script', at: i };
}

/**
 * The index of the word holding a shell's `-c` code, or -1. An unreadable word
 * before it (`bash $FLAGS -c CODE`) is taken for an option: the code is read
 * rather than missed.
 */
export function shellCodeAt(args: ReadonlyArray<string | null>): number {
  let program = shellProgram(args);
  while (program.kind === 'unknown') program = shellProgram(args, program.at + 1);
  return program.kind === 'code' ? program.at : -1;
}
