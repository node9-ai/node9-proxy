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
  /** The files named by `--rcfile` / `--init-file`: an interactive shell runs
   *  them before anything else. */
  startup: number[];
  /** `sh -s -c CODE`: dash runs the code and then its stdin, bash the code
   *  only. `sh` may be either. */
  alsoStdin: boolean;
  /** `-i` was given. A shell that has code or a script of its own reads its
   *  startup files only then. */
  interactive: boolean;
}

/** The shells whose options this reads. fish and PowerShell have their own. */
export const POSIX_SHELLS: ReadonlySet<string> = new Set([
  'bash',
  'sh',
  'zsh',
  'dash',
  'ksh',
  'mksh',
  'ash',
]);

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
 * - zsh and ksh also take the option's name attached: `-oextendedglob`.
 * - `+c` is code and `+s` is stdin, as with a dash.
 * - A word built at run time (null) may be an option or the script. Before
 *   `-c` or `-s` was seen that is `unknown`; the caller decides.
 */
export function shellProgram(
  args: ReadonlyArray<string | null>,
  shell: string,
  from = 0
): ShellProgram {
  const attachedName = shell === 'zsh' || shell === 'ksh' || shell === 'mksh';
  const startup: number[] = [];
  let code = false;
  let stdin = false;
  let short = false;
  let interactive = false;
  let i = from;
  for (; i < args.length; i++) {
    const arg = args[i];
    if (arg === null) {
      if (code || stdin) break;
      return { kind: 'unknown', at: i, startup, alsoStdin: false, interactive };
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
      if (arg !== '--emulate' && i < args.length) startup.push(i);
      continue;
    }
    if (arg.startsWith('--') || (!short && LONG_OPTION.test(arg))) continue;
    if (!/^[-+]./.test(arg)) break;
    short = true;
    for (let k = 1; k < arg.length; k++) {
      const letter = arg[k];
      if (letter === 'o' || letter === 'O') {
        if (attachedName && letter === 'o' && k + 1 < arg.length) break;
        i++;
      } else if (letter === 'c') code = true;
      else if (letter === 's') stdin = true;
      else if (letter === 'i' && arg[0] === '-') interactive = true;
    }
  }
  if (code) {
    const alsoStdin = stdin && (shell === 'sh' || shell === 'dash' || shell === 'ash');
    return { kind: 'code', at: i, startup, alsoStdin, interactive };
  }
  const kind = stdin || i >= args.length ? 'stdin' : 'script';
  return { kind, at: i, startup, alsoStdin: false, interactive };
}

/**
 * The index of the word holding a shell's `-c` code, or -1. An unreadable word
 * before it (`bash $FLAGS -c CODE`) is taken for an option: the code is read
 * rather than missed.
 */
export function shellCodeAt(args: ReadonlyArray<string | null>, shell: string): number {
  let program = shellProgram(args, shell);
  while (program.kind === 'unknown') program = shellProgram(args, shell, program.at + 1);
  return program.kind === 'code' ? program.at : -1;
}

/** PowerShell switches that take a value, lowercase, without the dash. */
export const POWERSHELL_VALUE_FLAGS = new Set([
  'executionpolicy',
  'ep',
  'ex',
  'windowstyle',
  'w',
  'version',
  'v',
  'configurationname',
  'inputformat',
  'outputformat',
  'workingdirectory',
  'wd',
]);

/** True for a PowerShell option whose value is the next word. */
export function powershellTakesValue(shell: string, arg: string): boolean {
  return (
    (shell === 'pwsh' || shell === 'powershell') &&
    POWERSHELL_VALUE_FLAGS.has(arg.toLowerCase().replace(/^--?/, ''))
  );
}
