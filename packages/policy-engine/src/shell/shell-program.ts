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

// ── PowerShell ──────────────────────────────────────────────────────────────
// PowerShell reads its own arguments by rules a POSIX shell does not share:
// a switch may be shortened to any prefix that is long enough (`-c`, `-com`,
// `-Command`), it may start with `-`, `--`, `/` or a typographic dash, some
// switches take the next word as their value (`-WindowStyle Hidden`), and the
// first word that is not a switch is the program. Windows PowerShell
// (`powershell`) runs that word as a command, PowerShell 7 (`pwsh`) as a file.
// This is the one reading, following the host's own parser
// (CommandLineParameterParser.cs) and the about_PowerShell_exe / about_pwsh
// pages.

/** What a switch does with the words after it. */
type PowerShellSwitchKind =
  | 'switch' // takes nothing
  | 'interactive' // PowerShell 7: takes nothing; Windows PowerShell's `-i Text` is -InputFormat
  | 'value' // takes the next word
  | 'version' // Windows PowerShell: takes a version; PowerShell 7: prints and exits
  | 'info' // prints help and exits
  | 'code' // -Command, -CommandWithArgs: the rest is code
  | 'encoded' // -EncodedCommand: the next word is base64 code
  | 'file'; // -File: the next word is a script, the rest its arguments

/** Full name, shortest accepted spelling, kind. In the parser's own order:
 *  the first row that matches wins, which is what makes `-e` the encoded
 *  command and `-ex` the execution policy. */
const POWERSHELL_SWITCHES: ReadonlyArray<readonly [string, string, PowerShellSwitchKind]> = [
  ['version', 'v', 'version'],
  ['help', 'h', 'info'],
  ['?', '?', 'info'],
  ['login', 'l', 'switch'],
  ['noexit', 'noe', 'switch'],
  ['noprofile', 'nop', 'switch'],
  ['nologo', 'nol', 'switch'],
  ['noninteractive', 'noni', 'switch'],
  ['socketservermode', 'so', 'switch'],
  ['v2socketservermode', 'v2so', 'switch'],
  ['servermode', 's', 'switch'],
  ['namedpipeservermode', 'nam', 'switch'],
  ['sshservermode', 'sshs', 'switch'],
  ['noprofileloadtime', 'noprofileloadtime', 'switch'],
  ['interactive', 'i', 'interactive'],
  ['importsystemmodules', 'imp', 'switch'],
  ['configurationfile', 'configurationfile', 'value'],
  ['configurationname', 'config', 'value'],
  ['custompipename', 'cus', 'value'],
  ['commandwithargs', 'commandwithargs', 'code'],
  ['cwa', 'cwa', 'code'],
  ['command', 'c', 'code'],
  ['windowstyle', 'w', 'value'],
  ['file', 'f', 'file'],
  ['outputformat', 'o', 'value'],
  ['of', 'o', 'value'],
  ['inputformat', 'inp', 'value'],
  ['if', 'if', 'value'],
  ['executionpolicy', 'ex', 'value'],
  ['ep', 'ep', 'value'],
  ['encodedcommand', 'e', 'encoded'],
  ['ec', 'e', 'encoded'],
  ['encodedarguments', 'encodeda', 'value'],
  ['ea', 'ea', 'value'],
  ['settingsfile', 'settings', 'value'],
  ['psconsolefile', 'psc', 'value'],
  ['sta', 'sta', 'switch'],
  ['mta', 'mta', 'switch'],
  ['workingdirectory', 'wo', 'value'],
  ['wd', 'wd', 'value'],
  ['removeworkingdirectorytrailingcharacter', 'removeworkingdirectorytrailingcharacter', 'switch'],
];

/** `-`, en dash, em dash, horizontal bar: PowerShell takes each as a dash. */
const POWERSHELL_DASHES = '-\u2013\u2014\u2015';

/** True for `powershell` / `pwsh`, with or without `.exe`, any case. */
export function isPowerShell(name: string): boolean {
  return /^(?:powershell|pwsh)(?:\.exe)?$/i.test(name);
}

/**
 * The switch an argument word spells. `unknown` for a dash word that names no
 * switch PowerShell has; null for a word that is not a switch: no dash, a
 * bare `-`, or a `/` word that names none (`/home/u/build.ps1` is a path).
 */
export function powershellSwitch(arg: string): PowerShellSwitchKind | 'unknown' | null {
  const word = arg.trim();
  const first = word[0];
  if (first === undefined) return null;
  const dash = POWERSHELL_DASHES.includes(first);
  if (!dash && first !== '/') return null;
  let key = word.slice(1);
  if (dash && key[0] === first) key = key.slice(1); // `--command`
  key = key.toLowerCase();
  // A bare `-` is stdin for -Command / -File, never a switch.
  if (key === '') return null;
  for (const [name, shortest, kind] of POWERSHELL_SWITCHES) {
    if (key.length >= shortest.length && name.startsWith(key)) return kind;
  }
  return dash ? 'unknown' : null;
}

/** Where PowerShell takes its program from. */
export interface PowerShellProgram {
  /**
   * - `code`: `-Command` text, the words from `at` on, joined by a space.
   * - `encoded`: `-EncodedCommand`; the base64 text is `args[at]`.
   * - `script`: the file at `args[at]`; what follows is the script's own.
   * - `stdin`: commands come from stdin. `explicit` when the command line
   *   says so (`-Command -`, `-File -`), otherwise nothing else was named.
   * - `none`: only `-Version` or `-Help`: nothing runs.
   */
  kind: 'code' | 'encoded' | 'script' | 'stdin' | 'none';
  at: number;
  explicit?: boolean;
}

/** A first word that names a script file, for Windows PowerShell's default.
 *  Path characters only: `iex(x);a.ps1` ends the same way and is code. */
const POWERSHELL_SCRIPT_WORD = /^[\w.\-/\\:~]+\.ps1$/i;

/**
 * Reads PowerShell's own arguments, the words after `powershell` / `pwsh`.
 *
 * - A switch is matched by prefix, as PowerShell does; a switch that takes a
 *   value takes the next word, whatever it is.
 * - `-File` ends the reading: the words after the file are the script's.
 * - A word that is not a switch is the program. `powershell` runs it as a
 *   command (so it is code, unless it is one word naming a `.ps1` file);
 *   `pwsh` runs it as a file.
 * - A switch PowerShell does not have: `powershell` takes it for the start of
 *   a command. `pwsh` takes it for a file name and fails, so the reading goes
 *   on, and a code switch after it still counts: a switch added in a later
 *   version must not hide the code that follows it.
 * - A word built at run time (null) where the program may stand is what
 *   that host runs there: a file for `pwsh`, a command for `powershell`. As
 *   the value of a switch it is only that value.
 */
export function powershellProgram(
  args: ReadonlyArray<string | null>,
  shell: string
): PowerShellProgram {
  const windows = /^powershell/i.test(shell);
  let unknown = -1;
  let info = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    // A word built at run time where the program may stand. `pwsh` runs it as
    // a file, as every other interpreter does (`pwsh "$SCRIPT" -c Release`).
    // `powershell` runs it as a command: code nobody can read here.
    if (arg === null) return { kind: windows ? 'code' : 'script', at: i };
    if (arg.trim() === '') continue;
    const kind = powershellSwitch(arg);
    if (kind === null) {
      // `pwsh -` is `-File -`; Windows PowerShell reads `-` as `-Command -`.
      if (arg.trim() === '-') return { kind: 'stdin', at: i, explicit: true };
      // After a switch PowerShell 7 does not have, this may be its value.
      if (unknown >= 0) continue;
      if (!windows || POWERSHELL_SCRIPT_WORD.test(arg.trim())) return { kind: 'script', at: i };
      return { kind: 'code', at: i };
    }
    if (kind === 'unknown') {
      if (windows) return { kind: 'code', at: i };
      if (unknown < 0) unknown = i;
      continue;
    }
    if (kind === 'switch') continue;
    if (kind === 'interactive') {
      if (windows && /^(?:text|xml)$/i.test(args[i + 1] ?? '')) i++;
      continue;
    }
    if (kind === 'info') {
      info = true;
      continue;
    }
    if (kind === 'version') {
      info = true;
      if (/^\d+(?:\.\d+)*$/.test(args[i + 1] ?? '')) {
        // `powershell -Version 2.0 -Command …` picks the engine and goes on.
        info = false;
        i++;
      }
      continue;
    }
    if (kind === 'value') {
      i++;
      continue;
    }
    const next = args[i + 1];
    if (next !== undefined && next !== null && next.trim() === '-' && kind !== 'encoded')
      return { kind: 'stdin', at: i + 1, explicit: true };
    if (kind === 'file') return { kind: 'script', at: i + 1 };
    return { kind, at: i + 1 };
  }
  if (unknown >= 0) return { kind: 'script', at: unknown };
  return info ? { kind: 'none', at: args.length } : { kind: 'stdin', at: args.length };
}

/** True for a PowerShell switch whose value is the next word. */
export function powershellTakesValue(shell: string, arg: string): boolean {
  if (!isPowerShell(shell)) return false;
  const kind = powershellSwitch(arg);
  return kind === 'value' || kind === 'version';
}

// ── cmd ─────────────────────────────────────────────────────────────────────

/** One switch of a cmd switch word: `/d`, `/e:on`. A word may hold several
 *  (`/d/s/c`), and Git Bash rewrites a word that starts with one slash as a
 *  path, so the slash is doubled there (`//c`). */
const CMD_SWITCH = /(\/{1,2}[a-z])(?::[^/\s]*)?/giy;
/** `/c` and `/k` run the rest of the line; `/r` is `/c` under an older name. */
const CMD_RUN_LETTER = /[ckr]$/i;

/**
 * The words `cmd [/d] [/s] /c WORD…` runs, the words after `cmd`. cmd takes
 * everything after the run switch as the command, also when it is written
 * onto the switch (`/cdir`). Null when no run switch is given, when a word
 * before it is not made of cmd's switches, or when nothing follows it.
 */
export function cmdCommandWords(args: ReadonlyArray<string | null>): (string | null)[] | null {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === null || arg === '') return null;
    // One pass over the word by position: no slice per switch.
    CMD_SWITCH.lastIndex = 0;
    let at = 0;
    while (at < arg.length) {
      CMD_SWITCH.lastIndex = at;
      const m = CMD_SWITCH.exec(arg);
      if (m === null) return null;
      if (CMD_RUN_LETTER.test(m[1])) {
        const glued = arg.slice(at + m[1].length);
        const rest = args.slice(i + 1);
        if (glued !== '') return [glued, ...rest];
        return rest.length > 0 ? rest : null;
      }
      at = CMD_SWITCH.lastIndex;
    }
  }
  return null;
}
