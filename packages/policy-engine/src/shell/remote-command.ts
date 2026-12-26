// packages/policy-engine/src/shell/remote-command.ts
// The command a simple command runs on ANOTHER machine.
//
//   ssh [OPTIONS] DESTINATION COMMAND...     (also behind sshpass or a wrapper)
//   ssh DESTINATION 'bash -s' <<EOF ... EOF  (the script a remote shell reads)
//   ssh DESTINATION <<EOF ... EOF            (the login shell reads it)
//   echo SCRIPT | ssh DESTINATION bash       (the same script through a pipe)
//   ssh DESTINATION "$(cat <<EOF ... EOF)"   (the command as a substitution)
//   slogin, autossh, mosh, plink, tailscale ssh, tsh ssh, vagrant ssh -c,
//   az ssh vm -- COMMAND
//   gcloud compute ssh VM --command=COMMAND, doctl compute ssh --ssh-command,
//   fly ssh console -C, ansible PATTERN -a COMMAND, rsync --rsync-path=COMMAND
//
// A command for the other machine whose text this command does not hold (it
// comes out of a file, another program or a variable) cannot be read here:
// remoteCodeUnseen says so and the host asks. That includes a script file
// handed to a remote shell (`ssh HOST bash < deploy.sh`): the file is one of
// this machine's, and what it holds runs on the other.
//
// ssh joins the words after the destination with spaces and the shell on the
// other machine parses the result, so what runs there is a line of shell code,
// like the code word of `sh -c`, and not a list of words.
//
// Who reads it. A check about what a command DOES means the same on the other
// machine: a delete, destructive SQL, a forced push, a service stopped, the
// machine powered off. Those ask for these lines by name (remoteCommands). A
// check about THIS machine's files, addresses and packages does not: the paths
// on the line belong to the other machine. That is why the remote line is not
// a command slot (commandSlotPayload), which every check reads.
//
// The commands ssh runs on this machine (`-o ProxyCommand=...`) are ordinary
// command slots (sshLocalCommands).

/* eslint-disable @typescript-eslint/no-explicit-any -- mvdan-sh nodes are untyped */
import {
  PARSE_FAIL,
  baseWord,
  isPipeOp,
  nestedCommands,
  parseShared,
  resolveWordLiteral,
  shellReadsStdin,
  unreadSyntaxOf,
  unwrapCommandHead,
  walkCommandScope,
} from './index';
import { SSH_VALUE_OPTION_LETTERS } from '../policy/flag-tables';
import {
  UNRESOLVED_PART,
  descriptorOfPath,
  redirectedScript,
  stdinReadWord,
  stdinRedirect,
  textOnDescriptor,
  textWithUnknowns,
  type ReadWord,
} from './stdin-script';
import { shellFileOps } from './text-writes';

/** Remote lines read out of one command, and hops followed inside a line. */
const MAX_REMOTE_LINES = 32;
const MAX_REMOTE_DEPTH = 3;

/** A cheap test for "this text may run a command on another machine", before
 *  any walk: ssh and the programs named like it, and the ones that are not
 *  (mosh, plink, rsync, ansible). It reads the text with quotes, escapes and
 *  line ends dropped, so `s"s"h` wakes it, and `$'...'` can spell any letter by
 *  its code. */
export const mayRunRemote = (command: string): boolean =>
  command.includes("$'") ||
  /ssh|slogin|mosh|plink|rsync|ansible/i.test(command.replace(/[\\'"^\n]/g, ''));

/** The same for "this text may hand ssh an option" (`-o ProxyCommand=CMD`):
 *  ssh, and the two programs that pass their `-o` values on to it. */
export const mayPassSshOption = (command: string): boolean =>
  command.includes("$'") || /ssh|scp|sftp|slogin/i.test(command.replace(/[\\'"^\n]/g, ''));

/** How ssh reads its own argument words. */
export interface SshWords {
  /** Where the destination stands, -1 when there is none. */
  destination: number;
  /** Where the remote command starts; the number of words when there is none. */
  command: number;
  /** The values of `-o`, as written. */
  options: string[];
  /** The word taken for the destination is built at run time, so it may be an
   *  option or its value instead and the destination the word after it. */
  unsure: boolean;
  /** `-N` or `-W`: no command and no shell is started over there. */
  noShell: boolean;
}

/**
 * ssh's argument words, by ssh(1): a cluster of option letters ends at the
 * first letter that takes a value, which is the rest of the word or the next
 * word. Options are read before the destination and again after it; the first
 * word after the destination that is not an option starts the command.
 */
export function readSshWords(
  rest: ReadonlyArray<string | null>,
  /** The option letters that take a value: ssh's, or a front end's own. */
  valueLetters: string = SSH_VALUE_OPTION_LETTERS,
  /** The program has `--long` options too (`tsh ssh --cluster NAME`). One
   *  written without `=` may take the next word, so the word after it is the
   *  destination or that value. */
  longOptions = false
): SshWords {
  const options: string[] = [];
  let destination = -1;
  let unsure = false;
  let noShell = false;
  let afterLong = false;
  let operandsOnly = false;
  let i = 0;
  for (; i < rest.length; i++) {
    const w = rest[i];
    if (!operandsOnly && w === '--') {
      // After the destination `--` ends its options: the command follows.
      if (destination >= 0) {
        i++;
        break;
      }
      operandsOnly = true;
      continue;
    }
    if (!operandsOnly && longOptions && w !== null && w.length > 2 && w.startsWith('--')) {
      afterLong = !w.includes('=');
      continue;
    }
    if (!operandsOnly && w !== null && w.length > 1 && w.startsWith('-')) {
      afterLong = false;
      for (let j = 1; j < w.length; j++) {
        if (w[j] === 'N') noShell = true;
        if (!valueLetters.includes(w[j])) continue;
        if (w[j] === 'W') noShell = true;
        const attached = w.slice(j + 1);
        const value = attached !== '' ? attached : rest[++i];
        if (w[j] === 'o' && typeof value === 'string') options.push(value);
        break;
      }
      continue;
    }
    if (destination >= 0) break;
    destination = i;
    unsure = w === null || afterLong;
    operandsOnly = false;
  }
  return { destination, command: Math.min(i, rest.length), options, unsure, noShell };
}

/** ssh configuration keys whose value ssh runs as a command on this machine. */
const SSH_LOCAL_COMMAND_KEYS = new Set(['proxycommand', 'localcommand', 'knownhostscommand']);

/** The key whose value ssh runs on the OTHER machine when no command is given
 *  on its command line (`-o RemoteCommand=CMD`). */
const SSH_REMOTE_COMMAND_KEYS = new Set(['remotecommand']);

/** The commands among `-o` values, for the given keys: `ProxyCommand=CMD`,
 *  `LocalCommand CMD`. A value of `none` switches the option off. */
function optionCommands(options: ReadonlyArray<string>, keys: ReadonlySet<string>): string[] {
  const out: string[] = [];
  for (const option of options) {
    const m = /^\s*([A-Za-z]+)\s*(?:=|\s)\s*([\s\S]*)$/.exec(option);
    if (!m || !keys.has(m[1].toLowerCase())) continue;
    const value = m[2].trim();
    if (value !== '' && value.toLowerCase() !== 'none') out.push(value);
  }
  return out;
}
const localCommandsOf = (options: ReadonlyArray<string>): string[] =>
  optionCommands(options, SSH_LOCAL_COMMAND_KEYS);

/** The commands ssh itself runs on this machine, from its `-o` options
 *  (`-o ProxyCommand=CMD`, `-o 'LocalCommand CMD'`). */
export function sshLocalCommands(
  rest: ReadonlyArray<string | null>,
  /** autossh: its own `-M PORT` stands among ssh's options. */
  autossh = false
): string[] {
  const letters = autossh ? SSH_VALUE_OPTION_LETTERS + 'M' : SSH_VALUE_OPTION_LETTERS;
  return localCommandsOf(readSshWords(rest, letters).options);
}

/** The same for `scp` and `sftp`, which hand their `-o` values to ssh. Their
 *  other options differ from ssh's, so `-o` is read wherever it stands. */
export function scpLocalCommands(rest: ReadonlyArray<string | null>): string[] {
  const options: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i];
    if (w === null || !w.startsWith('-o')) continue;
    const value = w === '-o' ? rest[++i] : w.slice(2);
    if (typeof value === 'string') options.push(value);
  }
  return localCommandsOf(options);
}

/** rsync's option letters that take a value (rsync(1)). */
const RSYNC_VALUE_LETTERS = 'efTBM@';

/**
 * The command rsync starts on this machine to reach the other one: `-e CMD`,
 * `--rsh=CMD`, also inside a cluster of letters (`-avze 'ssh -p 2222'`).
 */
export function rsyncLocalCommands(rest: ReadonlyArray<string | null>): string[] {
  const out: string[] = [];
  const add = (value: string | null | undefined): void => {
    if (typeof value === 'string' && value.trim() !== '') out.push(value);
  };
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i];
    if (w === null) continue;
    if (w === '--') break;
    if (w === '--rsh') add(rest[++i]);
    else if (w.startsWith('--rsh=')) add(w.slice('--rsh='.length));
    else if (/^-[^-]/.test(w))
      for (let j = 1; j < w.length; j++) {
        // Not a cluster of option letters: the value of another option
        // (`--filter '- cache'`).
        if (!/[A-Za-z0-9@]/.test(w[j])) break;
        if (!RSYNC_VALUE_LETTERS.includes(w[j])) continue;
        const attached = w.slice(j + 1);
        const value = attached !== '' ? attached : rest[++i];
        if (w[j] === 'e') add(value);
        break;
      }
  }
  return out;
}

/** mosh's `--ssh=CMD`: the command it starts on this machine to log in. */
export function moshLocalCommands(rest: ReadonlyArray<string | null>): string[] {
  const out: string[] = [];
  for (const w of rest) {
    if (w === null || w === '--' || !w.startsWith('-')) break;
    if (w.startsWith('--ssh=') && w.length > '--ssh='.length) out.push(w.slice('--ssh='.length));
  }
  return out;
}

/** plink's options that take a value (PuTTY's plink, its own usage text);
 *  every other option stands alone. They are whole words, not letter clusters. */
const PLINK_VALUE_OPTIONS = new Set([
  '-P',
  '-l',
  '-pw',
  '-pwfile',
  '-i',
  '-m',
  '-load',
  '-L',
  '-R',
  '-D',
  '-hostkey',
  '-proxycmd',
  '-sercfg',
  '-nc',
  '-cert',
  '-sshlog',
  '-sshrawlog',
]);

/** How plink reads its own argument words. */
function readPlinkWords(rest: ReadonlyArray<string | null>): {
  host: number;
  values: Map<string, string | null>;
} {
  const values = new Map<string, string | null>();
  let i = 0;
  for (; i < rest.length; i++) {
    const w = rest[i];
    if (w === null || !w.startsWith('-')) break;
    if (PLINK_VALUE_OPTIONS.has(w)) values.set(w, rest[++i] ?? null);
  }
  return { host: i < rest.length ? i : -1, values };
}

/** plink's `-proxycmd CMD`: a command it runs on this machine to connect. */
export function plinkLocalCommands(rest: ReadonlyArray<string | null>): string[] {
  const value = readPlinkWords(rest).values.get('-proxycmd');
  return typeof value === 'string' && value.trim() !== '' ? [value] : [];
}

/** A line with something written in it, beside parts known only at run time. */
const readable = (line: string): boolean => line.split(UNRESOLVED_PART).join('').trim() !== '';

/** A line whose program word is known only at run time: `"$CMD"`, `$(cat f)`.
 *  One with a written part (`$DIR/bin/tool`) names its program well enough. */
const programUnseen = (line: string): boolean => {
  const first = line.trimStart().split(/\s/, 1)[0] ?? '';
  return first !== '' && first.split(UNRESOLVED_PART).join('').replace(/["']/g, '') === '';
};

/** What one simple command runs on another machine. */
interface RemoteCall {
  lines: string[];
  /** A destination and no command: the login shell there reads stdin. */
  loginShell: boolean;
  /** A command runs over there whose text this command does not hold. */
  unseen: boolean;
}

const NOT_REMOTE: RemoteCall = { lines: [], loginShell: false, unseen: false };

/** The call of a front end that logs in for the user (`gcloud compute ssh`,
 *  `vagrant ssh`): with no command its login shell reads stdin, as ssh's does. */
const frontEndCall = (lines: string[]): RemoteCall =>
  lines.length === 0 ? { lines: [], loginShell: true, unseen: false } : callOf(lines);

/** The call that runs these lines. */
const callOf = (lines: string[], unseen = false): RemoteCall => ({
  lines: lines.filter(readable),
  loginShell: false,
  unseen: unseen || lines.some(programUnseen),
});

function sshRemote(
  rest: ReadonlyArray<string | null>,
  texts: ReadonlyArray<string>,
  valueLetters: string = SSH_VALUE_OPTION_LETTERS,
  longOptions = false
): RemoteCall {
  const read = readSshWords(rest, valueLetters, longOptions);
  if (read.destination < 0) return NOT_REMOTE;
  const command = texts.slice(read.command);
  if (command.length === 0) {
    // `-o RemoteCommand=CMD` stands in for the command; without it the login
    // shell over there reads stdin, unless no shell is started (`-N`, `-W`).
    const configured = optionCommands(read.options, SSH_REMOTE_COMMAND_KEYS);
    if (configured.length > 0) return callOf(configured);
    return { lines: [], loginShell: !read.noShell, unseen: false };
  }
  const lines = [command.join(' ')];
  // `ssh $OPTS host CMD`: the word taken for the destination may be an option,
  // and then the first word here is the destination. Which of the two it is
  // cannot be told from the command (`ssh $OPTS $HOST uptime` and `ssh $HOST
  // $CMD now` are spelt alike), so a word built at run time at the start of
  // either reading counts as a program that is not shown.
  if (read.unsure && command.length > 1) lines.push(command.slice(1).join(' '));
  return callOf(lines);
}

/**
 * `gcloud [GROUP...] compute ssh VM --command=CMD`, and the ssh arguments
 * gcloud passes on after `--` (`gcloud compute ssh VM -- -t CMD`).
 */
function gcloudRemote(
  rest: ReadonlyArray<string | null>,
  texts: ReadonlyArray<string>
): RemoteCall {
  const compute = rest.indexOf('compute');
  const ssh = compute < 0 ? -1 : rest.indexOf('ssh', compute + 1);
  if (ssh < 0) return NOT_REMOTE;
  // Only options, and the value of one, between the two words.
  for (let i = compute + 1; i < ssh; i++) {
    const w = rest[i];
    const before = rest[i - 1];
    const isValue = typeof before === 'string' && /^--[^=]+$/.test(before);
    if (w === null || (!w.startsWith('-') && !isValue)) return NOT_REMOTE;
  }
  const lines: string[] = [];
  for (let i = ssh + 1; i < texts.length; i++) {
    const t = texts[i];
    if (rest[i] === '--') {
      // What follows is handed to ssh after the destination.
      const passed = readSshWords(['', ...rest.slice(i + 1)]);
      const command = texts.slice(i + passed.command);
      if (command.length > 0) lines.push(command.join(' '));
      break;
    }
    if (t === '--command' && texts[i + 1] !== undefined) lines.push(texts[++i]);
    else if (t.startsWith('--command=')) lines.push(t.slice('--command='.length));
  }
  return frontEndCall(lines);
}

/**
 * Where the words after a front end's subcommand start (`tsh ssh ...`,
 * `doctl compute ssh ...`, `fly ssh console ...`), or -1. Only options, and
 * the value of a `--long` one, may stand before and between the words.
 */
function afterSubcommand(rest: ReadonlyArray<string | null>, path: ReadonlyArray<string>): number {
  let at = 0;
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i];
    if (w === path[at]) {
      if (++at === path.length) return i + 1;
      continue;
    }
    const before = i > 0 ? rest[i - 1] : null;
    const isValue = typeof before === 'string' && /^--[^=]+$/.test(before);
    if (w === null || (!w.startsWith('-') && !isValue)) return -1;
  }
  return -1;
}

/** The values of the named options: `--name VALUE`, `--name=VALUE`, `-c VALUE`. */
function optionValues(
  rest: ReadonlyArray<string | null>,
  texts: ReadonlyArray<string>,
  names: ReadonlyArray<string>
): string[] {
  const out: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i];
    if (w === null) continue;
    if (w === '--') break;
    if (names.includes(w)) {
      if (texts[i + 1] !== undefined) out.push(texts[++i]);
      continue;
    }
    const eq = w.indexOf('=');
    if (eq > 0 && w.startsWith('--') && names.includes(w.slice(0, eq)))
      out.push(texts[i].slice(eq + 1));
  }
  return out;
}

/** `mosh [OPTIONS] [--] DESTINATION [COMMAND...]`, and the server command it
 *  starts over there (`--server=CMD`). */
function moshRemote(rest: ReadonlyArray<string | null>, texts: ReadonlyArray<string>): RemoteCall {
  const lines: string[] = [];
  let i = 0;
  for (; i < rest.length; i++) {
    const w = rest[i];
    if (w === '--') {
      i++;
      break;
    }
    if (w === null || !w.startsWith('-')) break;
    if (w.startsWith('--server=')) lines.push(texts[i].slice('--server='.length));
    else if (w === '-p') i++;
  }
  if (i >= rest.length) return NOT_REMOTE;
  // The destination, then the command: `mosh host -- tmux attach`.
  let command = i + 1;
  if (rest[command] === '--') command++;
  if (command < texts.length) lines.push(texts.slice(command).join(' '));
  return callOf(lines);
}

/** `plink [OPTIONS] DESTINATION [COMMAND...]`. `-m FILE` takes the commands
 *  from a file, which is not read here. */
function plinkRemote(rest: ReadonlyArray<string | null>, texts: ReadonlyArray<string>): RemoteCall {
  const read = readPlinkWords(rest);
  if (read.host < 0) return NOT_REMOTE;
  const fromFile = read.values.has('-m');
  const command = texts.slice(read.host + 1);
  if (command.length === 0) return { lines: [], loginShell: !fromFile, unseen: fromFile };
  return callOf([command.join(' ')], fromFile);
}

/** The command among the ssh arguments a front end passes on after `--`
 *  (`vagrant ssh web -- -t CMD`, `az ssh vm -n VM -- CMD`). */
function passedOnCommand(
  rest: ReadonlyArray<string | null>,
  texts: ReadonlyArray<string>
): string[] {
  const dashes = rest.indexOf('--');
  if (dashes < 0) return [];
  const passed = readSshWords(['', ...rest.slice(dashes + 1)]);
  const command = texts.slice(dashes + passed.command);
  return command.length > 0 ? [command.join(' ')] : [];
}

/** `vagrant ssh [NAME] -c CMD`, and the ssh arguments after `--`. */
function vagrantRemote(
  rest: ReadonlyArray<string | null>,
  texts: ReadonlyArray<string>
): RemoteCall {
  return frontEndCall([
    ...optionValues(rest, texts, ['-c', '--command']),
    ...passedOnCommand(rest, texts),
  ]);
}

/** Ansible modules whose argument is a command line for the hosts. With no
 *  `-m` the module is `command`. */
const ANSIBLE_COMMAND_MODULES = new Set([
  'command',
  'shell',
  'raw',
  'script',
  'win_command',
  'win_shell',
]);

/** `ansible PATTERN [-m shell] -a 'CMD'`. */
function ansibleRemote(
  rest: ReadonlyArray<string | null>,
  texts: ReadonlyArray<string>
): RemoteCall {
  const modules = optionValues(rest, texts, ['-m', '--module-name']);
  const module = (modules[modules.length - 1] ?? 'command').split('.').pop() ?? '';
  if (!ANSIBLE_COMMAND_MODULES.has(module) && readable(module)) return NOT_REMOTE;
  return callOf(optionValues(rest, texts, ['-a', '--args']));
}

/**
 * What a simple command runs on another machine. `words` are its resolved
 * words (null for a word built at run time) and `texts` the same words with
 * the unknown parts marked, so one `$DIR` does not hide the line around it.
 */
function remoteCallOf(words: (string | null)[], texts: string[]): RemoteCall {
  const head = unwrapCommandHead(words);
  if (head >= words.length) return NOT_REMOTE;
  const rest = words.slice(head + 1);
  const restTexts = texts.slice(head + 1);
  /** The call of a front end whose own subcommand comes first. */
  const under = (
    path: ReadonlyArray<string>,
    read: (r: (string | null)[], t: string[]) => RemoteCall
  ): RemoteCall => {
    const at = afterSubcommand(rest, path);
    return at < 0 ? NOT_REMOTE : read(rest.slice(at), restTexts.slice(at));
  };
  switch (baseWord(words[head])) {
    case 'ssh':
    case 'slogin':
      return sshRemote(rest, restTexts);
    case 'autossh':
      // autossh takes `-M PORT` itself and hands the rest to ssh.
      return sshRemote(rest, restTexts, SSH_VALUE_OPTION_LETTERS + 'M');
    case 'mosh':
      return moshRemote(rest, restTexts);
    case 'plink':
      return plinkRemote(rest, restTexts);
    case 'gcloud':
      return gcloudRemote(rest, restTexts);
    case 'tailscale':
      return under(['ssh'], (r, t) => sshRemote(r, t));
    case 'tsh':
      return under(['ssh'], (r, t) => sshRemote(r, t, SSH_VALUE_OPTION_LETTERS, true));
    case 'vagrant':
      return under(['ssh'], vagrantRemote);
    case 'az':
      return under(['ssh', 'vm'], (r, t) => frontEndCall(passedOnCommand(r, t)));
    case 'doctl':
      return under(['compute', 'ssh'], (r, t) =>
        frontEndCall(optionValues(r, t, ['--ssh-command']))
      );
    case 'fly':
    case 'flyctl':
      return under(['ssh', 'console'], (r, t) =>
        frontEndCall(optionValues(r, t, ['-C', '--command']))
      );
    case 'ansible':
      return ansibleRemote(rest, restTexts);
    case 'rsync':
      // The program rsync starts over there, which the shell there runs.
      return callOf(optionValues(rest, restTexts, ['--rsync-path']));
    default:
      return NOT_REMOTE;
  }
}

/** Does a remote line start a shell that runs the program on its stdin
 *  (`bash -s`, `sudo sh`, `cd /srv && bash`)? */
function lineReadsStdin(line: string): boolean {
  let reads = false;
  try {
    walkCommandScope(line, (node: unknown) => {
      const n = node as any;
      if (!n || reads) return false;
      if (n.kind !== 'CallExpr') return true;
      const words: (string | null)[] = (n.Args || []).map((a: any) => resolveWordLiteral(a));
      const head = unwrapCommandHead(words);
      if (head < words.length && shellReadsStdin(words, head)) reads = true;
      return true;
    });
  } catch {
    /* a walker error: not read as a script */
  }
  return reads;
}

/** A printf text longer than this is not built further. */
const MAX_PRINTED = 64 * 1024;

const unescaped = (text: string): string => text.replace(/\\n/g, '\n').replace(/\\t/g, '\t');

/**
 * The text a statement writes to its stdout, when the command holds it:
 * `echo WORDS`, `printf FORMAT [WORDS]` and `cat` of a heredoc or herestring.
 * Null for any other program: what it prints is not in the command.
 */
function producedText(stmt: any): string | null {
  const call = stmt?.Cmd;
  if (call?.kind !== 'CallExpr') return null;
  const args: any[] = call.Args ?? [];
  if (args.length === 0) return null;
  const words: (string | null)[] = args.map((a) => resolveWordLiteral(a));
  const texts = words.map((w, i) => w ?? textWithUnknowns(args[i]));
  const name = baseWord(words[0]);
  if (name === 'cat') {
    if (args.length > 2 || (args.length === 2 && words[1] !== '-')) return null;
    const redir = stdinRedirect(stmt);
    return redir ? redirectedScript(redir) : null;
  }
  if (name === 'echo') {
    let i = 1;
    while (i < texts.length && /^-[neE]+$/.test(texts[i])) i++;
    return unescaped(texts.slice(i).join(' '));
  }
  if (name === 'printf') {
    const from = texts[1] === '--' ? 2 : 1;
    return from < texts.length ? printfText(texts[from], texts.slice(from + 1)) : null;
  }
  return null;
}

/**
 * What `printf FORMAT ARGS...` prints, for a format that only places its
 * arguments as they are (`%s`, `%b`, `%%`): printf goes through the format
 * again while arguments are left. Null for a format that changes them (`%d`,
 * `%q`, a width): the text is then not one this reading holds.
 */
function printfText(format: string, args: ReadonlyArray<string>): string | null {
  const directives = (format.match(/%(?:%|[^a-zA-Z%]*[a-zA-Z])/g) ?? []).filter((d) => d !== '%%');
  if (!directives.every((d) => d === '%s' || d === '%b')) return null;
  let out = '';
  let used = 0;
  do {
    out += format.replace(/%%|%[sb]/g, (d) => (d === '%%' ? '%' : (args[used++] ?? '')));
  } while (directives.length > 0 && used < args.length && out.length < MAX_PRINTED);
  return unescaped(out);
}

/** The last stage of a pipeline: the one whose stdout the next program reads. */
function lastStageOf(stmt: any): any {
  let s = stmt;
  while (s?.Cmd?.kind === 'BinaryCmd' && isPipeOp(s.Cmd.Op) && s.Cmd.Y) s = s.Cmd.Y;
  return s;
}

/** A word that is one command substitution whose output the command holds
 *  (`"$(cat <<'EOF' ... EOF)"`, `$(echo CMD)`): that output, as the shell
 *  hands it on. Null for any other word. */
function shownSubstitution(word: any): string | null {
  const parts: any[] = word?.Parts ?? [];
  let part = parts.length === 1 ? parts[0] : null;
  if (part?.kind === 'DblQuoted' && (part.Parts ?? []).length === 1) part = part.Parts[0];
  if (part?.kind !== 'CmdSubst' || (part.Stmts ?? []).length !== 1) return null;
  const text = producedText(part.Stmts[0]);
  return text === null ? null : text.replace(/\n+$/, '');
}

/** A word's text for the other machine: as written, and through a
 *  substitution whose output is written in the command. */
const readShown: ReadWord = (word) => resolveWordLiteral(word) ?? shownSubstitution(word);

/** What a statement's stdin is handed, beside a heredoc and a pipe. */
type StdinSource =
  | { kind: 'process'; stmt: any | null } // `< <(CMD)`: CMD's last stage, null for several
  | { kind: 'file' } // `< FILE`: its text is not in the command
  | null; // nothing to read: `/dev/null`, another descriptor

function stdinSourceOf(stmt: any): StdinSource {
  const word = stdinReadWord(stmt);
  if (word === null) return null;
  const part = (word.Parts ?? []).length === 1 ? word.Parts[0] : null;
  if (part?.kind === 'ProcSubst') {
    const stmts: any[] = part.Stmts ?? [];
    return { kind: 'process', stmt: stmts.length === 1 ? lastStageOf(stmts[0]) : null };
  }
  const path = resolveWordLiteral(word);
  return path === '/dev/null' || descriptorOfPath(path) !== null ? null : { kind: 'file' };
}

/**
 * The text of the file a statement reads its stdin from, when the same command
 * wrote it before that statement (`cat > job.sh <<'EOF' ... EOF; ssh HOST
 * bash < job.sh`). Null when the command does not hold it: the file was there
 * before, or something other than written text went into it.
 */
function writtenBefore(text: string, stmt: any): string | null {
  const word = stdinReadWord(stmt);
  const at = stmt?.pos;
  if (word === null || typeof at !== 'number') return null;
  const spelt = textWithUnknowns(word);
  const parts = spelt.split(UNRESOLVED_PART);
  // The path as written, or under a folder named by a variable (`$S/job.sh`).
  let fits: (path: string) => boolean;
  if (parts.length === 1) fits = (path) => path === spelt;
  else if (parts.length === 2 && parts[0] === '' && /^\/[^/]/.test(parts[1]))
    fits = (path) => path.endsWith(parts[1]);
  else return null;
  // What runs before the statement, without the operator that joins the two.
  const before = text.slice(0, at).replace(/[\s;&|]+$/, '');
  let path: string | null = null;
  let written: string | null = null;
  for (const op of shellFileOps(before)?.ops ?? []) {
    if (op.op === 'text' && fits(op.path)) {
      if (path !== null && op.path !== path) return null; // two files fit the name
      path = op.path;
      written = op.append && written !== null ? `${written}\n${op.text}` : op.text;
    } else if ((op.op === 'copy' || op.op === 'filter' || op.op === 'unseen') && fits(op.to)) {
      return null;
    }
  }
  return written;
}

/** Stands for a stdin whose text the command does not hold, as a file name. */
export const UNSEEN_STDIN = 'N9_REMOTE_STDIN_UNSEEN';

/** A heredoc that hands `script` to the command before it, spelt with a tag
 *  the script does not hold. */
function asHeredoc(script: string): string {
  let tag = 'N9_REMOTE_STDIN';
  while (script.includes(tag)) tag += '_';
  return ` <<'${tag}'\n${script}\n${tag}`;
}

/** What one text runs on another machine. */
interface RemoteLines {
  lines: string[];
  /** The lines again, each with the text its stdin is handed attached as a
   *  heredoc, for a reader of the code a program takes from stdin. */
  fed: string[];
  unseen: boolean;
}

/** The remote lines of the simple commands of one text, in the order written. */
function remoteLinesIn(text: string): RemoteLines {
  const found: RemoteLines = { lines: [], fed: [], unseen: false };
  /** One simple command, and the statement whose output its stdin reads
   *  through a pipe (null when it is not at the end of one). */
  const read = (stmt: any, producer: any | null): void => {
    const args: any[] = stmt.Cmd.Args || [];
    if (args.length === 0) return;
    const words: (string | null)[] = args.map((a) => resolveWordLiteral(a));
    const texts = words.map((w, i) => w ?? textWithUnknowns(args[i], readShown));
    const call = remoteCallOf(words, texts);
    found.lines.push(...call.lines);
    if (call.unseen) found.unseen = true;
    if (!call.loginShell && call.lines.length === 0) return;
    // What the other machine's stdin is handed: a heredoc or herestring of
    // this statement, or the output of the program before it in a pipeline.
    // (undefined: the stdin the statement was started with; null: a file or
    // another descriptor.)
    const redir = textOnDescriptor([stmt], '0');
    let script: string | null | undefined; // null: not held by the command
    if (redir !== null && redir !== undefined) script = redirectedScript(redir);
    else if (redir === undefined) script = producer ? producedText(producer) : undefined;
    else {
      const source = stdinSourceOf(stmt);
      if (source?.kind === 'process')
        script = source.stmt === null ? null : producedText(source.stmt);
      else if (source?.kind === 'file') script = writtenBefore(text, stmt);
    }
    if (script === undefined) return; // the stdin it was started with, or nothing
    // That text is the program of a shell started over there, and of the
    // login shell when no command is given.
    if (call.loginShell || call.lines.some(lineReadsStdin)) {
      if (script !== null && readable(script)) found.lines.push(script);
      else if (script === null || script.trim() !== '') found.unseen = true;
      return;
    }
    // For any other program it is input, which an interpreter runs as code.
    if (script !== null && script.trim() === '') return;
    const stdin = script === null ? ` < ${UNSEEN_STDIN}` : asHeredoc(script);
    for (const line of call.lines) found.fed.push(line + stdin);
  };
  try {
    walkCommandScope(text, (node: unknown) => {
      const n = node as any;
      if (!n) return false;
      // The right side of a pipe is read here, with the statement that feeds
      // it: the walk hands out a new object for every node it reaches, so the
      // statement cannot be recognised again when it is visited by itself.
      if (n.kind === 'BinaryCmd' && isPipeOp(n.Op) && n.X && n.Y?.Cmd?.kind === 'CallExpr')
        read(n.Y, lastStageOf(n.X));
      if (n.kind === 'Stmt' && n.Cmd?.kind === 'CallExpr') read(n, null);
      return true;
    });
  } catch {
    /* a walker error keeps what was read */
  }
  return found;
}

/** What was read out of one command. */
interface RemoteRead {
  lines: Set<string>;
  fed: Set<string>;
  /** A limit stopped the reading with a line or a hop left unread. */
  cut: boolean;
  unseen: boolean;
}

function collect(command: string, read: RemoteRead, depth: number): void {
  // Also in what the command hands a local shell: `bash -c "ssh host '...'"`.
  for (const text of [command, ...nestedCommands(command)]) {
    if (!mayRunRemote(text)) continue;
    const found = remoteLinesIn(text);
    if (found.unseen) read.unseen = true;
    for (const fed of found.fed) if (read.fed.size < MAX_REMOTE_LINES) read.fed.add(fed);
    for (const line of found.lines) {
      if (read.lines.has(line)) continue;
      if (read.lines.size >= MAX_REMOTE_LINES) {
        read.cut = true;
        return;
      }
      read.lines.add(line);
      // A second hop: `ssh jump "ssh host '...'"`.
      if (!mayRunRemote(line)) continue;
      if (depth < MAX_REMOTE_DEPTH) collect(line, read, depth + 1);
      else {
        const deeper = remoteLinesIn(line);
        if (deeper.lines.length > 0 || deeper.unseen) read.cut = true;
      }
    }
  }
}

/**
 * A program named by its Windows path and not quoted
 * (`C:\Windows\System32\OpenSSH\ssh.exe HOST CMD`): `\` is a separator
 * for the shell that runs it and an escape for the parser here, which would
 * read no program name at all. The text with those paths spelt with `/`, or
 * null when it has none.
 */
const DRIVE_PATH_RE = /(^|[\s;&|(])([A-Za-z]:\\[^\s'"`;&|()<>]*)/g;
export function drivePathsRespelt(command: string): string | null {
  if (!/[A-Za-z]:\\/.test(command)) return null;
  const respelt = command.replace(
    DRIVE_PATH_RE,
    (_m, before: string, path: string) => before + path.replace(/\\/g, '/')
  );
  return respelt === command ? null : respelt;
}

/** The last commands read. One call of the gate asks for the same text from
 *  every check, and for its normalised reading beside it. */
const CACHE_MAX = 16;
interface RemoteResult {
  lines: string[];
  fed: string[];
  cut: boolean;
  unseen: boolean;
}
const cache = new Map<string, RemoteResult>();

function readRemote(command: string): RemoteResult {
  const hit = cache.get(command);
  if (hit) return hit;
  const read: RemoteRead = {
    lines: new Set<string>(),
    fed: new Set<string>(),
    cut: false,
    unseen: false,
  };
  collect(command, read, 0);
  const respelt = drivePathsRespelt(command);
  if (respelt !== null) collect(respelt, read, 0);
  const result = {
    lines: [...read.lines],
    fed: [...read.fed],
    cut: read.cut,
    unseen: read.unseen,
  };
  if (cache.size >= CACHE_MAX) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(command, result);
  return result;
}

const NO_LINES: string[] = [];

/**
 * Every command line `command` runs on another machine, as the shell there is
 * handed it: through `ssh` and the programs that log in like it (also behind
 * `sshpass` and the wrappers), a script on a remote shell's stdin or through a
 * pipe into it, and the command option of a cloud or fleet front end, in what
 * the command hands a local shell too, and through a second hop. Empty for a
 * command that runs nothing elsewhere, and for a text that does not parse.
 */
export function remoteCommands(command: string): string[] {
  return mayRunRemote(command) ? readRemote(command).lines : NO_LINES;
}

/**
 * The remote lines whose program is handed text on its stdin, each with that
 * text attached as a heredoc (`ssh HOST python3 <<EOF`): what a reader of
 * inline code reads. A shell's script is not here: it is a line of its own.
 */
export function remoteCommandsWithStdin(command: string): string[] {
  return mayRunRemote(command) ? readRemote(command).fed : NO_LINES;
}

/**
 * True when `command` runs something on another machine whose text it does
 * not hold: the remote command is a variable or the output of a program
 * (`ssh HOST "$(cat deploy.sh)"`), a remote shell reads a script from a pipe
 * or a variable (`cat deploy.sh | ssh HOST bash`), or the commands come from a
 * file (`plink -m FILE`). Nothing read it, so the host asks.
 */
export function remoteCodeUnseen(command: string): boolean {
  return mayRunRemote(command) && readRemote(command).unseen;
}

/**
 * True when the reading above stopped at one of its limits with something
 * left: more remote lines than it keeps, or a hop deeper than it follows. The
 * host asks about such a command, as it does past the nesting limit.
 */
export function remoteReadCut(command: string): boolean {
  return mayRunRemote(command) && readRemote(command).cut;
}

/**
 * True when a line `command` runs on another machine was not read whole: it
 * does not parse, or only a part of it does. The parsed readers then judged
 * nothing, or only that part, and the text rules they stand in for (policy:
 * astSuppressed) read the line as well.
 */
export function remoteLineUnparsed(command: string): boolean {
  return remoteCommands(command).some(
    (line) => parseShared(line) === PARSE_FAIL || unreadSyntaxOf(line) !== null
  );
}
