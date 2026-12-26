// packages/policy-engine/src/shell/remote-command.ts
// The command a simple command runs on ANOTHER machine.
//
//   ssh [OPTIONS] DESTINATION COMMAND...     (also behind sshpass or a wrapper)
//   ssh DESTINATION 'bash -s' <<EOF ... EOF  (the script a remote shell reads)
//   ssh DESTINATION <<EOF ... EOF            (the login shell reads it)
//   gcloud compute ssh VM --command=COMMAND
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
  nestedCommands,
  parseShared,
  resolveWordLiteral,
  shellReadsStdin,
  unreadSyntaxOf,
  unwrapCommandHead,
  walkCommandScope,
} from './index';
import { SSH_VALUE_OPTION_LETTERS } from '../policy/flag-tables';
import { UNRESOLVED_PART, redirectedScript, stdinRedirect, textWithUnknowns } from './stdin-script';

/** Remote lines read out of one command, and hops followed inside a line. */
const MAX_REMOTE_LINES = 32;
const MAX_REMOTE_DEPTH = 3;

/** A cheap test for "this text may run ssh", before any walk. It reads the
 *  text with quotes, escapes and line ends dropped, so `s"s"h` wakes it, and
 *  `$'...'` can spell any letter by its code. */
export const mayRunRemote = (command: string): boolean =>
  command.includes("$'") || /ssh/i.test(command.replace(/[\\'"^\n]/g, ''));

/** The same for "this text may hand ssh an option" (`-o ProxyCommand=CMD`):
 *  ssh, and the two programs that pass their `-o` values on to it. */
export const mayPassSshOption = (command: string): boolean =>
  command.includes("$'") || /ssh|scp|sftp/i.test(command.replace(/[\\'"^\n]/g, ''));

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
}

/**
 * ssh's argument words, by ssh(1): a cluster of option letters ends at the
 * first letter that takes a value, which is the rest of the word or the next
 * word. Options are read before the destination and again after it; the first
 * word after the destination that is not an option starts the command.
 */
export function readSshWords(rest: ReadonlyArray<string | null>): SshWords {
  const options: string[] = [];
  let destination = -1;
  let unsure = false;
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
    if (!operandsOnly && w !== null && w.length > 1 && w.startsWith('-')) {
      for (let j = 1; j < w.length; j++) {
        if (!SSH_VALUE_OPTION_LETTERS.includes(w[j])) continue;
        const attached = w.slice(j + 1);
        const value = attached !== '' ? attached : rest[++i];
        if (w[j] === 'o' && typeof value === 'string') options.push(value);
        break;
      }
      continue;
    }
    if (destination >= 0) break;
    destination = i;
    unsure = w === null;
    operandsOnly = false;
  }
  return { destination, command: Math.min(i, rest.length), options, unsure };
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
export function sshLocalCommands(rest: ReadonlyArray<string | null>): string[] {
  return localCommandsOf(readSshWords(rest).options);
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

/** A line with something written in it, beside parts known only at run time. */
const readable = (line: string): boolean => line.split(UNRESOLVED_PART).join('').trim() !== '';

/** What one simple command runs on another machine. */
interface RemoteCall {
  lines: string[];
  /** ssh with a destination and no command: the login shell there reads stdin. */
  loginShell: boolean;
}

const NOT_REMOTE: RemoteCall = { lines: [], loginShell: false };

function sshRemote(rest: ReadonlyArray<string | null>, texts: ReadonlyArray<string>): RemoteCall {
  const read = readSshWords(rest);
  if (read.destination < 0) return NOT_REMOTE;
  const command = texts.slice(read.command);
  if (command.length === 0) {
    // `-o RemoteCommand=CMD` stands in for the command; without it the login
    // shell over there reads stdin.
    const configured = optionCommands(read.options, SSH_REMOTE_COMMAND_KEYS);
    return { lines: configured, loginShell: configured.length === 0 };
  }
  const lines = [command.join(' ')];
  // `ssh $OPTS host CMD`: the word taken for the destination may be an option.
  if (read.unsure && command.length > 1) lines.push(command.slice(1).join(' '));
  return { lines: lines.filter(readable), loginShell: false };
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
  return { lines: lines.filter(readable), loginShell: false };
}

/**
 * What a simple command runs on another machine. `words` are its resolved
 * words (null for a word built at run time) and `texts` the same words with
 * the unknown parts marked, so one `$DIR` does not hide the line around it.
 */
function remoteCallOf(words: (string | null)[], texts: string[]): RemoteCall {
  const head = unwrapCommandHead(words);
  if (head >= words.length) return NOT_REMOTE;
  const name = baseWord(words[head]);
  if (name === 'ssh') return sshRemote(words.slice(head + 1), texts.slice(head + 1));
  if (name === 'gcloud') return gcloudRemote(words.slice(head + 1), texts.slice(head + 1));
  return NOT_REMOTE;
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

/** The remote lines of the simple commands of one text, in the order written. */
function remoteLinesIn(text: string): string[] {
  const found: string[] = [];
  try {
    walkCommandScope(text, (node: unknown) => {
      const n = node as any;
      if (!n) return false;
      if (n.kind !== 'Stmt' || n.Cmd?.kind !== 'CallExpr') return true;
      const args: any[] = n.Cmd.Args || [];
      if (args.length === 0) return true;
      const words: (string | null)[] = args.map((a) => resolveWordLiteral(a));
      const texts = words.map((w, i) => w ?? textWithUnknowns(args[i]));
      const call = remoteCallOf(words, texts);
      found.push(...call.lines);
      // The text on the statement's stdin is the program of a shell started
      // over there, and of the login shell when no command is given.
      if (call.loginShell || call.lines.some(lineReadsStdin)) {
        const redir = stdinRedirect(n);
        if (redir) {
          const script = redirectedScript(redir);
          if (readable(script)) found.push(script);
        }
      }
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
  /** A limit stopped the reading with a line or a hop left unread. */
  cut: boolean;
}

function collect(command: string, read: RemoteRead, depth: number): void {
  // Also in what the command hands a local shell: `bash -c "ssh host '...'"`.
  for (const text of [command, ...nestedCommands(command)]) {
    if (!mayRunRemote(text)) continue;
    for (const line of remoteLinesIn(text)) {
      if (read.lines.has(line)) continue;
      if (read.lines.size >= MAX_REMOTE_LINES) {
        read.cut = true;
        return;
      }
      read.lines.add(line);
      // A second hop: `ssh jump "ssh host '...'"`.
      if (!mayRunRemote(line)) continue;
      if (depth < MAX_REMOTE_DEPTH) collect(line, read, depth + 1);
      else if (remoteLinesIn(line).length > 0) read.cut = true;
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
const cache = new Map<string, { lines: string[]; cut: boolean }>();

function readRemote(command: string): { lines: string[]; cut: boolean } {
  const hit = cache.get(command);
  if (hit) return hit;
  const read: RemoteRead = { lines: new Set<string>(), cut: false };
  collect(command, read, 0);
  const respelt = drivePathsRespelt(command);
  if (respelt !== null) collect(respelt, read, 0);
  const result = { lines: [...read.lines], cut: read.cut };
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
 * handed it: through `ssh` (also behind `sshpass` and the wrappers), a script
 * on a remote shell's stdin, and `gcloud compute ssh --command`, in what the
 * command hands a local shell too, and through a second hop. Empty for a
 * command that runs nothing elsewhere, and for a text that does not parse.
 */
export function remoteCommands(command: string): string[] {
  return mayRunRemote(command) ? readRemote(command).lines : NO_LINES;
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
