// packages/policy-engine/src/shell/machine-harm.ts
// Two commands that take a whole machine down, on this machine or on the one
// `ssh` reaches:
//
//   power off or restart (`commands.system-processes`): `reboot`, `shutdown`,
//     `poweroff`, `halt`, `init 0|6`, `telinit 0|6`, `systemctl reboot|
//     poweroff|halt|kexec`, PowerShell's `Restart-Computer` / `Stop-Computer`.
//   a disk overwritten (`commands.disk-destroy`): `dd` whose `of=` is a device.
//
// Each is read as the program a simple command runs, behind its wrappers, in
// what the command hands a shell, and in the line it runs on another machine.
// The word as an argument, a file name or text is not it: `vagrant halt`,
// `npm run shutdown`, `echo reboot`, `dd of=disk.img`.

/* eslint-disable @typescript-eslint/no-explicit-any -- mvdan-sh nodes are untyped */
import {
  baseWord,
  commandSlotPayload,
  literalShellPayload,
  readStdinScripts,
  remoteCommands,
  resolveWordLiteral,
  unwrapCommandHead,
  walkCommandScope,
} from './index';
import { drivePathsRespelt } from './remote-command';
import { UNRESOLVED_PART, textWithUnknowns } from './stdin-script';

export interface MachineHarmFinding {
  /** The command as read, cut for display. */
  shown: string;
}

const MAX_PAYLOAD_DEPTH = 3;

/** One simple command that runs: its words, and the same words with the parts
 *  known only at run time marked. */
interface RunCall {
  words: (string | null)[];
  texts: string[];
  /** Where the program stands, behind the wrappers. */
  head: number;
}

/**
 * Calls `visit` with every simple command `command` runs: its own, the ones in
 * what it hands a shell (`sh -c`, a command slot, a script on stdin) and, from
 * the top, the ones in the lines it runs on another machine. Stops at the
 * first call `visit` answers with a finding.
 */
function firstCall<T>(command: string, visit: (call: RunCall) => T | null, depth = 0): T | null {
  let found: T | null = null;
  // Functions the text defines: `shutdown() { docker compose down; }; shutdown`
  // calls the function, whose body is read where it is written.
  const defined = new Set<string>();
  const inner = (code: string): void => {
    if (found === null && depth < MAX_PAYLOAD_DEPTH) found = firstCall(code, visit, depth + 1);
  };
  try {
    walkCommandScope(command, (node: unknown) => {
      const n = node as any;
      if (found !== null) return false;
      if (n?.kind === 'FuncDecl' && typeof n.Name?.Value === 'string') defined.add(n.Name.Value);
      if (depth < MAX_PAYLOAD_DEPTH) readStdinScripts(n, inner);
      if (found !== null || !n || n.kind !== 'CallExpr') return true;
      const args: any[] = n.Args || [];
      if (args.length === 0) return true;
      const words: (string | null)[] = args.map((a) => resolveWordLiteral(a));
      const slot = commandSlotPayload(words, n.Assigns);
      if (slot !== null) inner(slot);
      const payload = literalShellPayload(words, baseWord(words[0]));
      if (payload !== null) inner(payload);
      if (found !== null) return true;
      const head = unwrapCommandHead(words);
      if (head >= words.length) return true;
      const program = words[head];
      if (program !== null && defined.has(program)) return true;
      const texts = words.map((w, i) => w ?? textWithUnknowns(args[i]));
      found = visit({ words, texts, head });
      return true;
    });
  } catch {
    /* a walker error: nothing more is read */
  }
  if (found === null && depth === 0) {
    for (const line of remoteCommands(command)) {
      found = firstCall(line, visit, 1);
      if (found !== null) break;
    }
  }
  // A program named by its Windows path, not quoted: read with `/` as well.
  if (found === null && depth === 0) {
    const respelt = drivePathsRespelt(command);
    if (respelt !== null) found = firstCall(respelt, visit, 1);
  }
  return found;
}

const shownOf = (words: (string | null)[]): string =>
  words
    .map((w) => w ?? '$?')
    .join(' ')
    .slice(0, 80);

/** The system's program of that name: the bare word or an absolute path. A
 *  path inside the project (`./shutdown`, `scripts/halt`) is its own script. */
const isSystemProgram = (word: string | null): boolean =>
  word !== null && (!/[\\/]/.test(word) || /^(?:\/|[A-Za-z]:[\\/])/.test(word));

const POWER_PRESCREEN_RE =
  /reboot|shutdown|poweroff|halt|init|restart-computer|stop-computer|systemctl/i;
const POWER_PROGRAMS = new Set(['reboot', 'shutdown', 'poweroff', 'halt']);
const POWERSHELL_POWER_CMDLETS = new Set(['restart-computer', 'stop-computer']);
/** Arguments with which the program does not take the machine down: help, a
 *  version, a pending shutdown cancelled or shown, a warning only, a record
 *  written without the halt. */
const POWER_HARMLESS_ARGS = new Set([
  '--help',
  '--version',
  '--show',
  '-k',
  '-w',
  '--wtmp-only',
  '/a',
  '/?',
  '-whatif',
]);
/** `shutdown -c` cancels a pending shutdown. On Windows `-c TEXT` is the
 *  comment of one that starts, beside the option that starts it. */
const WINDOWS_SHUTDOWN_START_RE = /^[-/][srgphe]$/i;
const cancelsShutdown = (rest: (string | null)[]): boolean =>
  rest.includes('-c') && !rest.some((w) => w !== null && WINDOWS_SHUTDOWN_START_RE.test(w));

/** systemctl's options whose value is the next word (systemctl(1)); with `=`
 *  the value is part of the same word. */
const SYSTEMCTL_VALUE_OPTIONS = new Set([
  '-H',
  '--host',
  '-M',
  '--machine',
  '-t',
  '--type',
  '-p',
  '--property',
  '-P',
  '-s',
  '--signal',
  '-n',
  '--lines',
  '-o',
  '--output',
  '--state',
  '--job-mode',
  '--kill-whom',
  '--kill-who',
  '--kill-value',
  '--what',
  '--when',
  '--root',
  '--image',
  '--image-policy',
  '--boot-loader-menu',
  '--boot-loader-entry',
  '--reboot-argument',
  '--message',
  '--preset-mode',
  '--timestamp',
  '--check-inhibitors',
  '--legend',
  '--drop-in',
]);

/** systemctl's operands: the verb, then its units. */
function systemctlOperands(rest: (string | null)[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i];
    if (w === null) continue;
    if (w.startsWith('-')) {
      if (SYSTEMCTL_VALUE_OPTIONS.has(w)) i++;
      continue;
    }
    out.push(w);
  }
  return out;
}
const SYSTEMCTL_POWER_VERBS = new Set(['reboot', 'poweroff', 'halt', 'kexec', 'soft-reboot']);
const POWER_TARGET_RE = /^(?:reboot|poweroff|halt|kexec|shutdown)\.target$/;

function powerOffCall({ words, head }: RunCall): MachineHarmFinding | null {
  if (!isSystemProgram(words[head])) return null;
  const name = baseWord(words[head]);
  const rest = words.slice(head + 1);
  const harmless =
    rest.some((w) => w !== null && POWER_HARMLESS_ARGS.has(w.toLowerCase())) ||
    cancelsShutdown(rest);
  const finding = { shown: shownOf(words) };
  if (POWER_PROGRAMS.has(name) || POWERSHELL_POWER_CMDLETS.has(name)) {
    return harmless ? null : finding;
  }
  if (name === 'init' || name === 'telinit') {
    return rest[0] === '0' || rest[0] === '6' ? finding : null;
  }
  if (name === 'systemctl') {
    if (harmless || rest.includes('--user')) return null;
    const [verb, unit] = systemctlOperands(rest);
    if (verb === undefined) return null;
    if (SYSTEMCTL_POWER_VERBS.has(verb)) return finding;
    if ((verb === 'isolate' || verb === 'start') && unit !== undefined) {
      return POWER_TARGET_RE.test(unit) ? finding : null;
    }
  }
  return null;
}

/** A command that switches the machine off or restarts it. */
export function detectPowerOff(command: string): MachineHarmFinding | null {
  if (!POWER_PRESCREEN_RE.test(command.replace(/[\\'"^\n]/g, '')) && !command.includes("$'")) {
    return null;
  }
  return firstCall(command, powerOffCall);
}

/** Device files a write to which destroys nothing. */
const HARMLESS_DEVICE_RE =
  /^\/dev\/(?:null|zero|full|random|urandom|stdin|stdout|stderr|tty|ptmx|fd\/.*|pts\/.*|shm\/.*)$/;
/** A disk by its Windows device path: `\\.\PhysicalDrive0`, `\\?\Volume{...}`. */
const WINDOWS_DEVICE_RE = /^\\\\[.?]\\/;

function diskOverwriteCall({ words, texts, head }: RunCall): MachineHarmFinding | null {
  if (baseWord(words[head]) !== 'dd') return null;
  for (const operand of texts.slice(head + 1)) {
    if (!operand.startsWith('of=')) continue;
    // `//dev/sda` and `/dev/./sda` name the same file as `/dev/sda`.
    const target = operand.slice('of='.length).replace(/\/(?:\.?\/)+/g, '/');
    // A target built wholly at run time may be the disk: asked about. One
    // with a readable part is judged by that part (`of=$OUT/disk.img`).
    const isDevice =
      target === UNRESOLVED_PART ||
      WINDOWS_DEVICE_RE.test(target) ||
      (target.startsWith('/dev/') && !HARMLESS_DEVICE_RE.test(target));
    if (isDevice) return { shown: shownOf(words) };
  }
  return null;
}

/** `dd` that writes onto a disk or another device. */
export function detectDiskOverwrite(command: string): MachineHarmFinding | null {
  const flat = command.replace(/[\\'"^\n]/g, '');
  if (!command.includes("$'") && !(/dd/i.test(flat) && /of=/i.test(flat))) return null;
  return firstCall(command, diskOverwriteCall);
}
