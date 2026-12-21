// src/tui/tail.ts — Terminal Flight Recorder + Interactive Approvals
import http from 'http';
import { readConfigFileLegacy, writeLocalConfig } from '../config/write';
import chalk from 'chalk';
import fs from 'fs';
import os from 'os';
import path from 'path';
import readline from 'readline';
import { spawn } from 'child_process';
import { openStartupLogFd, recordStartupState } from '../daemon/startup-log';
import { DAEMON_PORT } from '../daemon';
import { getInternalToken } from '../auth/daemon';
import { safeMessage } from '../utils/safe-text';
import { extractCommandPattern, persistentScope } from '../auth/state';

const PID_FILE = path.join(os.homedir(), '.node9', 'daemon.pid');

/**
 * Compact an absolute path for the live feed: keep only the last two segments
 * (folder/filename) and prefix with `…/` so the path is recognisable as
 * abbreviated. Non-absolute or short paths are returned unchanged so we don't
 * mangle non-path summaries that happen to flow through the same field.
 *
 * Example: `/home/nadav/node9/fe/src/pages/DocsTab.tsx` → `…/pages/DocsTab.tsx`
 */
/** SSE connect URL for the daemon event stream. `capabilities=input` is
 *  advertised ONLY when this process can actually approve (TTY stdio) — the
 *  daemon's GET /approver counts input-capable clients as reachable humans,
 *  and a phantom one lets a shield hard-block soften into a review nobody can
 *  answer (round-2 F2, /code-review finding #4). Exported for tests. */
export function eventsUrl(port: number, canApprove: boolean): string {
  return `http://127.0.0.1:${port}/events${canApprove ? '?capabilities=input' : ''}`;
}

export function shortenPathSummary(s: string): string {
  if (!s || !s.startsWith('/')) return s;
  const parts = s.split('/').filter(Boolean);
  if (parts.length <= 2) return s;
  return `…/${parts.slice(-2).join('/')}`;
}

const ICONS: Record<string, string> = {
  bash: '💻',
  shell: '💻',
  terminal: '💻',
  read: '📖',
  edit: '✏️',
  write: '✏️',
  glob: '📂',
  grep: '🔍',
  agent: '🤖',
  search: '🔍',
  sql: '🗄️',
  query: '🗄️',
  list: '📂',
  delete: '🗑️',
  web: '🌐',
};

function getIcon(tool: string): string {
  const t = tool.toLowerCase();
  for (const [k, v] of Object.entries(ICONS)) {
    if (t.includes(k)) return v;
  }
  return '🛠️';
}

interface ActivityItem {
  id: string;
  tool: string;
  args: unknown;
  ts: number;
  status?: string;
  costEstimate?: number;
  agent?: string;
  mcpServer?: string;
  // Agent session id (Claude Code / Gemini CLI). Forwarded from the
  // activity socket so two parallel sessions don't visually interleave.
  sessionId?: string;
}

interface ResultItem {
  id: string;
  status: string;
  label?: string;
  costEstimate?: number;
}

interface ApprovalRequest {
  id: string;
  toolName: string;
  args: unknown;
  agent?: string;
  riskMetadata?: {
    tier?: number;
    blockedByLabel?: string;
    matchedField?: string;
    matchedWord?: string;
    ruleName?: string;
    ruleDescription?: string;
    /** fw#318: the destinations an exposure review holds; enables [s]. */
    exposureDestinations?: string[];
    trustProject?: [from: string, to: string];
  };
  /** When set, shows the [1]/[2]/[3] recovery menu instead of the standard [y/n/a/t] prompt. */
  recoveryCommand?: string;
  /** Epoch ms when the card's timer denies it; null for no timer; absent
   *  from a daemon older than the card protocol. */
  deadline?: number | null;
  /**
   * When true, the card is informational only — the tty menu in the hook process is the
   * decision maker. Tail shows context + "awaiting tty" message, no keypress.
   */
  viewOnly?: boolean;
  timestamp?: number;
  /** How many consecutive allows (including this one) if approved. Used for 💡 insight. */
  allowCount?: number;
}

export interface TailOptions {
  history?: boolean;
  clear?: boolean;
}

// ── Context fill monitor ──────────────────────────────────────────────────────

const MODEL_CONTEXT_LIMITS: Record<string, number> = {
  'claude-opus-4': 200000,
  'claude-sonnet-4': 200000,
  'claude-haiku-4': 200000,
  'claude-3-7': 200000,
  'claude-3-5': 200000,
};

function getModelContextLimit(model: string): number {
  const base = model.replace(/@.*$/, '').replace(/-\d{8}$/, '');
  for (const [key, limit] of Object.entries(MODEL_CONTEXT_LIMITS)) {
    if (base.startsWith(key)) return limit;
  }
  return 200000;
}

interface SessionUsage {
  inputTokens: number;
  outputTokens: number;
  model: string;
  fillPct: number;
}

function readSessionUsage(): SessionUsage | null {
  const projectsDir = path.join(os.homedir(), '.claude', 'projects');
  if (!fs.existsSync(projectsDir)) return null;

  let latestFile: string | null = null;
  let latestMtime = 0;

  try {
    for (const dir of fs.readdirSync(projectsDir)) {
      const dirPath = path.join(projectsDir, dir);
      try {
        if (!fs.statSync(dirPath).isDirectory()) continue;
        for (const file of fs.readdirSync(dirPath)) {
          if (!file.endsWith('.jsonl') || file.startsWith('agent-')) continue;
          const filePath = path.join(dirPath, file);
          try {
            const mtime = fs.statSync(filePath).mtimeMs;
            if (mtime > latestMtime) {
              latestMtime = mtime;
              latestFile = filePath;
            }
          } catch {}
        }
      } catch {}
    }
  } catch {}

  if (!latestFile) return null;

  try {
    const lines = fs.readFileSync(latestFile, 'utf-8').split('\n');
    let lastModel = '';
    let lastInput = 0;
    let lastOutput = 0;
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const entry = JSON.parse(line) as {
          type?: string;
          message?: {
            model?: string;
            usage?: {
              input_tokens?: number;
              output_tokens?: number;
              cache_creation_input_tokens?: number;
              cache_read_input_tokens?: number;
            };
          };
        };
        if (entry.type !== 'assistant' || !entry.message?.usage) continue;
        const u = entry.message.usage;
        lastInput =
          (u.input_tokens ?? 0) +
          (u.cache_read_input_tokens ?? 0) +
          (u.cache_creation_input_tokens ?? 0);
        lastOutput = u.output_tokens ?? 0;
        if (entry.message.model) lastModel = entry.message.model;
      } catch {}
    }
    if (!lastModel || lastInput === 0) return null;
    const limit = getModelContextLimit(lastModel);
    const fillPct = Math.round((lastInput / limit) * 100);
    return { inputTokens: lastInput, outputTokens: lastOutput, model: lastModel, fillPct };
  } catch {
    return null;
  }
}

function formatContextStat(stat: SessionUsage): string {
  const pctColor = stat.fillPct >= 80 ? chalk.red : stat.fillPct >= 50 ? chalk.yellow : chalk.cyan;
  const k = (n: number) => `${Math.round(n / 1000)}k`;
  const modelShort = stat.model
    .replace(/@.*$/, '')
    .replace(/-\d{8}$/, '')
    .replace(/^claude-/, '');
  return (
    chalk.dim('ctx: ') +
    pctColor(`${stat.fillPct}%`) +
    chalk.dim(
      ` (${k(stat.inputTokens)}/${k(getModelContextLimit(stat.model))}  out ${k(stat.outputTokens)}  · ${modelShort})`
    )
  );
}

// ── ANSI helpers ──────────────────────────────────────────────────────────────

const RESET = '\x1B[0m';
const BOLD = '\x1B[1m';
const RED = '\x1B[31m';
const YELLOW = '\x1B[33m';
const CYAN = '\x1B[36m';
const GRAY = '\x1B[90m';
const GREEN = '\x1B[32m';
const HIDE_CURSOR = '\x1B[?25l';
const SHOW_CURSOR = '\x1B[?25h';
const ERASE_DOWN = '\x1B[J';

// ── Activity feed rendering ───────────────────────────────────────────────────

/** Strip ANSI escape codes to get the printable length of a string. */
function visibleLength(s: string): number {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\x1B\[[0-9;]*m/g, '').length;
}

/**
 * How many terminal lines does `text` occupy when written to stdout?
 * Returns 1 when the terminal width is unknown (non-TTY or columns=0).
 */
function wrappedLineCount(text: string): number {
  const cols = process.stdout.columns;
  if (!cols) return 1;
  const len = visibleLength(text);
  return Math.max(1, Math.ceil(len / cols));
}

// Track which pending item is currently shown and how many lines it occupies.
let pendingShownForId: string | null = null;
let pendingWrappedLines = 0;

// Short, stable session tag — last 4 chars of the UUID. Long enough to
// distinguish two parallel sessions visually, short enough to not hog the
// row. Empty when no sessionId (MCP / Terminal / unsupported agents).
// Exported for unit tests.
export function sessionTag(sessionId: string | undefined): string {
  if (!sessionId || sessionId.length < 4) return '';
  // Strip non-alphanumeric (UUIDs have hyphens), then take the last 4.
  const cleaned = sessionId.replace(/[^a-zA-Z0-9]/g, '');
  if (cleaned.length < 4) return '';
  return cleaned.slice(-4);
}

// Exported for unit tests.
export function agentLabel(
  agent: string | undefined,
  mcpServer?: string,
  sessionId?: string
): string {
  const tag = sessionTag(sessionId);
  const tagSuffix = tag ? `·${tag}` : '';
  if (!agent || agent === 'Terminal') {
    // Even without an agent, surface the MCP server when present (e.g. direct
    // gateway invocation without clientInfo). Otherwise blank as before.
    return mcpServer ? chalk.dim(`[→ ${mcpServer}] `) : '';
  }
  const short =
    agent === 'Claude Code'
      ? 'Claude'
      : agent === 'Gemini CLI'
        ? 'Gemini'
        : agent === 'Unknown Agent'
          ? ''
          : agent.split(' ')[0];
  if (!short) return mcpServer ? chalk.dim(`[→ ${mcpServer}] `) : '';
  return mcpServer
    ? chalk.dim(`[${short}${tagSuffix} → ${mcpServer}] `)
    : chalk.dim(`[${short}${tagSuffix}] `);
}

function formatBase(activity: ActivityItem): string {
  const time = new Date(activity.ts).toLocaleTimeString([], { hour12: false });
  const icon = getIcon(activity.tool);
  const toolName = activity.tool.slice(0, 16).padEnd(16);
  const argsStr = JSON.stringify(activity.args ?? {})
    .replace(/\s+/g, ' ')
    .replaceAll(os.homedir(), '~');
  const argsPreview = argsStr.length > 70 ? argsStr.slice(0, 70) + '…' : argsStr;
  return `${chalk.gray(time)} ${icon} ${agentLabel(activity.agent, activity.mcpServer, activity.sessionId)}${chalk.white.bold(toolName)} ${chalk.dim(argsPreview)}`;
}

function renderResult(activity: ActivityItem, result: ResultItem): void {
  const base = formatBase(activity);
  let status: string;
  if (result.status === 'allow') {
    status = chalk.green('✓ ALLOW');
  } else if (result.status === 'dlp') {
    status = chalk.bgRed.white.bold(' 🛡️  DLP ');
  } else {
    status = chalk.red('✗ BLOCK');
  }

  const cost = result.costEstimate ?? activity.costEstimate;
  const costSuffix =
    cost == null ? '' : chalk.dim(`  ~$${cost >= 0.001 ? cost.toFixed(3) : '0.000'}`);

  if (process.stdout.isTTY) {
    if (pendingShownForId === activity.id && pendingWrappedLines > 1) {
      // Pending content wrapped onto multiple lines. Move up to the first of
      // those wrapped lines, then erase everything from there to end-of-screen.
      readline.moveCursor(process.stdout, 0, -(pendingWrappedLines - 1));
      readline.cursorTo(process.stdout, 0);
      process.stdout.write(ERASE_DOWN);
    } else {
      readline.clearLine(process.stdout, 0);
      readline.cursorTo(process.stdout, 0);
    }
    pendingShownForId = null;
    pendingWrappedLines = 0;
  }
  console.log(`${base}  ${status}${costSuffix}`);
}

function renderPending(activity: ActivityItem): void {
  if (!process.stdout.isTTY) return;
  const line = `${formatBase(activity)}  ${chalk.yellow('● …')}`;
  pendingShownForId = activity.id;
  pendingWrappedLines = wrappedLineCount(line);
  process.stdout.write(`${line}\r`);
}

// ── Daemon startup ────────────────────────────────────────────────────────────

async function ensureDaemon(): Promise<number> {
  // Read the port from PID file if it exists, then verify the daemon is alive
  let pidPort: number | null = null;
  if (fs.existsSync(PID_FILE)) {
    try {
      const { port } = JSON.parse(fs.readFileSync(PID_FILE, 'utf-8')) as { port: number };
      pidPort = port;
    } catch {
      // Corrupt or unreadable PID file — fall back to DAEMON_PORT for the health check
      console.error(chalk.dim('⚠️  Could not read PID file; falling back to default port.'));
    }
  }

  // Health check — covers both PID-file and orphaned daemon cases
  const checkPort = pidPort ?? DAEMON_PORT;
  try {
    const res = await fetch(`http://127.0.0.1:${checkPort}/settings`, {
      signal: AbortSignal.timeout(500),
    });
    if (res.ok) return checkPort;
  } catch {}

  // Not running — start it in the background
  console.log(chalk.dim('🛡️  Starting Node9 daemon...'));
  // Same spawner contract as the other three: capture the child's stderr so a
  // module-load crash leaves a trace, mark the attempt so a child that never runs
  // our code is still visible to `doctor`, and attach an 'error' listener — an
  // 'error' event with no listener is an uncaught exception. The 5s poll below
  // means the listener reliably outlives the event here.
  const startupFd = openStartupLogFd();
  recordStartupState('starting');
  const child = spawn(process.execPath, [process.argv[1], 'daemon'], {
    detached: true,
    stdio: ['ignore', 'ignore', startupFd ?? 'ignore'],
    env: { ...process.env, NODE9_AUTO_STARTED: '1' },
  });
  child.on('error', (err: Error) => recordStartupState('failed', 'spawn-failed', err.message));
  child.unref();
  if (startupFd !== undefined) {
    try {
      fs.closeSync(startupFd);
    } catch {
      /* non-fatal */
    }
  }

  // Wait up to 5s for it to be ready
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 250));
    try {
      const res = await fetch(`http://127.0.0.1:${DAEMON_PORT}/settings`, {
        signal: AbortSignal.timeout(500),
      });
      if (res.ok) return DAEMON_PORT;
    } catch {}
  }

  console.error(chalk.red('❌ Daemon failed to start. Try: node9 daemon start'));
  process.exit(1);
}

// ── POST /decision ────────────────────────────────────────────────────────────

function postDecisionHttp(
  id: string,
  decision: 'allow' | 'deny' | 'trust',
  authToken: string,
  port: number,
  opts?: {
    persist?: boolean;
    trustDuration?: string;
    reason?: string;
    source?: string;
    trustRecipients?: boolean;
  }
): Promise<{ decision: string; label: string } | null> {
  return new Promise((resolve, reject) => {
    const bodyObj: Record<string, unknown> = { decision, source: opts?.source ?? 'terminal' };
    if (opts?.persist) bodyObj.persist = true;
    if (opts?.trustDuration) bodyObj.trustDuration = opts.trustDuration;
    if (opts?.trustRecipients) bodyObj.trustRecipients = true;
    if (opts?.reason) bodyObj.reason = opts.reason;
    const body = JSON.stringify(bodyObj);
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: `/decision/${id}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          // Per-process token from ~/.node9/daemon.pid (v3 sprint #9).
          // Replaces the pre-v3 CSRF token that was harvestable from the
          // SSE stream by any local subscriber.
          'X-Node9-Internal': authToken,
        },
      },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (c: string) => (text += c));
        res.on('end', () => {
          // 200 = this answer won. 409 = the card was already decided (the
          // timer, Slack, the native popup): resolve with what won, so the
          // card can say so instead of showing this answer.
          if (res.statusCode === 200) return resolve(null);
          if (res.statusCode === 409) {
            try {
              const r = (JSON.parse(text) as { record?: { decision?: string; label?: string } })
                .record;
              if (r?.decision && r.label) return resolve({ decision: r.decision, label: r.label });
            } catch {
              /* an older daemon's 409 has no record */
            }
            return resolve(null);
          }
          reject(new Error(`POST /decision returned ${res.statusCode}`));
        });
      }
    );
    req.on('error', reject);
    req.end(body);
  });
}

// ── Approval card ─────────────────────────────────────────────────────────────

const DIVIDER = '─'.repeat(60);

/** Extract the most human-readable summary from tool args. */
function extractArgsSummary(toolName: string, args: unknown): string {
  const a = args as Record<string, unknown> | null;
  if (!a) return '';
  // Bash / shell — show the raw command, not JSON
  const cmd = a['command'] ?? a['cmd'];
  if (typeof cmd === 'string') return cmd.replace(/\s+/g, ' ').trim();
  // File tools — show the path
  const fp = a['file_path'] ?? a['path'] ?? a['filepath'];
  if (typeof fp === 'string') return fp;
  // SQL / query tools
  const q = a['query'] ?? a['sql'];
  if (typeof q === 'string') return q.replace(/\s+/g, ' ').trim();
  // Generic: JSON but strip outer braces for brevity
  const s = JSON.stringify(a).replace(/\s+/g, ' ');
  return s.length > 80 ? s.slice(0, 80) + '…' : s;
}

/** Strip redundant shield suffix from reason strings.
 * "Pipe-to-shell is dangerous — blocked by bash-safe shield" → "Pipe-to-shell is dangerous" */
function cleanReason(raw: string): string {
  return raw
    .replace(/\s*[—–-]+\s*(blocked by|requires human approval)[^)]*(\([^)]*\))?\.?\s*$/i, '')
    .trim();
}

/** Strip technical prefixes from blockedByLabel for display.
 * "Smart Rule: shield:bash-safe:block-pipe-to-shell" → "bash-safe" */
function cleanBlockedBy(raw: string): string {
  // "Smart Rule: shield:X:rule-name" → "X"
  const shieldMatch = raw.match(/shield:([^:]+):/i);
  if (shieldMatch) return shieldMatch[1];
  // "Smart Rule: my-rule-name" → "my-rule-name"
  const smartMatch = raw.match(/^Smart Rule:\s*(.+)$/i);
  if (smartMatch) return smartMatch[1];
  return raw;
}

/** How long the card waits, from its deadline, for the line under the card. */
export function deadlineLine(deadline: number | null | undefined, now = Date.now()): string | null {
  if (deadline === undefined) return null;
  if (deadline === null) return 'No timeout: waits for your answer';
  const left = Math.max(0, Math.round((deadline - now) / 1000));
  const m = Math.floor(left / 60);
  const sec = left % 60;
  const at = new Date(deadline).toLocaleTimeString([], { hour12: false });
  return `Auto-denies in ${m > 0 ? `${m}m ` : ''}${sec}s (at ${at}) if nobody answers`;
}

/** What [s] trusts on this card, or null: a card that asks where something
 *  goes offers to trust that place, and no tool-wide standing answer. */
function trustNoun(req: ApprovalRequest): string | null {
  const addresses = req.riskMetadata?.exposureDestinations?.length ?? 0;
  if (addresses > 0) return addresses === 1 ? 'this address' : 'these addresses';
  return req.riskMetadata?.trustProject ? 'this project' : null;
}

/** Exported for its label rows: what each standing answer says it covers. */
export function buildCardLines(req: ApprovalRequest, localCount: number = 0): string[] {
  // Recovery menu: stateful rule with a recoveryCommand uses a different card layout
  if (req.recoveryCommand) {
    return buildRecoveryCardLines(req);
  }

  const argsSummary = extractArgsSummary(req.toolName, req.args);
  const argsPreview = argsSummary.length > 72 ? argsSummary.slice(0, 72) + '…' : argsSummary;

  const rawBlockedBy = req.riskMetadata?.blockedByLabel ?? 'Policy rule';
  const blockedBy = cleanBlockedBy(rawBlockedBy);
  const isBlock = req.riskMetadata?.tier != null && req.riskMetadata.tier <= 2;
  const severityIcon = isBlock ? `${RED}🛑` : `${YELLOW}⚠ `;

  // Human-readable description: prefer ruleDescription, fall back to blockedByLabel
  const rawDesc = req.riskMetadata?.ruleDescription ?? '';
  const description = rawDesc ? cleanReason(rawDesc) : '';

  const agentSuffix =
    req.agent && req.agent !== 'Terminal' ? ` ${RESET}${chalk.dim(`(${req.agent})`)}` : '';

  const lines: string[] = [
    ``,
    `${BOLD}${CYAN}╔══ Node9 Approval Required ══╗${RESET}`,
    `${CYAN}║${RESET} Tool:    ${BOLD}${req.toolName}${RESET}${agentSuffix}`,
    `${CYAN}║${RESET} Policy:  ${severityIcon} ${blockedBy}${RESET}`,
  ];

  if (description) {
    lines.push(`${CYAN}║${RESET} Why:     ${YELLOW}${description}${RESET}`);
  }

  // Taint warning
  if (req.riskMetadata?.ruleName && rawBlockedBy.includes('Taint')) {
    lines.push(`${CYAN}║${RESET} ${YELLOW}⚠  ${req.riskMetadata.ruleName}${RESET}`);
  }

  // Exposure card (fw#318): the destinations [s] would trust.
  const exposure = req.riskMetadata?.exposureDestinations ?? [];
  if (exposure.length > 0) {
    const shown = exposure.map((d) => d.replace(/^[a-z]+:/, '')).join(', ');
    lines.push(`${CYAN}║${RESET} To:      ${BOLD}${shown}${RESET}`);
  }

  if (argsPreview) {
    const argLabel = req.toolName.toLowerCase().includes('bash') ? 'Command' : 'Args   ';
    lines.push(`${CYAN}║${RESET} ${argLabel}:  ${GRAY}${argsPreview}${RESET}`);
  }

  // What the two standing answers cover, said on the card (node9Firewall#343).
  // [a] is permanent and scoped to the command for a shell tool; [t] is a
  // 30-minute trust on the command prefix. The daemon computes the same scope
  // from the same call when it stores the answer.
  const scope = persistentScope(req.toolName, req.args);
  const trustPrefix = extractCommandPattern(req.toolName, req.args);
  const always = safeMessage(scope.label, 48);
  const trusted = trustPrefix ? ` "${safeMessage(trustPrefix, 32)}"` : '';

  // 💡 Insight: show after 2+ prior terminal approvals for this tool (i.e. the 3rd prompt onward)
  const offersTrust = trustNoun(req) !== null;
  if (localCount >= 2 && !offersTrust) {
    lines.push(
      `${CYAN}║${RESET} ${YELLOW}💡${RESET} Approved ${localCount}× before: ${BOLD}[a]${RESET}${YELLOW} allows ${always} from now on${RESET}`
    );
  }

  // An exposure card offers "allow + trust this address" and no tool-wide
  // standing allow: "Always Allow" answers the wrong question there (fw#343).
  const timing = deadlineLine(req.deadline);
  lines.push(
    `${CYAN}╚${RESET}`,
    ...(timing ? [`  ${GRAY}${timing}${RESET}`] : []),
    ``,
    offersTrust
      ? `  ${BOLD}${GREEN}[↵/y]${RESET} Allow   ${BOLD}${RED}[n]${RESET} Deny   ${BOLD}${CYAN}[s]${RESET} Allow + trust ${trustNoun(req)}`
      : `  ${BOLD}${GREEN}[↵/y]${RESET} Allow   ${BOLD}${RED}[n]${RESET} Deny   ${BOLD}${YELLOW}[a]${RESET} Always allow ${always}   ${BOLD}${CYAN}[t]${RESET} Trust${trusted} 30m`,
    ``
  );

  return lines;
}

/** Recovery menu card — rendered when a stateful smart rule provides a recoveryCommand. */
function buildRecoveryCardLines(req: ApprovalRequest): string[] {
  const argsObj = req.args as Record<string, unknown> | null;
  const command =
    typeof argsObj?.command === 'string'
      ? argsObj.command
      : JSON.stringify(req.args ?? {})
          .replace(/\s+/g, ' ')
          .slice(0, 60);
  const ruleName = req.riskMetadata?.ruleName?.replace(/^Smart Rule:\s*/i, '') ?? 'policy rule';
  const recoveryCommand = req.recoveryCommand!;

  const interactiveLines = req.viewOnly
    ? [`  ${GRAY}→ Awaiting decision from interactive terminal...${RESET}`]
    : [
        `  ${BOLD}${GREEN}[1]${RESET} Allow anyway  ${GRAY}(override policy)${RESET}`,
        `  ${BOLD}${YELLOW}[2]${RESET} Redirect AI: "Run '${recoveryCommand}' first, then retry"`,
        `  ${BOLD}${RED}[3]${RESET} Deny & stop  ${GRAY}(hard block)${RESET}`,
        ``,
        `  ${GRAY}${deadlineLine(req.deadline) ?? 'Auto-denies at the approval timeout if nobody answers'}${RESET}`,
        `  Select [1-3]: `,
      ];

  return [
    ``,
    `${BOLD}${CYAN}${DIVIDER}${RESET}`,
    `🛡️  ${BOLD}NODE9 STATE GUARD:${RESET} '${BOLD}${command}${RESET}'`,
    `${YELLOW}⚠️  Rule: ${ruleName}${RESET}`,
    `${CYAN}${DIVIDER}${RESET}`,
    ...(!req.viewOnly ? [`${BOLD}What would you like to do?${RESET}`, ``] : []),
    ...interactiveLines,
    `${CYAN}${DIVIDER}${RESET}`,
    ``,
  ];
}

// ── Approver helpers ─────────────────────────────────────────────────────────

function readApproversFromDisk(): Record<string, boolean> {
  try {
    return (readConfigFileLegacy().settings?.approvers ?? {}) as Record<string, boolean>;
  } catch {
    return {};
  }
}

function approverStatusLine(): string {
  const a = readApproversFromDisk();
  const fmt = (label: string, key: string): string => {
    const on = a[key] !== false;
    return `[${key[0]}]${label.slice(1)} ${on ? chalk.green('✓') : chalk.dim('✗')}`;
  };
  // 'browser' approver removed in v3 sprint — local browser dashboard
  // retired. Cloud (SaaS) is the remote channel; native + terminal are
  // the local ones.
  return `${fmt('native', 'native')}  ${fmt('cloud', 'cloud')}  ${fmt('terminal', 'terminal')}`;
}

function toggleApprover(channel: string): void {
  try {
    writeLocalConfig((file) => {
      const settings = (file.settings ??= {});
      const approvers = (settings.approvers ?? {}) as Record<string, boolean>;
      approvers[channel] = approvers[channel] === false; // flip: false→true, true/undefined→false
      settings.approvers = approvers;
    });
  } catch (err) {
    process.stderr.write(`[node9] toggleApprover failed: ${String(err)}\n`);
  }
}

// ── Main export ───────────────────────────────────────────────────────────────

export async function startTail(options: TailOptions = {}): Promise<void> {
  const port = await ensureDaemon();

  if (options.clear) {
    const result = await new Promise<{ ok: boolean; code?: string }>((resolve) => {
      const req = http.request(
        { method: 'POST', hostname: '127.0.0.1', port, path: '/events/clear' },
        (res) => {
          const status = res.statusCode ?? 0;
          // Attach 'end' before resume() so the event is never missed on fast responses
          res.on('end', () =>
            resolve({
              ok: status >= 200 && status < 300,
              code: status >= 200 && status < 300 ? undefined : `HTTP ${status}`,
            })
          );
          res.resume();
        }
      );
      // Register error handler before setTimeout so it is always in place before
      // any path that calls req.destroy() (timeout or caller abort).
      req.once('error', (err: NodeJS.ErrnoException) => resolve({ ok: false, code: err.code }));
      req.setTimeout(2000, () => {
        // resolve() before destroy() so the promise settles as ETIMEDOUT first.
        // destroy() may subsequently emit an error (e.g. ECONNRESET), but
        // req.once ensures the listener is already consumed by then — preventing
        // a second resolve(). Node.js guarantees no listener fires between a
        // synchronous resolve() and the next event-loop tick, so there is no
        // unhandled-rejection window here.
        resolve({ ok: false, code: 'ETIMEDOUT' });
        req.destroy();
      });
      req.end();
    });
    if (result.ok) {
      console.log(chalk.green('✓ Flight Recorder buffer cleared.'));
    } else if (result.code === 'ECONNREFUSED') {
      throw new Error('Daemon is not running. Start it with: node9 daemon start');
    } else if (result.code === 'ETIMEDOUT') {
      throw new Error('Daemon did not respond in time. Try: node9 daemon restart');
    } else {
      throw new Error(`Failed to clear buffer (${result.code ?? 'unknown error'})`);
    }
    return;
  }

  const connectionTime = Date.now();
  // True until the first live (pending) event arrives — ring buffer replay events
  // are shown regardless of timestamp so the user always sees recent history on connect.
  let initialReplayDone = false;
  const activityPending = new Map<string, ActivityItem>();
  // Buffer for results that arrive before their matching pending event (race condition)
  const orphanedResults = new Map<string, ResultItem>();

  // Stall watchdog state — last time ANY SSE message arrived. Used to detect
  // the pathological case where hooks are firing (audit.log mtime advancing)
  // but the daemon isn't broadcasting anything (flight-recorder socket dead).
  let lastActivityFromDaemon = Date.now();
  let stallWarned = false;

  // ── Approval state ──────────────────────────────────────────────────────────
  // Per-process daemon token. Read from ~/.node9/daemon.pid (mode 0600)
  // before opening the SSE stream — the daemon now requires it on
  // /events and /decision/* (v3 sprint #9). If the daemon isn't
  // running yet, the token is empty and the SSE GET below will return
  // 403; that path falls through to the existing "Failed to connect"
  // error message.
  const authToken = getInternalToken() ?? '';
  const approvalQueue: ApprovalRequest[] = [];
  let cardActive = false;
  // Number of lines the current card occupies (for clearing)
  let cardLineCount = 0;
  // Called when an external event (native popup, browser) resolves the active card
  let cancelActiveCard: ((externalDecision?: 'allow' | 'deny') => void) | null = null;
  // Local consecutive-allow counter per toolName — tracks THIS terminal's approvals
  // so the 💡 insight fires reliably regardless of native popup / browser racing.
  const localAllowCounts = new Map<string, number>();

  const canApprove = process.stdout.isTTY && process.stdin.isTTY;
  // Enable keypress event parsing on stdin (idempotent — safe to call multiple times)
  if (canApprove) readline.emitKeypressEvents(process.stdin);

  // ── Idle keypress handler — active between cards, handles approver toggles ──
  type KeyCb = (str: string, key: { name?: string; ctrl?: boolean }) => void;
  let idleKeypressHandler: KeyCb | null = null;

  function enterIdleMode(): void {
    if (!canApprove || idleKeypressHandler !== null) return;
    try {
      process.stdin.setRawMode(true);
    } catch {
      return;
    }
    process.stdin.resume();
    idleKeypressHandler = (_str: string, key: { name?: string; ctrl?: boolean }) => {
      const name = key?.name ?? '';
      if (key?.ctrl && name === 'c') {
        process.kill(process.pid, 'SIGINT');
        return;
      }
      if (name === 'q') {
        process.kill(process.pid, 'SIGINT');
        return;
      }
      // 'b' (browser toggle) removed in v3 — channel retired.
      const channel =
        name === 'n' ? 'native' : name === 'c' ? 'cloud' : name === 't' ? 'terminal' : null;
      if (channel) {
        toggleApprover(channel);
        console.log(chalk.dim(`  Approvers: ${approverStatusLine()}`));
      }
    };
    process.stdin.on('keypress', idleKeypressHandler);
  }

  function exitIdleMode(): void {
    if (idleKeypressHandler) {
      process.stdin.removeListener('keypress', idleKeypressHandler);
      idleKeypressHandler = null;
    }
    try {
      process.stdin.setRawMode(false);
    } catch {
      /* ignore */
    }
    process.stdin.pause();
  }

  function clearCard(): void {
    if (cardLineCount > 0) {
      // Use cursor-up instead of RESTORE_CURSOR so scrolling doesn't orphan lines.
      // RESTORE_CURSOR saves screen coordinates; if the terminal scrolled while the
      // card was showing, the saved row points to the wrong content and ERASE_DOWN
      // misses the card's top line, causing a visible duplicate on external resolve.
      readline.moveCursor(process.stdout, 0, -cardLineCount);
      process.stdout.write(ERASE_DOWN);
      cardLineCount = 0;
    }
  }

  function printCard(req: ApprovalRequest): void {
    process.stdout.write(HIDE_CURSOR);
    // Seed localAllowCounts from the daemon value when it's higher.
    // This handles cross-session persistence (tail restart) while keeping local
    // increments so the insight stays visible even after the suggestion threshold resets.
    const daemonPrior = req.allowCount !== undefined ? req.allowCount - 1 : 0;
    const localPrior = localAllowCounts.get(req.toolName) ?? 0;
    const priorCount = Math.max(daemonPrior, localPrior);
    const lines = buildCardLines(req, priorCount);
    for (const line of lines) process.stdout.write(line + '\n');
    cardLineCount = lines.length;
  }

  function showNextCard(): void {
    if (cardActive || approvalQueue.length === 0 || !canApprove) return;
    exitIdleMode();

    // Attempt raw mode BEFORE rendering the card — if it fails we bail silently
    // rather than leaving a stranded card with no key handler attached.
    try {
      process.stdin.setRawMode(true);
    } catch {
      cardActive = false;
      enterIdleMode();
      return;
    }

    cardActive = true;
    const req = approvalQueue[0];
    printCard(req);

    let settled = false;
    type KeypressCb = (str: string, key: { name?: string; ctrl?: boolean }) => void;
    let onKeypress: KeypressCb | null = null;

    const cleanup = () => {
      const handler = onKeypress;
      onKeypress = null;
      if (handler) process.stdin.removeListener('keypress', handler);
      cancelActiveCard = null;
      enterIdleMode();
    };

    const settle = (
      action: 'allow' | 'deny' | 'always-allow' | 'trust' | 'redirect' | 'trust-recipients'
    ) => {
      if (settled) return;
      settled = true;
      cleanup();
      // Stamp the decision onto the card in place (keeps card visible in scrollback).
      // clearCard() moves cursor up to card start and erases; then reprint with stamp.
      clearCard();
      const stampedLines = buildCardLines(
        req,
        Math.max(
          req.allowCount !== undefined ? req.allowCount - 1 : 0,
          localAllowCounts.get(req.toolName) ?? 0
        )
      );
      const decisionStamp =
        action === 'always-allow'
          ? chalk.yellow('★ ALWAYS ALLOW')
          : action === 'trust'
            ? chalk.cyan('⏱ TRUST 30m')
            : action === 'allow'
              ? chalk.green('✓ ALLOWED')
              : action === 'redirect'
                ? chalk.yellow('↩ REDIRECT AI')
                : chalk.red('✗ DENIED');
      stampedLines.push(`  ${BOLD}→${RESET} ${decisionStamp} ${GRAY}(terminal)${RESET}`, ``);
      for (const line of stampedLines) process.stdout.write(line + '\n');
      process.stdout.write(SHOW_CURSOR);
      cardLineCount = 0;

      // Update local consecutive-allow counter for this toolName
      if (
        action === 'allow' ||
        action === 'always-allow' ||
        action === 'trust' ||
        action === 'trust-recipients'
      ) {
        localAllowCounts.set(req.toolName, (localAllowCounts.get(req.toolName) ?? 0) + 1);
      } else if (action === 'deny' || action === 'redirect') {
        localAllowCounts.delete(req.toolName);
      }

      // Map action to decision + options for the daemon
      let httpDecision: 'allow' | 'deny' | 'trust';
      let httpOpts:
        | {
            persist?: boolean;
            trustDuration?: string;
            reason?: string;
            source?: string;
            trustRecipients?: boolean;
          }
        | undefined;
      if (action === 'always-allow') {
        httpDecision = 'allow';
        httpOpts = { persist: true };
      } else if (action === 'trust-recipients') {
        httpDecision = 'allow';
        httpOpts = { trustRecipients: true };
      } else if (action === 'trust') {
        httpDecision = 'trust';
        httpOpts = { trustDuration: '30m' };
      } else if (action === 'redirect') {
        // Choice [2]: deny with a redirect reason that the race engine surfaces to Claude
        httpDecision = 'deny';
        const recoveryCommand = req.recoveryCommand ?? 'the required pre-condition';
        const redirectReason =
          `USER INTERVENTION: I am blocking this ${req.toolName} because the required ` +
          `pre-condition has not been met. Please execute \`${recoveryCommand}\`. ` +
          `If it passes, you are then authorized to run \`${req.toolName}\`.`;
        httpOpts = { reason: redirectReason, source: 'terminal-redirect' };
      } else {
        httpDecision = action;
      }

      // POST decision best-effort; 409 = another racer already won
      postDecisionHttp(req.id, httpDecision, authToken, port, httpOpts)
        .then((won) => {
          if (won && !cardActive)
            process.stdout.write(
              `  ${YELLOW}↳ Already decided before your answer: ${won.decision.toUpperCase()} (${safeMessage(won.label, 120)})${RESET}\n`
            );
        })
        .catch((err) => {
          try {
            fs.appendFileSync(
              path.join(os.homedir(), '.node9', 'hook-debug.log'),
              `[tail] POST /decision failed: ${String(err)}\n`
            );
          } catch {
            /* ignore */
          }
        });

      // Decision is already stamped on the card above — no separate activity line needed.

      approvalQueue.shift();
      cardActive = false;
      showNextCard();
    };

    // Exposed so the 'remove' SSE event can dismiss the card when another
    // racer (native popup, browser) already resolved the request.
    cancelActiveCard = (externalDecision?: 'allow' | 'deny') => {
      if (settled) return;
      settled = true;
      cleanup();
      // Stamp the card with the external decision so it stays in scrollback.
      clearCard();
      const priorCount = Math.max(
        req.allowCount !== undefined ? req.allowCount - 1 : 0,
        localAllowCounts.get(req.toolName) ?? 0
      );
      const stampedLines = buildCardLines(req, priorCount);
      if (externalDecision) {
        const source =
          externalDecision === 'allow' ? chalk.green('✓ ALLOWED') : chalk.red('✗ DENIED');
        stampedLines.push(`  ${BOLD}→${RESET} ${source} ${GRAY}(external)${RESET}`, ``);
      }
      for (const line of stampedLines) process.stdout.write(line + '\n');
      process.stdout.write(SHOW_CURSOR);
      cardLineCount = 0;
      approvalQueue.shift();
      cardActive = false;
      showNextCard();
    };

    // viewOnly cards are informational — the hook's tty menu is the decision maker.
    // Don't attach keypress; the card will be dismissed via cancelActiveCard when
    // the daemon broadcasts 'remove' after check.ts calls resolveViaDaemon.
    if (req.viewOnly) {
      process.stdin.resume();
      onKeypress = () => {}; // absorb keypresses silently while card is shown
      process.stdin.on('keypress', onKeypress);
      return;
    }

    process.stdin.resume();
    // Use keypress events (requires emitKeypressEvents called at startup) —
    // more reliable than raw 'data' buffer parsing across Node.js versions.
    onKeypress = (_str: string, key: { name?: string; ctrl?: boolean }) => {
      const name = key?.name ?? '';
      if (req.recoveryCommand) {
        // Recovery menu: only [1]/[2]/[3] are valid
        if (name === '1') {
          settle('allow');
        } else if (name === '2') {
          settle('redirect');
        } else if (name === '3' || (key?.ctrl && name === 'c')) {
          settle('deny');
        }
      } else {
        // Standard approval card
        if (name === 'y' || name === 'return') {
          settle('allow');
        } else if (name === 'n' || name === 'd' || (key?.ctrl && name === 'c')) {
          settle('deny');
        } else if (name === 's' && trustNoun(req) !== null) {
          settle('trust-recipients');
        } else if (name === 'a' && trustNoun(req) === null) {
          settle('always-allow');
        } else if (name === 't' && trustNoun(req) === null) {
          settle('trust');
        }
      }
    };
    process.stdin.on('keypress', onKeypress);
  }

  // Local browser dashboard retired in v3. The daemon's HTTP server is
  // still on port 7391 — used internally by `node9 tail`'s SSE plus
  // /decision posts — but there's no HTML to navigate to.

  // Warn if response-DLP findings exist in audit log
  const auditLog = path.join(os.homedir(), '.node9', 'audit.log');
  try {
    const unackedDlp = fs
      .readFileSync(auditLog, 'utf-8')
      .split('\n')
      .filter((l) => l.includes('"response-dlp"')).length;
    if (unackedDlp > 0) {
      console.log('');
      console.log(
        chalk.bgRed.white.bold(
          ` ⚠️  DLP ALERT: ${unackedDlp} secret${unackedDlp !== 1 ? 's' : ''} found in Claude response text — run: node9 dlp `
        )
      );
    }
  } catch {}

  console.log(chalk.cyan.bold(`\n🛰️  Node9 tail`));
  if (canApprove) {
    console.log(
      chalk.dim('Card: [↵/y] Allow  [n] Deny  [a] Always allow this command  [t] Trust 30m')
    );
    console.log(chalk.dim(`Approvers (toggle): ${approverStatusLine()}  [q] quit`));
  }
  const ctxStat = readSessionUsage();
  if (ctxStat) console.log('  ' + formatContextStat(ctxStat));
  if (options.history) {
    console.log(chalk.dim('Showing history + live events.\n'));
  } else {
    console.log(chalk.dim('Showing live events only. Use --history to include past.\n'));
  }

  process.on('SIGINT', () => {
    exitIdleMode();
    clearCard();
    process.stdout.write(SHOW_CURSOR);
    if (process.stdout.isTTY) {
      readline.clearLine(process.stdout, 0);
      readline.cursorTo(process.stdout, 0);
    }
    console.log(chalk.dim('\n🛰️  Disconnected.'));
    process.exit(0);
  });

  // Stall watchdog — if the daemon stops broadcasting but the audit log shows
  // recent hook activity, the flight-recorder socket has likely died (the
  // failure mode this whole feature is built to recover from). Print a one-shot
  // warning so the user knows to act if Layer 2's auto-rebind couldn't.
  const STALL_THRESHOLD_MS = 60_000;
  const stallWatchdog = setInterval(() => {
    if (stallWarned) return;
    if (Date.now() - lastActivityFromDaemon < STALL_THRESHOLD_MS) return;
    try {
      const auditMtime = fs.statSync(auditLog).mtimeMs;
      if (Date.now() - auditMtime >= STALL_THRESHOLD_MS) return;
      // Hooks ARE firing but we're not seeing them.
      console.log('');
      console.log(
        chalk.yellow(
          '⚠️  Tail appears stalled — hooks are firing but no events are arriving. Try: node9 daemon restart'
        )
      );
      stallWarned = true;
    } catch {
      // audit.log missing — can't make a confident claim, stay quiet
    }
  }, STALL_THRESHOLD_MS / 2);
  stallWatchdog.unref();

  // Input capability only when a human can actually answer — see eventsUrl.
  // Auth token in header (v3 sprint #9 — /events now requires it).
  const sseUrl = eventsUrl(port, canApprove);
  const req = http.get(
    sseUrl,
    {
      headers: authToken ? { 'X-Node9-Internal': authToken } : {},
    },
    (res) => {
      if (res.statusCode !== 200) {
        console.error(chalk.red(`Failed to connect: HTTP ${res.statusCode}`));
        process.exit(1);
      }

      // Start idle keypress listener now that we're connected — avoids terminal
      // artifacts from setRawMode being called before the SSE stream is open.
      if (canApprove) enterIdleMode();

      // Spec-compliant SSE parser: accumulate fields per message block
      let currentEvent = '';
      let currentData = '';
      res.on('error', () => {}); // handled by rl 'close'
      const rl = readline.createInterface({ input: res, crlfDelay: Infinity });
      rl.on('error', () => {}); // suppress — 'close' fires next and handles exit

      rl.on('line', (line) => {
        if (line.startsWith('event:')) {
          currentEvent = line.slice(6).trim();
        } else if (line.startsWith('data:')) {
          currentData = line.slice(5).trim();
        } else if (line === '') {
          // Message boundary — process accumulated fields
          if (currentEvent && currentData) {
            handleMessage(currentEvent, currentData);
          }
          currentEvent = '';
          currentData = '';
        }
      });

      rl.on('close', () => {
        clearCard();
        process.stdout.write(SHOW_CURSOR);
        if (process.stdout.isTTY) {
          readline.clearLine(process.stdout, 0);
          readline.cursorTo(process.stdout, 0);
        }
        console.log(chalk.red('\n❌ Daemon disconnected.'));
        process.exit(1);
      });
    }
  );

  function handleMessage(event: string, rawData: string): void {
    // Any traffic from the daemon counts as liveness — used by the stall
    // watchdog below to distinguish "user is idle" from "flight recorder dead."
    lastActivityFromDaemon = Date.now();

    // 'csrf' event was the pre-v3-sprint mechanism: the daemon broadcast
    // its token on every connect. The token is now read from
    // ~/.node9/daemon.pid via getInternalToken(); this branch is kept as
    // a no-op so any in-flight emission from an older daemon doesn't
    // surface as an "unhandled event" warning during the upgrade window.
    if (event === 'csrf') return;

    // Daemon's circuit breaker tripped — surface it directly.
    if (event === 'flight-recorder-down') {
      try {
        const parsed = JSON.parse(rawData) as { message?: string };
        const msg = parsed.message ?? 'Flight recorder is down — run: node9 daemon restart';
        console.log('');
        console.log(chalk.bgRed.white.bold(` ⚠️  ${msg} `));
      } catch {}
      return;
    }

    // ── Initial payload ──────────────────────────────────────────────────────
    if (event === 'init') {
      try {
        const parsed = JSON.parse(rawData) as {
          requests?: ApprovalRequest[];
        };
        // Queue any requests that were pending before we connected
        if (canApprove && Array.isArray(parsed.requests)) {
          for (const r of parsed.requests) {
            approvalQueue.push(r);
          }
          showNextCard();
        }
      } catch {}
      return;
    }

    // ── New approval request ─────────────────────────────────────────────────
    if (event === 'add') {
      if (canApprove) {
        try {
          const parsed = JSON.parse(rawData) as ApprovalRequest & { interactive?: boolean };
          // Only show approval card when terminal approver is enabled in config.
          // browser-only configs still receive 'add' events for the browser UI,
          // but should not render a card in the tail terminal.
          if (parsed.interactive !== false) {
            approvalQueue.push(parsed);
            showNextCard();
          }
        } catch {}
      }
      return;
    }

    // ── Request resolved (by another racer) ──────────────────────────────────
    if (event === 'remove') {
      try {
        const { id, decision } = JSON.parse(rawData) as {
          id: string;
          decision?: 'allow' | 'deny';
        };
        const idx = approvalQueue.findIndex((r) => r.id === id);
        if (idx !== -1) {
          if (idx === 0 && cardActive && cancelActiveCard) {
            // Current card was resolved externally (native popup, browser, timeout).
            // Update local count based on the external decision before cancelling.
            const toolName = approvalQueue[0].toolName;
            if (decision === 'allow') {
              localAllowCounts.set(toolName, (localAllowCounts.get(toolName) ?? 0) + 1);
            } else if (decision === 'deny') {
              localAllowCounts.delete(toolName);
            }
            // cancelActiveCard() stops raw-mode, stamps the card, and advances the queue.
            cancelActiveCard(decision);
          } else {
            approvalQueue.splice(idx, 1);
          }
        }
      } catch {}
      return;
    }

    // ── Activity feed ────────────────────────────────────────────────────────
    let data: ActivityItem & ResultItem;
    try {
      data = JSON.parse(rawData) as ActivityItem & ResultItem;
    } catch {
      return;
    }

    if (event === 'activity') {
      // Ring-buffer replay events (resolved status, old timestamp) are always shown on
      // initial connect so the user sees recent history without needing --history.
      // Once the first live pending event arrives, initialReplayDone = true and the
      // time filter applies normally to avoid re-showing stale events on reconnect.
      const isReplayEvent = data.status && data.status !== 'pending';
      if (isReplayEvent && !initialReplayDone) {
        renderResult(data, data);
        return;
      }

      // History filter: skip old events after initial replay, unless --history requested
      if (!options.history && data.ts > 0 && data.ts < connectionTime) return;

      // Ring-buffer replay: activity events already have a resolved status — render immediately
      if (isReplayEvent) {
        renderResult(data, data);
        return;
      }

      // First live pending event — initial replay is complete
      if (!initialReplayDone) initialReplayDone = true;

      // Race condition: result already arrived before this pending event — render immediately
      const orphaned = orphanedResults.get(data.id);
      if (orphaned) {
        orphanedResults.delete(data.id);
        renderResult(data, orphaned);
        return;
      }

      activityPending.set(data.id, data);
      renderPending(data);
    }

    if (event === 'activity-result') {
      const original = activityPending.get(data.id);
      if (original) {
        renderResult(original, data);
        activityPending.delete(data.id);
      } else {
        // Race condition: result arrived before pending — buffer it until activity arrives
        orphanedResults.set(data.id, data);
      }
    }

    if (event === 'execution-result') {
      // Emitted by the MCP gateway when an upstream tool call returns. Renders
      // as a small follow-up line under the auth row so the user sees both the
      // authorization decision (already on screen) and the actual completion.
      const exec = data as unknown as {
        tool?: string;
        agent?: string;
        mcpServer?: string;
        durationMs?: number;
        isError?: boolean;
      };
      const time = new Date(Date.now()).toLocaleTimeString([], { hour12: false });
      const arrow = exec.isError ? chalk.red('  ↳ ✗') : chalk.green('  ↳ ✓');
      const label = agentLabel(exec.agent, exec.mcpServer);
      const tool = (exec.tool ?? '').slice(0, 16);
      const duration =
        typeof exec.durationMs === 'number' ? chalk.dim(` (${exec.durationMs}ms)`) : '';
      console.log(
        `${chalk.gray(time)} ${arrow} ${label}${chalk.dim(tool)}${chalk.dim(' completed')}${duration}`
      );
    }
  }

  req.on('error', (err: NodeJS.ErrnoException) => {
    const msg =
      err.code === 'ECONNREFUSED'
        ? 'Daemon is not running. Start it with: node9 daemon start'
        : err.message;
    console.error(chalk.red(`\n❌ ${safeMessage(msg)}`));
    process.exit(1);
  });
}
