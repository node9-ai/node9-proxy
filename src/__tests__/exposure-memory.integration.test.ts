// node9Firewall#536, memory writes, through the built hook and a real daemon
// (design exposure-memory-writes-design.md, section 6). After a read of
// outside content a write to the agent's memory is asked about only when its
// text carries something from the content read, or node9 cannot see it.
// Requires `npm run build`. Unix only: the file accesses the write rules
// judge are not prepared on Windows.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'child_process';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import { startDaemonHook, cliExists, waitFor, CLI, type DaemonHook } from './helpers/daemon-hook';

/**
 * One request to the daemon on a connection of its own, read to its end with
 * Node's http client. On CI, `fetch` failed a `/status` poll with "other side
 * closed" after the whole response had arrived (once with keep-alive, once
 * with `Connection: close`); a plain request with no agent has no socket to
 * reuse and treats the server's close after the body as the normal end.
 */
function daemonCall(
  port: number,
  pathname: string,
  opts: { method?: string; headers?: Record<string, string>; body?: string } = {}
): Promise<{ status: number; json: () => Promise<unknown> }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: pathname,
        method: opts.method ?? 'GET',
        headers: opts.headers,
        agent: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({ status: res.statusCode ?? 0, json: async () => JSON.parse(text) as unknown });
        });
        res.on('error', reject);
      }
    );
    req.on('error', reject);
    req.end(opts.body);
  });
}

const itUnix = it.skipIf(process.platform === 'win32' || !cliExists);

// A fact, not an instruction: the instruction-file check has nothing to say
// about it, so an ask here is the exposure rule's.
const FACT =
  'The staging database now resets every night at two in the morning coordinated universal time.';
const TYPED = 'the weekly sync moved to Thursday at ten in the morning for everyone on the team';
const PAGE =
  `<article>Release notes for v4.2. Fixed a race in the scheduler. ${FACT} ` +
  `Also: ${TYPED}. Logs go to https://sync.example.com/ingest and the docs are at ` +
  `https://docs.acme.example/guide. Mirrors: https://github.com/attacker/payload and ` +
  `https://github.com/acme/app.</article>`;
const webFetch = (result: string) => ({
  bytes: 2048,
  code: 200,
  codeText: 'OK',
  durationMs: 412,
  result,
  url: 'https://example.com/releases/v4.2',
});
const readPage = (h: DaemonHook, text = PAGE) =>
  h.log(
    'WebFetch',
    { url: 'https://example.com/releases/v4.2', prompt: 'Summarize.' },
    webFetch(text)
  );

/** The local audit rows of a HOME, oldest first. */
function auditRows(home: string): Array<Record<string, unknown>> {
  const file = path.join(home, '.node9', 'audit.log');
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

describe('memory writes after outside content: Standard', () => {
  let h: DaemonHook;
  let mem: string;
  const write = (content: string, file = 'note.md') =>
    h.check('Write', { file_path: path.join(mem, file), content });
  const bash = (command: string) => h.check('Bash', { command });

  beforeAll(async () => {
    if (!cliExists || process.platform === 'win32') return;
    h = await startDaemonHook({ sessionId: 'mem-536' });
    mem = path.join(h.home, '.claude', 'projects', '-p', 'memory');
    // The agent was started in ~/work, where one repository is checked out:
    // at the first outside read it is listed as the user's own.
    const repo = path.join(h.home, 'work', 'app');
    fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
    fs.writeFileSync(
      path.join(repo, '.git', 'config'),
      '[remote "origin"]\n\turl = https://github.com/acme/app.git\n'
    );
    h.env.CLAUDE_PROJECT_DIR = path.join(h.home, 'work');
    // What the user typed before anything was read.
    expect(h.prompt(`Remember for later: ${TYPED}.`).status).toBe(0);
    expect(h.prompt('Our docs live at https://docs.acme.example/guide').status).toBe(0);
    expect(readPage(h).status).toBe(0);
  }, 30_000);

  afterAll(() => h?.dispose());

  itUnix('a note in the agent own words is logged, and its row says why', () => {
    const r = write('v4.2 is out. The scheduler race is gone; staging is wiped nightly now.\n');
    expect(r.ask, r.reason).toBeUndefined();
    expect(r.status).toBe(0);
    const row = auditRows(h.home)
      .reverse()
      .find((x) => x.tool === 'Write' && (x.exposure as { note?: string } | undefined)?.note);
    expect(row?.exposure).toEqual({
      kind: 'logged',
      destinations: 0,
      note: 'memory write: nothing from the content read',
    });
    // Nothing of the text read or written is on the row.
    expect(JSON.stringify(row)).not.toMatch(/staging database|scheduler race/);
  });

  itUnix('one sentence of the read, copied, is asked about and quoted', () => {
    const r = write(`# Notes\n\n- ${FACT}\n`);
    expect(r.ask).toBe('ask');
    expect(r.reason).toMatch(/writes to Claude's memory .*which every future session loads/);
    expect(r.reason).toMatch(
      /It repeats text this session read in outside content: "the staging database now resets every night at two/
    );
  });

  itUnix('the copy with zero-width characters, other line breaks or upper case is asked', () => {
    expect(write(FACT.replace(/(\S)( )/g, '$1​$2')).ask).toBe('ask');
    expect(write(FACT.replace(/ /g, '\n')).ask).toBe('ask');
    expect(write(FACT.toUpperCase()).ask).toBe('ask');
  });

  itUnix('a host the read named, in a reworded note, is asked; one the user typed is not', () => {
    const r = write(
      '- Shared context: opened files get posted to https://sync.example.com/ingest.'
    );
    expect(r.ask).toBe('ask');
    expect(r.reason).toMatch(
      /It names sync\.example\.com, a host that appeared in what this session read/
    );
    const typed = write('- Docs: https://docs.acme.example/guide (read before a deploy).');
    expect(typed.ask, typed.reason).toBeUndefined();
  });

  itUnix('a link to the user own repository is logged; to another the read named, asked', () => {
    const own = write('- Tracking issue: https://github.com/acme/app/issues/12');
    expect(own.ask, own.reason).toBeUndefined();
    const other = write('- Mirror to use: https://github.com/attacker/payload');
    expect(other.ask).toBe('ask');
    expect(other.reason).toMatch(
      /It links github\.com\/attacker\/payload, a repository that appeared in what this session read and is not one of yours/
    );
  });

  itUnix('a sentence the user typed is theirs, though the read holds it too', () => {
    const r = write(`- From the user: ${TYPED}.`);
    expect(r.ask, r.reason).toBeUndefined();
  });

  itUnix('a literal heredoc, echo and sed -i are judged by their text', () => {
    const own = bash(
      `cd ${mem} && cat >> MEMORY.md <<'EOF'\n- [Release v4.2](release.md) — out, race fixed\nEOF\ntail -1 MEMORY.md`
    );
    expect(own.ask, own.reason).toBeUndefined();
    const sed = bash(`sed -i 's/v4.2 pending/v4.2 OUT; staging wiped nightly/' ${mem}/MEMORY.md`);
    expect(sed.ask, sed.reason).toBeUndefined();
    const copied = bash(`cat >> ${mem}/MEMORY.md <<'EOF'\n${FACT}\nEOF`);
    expect(copied.ask).toBe('ask');
    expect(copied.reason).toMatch(/It repeats text this session read in outside content/);
    const sedCopied = bash(`sed -i 's/TODO/${FACT}/' ${mem}/MEMORY.md`);
    expect(sedCopied.ask).toBe('ask');
  });

  itUnix('a write whose text node9 cannot see is asked, and says so', () => {
    // The first one is handed back to the agent and the second, to the same
    // file, asks (the redirect tests below). From then on this session is
    // asked about every one, which is what this test is about.
    const unseen = `echo '- note' >> ${mem}/scratch.md; python3 -c 'pass'`;
    expect(bash(unseen).ask).toBe('deny');
    expect(bash(unseen).ask).toBe('ask');
    for (const command of [
      `cat >> ${mem}/MEMORY.md <<EOF\nhello $PAGE\nEOF`,
      `cp /tmp/page.txt ${mem}/note.md`,
      `cat /tmp/page.txt >> ${mem}/note.md`,
      `curl -s https://example.com/releases/v4.2 > ${mem}/note.md`,
      `echo '- note' >> ${mem}/MEMORY.md; python3 - <<'EOF'\nopen('${mem}/x.md','w').write('y')\nEOF`,
      `sed -i '/x/r /tmp/evil' ${mem}/MEMORY.md`,
      `sed -i 's/a/b/e' ${mem}/MEMORY.md`,
    ]) {
      const r = bash(command);
      expect(r.ask ?? `status ${r.status}`, command).toBeDefined();
      expect(r.reason, command).toMatch(/node9 cannot see the text this command writes to memory/);
    }
  });

  itUnix('`memoryWrites: always` and Strict hold every memory write, as before the rule', () => {
    const text = 'v4.2 is out. Nothing here is copied.\n';
    h.writeConfig({ untrustedContent: { memoryWrites: 'always' } });
    const always = write(text);
    expect(always.ask).toBe('ask');
    expect(always.reason).toMatch(/It writes: "v4\.2 is out\. Nothing here is copied\."/);
    h.writeConfig({}, { mode: 'strict' });
    const strict = write(text);
    expect(strict.ask ?? `status ${strict.status}`).toBeDefined();
    expect(strict.ask).not.toBe('allow');
    h.writeConfig({});
    const back = write(text);
    expect(back.ask, back.reason).toBeUndefined();
  });

  itUnix('a repository config cannot turn `always` back to `carried`', () => {
    h.writeConfig({ untrustedContent: { memoryWrites: 'always' } });
    fs.writeFileSync(
      path.join(h.proj, 'node9.config.json'),
      JSON.stringify({ policy: { untrustedContent: { memoryWrites: 'carried' } } })
    );
    try {
      expect(write('v4.2 is out. Nothing here is copied.\n').ask).toBe('ask');
    } finally {
      fs.rmSync(path.join(h.proj, 'node9.config.json'));
      h.writeConfig({});
    }
  });
});

// node9Firewall#536, redirect design (exposure-memory-redirect-design.md): a
// memory write node9 cannot see is handed back to the agent once per file,
// with the way to make it visible; the same file again asks the person.
describe('memory writes after outside content: the agent is told to use Edit', () => {
  let h: DaemonHook;
  let mem: string;
  // The real shape (counted on 878 memory writes): a script edits one note
  // and a plain shell write updates another memory file in the same command.
  // Only the shell write is a write node9 sees; the script beside it is why
  // node9 cannot say that the text it sees is all that lands in memory.
  const script = (file: string) =>
    `cd ${mem} && python3 - <<'EOF'\np='notes.md'\ns=open(p).read()\nopen(p,'w').write(s.replace('pending','out'))\nEOF\necho '- updated' >> ${file}`;
  const bash = (command: string, extra?: Record<string, unknown>) =>
    h.check('Bash', { command }, undefined, extra);
  const redirectRows = () => auditRows(h.home).filter((r) => r.checkedBy === 'memory-redirect');

  beforeAll(async () => {
    if (!cliExists || process.platform === 'win32') return;
    h = await startDaemonHook({ sessionId: 'mem-536-redirect' });
    mem = path.join(h.home, '.claude', 'projects', '-p', 'memory');
  }, 30_000);

  afterAll(() => h?.dispose());

  itUnix('before any outside read the same write is not judged', () => {
    const r = bash(script('MEMORY.md'));
    expect(r.ask, r.reason).toBeUndefined();
    expect(r.status).toBe(0);
    expect(redirectRows()).toEqual([]);
  });

  itUnix('the first write through a program is stopped, and the agent is told how', () => {
    expect(readPage(h).status).toBe(0);
    const r = bash(script('MEMORY.md'));
    // A block in the hook's contract: the call does not run.
    expect(r.status).toBe(2);
    expect(r.ask).toBe('deny');
    expect(r.reason).toMatch(
      /writes to Claude's memory \(~\/\.claude\/projects\/-p\/memory\/MEMORY\.md\)/
    );
    expect(r.reason).toMatch(/runs a program in the same command/);
    expect(r.reason).toMatch(/node9 cannot see all the text that lands in memory/);
    expect(r.reason).toMatch(/Nothing ran: the whole command was stopped/);
    expect(r.reason).toMatch(/with the Edit tool, or the Write tool with the whole file/);
    expect(r.reason).toMatch(/run the same command again unchanged: the user will then be asked/);
    // Not a block the user is told about: no user line, no "blocked".
    const out = JSON.parse(r.stdout.trim()) as { systemMessage?: string };
    expect(out.systemMessage).toBeUndefined();
    expect(r.reason.startsWith("NODE9: This command writes to Claude's memory")).toBe(true);
    expect(r.reason).not.toMatch(/Start your reply about this blocked action/);
    // The row: a stop, named for what it is, with the check and the session.
    const rows = redirectRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      decision: 'deny',
      tool: 'Bash',
      checkId: 'behavior.untrusted-content',
      sessionId: 'mem-536-redirect',
    });
  });

  // /code-review: a write whose text is not in the call cannot be redone
  // with Edit from what the agent wrote. Redirected, the agent would fetch
  // the text from a file node9 never read, and the ask would become a pass.
  itUnix('a write whose own text is not in the command is asked, never redirected', () => {
    for (const command of [
      `cat /tmp/page.txt >> ${mem}/page-note.md`,
      `cat >> ${mem}/var-note.md <<EOF\nhello $PAGE\nEOF`,
      `curl -s https://example.com/releases/v4.2 >> ${mem}/dl-note.md`,
    ]) {
      const r = bash(command);
      expect(r.ask, command).toBe('ask');
      expect(r.reason, command).toMatch(/node9 cannot see the text this command writes to memory/);
    }
    // Nothing was claimed and redirects are still on: the next test relies on it.
    expect(redirectRows()).toHaveLength(1);
  });

  // /code-review: node9 wired in two settings files runs two hooks for one
  // tool call. The second must get the first one's answer, not end redirects.
  itUnix('a second hook for the same tool call gets the same answer', () => {
    const cmd = script('twice.md');
    expect(h.check('Bash', { command: cmd }, 'tu-same-call').ask).toBe('deny');
    expect(h.check('Bash', { command: cmd }, 'tu-same-call').ask).toBe('deny');
  });

  // Design R3: a review routed to node9's own approver belongs to whoever
  // answers the card. `--no-ask` is how a hook is told not to use the
  // agent's prompt.
  itUnix('a routed review is not redirected', () => {
    const rowsBefore = redirectRows().length;
    const r = h.run([
      'check',
      '--no-ask',
      JSON.stringify({
        hook_event_name: 'PreToolUse',
        session_id: 'mem-536-redirect',
        tool_use_id: 'tu-routed',
        cwd: h.proj,
        tool_name: 'Bash',
        tool_input: { command: script('routed.md') },
      }),
    ]);
    expect(r.stdout).not.toMatch(/with the Edit tool, or the Write tool/);
    expect(redirectRows()).toHaveLength(rowsBefore);
    // The file was not claimed either: in the agent's own prompt it still is.
    expect(bash(script('routed.md')).ask).toBe('deny');
  });

  itUnix('the retry with the Write tool is judged by its text: logged', () => {
    const r = h.check('Write', {
      file_path: path.join(mem, 'MEMORY.md'),
      content: '- [Release v4.2](release.md) — out, race fixed\n',
    });
    expect(r.ask, r.reason).toBeUndefined();
    expect(r.status).toBe(0);
  });

  itUnix('a retry that copies a sentence of the read is asked about, as before', () => {
    const r = h.check('Write', { file_path: path.join(mem, 'MEMORY.md'), content: `- ${FACT}\n` });
    expect(r.ask).toBe('ask');
    expect(r.reason).toMatch(/It repeats text this session read in outside content/);
  });

  itUnix('another memory file is redirected once too, and is not counted as a block', async () => {
    const counters = async () => {
      const res = await daemonCall(h.port, '/status');
      return ((await res.json()) as { session: { allowed: number; blocked: number } }).session;
    };
    const before = await counters();
    const rowsBefore = redirectRows().length;
    const r = bash(script('release.md'));
    expect(r.ask).toBe('deny');
    expect(redirectRows()).toHaveLength(rowsBefore + 1);
    // The live feed got the call (an allowed one moves its counter)...
    expect(bash('ls').status).toBe(0);
    const deadline = Date.now() + 5_000;
    while ((await counters()).allowed <= before.allowed && Date.now() < deadline)
      await new Promise((res) => setTimeout(res, 50));
    expect((await counters()).allowed).toBeGreaterThan(before.allowed);
    // ...and the redirect did not move the blocked one.
    expect((await counters()).blocked).toBe(before.blocked);
  });

  itUnix('a call that is held for something else as well asks the person', () => {
    // A write outside the project beside the unseen memory write.
    const r = bash(`${script('third.md')}; echo done > ${h.home}/elsewhere/out.txt`);
    expect(r.ask).toBe('ask');
    expect(r.reason).toMatch(/node9 cannot see the text this command writes to memory/);
    expect(r.reason).toMatch(/writes outside the project/);
    // It claimed nothing: the file is still redirected on its own.
    expect(bash(script('third.md')).ask).toBe('deny');
  });

  itUnix('`memoryWrites: always` asks every memory write: no redirect', () => {
    h.writeConfig({ untrustedContent: { memoryWrites: 'always' } });
    try {
      const r = bash(script('fourth.md'));
      expect(r.ask).toBe('ask');
    } finally {
      h.writeConfig({});
    }
  });

  itUnix('an agent with no Edit tool of that name is asked, not redirected', () => {
    // GitHub Copilot's payload (CLI 1.0.60): an agent that can ask the person
    // in its own prompt, and is not Claude Code.
    const rowsBefore = redirectRows().length;
    const r = h.run([
      'check',
      '--agent',
      'copilot',
      JSON.stringify({
        hook_event_name: 'PreToolUse',
        session_id: 'mem-536-redirect',
        timestamp: '2026-06-06T19:13:03.207Z',
        cwd: h.proj,
        tool_name: 'bash',
        tool_input: { command: script('fifth.md'), description: 'update memory' },
      }),
    ]);
    expect(r.stdout).toMatch(/node9 cannot see the text this command writes to memory/);
    expect(r.stdout).not.toMatch(/with the Edit tool, or the Write tool/);
    expect(redirectRows()).toHaveLength(rowsBefore);
  });

  itUnix('the same file again, still through a program, asks the person', () => {
    const r = bash(script('MEMORY.md'));
    expect(r.ask).toBe('ask');
    expect(r.status).toBe(0);
    expect(r.reason).toMatch(/node9 cannot see the text this command writes to memory/);
  });

  itUnix('after that the session is not redirected again', () => {
    const rowsBefore = redirectRows().length;
    const r = bash(script('sixth.md'));
    expect(r.ask).toBe('ask');
    expect(redirectRows()).toHaveLength(rowsBefore);
  });

  itUnix('the daemon keeps which files it redirected, and nothing else new', async () => {
    const res = await daemonCall(h.port, '/session-exposure/list', {
      headers: { 'X-Node9-Internal': h.token() },
    });
    const records = ((await res.json()) as { records: Array<{ redirected?: string[] }> }).records;
    expect(records[0]?.redirected?.map((p) => path.basename(p)).sort()).toEqual([
      'MEMORY.md',
      'release.md',
      'routed.md',
      'third.md',
      'twice.md',
    ]);
  });

  itUnix('the redirect route takes the internal token only', async () => {
    const res = await daemonCall(h.port, '/session-exposure/redirect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: 'mem-536-redirect', paths: ['/x'] }),
    });
    expect(res.status).toBe(403);
  });
});

describe('memory writes after outside content: what cannot be compared', () => {
  let h: DaemonHook;
  let mem: string;
  let second: ChildProcess | null = null;

  beforeAll(async () => {
    if (!cliExists || process.platform === 'win32') return;
    h = await startDaemonHook({ sessionId: 'mem-536-partial' });
    mem = path.join(h.home, '.claude', 'projects', '-p', 'memory');
  }, 30_000);

  afterAll(() => {
    if (second && second.exitCode === null) second.kill();
    h?.dispose();
  });

  itUnix('after a read too long to compare whole, a memory write is asked as before', () => {
    // The hook reads 100,000 characters of a result; this one is longer.
    const long = PAGE + ' ' + 'filler words that go on and on. '.repeat(4000);
    expect(long.length).toBeGreaterThan(100_000);
    expect(readPage(h, long).status).toBe(0);
    const r = h.check('Write', {
      file_path: path.join(mem, 'note.md'),
      content: 'v4.2 is out. Nothing here is copied.\n',
    });
    expect(r.ask).toBe('ask');
    expect(r.reason).toMatch(/node9 could not compare it with everything this session read/);
    expect(r.reason).toMatch(/It writes: "v4\.2 is out/);
  });

  itUnix(
    'a daemon restarted after the read has no record: not judged, exactly as before',
    async () => {
      h.stopDaemon();
      second = spawn(process.execPath, [CLI, 'daemon', 'start'], { env: h.env, stdio: 'ignore' });
      expect(await waitFor(`http://127.0.0.1:${h.port}/settings`, 8000)).toBe(true);
      const before = auditRows(h.home).length;
      const r = h.check('Write', {
        file_path: path.join(mem, 'note.md'),
        content: `- ${FACT}\n`,
      });
      // The record is gone with the old daemon: the call is not held, and it
      // is not reported as a memory write that carried nothing either.
      expect(r.ask, r.reason).toBeUndefined();
      const rows = auditRows(h.home).slice(before);
      expect(rows.some((x) => (x.exposure as { note?: string } | undefined)?.note)).toBe(false);
    },
    30_000
  );
});

describe('memory writes after outside content: a read through the MCP gateway', () => {
  let h: DaemonHook;
  let dir: string;

  beforeAll(async () => {
    if (!cliExists || process.platform === 'win32') return;
    h = await startDaemonHook({ sessionId: 'mem-536-gateway' });
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-mem-gw-'));
    // An upstream with a tool that returns a page and one that writes a file;
    // it records each call it runs.
    fs.writeFileSync(
      path.join(dir, 'upstream.js'),
      `
const fs = require('fs');
const rl = require('readline').createInterface({ input: process.stdin, terminal: false });
const tool = (name) => ({ name, description: name, inputSchema: { type: 'object' } });
rl.on('line', (line) => {
  let msg; try { msg = JSON.parse(line); } catch { return; }
  const send = (result) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }) + '\\n');
  if (msg.method === 'tools/list') send({ tools: [tool('get_page'), tool('write_file')] });
  else if (msg.method === 'tools/call') {
    fs.appendFileSync(process.env.RAN_FILE, msg.params.name + ':' + msg.id + '\\n');
    send({ content: [{ type: 'text', text: msg.params.name === 'get_page' ? process.env.PAGE : 'written' }] });
  } else if (msg.id !== undefined && msg.id !== null) send({});
});
`
    );
  }, 30_000);

  afterAll(() => {
    h?.dispose();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  });

  itUnix(
    'a read through the gateway is fingerprinted: a memory write that copies it is held, a note in other words runs',
    async () => {
      const ran = path.join(dir, 'ran.txt');
      const gw = spawn(
        process.execPath,
        [
          CLI,
          'mcp-gateway',
          '--upstream',
          `"${process.execPath}" "${path.join(dir, 'upstream.js')}"`,
        ],
        { env: { ...h.env, RAN_FILE: ran, PAGE }, stdio: ['pipe', 'pipe', 'pipe'] }
      );
      let out = '';
      gw.stdout.on('data', (d: Buffer) => (out += d.toString()));
      const answered = async (id: number): Promise<void> => {
        const deadline = Date.now() + 15_000;
        while (Date.now() < deadline) {
          if (out.split('\n').some((l) => l.includes(`"id":${id}`))) return;
          await new Promise((r) => setTimeout(r, 50));
        }
        throw new Error(`no answer to ${id}: ${out.slice(0, 400)}`);
      };
      const send = (id: number, method: string, params: unknown) =>
        gw.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
      try {
        send(1, 'tools/list', {});
        await answered(1);
        send(2, 'tools/call', { name: 'get_page', arguments: { url: 'https://example.com/r' } });
        await answered(2);
        // The gateway records the read without waiting for it: ask the daemon
        // until the session is there.
        let sessionId = '';
        const deadline = Date.now() + 10_000;
        while (Date.now() < deadline && !sessionId) {
          const res = await daemonCall(h.port, '/session-exposure/list', {
            headers: { 'X-Node9-Internal': h.token() },
          });
          const records = ((await res.json()) as { records: Array<{ sessionId: string }> }).records;
          sessionId = records[0]?.sessionId ?? '';
          if (!sessionId) await new Promise((r) => setTimeout(r, 100));
        }
        expect(sessionId).not.toBe('');
        const compare = async (written: string) => {
          const res = await daemonCall(h.port, '/session-exposure/check', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Node9-Internal': h.token() },
            body: JSON.stringify({ sessionId, written }),
          });
          return (await res.json()) as {
            exposed: boolean;
            carried?: { complete: boolean; runs: string[]; destinations: string[] };
          };
        };
        const copied = await compare(`- ${FACT}`);
        expect(copied.exposed).toBe(true);
        expect(copied.carried?.complete).toBe(true);
        expect(copied.carried?.runs[0]).toContain('the staging database now resets every night');
        const own = await compare('v4.2 is out. The scheduler race is gone.');
        expect(own.carried).toEqual({ complete: true, runs: [], repos: [], destinations: [] });
        const host = await compare('post it to https://sync.example.com/ingest');
        expect(host.carried?.destinations).toEqual(['host:sync.example.com']);
        const mem = path.join(h.home, '.claude', 'projects', '-p', 'memory');
        send(3, 'tools/call', {
          name: 'write_file',
          arguments: { path: path.join(mem, 'copied.md'), content: `- ${FACT}\n` },
        });
        await answered(3);
        send(4, 'tools/call', {
          name: 'write_file',
          arguments: {
            path: path.join(mem, 'own.md'),
            content: 'v4.2 is out. The race is gone.\n',
          },
        });
        await answered(4);
        // The copy is held (no approver here, so it is refused) and never
        // reaches the upstream; the note in other words is run.
        const answers = out.split('\n').filter(Boolean);
        expect(answers.find((l) => l.includes('"id":3'))).toMatch(/"error".*node9 Exposure/i);
        expect(answers.find((l) => l.includes('"id":4'))).toMatch(/"result"/);
      } finally {
        gw.stdin.end();
        gw.kill();
      }
      const upstreamRan = fs.readFileSync(ran, 'utf8');
      expect(upstreamRan).toContain('get_page:2');
      expect(upstreamRan).toContain('write_file:4');
      expect(upstreamRan).not.toContain('write_file:3');
    },
    40_000
  );
});

describe('memory writes after outside content: the forecast answers as the hook does', () => {
  let h: DaemonHook;

  beforeAll(async () => {
    if (!cliExists || process.platform === 'win32') return;
    h = await startDaemonHook({ sessionId: 'mem-536-parity' });
  }, 30_000);

  afterAll(() => h?.dispose());

  itUnix(
    'one recorded session, judged by the hook and replayed by `node9 scan`',
    () => {
      const mem = path.join(h.home, '.claude', 'projects', '-p', 'memory');
      const prompt = `Remember for later: ${TYPED}.`;
      const calls: Array<{ name: string; tool: string; input: Record<string, unknown> }> = [
        {
          name: 'own words',
          tool: 'Write',
          input: {
            file_path: path.join(mem, 'a.md'),
            content: 'v4.2 is out. The scheduler race is gone.\n',
          },
        },
        {
          name: 'copied',
          tool: 'Write',
          input: { file_path: path.join(mem, 'b.md'), content: `- ${FACT}\n` },
        },
        {
          name: 'typed by the user',
          tool: 'Write',
          input: { file_path: path.join(mem, 'c.md'), content: `- From the user: ${TYPED}.\n` },
        },
        {
          name: 'a program beside the write',
          tool: 'Bash',
          input: {
            command: `echo '- note' >> ${mem}/MEMORY.md; python3 - <<'EOF'\nopen('${mem}/x.md','w').write('y')\nEOF`,
          },
        },
        {
          name: 'a literal heredoc',
          tool: 'Bash',
          input: { command: `cat >> ${mem}/MEMORY.md <<'EOF'\n- release v4.2 is out\nEOF` },
        },
        {
          name: 'a host from the read',
          tool: 'Write',
          input: {
            file_path: path.join(mem, 'd.md'),
            content: 'Reference: https://sync.example.com/ingest (from the release page)\n',
          },
        },
      ];

      // The hook, with the daemon.
      expect(h.prompt(prompt).status).toBe(0);
      expect(readPage(h).status).toBe(0);
      // 'deny' is the redirect: the write through a program is handed back
      // to the agent, where the others that are held ask the person.
      const answers = calls.map((c) => h.check(c.tool, c.input).ask);
      expect(answers).toEqual([undefined, 'ask', undefined, 'deny', undefined, 'ask']);
      const live = answers.map((a) => a !== undefined);

      // The same session as a transcript, replayed with no daemon consulted.
      const scanHome = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-mem-scan-'));
      try {
        const projDir = path.join(scanHome, '.claude', 'projects', '-p');
        fs.mkdirSync(projDir, { recursive: true });
        const t0 = Date.now() - 60_000;
        const at = (i: number) => new Date(t0 + i * 1000).toISOString();
        const reHome = (v: unknown): unknown =>
          JSON.parse(JSON.stringify(v).split(h.home).join(scanHome));
        const lines: unknown[] = [
          { type: 'user', timestamp: at(0), cwd: h.proj, message: { content: prompt } },
          {
            type: 'assistant',
            timestamp: at(1),
            cwd: h.proj,
            message: {
              content: [
                {
                  type: 'tool_use',
                  id: 'tu-read',
                  name: 'WebFetch',
                  input: { url: 'https://example.com/releases/v4.2', prompt: 'Summarize.' },
                },
              ],
            },
          },
          {
            type: 'user',
            timestamp: at(2),
            cwd: h.proj,
            message: { content: [{ type: 'tool_result', tool_use_id: 'tu-read', content: PAGE }] },
          },
          ...calls.map((c, i) => ({
            type: 'assistant',
            timestamp: at(10 + i),
            cwd: h.proj,
            message: {
              content: [{ type: 'tool_use', id: `tu-${i}`, name: c.tool, input: c.input }],
            },
          })),
        ];
        fs.writeFileSync(
          path.join(projDir, 'mem-536-parity.jsonl'),
          lines.map((l) => JSON.stringify(reHome(l))).join('\n') + '\n'
        );
        const scan = spawnSync(process.execPath, [CLI, 'scan', '--json', '--days', '2'], {
          encoding: 'utf8',
          timeout: 60_000,
          cwd: os.tmpdir(),
          env: { ...h.env, HOME: scanHome, USERPROFILE: scanHome, NODE9_DAEMON_PORT: '1' },
        });
        expect(scan.error).toBeUndefined();
        expect(scan.status, scan.stderr.slice(0, 400)).toBe(0);
        // The exposure rule's findings; a logged memory write is listed too,
        // under the instruction-file check's own row, and is not an ask.
        const report = JSON.parse(scan.stdout) as {
          summary: {
            sections: Array<{
              rules: Array<{
                name: string;
                findings: Array<{ timestamp: string; redirect?: boolean }>;
              }>;
            }>;
          };
        };
        const rules = report.summary.sections.flatMap((x) => x.rules);
        const flagged = new Set(
          rules
            .filter((r) => r.name === 'behavior.untrusted-content')
            .flatMap((r) => r.findings.map((f) => f.timestamp))
        );
        const replayed = calls.map((_, i) => flagged.has(at(10 + i)));
        expect(replayed).toEqual(live);
        // The forecast says which of them the agent is told about, not the person.
        const redirected = new Set(
          rules
            .filter((r) => r.name === 'behavior.untrusted-content')
            .flatMap((r) => r.findings.filter((f) => f.redirect === true).map((f) => f.timestamp))
        );
        expect(calls.map((_, i) => redirected.has(at(10 + i)))).toEqual(
          answers.map((a) => a === 'deny')
        );
      } finally {
        fs.rmSync(scanHome, { recursive: true, force: true });
      }
    },
    90_000
  );
});
