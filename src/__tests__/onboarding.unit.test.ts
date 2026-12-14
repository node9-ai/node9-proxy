import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  onboardMachine,
  renderOnboardOutcome,
  coverageLines,
  warningBlocks,
  withCapturedLog,
} from '../onboarding';
import { writeCredentialsAndConfig } from '../credentials';
import { setupDetectedAgents } from '../setup';
import { runCloudSync, runPolicyPush } from '../daemon/sync';
import { isTestingMode } from '../cli/daemon-starter';
import { writeConfigFile } from '../config/write';

vi.mock('../config/write', () => ({
  globalConfigPath: () => '/test/config.json',
  writeConfigFile: vi.fn(),
}));
vi.mock('../credentials', () => ({ writeCredentialsAndConfig: vi.fn() }));
vi.mock('../setup', () => ({ setupDetectedAgents: vi.fn() }));
vi.mock('../daemon/sync', () => ({ runCloudSync: vi.fn(), runPolicyPush: vi.fn() }));
vi.mock('../daemon/service', () => ({
  ensureAutostartHealthy: vi.fn(() => 'skipped'),
  autostartState: vi.fn(() => 'absent'),
  installDaemonService: vi.fn(() => ({ ok: true })),
  isLoginServiceOptedOut: vi.fn(() => false),
}));
import { autostartState, installDaemonService, isLoginServiceOptedOut } from '../daemon/service';
vi.mock('../auth/daemon', () => ({ isDaemonRunning: vi.fn(() => false) }));
vi.mock('../cli/daemon-starter', () => ({ isTestingMode: vi.fn(() => false) }));
vi.mock('../config', () => ({
  DEFAULT_CONFIG: { settings: { approvers: { native: true, terminal: true } } },
  getConfig: vi.fn(() => ({ settings: { autoStartDaemon: true } })),
  _resetConfigCache: vi.fn(),
}));
import { getConfig } from '../config';

const step = (out: Awaited<ReturnType<typeof onboardMachine>>, name: string) =>
  out.steps.find((s) => s.name === name);

describe('onboardMachine', () => {
  beforeEach(() => {
    vi.mocked(writeCredentialsAndConfig).mockReturnValue({
      profileName: 'default',
      effectiveCloud: true,
    });
    vi.mocked(setupDetectedAgents).mockResolvedValue(['claude']);
    vi.mocked(runCloudSync).mockResolvedValue({
      ok: true,
      rules: 3,
      fetchedAt: '2026-08-28T00:00:00Z',
    });
    vi.mocked(runPolicyPush).mockResolvedValue({ ok: true });
    vi.mocked(isTestingMode).mockReturnValue(false);
  });

  it('is ok only when credentials + sync + register all succeed', async () => {
    const out = await onboardMachine('n9_live_x');
    expect(out.ok).toBe(true);
    expect(out.wired).toEqual(['claude']);
    expect(step(out, 'register')?.ok).toBe(true);
  });

  it('a failed cloud sync fails the onboarding with the reason', async () => {
    vi.mocked(runCloudSync).mockResolvedValue({ ok: false, reason: 'API returned 500' });
    const out = await onboardMachine('n9_live_x');
    expect(out.ok).toBe(false);
    expect(step(out, 'policy-sync')).toMatchObject({ ok: false, detail: 'API returned 500' });
  });

  it('a failed snapshot push (registration ack) fails the onboarding', async () => {
    vi.mocked(runPolicyPush).mockResolvedValue({ ok: false, reason: 'Push failed' });
    const out = await onboardMachine('n9_live_x');
    expect(out.ok).toBe(false);
    expect(step(out, 'register')).toMatchObject({ ok: false, detail: 'Push failed' });
  });

  it('an agent-wiring failure does NOT fail the onboarding (best-effort)', async () => {
    vi.mocked(setupDetectedAgents).mockRejectedValue(new Error('no settings file'));
    const out = await onboardMachine('n9_live_x');
    expect(out.ok).toBe(true);
    expect(step(out, 'agents')?.ok).toBe(false);
  });

  it('a credentials write failure short-circuits everything', async () => {
    vi.mocked(writeCredentialsAndConfig).mockImplementation(() => {
      throw new Error('EACCES');
    });
    const out = await onboardMachine('n9_live_x');
    expect(out.ok).toBe(false);
    expect(out.steps).toHaveLength(1);
    expect(runCloudSync).not.toHaveBeenCalled();
  });

  it('testing mode skips the cloud steps but still counts as ok', async () => {
    vi.mocked(isTestingMode).mockReturnValue(true);
    const out = await onboardMachine('n9_live_x');
    expect(out.ok).toBe(true);
    expect(runCloudSync).not.toHaveBeenCalled();
    expect(runPolicyPush).not.toHaveBeenCalled();
  });

  it('a named profile skips the cloud steps (they would verify the wrong key)', async () => {
    const out = await onboardMachine('n9_live_x', { profileName: 'work' });
    expect(out.ok).toBe(true);
    expect(runCloudSync).not.toHaveBeenCalled();
    expect(step(out, 'policy-sync')?.detail).toContain('named profile');
  });
});

describe('coverageLines (fw#572)', () => {
  it('names the hooked agents and says chat is not shown', () => {
    const lines = coverageLines(['claude', 'gemini']);
    expect(lines[0]).toBe(
      "Protected: Claude Code (terminal and the Claude app's Code tab), Gemini CLI."
    );
    expect(lines[1]).toContain('not chat');
    expect(lines.join('\n')).not.toContain('Claude app:');
  });
  it('does not call Codex protected before its hooks are trusted', () => {
    const lines = coverageLines(['claude', 'codex']);
    expect(lines[0]).toBe("Protected: Claude Code (terminal and the Claude app's Code tab).");
    expect(lines).toContain(
      'Codex: protected after you approve node9 once. Open Codex and choose "Trust all and continue".'
    );
  });
  it('says what the Claude app is and is not covered for', () => {
    const lines = coverageLines(['claude', 'claudeDesktop']);
    expect(lines).toHaveLength(3);
    expect(lines[2]).toContain('not Chat or Cowork');
  });
  it('an MCP-only agent is not listed as protected', () => {
    expect(coverageLines(['claudeDesktop'])).toEqual([
      'Claude app: only its Code tab and local MCP servers run through node9, not Chat or Cowork.',
    ]);
    expect(coverageLines([])).toEqual([]);
  });
});

describe('renderOnboardOutcome', () => {
  it('names the workspace and shows coverage on success', () => {
    const text = renderOnboardOutcome(
      { ok: true, wired: ['claude', 'claudeDesktop'], steps: [] },
      { workspaceName: 'Laptop' }
    );
    expect(text).toContain('Connected to workspace "Laptop"');
    expect(text).toContain('not Chat or Cowork');
  });
  it('drops the Claude Desktop pre-execution-hook note from the warnings', async () => {
    vi.mocked(setupDetectedAgents).mockImplementation(async () => {
      console.log(
        '  ⚠️  Note: Claude Desktop does not support pre-execution hooks.\n' +
          '     MCP proxy wrapping is the only supported protection mode.'
      );
      return ['claudeDesktop'];
    });
    const out = await onboardMachine('n9_live_x');
    expect(out.warnings ?? []).toHaveLength(0);
  });
  it('claims success only when ok, and carries failure reasons', async () => {
    vi.mocked(runPolicyPush).mockResolvedValue({ ok: false, reason: 'network down' });
    const out = await onboardMachine('n9_live_x');
    const text = renderOnboardOutcome(out, { workspaceName: 'Acme' });
    expect(text).not.toContain('✅');
    expect(text).toContain('Connection incomplete');
    expect(text).toContain('network down');
    expect(text).toContain('node9 sync');
  });
});

// fw#550 step B: the dashboard says how many of the person's own rules it
// does not have; login prints the one line that matches their role.
describe('renderOnboardOutcome: own rules not in the workspace', () => {
  const answer = (canImport: boolean, pending = 3) => ({
    pending,
    canImport,
    reviewUrl: 'https://app.example.test/platform/import-rules?machine=k1&workspace=w1',
  });
  const member = { connected: true, kept: false, ownRules: 3 };

  it('an admin gets the link to the page that adds them', async () => {
    vi.mocked(runPolicyPush).mockResolvedValue({ ok: true, localRules: answer(true) });
    vi.mocked(getConfig).mockReturnValue({
      settings: { autoStartDaemon: true },
      localPolicy: { connected: true, kept: true, ownRules: 3 },
    } as never);
    const out = await onboardMachine('n9_live_x');
    const text = renderOnboardOutcome(out);
    expect(text).toContain(
      '3 local rules are not in the dashboard. Review and add them: https://app.example.test/platform/import-rules?machine=k1&workspace=w1'
    );
    // The sole member's own line stays: their rules still apply.
    expect(text).toContain('Your local policy stays on');
  });

  it('a member is told only an admin can add them, in place of the inert line', async () => {
    vi.mocked(runPolicyPush).mockResolvedValue({ ok: true, localRules: answer(false, 1) });
    vi.mocked(getConfig).mockReturnValue({
      settings: { autoStartDaemon: true },
      localPolicy: member,
    } as never);
    const text = renderOnboardOutcome(await onboardMachine('n9_live_x'));
    expect(text).toContain(
      'Your 1 local rule does not apply in this workspace. Only a workspace admin can add it, from Machines in the dashboard.'
    );
    expect(text).not.toContain('They come back after node9 logout');
    expect(text).not.toContain('https://');
  });

  it('nothing pending, or an older dashboard: the lines as before', async () => {
    vi.mocked(getConfig).mockReturnValue({
      settings: { autoStartDaemon: true },
      localPolicy: member,
    } as never);
    for (const push of [{ ok: true, localRules: answer(true, 0) }, { ok: true }] as const) {
      vi.mocked(runPolicyPush).mockResolvedValue(push);
      const text = renderOnboardOutcome(await onboardMachine('n9_live_x'));
      expect(text).toContain('They come back after node9 logout');
      expect(text).not.toContain('not in the dashboard');
    }
  });
});

describe('dashboard login service prompt', () => {
  const input = Object.getOwnPropertyDescriptor(process.stdin, 'isTTY');
  const output = Object.getOwnPropertyDescriptor(process.stdout, 'isTTY');
  beforeEach(() => {
    vi.clearAllMocks();
    for (const key of [
      'NODE9_NONINTERACTIVE',
      'CI',
      'GITHUB_ACTIONS',
      'GITLAB_CI',
      'TF_BUILD',
      'BUILDKITE',
    ])
      vi.stubEnv(key, '');
    Object.defineProperty(process.stdin, 'isTTY', { configurable: true, value: true });
    Object.defineProperty(process.stdout, 'isTTY', { configurable: true, value: true });
    vi.mocked(writeCredentialsAndConfig).mockReturnValue({
      profileName: 'default',
      effectiveCloud: true,
    });
    vi.mocked(setupDetectedAgents).mockResolvedValue([]);
    vi.mocked(runCloudSync).mockResolvedValue({ ok: true, rules: 0, fetchedAt: 'now' });
    vi.mocked(runPolicyPush).mockResolvedValue({ ok: true });
    vi.mocked(isTestingMode).mockReturnValue(false);
    vi.mocked(autostartState).mockReturnValue('absent');
    vi.mocked(isLoginServiceOptedOut).mockReturnValue(false);
    vi.mocked(getConfig).mockReturnValue({ settings: { autoStartDaemon: true } } as never);
    vi.mocked(installDaemonService).mockReturnValue({
      ok: true,
      platform: 'systemd',
      alreadyInstalled: false,
    });
  });
  afterEach(() => {
    if (input) Object.defineProperty(process.stdin, 'isTTY', input);
    else Reflect.deleteProperty(process.stdin, 'isTTY');
    if (output) Object.defineProperty(process.stdout, 'isTTY', output);
    else Reflect.deleteProperty(process.stdout, 'isTTY');
    vi.unstubAllEnvs();
  });
  it('restores interactive intent and installs the service without asking (fw#572)', async () => {
    vi.mocked(setupDetectedAgents).mockImplementation(async () => {
      expect(process.env.NODE9_NONINTERACTIVE).toBe('1');
      return [];
    });
    const out = await onboardMachine('n9_live_x');
    expect(process.env.NODE9_NONINTERACTIVE).toBe('');
    expect(installDaemonService).toHaveBeenCalledOnce();
    expect(step(out, 'daemon')?.ok).toBe(true);
    expect(step(out, 'daemon')?.detail).toContain('node9 daemon uninstall');
  });
  it.each(['CI', 'NODE9_NONINTERACTIVE'])('does not install the service under %s', async (key) => {
    vi.stubEnv(key, '1');
    await onboardMachine('n9_live_x');
    expect(installDaemonService).not.toHaveBeenCalled();
  });
  it('does not install when stdin is piped or cloud registration fails', async () => {
    Object.defineProperty(process.stdin, 'isTTY', { configurable: true, value: false });
    await onboardMachine('n9_live_x');
    expect(installDaemonService).not.toHaveBeenCalled();
    Object.defineProperty(process.stdin, 'isTTY', { configurable: true, value: true });
    vi.mocked(runPolicyPush).mockResolvedValue({ ok: false, reason: 'offline' });
    await onboardMachine('n9_live_x');
    expect(installDaemonService).not.toHaveBeenCalled();
  });
  it('leaves a machine alone that opted out, turned the daemon off, or has a service', async () => {
    vi.mocked(isLoginServiceOptedOut).mockReturnValue(true);
    await onboardMachine('n9_live_x');
    vi.mocked(isLoginServiceOptedOut).mockReturnValue(false);
    vi.mocked(getConfig).mockReturnValue({ settings: { autoStartDaemon: false } } as never);
    await onboardMachine('n9_live_x');
    vi.mocked(getConfig).mockReturnValue({ settings: { autoStartDaemon: true } } as never);
    vi.mocked(autostartState).mockReturnValue('enabled');
    await onboardMachine('n9_live_x');
    expect(installDaemonService).not.toHaveBeenCalled();
  });
  it('keeps a successful login when writing config.json throws', async () => {
    vi.mocked(writeConfigFile).mockImplementationOnce(() => {
      throw new Error('config.json is not valid JSON');
    });
    const out = await onboardMachine('n9_live_x');
    expect(out.ok).toBe(true);
    expect(step(out, 'daemon')?.ok).toBe(false);
  });
  it('keeps a successful login when the service install fails', async () => {
    vi.mocked(installDaemonService).mockReturnValue({
      ok: false,
      reason: 'service manager unavailable',
    });
    const out = await onboardMachine('n9_live_x');
    expect(out.ok).toBe(true);
    expect(step(out, 'daemon')?.ok).toBe(false);
    expect(step(out, 'daemon')?.detail).toContain('node9 daemon install');
  });
});

// What two Gemini-family agents and Copilot printed during a real login
// (2026-12-10), trimmed: the narration that buried the local-rules line.
const NARRATION = [
  '  ⚠️  Gemini CLI stops serving AI Pro/Ultra and free tiers on 2026-06-18\n     (replaced by Antigravity). If you use agy, run: node9 agents add antigravity',
  '',
  '  ✅ BeforeTool hook added → node9 check',
  '🛡️  Node9 is now protecting Gemini CLI!\n    Restart Gemini CLI for changes to take effect.',
  '   💡 Node9 will protect you automatically using Native OS popups.',
  '  ⚠️  Found node9 hooks for the legacy Gemini CLI in ~/.gemini/settings.json.\n     Gemini CLI stops serving AI Pro/Ultra and free tiers on 2026-06-18.\n     Keep them only if you still use Gemini CLI (e.g. enterprise Code Assist).',
  '',
  '  ⚠️  Gemini CLI stops serving AI Pro/Ultra and free tiers on 2026-06-18\n     (replaced by Antigravity). If you use agy, run: node9 agents add antigravity',
  '  ✅ PreToolUse hook added  → node9 check',
];

describe('login output (fw#550: the local-rules line was buried)', () => {
  it('keeps only the warnings from the wiring narration, each once', () => {
    const blocks = warningBlocks(NARRATION);
    expect(blocks).toHaveLength(2);
    expect(blocks[0]).toContain('(replaced by Antigravity)');
    expect(blocks[1]).toContain('Keep them only if you still use Gemini CLI');
    expect(blocks.join('\n')).not.toMatch(/hook added|protecting|Native OS/);
  });

  it('captures console.log and always restores it', async () => {
    const original = console.log;
    const { out } = await withCapturedLog(async () => {
      console.log('a', 1);
      return 0;
    });
    expect(out).toEqual(['a 1']);
    await expect(
      withCapturedLog(async () => {
        throw new Error('boom');
      })
    ).rejects.toThrow('boom');
    expect(console.log).toBe(original);
  });

  it('wires agents quietly and hands the warnings to the scorecard', async () => {
    vi.mocked(writeCredentialsAndConfig).mockReturnValue({
      profileName: 'default',
      effectiveCloud: true,
    });
    vi.mocked(setupDetectedAgents).mockImplementation(async () => {
      for (const l of NARRATION) console.log(l);
      return ['gemini', 'antigravity'];
    });
    vi.mocked(runCloudSync).mockResolvedValue({ ok: true, rules: 0 } as never);
    vi.mocked(runPolicyPush).mockResolvedValue({ ok: true });
    const spy = vi.spyOn(console, 'log');
    const out = await onboardMachine('n9_live_x');
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
    expect(out.warnings).toHaveLength(2);
    const text = renderOnboardOutcome(out);
    expect(text).toContain('Agents: wired: gemini, antigravity');
    expect(text.trimEnd().endsWith('(e.g. enterprise Code Assist).')).toBe(true);
  });

  it('puts the local-rules line right under the headline', () => {
    vi.mocked(getConfig).mockReturnValueOnce({
      localPolicy: { connected: true, kept: true, ownRules: 3 },
    } as never);
    const text = renderOnboardOutcome(
      {
        ok: true,
        wired: [],
        steps: [{ name: 'credentials', ok: true, detail: 'saved to ~/.node9' }],
      },
      { workspaceName: 'hermes' }
    );
    const lines = text.split('\n');
    expect(lines[0]).toContain('Connected to workspace "hermes"');
    expect(lines[1]).toBe('');
    expect(lines[2]).toContain('Your local policy stays on: 3 rules');
    expect(lines[3]).toBe('');
    expect(lines[4]).toContain('Credentials');
  });

  it('a team workspace gets the warning in the same place', () => {
    vi.mocked(getConfig).mockReturnValueOnce({
      localPolicy: { connected: true, kept: false, ownRules: 97 },
    } as never);
    const text = renderOnboardOutcome({ ok: true, wired: [], steps: [] });
    expect(text.split('\n')[2]).toContain('⚠ Your 97 local rules do not apply');
  });
});
