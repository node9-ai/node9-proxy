// VS Code's Copilot agent reaches node9 through the Copilot hook, but sends
// its own tool names and fields. Each payload here is what VS Code 1.139 sent
// in the live capture of 2026-12-03 (docs roadmap/active/
// vscode-copilot-tools-design.md, section 2); each must get the verdict the
// same action gets under Claude Code's names.
// Run through the same translation `node9 check` applies on entry.
import { describe, it, expect, beforeEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { explainPolicy } from '../policy';
import { _resetConfigCache } from '../config';
import { canonicalToolInput, canonicalToolName } from '../utils/hook-payload';

const home = os.homedir();
const project = path.join(home, 'node9-hook-test');
const env = path.join(project, '.env');
const bashrc = path.join(home, '.bashrc');

beforeEach(() => {
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
  fs.writeFileSync(
    path.join(home, '.node9', 'config.json'),
    JSON.stringify({ settings: { mode: 'standard' } })
  );
  _resetConfigCache();
  fs.mkdirSync(project, { recursive: true });
  fs.writeFileSync(env, 'DEMO_TOKEN=not-a-real-secret\n');
});

/** The verdict for a payload as `node9 check` sees it: names and fields
 *  translated at the hook entry first (check.ts). */
const verdict = async (tool: string, args: Record<string, unknown>) =>
  (await explainPolicy(canonicalToolName(tool), canonicalToolInput(tool, args))).decision;

describe('VS Code Copilot agent tools get the verdict of the same action under Claude names', () => {
  it('run_in_terminal is a shell command', async () => {
    const args = {
      command: `cat ${env}`,
      explanation: 'Show the file.',
      goal: 'Show .env',
      mode: 'sync',
    };
    const expected = await verdict('Bash', { command: `cat ${env}` });
    expect(expected).not.toBe('allow');
    expect(await verdict('run_in_terminal', args)).toBe(expected);
  });

  it('Read with filePath reads the file it names', async () => {
    const expected = await verdict('Read', { file_path: env });
    expect(expected).not.toBe('allow');
    expect(await verdict('Read', { filePath: env, startLine: 1, endLine: 30 })).toBe(expected);
  });

  // A write to .env is held on every platform (a write to ~/.bashrc is not
  // a startup file on Windows, so it could not show the mapping there).
  it('create_file with filePath writes the file it names', async () => {
    const expected = await verdict('Write', { file_path: env, content: 'x' });
    expect(expected).not.toBe('allow');
    expect(await verdict('create_file', { filePath: env, content: 'x' })).toBe(expected);
  });

  it('replace_string_in_file with filePath edits the file it names', async () => {
    const expected = await verdict('Edit', { file_path: env, old_string: 'a', new_string: 'b' });
    expect(expected).not.toBe('allow');
    expect(
      await verdict('replace_string_in_file', { filePath: env, oldString: 'a', newString: 'b' })
    ).toBe(expected);
  });

  it('apply_patch writes every file its headers name', async () => {
    const expected = await verdict('Write', { file_path: bashrc, content: 'x' });
    const patch = [
      '*** Begin Patch',
      `*** Update File: ${path.join(project, 'readme.txt')}`,
      '@@',
      '-hello',
      '+goodbye',
      `*** Update File: ${bashrc}`,
      '@@',
      '-a',
      '+b',
      '*** End Patch',
    ].join('\n');
    expect(await verdict('apply_patch', { input: patch, explanation: 'x' })).toBe(expected);
  });

  it('harmless calls still pass', async () => {
    const readme = path.join(project, 'readme.txt');
    fs.writeFileSync(readme, 'hello\n');
    expect(await verdict('run_in_terminal', { command: 'ls', mode: 'sync' })).toBe('allow');
    expect(await verdict('Read', { filePath: readme, startLine: 1, endLine: 30 })).toBe('allow');
    expect(
      await verdict('create_file', { filePath: path.join(project, 'notes.txt'), content: 'x' })
    ).toBe('allow');
    const patch = `*** Begin Patch\n*** Update File: ${readme}\n@@\n-hello\n+goodbye\n*** End Patch`;
    expect(await verdict('apply_patch', { input: patch, explanation: 'x' })).toBe('allow');
  });
});
