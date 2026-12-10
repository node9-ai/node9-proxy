/**
 * The Windows shell launch test runs in its own CI step, after the main suite.
 *
 * hook-command-windows-shells.test.ts starts powershell.exe. Under the full
 * suite's parallel load, PowerShell 5.1 sometimes fails to start for more than
 * 20 s, twice in a row, and the case fails although the command under test is
 * fine (2 of 150 CI runs up to 2026-12-10, and once on a release PR). Alone on
 * the runner it never stalled (90 of 90 launches). So the main `npm test` step
 * leaves that file out and the next step runs it by itself.
 *
 * These checks keep the split whole: if the exclude stays but the solo step is
 * dropped or renamed away, the file would silently stop running in CI.
 */
import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';
import { parse } from 'yaml';

const root = path.resolve(__dirname, '../..');
const SHELL_TEST = 'src/__tests__/hook-command-windows-shells.test.ts';

interface Step {
  name?: string;
  if?: string;
  run?: string;
  env?: Record<string, string>;
}

function testJobSteps(): Step[] {
  const yml = parse(fs.readFileSync(path.join(root, '.github/workflows/ci.yml'), 'utf8')) as {
    jobs: { test: { steps: Step[] } };
  };
  return yml.jobs.test.steps;
}

describe('CI runs the Windows shell launch test alone', () => {
  it('the file the steps name exists', () => {
    expect(fs.existsSync(path.join(root, SHELL_TEST))).toBe(true);
  });

  it('the main test step leaves that file out', () => {
    const main = testJobSteps().find((s) => s.name === 'Test');
    expect(main?.run).toBeDefined();
    expect(main!.run!.trim()).toBe(`npm test -- --exclude ${SHELL_TEST}`);
  });

  it('a later step runs only that file, even when the main suite failed', () => {
    const steps = testJobSteps();
    const mainAt = steps.findIndex((s) => s.name === 'Test');
    const soloAt = steps.findIndex((s) => s.run?.trim() === `npm test -- ${SHELL_TEST}`);
    expect(soloAt).toBeGreaterThan(mainAt);
    const solo = steps[soloAt];
    expect(solo.if).toContain('!cancelled()');
    expect(solo.env?.NODE9_TESTING).toBe('1');
  });
});
