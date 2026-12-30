// A package runner in a hook command, and what stands in front of it.
//
// Counted first (2026-12-29) over 635 hook commands in 95 repositories with committed hooks:
// none reads `$STDIN_JSON` and none calls a runner behind `command -v`. Both shapes came from
// one project's templates, where they made four counted findings that were not true. So the
// reader is narrow on purpose: it answers only what it can show, and anything else is "no guard".
import { describe, it, expect } from 'vitest';
import { packageRunnerCalls, runnerWordCount } from './hook-guards';

const UNSET = ['STDIN_JSON'];
const guards = (cmd: string, unset: string[] = UNSET) =>
  packageRunnerCalls(cmd, unset)?.calls.map((c) => c.guard) ?? null;

describe('a runner behind a check that the tool is installed', () => {
  it('command -v, which, type and hash in front of the same name', () => {
    expect(guards('if command -v jest >/dev/null 2>&1; then npx jest "$F"; fi')).toEqual([
      'installed',
    ]);
    expect(guards('which eslint >/dev/null && npx eslint .')).toEqual(['installed']);
    expect(guards('type -p ruff && uvx ruff format')).toEqual(['installed']);
    expect(guards('hash prettier && pnpm dlx prettier --write .')).toEqual(['installed']);
  });

  it('each branch of an if / elif chain has its own check', () => {
    expect(
      guards(
        'if command -v jest >/dev/null; then npx jest; elif command -v vitest >/dev/null; then npx vitest run; fi'
      )
    ).toEqual(['installed', 'installed']);
  });

  it('a check for another tool, a negated check and the else branch are no guard', () => {
    expect(guards('if command -v jest; then npx vitest; fi')).toEqual([null]);
    expect(guards('if ! command -v jest; then npx jest; fi')).toEqual([null]);
    expect(guards('command -v deno || npx deno')).toEqual([null]);
    expect(guards('if command -v jest; then echo ok; else npx jest; fi')).toEqual([null]);
    expect(guards('if command -v jest; then echo ok; fi; npx jest')).toEqual([null]);
  });

  it('a call that names a version or a tag may still download', () => {
    expect(guards('which eslint >/dev/null && npx eslint@9 .')).toEqual([null]);
    expect(guards('command -v prettier && npx prettier@latest --write .')).toEqual([null]);
    expect(guards('command -v ruff && uvx ruff==0.8.1 format')).toEqual([null]);
  });

  it('a name the shell itself answers to is found on every machine', () => {
    expect(guards('command -v test >/dev/null && npx test')).toEqual([null]);
    expect(guards('type time && npx time')).toEqual([null]);
    expect(guards('hash kill && bunx kill')).toEqual([null]);
  });

  it('a flag in front of the package name is not read as that name', () => {
    expect(guards('command -v jest && npx -y jest')).toEqual([null]);
  });

  it('a function body runs where it is called, not where it is written', () => {
    expect(guards('if command -v jest; then run() { npx jest; }; fi; run')).toEqual([null]);
  });
});

describe('a runner behind a condition on a variable the agent never sets', () => {
  const READ = `F=$(echo $STDIN_JSON | jq -r '.tool_input.file_path // ""')`;

  it('a test that is false for an empty value keeps the runner from starting', () => {
    expect(guards(`${READ}; if [[ "$F" =~ \\.(ts|tsx)$ ]]; then npx tsc --noEmit; fi`)).toEqual([
      'unset-input',
    ]);
    expect(guards(`${READ}; if [[ "$F" == *.py ]]; then uvx ruff format "$F"; fi`)).toEqual([
      'unset-input',
    ]);
    expect(guards(`${READ}; if [[ -n "$F" && -d src ]]; then npx prettier "$F"; fi`)).toEqual([
      'unset-input',
    ]);
    expect(guards(`${READ}; [[ -f "$F" ]] && npx prettier --write "$F"`)).toEqual(['unset-input']);
    expect(guards('if [[ -n "${STDIN_JSON}" ]]; then npx a; fi')).toEqual(['unset-input']);
  });

  it('a runner after the if, or in its else branch, still runs', () => {
    expect(guards(`${READ}; if [[ "$F" == *.ts ]]; then npx a; fi; npx b`)).toEqual([
      'unset-input',
      null,
    ]);
    expect(guards(`${READ}; if [[ -n "$F" ]]; then echo x; else npx a; fi`)).toEqual([null]);
  });

  it('a test that is true for an empty value is no guard', () => {
    expect(guards(`${READ}; if [[ -z "$F" ]]; then npx a; fi`)).toEqual([null]);
    expect(guards(`${READ}; if [[ "$F" != *.md ]]; then npx a; fi`)).toEqual([null]);
    expect(guards(`${READ}; if [[ ! -n "$F" ]]; then npx a; fi`)).toEqual([null]);
    expect(guards(`${READ}; if [[ -n "$F" || -d src ]]; then npx a; fi`)).toEqual([null]);
    expect(guards(`${READ}; if [[ "$F" =~ .* ]]; then npx a; fi`)).toEqual([null]);
    // An ERE bracket class or interval can match the empty string where the same text,
    // read as a JavaScript pattern, cannot.
    expect(guards(`${READ}; if [[ "$F" =~ [[:alpha:]]* ]]; then npx a; fi`)).toEqual([null]);
    expect(guards(`${READ}; if [[ "$F" =~ a{,3} ]]; then npx a; fi`)).toEqual([null]);
  });

  it('a variable the command sets itself is not unset', () => {
    expect(guards(`STDIN_JSON=$(cat); ${READ}; if [[ -n "$F" ]]; then npx a; fi`)).toEqual([null]);
    expect(guards(`read -r STDIN_JSON; ${READ}; if [[ -n "$F" ]]; then npx a; fi`)).toEqual([null]);
  });

  it('a derived variable is known only when it is assigned once, at the top, and just read', () => {
    expect(guards(`${READ}; read F; if [[ -n "$F" ]]; then npx a; fi`)).toEqual([null]);
    expect(guards(`${READ}; F=x.ts; if [[ -n "$F" ]]; then npx a; fi`)).toEqual([null]);
    expect(guards(`if true; then ${READ}; fi; if [[ -n "$F" ]]; then npx a; fi`)).toEqual([null]);
    expect(guards(`${READ}; for F in a b; do :; done; if [[ -n "$F" ]]; then npx a; fi`)).toEqual([
      null,
    ]);
  });

  it('a pipeline that can print something for an empty input is not known to be empty', () => {
    for (const read of [
      `F=$(echo $STDIN_JSON | jq -n -r '.x')`,
      `F=$(echo $STDIN_JSON | jq -r --arg a b '$a')`,
      `F=$(echo "x$STDIN_JSON" | jq -r '.x')`,
      `F=$(echo \${STDIN_JSON:-'{"x":"a.ts"}'} | jq -r '.x')`,
      `F=$(echo $STDIN_JSON; echo a.ts)`,
      `F=$(cat)`,
    ])
      expect(guards(`${read}; if [[ -n "$F" ]]; then npx a; fi`), read).toEqual([null]);
  });

  it('with no unset variable named, nothing is assumed', () => {
    expect(guards(`${READ}; if [[ -n "$F" ]]; then npx a; fi`, [])).toEqual([null]);
  });
});

describe('what the reader does not place, it does not judge', () => {
  it('text in an echo is a mention, not a call', () => {
    const r = packageRunnerCalls(
      `if command -v depcheck >/dev/null; then npx depcheck; else echo 'Try: npx depcheck'; fi`
    );
    expect(r).toEqual({ calls: [{ name: 'depcheck', guard: 'installed' }], textMentions: 1 });
  });

  it('a runner word it cannot place, or a text that does not parse, is null', () => {
    expect(packageRunnerCalls('command -v jest && env npx jest')).toBeNull();
    expect(packageRunnerCalls('command -v jest && xargs npx jest < files')).toBeNull();
    expect(packageRunnerCalls('command -v jest && echo "$(date) npx jest"')).toBeNull();
    expect(packageRunnerCalls('if command -v jest; then npx jest')).toBeNull();
  });

  it('counts runner words the way the scanner finds them', () => {
    expect(runnerWordCount('npx a; bunx b && pnpm dlx c | yarn dlx d; bun x e; pipx run f')).toBe(
      6
    );
    expect(runnerWordCount('./block-npx-tsc.sh')).toBe(0);
  });
});
