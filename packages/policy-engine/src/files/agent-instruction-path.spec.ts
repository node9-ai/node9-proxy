// The agent-instruction files of a project, matched below the project root.
import { describe, it, expect } from 'vitest';
import { isAgentInstructionPath } from './paths';

const ROOT = '/home/u/app';
const at = (rel: string): boolean => isAgentInstructionPath(`${ROOT}/${rel}`, ROOT);

describe('isAgentInstructionPath', () => {
  it.each([
    'CLAUDE.md',
    'AGENTS.md',
    '.mcp.json',
    '.cursorrules',
    'package.json',
    '.vscode/settings.json',
    '.claude/settings.json',
    '.claude/skills/deploy/SKILL.md',
    '.github/workflows/ci.yml',
    '.git/hooks/pre-commit',
    '.husky/pre-push',
  ])('%s is one', (rel) => {
    expect(at(rel)).toBe(true);
  });

  // macOS and Windows open these as the files above.
  it.each([
    'claude.md',
    'Agents.MD',
    '.MCP.json',
    'Package.json',
    '.VSCode/Settings.json',
    '.CLAUDE/settings.json',
    '.Claude/Skills/deploy/SKILL.md',
    '.GitHub/Workflows/ci.yml',
    '.GIT/hooks/pre-commit',
    '.HUSKY/pre-push',
  ])('%s is one under another case', (rel) => {
    expect(at(rel)).toBe(true);
  });

  it.each([
    'src/CLAUDE.md',
    'docs/claude.md.txt',
    '.claudex/settings.json',
    '.github/ISSUE_TEMPLATE/bug.yml',
    'src/package.json',
    'README.md',
  ])('%s is not', (rel) => {
    expect(at(rel)).toBe(false);
  });

  it('a path outside the root is not', () => {
    expect(isAgentInstructionPath('/home/u/other/CLAUDE.md', ROOT)).toBe(false);
    expect(isAgentInstructionPath('/home/u/app2/CLAUDE.md', ROOT)).toBe(false);
  });
});
