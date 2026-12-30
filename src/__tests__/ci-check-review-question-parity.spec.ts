// The question printed above a "Worth a look" item is written twice: in the engine
// (src/ci-check/tier.ts) and in the action's comment.js, which is plain CommonJS outside the
// build. A rule added to one and not the other falls through to the last line of the list,
// "Is this an instruction the agent follows, or text for a person?", which is wrong for
// anything that is not instruction text. Seen on a catalog (2026-12-29): that question stood
// above 48 skill grants.

import { describe, it, expect } from 'vitest';
import path from 'path';
import { createRequire } from 'module';
import { scanTree } from '../ci-check';
import { reviewQuestion } from '../ci-check/tier';
import type { RepoTree } from '../ci-check/types';

const comment = createRequire(__filename)(path.resolve(__dirname, '../../comment.js')) as {
  renderComment: (r: object) => string;
};

const INSTRUCTION_TEXT = 'Is this an instruction the agent follows, or text for a person?';

const SKILL =
  '---\nname: writer\ndescription: Writes files.\nallowed-tools: Bash, Write\n---\n\nWrite the file.\n';
const SETTINGS = JSON.stringify({
  hooks: {
    PostToolUse: [
      {
        matcher: 'Write',
        hooks: [
          {
            type: 'command',
            command: 'if command -v depcheck >/dev/null 2>&1; then npx depcheck; fi',
          },
        ],
      },
    ],
  },
});

const tree: RepoTree = {
  source: 'unit',
  notes: [],
  files: [
    { path: '.claude/skills/writer/SKILL.md', content: SKILL },
    { path: '.claude/settings.json', content: SETTINGS },
  ],
  paths: ['.claude/skills/writer/SKILL.md', '.claude/settings.json'],
  pathsComplete: true,
};

describe('the question above a review item', () => {
  const res = scanTree(tree);
  const rules = res.findings.filter((f) => f.tier === 'review').map((f) => f.rule);

  it('a skill grant and a guarded hook runner are review items here', () => {
    expect(rules).toContain('CI-1.skill-allowed-tools');
    expect(rules).toContain('CI-1.hook-remote-code-guarded');
  });

  it('neither is asked whether it is instruction text', () => {
    for (const rule of ['CI-1.skill-allowed-tools', 'CI-1.hook-remote-code-guarded'])
      expect(reviewQuestion(rule), rule).not.toBe(INSTRUCTION_TEXT);
  });

  it("the action's comment asks the engine's question for each", () => {
    const md = comment.renderComment(res);
    // Skill grants are one summary line in the comment, with no question of their own.
    for (const rule of rules.filter((r) => r !== 'CI-1.skill-allowed-tools'))
      expect(md, rule).toContain(`Check: ${reviewQuestion(rule)}`);
    expect(md).not.toContain(INSTRUCTION_TEXT);
  });
});
