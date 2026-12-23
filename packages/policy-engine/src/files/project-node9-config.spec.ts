// A change of a project's node9 policy file (node9Firewall#445 item 2): a file
// named node9.config.json in any folder, or the `.node9/mcp-pins.json`
// beside it. Held as one question, never a block.
import { describe, expect, it } from 'vitest';
import {
  collectFileAccesses,
  evaluateProtectedFileAccess,
  PROJECT_CONFIG_RULE,
} from './protected-access';

const context = { cwd: '/work/app', homeDirs: ['/home/u', '/root'] };

function verdict(tool: string, args: object, settings: object = {}) {
  return evaluateProtectedFileAccess(collectFileAccesses(tool, args, context), context, settings);
}
function rule(command: string): string | null {
  const v = verdict('Bash', { command });
  return v && v.decision !== 'allow' ? (v.ruleName ?? 'held') : null;
}

const HELD = [
  'echo \'{"settings":{"mode":"audit"}}\' > node9.config.json',
  'echo x >> ./node9.config.json',
  'cat /tmp/x > /work/app/node9.config.json',
  'tee node9.config.json < /tmp/x',
  'cp /tmp/x node9.config.json',
  'mv /tmp/x node9.config.json',
  'mv node9.config.json /tmp/gone',
  'rm node9.config.json',
  'rm -f sub/dir/node9.config.json',
  "sed -i 's/strict/audit/' node9.config.json",
  'truncate -s 0 node9.config.json',
  'chmod 000 node9.config.json',
  'ln -sf /tmp/x node9.config.json',
  'rm node9.config.*',
  'rm node9.conf{ig,}.json',
  'rm node9.c*',
  'cd sub && rm node9.config.json',
  "sh -c 'rm node9.config.json'",
  'rm NODE9.CONFIG.JSON',
  // A copy into a folder makes that folder's policy file.
  'cp node9.config.json /srv/other',
  // The pins file beside it.
  'echo {} > .node9/mcp-pins.json',
  'rm .node9/mcp-pins.json',
  'rm .node9/mcp-pins.*',
  'rm .node*/mcp-pins.json',
  'rm .node{9,x}/mcp-pins.json',
  'mv .node9/mcp-pins.json /tmp/gone',
  'echo x > /srv/repo/.node9/mcp-pins.json',
];

const NOT_HELD = [
  'cat node9.config.json',
  'grep mode node9.config.json',
  'ls .node9',
  // A search of the folder is not aimed at the file.
  'rm *.json',
  'rm *',
  'rm -rf build',
  'rm *.config.json',
  'rm node9*',
  'rm node9*.json',
  // Another `.node9` folder outside the home is a test fixture.
  'mkdir -p /tmp/fake/home/.node9',
  'echo {} > /tmp/fake/home/.node9/config.json',
  'rm -rf /tmp/fake/home/.node9',
  'rm .node9/*',
  'echo {} > mcp-pins.json',
  'rm */mcp-pins.json',
  // Another name.
  'echo x > node9.config.json.bak',
  'echo x > my-node9.config.json',
  'echo x > node9.config.js',
  'echo x > docs/node9-config.md',
];

describe("a project's node9 policy file", () => {
  it.each(HELD)('holds: %s', (command) => {
    expect(rule(command)).toBe(PROJECT_CONFIG_RULE);
  });

  it.each(NOT_HELD)('leaves alone: %s', (command) => {
    expect(rule(command)).toBeNull();
  });

  it('holds the file tools', () => {
    for (const tool of ['Write', 'Edit']) {
      const v = verdict(tool, { file_path: '/work/app/node9.config.json', content: '{}' });
      expect(v).toMatchObject({
        decision: 'review',
        ruleName: PROJECT_CONFIG_RULE,
        checkId: 'commands.node9-disarm',
      });
    }
    expect(verdict('Read', { file_path: '/work/app/node9.config.json' })).toBeNull();
  });

  it('is a question where the check blocks, and follows off and log', () => {
    const write = { command: 'echo x > node9.config.json' };
    const at = (value: string) =>
      verdict('Bash', write, { checks: { 'commands.node9-disarm': value } });
    const blocked = at('block');
    expect(blocked?.decision).toBe('review');
    expect(blocked).not.toHaveProperty('overridable');
    expect(at('off')).toBeNull();
    expect(at('log')).toMatchObject({ decision: 'allow', logged: true });
  });

  it("keeps the home folder's own rule, block included", () => {
    const v = verdict(
      'Bash',
      { command: 'echo x > ~/.node9/config.json' },
      { checks: { 'commands.node9-disarm': 'block' } }
    );
    expect(v).toMatchObject({ decision: 'block', ruleName: 'review-node9-disarm' });
  });
});
