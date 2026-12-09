// fw#550 phase 0: the texts and the one-time notice around a single-member
// machine's local policy.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  localPolicyLoginLine,
  localPolicyNoticePath,
  localPolicyOffNotice,
  localRulesInertLine,
  recordSoleMemberChange,
  showLocalPolicyOffNotice,
} from '../local-policy-notice';

let home = '';
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'node9-lp-notice-'));
  fs.mkdirSync(path.join(home, '.node9'), { recursive: true });
});
afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

describe('login line', () => {
  it('says the local policy stays on for the only member', () => {
    expect(localPolicyLoginLine({ connected: true, kept: true, ownRules: 97 })).toBe(
      'Your local policy stays on: 97 rules from ~/.node9/config.json still apply, because you are the only member of this workspace. Workspace rules apply too.'
    );
  });
  it('says plainly that the rules stop applying on a team workspace', () => {
    expect(localPolicyLoginLine({ connected: true, kept: false, ownRules: 2 })).toBe(
      'Your 2 local rules do not apply while this machine is in the workspace: the workspace policy governs it. They come back after node9 logout.'
    );
    expect(localPolicyLoginLine({ connected: true, kept: false, ownRules: 1 })).toContain(
      'Your 1 local rule does not apply'
    );
  });
  it('says nothing without own rules or without a connection', () => {
    expect(localPolicyLoginLine({ connected: true, kept: true, ownRules: 0 })).toBeNull();
    expect(localPolicyLoginLine({ connected: false, kept: false, ownRules: 5 })).toBeNull();
    expect(localPolicyLoginLine(undefined)).toBeNull();
  });
  it('product copy has no em dash', () => {
    for (const t of [
      localPolicyLoginLine({ connected: true, kept: true, ownRules: 3 }),
      localPolicyLoginLine({ connected: true, kept: false, ownRules: 3 }),
      localRulesInertLine({ connected: true, kept: false, ownRules: 3 }),
      localPolicyOffNotice(3),
    ])
      expect(t).not.toContain('—');
  });
});

describe('status line', () => {
  it('only when connected, not kept, with own rules', () => {
    expect(localRulesInertLine({ connected: true, kept: false, ownRules: 4 })).toBe(
      '4 local rules are not in force while this machine is in the workspace (back after node9 logout)'
    );
    expect(localRulesInertLine({ connected: true, kept: true, ownRules: 4 })).toBeNull();
    expect(localRulesInertLine({ connected: false, kept: false, ownRules: 4 })).toBeNull();
    expect(localRulesInertLine({ connected: true, kept: false, ownRules: 0 })).toBeNull();
  });
});

describe('the one-time notice', () => {
  const file = () => localPolicyNoticePath(home);

  it('is recorded when the flag goes from on to off', () => {
    recordSoleMemberChange({ soleMember: true }, false, undefined, home);
    expect(fs.existsSync(file())).toBe(true);
  });

  it('is not recorded for a machine that never had the flag', () => {
    recordSoleMemberChange({}, false, undefined, home);
    recordSoleMemberChange(null, false, undefined, home);
    expect(fs.existsSync(file())).toBe(false);
  });

  it('a login to another workspace is not "another member"', () => {
    recordSoleMemberChange({ soleMember: true, workspaceId: 'ws-a' }, false, 'ws-b', home);
    expect(fs.existsSync(file())).toBe(false);
    recordSoleMemberChange({ soleMember: true, workspaceId: 'ws-a' }, false, 'ws-a', home);
    expect(fs.existsSync(file())).toBe(true);
  });

  it('is cleared when the flag comes back', () => {
    recordSoleMemberChange({ soleMember: true }, false, undefined, home);
    recordSoleMemberChange({}, true, undefined, home);
    expect(fs.existsSync(file())).toBe(false);
  });

  it('prints once to a person, then never again', () => {
    recordSoleMemberChange({ soleMember: true }, false, undefined, home);
    const out: string[] = [];
    showLocalPolicyOffNotice(
      true,
      () => 97,
      (l) => out.push(l),
      home
    );
    showLocalPolicyOffNotice(
      true,
      () => 97,
      (l) => out.push(l),
      home
    );
    expect(out).toEqual([localPolicyOffNotice(97)]);
    expect(out[0]).toContain('Your 97 local rules no longer apply');
  });

  it('a command without a person keeps it pending and never reads the config', () => {
    recordSoleMemberChange({ soleMember: true }, false, undefined, home);
    let read = false;
    showLocalPolicyOffNotice(
      false,
      () => {
        read = true;
        return 1;
      },
      () => {},
      home
    );
    expect(read).toBe(false);
    expect(fs.existsSync(file())).toBe(true);
  });

  it('nothing to say without own rules, and the record is cleared', () => {
    recordSoleMemberChange({ soleMember: true }, false, undefined, home);
    const out: string[] = [];
    showLocalPolicyOffNotice(
      true,
      () => 0,
      (l) => out.push(l),
      home
    );
    expect(out).toEqual([]);
    expect(fs.existsSync(file())).toBe(false);
  });

  it('never throws', () => {
    expect(() =>
      showLocalPolicyOffNotice(
        true,
        () => {
          throw new Error('config');
        },
        () => {},
        home
      )
    ).not.toThrow();
  });
});
