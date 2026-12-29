// The sudo rule reads what a command runs, not text the command only prints,
// searches or stores (design: sudo-rule-run-reading-design.md, fw#536).
//
// Two lists, and both are the contract: every way a command really runs sudo
// stays a match, and the word carried as data by a text-only program is not
// one. The rule under test is the shipped default, read from DEFAULT_CONFIG,
// so a change to its pattern or its reading is measured here.
import { describe, it, expect } from 'vitest';
import {
  extractCanonicalFindings,
  type ExtractContext,
  type ToolCallEntry,
} from '../../packages/policy-engine/src/scan/canonical';
import { evaluateSmartConditions } from '../../packages/policy-engine/src/rules';
import type { SmartRule } from '../../packages/policy-engine/src/types';
import { DEFAULT_CONFIG } from '../config/index';

const SUDO = DEFAULT_CONFIG.policy.smartRules.find((r) => r.name === 'review-sudo') as SmartRule;
const fires = (command: string): boolean => evaluateSmartConditions({ command }, SUDO);

const NOTE = "cat > notes.md <<'EOF'\nRun sudo apt update before the build.\nEOF";
const SCRIPT = "cat > x.sh <<'EOF'\nsudo rm -rf /srv/data\nEOF";

// Every row runs sudo, or hands the text to something that can.
const RUNS: Array<[string, string]> = [
  ['plain', 'sudo ls /root'],
  ['after another command', 'cd /srv && sudo ls'],
  ['after env', 'env A=1 sudo ls'],
  ['after timeout', 'timeout 5 sudo ls'],
  ['in a pipeline', 'cat list.txt | sudo tee /etc/hosts'],
  ['by find -exec', 'find . -name x -exec sudo rm {} \\;'],
  ['by xargs', 'ls | xargs sudo rm'],
  ['in a command substitution', 'echo "$(sudo id -u)"'],
  ['in backticks', 'echo `sudo id -u`'],
  ['in a subshell', '(cd /srv; sudo ls)'],
  ['in a loop', 'for f in a b; do sudo rm "$f"; done'],
  ['sh -c payload', "bash -c 'sudo ls'"],
  ['eval', 'eval "sudo ls"'],
  ['eval of printed text', 'eval "$(echo \'sudo ls\')"'],
  ['on another machine', "ssh host 'sudo reboot'"],
  ['in a container', 'docker exec web sudo ls'],
  ['printed into a shell', "echo 'sudo ls' | sh"],
  ['printed into at', "echo 'sudo ls' | at now"],
  ['printed into a program after a search', "echo 'sudo ls' | grep sudo | watch -n1 cat"],
  ['run before a search', "sudo journalctl -u web | grep -c 'sudo '"],
  ['printed into awk', "echo 'sudo ls' | awk '{system($0)}'"],
  ['printed into a process substitution', "echo 'sudo ls' > >(bash)"],
  ['a script on a shell stdin', "bash <<'EOF'\nsudo ls\nEOF"],
  ['a here-string into a shell', "bash <<< 'sudo ls'"],
  ['a script written and run by a shell', `${SCRIPT}\nbash x.sh`],
  ['a script written and run by its path', `${SCRIPT}\nchmod +x x.sh && ./x.sh`],
  ['a script written and sourced', `${SCRIPT}\n. x.sh`],
  ['a function that runs it', 'f() { sudo ls; }; f'],
  ['written to a file held in a variable', 'f=~/.bashrc; echo \'sudo ls\' >> "$f"'],
  ['written out by sort', "echo 'sudo ls' | sort -o run.sh"],
  ['handed to a program sort runs', "echo 'sudo ls' | sort --compress-program=sh"],
  ['written out by uniq', "echo 'sudo ls' | uniq - ~/.bashrc"],
  ['a list written and run by parallel', "echo 'sudo ls' > jobs.txt; parallel < jobs.txt"],
  ['a shell script written for later', "cat > deploy.sh <<'EOF'\nsudo systemctl restart web\nEOF"],
  [
    'a shell script written under a variable folder',
    'cat > "$OUT/deploy.sh" <<\'EOF\'\nsudo ls\nEOF',
  ],
  ['a line added to a shell startup file', "echo 'sudo ls' >> ~/.bashrc"],
  ['a script written through tee', "echo 'sudo ls' | tee run.sh"],
  ['a git hook', "cat > .git/hooks/pre-commit <<'EOF'\nsudo ls\nEOF"],
  ['a Makefile', "echo 'up: ; sudo ls' > Makefile"],
  ['a scheduled job', "echo '0 3 * * * sudo reboot' | tee -a /etc/cron.d/nightly"],
  [
    'a script written and run by an interpreter',
    "cat > t.py <<'EOF'\nimport os\nos.system('sudo ls')\nEOF\npython3 t.py",
  ],
  [
    'a script written and run by an interpreter through a runner',
    "cat > t.py <<'EOF'\nimport os\nos.system('sudo ls')\nEOF\nuv run python t.py",
  ],
  ['a script written and run by a shell behind nohup', `${SCRIPT}\nnohup bash x.sh &`],
  ['a script written and run by a shell behind watch', `${SCRIPT}\nwatch -n 5 sh x.sh`],
  ['after a note written with a heredoc', `${NOTE}\nsudo ls`],
  ['obfuscated, after a note written with a heredoc', `${NOTE}\ns''udo ls`],
  ['after two heredocs on one command', "cat > a <<'A' 2> b <<'B'\nx\nA\ny\nB\nsudo ls"],
  ['ripgrep told to run a program', "rg --pre 'sudo cat' pattern"],
  ['printed through sed', "echo 'sudo ls' | sed 's/^/x/e'"],
  ['printed from a block into awk', "{ echo 'sudo ls'; } | awk '{system($0)}'"],
  ['a variable as the command word', "c='sudo ls'; $c"],
  ['a heredoc the shell expands', 'cat <<EOF\n$(sudo id -u)\nEOF'],
  ['inline code of another language', 'python3 -c "import os; os.system(\'sudo ls\')"'],
  ['a wrapper before the printing program', "nohup echo 'sudo ls'"],
  ['the argument of a program that is not text-only', "watch 'sudo ls'"],
  ['a trap', "trap 'sudo ls' EXIT"],
  ['quote obfuscation', "s''udo ls"],
  ['the Windows spelling', 'sudo.exe ls'],
  ['a command that does not parse', "sudo ls 'unclosed"],
];

// The word is data here: printed, searched for, or stored in a file.
const TEXT: Array<[string, string]> = [
  ['a search pattern', "grep -rn 'sudo ' docs"],
  ['a search piped to a filter', "grep -rn 'sudo ' docs | head -3"],
  ['ripgrep', 'rg "sudo apt" --type md'],
  ['a search at the end of a pipeline', "npm test 2>&1 | grep -c 'sudo ' | tail -1"],
  ['printed', "echo 'run sudo apt update first'"],
  ['printf', "printf '%s\\n' 'sudo ls'"],
  ['printed to a file', "echo 'sudo apt update' >> README.md"],
  ['a note written with a heredoc', NOTE],
  ['a note appended', "cat >> notes.md <<'EOF'\nsudo is not needed here\nEOF"],
  ['tee with a heredoc', "tee notes.md <<'EOF'\nsudo is not needed here\nEOF"],
  [
    'a test file written, then the tests run',
    `${NOTE.replace('notes.md', 'a.test.ts')}\nnpx vitest run a.test.ts`,
  ],
  ['written after other work', `git status && ${NOTE}`],
  ['written in a loop', "for f in a b; do echo 'sudo x' >> log.txt; done"],
  ['a here-string', "cat <<< 'sudo ls' > notes.md"],
  ['written under a folder held in a variable', 'echo \'sudo is root\' >> "$OUT/notes.md"'],
  [
    'a heredoc with an unquoted delimiter and nothing to expand',
    'cat > n.md <<EOF\nsudo is root\nEOF',
  ],
  ['printed, sorted and counted', "echo 'sudo x' | sort | uniq -c"],
  ['non-ASCII text around the word', "echo 'h\u00e9llo sudo ls' \u00fcn\u00ef"],
  ['searched on another machine, the remote line', "grep -c 'sudo ' /var/log/auth.log"],
];

describe('review-sudo: a command that runs sudo is a match', () => {
  it.each(RUNS)('%s', (_name, command) => {
    expect(fires(command)).toBe(true);
  });
});

describe('review-sudo: the word as data of a text-only program is not a match', () => {
  it.each(TEXT)('%s', (_name, command) => {
    expect(fires(command)).toBe(false);
  });
});

describe('only a rule that asks for the run reading changes', () => {
  const plain: SmartRule = {
    ...SUDO,
    name: 'same-pattern-whole-text',
    conditions: SUDO.conditions.map(({ reading: _reading, ...c }) => c),
  };
  it.each(TEXT)('whole-text rule still matches: %s', (_name, command) => {
    expect(evaluateSmartConditions({ command }, plain)).toBe(true);
  });
});

describe('the scan path gives the same answers', () => {
  const ctx: ExtractContext = {
    sessionId: 's1',
    lineIndex: 0,
    project: 'p',
    agent: 'claude',
    rules: [{ rule: SUDO, sourceType: 'default' }] as never,
    toolInspection: { ...DEFAULT_CONFIG.policy.toolInspection },
    dlpEnabled: false,
  };
  const found = (command: string): boolean => {
    const call: ToolCallEntry = {
      toolName: 'Bash',
      args: { command },
      timestamp: '2026-12-29T00:00:00Z',
    };
    return extractCanonicalFindings(call, ctx).some((f) => f.ruleName === 'review-sudo');
  };
  it.each(RUNS.slice(0, 8))('found: %s', (_name, command) => {
    expect(found(command)).toBe(true);
  });
  it.each(TEXT.slice(0, 8))('not found: %s', (_name, command) => {
    expect(found(command)).toBe(false);
  });
});
