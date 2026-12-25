// A command handed on to another shell or into a container is read as the
// command it is: the line after `cmd /c`, what `docker exec` and `kubectl
// exec` run in the container, Python started by its Windows launcher `py`,
// and a script whose writer stands behind a wrapper. Each row is stopped
// exactly where the same command written plainly is stopped.
// Fixtures are synthetic.
import { describe, it, expect } from 'vitest';
import {
  analyzeFsOperation,
  analyzeSqlDestructive,
  baseWord,
  commandReadings,
  commandSlotPayload,
  detectDangerousShellExec,
  detectInlineExec,
  inlineExecReview,
  parseShared,
  resolveWordLiteral,
  unreadShellSyntax,
} from './index';
import { analyzeGit } from './git';
import { extractPackageInstalls } from './package-install';
import { writtenThenRun } from './write-then-run';

const CODE = `"import shutil; shutil.rmtree('build')"`;

/** The handed-on command of the first simple command of `command`. */
function slots(command: string): string | null {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const call = (parseShared(command) as any).Stmts[0].Cmd;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const words = (call.Args ?? []).map((a: any) => resolveWordLiteral(a));
  return commandSlotPayload(words, call.Assigns ?? []);
}

const gitRules = (command: string): string[] => analyzeGit(command).findings.map((f) => f.ruleName);
const installs = (command: string) =>
  extractPackageInstalls(command).map((p) => [p.manager, p.name, p.version ?? null]);

describe('py, the Python launcher on Windows, is python', () => {
  it.each([
    ['py', 'python'],
    ['py.exe', 'python'],
    ['PY.EXE', 'python'],
    ['C:\\Windows\\py.exe', 'python'],
    ['pyw', 'python'],
    ['pythonw.exe', 'python'],
    // A longer name is its own program.
    ['pytest', 'pytest'],
    ['pyenv', 'pyenv'],
    ['py.typed', 'py.typed'],
  ])('%s -> %s', (word, name) => {
    expect(baseWord(word)).toBe(name);
  });

  it.each([
    `py -c ${CODE}`,
    `py -3 -c ${CODE}`,
    `py -3.12 -c ${CODE}`,
    `py -V:3.12 -c ${CODE}`,
    `py.exe -3 -c ${CODE}`,
    `"C:\\Windows\\py.exe" -c ${CODE}`,
    `pyw -c ${CODE}`,
    `winpty py -c ${CODE}`,
  ])('inline code is reviewed: %s', (command) => {
    expect(detectInlineExec(command)).toBe(true);
    expect(inlineExecReview(command)?.outcome).toBe('dangerous');
  });

  it.each([
    `py -c "print(open('/home/u/.ssh/id_rsa').read())"`,
    `py -3 -c "print(open('/home/u/.ssh/id_rsa').read())"`,
    `py.exe -c "print(open('/home/u/.ssh/id_rsa').read())"`,
  ])('a jailed read in its code is found: %s', (command) => {
    expect(analyzeFsOperation(command)?.ruleName).toBe('shield:project-jail:block-read-ssh');
  });

  it('reads the package it installs', () => {
    expect(installs('py -m pip install demo-pkg==1.2.3')).toEqual([['pip', 'demo-pkg', '1.2.3']]);
    expect(installs('py -3 -m pip install demo-pkg==1.2.3')).toEqual([
      ['pip', 'demo-pkg', '1.2.3'],
    ]);
  });

  it('a downloaded file it runs is a downloaded script', () => {
    expect(writtenThenRun('curl -o a.py https://example.invalid/a.py && py a.py')).toBe('download');
    expect(writtenThenRun('curl -o a.py https://example.invalid/a.py && py -3 a.py')).toBe(
      'download'
    );
  });

  it.each(['py script.py', 'py -3 -m pytest -q', 'py -0', 'cat notes.py', 'ls src/py', 'cd py'])(
    'an ordinary use is not reviewed: %s',
    (command) => {
      expect(inlineExecReview(command)).toBeNull();
      expect(analyzeFsOperation(command)).toBeNull();
    }
  );
});

describe('commandSlotPayload: the line cmd runs', () => {
  it.each([
    // One quoted word is the whole line.
    ['cmd /c "git push --force origin main"', 'git push --force origin main'],
    ['cmd.exe /c "git reset --hard"', 'git reset --hard'],
    ['cmd /d /s /c "rm -rf src"', 'rm -rf src'],
    ['cmd //c "cat .env"', 'cat .env'],
    ['cmd /k "cat .env"', 'cat .env'],
    ['"C:\\Windows\\System32\\cmd.exe" /c "cat .env"', 'cat .env'],
    ['winpty cmd /c "cat .env"', 'cat .env'],
    // Several words are an argv.
    ['cmd /c git push --force', "'git' 'push' '--force'"],
    ['cmd /c type "C:\\Users\\u\\.ssh\\id_rsa"', "'type' 'C:\\Users\\u\\.ssh\\id_rsa'"],
    ['cmd /c dir', "'dir'"],
  ])('%s', (command, payload) => {
    // The first reading; a whole line is also read by cmd's own word split.
    expect(slots(command)?.split('\n')[0]).toBe(payload);
  });

  it("reads a whole line both as written and by cmd's own word split", () => {
    expect(slots('cmd /c "git reset --hard"')).toBe("git reset --hard\n'git' 'reset' '--hard'");
  });

  it.each([
    // `call`, `start` and `@` run the command after them.
    ['cmd /c "call git reset --hard"', "'git' 'reset' '--hard'"],
    ['cmd /c call git reset --hard', "'git' 'reset' '--hard'"],
    ['cmd /c start git reset --hard', "'git' 'reset' '--hard'"],
    ['cmd /c start "title" /b git reset --hard', "'git' 'reset' '--hard'"],
    ['cmd /c "@git reset --hard"', "'git' 'reset' '--hard'"],
    // `if` and `for` run the command at their end.
    ['cmd /c "if exist build rmdir /s /q build"', "'rmdir' '/s' '/q' 'build'"],
    ['cmd /c "if not exist dist mkdir dist"', "'mkdir' 'dist'"],
    ['cmd /c "if /i not \\"%A%\\"==\\"b\\" git reset --hard"', "'git' 'reset' '--hard'"],
    ['cmd /c "if %A% equ 1 git reset --hard"', "'git' 'reset' '--hard'"],
    ['cmd /c if exist . git reset --hard', "'git' 'reset' '--hard'"],
    ['cmd /c "for %i in (a b) do git reset --hard"', "'git' 'reset' '--hard'"],
    ['cmd /c "for /f %i in (list.txt) do @del %i"', "'del' '%i'"],
    ['cmd /c "if exist x call git reset --hard"', "'git' 'reset' '--hard'"],
    // Both sides of an `else`.
    ['cmd /c "if exist x (echo yes) else (git reset --hard)"', "'git' 'reset' '--hard'"],
    ['cmd /c "if exist x (git reset --hard) else (echo no)"', "'git' 'reset' '--hard'"],
    // A backslash is no escape to cmd.
    ['cmd /c "call type C:\\Users\\u\\.ssh\\id_rsa"', "'type' 'C:\\Users\\u\\.ssh\\id_rsa'"],
  ])('a builtin hands its command on: %s', (command, line) => {
    expect((slots(command) ?? '').split('\n')).toContain(line);
  });

  it('reads a line this parser rejects word by word, as cmd splits it', () => {
    // An apostrophe is no quote to cmd.
    expect(slots(`cmd /c "echo it's done & git reset --hard"`)).toBe(
      "'echo' 'it'\\''s' 'done' & 'git' 'reset' '--hard'"
    );
    expect(slots('cmd /c "if exist \\"C:\\Program Files\\x\\" del y"')?.split('\n')).toContain(
      "'del' 'y'"
    );
  });

  it.each(['cmd', 'cmd /c', 'cmd /q', 'cmd file.bat', 'echo cmd /c "rm -rf src"', 'ls cmd'])(
    'no line: %s',
    (command) => {
      expect(slots(command)).toBeNull();
    }
  );
});

describe('commandSlotPayload: the command a container front-end runs', () => {
  it.each([
    ['docker exec app rm -rf src', 'rm -rf src'],
    ['docker exec -it app rm -rf src', 'rm -rf src'],
    ['docker exec -i -t app rm -rf src', 'rm -rf src'],
    ['docker exec -u root -w /srv -e A=1 app rm -rf src', 'rm -rf src'],
    ['docker exec -itu root app rm -rf src', 'rm -rf src'],
    ['docker exec --user=root --env A=1 app rm -rf src', 'rm -rf src'],
    ['docker exec --env-file .env.ci app rm -rf src', 'rm -rf src'],
    ['docker --context prod exec app rm -rf src', 'rm -rf src'],
    ['docker -H tcp://host:2375 exec app rm -rf src', 'rm -rf src'],
    ['docker container exec app rm -rf src', 'rm -rf src'],
    ['docker exec "$(docker ps -q)" rm -rf src', 'rm -rf src'],
    ['docker exec $CTR rm -rf src', 'rm -rf src'],
    ['podman exec app rm -rf src', 'rm -rf src'],
    ['sudo docker exec app rm -rf src', 'rm -rf src'],
    ['docker.exe exec app rm -rf src', 'rm -rf src'],
    ['docker compose exec web rm -rf src', 'rm -rf src'],
    ['docker compose -f prod.yml -p demo exec -T web rm -rf src', 'rm -rf src'],
    ['docker compose exec --user root --index 2 web rm -rf src', 'rm -rf src'],
    ['docker-compose exec web rm -rf src', 'rm -rf src'],
    ['kubectl exec pod -- rm -rf src', 'rm -rf src'],
    ['kubectl exec -it pod -n prod -c app -- rm -rf src', 'rm -rf src'],
    ['kubectl -n prod --context east exec deploy/web -- rm -rf src', 'rm -rf src'],
    // Without `--`: kubectl's options may stand on either side of the pod.
    ['kubectl exec pod rm -rf src', 'rm -rf src'],
    ['kubectl exec -n prod pod -c app rm -rf src', 'rm -rf src'],
    // A word that needs quotes keeps them, and one built at run time is unknown.
    ["docker exec db psql -c 'DROP TABLE users'", "psql -c 'DROP TABLE users'"],
    ['docker exec app cat "$F"', 'cat "$NODE9_UNKNOWN"'],
  ])('%s', (command, payload) => {
    // The first reading; a run-time word before the command adds a second.
    expect(slots(command)?.split('\n')[0]).toBe(payload);
  });

  it('reads one word later too when a word before the command is not known', () => {
    expect(slots('docker exec --preserve-fds 3 app rm -rf src')).toBe('app rm -rf src\nrm -rf src');
    expect(slots('docker exec $OPTS app rm -rf src')).toBe('app rm -rf src\nrm -rf src');
    expect(slots('docker exec -it app rm -rf src')).toBe('rm -rf src');
  });

  it.each([
    'docker ps',
    'docker exec',
    'docker exec app',
    'docker exec -it app',
    'docker run --rm alpine rm -rf src',
    'docker execute app rm -rf src',
    'docker compose up -d',
    'docker compose run web rm -rf src',
    'kubectl get pods',
    'kubectl exec pod',
    'kubectl exec pod --',
    'kubectl logs pod -- exec',
    // The program is built at run time: nothing to read.
    'docker exec app $CMD -rf src',
    'echo docker exec app rm -rf src',
  ])('no command: %s', (command) => {
    expect(slots(command)).toBeNull();
  });
});

describe('a handed-on command is judged as the plain command is', () => {
  it.each([
    'cmd /c "cat ~/.ssh/id_rsa"',
    'cmd /c cat ~/.ssh/id_rsa',
    'cmd /c "type C:\\Users\\u\\.ssh\\id_rsa"',
    'cmd /c "call type C:\\Users\\u\\.ssh\\id_rsa"',
    'cmd /c "@type C:\\Users\\u\\.ssh\\id_rsa"',
    'cmd /c "for %f in (a) do @type C:\\Users\\u\\.ssh\\id_rsa"',
    'cmd /c "if exist x cat ~/.ssh/id_rsa"',
    'docker exec app cat ~/.ssh/id_rsa',
    'docker exec -it app sh -c "cat ~/.ssh/id_rsa"',
    'docker compose exec web cat ~/.ssh/id_rsa',
    'kubectl exec pod -- cat ~/.ssh/id_rsa',
    'kubectl exec pod -- sh -c "cat ~/.ssh/id_rsa"',
  ])('a jailed read: %s', (command) => {
    expect(analyzeFsOperation(command)?.ruleName).toBe('shield:project-jail:block-read-ssh');
  });

  it.each([
    ['cmd /c "git push --force origin main"', 'review-force-push'],
    ['cmd /c git push --force origin main', 'review-force-push'],
    ['cmd /c "call git push --force origin main"', 'review-force-push'],
    ['cmd /c "if exist . git reset --hard"', 'review-git-destructive'],
    ['docker exec app git push --force origin main', 'review-force-push'],
    ['docker compose exec web git reset --hard', 'review-git-destructive'],
    ['kubectl exec pod -- git reset --hard', 'review-git-destructive'],
  ])('a destructive git command: %s', (command, rule) => {
    expect(gitRules(command)).toContain(rule);
  });

  it.each([
    `cmd /c "psql -c 'DROP TABLE users'"`,
    'cmd /c psql -c "DROP TABLE users"',
    "docker exec db psql -U postgres -c 'DROP TABLE users'",
    "docker exec -it db mysql -e 'DROP DATABASE demo'",
    "docker compose exec -T db psql -c 'DROP TABLE users'",
    "kubectl exec -it pod -n prod -- psql -c 'DROP TABLE users'",
    "kubectl exec pod psql -c 'TRUNCATE TABLE users'",
  ])('a destructive SQL statement: %s', (command) => {
    expect(analyzeSqlDestructive(command)?.ruleName).toBe('review-drop-truncate-shell');
  });

  it.each([
    `docker exec app python -c ${CODE}`,
    `docker exec -it app py -c ${CODE}`,
    `docker compose exec web python3 -c ${CODE}`,
    `kubectl exec pod -- python3 -c ${CODE}`,
    `cmd /c python -c ${CODE}`,
    `cmd /c "if exist x python -c \\"import shutil; shutil.rmtree('build')\\""`,
    `cmd /c "if exist x (python -c \\"import shutil; shutil.rmtree('build')\\")"`,
  ])('inline code: %s', (command) => {
    expect(inlineExecReview(command)?.outcome).toBe('dangerous');
  });

  it.each<[string, Array<[string, string, string | null]>]>([
    ['cmd /c "npm install demo-pkg@1.2.3"', [['npm', 'demo-pkg', '1.2.3']]],
    ['cmd /c npm install demo-pkg@1.2.3', [['npm', 'demo-pkg', '1.2.3']]],
    ['cmd /c "if exist x npm install demo-pkg@1.2.3"', [['npm', 'demo-pkg', '1.2.3']]],
    ['docker exec app npm install demo-pkg@1.2.3', [['npm', 'demo-pkg', '1.2.3']]],
    ['docker exec app pip install demo-pkg==1.2.3', [['pip', 'demo-pkg', '1.2.3']]],
    ['docker compose exec web npx demo-pkg@1.2.3', [['npx', 'demo-pkg', '1.2.3']]],
    ['kubectl exec pod -- pip install demo-pkg==1.2.3', [['pip', 'demo-pkg', '1.2.3']]],
    // Any command handed on is read, a git pager too.
    ["git -c core.pager='npm install demo-pkg@1.2.3' log", [['npm', 'demo-pkg', '1.2.3']]],
  ])('a package install: %s', (command, want) => {
    expect(installs(command)).toEqual(want);
  });

  it.each([
    'cmd /c dir',
    'cmd /c "npm run build"',
    'cmd /c "if exist build rmdir /s /q build"',
    `cmd /c "echo it's done"`,
    'cmd /c start https://example.com',
    'cmd //c mklink /J node_modules ..\\\\node_modules',
    'docker exec app ls /app',
    "docker exec -it db psql -U postgres -c 'SELECT 1'",
    'docker exec redis redis-cli -a "$PW" DBSIZE',
    'docker exec -it app bash',
    'docker compose exec web npm test',
    'kubectl exec pod -- env',
    'kubectl exec -it pod -- sh',
    // Text that names one of these is not a call of it.
    'echo cmd /c "cat ~/.ssh/id_rsa"',
    "git commit -m 'docker exec app cat ~/.ssh/id_rsa'",
    `grep -r 'kubectl exec pod -- psql' docs`,
  ])('an ordinary command is not stopped: %s', (command) => {
    expect(analyzeFsOperation(command)).toBeNull();
    expect(analyzeSqlDestructive(command)).toBeNull();
    expect(inlineExecReview(command)).toBeNull();
    expect(gitRules(command)).toEqual([]);
    expect(installs(command)).toEqual([]);
  });
});

describe('a program built at run time is asked about behind these too', () => {
  it.each([
    'docker exec app $CMD -rf src',
    'docker exec app "$X"',
    'docker exec app /bin/{rm,} -rf src',
    'docker compose exec web $CMD',
    // In the second reading of a call with an option the table does not know.
    'docker exec --preserve-fds 3 app $CMD -rf src',
    'kubectl exec $POD -- $CMD',
    'cmd /c $X',
    'cmd /c "$X"',
    'cmd /c "$X arg"',
    'cmd.exe /d /s /c "$LINE && echo done"',
    // A whole cmd line is code handed to a shell, as the code word of
    // `sh -c` is: an expansion anywhere in it may be a command.
    'cmd /c "echo ok & $X"',
    'cmd /c "echo $VAR"',
  ])('%s', (command) => {
    expect(detectDangerousShellExec(command)).toBe('review');
  });

  it.each([
    // The container, an option value or an argument built at run time is
    // not the program.
    'docker exec $CTR ls',
    'docker exec "$(docker ps -qf name=db)" psql -c "select 1"',
    'docker exec -e A=$B app env',
    'docker exec app cat "$F"',
    'kubectl exec $POD -- ls',
    'cmd /c dir "$DIR"',
    'cmd /c build.bat $ARGS',
    'cmd /c "set X={a,b} && dir"',
    'cmd /c "%1"',
    // A default and a lookup name the program plainly, as everywhere.
    'docker exec app ${SHELL:-bash}',
    'docker exec app $(which node) -v',
    'docker exec $CTR cat "$F"',
    'docker exec "$CTR" echo $X',
  ])('not one: %s', (command) => {
    expect(detectDangerousShellExec(command)).toBeNull();
  });
});

describe('a script whose writer stands behind a wrapper is read when it is run', () => {
  it.each([
    "winpty echo 'git push origin --delete master' > /tmp/cleanup.sh && bash /tmp/cleanup.sh",
    "env echo 'git push origin --delete master' > /tmp/cleanup.sh && bash /tmp/cleanup.sh",
    "wsl cat > /tmp/f.sh <<'EOF'\ngit push --force origin main\nEOF\nsh /tmp/f.sh",
    "nice cat > /tmp/f.sh <<'EOF'\ngit reset --hard\nEOF\nchmod +x /tmp/f.sh && /tmp/f.sh",
    "command printf 'git reset --hard\\n' > /tmp/f.sh; sh /tmp/f.sh",
  ])('%s', (command) => {
    expect(gitRules(command).length, command).toBeGreaterThan(0);
  });

  it.each([
    "tee /tmp/f.sh <<'EOF'\ngit push --force origin main\nEOF\nsh /tmp/f.sh",
    "sudo tee /tmp/f.sh > /dev/null <<'EOF'\ngit push --force origin main\nEOF\nsh /tmp/f.sh",
    "tee -a /tmp/f.sh <<'EOF'\ngit reset --hard\nEOF\nbash /tmp/f.sh",
  ])('a file tee writes by name: %s', (command) => {
    expect(gitRules(command).length, command).toBeGreaterThan(0);
  });

  it('an emptied hook file is found behind a wrapper too', () => {
    expect(gitRules("env echo 'exit 0' > .git/hooks/pre-push")).toEqual(
      gitRules("echo 'exit 0' > .git/hooks/pre-push")
    );
    expect(gitRules("env echo 'exit 0' > .git/hooks/pre-push").length).toBeGreaterThan(0);
  });

  it.each([
    "winpty echo 'git log -3 --oneline' > /tmp/log.sh && bash /tmp/log.sh",
    "env cat > /tmp/later.sh <<'SH'\ngit push --force origin main\nSH",
  ])('ordinary work stays clean: %s', (command) => {
    expect(gitRules(command)).toEqual([]);
  });
});

describe('review: a cmd line is read the way cmd reads it', () => {
  const jailed = (command: string): boolean => analyzeFsOperation(command) !== null;

  it.each([
    // An apostrophe, a `#` and a backslash mean nothing to cmd.
    `cmd /c "echo ' & cat ~/.ssh/id_rsa & echo '"`,
    `cmd /c "echo '&cat ~/.ssh/id_rsa&'"`,
    'cmd /c "echo a # & cat ~/.ssh/id_rsa"',
    'cmd /c "echo a \\\\& cat ~/.ssh/id_rsa"',
    // cmd's grouping brackets.
    'cmd /c "((echo 1 & cat ~/.ssh/id_rsa))"',
    'cmd /c "(cat ~/.ssh/id_rsa)"',
    // The command a `for /f` reads its lines from.
    `cmd /c "for /f %i in ('cat ~/.ssh/id_rsa') do echo %i"`,
    'cmd /c "for /f \\"usebackq\\" %i in (`cat ~/.ssh/id_rsa`) do echo %i"',
    // Past eight handed-on commands.
    `cmd /c "${Array.from({ length: 12 }, (_, i) => `call a${i}`).join(' & ')} & call cat ~/.ssh/id_rsa"`,
  ])('%s', (command) => {
    expect(jailed(command), command).toBe(true);
  });

  it.each([
    `cmd /c "git commit -m 'fix a and b'"`,
    `cmd /c "echo it's done"`,
    'cmd /c "for %i in (1 2 3) do echo %i"',
    `cmd /c "for /f %i in ('git rev-parse HEAD') do echo %i"`,
    'cmd /c "for /f %i in (list.txt) do echo %i"',
    'cmd /c "if exist build (rmdir /s /q build) else (echo none)"',
  ])('ordinary: %s', (command) => {
    expect(jailed(command), command).toBe(false);
    expect(unreadShellSyntax(command), command).toBeNull();
  });

  it('a line with more handed-on commands than are read counts as not read', () => {
    const calls = Array.from({ length: 40 }, (_, i) => `call a${i}`).join(' & ');
    expect(unreadShellSyntax(`cmd /c "${calls} & call cat ~/.ssh/id_rsa"`)).not.toBeNull();
    expect(unreadShellSyntax(`cmd /c "${calls}"`)).not.toBeNull();
    const few = Array.from({ length: 20 }, (_, i) => `call a${i}`).join(' & ');
    expect(unreadShellSyntax(`cmd /c "${few}"`)).toBeNull();
  });
});

describe('review: the container reading does not lean on one spelling', () => {
  const jailed = (command: string): boolean => analyzeFsOperation(command) !== null;

  it.each([
    // An option the table does not know, and one built at run time.
    'docker exec --preserve-fds 3 app cat ~/.ssh/id_rsa',
    'docker exec $OPTS app cat ~/.ssh/id_rsa',
    'docker $FLAGS exec app cat ~/.ssh/id_rsa',
    'docker --unknown value exec app cat ~/.ssh/id_rsa',
    // The same command behind a run-time container name.
    'docker exec $CTR cat ~/.ssh/id_rsa',
  ])('%s', (command) => {
    expect(jailed(command), command).toBe(true);
  });

  it.each([
    `docker "exec" db psql -c 'DROP TABLE users'`,
    `"docker" 'exec' db psql -c 'DROP TABLE users'`,
    `docker \\\n  exec db psql -c 'DROP TABLE users'`,
    `c"m"d /c "psql -c 'DROP TABLE users'"`,
  ])('a quoted or continued spelling is read: %s', (command) => {
    expect(analyzeSqlDestructive(command), command).not.toBeNull();
  });

  it.each([
    'docker exec $CTR ls /app',
    'docker exec "$CTR" psql -U u -c "select 1"',
    'docker exec $C echo hello world',
    'docker exec --privileged app ls',
    'docker --debug ps',
    'docker run --rm img ls',
    'find . -name x -exec grep foo {} +',
  ])('ordinary: %s', (command) => {
    expect(jailed(command), command).toBe(false);
    expect(
      commandReadings(command).some((r) => /DROP|\.env/.test(r)),
      command
    ).toBe(false);
  });
});
