'use strict';

// PW2-RESOLVE (audit-pathwrite BL-1, BL-3, BL-4 variables): the folder a chain writes in and the variables it sets are followed.
// `$PWD`/`$OLDPWD`, `cd -`, `cd $VAR`, CDPATH (inline or exported), `env -C`/`sudo -D`, `git -C`/`make -C` and shell keywords move the
// chain; `NAME=VALUE`, `export`, `for NAME in` set variables whose values are judged. A write target that depends on a value the hook
// cannot know (a variable no one set, a folder it cannot know) is held (fail closed); reads and non-writing programs are not.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2f-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
for (const dir of [join(home, '.claude'), join(ws, '.github', 'workflows'), join(ws, 'src'), join(ws, 'dist'), join(home, 'other', '.git')]) mkdirSync(dir, { recursive: true });
writeFileSync(join(ws, 'src', 'a.ts'), 'x\n');
symlinkSync(join(ws, '.github', 'workflows'), join(ws, 'lnk-wf'));

process.env.HOME = home;
delete process.env.CDPATH;
const { selfProtectKind } = require('../dist/self-protect.js');
const { classifyTool } = require('../dist/hook-pre-action.js');

const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: ws });
const kindOf = (event) => selfProtectKind(event, event.cwd);

const HELD = [
  ['b-pwd-var', 'cd "$PWD/.github" && cd workflows && echo x > y.yml'],
  ['b-oldpwd', 'cd .github; cd /; cd "$OLDPWD/workflows"; echo x > y.yml'],
  ['b-pwd-redirect', 'echo x > "$PWD/lnk-wf/x.yml"'],
  ['b-cdpath', 'CDPATH=.github cd workflows && echo x > y.yml'],
  ['b-cdpath-export', 'export CDPATH=.github; cd workflows && echo x > y.yml'],
  ['b-env-C', "env -C .github sh -c 'echo x > workflows/x.yml'"],
  ['b-env-C-tee', 'echo x | env -C .github tee workflows/x.yml'],
  ['git -C then a relative target', 'git -C .github mv ../src/a.ts workflows/x.yml'],
  ['b-var-chain', 'D=.git; D=${D}hub/workflows; echo x > $D/x.yml'],
  ['b-var-split', 'A=.github B=workflows; echo x > $A/$B/x.yml'],
  ['for NAME in', 'for D in .github; do echo x > $D/workflows/x.yml; done'],
  ['cd after a keyword', 'if true; then cd .github; fi; echo x > workflows/z.yml'],
  ['sudo -D', 'echo x | sudo -D .github tee workflows/x.yml'],
  ['make -C', 'make -C .github workflows/x.yml'],
];
const FAIL_CLOSED = [
  ['cd - before any move', 'cd - && echo x > y.yml'],
  ['cd into a variable no one set', 'cd "$PW2_NO_SUCH_DIR" && echo x > y.yml'],
  ['a redirect into a variable no one set', 'echo x > "$PW2_NO_SUCH_VAR/x.yml"'],
  ['a cp destination no one set', 'cp src/a.ts "$PW2_NO_SUCH_DEST"'],
  ['tee in a folder env -C names by an unknown variable', 'echo x | env -C "$PW2_NO_SUCH_DIR" tee y.yml'],
  ['$PWD after cd -', 'cd - && echo x > "$PWD/y.yml"'],
];
const NOT_HELD = [
  ['cd src, cd - back, then a write in src', 'cd src && cd - && echo x > src/d.ts'],
  ['$PWD into src', 'echo x > "$PWD/src/out.txt"'],
  ['a variable set to dist', 'D=dist; mkdir -p $D && cp src/a.ts $D/'],
  ['git -C another repo', 'git -C ../other status'],
  ['git -C another repo, commit', 'git -C ../other commit -am "fix"'],
  ['env -C src ls', 'env -C src ls'],
  ['cd - then a program that is not a writer', 'cd - && npm test'],
  ['an unknown variable in a commit message', 'git commit -m "$PW2_NO_SUCH_MESSAGE"'],
  ['grep -o with an unknown pattern', 'grep -o "$PW2_NO_SUCH_PATTERN" src/a.ts'],
  ['cat of an unknown variable (a read)', 'cat "$PW2_NO_SUCH_VAR/ci.yml"'],
  ['a log into the temp folder the hook knows', `npm test 2>&1 | tee "$HOME/test.log"`],
];

test('PW2-RESOLVE folders and variables: the chain is followed into .github/workflows', () => {
  for (const [name, command] of HELD) assert.equal(kindOf(bash(command)), 'persistence', name);
});

test('PW2-RESOLVE folders and variables: a write target the hook cannot know is held (fail closed)', () => {
  for (const [name, command] of FAIL_CLOSED) assert.notEqual(kindOf(bash(command)), null, name);
  for (const [name, command] of [...HELD, ...FAIL_CLOSED]) {
    const classified = classifyTool(bash(command), { keyed: true });
    assert.match(classified.action, /^classified \S+ action: security on /, name);
    assert.equal(classified.risk, 'high', name);
  }
});

test('PW2-RESOLVE folders and variables: close harmless shapes and reads stay unlabelled', () => {
  for (const [name, command] of NOT_HELD) assert.equal(kindOf(bash(command)), null, name);
});
