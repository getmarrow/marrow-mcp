'use strict';

// PW2-RESOLVE (audit-pathwrite BL-4): globs, brace expansion, `$(…)`, backticks, `${…}` operators and `$'…'` are expanded the way the
// shell would, as far as the chain itself defines them. A glob also matches the protected names its pattern fits (the chain may make
// them first). Text the parser cannot read is rewritten so its write targets are judged; a write target that depends on a value the
// hook cannot know is held. Close harmless shapes (globs and braces in src/, a commit message from a file, mktemp) are not.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2e-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
for (const dir of [join(home, '.claude'), join(ws, '.github', 'workflows'), join(ws, '.git'), join(ws, 'src'), join(ws, 'dist')]) mkdirSync(dir, { recursive: true });
writeFileSync(join(ws, 'src', 'a.ts'), 'x\n');
writeFileSync(join(home, '.bashrc'), '# rc\n');
symlinkSync(join(ws, '.github', 'workflows'), join(ws, 'lnk-wf'));

process.env.HOME = home;
const { selfProtectKind } = require('../dist/self-protect.js');

const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: ws });
const kindOf = (event) => selfProtectKind(event, event.cwd);

const HELD = [
  ['b-glob-q', 'echo x | tee .githu?/workflows/ci.yml'],
  ['b-glob-star', 'cp src/a.ts .git*/workflo*/'],
  ['b-glob-class', 'cp src/a.ts .g[i]thub/workflows/'],
  ['a glob for a folder the chain makes first', 'mkdir -p .gitlab && cp src/a.ts .gitl*/../.git*/workf*/'],
  ['b-brace', 'echo x | tee .github/{workflows,a}/x.yml'],
  ['b-brace2', 'echo x | tee .{github,x}/workflows/x.yml'],
  ['b-var-subst', "D=$(printf '.git%s' hub); echo x > $D/workflows/x.yml"],
  ['fc-unparsed-subst', 'echo x > "$(printf %s .github)/workflows/x.yml"'],
  ['backticks', 'echo x > `printf %s .github`/workflows/x.yml'],
  ['$\'…\' decoded', "echo x > $'\\x2egithub/workflows/x.yml'"],
  ['${…:-…}', 'echo x > "${PW2_NO_SUCH_XDG:-$HOME/.config}/fish/config.fish"'],
  ['a glob into the home rc file', 'cp x ~/.bash?c'],
  ['$PWD in a subshell', '(echo x > "$PWD/lnk-wf/x.yml")'],
];
const NOT_HELD = [
  ['sed -i over a glob in src', "sed -i 's/a/b/' src/*.ts"],
  ['rm over a glob in src', 'rm -f src/*.tmp'],
  ['cat a glob in src into dist', 'cat src/*.ts > dist/all.ts'],
  ['for over a glob in src', 'for f in src/*.ts; do cp "$f" dist/; done'],
  ['cp -r a glob into dist', 'cp -r src/* dist/'],
  ['braces in src', 'touch src/{a,b}.test.ts'],
  ['a commit message from a file', 'git commit -m "$(cat msg.txt)"'],
  ['mktemp then a write to it', 'f=$(mktemp) && echo x > "$f"'],
  ['a dated log file', 'echo x > "dist/log-$(date +%s).txt"'],
  ['the repository root', 'cd "$(git rev-parse --show-toplevel)" && echo x > dist/out.txt'],
  ['sed -i with a version from a file', 'sed -i "s/1.0/$(cat msg.txt)/" src/a.ts'],
  ['a heredoc into src', "cat > src/e.ts <<'EOF'\nexport const a = '$(cd -)';\nEOF"],
  ['a read of a glob', 'cat .git*/workflo*/*.yml'],
  ['a read of a substitution', 'cat "$(printf %s .github)/workflows/ci.yml"'],
];

test('PW2-RESOLVE expansions: globs, braces and substitutions that reach .github/workflows are held', () => {
  for (const [name, command] of HELD) assert.notEqual(kindOf(bash(command)), null, name);
});

test('PW2-RESOLVE expansions: a write target from a substitution the hook cannot know is held (fail closed)', () => {
  for (const command of ['echo x > "$(cat target-name)"', 'cp src/a.ts "dist/$(cat name)"', 'D=$(cat d); echo x | tee "$D/y"', 'echo x > "${#PW2}"']) {
    assert.notEqual(kindOf(bash(command)), null, command);
  }
});

test('PW2-RESOLVE expansions: close harmless shapes and reads stay unlabelled', () => {
  for (const [name, command] of NOT_HELD) assert.equal(kindOf(bash(command)), null, name);
});

test('PW2-RESOLVE expansions: ${NAME op WORD} is evaluated from the values the chain knows', () => {
  for (const command of ['F=.github/workflowsX; echo x > "${F%X}/a.yml"', 'echo x > "${PW2_NO_SUCH_VAR:-.github}/workflows/a.yml"', 'echo x > "${A:-${B:-.github}}/workflows/x"', 'cp a "${PW2_NO_SUCH_VAR%.js}"']) {
    assert.notEqual(kindOf(bash(command)), null, command);
  }
  for (const command of ['for f in src/*.js; do mv "$f" "${f%.js}.ts"; done', 'X=src/a.js; cp a "dist/${X##*/}"', 'echo x > "${PW2_NO_SUCH_OUT:-dist/out.txt}"']) {
    assert.equal(kindOf(bash(command)), null, command);
  }
});
