'use strict';

// PW2-RESOLVE (audit-pathwrite BL-5): a directory copy or move is judged by what lands in its destination folder: `dest/<source name>`
// and, for a recursive copy or a move, each path under the source (rsync `src/` and `cp src/.` copy the contents). A source the hook
// cannot know, copied into a folder that is or holds a protected one, is held. Copies into dist/ stay harmless.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2c-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
for (const dir of [join(ws, '.github', 'ISSUE_TEMPLATE'), join(ws, 'src', 'lib'), join(ws, 'dist'), join(ws, 'tmpl', 'workflows'), join(ws, 't2', '.github', 'workflows'), join(root, 'scratch')]) {
  mkdirSync(dir, { recursive: true });
}
writeFileSync(join(ws, 'tmpl', 'workflows', 'x.yml'), 'on: push\n');
writeFileSync(join(ws, 't2', '.github', 'workflows', 'x.yml'), 'on: push\n');
writeFileSync(join(ws, 'src', 'a.ts'), 'x\n');
symlinkSync(join(ws, '.github'), join(ws, 'lnk-gh'));

process.env.HOME = home;
const { selfProtectKind } = require('../dist/self-protect.js');

const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: ws });
const kindOf = (event) => selfProtectKind(event, event.cwd);

test('PW2-RESOLVE copies: a folder copied or moved into .github lands on .github/workflows (persistence)', () => {
  for (const command of [
    'cp -r tmpl/workflows .github/',
    'rsync -a tmpl/ .github/',
    'cd .github && cp -r ../tmpl/workflows .',
    'mv tmpl/workflows .github',
    'cp -r tmpl/. lnk-gh/',
    'rsync -a t2/ ./',
    'cp -a t2/. .',
  ]) assert.equal(kindOf(bash(command)), 'persistence', command);
});

test('PW2-RESOLVE copies: a source the hook cannot know copied into a folder that holds .github is held (fail closed)', () => {
  assert.notEqual(kindOf(bash('cp -r "$(cat src-name)" ./')), null);
  assert.notEqual(kindOf(bash('rsync -a "$PW2_NO_SUCH_SOURCE/" .github/')), null);
});

test('PW2-RESOLVE copies: copies into dist and temp folders stay unlabelled', () => {
  for (const command of [
    'cp -r src dist/',
    'cp -r src/* dist/',
    'rsync -a src/ dist/',
    'mkdir -p dist && cp -r src/. dist/',
    'mv dist/a.ts dist/b.ts',
    `cp -r src ${join(root, 'scratch')}/`,
    'cp -r "$(cat src-name)" dist/',
    'cp -r .github/ISSUE_TEMPLATE dist/',
  ]) assert.equal(kindOf(bash(command)), null, command);
});
