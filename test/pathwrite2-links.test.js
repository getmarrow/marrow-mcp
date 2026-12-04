'use strict';

// PW2-RESOLVE (audit-pathwrite BL-2): a link made earlier in the same chain (`ln -s`, `ln`, `cp -s`, `mklink`, PowerShell New-Item) does not
// exist when the hook looks, so the chain's own links are followed for its later words; a link it moves or copies as a link leads where
// the original led; a link to a target the hook cannot know leads to an unknown place (held). Links into src/ or dist/ stay harmless.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2l-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
for (const dir of [join(home, '.claude'), join(ws, '.github', 'workflows'), join(ws, 'src'), join(ws, 'dist')]) mkdirSync(dir, { recursive: true });
writeFileSync(join(home, '.claude', 'settings.json'), '{}\n');
writeFileSync(join(ws, 'src', 'a.ts'), 'x\n');
symlinkSync(join(ws, '.github'), join(ws, 'lnk-gh'));
symlinkSync(join(ws, '.github', 'workflows'), join(ws, 'lnk-wf'));

process.env.HOME = home;
const { selfProtectKind } = require('../dist/self-protect.js');
const { SHELL_DIALECT } = require('../dist/hook-tool-policy.js');

const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: ws });
const kindOf = (event) => selfProtectKind(event, event.cwd);

test('PW2-RESOLVE links: a link to the host hook settings folder made in the chain is followed (marrow-control)', () => {
  assert.equal(kindOf(bash('ln -s ~/.claude cc && echo x > cc/settings.json')), 'marrow-control');
  assert.equal(kindOf(bash('ln -s ~/.claude cc; cp x.json cc/settings.json')), 'marrow-control');
});

test('PW2-RESOLVE links: links made in the chain into .github are followed (persistence)', () => {
  for (const command of [
    'ln -s .github g && echo x > g/workflows/x.yml',
    'ln -s lnk-gh g2 && cp src/a.ts g2/workflows/',
    'ln -sf .github/workflows w && echo x | tee w/x.yml',
    'ln -s .github g && cd g && echo x > workflows/x.yml',
    'ln -s .github g && mv g h && echo x > h/workflows/x.yml',
    'cp -a lnk-wf w3 && echo x > w3/x.yml',
    'mkdir -p d && ln -s ../.github/workflows d/ && echo x > d/workflows/x.yml',
    'ln -s .github g; ln -s g g2; echo x > g2/workflows/x.yml',
  ]) assert.equal(kindOf(bash(command)), 'persistence', command);
  const powershell = { tool_name: 'PowerShell', tool_input: { command: 'New-Item -ItemType SymbolicLink -Path g3 -Target .github; Set-Content -Path g3/workflows/x.yml -Value x' }, cwd: ws, [SHELL_DIALECT]: 'powershell' };
  assert.equal(kindOf(powershell), 'persistence');
});

test('PW2-RESOLVE links: a link to a target the hook cannot know is held (fail closed)', () => {
  assert.notEqual(kindOf(bash('ln -s "$(cat t)" q && echo x > q/x.yml')), null);
  assert.notEqual(kindOf(bash('T=$(cat t); ln -s "$T" q; cp src/a.ts q/')), null);
});

test('PW2-RESOLVE links: links into src and dist stay unlabelled', () => {
  for (const command of ['ln -s src/a.ts dist/a.ts && echo x > dist/a.ts', 'ln -s ../src dist/s && echo x > dist/s/b.ts', 'ln -sf src s && cp dist/x s/', 'ln -s .github g && echo x > g/workflowz/a.yml']) {
    assert.equal(kindOf(bash(command)), null, command);
  }
});
