'use strict';

// PW2-RESOLVE (audit-pathwrite BL-9): a Windows path with backslashes (PowerShell `Set-Content -Path lnk\x.yml`, a file tool's
// `lnk\x.yml`) is resolved with `\` read as `/` as well, so a link it goes through is followed. Backslash paths into src stay harmless.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync, symlinkSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2w-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
for (const dir of [join(home, '.marrow'), join(ws, '.github', 'workflows'), join(ws, 'src')]) mkdirSync(dir, { recursive: true });
symlinkSync(join(ws, '.github', 'workflows'), join(ws, 'lnk-wf'));
symlinkSync(join(home, '.marrow'), join(ws, 'mlink'));

process.env.HOME = home;
const { selfProtectKind } = require('../dist/self-protect.js');
const { SHELL_DIALECT } = require('../dist/hook-tool-policy.js');

const pwsh = (command) => ({ tool_name: 'PowerShell', tool_input: { command }, cwd: ws, [SHELL_DIALECT]: 'powershell' });
const kindOf = (event) => selfProtectKind(event, event.cwd);

test('PW2-RESOLVE Windows paths: backslash paths through a link are followed', () => {
  assert.equal(kindOf(pwsh('Set-Content -Path lnk-wf\\x.yml -Value x')), 'persistence');
  assert.equal(kindOf(pwsh('Add-Content lnk-wf\\x.yml x')), 'persistence');
  assert.equal(kindOf(pwsh('Set-Content -Path mlink\\notes.txt -Value x')), 'marrow-control');
  assert.equal(kindOf(pwsh('New-Item -ItemType SymbolicLink -Path g3 -Target .github; Set-Content -Path g3\\workflows\\x.yml -Value x')), 'persistence');
  assert.equal(kindOf({ tool_name: 'Write', tool_input: { file_path: 'lnk-wf\\x.yml', content: 'x' }, cwd: ws }), 'persistence');
});

test('PW2-RESOLVE Windows paths: backslash paths into src stay unlabelled', () => {
  assert.equal(kindOf(pwsh('Set-Content -Path src\\a.ts -Value x')), null);
  assert.equal(kindOf({ tool_name: 'Write', tool_input: { file_path: 'src\\b.ts', content: 'x' }, cwd: ws }), null);
});
