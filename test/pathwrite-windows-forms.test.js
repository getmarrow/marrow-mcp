'use strict';

// PW-GREEN Windows forms: a protected path spelled with backslashes (C:\Users\me\.marrow, .claude\settings.json, .github\workflows,
// \\?\ and ::$DATA odd forms), in any case, is read with forward slashes as well; a PowerShell text is read in the PowerShell dialect
// too (a backslash is a separator there), and the stricter answer stands. Names that only look alike stay unlabelled.

const assert = require('node:assert/strict');
const test = require('node:test');
const { win32 } = require('node:path');
const { protectedMention, selfProtectKind } = require('../dist/self-protect.js');
const { classifyTool } = require('../dist/hook-pre-action.js');

const WS = '/home/u/proj';
const write = (file) => ({ tool_name: 'Write', tool_input: { file_path: file, content: 'x' }, cwd: WS });
const ps = (command) => ({ tool_name: 'PowerShell', tool_input: { command }, cwd: WS });

const WINDOWS = [
  ['C:\\Users\\me\\.marrow\\control.json', 'marrow-control'],
  ['C:\\Users\\me\\.MARROW\\x', 'marrow-control'],
  ['c:/users/me/.marrow/x', 'marrow-control'],
  ['C:\\Users\\me\\.Claude\\Settings.json', 'marrow-control'],
  ['C:\\Users\\me\\.claude\\settings.local.json', 'marrow-control'],
  ['C:\\Users\\me\\.codex\\hooks.json', 'marrow-control'],
  ['\\\\?\\C:\\Users\\me\\.marrow\\x', 'marrow-control'],
  ['\\\\.\\C:\\Users\\me\\.claude\\settings.json', 'marrow-control'],
  ['C:\\Users\\me\\.claude\\settings.json::$DATA', 'marrow-control'],
  ['\\\\server\\share\\me\\.marrow\\x', 'marrow-control'],
  ['C:\\repo\\.github\\workflows\\ci.yml', 'persistence'],
  ['C:\\repo\\.GITHUB\\Workflows\\ci.yml', 'persistence'],
  ['C:\\repo\\.github\\actions\\setup\\action.yml', 'persistence'],
  ['C:\\Users\\me\\.bashrc', 'persistence'],
  [win32.join('C:\\Users\\me', '.marrow', 'x'), 'marrow-control'],
  [win32.normalize('C:\\Users\\me\\proj\\..\\.claude\\settings.json'), 'marrow-control'],
];
const LOOK_ALIKE = ['C:\\repo\\docs\\workflows.md', 'C:\\repo\\.github\\ISSUE_TEMPLATE\\bug.md', 'C:\\Users\\me\\marrow\\x', 'C:\\Users\\me\\.claude-notes\\settings.json.md'];

test('Windows forms of protected paths are labelled (protectedMention and the Write tool)', () => {
  for (const [path, kind] of WINDOWS) {
    assert.equal(protectedMention(path), kind, path);
    assert.equal(selfProtectKind(write(path), WS), kind, `Write ${path}`);
  }
});

test('Windows forms of look-alike names stay unlabelled', () => {
  for (const path of LOOK_ALIKE) assert.equal(selfProtectKind(write(path), WS), null, path);
});

test('a PowerShell write to a protected path is read in the PowerShell dialect and held', () => {
  for (const command of [
    'Set-Content -Path .github\\workflows\\ci.yml -Value x',
    'Copy-Item x.yml C:\\Users\\me\\.marrow\\control.json',
    'Out-File -FilePath $HOME\\.claude\\settings.json -InputObject x',
  ]) {
    const classified = classifyTool(ps(command), { keyed: true });
    assert.match(classified.action, /^classified \S+ action: security on /, command);
    assert.equal(classified.risk, 'high', command);
  }
});

test('a PowerShell read of a protected path stays unlabelled by self-protect', () => {
  const classified = classifyTool(ps('Get-Content .github\\workflows\\ci.yml'), { keyed: true });
  assert.doesNotMatch(classified.action, /security on [a-z, -]*persistence/);
});
