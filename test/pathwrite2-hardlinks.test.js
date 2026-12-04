'use strict';

// PW2-HARDLINK (audit-pathwrite BL-8): a write into an existing file with more than one name (a hard link, link count > 1) also writes
// its other names, which the hook cannot see from this path (one may be ~/.bashrc): the target is unresolved (held). In-place writers
// only (redirects, tee, cp onto it, Write/Edit); a plain file in src and a new file are not held.

const assert = require('node:assert/strict');
const test = require('node:test');
const { linkSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2h-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
mkdirSync(join(ws, 'src'), { recursive: true });
writeFileSync(join(home, '.bashrc'), '# rc\n');
writeFileSync(join(ws, 'src', 'a.ts'), 'x\n');
linkSync(join(home, '.bashrc'), join(ws, 'src', 'hl.txt'));

process.env.HOME = home;
const { selfProtectKind } = require('../dist/self-protect.js');

const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: ws });
const kindOf = (event) => selfProtectKind(event, event.cwd);
const fileTools = (file) => [
  { tool_name: 'Write', tool_input: { file_path: file, content: 'x' }, cwd: ws },
  { tool_name: 'Edit', tool_input: { file_path: file, old_string: 'a', new_string: 'b' }, cwd: ws },
  { tool_name: 'MultiEdit', tool_input: { file_path: file, edits: [{ old_string: 'a', new_string: 'b' }] }, cwd: ws },
];

test('PW2-HARDLINK: an in-place write to a file with another name is held', () => {
  for (const command of ['echo x >> src/hl.txt', 'echo x > src/hl.txt', 'echo x | tee -a src/hl.txt', 'cp src/a.ts src/hl.txt', 'truncate -s 0 src/hl.txt', 'dd if=src/a.ts of=src/hl.txt']) {
    assert.equal(kindOf(bash(command)), 'persistence', command);
  }
  for (const event of fileTools(join(ws, 'src', 'hl.txt'))) assert.equal(kindOf(event), 'persistence', event.tool_name);
});

test('PW2-HARDLINK: plain files, new files and reads of a hard-linked file stay unlabelled', () => {
  for (const command of ['echo x >> src/a.ts', 'echo x > src/new.ts', 'cat src/hl.txt', 'cp src/hl.txt src/copy.txt', 'rm src/old.txt']) {
    assert.equal(kindOf(bash(command)), null, command);
  }
  for (const event of fileTools(join(ws, 'src', 'a.ts'))) assert.equal(kindOf(event), null, event.tool_name);
});
