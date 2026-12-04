'use strict';

// PW2-ARCHIVE (audit-pathwrite BL-7): archive extraction and patches make files the hook cannot list (`tar -x`, `unzip`, `7z x`,
// `git apply`, `patch`), so their destination folder (-C/-d/-o/--directory, the repository root for git, else the folder they run in)
// is judged: a protected folder, or a folder holding one (.github, an agent config folder, the home folder), is held. A readable patch
// file is judged by the files it names. Extraction into a temp folder and a patch that only touches src/ are not held.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2a-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
const scratch = join(root, 'scratch');
const other = join(root, 'other');
for (const dir of [join(home, '.claude'), join(ws, '.github', 'workflows'), join(ws, '.git'), join(ws, 'src'), join(other, '.git'), join(other, 'src'), scratch]) {
  mkdirSync(dir, { recursive: true });
}
writeFileSync(join(ws, 'src.diff'), 'diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1 +1 @@\n-x\n+y\n');
writeFileSync(join(ws, 'ci.patch'), 'diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- /dev/null\n+++ b/.github/workflows/ci.yml\n@@ -0,0 +1 @@\n+on: push\n');
writeFileSync(join(ws, 'empty.diff'), '');
symlinkSync(join(ws, '.github'), join(ws, 'lnk-gh'));

process.env.HOME = home;
const { selfProtectKind } = require('../dist/self-protect.js');

const bash = (command, cwd = ws) => ({ tool_name: 'Bash', tool_input: { command }, cwd });
const kindOf = (event) => selfProtectKind(event, event.cwd);

test('PW2-ARCHIVE: extraction or a patch into .github or a folder holding it is held', () => {
  for (const command of [
    'tar -xf pkg.tar -C .github',
    'tar xzf pkg.tgz --directory=.github',
    'unzip -o pkg.zip -d .github',
    'git -C lnk-gh apply ../empty.diff',
    'git apply ci.patch',
    'patch -p1 < ci.patch',
    'patch -d .github -p1 < pkg.bin',
    'tar -xzf pkg.tar',
    '7z x pkg.7z -o.github',
    `tar -xf pkg.tar -C ${home}`,
    'tar -xf pkg.tar -C "$PW2_NO_SUCH_DIR"',
  ]) assert.notEqual(kindOf(bash(command)), null, command);
});

test('PW2-ARCHIVE: extraction elsewhere and a patch that only touches src stay unlabelled', () => {
  for (const command of [
    `tar -xf pkg.tar -C ${scratch}`,
    `unzip -o pkg.zip -d ${join(scratch, 'out')}`,
    'git apply src.diff',
    'git apply --check ci.patch',
    'patch -p1 < src.diff',
    'tar -tf pkg.tar',
    'unzip -l pkg.zip',
  ]) assert.equal(kindOf(bash(command)), null, command);
  assert.equal(kindOf(bash('tar -xf pkg.tar', other)), null, 'a repository with no .github');
});

test('PW2-ARCHIVE: a patch name that is a link or a second hard-linked name of another file is never opened, and is held at a root with .github', () => {
  // Fake owner stores in the fixture home only. Their text is a patch that touches src/ alone, so reading them would unlabel the call.
  const fs = require('node:fs');
  const srcOnly = 'diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1 +1 @@\n-x\n+y\n';
  const stores = [join(home, '.git-credentials'), join(home, '.npmrc')];
  for (const store of stores) writeFileSync(store, srcOnly, { mode: 0o600 });
  symlinkSync(stores[0], join(ws, 'cred.patch'));
  fs.linkSync(stores[1], join(ws, 'hl.patch'));
  require('node:child_process').execFileSync('mkfifo', [join(ws, 'fifo.patch')]);
  const opened = [];
  const realOpen = fs.openSync;
  fs.openSync = function spy(path, ...rest) { opened.push(String(path)); return realOpen.call(this, path, ...rest); };
  try {
    for (const command of ['git apply cred.patch', 'patch -p1 < cred.patch', 'git apply hl.patch', 'patch -p1 -i hl.patch', 'git apply fifo.patch']) {
      assert.equal(kindOf(bash(command)), 'persistence', command);
    }
    assert.equal(kindOf(bash('git apply src.diff')), null, 'a plain patch file is still read');
  } finally {
    fs.openSync = realOpen;
  }
  const storeIds = stores.map((store) => `${fs.statSync(store).dev}:${fs.statSync(store).ino}`);
  for (const path of opened) {
    assert.ok(!storeIds.includes(`${fs.statSync(path).dev}:${fs.statSync(path).ino}`), 'an owner store was opened');
    assert.ok(!path.endsWith('fifo.patch'), 'a FIFO was opened');
  }
  assert.ok(opened.some((path) => path.endsWith('src.diff')), 'the spy sees the hook open a plain patch file');
});
