'use strict';

// PW2-RESOLVE (audit-pathwrite BL-5): git's own options before its command (`-C DIR`, `-c k=v`, `--git-dir`, `--work-tree`) are
// skipped, so the write targets of `git mv`, `git restore` and `git checkout -- …` are read after them as they are without them. A
// target the hook cannot know is held; a known target in src/ is not.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2g-')));
const ws = join(root, 'home', 'proj');
for (const dir of [join(ws, '.github', 'workflows'), join(ws, '.git'), join(ws, 'src')]) mkdirSync(dir, { recursive: true });
writeFileSync(join(ws, 'src', 'a.ts'), 'x\n');
process.env.HOME = join(root, 'home');
const { selfProtectKind } = require('../dist/self-protect.js');

const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: ws });

test('PW2-RESOLVE git options: a git write target after git\'s own options is judged like one without them', () => {
  for (const command of ['git -c a=b mv src/a.ts "$(cat n)"', 'git -C src mv a.ts "$X"', 'git -c a=b checkout -- "$(cat n)"',
    'git --work-tree=. mv src/a.ts .github/workflows/x.yml', 'git -C . -c a=b restore --source=HEAD~1 .github/workflows/ci.yml']) {
    assert.equal(selfProtectKind(bash(command), ws), 'persistence', command);
  }
});

test('PW2-RESOLVE git options: known targets in src stay unlabelled', () => {
  for (const command of ['git -C src mv a.ts b.ts', 'git -c a=b checkout -- src/a.ts', 'git -C . restore src/a.ts', 'git -c core.pager=cat log']) {
    assert.equal(selfProtectKind(bash(command), ws), null, command);
  }
});
