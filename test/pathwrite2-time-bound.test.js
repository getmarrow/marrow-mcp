'use strict';

// PW2-KEYS / audit FU-2: path resolution has a wall-clock bound besides its file-system call budget. A call that runs past it (a slow
// or hung file system between calls, a huge chain) cannot be resolved and is held (fail closed); a short harmless call is not.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2t-')));
const ws = join(root, 'home', 'proj');
mkdirSync(join(ws, 'src'), { recursive: true });
process.env.HOME = join(root, 'home');
const { selfProtectKind } = require('../dist/self-protect.js');

const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: ws });
const touchMany = `touch ${Array.from({ length: 200 }, (_, index) => `src/f${index}.ts`).join(' ')}`;

test('PW2-KEYS time bound: a call whose resolution runs past the time bound is held', () => {
  const realNow = Date.now;
  let reads = 0;
  // The first read sets the deadline; every later read is 5 s on (a file system that stalls between calls).
  Date.now = () => realNow() + (reads++ > 0 ? 5_000 : 0);
  try {
    assert.equal(selfProtectKind(bash(touchMany), ws), 'persistence');
  } finally {
    Date.now = realNow;
  }
});

test('PW2-KEYS time bound: the same call inside the bound stays unlabelled, and a 3,000-cd chain is held well inside the hook budget', () => {
  assert.equal(selfProtectKind(bash(touchMany), ws), null);
  const started = Date.now();
  assert.notEqual(selfProtectKind(bash(`${Array.from({ length: 3000 }, (_, index) => `cd d${index}`).join(' && ')} && echo x > y`), ws), null);
  assert.ok(Date.now() - started < 2_600, 'inside the Codex hook budget');
});
