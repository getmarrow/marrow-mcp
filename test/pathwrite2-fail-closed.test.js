'use strict';

// PW2 fail closed: text the hook cannot rewrite and parse (over the parser's 8 KB, or brace expansions that multiply past it) cannot have
// its write targets judged and is held; an error while resolving is held, never a pass. Short harmless text is not held.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2x-')));
const ws = join(root, 'home', 'proj');
mkdirSync(join(ws, '.github', 'workflows'), { recursive: true });
mkdirSync(join(ws, 'src'), { recursive: true });
process.env.HOME = join(root, 'home');
const { selfProtectKind } = require('../dist/self-protect.js');

const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: ws });

test('PW2 fail closed: padding past 8 KB before a same-chain link write is held', () => {
  assert.equal(selfProtectKind(bash(`true ${'x'.repeat(9000)}; ln -s .github g && echo x > g/workflows/x.yml`), ws), 'persistence');
});

test('PW2 fail closed: brace expansions that multiply past the bound are held', () => {
  assert.equal(selfProtectKind(bash(`echo x > ${'{a,b}'.repeat(20)}`), ws), 'persistence');
});

test('PW2 fail closed: an error while resolving is held', () => {
  const event = bash('echo x > src/a.ts');
  Object.defineProperty(event, 'cwd', { get() { throw new Error('boom'); } });
  assert.equal(selfProtectKind(event, ws), null, 'cwd given by the caller');
  const broken = { tool_name: 'Bash', get tool_input() { throw new Error('boom'); } };
  assert.equal(selfProtectKind(broken, ws), 'persistence');
});

test('PW2 fail closed: short harmless text and a small brace expansion stay unlabelled', () => {
  for (const command of ['touch src/{a,b}.ts', 'echo x > src/{a..c}.txt', `cat > src/big.txt <<'EOF'\n${'y'.repeat(9000)}\nEOF`]) {
    assert.equal(selfProtectKind(bash(command), ws), null, command);
  }
});
