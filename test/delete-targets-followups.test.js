'use strict';

// PR 62 follow-ups (ledger fu:584baf6b, fu:5ad84e67, fu:d599addb): how the hook reads a `cd` before a delete and how it caps
// the targets it sends. Each row compares the paths[] the service delete floor reads; a fixed working folder, nothing on disk.
const assert = require('node:assert/strict');
const test = require('node:test');
const { randomBytes } = require('node:crypto');
const { normalizedHookAction } = require('../dist/normalized-action.js');

const salt = randomBytes(32);
const CWD = '/srv/work';
function act(command) {
  const saved = process.cwd;
  process.cwd = () => CWD;
  try {
    return normalizedHookAction({ tool_name: 'Bash', tool_input: { command } }, { salt });
  } finally {
    process.cwd = saved;
  }
}
const keyOf = (action) => JSON.stringify(action.tool_input);

test('fu:584baf6b: `--` ends cd options and is never read as a folder', () => {
  for (const [command, paths] of [
    ['cd -- /usr && rm -rf lib', ['/srv/work/lib', '/usr/lib']],
    ['cd -P -- /usr && rm -rf lib', ['/srv/work/lib', '/usr/lib']],
    ['cd -L -P -- /usr; rm -rf lib', ['/srv/work/lib', '/usr/lib']],
    ['cd -- -odd && rm -rf lib', ['/srv/work/lib', '/srv/work/-odd/lib']],
    ['cd /usr && rm -rf lib', ['/srv/work/lib', '/usr/lib']],
  ]) {
    const action = act(command);
    assert.deepEqual(action.paths, paths, command);
    assert.equal(action.paths.some((path) => path.split('/').includes('--')), false, `${command}: no "--" folder`);
  }
  // `cd --` alone is the home folder: a later relative target is in the cwd or home, as plain `cd` reads it.
  assert.deepEqual(act('cd -- && rm -rf lib').paths, act('cd && rm -rf lib').paths);
});

test('fu:584baf6b collisions: cd -- to different folders gives different paths and keys; the same folder with or without -- shares paths', () => {
  const usr = act('cd -- /usr && rm -rf lib');
  const etc = act('cd -- /etc && rm -rf lib');
  assert.notDeepEqual(usr.paths, etc.paths);
  assert.notEqual(keyOf(usr), keyOf(etc));
  assert.deepEqual(usr.paths, act('cd /usr && rm -rf lib').paths);
});

test('fu:5ad84e67: duplicate targets are dropped before the 64-target cap: 65 copies of one target then /etc still send /etc', () => {
  const repeats = Array.from({ length: 65 }, () => '/srv/a').join(' ');
  const action = act(`rm -rf ${repeats} /etc`);
  assert.deepEqual(action.paths, ['/srv/a', '/etc']);
  assert.notEqual(action.truncated, true, 'two distinct targets: not cut');
  // Spread over several commands and through relative forms that resolve to the same path, the repeats still count once.
  const spread = act(`rm -rf ${repeats}; rm -rf ./a ../work/a a; cd /srv && rm -rf a /etc`);
  assert.ok(spread.paths.includes('/etc'), JSON.stringify(spread.paths));
  assert.notEqual(spread.truncated, true);
});

test('fu:5ad84e67: 64 distinct targets are sent whole; a 65th distinct target cuts the list and marks the action truncated', () => {
  const names = (n) => Array.from({ length: n }, (_, i) => `/srv/x${i}`).join(' ');
  const full = act(`rm -rf ${names(64)}`);
  assert.equal(full.paths.length, 64);
  assert.notEqual(full.truncated, true);
  const over = act(`rm -rf ${names(65)}`);
  assert.equal(over.paths.length, 64);
  assert.equal(over.truncated, true, 'the 65th distinct target is never silently dropped');
  // Duplicates around the 64 distinct targets never push a real target out or mark a full list as cut.
  const padded = act(`rm -rf ${names(64)} ${names(64)} /srv/x0`);
  assert.equal(padded.paths.length, 64);
  assert.notEqual(padded.truncated, true);
  const hidden = act(`rm -rf ${names(64)} ${names(64)} /etc`);
  assert.equal(hidden.truncated, true, 'a 65th distinct target after repeats still cuts the list');
});

test('fu:5ad84e67 collisions: the list with and without repeats differs in the key (text differs) but names the same targets', () => {
  const once = act('rm -rf /srv/a /etc');
  const twice = act('rm -rf /srv/a /srv/a /etc');
  assert.deepEqual(once.paths, twice.paths);
  assert.notEqual(keyOf(once), keyOf(twice), 'different text: different key');
});

test('fu:d599addb: `builtin cd` is read as cd: a later relative delete target is also judged in that folder', () => {
  for (const [command, folder] of [
    ['builtin cd /usr && rm -rf lib', '/usr'],
    ['builtin cd -- /usr; rm -rf lib', '/usr'],
    ['builtin -- cd /etc && rm -rf ssh', '/etc'],
    ['builtin builtin cd /usr && rm -rf lib', '/usr'],
    ['builtin cd -P /usr || rm -rf lib', '/usr'],
  ]) {
    const action = act(command);
    const leaf = command.split(' ').pop();
    assert.ok(action.paths.includes(`${folder}/${leaf}`), `${command}: ${JSON.stringify(action.paths)}`);
    assert.ok(action.paths.includes(`/srv/work/${leaf}`), `${command}: the cd may fail, so the old folder stays`);
  }
  assert.deepEqual(act('builtin cd /usr && rm -rf lib').paths, act('cd /usr && rm -rf lib').paths, 'builtin cd sends what cd sends');
});

test('fu:d599addb collisions: builtin cd to different folders gives different paths and keys', () => {
  const usr = act('builtin cd /usr && rm -rf lib');
  const opt = act('builtin cd /opt && rm -rf lib');
  assert.notDeepEqual(usr.paths, opt.paths);
  assert.notEqual(keyOf(usr), keyOf(opt));
});
