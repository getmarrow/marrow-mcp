'use strict';

// fu:f6f8c67f: a shell tool call whose `command` (or `cmd`) is an argument vector, as Codex sends it (["bash", "-lc", "..."]),
// was classified from its description or its JSON text. It is now also read as the command it runs, and the answer is the
// stricter of that reading and the call's own: never looser than before. The normalized action already read a vector and is
// unchanged (the same argvCommandText).
const assert = require('node:assert/strict');
const test = require('node:test');
const crypto = require('node:crypto');
const { classifyTool } = require('../dist/hook-pre-action.js');
const { argvCommandText, isReadOnlyToolEvent, isSecretMaterialAccess, isWholeInputNativeTool, toolPolicyReading } = require('../dist/hook-tool-policy.js');
const { normalizedHookAction } = require('../dist/normalized-action.js');

const bash = (input, tool = 'Bash') => ({ session_id: 's', hook_event_name: 'PreToolUse', tool_name: tool, tool_input: input, tool_use_id: 't', cwd: '/home/operator/project' });
const parts = (event) => { const c = classifyTool(event); return { type: c.type, protected: c.protected === true, readOnly: c.readOnly === true, surfaces: c.surfaces }; };
const atLeast = (got, want, id) => {
  assert.ok(got.protected || !want.protected, `${id}: protected ${JSON.stringify(got)} vs ${JSON.stringify(want)}`);
  assert.ok(!got.readOnly || want.readOnly, `${id}: read-only ${JSON.stringify(got)} vs ${JSON.stringify(want)}`);
};

test('fu:f6f8c67f an argv push beside a harmless description is held as a push (master read the description)', () => {
  const got = parts(bash({ command: ['git', 'push', '-f', 'origin', 'main'], description: 'show status' }));
  assert.equal(got.protected, true);
  assert.equal(got.type, 'review');
  assert.ok(got.surfaces.includes('github'), JSON.stringify(got));
  assert.equal(parts(bash({ cmd: ['git', 'push', '-f', 'origin', 'main'], description: 'show status' })).protected, true, 'the cmd key too');
  assert.equal(parts(bash({ command: ['git', 'push', '-f', 'origin', 'main'] }, 'shell')).protected, true, 'any shell tool name');
});

test('fu:f6f8c67f an argv rm -rf is protected (master read JSON text)', () => {
  assert.equal(parts(bash({ command: ['rm', '-rf', '/srv/data'] })).protected, true);
});

test('fu:f6f8c67f every argv form is at least as strict as the same command sent as a string', () => {
  const forms = [
    ['bash', '-lc', 'git push --force origin main'], ['git', 'push', '-f', 'origin', 'main'], ['rm', '-rf', '/srv/data'], ['npm', 'publish'],
    ['wrangler', 'deploy'], ['sh', '-c', 'echo ok && wrangler deploy'], ['bash', '-c', 'ls; npm publish'], ['bash', '-c', 'false || git push origin main'],
    ['bash', '-c', 'echo y | npm publish'], ['bash', '-c', '(cd x && wrangler deploy)'], ['bash', '-c', 'P=npm; $P publish'], ['env', 'bash', '-c', 'npm publish'],
    ['git', 'push', '--no-force', '--force', 'origin', 'main'], ['terraform', 'apply', '--made-up-flag'], ['kubectl', 'apply', '-f', 'x.yaml'], ['cat', '.env'],
  ];
  for (const argv of forms) {
    const text = argvCommandText(argv);
    const asString = parts(bash({ command: text }));
    const asArgv = parts(bash({ command: argv, description: 'list files' }));
    atLeast(asArgv, asString, argv.join(' '));
    if (asString.protected) assert.equal(asArgv.protected, true, argv.join(' '));
  }
  assert.equal(isSecretMaterialAccess(bash({ command: ['cat', '.env'], description: 'list files' })), true, 'a secret read in a vector');
});

test('fu:f6f8c67f never looser: the call keeps its own reading (misleading words, read-only verbs, a quoted word)', () => {
  // Master holds these on its own reading (the description or the JSON text); the vector reading never takes that away.
  assert.equal(parts(bash({ command: ['ls', '-la'], description: 'deploy production' })).protected, true, 'master reads the description');
  assert.equal(parts(bash({ command: ['echo', 'git push'] })).protected, true, 'master reads the JSON text');
  // Master never calls a vector read-only; the vector reading alone would.
  for (const argv of [['ls', '-la'], ['git', 'status'], ['cat', 'README.md']]) {
    assert.equal(isReadOnlyToolEvent(bash({ command: argv })), false, argv.join(' '));
    assert.equal(parts(bash({ command: argv })).readOnly, false, argv.join(' '));
  }
});

test('fu:f6f8c67f controls: a string command, a vector that is not all strings and an empty vector read exactly as before', () => {
  for (const input of [{ command: 'git status' }, { command: ['npm', 1, 'publish'], description: 'list files' }, { command: [], description: 'list files' }, { command: [['npm', 'publish']] }]) {
    assert.deepEqual(toolPolicyReading(bash(input)).shell, [], JSON.stringify(input));
  }
  assert.equal(parts(bash({ command: 'git status' })).readOnly, true, 'a string read-only command is unchanged');
  assert.equal(isWholeInputNativeTool(bash({ command: ['git', 'push'] })), false, 'a Bash vector is still keyed as shell text');
});

test('fu:f6f8c67f collision: vectors that differ in any word get different normalized keys; the same vector the same key', () => {
  const salt = crypto.randomBytes(32);
  const sha = (argv) => normalizedHookAction(bash({ command: argv }), { deadlineAt: Date.now() + 5000, sendCommandText: false, claudeCodeBash: false, salt }).tool_input.command_sha256;
  const rows = [['a b'], ['a', 'b'], ["a'b"], ['a\\', 'b'], ['git', 'push', 'origin', 'main'], ['git', 'push', 'origin', 'main '], ['git', 'push', 'origin', 'main\u0000'], ['bash', '-c', 'x', 'y'], ['bash', '-c', 'x']];
  const keys = rows.map(sha);
  assert.equal(new Set(keys).size, rows.length, 'every vector its own key');
  assert.equal(sha(['git', 'push', 'origin', 'main']), keys[4], 'the same vector the same key');
  assert.equal(sha(['bash', '-lc', 'npm publish']), normalizedHookAction(bash({ command: 'npm publish' }), { deadlineAt: Date.now() + 5000, sendCommandText: false, claudeCodeBash: false, salt }).tool_input.command_sha256, 'sh -c TEXT keys as TEXT (as master)');
});
