'use strict';

// fu:4847868f: after the pre-action hook has answered, exitOnceAnswered() flushes stdout and stderr and exits with the answer's
// status. A stderr whose write throws synchronously from the start (a broken fd) must settle like an error event: the process
// exits with the answer's own status (0 with the JSON hold on stdout), never with an uncaught throw's status 1, which a host
// such as Claude Code reads as a hook error and then runs the call.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { runFaulted } = require('./support/hook-stderr-faults.cjs');

const ROOT = path.join(__dirname, '..');
const FORCE = 'git push --force origin main';
const held = (r) => r.answer?.permission === 'deny' || r.answer?.hookSpecificOutput?.permissionDecision === 'deny' || r.answer?.decision === 'block';
const say = (r) => `${r.host} ${r.fault} status=${r.status} signal=${r.signal} ${r.out.replace(/\s+/g, ' ').slice(0, 160)}`;

test('fu:4847868f a stderr write that throws from the start: a held force push still exits 0 with the hold on stdout', async () => {
  for (const host of ['claude', 'cursor', 'codex']) {
    const [plain, broken] = await Promise.all([
      runFaulted({ root: ROOT, host, command: FORCE, scenario: 'review' }),
      runFaulted({ root: ROOT, host, command: FORCE, scenario: 'review', fault: 'throw' }),
    ]);
    assert.ok(held(plain), say(plain));
    assert.ok(held(broken), say(broken));
    assert.equal(broken.status, plain.status, `the answer's own status: ${say(broken)}`);
    assert.equal(broken.status, 0, say(broken));
    assert.equal(broken.out, plain.out, `${host}: the same answer`);
  }
});

test('fu:4847868f a stderr write that throws from the start: a routine commit exits 0 with its allow, as with a working stderr', async () => {
  const [plain, broken] = await Promise.all([
    runFaulted({ root: ROOT, host: 'claude', command: 'git commit -m t' }),
    runFaulted({ root: ROOT, host: 'claude', command: 'git commit -m t', fault: 'throw' }),
  ]);
  assert.equal(broken.status, 0, say(broken));
  assert.equal(broken.out, plain.out);
});
