'use strict';

// pr:marrow-mcp#51: the loop guard fingerprints every byte of a call. The cut form (strings at 16,384 code units, arrays and
// keys at 128, depth 8) made calls that differ only past the cut count as repeats; a bounded streaming digest now tells them
// apart. Fail closed: a byte-identical repeat is refused exactly as before, and a call whose digest reaches a bound, throws or
// overruns its time gets the cut answer (or a stricter one), never a pass. State lives in a fresh fixture home per row.
const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { randomBytes } = require('node:crypto');

const guard = require('../dist/session-loop-guard.js');
const { consultSessionLoopGuard, recordSessionLoopOutcome, sessionLoopGuardPath, UnsafeLoopGuardStateError, loopGuardFullDigest, withLoopGuardDigestLimits, LOOP_GUARD_DIGEST_LIMITS } = guard;

const cutOnly = (run) => withLoopGuardDigestLimits({ maxMs: -1 }, run);
const home = () => mkdtempSync(join(tmpdir(), 'marrow-lg-full-'));
const clean = (root) => rmSync(root, { recursive: true, force: true });
const PAD = 'x'.repeat(16_384);
const N = 20;

let seq = 0;
const op = (toolInput, extra = {}) => ({ sessionId: 'lg-full', agentId: 'agent-lg', harness: 'claude-code', toolName: 'Read', toolInput, invocationId: `inv-${++seq}`, readOnly: true, ...extra });
const nest = (depth, leaf) => { let value = leaf; for (let d = 0; d < depth; d += 1) value = { n: value }; return value; };

// Each call is consulted; an allowed call runs and comes back with the same result. Returns the answers in order.
function trace(root, inputs, { result = { ok: true }, success = true, extra = {}, mode = (run) => run() } = {}) {
  return inputs.map((input) => mode(() => {
    const operation = op(input, extra);
    const allowed = consultSessionLoopGuard(operation, { home: root }).allow;
    if (allowed) recordSessionLoopOutcome(operation, success, result, { home: root });
    return allowed;
  }));
}
const allowedCount = (answers) => answers.filter(Boolean).length;

const ABUSE = [
  ['a loop padded with a changing tail past byte 16,384', (i) => ({ file_path: '/f', pattern: `${PAD}${i}` })],
  ['129+ array items that differ past item 128', (i) => ({ paths: [...Array(128).fill('/same'), `/p${i}`] })],
  ['keys past the first 128 keys', (i) => ({ ...Object.fromEntries(Array.from({ length: 128 }, (_, k) => [`k${String(k).padStart(3, '0')}`, 1])), [`z${i}`]: 1 })],
  ['a key that differs past its 128th character', (i) => ({ [`${'k'.repeat(128)}${i}`]: 1 })],
  ['deep nesting that differs below depth 8', (i) => nest(12, i)],
  ['a NUL tail past the cut', (i) => ({ pattern: PAD + '\u0000'.repeat(i + 1) })],
  ['a lone-surrogate tail past the cut', (i) => ({ pattern: PAD + String.fromCharCode(0xd800 + i) })],
  ['a surrogate pair split by the cut', (i) => ({ pattern: 'x'.repeat(16_383) + String.fromCodePoint(0x1f600 + i) })],
  ['a unicode tail past the cut', (i) => ({ pattern: PAD + String.fromCodePoint(0x4e00 + i) })],
];

test('pr51 abuse rows: calls that differ only past the cut are told apart; the cut path still counts them as repeats', (t) => {
  for (const [label, make] of ABUSE) {
    const inputs = Array.from({ length: N }, (_, i) => make(i));
    const fullRoot = home();
    const cutRoot = home();
    try {
      const full = allowedCount(trace(fullRoot, inputs));
      const cut = allowedCount(trace(cutRoot, inputs, { mode: cutOnly }));
      t.diagnostic(`${label}: full ${full}/${N} allowed, cut ${cut}/${N}`);
      assert.equal(full, N, label);
      assert.equal(cut, 1, label);
    } finally { clean(fullRoot); clean(cutRoot); }
  }
});

test('pr51 a byte-identical repeat is refused exactly as on the cut path, for every kind and outcome', () => {
  const shapes = [
    ['read, success', { file_path: '/a' }, {}],
    ['read, success, past the cut', { pattern: `${PAD}tail` }, {}],
    ['read, failure', { file_path: '/b' }, { success: false, result: { error: 'nope' } }],
    ['poll, success', { command: 'gh run watch 42' }, { extra: { toolName: 'Bash' } }],
    ['poll, success, past the cut', { command: `gh run watch 42 ${PAD}tail` }, { extra: { toolName: 'Bash' } }],
    ['verification, success', { command: 'npm test' }, { extra: { toolName: 'Bash' } }],
  ];
  for (const [label, input, options] of shapes) {
    const fullRoot = home();
    const cutRoot = home();
    try {
      const inputs = Array.from({ length: 5 }, () => input);
      const full = trace(fullRoot, inputs, options);
      const cut = trace(cutRoot, inputs, { ...options, mode: cutOnly });
      assert.deepEqual(full, cut, label);
      assert.equal(full[0], true, label);
      assert.equal(full.at(-1), false, label);
    } finally { clean(fullRoot); clean(cutRoot); }
  }
});

test('pr51 fail closed: a digest that reaches a bound or overruns its time gets the cut answer, never a pass', () => {
  const limits = [{ maxMs: -1 }, { maxBytes: 1024 }, { maxNodes: 10 }, { maxDepth: 2 }];
  for (const limit of limits) {
    let hit = 0;
    for (const [label, make] of ABUSE) {
      const inputs = Array.from({ length: 6 }, (_, i) => make(i));
      if (withLoopGuardDigestLimits(limit, () => loopGuardFullDigest('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', [inputs[0]])) !== null) continue;
      hit += 1;
      const root = home();
      try {
        assert.equal(allowedCount(trace(root, inputs, { mode: (run) => withLoopGuardDigestLimits(limit, run) })), 1, `${JSON.stringify(limit)} ${label}`);
      } finally { clean(root); }
    }
    assert.ok(hit > 0, `no row reached ${JSON.stringify(limit)}`);
  }
});

test('pr51 fail closed: a digest that throws gets the cut answer', () => {
  const root = home();
  try {
    // The first read of the field throws (the digest reads first), later reads give the value.
    const throwingOnce = (i) => {
      let first = true;
      return { get pattern() { if (first) { first = false; throw new Error('read failed'); } return `${PAD}${i}`; } };
    };
    assert.equal(loopGuardFullDigest('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', throwingOnce(0)), null);
    assert.equal(allowedCount(trace(root, Array.from({ length: 6 }, (_, i) => throwingOnce(i)))), 1);
  } finally { clean(root); }
});

test('pr51 mixed paths: once a call of a cut form was not fully hashed, every call of that form gets the cut answer or stricter', () => {
  const both = (label, steps, expected) => {
    const root = home();
    try {
      const answers = steps.map(([input, viaCut, options = {}]) => trace(root, [input], { ...options, mode: viaCut ? cutOnly : (run) => run() })[0]);
      assert.deepEqual(answers, expected, label);
    } finally { clean(root); }
  };
  const x = { pattern: `${PAD}same` };
  both('full, then the same call on the cut path', [[x, false], [x, true]], [true, false]);
  both('cut path, then the same call fully hashed', [[x, true], [x, false]], [true, false]);
  const poll = { extra: { toolName: 'Bash' } };
  const w = { command: `gh run watch 7 ${PAD}same` };
  both('poll: full, cut, cut, full (same call)', [[w, false, poll], [w, true, poll], [w, true, poll], [w, false, poll]], [true, true, false, false]);
  const y = (i) => ({ pattern: `${PAD}${i}` });
  both('distinct past the cut, then a call of that form on the cut path', [[y(1), false], [y(2), false], [y(3), false], [y(4), true]], [true, true, true, false]);
  const z = (i) => ({ command: `gh run watch 9 ${PAD}${i}` });
  both('poll: two distinct past the cut with the same result, then one on the cut path', [[z(1), false, poll], [z(2), false, poll], [z(3), true, poll]], [true, true, false]);
  both('after a cut-path call, a distinct call of that form is judged on the form', [[y(1), true], [y(2), false]], [true, false]);
});

test('pr51 a result recorded with no invocation id while the digest fails is kept on the cut form', () => {
  const root = home();
  try {
    const call = { sessionId: 'lg-full', agentId: 'agent-lg', harness: 'claude-code', toolName: 'Read', toolInput: { pattern: `${PAD}a` }, readOnly: true };
    assert.equal(consultSessionLoopGuard(call, { home: root }).allow, true);
    cutOnly(() => recordSessionLoopOutcome(call, true, { ok: true }, { home: root }));
    assert.equal(consultSessionLoopGuard(call, { home: root }).allow, false);
  } finally { clean(root); }
});

test('pr51 state: full entries carry a 16-hex cut mark, no raw byte of the call, and a malformed mark is unsafe', () => {
  const root = home();
  try {
    const marker = `dummy-loop-${randomBytes(12).toString('hex')}`;
    trace(root, [{ file_path: '/s', note: `${PAD}${marker}` }, { file_path: '/s', note: `${marker}` }]);
    const path = sessionLoopGuardPath(root);
    const text = readFileSync(path, 'utf8');
    assert.doesNotMatch(text, new RegExp(marker));
    const state = JSON.parse(text);
    const entries = Object.values(state.sessions).flatMap((session) => Object.values(session.entries));
    assert.equal(entries.length, 2);
    for (const entry of entries) assert.match(entry.cut, /^[a-f0-9]{16}$/);
    entries[0].cut = 'not-a-mark';
    writeFileSync(path, `${JSON.stringify(state)}\n`, { mode: 0o600 });
    assert.throws(() => consultSessionLoopGuard(op({ file_path: '/t' }), { home: root }), UnsafeLoopGuardStateError);
  } finally { clean(root); }
});

test('pr51 the digest encoding is one-to-one; equal values give equal digests', () => {
  const secret = randomBytes(32).toString('base64url');
  const d = (value) => loopGuardFullDigest(secret, value);
  const apart = [
    [['ab'], ['a', 'b']], [{ a: 'b' }, ['a', 'b']], ['1', 1], [null, 'null'], ['', []], [{}, []], [{ ab: 'c' }, { a: 'bc' }],
    [[[1], 2], [1, [2]]], ['a\u0000', 'a'], ['\ud800', '\ud801'], ['\ud800', '�'], [true, 'true'], [undefined, null],
    [{ a: undefined }, {}], [Number.NaN, 'NaN'], [`${PAD}${PAD}${PAD}a`, `${PAD}${PAD}${PAD}b`],
    ['y'.repeat(600_000) + 'a', 'y'.repeat(600_000) + 'b'], [{ k: 'v' }, { k: 'v', l: 'w' }], [['a', ''], ['a']],
  ];
  for (const [a, b] of apart) {
    assert.match(d(a), /^[a-f0-9]{64}$/);
    assert.notEqual(d(a), d(b), `${JSON.stringify(a)?.slice(0, 40)} vs ${JSON.stringify(b)?.slice(0, 40)}`);
  }
  assert.equal(d({ b: 1, a: 2 }), d({ a: 2, b: 1 }));
  assert.equal(d('y'.repeat(600_000)), d('y'.repeat(600_000)));
  assert.equal(d(0), d(-0));
  assert.notEqual(loopGuardFullDigest(randomBytes(32).toString('base64url'), 'same'), d('same'));
});

test('pr51 bounds are stated, and a big byte-identical repeat is still refused', (t) => {
  assert.deepEqual({ ...LOOP_GUARD_DIGEST_LIMITS }, { maxBytes: 128 * 1024 * 1024, maxNodes: 1_000_000, maxDepth: 256, maxMs: 250 });
  const root = home();
  try {
    const big = { content: `${'z'.repeat(10 * 1024 * 1024)}end` };
    const started = Date.now();
    const digest = loopGuardFullDigest(randomBytes(32).toString('base64url'), big);
    t.diagnostic(`10 MB digest: ${Date.now() - started} ms, ${digest ? 'full' : 'bound reached (cut answer)'}`);
    assert.deepEqual(trace(root, [big, big, big]), [true, false, false]);
  } finally { clean(root); }
});
