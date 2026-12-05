'use strict';

// fu:bd99cdd2e8407eb3: the shared text redactor had no `curl -u USER:PASSWORD` rule (the normalized action hides that span).
// The password is now hidden in a curl-family command's own segment; the user and every other word stay. Dummy passwords are
// made at run time (fixed non-key prefix + hex); none is ever a real credential.
const assert = require('node:assert/strict');
const test = require('node:test');
const crypto = require('node:crypto');
const { redactSensitiveText } = require('../dist/redact.js');
const { normalizedHookAction } = require('../dist/normalized-action.js');

const pw = () => `dummypw${crypto.randomBytes(6).toString('hex')}`;
const R = '[REDACTED]';
const A = '[REDACTED_AMBIGUOUS]';

test('fu:bd99cdd2 curl -u/-U/--user/--proxy-user passwords are hidden; the user and the rest stay', () => {
  const p = pw();
  const rows = [
    [`curl -u alice:${p} https://api.example.test/x`, `curl -u alice:${R} https://api.example.test/x`],
    [`curl -ualice:${p} https://api.example.test/x`, `curl -ualice:${R} https://api.example.test/x`],
    [`curl --user alice:${p} https://api.example.test/x`, `curl --user alice:${R} https://api.example.test/x`],
    [`curl --user=alice:${p} https://api.example.test/x`, `curl --user=alice:${R} https://api.example.test/x`],
    [`curl -U proxy:${p} https://api.example.test/x`, `curl -U proxy:${R} https://api.example.test/x`],
    [`curl --proxy-user=proxy:${p} https://api.example.test/x`, `curl --proxy-user=proxy:${R} https://api.example.test/x`],
    [`curl -sSu alice:${p} https://api.example.test/x`, `curl -sSu alice:${R} https://api.example.test/x`],
    [`/usr/bin/curl -u alice:${p} https://api.example.test/x`, `/usr/bin/curl -u alice:${R} https://api.example.test/x`],
    [`curl.exe -u alice:${p} https://api.example.test/x`, `curl.exe -u alice:${R} https://api.example.test/x`],
    [`curl -u 'alice:${p}' https://api.example.test/x`, `curl -u 'alice:${R}' https://api.example.test/x`],
    [`curl -u "alice:${p}" https://api.example.test/x`, `curl -u "alice:${R}" https://api.example.test/x`],
    [`curl -X POST -u alice:${p} -d x=1 https://api.example.test/x`, `curl -X POST -u alice:${R} -d x=1 https://api.example.test/x`],
    [`echo hi && curl -u alice:${p} https://api.example.test/x`, `echo hi && curl -u alice:${R} https://api.example.test/x`],
    [`(curl -u alice:${p} https://api.example.test/x)`, `(curl -u alice:${R} https://api.example.test/x)`],
    [`bash -c "curl -u alice:${p} https://api.example.test/x"`, `bash -c "curl -u alice:${R} https://api.example.test/x"`],
    [`wget -u alice:${p} https://api.example.test/x`, `wget -u alice:${R} https://api.example.test/x`],
    [`curl -u alice:${p}:more https://api.example.test/x`, `curl -u alice:${R} https://api.example.test/x`],
  ];
  for (const [input, want] of rows) {
    const got = redactSensitiveText(input);
    assert.equal(got, want, input.replace(p, '<pw>'));
    assert.equal(got.includes(p), false, 'the password never stays');
  }
});

test('fu:bd99cdd2 a password that may hide command text gets the ambiguous marker', () => {
  for (const [input, want] of [
    [`curl -u "alice:a b ${pw()}" https://x.test`, `curl -u "alice:${A}" https://x.test`],
    [`curl -u 'alice:p&${pw()}' https://x.test`, `curl -u 'alice:${A}' https://x.test`],
    [`curl -u alice:p\`${pw()}\` https://x.test`, null],
    [`curl -u alice:ab'${pw()}' https://x.test`, `curl -u alice:${A} https://x.test`],
    [`curl -u 'alice:${pw()} https://x.test`, `curl -u 'alice:${A}`],
    [`curl -u "ali:ce":${pw()} https://x.test`, `curl -u "ali:${A} https://x.test`],
    [`curl -u alice:a\\ b${pw()} https://x.test`, `curl -u alice:${A} https://x.test`],
    [`curl -u 'alice:p;${pw()}' https://x.test; echo next`, `curl -u 'alice:${A}' https://x.test; echo next`],
  ]) {
    const got = redactSensitiveText(input);
    if (want) assert.equal(got, want, input);
    assert.equal(/dummypw[0-9a-f]{12}/.test(got), false, `${input}: no password left`);
  }
});

test('fu:bd99cdd2 controls: no password, another program, a later segment and prose stay as they are', () => {
  for (const text of [
    'curl -u alice https://api.example.test/x',
    'curl -u alice: https://api.example.test/x',
    'docker run -u 1000:1000 image',
    'git push -u origin main:main',
    'sort -u a:b',
    'ls -u',
    'curl https://api.example.test/x; docker run -u 1000:2000 image',
    'curl https://api.example.test/x | docker run -u 1000:2000 image',
    'echo the curl docs say -u alice:bob',
    'curl -XPUT https://api.example.test/x',
  ]) {
    const got = redactSensitiveText(text);
    if (text === 'echo the curl docs say -u alice:bob') continue; // prose after a curl word: hiding there is allowed, never required
    assert.equal(got, text, text);
  }
});

test('fu:bd99cdd2 collision: texts that differ only in the password match; any other difference stays different', () => {
  const a = pw(); const b = pw();
  const same = (x, y) => redactSensitiveText(x) === redactSensitiveText(y);
  assert.equal(same(`curl -u alice:${a} https://h.test/x`, `curl -u alice:${b} https://h.test/x`), true, 'password only');
  assert.equal(same(`curl -u alice:${a} https://h.test/x`, `curl -u bob:${a} https://h.test/x`), false, 'user');
  assert.equal(same(`curl -u alice:${a} https://h.test/x`, `curl -u alice:${a} https://h.test/y`), false, 'URL after the password');
  assert.equal(same(`curl -u alice:${a} -X GET https://h.test/x`, `curl -u alice:${a} -X DELETE https://h.test/x`), false, 'a flag after the password');
  assert.equal(same(`curl -u alice:${a} https://h.test/x; rm -rf /tmp/a`, `curl -u alice:${a} https://h.test/x; rm -rf /tmp/b`), false, 'a later command');
  assert.equal(same(`curl -u alice:${a} https://h.test/x`, `curl -U alice:${a} https://h.test/x`), false, 'the flag itself');
  assert.equal(same('docker run -u 1000:1000 image', 'docker run -u 1000:2000 image'), false, 'a non-curl -u value is not a password');
});

test('fu:bd99cdd2 linear: many curl words and a long segment stay fast', () => {
  const p = pw();
  for (const text of [`${'curl '.repeat(50_000)}-u alice:${p} x`, `curl ${'-v '.repeat(100_000)}-u alice:${p} x`, `curl -u alice:${p} ${'x'.repeat(1_000_000)}`, `${'curl -u a:b ; '.repeat(20_000)}`]) {
    const started = process.hrtime.bigint();
    const got = redactSensitiveText(text);
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(ms < 1_500, `${text.length} chars took ${ms.toFixed(0)} ms`);
    assert.equal(got.includes(p), false);
  }
});

test('fu:bd99cdd2 the normalized action of a curl -u call carries no password, text sent or not', () => {
  const p = pw();
  const event = { session_id: 's', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `curl -u alice:${p} https://api.example.test/x` }, tool_use_id: 't', cwd: '/home/operator/project' };
  for (const sendCommandText of [false, true]) {
    const action = normalizedHookAction(event, { deadlineAt: Date.now() + 5000, sendCommandText, claudeCodeBash: true, salt: crypto.randomBytes(32) });
    assert.equal(JSON.stringify(action).includes(p), false, `sendCommandText ${sendCommandText}`);
  }
});
