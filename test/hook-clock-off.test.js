'use strict';

// The suite runs every hook it spawns without the hook's time limits (test/support/isolated-environment.cjs adds
// test/support/no-hook-clock.cjs to the child), so a hook test is never cut by machine load. This file pins that wiring:
// which spawns get it, that both halves were applied and a send happened, and that a test about the clock can keep the real one.
// The cut itself is tested with a scripted clock (m2-exact-action.test.js, host-approvals.test.js), never real time.
const assert = require('node:assert/strict');
const test = require('node:test');
const { existsSync, readFileSync } = require('node:fs');
const { join } = require('node:path');

const { spawnsHook } = require('./support/isolated-environment.cjs');
const { fixture, hostRuntime, keyedHarness } = require('./support/first-hour-harness.cjs');

const CLI = join(__dirname, '..', 'dist', 'cli.js');

test('hook spawns are recognised by their command shape, and only those', () => {
  const yes = [
    [process.execPath, [CLI, 'claude-pre-action-hook']],
    [process.execPath, ['--require', 'x.cjs', CLI, 'codex-pre-action-hook']],
    [process.execPath, [CLI, 'cursor-pre-action-hook']],
    [process.execPath, [CLI, 'windsurf-pre-action-hook']],
    [process.execPath, [CLI, 'pre-action-hook']],
    [process.execPath, [CLI, 'claude-hook']],
    [process.execPath, [CLI, 'session-hook']],
    [process.execPath, [CLI, 'claude-context-hook']],
    [process.execPath, [CLI, 'claude-permission-request-hook']],
    [`${process.execPath} ${CLI} claude-pre-action-hook`],
    [`"${process.execPath}" "${CLI}" codex-pre-action-hook < in.json`],
  ];
  const no = [
    [process.execPath, [CLI]],
    [process.execPath, [CLI, 'setup']],
    [process.execPath, [CLI, '--help']],
    [process.execPath, ['-e', 'process.exit(0)']],
    [process.execPath, [join(__dirname, 'support', 'env-filter-count.cjs'), 'a-hook-file']],
    ['git', ['status']],
    [`${process.execPath} ${CLI} setup`],
  ];
  for (const args of yes) assert.equal(spawnsHook(args), true, JSON.stringify(args).replace(CLI, 'CLI'));
  for (const args of no) assert.equal(spawnsHook(args), false, JSON.stringify(args).replace(CLI, 'CLI'));
});

const halves = (h) => {
  const file = join(h.dir, 'mock', 'clock-off.jsonl');
  const lines = existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)) : [];
  return { deadline: lines.filter((line) => line.half === 'deadline').length, normalization: lines.filter((line) => line.half === 'normalization').length };
};
const bashEvent = () => ({ ...fixture('claude-pre-tool-use.json'), tool_input: { command: 'wrangler deploy --env production' } });
const sends = (h) => h.requests().map((request) => request.body).filter((body) => body?.normalized_action);

// The run of the whole suite with TEST_HOOK_CLOCK_REAL=1 keeps the real clock everywhere (the proof that the preload matters).
const WHOLE_RUN_REAL = process.env.TEST_HOOK_CLOCK_REAL === '1';

test('a spawned hook runs without its time limits: both halves are applied and a normalized action is sent', { skip: WHOLE_RUN_REAL }, () => {
  const h = keyedHarness();
  try {
    h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
    const out = h.run('claude-pre-action-hook', bashEvent());
    assert.ok(out.stdout.length > 0, 'the hook answered');
    const applied = halves(h);
    assert.ok(applied.deadline >= 1, 'the hook never asked for its deadline, so the deadline half of the clock preload did not apply');
    assert.ok(applied.normalization >= 1, 'the clock preload did not apply to the normalization');
    assert.ok(sends(h).length >= 1, 'a normalized action was sent');
    assert.ok(sends(h).every((body) => body.normalized_action.truncated !== true), 'nothing was cut');
  } finally { h.cleanup(); }
});

test('a test about the clock keeps the real one: MARROW_TEST_REAL_HOOK_CLOCK=1 in the child env leaves both limits in place', { skip: WHOLE_RUN_REAL }, () => {
  const h = keyedHarness();
  try {
    h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
    const out = h.run('claude-pre-action-hook', bashEvent(), { MARROW_TEST_REAL_HOOK_CLOCK: '1' });
    assert.ok(out.stdout.length > 0, 'the hook answered');
    assert.deepEqual(halves(h), { deadline: 0, normalization: 0 }, 'no preload line: the real clock ran');
    assert.ok(sends(h).length >= 1, 'a normalized action was still sent');
  } finally { h.cleanup(); }
});

test('an explicit clock preload of the test is kept as it is: both halves still apply and a send happens', { skip: WHOLE_RUN_REAL }, () => {
  const h = keyedHarness({ nodeOptions: [join(__dirname, 'support', 'host-approval-fetch-mock.cjs'), join(__dirname, 'support', 'no-hook-clock.cjs')] });
  try {
    h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
    h.run('claude-pre-action-hook', bashEvent());
    const applied = halves(h);
    assert.ok(applied.deadline >= 1 && applied.normalization >= 1, 'both halves applied');
    assert.ok(sends(h).length >= 1, 'a normalized action was sent');
  } finally { h.cleanup(); }
});

// The two bound halves (self-protect path resolution, seatbelt hook budget) are for the ACC-1 rows of client-misses-miss3 only.
const boundLines = (h) => {
  const file = join(h.dir, 'mock', 'clock-off.jsonl');
  const lines = existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)) : [];
  return { selfProtect: lines.filter((line) => line.half === 'self-protect-resolve').length, seatbelt: lines.filter((line) => line.half === 'seatbelt-budget').length };
};

test('the bound halves are off unless the child env asks: a default hook spawn keeps the self-protect and seatbelt bounds on real time', { skip: WHOLE_RUN_REAL }, () => {
  const plain = keyedHarness();
  const asked = keyedHarness();
  try {
    plain.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
    plain.run('claude-pre-action-hook', bashEvent());
    assert.ok(halves(plain).deadline >= 1, 'the clock preload ran in the default spawn');
    assert.deepEqual(boundLines(plain), { selfProtect: 0, seatbelt: 0 }, 'a default spawn applies neither bound half');
    asked.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
    asked.run('claude-pre-action-hook', bashEvent(), { MARROW_TEST_HOOK_BOUNDS: 'off' });
    assert.ok(boundLines(asked).selfProtect >= 1, 'MARROW_TEST_HOOK_BOUNDS=off applies the self-protect half');
    assert.deepEqual(sends(asked).map((body) => body.normalized_action), sends(plain).map((body) => body.normalized_action), 'the same action is sent with the halves on');
  } finally { plain.cleanup(); asked.cleanup(); }
});

test('the bound halves hold the clock only inside the wrapped calls and refuse when a name they wrap is gone', () => {
  const { spawnSync } = require('node:child_process');
  const { mkdtempSync, rmSync, writeFileSync } = require('node:fs');
  const { tmpdir } = require('node:os');
  const preload = join(__dirname, 'support', 'no-hook-clock.cjs');
  const dist = join(__dirname, '..', 'dist');
  // The event's tool_input getter runs inside selfProtectKind: it reads the clock twice, 30 ms of real time apart.
  const probe = [
    `const sp = require(${JSON.stringify(join(dist, 'self-protect.js'))});`,
    'const real = Date.now; const reads = [];',
    'const spin = () => { const s = process.hrtime.bigint(); while (process.hrtime.bigint() - s < 30000000n); };',
    'const event = { tool_name: "Bash", get tool_input() { reads.push(Date.now()); spin(); reads.push(Date.now()); return { command: "true" }; } };',
    'sp.selfProtectKind(event);',
    'const a = Date.now(); spin(); const b = Date.now();',
    'process.stdout.write(JSON.stringify({ wrapped: sp.selfProtectKind.name, inside: reads.length >= 2 && reads.every((t) => t === reads[0]), outside: Date.now === real && b - a >= 25 }));',
  ].join('\n');
  const asked = spawnSync(process.execPath, ['--require', preload, '-e', probe], { encoding: 'utf8', env: { PATH: process.env.PATH, MARROW_TEST_HOOK_BOUNDS: 'off' } });
  assert.equal(asked.status, 0, asked.stderr);
  assert.deepEqual(JSON.parse(asked.stdout), { wrapped: 'heldClock', inside: true, outside: true }, 'held inside the call, real outside it');
  const plain = spawnSync(process.execPath, ['--require', preload, '-e', probe], { encoding: 'utf8', env: { PATH: process.env.PATH } });
  assert.equal(plain.status, 0, plain.stderr);
  assert.deepEqual(JSON.parse(plain.stdout), { wrapped: 'selfProtectKind', inside: false, outside: true }, 'not asked: the export and the clock are left as they are');
  // A product name the halves wrap is gone (a stub preload deletes it first): the preload refuses and the process does not start.
  const dir = mkdtempSync(join(tmpdir(), 'marrow-clock-off-'));
  try {
    for (const [file, name] of [['self-protect.js', 'selfProtectKind'], [join('seatbelt', 'hook.js'), 'keylessSeatbelt'], [join('seatbelt', 'hook.js'), 'accountFloor'], [join('seatbelt', 'hook.js'), 'outageRisk'], [join('seatbelt', 'mapper.js'), 'evaluateSeatbeltShell']]) {
      const stub = join(dir, `gone-${name}.cjs`);
      writeFileSync(stub, `delete require(${JSON.stringify(join(dist, file))}).${name};\n`);
      const gone = spawnSync(process.execPath, ['--require', stub, '--require', preload, '-e', 'process.stdout.write("started")'], { encoding: 'utf8', env: { PATH: process.env.PATH, MARROW_TEST_HOOK_BOUNDS: 'off' } });
      assert.notEqual(gone.status, 0, `${name} gone: the preload refuses`);
      assert.equal(gone.stdout, '', `${name} gone: nothing runs`);
      assert.match(gone.stderr, new RegExp(`no-hook-clock: ${name} is not an export any more`), name);
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a spawn that is not a hook is left alone: the CLI without a hook subcommand gets no clock preload', () => {
  const { spawnSync } = require('node:child_process');
  const run = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.env.NODE_OPTIONS || ""))'], { encoding: 'utf8' });
  assert.equal(run.status, 0);
  assert.equal(run.stdout.includes('no-hook-clock'), false, 'a plain node child does not get the hook clock preload');
});
