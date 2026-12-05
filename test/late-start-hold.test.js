'use strict';

// fu:4fa39891: a hook process that starts after its own deadline (a slow npx start under load) runs no control step: the old
// 1 s floor let it call Marrow past the deadline. Its answer is the slow hold at once, for every action, with no runtime call.
// Codex's deadline is about 2 s after its start; the stub waits CB_START_DELAY_MS at start-up, which counts against it.
const test = require('node:test');
const assert = require('node:assert/strict');
const { runHook, denied, allowed, ROOT } = require('./support/cursor-budget-run.cjs');
const { HELD_SLOW_TEXT } = require(`${ROOT}/dist/hook-pre-action.js`);

const say = (r) => `${r.answer?.permission || 'none'} status=${r.status} wall=${r.wallMs} calls=${r.calls.join(',')} ${r.out.replace(/\s+/g, ' ').slice(0, 160)}`;
const runtimeCalls = (r) => r.calls.filter((c) => c.startsWith('/v1/agent/runtime')).length;

test('fu:4fa39891 a Codex hook that starts 3 s late (past its 2 s deadline) holds a routine commit at once and calls no runtime', async () => {
  const [late, onTime] = await Promise.all([
    runHook({ host: 'codex', command: 'git commit -m t', env: { CB_START_DELAY_MS: '3000' } }),
    runHook({ host: 'codex', command: 'git commit -m t' }),
  ]);
  assert.ok(denied(late), say(late));
  assert.ok(late.out.includes(HELD_SLOW_TEXT), say(late));
  assert.equal(runtimeCalls(late), 0, `no control step past the deadline: ${say(late)}`);
  assert.ok(allowed(onTime), `on time, the same commit asks Marrow and runs: ${say(onTime)}`);
  assert.equal(runtimeCalls(onTime), 1);
});

test('fu:4fa39891 a late Codex hook holds a force push with the same slow hold (never an allow), with no runtime call', async () => {
  const late = await runHook({ host: 'codex', command: 'git push --force origin main', env: { CB_START_DELAY_MS: '3000' } });
  assert.ok(denied(late) && late.out.includes(HELD_SLOW_TEXT), say(late));
  assert.equal(runtimeCalls(late), 0, say(late));
});
