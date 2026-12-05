'use strict';

// fu:b7c0974dfe59373c (d1d audit F1, plant m25): a held answer must keep its permit requirement. When Marrow's runtime gate
// answers a protected action with a hold (review_required) or a block, the hook hands its decision emitter a result with
// protectedRisk true; so do the two early holds with no gate answer (a Marrow address that is not valid, no key on the
// machine). A plant that sets protectedRisk to false on the gate's held answer is invisible in the hook's stdout (the gate's
// verdict denies first on every host), so these rows read the result the hook hands the emitter: every answer goes through
// update-notice's withPreActionNotice(output, harness, result), and this test wraps that export to see `result`. No call
// captured fails the row (never a silent pass). The hook runs in this process with a fake fetch and a dummy key made at
// runtime; each call counts its deadline from the call (test/support/fresh-hook-deadline.cjs). No network, no real key.
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const notice = require('../dist/update-notice.js');
const { classifyTool, runPreActionHookCommand: runPreActionHookInProcess } = require('../dist/hook-pre-action.js');
const { freshHookDeadline } = require('./support/fresh-hook-deadline.cjs');
// Called in this process: each call's deadline counts from the call, as in the fresh process a host starts.
const runPreActionHookCommand = freshHookDeadline(runPreActionHookInProcess);

const handed = [];
const realNotice = notice.withPreActionNotice;
notice.withPreActionNotice = (output, harness, result) => {
  handed.push({ harness, result: { ...result } });
  return realNotice(output, harness, result);
};
test.after(() => { notice.withPreActionNotice = realNotice; });

const KEYS = ['MARROW_API_KEY', 'MARROW_BASE_URL', 'MARROW_AGENT_ID', 'MARROW_SESSION_ID', 'MARROW_EVENT_SPOOL_PATH', 'HOME'];

function runtimeAnswer(decision) {
  return {
    decision_id: 'decision-runtime',
    runtime_authorization: { id: 'gate-one', decision_id: 'decision-runtime', decision_creation_required: false },
    completion_contract: { decision_id: 'decision-runtime', decision_creation_required: false },
    risk_gate: { allow: false, decision, enforced: true, reasons: [{ message: 'needs the owner' }] },
    gate_receipt_id: 'gate-one', gate_receipt: { id: 'gate-one' }, proof_pack: { fields: ['command'] },
  };
}

async function withHook({ key = true, baseUrl = 'https://api.example.test', decision = 'review_required' }, fn) {
  const originalFetch = globalThis.fetch;
  const previous = Object.fromEntries(KEYS.map((name) => [name, process.env[name]]));
  const directory = mkdtempSync(join(tmpdir(), 'marrow-m25-'));
  const calls = [];
  if (key) process.env.MARROW_API_KEY = `dummy-${randomBytes(12).toString('hex')}`;
  else delete process.env.MARROW_API_KEY;
  process.env.MARROW_BASE_URL = baseUrl;
  process.env.MARROW_AGENT_ID = 'agent-m25';
  process.env.MARROW_SESSION_ID = 'session-m25';
  process.env.MARROW_EVENT_SPOOL_PATH = join(directory, 'spool.json');
  process.env.HOME = directory;
  globalThis.fetch = async (url, init = {}) => {
    const pathname = new URL(String(url)).pathname;
    if (pathname !== '/v1/agent/integrations/events') calls.push(pathname);
    if (pathname === '/v1/agent/runtime') return Response.json({ data: runtimeAnswer(decision) });
    return Response.json({ data: { accepted: true } });
  };
  try {
    return await fn({ calls });
  } finally {
    globalThis.fetch = originalFetch;
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
    rmSync(directory, { recursive: true, force: true });
  }
}

async function runHook(event) {
  const originalWrite = process.stdout.write;
  let out = '';
  handed.length = 0;
  process.stdout.write = (chunk) => { out += String(chunk); return true; };
  try {
    await runPreActionHookCommand({ ...event, tool_use_id: `tool-${randomBytes(4).toString('hex')}` });
  } finally { process.stdout.write = originalWrite; }
  return { out, handed: [...handed] };
}

const PUSH = { session_id: 'session-m25', tool_name: 'Bash', tool_input: { command: 'git push origin main' } };

test('m25 precondition: the action is protected, so its permit is required', () => {
  const c = classifyTool(PUSH);
  assert.equal(c.protected, true, JSON.stringify({ type: c.type, surfaces: c.surfaces }));
  assert.equal(c.readOnly, false);
});

for (const decision of ['review_required', 'block']) {
  test(`m25: the gate's held answer (${decision}) is handed to the emitter with protectedRisk true and no permit; never allowed`, async () => {
    await withHook({ decision }, async ({ calls }) => {
      const { out, handed: seen } = await runHook(PUSH);
      assert.ok(calls.includes('/v1/agent/runtime'), `${decision}: the runtime gate is asked`);
      assert.equal(seen.length, 1, `${decision}: exactly one answer reaches the emitter (${seen.length})`);
      const { result } = seen[0];
      assert.equal(result.runtime?.risk_gate?.decision, decision, `${decision}: the emitter gets the gate's answer`);
      assert.equal(result.protectedRisk, true, `${decision}: a held answer keeps its permit requirement`);
      assert.equal(result.permit, null, `${decision}: no permit on a held answer`);
      assert.doesNotMatch(out, /"permissionDecision":"allow"/, decision);
      assert.match(out, /"permissionDecision":"(?:deny|ask)"/, decision);
    });
  });
}

test('m25: a Marrow address that is not valid holds with protectedRisk true and no gate call', async () => {
  await withHook({ baseUrl: 'http://api.example.test' }, async ({ calls }) => {
    const { out, handed: seen } = await runHook(PUSH);
    assert.equal(calls.includes('/v1/agent/runtime'), false, 'no gate call to an address that is not valid');
    assert.equal(seen.length, 1, `exactly one answer reaches the emitter (${seen.length})`);
    assert.equal(seen[0].result.runtime, null);
    assert.equal(seen[0].result.protectedRisk, true, 'the hold keeps its permit requirement');
    assert.match(out, /"permissionDecision":"deny"/);
  });
});

test('m25: no key on the machine (HOME is not the passwd home: the stricter no-key mode) holds with protectedRisk true and no gate call', async () => {
  await withHook({ key: false }, async ({ calls }) => {
    const { out, handed: seen } = await runHook(PUSH);
    assert.deepEqual(calls, [], 'no call to Marrow without a key');
    assert.equal(seen.length, 1, `exactly one answer reaches the emitter (${seen.length})`);
    assert.equal(seen[0].result.runtime, null);
    assert.equal(seen[0].result.credentialsUnavailable, true);
    assert.equal(seen[0].result.protectedRisk, true, 'the hold keeps its permit requirement');
    assert.match(out, /"permissionDecision":"deny"/);
  });
});
