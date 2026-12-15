'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');

const { TOOLS } = require('../dist/tool-catalog.js');
const {
  OWNER_APPROVAL_WAIT_DEFAULT_MS,
  OWNER_APPROVAL_WAIT_MAX_MS,
  OWNER_APPROVAL_WAIT_POLL_DEFAULT_MS,
  OWNER_APPROVAL_WAIT_POLL_MIN_MS,
  OWNER_APPROVAL_WAIT_POLL_MAX_MS,
  resolveApprovalWaitMs,
  clampApprovalWaitPollMs,
  waitForOwnerApproval,
  applyOwnerApprovalWaitToRuntime,
} = require('../dist/index.js');
const { runSessionHookCommand, ANTIGRAVITY_STOP_BUDGET_MS } = require('../dist/hook-session.js');
const { ANTIGRAVITY_USAGE_LIMITS } = require('../dist/antigravity-native-usage.js');

const ROOT = join(__dirname, '..');
const CLI = join(ROOT, 'dist', 'cli.js');

function sampleHeldRuntime(receipt = 'gate-wait-1') {
  return {
    ok: true,
    action: 'Deploy worker to production',
    decision_id: 'dec-wait-1',
    agent_id: 'agent-wait',
    session_id: 'sess-wait',
    fresh_runtime_response: true,
    authorization_state: 'enforced_hold',
    runtime_authorization: {
      id: receipt,
      kind: 'durable_gate_receipt',
      durable: true,
      decision_state: 'created',
      decision_creation_required: false,
      decision_creation_endpoint: null,
      decision_id: 'dec-wait-1',
    },
    gate_receipt_id: receipt,
    gate_receipt: {
      id: receipt,
      decision: 'review_required',
      required: true,
      owner_approval_required: true,
      expires_at: '2030-01-01T00:30:00.000Z',
    },
    proof_pack: {
      required: true,
      enforced: true,
      fields: ['summary', 'checks', 'outcome'],
      missing: ['summary', 'checks', 'outcome'],
      complete: false,
      commit_endpoint: '/v1/agent/commit',
      rule: 'proof_required_before_complete',
    },
    completion_contract: {
      decision_id: 'dec-wait-1',
      decision_creation_required: false,
      decision_state: 'created',
      owner_approval_required: true,
      arbitration_receipt_required: false,
      gate_receipt_required: true,
      must_commit_outcome: true,
      commit_endpoint: '/v1/agent/commit',
      gate_receipt_id: receipt,
      required_commit_fields: ['decision_id', 'success', 'outcome', 'gate_receipt_id'],
      owner_approval: {
        mode: 'ordinary_non_arbitrated',
        dashboard_receipt_required: false,
        trusted_completion_receipt_required: true,
        approval_status_endpoint: `/v1/agent/gate-receipts/${receipt}/owner-approval`,
        approval_status_poll_after_ms: 3000,
        approval_link_endpoint: `/v1/agent/gate-receipts/${receipt}/approval-link`,
        host_approval_endpoint: `/v1/agent/gate-receipts/${receipt}/host-approval`,
        host_approval_accepted: true,
        host_approval_trust: 'client_attested',
        approval_categories: ['production_deploy'],
        verified_approval_required: false,
        verified_approval_categories: [],
      },
    },
    risk_gate: {
      allow: false,
      decision: 'review_required',
      enforcement_decision: 'review_required',
      enforced: true,
      gate_required: true,
      gate_receipt_id: receipt,
      risk_level: 'high',
      reasons: [{ code: 'owner_approval', severity: 'high', message: 'Production deploy requires owner approval.' }],
    },
    status: {},
    decision_brief: {},
    relevant_lessons: [],
    deployment_playbooks: [],
    template_suggestion: {},
    before_you_act: null,
    exact_next_action: 'Obtain explicit owner approval before this action runs.',
    auto_outcome_closure: null,
  };
}

function sampleRequestView(receipt = 'gate-wait-1') {
  return {
    gate_receipt_id: receipt,
    state: 'sent',
    channel: 'email',
    expires_at: '2030-01-01T00:10:00.000Z',
    message: `Marrow sent a one-tap approval to your email. Nothing runs until you tap it. Marrow records the owner's tap on gate receipt ${receipt}.`,
  };
}

function sampleStatus(overrides = {}) {
  return {
    gate_receipt_id: 'gate-wait-1',
    decision_id: 'dec-wait-1',
    state: 'pending',
    gate_decision: 'review_required',
    owner_approval_receipt_id: null,
    decided_at: null,
    approval_source: null,
    approval_trust: null,
    approval_answered_by: null,
    expires_at: '2030-01-01T00:30:00.000Z',
    terminal: false,
    retryable: true,
    poll_after_ms: 3000,
    exact_next_action: 'Wait for owner approval.',
    ...overrides,
  };
}

test('tool catalog exposes wait_for_approval_ms on marrow_agent_runtime', () => {
  const runtime = TOOLS.find((t) => t.name === 'marrow_agent_runtime');
  assert.ok(runtime);
  const prop = runtime.inputSchema.properties.wait_for_approval_ms;
  assert.ok(prop, 'wait_for_approval_ms must be present in marrow_agent_runtime inputSchema');
  assert.equal(prop.type, 'number');
  assert.match(prop.description, /0/);
  assert.match(prop.description, /request_owner_link/);
  const targetProp = runtime.inputSchema.properties.target;
  assert.ok(targetProp, 'target must be present in marrow_agent_runtime inputSchema');
  assert.equal(targetProp.type, 'string');
  assert.match(runtime.inputSchema.properties.proof.description, /rollback_target/);
});

test('approval wait and poll interval clamping enforce exact bounds', () => {
  assert.equal(OWNER_APPROVAL_WAIT_DEFAULT_MS, 15_000);
  assert.equal(OWNER_APPROVAL_WAIT_MAX_MS, 120_000);
  assert.equal(OWNER_APPROVAL_WAIT_POLL_DEFAULT_MS, 3_000);
  assert.equal(OWNER_APPROVAL_WAIT_POLL_MIN_MS, 2_000);
  assert.equal(OWNER_APPROVAL_WAIT_POLL_MAX_MS, 10_000);

  assert.equal(resolveApprovalWaitMs(undefined, 15_000), 15_000);
  assert.equal(resolveApprovalWaitMs(0, 15_000), 0);
  assert.equal(resolveApprovalWaitMs(-500, 15_000), 0);
  assert.equal(resolveApprovalWaitMs(45_000, 15_000), 45_000);
  assert.equal(resolveApprovalWaitMs(120_000, 15_000), 120_000);
  assert.equal(resolveApprovalWaitMs(999_999, 15_000), 120_000);
  assert.equal(resolveApprovalWaitMs(NaN, 15_000), 15_000);
  assert.equal(resolveApprovalWaitMs('1000', 0), 0);

  assert.equal(clampApprovalWaitPollMs(undefined), 3_000);
  assert.equal(clampApprovalWaitPollMs(null), 3_000);
  assert.equal(clampApprovalWaitPollMs(500), 2_000);
  assert.equal(clampApprovalWaitPollMs(1_999), 2_000);
  assert.equal(clampApprovalWaitPollMs(4_200), 4_200);
  assert.equal(clampApprovalWaitPollMs(30_000), 10_000);
});

test('waitForOwnerApproval auto-detects approval with fake clock in <50ms and updates runtime payload cleanly', async () => {
  const wallStart = Date.now();
  let clock = 1_000;
  const sleeps = [];
  const responses = [
    { kind: 'found', status: sampleStatus({ state: 'pending', poll_after_ms: 1_000 }) }, // clamped up to 2000ms
    {
      kind: 'found',
      status: sampleStatus({
        state: 'approved',
        owner_approval_receipt_id: 'oar-tap-123',
        decided_at: '2026-12-13T09:15:00.000Z',
        approval_source: 'one_tap',
        approval_trust: 'verified',
        approval_answered_by: 'account_owner',
        terminal: true,
        retryable: false,
        poll_after_ms: null,
        exact_next_action: 'Owner approved gate-wait-1. Proceed and commit with gate_receipt_id gate-wait-1.',
      }),
    },
  ];
  let idx = 0;

  const waitResult = await waitForOwnerApproval({
    apiKey: 'fixture-wait-key',
    baseUrl: 'https://api.example.test',
    gateReceiptId: 'gate-wait-1',
    waitMs: 45_000,
    initialPollAfterMs: 3_000,
    delayBeforeFirstPoll: true,
    now: () => clock,
    sleep: async (ms) => { sleeps.push(ms); clock += ms; },
    checkStatus: async () => responses[Math.min(idx++, responses.length - 1)],
  });

  assert.ok(Date.now() - wallStart < 50, 'unit test must run with zero real sleep');
  assert.deepEqual(sleeps, [3_000, 2_000], 'first sleep uses initial 3000ms, second clamps server 1000ms to 2000ms');
  assert.equal(waitResult.kind, 'found');
  assert.deepEqual(waitResult.wait, {
    waited_ms: 5_000,
    polls: 2,
    auto_detected: true,
    timed_out: false,
    state: 'approved',
  });

  const merged = applyOwnerApprovalWaitToRuntime(sampleHeldRuntime(), sampleRequestView(), waitResult);
  assert.equal(merged.authorization_state, 'approved_by_owner');
  assert.equal(merged.risk_gate.allow, true);
  assert.equal(merged.risk_gate.decision, 'allow');
  assert.equal(merged.risk_gate.enforcement_decision, 'allow');
  assert.equal(merged.completion_contract.owner_approval_required, false);
  assert.equal(merged.gate_receipt.decision, 'allow');
  assert.equal(merged.gate_receipt.owner_approval_required, false);
  assert.equal(merged.owner_approval_request.state, 'approved');
  assert.equal(merged.owner_approval_status.state, 'approved');
  assert.equal(merged.owner_approval_status.terminal, true);
  assert.equal(merged.owner_approval_status.owner_approval_receipt_id, 'oar-tap-123');
  assert.equal(merged.owner_approval_status.decided_at, '2026-12-13T09:15:00.000Z');
  assert.equal(merged.owner_approval_status.approval_source, 'one_tap');
  assert.equal(merged.owner_approval_status.approval_trust, 'verified');
  assert.deepEqual(merged.approval_wait, {
    waited_ms: 5_000,
    polls: 2,
    auto_detected: true,
    timed_out: false,
    state: 'approved',
  });
  assert.equal(merged.exact_next_action, 'Owner approved gate-wait-1. Proceed and commit with gate_receipt_id gate-wait-1.');
});

test('waitForOwnerApproval stops immediately on declined, expired, and superseded without inventing approval', async () => {
  for (const terminalState of ['declined', 'expired', 'superseded']) {
    let clock = 0;
    let calls = 0;
    const refusalText = `Action cannot proceed because gate-wait-1 was ${terminalState}.`;
    const waitResult = await waitForOwnerApproval({
      apiKey: 'fixture-wait-key',
      baseUrl: 'https://api.example.test',
      gateReceiptId: 'gate-wait-1',
      waitMs: 45_000,
      initialPollAfterMs: 3_000,
      delayBeforeFirstPoll: true,
      now: () => clock,
      sleep: async (ms) => { clock += ms; },
      checkStatus: async () => {
        calls += 1;
        return {
          kind: 'found',
          status: sampleStatus({
            state: terminalState,
            decided_at: '2026-12-13T09:16:00.000Z',
            approval_source: terminalState === 'declined' ? 'one_tap' : null,
            approval_trust: terminalState === 'declined' ? 'verified' : null,
            terminal: true,
            retryable: false,
            exact_next_action: refusalText,
          }),
        };
      },
    });

    assert.equal(calls, 1, `${terminalState} stops after first poll`);
    assert.deepEqual(waitResult.wait, {
      waited_ms: 3_000,
      polls: 1,
      auto_detected: true,
      timed_out: false,
      state: terminalState,
    });

    const merged = applyOwnerApprovalWaitToRuntime(sampleHeldRuntime(), sampleRequestView(), waitResult);
    assert.equal(merged.authorization_state, 'enforced_hold', `${terminalState} must never set approved_by_owner`);
    assert.equal(merged.owner_approval_request.state, terminalState);
    assert.equal(merged.owner_approval_status.state, terminalState);
    assert.equal(merged.owner_approval_status.terminal, true);
    assert.deepEqual(merged.approval_wait, {
      waited_ms: 3_000,
      polls: 1,
      auto_detected: true,
      timed_out: false,
      state: terminalState,
    });
    assert.equal(merged.exact_next_action, refusalText);
  }
});

test('waitForOwnerApproval returns clean timeout on persistent pending or transient poll errors and never throws', async () => {
  let clock = 0;
  let calls = 0;
  const waitResult = await waitForOwnerApproval({
    apiKey: 'fixture-wait-key',
    baseUrl: 'https://api.example.test',
    gateReceiptId: 'gate-wait-1',
    waitMs: 7_000,
    initialPollAfterMs: 3_000,
    delayBeforeFirstPoll: true,
    now: () => clock,
    sleep: async (ms) => { clock += ms; },
    checkStatus: async () => {
      calls += 1;
      if (calls === 2) throw new Error('transient network timeout');
      return { kind: 'found', status: sampleStatus({ state: 'pending', poll_after_ms: 3_000 }) };
    },
  });

  assert.equal(calls, 3);
  assert.deepEqual(waitResult.wait, {
    waited_ms: 7_000,
    polls: 3,
    auto_detected: false,
    timed_out: true,
    state: 'pending',
  });

  const original = sampleHeldRuntime();
  const merged = applyOwnerApprovalWaitToRuntime(original, sampleRequestView(), waitResult);
  assert.equal(merged.authorization_state, 'enforced_hold');
  assert.equal(merged.owner_approval_request.state, 'sent');
  assert.equal(merged.owner_approval_status, undefined);
  assert.deepEqual(merged.approval_wait, {
    waited_ms: 7_000,
    polls: 3,
    auto_detected: false,
    timed_out: true,
    state: 'pending',
  });
  assert.equal(merged.exact_next_action, original.exact_next_action);
});

function runMcpCallsWithScript(calls, handlerSource) {
  const home = fs.mkdtempSync(join(tmpdir(), 'marrow-approval-wait-'));
  try {
    const mockPath = join(home, 'mock-fetch.cjs');
    const logPath = join(home, 'requests.json');
    fs.writeFileSync(mockPath, `
'use strict';
const fs = require('node:fs');
const seen = [];
const handler = (${handlerSource});
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input));
  const method = String(init.method || 'GET').toUpperCase();
  const body = init.body ? JSON.parse(String(init.body)) : null;
  seen.push({ method, pathname: url.pathname, body });
  fs.writeFileSync(${JSON.stringify(logPath)}, JSON.stringify(seen));
  const reply = await handler({ method, pathname: url.pathname, body, seen });
  if (!reply) return Response.json({ error: 'not found' }, { status: 404 });
  return Response.json(reply.body, { status: reply.status || 200 });
};
`);
    const rows = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      ...calls.map((c, idx) => ({ jsonrpc: '2.0', id: 2 + idx, method: 'tools/call', params: c })),
    ];
    const child = spawnSync(process.execPath, [CLI], {
      env: {
        ...process.env,
        HOME: home,
        MARROW_API_KEY: `fixture-wait-${randomBytes(8).toString('hex')}`,
        MARROW_BASE_URL: 'https://api.example.test',
        MARROW_FLEET_AGENT_ID: 'agent-wait',
        MARROW_SESSION_ID: 'sess-wait',
        MARROW_AUTO_ENROLL: 'false',
        MARROW_HOOK_BACKGROUND_NUDGE: 'false',
        MARROW_PASSIVE_TOKEN_USAGE: 'false',
        NODE_OPTIONS: `--require=${mockPath}`,
      },
      input: rows.map((r) => JSON.stringify(r)).join('\n') + '\n',
      encoding: 'utf8',
      timeout: 5_000,
    });
    if (child.error) throw child.error;
    assert.equal(child.status, 0, child.stderr);
    const byId = new Map(
      child.stdout.trim().split('\n').filter(Boolean)
        .map((line) => JSON.parse(line))
        .filter((msg) => msg.id != null)
        .map((msg) => [msg.id, msg]),
    );
    let requests = [];
    try { requests = JSON.parse(fs.readFileSync(logPath, 'utf8')); } catch { /* none */ }
    return { byId, requests, stdout: child.stdout, stderr: child.stderr };
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

test('CLI marrow_agent_runtime: wait_for_approval_ms: 0 skips polling, already_sent auto-detects approval, timeout returns held, not_sent surfaces reason, check_approval_receipt_id waits', () => {
  const secretToken = `tok_${randomBytes(16).toString('hex')}`;
  const secretUrl = `https://approve.example.test/one-tap/${secretToken}`;
  const handler = `({ method, pathname }) => {
    const held = (receipt) => ({
      ok: true, action: 'Deploy worker', decision_id: 'dec-' + receipt, agent_id: 'agent-wait', session_id: 'sess-wait',
      runtime_authorization: { id: receipt, kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'dec-' + receipt },
      gate_receipt_id: receipt,
      gate_receipt: { id: receipt, decision: 'review_required', required: true, owner_approval_required: true, expires_at: '2030-01-01T00:30:00.000Z' },
      proof_pack: { required: true, enforced: true, fields: ['summary'], missing: ['summary'], complete: false, commit_endpoint: '/v1/agent/commit', rule: 'proof_required_before_complete' },
      completion_contract: {
        decision_id: 'dec-' + receipt, decision_creation_required: false, decision_state: 'created', owner_approval_required: true,
        arbitration_receipt_required: false, gate_receipt_required: true, must_commit_outcome: true, commit_endpoint: '/v1/agent/commit',
        gate_receipt_id: receipt, required_commit_fields: ['decision_id', 'success', 'outcome', 'gate_receipt_id'],
        owner_approval: {
          mode: 'ordinary_non_arbitrated', dashboard_receipt_required: false, trusted_completion_receipt_required: true,
          approval_status_endpoint: '/v1/agent/gate-receipts/' + receipt + '/owner-approval', approval_status_poll_after_ms: 3000,
          approval_link_endpoint: '/v1/agent/gate-receipts/' + receipt + '/approval-link',
          host_approval_endpoint: '/v1/agent/gate-receipts/' + receipt + '/host-approval', host_approval_accepted: true,
          host_approval_trust: 'client_attested', approval_categories: ['production_deploy'], verified_approval_required: false, verified_approval_categories: [],
        },
      },
      risk_gate: { allow: false, decision: 'review_required', enforcement_decision: 'review_required', enforced: true, gate_required: true, gate_receipt_id: receipt, risk_level: 'high', reasons: [] },
      status: {}, decision_brief: {}, relevant_lessons: [], deployment_playbooks: [], template_suggestion: {}, before_you_act: null,
      exact_next_action: 'Obtain explicit owner approval before this action runs.', auto_outcome_closure: null,
    });
    if (pathname === '/v1/agent/runtime') {
      const idx = (globalThis.__rt = (globalThis.__rt || 0) + 1);
      const receipts = ['gate-zero', 'gate-auto-ok', 'gate-timeout', 'gate-not-sent'];
      return { body: { data: held(receipts[idx - 1]) } };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-zero/approval-link') {
      return { body: { data: { sent: true, state: 'sent', approval_link: { gate_receipt_id: 'gate-zero', channel: 'email', expires_at: '2030-01-01T00:10:00.000Z' } } } };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-auto-ok/approval-link') {
      return { body: { data: { sent: false, state: 'already_sent', token: ${JSON.stringify(secretToken)}, url: ${JSON.stringify(secretUrl)}, approval_link: { gate_receipt_id: 'gate-auto-ok', channel: 'email', expires_at: '2030-01-01T00:10:00.000Z', token: ${JSON.stringify(secretToken)} } } } };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-timeout/approval-link') {
      return { body: { data: { sent: true, state: 'sent', approval_link: { gate_receipt_id: 'gate-timeout', channel: 'email', expires_at: '2030-01-01T00:10:00.000Z' } } } };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-not-sent/approval-link') {
      return { body: { data: { sent: false, state: 'not_sent', reason: 'action_text_hidden', approval_link: null } } };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-auto-ok/owner-approval') {
      return {
        body: {
          data: {
            gate_receipt_id: 'gate-auto-ok', decision_id: 'dec-gate-auto-ok', state: 'approved', gate_decision: 'review_required',
            owner_approval_receipt_id: 'oar-email-1', decided_at: '2026-12-13T09:20:00.000Z', approval_source: 'one_tap',
            approval_trust: 'verified', approval_answered_by: 'account_owner', expires_at: null, terminal: true, retryable: false,
            poll_after_ms: null, exact_next_action: 'Approved by owner. Proceed and commit via POST /v1/agent/commit.',
          },
        },
      };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-timeout/owner-approval') {
      return {
        body: {
          data: {
            gate_receipt_id: 'gate-timeout', decision_id: 'dec-gate-timeout', state: 'pending', gate_decision: 'review_required',
            owner_approval_receipt_id: null, decided_at: null, approval_source: null, approval_trust: null, approval_answered_by: null,
            expires_at: '2030-01-01T00:30:00.000Z', terminal: false, retryable: true, poll_after_ms: 2000, exact_next_action: 'Still pending.',
          },
        },
      };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-check-wait/owner-approval') {
      return {
        body: {
          data: {
            gate_receipt_id: 'gate-check-wait', decision_id: 'dec-check', state: 'approved', gate_decision: 'review_required',
            owner_approval_receipt_id: 'oar-check-1', decided_at: '2026-12-13T09:21:00.000Z', approval_source: 'one_tap',
            approval_trust: 'verified', approval_answered_by: 'account_owner', expires_at: null, terminal: true, retryable: false,
            poll_after_ms: null, exact_next_action: 'Proceed and commit with gate_receipt_id gate-check-wait.',
          },
        },
      };
    }
    return null;
  }`;

  const { byId, requests, stdout, stderr } = runMcpCallsWithScript([
    { name: 'marrow_agent_runtime', arguments: { action: 'Deploy 1', target: 'worker:marrow-api', request_owner_link: true, wait_for_approval_ms: 0 } },
    { name: 'marrow_agent_runtime', arguments: { action: 'Deploy 2', request_owner_link: true, wait_for_approval_ms: 5_000 } },
    { name: 'marrow_agent_runtime', arguments: { action: 'Deploy 3', request_owner_link: true, wait_for_approval_ms: 120 } },
    { name: 'marrow_agent_runtime', arguments: { action: 'Deploy 4', request_owner_link: true } },
    { name: 'marrow_agent_runtime', arguments: { check_approval_receipt_id: 'gate-check-wait', wait_for_approval_ms: 5_000 } },
  ], handler);

  // Security invariant: no approval token or URL ever appears in stdout or stderr.
  assert.equal(`${stdout}\n${stderr}`.includes(secretToken), false);
  assert.equal(`${stdout}\n${stderr}`.includes(secretUrl), false);

  // 1. wait_for_approval_ms: 0 -> immediate return, no status poll, no approval_wait.
  const zeroRes = JSON.parse(byId.get(2).result.content[0].text);
  assert.equal(zeroRes.owner_approval_request.state, 'sent');
  assert.equal(zeroRes.owner_approval_request.check_call, 'marrow_agent_runtime({ check_approval_receipt_id: "gate-zero" })');
  assert.equal(zeroRes.approval_wait, undefined);
  const firstRuntimeReq = requests.find((r) => r.pathname === '/v1/agent/runtime');
  assert.equal(firstRuntimeReq?.body?.target, 'worker:marrow-api');
  assert.equal(requests.some((r) => r.pathname === '/v1/agent/gate-receipts/gate-zero/owner-approval'), false);

  // 2. already_sent + approved -> auto-detected immediately.
  const okRes = JSON.parse(byId.get(3).result.content[0].text);
  assert.equal(okRes.authorization_state, 'approved_by_owner');
  assert.equal(okRes.owner_approval_request.state, 'approved');
  assert.equal(okRes.owner_approval_status.state, 'approved');
  assert.equal(okRes.owner_approval_status.terminal, true);
  assert.equal(okRes.owner_approval_status.owner_approval_receipt_id, 'oar-email-1');
  assert.equal(okRes.owner_approval_status.decided_at, '2026-12-13T09:20:00.000Z');
  assert.equal(okRes.owner_approval_status.approval_source, 'one_tap');
  assert.equal(okRes.owner_approval_status.approval_trust, 'verified');
  assert.equal(okRes.approval_wait.auto_detected, true);
  assert.equal(okRes.approval_wait.timed_out, false);
  assert.equal(okRes.approval_wait.state, 'approved');
  assert.equal(okRes.approval_wait.polls, 1);
  assert.match(okRes.exact_next_action, /marrow_commit/);

  // 3. Timeout while pending -> original held response + timed_out: true.
  const timeoutRes = JSON.parse(byId.get(4).result.content[0].text);
  assert.equal(timeoutRes.authorization_state, 'enforced_hold');
  assert.equal(timeoutRes.owner_approval_request.state, 'sent');
  assert.equal(timeoutRes.owner_approval_status, undefined);
  assert.equal(timeoutRes.approval_wait.auto_detected, false);
  assert.equal(timeoutRes.approval_wait.timed_out, true);
  assert.equal(timeoutRes.approval_wait.state, 'pending');
  assert.ok(timeoutRes.approval_wait.polls >= 1);

  // 4. not_sent surfaces backend reason and does not poll.
  const notSentRes = JSON.parse(byId.get(5).result.content[0].text);
  assert.equal(notSentRes.owner_approval_request.state, 'not_sent');
  assert.equal(notSentRes.owner_approval_request.reason, 'action_text_hidden');
  assert.equal(notSentRes.approval_wait, undefined);
  assert.equal(requests.some((r) => r.pathname === '/v1/agent/gate-receipts/gate-not-sent/owner-approval'), false);

  // 5. check_approval_receipt_id with wait_for_approval_ms > 0 returns status + approval_wait.
  const checkRes = JSON.parse(byId.get(6).result.content[0].text);
  assert.equal(checkRes.ok, true);
  assert.equal(checkRes.found, true);
  assert.equal(checkRes.state, 'approved');
  assert.equal(checkRes.owner_approval_receipt_id, 'oar-check-1');
  assert.equal(checkRes.approval_wait.auto_detected, true);
  assert.equal(checkRes.approval_wait.timed_out, false);
  assert.equal(checkRes.approval_wait.state, 'approved');
  assert.equal(checkRes.approval_wait.polls, 1);
});

test('CLI marrow_agent_runtime: declined during wait preserves refusal, block never sends link or polls, check_approval_receipt_id rejects traversal and times out cleanly', () => {
  const handler = `({ pathname }) => {
    if (pathname === '/v1/agent/runtime') {
      const idx = (globalThis.__rt2 = (globalThis.__rt2 || 0) + 1);
      if (idx === 1) {
        const receipt = 'gate-declined-wait';
        return {
          body: {
            data: {
              ok: true, action: 'Drop table', decision_id: 'dec-dec', agent_id: 'agent-wait', session_id: 'sess-wait',
              runtime_authorization: { id: receipt, kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'dec-dec' },
              gate_receipt_id: receipt,
              gate_receipt: { id: receipt, decision: 'review_required', required: true, owner_approval_required: true, expires_at: '2030-01-01T00:30:00.000Z' },
              proof_pack: { required: true, enforced: true, fields: ['summary'], missing: ['summary'], complete: false, commit_endpoint: '/v1/agent/commit', rule: 'proof_required_before_complete' },
              completion_contract: {
                decision_id: 'dec-dec', decision_creation_required: false, decision_state: 'created', owner_approval_required: true,
                arbitration_receipt_required: false, gate_receipt_required: true, must_commit_outcome: true, commit_endpoint: '/v1/agent/commit',
                gate_receipt_id: receipt, required_commit_fields: ['decision_id', 'success', 'outcome', 'gate_receipt_id'],
                owner_approval: {
                  mode: 'ordinary_non_arbitrated', dashboard_receipt_required: false, trusted_completion_receipt_required: true,
                  approval_status_endpoint: '/v1/agent/gate-receipts/' + receipt + '/owner-approval', approval_status_poll_after_ms: 2000,
                  approval_link_endpoint: '/v1/agent/gate-receipts/' + receipt + '/approval-link',
                  host_approval_endpoint: '/v1/agent/gate-receipts/' + receipt + '/host-approval', host_approval_accepted: true,
                  host_approval_trust: 'client_attested', approval_categories: ['production_deploy'], verified_approval_required: false, verified_approval_categories: [],
                },
              },
              risk_gate: { allow: false, decision: 'review_required', enforcement_decision: 'review_required', enforced: true, gate_required: true, gate_receipt_id: receipt, risk_level: 'high', reasons: [] },
              status: {}, decision_brief: {}, relevant_lessons: [], deployment_playbooks: [], template_suggestion: {}, before_you_act: null,
              exact_next_action: 'Obtain explicit owner approval before this action runs.', auto_outcome_closure: null,
            },
          },
        };
      }
      const receipt = 'gate-blocked-1';
      return {
        body: {
          data: {
            ok: true, action: 'Exfiltrate secrets', decision_id: 'dec-blk', agent_id: 'agent-wait', session_id: 'sess-wait',
            runtime_authorization: { id: receipt, kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'dec-blk' },
            gate_receipt_id: receipt,
            gate_receipt: { id: receipt, decision: 'block', required: true, owner_approval_required: false, expires_at: '2030-01-01T00:30:00.000Z' },
            proof_pack: { required: false, enforced: false, fields: [], missing: [], complete: true, commit_endpoint: '/v1/agent/commit', rule: 'outcome_commit_required' },
            risk_gate: { allow: false, decision: 'block', enforcement_decision: 'block', enforced: true, gate_required: true, gate_receipt_id: receipt, risk_level: 'high', reasons: [{ code: 'blocked', severity: 'critical', message: 'Blocked.' }] },
            status: {}, decision_brief: {}, relevant_lessons: [], deployment_playbooks: [], template_suggestion: {}, before_you_act: null,
            exact_next_action: 'Do not run this blocked action.', auto_outcome_closure: null,
          },
        },
      };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-declined-wait/approval-link') {
      return { body: { data: { sent: false, state: 'already_sent', approval_link: { gate_receipt_id: 'gate-declined-wait', channel: 'email', expires_at: '2030-01-01T00:10:00.000Z' } } } };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-declined-wait/owner-approval') {
      return {
        body: {
          data: {
            gate_receipt_id: 'gate-declined-wait', decision_id: 'dec-dec', state: 'declined', gate_decision: 'review_required',
            owner_approval_receipt_id: null, decided_at: '2026-12-13T09:22:00.000Z', approval_source: 'one_tap',
            approval_trust: 'verified', approval_answered_by: 'account_owner', expires_at: null, terminal: true, retryable: false,
            poll_after_ms: null, exact_next_action: 'Owner declined this action. Stop and do not proceed.',
          },
        },
      };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-still-pending/owner-approval') {
      return {
        body: {
          data: {
            gate_receipt_id: 'gate-still-pending', decision_id: 'dec-p', state: 'pending', gate_decision: 'review_required',
            owner_approval_receipt_id: null, decided_at: null, approval_source: null, approval_trust: null, approval_answered_by: null,
            expires_at: '2030-01-01T00:30:00.000Z', terminal: false, retryable: true, poll_after_ms: 2000, exact_next_action: 'Waiting for owner tap.',
          },
        },
      };
    }
    return null;
  }`;

  const { byId, requests } = runMcpCallsWithScript([
    { name: 'marrow_agent_runtime', arguments: { action: 'Drop table', request_owner_link: true, wait_for_approval_ms: 5_000 } },
    { name: 'marrow_agent_runtime', arguments: { action: 'Exfiltrate secrets', request_owner_link: true, wait_for_approval_ms: 5_000 } },
    { name: 'marrow_agent_runtime', arguments: { check_approval_receipt_id: 'gate-still-pending', wait_for_approval_ms: 100 } },
    { name: 'marrow_agent_runtime', arguments: { check_approval_receipt_id: '../evil/path', wait_for_approval_ms: 5_000 } },
  ], handler);

  const declined = JSON.parse(byId.get(2).result.content[0].text);
  assert.equal(declined.authorization_state, 'enforced_hold');
  assert.equal(declined.owner_approval_request.state, 'declined');
  assert.equal(declined.owner_approval_status.state, 'declined');
  assert.equal(declined.owner_approval_status.terminal, true);
  assert.equal(declined.approval_wait.auto_detected, true);
  assert.equal(declined.approval_wait.timed_out, false);
  assert.equal(declined.approval_wait.state, 'declined');
  assert.equal(declined.exact_next_action, 'Owner declined this action. Stop and do not proceed.');

  const blocked = JSON.parse(byId.get(3).result.content[0].text);
  assert.equal(blocked.risk_gate.decision, 'block');
  assert.equal(blocked.authorization_state, 'enforced_hold');
  assert.equal(blocked.owner_approval_request, undefined);
  assert.equal(blocked.approval_wait, undefined);
  assert.equal(requests.some((r) => r.pathname.includes('gate-blocked-1')), false);

  const checkPending = JSON.parse(byId.get(4).result.content[0].text);
  assert.equal(checkPending.ok, true);
  assert.equal(checkPending.found, true);
  assert.equal(checkPending.state, 'pending');
  assert.equal(checkPending.approval_wait.auto_detected, false);
  assert.equal(checkPending.approval_wait.timed_out, true);
  assert.equal(checkPending.approval_wait.state, 'pending');

  const traversalReply = byId.get(5);
  assert.ok(traversalReply.error || traversalReply.result?.isError);
  assert.equal(requests.some((r) => r.pathname.includes('evil')), false);
});

function makeAntigravityStopFixture(conversationId) {
  const base = fs.mkdtempSync(join(tmpdir(), 'marrow-agy-stop-'));
  const home = join(base, 'home');
  const logsDir = join(home, '.gemini', 'antigravity-cli', 'brain', conversationId, '.system_generated', 'logs');
  fs.mkdirSync(logsDir, { recursive: true, mode: 0o755 });
  for (const dir of [
    home,
    join(home, '.gemini'),
    join(home, '.gemini', 'antigravity-cli'),
    join(home, '.gemini', 'antigravity-cli', 'brain'),
    join(home, '.gemini', 'antigravity-cli', 'brain', conversationId),
    join(home, '.gemini', 'antigravity-cli', 'brain', conversationId, '.system_generated'),
    logsDir,
  ]) {
    fs.chmodSync(dir, 0o755);
  }
  const transcriptPath = join(logsDir, 'transcript.jsonl');
  fs.writeFileSync(
    transcriptPath,
    JSON.stringify({
      step_index: 1,
      type: 'PLANNER_RESPONSE',
      status: 'DONE',
      source: 'MODEL',
      created_at: '2026-12-13T09:00:00.000Z',
      model: 'gemini-3.1-pro',
      input_tokens: 1200,
      cache_read_tokens: 3800,
      output_tokens: 300,
    }) + '\n',
    { mode: 0o644 },
  );
  fs.chmodSync(transcriptPath, 0o644);
  return { base, home, transcriptPath, close: () => fs.rmSync(base, { recursive: true, force: true }) };
}

test('Antigravity Stop hook runs captureAntigravityNativeUsage concurrently even when session-end and lifecycle-events are slow', async () => {
  assert.equal(ANTIGRAVITY_STOP_BUDGET_MS, 4_500);
  assert.ok(ANTIGRAVITY_USAGE_LIMITS.submitTimeoutMs >= 2_500);

  const convId = '33333333-3333-4333-8333-333333333333';
  const fixture = makeAntigravityStopFixture(convId);
  const saved = {
    argv2: process.argv[2],
    home: process.env.HOME,
    apiKey: process.env.MARROW_API_KEY,
    baseUrl: process.env.MARROW_BASE_URL,
    passive: process.env.MARROW_PASSIVE_TOKEN_USAGE,
    autoHook: process.env.MARROW_AUTO_HOOK,
    fetch: globalThis.fetch,
    stdoutWrite: process.stdout.write,
  };

  let stdout = '';
  const timestamps = { modelUsageAt: null, sessionEndAbortedAt: null, lifecycleDoneAt: null };
  const modelUsagePayloads = [];

  try {
    process.argv[2] = 'antigravity-session-hook';
    process.env.HOME = fixture.home;
    process.env.MARROW_API_KEY = 'fixture-agy-concurrent-key';
    process.env.MARROW_BASE_URL = 'https://api.example.test';
    delete process.env.MARROW_PASSIVE_TOKEN_USAGE;
    delete process.env.MARROW_AUTO_HOOK;
    process.stdout.write = (chunk, ...rest) => {
      if (typeof chunk === 'string') { stdout += chunk; return true; }
      return saved.stdoutWrite.call(process.stdout, chunk, ...rest);
    };

    globalThis.fetch = async (url, init = {}) => {
      const path = new URL(String(url)).pathname;
      if (path === '/v1/agent/session/end') {
        // Deliberately hang until boundedSessionEnd's 2500ms AbortSignal aborts it.
        return await new Promise((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => {
            timestamps.sessionEndAbortedAt = Date.now();
            reject(Object.assign(new Error('aborted'), { name: 'AbortError' }));
          }, { once: true });
        });
      }
      if (path === '/v1/agent/integrations/events') {
        await new Promise((r) => setTimeout(r, 350));
        timestamps.lifecycleDoneAt = Date.now();
        return Response.json({ data: { accepted: true } }, { status: 200 });
      }
      if (path === '/v1/agent/model-usage') {
        timestamps.modelUsageAt = Date.now();
        modelUsagePayloads.push(JSON.parse(String(init.body || '{}')));
        return Response.json({ data: { recorded: true, usage_id: 'mu-agy-1' } }, { status: 200 });
      }
      return Response.json({ data: { ok: true } }, { status: 200 });
    };

    const startedAt = Date.now();
    await runSessionHookCommand({
      conversationId: convId,
      hookEventName: 'Stop',
      transcriptPath: fixture.transcriptPath,
    });
    const elapsed = Date.now() - startedAt;

    assert.equal(stdout, '{"decision":"stop"}');
    assert.equal(modelUsagePayloads.length, 1, 'Antigravity native usage must upload even when session-end hangs');
    assert.equal(modelUsagePayloads[0].model, 'gemini-3.1-pro');
    assert.equal(modelUsagePayloads[0].input_tokens, 1200);
    assert.equal(modelUsagePayloads[0].cached_tokens, 3800);
    assert.equal(modelUsagePayloads[0].output_tokens, 300);
    assert.equal(modelUsagePayloads[0].total_tokens, 5300);
    assert.ok(timestamps.modelUsageAt !== null && timestamps.sessionEndAbortedAt !== null);
    assert.ok(
      timestamps.modelUsageAt < timestamps.sessionEndAbortedAt,
      `model-usage (${timestamps.modelUsageAt}) must run concurrently before session-end aborts (${timestamps.sessionEndAbortedAt})`,
    );
    assert.ok(elapsed < 3_500, `concurrent Stop hook should finish well inside budget, took ${elapsed}ms`);

    const cpDir = join(fixture.home, '.marrow', 'antigravity-native-usage');
    const cpFiles = fs.readdirSync(cpDir).filter((f) => f.endsWith('.json'));
    assert.equal(cpFiles.length, 1, 'checkpoint file must be recorded under ~/.marrow/antigravity-native-usage/');
    const checkpoint = JSON.parse(fs.readFileSync(join(cpDir, cpFiles[0]), 'utf8'));
    assert.equal(checkpoint.conversation_id, convId);
    assert.equal(checkpoint.last_step_index, 1);
  } finally {
    process.argv[2] = saved.argv2;
    if (saved.home === undefined) delete process.env.HOME; else process.env.HOME = saved.home;
    if (saved.apiKey === undefined) delete process.env.MARROW_API_KEY; else process.env.MARROW_API_KEY = saved.apiKey;
    if (saved.baseUrl === undefined) delete process.env.MARROW_BASE_URL; else process.env.MARROW_BASE_URL = saved.baseUrl;
    if (saved.passive === undefined) delete process.env.MARROW_PASSIVE_TOKEN_USAGE; else process.env.MARROW_PASSIVE_TOKEN_USAGE = saved.passive;
    if (saved.autoHook === undefined) delete process.env.MARROW_AUTO_HOOK; else process.env.MARROW_AUTO_HOOK = saved.autoHook;
    globalThis.fetch = saved.fetch;
    process.stdout.write = saved.stdoutWrite;
    fixture.close();
  }
});

test('Antigravity Stop hook fails open within bounded budget when all endpoints hang', async () => {
  const convId = '44444444-4444-4444-8444-444444444444';
  const fixture = makeAntigravityStopFixture(convId);
  const saved = {
    argv2: process.argv[2],
    home: process.env.HOME,
    apiKey: process.env.MARROW_API_KEY,
    baseUrl: process.env.MARROW_BASE_URL,
    fetch: globalThis.fetch,
    stdoutWrite: process.stdout.write,
  };
  let stdout = '';

  try {
    process.argv[2] = 'antigravity-session-hook';
    process.env.HOME = fixture.home;
    process.env.MARROW_API_KEY = 'fixture-agy-hang-key';
    process.env.MARROW_BASE_URL = 'https://api.example.test';
    process.stdout.write = (chunk, ...rest) => {
      if (typeof chunk === 'string') { stdout += chunk; return true; }
      return saved.stdoutWrite.call(process.stdout, chunk, ...rest);
    };

    globalThis.fetch = (_url, init = {}) => new Promise((_resolve, reject) => {
      init.signal?.addEventListener('abort', () => {
        reject(Object.assign(new Error('aborted'), { name: 'AbortError' }));
      }, { once: true });
    });

    const t0 = Date.now();
    await runSessionHookCommand(
      { conversationId: convId, hookEventName: 'Stop', transcriptPath: fixture.transcriptPath },
      { antigravityStopBudgetMs: 180 },
    );
    const elapsed = Date.now() - t0;

    assert.equal(stdout, '{"decision":"stop"}');
    assert.ok(elapsed < 800, `hung Stop hook must fail open promptly, took ${elapsed}ms`);
    const cpDir = join(fixture.home, '.marrow', 'antigravity-native-usage');
    assert.deepEqual(fs.readdirSync(cpDir), [], 'no checkpoint should advance when upload timed out');
  } finally {
    process.argv[2] = saved.argv2;
    if (saved.home === undefined) delete process.env.HOME; else process.env.HOME = saved.home;
    if (saved.apiKey === undefined) delete process.env.MARROW_API_KEY; else process.env.MARROW_API_KEY = saved.apiKey;
    if (saved.baseUrl === undefined) delete process.env.MARROW_BASE_URL; else process.env.MARROW_BASE_URL = saved.baseUrl;
    globalThis.fetch = saved.fetch;
    process.stdout.write = saved.stdoutWrite;
    fixture.close();
  }
});
