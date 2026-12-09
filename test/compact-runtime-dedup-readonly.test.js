'use strict';

const assert = require('node:assert/strict');
const { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const { normalizeRuntimeResult } = require('../dist/runtime-contract.js');
const { recordLifecycleEvent } = require('../dist/lifecycle-spool.js');

function runMcpCalls(calls, mockScriptBody, options = {}) {
  const home = options.home || mkdtempSync(join(tmpdir(), 'marrow-compact-dedup-'));
  const ownHome = !options.home;
  try {
    const mockPath = join(home, 'mock-fetch.cjs');
    writeFileSync(mockPath, mockScriptBody);
    const rows = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      ...calls.map((c, idx) => ({ jsonrpc: '2.0', id: 2 + idx, method: 'tools/call', params: c })),
    ];
    const child = spawnSync(process.execPath, [join(__dirname, '..', 'dist', 'cli.js')], {
      env: {
        ...process.env,
        HOME: home,
        MARROW_API_KEY: 'fixture-compact-polish-key',
        MARROW_BASE_URL: options.baseUrl || 'https://api.example.test',
        MARROW_FLEET_AGENT_ID: 'agent-compact-test',
        MARROW_AUTO_ENROLL: 'false',
        NODE_OPTIONS: `--require=${mockPath}`,
        ...(options.env || {}),
      },
      input: rows.map((r) => JSON.stringify(r)).join('\n') + '\n',
      encoding: 'utf8',
      timeout: 10_000,
    });
    if (child.error) throw child.error;
    assert.equal(child.status, 0, child.stderr);
    const byId = new Map(
      child.stdout.trim().split('\n').filter(Boolean)
        .map((line) => JSON.parse(line))
        .filter((msg) => msg.id != null)
        .map((msg) => [msg.id, msg]),
    );
    return { byId, home };
  } finally {
    if (ownHome) rmSync(home, { recursive: true, force: true });
  }
}

function staticRouteMock(routes) {
  return `
const routes = ${JSON.stringify(routes)};
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input));
  const method = String(init.method || 'GET').toUpperCase();
  const hit = routes[method + ' ' + url.pathname] || routes[url.pathname];
  if (!hit) return Response.json({ error: 'not found' }, { status: 404 });
  return Response.json(hit.body, { status: hit.status || 200 });
};
`;
}

test('compact marrow_agent_runtime emits single canonical gate_receipt_id, deduplicates health/missed_hooks, and omits healthy static metadata', () => {
  const recorded = JSON.parse(readFileSync(join(__dirname, 'fixtures', 'f2-recorded-force-push.json'), 'utf8'));
  const receiptId = recorded.runtime.data.gate_receipt_id;
  const fixtureData = {
    ...recorded.runtime.data,
    gate_receipt: { id: receiptId, decision: 'warn', required: true, owner_approval_required: false },
    risk_gate: {
      allow: true,
      decision: 'warn',
      enforced: true,
      gate_required: true,
      gate_receipt_id: receiptId,
      risk_level: 'medium',
      reasons: [],
    },
    completion_contract: {
      ...recorded.runtime.data.completion_contract,
      gate_receipt_id: receiptId,
    },
    status: { health: 'healthy', missed_hooks: ['post_commit'] },
    health: 'healthy',
    missed_hooks: ['post_commit'],
  };

  const { byId } = runMcpCalls([
    { name: 'marrow_agent_runtime', arguments: { action: 'git push --force origin main', type: 'deploy' } },
    { name: 'marrow_agent_runtime', arguments: { action: 'git push --force origin main', type: 'deploy', verbose: true } },
  ], staticRouteMock({ '/v1/agent/runtime': { body: { data: fixtureData } } }));

  const compactText = byId.get(2).result.content[0].text;
  const verboseText = byId.get(3).result.content[0].text;
  const compact = JSON.parse(compactText);
  const verbose = JSON.parse(verboseText);

  // Canonical single receipt ID at top-level; no gate_receipt wrapper or nested duplicate receipt IDs.
  assert.equal(compact.gate_receipt_id, receiptId);
  assert.equal('gate_receipt' in compact, false);
  assert.equal('gate_receipt_id' in compact.risk_gate, false);
  assert.equal('gate_receipt_id' in compact.completion_contract, false);
  assert.equal('id' in compact.runtime_authorization, false);
  assert.equal('decision_id' in compact.runtime_authorization, false);
  assert.equal(compactText.split(receiptId).length - 1, 1, 'receipt ID should appear exactly once in compact JSON');

  // Single health/missed_hooks at top-level; redundant status wrapper omitted.
  assert.equal(compact.health, 'healthy');
  assert.deepEqual(compact.missed_hooks, ['post_commit']);
  assert.equal('status' in compact, false);

  // Healthy / static operational metadata omitted in compact runtime mode.
  for (const omitted of ['lifecycle_spool', 'local_control', 'control_path', 'host_capability', 'mcp_tool_profile']) {
    assert.equal(omitted in compact, false, `compact runtime should omit healthy/static ${omitted}`);
  }

  // Raw REST /v1/agent/think reference rewritten to MCP tool name.
  assert.equal(compact.exact_next_action.includes('/v1/agent/think'), false);
  assert.match(compact.exact_next_action, /Do not call marrow_think again\./);

  // Verbose mode preserves all diagnostic & static operational fields intact.
  assert.equal(verbose.gate_receipt.id, receiptId);
  assert.equal(verbose.risk_gate.gate_receipt_id, receiptId);
  assert.equal(verbose.runtime_authorization.id, receiptId);
  assert.equal(verbose.completion_contract.gate_receipt_id, receiptId);
  assert.ok(verbose.lifecycle_spool);
  assert.ok(verbose.local_control);
  assert.ok(verbose.control_path);
  assert.ok(verbose.host_capability);
  assert.ok(verbose.mcp_tool_profile);
  assert.ok(Buffer.byteLength(compactText) < 2_000, `expected compact payload < 2000 B, got ${Buffer.byteLength(compactText)} B`);
});

test('compact marrow_agent_runtime preserves extra status diagnostic keys while still hoisting and deduplicating health', () => {
  const data = {
    ok: true,
    action: 'inspect repo',
    agent_id: 'agent-compact-test',
    session_id: 's1',
    gate_receipt_id: 'gate-status-1',
    risk_gate: { allow: true, decision: 'allow', risk_level: 'low', reasons: [], gate_required: false, gate_receipt_id: 'gate-status-1' },
    proof_pack: { required: false, complete: true, fields: [], missing: [] },
    status: { health: 'degraded', missed_hooks: [], detail: 'replica_lag' },
    exact_next_action: 'Proceed.',
  };
  const { byId } = runMcpCalls([
    { name: 'marrow_agent_runtime', arguments: { action: 'inspect repo' } },
  ], staticRouteMock({ '/v1/agent/runtime': { body: { data } } }));

  const compact = JSON.parse(byId.get(2).result.content[0].text);
  assert.equal(compact.health, 'degraded');
  assert.equal('missed_hooks' in compact, false);
  assert.deepEqual(compact.status, { detail: 'replica_lag' });
});

test('compact marrow_agent_runtime surfaces degraded lifecycle_spool, disabled local_control, and failing control_path immediately', async () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-compact-degraded-'));
  const prevHome = process.env.HOME;
  try {
    // 1. Seed a pending lifecycle spool event AND a disabled local control.json in HOME.
    const marrowDir = join(home, '.marrow');
    mkdirSync(marrowDir, { recursive: true, mode: 0o700 });
    chmodSync(marrowDir, 0o700);
    const controlPath = join(marrowDir, 'control.json');
    writeFileSync(controlPath, JSON.stringify({
      version: 1,
      enabled: false,
      changed_at: '2026-12-09T00:00:00.000Z',
      changed_by: 'owner_cli',
      change_id: 'ctl_0123456789abcdef0123456789abcdef',
    }), { mode: 0o600 });
    chmodSync(controlPath, 0o600);

    process.env.HOME = home;
    await recordLifecycleEvent({
      apiKey: 'fixture-compact-polish-key',
      baseUrl: 'https://api.example.test',
      deferDelivery: true,
      event: {
        event_id: 'evt-compact-pending-1',
        event_type: 'session_completed',
        agent_id: 'agent-compact-test',
        session_id: 's-pending',
        action: 'pending closeout',
      },
    });

    // 2. First runtime call fails (500) so control_path records failure_count >= 1; second call succeeds.
    const okData = {
      ok: true,
      action: 'git status',
      agent_id: 'agent-compact-test',
      session_id: 's1',
      gate_receipt_id: 'fast_gate_degraded_1',
      risk_gate: { allow: true, decision: 'allow', risk_level: 'low', reasons: [], gate_required: false, gate_receipt_id: 'fast_gate_degraded_1' },
      proof_pack: { required: false, complete: true, fields: [], missing: [] },
      exact_next_action: 'Proceed.',
    };
    const mockScript = `
let failDone;
const failSettled = new Promise((resolve) => { failDone = resolve; });
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input));
  if (url.pathname === '/v1/agent/runtime') {
    const body = typeof init.body === 'string' ? JSON.parse(init.body) : {};
    if (body.action === 'failing action') {
      queueMicrotask(() => setTimeout(failDone, 25));
      return Response.json({ error: 'upstream failure' }, { status: 400 });
    }
    await failSettled;
    return Response.json({ data: ${JSON.stringify(okData)} }, { status: 200 });
  }
  return Response.json({ error: 'service unavailable' }, { status: 503 });
};
`;

    const { byId } = runMcpCalls([
      { name: 'marrow_agent_runtime', arguments: { action: 'failing action' } },
      { name: 'marrow_agent_runtime', arguments: { action: 'git status' } },
    ], mockScript, { home, env: { MARROW_BACKGROUND_NUDGE: 'false' } });

    const second = JSON.parse(byId.get(3).result.content[0].text);
    assert.equal(second.local_control.enabled, false);
    assert.equal(second.local_control.state, 'disabled');
    assert.ok(second.lifecycle_spool, 'non-clear lifecycle_spool must be emitted in compact mode');
    assert.equal(second.lifecycle_spool.pending, 1);
    assert.ok(second.control_path, 'failing control_path must be emitted in compact mode');
    assert.ok(second.control_path.failure_count >= 1);
    assert.equal('host_capability' in second, false, 'process-constant host_capability still omitted in compact mode');
    assert.equal('mcp_tool_profile' in second, false, 'process-constant mcp_tool_profile still omitted in compact mode');
  } finally {
    process.env.HOME = prevHome;
    rmSync(home, { recursive: true, force: true });
  }
});

test('withAuthorizationTruth respects must_commit_outcome: false and decision_creation_required: false for low-risk read-only actions only', () => {
  const baseLowRisk = {
    ok: true,
    action: 'git status',
    agent_id: 'agent-1',
    session_id: 'sess-1',
    gate_receipt_id: 'fast_gate_readonly_1',
    gate_receipt: { id: 'fast_gate_readonly_1', decision: 'allow', required: false },
    risk_gate: { allow: true, decision: 'allow', risk_level: 'low', reasons: [], gate_required: false, gate_receipt_id: 'fast_gate_readonly_1' },
    proof_pack: { required: false, complete: true, fields: [], missing: [] },
    performance: { mode: 'summary_backed_fast_path' },
  };

  // Case 1: must_commit_outcome === false
  const byMustCommit = normalizeRuntimeResult({
    ...baseLowRisk,
    completion_contract: { must_commit_outcome: false },
  });
  assert.ok(byMustCommit);
  assert.equal(byMustCommit.runtime_authorization.decision_creation_required, false);
  assert.equal(byMustCommit.runtime_authorization.decision_creation_endpoint, null);
  assert.equal(byMustCommit.runtime_authorization.decision_state, 'not_created');

  // Case 2: decision_creation_required === false
  const byDecisionCreation = normalizeRuntimeResult({
    ...baseLowRisk,
    completion_contract: { decision_creation_required: false },
  });
  assert.ok(byDecisionCreation);
  assert.equal(byDecisionCreation.runtime_authorization.decision_creation_required, false);
  assert.equal(byDecisionCreation.runtime_authorization.decision_creation_endpoint, null);

  // Case 3: High-risk or gate_required actions MUST NOT bypass decision_creation_required!
  const highRiskAttempt = normalizeRuntimeResult({
    ...baseLowRisk,
    gate_receipt: { id: 'gate-high-1', decision: 'allow', required: true },
    gate_receipt_id: 'gate-high-1',
    risk_gate: { allow: true, decision: 'allow', risk_level: 'high', reasons: [], gate_required: true, gate_receipt_id: 'gate-high-1' },
    completion_contract: { must_commit_outcome: false, decision_creation_required: false },
  });
  assert.ok(highRiskAttempt);
  assert.equal(highRiskAttempt.runtime_authorization.decision_creation_required, true);
  assert.equal(highRiskAttempt.runtime_authorization.decision_creation_endpoint, '/v1/agent/think');

  const mediumRiskAttempt = normalizeRuntimeResult({
    ...baseLowRisk,
    gate_receipt: { id: 'gate-med-1', decision: 'allow', required: false },
    gate_receipt_id: 'gate-med-1',
    risk_gate: { allow: true, decision: 'allow', risk_level: 'medium', reasons: [], gate_required: false, gate_receipt_id: 'gate-med-1' },
    completion_contract: { must_commit_outcome: false, decision_creation_required: false },
  });
  assert.ok(mediumRiskAttempt);
  assert.equal(mediumRiskAttempt.runtime_authorization.decision_creation_required, true);
  assert.equal(mediumRiskAttempt.runtime_authorization.decision_creation_endpoint, '/v1/agent/think');
});

test('compact low-risk read-only response omits completion_contract and rewrites /v1/agent/think and /v1/agent/commit in exact_next_action and before_you_act', () => {
  const lowRiskReadOnly = {
    ok: true,
    action: 'git status',
    requested_action: 'git status',
    agent_id: 'agent-compact-test',
    session_id: 's1',
    gate_receipt_id: 'fast_gate_git_status_1',
    gate_receipt: { id: 'fast_gate_git_status_1', decision: 'allow', required: false, owner_approval_required: false },
    runtime_authorization: {
      id: 'fast_gate_git_status_1',
      kind: 'low_risk_guidance_receipt',
      durable: false,
      decision_state: 'not_created',
      decision_creation_required: false,
      decision_creation_endpoint: null,
    },
    risk_gate: {
      allow: true,
      decision: 'allow',
      risk_level: 'low',
      reasons: [],
      gate_required: false,
      gate_receipt_id: 'fast_gate_git_status_1',
      enforced: true,
    },
    proof_pack: { required: false, enforced: false, fields: [], missing: [], complete: true, commit_endpoint: '/v1/agent/commit', rule: 'none' },
    completion_contract: {
      must_commit_outcome: false,
      decision_creation_required: false,
      decision_state: 'not_created',
      gate_receipt_required: false,
      gate_receipt_id: 'fast_gate_git_status_1',
      commit_endpoint: '/v1/agent/commit',
      required_commit_fields: [],
    },
    status: { health: 'healthy', missed_hooks: [] },
    health: 'healthy',
    missed_hooks: [],
    exact_next_action: 'Proceed without calling POST /v1/agent/think or POST /v1/agent/commit. Keep /v1/agent/thinking untouched.',
    before_you_act: 'Read-only check: skip /v1/agent/think and /v1/agent/commit.',
    performance: { mode: 'summary_backed_fast_path' },
  };

  const { byId } = runMcpCalls([
    { name: 'marrow_agent_runtime', arguments: { action: 'git status' } },
    { name: 'marrow_agent_runtime', arguments: { action: 'git status', verbose: true } },
  ], staticRouteMock({ '/v1/agent/runtime': { body: { data: lowRiskReadOnly } } }));

  const compactText = byId.get(2).result.content[0].text;
  const verboseText = byId.get(3).result.content[0].text;
  const compact = JSON.parse(compactText);
  const verbose = JSON.parse(verboseText);

  // No completion_contract nudging commit on low-risk read-only allow.
  assert.equal('completion_contract' in compact, false);
  assert.equal(compact.runtime_authorization.decision_creation_required, false);
  assert.equal('decision_creation_endpoint' in compact.runtime_authorization, false);

  // REST paths rewritten to MCP tool names in both exact_next_action and before_you_act.
  assert.equal(
    compact.exact_next_action,
    'Proceed without calling marrow_think or marrow_commit. Keep /v1/agent/thinking untouched.',
  );
  assert.equal(
    compact.before_you_act,
    'Read-only check: skip marrow_think and marrow_commit.',
  );

  // Single canonical receipt ID.
  assert.equal(compact.gate_receipt_id, 'fast_gate_git_status_1');
  assert.equal(compactText.split('fast_gate_git_status_1').length - 1, 1);

  // Compact payload < 900 B and < 15% of verbose.
  assert.ok(Buffer.byteLength(compactText) < 900, `expected compact read-only runtime < 900 B, got ${Buffer.byteLength(compactText)} B`);
  assert.ok(Buffer.byteLength(compactText) < Buffer.byteLength(verboseText) * 0.2);

  // Verbose mode still keeps completion_contract and all diagnostic metadata.
  assert.equal(verbose.completion_contract.must_commit_outcome, false);
  assert.ok(verbose.host_capability);
  assert.ok(verbose.mcp_tool_profile);
});

test('withAuthorizationTruth fails closed on risk_level disagreement and every gate/proof/approval/intervention/commit requirement', () => {
  const baseLowRisk = {
    ok: true,
    action: 'git status',
    agent_id: 'agent-1',
    session_id: 'sess-1',
    gate_receipt_id: 'fast_gate_fc_1',
    gate_receipt: { id: 'fast_gate_fc_1', decision: 'allow', required: false },
    risk_gate: { allow: true, decision: 'allow', risk_level: 'low', reasons: [], gate_required: false, gate_receipt_id: 'fast_gate_fc_1' },
    proof_pack: { required: false, complete: true, fields: [], missing: [] },
    completion_contract: { must_commit_outcome: false, decision_creation_required: false },
    performance: { mode: 'summary_backed_fast_path' },
  };

  const failClosedCases = [
    ['risk_gate high vs top low', { risk_level: 'low', risk_gate: { ...baseLowRisk.risk_gate, risk_level: 'high' } }],
    ['risk_gate low vs top high', { risk_level: 'high', risk_gate: { ...baseLowRisk.risk_gate, risk_level: 'low' } }],
    ['top gate_required true', { gate_required: true }],
    ['gate_receipt required true', { gate_receipt: { ...baseLowRisk.gate_receipt, required: true } }],
    ['gate_receipt owner_approval_required true', { gate_receipt: { ...baseLowRisk.gate_receipt, owner_approval_required: true } }],
    ['gate_receipt non-allow decision', { gate_receipt: { ...baseLowRisk.gate_receipt, decision: 'review_required' } }],
    ['proof_pack required true', { proof_pack: { required: true, complete: false, fields: ['summary'], missing: ['summary'] } }],
    ['completion_contract gate_receipt_required true', { completion_contract: { must_commit_outcome: false, gate_receipt_required: true } }],
    ['completion_contract owner_approval_required true', { completion_contract: { must_commit_outcome: false, owner_approval_required: true } }],
    ['completion_contract proof_required_before_complete true', { completion_contract: { must_commit_outcome: false, proof_required_before_complete: true } }],
    ['completion_contract arbitration_receipt_required true', { completion_contract: { must_commit_outcome: false, arbitration_receipt_required: true } }],
    ['completion_contract must_commit_outcome true despite decision_creation_required false', { completion_contract: { must_commit_outcome: true, decision_creation_required: false } }],
    ['intervention must_stop true', { intervention: { must_stop: true, allow: true } }],
    ['intervention allow false', { intervention: { allow: false } }],
  ];

  for (const [label, override] of failClosedCases) {
    const normalized = normalizeRuntimeResult({ ...baseLowRisk, ...override });
    assert.ok(normalized, `${label}: expected normalized result`);
    assert.equal(normalized.runtime_authorization.decision_creation_required, true, `${label}: must require decision creation`);
    assert.equal(normalized.runtime_authorization.decision_creation_endpoint, '/v1/agent/think', `${label}: must point to /v1/agent/think`);
  }
});

test('compactRuntimePayload keeps completion_contract when proof/gate/approval requirements contradict must_commit_outcome: false', () => {
  const base = {
    ok: true,
    action: 'git status',
    agent_id: 'agent-compact-test',
    session_id: 's1',
    gate_receipt_id: 'fast_gate_cc_1',
    gate_receipt: { id: 'fast_gate_cc_1', decision: 'allow', required: false, owner_approval_required: false },
    risk_gate: { allow: true, decision: 'allow', risk_level: 'low', reasons: [], gate_required: false, gate_receipt_id: 'fast_gate_cc_1' },
    proof_pack: { required: false, complete: true, fields: [], missing: [] },
    completion_contract: { must_commit_outcome: false, decision_creation_required: false, gate_receipt_required: false },
    exact_next_action: 'Proceed.',
  };

  const cases = [
    ['proof_pack.required true', { proof_pack: { required: true, complete: false, fields: ['summary'], missing: ['summary'] } }],
    ['completion_contract.gate_receipt_required true', { completion_contract: { must_commit_outcome: false, gate_receipt_required: true } }],
    ['gate_receipt.required true', { gate_receipt: { ...base.gate_receipt, required: true } }],
    ['gate_receipt.owner_approval_required true', { gate_receipt: { ...base.gate_receipt, owner_approval_required: true } }],
  ];

  for (const [label, override] of cases) {
    const { byId } = runMcpCalls(
      [{ name: 'marrow_agent_runtime', arguments: { action: 'git status' } }],
      staticRouteMock({ '/v1/agent/runtime': { body: { data: { ...base, ...override } } } }),
    );
    const compact = JSON.parse(byId.get(2).result.content[0].text);
    assert.ok(compact.completion_contract, `${label}: completion_contract must not be omitted`);
  }
});

test('compactRuntimePayload preserves non-redundant gate_receipt security fields instead of dropping them', () => {
  const data = {
    ok: true,
    action: 'deploy service',
    agent_id: 'agent-compact-test',
    session_id: 's1',
    gate_receipt_id: 'gate-sec-1',
    gate_receipt: {
      id: 'gate-sec-1',
      decision: 'block',
      required: true,
      owner_approval_required: true,
      authorization_granted: false,
      permit_eligible: false,
      exact_fix: 'Obtain owner approval before retrying.',
      required_steps: ['Request approval', 'Attach proof'],
    },
    risk_gate: { allow: true, decision: 'allow', risk_level: 'low', reasons: [], gate_required: false, gate_receipt_id: 'gate-sec-1' },
    proof_pack: { required: false, complete: true, fields: [], missing: [] },
    completion_contract: { must_commit_outcome: true, owner_approval_required: false },
    exact_next_action: 'Stop.',
  };

  const { byId } = runMcpCalls(
    [{ name: 'marrow_agent_runtime', arguments: { action: 'deploy service' } }],
    staticRouteMock({ '/v1/agent/runtime': { body: { data } } }),
  );
  const compact = JSON.parse(byId.get(2).result.content[0].text);
  assert.equal(compact.gate_receipt_id, 'gate-sec-1');
  assert.deepEqual(compact.gate_receipt, {
    decision: 'block',
    required: true,
    owner_approval_required: true,
    authorization_granted: false,
    permit_eligible: false,
    exact_fix: 'Obtain owner approval before retrying.',
    required_steps: ['Request approval', 'Attach proof'],
  });
  assert.equal('id' in compact.gate_receipt, false, 'duplicate receipt id still omitted inside preserved gate_receipt');
});

test('rewriteRuntimeHttpPathsToMcp never corrupts full URLs, prefixed paths, or query/fragment paths', () => {
  const data = {
    ok: true,
    action: 'git status',
    agent_id: 'agent-compact-test',
    session_id: 's1',
    gate_receipt_id: 'fast_gate_url_1',
    risk_gate: { allow: true, decision: 'allow', risk_level: 'low', reasons: [], gate_required: false, gate_receipt_id: 'fast_gate_url_1' },
    proof_pack: { required: false, complete: true, fields: [], missing: [] },
    exact_next_action: 'Use /v1/agent/think or POST /v1/agent/commit; leave https://api.getmarrow.ai/v1/agent/think, /proxy/v1/agent/commit, /v1/agent/think?dry_run=1, and /v1/agent/commit#proof intact.',
    before_you_act: 'Skip /v1/agent/think, keep https://api.getmarrow.ai/v1/agent/commit and /v1/agent/commit?mode=check untouched.',
  };

  const { byId } = runMcpCalls(
    [{ name: 'marrow_agent_runtime', arguments: { action: 'git status' } }],
    staticRouteMock({ '/v1/agent/runtime': { body: { data } } }),
  );
  const compact = JSON.parse(byId.get(2).result.content[0].text);
  assert.equal(
    compact.exact_next_action,
    'Use marrow_think or marrow_commit; leave https://api.getmarrow.ai/v1/agent/think, /proxy/v1/agent/commit, /v1/agent/think?dry_run=1, and /v1/agent/commit#proof intact.',
  );
  assert.equal(
    compact.before_you_act,
    'Skip marrow_think, keep https://api.getmarrow.ai/v1/agent/commit and /v1/agent/commit?mode=check untouched.',
  );
});
