'use strict';

const assert = require('node:assert/strict');
const { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const { highRiskRuntimeCanClose, normalizeRuntimeResult } = require('../dist/runtime-contract.js');
const { EMPTY_LEGACY_SPOOL_GRACE_MS, lifecycleSpoolStatus, recordLifecycleEvent } = require('../dist/lifecycle-spool.js');
const { shouldSurfaceLocalControlInCompactMode } = require('../dist/control-state.js');
const { TOOLS } = require('../dist/tool-catalog.js');
const { marrowCommit } = require('../dist/index.js');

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

test('compact marrow_agent_runtime suppresses pure-MCP disabled local_control nag while surfacing degraded lifecycle_spool, failing control_path, verbose/status local_control, and local_control errors', async () => {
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

    // 2. First runtime call fails (400) so control_path records failure_count >= 1; second call succeeds.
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
  if (url.pathname === '/v1/analytics/agent-status') {
    return Response.json({ data: { ok: true, connected: true } }, { status: 200 });
  }
  if (url.pathname === '/v1/agent/context') {
    return Response.json({ data: {} }, { status: 200 });
  }
  return Response.json({ error: 'service unavailable' }, { status: 503 });
};
`;

    const { byId } = runMcpCalls([
      { name: 'marrow_agent_runtime', arguments: { action: 'failing action' } },
      { name: 'marrow_agent_runtime', arguments: { action: 'git status' } },
      { name: 'marrow_agent_runtime', arguments: { action: 'git status', verbose: true } },
      { name: 'marrow_agent_status', arguments: {} },
    ], mockScript, { home, env: { MARROW_BACKGROUND_NUDGE: 'false' } });

    const second = JSON.parse(byId.get(3).result.content[0].text);
    assert.equal('local_control' in second, false, 'pure MCP compact runtime should omit disabled local_control nag');
    assert.ok(second.lifecycle_spool, 'non-clear lifecycle_spool must be emitted in compact mode');
    assert.equal(second.lifecycle_spool.pending, 1);
    assert.ok(second.control_path, 'failing control_path must be emitted in compact mode');
    assert.ok(second.control_path.failure_count >= 1);
    assert.equal('host_capability' in second, false, 'process-constant host_capability still omitted in compact mode');
    assert.equal('mcp_tool_profile' in second, false, 'process-constant mcp_tool_profile still omitted in compact mode');

    // Verbose runtime and marrow_agent_status still preserve disabled local_control.
    const verboseRuntime = JSON.parse(byId.get(4).result.content[0].text);
    assert.equal(verboseRuntime.local_control.enabled, false);
    assert.equal(verboseRuntime.local_control.state, 'disabled');
    const agentStatus = JSON.parse(byId.get(5).result.content[0].text);
    assert.equal(agentStatus.local_control.enabled, false);
    assert.equal(agentStatus.local_control.state, 'disabled');

    // Corrupt control.json (state === 'error') MUST ALWAYS surface in compact runtime mode.
    writeFileSync(controlPath, '{broken-json', { mode: 0o600 });
    chmodSync(controlPath, 0o600);
    const { byId: errorById } = runMcpCalls([
      { name: 'marrow_agent_runtime', arguments: { action: 'git status' } },
    ], staticRouteMock({ '/v1/agent/runtime': { body: { data: okData } } }), {
      home,
      env: { MARROW_BACKGROUND_NUDGE: 'false' },
    });
    const errorRuntime = JSON.parse(errorById.get(2).result.content[0].text);
    assert.equal(errorRuntime.local_control.state, 'error');
    assert.equal(errorRuntime.local_control.enabled, false);

    // Direct helper check: non-pure-MCP host still surfaces disabled local_control.
    assert.equal(
      shouldSurfaceLocalControlInCompactMode(
        { enabled: false, state: 'disabled' },
        { passive_hooks: { provided_by_mcp_transport: false } },
      ),
      false,
    );
    assert.equal(
      shouldSurfaceLocalControlInCompactMode(
        { enabled: false, state: 'disabled' },
        { passive_hooks: { provided_by_mcp_transport: true } },
      ),
      true,
    );
    assert.equal(
      shouldSurfaceLocalControlInCompactMode(
        { enabled: false, state: 'error' },
        { passive_hooks: { provided_by_mcp_transport: false } },
      ),
      true,
    );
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

test('withAuthorizationTruth reports low_risk_allowed and enforced_hold accurately while failing closed to unverified', () => {
  // 1. Healthy slim low-risk allow/proceed -> low_risk_allowed (not unverified, not high-risk closable)
  for (const decision of ['allow', 'proceed']) {
    const slimLow = normalizeRuntimeResult({
      response_mode: 'slim',
      ok: true,
      decision,
      risk_level: 'low',
      gate_required: false,
      proof_required: false,
      proof_complete: true,
      gate_receipt_id: `fast_gate_${decision}_1`,
      action: 'git status',
    });
    assert.ok(slimLow);
    assert.equal(slimLow.authorization_state, 'low_risk_allowed');
    assert.equal(slimLow.hard_gate_obtained, false);
    assert.equal(highRiskRuntimeCanClose(slimLow, { checks: 'pass' }, `fast_gate_${decision}_1`), false);
  }

  // 2. Enforced block and review_required holds (both expanded and slim) -> enforced_hold (not unverified, not closable)
  for (const holdDecision of ['block', 'review_required', 'owner_approval_required', 'deny']) {
    const expandedHold = normalizeRuntimeResult({
      ok: true,
      action: 'drop database prod',
      agent_id: 'agent-1',
      session_id: 's1',
      gate_receipt_id: `gate_hold_${holdDecision}`,
      gate_receipt: { id: `gate_hold_${holdDecision}`, required: true, decision: holdDecision },
      risk_gate: {
        allow: false,
        decision: holdDecision,
        enforced: true,
        enforcement_decision: holdDecision,
        gate_required: true,
        risk_level: 'high',
        reasons: ['destructive'],
      },
      proof_pack: { required: true, enforced: true, fields: [], missing: [], complete: false, commit_endpoint: '/v1/agent/commit', rule: 'required' },
      exact_next_action: 'Wait for approval.',
    });
    assert.ok(expandedHold);
    assert.equal(expandedHold.authorization_state, 'enforced_hold');
    assert.equal(expandedHold.hard_gate_obtained, false);
    assert.equal(highRiskRuntimeCanClose(expandedHold, { checks: 'pass' }, `gate_hold_${holdDecision}`), false);

    const slimHold = normalizeRuntimeResult({
      response_mode: 'slim',
      ok: true,
      decision: holdDecision,
      risk_level: 'high',
      gate_required: true,
      proof_required: true,
      proof_complete: false,
      gate_receipt_id: `gate_slim_${holdDecision}`,
      risk_gate_enforced: true,
      enforcement_decision: holdDecision,
      action: 'drop database prod',
    });
    assert.ok(slimHold);
    assert.equal(slimHold.authorization_state, 'enforced_hold');
    assert.equal(slimHold.hard_gate_obtained, false);
    assert.equal(highRiskRuntimeCanClose(slimHold, { checks: 'pass' }, `gate_slim_${holdDecision}`), false);
  }

  // 3. Fail-closed degraded / unverified cases MUST remain 'unverified'
  const unverifiedCases = [
    ['missing receipt on low-risk slim', {
      response_mode: 'slim',
      ok: true,
      decision: 'allow',
      risk_level: 'low',
      gate_required: false,
      proof_required: false,
      proof_complete: true,
      gate_receipt_id: null,
      action: 'git status',
    }],
    ['ok: false on low-risk expanded', {
      ok: false,
      action: 'git status',
      gate_receipt_id: 'fast_gate_err_1',
      gate_receipt: { id: 'fast_gate_err_1', required: false, decision: 'allow' },
      risk_gate: { allow: true, decision: 'allow', risk_level: 'low', gate_required: false, reasons: [] },
      proof_pack: { required: false, enforced: false, fields: [], missing: [], complete: true, commit_endpoint: '/v1/agent/commit', rule: 'none' },
    }],
    ['high-risk allow with gate_required: false and no enforcement', {
      response_mode: 'slim',
      ok: true,
      decision: 'allow',
      risk_level: 'high',
      gate_required: false,
      proof_required: true,
      proof_complete: true,
      gate_receipt_id: 'gate-high-unverified',
      action: 'deploy prod',
    }],
    ['block hold with ok: false', {
      ok: false,
      action: 'deploy prod',
      gate_receipt_id: 'gate-block-err',
      gate_receipt: { id: 'gate-block-err', required: true, decision: 'block' },
      risk_gate: { allow: false, decision: 'block', enforced: true, enforcement_decision: 'block', risk_level: 'high', reasons: [] },
      proof_pack: { required: true, enforced: true, fields: [], missing: [], complete: false, commit_endpoint: '/v1/agent/commit', rule: 'required' },
    }],
  ];
  for (const [label, raw] of unverifiedCases) {
    const normalized = normalizeRuntimeResult(raw);
    assert.ok(normalized, label);
    assert.equal(normalized.authorization_state, 'unverified', `${label}: must stay unverified`);
    assert.equal(normalized.hard_gate_obtained, false, `${label}: hard_gate_obtained must be false`);
  }
});

test('empty [] legacy spool files are excluded from legacy_namespaces and safely pruned after grace period', async () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-empty-legacy-spool-'));
  const prevHome = process.env.HOME;
  const prevSpool = process.env.MARROW_EVENT_SPOOL_PATH;
  delete process.env.MARROW_EVENT_SPOOL_PATH;
  process.env.HOME = home;
  try {
    const spoolDir = join(home, '.marrow', 'spool');
    mkdirSync(spoolDir, { recursive: true, mode: 0o700 });
    chmodSync(spoolDir, 0o700);

    // 1. Old empty legacy file (> grace period) -> should be excluded AND unlinked.
    const oldEmpty = join(spoolDir, 'mcp-11111111111111111111.json');
    writeFileSync(oldEmpty, '[]', { mode: 0o600 });
    chmodSync(oldEmpty, 0o600);
    const oldTime = new Date(Date.now() - EMPTY_LEGACY_SPOOL_GRACE_MS - 10_000);
    utimesSync(oldEmpty, oldTime, oldTime);

    // 2. Fresh empty legacy file (< grace period) -> excluded from non_empty_count / legacy_namespaces, NOT unlinked yet.
    const freshEmpty = join(spoolDir, 'mcp-22222222222222222222.json');
    writeFileSync(freshEmpty, '[]', { mode: 0o600 });
    chmodSync(freshEmpty, 0o600);

    // 3. Old empty legacy file with active .lock -> NOT unlinked while locked.
    const lockedEmpty = join(spoolDir, 'mcp-33333333333333333333.json');
    writeFileSync(lockedEmpty, '[]', { mode: 0o600 });
    chmodSync(lockedEmpty, 0o600);
    utimesSync(lockedEmpty, oldTime, oldTime);
    writeFileSync(`${lockedEmpty}.lock`, '', { mode: 0o600 });

    // 4. Symlink to an external empty file -> NEVER unlinked, reported unreadable.
    const outsideTarget = join(home, 'outside-empty.json');
    writeFileSync(outsideTarget, '[]', { mode: 0o600 });
    const symlinkLegacy = join(spoolDir, 'mcp-44444444444444444444.json');
    symlinkSync(outsideTarget, symlinkLegacy);

    const status = lifecycleSpoolStatus({ apiKey: 'active-empty-prune-key', agentId: 'agent-1' });
    assert.equal(existsSync(oldEmpty), false, 'old verified-empty legacy file should be safely unlinked');
    assert.equal(existsSync(freshEmpty), true, 'fresh empty legacy file within grace period should remain');
    assert.equal(existsSync(lockedEmpty), true, 'locked empty legacy file should not be unlinked');
    assert.equal(lstatSync(symlinkLegacy).isSymbolicLink(), true, 'symlink legacy entry must never be unlinked');
    assert.equal(existsSync(outsideTarget), true, 'symlink target must never be touched');
    assert.equal(status.other_namespaces.non_empty_count, 0, '0-event files must not count as non-empty legacy namespaces');
    assert.equal(status.other_namespaces.unreadable, 1, 'symlink must remain flagged unreadable');

    // Remove the symlink and the test lock file, then add 1 real pending legacy file -> non_empty_count becomes 1.
    rmSync(symlinkLegacy, { force: true });
    rmSync(`${lockedEmpty}.lock`, { force: true });
    await recordLifecycleEvent({
      apiKey: 'legacy-nonempty-key',
      baseUrl: 'https://api.example.test',
      deferDelivery: true,
      event: {
        event_id: 'evt-legacy-real-1',
        event_type: 'session_completed',
        agent_id: 'agent-1',
        session_id: 's-legacy',
        action: 'legacy real event',
      },
    });
    const afterReal = lifecycleSpoolStatus({ apiKey: 'active-empty-prune-key', agentId: 'agent-1' });
    assert.equal(afterReal.other_namespaces.non_empty_count, 1);
    assert.equal(afterReal.other_namespaces.pending, 1);
    assert.equal(afterReal.other_namespaces.state, 'attention_required');
    assert.equal(existsSync(lockedEmpty), false, 'now-unlocked old empty legacy file should be pruned');

    // Verify MCP response lifecycle_spool.legacy_namespaces reports 0 when only empty legacy files exist.
    const { byId } = runMcpCalls(
      [{ name: 'marrow_agent_runtime', arguments: { action: 'git status', verbose: true } }],
      staticRouteMock({
        '/v1/agent/runtime': {
          body: {
            data: {
              ok: true,
              action: 'git status',
              gate_receipt_id: 'fast_gate_spool_1',
              risk_gate: { allow: true, decision: 'allow', risk_level: 'low', gate_required: false, reasons: [] },
              proof_pack: { required: false, complete: true, fields: [], missing: [] },
            },
          },
        },
      }),
      { home, env: { MARROW_API_KEY: 'active-empty-prune-key', MARROW_FLEET_AGENT_ID: 'agent-1', MARROW_BACKGROUND_NUDGE: 'false' } },
    );
    const runtimePayload = JSON.parse(byId.get(2).result.content[0].text);
    assert.equal(runtimePayload.lifecycle_spool.legacy_namespaces, 0);
  } finally {
    if (prevHome === undefined) delete process.env.HOME;
    else process.env.HOME = prevHome;
    if (prevSpool === undefined) delete process.env.MARROW_EVENT_SPOOL_PATH;
    else process.env.MARROW_EVENT_SPOOL_PATH = prevSpool;
    rmSync(home, { recursive: true, force: true });
  }
});

test('initialize instructions and marrow_commit schema reference top-level gate_receipt_id and failure_cause_code', () => {
  const commitTool = TOOLS.find((t) => t.name === 'marrow_commit');
  assert.ok(commitTool);
  assert.match(commitTool.inputSchema.properties.gate_receipt_id.description, /Top-level gate_receipt_id from marrow_agent_runtime/);
  assert.match(commitTool.inputSchema.properties.gate_receipt_id.description, /runtime_authorization\.id in verbose mode/);
  assert.equal(commitTool.inputSchema.properties.failure_cause_code.pattern, '^[a-z][a-z_]{1,39}$');

  const { byId } = runMcpCalls([], staticRouteMock({}), { env: { MARROW_AUTO_ENROLL: 'true' } });
  const instructions = byId.get(1).result.instructions;
  assert.match(instructions, /top-level runtime\.gate_receipt_id separate as gate_receipt_id/);
  assert.match(instructions, /runtime_authorization\.id in verbose mode/);
});

test('compact marrow_status, marrow_ask, and marrow_handoff_status trim host_capability boilerplate and preserve full detail on verbose or degraded state', () => {
  const routes = {
    '/v1/agent/status': { body: { data: { ok: true, health: 'healthy', decision_count: 12 } } },
    '/v1/analytics/decision-brief': { body: { data: { summary: 'Use verified proof before merge.', risk: { level: 'low', reasons: [], similar_failures: [] }, lessons: [] } } },
    '/v1/fleet/handoffs/status': { body: { data: { ok: true, handoffs: [], summary: { pending: 0 } } } },
  };
  const { byId } = runMcpCalls([
    { name: 'marrow_status', arguments: {} },
    { name: 'marrow_status', arguments: { verbose: true } },
    { name: 'marrow_ask', arguments: { query: 'what broke deploys?' } },
    { name: 'marrow_ask', arguments: { query: 'what broke deploys?', verbose: true } },
    { name: 'marrow_handoff_status', arguments: {} },
    { name: 'marrow_handoff_status', arguments: { verbose: true } },
  ], staticRouteMock(routes), { env: { MARROW_TOOL_PROFILE: 'core' } });

  for (const [label, compactId, verboseId] of [
    ['marrow_status', 2, 3],
    ['marrow_ask', 4, 5],
    ['marrow_handoff_status', 6, 7],
  ]) {
    const compactText = byId.get(compactId).result.content[0].text;
    const verboseText = byId.get(verboseId).result.content[0].text;
    const compact = JSON.parse(compactText);
    const verbose = JSON.parse(verboseText);

    assert.equal(compact.host_capability.transport, 'mcp_stdio', `${label}: compact keeps transport`);
    assert.equal(compact.host_capability.tool_invocation, 'on_demand', `${label}: compact keeps tool_invocation`);
    assert.equal(compact.host_capability.passive_hooks.provided_by_mcp_transport, false, `${label}: compact keeps passive_hooks flag`);
    assert.equal('capability_modes' in compact.host_capability, false, `${label}: compact trims capability_modes boilerplate`);
    assert.equal('certification' in compact.host_capability, false, `${label}: compact trims certification boilerplate`);
    assert.equal('exact_next_action' in compact.host_capability, false, `${label}: compact trims host_capability exact_next_action`);
    assert.equal('lifecycle_spool' in compact, false, `${label}: compact omits clear lifecycle_spool`);
    assert.equal('local_control' in compact, false, `${label}: compact omits healthy local_control`);

    assert.ok(verbose.host_capability.capability_modes, `${label}: verbose keeps full capability_modes`);
    assert.ok(verbose.host_capability.certification, `${label}: verbose keeps full certification`);
    assert.ok(verbose.lifecycle_spool, `${label}: verbose keeps lifecycle_spool`);
    assert.ok(verbose.local_control, `${label}: verbose keeps local_control`);
    assert.ok(
      Buffer.byteLength(verboseText) - Buffer.byteLength(compactText) > 1_000,
      `${label}: expected >1 KB savings (compact=${Buffer.byteLength(compactText)}B, verbose=${Buffer.byteLength(verboseText)}B)`,
    );
  }

  // Degraded state (e.g. non-healthy health) MUST preserve full host_capability even without verbose:true.
  const { byId: degradedById } = runMcpCalls([
    { name: 'marrow_status', arguments: {} },
  ], staticRouteMock({
    '/v1/agent/status': { body: { data: { ok: true, health: 'degraded', decision_count: 12 } } },
  }), { env: { MARROW_TOOL_PROFILE: 'core' } });
  const degradedStatus = JSON.parse(degradedById.get(2).result.content[0].text);
  assert.ok(degradedStatus.host_capability.capability_modes, 'degraded status must preserve full host_capability');
  assert.ok(degradedStatus.lifecycle_spool, 'degraded status must preserve lifecycle_spool');
});

test('marrow_commit forwards validated snake_case failure_cause_code into details.failure_cause_code on failed/partial outcomes only', async () => {
  const originalFetch = globalThis.fetch;
  const captured = [];
  globalThis.fetch = async (url, init = {}) => {
    captured.push({ url: String(url), body: JSON.parse(String(init.body || '{}')) });
    return Response.json({ data: { committed: true, decision_id: 'dec-1' } }, { status: 200 });
  };
  try {
    // 1. Failed outcome -> forwarded into details.failure_cause_code
    await marrowCommit('key-1', 'https://api.example.test', {
      decision_id: 'dec-1',
      success: false,
      outcome: 'Unit tests failed on migration check',
      failure_cause_code: 'test_regression',
    });
    assert.deepEqual(captured[0].body.details, { failure_cause_code: 'test_regression' });

    // 2. Partial outcome (even with success: true) -> forwarded into details.failure_cause_code
    await marrowCommit('key-1', 'https://api.example.test', {
      decision_id: 'dec-2',
      success: true,
      outcome: 'Partially deployed; canary smoke pending',
      failure_cause_code: 'smoke_timeout',
    });
    assert.deepEqual(captured[1].body.details, { failure_cause_code: 'smoke_timeout' });

    // 3. Clean success outcome -> details.failure_cause_code NOT forwarded
    await marrowCommit('key-1', 'https://api.example.test', {
      decision_id: 'dec-3',
      success: true,
      outcome: 'Deployed cleanly and verified',
      failure_cause_code: 'test_regression',
    });
    assert.equal(captured[2].body.details, undefined);

    // 4. Invalid failure_cause_code -> rejected before any network call
    for (const badCode of ['UPPER_CASE', 'has spaces', '1starts_with_digit', 'a', 'a'.repeat(41), 'bad-hyphen']) {
      await assert.rejects(
        () => marrowCommit('key-1', 'https://api.example.test', {
          decision_id: 'dec-4',
          success: false,
          outcome: 'Failed',
          failure_cause_code: badCode,
        }),
        /failure_cause_code/,
        `expected rejection for ${badCode}`,
      );
    }
    assert.equal(captured.length, 3, 'invalid failure_cause_code must fail before fetch');
  } finally {
    globalThis.fetch = originalFetch;
  }

  // 5. End-to-end MCP marrow_commit tool call forwards failure_cause_code and rejects invalid codes.
  const captureMock = `
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input));
  if (url.pathname === '/v1/agent/commit') {
    const body = JSON.parse(String(init.body || '{}'));
    return Response.json({ data: { committed: true, decision_id: body.decision_id, echoed_details: body.details ?? null } }, { status: 200 });
  }
  return Response.json({ error: 'not found' }, { status: 404 });
};
`;
  const { byId } = runMcpCalls([
    {
      name: 'marrow_commit',
      arguments: {
        decision_id: 'dec-mcp-1',
        success: false,
        outcome: 'Build failed on typecheck',
        failure_cause_code: 'build_failed',
      },
    },
    {
      name: 'marrow_commit',
      arguments: {
        decision_id: 'dec-mcp-2',
        success: false,
        outcome: 'Build failed',
        failure_cause_code: 'BAD-CODE',
      },
    },
  ], captureMock);

  const okReply = JSON.parse(byId.get(2).result.content[0].text);
  assert.deepEqual(okReply.echoed_details, { failure_cause_code: 'build_failed' });
  assert.equal(byId.get(3).error.code, -32602);
  assert.match(byId.get(3).error.message, /failure_cause_code/);
});
