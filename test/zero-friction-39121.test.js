'use strict';

const assert = require('node:assert/strict');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const { TOOLS, PRIMARY_TOOL_NAMES, CORE_TOOL_NAMES } = require('../dist/tool-catalog.js');
const { boundedTimeout } = require('../dist/request-reliability.js');
const { normalizeRuntimeResult } = require('../dist/runtime-contract.js');

const PRIMARY_TOOLS = [...PRIMARY_TOOL_NAMES];

function primaryToolProjection() {
  const gatedFeatures = new Map([
    ['marrow_workflow_gate', 'pre_action_risk_gates'],
    ['marrow_fleet_lessons', 'fleet_learning'],
  ]);
  const tools = PRIMARY_TOOLS.map((name) => {
    const planFeature = gatedFeatures.get(name) || null;
    return {
      name,
      state: planFeature ? 'upgrade_required' : 'entitled',
      always_available: planFeature === null,
      plan_feature: planFeature,
      minimum_plan: planFeature ? 'team' : null,
      owner_management_url: 'https://getmarrow.ai/account/#billing',
    };
  });
  return {
    profile: 'primary',
    current_plan: 'free',
    owner_management_url: 'https://getmarrow.ai/account/#billing',
    entitlement_evidence: {
      state: 'available',
      source: 'plan_entitlement_service',
      authoritative: true,
      authorizing: false,
    },
    counts: {
      total: tools.length,
      entitled: tools.filter((t) => t.state === 'entitled').length,
      upgrade_required: tools.filter((t) => t.state === 'upgrade_required').length,
      unavailable: 0,
    },
    tools,
  };
}

function upToDateClientUpdate(version = '3.9.121') {
  return {
    package: '@getmarrow/mcp',
    installed_version: version,
    latest_version: version,
    version_status: 'current',
    update_available: false,
    notification_state: 'none',
    metadata_status: 'accepted',
    automatic_detection: true,
    automatic_local_mutation: false,
    operator_approval_expected: true,
    update_command: 'npx @getmarrow/mcp@latest setup',
    auto_update_command: 'npx @getmarrow/install@latest update',
    verification_command: 'npx @getmarrow/install@latest doctor',
    owner_notice: null,
    agent_instruction: null,
  };
}

function runMcpCalls(calls, mockRoutes) {
  const home = mkdtempSync(join(tmpdir(), 'marrow-zf-39121-'));
  try {
    const mockPath = join(home, 'mock-fetch.cjs');
    const logPath = join(home, 'requests.json');
    writeFileSync(mockPath, `
const fs = require('node:fs');
const routes = ${JSON.stringify(mockRoutes)};
const seen = [];
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input));
  const method = String(init.method || 'GET').toUpperCase();
  seen.push({ method, pathname: url.pathname, search: url.search });
  fs.writeFileSync(${JSON.stringify(logPath)}, JSON.stringify(seen));
  const hit = routes[url.pathname] || routes[method + ' ' + url.pathname];
  if (!hit) return Response.json({ error: 'not found' }, { status: 404 });
  return Response.json(hit.body, { status: hit.status || 200 });
};
`);
    const rows = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      ...calls.map((c, idx) => ({ jsonrpc: '2.0', id: 2 + idx, method: 'tools/call', params: c })),
    ];
    const child = spawnSync(process.execPath, [join(__dirname, '..', 'dist', 'cli.js')], {
      env: {
        ...process.env,
        HOME: home,
        MARROW_API_KEY: 'fixture-zero-friction-key',
        MARROW_BASE_URL: 'https://api.example.test',
        MARROW_FLEET_AGENT_ID: 'agent-zf-test',
        MARROW_AUTO_ENROLL: 'false',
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
    try { requests = JSON.parse(readFileSync(logPath, 'utf8')); } catch { /* none */ }
    return { byId, requests };
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

test('3.9.121: catalog preserves exact 58/17/7 counts and trims primary tool descriptions', () => {
  assert.equal(TOOLS.length, 58);
  assert.equal(PRIMARY_TOOL_NAMES.size, 17);
  assert.equal(CORE_TOOL_NAMES.size, 7);

  const primary = TOOLS.filter((t) => PRIMARY_TOOL_NAMES.has(t.name));
  const descBytes = primary.reduce((sum, t) => sum + Buffer.byteLength(t.description), 0);
  assert.ok(descBytes < 2_500, `expected trimmed primary descriptions < 2500 B, got ${descBytes}`);

  const runtime = TOOLS.find((t) => t.name === 'marrow_agent_runtime');
  assert.equal(runtime.inputSchema.properties.verbose.type, 'boolean');
  assert.equal(runtime.inputSchema.properties.check_approval_receipt_id.type, 'string');
  assert.deepEqual(runtime.inputSchema.required, []);

  const status = TOOLS.find((t) => t.name === 'marrow_agent_status');
  assert.equal(status.inputSchema.properties.verbose.type, 'boolean');

  const brief = TOOLS.find((t) => t.name === 'marrow_decision_brief');
  assert.equal(brief.inputSchema.properties.verbose.type, 'boolean');
});

test('3.9.121: marrow_agent_status never duplicates the 17-tool array and compacts by default', () => {
  const availability = primaryToolProjection();
  const routes = {
    '/v1/analytics/agent-status': {
      body: {
        data: {
          health: 'healthy',
          connected: true,
          summary: 'Marrow is active.',
          authorization_state: 'status_only_non_authorizing',
          client_update: upToDateClientUpdate(),
        },
      },
    },
    '/v1/agent/context': {
      body: { data: { primary_tool_availability: availability } },
    },
  };

  const { byId } = runMcpCalls([
    { name: 'marrow_agent_status', arguments: {} },
    { name: 'marrow_agent_status', arguments: { verbose: true } },
  ], routes);

  const compactText = byId.get(2).result.content[0].text;
  const verboseText = byId.get(3).result.content[0].text;
  const compact = JSON.parse(compactText);
  const verbose = JSON.parse(verboseText);

  // Default compact status: no 17-tool array anywhere, no silent client_update.
  assert.equal(Object.hasOwn(compact.primary_tool_availability, 'tools'), false);
  assert.deepEqual(compact.primary_tool_availability, {
    profile: 'primary',
    current_plan: 'free',
    counts: availability.counts,
  });
  assert.equal(Object.hasOwn(compact.mcp_tool_profile.backend_entitlement_projection.primary_tool_availability, 'tools'), false);
  assert.equal(compact.mcp_tool_profile.backend_entitlement_projection.evidence_state, 'available');
  assert.equal(compact.mcp_tool_profile.backend_entitlement_projection.authoritative, true);
  assert.deepEqual(compact.mcp_tool_profile.backend_entitlement_projection.counts, availability.counts);
  assert.equal('client_update' in compact, false);
  assert.ok(Buffer.byteLength(compactText) < 2_000, `expected compact status < 2 KB, got ${Buffer.byteLength(compactText)} B`);

  // Verbose status: top-level primary_tool_availability keeps tools[], backend_entitlement_projection NEVER duplicates tools[].
  assert.equal(verbose.primary_tool_availability.tools.length, 17);
  assert.equal(Object.hasOwn(verbose.mcp_tool_profile.backend_entitlement_projection.primary_tool_availability, 'tools'), false);
  assert.equal(verbose.client_update.version_status, 'current');
  assert.ok(Buffer.byteLength(compactText) < Buffer.byteLength(verboseText) * 0.45);
});

test('3.9.121: marrow_agent_status keeps client_update when update_available is true', () => {
  const routes = {
    '/v1/analytics/agent-status': {
      body: {
        data: {
          health: 'healthy',
          client_update: {
            ...upToDateClientUpdate('3.9.120'),
            latest_version: '3.9.121',
            version_status: 'behind',
            update_available: true,
            notification_state: 'recommended',
          },
        },
      },
    },
    '/v1/agent/context': { body: { data: {} } },
  };
  const { byId } = runMcpCalls([{ name: 'marrow_agent_status', arguments: {} }], routes);
  const payload = JSON.parse(byId.get(2).result.content[0].text);
  assert.equal(payload.client_update.update_available, true);
  assert.equal(payload.client_update.latest_version, '3.9.121');
});

test('3.9.121: marrow_agent_runtime compacts plumbing, renames oh_shit_brief to risk_brief, compacts owner_approval, and rewrites HTTP paths', () => {
  const recorded = JSON.parse(readFileSync(join(__dirname, 'fixtures', 'f2-recorded-force-push.json'), 'utf8'));
  const fixtureData = {
    ...recorded.runtime.data,
    exact_next_action: 'Request link via POST /v1/agent/gate-receipts/gate-hold-77/approval-link and poll GET /v1/agent/gate-receipts/gate-hold-77/owner-approval before retrying.',
    completion_contract: {
      ...recorded.runtime.data.completion_contract,
      owner_approval: {
        mode: 'ordinary_non_arbitrated',
        proof_path: null,
        proof_shape: null,
        dashboard_receipt_required: false,
        trusted_completion_receipt_required: true,
        receipt_field: 'owner_approval_receipt_id',
        approval_endpoint: '/v1/dashboard/enforcement/owner-approval',
        approval_authority: 'host_operator_or_dashboard_owner',
        approval_status_endpoint: '/v1/agent/gate-receipts/gate-hold-77/owner-approval',
        approval_status_poll_after_ms: 5000,
        host_approval_endpoint: '/v1/agent/gate-receipts/gate-hold-77/host-approval',
        host_approval_accepted: true,
        host_approval_trust: 'client_attested',
        approval_categories: ['production_deploy'],
        verified_approval_required: false,
        verified_approval_categories: [],
      },
    },
  };

  // Also verify normalizeRuntimeResult itself renames oh_shit_brief -> risk_brief.
  const normalized = normalizeRuntimeResult(fixtureData);
  assert.equal('oh_shit_brief' in normalized, false);
  assert.equal(normalized.risk_brief.headline, recorded.runtime.data.oh_shit_brief.headline);

  const routes = {
    '/v1/agent/runtime': { body: { data: fixtureData } },
  };
  const { byId } = runMcpCalls([
    { name: 'marrow_agent_runtime', arguments: { action: 'git push --force origin main', type: 'deploy' } },
    { name: 'marrow_agent_runtime', arguments: { action: 'git push --force origin main', type: 'deploy', verbose: true } },
  ], routes);

  const compactText = byId.get(2).result.content[0].text;
  const verboseText = byId.get(3).result.content[0].text;
  const compact = JSON.parse(compactText);
  const verbose = JSON.parse(verboseText);

  // Zero profanity in both compact and verbose responses.
  assert.equal(compactText.includes('oh_shit'), false);
  assert.equal(verboseText.includes('oh_shit'), false);
  assert.equal(compact.risk_brief.headline, recorded.runtime.data.oh_shit_brief.headline);
  assert.equal(verbose.risk_brief.headline, recorded.runtime.data.oh_shit_brief.headline);

  // Redundant nested exact_next_action removed in compact mode.
  assert.equal('exact_next_action' in compact.risk_brief, false);
  assert.equal('before_you_act' in compact.risk_brief, false);
  assert.equal('exact_next_action' in compact.policy_mode, false);

  // Internal plumbing omitted in compact mode, preserved in verbose mode.
  for (const key of ['latency_budget', 'performance', 'capacity_guidance', 'failure_mode', 'plan_access', 'identified_workflow', 'client_update']) {
    assert.equal(key in compact, false, `compact runtime should omit ${key}`);
  }
  assert.ok(verbose.latency_budget);
  assert.ok(verbose.performance);
  assert.ok(verbose.client_update);

  // owner_approval compacted to non-null actionable fields in compact mode.
  assert.equal('proof_path' in compact.completion_contract.owner_approval, false);
  assert.equal('approval_endpoint' in compact.completion_contract.owner_approval, false);
  assert.equal('verified_approval_categories' in compact.completion_contract.owner_approval, false);
  assert.equal(compact.completion_contract.owner_approval.mode, 'ordinary_non_arbitrated');
  assert.deepEqual(compact.completion_contract.owner_approval.approval_categories, ['production_deploy']);

  // Raw HTTP gate-receipt paths rewritten to MCP tool calls.
  assert.equal(compact.exact_next_action.includes('/v1/agent/gate-receipts/'), false);
  assert.match(compact.exact_next_action, /marrow_agent_runtime\(\{ action: "\.\.\.", request_owner_link: true \}\)/);
  assert.match(compact.exact_next_action, /marrow_agent_runtime\(\{ check_approval_receipt_id: "gate-hold-77" \}\)/);

  // Compact payload dramatically smaller than verbose (< 3.5 KB and < 35% of verbose).
  assert.ok(Buffer.byteLength(compactText) < 3_500, `expected compact runtime < 3500 B, got ${Buffer.byteLength(compactText)} B`);
  assert.ok(Buffer.byteLength(compactText) < Buffer.byteLength(verboseText) * 0.35);
});

test('3.9.121: marrow_agent_runtime({ check_approval_receipt_id }) polls owner-approval directly over MCP without creating a new decision', () => {
  const routes = {
    'GET /v1/agent/gate-receipts/gate-held-123/owner-approval': {
      body: {
        data: {
          gate_receipt_id: 'gate-held-123',
          decision_id: 'dec-123',
          state: 'approved',
          gate_decision: 'review_required',
          owner_approval_receipt_id: 'oar-999',
          decided_at: '2026-12-08T14:50:00.000Z',
          approval_source: 'approval_link',
          approval_trust: 'verified_owner',
          approval_answered_by: 'account_owner',
          expires_at: null,
          terminal: true,
          retryable: false,
          poll_after_ms: null,
          exact_next_action: 'Proceed and commit with gate_receipt_id gate-held-123.',
        },
      },
    },
  };

  const { byId, requests } = runMcpCalls([
    { name: 'marrow_agent_runtime', arguments: { check_approval_receipt_id: 'gate-held-123' } },
    { name: 'marrow_agent_runtime', arguments: { check_approval_receipt_id: 'gate-missing-404' } },
    { name: 'marrow_agent_runtime', arguments: { check_approval_receipt_id: '../evil/path' } },
  ], routes);

  const found = JSON.parse(byId.get(2).result.content[0].text);
  assert.equal(found.ok, true);
  assert.equal(found.found, true);
  assert.equal(found.gate_receipt_id, 'gate-held-123');
  assert.equal(found.state, 'approved');
  assert.equal(found.owner_approval_receipt_id, 'oar-999');
  assert.equal(found.terminal, true);
  assert.equal('expires_at' in found, false, 'null fields omitted in compact check');

  const notFound = JSON.parse(byId.get(3).result.content[0].text);
  assert.equal(notFound.ok, true);
  assert.equal(notFound.found, false);
  assert.equal(notFound.state, 'not_found');

  // Path-traversal ID rejected before any network call.
  const invalidReply = byId.get(4);
  assert.ok(invalidReply.error || invalidReply.result?.isError);
  assert.deepEqual(
    requests.map((r) => `${r.method} ${r.pathname}`),
    [
      'GET /v1/agent/gate-receipts/gate-held-123/owner-approval',
      'GET /v1/agent/gate-receipts/gate-missing-404/owner-approval',
    ],
  );
});

test('3.9.121: /v1/agent/audit/bundle uses 8_000 ms timeout matching /v1/agent/commit', () => {
  const prev = process.env.MARROW_REQUEST_TIMEOUT_MS;
  delete process.env.MARROW_REQUEST_TIMEOUT_MS;
  try {
    assert.equal(boundedTimeout('https://api.getmarrow.ai/v1/agent/audit/bundle'), 8_000);
    assert.equal(boundedTimeout('https://api.getmarrow.ai/v1/agent/audit/bundle?limit=50'), 8_000);
    assert.equal(boundedTimeout('https://api.getmarrow.ai/v1/agent/commit'), 8_000);
    assert.equal(boundedTimeout('https://api.getmarrow.ai/v1/agent/status'), 4_000);
  } finally {
    if (prev !== undefined) process.env.MARROW_REQUEST_TIMEOUT_MS = prev;
  }
});

test('3.9.121: marrow_decision_brief filters zero-rate account_history failures and omits silent client_update by default', () => {
  const routes = {
    '/v1/analytics/decision-brief': {
      body: {
        data: {
          summary: 'Deploy brief',
          risk: {
            level: 'medium',
            reasons: [],
            similar_failures: [
              { decision_type: 'account_history', failures: 6, failure_rate: 0 },
              { decision_type: 'deploy', failures: 2, failure_rate: 0.25 },
            ],
          },
          client_update: upToDateClientUpdate(),
        },
      },
    },
  };

  const { byId } = runMcpCalls([
    { name: 'marrow_decision_brief', arguments: { action: 'deploy worker' } },
    { name: 'marrow_decision_brief', arguments: { action: 'deploy worker', verbose: true } },
  ], routes);

  const compact = JSON.parse(byId.get(2).result.content[0].text);
  const verbose = JSON.parse(byId.get(3).result.content[0].text);

  assert.deepEqual(compact.risk.similar_failures, [{ decision_type: 'deploy', failures: 2, failure_rate: 0.25 }]);
  assert.equal('client_update' in compact, false);
  assert.deepEqual(verbose.risk.similar_failures, [{ decision_type: 'deploy', failures: 2, failure_rate: 0.25 }]);
  assert.equal(verbose.client_update.version_status, 'current');
});
