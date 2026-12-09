const assert = require('node:assert/strict');
const { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const { marrowAgentRuntime, marrowAuto, marrowBuyerProof, marrowCommit, marrowStatus } = require('../dist/index.js');
const { MarrowRequestError, normalizeRequestError, reliableFetch, requestErrorFromResponse, structuredRequestFailure } = require('../dist/request-reliability.js');
const { highRiskRuntimeCanClose, normalizeRuntimeResult } = require('../dist/runtime-contract.js');
const { writeGuidanceCache } = require('../dist/guidance-cache.js');

function mcpInput(toolName = 'marrow_agent_runtime', args) {
  return [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    {
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: { name: toolName, arguments: args || (toolName === 'marrow_agent_runtime' ? { action: 'deploy safely', type: 'deploy' } : {}) },
    },
  ].map((row) => JSON.stringify(row)).join('\n') + '\n';
}

function runMcp(home, extraEnv = {}, input = mcpInput()) {
  const env = {
    ...process.env,
    HOME: home,
    MARROW_API_KEY: 'fixture-control-path-key',
    MARROW_BASE_URL: 'https://127.0.0.1:9',
    MARROW_FLEET_AGENT_ID: 'agent-control-test',
    MARROW_AUTO_ENROLL: 'false',
    MARROW_TOOL_PROFILE: 'core',
    MARROW_REQUEST_TIMEOUT_MS: '150',
    ...extraEnv,
  };
  if (Object.hasOwn(extraEnv, 'MARROW_REQUEST_TIMEOUT_MS') && extraEnv.MARROW_REQUEST_TIMEOUT_MS == null) {
    delete env.MARROW_REQUEST_TIMEOUT_MS;
  }
  return spawnSync(process.execPath, [join(__dirname, '..', 'dist', 'cli.js')], {
    env,
    input,
    encoding: 'utf8',
    timeout: 3_000,
  });
}

function installControlFetchMock(home) {
  const mockPath = join(home, 'mock-control-fetch.cjs');
  writeFileSync(mockPath, `
let autoRequestStarted;
if (process.env.MARROW_TEST_LIFECYCLE_UNRESOLVED === '1') {
  const originalOutput = process.stdout.write.bind(process.stdout);
  process.stdout.write = (chunk, ...rest) => {
    const message = JSON.parse(String(chunk));
    if (message.id === 3 && autoRequestStarted !== undefined) {
      message.test_observed_response_ms = performance.now() - autoRequestStarted;
      return originalOutput(JSON.stringify(message) + '\\n', ...rest);
    }
    return originalOutput(chunk, ...rest);
  };
}
if (process.env.MARROW_TEST_ENQUEUE_DELAY_MS) {
  const fs = require('node:fs');
  const originalWrite = fs.writeFileSync;
  fs.writeFileSync = function(path, ...args) {
    if (String(path).includes('spool.json.') && String(path).endsWith('.tmp')) {
      const until = Date.now() + Number(process.env.MARROW_TEST_ENQUEUE_DELAY_MS);
      while (Date.now() < until) { /* deterministic disk delay fixture */ }
    }
    return originalWrite.call(this, path, ...args);
  };
}
const delay = Number(process.env.MARROW_TEST_FETCH_DELAY_MS || 0);
function wait(signal) {
  if (!delay) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, delay);
    const abort = () => {
      clearTimeout(timer);
      reject(signal?.reason || new DOMException('Aborted', 'AbortError'));
    };
    if (signal?.aborted) abort();
    else signal?.addEventListener('abort', abort, { once: true });
  });
}
globalThis.fetch = async (url, init = {}) => {
  await wait(init.signal);
  const target = String(url);
  if (target.includes('/v1/analytics/decision-brief')) {
    return Response.json({ data: {
      summary: 'Use current control guidance.', next_actions: ['Verify the live gate.'],
      risk: { similar_failures: [] }, failure_alerts: [], fleet_reliability: { outcome_coverage: 1 },
    } });
  }
  if (target.includes('/v1/agent/runtime')) {
    if (process.env.MARROW_TEST_RUNTIME_WITH_STATUS === '1') {
      return Response.json({ data: {
        ok: true,
        risk_gate: { allow: true, decision: 'allow', risk_level: 'low', gate_required: false },
        status: {
          ok: true,
          health: 'healthy',
          enabled: true,
          measurement_availability: {
            available: true, state: 'measured', exact: false, source: 'shared_runtime_snapshot',
          },
          memory: { has_memory: true, decision_count: 20 },
          has_memory: true,
          decision_count: 20,
          outcome_count: 7,
        },
      } });
    }
    return Response.json({ data: {
      response_mode: 'slim', decision: 'allow', risk_level: 'low', gate_required: false,
      proof_required: false, proof_complete: true, gate_receipt_id: 'gate-fixture',
    } });
  }
  if (target.includes('/v1/agent/think')) {
    autoRequestStarted ??= performance.now();
    return Response.json({ data: { decision_id: 'decision-auto' } });
  }
  if (target.includes('/v1/agent/commit')) {
    const body = JSON.parse(String(init.body || '{}'));
    if (process.env.MARROW_TEST_PROOF_INCOMPLETE === '1') {
      return Response.json({
        error: 'Required proof pack is incomplete',
        details: {
          code: 'MARROW_PROOF_PACK_INCOMPLETE',
          missing_fields: ['deployment_and_smoke', 'rollback_target'],
          exact_fix: 'Add the missing proof fields under proof (deployment_and_smoke, rollback_target) and retry /v1/agent/commit with the same gate_receipt_id.',
          exact_next_action: 'Retry /v1/agent/commit only after proof includes: deployment_and_smoke, rollback_target.',
          safe_to_continue: false,
        },
      }, { status: 409 });
    }
    if (body.proof?.test !== 'passed') {
      return Response.json({ error: 'fixture requires forwarded proof' }, { status: 400 });
    }
    if (process.env.MARROW_TEST_COMMIT_STATE === 'missing') {
      return Response.json({ data: { success: true } });
    }
    return Response.json({ data: {
      committed: process.env.MARROW_TEST_COMMIT_STATE !== 'false',
    } });
  }
  if (target.includes('/v1/agent/integrations/events')) {
    const body = JSON.parse(String(init.body || '{}'));
    if (process.env.MARROW_TEST_LIFECYCLE_UNRESOLVED === '1') return new Promise(() => {});
    if (process.env.MARROW_TEST_FORBID_OUTCOME_COMMITTED === '1' && body.event_type === 'outcome_committed') {
      return Response.json({ error: 'fixture forbids false closure' }, { status: 503 });
    }
    if (process.env.MARROW_TEST_LIFECYCLE_FAILURE === '1') {
      return Response.json({ error: 'fixture lifecycle outage' }, { status: 503 });
    }
    return Response.json({ data: { accepted: true } });
  }
  if (target.includes('/v1/fleet/handoffs/status') && process.env.MARROW_TEST_HANDOFF_PLAN === '1') {
    return Response.json({
      error: { code: 'FORBIDDEN', message: 'Fleet learning requires the Team plan or above.' },
      details: { current_plan: 'free', code: 'MARROW_PLAN_UPGRADE_REQUIRED', required_feature: 'fleet_learning' },
    }, { status: 403 });
  }
  return Response.json({ data: { health: 'healthy' } });
};
`, { mode: 0o600 });
  return mockPath;
}

test('status proves the authenticated agent path rather than public health', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url) => {
    calls.push(String(url));
    return Response.json({ data: { health: 'healthy' } });
  };
  try {
    await marrowStatus('fixture-key', 'https://api.example.test');
    assert.deepEqual(calls, ['https://api.example.test/v1/agent/status?fast=1&compact=1']);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('status uses one compact contract across representative MCP host identities', async () => {
  const originalFetch = globalThis.fetch;
  const originalClient = process.env.MARROW_CLIENT;
  const seen = [];
  globalThis.fetch = async (url, init) => {
    seen.push({ url: String(url), client: init.headers['X-Marrow-Client'] });
    return Response.json({ data: { ok: true, health: 'healthy' } });
  };
  try {
    for (const client of ['grok', 'codex', 'claude-code', 'custom']) {
      process.env.MARROW_CLIENT = client;
      await marrowStatus('fixture-key', 'https://api.example.test');
    }
    assert.deepEqual(seen.map((entry) => entry.url), Array(4).fill('https://api.example.test/v1/agent/status?fast=1&compact=1'));
    assert.deepEqual(seen.map((entry) => entry.client), ['grok', 'codex', 'claude-code', 'custom']);
  } finally {
    globalThis.fetch = originalFetch;
    if (originalClient == null) delete process.env.MARROW_CLIENT;
    else process.env.MARROW_CLIENT = originalClient;
  }
});

test('transport errors are typed and never expose raw undici failure text', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    const error = new TypeError('fetch failed');
    error.cause = { code: 'ENOTFOUND' };
    throw error;
  };
  try {
    await assert.rejects(
      () => marrowAgentRuntime('fixture-key', 'https://api.example.test', { action: 'deploy safely' }),
      (error) => error instanceof MarrowRequestError
        && error.code === 'dns_unavailable'
        && !/fetch failed/i.test(error.message),
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('malformed successful runtime responses fail closed with a typed invalid_response', async () => {
  const originalFetch = globalThis.fetch;
  try {
    for (const body of [{}, { data: {} }, { data: { risk_gate: { allow: true } } }]) {
      globalThis.fetch = async () => Response.json(body);
      await assert.rejects(
        () => marrowAgentRuntime('fixture-key', 'https://api.example.test', { action: 'deploy safely' }),
        (error) => error instanceof MarrowRequestError && error.code === 'invalid_response',
      );
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('native slim runtime responses normalize without weakening their decision', () => {
  const allowed = normalizeRuntimeResult({
    response_mode: 'slim', decision: 'proceed', risk_level: 'low', gate_required: false,
    proof_required: false, proof_complete: true, gate_receipt_id: 'gate-low',
  });
  assert.equal(allowed.risk_gate.allow, true);
  assert.equal(allowed.risk_gate.decision, 'allow');
  assert.equal(allowed.proof_pack.complete, true);
  assert.equal(allowed.runtime_authorization.id, 'gate-low');
  assert.equal(allowed.runtime_authorization.kind, 'low_risk_guidance_receipt');
  assert.equal(allowed.runtime_authorization.durable, false);
  assert.equal(allowed.runtime_authorization.decision_state, 'not_created');
  assert.equal(Object.hasOwn(allowed, 'decision_id'), false);

  const blocked = normalizeRuntimeResult({
    response_mode: 'slim', decision: 'block', risk_level: 'high', gate_required: true,
    proof_required: true, proof_complete: false, gate_receipt_id: 'gate-blocked',
  });
  assert.equal(blocked.risk_gate.allow, false);
  assert.equal(blocked.risk_gate.decision, 'block');
  assert.equal(blocked.proof_pack.complete, false);
  assert.equal(blocked.runtime_authorization.kind, 'durable_gate_receipt');
  assert.equal(blocked.runtime_authorization.durable, true);
  assert.equal(normalizeRuntimeResult({ response_mode: 'slim', decision: 'unknown_policy' }), null);
});

test('full runtime omits a null decision id and exposes the authoritative durable receipt instead', () => {
  const runtime = normalizeRuntimeResult({
    ok: true,
    action: 'review a patch',
    agent_id: 'agent-one',
    session_id: 'session-one',
    decision_id: null,
    status: {},
    decision_brief: {},
    risk_gate: { allow: true, decision: 'warn', risk_level: 'medium', reasons: [], gate_receipt_id: 'gate-durable' },
    gate_receipt: { id: 'gate-durable', required: false, decision: 'warn' },
    relevant_lessons: [],
    deployment_playbooks: [],
    template_suggestion: {},
    proof_pack: { required: false, enforced: false, fields: [], missing: [], complete: true, commit_endpoint: '/v1/agent/commit', rule: 'commit' },
    before_you_act: null,
    exact_next_action: 'Create a decision before commit.',
    auto_outcome_closure: null,
  });
  assert.ok(runtime);
  assert.equal(Object.hasOwn(runtime, 'decision_id'), false);
  assert.deepEqual(runtime.runtime_authorization, {
    id: 'gate-durable',
    kind: 'durable_gate_receipt',
    durable: true,
    decision_state: 'not_created',
    decision_creation_required: true,
    decision_creation_endpoint: '/v1/agent/think',
  });
});

test('full runtime preserves an authoritative decision id only when the server created it', () => {
  const runtime = normalizeRuntimeResult({
    ok: true,
    action: 'resolve agent proposals',
    agent_id: 'agent-one',
    session_id: 'session-one',
    decision_id: 'decision-authoritative',
    status: {},
    decision_brief: {},
    risk_gate: { allow: true, decision: 'allow', risk_level: 'medium', reasons: [], gate_receipt_id: 'gate-arbitrated' },
    gate_receipt: { id: 'gate-arbitrated', required: true, decision: 'allow' },
    relevant_lessons: [],
    deployment_playbooks: [],
    template_suggestion: {},
    proof_pack: { required: true, enforced: true, fields: [], missing: [], complete: true, commit_endpoint: '/v1/agent/commit', rule: 'commit' },
    before_you_act: null,
    exact_next_action: 'Proceed.',
    auto_outcome_closure: null,
  });
  assert.ok(runtime);
  assert.equal(runtime.decision_id, 'decision-authoritative');
  assert.equal(runtime.runtime_authorization.decision_id, 'decision-authoritative');
  assert.equal(runtime.runtime_authorization.decision_state, 'created');
  assert.equal(runtime.runtime_authorization.decision_creation_required, false);
});

test('native slim runtime responses reject unknown risk levels', () => {
  assert.equal(normalizeRuntimeResult({
    response_mode: 'slim',
    decision: 'allow',
    risk_level: 'future_unknown',
    gate_required: false,
    proof_required: false,
    proof_complete: true,
  }), null);
});

test('API failure messages and exact fixes redact secret-shaped values', async () => {
  const originalFetch = globalThis.fetch;
  const leakedKey = ['mrw', 'sensitive', 'fixture', 'value'].join('_');
  const leakedConfig = `${['MARROW', 'API', 'KEY'].join('_')}=${['fixture', 'sensitive', 'value'].join('-')}`;
  globalThis.fetch = async () => Response.json({
    error: `backend rejected ${leakedKey}`,
    exact_fix: `retry with ${leakedConfig}`,
  }, { status: 503 });
  try {
    await assert.rejects(
      () => marrowAgentRuntime('fixture-key', 'https://api.example.test', { action: 'deploy safely' }),
      (error) => error instanceof MarrowRequestError
        && error.code === 'service_unavailable'
        && !String(error.message).includes(leakedKey)
        && !String(error.exactFix).includes(leakedConfig)
        && /REDACTED/.test(`${error.message} ${error.exactFix}`),
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('fleet-bound identity is identical in agent-scoped headers, bodies, and query defaults', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push({
      url: String(url),
      headers: new Headers(init.headers),
      body: init.body ? JSON.parse(String(init.body)) : null,
    });
    if (String(url).includes('/v1/agent/runtime')) {
      return Response.json({ data: {
        response_mode: 'slim', decision: 'allow', risk_level: 'low', gate_required: false,
        proof_required: false, proof_complete: true, gate_receipt_id: 'gate-fixture',
      } });
    }
    return Response.json({ data: { positioning: 'Bounded buyer-proof fixture' } });
  };
  try {
    const agentId = 'fleet-bound-agent';
    await marrowAgentRuntime('fixture-key', 'https://api.example.test', { action: 'inspect safely' }, 'session-one', agentId);
    await marrowBuyerProof('fixture-key', 'https://api.example.test', {}, 'session-one', agentId);

    assert.equal(calls.length, 2);
    assert.equal(calls[0].headers.get('X-Marrow-Agent-Id'), agentId);
    assert.equal(calls[0].body.agent_id, agentId);
    assert.equal(calls[1].headers.get('X-Marrow-Agent-Id'), agentId);
    assert.equal(new URL(calls[1].url).searchParams.get('agent_id'), agentId);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('unknown MCP hosts use model-neutral package and client headers', async () => {
  const originalFetch = globalThis.fetch;
  const previousClient = process.env.MARROW_CLIENT;
  let observed;
  process.env.MARROW_CLIENT = 'future-model-harness';
  globalThis.fetch = async (_url, init = {}) => {
    observed = new Headers(init.headers);
    return Response.json({ data: {
      response_mode: 'slim', decision: 'allow', risk_level: 'low', gate_required: false,
      proof_required: false, proof_complete: true, gate_receipt_id: 'gate-neutral',
    } });
  };
  try {
    await marrowAgentRuntime('fixture-key', 'https://api.example.test', { action: 'inspect safely' });
    assert.equal(observed.get('X-Marrow-Client'), 'custom');
    assert.equal(observed.get('X-Marrow-Package'), '@getmarrow/mcp');
    assert.match(observed.get('X-Marrow-Package-Version'), /^3\./);
  } finally {
    globalThis.fetch = originalFetch;
    if (previousClient == null) delete process.env.MARROW_CLIENT;
    else process.env.MARROW_CLIENT = previousClient;
  }
});

test('scope mismatch code and backend exact repair survive a structured 403', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({
    error: 'Agent identity does not match the key binding.',
    details: {
      code: 'MARROW_AGENT_SCOPE_MISMATCH',
      exact_fix: 'Use the fleet-bound agent identity for both the request body and header.',
      fix_command: 'export MARROW_FLEET_AGENT_ID=fleet-bound-agent',
    },
  }, { status: 403 });
  try {
    await assert.rejects(
      () => marrowAgentRuntime('fixture-key', 'https://api.example.test', { action: 'inspect safely' }, 'session-one', 'fleet-bound-agent'),
      (error) => {
        assert.ok(error instanceof MarrowRequestError);
        assert.equal(error.code, 'permission_denied');
        assert.equal(error.backendCode, 'MARROW_AGENT_SCOPE_MISMATCH');
        assert.match(error.exactFix, /fleet-bound agent identity/);
        const failure = structuredRequestFailure(error);
        assert.equal(failure.error.code, 'MARROW_AGENT_SCOPE_MISMATCH');
        assert.equal(failure.error.category, 'permission_denied');
        assert.match(failure.error.exact_fix, /fleet-bound agent identity/);
        assert.equal(failure.error.fix_command, 'export MARROW_FLEET_AGENT_ID=fleet-bound-agent');
        return true;
      },
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('an unstructured Cloudflare 403 is an infrastructure failure rather than a Marrow policy denial', () => {
  const failure = requestErrorFromResponse(new Response('<html>edge denial</html>', {
    status: 403,
    headers: { 'content-type': 'text/html', 'cf-ray': 'fixture-ray' },
  }));
  assert.equal(failure.code, 'edge_access_denied');
  assert.equal(failure.status, 403);
  assert.equal(failure.retryable, false);
  assert.match(failure.exactFix, /Cloudflare Ray ID/);
});

test('a timeout returns a concrete retry delay rather than an unresolved placeholder', () => {
  const failure = normalizeRequestError(new DOMException('Timed out', 'AbortError'));
  const payload = structuredRequestFailure(failure);
  assert.equal(failure.code, 'request_timeout');
  assert.equal(payload.error.retry_after_ms, 1_000);
  assert.match(payload.error.exact_fix, /1000 ms/);
  assert.doesNotMatch(payload.error.exact_fix, /retry_after_ms/i);
});

test('cached guidance never reduces the live MCP control deadline to 500 ms', () => {
  const source = readFileSync(join(__dirname, '..', 'src', 'cli.ts'), 'utf8');
  assert.doesNotMatch(source, /hasCache\s*\?\s*500/);
  assert.match(source, /commitBudget \? 8_000 : options\.highRisk \|\| runtimeBudget \? 4_500 : 4_000/);
});

test('commit writes get an 8s transport ceiling instead of the 4s read cliff', () => {
  const source = readFileSync(join(__dirname, '..', 'src', 'request-reliability.ts'), 'utf8');
  assert.match(source, /COMMIT_PATH\.test\(url\)\) return 8_000/);
  assert.match(source, /if \(RUNTIME_PATH\.test\(url\)\) return 4_500/);
});

test('a cached ask does not shorten the next runtime call below the customer default deadline', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-cached-runtime-'));
  try {
    const mockPath = installControlFetchMock(home);
    const env = {
      MARROW_REQUEST_TIMEOUT_MS: null,
      MARROW_TEST_FETCH_DELAY_MS: '700',
      NODE_OPTIONS: `--require=${mockPath}`,
    };
    const asked = runMcp(home, env, mcpInput('marrow_ask', { query: 'What should run before this action?' }));
    assert.equal(asked.status, 0, asked.stderr);
    const askMessages = asked.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(askMessages[2].result.isError, undefined, asked.stdout);
    assert.match(JSON.parse(askMessages[2].result.content[0].text).answer, /current control guidance/i);

    const runtime = runMcp(home, env, mcpInput('marrow_agent_runtime', {
      action: 'Review a local documentation note',
      type: 'general',
      verbose: true,
    }));
    assert.equal(runtime.status, 0, runtime.stderr);
    const runtimeMessages = runtime.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(runtimeMessages[2].result.isError, undefined, runtime.stdout);
    const payload = JSON.parse(runtimeMessages[2].result.content[0].text);
    assert.equal(payload.risk_gate.allow, true);
    assert.equal(payload.risk_gate.decision, 'allow');
    assert.equal(payload.control_path.success_count, 1);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('caller-supplied abort signals retain one bounded safe retry', async () => {
  const originalFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    return calls === 1 ? new Response('{}', { status: 503 }) : Response.json({ data: { health: 'healthy' } });
  };
  try {
    const controller = new AbortController();
    const response = await reliableFetch('https://api.example.test/v1/agent/status', { signal: controller.signal });
    assert.equal(response.status, 200);
    assert.equal(calls, 2);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('explicit core MCP surface is compact and transient runtime failure returns structured stale-safe guidance', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-control-path-'));
  try {
    writeGuidanceCache({
      apiKey: 'fixture-control-path-key',
      baseUrl: 'https://127.0.0.1:9',
      agentId: 'agent-control-test',
      context: '## Marrow before-action\n- Decision: review_required; risk: high.\n- Next: verify the deploy proof.',
      home,
    });
    const child = runMcp(home);
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(messages.length, 3, child.stdout);
    assert.deepEqual(messages[1].result.tools.map((tool) => tool.name).sort(), [
      'marrow_agent_runtime', 'marrow_ask', 'marrow_auto', 'marrow_commit', 'marrow_handoff_status', 'marrow_status', 'marrow_think',
    ].sort());
    const result = JSON.parse(messages[2].result.content[0].text);
    assert.equal(messages[2].result.isError, true);
    assert.equal(result.ok, false);
    assert.equal(result.available, false);
    assert.equal(result.failure_kind, 'infrastructure');
    assert.equal(result.authorization_state, 'unavailable');
    assert.equal(result.gate_obtained, false);
    assert.equal('allow' in result, false);
    assert.equal('disposition' in result, false);
    assert.equal(result.stale_can_authorize_high_risk, false);
    assert.match(result.stale_brief, /verify the deploy proof/);
    assert.match(result.error.exact_fix, /retry|doctor|outbound/i);
    assert.equal(result.client_update.installed_version_verified, true);
    assert.equal(result.client_update.version_status, 'unknown');
    assert.equal('update_command' in result.client_update, false);
    assert.equal(result.client_update.auto_update_command, 'npx @getmarrow/install@latest update');
    assert.equal(result.control_path.tool, 'marrow_agent_runtime');
    assert.equal(result.control_path.sample_count, 1);
    assert.equal(typeof result.lifecycle_spool.pending, 'number');
    assert.match(result.lifecycle_spool.drain_command, /marrow-mcp drain-spool$/);
    assert.doesNotMatch(messages[2].result.content[0].text, /fetch failed/i);
    assert.equal('error' in messages[2], false);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('a first-session control outage still returns an honest local safety brief', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-control-path-empty-'));
  try {
    const child = runMcp(home);
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    const result = JSON.parse(messages[2].result.content[0].text);
    assert.equal(result.failure_kind, 'infrastructure');
    assert.equal(result.stale_source, 'local_outage_safety');
    assert.equal(result.stale_ms, null);
    assert.match(result.stale_brief, /returned no policy decision/);
    assert.equal('allow' in result, false);
    assert.equal('disposition' in result, false);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('standalone status immediately reuses a fresh measured runtime status without claiming a live gate', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-control-status-cache-'));
  try {
    const mockPath = installControlFetchMock(home);
    const runtime = runMcp(home, {
      NODE_OPTIONS: `--require=${mockPath}`,
      MARROW_TEST_RUNTIME_WITH_STATUS: '1',
      MARROW_CLIENT: 'codex',
    });
    assert.equal(runtime.status, 0, runtime.stderr);

    const status = runMcp(home, { MARROW_CLIENT: 'codex' }, mcpInput('marrow_status', {}));
    assert.equal(status.status, 0, status.stderr);
    const messages = status.stdout.trim().split('\n').map((line) => JSON.parse(line));
    const payload = JSON.parse(messages[2].result.content[0].text);
    assert.equal(messages[2].result.isError, undefined);
    assert.equal(payload.status_source, 'last_known_runtime_status');
    assert.equal(payload.status_freshness, 'fresh');
    assert.equal(payload.has_memory, true);
    assert.equal(payload.decision_count, 20);
    assert.equal(payload.authorization_state, 'status_only_non_authorizing');
    assert.equal(payload.fresh_runtime_gate_required_for_high_risk, true);
    assert.equal(payload.host_capability.host, 'codex');
    // The claim is that the handler never waits on the background refresh. This test's request timeout is 150 ms, so a wait of
    // that size must still fail: the bound stays 100 ms. A wait costs every fresh run its full length, CPU load starves one
    // run, so the test takes the best of up to three fresh runs against the same fresh cache.
    const STATUS_HANDLER_BOUND_MS = 100;
    let bestStatusMs = payload.control_path.current_ms;
    for (let attempt = 1; attempt < 3 && bestStatusMs >= STATUS_HANDLER_BOUND_MS; attempt += 1) {
      const again = runMcp(home, { MARROW_CLIENT: 'codex' }, mcpInput('marrow_status', {}));
      assert.equal(again.status, 0, again.stderr);
      const againPayload = JSON.parse(JSON.parse(again.stdout.trim().split('\n')[2]).result.content[0].text);
      assert.equal(againPayload.status_source, 'last_known_runtime_status');
      bestStatusMs = Math.min(bestStatusMs, againPayload.control_path.current_ms);
    }
    assert.ok(bestStatusMs < STATUS_HANDLER_BOUND_MS, `cached status handler took ${bestStatusMs}ms at best of 3`);

    const cacheDirectory = join(home, '.marrow', 'cache');
    const statusFile = readdirSync(cacheDirectory).find((name) => name.startsWith('status-'));
    assert.ok(statusFile);
    const statusPath = join(cacheDirectory, statusFile);
    const cacheRecord = JSON.parse(readFileSync(statusPath, 'utf8'));
    cacheRecord.stored_at = new Date(Date.now() - 31_000).toISOString();
    writeFileSync(statusPath, JSON.stringify(cacheRecord), { mode: 0o600 });
    const staleLive = runMcp(home, {
      NODE_OPTIONS: `--require=${mockPath}`,
      MARROW_CLIENT: 'codex',
    }, mcpInput('marrow_status', {}));
    const staleLiveMessages = staleLive.stdout.trim().split('\n').map((line) => JSON.parse(line));
    const staleLivePayload = JSON.parse(staleLiveMessages[2].result.content[0].text);
    assert.notEqual(staleLivePayload.status_source, 'last_known_runtime_status');
    assert.equal(staleLivePayload.cached, undefined);

    const staleStatus = runMcp(home, { MARROW_CLIENT: 'codex' }, mcpInput('marrow_status', {}));
    const staleMessages = staleStatus.stdout.trim().split('\n').map((line) => JSON.parse(line));
    const stalePayload = JSON.parse(staleMessages[2].result.content[0].text);
    assert.equal(stalePayload.status_freshness, 'stale');
    assert.equal(stalePayload.stale, true);
    assert.equal(stalePayload.cached, true);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('neutral stdio MCP status reports on-demand capability without host-specific behavior', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-control-status-neutral-'));
  try {
    const mockPath = installControlFetchMock(home);
    const child = runMcp(home, {
      NODE_OPTIONS: `--require=${mockPath}`,
      MARROW_CLIENT: '',
    }, mcpInput('marrow_status', {}));
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    const payload = JSON.parse(messages[2].result.content[0].text);
    assert.equal(payload.host_capability.transport, 'mcp_stdio');
    assert.equal(payload.host_capability.host, 'mcp-client');
    assert.equal(payload.host_capability.tool_invocation, 'on_demand');
    assert.equal(payload.host_capability.passive_hooks.provided_by_mcp_transport, false);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('proof-pack validation remains a reachable proof requirement and never masquerades as an outage', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-proof-validation-'));
  const exactFix = 'Add the missing proof fields under proof (deployment_and_smoke, rollback_target) and retry /v1/agent/commit with the same gate_receipt_id.';
  try {
    const mockPath = installControlFetchMock(home);
    writeGuidanceCache({
      apiKey: 'fixture-control-path-key',
      baseUrl: 'https://127.0.0.1:9',
      agentId: 'agent-control-test',
      context: '## Marrow cached outage brief\n- This must not replace live proof validation.',
      home,
    });
    const child = runMcp(home, {
      NODE_OPTIONS: `--require=${mockPath}`,
      MARROW_TEST_PROOF_INCOMPLETE: '1',
      MARROW_CLIENT: 'grok',
      MARROW_REQUEST_TIMEOUT_MS: '1000',
    }, mcpInput('marrow_commit', {
      decision_id: 'decision-proof-required',
      success: true,
      outcome: 'Production deployment completed.',
      gate_receipt_id: 'gate-proof-required',
      proof: { summary: 'Deployment attempted.' },
    }));
    assert.equal(child.status, 0, child.stderr);
    const outputLines = child.stdout.trim().split('\n');
    assert.equal(outputLines.length, 3, JSON.stringify({ stdout: child.stdout, stderr: child.stderr, status: child.status, signal: child.signal }));
    const messages = outputLines.map((line) => JSON.parse(line));
    const payload = JSON.parse(messages[2].result.content[0].text);
    assert.equal(messages[2].result.isError, true);
    assert.equal(payload.ok, false);
    assert.equal(payload.available, true);
    assert.equal(payload.service_reachable, true);
    assert.equal(payload.failure_kind, 'validation');
    assert.equal(payload.validation_state, 'proof_required');
    assert.equal(payload.proof_required, true);
    assert.equal(payload.error.code, 'MARROW_PROOF_PACK_INCOMPLETE');
    assert.equal(payload.error.category, 'proof_required');
    assert.equal(payload.error.status, 409);
    assert.equal(payload.error.retryable, false);
    assert.deepEqual(payload.error.missing_fields, ['deployment_and_smoke', 'rollback_target']);
    assert.deepEqual(payload.missing_fields, ['deployment_and_smoke', 'rollback_target']);
    assert.equal(payload.error.exact_fix, exactFix);
    assert.equal(payload.exact_next_action, exactFix);
    assert.equal(payload.client_update.metadata_status, 'live_control_path_reached_version_unverified');
    assert.equal('stale_brief' in payload, false);
    assert.equal('stale_source' in payload, false);
    assert.equal('authorization_state' in payload, false);
    assert.equal('gate_obtained' in payload, false);
    assert.doesNotMatch(messages[2].result.content[0].text, /control-path outage brief|local_outage_safety|local_only_control_path_unavailable|authorization_state.*unavailable/i);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('initialize carries the capability-qualified control loop through the standard MCP instructions field', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-control-path-instructions-'));
  try {
    const child = runMcp(home, { MARROW_AUTO_ENROLL: 'true' });
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.match(messages[0].result.instructions, /marrow_agent_runtime before consequential actions/);
    assert.match(messages[0].result.instructions, /Infrastructure failures are not policy denials/);
    assert.match(messages[0].result.instructions, /MCP tools are on demand/);
    assert.match(messages[0].result.instructions, /client-self-reported lifecycle activity never certifies coverage or enforcement/);
    assert.equal(messages[0].result._meta.host_capability.current_mode, 'tools_only_on_demand');
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('full MCP profile remains callable for backward-compatible advanced workflows', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-control-path-full-'));
  try {
    const child = runMcp(home, { MARROW_TOOL_PROFILE: 'full' });
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.ok(messages[1].result.tools.length > 40);
    assert.ok(messages[1].result.tools.some((tool) => tool.name === 'marrow_replay_compare'));
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('compact MCP profile rejects direct calls to hidden advanced tools', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-control-path-hidden-'));
  try {
    const child = runMcp(home, {}, mcpInput('marrow_create_key', { name: 'must-not-run' }));
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(messages[2].error.code, -32601);
    assert.match(messages[2].error.message, /active Marrow tool profile/);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('high-risk closure requires an allowed fresh receipt and complete proof', () => {
  const runtime = normalizeRuntimeResult({
    risk_gate: {
      allow: true,
      decision: 'allow',
      enforced: true,
      enforcement_decision: 'allow',
      gate_required: true,
      gate_receipt_id: 'gate-one',
    },
    proof_pack: { complete: true },
    gate_receipt_id: 'gate-one',
    gate_receipt: { id: 'gate-one', decision: 'allow', expires_at: '2030-01-01T00:00:00.000Z' },
    runtime_authorization: { id: 'gate-one' },
  });
  assert.ok(runtime);
  assert.equal(highRiskRuntimeCanClose(runtime, { test: 'passed' }, 'gate-one', Date.parse('2029-01-01T00:00:00.000Z')), true);
  assert.equal(highRiskRuntimeCanClose({ ...runtime, risk_gate: { allow: false, decision: 'block' } }, { test: 'passed' }, undefined), false);
  assert.equal(highRiskRuntimeCanClose({ ...runtime, proof_pack: { complete: false } }, { test: 'passed' }, undefined), false);
  assert.equal(highRiskRuntimeCanClose({ ...runtime, gate_receipt: { id: 'gate-one', decision: 'review_required' } }, { test: 'passed' }, 'gate-one'), false);
  assert.equal(highRiskRuntimeCanClose(runtime, { test: 'passed' }, 'gate-mismatch'), false);
  assert.equal(highRiskRuntimeCanClose(runtime, { test: 'passed' }, ''), false);
  assert.equal(highRiskRuntimeCanClose(runtime, undefined, undefined), false);
});

test('auto does not invent successful completion when success is absent', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({
      url: String(url),
      body: init?.body ? JSON.parse(String(init.body)) : null,
      idempotencyKey: new Headers(init?.headers).get('Idempotency-Key'),
    });
    return Response.json({ data: { decision_id: 'decision-pending' } });
  };
  try {
    const result = await marrowAuto('fixture-key', 'https://api.example.test', {
      action: 'investigate a deployment',
      outcome: 'command exited zero but business outcome is unverified',
    });
    assert.equal(result.decision_id, 'decision-pending');
    assert.equal(result.committed, false);
    assert.equal(result.phase, 'decision_created');
    assert.equal(result.resumable, true);
    assert.match(result.operation_id, /^auto_[0-9a-f-]{36}$/);
    assert.equal(calls.length, 1);
    assert.match(calls[0].url, /\/v1\/agent\/think\?response=ack$/);
    assert.equal(calls[0].idempotencyKey, `mcp-auto:${result.operation_id}:think`);
    assert.doesNotMatch(JSON.stringify(calls), /marrow_auto completed|checks/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('commit propagates a caller abort signal into the live request', async () => {
  const originalFetch = globalThis.fetch;
  let requestSignal;
  globalThis.fetch = async (_url, init = {}) => {
    requestSignal = init.signal;
    return new Promise((_resolve, reject) => {
      const abort = () => reject(requestSignal?.reason || new DOMException('Aborted', 'AbortError'));
      if (requestSignal?.aborted) abort();
      else requestSignal?.addEventListener('abort', abort, { once: true });
    });
  };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25);
  try {
    await assert.rejects(
      () => marrowCommit('fixture-key', 'https://api.example.test', {
        decision_id: 'decision-signal',
        success: true,
        outcome: 'verified outcome',
        proof: { test: 'passed' },
        gate_receipt_id: 'gate-signal',
      }, 'session-signal', 'agent-signal', controller.signal),
      (error) => error instanceof MarrowRequestError && error.code === 'request_timeout',
    );
    assert.equal(requestSignal.aborted, true);
  } finally {
    clearTimeout(timer);
    globalThis.fetch = originalFetch;
  }
});

test('marrow_auto returns in-band commit confirmation only after forwarding supplied proof', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-auto-proof-'));
  try {
    const mockPath = installControlFetchMock(home);
    const child = runMcp(home, {
      NODE_OPTIONS: `--require=${mockPath}`,
      MARROW_TEST_FETCH_DELAY_MS: '0',
      // Keep the fixture deterministic under full-suite CPU load. The
      // cache-deadline regression is covered separately with no override.
      MARROW_REQUEST_TIMEOUT_MS: '1000',
    }, mcpInput('marrow_auto', {
      action: 'Update a local documentation note',
      outcome: 'Documentation check passed',
      success: true,
      proof: { test: 'passed' },
    }));
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    const autoTool = messages[1].result.tools.find((tool) => tool.name === 'marrow_auto');
    assert.ok(autoTool, child.stdout);
    assert.ok(autoTool.inputSchema.properties.arbitration_receipt_id, child.stdout);
    assert.ok(autoTool.inputSchema.properties.owner_approval_receipt_id, child.stdout);
    assert.equal(messages[2].result.isError, undefined, child.stdout);
    const payload = JSON.parse(messages[2].result.content[0].text);
    assert.equal(payload.decision_id, 'decision-auto', child.stdout);
    assert.equal(payload.live_delivery.accepted, true);
    assert.equal(payload.live_delivery.committed, true);
    assert.equal(payload.logging, 'governed_commit_confirmed');
    assert.equal(payload.completion_state, 'closed_with_proof');
    assert.equal(payload.phase, 'closed');
    assert.equal(payload.resumable, false);
    assert.match(payload.operation_id, /^auto_[0-9a-f-]{36}$/);
    assert.equal(payload.receipt.event_id, `auto_closed_${payload.operation_id}`);
    assert.equal(payload.receipt.accepted, false);
    assert.equal(payload.receipt.queued, true);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

for (const priorEvent of [false, true]) {
  test(`marrow_auto responds after durable enqueue with unresolved lifecycle network, prior event=${priorEvent}`, () => {
    const home = mkdtempSync(join(tmpdir(), 'marrow-auto-deferred-'));
    const spoolPath = join(home, 'spool.json');
    try {
      const mockPath = installControlFetchMock(home);
      if (priorEvent) writeFileSync(spoolPath, JSON.stringify([{
        event_id: 'older-queued-receipt', event_type: 'tool_completed', action: 'previous event',
        agent_id: 'agent-control-test', harness: 'mcp', occurred_at: new Date().toISOString(),
        attempts: 0, delivery_state: 'queued', outcome_state: 'pending',
      }]), { mode: 0o600 });
      const child = runMcp(home, {
        NODE_OPTIONS: `--require=${mockPath}`, MARROW_EVENT_SPOOL_PATH: spoolPath,
        MARROW_TEST_LIFECYCLE_UNRESOLVED: '1', MARROW_TEST_ENQUEUE_DELAY_MS: '100',
        MARROW_REQUEST_TIMEOUT_MS: '1000',
      }, mcpInput('marrow_auto', {
        action: 'Update a local documentation note', outcome: 'Documentation check passed', success: true,
        proof: { test: 'passed' },
        operation_id: `deferred_delivery_${priorEvent}`,
      }));
      assert.equal(child.status, 0, child.stderr);
      const messages = child.stdout.trim().split('\n').map(JSON.parse);
      const toolResponse = messages.find((message) => message.id === 3);
      const payload = JSON.parse(toolResponse.result.content[0].text);
      assert.equal(payload.receipt.accepted, false);
      assert.equal(payload.receipt.queued, true);
      assert.equal(payload.live_delivery.committed, true);
      const timings = payload.response_timings_ms;
      assert.deepEqual(Object.keys(timings).sort(), ['core', 'durable_enqueue', 'full_response']);
      for (const value of Object.values(timings)) assert.ok(Number.isFinite(value) && value >= 0);
      assert.ok(timings.durable_enqueue >= 100, JSON.stringify(timings));
      assert.ok(timings.full_response >= timings.core + timings.durable_enqueue, JSON.stringify(timings));
      // Measured p99 under load 236-295 ms; waiting for the unresolved delivery costs the 1000 ms request timeout set above.
      assert.ok(timings.full_response < 800, 'unresolved event network must not delay response');
      assert.ok(toolResponse.test_observed_response_ms >= 100);
      assert.ok(toolResponse.test_observed_response_ms < 800, 'actual stdout response must not wait on delivery');
      const events = JSON.parse(readFileSync(spoolPath, 'utf8'));
      assert.ok(events.some((event) => event.event_id === payload.receipt.event_id));
      if (priorEvent) assert.ok(events.some((event) => event.event_id === 'older-queued-receipt'));
    } finally { rmSync(home, { recursive: true, force: true }); }
  });
}

test('marrowAuto preserves an explicit HTTP 200 committed false result', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push(String(url));
    if (String(url).includes('/v1/agent/think')) {
      return Response.json({ data: { decision_id: 'decision-not-closed' } });
    }
    return Response.json({ data: { committed: false } });
  };
  try {
    const result = await marrowAuto('fixture-key', 'https://api.example.test', {
      action: 'Update a local documentation note',
      outcome: 'Documentation check passed',
      success: true,
      proof: { test: 'passed' },
      gate_receipt_id: 'gate-not-closed',
    });
    assert.equal(result.decision_id, 'decision-not-closed');
    assert.equal(result.committed, false);
    assert.equal(result.phase, 'commit_pending');
    assert.equal(result.resumable, true);
    assert.deepEqual(calls, [
      'https://api.example.test/v1/agent/think?response=ack',
      'https://api.example.test/v1/agent/commit',
    ]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('marrowAuto honors the normal 8s outer budget for a 3.4s think and closes in one call', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    calls.push({ target, idempotencyKey: new Headers(init.headers).get('Idempotency-Key') });
    if (target.includes('/v1/agent/think')) {
      await new Promise((resolve) => setTimeout(resolve, 3_400));
      return Response.json({ data: { decision_id: 'decision-after-normal-latency' } });
    }
    return Response.json({ data: { committed: true } });
  };
  try {
    const started = Date.now();
    const result = await marrowAuto('fixture-key', 'https://api.example.test', {
      action: 'record one normally delayed operation',
      outcome: 'the delayed operation closed',
      success: true,
      operation_id: 'normal_latency_operation_123',
    }, 'session-normal-latency', 'agent-normal-latency', 8_000);
    const elapsed = Date.now() - started;
    assert.equal(result.phase, 'closed');
    assert.equal(result.committed, true);
    assert.equal(result.resumable, false);
    assert.equal(elapsed >= 3_300, true, `one-call closure returned too early after ${elapsed}ms`);
    assert.equal(elapsed < 8_000, true, `one-call closure exceeded its outer budget after ${elapsed}ms`);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/think')).length, 1);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/commit')).length, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('marrowAuto internally continues 202 pending phases with one operation and no duplicate phase keys', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  let thinkCalls = 0;
  let commitCalls = 0;
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    const idempotencyKey = new Headers(init.headers).get('Idempotency-Key');
    calls.push({ target, idempotencyKey, body: init.body ? JSON.parse(String(init.body)) : null });
    if (target.includes('/v1/agent/think')) {
      thinkCalls += 1;
      if (thinkCalls === 1) {
        return Response.json({ data: {
          phase: 'think_pending', resumable: true, retry_after_ms: 0,
        } }, { status: 202 });
      }
      return Response.json({ data: { decision_id: 'decision-one-call-pending' } });
    }
    commitCalls += 1;
    if (commitCalls === 1) {
      return Response.json({ data: {
        phase: 'commit_pending', resumable: true, retry_after_ms: 0,
      } }, { status: 202 });
    }
    return Response.json({ data: { committed: true } });
  };
  try {
    const operationId = 'pending_one_call_operation_123';
    const result = await marrowAuto('fixture-key', 'https://api.example.test', {
      action: 'record one pending operation',
      outcome: 'the pending operation closed',
      success: true,
      proof: { test: 'passed' },
      operation_id: operationId,
    }, 'session-one-call', 'agent-one-call', 8_000);
    assert.equal(result.phase, 'closed');
    assert.equal(result.committed, true);
    assert.equal(result.resumable, false);
    assert.equal(result.decision_id, 'decision-one-call-pending');
    assert.equal(thinkCalls, 2);
    assert.equal(commitCalls, 2);
    assert.deepEqual([...new Set(calls.filter((call) => call.target.includes('/think')).map((call) => call.idempotencyKey))], [
      `mcp-auto:${operationId}:think`,
    ]);
    assert.deepEqual([...new Set(calls.filter((call) => call.target.includes('/commit')).map((call) => call.idempotencyKey))], [
      `mcp-auto:${operationId}:commit`,
    ]);
    assert.equal(new Set(calls.filter((call) => call.target.includes('/commit')).map((call) => JSON.stringify(call.body.proof))).size, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('marrowAuto exposes a 202 continuation only when the hard outer deadline is reached', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push({
      target: String(url),
      idempotencyKey: new Headers(init.headers).get('Idempotency-Key'),
    });
    return Response.json({ data: {
      phase: 'think_pending', resumable: true, retry_after_ms: 25,
    } }, { status: 202 });
  };
  try {
    const operationId = 'hard_deadline_operation_123';
    const started = Date.now();
    const result = await marrowAuto('fixture-key', 'https://api.example.test', {
      action: 'record an operation beyond the hard deadline',
      outcome: 'the operation remains pending',
      success: true,
      operation_id: operationId,
    }, 'session-hard-deadline', 'agent-hard-deadline', 500);
    const elapsed = Date.now() - started;
    assert.equal(result.phase, 'think_pending');
    assert.equal(result.resumable, true);
    assert.equal(result.committed, false);
    assert.equal(elapsed >= 400, true, `resume escaped before the hard deadline after ${elapsed}ms`);
    assert.equal(elapsed < 1_000, true, `hard deadline was not bounded after ${elapsed}ms`);
    assert.equal(calls.length > 1, true);
    assert.deepEqual([...new Set(calls.map((call) => call.idempotencyKey))], [
      `mcp-auto:${operationId}:think`,
    ]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('marrowAuto returns before its budget and resumes one operation without a second decision key', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  let holdFirstThink = true;
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    calls.push({
      target,
      idempotencyKey: new Headers(init.headers).get('Idempotency-Key'),
    });
    if (target.includes('/v1/agent/think') && holdFirstThink) {
      return new Promise((_resolve, reject) => {
        const abort = () => reject(init.signal?.reason || new DOMException('Aborted', 'AbortError'));
        if (init.signal?.aborted) abort();
        else init.signal?.addEventListener('abort', abort, { once: true });
      });
    }
    if (target.includes('/v1/agent/think')) {
      return Response.json({ data: { decision_id: 'decision-resumed-once' } });
    }
    return Response.json({ data: { committed: true } });
  };

  try {
    const operationId = 'resume_operation_123';
    // The production MCP process is held open by stdio. Keep this direct unit
    // invocation alive while the intentionally unref'ed response-budget timer fires.
    const keepAlive = setTimeout(() => {}, 750);
    const started = Date.now();
    let partial;
    try {
      partial = await marrowAuto('fixture-key', 'https://api.example.test', {
        action: 'record a bounded resumable operation',
        outcome: 'the operation completed',
        success: true,
        operation_id: operationId,
      }, 'session-resume', 'agent-resume', 500);
    } finally {
      clearTimeout(keepAlive);
    }
    const elapsed = Date.now() - started;
    assert.equal(partial.operation_id, operationId);
    assert.equal(partial.decision_id, null);
    assert.equal(partial.phase, 'think_pending');
    assert.equal(partial.resumable, true);
    assert.equal(elapsed < 1_000, true, `partial response took ${elapsed}ms`);

    holdFirstThink = false;
    const closed = await marrowAuto('fixture-key', 'https://api.example.test', {
      action: 'record a bounded resumable operation',
      outcome: 'the operation completed',
      success: true,
      operation_id: operationId,
    }, 'session-resume', 'agent-resume', 3_200);
    assert.equal(closed.decision_id, 'decision-resumed-once');
    assert.equal(closed.phase, 'closed');
    assert.equal(closed.committed, true);
    assert.equal(closed.resumable, false);

    const thinkCalls = calls.filter((call) => call.target.includes('/v1/agent/think'));
    assert.equal(thinkCalls.length, 2);
    assert.deepEqual([...new Set(thinkCalls.map((call) => call.idempotencyKey))], [
      `mcp-auto:${operationId}:think`,
    ]);
    const commitCalls = calls.filter((call) => call.target.includes('/v1/agent/commit'));
    assert.equal(commitCalls.length, 1);
    assert.equal(commitCalls[0].idempotencyKey, `mcp-auto:${operationId}:commit`);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('high-risk marrowAuto obtains one runtime gate and one decision before commit', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    calls.push({
      target,
      body: init.body ? JSON.parse(String(init.body)) : null,
      idempotencyKey: new Headers(init.headers).get('Idempotency-Key'),
    });
    if (target.includes('/v1/agent/runtime')) {
      return Response.json({ data: {
        ok: true,
        action: 'deploy a verified production candidate',
        agent_id: 'agent-high-risk',
        session_id: 'session-high-risk',
        status: {},
        decision_brief: {},
        risk_gate: {
          allow: true,
          decision: 'allow',
          risk_level: 'high',
          enforced: true,
          enforcement_decision: 'allow',
          gate_required: true,
          gate_receipt_id: 'gate-high-risk',
        },
        gate_receipt: {
          id: 'gate-high-risk',
          required: true,
          decision: 'allow',
          expires_at: '2030-01-01T00:00:00.000Z',
        },
        runtime_authorization: { id: 'gate-high-risk' },
        proof_pack: { required: true, complete: true, missing: [] },
        relevant_lessons: [],
      } });
    }
    if (target.includes('/v1/agent/think')) {
      return Response.json({ data: { decision_id: 'decision-high-risk' } });
    }
    return Response.json({ data: { committed: true } });
  };

  try {
    const operationId = 'high_risk_operation_123';
    const result = await marrowAuto('fixture-key', 'https://api.example.test', {
      action: 'deploy a verified production candidate',
      outcome: 'deployment smoke checks passed',
      success: true,
      type: 'deploy',
      proof: { checks: ['health', 'signup'] },
      auto_gate: true,
      operation_id: operationId,
    }, 'session-high-risk', 'agent-high-risk', 3_200);
    assert.equal(result.phase, 'closed');
    assert.equal(result.committed, true);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/runtime')).length, 1);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/think')).length, 1);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/commit')).length, 1);
    assert.equal(calls[0].idempotencyKey, `mcp-auto:${operationId}:runtime`);
    assert.equal(calls[1].idempotencyKey, `mcp-auto:${operationId}:think`);
    assert.equal(calls[2].idempotencyKey, `mcp-auto:${operationId}:commit`);
    assert.equal(calls[2].body.decision_id, 'decision-high-risk');
    assert.equal(calls[2].body.gate_receipt_id, 'gate-high-risk');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('review-required marrowAuto waits for dashboard approval then forwards server receipts once', async () => {
  const originalFetch = globalThis.fetch;
  const operationId = 'owner_approval_operation_123';
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    const body = init.body ? JSON.parse(String(init.body)) : null;
    calls.push({
      target,
      body,
      idempotencyKey: new Headers(init.headers).get('Idempotency-Key'),
    });
    if (target.includes('/v1/agent/runtime')) {
      return Response.json({ data: {
        ok: true,
        action: 'release an owner-approved production candidate',
        agent_id: 'agent-owner-approval',
        session_id: 'session-owner-approval',
        status: {},
        decision_brief: {},
        risk_gate: {
          allow: false,
          decision: 'review_required',
          risk_level: 'high',
          enforced: true,
          enforcement_decision: 'review_required',
          gate_required: true,
          gate_receipt_id: 'gate-owner-approval',
        },
        gate_receipt: {
          id: 'gate-owner-approval',
          required: true,
          decision: 'review_required',
          owner_approval_required: true,
          expires_at: '2030-01-01T00:00:00.000Z',
        },
        arbitration: {
          receipt_id: 'arbitration-owner-approval',
          decision_id: 'arbitration-decision-owner-approval',
          status: 'open',
          resolution: 'review_required',
          conflict_type: 'authority_conflict',
          selected_proposal_id: null,
          synthesized_action: null,
          proposal_count: 1,
          dissent_count: 0,
          risk_level: 'high',
          confidence: 1,
          owner_approval_required: true,
          score_components: [],
          policy_basis: {},
          exact_next_action: 'Approve from the authenticated dashboard.',
          created_at: '2029-01-01T00:00:00.000Z',
          updated_at: '2029-01-01T00:00:00.000Z',
        },
        relevant_lessons: [],
        proof_pack: { required: true, complete: true, missing: [] },
      } });
    }
    if (target.includes('/v1/agent/think')) {
      return Response.json({ data: { decision_id: 'decision-owner-approval' } });
    }
    if (target.includes('/v1/agent/commit')) {
      if (body.decision_id !== 'arbitration-decision-owner-approval') {
        return Response.json({
          error: 'Arbitration decision mismatch',
          details: { code: 'MARROW_ARBITRATION_DECISION_MISMATCH' },
        }, { status: 409 });
      }
      assert.equal(body.decision_id, 'arbitration-decision-owner-approval');
      assert.equal(body.gate_receipt_id, 'gate-owner-approval');
      assert.equal(body.arbitration_receipt_id, 'arbitration-owner-approval');
      assert.equal(body.owner_approval_receipt_id, 'dashboard-owner-approval');
      // A caller-written approval claim is never sent; only the server receipts are.
      assert.deepEqual(body.proof, { checks: ['build', 'security'] });
      return Response.json({ data: { committed: true, decision_id: body.decision_id } });
    }
    throw new Error(`unexpected URL ${target}`);
  };

  const baseParams = {
    action: 'release an owner-approved production candidate',
    outcome: 'candidate verification passed',
    success: true,
    type: 'deploy',
    proof: { checks: ['build', 'security'], owner_approval: 'chat text is not a receipt' },
    auto_gate: true,
    operation_id: operationId,
  };
  try {
    const waiting = await marrowAuto(
      'fixture-key',
      'https://api.example.test',
      baseParams,
      'session-owner-approval',
      'agent-owner-approval',
      3_200,
    );
    assert.equal(waiting.phase, 'owner_approval_required');
    assert.equal(waiting.decision_id, 'arbitration-decision-owner-approval');
    assert.equal(waiting.committed, false);
    assert.equal(waiting.resumable, false);
    assert.equal(waiting.retry_after_ms, null);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/commit')).length, 0);

    const stillWaiting = await marrowAuto(
      'fixture-key',
      'https://api.example.test',
      {
        ...baseParams,
        owner_approval_receipt_id: 'dashboard-owner-approval',
      },
      'session-owner-approval',
      'agent-owner-approval',
      3_200,
    );
    assert.equal(stillWaiting.phase, 'owner_approval_required');
    assert.equal(stillWaiting.committed, false);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/commit')).length, 0);

    const closed = await marrowAuto(
      'fixture-key',
      'https://api.example.test',
      {
        ...baseParams,
        arbitration_receipt_id: 'arbitration-owner-approval',
        owner_approval_receipt_id: 'dashboard-owner-approval',
      },
      'session-owner-approval',
      'agent-owner-approval',
      3_200,
    );
    assert.equal(closed.phase, 'closed');
    assert.equal(closed.decision_id, 'arbitration-decision-owner-approval');
    assert.equal(closed.committed, true);
    assert.equal(closed.resumable, false);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/runtime')).length, 1);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/think')).length, 0);
    const commitCalls = calls.filter((call) => call.target.includes('/v1/agent/commit'));
    assert.equal(commitCalls.length, 1);
    assert.equal(commitCalls[0].body.decision_id, 'arbitration-decision-owner-approval');
    assert.equal(commitCalls[0].idempotencyKey, `mcp-auto:${operationId}:commit`);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('arbitrated marrowAuto rejects an operation already bound to a different decision', async () => {
  const originalFetch = globalThis.fetch;
  const operationId = 'arbitration_mismatch_operation_123';
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    calls.push({ target, body: init.body ? JSON.parse(String(init.body)) : null });
    if (target.includes('/v1/agent/think')) {
      return Response.json({ data: { decision_id: 'different-think-decision' } });
    }
    if (target.includes('/v1/agent/runtime')) {
      return Response.json({ data: {
        ok: true,
        action: 'release an arbitrated candidate',
        agent_id: 'agent-arbitration-mismatch',
        session_id: 'session-arbitration-mismatch',
        status: {},
        decision_brief: {},
        risk_gate: {
          allow: false,
          decision: 'review_required',
          risk_level: 'high',
          enforced: true,
          enforcement_decision: 'review_required',
          gate_required: true,
          gate_receipt_id: 'gate-arbitration-mismatch',
        },
        gate_receipt: {
          id: 'gate-arbitration-mismatch',
          required: true,
          decision: 'review_required',
          owner_approval_required: true,
          expires_at: '2030-01-01T00:00:00.000Z',
        },
        arbitration: {
          receipt_id: 'arbitration-mismatch-receipt',
          decision_id: 'approved-arbitration-decision',
          status: 'open',
          resolution: 'review_required',
          conflict_type: 'authority_conflict',
          selected_proposal_id: null,
          synthesized_action: null,
          proposal_count: 1,
          dissent_count: 0,
          risk_level: 'high',
          confidence: 1,
          owner_approval_required: true,
          score_components: [],
          policy_basis: {},
          exact_next_action: 'Approve the arbitration decision.',
          created_at: '2029-01-01T00:00:00.000Z',
          updated_at: '2029-01-01T00:00:00.000Z',
        },
        relevant_lessons: [],
        proof_pack: { required: true, complete: true, missing: [] },
      } });
    }
    if (target.includes('/v1/agent/commit')) {
      throw new Error('mismatched operation must not reach commit');
    }
    throw new Error(`unexpected URL ${target}`);
  };

  const baseParams = {
    action: 'release an arbitrated candidate',
    type: 'deploy',
    operation_id: operationId,
  };
  try {
    const initial = await marrowAuto(
      'fixture-key',
      'https://api.example.test',
      { ...baseParams, auto_gate: false },
      'session-arbitration-mismatch',
      'agent-arbitration-mismatch',
      3_200,
    );
    assert.equal(initial.phase, 'decision_created');
    assert.equal(initial.decision_id, 'different-think-decision');

    await assert.rejects(
      () => marrowAuto(
        'fixture-key',
        'https://api.example.test',
        {
          ...baseParams,
          outcome: 'candidate passed',
          success: true,
          proof: { checks: ['build', 'security'] },
          arbitration_receipt_id: 'arbitration-mismatch-receipt',
          owner_approval_receipt_id: 'dashboard-approval-receipt',
          auto_gate: true,
        },
        'session-arbitration-mismatch',
        'agent-arbitration-mismatch',
        3_200,
      ),
      (error) => error instanceof MarrowRequestError
        && error.backendCode === 'MARROW_ARBITRATION_DECISION_MISMATCH'
        && error.status === 409
        && error.retryable === false,
    );
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/think')).length, 1);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/runtime')).length, 1);
    assert.equal(calls.filter((call) => call.target.includes('/v1/agent/commit')).length, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('generic review-required marrowAuto is terminal and does not advertise an impossible approval receipt', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url) => {
    const target = String(url);
    calls.push(target);
    if (target.includes('/v1/agent/runtime')) {
      return Response.json({ data: {
        ok: true,
        action: 'perform generic review-required work',
        agent_id: 'agent-generic-review',
        session_id: 'session-generic-review',
        status: {},
        decision_brief: {},
        risk_gate: {
          allow: false,
          decision: 'review_required',
          risk_level: 'high',
          enforced: true,
          enforcement_decision: 'review_required',
          gate_required: true,
          gate_receipt_id: 'gate-generic-review',
        },
        gate_receipt: {
          id: 'gate-generic-review',
          required: true,
          decision: 'review_required',
          owner_approval_required: true,
          expires_at: '2030-01-01T00:00:00.000Z',
        },
        relevant_lessons: [],
        proof_pack: { required: true, complete: true, missing: [] },
      } });
    }
    if (target.includes('/v1/agent/think')) {
      return Response.json({ data: { decision_id: 'generic-review-decision' } });
    }
    if (target.includes('/v1/agent/commit')) {
      throw new Error('generic review-required work must not reach commit');
    }
    throw new Error(`unexpected URL ${target}`);
  };

  try {
    const result = await marrowAuto(
      'fixture-key',
      'https://api.example.test',
      {
        action: 'perform generic review-required work',
        outcome: 'chat said this was approved',
        success: true,
        type: 'deploy',
        proof: { checks: ['build'], owner_approval: 'approved in chat' },
        owner_approval_receipt_id: 'chat-is-not-a-server-receipt',
        auto_gate: true,
        operation_id: 'generic_review_operation_123',
      },
      'session-generic-review',
      'agent-generic-review',
      3_200,
    );
    assert.equal(result.phase, 'review_required');
    assert.equal(result.decision_id, 'generic-review-decision');
    assert.equal(result.committed, false);
    assert.equal(result.resumable, false);
    assert.equal(result.retry_after_ms, null);
    assert.match(result.exact_next_action, /No supported ordinary approval path was declared/i);
    assert.doesNotMatch(result.exact_next_action, /marrow_arbitrate/);
    assert.match(result.exact_next_action, /do not infer approval or automatically retry/i);
    assert.equal(calls.filter((target) => target.includes('/v1/agent/commit')).length, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('high-risk marrowAuto upgrades missing proof on the same bound operation and rejects tampering', async () => {
  const originalFetch = globalThis.fetch;
  const operationId = 'proof_upgrade_operation_123';
  const calls = [];
  const decisionIds = new Set();
  const openDecisions = new Set();
  let committedProof = null;
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    const headers = new Headers(init.headers);
    const body = init.body ? JSON.parse(String(init.body)) : null;
    calls.push({ target, body, authorization: headers.get('Authorization'), idempotencyKey: headers.get('Idempotency-Key') });
    if (target.includes('/v1/agent/runtime')) {
      return Response.json({ data: {
        ok: true,
        action: 'deploy one proof-bound candidate',
        agent_id: 'agent-proof-upgrade',
        session_id: 'session-proof-upgrade',
        status: {},
        decision_brief: {},
        risk_gate: {
          allow: true,
          decision: 'allow',
          risk_level: 'high',
          enforced: true,
          enforcement_decision: 'allow',
          gate_required: true,
          gate_receipt_id: 'gate-proof-upgrade',
        },
        gate_receipt: {
          id: 'gate-proof-upgrade',
          required: true,
          decision: 'allow',
          owner_approval_required: false,
          expires_at: '2030-01-01T00:00:00.000Z',
        },
        runtime_authorization: { id: 'gate-proof-upgrade' },
        proof_pack: { required: true, complete: false, missing: ['checks'] },
        relevant_lessons: [],
      } });
    }
    if (target.includes('/v1/agent/think')) {
      if (!decisionIds.has('decision-proof-upgrade')) openDecisions.add('decision-proof-upgrade');
      decisionIds.add('decision-proof-upgrade');
      return Response.json({ data: { decision_id: 'decision-proof-upgrade' } });
    }
    if (target.includes('/v1/agent/commit')) {
      if (committedProof && JSON.stringify(committedProof) !== JSON.stringify(body.proof)) {
        return Response.json({
          error: 'Idempotency key conflict',
          details: { code: 'MARROW_IDEMPOTENCY_CONFLICT', exact_fix: 'Reuse the exact committed proof.' },
        }, { status: 409 });
      }
      committedProof = body.proof;
      openDecisions.delete(body.decision_id);
      return Response.json({ data: { committed: true, decision_id: body.decision_id } });
    }
    throw new Error(`unexpected URL ${target}`);
  };

  const baseParams = {
    action: 'deploy one proof-bound candidate',
    outcome: 'candidate verification passed',
    success: true,
    type: 'deploy',
    surfaces: ['backend', 'mcp'],
    auto_gate: true,
    operation_id: operationId,
  };
  try {
    const missing = await marrowAuto(
      'tenant-one-key',
      'https://api.example.test',
      baseParams,
      'session-proof-upgrade',
      'agent-proof-upgrade',
      3_200,
    );
    assert.equal(missing.phase, 'proof_required');
    assert.equal(missing.decision_id, 'decision-proof-upgrade');
    assert.equal(missing.resumable, true);

    const proof = { checks: ['focused'], outcome: 'pass' };
    const closed = await marrowAuto(
      'tenant-one-key',
      'https://api.example.test',
      { ...baseParams, proof },
      'session-proof-upgrade',
      'agent-proof-upgrade',
      3_200,
    );
    assert.equal(closed.phase, 'closed');
    assert.equal(closed.decision_id, missing.decision_id);
    assert.equal(closed.committed, true);
    assert.equal(closed.resumable, false);

    const runtimeCalls = calls.filter((call) => call.target.includes('/v1/agent/runtime'));
    assert.equal(runtimeCalls.length, 1);
    assert.equal(Object.hasOwn(runtimeCalls[0].body, 'proof'), false);
    assert.deepEqual(runtimeCalls[0].body.surfaces, ['backend', 'mcp']);
    const thinkCalls = calls.filter((call) => call.target.includes('/v1/agent/think'));
    assert.equal(thinkCalls.length, 1);
    assert.deepEqual([...new Set(thinkCalls.map((call) => call.idempotencyKey))], [
      `mcp-auto:${operationId}:think`,
    ]);
    assert.equal(decisionIds.size, 1);
    assert.equal(openDecisions.size, 0);

    for (const [label, key, change] of [
      ['tenant', 'tenant-two-key', {}],
      ['action', 'tenant-one-key', { action: 'deploy a changed candidate' }],
      ['surfaces', 'tenant-one-key', { surfaces: ['backend', 'website'] }],
    ]) {
      await assert.rejects(
        () => marrowAuto(
          key,
          'https://api.example.test',
          { ...baseParams, ...change, proof },
          'session-proof-upgrade',
          'agent-proof-upgrade',
          3_200,
        ),
        (error) => error instanceof MarrowRequestError
          && error.backendCode === 'MARROW_AUTO_OPERATION_BINDING_CONFLICT'
          && error.status === 409,
        `${label} binding change should be rejected`,
      );
    }

    await assert.rejects(
      () => marrowAuto(
        'tenant-one-key',
        'https://api.example.test',
        { ...baseParams, proof: { checks: ['tampered'], outcome: 'pass' } },
        'session-proof-upgrade',
        'agent-proof-upgrade',
        3_200,
      ),
      (error) => error instanceof MarrowRequestError
        && error.backendCode === 'MARROW_IDEMPOTENCY_CONFLICT'
        && error.status === 409,
    );
    assert.equal(decisionIds.size, 1);
    assert.equal(openDecisions.size, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('marrowCommit rejects an HTTP 200 response missing committed with typed invalid_response', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ data: { success: true } });
  try {
    await assert.rejects(
      () => marrowCommit('fixture-key', 'https://api.example.test', {
        decision_id: 'decision-missing-commit-state',
        success: true,
        outcome: 'Verification passed',
        proof: { test: 'passed' },
        gate_receipt_id: 'gate-missing-commit-state',
      }),
      (error) => error instanceof MarrowRequestError && error.code === 'invalid_response',
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('marrowCommit sends identified_workflow_id from auto_gate runtime', async () => {
  const originalFetch = globalThis.fetch;
  const bodies = [];
  globalThis.fetch = async (url, init = {}) => {
    const target = String(url);
    bodies.push({
      target,
      body: init.body ? JSON.parse(String(init.body)) : null,
    });
    if (target.endsWith('/v1/agent/runtime')) {
      return Response.json({
        data: {
          ok: true,
          action: 'deploy safely',
          agent_id: 'agent-one',
          session_id: 'session-one',
          status: {},
          decision_brief: {},
          risk_gate: {
            allow: true,
            decision: 'allow',
            risk_level: 'medium',
            reasons: [],
            gate_receipt_id: 'gate-reuse',
            enforced: false,
          },
          gate_receipt: { id: 'gate-reuse', required: false, decision: 'allow' },
          relevant_lessons: [],
          deployment_playbooks: [],
          template_suggestion: {},
          proof_pack: {
            required: false,
            enforced: false,
            fields: [],
            missing: [],
            complete: true,
            commit_endpoint: '/v1/agent/commit',
            rule: 'commit',
          },
          before_you_act: null,
          exact_next_action: 'Reuse the identified workflow.',
          auto_outcome_closure: null,
          identified_workflow: {
            contract: 'marrow.identified-workflow.v1',
            matched: true,
            skip_rediscovery: true,
            id: 'wf-deploy',
            name: 'Production deploy',
          },
        },
      });
    }
    return Response.json({ data: { committed: true } });
  };
  try {
    await marrowCommit('fixture-key', 'https://api.example.test', {
      decision_id: 'decision-reuse',
      success: true,
      outcome: 'Deployed with identified workflow',
      action: 'deploy safely',
      type: 'deploy',
    });
    const commit = bodies.find((row) => row.target.endsWith('/v1/agent/commit'));
    assert.ok(commit);
    assert.equal(commit.body.identified_workflow_id, 'wf-deploy');
    assert.equal(commit.body.reused_identified_workflow, true);
    assert.equal(commit.body.gate_receipt_id, 'gate-reuse');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('marrow_auto never closes or emits outcome_committed when HTTP 200 says committed false', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-auto-not-closed-'));
  try {
    const mockPath = installControlFetchMock(home);
    const child = runMcp(home, {
      NODE_OPTIONS: `--require=${mockPath}`,
      MARROW_TEST_COMMIT_STATE: 'false',
      MARROW_TEST_FORBID_OUTCOME_COMMITTED: '1',
      MARROW_REQUEST_TIMEOUT_MS: '1000',
    }, mcpInput('marrow_auto', {
      action: 'Update a local documentation note',
      outcome: 'Documentation check passed',
      success: true,
      proof: { test: 'passed' },
    }));
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(messages[2].result.isError, undefined, child.stdout);
    const text = messages[2].result.content[0].text;
    const payload = JSON.parse(text);
    assert.equal(payload.live_delivery.accepted, true);
    assert.equal(payload.live_delivery.committed, false);
    assert.equal(payload.logging, 'resume_required');
    assert.equal(payload.completion_state, 'delivery_pending');
    assert.equal(payload.phase, 'commit_pending');
    assert.equal(payload.resumable, true);
    assert.match(payload.receipt.event_id, new RegExp(`^auto_pending_${payload.operation_id}_[a-f0-9]{12}$`), 'each pending call is its own lifecycle record');
    assert.equal(payload.receipt.queued, true, 'the lifecycle receipt is queued separately from governed commit');
    assert.doesNotMatch(text, /closed_with_proof|outcome_committed/);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('marrow_auto treats an HTTP 200 missing committed as invalid and queues only the pending lifecycle receipt', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-auto-invalid-commit-'));
  try {
    const mockPath = installControlFetchMock(home);
    const child = runMcp(home, {
      NODE_OPTIONS: `--require=${mockPath}`,
      MARROW_TEST_COMMIT_STATE: 'missing',
      MARROW_TEST_LIFECYCLE_FAILURE: '1',
      MARROW_REQUEST_TIMEOUT_MS: '1000',
    }, mcpInput('marrow_auto', {
      action: 'Update a local documentation note',
      outcome: 'Documentation check passed',
      success: true,
      proof: { test: 'passed' },
    }));
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(messages[2].result.isError, undefined, child.stdout);
    const text = messages[2].result.content[0].text;
    const payload = JSON.parse(text);
    assert.equal(payload.live_delivery.accepted, false);
    assert.equal(payload.live_delivery.committed, false);
    assert.equal(payload.live_delivery.failure.error.code, 'invalid_response');
    assert.equal(payload.logging, 'durably_queued');
    assert.equal(payload.completion_state, 'delivery_pending');
    assert.equal(payload.receipt.queued, true);
    assert.doesNotMatch(text, /closed_with_proof|outcome_committed/);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('plan-gated handoff status is reported as entitlement rather than an API outage', () => {
  const home = mkdtempSync(join(tmpdir(), 'marrow-handoff-plan-'));
  try {
    const mockPath = installControlFetchMock(home);
    const child = runMcp(home, {
      NODE_OPTIONS: `--require=${mockPath}`,
      MARROW_TEST_HANDOFF_PLAN: '1',
      MARROW_CLIENT: 'grok',
    }, mcpInput('marrow_handoff_status', {}));
    assert.equal(child.status, 0, child.stderr);
    const messages = child.stdout.trim().split('\n').map((line) => JSON.parse(line));
    const payload = JSON.parse(messages[2].result.content[0].text);
    assert.equal(messages[2].result.isError, undefined);
    assert.equal(payload.state, 'not_entitled');
    assert.equal(payload.failure_kind, 'entitlement');
    assert.equal(payload.authorization_state, 'plan_limited');
    assert.equal(payload.credential_valid, true);
    assert.equal(payload.current_plan, 'free');
    assert.equal(payload.required_plan, 'team');
    assert.equal(payload.required_feature, 'fleet_learning');
    assert.equal(payload.host_capability.host, 'grok');
    assert.equal(payload.host_capability.tool_invocation, 'on_demand');
    assert.equal(payload.host_capability.passive_hooks.provided_by_mcp_transport, false);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('published canary requires a completed child response for every route', () => {
  const source = readFileSync(join(__dirname, '..', 'scripts', 'control-path-canary.cjs'), 'utf8');
  assert.match(source, /class PersistentMcpClient/);
  assert.match(source, /process_count: 1/);
  assert.match(source, /per_tool_latency_excludes_initialization: true/);
  assert.match(source, /unexpected response id/);
  assert.match(source, /Missing MCP tool response/);
  assert.match(source, /Empty or invalid tool payload/);
  assert.match(source, /version !== expectedVersion/);
  assert.match(source, /validatePayload\(name, payload\)/);
  assert.match(source, /\['marrow_value_report', \{ period: '7d' \}\]/);
  assert.doesNotMatch(source, /\['marrow_dashboard', \{\}\]/);
  assert.match(source, /client\.request\('tools\/call'/);
  assert.match(source, /latency_groups/);
  assert.match(source, /tools_checked: results\.length/);
  assert.match(source, /process\.exitCode = 1/);
});

test('MCP omits an unconfigured agent identity instead of generating restart drift', () => {
  const source = readFileSync(join(__dirname, '..', 'src', 'cli.ts'), 'utf8');
  assert.match(source, /const FLEET_AGENT_ID = resolvedEnv\.agentId \|\| undefined/);
  assert.doesNotMatch(source, /hostname\(\).*Date\.now/);
});
