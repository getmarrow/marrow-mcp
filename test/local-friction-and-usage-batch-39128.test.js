'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const { join } = require('node:path');
const { tmpdir } = require('node:os');

const { normalizeHomePathsInAction, redactSensitiveText } = require('../dist/redact.js');
const {
  chatLinkSentence,
  marrowAgentRuntime,
  marrowAuto,
  marrowCommit,
  OWNER_APPROVAL_WAIT_DEFAULT_MS,
} = require('../dist/index.js');
const { TOOLS } = require('../dist/tool-catalog.js');
const {
  recordPassiveUsageStatus,
  readPassiveUsageStatus,
  compactPassiveUsageStatus,
} = require('../dist/passive-usage-status.js');
const { settleAfterTool } = require('../dist/host-approval.js');

const CLI = join(__dirname, '..', 'dist', 'cli.js');

function runMcpWithHandler(calls, handlerSource, extraEnv = {}) {
  const dir = fs.mkdtempSync(join(tmpdir(), 'marrow-batch-39128-'));
  const home = extraEnv.HOME || join(dir, 'home');
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const reqLog = join(dir, 'requests.json');
  const preload = join(dir, 'preload.cjs');
  fs.writeFileSync(preload, `
    const fs = require('node:fs');
    const logPath = ${JSON.stringify(reqLog)};
    const handler = (${handlerSource});
    const requests = [];
    const save = () => fs.writeFileSync(logPath, JSON.stringify(requests));
    globalThis.fetch = async (url, init = {}) => {
      const parsedUrl = new URL(String(url));
      const body = init.body ? JSON.parse(String(init.body)) : null;
      requests.push({ method: init.method || 'GET', pathname: parsedUrl.pathname, body });
      save();
      const resp = await handler({ method: init.method || 'GET', pathname: parsedUrl.pathname, body });
      return new Response(JSON.stringify(resp?.body ?? { data: {} }), {
        status: resp?.status ?? 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };
  `);

  const stdinLines = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    ...calls.map((c, idx) => JSON.stringify({ jsonrpc: '2.0', id: idx + 2, method: 'tools/call', params: c })),
  ].join('\n') + '\n';

  const env = {
    ...process.env,
    HOME: home,
    MARROW_API_KEY: 'fixture-batch-key',
    MARROW_BASE_URL: 'https://api.example.test',
    MARROW_FLEET_AGENT_ID: 'agent-batch',
    MARROW_SESSION_ID: 'sess-batch',
    MARROW_AUTO_ENROLL: 'false',
    MARROW_HOOK_BACKGROUND_NUDGE: 'false',
    MARROW_PASSIVE_TOKEN_USAGE: 'false',
    NODE_OPTIONS: `--require=${preload}`,
    ...extraEnv,
  };
  delete env.MARROW_TOOL_PROFILE;

  const run = spawnSync(process.execPath, [CLI], {
    input: stdinLines,
    encoding: 'utf8',
    timeout: 15_000,
    env,
  });
  const byId = new Map();
  for (const line of String(run.stdout || '').split('\n')) {
    if (!line.trim()) continue;
    try {
      const msg = JSON.parse(line);
      if (msg.id !== undefined) byId.set(msg.id, msg);
    } catch { /* ignore non-json */ }
  }
  const requests = fs.existsSync(reqLog) ? JSON.parse(fs.readFileSync(reqLog, 'utf8')) : [];
  return {
    run,
    home,
    byId,
    requests,
    close: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

test('normalizeHomePathsInAction rewrites $HOME prefixes to ~/ safely while preserving sibling users, root home, and secret redaction', () => {
  assert.equal(
    normalizeHomePathsInAction('Run python3 -I /home/alice/scripts/marrow-ship.py abc123', '/home/alice'),
    'Run python3 -I ~/scripts/marrow-ship.py abc123',
  );
  assert.equal(
    normalizeHomePathsInAction('Deploy "/home/alice/repo/site/dist" from HOME=/home/alice', '/home/alice'),
    'Deploy "~/repo/site/dist" from HOME=~',
  );
  assert.equal(
    normalizeHomePathsInAction('Run /Users/alice/bin/deploy.sh', '/Users/alice'),
    'Run ~/bin/deploy.sh',
  );
  // Sibling username must NEVER be rewritten
  assert.equal(
    normalizeHomePathsInAction('Run /home/alice_other/scripts/ship.py', '/home/alice'),
    'Run /home/alice_other/scripts/ship.py',
  );
  // Root home must NEVER rewrite arbitrary absolute paths
  assert.equal(
    normalizeHomePathsInAction('Run /etc/passwd', '/'),
    'Run /etc/passwd',
  );
  // Secret redaction runs BEFORE home-path normalization so credential values shaped like $HOME/... stay redacted
  const dummyToken = ['ghp', '1234567890abcdef123456'].join('_');
  const combined = normalizeHomePathsInAction(
    redactSensitiveText(`Run /home/alice/scripts/ship.py --token ${dummyToken}`),
    '/home/alice',
  );
  assert.equal(combined, 'Run ~/scripts/ship.py --token [REDACTED]');
  assert.equal(
    normalizeHomePathsInAction(redactSensitiveText('API_KEY=/home/alice/key'), '/home/alice'),
    'API_KEY=[REDACTED]',
  );
  assert.equal(
    normalizeHomePathsInAction(redactSensitiveText('Bearer /home/alice/my_secret_token'), '/home/alice'),
    'Bearer [REDACTED]',
  );
});

test('chatLinkSentence and MCP marrow_agent_runtime normalize $HOME paths and surface a clear hint on action_text_hidden', () => {
  const sentence = chatLinkSentence({ sent: false, alreadySent: false, channel: null, expiresAt: null, reason: 'action_text_hidden' });
  assert.match(sentence, /^Nothing was sent to the account owner/);
  assert.match(sentence, /action_text_hidden/);
  assert.match(sentence, /~\/\.\.\.|relative paths/i);

  const customHome = fs.mkdtempSync(join(tmpdir(), 'marrow-home-norm-'));
  const handler = `({ pathname }) => {
    if (pathname === '/v1/agent/runtime') {
      return {
        body: {
          data: {
            ok: true, action: 'Run ~/scripts/ship.py', decision_id: 'dec-norm-1', agent_id: 'agent-batch', session_id: 'sess-batch',
            runtime_authorization: { id: 'gate-norm-1', kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'dec-norm-1' },
            gate_receipt_id: 'gate-norm-1',
            gate_receipt: { id: 'gate-norm-1', decision: 'review_required', required: true, owner_approval_required: true, expires_at: '2030-01-01T00:30:00.000Z' },
            proof_pack: { required: true, enforced: true, fields: ['summary'], missing: ['summary'], complete: false, commit_endpoint: '/v1/agent/commit', rule: 'proof_required_before_complete' },
            completion_contract: {
              decision_id: 'dec-norm-1', decision_creation_required: false, decision_state: 'created', owner_approval_required: true,
              arbitration_receipt_required: false, gate_receipt_required: true, must_commit_outcome: true, commit_endpoint: '/v1/agent/commit',
              gate_receipt_id: 'gate-norm-1', required_commit_fields: ['decision_id', 'success', 'outcome', 'gate_receipt_id'],
              owner_approval: {
                mode: 'ordinary_non_arbitrated', dashboard_receipt_required: false, trusted_completion_receipt_required: true,
                approval_status_endpoint: '/v1/agent/gate-receipts/gate-norm-1/owner-approval', approval_status_poll_after_ms: 2000,
                approval_link_endpoint: '/v1/agent/gate-receipts/gate-norm-1/approval-link',
                host_approval_endpoint: '/v1/agent/gate-receipts/gate-norm-1/host-approval', host_approval_accepted: true,
                host_approval_trust: 'client_attested', approval_categories: ['production_deploy'], verified_approval_required: false, verified_approval_categories: [],
              },
            },
            risk_gate: { allow: false, decision: 'review_required', enforcement_decision: 'review_required', enforced: true, gate_required: true, gate_receipt_id: 'gate-norm-1', risk_level: 'high', reasons: [] },
            status: {}, decision_brief: {}, relevant_lessons: [], deployment_playbooks: [], template_suggestion: {}, before_you_act: null,
            exact_next_action: 'Obtain explicit owner approval.', auto_outcome_closure: null,
          },
        },
      };
    }
    if (pathname === '/v1/agent/gate-receipts/gate-norm-1/approval-link') {
      return { body: { data: { sent: false, state: 'not_sent', reason: 'action_text_hidden', approval_link: null } } };
    }
    return { body: { data: {} } };
  }`;

  const ctx = runMcpWithHandler(
    [{ name: 'marrow_agent_runtime', arguments: { action: `Run ${customHome}/scripts/marrow-ship.py abc123`, request_owner_link: true } }],
    handler,
    { HOME: customHome },
  );
  try {
    const rtReq = ctx.requests.find((r) => r.pathname === '/v1/agent/runtime');
    assert.ok(rtReq, 'runtime request must be sent');
    assert.equal(rtReq.body.action, 'Run ~/scripts/marrow-ship.py abc123');
    assert.equal(rtReq.body.action.includes(customHome), false);

    const parsed = JSON.parse(ctx.byId.get(2).result.content[0].text);
    assert.equal(parsed.owner_approval_request.state, 'not_sent');
    assert.equal(parsed.owner_approval_request.reason, 'action_text_hidden');
    assert.match(parsed.owner_approval_request.hint, /Rewrite the action/i);
    assert.match(parsed.owner_approval_request.message, /action_text_hidden/);
  } finally {
    ctx.close();
    fs.rmSync(customHome, { recursive: true, force: true });
  }
});

test('wait_for_approval_ms default is 15000 ms in constant and tool catalog', () => {
  assert.equal(OWNER_APPROVAL_WAIT_DEFAULT_MS, 15_000);
  const runtime = TOOLS.find((t) => t.name === 'marrow_agent_runtime');
  assert.match(runtime.inputSchema.properties.wait_for_approval_ms.description, /15000/);
});

test('passive usage status records sanitized diagnostics (zero paths/secrets) and surfaces in marrow_agent_status', () => {
  const home = fs.mkdtempSync(join(tmpdir(), 'marrow-passive-status-'));
  try {
    recordPassiveUsageStatus({
      harness: 'antigravity',
      status: 'rejected',
      reason: 'transcript_path_rejected',
      homeDir: home,
    });
    recordPassiveUsageStatus({
      harness: 'claude-code',
      status: 'ok',
      reason: 'observed_delta',
      usagesSubmitted: 2,
      homeDir: home,
    });
    // Hostile/secret reason must be sanitized to 'unknown' (never persisted)
    const dummyMarrowKey = ['mrw', 'live', '1234567890abcdef'].join('_');
    recordPassiveUsageStatus({
      harness: 'codex',
      status: 'rejected',
      reason: `/home/secret/path ${dummyMarrowKey}`,
      homeDir: home,
    });

    const snap = readPassiveUsageStatus(home);
    assert.ok(snap);
    assert.equal(snap.harnesses.antigravity.status, 'rejected');
    assert.equal(snap.harnesses.antigravity.reason, 'transcript_path_rejected');
    assert.equal(snap.harnesses['claude-code'].status, 'ok');
    assert.equal(snap.harnesses['claude-code'].usages_submitted, 2);
    assert.equal(snap.harnesses.codex.reason, 'unknown');
    assert.equal(JSON.stringify(snap).includes('/home/secret'), false);
    assert.equal(JSON.stringify(snap).includes(dummyMarrowKey), false);

    const compact = compactPassiveUsageStatus(snap);
    assert.equal(compact.harnesses.antigravity.reason, 'transcript_path_rejected');

    // Verify marrow_agent_status surfaces passive_usage_capture in both compact and verbose modes
    const handler = `({ pathname }) => {
      if (pathname === '/v1/analytics/agent-status') {
        return { body: { data: { health: 'healthy', connected: true, summary: 'Active.' } } };
      }
      return { body: { data: {} } };
    }`;
    const ctx = runMcpWithHandler([
      { name: 'marrow_agent_status', arguments: {} },
      { name: 'marrow_agent_status', arguments: { verbose: true } },
    ], handler, { HOME: home });
    try {
      const compactRes = JSON.parse(ctx.byId.get(2).result.content[0].text);
      const verboseRes = JSON.parse(ctx.byId.get(3).result.content[0].text);
      assert.equal(compactRes.passive_usage_capture.harnesses.antigravity.status, 'rejected');
      assert.equal(compactRes.passive_usage_capture.harnesses.antigravity.reason, 'transcript_path_rejected');
      assert.equal(compactRes.passive_usage_capture.harnesses['claude-code'].status, 'ok');
      assert.equal(compactRes.passive_usage_capture.harnesses['claude-code'].usages_submitted, 2);
      assert.equal(verboseRes.passive_usage_capture.version, 1);
      assert.equal(verboseRes.passive_usage_capture.harnesses.antigravity.harness, 'antigravity');
    } finally {
      ctx.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('settleAfterTool skips lazy normalizedAction computation when no open hold exists', async () => {
  const home = fs.mkdtempSync(join(tmpdir(), 'marrow-lazy-settle-'));
  let called = false;
  try {
    const result = await settleAfterTool(
      {
        apiKey: 'fixture-key',
        baseUrl: 'https://api.example.test',
        sessionId: 'sess-lazy',
        agentId: 'agent-lazy',
        harness: 'claude-code',
        host: 'claude-code',
        hostSessionId: 'host-lazy',
        home,
      },
      {
        correlation: 'corr-none',
        target: 'workspace:process',
        toolUseId: 'toolu_none',
        generationId: null,
        success: true,
        normalizedAction: () => {
          called = true;
          return { tool_kind: 'other' };
        },
      },
    );
    assert.equal(result, null);
    assert.equal(called, false, 'normalizedAction thunk must not be called when there is no open hold');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MCP marrow_agent_runtime redacts secrets BEFORE normalizing $HOME (API_KEY=$HOME/key and Bearer $HOME/token stay redacted)', () => {
  const customHome = fs.mkdtempSync(join(tmpdir(), 'marrow-redact-order-'));
  const handler = `({ pathname, body }) => {
    if (pathname === '/v1/agent/runtime') {
      return {
        body: {
          data: {
            ok: true, action: body.action, decision_id: 'dec-red-1', agent_id: 'agent-batch', session_id: 'sess-batch',
            runtime_authorization: { id: 'gate-red-1', kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'dec-red-1' },
            gate_receipt_id: 'gate-red-1',
            gate_receipt: { id: 'gate-red-1', decision: 'allow', required: false, owner_approval_required: false },
            risk_gate: { allow: true, decision: 'allow', enforcement_decision: 'allow', enforced: false, gate_required: false, gate_receipt_id: 'gate-red-1', risk_level: 'low', reasons: [] },
            status: {}, decision_brief: {}, relevant_lessons: [], deployment_playbooks: [], template_suggestion: {}, before_you_act: null,
            exact_next_action: 'Proceed.', auto_outcome_closure: null,
          },
        },
      };
    }
    return { body: { data: {} } };
  }`;
  const ctx = runMcpWithHandler(
    [
      { name: 'marrow_agent_runtime', arguments: { action: `API_KEY=${customHome}/key` } },
      { name: 'marrow_agent_runtime', arguments: { action: `Bearer ${customHome}/my_secret_token` } },
    ],
    handler,
    { HOME: customHome },
  );
  try {
    const rtReqs = ctx.requests.filter((r) => r.pathname === '/v1/agent/runtime');
    assert.equal(rtReqs.length, 2);
    assert.equal(rtReqs[0].body.action, 'API_KEY=[REDACTED]');
    assert.equal(rtReqs[1].body.action, 'Bearer [REDACTED]');
    assert.equal(rtReqs[0].body.action.includes('~/key'), false);
    assert.equal(rtReqs[1].body.action.includes('~/my_secret_token'), false);
  } finally {
    ctx.close();
    fs.rmSync(customHome, { recursive: true, force: true });
  }
});

test('marrowAgentRuntime fallback, marrowCommit auto_gate, and marrowAuto scope binding handle $HOME actions consistently', async () => {
  const savedHome = process.env.HOME;
  const savedFetch = globalThis.fetch;
  const customHome = '/home/alice-scope-test';
  const rawAction = `Deploy ${customHome}/scripts/marrow-ship.py abc123`;
  const expectedNormalized = 'Deploy ~/scripts/marrow-ship.py abc123';
  const seenRuntimeActions = [];

  try {
    process.env.HOME = customHome;

    // 1. marrowAgentRuntime fallback when server omits runtime.action uses normalizedAction
    globalThis.fetch = async (url, init = {}) => {
      const pathname = new URL(String(url)).pathname;
      const body = init.body ? JSON.parse(String(init.body)) : {};
      if (pathname === '/v1/agent/runtime') {
        seenRuntimeActions.push(body.action);
        return Response.json({
          data: {
            ok: true,
            // Deliberately omit `action` to test fallback assignment
            decision_id: 'dec-scope-1',
            agent_id: 'agent-scope',
            session_id: 'sess-scope',
            fresh_runtime_response: true,
            guidance_obtained: true,
            runtime_authorization: {
              id: 'gate-scope-1',
              kind: 'durable_gate_receipt',
              durable: true,
              decision_state: 'created',
              decision_creation_required: false,
              decision_id: 'dec-scope-1',
            },
            gate_receipt_id: 'gate-scope-1',
            gate_receipt: { id: 'gate-scope-1', decision: 'allow', required: true, owner_approval_required: false },
            risk_gate: { allow: true, decision: 'allow', enforcement_decision: 'allow', enforced: true, gate_required: true, gate_receipt_id: 'gate-scope-1', risk_level: 'low', reasons: [] },
            proof_pack: { required: false, enforced: false, fields: [], missing: [], complete: true, commit_endpoint: '/v1/agent/commit', rule: 'outcome_commit_required' },
            completion_contract: {
              decision_id: 'dec-scope-1',
              decision_creation_required: false,
              decision_state: 'created',
              owner_approval_required: false,
              arbitration_receipt_required: false,
              gate_receipt_required: true,
              must_commit_outcome: true,
              commit_endpoint: '/v1/agent/commit',
              gate_receipt_id: 'gate-scope-1',
              required_commit_fields: ['decision_id', 'success', 'outcome', 'gate_receipt_id'],
            },
            status: {},
            decision_brief: {},
            relevant_lessons: [],
            deployment_playbooks: [],
            template_suggestion: {},
            before_you_act: null,
            exact_next_action: 'Proceed and commit.',
            auto_outcome_closure: null,
          },
        });
      }
      if (pathname === '/v1/agent/commit') {
        return Response.json({
          data: {
            ok: true,
            committed: true,
            decision_id: body.decision_id || 'dec-scope-1',
            gate_receipt_id: body.gate_receipt_id || 'gate-scope-1',
            outcome_state: 'committed',
          },
        });
      }
      return Response.json({ data: { ok: true } });
    };

    const rt = await marrowAgentRuntime('fixture-key', 'https://api.example.test', { action: rawAction }, 'sess-scope', 'agent-scope');
    assert.equal(rt.action, expectedNormalized, 'marrowAgentRuntime fallback must use normalizedAction');

    // 2. marrowCommit auto_gate matches scope when server returns normalized action (or omits it)
    const committed = await marrowCommit(
      'fixture-key',
      'https://api.example.test',
      {
        decision_id: 'dec-scope-1',
        action: rawAction,
        success: true,
        outcome: 'Shipped cleanly',
        auto_gate: true,
      },
      'sess-scope',
      'agent-scope',
    );
    assert.equal(committed.committed, true);

    // 3. marrowAuto matches runtimeDecisionMatchesAutoScope when action contains $HOME
    const autoRes = await marrowAuto(
      'fixture-key',
      'https://api.example.test',
      {
        action: rawAction,
        outcome: 'Shipped cleanly via auto',
        success: true,
        auto_gate: true,
        proof: { summary: 'Verified deploy' },
      },
      'sess-scope',
      'agent-scope',
    );
    assert.equal(autoRes.committed, true);
    assert.equal(autoRes.decision_id, 'dec-scope-1');
    assert.equal(seenRuntimeActions.length, 3);
    assert.ok(seenRuntimeActions.every((a) => a === expectedNormalized), 'every runtime call must send normalized ~/... action');
  } finally {
    if (savedHome === undefined) delete process.env.HOME; else process.env.HOME = savedHome;
    globalThis.fetch = savedFetch;
  }
});
