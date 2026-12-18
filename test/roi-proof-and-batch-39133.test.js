'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'dist', 'cli.js');

const {
  extractModelUsageFromUnknown,
  inferDefaultFirstPartyCaptureContext,
  modelUsageCaptureContextFromEnv,
} = require('../dist/habit-loop-copy.js');
const {
  commitPendingDecisionOutcome,
  enqueuePendingCommitRetry,
  flushPendingCommitRetries,
  recordPendingDecision,
  takePendingDecision,
} = require('../dist/pending-decisions.js');
const {
  antigravityPreActionHookOutput,
  clinePreActionHookOutput,
  closeDeniedDecision,
  cursorPreActionHookOutput,
  geminiPreActionHookOutput,
  grokPreActionHookOutput,
  isDegradedGateNoAuthority,
  preActionHookOutput,
  windsurfPreActionDecision,
} = require('../dist/hook-pre-action.js');
const {
  isDegradedGateReceiptId,
  normalizeRuntimeResult,
  runtimeAuthorizationReceiptId,
} = require('../dist/runtime-contract.js');
const { marrowCommit } = require('../dist/index.js');

function makeTempHome() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'marrow-batch-39133-'));
  fs.chmodSync(home, 0o700);
  const marrowDir = path.join(home, '.marrow');
  fs.mkdirSync(marrowDir, { mode: 0o700, recursive: true });
  fs.chmodSync(marrowDir, 0o700);
  return home;
}

function makeHttpsServer(handler) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'marrow-batch-39133-tls-'));
  const key = path.join(dir, 'k.pem');
  const cert = path.join(dir, 'c.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', cert, '-days', '1',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
  ], { stdio: 'ignore' });
  const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, handler);
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({
        baseUrl: `https://127.0.0.1:${server.address().port}`,
        cert,
        close: () => new Promise((done) => {
          server.closeAllConnections?.();
          server.close(() => {
            fs.rmSync(dir, { recursive: true, force: true });
            done();
          });
        }),
      });
    });
  });
}

function runCliAsync(args, payload, env, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], { env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`CLI ${args.join(' ')} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    child.stdout.on('data', (c) => { stdout += c.toString('utf8'); });
    child.stderr.on('data', (c) => { stderr += c.toString('utf8'); });
    child.on('error', (err) => { clearTimeout(timer); reject(err); });
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
    child.stdin.end(typeof payload === 'string' ? payload : JSON.stringify(payload));
  });
}

// ─── 1. modelUsageCaptureContextFromEnv & Google Gemini endpoint support ───

test('modelUsageCaptureContextFromEnv preserves billing_mode=api and validated billing_host, and extractModelUsageFromUnknown maps generativelanguage.googleapis.com', () => {
  const apiCtx = modelUsageCaptureContextFromEnv({
    MARROW_MODEL_USAGE_BILLING_MODE: 'api',
    MARROW_MODEL_USAGE_BILLING_HOST: 'first_party',
  });
  assert.equal(apiCtx.billing_mode, 'api');
  assert.equal(apiCtx.billing_host, 'first_party');

  const subCtx = modelUsageCaptureContextFromEnv({
    MARROW_MODEL_USAGE_BILLING_MODE: 'subscription',
    MARROW_MODEL_USAGE_BILLING_HOST: 'invalid host with spaces!',
  });
  assert.equal(subCtx.billing_mode, 'subscription');
  assert.equal(subCtx.billing_host, undefined);

  // Google Gemini first-party endpoint
  const geminiUsage = extractModelUsageFromUnknown(
    {
      modelVersion: 'gemini-2.5-pro',
      usageMetadata: { promptTokenCount: 1000, candidatesTokenCount: 200, cachedContentTokenCount: 400, totalTokenCount: 1200 },
    },
    { endpoint: 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent', billing_mode: 'api' },
  );
  assert.equal(geminiUsage?.provider, 'google-gemini');
  assert.equal(geminiUsage?.billing_host, 'first_party');
  assert.equal(geminiUsage?.billing_mode, 'api');

  // Helper returns empty object when MARROW_MODEL_USAGE_ENDPOINT or MARROW_MODEL_USAGE_BILLING_HOST is set
  assert.deepEqual(inferDefaultFirstPartyCaptureContext('anthropic', { MARROW_MODEL_USAGE_ENDPOINT: 'https://proxy.example/v1' }), {});
  assert.deepEqual(inferDefaultFirstPartyCaptureContext('openai', { MARROW_MODEL_USAGE_BILLING_HOST: 'first_party' }), {});
  // Explicit first-party *_BASE_URL stays allowed
  assert.equal(inferDefaultFirstPartyCaptureContext('anthropic', { ANTHROPIC_BASE_URL: 'https://api.anthropic.com' }).billing_host, 'first_party');
  assert.equal(inferDefaultFirstPartyCaptureContext('openai', { OPENAI_BASE_URL: 'https://api.openai.com/v1' }).billing_host, 'first_party');
  assert.equal(inferDefaultFirstPartyCaptureContext('google-gemini', { GEMINI_BASE_URL: 'https://generativelanguage.googleapis.com/v1beta' }).billing_host, 'first_party');
});

// ─── 2. pending-decisions.ts: committed: false & 202 observed_unverified ───

test('commitPendingDecisionOutcome handles 202 observed_unverified, committed: false, and committed: true truthfully without spooling terminal outcomes', async () => {
  const home = makeTempHome();
  const originalFetch = globalThis.fetch;
  const scope = { apiKey: 'key_pd_test', baseUrl: 'https://api.example.test', agentId: 'agent-pd', home };
  const record = {
    id: 'pd_111111111111111111111111',
    key_ref: 'a'.repeat(32),
    decision_id: 'dec_pd_1',
    gate_receipt_id: 'gate_pd_1',
    agent_id: 'agent-pd',
    session_id: 'sess-pd-1',
    tool_use_id: 'toolu_pd_1',
    correlation: 'corr-pd-1',
    action_hash: 'hash-pd-1',
    action: 'classified Bash action: process on workspace',
    target: 'workspace:process',
    action_type: 'process',
    proof_required: false,
    proof_fields: [],
    created_at: Date.now(),
  };

  try {
    // 1) 202 observed_unverified -> committed: false, spooled: false, observedUnverified: true
    globalThis.fetch = async () => new Response(JSON.stringify({
      data: {
        accepted: true,
        committed: false,
        outcome_state: 'observed_unverified',
        outcome_observation_id: 'obs_1234567890abcdef',
        authorization_granted: false,
        trusted_learning_applied: false,
        exact_next_action: 'Record a verified commit with a valid gate receipt.',
      },
    }), { status: 202, headers: { 'content-type': 'application/json' } });

    const obsRes = await commitPendingDecisionOutcome(scope, record, { success: true, harness: 'antigravity' });
    assert.deepEqual(obsRes, { committed: false, spooled: false, observedUnverified: true });
    assert.equal(fs.existsSync(path.join(home, '.marrow', 'pending-decisions', 'state.json')), false, 'must not spool observed_unverified');

    // 2) committed: false (non-observed) -> committed: false, spooled: false
    globalThis.fetch = async () => new Response(JSON.stringify({
      data: { committed: false },
    }), { status: 200, headers: { 'content-type': 'application/json' } });

    const falseRes = await commitPendingDecisionOutcome(scope, record, { success: true, harness: 'claude-code' });
    assert.deepEqual(falseRes, { committed: false, spooled: false });

    // 3) committed: true -> committed: true, spooled: false
    globalThis.fetch = async () => new Response(JSON.stringify({
      data: { committed: true, outcome_state: 'committed' },
    }), { status: 200, headers: { 'content-type': 'application/json' } });

    const okRes = await commitPendingDecisionOutcome(scope, record, { success: true, harness: 'claude-code' });
    assert.deepEqual(okRes, { committed: true, spooled: false });
  } finally {
    globalThis.fetch = originalFetch;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('flushPendingCommitRetries increments flushed only on committed: true and drops terminal observed_unverified and committed: false entries', async () => {
  const home = makeTempHome();
  const originalFetch = globalThis.fetch;
  const scope = { apiKey: 'key_flush_test', baseUrl: 'https://api.example.test', agentId: 'agent-flush', home };
  const past = Date.now() - 60_000;

  try {
    enqueuePendingCommitRetry(scope, { decisionId: 'dec_obs', gateReceiptId: null, sessionId: 's1', success: true, outcome: 'done', now: past });
    enqueuePendingCommitRetry(scope, { decisionId: 'dec_false', gateReceiptId: null, sessionId: 's1', success: true, outcome: 'done', now: past });
    enqueuePendingCommitRetry(scope, { decisionId: 'dec_true', gateReceiptId: 'gate_ok', sessionId: 's1', success: true, outcome: 'done', now: past });

    globalThis.fetch = async (_url, init) => {
      const body = JSON.parse(String(init.body));
      if (body.decision_id === 'dec_obs') {
        return new Response(JSON.stringify({
          data: {
            accepted: true,
            committed: false,
            outcome_state: 'observed_unverified',
            outcome_observation_id: 'obs_flush_1',
            authorization_granted: false,
            trusted_learning_applied: false,
            exact_next_action: 'Record a verified commit with a valid gate receipt.',
          },
        }), { status: 202, headers: { 'content-type': 'application/json' } });
      }
      if (body.decision_id === 'dec_false') {
        return new Response(JSON.stringify({ data: { committed: false } }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ data: { committed: true } }), { status: 200, headers: { 'content-type': 'application/json' } });
    };

    const flushed = await flushPendingCommitRetries(scope, 5, 3_000);
    assert.equal(flushed, 1, 'only committed: true counts as flushed');

    const stateFile = path.join(home, '.marrow', 'pending-decisions', 'state.json');
    const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.deepEqual(state.retries, [], 'terminal observed_unverified and committed: false must be dropped from retry queue');
  } finally {
    globalThis.fetch = originalFetch;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

// ─── 3. hook-pre-action.ts: degraded_gate_no_authority fail-closed ───

test('degraded_gate_no_authority fails closed on Antigravity, Claude Code, and all hosts (both review_required and missing risk_gate)', () => {
  const degradedWithReview = {
    ok: true,
    decision_id: 'dec_degraded_1',
    gate_receipt_id: 'degraded_gate_11111111',
    runtime_authorization: {
      id: 'degraded_gate_11111111',
      kind: 'degraded_gate_no_authority',
      durable: false,
      decision_state: 'unknown',
      decision_creation_required: false,
      decision_creation_endpoint: null,
    },
    gate_receipt: {
      id: 'degraded_gate_11111111',
      kind: 'degraded_gate_no_authority',
      durable: false,
      required: true,
      decision: 'review_required',
    },
    risk_gate: {
      allow: false,
      decision: 'review_required',
      enforced: true,
      risk_level: 'high',
      reasons: [{ code: 'gate_authority_degraded', severity: 'high', message: 'Governance store is degraded.' }],
    },
  };
  const degradedMissingRiskGate = {
    ok: true,
    gate_receipt: {
      id: 'degraded_gate_22222222',
      kind: 'degraded_gate_no_authority',
      durable: false,
      required: true,
    },
  };

  assert.equal(isDegradedGateNoAuthority(degradedWithReview), true);
  assert.equal(isDegradedGateNoAuthority(degradedMissingRiskGate), true);
  assert.equal(runtimeAuthorizationReceiptId(degradedWithReview), null);

  // normalizeRuntimeResult preserves degraded_gate_no_authority instead of upgrading to durable_gate_receipt
  const normalized = normalizeRuntimeResult(degradedWithReview);
  assert.equal(normalized?.runtime_authorization?.kind, 'degraded_gate_no_authority');
  assert.equal(normalized?.runtime_authorization?.durable, false);
  assert.equal(normalized?.hard_gate_obtained, false);
  assert.equal(runtimeAuthorizationReceiptId(normalized), null);

  for (const [label, runtime] of [
    ['review_required', degradedWithReview],
    ['missing risk_gate', degradedMissingRiskGate],
  ]) {
    const control = { runtime, permit: null, protectedRisk: false };

    const agy = antigravityPreActionHookOutput(control, { available: true, unavailableReason: '' });
    assert.equal(agy.decision, 'deny', `Antigravity must deny (${label})`);
    assert.match(agy.reason, /degraded/i);
    assert.match(agy.reason, /retry once governance recovers/i);
    assert.doesNotMatch(agy.reason, /waiting for the account owner's approval/i);

    const claude = preActionHookOutput(control, 'claude-code', { available: true, unavailableReason: '' }, true);
    assert.equal(claude.hookSpecificOutput?.permissionDecision, 'deny', `Claude Code must deny (${label})`);
    assert.match(claude.hookSpecificOutput?.permissionDecisionReason, /degraded/i);
    assert.match(claude.hookSpecificOutput?.permissionDecisionReason, /retry once governance recovers/i);

    assert.equal(cursorPreActionHookOutput(control).permission, 'deny', `Cursor must deny (${label})`);
    assert.equal(clinePreActionHookOutput(control).cancel, true, `Cline must deny (${label})`);
    assert.equal(windsurfPreActionDecision(control).exitCode, 2, `Windsurf must deny (${label})`);
    assert.equal(geminiPreActionHookOutput(control).decision, 'deny', `Gemini must deny (${label})`);
    assert.equal(grokPreActionHookOutput(control).decision, 'deny', `Grok must deny (${label})`);
  }
});

test('end-to-end PreToolUse on degraded_gate_no_authority denies without prompting for approval and omits degraded gate_receipt_id from closeDeniedDecision', async () => {
  const commitBodies = [];
  const srv = await makeHttpsServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const body = raw ? JSON.parse(raw) : {};
      const pathname = String(req.url).split('?')[0];
      if (pathname === '/v1/agent/runtime') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          data: {
            ok: true,
            decision_id: 'dec_degraded_e2e',
            gate_receipt_id: 'degraded_gate_e2e_9999',
            runtime_authorization: {
              id: 'degraded_gate_e2e_9999',
              kind: 'degraded_gate_no_authority',
              durable: false,
              decision_state: 'unknown',
              decision_creation_required: false,
              decision_creation_endpoint: null,
            },
            gate_receipt: {
              id: 'degraded_gate_e2e_9999',
              kind: 'degraded_gate_no_authority',
              durable: false,
              required: true,
              decision: 'review_required',
              owner_approval_required: true,
            },
            risk_gate: {
              allow: false,
              decision: 'review_required',
              enforced: true,
              gate_required: true,
              owner_approval_required: true,
              risk_level: 'high',
              reasons: [{ code: 'gate_authority_degraded', severity: 'high', message: 'Governance D1 authority degraded.' }],
            },
            completion_contract: {
              owner_approval: {
                mode: 'ordinary_non_arbitrated',
                host_approval_endpoint: '/v1/agent/gate-receipts/degraded_gate_e2e_9999/host-approval',
                approval_status_endpoint: '/v1/agent/gate-receipts/degraded_gate_e2e_9999/owner-approval',
              },
            },
            proof_pack: { required: false, enforced: false, fields: [], missing: [], complete: true },
          },
        }));
      }
      if (pathname === '/v1/agent/commit') {
        commitBodies.push(body);
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ data: { committed: true } }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ data: { accepted: true } }));
    });
  });

  const home = makeTempHome();
  try {
    const env = {
      ...process.env,
      HOME: home,
      NODE_EXTRA_CA_CERTS: srv.cert,
      MARROW_API_KEY: 'fixture_degraded_key_1234',
      MARROW_BASE_URL: srv.baseUrl,
      MARROW_HOOK_BACKGROUND_NUDGE: 'false',
    };

    const agyRes = await runCliAsync(['antigravity-pre-action-hook'], {
      conversationId: 'conv-degraded-1',
      hookEventName: 'PreToolUse',
      cwd: '/tmp/ws',
      toolCall: { id: 'toolu_deg_1', name: 'run_command', args: { CommandLine: 'git push origin feat/test' } },
    }, env);
    assert.equal(agyRes.status, 0, agyRes.stderr);
    const agyOut = JSON.parse(agyRes.stdout);
    assert.equal(agyOut.decision, 'deny', 'must deny (never force_ask) on degraded_gate_no_authority');
    assert.match(agyOut.reason, /degraded/i);

    assert.equal(commitBodies.length, 1);
    assert.equal(commitBodies[0].decision_id, 'dec_degraded_e2e');
    assert.equal(commitBodies[0].gate_receipt_id, undefined, 'must never pass degraded_gate_* receipt to closeDeniedDecision');
    assert.equal(fs.existsSync(path.join(home, '.marrow', 'pending-decisions', 'state.json')), false, 'must never record pending decision on degraded deny');
  } finally {
    await srv.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('degraded_gate_* hardening: slim upgrade attempt, null/conflicting receiptId, low_risk_allowed block, missing risk_gate normalization, and commit/pending rejection', async () => {
  assert.equal(isDegradedGateReceiptId('degraded_gate_abc-123'), true);
  assert.equal(isDegradedGateReceiptId('gate_normal_123'), false);

  // 1) Slim response carrying degraded_gate_* ID or degraded kind must NEVER upgrade to durable/hard_gate/allow
  const slimDegraded = normalizeRuntimeResult({
    response_mode: 'slim',
    ok: true,
    decision: 'allow',
    risk_level: 'low',
    gate_required: true,
    proof_required: false,
    proof_complete: true,
    gate_receipt_id: 'degraded_gate_slim_01',
    gate_receipt: { id: 'degraded_gate_slim_01', kind: 'degraded_gate_no_authority', required: true },
  });
  assert.ok(slimDegraded, 'slim degraded response must normalize fail-closed');
  assert.equal(slimDegraded.runtime_authorization?.kind, 'degraded_gate_no_authority');
  assert.equal(slimDegraded.runtime_authorization?.durable, false);
  assert.equal(slimDegraded.runtime_authorization?.authorization_granted, false);
  assert.equal(slimDegraded.runtime_authorization?.permit_eligible, false);
  assert.equal(slimDegraded.hard_gate_obtained, false);
  assert.equal(slimDegraded.authorization_state, 'unverified');
  assert.equal(slimDegraded.risk_gate?.allow, false);
  assert.equal(runtimeAuthorizationReceiptId(slimDegraded), null);
  assert.equal(isDegradedGateNoAuthority(slimDegraded), true);
  assert.equal(antigravityPreActionHookOutput({ runtime: slimDegraded, permit: null, protectedRisk: false }).decision, 'deny');
  assert.equal(preActionHookOutput({ runtime: slimDegraded, permit: null, protectedRisk: false }, 'claude-code').hookSpecificOutput?.permissionDecision, 'deny');

  // 2) Null or conflicting receiptId with degraded marker still emits degraded_gate_no_authority runtime_authorization
  const conflictingDegraded = normalizeRuntimeResult({
    ok: true,
    gate_receipt_id: 'degraded_gate_conflict_a',
    runtime_authorization: { id: 'degraded_gate_conflict_b', kind: 'degraded_gate_no_authority', durable: false },
    risk_gate: { allow: false, decision: 'review_required', enforced: true, risk_level: 'high', reasons: [] },
  });
  assert.ok(conflictingDegraded);
  assert.equal(conflictingDegraded.runtime_authorization?.kind, 'degraded_gate_no_authority');
  assert.equal(conflictingDegraded.runtime_authorization?.durable, false);
  assert.equal(conflictingDegraded.runtime_authorization?.authorization_granted, false);
  assert.equal(conflictingDegraded.runtime_authorization?.permit_eligible, false);
  assert.equal(conflictingDegraded.authorization_state, 'unverified');

  const nullIdDegraded = normalizeRuntimeResult({
    ok: true,
    gate_receipt: { id: '', kind: 'degraded_gate_no_authority', durable: false, required: true },
    risk_gate: { allow: false, decision: 'review_required', enforced: true, risk_level: 'high', reasons: [] },
  });
  assert.ok(nullIdDegraded);
  assert.equal(nullIdDegraded.runtime_authorization?.kind, 'degraded_gate_no_authority');
  assert.equal(nullIdDegraded.runtime_authorization?.durable, false);

  // 3) Degraded response with low-risk allow fields must NEVER get authorization_state === 'low_risk_allowed'
  const lowRiskDegraded = normalizeRuntimeResult({
    ok: true,
    gate_receipt_id: 'degraded_gate_lowrisk_1',
    risk_gate: { allow: true, decision: 'allow', risk_level: 'low', reasons: [], gate_receipt_id: 'degraded_gate_lowrisk_1' },
  });
  assert.ok(lowRiskDegraded);
  assert.notEqual(lowRiskDegraded.authorization_state, 'low_risk_allowed');
  assert.equal(lowRiskDegraded.authorization_state, 'unverified');
  assert.equal(lowRiskDegraded.runtime_authorization?.kind, 'degraded_gate_no_authority');
  assert.equal(isDegradedGateNoAuthority(lowRiskDegraded), true);

  // 4) Raw degraded payload with missing/malformed risk_gate normalizes to fail-closed degraded runtime object (never null)
  const missingRiskGate = normalizeRuntimeResult({
    ok: true,
    action: 'classified Bash action: deploy on production',
    gate_receipt_id: 'degraded_gate_norisk_1',
    gate_receipt: { id: 'degraded_gate_norisk_1', kind: 'degraded_gate_no_authority', durable: false, required: true },
  });
  assert.ok(missingRiskGate, 'missing risk_gate with degraded marker must normalize to fail-closed object, not null');
  assert.equal(missingRiskGate.risk_gate.allow, false);
  assert.equal(missingRiskGate.risk_gate.decision, 'review_required');
  assert.equal(missingRiskGate.risk_gate.enforced, true);
  assert.equal(missingRiskGate.runtime_authorization?.kind, 'degraded_gate_no_authority');
  assert.equal(missingRiskGate.runtime_authorization?.durable, false);
  assert.equal(antigravityPreActionHookOutput({ runtime: missingRiskGate, permit: null, protectedRisk: false }).decision, 'deny');

  // 5) marrowCommit rejects degraded_gate_* IDs; recordPendingDecision and closeDeniedDecision strip them
  await assert.rejects(
    () => marrowCommit('fixture-key', 'https://api.example.test', {
      decision_id: 'dec_deg_reject',
      success: true,
      outcome: 'done',
      gate_receipt_id: 'degraded_gate_bad_1',
      auto_gate: false,
    }),
    TypeError,
  );

  const home = makeTempHome();
  const originalFetch = globalThis.fetch;
  try {
    const scope = { apiKey: 'key_deg_strip', baseUrl: 'https://api.example.test', agentId: 'agent-1', home };
    recordPendingDecision(scope, {
      decisionId: 'dec_strip_1',
      gateReceiptId: 'degraded_gate_strip_1',
      sessionId: 'sess-strip',
      toolUseId: 'toolu_strip_1',
      correlation: 'corr-strip',
      actionHash: 'hash-strip',
      action: 'test',
      target: 'repo',
      actionType: 'process',
    });
    const taken = takePendingDecision(scope, {
      sessionId: 'sess-strip',
      toolUseId: 'toolu_strip_1',
      correlation: 'corr-strip',
      actionHash: 'hash-strip',
    });
    assert.equal(taken?.gate_receipt_id, null, 'recordPendingDecision must strip degraded_gate_* receipt ID');

    const sent = [];
    globalThis.fetch = async (_url, init) => {
      sent.push(JSON.parse(String(init.body)));
      return Response.json({ data: { committed: true } }, { status: 200 });
    };
    const closed = await closeDeniedDecision(
      'key_deg_strip',
      'https://api.example.test',
      { decisionId: 'dec_close_strip', gateReceiptId: 'degraded_gate_close_1' },
      'degraded hold',
      'sess-strip',
      'agent-1',
    );
    assert.equal(closed, true);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].gate_receipt_id, undefined, 'closeDeniedDecision must strip degraded_gate_* receipt ID');
  } finally {
    globalThis.fetch = originalFetch;
    fs.rmSync(home, { recursive: true, force: true });
  }
});
