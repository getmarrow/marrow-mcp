'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn, spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'dist', 'cli.js');

const {
  MarrowRequestError,
  requestErrorFromResponse,
  structuredRequestFailure,
} = require('../dist/request-reliability.js');
const {
  antigravityPreActionHookOutput,
  classifyTool,
  mayPrintEnvironment,
  ownerApprovalPrompt,
  preActionHookOutput,
} = require('../dist/hook-pre-action.js');
const {
  normalizeHookEventPayload,
  privateHookLoopGuardPayload,
  stableToolCorrelation,
  exactHookTarget,
} = require('../dist/hook-contract.js');
const {
  ANTIGRAVITY_USAGE_LIMITS,
  observeAntigravityNativeUsage,
} = require('../dist/antigravity-native-usage.js');
const { CLAUDE_USAGE_LIMITS } = require('../dist/claude-native-usage.js');
const { CODEX_USAGE_LIMITS } = require('../dist/codex-native-usage.js');
const { SESSION_END_TIMEOUT_MS } = require('../dist/hook-session.js');
const {
  ANTIGRAVITY_NATIVE_HOOK_ACTIVITY,
  hostCapabilityInstructions,
  resolveHostCapability,
} = require('../dist/host-capability.js');
const {
  readLocalHookActivity,
  recordLocalHookActivity,
} = require('../dist/hook-activity.js');
const {
  MAX_PENDING_DECISIONS,
  PENDING_DECISION_TTL_MS,
  commitPendingDecisionOutcome,
  flushPendingCommitRetries,
  recordPendingDecision,
  takePendingDecision,
} = require('../dist/pending-decisions.js');
const { applyOwnerApprovalWaitToRuntime } = require('../dist/index.js');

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

function makeTempHome(withMarrowDir = true) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'marrow-batch-20261215-'));
  fs.chmodSync(home, 0o700);
  if (withMarrowDir) {
    const marrowDir = path.join(home, '.marrow');
    fs.mkdirSync(marrowDir, { mode: 0o700, recursive: true });
    fs.chmodSync(marrowDir, 0o700);
  }
  return home;
}

function makeHttpsServer(handler) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'marrow-batch-tls-'));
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
        port: server.address().port,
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

// ─── 1. C1 + M4: cf-ray visibility & Edge HTTP 403 WAF hash-only retry ───

test('M4: requestErrorFromResponse stores cf-ray and includes it in message, exactFix, and structuredRequestFailure', () => {
  const ray = '8f9a1b2c3d4e5f60-SJC';
  const err = requestErrorFromResponse(new Response('<html>Forbidden</html>', {
    status: 403,
    headers: { 'content-type': 'text/html', 'cf-ray': ray },
  }));
  assert.equal(err.code, 'edge_access_denied');
  assert.equal(err.cfRay, ray);
  assert.match(err.message, new RegExp(`cf-ray: ${ray}`));
  assert.match(err.exactFix, new RegExp(ray));

  const structured = structuredRequestFailure(err);
  assert.equal(structured.error.cf_ray, ray);
  assert.match(structured.error.message, new RegExp(ray));

  // Unsafe/malformed cf-ray header value is sanitized to null.
  const badRay = requestErrorFromResponse(new Response('<html>Forbidden</html>', {
    status: 403,
    headers: { 'cf-ray': 'bad ray injected!' },
  }));
  assert.equal(badRay.code, 'edge_access_denied');
  assert.equal(badRay.cfRay, null);
  assert.equal(structuredRequestFailure(badRay).error.cf_ray, undefined);
});

test('C1: PreToolUse retries once with hash-only normalized_action on Cloudflare WAF 403 for both protected and routine commands', async () => {
  const runtimeBodies = [];
  const srv = await makeHttpsServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const body = raw ? JSON.parse(raw) : {};
      const pathname = String(req.url).split('?')[0];
      if (pathname === '/v1/agent/runtime') {
        runtimeBodies.push(body);
        if (typeof body?.normalized_action?.tool_input?.command === 'string') {
          res.writeHead(403, { 'content-type': 'text/html', 'cf-ray': '8f00waf403test-SJC' });
          return res.end('<html>WAF blocked shell text</html>');
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          data: {
            ok: true,
            decision_id: 'dec_waf_retry_ok',
            gate_receipt_id: 'gate_waf_retry_ok',
            runtime_authorization: { id: 'gate_waf_retry_ok', kind: 'durable_gate_receipt', durable: true, decision_id: 'dec_waf_retry_ok' },
            risk_gate: { allow: true, decision: 'allow', enforced: true, gate_required: true, risk_level: 'high', reasons: [] },
            proof_pack: { required: false, enforced: false, fields: [], missing: [], complete: true },
          },
        }));
      }
      if (pathname === '/v1/agent/enforcement' && body.operation === 'issue') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ data: { permit_id: 'prm_waf_1', permit: 'signed-permit' } }));
      }
      if (pathname === '/v1/agent/enforcement' && body.operation === 'verify') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ data: { permit_id: 'prm_waf_1', verified: true } }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ data: { accepted: true } }));
    });
  });

  const home = makeTempHome();
  try {
    const baseEnv = {
      ...process.env,
      HOME: home,
      NODE_EXTRA_CA_CERTS: srv.cert,
      MARROW_API_KEY: 'fixture_waf_retry_key_1234',
      MARROW_BASE_URL: srv.baseUrl,
      MARROW_HOOK_BACKGROUND_NUDGE: 'false',
    };

    // 1) Protected Antigravity run_command (`git push origin feat/waf-test`)
    const protectedRes = await runCliAsync(['antigravity-pre-action-hook'], {
      conversationId: 'conv-waf-1',
      hookEventName: 'PreToolUse',
      cwd: '/tmp/ws',
      toolCall: { id: 'toolu_waf_1', name: 'run_command', args: { CommandLine: 'git push origin feat/waf-test' } },
    }, baseEnv);
    assert.equal(protectedRes.status, 0, protectedRes.stderr);
    assert.deepEqual(JSON.parse(protectedRes.stdout), { decision: 'allow' });
    assert.equal(runtimeBodies.length, 2, 'must send raw text first, then retry once hash-only');
    assert.equal(typeof runtimeBodies[0].normalized_action.tool_input.command, 'string');
    assert.equal(runtimeBodies[1].normalized_action.tool_input.command, undefined);
    assert.equal(
      runtimeBodies[1].normalized_action.tool_input.command_sha256,
      runtimeBodies[0].normalized_action.tool_input.command_sha256,
      'hash-only retry must preserve exact command_sha256',
    );

    // 2) Unprotected routine Antigravity run_command (`mkdir -p build/out`)
    runtimeBodies.length = 0;
    const routineRes = await runCliAsync(['antigravity-pre-action-hook'], {
      conversationId: 'conv-waf-1',
      hookEventName: 'PreToolUse',
      cwd: '/tmp/ws',
      toolCall: { id: 'toolu_waf_2', name: 'run_command', args: { CommandLine: 'mkdir -p build/out' } },
    }, baseEnv);
    assert.equal(routineRes.status, 0, routineRes.stderr);
    assert.deepEqual(JSON.parse(routineRes.stdout), { decision: 'allow' });
    assert.equal(runtimeBodies.length, 2, 'unprotected command also retries hash-only instead of swallowing 403');
    assert.equal(runtimeBodies[1].normalized_action.tool_input.command, undefined);
  } finally {
    await srv.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('C1: persistent edge_access_denied on unprotected action surfaces non-blocking notice on Claude Code instead of silent {}', () => {
  const out = preActionHookOutput({
    runtime: null,
    permit: null,
    protectedRisk: false,
    failure: 'unavailable',
    enforcementError: "Marrow's network edge refused this request (HTTP 403), so this protected action was denied. This is not an outage; retry once, and if it repeats tell the owner.",
  }, 'claude-code');
  assert.equal(out.hookSpecificOutput?.permissionDecision, undefined);
  assert.match(out.hookSpecificOutput?.additionalContext || '', /network edge refused this request \(HTTP 403\)/);
});

// ─── 2. C2 + H4 + Antigravity run_command exit code failure detection ───

test('C2 unit: pending-decisions tracker enforces 0600 permissions, key isolation, TTL, size cap, and atomic take', () => {
  const home = makeTempHome();
  try {
    const scopeA = { apiKey: 'key_alpha', baseUrl: 'https://api.example.test', agentId: 'agent-a', home };
    const scopeB = { apiKey: 'key_beta', baseUrl: 'https://api.example.test', agentId: 'agent-a', home };

    const now = 1_700_000_000_000;
    assert.equal(recordPendingDecision(scopeA, {
      decisionId: 'dec_unit_1',
      gateReceiptId: 'gate_unit_1',
      sessionId: 'sess-1',
      toolUseId: 'toolu_1',
      correlation: 'corr_1',
      actionHash: 'hash_1',
      action: 'classified Bash action: build',
      target: 'repo',
      actionType: 'shell',
      now,
    }), true);

    const stateFile = path.join(home, '.marrow', 'pending-decisions', 'state.json');
    assert.equal(fs.lstatSync(stateFile).mode & 0o777, 0o600);
    assert.equal(fs.lstatSync(path.dirname(stateFile)).mode & 0o777, 0o700);

    // Different API key cannot see scopeA's record.
    assert.equal(takePendingDecision(scopeB, {
      sessionId: 'sess-1',
      toolUseId: 'toolu_1',
      correlation: 'corr_1',
      actionHash: 'hash_1',
      now: now + 1000,
    }), null);

    // Expired record is pruned on read.
    assert.equal(takePendingDecision(scopeA, {
      sessionId: 'sess-1',
      toolUseId: 'toolu_1',
      correlation: 'corr_1',
      actionHash: 'hash_1',
      now: now + PENDING_DECISION_TTL_MS + 1,
    }), null);

    // Re-record and take atomically via correlation+actionHash fallback.
    recordPendingDecision(scopeA, {
      decisionId: 'dec_unit_2',
      gateReceiptId: 'gate_unit_2',
      sessionId: 'sess-1',
      toolUseId: null,
      correlation: 'corr_2',
      actionHash: 'hash_2',
      action: 'classified Bash action: test',
      target: 'repo',
      actionType: 'shell',
      now,
    });
    const taken = takePendingDecision(scopeA, {
      sessionId: 'sess-1',
      toolUseId: null,
      correlation: 'corr_2',
      actionHash: 'hash_2',
      now: now + 500,
    });
    assert.equal(taken?.decision_id, 'dec_unit_2');
    // Second take returns null (atomic removal prevents double-commit).
    assert.equal(takePendingDecision(scopeA, {
      sessionId: 'sess-1',
      toolUseId: null,
      correlation: 'corr_2',
      actionHash: 'hash_2',
      now: now + 600,
    }), null);

    // Size cap enforcement.
    for (let i = 0; i < MAX_PENDING_DECISIONS + 15; i += 1) {
      recordPendingDecision(scopeA, {
        decisionId: `dec_cap_${i}`,
        gateReceiptId: null,
        sessionId: 'sess-cap',
        toolUseId: `toolu_cap_${i}`,
        correlation: `corr_cap_${i}`,
        actionHash: `hash_cap_${i}`,
        action: 'test',
        target: 'repo',
        actionType: 'shell',
        now: now + i,
      });
    }
    const rawState = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(rawState.pending.length, MAX_PENDING_DECISIONS);
    assert.equal(rawState.pending[0].decision_id, 'dec_cap_15');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('C2 + Antigravity run_command exit code: non-zero exit code in result normalizes to success:false while code 0 stays success:true', () => {
  const failedCmd = normalizeHookEventPayload({
    conversationId: 'conv-exit-1',
    hookEventName: 'PostToolUse',
    error: '',
    result: 'Command exited with code 1.\n\nCommand output:\nError: tests failed',
    toolCall: { id: 'toolu_exit_1', name: 'run_command', args: { CommandLine: 'npm run build' } },
  });
  assert.equal(failedCmd.success, false);
  assert.equal(privateHookLoopGuardPayload(failedCmd).toolResult?.error, 'exit_code_1');

  const okCmdWithSpoofedStdout = normalizeHookEventPayload({
    conversationId: 'conv-exit-1',
    hookEventName: 'PostToolUse',
    error: '',
    result: 'Command exited with code 0.\n\nCommand output:\nCommand exited with code 1.',
    toolCall: { id: 'toolu_exit_2', name: 'run_command', args: { CommandLine: 'echo "Command exited with code 1."' } },
  });
  assert.equal(okCmdWithSpoofedStdout.success, true);

  const truncatedFail = normalizeHookEventPayload({
    conversationId: 'conv-exit-1',
    hookEventName: 'PostToolUse',
    error: '',
    result: 'The tool output was truncated.\n\nHere is a preview:\nCommand exited with code 2.\nSyntax error',
    toolCall: { id: 'toolu_exit_3', name: 'run_command', args: { CommandLine: 'tsc' } },
  });
  assert.equal(truncatedFail.success, false);
  assert.equal(privateHookLoopGuardPayload(truncatedFail).toolResult?.error, 'exit_code_2');
});

test('C2 + H4 end-to-end: allowed PreToolUse decision commits real success/failure on PostToolUse and hands off proof-required decisions on Antigravity', async () => {
  const commits = [];
  let nextDecision = 'dec_e2e_ok';
  let nextProofRequired = false;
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
            decision_id: nextDecision,
            gate_receipt_id: `gate_${nextDecision}`,
            runtime_authorization: { id: `gate_${nextDecision}`, kind: 'durable_gate_receipt', durable: true, decision_id: nextDecision },
            risk_gate: { allow: true, decision: 'allow', enforced: false, gate_required: false, risk_level: 'low', reasons: [] },
            proof_pack: nextProofRequired
              ? { required: true, enforced: true, fields: ['summary', 'checks'], missing: ['summary', 'checks'], complete: false }
              : { required: false, enforced: false, fields: [], missing: [], complete: true },
          },
        }));
      }
      if (pathname === '/v1/agent/enforcement' && body.operation === 'issue') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ data: { permit_id: 'prm_c2_1', permit: 'signed-permit' } }));
      }
      if (pathname === '/v1/agent/enforcement' && body.operation === 'verify') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ data: { permit_id: 'prm_c2_1', verified: true } }));
      }
      if (pathname === '/v1/agent/commit') {
        commits.push(body);
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ data: { committed: true, decision_id: body.decision_id } }));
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
      MARROW_API_KEY: 'fixture_c2_e2e_key_9999',
      MARROW_BASE_URL: srv.baseUrl,
      MARROW_HOOK_BACKGROUND_NUDGE: 'false',
    };

    // Case 1: Allowed routine command -> PostToolUse with exit code 0 -> commits success: true.
    nextDecision = 'dec_e2e_ok';
    nextProofRequired = false;
    const pre1 = await runCliAsync(['antigravity-pre-action-hook'], {
      conversationId: 'conv-c2-1',
      hookEventName: 'PreToolUse',
      cwd: '/tmp/ws',
      toolCall: { id: 'toolu_c2_1', name: 'run_command', args: { CommandLine: 'mkdir -p dist/out' } },
    }, env);
    assert.equal(pre1.status, 0, pre1.stderr);
    assert.deepEqual(JSON.parse(pre1.stdout), { decision: 'allow' });

    const post1 = await runCliAsync(['antigravity-hook'], {
      conversationId: 'conv-c2-1',
      hookEventName: 'PostToolUse',
      cwd: '/tmp/ws',
      error: '',
      result: 'Command exited with code 0.\n',
      toolCall: { id: 'toolu_c2_1', name: 'run_command', args: { CommandLine: 'mkdir -p dist/out' } },
    }, env);
    assert.equal(post1.status, 0, post1.stderr);
    assert.deepEqual(JSON.parse(post1.stdout), {});
    assert.equal(commits.length, 1);
    assert.equal(commits[0].decision_id, 'dec_e2e_ok');
    assert.equal(commits[0].gate_receipt_id, 'gate_dec_e2e_ok');
    assert.equal(commits[0].success, true);

    // Case 2: Allowed routine command -> PostToolUse with exit code 1 -> commits success: false.
    nextDecision = 'dec_e2e_fail';
    nextProofRequired = false;
    await runCliAsync(['antigravity-pre-action-hook'], {
      conversationId: 'conv-c2-1',
      hookEventName: 'PreToolUse',
      cwd: '/tmp/ws',
      toolCall: { id: 'toolu_c2_2', name: 'run_command', args: { CommandLine: 'mkdir /nonexistent/a/b' } },
    }, env);
    const post2 = await runCliAsync(['antigravity-hook'], {
      conversationId: 'conv-c2-1',
      hookEventName: 'PostToolUse',
      cwd: '/tmp/ws',
      error: '',
      result: 'Command exited with code 1.\nmkdir: cannot create directory',
      toolCall: { id: 'toolu_c2_2', name: 'run_command', args: { CommandLine: 'mkdir /nonexistent/a/b' } },
    }, env);
    assert.equal(post2.status, 0, post2.stderr);
    assert.equal(commits.length, 2);
    assert.equal(commits[1].decision_id, 'dec_e2e_fail');
    assert.equal(commits[1].success, false);

    // Case 3 (H4): Proof-required action on Antigravity hands off decision_id + proof fields via hookSpecificOutput instead of {}.
    nextDecision = 'dec_e2e_proof';
    nextProofRequired = true;
    await runCliAsync(['antigravity-pre-action-hook'], {
      conversationId: 'conv-c2-1',
      hookEventName: 'PreToolUse',
      cwd: '/tmp/ws',
      toolCall: { id: 'toolu_c2_3', name: 'run_command', args: { CommandLine: 'mkdir -p release/stage' } },
    }, env);
    const post3 = await runCliAsync(['antigravity-hook'], {
      conversationId: 'conv-c2-1',
      hookEventName: 'PostToolUse',
      cwd: '/tmp/ws',
      error: '',
      result: 'Command exited with code 0.\n',
      toolCall: { id: 'toolu_c2_3', name: 'run_command', args: { CommandLine: 'mkdir -p release/stage' } },
    }, env);
    assert.equal(post3.status, 0, post3.stderr);
    const handoffOut = JSON.parse(post3.stdout);
    assert.equal(handoffOut.hookSpecificOutput?.hookEventName, 'PostToolUse');
    assert.match(handoffOut.hookSpecificOutput?.additionalContext || '', /dec_e2e_proof/);
    assert.match(handoffOut.hookSpecificOutput?.additionalContext || '', /summary, checks/);
    assert.equal(commits.length, 2, 'proof-required success must hand off instead of committing without proof');
  } finally {
    await srv.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('C2 retry spool: transient 503 commit failure spools locally and flushes on retry', async () => {
  const home = makeTempHome();
  const originalFetch = globalThis.fetch;
  try {
    const scope = { apiKey: 'key_retry_test', baseUrl: 'https://api.example.test', agentId: 'agent-r', home };
    const record = {
      id: 'pd_0123456789abcdef01234567',
      key_ref: '0'.repeat(32),
      decision_id: 'dec_retry_1',
      gate_receipt_id: 'gate_retry_1',
      agent_id: 'agent-r',
      session_id: 'sess-r',
      tool_use_id: 'toolu_r',
      correlation: 'corr_r',
      action_hash: 'hash_r',
      action: 'classified Bash action: build',
      target: 'repo',
      action_type: 'shell',
      proof_required: false,
      proof_fields: [],
      created_at: Date.now(),
    };
    let attempts = 0;
    globalThis.fetch = async () => {
      attempts += 1;
      if (attempts <= 2) {
        return new Response('{"error":"temporary outage"}', { status: 503 });
      }
      return Response.json({ data: { committed: true, decision_id: 'dec_retry_1' } }, { status: 200 });
    };

    const first = await commitPendingDecisionOutcome(scope, record, { success: true, harness: 'antigravity', timeoutMs: 1_000 });
    assert.equal(first.committed, false);
    assert.equal(first.spooled, true);

    // Move next_at into the past so flushPendingCommitRetries immediately picks it up.
    const stateFile = path.join(home, '.marrow', 'pending-decisions', 'state.json');
    const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    st.retries[0].next_at = Date.now() - 1000;
    fs.writeFileSync(stateFile, JSON.stringify(st), { mode: 0o600 });

    const flushed = await flushPendingCommitRetries(scope, 2, 1_500);
    assert.equal(flushed, 1);
    const after = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(after.retries.length, 0);
  } finally {
    globalThis.fetch = originalFetch;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

// ─── 3. H1 + M5: Passive usage readMs, oversized-line skip, provider & billing_host ───

test('H1 + M5: native usage collectors have 200ms readMs, map Claude/OpenAI/Gemini providers, and gate billing_host on verified endpoint', () => {
  assert.equal(ANTIGRAVITY_USAGE_LIMITS.readMs, 200);
  assert.equal(CLAUDE_USAGE_LIMITS.readMs, 200);
  assert.equal(CODEX_USAGE_LIMITS.readMs, 200);

  const convId = '55555555-5555-4555-8555-555555555555';
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-m5-'));
  const brainRoot = path.join(base, 'brain');
  const logsDir = path.join(brainRoot, convId, '.system_generated', 'logs');
  fs.mkdirSync(logsDir, { recursive: true, mode: 0o755 });
  for (const d of [base, brainRoot, path.join(brainRoot, convId), path.join(brainRoot, convId, '.system_generated'), logsDir]) {
    fs.chmodSync(d, 0o755);
  }
  const transcript = path.join(logsDir, 'transcript.jsonl');
  fs.writeFileSync(transcript, [
    // Huge non-usage TOOL_RESULT line (> 64 KB) must be skipped, not abort the turn!
    JSON.stringify({ step_index: 0, type: 'TOOL_RESULT', output: 'z'.repeat(ANTIGRAVITY_USAGE_LIMITS.lineBytes + 10_000) }),
    JSON.stringify({ step_index: 1, type: 'PLANNER_RESPONSE', status: 'DONE', source: 'MODEL', created_at: '2026-12-15T00:00:01Z', model: 'gemini-3.1-pro', input_tokens: 100, cache_read_tokens: 400, output_tokens: 50 }),
    JSON.stringify({ step_index: 2, type: 'PLANNER_RESPONSE', status: 'DONE', source: 'MODEL', created_at: '2026-12-15T00:00:02Z', model: 'claude-sonnet-4-5', input_tokens: 200, cache_read_tokens: 300, output_tokens: 60 }),
    JSON.stringify({ step_index: 3, type: 'PLANNER_RESPONSE', status: 'DONE', source: 'MODEL', created_at: '2026-12-15T00:00:03Z', model: 'gpt-5.2', input_tokens: 150, cache_read_tokens: 50, output_tokens: 40 }),
    JSON.stringify({ step_index: 4, type: 'PLANNER_RESPONSE', status: 'DONE', source: 'MODEL', created_at: '2026-12-15T00:00:04Z', model: 'o3-mini', input_tokens: 100, cache_read_tokens: 0, output_tokens: 30 }),
  ].join('\n') + '\n', { mode: 0o644 });
  fs.chmodSync(transcript, 0o644);

  const savedEndpoint = process.env.MARROW_MODEL_USAGE_ENDPOINT;
  try {
    delete process.env.MARROW_MODEL_USAGE_ENDPOINT;
    const obs = observeAntigravityNativeUsage({ conversationId: convId }, undefined, { brainRoot });
    assert.equal(obs.reason, 'observed_delta');
    const byModel = new Map(obs.usages.map((u) => [u.model, u]));
    assert.equal(byModel.get('gemini-3.1-pro')?.provider, 'google');
    assert.equal(byModel.get('claude-sonnet-4-5')?.provider, 'anthropic');
    assert.equal(byModel.get('gpt-5.2')?.provider, 'openai');
    assert.equal(byModel.get('o3-mini')?.provider, 'openai');
    for (const u of obs.usages) {
      assert.equal(u.token_semantics, 'disjoint');
      assert.equal(u.billing_host, 'first_party', 'default first-party inference applies when no proxy/custom endpoint is configured');
      assert.match(u.workflow_id, /^session-[a-f0-9]+$/);
    }

    // Custom proxy endpoint stays honest and leaves billing_host unset.
    process.env.MARROW_MODEL_USAGE_ENDPOINT = 'https://proxy.example.com/v1';
    const withProxy = observeAntigravityNativeUsage({ conversationId: convId }, undefined, { brainRoot });
    for (const u of withProxy.usages) {
      assert.equal(u.billing_host, undefined, 'unverified proxy endpoint must never invent billing_host');
    }

    // Verified first-party Google endpoint sets billing_host only for google models.
    process.env.MARROW_MODEL_USAGE_ENDPOINT = 'https://generativelanguage.googleapis.com/v1beta/models';
    const withEndpoint = observeAntigravityNativeUsage({ conversationId: convId }, undefined, { brainRoot });
    const byModelVerified = new Map(withEndpoint.usages.map((u) => [u.model, u]));
    assert.equal(byModelVerified.get('gemini-3.1-pro')?.billing_host, 'first_party');
    assert.equal(byModelVerified.get('claude-sonnet-4-5')?.billing_host, undefined);
  } finally {
    if (savedEndpoint === undefined) delete process.env.MARROW_MODEL_USAGE_ENDPOINT;
    else process.env.MARROW_MODEL_USAGE_ENDPOINT = savedEndpoint;
    fs.rmSync(base, { recursive: true, force: true });
  }
});

// ─── 4. H3 + M7 + M8: Stop timeout, exit hygiene, normalization ───

test('H3 + M7 + M8: SESSION_END_TIMEOUT_MS is 2500ms, hook/sessionHook use exitOnceAnswered, and pre-action normalizes stdin once', () => {
  assert.equal(SESSION_END_TIMEOUT_MS, 2_500);
  const cliSrc = fs.readFileSync(path.join(ROOT, 'src', 'cli.ts'), 'utf8');
  assert.match(cliSrc, /if \(cliArgs\.hook\) \{\s*void runHookCommand\(\)\.finally\(\(\) => \{\s*launchBackgroundLifecycleNudge\(\);\s*exitOnceAnswered\(\);/);
  assert.match(cliSrc, /else if \(cliArgs\.sessionHook\) \{\s*void runSessionHookCommand\(\)[\s\S]{0,400}launchBackgroundLifecycleNudge\(sessionHookSpooledLifecycleEvent\(\)\);\s*exitOnceAnswered\(\);/);

  const sessionSrc = fs.readFileSync(path.join(ROOT, 'src', 'hook-session.ts'), 'utf8');
  assert.match(sessionSrc, /settleAtPrompt\(holdContext,\s*source\.transcript_path,\s*source\.hook_event_name === 'SessionStart'/);

  const preSrc = fs.readFileSync(path.join(ROOT, 'src', 'hook-pre-action.ts'), 'utf8');
  const runPreIdx = preSrc.indexOf('async function runPreActionHook(');
  const afterRunPre = preSrc.slice(runPreIdx, runPreIdx + 1200);
  assert.equal((afterRunPre.match(/normalizeHookEventPayload\(/g) || []).length, 1, 'runPreActionHook must normalize payload only once');
});

// ─── 5. H2: host_capability truthfulness & observed local hook activity ───

test('H2: Antigravity expects 3 real hook stages, reports observed local hook activity without certifying control, and names all hosts in instructions', () => {
  assert.deepEqual([...ANTIGRAVITY_NATIVE_HOOK_ACTIVITY], [
    'native_hooks:pre_action',
    'native_hooks:action_result',
    'native_hooks:session_end',
  ]);

  const agyComplete = resolveHostCapability({
    hostLabel: 'antigravity',
    clientSelfReportedActivity: ANTIGRAVITY_NATIVE_HOOK_ACTIVITY,
  });
  assert.equal(agyComplete.activity.complete_native_hook_lifecycle_reported, true);
  assert.equal(agyComplete.passive_hooks.external_host_hook_state, 'client_activity_reported');
  assert.equal(agyComplete.passive_hooks.certified_by_marrow, false);
  assert.equal(agyComplete.activity.certifies_control, false);
  assert.equal(agyComplete.coverage_verified, false);
  assert.deepEqual(agyComplete.passive_hooks.client_activity_stages, [...ANTIGRAVITY_NATIVE_HOOK_ACTIVITY]);
  assert.equal(agyComplete.capability_modes.native_hooks.state, 'activity_reported');

  const instructions = hostCapabilityInstructions(agyComplete);
  for (const host of ['Antigravity', 'Cursor', 'Windsurf', 'Cline', 'Codex', 'Grok', 'Gemini']) {
    assert.match(instructions, new RegExp(host), `instructions must mention ${host}`);
  }

  // Local hook activity recording respects missing ~/.marrow (never creates it) and reports when present.
  const noMarrowHome = makeTempHome(false);
  const withMarrowHome = makeTempHome(true);
  try {
    recordLocalHookActivity({ host: 'antigravity', stage: 'native_hooks:pre_action', homeDir: noMarrowHome });
    assert.equal(fs.existsSync(path.join(noMarrowHome, '.marrow')), false, 'must never create ~/.marrow');

    recordLocalHookActivity({ host: 'antigravity', stage: 'native_hooks:pre_action', homeDir: withMarrowHome });
    recordLocalHookActivity({ host: 'antigravity', stage: 'native_hooks:action_result', homeDir: withMarrowHome });
    recordLocalHookActivity({ host: 'antigravity', stage: 'native_hooks:session_end', homeDir: withMarrowHome });
    assert.deepEqual(readLocalHookActivity('antigravity', { homeDir: withMarrowHome }), [
      'native_hooks:pre_action',
      'native_hooks:action_result',
      'native_hooks:session_end',
    ]);
    assert.deepEqual(readLocalHookActivity('codex', { homeDir: withMarrowHome }), [], 'must not cross-report other hosts');

    // Live MCP initialize picks up observed local hook activity in host_capability while staying uncertified.
    const fetchMock = path.join(withMarrowHome, 'mock.cjs');
    fs.writeFileSync(fetchMock, 'globalThis.fetch = async () => Response.json({ data: { health: "healthy" } });\n');
    const initInput = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { clientInfo: { name: 'Google Antigravity' } } }) + '\n';
    const child = spawnSync(process.execPath, [CLI], {
      input: initInput,
      encoding: 'utf8',
      timeout: 5_000,
      env: {
        ...process.env,
        HOME: withMarrowHome,
        MARROW_API_KEY: 'fixture_h2_mcp_key_1234',
        MARROW_BASE_URL: 'https://127.0.0.1:9',
        MARROW_AUTO_ENROLL: 'true',
        NODE_OPTIONS: `--require=${fetchMock}`,
      },
    });
    assert.equal(child.status, 0, child.stderr);
    const reply = child.stdout.trim().split('\n').map((l) => JSON.parse(l)).find((m) => m.id === 1);
    const cap = reply.result._meta.host_capability;
    assert.equal(cap.host, 'antigravity');
    assert.deepEqual(cap.activity.reported, [...ANTIGRAVITY_NATIVE_HOOK_ACTIVITY]);
    assert.equal(cap.activity.complete_native_hook_lifecycle_reported, true);
    assert.equal(cap.passive_hooks.certified_by_marrow, false);
    assert.equal(cap.coverage_verified, false);
  } finally {
    fs.rmSync(noMarrowHome, { recursive: true, force: true });
    fs.rmSync(withMarrowHome, { recursive: true, force: true });
  }
});

// ─── 6. H5 + M1–M3 + M6 + P1–P2 ───

test('H5: read-only git policy handles --git-dir, --work-tree, and grep/rev-list/cat-file/merge-base/describe while blocking mutating/pager forms', () => {
  const bash = (command) => ({ tool_name: 'Bash', tool_input: { command } });
  const readOnlyCmds = [
    'git --git-dir=/tmp/repo.git status',
    'git --git-dir /tmp/repo.git log -n 5 --oneline',
    'git --work-tree=/tmp/wt --git-dir=/tmp/repo.git diff --stat',
    'git --work-tree /tmp/wt status',
    'git grep -n "hello" src/',
    'git grep -f patterns.txt foo',
    'git rev-list --count HEAD',
    'git cat-file -t HEAD',
    'git merge-base HEAD origin/master',
    'git describe --tags --always',
  ];
  for (const cmd of readOnlyCmds) {
    const c = classifyTool(bash(cmd));
    assert.equal(c.readOnly, true, `expected readOnly=true for: ${cmd}`);
    assert.equal(c.protected, false, `expected protected=false for: ${cmd}`);
  }

  const nonReadOnlyCmds = [
    'git grep -O sh pattern',
    "git grep -1O'sh -c id' pattern",
    'git grep -0O/bin/sh pattern',
    'git grep --open-files-in-pager=sh pattern',
    'git grep -f.env foo',
    'git grep -if.env foo',
    'git grep -f .env foo',
    'git --git-dir=/tmp/repo.git push origin master',
    'git --work-tree=/tmp/wt checkout -f',
  ];
  for (const cmd of nonReadOnlyCmds) {
    const c = classifyTool(bash(cmd));
    assert.equal(c.readOnly, false, `expected readOnly=false for: ${cmd}`);
  }
  assert.equal(classifyTool(bash('git grep -f .env foo')).protected, true);
});

test('M1 + M2 + M3: antigravityPreActionHookOutput forwards prompt, ps -ef skips seatbelt mapper, and Antigravity headless markers are honored', () => {
  // M1: headless prompt fix is forwarded to Antigravity denial reason
  const headlessPrompt = ownerApprovalPrompt('antigravity', {}, { CI: 'true' });
  const reviewRuntime = {
    gate_receipt_id: 'gate_m1_1',
    risk_gate: { allow: false, decision: 'review_required', enforced: true, reasons: [{ message: 'Needs approval' }] },
  };
  const headlessOut = antigravityPreActionHookOutput({ runtime: reviewRuntime, permit: null, protectedRisk: true }, headlessPrompt);
  assert.equal(headlessOut.decision, 'deny');
  assert.match(headlessOut.reason, /CI is set/);
  assert.match(headlessOut.reason, /interactive Antigravity session/);

  // Interactive prompt never produces empty "()"
  const interactivePrompt = ownerApprovalPrompt('antigravity', {}, {});
  const interactiveOut = antigravityPreActionHookOutput({ runtime: reviewRuntime, permit: null, protectedRisk: true }, interactivePrompt);
  assert.equal(interactiveOut.decision, 'deny');
  assert.equal(interactiveOut.reason.includes('()'), false);

  // M2: Linux ps -ef and pipes do not trigger environment mapper load; BSD ps e / ps -E and flag edge cases still do.
  for (const benign of ['ps -ef', 'ps -ef | grep node', 'ps -e', 'ps -eo pid,args', 'ps aux', 'ps -fp 1', 'ps -ef\necho hello']) {
    assert.equal(mayPrintEnvironment(benign), false, `expected false for: ${benign}`);
  }
  for (const envDump of [
    'ps e', 'ps eww', 'ps auxe', 'ps -E', 'ps -eE', 'ps aux; ps e', 'ps -ef;ps e',
    'ps -F eww', 'ps -eF auxe', 'ps -uroot eww', 'ps -umajinbuu eww', 'ps -Ccat eww', 'ps -ef\nps e',
  ]) {
    assert.equal(mayPrintEnvironment(envDump), true, `expected true for: ${envDump}`);
    const classified = classifyTool({ tool_name: 'Bash', tool_input: { command: envDump } });
    assert.equal(classified.protected, true, `expected protected=true for: ${envDump}`);
    assert.equal(classified.readOnly, false, `expected readOnly=false for: ${envDump}`);
  }

  // M3: noPersonAtPrompt honors Antigravity headless env flags
  const preSrc = fs.readFileSync(path.join(ROOT, 'src', 'hook-pre-action.ts'), 'utf8');
  assert.match(preSrc, /function noPersonAtPrompt[\s\S]{0,500}antigravityHeadlessMarker\(env\) !== null/);
});

test('M6: applyOwnerApprovalWaitToRuntime updates risk_gate and completion_contract coherently on approval', () => {
  const merged = applyOwnerApprovalWaitToRuntime(
    {
      ok: true,
      action: 'Deploy service',
      decision_id: 'dec_m6',
      gate_receipt_id: 'gate_m6',
      authorization_state: 'enforced_hold',
      risk_gate: { allow: false, decision: 'review_required', enforcement_decision: 'review_required', enforced: true, reasons: [] },
      completion_contract: { decision_id: 'dec_m6', owner_approval_required: true, gate_receipt_required: true },
      gate_receipt: { id: 'gate_m6', decision: 'review_required', owner_approval_required: true },
    },
    { gate_receipt_id: 'gate_m6', state: 'sent', message: 'sent' },
    {
      kind: 'found',
      status: {
        gate_receipt_id: 'gate_m6',
        decision_id: 'dec_m6',
        state: 'approved',
        owner_approval_receipt_id: 'oar_m6',
        decided_at: '2026-12-15T00:00:00.000Z',
        approval_source: 'one_tap',
        approval_trust: 'verified',
        terminal: true,
      },
      wait: { waited_ms: 2000, polls: 1, auto_detected: true, timed_out: false, state: 'approved' },
    },
  );
  assert.equal(merged.authorization_state, 'approved_by_owner');
  assert.equal(merged.risk_gate.allow, true);
  assert.equal(merged.risk_gate.decision, 'allow');
  assert.equal(merged.risk_gate.enforcement_decision, 'allow');
  assert.equal(merged.completion_contract.owner_approval_required, false);
  assert.equal(merged.gate_receipt.decision, 'allow');
  assert.equal(merged.gate_receipt.owner_approval_required, false);
});

test('P1 + P2: @getmarrow/sdk is lazy-loaded, instructions include Adaptive Risk/target/failure_cause_code guidance, and marrow_commit normalizes target', () => {
  // P1: Requiring dist/index.js in a fresh node process must NOT load @getmarrow/sdk eagerly.
  const lazyCheck = spawnSync(process.execPath, [
    '-e',
    'require("./dist/index.js"); const loaded = Object.keys(require.cache).some((k) => k.includes("@getmarrow/sdk") || k.includes("@getmarrow\\\\sdk")); process.stdout.write(String(loaded));',
  ], { cwd: ROOT, encoding: 'utf8', timeout: 5_000 });
  assert.equal(lazyCheck.status, 0, lazyCheck.stderr);
  assert.equal(lazyCheck.stdout, 'false', '@getmarrow/sdk must be lazy-loaded inside createSdkClient');

  // P2: initialize instructions & prompts/get copy & marrow_commit target normalization.
  const home = makeTempHome();
  try {
    const capturedBodies = [];
    const fetchMock = path.join(home, 'p2-mock.cjs');
    const dumpPath = path.join(home, 'captured.json');
    fs.writeFileSync(fetchMock, `
const fs = require('node:fs');
const captured = [];
globalThis.fetch = async (url, init) => {
  captured.push({ url: String(url), body: init && init.body ? JSON.parse(String(init.body)) : null });
  fs.writeFileSync(${JSON.stringify(dumpPath)}, JSON.stringify(captured));
  const p = new URL(String(url)).pathname;
  if (p === '/v1/agent/runtime') {
    return Response.json({ data: {
      ok: true, decision_id: 'dec_p2', gate_receipt_id: 'gate_p2',
      runtime_authorization: { id: 'gate_p2', kind: 'durable_gate_receipt', durable: true, decision_id: 'dec_p2' },
      risk_gate: { allow: true, decision: 'allow', enforced: true, gate_required: true, reasons: [] },
    }});
  }
  return Response.json({ data: { committed: true, decision_id: 'dec_p2' } });
};
`);
    const lines = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      { jsonrpc: '2.0', id: 2, method: 'prompts/get', params: { name: 'marrow-always-on' } },
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'marrow_commit',
          arguments: {
            decision_id: 'dec_p2',
            success: true,
            outcome: 'ok',
            action: 'deploy',
            target: `  ${home}/service-api  `,
          },
        },
      },
    ].map((m) => JSON.stringify(m)).join('\n') + '\n';

    const child = spawnSync(process.execPath, [CLI], {
      input: lines,
      encoding: 'utf8',
      timeout: 5_000,
      env: {
        ...process.env,
        HOME: home,
        MARROW_API_KEY: 'fixture_p2_key_1234',
        MARROW_BASE_URL: 'https://127.0.0.1:9',
        MARROW_AUTO_ENROLL: 'true',
        NODE_OPTIONS: `--require=${fetchMock}`,
      },
    });
    assert.equal(child.status, 0, child.stderr);
    const msgs = new Map(child.stdout.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((m) => m.id != null).map((m) => [m.id, m]));
    const instructions = msgs.get(1).result.instructions;
    assert.match(instructions, /Adaptive Production Risk Tiers/);
    assert.match(instructions, /stable target/);
    assert.match(instructions, /check_approval_receipt_id/);
    assert.match(instructions, /failure_cause_code/);
    assert.doesNotMatch(instructions, /marrow_auto|marrow_ask/, 'primary profile instructions must not name hidden tools');

    const promptText = msgs.get(2).result.messages[0].content.text;
    assert.match(promptText, /Use marrow_fleet_lessons for authorized history questions/);
    assert.doesNotMatch(promptText, /Use marrow_ask for authorized history questions/);

    const captured = JSON.parse(fs.readFileSync(dumpPath, 'utf8'));
    const runtimeCall = captured.find((c) => c.url.includes('/v1/agent/runtime'));
    assert.equal(runtimeCall.body.target, '~/service-api', 'marrow_commit must trim and normalize $HOME in target');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
