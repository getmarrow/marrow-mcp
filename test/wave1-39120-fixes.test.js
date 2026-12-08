'use strict';

const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const test = require('node:test');

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'dist', 'cli.js');
const index = require('../dist/index.js');
const { TOOLS, PRIMARY_TOOL_NAMES, CORE_TOOL_NAMES } = require('../dist/tool-catalog.js');
const { OFFICIAL_CODEX_PLUGIN_PINS } = require('../dist/codex-plugin-pins.js');
const { HOLD_RECORD_TTL_MS, HOLD_OUTBOX_MAX_TTL_MS, recordHold, updateHold, findHolds } = require('../dist/host-approval-state.js');
const { resolveNativeHookIdentity, normalizeHookEventPayload, MCP_ADAPTER_VERSION } = require('../dist/hook-contract.js');
const { resolveHostCapability } = require('../dist/host-capability.js');
const { HOOK_CONFIG_FILES } = require('../dist/seatbelt-mode.js');
const { selfProtectKind } = require('../dist/self-protect.js');
const { reliableFetch } = require('../dist/request-reliability.js');
const { consultSessionLoopGuard } = require('../dist/session-loop-guard.js');

function dummyKey() {
  return `zzwave1-${randomBytes(12).toString('hex')}`;
}

function makeTempHome(prefix = 'marrow-wave1-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.chmodSync(dir, 0o700);
  return dir;
}

function startMockServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const record = { method: req.method, url: req.url, pathname: req.url.split('?')[0], headers: { ...req.headers }, body };
      requests.push(record);
      const reply = handler(record) || { status: 200, body: { data: {} } };
      res.writeHead(reply.status ?? 200, { 'content-type': 'application/json', ...(reply.headers || {}) });
      res.end(typeof reply.body === 'string' ? reply.body : JSON.stringify(reply.body));
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    requests,
    base: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((done) => { server.closeAllConnections?.(); server.close(done); }),
  })));
}

function writeLoopbackPreload(dir, fakeOrigin, realBase) {
  const file = path.join(dir, 'preload.cjs');
  fs.writeFileSync(file, [
    'const realFetch = globalThis.fetch;',
    `globalThis.fetch = (url, init) => realFetch(String(url).replace(${JSON.stringify(fakeOrigin)}, ${JSON.stringify(realBase)}), init);`,
  ].join('\n'), { mode: 0o600 });
  return file;
}

function startMcp(home, preload, fakeOrigin, extraEnv = {}) {
  const key = dummyKey();
  const child = spawn(process.execPath, ['--require', preload, CLI], {
    cwd: home,
    env: {
      PATH: process.env.PATH,
      HOME: home,
      MARROW_API_KEY: key,
      MARROW_BASE_URL: fakeOrigin,
      MARROW_AUTO_HOOK: 'false',
      MARROW_AUTO_ENROLL: 'false',
      ...extraEnv,
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const waiting = new Map();
  let buf = '';
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  child.stdout.on('data', (d) => {
    buf += d;
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      if (waiting.has(msg.id)) { waiting.get(msg.id)(msg); waiting.delete(msg.id); }
    }
  });
  let seq = 1;
  const send = (method, params) => new Promise((resolve, reject) => {
    const id = seq++;
    const timer = setTimeout(() => { waiting.delete(id); reject(new Error(`timeout waiting for ${method}`)); }, 15_000);
    waiting.set(id, (msg) => { clearTimeout(timer); resolve(msg); });
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
  });
  const ready = send('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'antigravity-cli', version: '1.0' } });
  return {
    key,
    ready,
    call: (name, args) => send('tools/call', { name, arguments: args }),
    stderr: () => stderr,
    stop: () => new Promise((resolve) => {
      if (child.exitCode !== null) return resolve();
      child.once('exit', resolve);
      child.stdin.end();
      setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* ignore */ } resolve(); }, 3_000).unref();
    }),
  };
}

function spawnAsync(args, options) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { ...options, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

test('catalog preserves exact 58 total / 17 primary / 7 core tool counts and new schema fields', () => {
  assert.equal(TOOLS.length, 58);
  assert.equal(PRIMARY_TOOL_NAMES.size, 17);
  assert.equal(CORE_TOOL_NAMES.size, 7);
  assert.equal(MCP_ADAPTER_VERSION, require('../package.json').version);

  const commit = TOOLS.find((t) => t.name === 'marrow_commit');
  assert.deepEqual(commit.inputSchema.properties.visibility.enum, ['shared', 'private']);

  const runtime = TOOLS.find((t) => t.name === 'marrow_agent_runtime');
  assert.equal(runtime.inputSchema.properties.request_owner_link.type, 'boolean');

  const buyerProof = TOOLS.find((t) => t.name === 'marrow_buyer_proof');
  for (const prop of ['bundle', 'limit', 'cursor', 'from', 'to', 'decision', 'agent_id']) {
    assert.ok(buyerProof.inputSchema.properties[prop], `marrow_buyer_proof missing ${prop}`);
  }
});

test('marrow-mcp keys respects MARROW_BASE_URL and redacts secrets on error', async () => {
  const home = makeTempHome('marrow-keys-');
  const fakeOrigin = 'https://custom-marrow.invalid';
  const server = await startMockServer((req) => {
    if (req.method === 'GET') {
      return { status: 200, body: { data: { keys: [{ id: 'key_1', name: 'ci' }] } } };
    }
    return { status: 500, body: { error: `leaked Bearer ${'tok' + '1234567890abcdef1234567890'}` } };
  });
  try {
    const preload = writeLoopbackPreload(home, fakeOrigin, server.base);
    const ok = await spawnAsync(['--require', preload, CLI, 'keys', 'list'], {
      cwd: home,
      env: { PATH: process.env.PATH, HOME: home, MARROW_API_KEY: dummyKey(), MARROW_BASE_URL: fakeOrigin },
    });
    assert.equal(ok.status, 0, ok.stderr);
    assert.ok(server.requests.length >= 1);
    assert.ok(server.requests.some((r) => r.method === 'GET' && /^\/v1\//.test(r.pathname)));
    assert.match(ok.stdout, /key_1/);

    const err = await spawnAsync(['--require', preload, CLI, 'keys', 'revoke', '--id', 'key_1'], {
      cwd: home,
      env: { PATH: process.env.PATH, HOME: home, MARROW_API_KEY: dummyKey(), MARROW_BASE_URL: fakeOrigin },
    });
    assert.equal(err.status, 1);
    assert.equal(err.stderr.includes('tok1234567890abcdef1234567890'), false);
    assert.match(err.stderr, /\[REDACTED\]/);
  } finally {
    await server.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('blank MARROW_REQUEST_TIMEOUT_MS falls back to default instead of 150ms', async () => {
  const prev = process.env.MARROW_REQUEST_TIMEOUT_MS;
  const origFetch = globalThis.fetch;
  process.env.MARROW_REQUEST_TIMEOUT_MS = '';
  let resolvedAfter220ms = false;
  globalThis.fetch = (_url, init) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      resolvedAfter220ms = true;
      resolve(new Response(JSON.stringify({ data: { ok: true } }), { status: 200, headers: { 'content-type': 'application/json' } }));
    }, 220);
    init?.signal?.addEventListener('abort', () => {
      clearTimeout(timer);
      reject(new DOMException('aborted', 'AbortError'));
    }, { once: true });
  });
  try {
    const res = await reliableFetch('https://api.example.test/v1/agent/status', { method: 'GET' });
    assert.equal(resolvedAfter220ms, true);
    assert.equal(res.status, 200);
  } finally {
    globalThis.fetch = origFetch;
    if (prev === undefined) delete process.env.MARROW_REQUEST_TIMEOUT_MS;
    else process.env.MARROW_REQUEST_TIMEOUT_MS = prev;
  }
});

test('session-loop-guard finally does not unlink a replacement lock with a different inode', () => {
  const home = makeTempHome('marrow-ino-');
  const lockPath = path.join(home, '.marrow', 'session-loop-guard', '.state.lock');
  const realOpen = fs.openSync;
  const realUnlink = fs.unlinkSync;
  let replacedIno = null;
  let swapped = false;
  const origWriteFileSync = fs.writeFileSync;
  fs.writeFileSync = function patchedWrite(...args) {
    if (!swapped && fs.existsSync(lockPath)) {
      swapped = true;
      realUnlink(lockPath);
      const fd = realOpen(lockPath, 'wx', 0o600);
      replacedIno = fs.fstatSync(fd).ino;
      fs.closeSync(fd);
    }
    return origWriteFileSync.apply(this, args);
  };
  try {
    const op = { sessionId: 'ino-s', agentId: 'ino-a', harness: 'codex', toolName: 'functions.exec', toolInput: { cmd: 'ls' }, readOnly: true };
    const decision = consultSessionLoopGuard(op, { home });
    assert.equal(decision.allow, true);
    assert.equal(swapped, true);
    assert.equal(fs.existsSync(lockPath), true, 'replacement lock with different inode must not be unlinked');
    assert.equal(fs.lstatSync(lockPath).ino, replacedIno);
  } finally {
    fs.writeFileSync = origWriteFileSync;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('120m hold TTL and pending outbox preservation up to 240m cap', () => {
  assert.equal(HOLD_RECORD_TTL_MS, 150 * 60 * 1000);
  assert.equal(HOLD_OUTBOX_MAX_TTL_MS, 240 * 60 * 1000);
  const home = makeTempHome('marrow-hold-ttl-');
  const scope = { apiKey: dummyKey(), baseUrl: 'https://api.example.test', agentId: 'agent-1' };
  try {
    const now = Date.now();
    const withOutbox = recordHold(scope, {
      host: 'claude-code',
      harness: 'claude-code',
      session_id: 's-1',
      host_session_id: 'hs-1',
      agent_id: 'agent-1',
      correlation: '1'.repeat(32),
      target: 'a'.repeat(64),
      tool_use_id: 'tu-1',
      generation_id: null,
      tool_name: 'Bash',
      hook_event: 'PreToolUse',
      mode: 'ask',
      state: 'open',
      gate_receipt_id: 'gr-outbox-1',
      decision_id: 'dec-1',
      asked_at: new Date(now).toISOString(),
      pre_action_event_id: null,
      proof_required: false,
      proof_fields: [],
      expires_at: new Date(now + 120 * 60 * 1000).toISOString(),
      action: { action: 'deploy', target: 'prod', type: 'deploy', surfaces: ['production'] },
    }, home);
    updateHold(scope, withOutbox.id, (h) => ({
      ...h,
      outbox: {
        report: {
          verdict: 'approved',
          host: 'claude-code',
          host_session_id: 'hs-1',
          hook_event: 'PostToolUse',
          pre_action_event_id: null,
          asked_at: new Date(now - 160 * 60 * 1000).toISOString(),
          answered_at: new Date(now - 5 * 60 * 1000).toISOString(),
        },
        commit: null,
        attempts: 1,
        next_at: now + 60_000,
      },
    }), home);
    // Backdate created_at to 170 minutes ago (> 150m HOLD_RECORD_TTL_MS, < 240m HOLD_OUTBOX_MAX_TTL_MS)
    const stateFile = path.join(home, '.marrow', 'host-approvals', 'state.json');
    const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    state.holds[withOutbox.id].created_at = now - 170 * 60 * 1000;
    state.holds[withOutbox.id].expires_at = new Date(now - 20 * 60 * 1000).toISOString();
    fs.writeFileSync(stateFile, `${JSON.stringify(state)}\n`, { mode: 0o600 });

    // Trigger prune via another write
    recordHold(scope, {
      host: 'claude-code',
      harness: 'claude-code',
      session_id: 's-2',
      host_session_id: 'hs-2',
      agent_id: 'agent-1',
      correlation: '2'.repeat(32),
      target: 'b'.repeat(64),
      tool_use_id: 'tu-2',
      generation_id: null,
      tool_name: 'Bash',
      hook_event: 'PreToolUse',
      mode: 'ask',
      gate_receipt_id: 'gr-fresh-2',
      decision_id: 'dec-2',
      asked_at: new Date(now).toISOString(),
      pre_action_event_id: null,
      proof_required: false,
      proof_fields: [],
      expires_at: new Date(now + 120 * 60 * 1000).toISOString(),
      action: { action: 'deploy', target: 'prod', type: 'deploy', surfaces: ['production'] },
    }, home);
    const afterState = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.ok(afterState.holds[withOutbox.id], 'hold with pending outbox must survive past 150m');
    assert.equal(findHolds(scope, {}, home).some((h) => h.gate_receipt_id === 'gr-fresh-2'), true);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('marrowOrient calls GET /v1/agent/orient and preserves Phase 1-4 fields', async (t) => {
  const origFetch = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, init) => {
    seen.push({ url: String(url), method: init?.method });
    return new Response(JSON.stringify({
      data: {
        warnings: [{ type: 'deploy_caution', failureRate: 0, message: 'Verify D1 migrations before deploy.' }],
        shouldPause: false,
        detected_workflows: [{ id: 'wf_1', name: 'release' }],
        suggested_workflows: [{ slug: 'prod-release' }],
        collective_intelligence: { active_lessons: 4 },
        trust: 'verified',
        answered_by: 'account_owner',
      },
    }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  t.after(() => { globalThis.fetch = origFetch; });

  const res = await index.marrowOrient('k', 'https://api.example.test', { taskType: 'deploy' }, 's1', 'a1');
  assert.equal(seen.length, 1);
  assert.equal(seen[0].method, 'GET');
  assert.match(seen[0].url, /\/v1\/agent\/orient\?/);
  assert.deepEqual(res.detected_workflows, [{ id: 'wf_1', name: 'release' }]);
  assert.deepEqual(res.suggested_workflows, [{ slug: 'prod-release' }]);
  assert.deepEqual(res.collective_intelligence, { active_lessons: 4 });
  assert.equal(res.trust, 'verified');
  assert.equal(res.answered_by, 'account_owner');
});

test('marrowCommit forwards visibility and marrowOwnerApprovalStatus preserves waiver/verdict_retention/trust/answered_by', async (t) => {
  const origFetch = globalThis.fetch;
  const bodies = [];
  globalThis.fetch = async (url, init) => {
    if (String(url).includes('/v1/agent/commit')) {
      bodies.push(JSON.parse(init.body));
      return new Response(JSON.stringify({ data: { committed: true, outcome_state: 'committed' } }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (String(url).includes('/owner-approval')) {
      return new Response(JSON.stringify({
        data: {
          gate_receipt_id: 'gr-1234',
          decision_id: 'dec-1234',
          state: 'approved',
          gate_decision: 'review_required',
          owner_approval_receipt_id: 'oar-1',
          decided_at: '2026-12-08T00:00:00Z',
          approval_source: 'dashboard',
          approval_trust: 'verified',
          approval_answered_by: 'account_owner',
          expires_at: '2026-12-08T02:00:00Z',
          terminal: false,
          retryable: false,
          poll_after_ms: null,
          exact_next_action: 'Proceed.',
          waiver: { id: 'w-1', scope: 'release' },
          verdict_retention: { retain_days: 90 },
          trust: 'verified',
          answered_by: 'account_owner',
        },
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response(JSON.stringify({ data: {} }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  t.after(() => { globalThis.fetch = origFetch; });

  await index.marrowCommit('k', 'https://api.example.test', {
    decision_id: 'dec-1',
    success: true,
    outcome: 'Shipped cleanly',
    visibility: 'shared',
  }, 's1', 'a1');
  assert.equal(bodies[0].visibility, 'shared');

  const status = await index.marrowOwnerApprovalStatus('k', 'https://api.example.test', 'gr-1234', 's1', 'a1');
  assert.equal(status.kind, 'found');
  assert.deepEqual(status.status.waiver, { id: 'w-1', scope: 'release' });
  assert.deepEqual(status.status.verdict_retention, { retain_days: 90 });
  assert.equal(status.status.trust, 'verified');
  assert.equal(status.status.answered_by, 'account_owner');
});

test('marrowAuditBundle + CLI audit-bundle + MCP marrow_buyer_proof bundle mode + arg validation + memory redaction + explicit agentId when env unset', async () => {
  const home = makeTempHome('marrow-mcp-w1-');
  const fakeOrigin = 'https://mcp-wave1.invalid';
  const server = await startMockServer((req) => {
    if (req.pathname === '/v1/agent/audit/bundle') {
      return { status: 200, body: { data: { format: 'marrow.audit_bundle.v1', records: [{ id: 'rec_1' }], next_cursor: 'cur_2' } } };
    }
    if (req.pathname === '/v1/memories') {
      return { status: 200, body: { data: { memories: [] } } };
    }
    if (req.pathname === '/v1/memories/import') {
      return { status: 200, body: { data: { imported: 1, skipped: 0, errors: [] } } };
    }
    if (req.pathname === '/v1/agent/runtime') {
      return {
        status: 200,
        body: {
          data: {
            ok: true,
            action: 'check',
            agent_id: 'neon2-wxwnxwsy',
            session_id: 's1',
            status: {},
            decision_brief: {},
            risk_gate: { allow: true, decision: 'allow', reasons: [] },
            relevant_lessons: [],
            deployment_playbooks: [],
            template_suggestion: {},
            proof_pack: { required: false, enforced: false, fields: [], missing: [], complete: true, commit_endpoint: '/v1/agent/commit', rule: 'none' },
            before_you_act: null,
          },
        },
      };
    }
    return { status: 200, body: { data: { ok: true } } };
  });
  try {
    const preload = writeLoopbackPreload(home, fakeOrigin, server.base);

    // 1. Standalone CLI audit-bundle
    const cliBundle = await spawnAsync([
      '--require', preload, CLI, 'audit-bundle', '--limit', '10', '--cursor', 'cur_1', '--decision', 'block', '--agent-id', 'agent-a',
    ], {
      cwd: home,
      env: { PATH: process.env.PATH, HOME: home, MARROW_API_KEY: dummyKey(), MARROW_BASE_URL: fakeOrigin },
    });
    assert.equal(cliBundle.status, 0, cliBundle.stderr);
    assert.equal(JSON.parse(cliBundle.stdout).next_cursor, 'cur_2');
    const bundleReq = server.requests.find((r) => r.pathname === '/v1/agent/audit/bundle');
    assert.match(bundleReq.url, /limit=10/);
    assert.match(bundleReq.url, /cursor=cur_1/);
    assert.match(bundleReq.url, /decision=block/);
    assert.match(bundleReq.url, /agent_id=agent-a/);

    // 2. MCP server tests (full profile so memory + buyer_proof + runtime + arbitrate + workflow_gate are all active)
    const mcp = startMcp(home, preload, fakeOrigin, { MARROW_TOOL_PROFILE: 'full' });
    try {
      await mcp.ready;

      // Arg validation: missing action / objective must return clean JSON-RPC error, not crash
      for (const [tool, args] of [
        ['marrow_agent_runtime', {}],
        ['marrow_arbitrate', {}],
        ['marrow_workflow_gate', {}],
      ]) {
        const res = await mcp.call(tool, args);
        assert.ok(res.error || res.result?.isError, `${tool} should reject missing required string`);
      }

      // marrow_buyer_proof with bundle: true
      const proofBundle = await mcp.call('marrow_buyer_proof', { bundle: true, limit: 5, decision: 'warn' });
      assert.equal(JSON.parse(proofBundle.result.content[0].text).format, 'marrow.audit_bundle.v1');

      // Memory API redaction + package header
      const tokenBody = `tok${randomBytes(12).toString('hex')}`;
      const secret = `Bearer ${tokenBody}`;
      await mcp.call('marrow_list_memories', { query: `find ${secret}` });
      await mcp.call('marrow_import_memories', { memories: [{ text: `stored ${secret}` }], mode: 'merge' });
      const listReq = server.requests.find((r) => r.pathname === '/v1/memories');
      assert.equal(listReq.url.includes(tokenBody), false, 'marrow_list_memories query must be redacted');
      assert.equal(listReq.headers['x-marrow-package'], '@getmarrow/mcp');
      const importReq = server.requests.find((r) => r.pathname === '/v1/memories/import');
      assert.equal(importReq.body.includes(tokenBody), false, 'marrow_import_memories text must be redacted');
      assert.equal(importReq.headers['x-marrow-package'], '@getmarrow/mcp');

      // Explicit agentId sent in X-Marrow-Agent-Id when MARROW_FLEET_AGENT_ID is unset
      await mcp.call('marrow_agent_runtime', { action: 'check status', agentId: 'neon2-wxwnxwsy' });
      const rtReq = server.requests.find((r) => r.pathname === '/v1/agent/runtime');
      assert.equal(rtReq.headers['x-marrow-agent-id'], 'neon2-wxwnxwsy');
    } finally {
      await mcp.stop();
    }
  } finally {
    await server.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('antigravity (agy) hook adapter, host capability, and .gemini/config/hooks.json protection', () => {
  for (const ep of ['antigravity-context-hook', 'antigravity-pre-action-hook', 'antigravity-hook', 'antigravity-session-hook']) {
    const id = resolveNativeHookIdentity(ep, { env: {} });
    assert.equal(id.harness, 'antigravity');
    assert.equal(id.identity_source, 'public_cli_entrypoint');
  }
  const normalized = normalizeHookEventPayload({
    hook_event_name: 'PreInvocation',
    session_id: 'agy-sess-1',
    tool_name: 'Bash',
    tool_input: { command: 'git status' },
  });
  assert.equal(normalized.hook_event_name, 'PreInvocation');
  assert.equal(normalized.tool_name, 'Bash');

  const cap = resolveHostCapability({ hostLabel: 'antigravity' });
  assert.equal(cap.host, 'antigravity');
  assert.equal(cap.host_identity_source, 'adapter_hint');

  assert.ok(HOOK_CONFIG_FILES.includes('.gemini/config/hooks.json'));
  assert.equal(
    selfProtectKind({ tool_name: 'Write', tool_input: { file_path: '/tmp/home/.gemini/config/hooks.json', content: '{}' } }),
    'marrow-control',
  );
  assert.equal(
    selfProtectKind({ tool_name: 'Bash', tool_input: { command: 'cd ~/.gemini/config' } }),
    'marrow-control',
  );
  assert.equal(
    selfProtectKind({ tool_name: 'Bash', tool_input: { command: 'pushd .gemini/config' } }),
    'marrow-control',
  );
  const { evaluateSeatbelt, evaluateSeatbeltShell } = require('../dist/seatbelt/mapper.js');
  const sbEnv = { home: '/tmp/home', cwd: '/tmp/ws', platform: 'linux' };
  const writeHits = evaluateSeatbelt({ tool_name: 'Write', tool_input: { file_path: '/tmp/ws/.gemini/config/hooks.json', content: '{}' } }, sbEnv).hits;
  assert.ok(writeHits.some((h) => h.category === 'S0'), 'workspace .gemini/config/hooks.json write must hit S0');
  const redirHits = evaluateSeatbeltShell('echo {} > .gemini/config/hooks.json', sbEnv).hits;
  assert.ok(redirHits.some((h) => h.category === 'S0'), 'workspace .gemini/config/hooks.json redirect must hit S0');
});

test('codex plugin pins include marrow@0.1.4 and marrow-advisory@0.1.4 while keeping 0.1.1 and 0.1.3', () => {
  for (const key of ['marrow@0.1.1', 'marrow-advisory@0.1.1', 'marrow@0.1.3', 'marrow-advisory@0.1.3', 'marrow@0.1.4', 'marrow-advisory@0.1.4']) {
    assert.ok(OFFICIAL_CODEX_PLUGIN_PINS[key], `missing pin ${key}`);
  }
  assert.equal(OFFICIAL_CODEX_PLUGIN_PINS['marrow@0.1.4']['.codex-plugin/plugin.json'], '147986d5ed9faf86afd72f6837f50f54d6c84b182061d8eff63fe02db4903955');
  assert.equal(OFFICIAL_CODEX_PLUGIN_PINS['marrow-advisory@0.1.4']['.codex-plugin/plugin.json'], '96b3c69dd66b2b9dd266fa25853b76b40b6a5b42abf744757be0fdaeedacc47e');
});
