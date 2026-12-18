'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');

const {
  observeAntigravityNativeUsage: observe,
  captureAntigravityNativeUsage: capture,
  ANTIGRAVITY_USAGE_LIMITS,
} = require('../dist/antigravity-native-usage');

const CONV_A = '11111111-1111-4111-8111-111111111111';
const CONV_B = '22222222-2222-4222-8222-222222222222';

function makeTranscriptFixture(conversationId = CONV_A, opts = {}) {
  const base = fs.mkdtempSync(join(tmpdir(), 'agy-native-usage-'));
  const home = join(base, 'home');
  const gemini = join(home, '.gemini');
  const agyDir = join(gemini, 'antigravity-cli');
  const brainRoot = join(agyDir, 'brain');
  const logsDir = join(brainRoot, conversationId, '.system_generated', 'logs');
  fs.mkdirSync(logsDir, { recursive: true, mode: 0o755 });
  // Simulate Ubuntu default 0o775 on ~/.gemini and ~/.gemini/antigravity-cli above brainRoot.
  if (opts.ubuntuGroupWritableAncestors !== false) {
    fs.chmodSync(gemini, 0o775);
    fs.chmodSync(agyDir, 0o775);
  }
  fs.chmodSync(brainRoot, 0o755);
  fs.chmodSync(join(brainRoot, conversationId), 0o755);
  fs.chmodSync(join(brainRoot, conversationId, '.system_generated'), 0o755);
  fs.chmodSync(logsDir, 0o755);

  const file = join(logsDir, 'transcript.jsonl');
  const rows = [];
  const write = () => {
    fs.writeFileSync(file, rows.map((r) => (typeof r === 'string' ? r : JSON.stringify(r))).join('\n') + '\n', { mode: 0o644 });
    fs.chmodSync(file, 0o644);
  };
  return {
    base,
    home,
    brainRoot,
    file,
    rows,
    write,
    close: () => fs.rmSync(base, { recursive: true, force: true }),
  };
}

function plannerRow(overrides = {}) {
  return {
    step_index: 1,
    type: 'PLANNER_RESPONSE',
    status: 'DONE',
    source: 'MODEL',
    created_at: '2026-12-12T07:00:00.000Z',
    model: 'gemini-3.1-pro',
    input_tokens: 1000,
    cache_read_tokens: 4000,
    output_tokens: 250,
    content: 'PRIVATE_CONTENT_SENTINEL',
    thinking: 'PRIVATE_THINKING_SENTINEL',
    tool_calls: [{ name: 'run_command', args: { CommandLine: 'PRIVATE_TOOL_SENTINEL' } }],
    ...overrides,
  };
}

test('disjoint token math, zero-content privacy, provider inference, DONE + ERROR statuses, and 0o775 ancestors above brainRoot', () => {
  const f = makeTranscriptFixture(CONV_A, { ubuntuGroupWritableAncestors: true });
  try {
    f.rows.push(
      { step_index: 0, type: 'USER_INPUT', content: 'PRIVATE_USER_SENTINEL' },
      plannerRow({ step_index: 1, status: 'DONE', input_tokens: 100, cache_read_tokens: 900, output_tokens: 50, created_at: '2026-12-12T07:00:01Z' }),
      plannerRow({ step_index: 2, status: 'ERROR', input_tokens: 200, cache_read_tokens: 1100, output_tokens: 25, created_at: '2026-12-12T07:00:02Z' }),
      // Non-DONE/non-ERROR or non-MODEL source must be ignored
      plannerRow({ step_index: 3, status: 'PENDING', input_tokens: 999, cache_read_tokens: 0, output_tokens: 1 }),
      plannerRow({ step_index: 4, status: 'DONE', source: 'SYSTEM', input_tokens: 999, cache_read_tokens: 0, output_tokens: 1 }),
    );
    f.write();

    const out = observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot });
    assert.equal(out.reason, 'observed_delta');
    assert.equal(out.usages.length, 1);
    const u = out.usages[0];
    assert.equal(u.provider, 'google');
    assert.equal(u.model, 'gemini-3.1-pro');
    assert.equal(u.input_tokens, 300);
    assert.equal(u.cached_tokens, 2000);
    assert.equal(u.output_tokens, 75);
    assert.equal(u.total_tokens, 2375);
    assert.equal(u.token_semantics, 'disjoint');
    assert.equal(u.usage_kind, 'delta');
    assert.equal(u.source, 'antigravity_native_usage');
    assert.equal(u.marrow_intervention, 'passive_model_usage_capture');
    assert.equal(u.action_type, 'model');
    assert.equal(u.session_id, CONV_A);
    assert.match(u.workflow_id, /^session-[a-f0-9]+$/);
    assert.equal(u.billing_host, 'first_party');
    assert.equal(u.billing_mode, 'subscription');
    assert.deepEqual(u.pricing_dimensions, { tier: 'standard', region: 'global', modality: 'text', account_tier: 'paid' });
    assert.equal(u.occurred_at, '2026-12-12T07:00:02.000Z');
    assert.match(u.usage_event_id, /^antigravity-native:[a-f0-9]{64}$/);
    for (const forbidden of ['cost_usd', 'coverage_complete', 'overhead_complete']) {
      assert.equal(u[forbidden], undefined, `${forbidden} must remain undefined`);
    }
    assert.equal(out.checkpoint.last_step_index, 2);

    const serialized = JSON.stringify(out);
    for (const sentinel of ['PRIVATE_CONTENT_SENTINEL', 'PRIVATE_THINKING_SENTINEL', 'PRIVATE_TOOL_SENTINEL', 'PRIVATE_USER_SENTINEL']) {
      assert.equal(serialized.includes(sentinel), false, `must never leak ${sentinel}`);
    }
  } finally {
    f.close();
  }
});

test('mid-session model switching emits one delta per model and does not guess unknown providers', () => {
  const f = makeTranscriptFixture(CONV_A);
  try {
    f.rows.push(
      plannerRow({ step_index: 1, model: 'gemini-2.5-flash', input_tokens: 100, cache_read_tokens: 0, output_tokens: 20, created_at: '2026-12-12T07:01:00Z' }),
      plannerRow({ step_index: 2, model: 'custom-model-v2', input_tokens: 500, cache_read_tokens: 100, output_tokens: 80, created_at: '2026-12-12T07:02:00Z' }),
      plannerRow({ step_index: 3, model: 'gemini-2.5-flash', input_tokens: 150, cache_read_tokens: 50, output_tokens: 30, created_at: '2026-12-12T07:03:00Z' }),
    );
    f.write();

    const out = observe({ conversation_id: CONV_A, transcript_path: f.file }, undefined, { brainRoot: f.brainRoot, sessionId: 'sess-custom' });
    assert.equal(out.reason, 'observed_delta');
    assert.equal(out.usages.length, 2);
    const [gem, custom] = out.usages;
    assert.equal(gem.model, 'gemini-2.5-flash');
    assert.equal(gem.provider, 'google');
    assert.equal(gem.input_tokens, 250);
    assert.equal(gem.cached_tokens, 50);
    assert.equal(gem.output_tokens, 50);
    assert.equal(gem.total_tokens, 350);
    assert.equal(gem.session_id, 'sess-custom');
    assert.equal(gem.occurred_at, '2026-12-12T07:03:00.000Z');

    assert.equal(custom.model, 'custom-model-v2');
    assert.equal(custom.provider, undefined, 'never guess unknown provider');
    assert.equal(custom.billing_host, undefined);
    assert.equal(custom.billing_mode, undefined);
    assert.equal(custom.pricing_dimensions, undefined);
    assert.match(custom.workflow_id, /^session-[a-f0-9]+$/);
    assert.equal(custom.input_tokens, 500);
    assert.equal(custom.cached_tokens, 100);
    assert.equal(custom.output_tokens, 80);
    assert.equal(custom.total_tokens, 680);
    assert.equal(out.checkpoint.last_step_index, 3);
  } finally {
    f.close();
  }
});

test('multi-turn incremental checkpointing, idempotent repeat Stop, retry on HTTP failure, and API-key checkpoint isolation', async () => {
  const f = makeTranscriptFixture(CONV_A);
  const originalFetch = globalThis.fetch;
  try {
    f.rows.push(
      plannerRow({ step_index: 1, input_tokens: 100, cache_read_tokens: 200, output_tokens: 40, created_at: '2026-12-12T07:10:00Z' }),
    );
    f.write();

    const posted = [];
    let failNext = true;
    globalThis.fetch = async (url, init) => {
      if (failNext) {
        failNext = false;
        return new Response('{"error":"rejected"}', { status: 422 });
      }
      posted.push({ url, body: JSON.parse(init.body), auth: init.headers.Authorization });
      return new Response(JSON.stringify({ ok: true, data: { recorded: true } }), { status: 200 });
    };

    const opts = { brainRoot: f.brainRoot, homeDir: f.home };

    // Turn 1 attempt 1: fails with HTTP 422 -> checkpoint does NOT advance.
    await capture({ conversationId: CONV_A }, 'key-alpha', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 0);

    // Turn 1 retry: succeeds -> step 1 uploaded and checkpointed.
    await capture({ conversationId: CONV_A }, 'key-alpha', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 1);
    assert.equal(posted[0].body.total_tokens, 340);

    // Idempotent repeat Stop with no new steps -> 0 additional uploads.
    await capture({ conversationId: CONV_A }, 'key-alpha', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 1);

    // Turn 2 adds step 2 -> only step 2 delta is uploaded.
    f.rows.push(
      plannerRow({ step_index: 2, input_tokens: 50, cache_read_tokens: 150, output_tokens: 20, created_at: '2026-12-12T07:11:00Z' }),
    );
    f.write();
    await capture({ conversationId: CONV_A }, 'key-alpha', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 2);
    assert.equal(posted[1].body.total_tokens, 220);

    // Different API key has isolated checkpoint -> observes both steps cleanly.
    await capture({ conversationId: CONV_A }, 'key-beta', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 3);
    assert.equal(posted[2].body.total_tokens, 560);
    assert.equal(posted[2].auth, 'Bearer key-beta');
  } finally {
    globalThis.fetch = originalFetch;
    f.close();
  }
});

test('rejects subagent, traversal, cross-conversation path, symlink, group-writable transcript inside brainRoot, and oversize file/line', () => {
  const f = makeTranscriptFixture(CONV_A);
  const fOther = makeTranscriptFixture(CONV_B);
  try {
    f.rows.push(plannerRow({ step_index: 1 }));
    f.write();
    fOther.rows.push(plannerRow({ step_index: 1 }));
    fOther.write();

    // Subagent transcript abstains
    assert.equal(observe({ conversationId: CONV_A, subagent_transcript_path: f.file }, undefined, { brainRoot: f.brainRoot }).reason, 'subagent_binding_unproven');
    // Non-UUID conversationId rejected
    assert.equal(observe({ conversationId: '../etc/passwd' }, undefined, { brainRoot: f.brainRoot }).reason, 'transcript_identity_unproven');
    // Cross-conversation transcript path rejected
    assert.equal(observe({ conversationId: CONV_A, transcriptPath: fOther.file }, undefined, { brainRoot: f.brainRoot }).reason, 'transcript_path_rejected');
    // Non-canonical traversal path rejected
    const traversal = `${f.brainRoot}/${CONV_A}/.system_generated/logs/../logs/transcript.jsonl`;
    assert.equal(observe({ conversationId: CONV_A, transcript_path: traversal }, undefined, { brainRoot: f.brainRoot }).reason, 'transcript_path_rejected');

    // Group-writable transcript inside brainRoot rejected
    fs.chmodSync(f.file, 0o664);
    assert.equal(observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot }).reason, 'transcript_path_rejected');
    fs.chmodSync(f.file, 0o644);

    // Non-sticky world-writable ancestor above brainRoot (0o777) rejected (sticky /tmp 0o1777 and Ubuntu 0o775 remain allowed)
    const agyDir = join(f.home, '.gemini', 'antigravity-cli');
    fs.chmodSync(agyDir, 0o777);
    assert.equal(observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot }).reason, 'transcript_path_rejected');
    fs.chmodSync(agyDir, 0o775);
    assert.equal(observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot }).reason, 'observed_delta');

    // Symlinked transcript rejected
    const target = join(f.base, 'outside.jsonl');
    fs.writeFileSync(target, JSON.stringify(plannerRow()) + '\n', { mode: 0o600 });
    fs.unlinkSync(f.file);
    fs.symlinkSync(target, f.file);
    assert.equal(observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot }).reason, 'transcript_path_rejected');
    fs.unlinkSync(f.file);
    f.write();

    // Oversized file rejected
    fs.truncateSync(f.file, ANTIGRAVITY_USAGE_LIMITS.fileBytes + 1);
    assert.equal(observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot }).reason, 'transcript_size_limit');

    // Oversized single lines are skipped instead of aborting the whole turn; total line count limit still enforces cap
    f.write();
    fs.appendFileSync(f.file, 'x'.repeat(ANTIGRAVITY_USAGE_LIMITS.lineBytes + 1) + '\n');
    fs.appendFileSync(f.file, JSON.stringify(plannerRow({ step_index: 99, content: 'y'.repeat(ANTIGRAVITY_USAGE_LIMITS.lineBytes + 1) })) + '\n');
    const withOversizedLines = observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot });
    assert.equal(withOversizedLines.reason, 'observed_delta');
    assert.equal(withOversizedLines.checkpoint.last_step_index, 1);

    // Exceeding total line count in tail still returns transcript_line_limit
    fs.writeFileSync(f.file, '{}\n'.repeat(ANTIGRAVITY_USAGE_LIMITS.lines + 5), { mode: 0o644 });
    assert.equal(observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot }).reason, 'transcript_line_limit');
  } finally {
    f.close();
    fOther.close();
  }
});

test('captureAntigravityNativeUsage enforces AbortSignal timeout cap and preserves prior checkpoint on timeout', async () => {
  const f = makeTranscriptFixture(CONV_A);
  const originalFetch = globalThis.fetch;
  try {
    f.rows.push(plannerRow({ step_index: 1, input_tokens: 100, cache_read_tokens: 0, output_tokens: 50 }));
    f.write();

    let sawAbort = false;
    globalThis.fetch = (_url, init) => new Promise((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => {
        sawAbort = true;
        reject(Object.assign(new Error('aborted'), { name: 'AbortError' }));
      }, { once: true });
    });

    const t0 = Date.now();
    await capture(
      { conversationId: CONV_A },
      'key-timeout',
      'https://api.example.test',
      'sess-timeout',
      'agent-timeout',
      { brainRoot: f.brainRoot, homeDir: f.home, submitTimeoutMs: 150 },
    );
    const elapsed = Date.now() - t0;
    assert.equal(sawAbort, true, 'AbortSignal must fire on hung upload');
    assert.ok(elapsed < 1_000, `capture must return promptly on timeout, took ${elapsed}ms`);

    // Checkpoint directory should contain no advanced checkpoint after failed/timed-out upload.
    const cpDir = join(f.home, '.marrow', 'antigravity-native-usage');
    assert.deepEqual(fs.readdirSync(cpDir), []);
  } finally {
    globalThis.fetch = originalFetch;
    f.close();
  }
});

test('Antigravity Stop handles empty transcriptPath, transcript_full.jsonl, and benign workspace path fallback while still rejecting traversal, symlinks, and non-jsonl', () => {
  const f = makeTranscriptFixture(CONV_A);
  try {
    f.rows.push(
      '{malformed-truncated-json-line',
      plannerRow({ step_index: 1, input_tokens: 200, cache_read_tokens: 800, output_tokens: 60, created_at: '2026-12-14T01:00:00Z' }),
    );
    f.write();

    // Empty string transcriptPath falls back safely to brain transcript.jsonl
    const emptyRes = observe({ conversationId: CONV_A, transcriptPath: '' }, undefined, { brainRoot: f.brainRoot });
    assert.equal(emptyRes.reason, 'observed_delta');
    assert.equal(emptyRes.usages[0].total_tokens, 1060);

    // Benign non-brain workspace path falls back safely to brain transcript.jsonl
    const wsRes = observe(
      { conversationId: CONV_A, transcriptPath: '/workspace/my-repo/.gemini/antigravity/transcript.jsonl' },
      undefined,
      { brainRoot: f.brainRoot },
    );
    assert.equal(wsRes.reason, 'observed_delta');
    assert.equal(wsRes.usages[0].total_tokens, 1060);

    // transcript_full.jsonl inside the same conversation's brain logs dir is explicitly allowed
    const fullFile = join(f.brainRoot, CONV_A, '.system_generated', 'logs', 'transcript_full.jsonl');
    fs.writeFileSync(
      fullFile,
      JSON.stringify(plannerRow({ step_index: 2, input_tokens: 300, cache_read_tokens: 100, output_tokens: 40, created_at: '2026-12-14T01:01:00Z' })) + '\n',
      { mode: 0o644 },
    );
    fs.chmodSync(fullFile, 0o644);
    const fullRes = observe({ conversationId: CONV_A, transcriptPath: fullFile }, undefined, { brainRoot: f.brainRoot });
    assert.equal(fullRes.reason, 'observed_delta');
    assert.equal(fullRes.usages[0].total_tokens, 440);

    // Reject traversal in workspace path
    assert.equal(
      observe({ conversationId: CONV_A, transcriptPath: '/workspace/.gemini/antigravity/../../etc/passwd.jsonl' }, undefined, { brainRoot: f.brainRoot }).reason,
      'transcript_path_rejected',
    );
    // Reject non-jsonl arbitrary file path
    assert.equal(
      observe({ conversationId: CONV_A, transcriptPath: '/etc/passwd' }, undefined, { brainRoot: f.brainRoot }).reason,
      'transcript_path_rejected',
    );
    // Reject another file inside brainRoot
    const otherInsideBrain = join(f.brainRoot, CONV_A, '.system_generated', 'logs', 'other.jsonl');
    fs.writeFileSync(otherInsideBrain, JSON.stringify(plannerRow()) + '\n', { mode: 0o644 });
    assert.equal(
      observe({ conversationId: CONV_A, transcriptPath: otherInsideBrain }, undefined, { brainRoot: f.brainRoot }).reason,
      'transcript_path_rejected',
    );
    // Reject symlinked external path passed as transcriptPath
    const externalLink = join(f.base, 'sneaky.jsonl');
    fs.symlinkSync(f.file, externalLink);
    assert.equal(
      observe({ conversationId: CONV_A, transcriptPath: externalLink }, undefined, { brainRoot: f.brainRoot }).reason,
      'transcript_path_rejected',
    );
  } finally {
    f.close();
  }
});

test('Antigravity ROI proof: workflow_id threading, first-party inference, proxy/Vertex opt-out, and explicit env precedence', () => {
  const f = makeTranscriptFixture(CONV_A);
  const envKeys = [
    'MARROW_MODEL_USAGE_ENDPOINT',
    'MARROW_MODEL_USAGE_BILLING_HOST',
    'MARROW_MODEL_USAGE_BILLING_MODE',
    'MARROW_MODEL_USAGE_PRICING_DIMENSIONS',
    'GEMINI_BASE_URL',
    'GOOGLE_GEMINI_BASE_URL',
    'GOOGLE_GENAI_USE_VERTEXAI',
    'CLOUD_ML_REGION',
    'GEMINI_API_KEY',
    'GOOGLE_API_KEY',
  ];
  const saved = Object.fromEntries(envKeys.map((k) => [k, process.env[k]]));
  const resetEnv = () => { for (const k of envKeys) delete process.env[k]; };
  try {
    f.rows.push(plannerRow({ step_index: 1, model: 'gemini-3.1-pro' }));
    f.write();

    // Explicit workflowId option takes precedence over fallback
    resetEnv();
    const withWf = observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot, workflowId: 'session-explicit-wf-1' });
    assert.equal(withWf.usages[0].workflow_id, 'session-explicit-wf-1');
    assert.equal(withWf.usages[0].billing_host, 'first_party');
    assert.equal(withWf.usages[0].billing_mode, 'subscription');
    assert.deepEqual(withWf.usages[0].pricing_dimensions, { tier: 'standard', region: 'global', modality: 'text', account_tier: 'paid' });

    // API key sets billing_mode to 'api'
    resetEnv();
    process.env.GEMINI_API_KEY = 'fixture-gemini-key';
    const withApiKey = observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot });
    assert.equal(withApiKey.usages[0].billing_host, 'first_party');
    assert.equal(withApiKey.usages[0].billing_mode, 'api');

    // Custom proxy / Vertex env vars opt out honestly
    for (const [k, v] of [
      ['GEMINI_BASE_URL', 'https://proxy.example.com/v1'],
      ['GOOGLE_GEMINI_BASE_URL', 'https://gateway.internal/gemini'],
      ['GOOGLE_GENAI_USE_VERTEXAI', 'true'],
      ['CLOUD_ML_REGION', 'us-central1'],
    ]) {
      resetEnv();
      process.env[k] = v;
      const out = observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot });
      assert.equal(out.usages[0].billing_host, undefined, `${k} must leave billing_host undefined`);
      assert.equal(out.usages[0].billing_mode, undefined, `${k} must leave billing_mode undefined`);
      assert.equal(out.usages[0].pricing_dimensions, undefined, `${k} must leave pricing_dimensions undefined`);
    }

    // Explicit MARROW_MODEL_USAGE_* env vars override defaults
    resetEnv();
    process.env.GEMINI_API_KEY = 'fixture-gemini-key';
    process.env.MARROW_MODEL_USAGE_BILLING_HOST = 'vertex';
    process.env.MARROW_MODEL_USAGE_BILLING_MODE = 'subscription';
    process.env.MARROW_MODEL_USAGE_PRICING_DIMENSIONS = JSON.stringify({ tier: 'flex', region: 'us', modality: 'text', account_tier: 'paid' });
    const overridden = observe({ conversationId: CONV_A }, undefined, { brainRoot: f.brainRoot });
    assert.equal(overridden.usages[0].billing_host, 'vertex');
    assert.equal(overridden.usages[0].billing_mode, 'subscription');
    assert.deepEqual(overridden.usages[0].pricing_dimensions, { tier: 'flex', region: 'us', modality: 'text', account_tier: 'paid' });
  } finally {
    for (const k of envKeys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    f.close();
  }
});
