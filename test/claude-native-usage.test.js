'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');

const {
  observeClaudeNativeUsage: observe,
  captureClaudeNativeUsage: capture,
  CLAUDE_USAGE_LIMITS,
} = require('../dist/claude-native-usage');
const { readPassiveUsageStatus } = require('../dist/passive-usage-status');
const { runSessionHookCommand } = require('../dist/hook-session');

const SESS_A = 'b3456364-3deb-4c8c-a864-7a46199c64dd';

function makeClaudeFixture(sessionId = SESS_A, opts = {}) {
  const base = fs.mkdtempSync(join(tmpdir(), 'claude-native-usage-'));
  const home = join(base, 'home');
  const claudeDir = join(home, '.claude');
  const projectsRoot = join(claudeDir, 'projects');
  const projectDir = join(projectsRoot, '-home-user-repo');
  fs.mkdirSync(projectDir, { recursive: true, mode: 0o700 });
  // Simulate Ubuntu UPG permissions observed on real hosts (~/.claude 0o775, ~/.claude/projects 0o770).
  if (opts.ubuntuGroupWritable !== false) {
    fs.chmodSync(claudeDir, 0o775);
    fs.chmodSync(projectsRoot, 0o770);
  }
  fs.chmodSync(projectDir, 0o700);

  const file = join(projectDir, `${sessionId}.jsonl`);
  const rows = [];
  const write = () => {
    fs.writeFileSync(file, rows.map((r) => (typeof r === 'string' ? r : JSON.stringify(r))).join('\n') + '\n', { mode: 0o600 });
    fs.chmodSync(file, 0o600);
  };
  return {
    base,
    home,
    projectsRoot,
    projectDir,
    file,
    rows,
    write,
    close: () => fs.rmSync(base, { recursive: true, force: true }),
  };
}

function assistantRow(overrides = {}) {
  const usageOverrides = overrides.usage || {};
  const msgOverrides = overrides.message || {};
  const { usage: _u, message: _m, ...topOverrides } = overrides;
  return {
    type: 'assistant',
    timestamp: '2026-12-14T02:00:00.000Z',
    requestId: 'req_011C1',
    uuid: 'uuid-1',
    sessionId: SESS_A,
    isSidechain: false,
    message: {
      id: 'msg_011C1',
      type: 'message',
      role: 'assistant',
      model: 'claude-sonnet-4-6',
      content: [
        { type: 'thinking', thinking: 'PRIVATE_THINKING_SENTINEL' },
        { type: 'text', text: 'PRIVATE_COMPLETION_SENTINEL' },
      ],
      usage: {
        input_tokens: 100,
        cache_read_input_tokens: 2000,
        cache_creation_input_tokens: 500,
        output_tokens: 250,
        ...usageOverrides,
      },
      ...msgOverrides,
    },
    ...topOverrides,
  };
}

test('Claude native usage: happy path, streamed chunk deduplication, disjoint token math, cache_write_tokens, and zero prompt leakage', () => {
  const f = makeClaudeFixture(SESS_A, { ubuntuGroupWritable: true });
  try {
    f.rows.push(
      { type: 'user', message: { role: 'user', content: 'PRIVATE_USER_PROMPT_SENTINEL ' + 'x'.repeat(90_000) } },
      // Streamed chunks for the same message.id / requestId (output_tokens grows from 40 -> 250)
      assistantRow({ requestId: 'req_1', message: { id: 'msg_1' }, usage: { input_tokens: 100, cache_read_input_tokens: 2000, cache_creation_input_tokens: 500, output_tokens: 40 }, timestamp: '2026-12-14T02:00:01Z' }),
      assistantRow({ requestId: 'req_1', message: { id: 'msg_1' }, usage: { input_tokens: 100, cache_read_input_tokens: 2000, cache_creation_input_tokens: 500, output_tokens: 250 }, timestamp: '2026-12-14T02:00:02Z' }),
      // Second distinct call keyed only by requestId (no message.id)
      assistantRow({ requestId: 'req_2', message: { id: undefined }, usage: { input_tokens: 50, cache_read_input_tokens: 1000, cache_creation_input_tokens: 0, output_tokens: 150 }, timestamp: '2026-12-14T02:00:05Z' }),
      assistantRow({ requestId: 'req_2', message: { id: undefined }, usage: { input_tokens: 50, cache_read_input_tokens: 1000, cache_creation_input_tokens: 0, output_tokens: 150 }, timestamp: '2026-12-14T02:00:06Z' }),
      // Sidechain subagent row must be ignored
      assistantRow({ requestId: 'req_side', message: { id: 'msg_side' }, isSidechain: true, usage: { input_tokens: 9999, cache_read_input_tokens: 0, cache_creation_input_tokens: 0, output_tokens: 999 } }),
    );
    f.write();

    const out = observe({ session_id: SESS_A, transcript_path: f.file }, undefined, { projectsRoot: f.projectsRoot });
    assert.equal(out.reason, 'observed_delta');
    assert.equal(out.usages.length, 1);
    const u = out.usages[0];
    assert.equal(u.provider, 'anthropic');
    assert.equal(u.model, 'claude-sonnet-4-6');
    assert.equal(u.input_tokens, 150);
    assert.equal(u.cached_tokens, 3000);
    assert.equal(u.cache_write_tokens, 500);
    assert.equal(u.output_tokens, 400);
    assert.equal(u.total_tokens, 4050);
    assert.equal(u.token_semantics, 'disjoint');
    assert.equal(u.usage_kind, 'delta');
    assert.equal(u.source, 'claude_native_usage');
    assert.equal(u.marrow_intervention, 'passive_model_usage_capture');
    assert.equal(u.action_type, 'model');
    assert.equal(u.occurred_at, '2026-12-14T02:00:06.000Z');
    assert.match(u.usage_event_id, /^claude-native:[a-f0-9]{64}$/);

    const serialized = JSON.stringify(out);
    for (const sentinel of ['PRIVATE_USER_PROMPT_SENTINEL', 'PRIVATE_THINKING_SENTINEL', 'PRIVATE_COMPLETION_SENTINEL']) {
      assert.equal(serialized.includes(sentinel), false, `must never leak ${sentinel}`);
    }
  } finally {
    f.close();
  }
});

test('Claude native usage: incremental delta across multiple Stop calls, malformed JSONL lines, HTTP retry, and API-key isolation', async () => {
  const f = makeClaudeFixture(SESS_A);
  const originalFetch = globalThis.fetch;
  try {
    f.rows.push(
      '{malformed json line without closing brace',
      assistantRow({ requestId: 'req_t1', message: { id: 'msg_t1' }, usage: { input_tokens: 100, cache_read_input_tokens: 400, cache_creation_input_tokens: 200, output_tokens: 50 } }),
    );
    f.write();

    const posted = [];
    let failFirst = true;
    globalThis.fetch = async (url, init) => {
      if (failFirst) {
        failFirst = false;
        return new Response('{"error":"rejected"}', { status: 422 });
      }
      posted.push({ url: String(url), body: JSON.parse(init.body), auth: init.headers.Authorization });
      return new Response(JSON.stringify({ ok: true, data: { recorded: true } }), { status: 200 });
    };

    const opts = { projectsRoot: f.projectsRoot, homeDir: f.home };
    // Attempt 1 fails -> checkpoint does not advance, passive status records submit_failed
    await capture({ session_id: SESS_A, transcript_path: f.file }, 'key-a', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 0);
    assert.equal(readPassiveUsageStatus(f.home)?.harnesses['claude-code']?.status, 'rejected');
    assert.equal(readPassiveUsageStatus(f.home)?.harnesses['claude-code']?.reason, 'submit_failed');

    // Attempt 2 succeeds -> Turn 1 uploaded & checkpointed
    await capture({ session_id: SESS_A, transcript_path: f.file }, 'key-a', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 1);
    assert.equal(posted[0].body.total_tokens, 750);
    assert.equal(readPassiveUsageStatus(f.home)?.harnesses['claude-code']?.status, 'ok');

    // Repeat Stop with no new calls -> 0 additional uploads, status no_delta
    await capture({ session_id: SESS_A, transcript_path: f.file }, 'key-a', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 1);
    assert.equal(readPassiveUsageStatus(f.home)?.harnesses['claude-code']?.status, 'no_delta');

    // Turn 2 appends a new assistant call -> ONLY Turn 2 delta uploaded
    f.rows.push(
      assistantRow({ requestId: 'req_t2', message: { id: 'msg_t2' }, usage: { input_tokens: 20, cache_read_input_tokens: 300, cache_creation_input_tokens: 0, output_tokens: 80 } }),
    );
    f.write();
    await capture({ session_id: SESS_A, transcript_path: f.file }, 'key-a', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 2);
    assert.equal(posted[1].body.input_tokens, 20);
    assert.equal(posted[1].body.cached_tokens, 300);
    assert.equal(posted[1].body.cache_write_tokens, undefined);
    assert.equal(posted[1].body.output_tokens, 80);
    assert.equal(posted[1].body.total_tokens, 400);

    // Different API key has isolated checkpoint -> observes both turns cleanly
    await capture({ session_id: SESS_A, transcript_path: f.file }, 'key-b', 'https://api.example.test', 'sess-1', 'agent-1', opts);
    assert.equal(posted.length, 3);
    assert.equal(posted[2].body.total_tokens, 1150);
    assert.equal(posted[2].auth, 'Bearer key-b');
  } finally {
    globalThis.fetch = originalFetch;
    f.close();
  }
});

test('Claude native usage: rejects path traversal, outside projectsRoot, symlinks, subagents, world-writable files, and oversize file/line', () => {
  const f = makeClaudeFixture(SESS_A);
  try {
    f.rows.push(assistantRow());
    f.write();

    // Outside projectsRoot rejected
    const outside = join(f.base, 'outside.jsonl');
    fs.writeFileSync(outside, JSON.stringify(assistantRow()) + '\n', { mode: 0o600 });
    assert.equal(observe({ session_id: SESS_A, transcript_path: outside }, undefined, { projectsRoot: f.projectsRoot }).reason, 'transcript_path_rejected');

    // Traversal rejected
    const traversal = `${f.projectDir}/../-home-user-repo/${SESS_A}.jsonl`;
    assert.equal(observe({ session_id: SESS_A, transcript_path: traversal }, undefined, { projectsRoot: f.projectsRoot }).reason, 'transcript_path_rejected');

    // Symlink inside projectsRoot pointing outside rejected
    const link = join(f.projectDir, 'link.jsonl');
    fs.symlinkSync(outside, link);
    assert.equal(observe({ session_id: SESS_A, transcript_path: link }, undefined, { projectsRoot: f.projectsRoot }).reason, 'transcript_path_rejected');

    // Subagent transcript abstains
    assert.equal(observe({ session_id: SESS_A, transcript_path: f.file, subagent_transcript_path: f.file }, undefined, { projectsRoot: f.projectsRoot }).reason, 'subagent_binding_unproven');
    const subagentsDir = join(f.projectDir, SESS_A, 'subagents');
    fs.mkdirSync(subagentsDir, { recursive: true, mode: 0o700 });
    const subFile = join(subagentsDir, 'agent-1.jsonl');
    fs.writeFileSync(subFile, JSON.stringify(assistantRow()) + '\n', { mode: 0o600 });
    assert.equal(observe({ session_id: SESS_A, transcript_path: subFile }, undefined, { projectsRoot: f.projectsRoot }).reason, 'subagent_binding_unproven');

    // World-writable transcript rejected
    fs.chmodSync(f.file, 0o666);
    assert.equal(observe({ session_id: SESS_A, transcript_path: f.file }, undefined, { projectsRoot: f.projectsRoot }).reason, 'transcript_path_rejected');
    fs.chmodSync(f.file, 0o600);

    // Oversized file rejected
    fs.truncateSync(f.file, CLAUDE_USAGE_LIMITS.fileBytes + 1);
    assert.equal(observe({ session_id: SESS_A, transcript_path: f.file }, undefined, { projectsRoot: f.projectsRoot }).reason, 'transcript_size_limit');

    // Oversized single assistant line is skipped so valid usage lines in the turn are still captured
    f.write();
    fs.appendFileSync(f.file, `{"type":"assistant","usage":{},"pad":"${'x'.repeat(CLAUDE_USAGE_LIMITS.lineBytes + 1)}"}\n`);
    assert.equal(observe({ session_id: SESS_A, transcript_path: f.file }, undefined, { projectsRoot: f.projectsRoot }).reason, 'observed_delta');

    // Exceeding total line count in tail still returns transcript_line_limit
    fs.writeFileSync(f.file, '{}\n'.repeat(CLAUDE_USAGE_LIMITS.lines + 5), { mode: 0o600 });
    assert.equal(observe({ session_id: SESS_A, transcript_path: f.file }, undefined, { projectsRoot: f.projectsRoot }).reason, 'transcript_line_limit');
  } finally {
    f.close();
  }
});

test('claude-session-hook Stop wiring captures Claude Code native transcript usage automatically', async () => {
  const f = makeClaudeFixture(SESS_A);
  const saved = {
    argv2: process.argv[2],
    home: process.env.HOME,
    apiKey: process.env.MARROW_API_KEY,
    baseUrl: process.env.MARROW_BASE_URL,
    passive: process.env.MARROW_PASSIVE_TOKEN_USAGE,
    autoHook: process.env.MARROW_AUTO_HOOK,
    fetch: globalThis.fetch,
  };
  const modelUsagePayloads = [];
  try {
    f.rows.push(
      assistantRow({ requestId: 'req_hook_1', message: { id: 'msg_hook_1' }, usage: { input_tokens: 80, cache_read_input_tokens: 1200, cache_creation_input_tokens: 300, output_tokens: 120 } }),
    );
    f.write();

    process.argv[2] = 'claude-session-hook';
    process.env.HOME = f.home;
    process.env.MARROW_API_KEY = 'fixture-claude-hook-key';
    process.env.MARROW_BASE_URL = 'https://api.example.test';
    delete process.env.MARROW_PASSIVE_TOKEN_USAGE;
    delete process.env.MARROW_AUTO_HOOK;

    globalThis.fetch = async (url, init = {}) => {
      const pathname = new URL(String(url)).pathname;
      if (pathname === '/v1/agent/model-usage') {
        modelUsagePayloads.push(JSON.parse(String(init.body || '{}')));
        return Response.json({ data: { recorded: true, usage_id: 'mu-claude-1' } }, { status: 200 });
      }
      return Response.json({ data: { ok: true, accepted: true, committed: 0 } }, { status: 200 });
    };

    await runSessionHookCommand({
      session_id: SESS_A,
      hook_event_name: 'Stop',
      transcript_path: f.file,
      cwd: f.home,
    });

    assert.equal(modelUsagePayloads.length, 1);
    assert.equal(modelUsagePayloads[0].provider, 'anthropic');
    assert.equal(modelUsagePayloads[0].model, 'claude-sonnet-4-6');
    assert.equal(modelUsagePayloads[0].input_tokens, 80);
    assert.equal(modelUsagePayloads[0].cached_tokens, 1200);
    assert.equal(modelUsagePayloads[0].cache_write_tokens, 300);
    assert.equal(modelUsagePayloads[0].output_tokens, 120);
    assert.equal(modelUsagePayloads[0].total_tokens, 1700);
    assert.equal(modelUsagePayloads[0].token_semantics, 'disjoint');
    assert.equal(modelUsagePayloads[0].source, 'claude_native_usage');
  } finally {
    process.argv[2] = saved.argv2;
    if (saved.home === undefined) delete process.env.HOME; else process.env.HOME = saved.home;
    if (saved.apiKey === undefined) delete process.env.MARROW_API_KEY; else process.env.MARROW_API_KEY = saved.apiKey;
    if (saved.baseUrl === undefined) delete process.env.MARROW_BASE_URL; else process.env.MARROW_BASE_URL = saved.baseUrl;
    if (saved.passive === undefined) delete process.env.MARROW_PASSIVE_TOKEN_USAGE; else process.env.MARROW_PASSIVE_TOKEN_USAGE = saved.passive;
    if (saved.autoHook === undefined) delete process.env.MARROW_AUTO_HOOK; else process.env.MARROW_AUTO_HOOK = saved.autoHook;
    globalThis.fetch = saved.fetch;
    f.close();
  }
});
