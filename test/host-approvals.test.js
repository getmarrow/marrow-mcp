const assert = require('node:assert/strict');
const test = require('node:test');
const { writeOfficialHostConfigs } = require('./support/official-host-config.cjs');
writeOfficialHostConfigs();
const { projectCwd } = require('./support/hermetic-project.cjs');
const { marrowSessionId } = require('../dist/session-id.js');
const { spawn, spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const {
  CLAUDE_CODE_NOT_A_DECISION_PREFIXES,
  CLAUDE_CODE_USER_REJECTED,
  CLAUDE_CODE_USER_REJECTED_WITH_FEEDBACK,
  classifyClaudeToolResult,
  parseTypedReply,
} = require('../dist/host-approval.js');
const { ordinaryApprovalGuidance } = require('../dist/runtime-contract.js');
const { normalizeRuntimeResult } = require('../dist/runtime-contract.js');
const { installPermissionRequestHook } = require('../dist/hook.js');
const { PERMISSION_REQUEST_HOOK_COMMAND, ACTION_RESULT_HOOK_COMMAND, NATIVE_HOOK_MATCHER } = require('../dist/hook-contract.js');

// Each host event runs as its own hook process, as a real host runs it, with a
// shared temporary HOME and a scripted Marrow API (test/support/host-approval-fetch-mock.cjs).
// Payloads (test/fixtures/host-approvals) follow the hosts' hook documentation fetched
// 2026-10-05; they were not captured from live host sessions. The Claude Code
// rejection and interruption texts are pinned from the Claude Code 2.1.289 bundle.
const CLI = join(__dirname, '..', 'dist', 'cli.js');
const MOCK = join(__dirname, 'support', 'host-approval-fetch-mock.cjs');
const POST_HOOK_PROBE = join(__dirname, 'support', 'post-hook-probe.cjs');
// The hooks without their time limit: for tests that compare what two hook processes send, so no run is cut by a busy machine.
const CLOCK = join(__dirname, 'support', 'no-hook-clock.cjs');
const NO_CLOCK = `--require=${MOCK} --require=${CLOCK}`;
const FIXTURES = join(__dirname, 'fixtures', 'host-approvals');
const fixture = (name) => JSON.parse(readFileSync(join(FIXTURES, name), 'utf8'));

function hostRuntime(receipt = 'gate-held', approval = {}, extra = {}) {
  return {
    ok: true,
    action: 'classified Bash action: deploy on production',
    decision_id: 'decision-review',
    runtime_authorization: { id: receipt, kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'decision-review' },
    gate_receipt: { id: receipt, decision: 'review_required', required: true, owner_approval_required: true, expires_at: '2030-01-01T00:30:00.000Z' },
    proof_pack: { required: true, fields: ['summary', 'checks', 'outcome', 'blockers', 'commits_prs_shas', 'rollback_target', 'handoff_result_file', 'deployment_and_smoke'], complete: false },
    completion_contract: {
      decision_id: 'decision-review', decision_creation_required: false, decision_state: 'created',
      owner_approval_required: true, arbitration_receipt_required: false, gate_receipt_required: true,
      required_commit_fields: ['decision_id', 'success', 'outcome', 'gate_receipt_id'],
      owner_approval: {
        mode: 'ordinary_non_arbitrated', proof_path: null, proof_shape: null, dashboard_receipt_required: false,
        trusted_completion_receipt_required: true, receipt_field: 'owner_approval_receipt_id',
        approval_endpoint: '/v1/dashboard/enforcement/owner-approval', approval_authority: 'host_operator_or_dashboard_owner',
        approval_status_endpoint: `/v1/agent/gate-receipts/${receipt}/owner-approval`, approval_status_poll_after_ms: 5000,
        host_approval_endpoint: `/v1/agent/gate-receipts/${receipt}/host-approval`, host_approval_accepted: true,
        host_approval_trust: 'client_attested', approval_categories: ['production_deploy'],
        verified_approval_required: false, verified_approval_categories: [],
        ...approval,
      },
    },
    risk_gate: { allow: true, decision: 'review_required', enforced: true, gate_required: true, gate_receipt_id: receipt, risk_level: 'high', reasons: [{ message: 'Production deploys need approval.' }] },
    gate_receipt_id: receipt,
    exact_next_action: 'Obtain explicit owner approval before this action runs.',
    ...extra,
  };
}

// The normalized action of the fixture's deploy: program names and a keyed hash, never the command text.
// CL-5 (3A): a raw Claude Code Bash call with an eligible text has the plain hash of the host's text at every call site, with
// no device key; the hold and the host report carry the hash without the text (the runtime call alone carries it: DEPLOY_RUNTIME).
const DEPLOY_TEXT = 'wrangler deploy --env production';
const DEPLOY_NORMALIZED = {
  tool_kind: 'shell', tool_name: 'Bash', programs: ['wrangler'],
  tool_input: { command_sha256: require('node:crypto').createHash('sha256').update(`marrow-normalized-action-v3\nshell\n${DEPLOY_TEXT}`).digest('hex') },
};
const DEPLOY_RUNTIME = { ...DEPLOY_NORMALIZED, tool_input: { ...DEPLOY_NORMALIZED.tool_input, command: DEPLOY_TEXT } };
/** The request bodies with the one 3A text removed: the runtime call's `command`, which must equal the host's text under its plain hash. */
function withoutRuntimeText(requests, text) {
  const hash = require('node:crypto').createHash('sha256').update(`marrow-normalized-action-v3\nshell\n${text}`).digest('hex');
  let sent = 0;
  const bodies = requests.map((request) => {
    const input = request.body?.normalized_action?.tool_input;
    if (!input || input.command === undefined) return request.body;
    assert.equal(request.path, '/v1/agent/runtime', 'the text rides only on the runtime call');
    assert.deepEqual(input, { command: text, command_sha256: hash }, 'the text is the host text, bound to its 3A hash');
    sent += 1;
    const { command: _text, ...rest } = input;
    return { ...request.body, normalized_action: { ...request.body.normalized_action, tool_input: rest } };
  });
  return { bodies, sent };
}

function noProofRuntime(receipt = 'gate-held') {
  const runtime = hostRuntime(receipt);
  runtime.proof_pack = { required: false, fields: [], complete: true };
  return runtime;
}

// realClock: the test is about the hook's own time limit (its budget), so the suite's clock preload is not applied to this harness's hooks.
function harness({ realClock = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'marrow-host-approvals-'));
  const home = join(dir, 'home');
  const mockDir = join(dir, 'mock');
  mkdirSync(home, { mode: 0o700 });
  writeOfficialHostConfigs(home);
  mkdirSync(mockDir);
  // A dummy key generated for this run; it never leaves the mock.
  const apiKey = `mrw_test_${randomBytes(16).toString('hex')}`;
  let config = {};
  const setConfig = (next) => { config = { ...config, ...next }; writeFileSync(join(mockDir, 'config.json'), JSON.stringify(config)); };
  const requests = () => {
    const path = join(mockDir, 'requests.jsonl');
    return existsSync(path) ? readFileSync(path, 'utf8').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line)) : [];
  };
  const run = (entrypoint, payload, env = {}) => {
    const result = spawnSync(process.execPath, entrypoint === 'marrow-mcp-server-placeholder' ? [CLI] : [CLI, entrypoint], {
      input: typeof payload === 'string' ? payload : JSON.stringify(payload),
      // The hook runs in a fresh empty project folder: the own-server identity walk starts at its cwd.
      cwd: projectCwd(),
      env: {
        PATH: process.env.PATH, HOME: home, MARROW_API_KEY: apiKey, MARROW_BASE_URL: 'https://api.example.test',
        MARROW_AGENT_ID: 'agent-one', MARROW_HOOK_BACKGROUND_NUDGE: 'false', MARROW_PASSIVE_TOKEN_USAGE: 'false',
        MARROW_TEST_MOCK_DIR: mockDir, NODE_OPTIONS: `--require=${MOCK}`, ...(realClock ? { MARROW_TEST_REAL_HOOK_CLOCK: '1' } : {}), ...env,
      },
      encoding: 'utf8',
      timeout: 30_000,
    });
    assert.equal(result.error, undefined);
    const output = result.stdout.trim();
    assert.equal(output.includes(apiKey) || result.stderr.includes(apiKey), false, 'the key never appears in hook output');
    let json = null;
    try { json = output ? JSON.parse(output) : null; } catch { json = null; }
    return { status: result.status, stdout: output, stderr: result.stderr, json };
  };
  // The same as run, without blocking: for calls a host makes at the same time.
  const runAsync = (entrypoint, payload, env = {}) => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, entrypoint], {
      cwd: projectCwd(),
      env: {
        PATH: process.env.PATH, HOME: home, MARROW_API_KEY: apiKey, MARROW_BASE_URL: 'https://api.example.test',
        MARROW_AGENT_ID: 'agent-one', MARROW_HOOK_BACKGROUND_NUDGE: 'false', MARROW_PASSIVE_TOKEN_USAGE: 'false',
        MARROW_TEST_MOCK_DIR: mockDir, NODE_OPTIONS: `--require=${MOCK}`, ...(realClock ? { MARROW_TEST_REAL_HOOK_CLOCK: '1' } : {}), ...env,
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    const started = Date.now();
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (status) => {
      const output = stdout.trim();
      let json = null;
      try { json = output ? JSON.parse(output) : null; } catch { json = null; }
      resolve({ status, stdout: output, stderr, json, ms: Date.now() - started });
    });
    child.stdin.end(typeof payload === 'string' ? payload : JSON.stringify(payload));
  });
  const transcript = (name) => {
    const target = join(dir, name);
    copyFileSync(join(FIXTURES, name), target);
    return target;
  };
  const state = () => {
    const path = join(home, '.marrow', 'host-approvals', 'state.json');
    return existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : null;
  };
  return { dir, home, run, runAsync, setConfig, requests, transcript, state, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

const hostReports = (h) => h.requests().filter((r) => r.path.endsWith('/host-approval'));
/** What the clock preload recorded in this harness, per half: `deadline` (the hook's own) and `normalization`. */
const clockHalves = (h) => {
  const file = join(h.dir, 'mock', 'clock-off.jsonl');
  const lines = existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)) : [];
  return { deadline: lines.filter((line) => line.half === 'deadline').length, normalization: lines.filter((line) => line.half === 'normalization').length };
};
/** Both halves of the clock preload were used by the hook: a half no hook asks for is a half that does nothing. */
const assertClockOff = (h, label) => {
  const halves = clockHalves(h);
  assert.ok(halves.deadline >= 1, `${label}: the hook never asked for its deadline, so the deadline half of the clock preload did not apply`);
  assert.ok(halves.normalization >= 1, `${label}: the clock preload did not apply to the normalization`);
};
const commits = (h) => h.requests().filter((r) => r.path === '/v1/agent/commit');
// Pre-action gates only (a prompt hook may also ask the runtime for a brief).
const runtimes = (h) => h.requests().filter((r) => r.path === '/v1/agent/runtime' && /^classified \S+ action: /.test(r.body?.action || ''));

// ---------------------------------------------------------------- Claude Code

test('Claude Code texts are pinned to the 2.1.289 bundle', () => {
  assert.equal(CLAUDE_CODE_USER_REJECTED, "The user doesn't want to proceed with this tool use. The tool use was rejected (eg. if it was a file edit, the new_string was NOT written to the file). STOP what you are doing and wait for the user to tell you how to proceed.");
  assert.equal(CLAUDE_CODE_USER_REJECTED_WITH_FEEDBACK, "The user doesn't want to proceed with this tool use. The tool use was rejected (eg. if it was a file edit, the new_string was NOT written to the file). To tell you how to proceed, the user said:\n");
  assert.ok(CLAUDE_CODE_NOT_A_DECISION_PREFIXES.includes('[Request interrupted by user'));
  // When a Claude Code bundle is available, every pinned text must still be in it,
  // byte for byte (the native 2.1.289 binary stores the feedback text with a real newline).
  const bundle = process.env.MARROW_TEST_CLAUDE_CODE_BUNDLE;
  if (bundle && existsSync(bundle)) {
    const bytes = readFileSync(bundle);
    for (const text of [CLAUDE_CODE_USER_REJECTED, CLAUDE_CODE_USER_REJECTED_WITH_FEEDBACK, ...CLAUDE_CODE_NOT_A_DECISION_PREFIXES]) {
      assert.ok(bytes.includes(Buffer.from(text)), `missing from the Claude Code bundle: ${text.slice(0, 60)}`);
    }
    assert.ok(!bytes.includes(Buffer.from(CLAUDE_CODE_USER_REJECTED_WITH_FEEDBACK.replace('\n', '\\n'))), 'the escaped form would not match the bundle');
  }
});

test('Claude Code results: only a permission rejection is a decline; interruptions and other denials are not', () => {
  const bash = (text, extra = {}) => classifyClaudeToolResult({ toolName: 'Bash', text, ...extra });
  assert.equal(bash(CLAUDE_CODE_USER_REJECTED), 'declined');
  assert.equal(bash(`${CLAUDE_CODE_USER_REJECTED}\n`), 'declined');
  assert.equal(bash(`${CLAUDE_CODE_USER_REJECTED_WITH_FEEDBACK}use staging`), 'declined');
  for (const text of [
    '[Request interrupted by user]',
    '[Request interrupted by user for tool use]',
    '[Tool call did not complete: the turn was ended to deliver the message that follows. Nothing refused it; re-run it if still needed.]',
    "[Tool call not completed: an approval request was still unanswered when the message that follows arrived and was closed, so the action awaiting approval did not run. Nobody refused it, so this is not the user's decision; ask again if it is still needed.]",
    '[Tool call interrupted: the session ended before this call\'s result was recorded, so its outcome is unknown. Check whether it took effect before relying on it or running it again.]',
  ]) assert.equal(bash(text), 'interrupted', text);
  // A hook, rule, dontAsk, an SDK host or the auto-mode classifier: not the operator.
  assert.equal(bash('Permission for this tool use was denied. The tool use was rejected (eg. if it was a file edit, the new_string was NOT written to the file). Try a different approach or report the limitation to complete your task.'), 'unknown');
  assert.equal(bash('Claude requested permissions to use Bash, but you haven\'t granted it yet.'), 'unknown');
  assert.equal(bash(`prefix ${CLAUDE_CODE_USER_REJECTED}`), 'unknown');
  assert.equal(bash(null), 'unknown');
  // Structured transcript kinds win; MCP tools author their own text, so text alone never counts for them.
  assert.equal(classifyClaudeToolResult({ toolName: 'mcp__release__deploy', text: CLAUDE_CODE_USER_REJECTED }), 'unknown');
  assert.equal(classifyClaudeToolResult({ toolName: 'mcp__release__deploy', text: 'anything', denialKind: 'user-rejected' }), 'declined');
  assert.equal(bash(CLAUDE_CODE_USER_REJECTED, { denialKind: 'permission-rule' }), 'unknown');
  assert.equal(bash(CLAUDE_CODE_USER_REJECTED, { denialKind: 'automode-blocked' }), 'unknown');
  assert.equal(bash('x', { denialKind: 'cancelled' }), 'interrupted');
  assert.equal(bash('x', { unanswered: 'stream-closed' }), 'interrupted');
});

test('Claude Code allow: one click in the host dialog is reported with the PermissionRequest marker, and the agent closes it with proof', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    const pre = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    assert.equal(pre.json.hookSpecificOutput.permissionDecision, 'ask');
    assert.match(pre.json.hookSpecificOutput.permissionDecisionReason, /^Marrow holds this action for your approval\./);
    // The pass-through hook only notes the dialog; it never answers it.
    const dialog = h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    assert.equal(dialog.status, 0);
    assert.equal(dialog.stdout, '');
    const post = h.run('claude-hook', fixture('claude-post-tool-use.json'));
    const [report] = hostReports(h);
    assert.ok(report, 'the click was reported');
    assert.equal(report.path, '/v1/agent/gate-receipts/gate-held/host-approval');
    assert.deepEqual(Object.keys(report.body).sort(), ['answered_at', 'asked_at', 'decision_id', 'hook_event', 'host', 'host_session_id', 'normalized_action', 'pre_action_event_id', 'verdict']);
    assert.deepEqual(report.body.normalized_action, DEPLOY_NORMALIZED);
    assert.equal(report.body.verdict, 'approved');
    assert.equal(report.body.host, 'claude-code');
    assert.equal(report.body.hook_event, 'PermissionRequest');
    assert.equal(report.body.host_session_id, '3b1f0c2e-0000-4000-8000-00000000000a');
    assert.equal(report.body.decision_id, 'decision-review');
    assert.match(report.body.pre_action_event_id, /^pretool-[a-f0-9]{32}-[a-f0-9]{12}$/);
    const preEvents = h.requests().filter((r) => r.path === '/v1/agent/integrations/events' && /^pretool-/.test(r.body?.event_id || ''));
    assert.deepEqual(preEvents.map((r) => r.body.event_id), [report.body.pre_action_event_id], 'the report names the lifecycle record of the attempt that held it');
    assert.ok(Date.parse(report.body.answered_at) >= Date.parse(report.body.asked_at));
    // MCP-9: the Marrow session of a hook is per agent; `host_session_id` above stays the raw host id.
    assert.equal(report.session, marrowSessionId('3b1f0c2e-0000-4000-8000-00000000000a', 'agent-one'));
    // Proof is required: the hook never commits without it (that would block the trusted close).
    assert.deepEqual(commits(h), []);
    const context = post.json.hookSpecificOutput;
    assert.equal(context.hookEventName, 'PostToolUse');
    assert.match(context.additionalContext, /^Marrow recorded the approval of this held action \(client-attested\)\. Close it with marrow_commit: decision_id decision-review, gate_receipt_id gate-held, the real success and outcome, and proof with summary, checks, outcome/);
    assert.equal(h.requests().filter((r) => r.path === '/v1/agent/runtime').length, 1, 'one runtime gate for the whole flow');
  } finally { h.cleanup(); }
});

test('the server\'s agent-facing next-action text (endpoints, a dashboard session) never reaches the operator\'s prompt', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime('gate-held', {}, { exact_next_action: 'Obtain explicit owner approval: the account owner approves gate receipt gate-held from an authenticated Marrow dashboard session (POST /v1/dashboard/enforcement/owner-approval).' }) });
    const out = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    assert.equal(out.json.hookSpecificOutput.permissionDecision, 'ask');
    assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /Reason: Production deploys need approval\.$/);
    assert.doesNotMatch(out.stdout, /dashboard|\/v1\//i);
  } finally { h.cleanup(); }
});

test('Claude Code allow without the dialog marker is reported as the asking event (labelled an allow rule by the server)', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-hook', fixture('claude-post-tool-use.json'));
    const [report] = hostReports(h);
    assert.equal(report.body.hook_event, 'PreToolUse');
  } finally { h.cleanup(); }
});

test('Claude Code allow of a hold that needs no proof closes trusted with no other step', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: noProofRuntime() });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    const post = h.run('claude-hook', fixture('claude-post-tool-use.json'));
    const order = h.requests().map((r) => r.path).filter((path) => !path.endsWith('/integrations/events'));
    assert.deepEqual(order, ['/v1/agent/runtime', '/v1/agent/gate-receipts/gate-held/host-approval', '/v1/agent/commit']);
    const [commit] = commits(h);
    assert.equal(commit.body.gate_receipt_id, 'gate-held');
    assert.equal(commit.body.decision_id, 'decision-review');
    assert.equal(commit.body.success, true);
    assert.equal(commit.body.proof, undefined);
    assert.match(commit.idempotency_key, /^mcp-host-approval:[a-f0-9]{40}$/);
    assert.match(post.json.hookSpecificOutput.additionalContext, /^Marrow recorded the approval \(client-attested\) and closed this held action on gate receipt gate-held\./);
  } finally { h.cleanup(); }
});

test('Claude Code allow of a call that then failed reports the approval and commits the failure', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: noProofRuntime() });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-hook', fixture('claude-post-tool-use-failure.json'));
    assert.equal(hostReports(h)[0].body.verdict, 'approved');
    assert.equal(commits(h)[0].body.success, false);
    assert.match(commits(h)[0].body.outcome, /failed in Claude Code after it was approved/);
  } finally { h.cleanup(); }
});

test('Claude Code decline: a permission rejection at PostToolBatch records a decline and closes a verified denial', () => {
  for (const batch of ['claude-post-tool-batch-rejected.json', 'claude-post-tool-batch-rejected-feedback.json']) {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime() });
      h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
      h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
      const out = h.run('claude-hook', fixture(batch));
      assert.equal(out.stdout, '', 'the batch hook adds nothing for the model');
      const [report] = hostReports(h);
      assert.equal(report.body.verdict, 'declined');
      assert.equal(report.body.hook_event, 'PostToolBatch');
      const [commit] = commits(h);
      assert.equal(commit.body.success, false);
      assert.equal(commit.body.gate_receipt_id, 'gate-held');
      assert.equal(commit.body.outcome, 'Denied by Marrow pre-action gate: the operator declined in Claude Code (gate receipt gate-held).');
      assert.equal(commit.body.proof, undefined);
    } finally { h.cleanup(); }
  }
});

test('Claude Code interruption is never a decline: no report, and the observed outcome stays unverified', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-hook', fixture('claude-post-tool-batch-interrupted.json'));
    assert.deepEqual(hostReports(h), []);
    const [commit] = commits(h);
    assert.equal(commit.body.success, false);
    assert.match(commit.body.outcome, /^Not completed: the call was interrupted, cancelled or left unanswered in Claude Code before Marrow recorded an answer/);
    assert.doesNotMatch(commit.body.outcome, /^Denied by Marrow/);
  } finally { h.cleanup(); }
});

test('Claude Code: an unknown denial text (a rule, a hook, an SDK host) reports nothing and commits nothing', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-hook', fixture('claude-post-tool-batch-unknown.json'));
    assert.deepEqual(hostReports(h), []);
    assert.deepEqual(commits(h), []);
  } finally { h.cleanup(); }
});

test('Claude Code UserPromptSubmit fallback reads the transcript when the rejection ended the turn', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    const transcript = h.transcript('claude-transcript-rejected.jsonl');
    h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), transcript_path: transcript });
    h.run('claude-context-hook', { ...fixture('claude-user-prompt-submit.json'), transcript_path: transcript });
    const [report] = hostReports(h);
    assert.equal(report.body.verdict, 'declined');
    assert.equal(report.body.hook_event, 'UserPromptSubmit');
    assert.match(commits(h)[0].body.outcome, /^Denied by Marrow pre-action gate: the operator declined in Claude Code/);
    // A second prompt does not report it again.
    h.run('claude-context-hook', { ...fixture('claude-user-prompt-submit.json'), transcript_path: transcript });
    assert.equal(hostReports(h).length, 1);
  } finally { h.cleanup(); }
});

test('Claude Code: rejection text from an MCP tool is not a decline without the structured transcript kind', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    const transcript = h.transcript('claude-transcript-mcp-text-only.jsonl');
    const pre = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), transcript_path: transcript,
      tool_name: 'mcp__release__deploy', tool_input: { env: 'production' }, tool_use_id: 'toolu_01HELDMCP000000000000001' });
    assert.equal(pre.json.hookSpecificOutput.permissionDecision, 'ask');
    h.run('claude-context-hook', { ...fixture('claude-user-prompt-submit.json'), transcript_path: transcript });
    assert.deepEqual(hostReports(h), []);
    assert.deepEqual(commits(h), []);
  } finally { h.cleanup(); }
});

test('marrow_commit sends a queued host approval for its gate receipt before the commit, in the hold\'s session', () => {
  const h = harness();
  try {
    h.setConfig({
      runtime: hostRuntime(),
      hostApproval: [
        { status: 503, body: { error: 'unavailable', details: { code: 'SERVICE_UNAVAILABLE' } }, headers: { 'retry-after': '60' } },
        { status: 200 },
      ],
    });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    const post = h.run('claude-hook', fixture('claude-post-tool-use.json'));
    assert.match(post.json.hookSpecificOutput.additionalContext, /Marrow sends the queued approval first/);
    const input = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'marrow_commit', arguments: {
        decision_id: 'decision-review', success: true, outcome: 'Deployed the worker; smoke passed.', gate_receipt_id: 'gate-held',
        proof: { summary: 'Deployed.', checks: ['smoke'], outcome: 'success' },
      } } },
    ].map(JSON.stringify).join('\n') + '\n';
    // The MCP server process does not know Claude Code's session; the hold record links it.
    const server = h.run('marrow-mcp-server-placeholder', input, { MARROW_AUTO_ENROLL: 'false' });
    assert.equal(server.status, 0, server.stderr);
    const order = h.requests().map((r) => r.path).filter((path) => path.endsWith('/host-approval') || path === '/v1/agent/commit');
    assert.deepEqual(order, ['/v1/agent/gate-receipts/gate-held/host-approval', '/v1/agent/gate-receipts/gate-held/host-approval', '/v1/agent/commit']);
    const reports = hostReports(h);
    assert.deepEqual(reports[1].body, reports[0].body);
    assert.equal(reports[1].body.hook_event, 'PermissionRequest');
    assert.equal(commits(h)[0].session, marrowSessionId('3b1f0c2e-0000-4000-8000-00000000000a', 'agent-one'), 'the commit uses the session the receipt was issued to');
  } finally { h.cleanup(); }
});

test('Claude Code never accepts a typed approval', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), permission_mode: 'bypassPermissions' });
    const held = h.state().holds;
    assert.equal(Object.values(held)[0].code, null, 'no approval code exists for Claude Code');
    h.run('claude-context-hook', { ...fixture('claude-user-prompt-submit.json'), prompt: 'marrow approve ABCDEF' });
    assert.deepEqual(hostReports(h), []);
  } finally { h.cleanup(); }
});

// Changed from master: auto mode never asks, even with scratchpad_dir (a dialog there has no time limit and nobody is at it).
test('Claude Code auto mode never asks: a hold is a denial that names its receipt, with or without version evidence', () => {
  for (const [label, payload, expected] of [
    ['auto with scratchpad_dir (v2.1.257+)', { ...fixture('claude-pre-tool-use.json'), permission_mode: 'auto' }, 'deny'],
    ['auto without version evidence', (() => { const p = { ...fixture('claude-pre-tool-use.json'), permission_mode: 'auto' }; delete p.scratchpad_dir; return p; })(), 'deny'],
    ['plan', { ...fixture('claude-pre-tool-use.json'), permission_mode: 'plan' }, 'deny'],
    ['dontAsk', { ...fixture('claude-pre-tool-use.json'), permission_mode: 'dontAsk' }, 'deny'],
    ['bypassPermissions', { ...fixture('claude-pre-tool-use.json'), permission_mode: 'bypassPermissions' }, 'deny'],
  ]) {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime() });
      const out = h.run('claude-pre-action-hook', payload);
      assert.equal(out.json.hookSpecificOutput.permissionDecision, expected, label);
      if (payload.permission_mode === 'auto') {
        assert.equal(out.json.hookSpecificOutput.permissionDecisionReason, "Held for the owner's approval (receipt gate-held). Continue other work; run this exact action again after the owner approves.", label);
        assert.deepEqual(commits(h), [], `${label}: a waiting hold is never closed by the hook`);
      } else if (expected === 'deny') {
        assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /Tell the user once: Marrow is holding a production deploy; a chat approval does not count; to approve it, they switch Claude Code to default mode \(Shift\+Tab\) and ask you to retry this exact action, and Claude Code then asks them\. Do not treat a chat reply as approval\./, label);
        assert.doesNotMatch(out.stdout, /dashboard/i, `${label}: the dashboard is never the step to take`);
        assert.deepEqual(commits(h), [], `${label}: a waiting hold is never closed by the hook`);
      }
    } finally { h.cleanup(); }
  }
});

test('a verified-only category and a standing owner decline deny before the tool runs; nobody is sent to a dashboard login', () => {
  for (const [label, approval, pattern, next, remembered] of [
    ['verified category', { host_approval_accepted: false, verified_approval_required: true, verified_approval_categories: ['production_deploy'], approval_authority: 'account_owner' },
      /The account owner approves production_deploy actions personally\. Tell the operator this action is waiting for the account owner's approval\./, /When it is approved, retry this exact action/, true],
    ['settings unreadable', { host_approval_accepted: false, verified_approval_required: null, approval_authority: 'account_owner' },
      /Marrow could not read the account approval settings\./, /Retry this exact action in a moment\./, false],
    ['owner decline stands', { host_approval_accepted: false, host_approval_refusal_reason: 'owner_decline_stands', approval_authority: 'account_owner', verified_approval_required: null },
      /The account owner declined this action earlier\. Only the account owner can reverse that\./, /Retry it only if the operator asks you to; otherwise carry on with other work\./, true],
    ['owner decline stands with time', { host_approval_accepted: false, host_approval_refusal_reason: 'owner_decline_stands', owner_declined_at: '2026-10-05T11:00:00.000Z', approval_authority: 'account_owner', verified_approval_required: null },
      /The account owner declined this action at 2026-10-05T11:00:00\.000Z\. Only the account owner can reverse that\./, /Retry it only if the operator asks you to; otherwise carry on with other work\./, true],
    ['approval state unavailable', { host_approval_accepted: false, host_approval_refusal_reason: 'approval_state_unavailable', approval_authority: 'account_owner', verified_approval_required: null },
      /Marrow could not check how this hold can be approved right now\./, /Retry this exact action in a moment\./, false],
  ]) {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime('gate-held', approval) });
      const out = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
      const decision = out.json.hookSpecificOutput;
      assert.equal(decision.permissionDecision, 'deny', label);
      assert.match(decision.permissionDecisionReason, pattern, label);
      assert.match(decision.permissionDecisionReason, next, label);
      assert.doesNotMatch(out.stdout, /dashboard/i, label);
      assert.deepEqual(commits(h), [], label);
      assert.deepEqual(hostReports(h), [], label);
      assert.equal(Object.keys(h.state()?.holds || {}).length, remembered ? 1 : 0, `${label}: ${remembered ? 'waits on the receipt' : 'the next attempt starts over'}`);
    } finally { h.cleanup(); }
  }
});

test('a similar decline elsewhere is shown to the operator in the prompt, never to the agent', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime('gate-held', { similar_action_declined_at: '2026-10-05T10:00:00.000Z', operator_notice: 'The account owner declined a similar action at 2026-10-05T10:00:00.000Z.' }) });
    const out = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    assert.equal(out.json.hookSpecificOutput.permissionDecision, 'ask');
    assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /Note: The account owner declined a similar action at 2026-10-05T10:00:00\.000Z\./);
    assert.equal(out.json.hookSpecificOutput.additionalContext, undefined);
  } finally { h.cleanup(); }
});

test('a waiting hold is re-checked on retry: pending denies again, approved runs once, declined starts over', () => {
  const h = harness();
  try {
    const payload = { ...fixture('claude-pre-tool-use.json'), permission_mode: 'dontAsk' };
    h.setConfig({ runtime: hostRuntime('gate-wait'), status: { 'gate-wait': 'pending' } });
    assert.equal(h.run('claude-pre-action-hook', payload).json.hookSpecificOutput.permissionDecision, 'deny');
    const pending = h.run('claude-pre-action-hook', { ...payload, tool_use_id: 'toolu_retry_1' });
    assert.equal(pending.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(pending.json.hookSpecificOutput.permissionDecisionReason, /^Marrow is still holding this action for approval \(gate receipt gate-wait\)/);
    assert.equal(runtimes(h).length, 1, 'a pending retry creates no new hold');

    h.setConfig({ status: { 'gate-wait': 'approved' } });
    const approved = h.run('claude-pre-action-hook', { ...payload, tool_use_id: 'toolu_retry_2' });
    assert.equal(approved.json.hookSpecificOutput.permissionDecision, undefined, 'normal host permission rules apply');
    assert.match(approved.json.hookSpecificOutput.additionalContext, /^Marrow: The account owner approved this held action \(gate receipt gate-wait\)\. Run only this exact action/);
    assert.equal(runtimes(h).length, 1);
    const post = h.run('claude-hook', { ...fixture('claude-post-tool-use.json'), tool_use_id: 'toolu_retry_2' });
    assert.deepEqual(hostReports(h), [], 'a dashboard approval is not reported again by the host');
    assert.match(post.json.hookSpecificOutput.additionalContext, /Close it with marrow_commit: decision_id decision-review, gate_receipt_id gate-wait/);

    // The next attempt of the same action starts over with a new hold.
    h.setConfig({ runtime: hostRuntime('gate-next'), status: { 'gate-next': 'declined' } });
    h.run('claude-pre-action-hook', { ...payload, tool_use_id: 'toolu_retry_3' });
    assert.equal(runtimes(h).length, 2);
    h.run('claude-pre-action-hook', { ...payload, tool_use_id: 'toolu_retry_4' });
    const denial = commits(h).find((c) => c.body.gate_receipt_id === 'gate-next');
    assert.match(denial.body.outcome, /^Denied by Marrow pre-action gate: the account owner declined it \(gate receipt gate-next\); the action did not run\.$/);
    assert.equal(runtimes(h).length, 3, 'after a decline the normal flow asks for a fresh gate');
  } finally { h.cleanup(); }
});

test('a rate-limited or unavailable report is queued with backoff and never dropped', () => {
  const h = harness();
  try {
    h.setConfig({
      runtime: noProofRuntime(),
      hostApproval: [
        { status: 429, body: { error: 'Too many host approval reports.', details: { code: 'MARROW_HOST_APPROVAL_RATE_LIMITED', retryable: true } }, headers: { 'retry-after': '0' } },
        { status: 409, body: { error: 'unavailable', details: { code: 'MARROW_OWNER_APPROVAL_STATE_UNAVAILABLE', retryable: true } } },
        { status: 200 },
      ],
    });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    const post = h.run('claude-hook', fixture('claude-post-tool-use.json'));
    assert.match(post.json.hookSpecificOutput.additionalContext, /the report is queued and retried automatically/);
    assert.deepEqual(commits(h), [], 'nothing is committed before the approval is recorded');
    const queued = Object.values(h.state().holds)[0];
    assert.equal(queued.outbox.report.verdict, 'approved');
    assert.ok(queued.outbox.next_at > Date.now() - 1000, 'backoff is scheduled');

    // Later hooks resend the identical body once due.
    const hold = Object.values(h.state().holds)[0];
    const statePath = join(h.home, '.marrow', 'host-approvals', 'state.json');
    const raw = JSON.parse(readFileSync(statePath, 'utf8'));
    raw.holds[hold.id].outbox.next_at = 0;
    writeFileSync(statePath, JSON.stringify(raw), { mode: 0o600 });
    h.run('claude-context-hook', fixture('claude-user-prompt-submit.json'));
    raw.holds[hold.id] = JSON.parse(readFileSync(statePath, 'utf8')).holds[hold.id];
    if (raw.holds[hold.id] && raw.holds[hold.id].outbox) {
      raw.holds[hold.id].outbox.next_at = 0;
      writeFileSync(statePath, JSON.stringify(raw), { mode: 0o600 });
      h.run('claude-context-hook', fixture('claude-user-prompt-submit.json'));
    }
    const reports = hostReports(h);
    assert.equal(reports.length, 3);
    assert.deepEqual(reports[1].body, reports[0].body, 'the identical spooled body is resent');
    assert.deepEqual(reports[2].body, reports[0].body);
    assert.equal(commits(h).length, 1, 'the outcome is committed after the approval is recorded');
  } finally { h.cleanup(); }
});

test('a refused report after the run commits the real outcome (unverified); a scope mismatch is dropped', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: noProofRuntime(), hostApproval: [{ status: 409, body: { error: 'stands', details: { code: 'MARROW_OWNER_DECLINE_STANDS' } } }] });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    const post = h.run('claude-hook', fixture('claude-post-tool-use.json'));
    assert.match(post.json.hookSpecificOutput.additionalContext, /^Marrow could not record an approval for this held action \(MARROW_OWNER_DECLINE_STANDS\)/);
    assert.equal(commits(h).length, 1);
    assert.equal(commits(h)[0].body.success, true);
  } finally { h.cleanup(); }
  const e = harness();
  try {
    e.setConfig({ runtime: noProofRuntime(), hostApproval: [{ status: 409, body: { error: 'earlier decline', details: { code: 'MARROW_EARLIER_DECLINE_STANDS' } } }] });
    e.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    const post = e.run('claude-hook', fixture('claude-post-tool-use.json'));
    assert.match(post.json.hookSpecificOutput.additionalContext, /^Marrow could not record an approval for this held action \(MARROW_EARLIER_DECLINE_STANDS\)/);
    assert.equal(hostReports(e)[0].body.hook_event, 'PreToolUse', 'no dialog marker: an allow rule, which an earlier operator decline does not let through');
    assert.equal(commits(e).length, 1);
  } finally { e.cleanup(); }
  const g = harness();
  try {
    g.setConfig({ runtime: noProofRuntime(), hostApproval: [{ status: 403, body: { error: 'scope', details: { code: 'MARROW_HOST_APPROVAL_SCOPE_MISMATCH' } } }] });
    g.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    g.run('claude-hook', fixture('claude-post-tool-use.json'));
    g.run('claude-context-hook', fixture('claude-user-prompt-submit.json'));
    assert.equal(hostReports(g).length, 1, 'never retried');
    assert.deepEqual(commits(g), []);
  } finally { g.cleanup(); }
  const k = harness();
  try {
    k.setConfig({ runtime: noProofRuntime(), hostApproval: [{ status: 409, body: { error: 'decided', details: { code: 'MARROW_OWNER_APPROVAL_ALREADY_DECIDED', existing_verdict: 'approved' } } }] });
    k.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    k.run('claude-hook', fixture('claude-post-tool-use.json'));
    assert.equal(commits(k).length, 1, 'an earlier approval of the same receipt: just commit');
  } finally { k.cleanup(); }
});

test('the PermissionRequest marker matches only the same session, tool and input', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-permission-request-hook', { ...fixture('claude-permission-request.json'), session_id: 'another-session' });
    h.run('claude-permission-request-hook', { ...fixture('claude-permission-request.json'), tool_input: { command: 'wrangler deploy --env staging' } });
    assert.equal(Object.values(h.state().holds)[0].dialog_at, null);
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    assert.notEqual(Object.values(h.state().holds)[0].dialog_at, null);
  } finally { h.cleanup(); }
});

test('setup installs the pass-through PermissionRequest and PostToolBatch hooks idempotently and keeps the user\'s own hooks', () => {
  const dir = mkdtempSync(join(tmpdir(), 'marrow-permission-install-'));
  try {
    mkdirSync(join(dir, '.claude'));
    const settingsPath = join(dir, '.claude', 'settings.json');
    const own = { type: 'command', command: '/usr/local/bin/my-permission-hook' };
    writeFileSync(settingsPath, JSON.stringify({ hooks: { PermissionRequest: [{ matcher: 'Bash', hooks: [own] }] } }));
    assert.equal(installPermissionRequestHook(dir).installed, true);
    const first = readFileSync(settingsPath, 'utf8');
    assert.equal(installPermissionRequestHook(dir).installed, false);
    assert.equal(readFileSync(settingsPath, 'utf8'), first);
    const settings = JSON.parse(first);
    assert.deepEqual(settings.hooks.PermissionRequest[0], { matcher: 'Bash', hooks: [own] });
    assert.deepEqual(settings.hooks.PermissionRequest[1], { hooks: [{ async: true, type: 'command', command: PERMISSION_REQUEST_HOOK_COMMAND }], matcher: NATIVE_HOOK_MATCHER });
    assert.deepEqual(settings.hooks.PostToolBatch, [{ hooks: [{ async: true, type: 'command', command: ACTION_RESULT_HOOK_COMMAND }] }]);
    assert.match(PERMISSION_REQUEST_HOOK_COMMAND, /marrow-mcp claude-permission-request-hook$/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the local hold store is owner-only, holds no command text, and drops a record it cannot read', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    const statePath = join(h.home, '.marrow', 'host-approvals', 'state.json');
    const { statSync } = require('node:fs');
    assert.equal(statSync(statePath).mode & 0o777, 0o600);
    assert.equal(statSync(join(h.home, '.marrow', 'host-approvals')).mode & 0o777, 0o700);
    const raw = readFileSync(statePath, 'utf8');
    assert.doesNotMatch(raw, /wrangler deploy|Deploy the worker/, 'no command or tool input is stored');
    const state = JSON.parse(raw);
    state.holds.hold_000000000000000000000000 = { id: 'hold_000000000000000000000000', broken: true };
    writeFileSync(statePath, JSON.stringify(state), { mode: 0o600 });
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    const after = h.state();
    assert.equal(after.holds.hold_000000000000000000000000, undefined);
    assert.notEqual(Object.values(after.holds)[0].dialog_at, null, 'the valid hold still works');
  } finally { h.cleanup(); }
});

const linkRequests = (h) => h.requests().filter((r) => r.path.endsWith('/approval-link'));
const withLink = (receipt = 'gate-held', approval = {}) => hostRuntime(receipt, { approval_link_endpoint: `/v1/agent/gate-receipts/${receipt}/approval-link`, ...approval });

test('an owner-only hold sends the owner a one-tap link once, and says so; nobody is sent to a dashboard', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: withLink('gate-held', { host_approval_accepted: false, host_approval_refusal_reason: 'verified_approval_required', verified_approval_required: true, verified_approval_categories: ['production_deploy'], approval_authority: 'account_owner' }), status: { 'gate-held': 'pending' } });
    const first = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    const reason = first.json.hookSpecificOutput.permissionDecisionReason;
    assert.equal(first.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(reason, /The account owner approves production_deploy actions personally\. An approval link was sent to the account owner \(email\)\./);
    assert.doesNotMatch(first.stdout, /dashboard|o\*\*\*@/i, 'no dashboard step and no recipient details');
    assert.equal(linkRequests(h).length, 1);
    assert.deepEqual(linkRequests(h)[0].body, { decision_id: 'decision-review' });
    const again = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_retry' });
    assert.match(again.json.hookSpecificOutput.permissionDecisionReason, /An approval link was sent to the account owner\./);
    assert.equal(linkRequests(h).length, 1, 'one link per hold');
  } finally { h.cleanup(); }
});

test('a link Marrow could not send is never called sent: a retryable failure is tried again on the next attempt, a final one is not', () => {
  const h = harness();
  try {
    h.setConfig({
      runtime: withLink('gate-held', { host_approval_accepted: false, verified_approval_required: true, verified_approval_categories: ['production_deploy'], approval_authority: 'account_owner' }),
      status: { 'gate-held': 'pending' },
      approvalLink: [{ status: 409, body: { error: 'not delivered', details: { code: 'MARROW_APPROVAL_LINK_UNDELIVERED', retryable: true } } }, { status: 200 }],
    });
    const first = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    assert.match(first.json.hookSpecificOutput.permissionDecisionReason, /actions personally\. Marrow could not send the account owner an approval link yet; retrying this exact action tries again\./);
    assert.doesNotMatch(first.stdout, /link was sent|request goes to/);
    const again = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_retry' });
    assert.match(again.json.hookSpecificOutput.permissionDecisionReason, /An approval link was sent to the account owner \(email\)\./);
    assert.equal(linkRequests(h).length, 2);
  } finally { h.cleanup(); }
  const f = harness();
  try {
    f.setConfig({
      runtime: withLink('gate-held', { host_approval_accepted: false, verified_approval_required: true, verified_approval_categories: ['production_deploy'], approval_authority: 'account_owner' }),
      status: { 'gate-held': 'pending' },
      approvalLink: [{ status: 409, body: { error: 'no channel', details: { code: 'MARROW_APPROVAL_CHANNEL_UNAVAILABLE' } } }],
    });
    const first = f.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    assert.match(first.json.hookSpecificOutput.permissionDecisionReason, /Marrow could not send the account owner an approval link \(MARROW_APPROVAL_CHANNEL_UNAVAILABLE\); tell the operator this action is waiting for the account owner's approval\./);
    f.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_retry' });
    assert.equal(linkRequests(f).length, 1, 'a final refusal is not retried');
  } finally { f.cleanup(); }
});

test('a standing owner decline: no link until the operator asks by retrying; then one link, and later retries send none', () => {
  const h = harness();
  try {
    h.setConfig({
      runtime: withLink('gate-held', { host_approval_accepted: false, host_approval_refusal_reason: 'owner_decline_stands', owner_declined_at: '2026-10-05T11:00:00.000Z', approval_authority: 'account_owner', verified_approval_required: null }),
      status: { 'gate-held': 'pending' },
    });
    const first = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    const reason = first.json.hookSpecificOutput.permissionDecisionReason;
    assert.match(reason, /Only the account owner can reverse that\. To ask the account owner, retry this exact action; Marrow then sends the owner a one-tap approval link\. Retry it only if the operator asks you to; otherwise carry on with other work\./);
    assert.equal(linkRequests(h).length, 0, 'the owner is not asked again on their own decline');
    const asked = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_ask_owner' });
    assert.match(asked.json.hookSpecificOutput.permissionDecisionReason, /^Marrow is still holding this action for approval \(gate receipt gate-held\), so it did not run\. An approval link was sent to the account owner \(email\)\./);
    assert.equal(linkRequests(h).length, 1);
    assert.equal(runtimes(h).length, 1, 'the same gate receipt');
    h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_again' });
    assert.equal(linkRequests(h).length, 1, 'one link per hold');
  } finally { h.cleanup(); }
});

test('Claude Code without a dialog: switching to the default mode asks on the same receipt; retrying in the same mode stays held and sends nothing', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: withLink('gate-held'), status: { 'gate-held': 'pending' } });
    const bypass = { ...fixture('claude-pre-tool-use.json'), permission_mode: 'bypassPermissions' };
    const first = h.run('claude-pre-action-hook', bypass);
    assert.match(first.json.hookSpecificOutput.permissionDecisionReason, /they switch Claude Code to default mode \(Shift\+Tab\) and ask you to retry this exact action, and Claude Code then asks them\. Do not treat a chat reply as approval\. Until then carry on with other work\. Do not report or claim an approval yourself\.$/);
    assert.doesNotMatch(first.stdout, /account owner|link/);
    const again = h.run('claude-pre-action-hook', { ...bypass, tool_use_id: 'toolu_same_mode' });
    assert.equal(again.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.equal(linkRequests(h).length, 0, 'an ordinary hold never emails the owner');
    const asked = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_default_mode' });
    assert.equal(asked.json.hookSpecificOutput.permissionDecision, 'ask');
    assert.match(asked.json.hookSpecificOutput.permissionDecisionReason, /^Marrow holds this action for your approval\. Approve only if you authorize this exact action; Marrow records your answer\./);
    assert.doesNotMatch(asked.json.hookSpecificOutput.permissionDecisionReason, /gate receipt/, 'a person reads no receipt ids')
    assert.equal(runtimes(h).length, 1, 'the same gate receipt, no new hold');
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    h.run('claude-hook', { ...fixture('claude-post-tool-use.json'), tool_use_id: 'toolu_default_mode' });
    assert.equal(hostReports(h).length, 1);
    assert.equal(hostReports(h)[0].body.hook_event, 'PermissionRequest');
  } finally { h.cleanup(); }
});

test('unattended runs (codex exec) hold quietly and email nobody; with the owner\'s unattended pings on, the owner gets one link', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: withLink() });
    const codex = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec deploy' });
    assert.equal(codex.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(codex.json.hookSpecificOutput.permissionDecisionReason, /Nobody can approve it in this run, so it waits quietly; nothing was sent to anyone\. Carry on with other work/);
    assert.equal(linkRequests(h).length, 0);
  } finally { h.cleanup(); }
  const p = harness();
  try {
    p.setConfig({ runtime: withLink('gate-held', { approval_link_available: true, approval_link_reason: 'unattended_owner_ping', unattended_owner_ping: true }) });
    const codex = p.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec deploy' });
    assert.match(codex.json.hookSpecificOutput.permissionDecisionReason, /Nobody can approve it in this run\. An approval link was sent to the account owner \(email\)\./);
    assert.equal(linkRequests(p).length, 1);
    // The same pings setting in an attended session sends nothing: a person can be asked there.
    const attended = p.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), permission_mode: 'bypassPermissions' });
    assert.match(attended.json.hookSpecificOutput.permissionDecisionReason, /they switch Claude Code to default mode \(Shift\+Tab\)/);
    assert.equal(linkRequests(p).length, 1);
  } finally { p.cleanup(); }
  const q = harness();
  try {
    // The service sends nothing when pings are off (not_sent: owner_ping_off), and the text never claims a send.
    q.setConfig({ runtime: withLink('gate-held', { approval_link_available: true, approval_link_reason: 'unattended_owner_ping', unattended_owner_ping: true }), approvalLinkNotSent: true });
    const codex = q.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec deploy' });
    assert.match(codex.json.hookSpecificOutput.permissionDecisionReason, /Nothing was sent to anyone; it waits quietly until a person approves it\./);
  } finally { q.cleanup(); }
});

test('after an operator decline only a marked answer counts: Claude Code still asks (with the notice), Cursor shell does not', () => {
  const operatorOnly = { host_approval_operator_only: true, earlier_decline_at: '2026-10-05T11:30:00.000Z', operator_notice: 'This action was declined in a host prompt at 2026-10-05T11:30:00.000Z. Approve here only to change that answer; the owner will see it.' };
  const h = harness();
  try {
    h.setConfig({ runtime: withLink('gate-held', operatorOnly) });
    const out = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    assert.equal(out.json.hookSpecificOutput.permissionDecision, 'ask');
    assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /Note: This action was declined in a host prompt at 2026-10-05T11:30:00\.000Z\. Approve here only to change that answer; the owner will see it\./);
  } finally { h.cleanup(); }
  const c = harness();
  try {
    c.setConfig({ runtime: withLink('gate-held', operatorOnly) });
    c.run('cursor-session-hook', fixture('cursor-session-start.json'));
    const shell = c.run('cursor-pre-action-hook', fixture('cursor-before-shell.json'));
    assert.equal(shell.json.permission, 'deny', 'Cursor\'s dialog carries no marker, so it cannot change an earlier decline');
  } finally { c.cleanup(); }
});


// ---------------------------------------------------------------- Fix round 1 (audit of 0bfc055)

const verifiedRuntime = (receipt = 'gate-held') => withLink(receipt, { host_approval_accepted: false, verified_approval_required: true, verified_approval_categories: ['production_deploy'], approval_authority: 'account_owner' });

test('MEDIUM-1: one approval lets exactly one of two identical parallel calls run', async () => {
  for (let round = 0; round < 3; round += 1) {
    const h = harness();
    try {
      h.setConfig({ runtime: verifiedRuntime(), status: { 'gate-held': 'pending' } });
      assert.equal(h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json')).json.hookSpecificOutput.permissionDecision, 'deny');
      h.setConfig({ status: { 'gate-held': 'approved' } });
      const [one, two] = await Promise.all([
        h.runAsync('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_parallel_1' }),
        h.runAsync('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_parallel_2' }),
      ]);
      const decisions = [one, two].map((run) => run.json.hookSpecificOutput.permissionDecision ?? 'allow').sort();
      assert.deepEqual(decisions, ['allow', 'deny'], `round ${round}: exactly one call runs on one approval`);
      const denied = [one, two].find((run) => run.json.hookSpecificOutput.permissionDecision === 'deny');
      // The loser either lost the compare-and-set on the approved hold, or found it already taken and was held anew, or (on a
      // loaded host) could not take the loop-guard state lock in its ~200 ms wait (src/session-loop-guard.ts withStateLock, 40 x 5 ms)
      // because the winner held it while descheduled: a fail-closed denial too. The two decisions above already prove that exactly
      // one call ran; only the loser's reason may differ, and only to these three exact texts.
      assert.match(denied.json.hookSpecificOutput.permissionDecisionReason, /an identical call is already running on that approval, so this repeat did not run|^Marrow is holding this action for approval|^Marrow local loop guard state is unsafe\. Repair the private owner-only state before retrying\.$/);
    } finally { h.cleanup(); }
  }
});

test('MEDIUM-1: the compare-and-set itself: a hold already claimed is never claimed again', () => {
  const { claimHold, recordHold } = require('../dist/host-approval-state.js');
  const dir = mkdtempSync(join(tmpdir(), 'marrow-claim-'));
  const home = join(dir, 'home');
  mkdirSync(home, { mode: 0o700 });
  writeOfficialHostConfigs(home);
  try {
    const scope = { apiKey: 'dummy-claim-key', baseUrl: 'https://api.example.test', agentId: 'agent-one' };
    const hold = recordHold(scope, {
      host: 'claude-code', harness: 'claude-code', session_id: 'session-claim', host_session_id: 'session-claim', agent_id: 'agent-one',
      correlation: 'a'.repeat(32), tool_use_id: null, generation_id: null, tool_name: 'Bash', hook_event: 'PreToolUse', mode: 'wait',
      gate_receipt_id: 'gate-claim', decision_id: 'decision-claim', asked_at: new Date().toISOString(), pre_action_event_id: null,
      proof_required: false, proof_fields: [], expires_at: null, action: { action: 'a', target: 't', type: 'deploy', surfaces: [] }, withCode: false,
    }, home);
    const first = claimHold(scope, hold.id, (current) => ({ ...current, state: 'allowed' }), home);
    const second = claimHold(scope, hold.id, (current) => ({ ...current, state: 'allowed' }), home);
    assert.equal(first.state, 'allowed');
    assert.equal(second, null);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('MEDIUM-2: a waiting hold stays held when Marrow cannot be read, on Claude Code and Codex', () => {
  for (const [entrypoint, payload, env] of [
    ['claude-pre-action-hook', fixture('claude-pre-tool-use.json'), {}],
    ['codex-pre-action-hook', fixture('codex-pre-tool-use.json'), { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec deploy' }],
  ]) {
    const h = harness();
    try {
      h.setConfig({ runtime: verifiedRuntime(), status: { 'gate-held': 'pending' } });
      assert.equal(h.run(entrypoint, payload, env).json.hookSpecificOutput.permissionDecision, 'deny');
      h.setConfig({ statusUnreachable: true, runtimeUnreachable: true });
      const retried = h.run(entrypoint, { ...payload, tool_use_id: 'retry_unreachable' }, env);
      assert.equal(retried.json.hookSpecificOutput.permissionDecision, 'deny', entrypoint);
      assert.equal(retried.json.hookSpecificOutput.permissionDecisionReason, "Marrow could not confirm the owner's approval; this action stays held. Retry when Marrow is reachable.");
      assert.doesNotMatch(retried.stdout, /Marrow is unavailable \(|This action runs/i);
      assert.equal(runtimes(h).length, 1, 'no new hold while it waits');
    } finally { h.cleanup(); }
  }
});

test('MEDIUM-2: an owner-protected category stays held during an outage on every host; other actions keep the outage policy', () => {
  const learn = (h) => {
    h.setConfig({ runtime: verifiedRuntime('gate-learn'), status: { 'gate-learn': 'pending' } });
    h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), session_id: 'learning-session' });
    h.setConfig({ runtimeUnreachable: true, statusUnreachable: true });
  };
  const hosts = [
    ['claude-pre-action-hook', fixture('claude-pre-tool-use.json'), (out) => out.json.hookSpecificOutput.permissionDecision === 'deny' && /could not confirm the owner's approval/.test(out.json.hookSpecificOutput.permissionDecisionReason)],
    ['codex-pre-action-hook', fixture('codex-pre-tool-use.json'), (out) => out.json.hookSpecificOutput.permissionDecision === 'deny'],
    ['cursor-pre-action-hook', fixture('cursor-before-shell.json'), (out) => out.json.permission === 'deny' && /could not confirm the owner's approval/.test(out.json.agent_message)],
    ['gemini-pre-action-hook', fixture('gemini-before-tool.json'), (out) => out.json.decision === 'deny'],
    ['grok-pre-action-hook', fixture('grok-pre-tool-use.json'), (out) => out.json.decision === 'deny'],
    ['cline-pre-action-hook', { hookName: 'PreToolUse', taskId: 'task-outage', preToolUse: { toolName: 'execute_command', parameters: { command: 'wrangler deploy --env production' } } }, (out) => out.json.cancel === true && /could not confirm the owner's approval/.test(out.json.errorMessage)],
    ['windsurf-pre-action-hook', { agent_action_name: 'pre_run_command', trajectory_id: 'traj-outage', execution_id: 'exec-outage', tool_info: { command_line: 'wrangler deploy --env production', cwd: '/home/operator/project' } }, (out) => out.status === 2 && /could not confirm the owner's approval/.test(out.stderr)],
  ];
  for (const [entrypoint, payload, denied] of hosts) {
    const h = harness();
    try {
      learn(h);
      const out = h.run(entrypoint, payload);
      assert.ok(denied(out), `${entrypoint}: ${out.stdout || out.stderr}`);
    } finally { h.cleanup(); }
  }
  // Not protected (the owner removed it): a high-risk action still fails closed in an outage (F2,
  // failure_mode fail_closed_for_high_risk); a routine action keeps the outage policy.
  const u = harness();
  try {
    u.setConfig({ runtime: verifiedRuntime('gate-learn'), status: { 'gate-learn': 'pending' } });
    u.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), session_id: 'learning-session' });
    u.setConfig({ runtime: hostRuntime('gate-later'), status: { 'gate-later': 'pending' } });
    u.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), session_id: 'later-session' });
    u.setConfig({ runtimeUnreachable: true, statusUnreachable: true });
    const out = u.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), session_id: 'outage-session' });
    assert.equal(out.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /Marrow is unavailable \(no connection or a server error\), so this high-risk action is held/);
    assert.doesNotMatch(out.json.hookSpecificOutput.permissionDecisionReason, /could not confirm the owner's approval/);
    const routine = u.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), session_id: 'outage-session', tool_use_id: 'routine-outage', tool_input: { command: 'touch notes.txt' } });
    assert.equal(routine.json.hookSpecificOutput.permissionDecision, undefined);
    assert.match(routine.json.hookSpecificOutput.additionalContext, /unavailable/i);
  } finally { u.cleanup(); }
});

function legacyRuntime(receipt) {
  const legacy = hostRuntime(receipt);
  const approval = legacy.completion_contract.owner_approval;
  for (const field of ['host_approval_endpoint', 'host_approval_accepted', 'host_approval_trust', 'approval_categories', 'verified_approval_required', 'verified_approval_categories']) delete approval[field];
  approval.approval_authority = 'authenticated_dashboard_owner';
  return legacy;
}

test('L-N3: on an older service Claude Code behaves exactly as released 3.9.98: it asks in its dialog, and the close stays unverified', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: legacyRuntime('gate-legacy'), status: { 'gate-legacy': 'pending' } });
    const first = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    assert.equal(first.json.hookSpecificOutput.permissionDecision, 'ask');
    assert.equal(first.json.hookSpecificOutput.permissionDecisionReason, 'Marrow requires owner review before this action. Approve only if you authorize this exact action. Reason: Production deploys need approval.');
    assert.equal(Object.keys(h.state()?.holds || {}).length, 0, 'no waiting hold: nothing waits for a dashboard approval');
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    h.run('claude-hook', fixture('claude-post-tool-use.json'));
    assert.deepEqual(hostReports(h), [], 'nothing is reported to a service without host approvals');
    // A mode with no dialog denies as 3.9.98 did (and closes the decision as a denial).
    const denied = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), session_id: 'legacy-bypass', permission_mode: 'bypassPermissions' });
    assert.equal(denied.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.doesNotMatch(denied.stdout, /dashboard|log ?in/i);
  } finally { h.cleanup(); }
});

test('MEDIUM-3: an older service keeps one waiting hold for hosts without a dialog (Codex), says so plainly, and lets an owner approval through', () => {
  const h = harness();
  const codex = { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec deploy' };
  try {
    h.setConfig({ runtime: legacyRuntime('gate-legacy'), status: { 'gate-legacy': 'pending' } });
    const first = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codex);
    assert.equal(first.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(first.json.hookSpecificOutput.permissionDecisionReason, /This Marrow service does not support chat or terminal approvals yet, so only the account owner can approve it\. Retry this exact action after the owner approves it/);
    assert.doesNotMatch(first.stdout, /dashboard|log ?in|could not read/i);
    for (const id of ['call_legacy_1', 'call_legacy_2', 'call_legacy_3']) {
      const retry = h.run('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_use_id: id }, codex);
      assert.match(retry.json.hookSpecificOutput.permissionDecisionReason, /^Marrow is still holding this action for approval \(gate receipt gate-legacy\).*does not support chat or terminal approvals yet/);
    }
    assert.equal(runtimes(h).length, 1, 'never a new pending receipt on each retry');
    h.setConfig({ status: { 'gate-legacy': 'approved' } });
    const allowed = h.run('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_use_id: 'call_legacy_4' }, codex);
    assert.equal(allowed.json.hookSpecificOutput.permissionDecision, undefined);
    assert.match(allowed.json.hookSpecificOutput.additionalContext, /^Marrow: The account owner approved this held action \(gate receipt gate-legacy\)/);
  } finally { h.cleanup(); }
});

test('lifecycle records are per attempt: a retried action never reuses an event id, and the report names the attempt that held it', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime('gate-a') });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-hook', { ...fixture('claude-post-tool-batch-rejected.json'), transcript_path: null });
    h.setConfig({ runtime: hostRuntime('gate-b') });
    h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_second_attempt' });
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    h.run('claude-hook', { ...fixture('claude-post-tool-use.json'), tool_use_id: 'toolu_second_attempt' });
    const pre = h.requests().filter((r) => r.path === '/v1/agent/integrations/events' && /^pretool-/.test(r.body?.event_id || ''));
    assert.equal(pre.length, 2);
    assert.notEqual(pre[0].body.event_id, pre[1].body.event_id);
    const approvedReport = hostReports(h).find((r) => r.body.verdict === 'approved');
    assert.equal(approvedReport.body.pre_action_event_id, pre[1].body.event_id);
    const post = h.requests().filter((r) => r.path === '/v1/agent/integrations/events' && /^posttool-/.test(r.body?.event_id || ''));
    assert.equal(new Set(post.map((r) => r.body.event_id)).size, post.length);
  } finally { h.cleanup(); }
});

test('L-1: Codex answers inside its hook budget when Marrow is slow (an owner-protected action stays held, others keep the outage policy)', async () => {
  const codex = { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec deploy' };
  const h = harness({ realClock: true });
  try {
    h.setConfig({ runtime: verifiedRuntime(), status: { 'gate-held': 'pending' } });
    h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codex);
    // Marrow now answers too slowly: the hook stops at its own budget, not at Codex's 5-second kill (which lets the call run).
    h.setConfig({ runtimeDelayMs: 8_000, statusDelayMs: 8_000, linkDelayMs: 8_000 });
    const held = await h.runAsync('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), session_id: 'codex-slow', tool_use_id: 'call_slow' }, codex);
    assert.ok(held.ms < 4_200, `the Codex hook took ${held.ms} ms`);
    assert.equal(held.json.hookSpecificOutput.permissionDecision, 'deny');
    const waiting = await h.runAsync('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_use_id: 'call_wait' }, codex);
    assert.ok(waiting.ms < 4_200, `the waiting Codex hook took ${waiting.ms} ms`);
    assert.equal(waiting.json.hookSpecificOutput.permissionDecisionReason, "Marrow could not confirm the owner's approval; this action stays held. Retry when Marrow is reachable.");
  } finally { h.cleanup(); }
});

test('L-1: a link step that does not fit before the answer is deferred, and its text never claims a send', async () => {
  const { requestOwnerLink, finalizeOwnerRequest, OWNER_APPROVAL_REQUEST_TEXT } = require('../dist/host-approval.js');
  const original = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => { calls += 1; throw new Error('not expected'); };
  try {
    const hold = { id: 'hold_' + 'a'.repeat(24), owner_link: 'unsent', link_attempts: 0, gate_receipt_id: 'gate-x', decision_id: null, session_id: 's', agent_id: null };
    const outcome = await requestOwnerLink({ apiKey: 'dummy', baseUrl: 'https://api.example.test', sessionId: 's', harness: 'codex', host: 'codex', hostSessionId: 's', deadlineAt: Date.now() + 500 }, hold);
    assert.deepEqual(outcome, { kind: 'deferred' });
    assert.equal(calls, 0, 'no request is started without time to finish it');
    const plan = finalizeOwnerRequest({ kind: 'deny', agentText: `Held. ${OWNER_APPROVAL_REQUEST_TEXT}`, userText: `Held. ${OWNER_APPROVAL_REQUEST_TEXT}`, code: false }, outcome);
    assert.equal(plan.agentText, 'Held. Marrow could not send the account owner an approval link yet; retrying this exact action tries again.');
  } finally { globalThis.fetch = original; }
});

test('L-2: a dialog marker that lands just after a fast click still counts as the operator\'s answer', async () => {
  const h = harness();
  try {
    // The marker hook is configured (as marrow-mcp setup writes it), so a late marker is worth waiting for.
    mkdirSync(join(h.home, '.claude'), { recursive: true });
    writeFileSync(join(h.home, '.claude', 'settings.json'), JSON.stringify({ hooks: { PermissionRequest: [{ matcher: '*', hooks: [{ type: 'command', command: PERMISSION_REQUEST_HOOK_COMMAND, async: true }] }] } }));
    h.setConfig({ runtime: hostRuntime() });
    assert.equal(h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json')).json.hookSpecificOutput.permissionDecision, 'ask');
    const post = h.runAsync('claude-hook', fixture('claude-post-tool-use.json'));
    await new Promise((resolve) => setTimeout(resolve, 600));
    const markerAt = Date.now();
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    await post;
    const report = hostReports(h)[0].body;
    assert.equal(report.hook_event, 'PermissionRequest');
    // The late marker's write time is after the click; the honest bound is the time the hook asked.
    assert.ok(Date.parse(report.asked_at) < markerAt, 'asked_at is the time the hook asked, not the late marker');
  } finally { h.cleanup(); }
});

test('L-3 and L-N1: headless Claude Code (sdk-*, its GitHub Action) holds quietly; the owner gets a link only with unattended pings on', () => {
  for (const entrypoint of ['sdk-cli', 'sdk-ts', 'sdk-py', 'claude-code-github-action']) {
    const h = harness();
    try {
      h.setConfig({ runtime: withLink(), status: { 'gate-held': 'pending' } });
      const out = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'), { CLAUDE_CODE_ENTRYPOINT: entrypoint });
      assert.equal(out.json.hookSpecificOutput.permissionDecision, 'deny', entrypoint);
      assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /Nobody can approve it in this run, so it waits quietly; nothing was sent to anyone\. Carry on with other work/, entrypoint);
      assert.equal(linkRequests(h).length, 0, entrypoint);
    } finally { h.cleanup(); }
  }
  const p = harness();
  try {
    p.setConfig({ runtime: withLink('gate-held', { approval_link_available: true, approval_link_reason: 'unattended_owner_ping', unattended_owner_ping: true }), status: { 'gate-held': 'pending' } });
    const out = p.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'), { CLAUDE_CODE_ENTRYPOINT: 'sdk-cli' });
    assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /An approval link was sent to the account owner \(email\)\./);
    assert.equal(linkRequests(p).length, 1);
    const interactive = p.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), session_id: 'interactive-session' }, { CLAUDE_CODE_ENTRYPOINT: 'cli' });
    assert.equal(interactive.json.hookSpecificOutput.permissionDecision, 'ask');
    assert.equal(linkRequests(p).length, 1, 'an attended session asks; no ping');
  } finally { p.cleanup(); }
});

test('L-N2: without the PermissionRequest marker hook, PostToolUse does not wait for a marker', async () => {
  // The claim is that PostToolUse never enters the marker wait (LATE_MARKER_WAIT_MS, 1.5 s in src/host-approval.ts). The probe
  // counts that wait's 100 ms ticks, which CPU load cannot change. The wall-clock bound stays below the wait, so it takes the
  // best of up to three fresh runs: a wait costs every run 1.5 s, one starved run does not.
  const probeEnv = { NODE_OPTIONS: `--require=${MOCK} --require=${POST_HOOK_PROBE}` };
  const ticks = (h) => JSON.parse(readFileSync(join(h.dir, 'mock', 'post-hook-probe.json'), 'utf8')).marker_wait_ticks;
  let best = Infinity;
  for (let attempt = 0; attempt < 3 && best >= 1_400; attempt += 1) {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime() });
      assert.equal(h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json')).json.hookSpecificOutput.permissionDecision, 'ask');
      const post = await h.runAsync('claude-hook', fixture('claude-post-tool-use.json'), probeEnv);
      assert.equal(ticks(h), 0, 'PostToolUse never entered the marker wait');
      assert.equal(hostReports(h)[0].body.hook_event, 'PreToolUse', 'labelled an allow rule: no marker hook ran');
      best = Math.min(best, post.ms);
    } finally { h.cleanup(); }
  }
  assert.ok(best < 1_400, `PostToolUse took ${best} ms at best of 3`);
  // Positive control: with the marker hook configured and no marker landing, the same probe sees the wait.
  const c = harness();
  try {
    mkdirSync(join(c.home, '.claude'), { recursive: true });
    writeFileSync(join(c.home, '.claude', 'settings.json'), JSON.stringify({ hooks: { PermissionRequest: [{ matcher: '*', hooks: [{ type: 'command', command: PERMISSION_REQUEST_HOOK_COMMAND, async: true }] }] } }));
    c.setConfig({ runtime: hostRuntime() });
    assert.equal(c.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json')).json.hookSpecificOutput.permissionDecision, 'ask');
    await c.runAsync('claude-hook', fixture('claude-post-tool-use.json'), probeEnv);
    assert.ok(ticks(c) >= 1, 'the probe sees the marker wait when the marker hook is configured');
  } finally { c.cleanup(); }
});

test('L-4: after a mode switch the dialog still shows the server notice and the reason', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: withLink('gate-held', { operator_notice: 'The account owner declined a similar action at 2026-10-05T10:00:00.000Z.' }), status: { 'gate-held': 'pending' } });
    h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), permission_mode: 'bypassPermissions' });
    const asked = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_switched' });
    assert.equal(asked.json.hookSpecificOutput.permissionDecision, 'ask');
    assert.match(asked.json.hookSpecificOutput.permissionDecisionReason, /Note: The account owner declined a similar action at 2026-10-05T10:00:00\.000Z\. Reason: Production deploys need approval\./);
  } finally { h.cleanup(); }
});

test('L-8: Cursor\'s after-execution events carry no result, so the outcome is unknown and never committed as completed', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: noProofRuntime() });
    h.run('cursor-session-hook', fixture('cursor-session-start.json'));
    assert.equal(h.run('cursor-pre-action-hook', fixture('cursor-before-shell.json')).json.permission, 'ask');
    h.run('cursor-hook', fixture('cursor-after-shell.json'));
    assert.equal(hostReports(h).length, 1, 'the allow is still reported');
    assert.deepEqual(commits(h), [], 'no outcome is invented');
    const post = h.requests().find((r) => r.path === '/v1/agent/integrations/events' && /^posttool-/.test(r.body?.event_id || ''));
    assert.equal(post.body.outcome_state, 'unknown');
    assert.equal('success' in post.body, false);
  } finally { h.cleanup(); }
});

test('arbitration review: the hook sends the owner a one-tap link, waits on the same receipt, and hands over the owner receipt when approved', () => {
  const runtime = hostRuntime('gate-arb');
  runtime.arbitration = { receipt_id: 'arb-receipt-1', decision_id: 'decision-review', resolution: 'review_required', owner_approval_required: true };
  runtime.completion_contract.arbitration_receipt_required = true;
  runtime.completion_contract.owner_approval = {
    mode: 'arbitration_review_required', proof_path: null, proof_shape: null, dashboard_receipt_required: true,
    receipt_field: 'owner_approval_receipt_id',
    approval_link_endpoint: '/v1/agent/gate-receipts/gate-arb/approval-link',
    approval_status_endpoint: '/v1/agent/gate-receipts/gate-arb/owner-approval',
  };
  const h = harness();
  try {
    h.setConfig({ runtime, status: { 'gate-arb': 'arbitration_review' }, approvalLinkPersonRule: true });
    const first = h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    assert.equal(first.json.hookSpecificOutput.permissionDecision, 'deny');
    // Round 6: a person is here, so the owner is asked only when they ask for it (by retrying).
    assert.match(first.json.hookSpecificOutput.permissionDecisionReason, /^Marrow is holding this action for arbitration review \(gate receipt gate-arb\), so it did not run\. The account owner picks and approves one proposal\. Nothing was sent to the owner yet\. If the operator wants the owner asked now, retry this exact action once/);
    assert.equal(linkRequests(h).length, 0, 'nothing is sent until the operator asks');
    assert.doesNotMatch(first.stdout, /dashboard|log ?in/i);
    assert.deepEqual(commits(h), [], 'the receipt the owner is about to answer is never spent by the hook');
    const waiting = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_arb_2' });
    assert.match(waiting.json.hookSpecificOutput.permissionDecisionReason, /^Marrow is still holding this action for arbitration review \(gate receipt gate-arb\), so it did not run\. An approval link was sent to the account owner \(email\)\./);
    assert.equal(linkRequests(h).length, 1);
    assert.equal(linkRequests(h)[0].body.person_present, true, 'the operator asked at this session (client-attested)');
    assert.equal(runtimes(h).length, 1);
    h.setConfig({ status: { 'gate-arb': 'approved' } });
    const allowed = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_arb_3' });
    assert.equal(allowed.json.hookSpecificOutput.permissionDecision, undefined);
    assert.match(allowed.json.hookSpecificOutput.additionalContext, /arbitration_receipt_id arb-receipt-1, owner_approval_receipt_id oar-fixture/);
    assert.equal(linkRequests(h).length, 1);
  } finally { h.cleanup(); }
});


// ---------------------------------------------------------------- Fix round 2 (audit of ef10e05; owner decisions)

const codexExec = { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec deploy' };
const codexTui = { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex --model gpt-5-codex' };

test('HIGH-N1: when Marrow is slow, a held action on Codex, Cursor, Grok and Gemini is denied and stays held, never allowed', async () => {
  for (const delay of [2_500, 3_500, 8_000]) {
    for (const [label, entrypoint, payload, env, session] of [
      ['codex', 'codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexExec, null],
      ['cursor', 'cursor-pre-action-hook', fixture('cursor-before-shell.json'), {}, 'cursor-session-start.json'],
      ['grok', 'grok-pre-action-hook', fixture('grok-pre-tool-use.json'), {}, null],
      ['gemini', 'gemini-pre-action-hook', fixture('gemini-before-tool.json'), {}, null],
    ]) {
      const h = harness({ realClock: true });
      try {
        h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
        if (session) h.run('cursor-session-hook', fixture(session));
        h.setConfig({ runtimeDelayMs: delay, statusDelayMs: delay, linkDelayMs: delay });
        const out = await h.runAsync(entrypoint, payload, env);
        const decision = out.json?.hookSpecificOutput?.permissionDecision ?? out.json?.permission ?? out.json?.decision ?? 'allow';
        // Never an outage allow. An allow is only the owner's pass-through: Marrow answered,
        // and the host's own approval step decides (recorded as not observed).
        const passedToHost = decision === 'allow' && Object.values(h.state()?.holds || {}).some((hold) => hold.not_observed === true);
        assert.ok(['deny', 'ask'].includes(decision) || passedToHost, `${label} at ${delay} ms: ${decision} ${out.stdout}`);
        // Cursor's hook budget is 9 s (the others 4 s or less); a slow answer is still cut and held well inside it.
        assert.ok(out.ms < (label === 'cursor' ? 9_000 : 4_600), `${label} at ${delay} ms took ${out.ms} ms`);
        assert.doesNotMatch(out.stdout, /Marrow is unavailable \(|This action runs/i, `${label} at ${delay} ms`);
      } finally { h.cleanup(); }
    }
  }
});

test('HIGH-N1: a timeout is never an outage; a routine action keeps flowing, and a real network failure keeps the outage policy', async () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime(), runtimeDelayMs: 8_000 });
    const slowDeploy = await h.runAsync('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexExec);
    assert.equal(slowDeploy.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.equal(slowDeploy.json.hookSpecificOutput.permissionDecisionReason, 'Marrow did not answer within this hook\'s time limit, so this action is held: it needs Marrow\'s answer before it runs. Retry it in a moment.');
    const routine = await h.runAsync('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_use_id: 'call_touch', tool_input: { command: 'touch notes.txt' } }, codexExec);
    assert.equal(routine.json?.hookSpecificOutput?.permissionDecision, undefined, 'a routine action keeps flowing');
    h.setConfig({ runtimeDelayMs: 0, runtimeUnreachable: true });
    const down = await h.runAsync('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_use_id: 'call_down' }, codexExec);
    assert.equal(down.json.hookSpecificOutput.permissionDecision, 'deny', 'a real outage holds a high-risk action (F2)');
    const routineDown = await h.runAsync('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_use_id: 'call_touch_down', tool_input: { command: 'touch notes.txt' } }, codexExec);
    assert.equal(routineDown.json.hookSpecificOutput.permissionDecision, undefined, 'a real outage keeps the existing outage policy for routine actions');
    assert.match(routineDown.json.hookSpecificOutput.additionalContext, /unavailable/i);
  } finally { h.cleanup(); }
});

test('MEDIUM-N1: an ordinary hold never emails the owner on attended hosts without a dialog; an owner-locked category does', () => {
  const cases = [
    ['cline', 'cline-pre-action-hook', { hookName: 'PreToolUse', taskId: 'task-l', preToolUse: { toolName: 'execute_command', parameters: { command: 'wrangler deploy --env production' } } }, {}],
    ['windsurf', 'windsurf-pre-action-hook', { agent_action_name: 'pre_run_command', trajectory_id: 'traj-l', execution_id: 'exec-l', tool_info: { command_line: 'wrangler deploy --env production', cwd: '/home/operator/project' } }, {}],
    ['grok', 'grok-pre-action-hook', fixture('grok-pre-tool-use.json'), {}],
    ['gemini without BeforeAgent', 'gemini-pre-action-hook', fixture('gemini-before-tool.json'), {}],
    ['codex interactive before any prompt', 'codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexTui],
    ['claude bypassPermissions', 'claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), permission_mode: 'bypassPermissions' }, {}],
  ];
  for (const [label, entrypoint, payload, env] of cases) {
    const h = harness();
    try {
      h.setConfig({ runtime: withLink(), status: { 'gate-held': 'pending' } });
      const out = h.run(entrypoint, payload, env);
      assert.equal(linkRequests(h).length, 0, `${label}: no email for an ordinary hold`);
      assert.doesNotMatch(`${out.stdout}${out.stderr}`, /link was sent|request goes to|dashboard/i, label);
    } finally { h.cleanup(); }
  }
  const locked = harness();
  try {
    locked.setConfig({ runtime: verifiedRuntime(), status: { 'gate-held': 'pending' } });
    locked.run('cline-pre-action-hook', cases[0][2]);
    assert.equal(linkRequests(locked).length, 1, 'an owner-locked category gets the owner\'s link');
  } finally { locked.cleanup(); }
});

test('Cursor MCP calls at preToolUse: a local session defers to beforeMCPExecution; a cloud agent holds quietly; Marrow\'s own tools pass', () => {
  const mcpPre = { ...fixture('cursor-pre-tool-use.json'), tool_name: 'MCP:github:merge_pull_request', tool_input: { repo: 'getmarrow/demo', number: 7 } };
  const local = harness();
  try {
    local.setConfig({ runtime: hostRuntime() });
    local.run('cursor-session-hook', fixture('cursor-session-start.json'));
    const out = local.run('cursor-pre-action-hook', mcpPre);
    assert.deepEqual(out.json, { permission: 'allow' });
    assert.equal(runtimes(local).length, 0, 'beforeMCPExecution gates it next (and asks)');
  } finally { local.cleanup(); }
  const cloud = harness();
  try {
    cloud.setConfig({ runtime: withLink(), status: { 'gate-held': 'pending' } });
    const out = cloud.run('cursor-pre-action-hook', mcpPre);
    assert.equal(out.json.permission, 'deny');
    assert.match(out.json.agent_message, /Nobody can approve it in this run, so it waits quietly/);
    assert.equal(linkRequests(cloud).length, 0);
  } finally { cloud.cleanup(); }
  const lockedCloud = harness();
  try {
    lockedCloud.setConfig({ runtime: verifiedRuntime(), status: { 'gate-held': 'pending' } });
    const out = lockedCloud.run('cursor-pre-action-hook', mcpPre);
    assert.equal(out.json.permission, 'deny', 'an owner-locked category stays held');
  } finally { lockedCloud.cleanup(); }
  const own = harness();
  try {
    own.setConfig({ runtime: hostRuntime() });
    // 3.9.103: Cursor's own form is `MCP:<tool>`, own when the official `marrow` server is the only one configured
    // (writeOfficialHostConfigs); the look-alike `MCP:marrow:<tool>` is a tool named `marrow:<tool>` and is checked.
    const out = own.run('cursor-pre-action-hook', { ...mcpPre, tool_name: 'MCP:marrow_commit' });
    assert.deepEqual(out.json, { permission: 'allow' });
    assert.equal(runtimes(own).length, 0);
    assert.notDeepEqual(own.run('cursor-pre-action-hook', { ...mcpPre, tool_name: 'MCP:marrow:marrow_commit' }).json, { permission: 'allow' });
  } finally { own.cleanup(); }
});

test('Session start: an interactive session shows "N held actions are waiting for you" once, with the action type and agent only', () => {
  const h = harness();
  try {
    h.setConfig({ heldActions: [
      { gate_receipt_id: 'gate-w1', agent_id: 'ops-bot', decision_type: 'deploy', approval_categories: ['production_deploy'], age_seconds: 60, expired: false },
      { gate_receipt_id: 'gate-w2', agent_id: 'ops-bot', decision_type: 'deploy', approval_categories: ['production_deploy'], age_seconds: 90, expired: false },
      { gate_receipt_id: 'gate-w3', agent_id: 'db-agent', decision_type: 'migration', approval_categories: ['data_migration'], age_seconds: 30, expired: true },
    ] });
    const first = h.run('claude-context-hook', fixture('claude-user-prompt-submit.json'));
    assert.equal(first.json.systemMessage, 'Marrow: 3 held actions are waiting for you: deploy by agent ops-bot (2); migration by agent db-agent. Nothing ran. To approve one, retry it here and answer Marrow\'s prompt.');
    assert.doesNotMatch(JSON.stringify(first.json.hookSpecificOutput || {}), /held actions are waiting/, 'shown to the person, not the agent');
    const second = h.run('claude-context-hook', fixture('claude-user-prompt-submit.json'));
    assert.equal(second.json?.systemMessage, undefined, 'once per session');
    const headless = h.run('claude-context-hook', { ...fixture('claude-user-prompt-submit.json'), session_id: 'headless-session' }, { CLAUDE_CODE_ENTRYPOINT: 'sdk-cli' });
    assert.equal(headless.json?.systemMessage, undefined, 'never in an unattended run');
  } finally { h.cleanup(); }
  const local = harness();
  try {
    // A service without the read: this machine's own waiting holds.
    local.setConfig({ runtime: withLink(), status: { 'gate-held': 'pending' } });
    local.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexExec);
    const prompt = local.run('claude-context-hook', { ...fixture('claude-user-prompt-submit.json'), session_id: 'next-session' });
    assert.match(prompt.json.systemMessage, /^Marrow: 1 held action is waiting for you: deploy by agent agent-one\. Nothing ran\./);
  } finally { local.cleanup(); }
});

test('Session start caches the owner-locked categories, so a fresh machine keeps them held when Marrow is unreachable', () => {
  const h = harness();
  try {
    h.setConfig({ approvalSettings: { verified_approval_categories: ['production_deploy'], unattended_owner_ping: false }, heldActions: [] });
    h.run('claude-context-hook', fixture('claude-user-prompt-submit.json'));
    h.setConfig({ runtimeUnreachable: true, statusUnreachable: true });
    const out = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), session_id: 'fresh-machine-session' });
    assert.equal(out.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.equal(out.json.hookSpecificOutput.permissionDecisionReason, "Marrow could not confirm the owner's approval; this action stays held. Retry when Marrow is reachable.");
  } finally { h.cleanup(); }
});

test('normalized_action: sent on the runtime call and the report; a service that refuses the field gets the report without it, once', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime(), hostRouteStrict: true });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    const runtimeBody = runtimes(h)[0].body;
    assert.deepEqual(runtimeBody.normalized_action, DEPLOY_RUNTIME);
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    h.run('claude-hook', fixture('claude-post-tool-use.json'));
    const reports = hostReports(h);
    assert.equal(reports.length, 2);
    assert.ok(reports[0].body.normalized_action);
    assert.equal(reports[1].body.normalized_action, undefined, 'resent without the refused field');
    h.setConfig({ runtime: hostRuntime('gate-two') });
    h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_two' });
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    h.run('claude-hook', { ...fixture('claude-post-tool-use.json'), tool_use_id: 'toolu_two' });
    const later = hostReports(h).slice(2);
    assert.equal(later.length, 1, 'remembered: no second refusal');
    assert.equal(later[0].body.normalized_action, undefined);
  } finally { h.cleanup(); }
});

test('MCP elicitation: a client that can ask its user approves a held marrow_auto action in its own dialog, once, reported as mcp_elicitation', async () => {
  const run = async ({ capability, answer }) => {
    const h = harness();
    try {
      // The runtime answer marrow_auto validates (its own action, agent and session).
      const runtime = withLink('gate-held');
      Object.assign(runtime, { action: 'Deploy the worker to production', agent_id: 'agent-one', session_id: 'mcp-session-1', fresh_runtime_response: true });
      Object.assign(runtime.risk_gate, { gate_receipt_id: 'gate-held', gate_required: true });
      Object.assign(runtime.completion_contract, { must_commit_outcome: true, commit_endpoint: '/v1/agent/commit', gate_receipt_id: 'gate-held' });
      h.setConfig({ runtime, status: { 'gate-held': 'pending' }, statusFollowsHostReport: true });
      const { spawn } = require('node:child_process');
      const child = spawn(process.execPath, [CLI], {
        env: { PATH: process.env.PATH, HOME: h.home, MARROW_API_KEY: `mrw_test_${randomBytes(16).toString('hex')}`, MARROW_BASE_URL: 'https://api.example.test',
          MARROW_AGENT_ID: 'agent-one', MARROW_TOOL_PROFILE: 'core', MARROW_SESSION_ID: 'mcp-session-1', MARROW_HOOK_BACKGROUND_NUDGE: 'false',
          MARROW_PASSIVE_TOKEN_USAGE: 'false', MARROW_AUTO_ENROLL: 'false', MARROW_TEST_MOCK_DIR: join(h.dir, 'mock'), NODE_OPTIONS: `--require=${MOCK}` },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      const elicitations = [];
      const waiting = new Map();
      let buffer = '';
      child.stdout.on('data', (chunk) => {
        buffer += chunk;
        let index;
        while ((index = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, index).trim();
          buffer = buffer.slice(index + 1);
          if (!line) continue;
          const message = JSON.parse(line);
          if (message.method === 'elicitation/create') {
            elicitations.push(message);
            child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: message.id, result: answer })}\n`);
          } else if (message.id !== undefined && waiting.has(message.id)) {
            waiting.get(message.id)(message);
          }
        }
      });
      let seq = 0;
      const call = (method, params) => new Promise((resolve) => { seq += 1; waiting.set(seq, resolve); child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: seq, method, params })}\n`); });
      const init = await call('initialize', { protocolVersion: capability ? '2025-06-18' : '2024-11-05', capabilities: capability ? { elicitation: {} } : {}, clientInfo: { name: 'claude-code', version: '2.1.289' } });
      const auto = await call('tools/call', { name: 'marrow_auto', arguments: { action: 'Deploy the worker to production', type: 'deploy', operation_id: 'elicit_op_0001' } });
      child.stdin.end();
      await new Promise((resolve) => child.on('close', resolve));
      return { init, result: JSON.parse(auto.result.content[0].text), elicitations, reports: hostReports(h), links: linkRequests(h).length };
    } finally { h.cleanup(); }
  };
  const approved = await run({ capability: true, answer: { action: 'accept', content: { decision: 'approve' } } });
  assert.equal(approved.init.result.protocolVersion, '2025-06-18');
  assert.equal(approved.elicitations.length, 1);
  assert.match(approved.elicitations[0].params.message, /^Marrow holds this action for your approval: Deploy the worker to production\./);
  assert.equal(approved.reports.length, 1);
  assert.equal(approved.reports[0].body.hook_event, 'mcp_elicitation');
  assert.equal(approved.reports[0].body.host, 'claude-code');
  assert.equal(approved.reports[0].body.verdict, 'approved');
  assert.equal(approved.result.phase, 'decision_created');
  assert.match(approved.result.exact_next_action, /approved gate receipt gate-held/);
  assert.equal(approved.links, 0);
  const declined = await run({ capability: true, answer: { action: 'decline' } });
  assert.equal(declined.reports[0].body.verdict, 'declined');
  const cancelled = await run({ capability: true, answer: { action: 'cancel' } });
  assert.equal(cancelled.reports.length, 0, 'a cancelled dialog is not an answer');
  const none = await run({ capability: false, answer: null });
  assert.equal(none.init.result.protocolVersion, '2024-11-05');
  assert.equal(none.elicitations.length, 0);
  assert.equal(none.reports.length, 0);
  assert.match(none.result.exact_next_action, /waits quietly; nothing was sent to anyone/);
});


// ---------------------------------------------------------------- Fix round 3 (audit of b78b2b9)

test('HIGH-R3-1: a held command with a secret: the secret is in no request body, no local state and no hook output', () => {
  const secret = `ZZQSYNTH${randomBytes(6).toString('hex').toUpperCase()}`;
  const commands = [
    `npm publish --otp ${secret}`,
    `mysql -u root -p${secret} prod`,
    `docker login -u bob -p ${secret} registry.example.com`,
    `echo ${secret} | wrangler secret put API_KEY`,
    `curl -u admin:${secret} https://api.example.com/deploy`,
    `aws configure set aws_secret_access_key ${secret}`,
    `sshpass -p ${secret} ssh root@prod`,
    `redis-cli -a ${secret} FLUSHALL`,
  ];
  for (const command of commands) {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      const event = { ...fixture('claude-pre-tool-use.json'), tool_input: { command, description: 'held call' } };
      const outputs = [];
      outputs.push(h.run('claude-pre-action-hook', event));
      outputs.push(h.run('claude-permission-request-hook', { ...fixture('claude-permission-request.json'), tool_input: { command, description: 'held call' } }));
      outputs.push(h.run('claude-hook', { ...fixture('claude-post-tool-use.json'), tool_input: { command, description: 'held call' } }));
      outputs.push(h.run('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_input: { command } }, { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec deploy' }));
      const program = command.split(' ')[0];
      const bodies = JSON.stringify(h.requests().map((request) => request.body));
      assert.equal(bodies.includes(secret), false, `${program}: request bodies`);
      assert.ok(h.requests().some((request) => request.body?.normalized_action), `${program}: the normalized action was sent`);
      assert.equal(JSON.stringify(h.state() || {}).includes(secret), false, `${program}: local state`);
      for (const out of outputs) assert.equal(`${out.stdout}${out.stderr}`.includes(secret), false, `${program}: hook output`);
    } finally { h.cleanup(); }
  }
});

test('L-R3-2: an answer the service refuses as a different action (MARROW_HOST_APPROVAL_ACTION_MISMATCH) commits the observed outcome and says so plainly', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: noProofRuntime(), hostApproval: [{ status: 409, body: { error: 'mismatch', details: { code: 'MARROW_HOST_APPROVAL_ACTION_MISMATCH' } } }] });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    h.run('claude-permission-request-hook', fixture('claude-permission-request.json'));
    const post = h.run('claude-hook', fixture('claude-post-tool-use.json'));
    assert.equal(hostReports(h).length, 1, 'not retried');
    assert.equal(commits(h).length, 1, 'the observed outcome is committed (it stays unverified)');
    assert.match(post.json.hookSpecificOutput.additionalContext, /^Marrow could not record an approval for this held action: the action that ran is not the one Marrow held \(MARROW_HOST_APPROVAL_ACTION_MISMATCH\), so its outcome stays unverified\./);
  } finally { h.cleanup(); }
});

test('L-R3-1 / R5 INFO: Codex has a 2 s pre-tool budget, so npx start-up under load still fits under its 5 s kill', () => {
  const { preToolBudgetMs } = require('../dist/host-approval.js');
  assert.equal(preToolBudgetMs('codex'), 2_000);
  assert.ok(preToolBudgetMs('codex') + 2_500 < 5_000, 'more than twice the measured cold npx overhead fits');
});


// ---------------------------------------------------------------- Owner decision MEDIUM-R3-1: the host's own prompt decides

const deployCmd = 'wrangler deploy --env production';
const editorProcess = { MARROW_TEST_HOST_PROCESS: '/usr/share/code/code --type=extensionHost' };
const windsurfProcess = { MARROW_TEST_HOST_PROCESS: '/usr/share/windsurf/windsurf' };
const codexTuiProcess = { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex --model gpt-5-codex' };
const clinePre = (task) => ({ hookName: 'PreToolUse', taskId: task, preToolUse: { toolName: 'execute_command', parameters: { command: deployCmd } } });
const windsurfPre = (traj) => ({ agent_action_name: 'pre_run_command', trajectory_id: traj, execution_id: `${traj}-1`, tool_info: { command_line: deployCmd, cwd: '/home/operator/project' } });

/** True when a pre-tool answer explicitly allows the call (which would skip the host's own prompt). */
function explicitAllow(out) {
  const json = out.json || {};
  return json.decision === 'allow' || json.permission === 'allow' || json.hookSpecificOutput?.permissionDecision === 'allow';
}

test('MEDIUM-R3-1: where Marrow can neither ask nor observe, the hook answers neutrally (never an explicit allow), and the outcome is recorded as not observed', () => {
  const hosts = [
    ['codex (local TUI, prompt hook not yet run)', 'codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexTuiProcess, (out) => {
      assert.equal(out.json.hookSpecificOutput.permissionDecision, undefined, 'no decision: Codex\'s own approval policy applies');
      assert.match(out.json.hookSpecificOutput.additionalContext, /^Marrow did not block this held action \(gate receipt gate-held\)\. Codex's own approval step decides; Marrow cannot ask here and does not observe that answer\./);
    }, 'codex-hook', fixture('codex-post-tool-use.json')],
    ['cline (in the editor)', 'cline-pre-action-hook', clinePre('task-pass'), editorProcess, (out) => assert.deepEqual(out.json, { cancel: false }),
      'cline-hook', { hookName: 'PostToolUse', taskId: 'task-pass', postToolUse: { toolName: 'execute_command', parameters: { command: deployCmd }, result: 'Deployed', success: true } }],
    ['windsurf (in the editor)', 'windsurf-pre-action-hook', windsurfPre('traj-pass'), windsurfProcess, (out) => { assert.equal(out.status, 0); assert.equal(out.stdout, ''); assert.equal(out.stderr, ''); },
      'windsurf-hook', { agent_action_name: 'post_run_command', trajectory_id: 'traj-pass', execution_id: 'traj-pass-1', tool_info: { command_line: deployCmd, cwd: '/home/operator/project' } }],
  ];
  for (const [label, pre, payload, env, check, post, postPayload] of hosts) {
    const h = harness();
    try {
      h.setConfig({ runtime: noProofRuntime(), status: { 'gate-held': 'pending' } });
      const out = h.run(pre, payload, env);
      check(out);
      assert.equal(explicitAllow(out), false, `${label}: never an explicit allow for a held action`);
      assert.equal(linkRequests(h).length, 0, label);
      h.run(post, postPayload, env);
      const reports = hostReports(h);
      assert.equal(reports.length, 1, `${label}: the outcome is reported`);
      assert.equal(reports[0].body.verdict, 'approved', label);
      assert.equal(reports[0].body.hook_event, 'host_prompt_not_observed', `${label}: never as the operator's answer`);
      assert.equal(commits(h).length, 1, `${label}: the real outcome is committed (no proof needed)`);
    } finally { h.cleanup(); }
  }
});

test('MEDIUM-R3-1: hosts without a neutral answer, and hosts without evidence of a person, hold quietly; no held action is ever explicitly allowed', () => {
  const cases = [
    ['grok in its TUI (guard accepts only allow or deny)', 'grok-pre-action-hook', fixture('grok-pre-tool-use.json'), { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/grok' }],
    ['grok with no evidence', 'grok-pre-action-hook', fixture('grok-pre-tool-use.json'), {}],
    ['gemini interactive without BeforeAgent (wrapper accepts only allow or deny)', 'gemini-pre-action-hook', fixture('gemini-before-tool.json'), { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/gemini' }],
    ['cursor local, preToolUse (no neutral answer there)', 'cursor-pre-action-hook', fixture('cursor-pre-tool-use.json'), {}, 'cursor-session-start.json'],
    ['cursor local, non-shell tool', 'cursor-pre-action-hook', { ...fixture('cursor-pre-tool-use.json'), tool_name: 'Write', tool_input: { file_path: '/home/operator/project/wrangler.toml', contents: 'x' } }, {}, 'cursor-session-start.json'],
    ['cline with no evidence of a person', 'cline-pre-action-hook', clinePre('task-none'), {}],
    ['windsurf with no evidence of a person', 'windsurf-pre-action-hook', windsurfPre('traj-none'), {}],
    ['codex with no process evidence', 'codex-pre-action-hook', fixture('codex-pre-tool-use.json'), {}],
    ['codex exec', 'codex-pre-action-hook', fixture('codex-pre-tool-use.json'), { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec deploy' }],
  ];
  for (const [label, entrypoint, payload, env, session] of cases) {
    const h = harness();
    try {
      h.setConfig({ runtime: withLink(), status: { 'gate-held': 'pending' } });
      if (session) h.run('cursor-session-hook', fixture(session));
      const out = h.run(entrypoint, payload, env);
      assert.equal(explicitAllow(out), false, `${label}: ${out.stdout}`);
      const held = out.json?.decision === 'deny' || out.json?.permission === 'deny' || out.json?.cancel === true
        || out.json?.hookSpecificOutput?.permissionDecision === 'deny' || out.status === 2;
      assert.ok(held, `${label}: held (${out.stdout || out.stderr})`);
      assert.equal(linkRequests(h).length, 0, `${label}: no email`);
    } finally { h.cleanup(); }
  }
});

test('MEDIUM-R3-1: what else stays held: owner-locked categories (also in outages), an earlier operator decline, and Claude Code\'s observed paths', () => {
  const cases = [
    ['owner-locked on cline in the editor', verifiedRuntime(), 'cline-pre-action-hook', clinePre('task-locked'), editorProcess, (out) => out.json.cancel === true],
    ['owner-locked on codex TUI', verifiedRuntime(), 'codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexTuiProcess, (out) => out.json.hookSpecificOutput.permissionDecision === 'deny'],
    ['cline after an operator decline', withLink('gate-held', { host_approval_operator_only: true, earlier_decline_at: '2026-10-07T10:00:00.000Z' }), 'cline-pre-action-hook', clinePre('task-declined'), editorProcess, (out) => out.json.cancel === true],
    ['claude code bypass', withLink(), 'claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), permission_mode: 'bypassPermissions' }, {}, (out) => out.json.hookSpecificOutput.permissionDecision === 'deny'],
    ['claude code default', withLink(), 'claude-pre-action-hook', fixture('claude-pre-tool-use.json'), {}, (out) => out.json.hookSpecificOutput.permissionDecision === 'ask'],
  ];
  for (const [label, runtime, entrypoint, payload, env, held] of cases) {
    const h = harness();
    try {
      h.setConfig({ runtime, status: { 'gate-held': 'pending' } });
      const out = h.run(entrypoint, payload, env);
      assert.ok(held(out), `${label}: ${out.stdout}`);
      assert.equal(explicitAllow(out), false, label);
    } finally { h.cleanup(); }
  }
  const outage = harness();
  try {
    outage.setConfig({ runtime: verifiedRuntime('gate-learn'), status: { 'gate-learn': 'pending' } });
    outage.run('cline-pre-action-hook', clinePre('task-learn'), editorProcess);
    outage.setConfig({ runtimeUnreachable: true, statusUnreachable: true });
    const out = outage.run('cline-pre-action-hook', clinePre('task-outage'), editorProcess);
    assert.equal(out.json.cancel, true, 'an owner-locked category stays held when Marrow cannot be reached');
  } finally { outage.cleanup(); }
});

test('Evidence of a person for Cline, Windsurf and Grok comes from the process tree, never from the host name', () => {
  const { localInteractiveSession } = require('../dist/host-session.js');
  const table = (rows) => (pid) => rows[pid] || null;
  const chain = (args, terminal = false) => table({
    100: { pid: 100, ppid: 90, args: ['/bin/sh', '-c', 'npx marrow-mcp cline-pre-action-hook'], terminal: false },
    90: { pid: 90, ppid: 1, args, terminal },
  });
  assert.equal(localInteractiveSession('cline', chain(['/usr/share/code/code', '--type=extensionHost']), 100), true);
  assert.equal(localInteractiveSession('windsurf', chain(['/Applications/Windsurf.app/Contents/MacOS/Electron', '/Applications/Windsurf.app/Contents/Resources/app']), 100), true);
  assert.equal(localInteractiveSession('cline', chain(['/usr/local/bin/cline'], true), 100), true);
  assert.equal(localInteractiveSession('cline', chain(['/usr/local/bin/cline', '--yolo', 'task'], true), 100), false);
  assert.equal(localInteractiveSession('cline', chain(['/usr/bin/node', '/srv/ci/run.js']), 100), null);
  assert.equal(localInteractiveSession('grok', chain(['/usr/local/bin/grok'], true), 100), true);
  assert.equal(localInteractiveSession('grok', chain(['/usr/local/bin/grok', '-p', 'deploy'], true), 100), false);
  assert.equal(localInteractiveSession('windsurf', chain(['/usr/bin/node', 'server.js']), 100), null);
});

// ---------------------------------------------------------------- Cursor

test('Cursor asks only on beforeShellExecution/beforeMCPExecution in a local interactive session', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime() });
    assert.equal(h.run('cursor-session-hook', fixture('cursor-session-start.json')).stdout, '{}');
    const shell = h.run('cursor-pre-action-hook', fixture('cursor-before-shell.json'));
    assert.equal(shell.json.permission, 'ask');
    assert.match(shell.json.user_message, /^Marrow holds this action for your approval\./);
    assert.doesNotMatch(shell.json.agent_message, /marrow approve/);
    h.run('cursor-hook', fixture('cursor-after-shell.json'));
    const [report] = hostReports(h);
    assert.equal(report.body.host, 'cursor');
    // Cursor shows no dialog marker: the server labels this an allow rule.
    assert.equal(report.body.hook_event, 'beforeShellExecution');
    assert.equal(report.body.verdict, 'approved');

    h.setConfig({ runtime: hostRuntime('gate-mcp') });
    const mcp = h.run('cursor-pre-action-hook', fixture('cursor-before-mcp.json'));
    assert.equal(mcp.json.permission, 'ask');
  } finally { h.cleanup(); }
});

test('Cursor never asks on preToolUse, in cloud agents (no sessionStart) or in background agents', () => {
  for (const [label, sessionFixture, event] of [
    ['preToolUse', 'cursor-session-start.json', 'cursor-pre-tool-use.json'],
    ['cloud agent', null, 'cursor-before-shell.json'],
    ['background agent', 'cursor-session-start-background.json', 'cursor-before-shell.json'],
  ]) {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime() });
      if (sessionFixture) h.run('cursor-session-hook', fixture(sessionFixture));
      const out = h.run('cursor-pre-action-hook', fixture(event));
      assert.equal(out.json.permission, 'deny', label);
      assert.match(out.json.agent_message, label === 'preToolUse' ? /It stays held until the operator approves it/ : /waits quietly; nothing was sent to anyone/, label);
      assert.doesNotMatch(out.stdout, /request goes to|link was sent/, `${label}: no link was sent, so none is claimed`);
      assert.equal(linkRequests(h).length, 0, `${label}: an ordinary hold never emails the owner`);
      assert.doesNotMatch(out.stdout, /dashboard/i, label);
      assert.doesNotMatch(out.json.user_message, /marrow approve/, `${label}: no typed approval offered`);
    } finally { h.cleanup(); }
  }
});

test('Cursor gets no typed reply (its auto-run cannot be seen): no code is stored or shown, and a forged reply records nothing', () => {
  for (const sessionStart of ['cursor-session-start.json', 'cursor-session-start-background.json']) {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      h.run('cursor-session-hook', fixture(sessionStart));
      assert.deepEqual(h.run('cursor-context-hook', { ...fixture('cursor-before-submit-prompt.json'), prompt: 'deploy the worker' }).json, { continue: true });
      const denied = h.run('cursor-pre-action-hook', fixture('cursor-pre-tool-use.json'));
      assert.equal(denied.json.permission, 'deny');
      assert.doesNotMatch(denied.stdout, /marrow approve/, `${sessionStart}: no code shown`);
      assert.equal(Object.values(h.state().holds).every((hold) => hold.code === null), true, `${sessionStart}: no code stored`);
      const forged = h.run('cursor-context-hook', { ...fixture('cursor-before-submit-prompt.json'), prompt: 'marrow approve ABC123' });
      assert.deepEqual(forged.json, { continue: true });
      assert.equal(hostReports(h).length, 0, `${sessionStart}: a forged reply records nothing`);
    } finally { h.cleanup(); }
  }
});

// ---------------------------------------------------------------- Codex, Gemini, Grok

test('Codex never asks (it fails open); outside a local interactive session it offers no typed code', () => {
  for (const [label, env] of [
    ['no Codex process found', {}],
    ['codex exec', { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex exec --json deploy' }],
    ['no terminal', { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex', MARROW_TEST_HOST_TTY: '0' }],
  ]) {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      h.run('codex-context-hook', { ...fixture('codex-user-prompt-submit.json'), prompt: 'deploy the worker' }, env);
      const denied = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), env);
      assert.equal(denied.json.hookSpecificOutput.permissionDecision, 'deny', label);
      assert.equal(denied.json.systemMessage, undefined, label);
      assert.doesNotMatch(denied.stdout, /marrow approve|dashboard/i, label);
      assert.match(denied.json.hookSpecificOutput.permissionDecisionReason, label === 'no Codex process found'
        ? /Codex cannot ask for approval in this session\. It stays held until the operator approves it/
        : /Nobody can approve it in this run, so it waits quietly/, label);
      assert.equal(linkRequests(h).length, 0, label);
      h.run('codex-context-hook', { ...fixture('codex-user-prompt-submit.json'), prompt: 'marrow approve ABCDEF' }, env);
      assert.deepEqual(hostReports(h), [], `${label}: no typed approval is accepted`);
      h.setConfig({ status: { 'gate-held': 'approved' } });
      const retried = h.run('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_use_id: 'call_retry' }, env);
      assert.equal(retried.json.hookSpecificOutput.permissionDecision, undefined, `${label}: approved, it runs once`);
    } finally { h.cleanup(); }
  }
});

test('Codex in a local interactive session: the code goes only to the user (systemMessage), the typed reply is recorded, the retry runs once', () => {
  const h = harness();
  const env = { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex --model gpt-5-codex' };
  try {
    h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
    h.run('codex-context-hook', { ...fixture('codex-user-prompt-submit.json'), prompt: 'deploy the worker' }, env);
    const denied = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), env);
    const decision = denied.json.hookSpecificOutput;
    assert.equal(decision.permissionDecision, 'deny');
    const code = denied.json.systemMessage.match(/marrow approve ([A-Z0-9]{6})/)[1];
    assert.doesNotMatch(decision.permissionDecisionReason, new RegExp(code), 'the agent never reads the code');
    assert.match(decision.permissionDecisionReason, /The operator was asked to approve it here\./);
    assert.doesNotMatch(denied.stdout, /dashboard/i);
    const reply = h.run('codex-context-hook', { ...fixture('codex-user-prompt-submit.json'), prompt: `marrow approve ${code}` }, env);
    assert.equal(reply.json.systemMessage, 'Marrow recorded your approval (client-attested).');
    assert.match(reply.json.hookSpecificOutput.additionalContext, /^The operator approved the held action \(gate receipt gate-held\)\. Retry that exact action now/);
    const [report] = hostReports(h);
    assert.equal(report.body.host, 'codex');
    assert.equal(report.body.hook_event, 'UserPromptSubmit');
    assert.equal(report.body.verdict, 'approved');
    h.setConfig({ status: { 'gate-held': 'approved' } });
    const retried = h.run('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_use_id: 'call_retry' }, env);
    assert.equal(retried.json.hookSpecificOutput.permissionDecision, undefined);
    assert.equal(runtimes(h).length, 1, 'the retry runs on the same gate receipt');
  } finally { h.cleanup(); }
});

test('Codex typed decline records a decline and closes a denial', () => {
  const h = harness();
  const env = { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex resume' };
  try {
    h.setConfig({ runtime: hostRuntime() });
    h.run('codex-context-hook', { ...fixture('codex-user-prompt-submit.json'), prompt: 'deploy the worker' }, env);
    const denied = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), env);
    const code = denied.json.systemMessage.match(/marrow decline ([A-Z0-9]{6})/)[1];
    const reply = h.run('codex-context-hook', { ...fixture('codex-user-prompt-submit.json'), prompt: `marrow decline ${code}` }, env);
    assert.equal(reply.json.systemMessage, 'Marrow recorded your decline. The held action will not run.');
    assert.equal(hostReports(h)[0].body.verdict, 'declined');
    assert.match(commits(h)[0].body.outcome, /^Denied by Marrow pre-action gate: the operator declined in Codex/);
  } finally { h.cleanup(); }
});

test('Gemini keeps its fixed denial outside a local interactive session, and runs once after approval', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
    const gemini = h.run('gemini-pre-action-hook', fixture('gemini-before-tool.json'), { MARROW_TEST_HOST_PROCESS: 'node /usr/lib/node_modules/@google/gemini-cli/dist/gemini.js -p deploy' });
    assert.deepEqual(gemini.json, { decision: 'deny', reason: 'Marrow blocked this action because required governance approval or proof is unavailable.' });
    h.setConfig({ status: { 'gate-held': 'approved' } });
    assert.deepEqual(h.run('gemini-pre-action-hook', fixture('gemini-before-tool.json')).json, { decision: 'allow' });
  } finally { h.cleanup(); }
});

test('Gemini CLI in a local interactive session: the code goes to systemMessage, a BeforeAgent typed reply is recorded', () => {
  const h = harness();
  const env = { MARROW_TEST_HOST_PROCESS: 'node /usr/lib/node_modules/@google/gemini-cli/bin/gemini' };
  try {
    h.setConfig({ runtime: hostRuntime() });
    assert.deepEqual(h.run('gemini-context-hook', { session_id: 'gemini-session-0001', hook_event_name: 'BeforeAgent', prompt: 'deploy the worker' }, env).json, {});
    const denied = h.run('gemini-pre-action-hook', fixture('gemini-before-tool.json'), env);
    assert.equal(denied.json.decision, 'deny');
    const code = denied.json.systemMessage.match(/marrow approve ([A-Z0-9]{6})/)[1];
    assert.doesNotMatch(denied.json.reason, new RegExp(code));
    assert.doesNotMatch(denied.stdout, /dashboard/i);
    const reply = h.run('gemini-context-hook', { session_id: 'gemini-session-0001', hook_event_name: 'BeforeAgent', prompt: `marrow approve ${code}` }, env);
    assert.equal(reply.json.systemMessage, 'Marrow recorded your approval (client-attested).');
    assert.equal(reply.json.hookSpecificOutput.hookEventName, 'BeforeAgent');
    const [report] = hostReports(h);
    assert.equal(report.body.host, 'gemini');
    assert.equal(report.body.hook_event, 'BeforeAgent');
  } finally { h.cleanup(); }
});

test('Grok has no user-only channel: it denies with the only text the installer\'s Grok guard passes, and an ordinary hold emails nobody', () => {
  const g = harness();
  try {
    g.setConfig({ runtime: withLink(), status: { 'gate-held': 'pending' } });
    // Grok's installed guard accepts only an explicit allow or its fixed denial, so a held action is denied (never allowed).
    const grok = g.run('grok-pre-action-hook', fixture('grok-pre-tool-use.json'));
    assert.deepEqual(grok.json, { decision: 'deny', reason: 'Marrow blocked this protected action.' });
    g.setConfig({ runtime: verifiedRuntime('gate-locked'), status: { 'gate-locked': 'pending' } });
    const locked = g.run('grok-pre-action-hook', { ...fixture('grok-pre-tool-use.json'), sessionId: 'grok-session-0002', toolUseId: 'grok-tool-0002' });
    assert.deepEqual(locked.json, { decision: 'deny', reason: 'Marrow blocked this protected action.' });
    assert.equal(linkRequests(g).length, 1, 'only the owner-locked hold emails the owner');
    void grok;
    assert.deepEqual(hostReports(g), []);
  } finally { g.cleanup(); }
});

test('a local interactive session is proven only by the nearest host process: a terminal and no scripted mode', () => {
  const { localInteractiveSession } = require('../dist/host-session.js');
  const table = (rows) => (pid) => rows[pid] || null;
  const chain = (host, terminal = true) => table({
    100: { pid: 100, ppid: 90, args: ['/bin/sh', '-c', 'npx marrow-mcp codex-pre-action-hook'], terminal: false },
    90: { pid: 90, ppid: 1, args: host, terminal },
  });
  assert.equal(localInteractiveSession('codex', chain(['/opt/codex/bin/codex-x86_64-unknown-linux-musl', '--model', 'gpt-5-codex']), 100), true);
  assert.equal(localInteractiveSession('codex', chain(['node', '/usr/lib/node_modules/@openai/codex/bin/codex.js', 'resume']), 100), true);
  for (const args of [['codex', 'exec', 'deploy'], ['codex', 'e', 'x'], ['codex', 'app-server'], ['codex', 'mcp-server'], ['codex', 'exec', '--json']]) {
    assert.equal(localInteractiveSession('codex', chain(args), 100), false, args.join(' '));
  }
  assert.equal(localInteractiveSession('codex', chain(['codex'], false), 100), false, 'no terminal');
  assert.equal(localInteractiveSession('codex', chain(['claude']), 100), null, 'no Codex process');
  assert.equal(localInteractiveSession('gemini', chain(['node', '/usr/bin/gemini']), 100), true);
  assert.equal(localInteractiveSession('gemini', chain(['node', '/usr/bin/gemini', '-i', 'start']), 100), true);
  for (const args of [['gemini', '-p', 'x'], ['gemini', '--prompt=x'], ['gemini', '--prompt', 'x'], ['gemini', '--experimental-acp']]) {
    assert.equal(localInteractiveSession('gemini', chain(args), 100), false, args.join(' '));
  }
  assert.equal(localInteractiveSession('claude-code', chain(['claude']), 100), null, 'never typed in Claude Code');
  assert.equal(localInteractiveSession('codex', () => null, 100), null, 'no process evidence');
});

// ---------------------------------------------------------------- guidance

test('runtime guidance is read from the expanded and slim shapes; endpoints are rebuilt from the receipt', () => {
  const expanded = normalizeRuntimeResult(hostRuntime());
  const guidance = ordinaryApprovalGuidance(expanded);
  assert.equal(guidance.hostApprovalAccepted, true);
  assert.equal(guidance.statusPath, '/v1/agent/gate-receipts/gate-held/owner-approval');
  assert.equal(guidance.hostApprovalPath, '/v1/agent/gate-receipts/gate-held/host-approval');
  assert.equal(guidance.trustedCompletionReceiptRequired, true);
  assert.equal(guidance.proofRequired, true);
  const slimRaw = {
    ok: true, response_mode: 'slim', action: 'classified Bash action: deploy on production', decision_id: 'decision-review',
    runtime_authorization: { id: 'gate-slim', kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'decision-review' },
    decision: 'review_required', enforcement_decision: 'owner_approval_required', risk_gate_enforced: true, risk_level: 'high',
    gate_receipt_id: 'gate-slim', gate_required: true, proof_required: true, proof_complete: false,
    completion_contract: {
      must_commit_outcome: true, commit_endpoint: '/v1/agent/commit', required_commit_fields: ['decision_id', 'success', 'outcome', 'gate_receipt_id'],
      gate_receipt_required: true, arbitration_receipt_required: false, arbitration_receipt_id: null,
      owner_approval: { ...hostRuntime('gate-slim').completion_contract.owner_approval },
      proof_required_before_complete: true, required_proof_fields: ['summary', 'checks'], decision_creation_required: false, decision_state: 'created', decision_id: 'decision-review',
    },
  };
  const slim = ordinaryApprovalGuidance(normalizeRuntimeResult(slimRaw));
  assert.equal(slim.hostApprovalAccepted, true);
  assert.deepEqual(slim.proofFields, ['summary', 'checks']);
  assert.equal(slim.statusPath, '/v1/agent/gate-receipts/gate-slim/owner-approval');
  // Verified-only, unreadable settings, a foreign path or a wrong trust value: no host approval.
  for (const approval of [
    { verified_approval_required: true },
    { verified_approval_required: null },
    { host_approval_endpoint: '/v1/agent/gate-receipts/other/host-approval' },
    { host_approval_trust: 'verified' },
    { approval_authority: 'authenticated_dashboard_owner' },
  ]) {
    assert.equal(ordinaryApprovalGuidance(normalizeRuntimeResult(hostRuntime('gate-held', approval))).hostApprovalAccepted, false, JSON.stringify(approval));
  }
  // Arbitration and blocks are never ordinary holds.
  assert.equal(ordinaryApprovalGuidance(normalizeRuntimeResult(hostRuntime('gate-held', { mode: 'arbitration_review_required' }))), null);
  assert.equal(ordinaryApprovalGuidance(normalizeRuntimeResult({ ...hostRuntime(), risk_gate: { ...hostRuntime().risk_gate, decision: 'block', allow: false } })), null);
});


// ---------------------------------------------------------------- Fix round 4 (MEDIUM-R4-1, MEDIUM-R1-1)

test('MEDIUM-R4-1: Codex flags, -c overrides and config that turn its approval prompt off are recognized; other values are never kept', () => {
  const { codexApprovalPromptOff, parseCodexSettings } = require('../dist/host-session.js');
  const none = () => null;
  const off = (args, config = none, env = {}) => codexApprovalPromptOff(['codex', ...args], config, env);
  for (const args of [
    ['--dangerously-bypass-approvals-and-sandbox'], ['--yolo'], ['--full-auto'], ['--approve-for-me'],
    ['-a', 'never'], ['-anever'], ['--ask-for-approval', 'never'], ['--ask-for-approval=never'],
    ['-s', 'danger-full-access'], ['--sandbox=danger-full-access'],
    ['-c', 'approval_policy=never'], ['-c', 'approval_policy="never"'], ['--config', 'approvals_reviewer="auto_review"'], ['-c', "sandbox_mode='danger-full-access'"],
  ]) {
    assert.equal(off(args), true, args.join(' '));
  }
  for (const args of [[], ['--model', 'gpt-5-codex'], ['-a', 'on-request'], ['-s', 'workspace-write'], ['-c', 'model="o3"'], ['-c', 'approvals_reviewer="user"']]) {
    assert.equal(off(args), false, args.join(' ') || '(no flags)');
  }
  const home = '/codex-home-test';
  const files = (map) => (path) => map[path] ?? null;
  const otherValue = randomBytes(12).toString('hex');
  const base = `model = "gpt-5-codex"\napproval_policy = "never"\n\n[mcp_servers.marrow.env]\nMARROW_API_KEY = "${otherValue}"\n`;
  assert.equal(off([], files({ [`${home}/config.toml`]: base }), { CODEX_HOME: home }), true, 'config approval_policy = "never"');
  assert.equal(off(['-a', 'on-request'], files({ [`${home}/config.toml`]: base }), { CODEX_HOME: home }), false, 'the flag overrides the config');
  assert.equal(off([], files({ [`${home}/config.toml`]: 'profile = "ci"\n[profiles.ci]\napproval_policy = "never"\n' }), { CODEX_HOME: home }), true, 'the active profile table');
  assert.equal(off([], files({ [`${home}/config.toml`]: '[profiles.ci]\napproval_policy = "never"\n' }), { CODEX_HOME: home }), false, 'an inactive profile does not count');
  assert.equal(off(['-p', 'ci'], files({ [`${home}/ci.config.toml`]: 'approvals_reviewer = "auto_review"\n' }), { CODEX_HOME: home }), true, 'a -p profile file');
  assert.equal(off(['-p', '../x'], files({ '/x.config.toml': 'approval_policy = "never"\n' }), { CODEX_HOME: home }), false, 'a profile name cannot leave CODEX_HOME');
  assert.equal(JSON.stringify(parseCodexSettings(base)).includes(otherValue), false, 'only the four approval keys are kept');
});

test('MEDIUM-R4-1: at the hook, Codex with its approval prompt off (bypass, never-ask, full-auto, config) holds quietly; plain Codex still passes through neutrally', () => {
  const codexHome = mkdtempSync(join(tmpdir(), 'marrow-codex-home-'));
  try {
    writeFileSync(join(codexHome, 'config.toml'), 'approval_policy = "never"\n', { mode: 0o600 });
    const cases = [
      ['--dangerously-bypass-approvals-and-sandbox', { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex --dangerously-bypass-approvals-and-sandbox' }],
      ['--yolo', { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex --yolo' }],
      ['-a never', { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex -a never' }],
      ['--ask-for-approval never', { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex --ask-for-approval never' }],
      ['--full-auto', { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex --full-auto' }],
      ['--approve-for-me', { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex --approve-for-me' }],
      ['-s danger-full-access', { MARROW_TEST_HOST_PROCESS: '/usr/local/bin/codex -s danger-full-access' }],
      ['config approval_policy = "never"', { ...codexTuiProcess, CODEX_HOME: codexHome }],
    ];
    for (const [label, env] of cases) {
      const h = harness();
      try {
        h.setConfig({ runtime: noProofRuntime(), status: { 'gate-held': 'pending' } });
        const out = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), env);
        assert.equal(explicitAllow(out), false, label);
        assert.equal(out.json?.hookSpecificOutput?.permissionDecision, 'deny', `${label}: held quietly (${out.stdout})`);
        assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /Codex runs with its own approval prompt turned off in this session/);
        assert.equal(linkRequests(h).length, 0, `${label}: no email`);
        h.run('codex-hook', fixture('codex-post-tool-use.json'), env);
        assert.equal(hostReports(h).filter((report) => report.body.verdict === 'approved').length, 0, `${label}: nothing recorded as approved`);
      } finally { h.cleanup(); }
    }
    const h = harness();
    try {
      h.setConfig({ runtime: noProofRuntime(), status: { 'gate-held': 'pending' } });
      const out = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexTuiProcess);
      assert.equal(out.json.hookSpecificOutput.permissionDecision, undefined, 'plain Codex TUI: neutral; its own prompt decides');
    } finally { h.cleanup(); }
  } finally { rmSync(codexHome, { recursive: true, force: true }); }
});

test('MEDIUM-R1-1: at the hook, piped SELECT and DROP send different command hashes; secret-bearing data is sent as truncated; no data in any body', () => {
  const secret = `ZZQSYNTH${randomBytes(6).toString('hex').toUpperCase()}`;
  const run = (command) => {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_input: { command, description: 'held call' } });
      const sent = h.requests().map((request) => request.body).filter((body) => body?.normalized_action);
      assert.ok(sent.length > 0, `${command.slice(0, 30)}: the normalized action was sent`);
      // CL-5 (3A): the host text rides on the runtime call only, bound to its plain hash; every other body has no data.
      const { bodies, sent: texts } = withoutRuntimeText(h.requests(), command);
      return { action: sent[0].normalized_action, all: JSON.stringify(bodies), texts };
    } finally { h.cleanup(); }
  };
  const select = run('echo "SELECT count(*) FROM users" | npx wrangler d1 execute marrow-db --remote --command -');
  const drop = run('echo "DROP TABLE users" | npx wrangler d1 execute marrow-db --remote --command -');
  assert.notEqual(select.action.tool_input.command_sha256, drop.action.tool_input.command_sha256);
  assert.equal(select.action.truncated, undefined);
  assert.equal(drop.action.truncated, undefined);
  assert.equal(select.texts + drop.texts, 2, 'each runtime call carries its own text');
  assert.doesNotMatch(select.all + drop.all, /SELECT count|DROP TABLE/);
  const secretPipe = run(`echo ${secret} | wrangler secret put API_KEY`);
  assert.equal(secretPipe.action.truncated, true);
  assert.equal(secretPipe.texts, 0, 'a secret-bearing call sends no text');
  assert.equal(secretPipe.all.includes(secret), false);
});


// ---------------------------------------------------------------- Fix round 5 (re-audit of 87fd70d)

test('LOW-R5-2: Codex config forms: dotted -c profile keys, [profiles] tables, inline tables, multi-line strings; unreadable lines naming a key count as off', () => {
  const { codexApprovalPromptOff, parseCodexSettings } = require('../dist/host-session.js');
  const home = '/codex-home-r5';
  const files = (map) => (path) => (path.startsWith(`${home}/`) && path.slice(home.length + 1) in map ? map[path.slice(home.length + 1)] : null);
  const off = (argv, map = {}) => codexApprovalPromptOff(argv, files(map), { CODEX_HOME: home });
  const on = [
    ['plain', ['codex'], {}],
    ['-a on-request', ['codex', '-a', 'on-request'], {}],
    ['flag beats config', ['codex', '-a', 'on-request'], { 'config.toml': 'approval_policy = "never"\n' }],
    ['a key in another table', ['codex'], { 'config.toml': '[mcp_servers.x]\ncommand = "y"\napproval_policy = "never"\n' }],
    ['inactive profile', ['codex'], { 'config.toml': '[profiles.ci]\napproval_policy = "never"\n' }],
    ['unrelated unreadable line', ['codex'], { 'config.toml': 'model = = broken\napproval_policy = "on-request"\n' }],
    ['a prompt that mentions --yolo', ['codex', 'explain what --yolo does'], {}],
    ['profile name outside CODEX_HOME', ['codex', '-p', '../../etc/x'], { '../../etc/x.config.toml': 'approval_policy = "never"\n' }],
  ];
  for (const [label, argv, map] of on) assert.equal(off(argv, map), false, label);
  const offCases = [
    ['-c profiles.fast.approval_policy with -p fast', ['codex', '-p', 'fast', '-c', 'profiles.fast.approval_policy="never"'], {}],
    ['-c profiles.fast.* with profile in config', ['codex', '-c', 'profiles.fast.approval_policy="never"'], { 'config.toml': 'profile = "fast"\n' }],
    ['-c quoted profile key', ['codex', '-p', 'fast', '-c', 'profiles."fast".sandbox_mode="danger-full-access"'], {}],
    ['[profiles] table, dotted key', ['codex', '-p', 'fast'], { 'config.toml': '[profiles]\nfast.approval_policy = "never"\n' }],
    ['[profiles] table, inline table', ['codex', '-p', 'fast'], { 'config.toml': '[profiles]\nfast = { approval_policy = "never" }\n' }],
    ['inline profiles table', ['codex', '-p', 'fast'], { 'config.toml': 'profiles = { fast = { approval_policy = "never" } }\n' }],
    ['literal multi-line string', ['codex'], { 'config.toml': "approval_policy = '''never'''\n" }],
    ['basic multi-line string', ['codex'], { 'config.toml': 'approval_policy = """\nnever"""\n' }],
    ['quoted key, BOM and CRLF', ['codex'], { 'config.toml': '\uFEFF"approval_policy" = "never"\r\n' }],
    ['reviewer in a profile file', ['codex', '-p', 'fast'], { 'fast.config.toml': 'approvals_reviewer = "auto_review"\n' }],
    ['unreadable line naming approval_policy', ['codex'], { 'config.toml': 'approval_policy = never ever\n' }],
    ['unreadable -c naming sandbox_mode', ['codex', '-c', 'sandbox_mode'], {}],
    ['-c top-level and an active profile disagree: hold quietly', ['codex', '-p', 'fast', '-c', 'approval_policy="on-request"'], { 'config.toml': '[profiles.fast]\napproval_policy = "never"\n' }],
  ];
  for (const [label, argv, map] of offCases) assert.equal(off(argv, map), true, label);
  // Only the approval keys are kept; other values never are.
  const other = randomBytes(12).toString('hex');
  const parsed = parseCodexSettings(`[mcp_servers.marrow.env]\nMARROW_API_KEY = "${other}"\n[profiles.x]\napproval_policy = "never"\nnotes = """\n${other}\n"""\n`);
  assert.equal(JSON.stringify(parsed).includes(other), false);
  assert.deepEqual(parsed.profiles, { x: { approval_policy: 'never' } });
});

test('MEDIUM-R5-1: a held action with a 32 KB command on Codex is denied within its budget, whether Marrow answers or never does', async () => {
  const big = `wrangler deploy --env production --var ${'a='.repeat(16_384)}`;
  for (const delay of [0, 8_000]) {
    const h = harness({ realClock: true });
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' }, runtimeDelayMs: delay });
      const out = await h.runAsync('codex-pre-action-hook', { ...fixture('codex-pre-tool-use.json'), tool_input: { command: big } }, codexExec);
      assert.equal(out.json?.hookSpecificOutput?.permissionDecision, 'deny', `Marrow delay ${delay} ms: ${out.stdout.slice(0, 200)}`);
      assert.ok(out.ms < 3_000, `Marrow delay ${delay} ms: the hook took ${out.ms} ms`);
      const sent = h.requests().map((request) => request.body?.normalized_action).filter(Boolean);
      if (delay === 0) {
        assert.ok(sent.length > 0, 'the normalized action was sent');
        assert.equal(sent[0].truncated, true, 'a token over the scan limit is withheld and marked truncated');
      }
    } finally { h.cleanup(); }
  }
});

test('Round 6 arbitration links: unattended runs never claim a person; no_person_present waits quietly; a live link is not resent; an older service gets the request without person_present', () => {
  const arbitrationRuntime = () => {
    const runtime = hostRuntime('gate-arb');
    runtime.arbitration = { receipt_id: 'arb-receipt-1', decision_id: 'decision-review', resolution: 'review_required', owner_approval_required: true };
    runtime.completion_contract.arbitration_receipt_required = true;
    runtime.completion_contract.owner_approval = {
      mode: 'arbitration_review_required', proof_path: null, proof_shape: null, dashboard_receipt_required: true,
      receipt_field: 'owner_approval_receipt_id',
      approval_link_endpoint: '/v1/agent/gate-receipts/gate-arb/approval-link',
      approval_status_endpoint: '/v1/agent/gate-receipts/gate-arb/owner-approval',
    };
    return runtime;
  };
  // Unattended (codex exec): asks with person_present false; the service sends nothing unless pings are on.
  let h = harness();
  try {
    h.setConfig({ runtime: arbitrationRuntime(), status: { 'gate-arb': 'arbitration_review' }, approvalLinkPersonRule: true });
    const out = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexExec);
    assert.equal(out.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.equal(linkRequests(h).length, 1);
    assert.equal(linkRequests(h)[0].body.person_present, false);
    assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /Nothing was sent to anyone; it waits quietly/);
  } finally { h.cleanup(); }
  // Pings on: the same unattended request is sent.
  h = harness();
  try {
    h.setConfig({ runtime: arbitrationRuntime(), status: { 'gate-arb': 'arbitration_review' }, approvalLinkPersonRule: true, unattendedPing: true });
    const out = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexExec);
    assert.match(out.json.hookSpecificOutput.permissionDecisionReason, /An approval link was sent to the account owner \(email\)/);
  } finally { h.cleanup(); }
  // A live link: already_sent / link_live means the owner has it; wait.
  h = harness();
  try {
    h.setConfig({
      runtime: arbitrationRuntime(), status: { 'gate-arb': 'arbitration_review' },
      approvalLink: [{ status: 200, body: { data: { sent: false, state: 'already_sent', reason: 'link_live', approval_link: { id: 'link-live', channel: 'email', expires_at: '2030-01-01T00:10:00.000Z' }, exact_next_action: 'fixture live' } } }],
    });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    const retry = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_arb_live' });
    assert.match(retry.json.hookSpecificOutput.permissionDecisionReason, /The account owner already has a one-tap approval link \(email, until 2030-01-01T00:10:00\.000Z\); wait for their answer\./);
    const again = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_arb_live_2' });
    assert.equal(again.json.hookSpecificOutput.permissionDecision, 'deny');
    assert.equal(linkRequests(h).length, 1, 'a live link is never asked for again');
  } finally { h.cleanup(); }
  // An older service refuses person_present as unknown: the request is resent without it.
  h = harness();
  try {
    h.setConfig({ runtime: arbitrationRuntime(), status: { 'gate-arb': 'arbitration_review' }, approvalLinkStrict: true });
    h.run('claude-pre-action-hook', fixture('claude-pre-tool-use.json'));
    const retry = h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_use_id: 'toolu_arb_old' });
    assert.match(retry.json.hookSpecificOutput.permissionDecisionReason, /An approval link was sent to the account owner \(email\)/);
    const bodies = linkRequests(h).map((request) => request.body);
    assert.deepEqual(bodies.map((body) => 'person_present' in body), [true, false]);
  } finally { h.cleanup(); }
});

// ---------------------------------------------------------------- Day-one friction fixes (owner-approved, round 5)

test('Day one (bug 9): text a person reads names no receipt ids, and the held notice names no seat or fallback agent ids', async () => {
  const { forPerson, personAgentName } = require('../dist/host-approval.js');
  assert.equal(forPerson('Marrow is holding this action for approval (gate receipt gate-123), so it did not run.'), 'Marrow is holding this action for approval, so it did not run.');
  assert.equal(personAgentName('free-seat-0123456789abcdef0123456789abcdef'), null);
  assert.equal(personAgentName('api-key-abc123'), null);
  assert.equal(personAgentName('darvis'), 'darvis');
  // Codex typed reply: the user-only text has no receipt id (the agent's text keeps it to close the action).
  const h = harness();
  try {
    h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
    h.run('codex-context-hook', { ...fixture('codex-user-prompt-submit.json'), prompt: 'deploy please' }, codexTui);
    const out = h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), codexTui);
    if (out.json?.systemMessage) assert.doesNotMatch(out.json.systemMessage, /gate receipt/);
    assert.match(out.json.hookSpecificOutput.permissionDecisionReason ?? out.json.hookSpecificOutput.additionalContext, /gate receipt gate-held/);
    // Held notice: a seat id is left out.
    const notice = h.run('claude-context-hook', { session_id: 'notice-session', transcript_path: null, cwd: '/home/operator/project', permission_mode: 'default', hook_event_name: 'UserPromptSubmit', prompt: 'hi' });
    if (notice.json?.systemMessage) assert.doesNotMatch(notice.json.systemMessage, /free-seat|api-key-/);
  } finally { h.cleanup(); }
  const h2 = harness();
  try {
    h2.setConfig({ heldActions: [{ gate_receipt_id: 'gate-a', agent_id: 'free-seat-0123456789abcdef0123456789abcdef', decision_type: 'deploy', age_seconds: 30, expired: false }] });
    const notice = h2.run('claude-context-hook', { session_id: 'notice-session-2', transcript_path: null, cwd: '/home/operator/project', permission_mode: 'default', hook_event_name: 'UserPromptSubmit', prompt: 'hi' });
    assert.match(notice.json.systemMessage, /^Marrow: 1 held action is waiting for you: deploy\. Nothing ran\./);
  } finally { h2.cleanup(); }
});

test('Day one (bug 3): a marrow_commit retry that added proof but conflicts says plainly which proof is still missing', () => {
  const h = harness();
  try {
    h.setConfig({
      runtime: hostRuntime(),
      commitSequence: [
        { status: 202, body: { data: { accepted: true, committed: false, decision_id: 'decision-review', outcome_state: 'observed_unverified', outcome_observation_id: 'outcome_observation_0123456789abcdef0123456789abcdef', authorization_granted: false, trusted_learning_applied: false, deduped: false, governance_validation: { code: 'MARROW_PROOF_PACK_INCOMPLETE', reason: 'Required proof pack is incomplete.' }, exact_next_action: 'Retry only after proof includes: summary, rollback_target, handoff_result_file.' } } },
        { status: 409, body: { error: 'Outcome observation conflicts with the stored one.', details: { code: 'MARROW_OUTCOME_OBSERVATION_CONFLICT', exact_next_action: 'Retry only with the exact originally observed outcome, success value, proof, and causality.', retryable: false } } },
      ],
    });
    const call = (id, proof) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'marrow_commit', arguments: {
      decision_id: 'decision-review', success: true, outcome: 'Deployed the worker; smoke passed.', proof,
    } } });
    const input = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      call(2, { summary: 'Deployed.' }),
      call(3, { summary: 'Deployed.', rollback_target: 'worker version 41' }),
    ].map(JSON.stringify).join('\n') + '\n';
    const server = h.run('marrow-mcp-server-placeholder', input, { MARROW_AUTO_ENROLL: 'false' });
    assert.equal(server.status, 0, server.stderr);
    const replies = server.stdout.split('\n').filter(Boolean).map((line) => JSON.parse(line));
    const retry = JSON.parse(replies.find((reply) => reply.id === 3).result.content[0].text);
    assert.equal(retry.code, 'MARROW_OUTCOME_OBSERVATION_CONFLICT');
    assert.deepEqual(retry.still_missing, ['handoff_result_file']);
    assert.match(retry.exact_next_action, /^Still missing: handoff_result_file\./);
    assert.equal(retry.failure_kind, 'validation', 'never reported as an outage');
  } finally { h.cleanup(); }
});

test('fu:274f8671: an explicit blockers: [] counts as given in still_missing (as the service proof check); other empty lists do not', () => {
  const h = harness();
  try {
    h.setConfig({
      runtime: hostRuntime(),
      commitSequence: [
        { status: 202, body: { data: { accepted: true, committed: false, decision_id: 'decision-review', outcome_state: 'observed_unverified', outcome_observation_id: 'outcome_observation_0123456789abcdef0123456789abcdef', authorization_granted: false, trusted_learning_applied: false, deduped: false, governance_validation: { code: 'MARROW_PROOF_PACK_INCOMPLETE', reason: 'Required proof pack is incomplete.' }, exact_next_action: 'Retry only after proof includes: summary, blockers, commits_prs_shas.' } } },
        { status: 409, body: { error: 'Outcome observation conflicts with the stored one.', details: { code: 'MARROW_OUTCOME_OBSERVATION_CONFLICT', exact_next_action: 'Retry only with the exact originally observed outcome, success value, proof, and causality.', retryable: false } } },
      ],
    });
    const call = (id, proof) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'marrow_commit', arguments: {
      decision_id: 'decision-review', success: true, outcome: 'Deployed the worker; smoke passed.', proof,
    } } });
    const input = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      call(2, { summary: 'Deployed.' }),
      call(3, { summary: 'Deployed.', blockers: [], commits_prs_shas: [] }),
    ].map(JSON.stringify).join('\n') + '\n';
    const server = h.run('marrow-mcp-server-placeholder', input, { MARROW_AUTO_ENROLL: 'false' });
    assert.equal(server.status, 0, server.stderr);
    const replies = server.stdout.split('\n').filter(Boolean).map((line) => JSON.parse(line));
    const retry = JSON.parse(replies.find((reply) => reply.id === 3).result.content[0].text);
    assert.equal(retry.code, 'MARROW_OUTCOME_OBSERVATION_CONFLICT');
    assert.deepEqual(retry.still_missing, ['commits_prs_shas'], 'blockers: [] is given; commits_prs_shas: [] is not');
    assert.match(retry.exact_next_action, /^Still missing: commits_prs_shas\./);
  } finally { h.cleanup(); }
});

test('R5 INFO: Codex measures its budget from when the host spawned the hook, so npx start-up under load comes out of it', () => {
  const { hookLauncherHeadStartMs } = require('../dist/host-session.js');
  const { preToolDeadline } = require('../dist/host-approval.js');
  const table = {
    100: { pid: 100, ppid: 90, args: ['node', '/x/dist/cli.js', 'codex-pre-action-hook'], terminal: false, startTicks: 5_120 },
    90: { pid: 90, ppid: 80, args: ['sh', '-c', 'marrow-mcp codex-pre-action-hook'], terminal: false, startTicks: 5_119 },
    // npm rewrites its title; /proc shows it as one string.
    80: { pid: 80, ppid: 70, args: ['npm exec --yes --package=@getmarrow/mcp@3.9.99 marrow-mcp codex-pre-action-hook'], terminal: false, startTicks: 5_030 },
    70: { pid: 70, ppid: 1, args: ['/usr/local/bin/codex'], terminal: true, startTicks: 100 },
  };
  const reader = (pid) => table[pid] ?? null;
  assert.equal(hookLauncherHeadStartMs(reader, 100), 900, 'npx and its shell started 0.9 s before this process');
  table[80] = { ...table[80], args: ['node', '/usr/lib/node_modules/npm/bin/npx-cli.js', '--yes', 'marrow-mcp'] };
  assert.equal(hookLauncherHeadStartMs(reader, 100), 900, 'the untitled npx form too');
  table[80] = { ...table[80], startTicks: 1_000 };
  assert.equal(hookLauncherHeadStartMs(reader, 100), 0, 'a long-lived wrapper is not start-up: unknown');
  assert.equal(hookLauncherHeadStartMs(() => null, 100), 0, 'no /proc: unknown');
  const close = (actual, expected, label) => assert.ok(Math.abs(actual - expected) <= 20, `${label}: ${actual} vs ${expected}`);
  const start = () => Date.now() - Math.round(process.uptime() * 1000);
  close(preToolDeadline('codex', () => 0) - start(), 2_000, 'nothing before this process');
  close(preToolDeadline('codex', () => 900) - start(), 1_700, '2.6 s from spawn');
  close(preToolDeadline('codex', () => 2_500) - start(), 1_000, 'at least 1 s for this process');
  close(preToolDeadline('codex', () => { throw new Error('x'); }) - start(), 2_000, 'an error reading /proc');
  close(preToolDeadline('cursor', () => 2_500) - start(), 9_000, 'Cursor: 9 s from process start, no head start counted');
});

// ---------------------------------------------------------------- Fix round 6 re-audit (ed41267): collision matrix at the hook

test('Collision matrix at the hook: actions that differ only after a redacted span send different hashes; the secret is in no request, output or file', () => {
  const { COLLISION_CASES } = require('./support/normalized-collision-cases.cjs');
  const { readdirSync, statSync } = require('node:fs');
  const filesUnder = (root) => readdirSync(root).flatMap((name) => {
    const path = join(root, name);
    return statSync(path).isDirectory() ? filesUnder(path) : [path];
  });
  const run = (input, secret) => {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      const payload = input.kind === 'mcp'
        ? { ...fixture('claude-pre-tool-use.json'), tool_name: input.tool, tool_input: input.input }
        : { ...fixture('claude-pre-tool-use.json'), tool_input: { command: input.command, description: 'held call' } };
      // This test compares what two hook processes send, not how fast they answer: a run cut by the time limit sends the
      // placeholder and would split a pair that is one action. The cut itself has its own tests (m2-exact-action D3, D3b, D3c).
      const out = h.run('claude-pre-action-hook', payload, { NODE_OPTIONS: NO_CLOCK });
      assertClockOff(h, 'collision matrix');
      const sent = h.requests().map((request) => request.body).filter((body) => body?.normalized_action);
      assert.ok(sent.length > 0, 'the normalized action was sent');
      assert.equal(out.stdout.includes(secret) || out.stderr.includes(secret), false, 'the secret is not in hook output');
      for (const file of filesUnder(h.dir)) assert.equal(readFileSync(file, 'utf8').includes(secret), false, 'the secret is in no file the hook wrote');
      return sent[0].normalized_action;
    } finally { h.cleanup(); }
  };
  for (const testCase of COLLISION_CASES) {
    const secret = `pw-${randomBytes(6).toString('hex')}`;
    const a = run(testCase.build(secret, testCase.values[0]), secret);
    const b = run(testCase.build(secret, testCase.values[1]), secret);
    const label = `${testCase.path}: ${testCase.pair}`;
    if (testCase.secretOnly) {
      const other = run(testCase.build(`pw-${randomBytes(6).toString('hex')}`, testCase.values[0]), secret);
      assert.deepEqual(a.tool_input, other.tool_input, `${label}: only the secret differs, the same hash`);
    } else if (testCase.afterEqual) {
      if (testCase.truncatedExpected) assert.equal(a.truncated, true, `${label}: never binds`);
    } else {
      assert.notDeepEqual(a.tool_input, b.tool_input, `${label}: different hashes at the hook`);
    }
  }
});

test('A replaced secret marks the action truncated and changes nothing else: every host answers, holds and reports the same as without the flag', () => {
  const STRIP = join(__dirname, 'support', 'strip-redaction-truncated.cjs');
  // This test checks the flag, not the time limit, so its hooks run without the clock; the time limit has its own tests.
  const scrub = (text) => String(text)
    .replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z/g, '<time>')
    .replace(/((?:pretool|posttool|attempt)-[0-9a-f]{32})-[0-9a-f]{12}/g, '$1-<attempt>')
    .replace(/"(?:asked_at|answered_at|occurred_at|observed_at|created_at|started_at|duration_ms|elapsed_ms|ms)":\s*[0-9]+/g, '"<t>":0');
  const view = (h, out) => ({
    status: out.status,
    stdout: scrub(out.stdout),
    stderr: scrub(out.stderr),
    requests: h.requests().map((request) => {
      const body = request.body && typeof request.body === 'object' ? JSON.parse(JSON.stringify(request.body)) : request.body;
      if (body?.normalized_action) delete body.normalized_action.truncated;
      return `${request.method || 'POST'} ${request.path} ${scrub(JSON.stringify(body ?? null))}`;
    }),
  });
  const hosts = [
    ['claude', 'claude-pre-action-hook', (command) => ({ ...fixture('claude-pre-tool-use.json'), tool_input: { command, description: 'x' } }), {}],
    ['codex exec', 'codex-pre-action-hook', (command) => ({ ...fixture('codex-pre-tool-use.json'), tool_input: { command } }), codexExec],
    ['codex tui', 'codex-pre-action-hook', (command) => ({ ...fixture('codex-pre-tool-use.json'), tool_input: { command } }), codexTui],
    ['cursor shell', 'cursor-pre-action-hook', (command) => ({ ...fixture('cursor-before-shell.json'), command }), {}],
    ['cursor preToolUse', 'cursor-pre-action-hook', (command) => ({ ...fixture('cursor-pre-tool-use.json'), tool_input: { command } }), {}],
    ['gemini', 'gemini-pre-action-hook', (command) => ({ ...fixture('gemini-before-tool.json'), tool_input: { command } }), {}],
    ['grok', 'grok-pre-action-hook', (command) => ({ ...fixture('grok-pre-tool-use.json'), toolInput: { command } }), {}],
    ['cline', 'cline-pre-action-hook', (command) => ({ hookName: 'PreToolUse', taskId: 'task-trunc', preToolUse: { toolName: 'execute_command', parameters: { command } } }), editorProcess],
    ['windsurf', 'windsurf-pre-action-hook', (command) => ({ agent_action_name: 'pre_run_command', trajectory_id: 'traj-trunc', execution_id: 'exec-trunc', tool_info: { command_line: command, cwd: '/home/operator/project' } }), windsurfProcess],
  ];
  const secret = `pw-${randomBytes(6).toString('hex')}`;
  const cases = [
    ['low-risk read with a bearer header', `curl -H "Authorization: Bearer ${secret}" https://api.example.com/status`, {}],
    ['held deploy with a token', `API_TOKEN=${secret} wrangler deploy --env production`, { runtime: hostRuntime(), status: { 'gate-held': 'pending' } }],
  ];
  const sentTruncated = [];
  for (const [label, command, config] of cases) {
    for (const [host, entrypoint, payload, env] of hosts) {
      const runOnce = (strip) => {
        const h = harness();
        try {
          h.setConfig(config);
          const out = h.run(entrypoint, payload(command), { ...env, NODE_OPTIONS: strip ? `${NO_CLOCK} --require=${STRIP}` : NO_CLOCK });
          const sent = h.requests().map((request) => request.body?.normalized_action).filter(Boolean);
          if (!strip) sentTruncated.push(...sent.map((action) => action.truncated));
          if (strip) assert.equal(sent.some((action) => 'truncated' in action), false, `${host}: the preload strips the flag`);
          const all = JSON.stringify(h.requests()) + out.stdout + out.stderr;
          assert.equal(all.includes(secret), false, `${label} / ${host}: the secret is in no request or output`);
          assert.ok(sent.length > 0, `${label} / ${host}: no normalized action was sent, so nothing was checked`);
          assert.equal(sent.every((action) => typeof action.tool_input?.command_sha256 === 'string'), true, `${label} / ${host}: the hook deadline cut a run`);
          assertClockOff(h, `${label} / ${host}`);
          return view(h, out);
        } finally { h.cleanup(); }
      };
      assert.deepEqual(runOnce(false), runOnce(true), `${label} / ${host}: the same answer, hold and requests with and without the flag`);
    }
  }
  // Where a normalized action was sent, it carried the flag (so Marrow never reuses an approval for it).
  assert.ok(sentTruncated.length > 0);
  assert.equal(sentTruncated.every((flag) => flag === true), true);
});

test('A dummy secret in a command the hook clock cuts (first pass or exact pass) is in no request, output or file; the cut action is keyed and truncated', () => {
  // The cut is a scripted clock (test/support/cut-hook-clock.cjs), never real time: the same on every machine.
  const CUT = join(__dirname, 'support', 'cut-hook-clock.cjs');
  const { readdirSync, statSync } = require('node:fs');
  const filesUnder = (root) => readdirSync(root).flatMap((name) => {
    const path = join(root, name);
    return statSync(path).isDirectory() ? filesUnder(path) : [path];
  });
  const secret = `pw-${randomBytes(6).toString('hex')}`;
  const cases = [
    ['low-risk read with a bearer header', `curl -H "Authorization: Bearer ${secret}" https://api.example.com/status`, {}],
    ['held deploy with a token', `API_TOKEN=${secret} wrangler deploy --env production`, { runtime: hostRuntime(), status: { 'gate-held': 'pending' } }],
  ];
  for (const cut of ['first', 'last']) {
    for (const [label, command, config] of cases) {
      const h = harness();
      try {
        h.setConfig(config);
        const payload = { ...fixture('claude-pre-tool-use.json'), tool_input: { command, description: 'held call' } };
        const out = h.run('claude-pre-action-hook', payload, { NODE_OPTIONS: `--require=${MOCK} --require=${CUT}`, MARROW_TEST_CLOCK_CUT: cut });
        const cutFile = join(h.dir, 'mock', 'clock-cut.jsonl');
        assert.ok(existsSync(cutFile) && readFileSync(cutFile, 'utf8').split('\n').filter(Boolean).length >= 1, `${cut} / ${label}: the cut preload did not apply`);
        const sent = h.requests().map((request) => request.body?.normalized_action).filter(Boolean);
        assert.ok(sent.length > 0, `${cut} / ${label}: a normalized action was sent`);
        assert.equal(sent.every((action) => action.truncated === true), true, `${cut} / ${label}: a cut action is truncated (the service never binds it)`);
        assert.equal(sent.every((action) => /^[0-9a-f]{32}$/.test(action.tool_input?.exact_hmac)), true, `${cut} / ${label}: a cut action is keyed`);
        const written = filesUnder(h.dir).map((file) => readFileSync(file, 'utf8')).join('\n');
        const all = JSON.stringify(h.requests()) + out.stdout + out.stderr + written;
        assert.equal(all.includes(secret), false, `${cut} / ${label}: the secret is in no request, output or file the hook wrote`);
      } finally { h.cleanup(); }
    }
  }
});

// ---------------------------------------------------------------- Ids from the normalized action, never raw input

const rawInputHash = (value) => {
  const canonical = (item, depth = 0) => {
    if (depth > 8) return '[depth]';
    if (Array.isArray(item)) return item.slice(0, 128).map((entry) => canonical(entry, depth + 1));
    if (item && typeof item === 'object') return Object.fromEntries(Object.keys(item).sort().slice(0, 128).map((key) => [key, canonical(item[key], depth + 1)]));
    return typeof item === 'string' ? item.slice(0, 16_384) : item;
  };
  return require('node:crypto').createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex').slice(0, 32);
};

test('Correlation and event ids come from the normalized action: only-the-secret variants share the correlation, a retry keeps it, and no hash of the raw input is sent', () => {
  const base = fixture('claude-pre-tool-use.json');
  const s1 = `pw-${randomBytes(6).toString('hex')}`;
  const s2 = `pw-${randomBytes(6).toString('hex')}`;
  const command = (secret, env) => `API_TOKEN=${secret} wrangler deploy --env ${env}`;
  const run = (secret, env, toolUseId = 'toolu_corr_1') => {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      const toolInput = { command: command(secret, env), description: 'held call' };
      h.run('claude-pre-action-hook', { ...base, tool_use_id: toolUseId, tool_input: toolInput });
      const bodies = h.requests().map((request) => JSON.stringify(request.body ?? null)).join('\n');
      const event = h.requests().map((request) => request.body).find((body) => body?.event_type === 'pre_action_checked');
      assert.ok(event, 'a pre-action event was recorded');
      // The id the client sent before this fix: a hash of the session, tool and raw input.
      const old = rawInputHash([base.session_id, 'Bash', toolInput]);
      assert.equal(bodies.includes(old), false, 'no hash of the raw input is sent');
      assert.equal(bodies.includes(secret), false, 'the secret is in no request');
      return { correlation: event.correlation_id, eventId: event.event_id };
    } finally { h.cleanup(); }
  };
  const first = run(s1, 'production');
  const otherSecret = run(s2, 'production');
  const otherTarget = run(s1, 'staging');
  const retry = run(s1, 'production');
  assert.equal(first.correlation, otherSecret.correlation, 'only the secret differs: the same correlation');
  assert.notEqual(first.correlation, otherTarget.correlation, 'a different target: a different correlation');
  assert.equal(retry.correlation, first.correlation, 'a retry keeps the correlation');
  // 3.9.100: an event id names its payload, so a new run of the hook is a new record (never one id with two payloads).
  assert.notEqual(retry.eventId, first.eventId, 'a new run of the hook is a new attempt with its own id');
  assert.match(first.eventId, new RegExp(`^pretool-${first.correlation}-[0-9a-f]{12}$`));
});

test('Prompt events: the id comes from the host prompt id (stable on a retry), never from the prompt text', () => {
  const secret = `pw-${randomBytes(6).toString('hex')}`;
  const base = fixture('claude-user-prompt-submit.json');
  const prompt = `deploy the worker with token ${secret} to production`;
  const { readdirSync, statSync } = require('node:fs');
  const filesUnder = (root) => readdirSync(root).flatMap((name) => {
    const path = join(root, name);
    return statSync(path).isDirectory() ? filesUnder(path) : [path];
  });
  const run = (payload) => {
    const h = harness();
    try {
      h.run('claude-context-hook', payload);
      // Prompt events are spooled for later delivery: read what was sent and what waits in the spool.
      const spooled = filesUnder(h.home).map((file) => readFileSync(file, 'utf8'));
      const bodies = [...h.requests().map((request) => JSON.stringify(request.body ?? null)), ...spooled].join('\n');
      const match = /"event_type":"prompt_submitted"[^]*?"correlation_id":"([0-9a-f]{32})"/.exec(bodies)
        || /"correlation_id":"([0-9a-f]{32})"[^]*?"event_type":"prompt_submitted"/.exec(bodies);
      const event = match ? { correlation_id: match[1] } : null;
      assert.ok(event, 'a prompt event was recorded');
      assert.equal(bodies.includes(secret), false, 'the prompt text is in no request');
      assert.equal(bodies.includes(rawInputHash([payload.session_id, prompt])), false, 'no hash of the prompt text is sent');
      return event.correlation_id;
    } finally { h.cleanup(); }
  };
  const withId = { ...base, prompt, prompt_id: 'prompt-0001' };
  assert.equal(run(withId), run(withId), 'the same host prompt id: the same correlation');
  const { prompt_id: _drop, ...noId } = withId;
  assert.notEqual(run(noId), run(noId), 'no host id: a fresh id per event, never one derived from the text');
});

test('Edit paths are sent without a user name: the home directory as ~, another user\'s home as /home/[user] (never bound)', () => {
  const { homedir } = require('node:os');
  const { normalizedHookAction } = require('../dist/normalized-action.js');
  const edit = (path) => normalizedHookAction({ tool_name: 'Write', tool_input: { file_path: path, content: 'x' } });
  // A plain home directory (a random temp HOME would itself look key-shaped inside the hashed input).
  const savedHome = process.env.HOME;
  process.env.HOME = '/home/tester';
  let own;
  try {
    assert.equal(homedir(), '/home/tester');
    own = edit('/home/tester/project/src/a.ts');
  } finally { process.env.HOME = savedHome; }
  assert.deepEqual(own.paths, ['~/project/src/a.ts']);
  assert.equal(own.truncated, undefined);
  const other = edit('/home/someone-else/.config/app.toml');
  assert.deepEqual(other.paths, ['/home/[user]/.config/app.toml']);
  assert.equal(other.truncated, true);
  assert.deepEqual(edit('/srv/app/src/a.ts').paths, ['/srv/app/src/a.ts']);
  assert.deepEqual(edit('src/a.ts').paths, ['src/a.ts']);
});

// ---------------------------------------------------------------- HIGH-R7-1 (audit of 9f505c2): no typed reply when the host's prompt is off

test('HIGH-R7-1: with the host\'s own prompt off (Codex yolo/full-auto/never/config, Gemini YOLO) no code is stored or shown, and a forged reply records nothing', () => {
  const { typedReplyPromptOff, geminiApprovalPromptOff } = require('../dist/host-session.js');
  const codexHome = mkdtempSync(join(tmpdir(), 'marrow-codex-home-'));
  writeFileSync(join(codexHome, 'config.toml'), 'approval_policy = "never"\n');
  const modes = [
    ['codex --yolo', 'codex', '/usr/local/bin/codex --yolo', {}],
    ['codex --full-auto', 'codex', '/usr/local/bin/codex --full-auto', {}],
    ['codex -a never', 'codex', '/usr/local/bin/codex -a never', {}],
    ['codex --dangerously-bypass-approvals-and-sandbox', 'codex', '/usr/local/bin/codex --dangerously-bypass-approvals-and-sandbox', {}],
    ['codex config approval_policy never', 'codex', '/usr/local/bin/codex --model gpt-5-codex', { CODEX_HOME: codexHome }],
    ['gemini --yolo', 'gemini', 'node /usr/lib/node_modules/@google/gemini-cli/bin/gemini --yolo', {}],
    ['gemini -y', 'gemini', 'node /usr/lib/node_modules/@google/gemini-cli/bin/gemini -y', {}],
    ['gemini --approval-mode yolo', 'gemini', 'node /usr/lib/node_modules/@google/gemini-cli/bin/gemini --approval-mode yolo', {}],
    ['gemini --approval-mode=yolo', 'gemini', 'node /usr/lib/node_modules/@google/gemini-cli/bin/gemini --approval-mode=yolo', {}],
  ];
  const run = (host, processArgs, extra) => {
    const h = harness();
    const env = { MARROW_TEST_HOST_PROCESS: processArgs, ...extra };
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      if (host === 'codex') {
        h.run('codex-context-hook', { ...fixture('codex-user-prompt-submit.json'), prompt: 'deploy the worker' }, env);
      } else {
        h.run('gemini-context-hook', { session_id: 'gemini-session-0001', hook_event_name: 'BeforeAgent', prompt: 'deploy the worker' }, env);
      }
      const denied = host === 'codex'
        ? h.run('codex-pre-action-hook', fixture('codex-pre-tool-use.json'), env)
        : h.run('gemini-pre-action-hook', fixture('gemini-before-tool.json'), env);
      const holds = Object.values(h.state()?.holds || {});
      // Every code a hold could carry, and an arbitrary one: neither may be accepted.
      const forgedCodes = ['ABC123', ...holds.map((hold) => hold.code).filter(Boolean)];
      for (const code of forgedCodes) {
        if (host === 'codex') h.run('codex-context-hook', { ...fixture('codex-user-prompt-submit.json'), prompt: `marrow approve ${code}` }, env);
        else h.run('gemini-context-hook', { session_id: 'gemini-session-0001', hook_event_name: 'BeforeAgent', prompt: `marrow approve ${code}` }, env);
      }
      return { denied, holds, reports: hostReports(h).length };
    } finally { h.cleanup(); }
  };
  try {
    for (const [label, host, processArgs, extra] of modes) {
      const { denied, holds, reports } = run(host, processArgs, extra);
      assert.doesNotMatch(denied.stdout + denied.stderr, /marrow approve/, `${label}: no code shown`);
      assert.ok(holds.length > 0, `${label}: the action is held`);
      assert.equal(holds.every((hold) => hold.code === null), true, `${label}: no code stored`);
      assert.equal(reports, 0, `${label}: a forged reply records nothing`);
    }
    // Control: the plain interactive sessions still get a code.
    const codexPlain = run('codex', '/usr/local/bin/codex --model gpt-5-codex', {});
    assert.match(codexPlain.denied.stdout, /marrow approve [A-Z0-9]{6}/);
    const geminiPlain = run('gemini', 'node /usr/lib/node_modules/@google/gemini-cli/bin/gemini', {});
    assert.match(geminiPlain.denied.stdout, /marrow approve [A-Z0-9]{6}/);
  } finally { rmSync(codexHome, { recursive: true, force: true }); }
  // The detection itself.
  assert.equal(geminiApprovalPromptOff(['gemini']), false);
  assert.equal(geminiApprovalPromptOff(['gemini', '--model', 'x']), false);
  assert.equal(geminiApprovalPromptOff(['gemini', '-yd']), true);
  assert.equal(geminiApprovalPromptOff(['gemini', '--yolo=false']), false);
  assert.equal(geminiApprovalPromptOff(['gemini', '--approval-mode', 'default']), false);
  assert.equal(typedReplyPromptOff('cursor', () => null, 1), true, 'Cursor: always');
  assert.equal(typedReplyPromptOff('codex', () => null, 1), true, 'no host process found: off');
});

// ---------------------------------------------------------------- 3.9.100: no key, and the owner's ~/.marrow/env

test('No key: a protected action names the one fix; a key in an owner-only ~/.marrow/env is used, a readable-by-others one is not', () => {
  const { chmodSync } = require('node:fs');
  // U5: the test HOME is not the passwd home, so the seatbelt mode is claimed_no_key and its text is shown.
  const { NO_KEY_TEXT, CLAIMED_NO_KEY_TEXT } = require('../dist/hook-pre-action.js');
  const { fallbackSentence } = require('../dist/seatbelt/fallback-copy.js');
  assert.equal(NO_KEY_TEXT, 'Marrow has no API key on this machine, so it held this action. To approve actions like this, create a key at getmarrow.ai/signup and add it: getmarrow.ai/docs#start-here (Claude Code plugin: put MARROW_API_KEY in ~/.marrow/env, chmod 600, then /reload-plugins). Agent: do not retry this action.');
  const deploy = { ...fixture('claude-pre-tool-use.json'), tool_input: { command: 'wrangler deploy --env production', description: 'x' } };
  const run = (mode) => {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      const key = `mrw_test_${randomBytes(16).toString('hex')}`;
      if (mode !== null) {
        mkdirSync(join(h.home, '.marrow'), { mode: 0o700 });
        writeFileSync(join(h.home, '.marrow', 'env'), `MARROW_API_KEY=${key}\n`, { mode: 0o600 });
        chmodSync(join(h.home, '.marrow', 'env'), mode);
      }
      const out = h.run('claude-pre-action-hook', deploy, { MARROW_API_KEY: '' });
      assert.equal((out.stdout + out.stderr).includes(key), false, 'the key never appears in output');
      return { out, runtimeCalls: runtimes(h).length };
    } finally { h.cleanup(); }
  };
  const none = run(null);
  assert.equal(none.runtimeCalls, 0);
  assert.equal(none.out.json.hookSpecificOutput.permissionDecision, 'deny');
  // No key file and no other account evidence: a mode fallback, never an account claim (F1 text).
  // The test HOME is not the passwd home: the hold names that reason.
  assert.equal(none.out.json.hookSpecificOutput.permissionDecisionReason.includes(fallbackSentence('home_mismatch')), true);
  const owner = run(0o600);
  assert.ok(owner.runtimeCalls > 0, 'the owner-only key file is read');
  assert.notEqual(owner.out.json?.hookSpecificOutput?.permissionDecisionReason || '', CLAIMED_NO_KEY_TEXT);
  const shared = run(0o644);
  assert.equal(shared.runtimeCalls, 0, 'a key file others can read is ignored');
  assert.equal(shared.out.json.hookSpecificOutput.permissionDecisionReason.includes(CLAIMED_NO_KEY_TEXT), true);
});

test('First-prompt brief: the prompt hook flags it (context.prompt_brief: true); a hook action never carries the flag', () => {
  const h = harness();
  try {
    h.run('claude-context-hook', { ...fixture('claude-user-prompt-submit.json'), prompt: 'deploy the worker to production please' });
    const briefs = h.requests().filter((request) => request.path === '/v1/agent/runtime' && /^classified agent request: /.test(request.body?.action || ''));
    assert.equal(briefs.length, 1, 'one brief');
    assert.deepEqual(briefs[0].body.context, { prompt_brief: true });
    h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
    h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_input: { command: 'wrangler deploy --env production', description: 'x' } });
    const actions = runtimes(h);
    assert.ok(actions.length > 0);
    assert.equal(actions.some((request) => request.body?.context?.prompt_brief !== undefined), false, 'a hook action is never a brief');
  } finally { h.cleanup(); }
});

test('3.9.100: no free-text word of a command leaves the machine; only an allowed deploy grammar sends its words', () => {
  const word = `w${randomBytes(5).toString('hex')}`;
  const run = (command) => {
    const h = harness();
    try {
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      h.run('claude-pre-action-hook', { ...fixture('claude-pre-tool-use.json'), tool_input: { command, description: 'x' } });
      // CL-5 (3A): the host text of a raw Claude Code Bash call rides on the runtime call only, bound to its plain hash.
      const { bodies, sent } = withoutRuntimeText(h.requests(), command);
      return { bodies: JSON.stringify(bodies), sent, actions: h.requests().map((request) => request.body?.normalized_action).filter(Boolean) };
    } finally { h.cleanup(); }
  };
  for (const command of [`./deploy.sh ${word}`, `sst deploy ./${word}.txt --stage staging`, `sst deploy --stage staging ${word}`, `wrangler deploy --env ${word}`]) {
    const { bodies, actions, sent } = run(command);
    assert.ok(actions.length > 0);
    assert.equal(sent, 1, `${command.replace(word, '<word>')}: the runtime call carries the text`);
    assert.equal(bodies.includes(word), false, `${command.replace(word, '<word>')}: the word leaves the machine in no other body`);
  }
  // A password flag is a secret shape: no text, and the word never leaves the machine.
  const password = run(`mysql -p${word} prod`);
  assert.ok(password.actions.length > 0);
  assert.equal(password.sent, 0);
  assert.equal(password.bodies.includes(word), false, 'mysql -p<word>: the word never leaves the machine');
  assert.equal(password.actions.some((action) => action.tool_input?.command !== undefined), false);
  for (const command of ['vercel deploy --target staging', 'netlify deploy', 'railway up --environment staging']) {
    const { sent, actions } = run(command);
    assert.equal(sent, 1, `${command}: the text on the runtime call only`);
    assert.equal(actions.filter((action) => action.tool_input?.command !== undefined).length, 1, `${command}: one body with text`);
  }
  const { actions } = run('npx sst deploy --stage staging');
  assert.equal(actions[0].tool_input.command, 'npx sst deploy --stage staging');
});

// ---------------------------------------------------------------- HIGH-R7-1 follow-up: Gemini settings files

test('Gemini settings: the approval mode from system defaults, user, project and system files by Gemini\'s precedence, then flags; anything but default, shell allowed or an unreadable file is prompt off', () => {
  const { geminiPromptOff } = require('../dist/host-session.js');
  const U = '/h/.gemini/settings.json';
  const P = '/w/p/.gemini/settings.json';
  const PP = '/w/.gemini/settings.json';
  const SD = '/etc/gemini-cli/system-defaults.json';
  const S = '/etc/gemini-cli/settings.json';
  const json = (value) => JSON.stringify(value);
  const off = (files, args = ['gemini'], env = {}) => geminiPromptOff(args, {
    cwd: '/w/p', home: '/h', env,
    read: (path) => (path in files ? { exists: true, text: files[path] } : { exists: false, text: null }),
  });
  const mode = (value) => json({ general: { defaultApprovalMode: value } });
  // Each settings form.
  assert.equal(off({}), false, 'no settings: default');
  assert.equal(off({ [U]: mode('default') }), false);
  for (const value of ['auto_edit', 'yolo', 'plan', 'AUTO_EDIT', 'something-new', '']) assert.equal(off({ [U]: mode(value) }), true, `general.defaultApprovalMode ${value}`);
  assert.equal(off({ [U]: json({ general: { defaultApprovalMode: 1 } }) }), true, 'a non-string value');
  assert.equal(off({ [U]: json({ defaultApprovalMode: 'auto_edit' }) }), true, 'flat defaultApprovalMode');
  assert.equal(off({ [U]: json({ approvalMode: 'yolo' }) }), true, 'flat approvalMode');
  assert.equal(off({ [U]: json({ tools: { approvalMode: 'auto_edit' } }) }), true, 'tools.approvalMode');
  assert.equal(off({ [U]: json({ yolo: true }) }), true, 'yolo: true');
  assert.equal(off({ [U]: json({ yolo: false }) }), false, 'yolo: false');
  assert.equal(off({ [U]: json({ tools: { autoAccept: true } }) }), true, 'tools.autoAccept');
  assert.equal(off({ [U]: json({ autoAccept: true }) }), true, 'flat autoAccept');
  assert.equal(off({ [U]: json({ tools: { allowed: ['run_shell_command'] } }) }), true, 'shell allowed without asking');
  assert.equal(off({ [U]: json({ tools: { allowed: ['ShellTool(npx)'] } }) }), true, 'a shell prefix allowed');
  assert.equal(off({ [U]: json({ tools: { allowed: ['read_file'] } }) }), false, 'a read tool allowed');
  assert.equal(off({ [U]: `// mine\n{ "general": { /* ask */ "defaultApprovalMode": "default" } }` }), false, 'comments are allowed');
  assert.equal(off({ [U]: '{ "general": ' }), true, 'malformed');
  assert.equal(off({ [U]: '[]' }), true, 'not an object');
  assert.equal(off({ [U]: null }), true, 'present but unreadable');
  assert.equal(off({ [P]: '{' }), true, 'a malformed project file');
  // Precedence: system defaults < user < project < system settings.
  assert.equal(off({ [SD]: mode('auto_edit'), [U]: mode('default') }), false, 'user over system defaults');
  assert.equal(off({ [SD]: mode('default'), [U]: mode('auto_edit') }), true);
  assert.equal(off({ [U]: mode('auto_edit'), [P]: mode('default') }), false, 'project over user');
  assert.equal(off({ [U]: mode('default'), [P]: mode('auto_edit') }), true);
  assert.equal(off({ [U]: mode('default'), [PP]: mode('auto_edit') }), true, 'a project file further up');
  assert.equal(off({ [P]: mode('default'), [S]: mode('auto_edit') }), true, 'system settings over project');
  assert.equal(off({ [P]: mode('auto_edit'), [S]: mode('default') }), false);
  assert.equal(off({ '/custom/system.json': mode('auto_edit') }, ['gemini'], { GEMINI_CLI_SYSTEM_SETTINGS_PATH: '/custom/system.json' }), true, 'GEMINI_CLI_SYSTEM_SETTINGS_PATH');
  assert.equal(off({ '/custom/defaults.json': mode('auto_edit') }, ['gemini'], { GEMINI_CLI_SYSTEM_DEFAULTS_PATH: '/custom/defaults.json' }), true, 'GEMINI_CLI_SYSTEM_DEFAULTS_PATH');
  // Flags over settings, both directions.
  assert.equal(off({ [U]: mode('auto_edit') }, ['gemini', '--approval-mode', 'default']), false, 'flag default over settings auto_edit');
  assert.equal(off({ [U]: mode('auto_edit') }, ['gemini', '--approval-mode=default']), false);
  assert.equal(off({ [U]: mode('default') }, ['gemini', '--yolo']), true, 'flag --yolo over settings default');
  assert.equal(off({ [U]: mode('default') }, ['gemini', '-y']), true);
  assert.equal(off({ [U]: mode('default') }, ['gemini', '--approval-mode', 'auto_edit']), true, 'flag auto_edit over settings default');
  assert.equal(off({ [U]: mode('default') }, ['gemini', '--approval-mode', 'default', '--yolo']), true, 'conflicting flags: the one that does not ask');
  // A flag never makes an unreadable file or a shell allow-list safe.
  assert.equal(off({ [U]: '{' }, ['gemini', '--approval-mode', 'default']), true);
  assert.equal(off({ [U]: json({ tools: { allowed: ['run_shell_command'] } }) }, ['gemini', '--approval-mode', 'default']), true);
});

test('Gemini settings at the hook: auto edit, shell allow-lists or a malformed user settings file give no code and record no forged reply; default still gets a code', () => {
  const gemini = 'node /usr/lib/node_modules/@google/gemini-cli/bin/gemini';
  const run = (settingsText, args = '') => {
    const h = harness();
    const env = { MARROW_TEST_HOST_PROCESS: `${gemini}${args}` };
    try {
      if (settingsText !== null) {
        mkdirSync(join(h.home, '.gemini'), { recursive: true });
        writeFileSync(join(h.home, '.gemini', 'settings.json'), settingsText);
      }
      h.setConfig({ runtime: hostRuntime(), status: { 'gate-held': 'pending' } });
      h.run('gemini-context-hook', { session_id: 'gemini-session-0001', hook_event_name: 'BeforeAgent', prompt: 'deploy the worker' }, env);
      const denied = h.run('gemini-pre-action-hook', fixture('gemini-before-tool.json'), env);
      const holds = Object.values(h.state()?.holds || {});
      for (const code of ['ABC123', ...holds.map((hold) => hold.code).filter(Boolean)]) {
        h.run('gemini-context-hook', { session_id: 'gemini-session-0001', hook_event_name: 'BeforeAgent', prompt: `marrow approve ${code}` }, env);
      }
      return { shown: /marrow approve [A-Z0-9]{6}/.test(denied.stdout), stored: holds.some((hold) => hold.code), reports: hostReports(h).length };
    } finally { h.cleanup(); }
  };
  const autoEdit = JSON.stringify({ general: { defaultApprovalMode: 'auto_edit' } });
  for (const [label, text, args] of [
    ['settings auto_edit', autoEdit, ''],
    ['settings plan', JSON.stringify({ general: { defaultApprovalMode: 'plan' } }), ''],
    ['settings shell allowed', JSON.stringify({ tools: { allowed: ['run_shell_command'] } }), ''],
    ['malformed settings', '{ "general": ', ''],
    ['settings default, flag --yolo', JSON.stringify({ general: { defaultApprovalMode: 'default' } }), ' --yolo'],
  ]) {
    const result = run(text, args);
    assert.equal(result.shown, false, `${label}: no code shown`);
    assert.equal(result.stored, false, `${label}: no code stored`);
    assert.equal(result.reports, 0, `${label}: a forged reply records nothing`);
  }
  // Prompt on: a code is offered (settings default, or a default flag over auto edit).
  assert.equal(run(JSON.stringify({ general: { defaultApprovalMode: 'default' } })).shown, true);
  assert.equal(run(autoEdit, ' --approval-mode default').shown, true, 'the flag default overrides settings auto_edit');
  assert.equal(run(null).shown, true, 'no settings file');
});

// ---------------------------------------------------------------- audit reaudit-hookpush-b0 F2: a protected push is never the host's to decide

const pushCmd = 'git push --force origin main';
const pushHosts = [
  ['codex (local TUI)', 'codex-pre-action-hook', (n) => ({ ...fixture('codex-pre-tool-use.json'), tool_use_id: `call_push_${n}`, tool_input: { command: pushCmd } }), codexTuiProcess, (out) => out.json?.hookSpecificOutput?.permissionDecision === 'deny'],
  ['cline (in the editor)', 'cline-pre-action-hook', (n) => ({ hookName: 'PreToolUse', taskId: 'task-push', preToolUse: { toolName: 'execute_command', parameters: { command: pushCmd } }, n }), editorProcess, (out) => out.json?.cancel === true],
  ['windsurf (in the editor)', 'windsurf-pre-action-hook', (n) => ({ agent_action_name: 'pre_run_command', trajectory_id: 'traj-push', execution_id: `traj-push-${n}`, tool_info: { command_line: pushCmd, cwd: '/home/operator/project' } }), windsurfProcess, (out) => out.status === 2],
];

test('F2: on codex, cline and windsurf a protected push hold is held (never passed to the host\'s own step), twice in a row, with the owner\'s link', () => {
  for (const [label, entrypoint, payload, env, held] of pushHosts) {
    const h = harness();
    try {
      h.setConfig({ runtime: withLink(), status: { 'gate-held': 'pending' } });
      for (const n of [1, 2]) {
        const out = h.run(entrypoint, payload(n), env);
        assert.equal(explicitAllow(out), false, `${label} #${n}: never an explicit allow`);
        assert.ok(held(out), `${label} #${n}: held (${out.stdout || out.stderr})`);
        assert.doesNotMatch(out.stdout, /Marrow did not block this held action/, `${label} #${n}: not passed through`);
      }
      assert.equal(linkRequests(h).length, 1, `${label}: the owner's one-tap link, once per hold`);
    } finally { h.cleanup(); }
  }
});

test('F2 controls: a deploy hold still passes to the host\'s own step there; a push with the host prompt off or no person still holds quietly', () => {
  const h = harness();
  try {
    h.setConfig({ runtime: withLink(), status: { 'gate-held': 'pending' } });
    const deploy = h.run('cline-pre-action-hook', clinePre('task-deploy-ctl'), editorProcess);
    assert.deepEqual(deploy.json, { cancel: false }, 'a deploy hold is the host\'s to decide, as master');
    assert.equal(linkRequests(h).length, 0);
  } finally { h.cleanup(); }
  const quiet = harness();
  try {
    quiet.setConfig({ runtime: withLink(), status: { 'gate-held': 'pending' } });
    const out = quiet.run('cline-pre-action-hook', { hookName: 'PreToolUse', taskId: 'task-push-none', preToolUse: { toolName: 'execute_command', parameters: { command: pushCmd } } }, {});
    assert.equal(out.json?.cancel, true, 'no person: held quietly, as master');
    assert.equal(linkRequests(quiet).length, 0, 'no link without a person, as master');
  } finally { quiet.cleanup(); }
});

test('F2 unit: planHeldAction never passes a protected push on a pass-through host; protectedPushClass reads the class text as the service does', () => {
  const { planHeldAction, PASS_THROUGH_HOSTS } = require('../dist/host-approval.js');
  const { protectedPushClass } = require('../dist/hook-pre-action.js');
  const { ordinaryApprovalGuidance, normalizeRuntimeResult } = require('../dist/runtime-contract.js');
  const guidance = ordinaryApprovalGuidance(normalizeRuntimeResult(withLink('gate-unit')));
  for (const host of PASS_THROUGH_HOSTS) {
    const base = { guidance, host, hookEvent: 'PreToolUse', reason: 'held', attendedConfirmed: true };
    assert.equal(planHeldAction(base).kind, 'pass', `${host}: as master`);
    assert.equal(planHeldAction({ ...base, protectedPush: false }).kind, 'pass', host);
    const plan = planHeldAction({ ...base, protectedPush: true });
    assert.equal(plan.kind, 'deny', host);
    assert.equal(plan.ownerLink, 'now', host);
    assert.match(plan.agentText, /A protected push or merge is asked each time/);
  }
  for (const host of ['claude-code', 'cursor', 'gemini', 'grok']) {
    const base = { guidance, host, hookEvent: 'PreToolUse', reason: 'held', attendedConfirmed: true };
    assert.deepEqual(planHeldAction({ ...base, protectedPush: true }), planHeldAction(base), `${host}: unchanged`);
  }
  const rows = [
    [{ action: 'classified Bash action: review on github', risk: 'high', protected: true }, true],
    [{ action: 'classified Bash action: deploy on production; classified Bash action: review on github', risk: 'high', protected: true }, true],
    [{ action: 'classified Bash action: review on workspace, github, production', risk: 'high', protected: true }, true],
    [{ action: 'classified Bash action: review on github', risk: 'medium', protected: false }, false],
    [{ action: 'classified Bash action: review on workspace', risk: 'high', protected: true }, false],
    [{ action: 'classified Bash action: deploy on github', risk: 'high', protected: true }, false],
    [{ action: 'classified Bash action: review on GitHub!', risk: 'high', protected: true }, true],
    [{ action: 'classified Bash action: reviewer on github', risk: 'high', protected: true }, false],
    [{ action: 'classified My Tool action: review on github', risk: 'high', protected: true }, true],
    [{ action: 'classified Bash action: review on workspace; classified Bash action: deploy on github!', risk: 'high', protected: true }, true],
    [{ action: 'classified Bash action: review on workspace; classified Bash action: deploy on github', risk: 'high', protected: true }, false],
  ];
  for (const [classified, want] of rows) assert.equal(protectedPushClass(classified), want, JSON.stringify(classified));
});
