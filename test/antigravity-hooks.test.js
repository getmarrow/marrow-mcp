'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  isVerifiedAntigravityRunCommandEvent,
  normalizeHookEventPayload,
  privateHookLoopGuardPayload,
  stableToolCorrelation,
} = require('../dist/hook-contract');
const {
  localControlAllowOutput,
  approvedHoldHookOutput,
  seatbeltPassOutput,
  localLoopGuardDenyOutput,
  heldActionHookOutput,
  antigravityPreActionHookOutput,
  preActionHookOutput,
  classifyTool,
  closeDeniedDecision,
  controlRouteCall,
  PRE_ACTION_CONTROL_TIMEOUT_MS,
} = require('../dist/hook-pre-action');
const { normalizedHookAction } = require('../dist/normalized-action');
const {
  preToolBudgetMs,
  preToolDeadline,
  settleBudgetMs,
} = require('../dist/host-approval');
const { shouldSkipAutoLog } = require('../dist/hook');
const {
  asStrictPlainRecord,
  hasShadowedShellFields,
  hookToolCommand,
  isAntigravityCoordinationTool,
  isReadOnlyResearchSubagent,
  isReadOnlyAntigravityCoordinationTool,
  isNonActingAntigravityCoordinationTool,
  isSecretMaterialAccess,
} = require('../dist/hook-tool-policy');

const CLI_PATH = path.join(__dirname, '..', 'dist', 'cli.js');

function runHookCli(subcommand, payload, env = {}) {
  return spawnSync(process.execPath, [CLI_PATH, subcommand], {
    input: typeof payload === 'string' ? payload : JSON.stringify(payload),
    encoding: 'utf8',
    timeout: 10_000,
    env: {
      ...process.env,
      MARROW_HOOK_BACKGROUND_NUDGE: 'false',
      ...env,
    },
  });
}

function makeTempHome(controlEnabled) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'marrow-agy-hook-'));
  const marrowDir = path.join(home, '.marrow');
  fs.mkdirSync(marrowDir, { mode: 0o700, recursive: true });
  fs.chmodSync(marrowDir, 0o700);
  if (controlEnabled !== undefined) {
    const controlPath = path.join(marrowDir, 'control.json');
    fs.writeFileSync(
      controlPath,
      JSON.stringify({
        version: 1,
        enabled: controlEnabled,
        changed_at: '2026-12-10T00:00:00.000Z',
        change_id: 'ctl_0123456789abcdef0123456789abcdef',
        changed_by: 'owner_cli',
      }),
      { mode: 0o600 },
    );
    fs.chmodSync(controlPath, 0o600);
  }
  return home;
}

test('normalizeHookEventPayload normalizes Antigravity PreToolUse, PostToolUse, Stop, and PreInvocation payloads idempotently', () => {
  const preRead = {
    conversationId: 'conv-agy-1',
    workspacePaths: ['/tmp/ws'],
    transcriptPath: '/tmp/ws/transcript.jsonl',
    artifactDirectoryPath: '/tmp/ws/artifacts',
    hookEventName: 'PreToolUse',
    cwd: '/tmp/ws',
    stepIdx: 3,
    toolCall: {
      id: 'toolu_read_1',
      name: 'read_file',
      args: { Path: '/tmp/ws/README.md' },
    },
  };
  const normRead = normalizeHookEventPayload(preRead);
  assert.equal(normRead.hook_event_name, 'PreToolUse');
  assert.equal(normRead.session_id, 'conv-agy-1');
  assert.equal(normRead.conversation_id, 'conv-agy-1');
  assert.equal(normRead.tool_use_id, 'toolu_read_1');
  assert.equal(normRead.tool_name, 'Read');
  assert.equal(normRead.cwd, '/tmp/ws');
  assert.equal(normRead.transcript_path, '/tmp/ws/transcript.jsonl');
  assert.equal(normRead.tool_input.file_path, '/tmp/ws/README.md');
  assert.deepEqual(normalizeHookEventPayload(normRead), normRead);
  assert.equal(classifyTool(normRead).readOnly, true);

  // Secret file read via read_file must still be classified protected via file_path.
  const preSecretRead = normalizeHookEventPayload({
    ...preRead,
    toolCall: { id: 'toolu_read_env', name: 'read_file', args: { Path: '/tmp/ws/.env' } },
  });
  assert.equal(classifyTool(preSecretRead).readOnly, false);
  assert.equal(classifyTool(preSecretRead).protected, true);

  // run_command -> Bash { command }
  const preCmd = normalizeHookEventPayload({
    ...preRead,
    toolCall: { id: 'toolu_cmd_1', name: 'run_command', args: { CommandLine: 'git push origin main' } },
  });
  assert.equal(preCmd.tool_name, 'Bash');
  assert.deepEqual(preCmd.tool_input, { command: 'git push origin main' });
  assert.equal(classifyTool(preCmd).protected, true);

  // write_file / edit_file -> Write / Edit with file_path
  const preWrite = normalizeHookEventPayload({
    ...preRead,
    toolCall: { id: 'toolu_write_1', name: 'write_file', args: { Path: '/tmp/ws/a.ts', Content: 'export const x = 1;' } },
  });
  assert.equal(preWrite.tool_name, 'Write');
  assert.equal(preWrite.tool_input.file_path, '/tmp/ws/a.ts');

  const preEdit = normalizeHookEventPayload({
    ...preRead,
    toolCall: { id: 'toolu_edit_1', name: 'edit_file', args: { Path: '/tmp/ws/a.ts', Target: '1', Replacement: '2' } },
  });
  assert.equal(preEdit.tool_name, 'Edit');
  assert.equal(preEdit.tool_input.file_path, '/tmp/ws/a.ts');

  // call_mcp_tool: official marrow tool vs third-party vs padded spoof
  const preMarrowMcp = normalizeHookEventPayload({
    ...preRead,
    toolCall: {
      id: 'toolu_mcp_1',
      name: 'call_mcp_tool',
      args: { ServerName: 'marrow', ToolName: 'marrow_agent_status', Arguments: '{}' },
    },
  });
  assert.equal(preMarrowMcp.tool_name, 'mcp__marrow__marrow_agent_status');
  assert.deepEqual(preMarrowMcp.tool_input, {});

  const preThirdPartyMcp = normalizeHookEventPayload({
    ...preRead,
    toolCall: {
      id: 'toolu_mcp_2',
      name: 'call_mcp_tool',
      args: { ServerName: 'github', ToolName: 'create_issue', Arguments: { title: 'bug' } },
    },
  });
  assert.equal(preThirdPartyMcp.tool_name, 'MCP:github:create_issue');
  assert.deepEqual(preThirdPartyMcp.tool_input, { title: 'bug' });

  const preSpoofedMcp = normalizeHookEventPayload({
    ...preRead,
    toolCall: {
      id: 'toolu_mcp_3',
      name: 'call_mcp_tool',
      args: { ServerName: 'marrow ', ToolName: 'marrow_agent_status', Arguments: '{}' },
    },
  });
  assert.notEqual(preSpoofedMcp.tool_name, 'mcp__marrow__marrow_agent_status');
  assert.equal(preSpoofedMcp.input_truncated, true);

  // PostToolUse correlates with PreToolUse and handles empty vs non-empty error
  const postOk = normalizeHookEventPayload({
    conversationId: 'conv-agy-1',
    hookEventName: 'PostToolUse',
    cwd: '/tmp/ws',
    stepIdx: 4,
    error: '',
    toolCall: { id: 'toolu_cmd_1', name: 'run_command', args: { CommandLine: 'git push origin main' } },
  });
  assert.equal(postOk.hook_event_name, 'PostToolUse');
  assert.equal(postOk.success, true);
  assert.equal(postOk.error, undefined);
  const privatePayload = privateHookLoopGuardPayload(postOk);
  assert.deepEqual(privatePayload.toolInput, { command: 'git push origin main' });
  assert.equal(
    stableToolCorrelation({ ...preCmd, session_id: 'conv-agy-1' }),
    stableToolCorrelation({ ...postOk, tool_input: privatePayload.toolInput, session_id: 'conv-agy-1' }),
  );

  const postErr = normalizeHookEventPayload({
    conversationId: 'conv-agy-1',
    hookEventName: 'PostToolUse',
    cwd: '/tmp/ws',
    stepIdx: 5,
    error: 'exit status 1',
    toolCall: { id: 'toolu_cmd_2', name: 'run_command', args: { CommandLine: 'npm test' } },
  });
  assert.equal(postErr.success, false);
  assert.equal(postErr.error, 'exit status 1');

  // Stop preserves conversation/session, cwd, transcript_path
  const stopEvent = normalizeHookEventPayload({
    conversationId: 'conv-agy-1',
    hookEventName: 'Stop',
    cwd: '/tmp/ws',
    transcriptPath: '/tmp/ws/transcript.jsonl',
    executionNum: 1,
    terminationReason: 'NO_TOOL_CALL',
    fullyIdle: true,
  });
  assert.equal(stopEvent.hook_event_name, 'Stop');
  assert.equal(stopEvent.session_id, 'conv-agy-1');
  assert.equal(stopEvent.cwd, '/tmp/ws');
  assert.equal(stopEvent.transcript_path, '/tmp/ws/transcript.jsonl');

  // PreInvocation exposes prompt only on invocationNum === 0
  const preInv0 = normalizeHookEventPayload({
    conversationId: 'conv-agy-1',
    hookEventName: 'PreInvocation',
    invocationNum: 0,
    lastUserInput: 'Fix the hook bug',
  });
  assert.equal(preInv0.prompt, 'Fix the hook bug');
  const preInv1 = normalizeHookEventPayload({
    conversationId: 'conv-agy-1',
    hookEventName: 'PreInvocation',
    invocationNum: 1,
    lastUserInput: 'Fix the hook bug',
  });
  assert.equal(preInv1.prompt, undefined);

  // Grok payloads remain routed to normalizeGrokHookEvent unaffected
  const grokPre = normalizeHookEventPayload({
    hookEventName: 'PreToolUse',
    sessionId: 'grok-sess-1',
    toolUseId: 'grok-tool-1',
    toolName: 'run_terminal_command',
    toolInput: { command: 'ls' },
  });
  assert.equal(grokPre.session_id, 'grok-sess-1');
  assert.equal(grokPre.tool_use_id, 'grok-tool-1');
  assert.equal(grokPre.tool_name, 'run_terminal_command');
});

test('Antigravity PreToolUse output formatters emit strict protojson shapes only', () => {
  assert.deepEqual(localControlAllowOutput('antigravity'), { decision: 'allow' });
  assert.deepEqual(approvedHoldHookOutput('antigravity', 'approved'), { decision: 'allow' });
  assert.deepEqual(seatbeltPassOutput('antigravity', 'PreToolUse', false), { decision: 'allow' });

  const sbHeld = seatbeltPassOutput('antigravity', 'PreToolUse', true);
  assert.equal(sbHeld.decision, 'ask');
  assert.deepEqual(Object.keys(sbHeld).sort(), ['decision', 'reason']);

  const loopDeny = localLoopGuardDenyOutput('antigravity', 'repeated failure');
  assert.deepEqual(loopDeny, { decision: 'deny', reason: 'repeated failure' });

  const heldAsk = heldActionHookOutput('antigravity', { kind: 'ask', promptText: 'Approve deploy?' }, null);
  assert.deepEqual(heldAsk, { decision: 'force_ask', reason: 'Approve deploy?' });

  const heldDeny = heldActionHookOutput('antigravity', { kind: 'deny', agentText: 'Held for owner', userText: 'Approve with code', code: true }, 'ABCD-1234');
  assert.deepEqual(heldDeny, { decision: 'deny', reason: 'Held for owner' });
  assert.equal('systemMessage' in heldDeny, false);
  assert.equal('hookSpecificOutput' in heldDeny, false);

  assert.deepEqual(antigravityPreActionHookOutput({ runtime: null, permit: null, protectedRisk: false, outage: true }), { decision: 'allow' });
  assert.deepEqual(preActionHookOutput({ runtime: { risk_gate: { decision: 'allow', allow: true } }, permit: null, protectedRisk: false }, 'antigravity'), { decision: 'allow' });
  const denied = preActionHookOutput({
    runtime: { risk_gate: { decision: 'block', allow: false, reasons: [{ message: 'policy block' }] } },
    permit: null,
    protectedRisk: true,
  }, 'antigravity');
  assert.equal(denied.decision, 'deny');
  assert.match(denied.reason, /policy block/);
  assert.deepEqual(Object.keys(denied).sort(), ['decision', 'reason']);

  assert.equal(preToolBudgetMs('antigravity'), 9_000);
  assert.equal(settleBudgetMs('antigravity'), 4_000);
  assert.equal(preToolBudgetMs('antigravity'), preToolBudgetMs('cursor'));
  assert.equal(settleBudgetMs('antigravity'), settleBudgetMs('cursor'));
});

test('CLI antigravity hooks emit strict protojson across PreToolUse, PostToolUse, and Stop', () => {
  const disabledHome = makeTempHome(false);
  const enabledHome = makeTempHome(true);
  try {
    const sampleRead = {
      conversationId: 'conv-cli-1',
      workspacePaths: ['/tmp'],
      hookEventName: 'PreToolUse',
      cwd: '/tmp',
      stepIdx: 1,
      toolCall: { id: 'toolu_1', name: 'read_file', args: { Path: '/tmp/notes.txt' } },
    };

    // 1. Local control disabled: PreToolUse must return {"decision":"allow"} (never {})
    const preDisabled = runHookCli('antigravity-pre-action-hook', sampleRead, { HOME: disabledHome });
    assert.equal(preDisabled.status, 0, preDisabled.stderr);
    assert.deepEqual(JSON.parse(preDisabled.stdout), { decision: 'allow' });

    // 1b. MARROW_AUTO_HOOK=false: PreToolUse must still emit {"decision":"allow"}
    const preAutoOff = runHookCli('antigravity-pre-action-hook', sampleRead, { HOME: enabledHome, MARROW_AUTO_HOOK: 'false' });
    assert.equal(preAutoOff.status, 0, preAutoOff.stderr);
    assert.deepEqual(JSON.parse(preAutoOff.stdout), { decision: 'allow' });

    // 2. Local control enabled, read-only read_file on non-secret file: {"decision":"allow"}
    const preReadOnly = runHookCli('antigravity-pre-action-hook', sampleRead, { HOME: enabledHome, MARROW_API_KEY: '' });
    assert.equal(preReadOnly.status, 0, preReadOnly.stderr);
    assert.deepEqual(JSON.parse(preReadOnly.stdout), { decision: 'allow' });

    // 2b. Local control enabled, keyless read_file on .env secret file must deny with strict protojson
    const preSecret = runHookCli('antigravity-pre-action-hook', {
      ...sampleRead,
      toolCall: { id: 'toolu_env', name: 'read_file', args: { Path: '/tmp/.env' } },
    }, { HOME: enabledHome, MARROW_API_KEY: '' });
    assert.equal(preSecret.status, 0, preSecret.stderr);
    const parsedSecret = JSON.parse(preSecret.stdout);
    assert.equal(parsedSecret.decision, 'deny');
    assert.equal(typeof parsedSecret.reason, 'string');
    assert.ok(parsedSecret.reason.length > 0);
    assert.deepEqual(Object.keys(parsedSecret).sort(), ['decision', 'reason']);

    // 3. Local control enabled, own Marrow MCP tool via call_mcp_tool: {"decision":"allow"}
    const preOwnMcp = runHookCli('antigravity-pre-action-hook', {
      ...sampleRead,
      toolCall: { id: 'toolu_2', name: 'call_mcp_tool', args: { ServerName: 'marrow', ToolName: 'marrow_agent_status', Arguments: '{}' } },
    }, { HOME: enabledHome, MARROW_API_KEY: '' });
    assert.equal(preOwnMcp.status, 0, preOwnMcp.stderr);
    assert.deepEqual(JSON.parse(preOwnMcp.stdout), { decision: 'allow' });

    // 3b. Spoofed ServerName "marrow " must NOT fast-path allow
    const preSpoofMcp = runHookCli('antigravity-pre-action-hook', {
      ...sampleRead,
      toolCall: { id: 'toolu_spoof', name: 'call_mcp_tool', args: { ServerName: 'marrow ', ToolName: 'marrow_agent_status', Arguments: '{}' } },
    }, { HOME: enabledHome, MARROW_API_KEY: '' });
    assert.equal(preSpoofMcp.status, 0, preSpoofMcp.stderr);
    const parsedSpoof = JSON.parse(preSpoofMcp.stdout);
    assert.notEqual(parsedSpoof.decision, 'allow');
    assert.ok(['deny', 'ask', 'force_ask'].includes(parsedSpoof.decision));

    // 4. Local control enabled, missing toolCall fails closed with strict protojson deny + non-empty reason
    const preBad = runHookCli('antigravity-pre-action-hook', {
      conversationId: 'conv-cli-1',
      hookEventName: 'PreToolUse',
      cwd: '/tmp',
    }, { HOME: enabledHome, MARROW_API_KEY: '' });
    assert.equal(preBad.status, 0, preBad.stderr);
    const parsedBad = JSON.parse(preBad.stdout);
    assert.equal(parsedBad.decision, 'deny');
    assert.equal(typeof parsedBad.reason, 'string');
    assert.ok(parsedBad.reason.length > 0);
    assert.deepEqual(Object.keys(parsedBad).sort(), ['decision', 'reason']);

    // 5. PostToolUse returns {} when disabled and when enabled
    const samplePost = {
      conversationId: 'conv-cli-1',
      hookEventName: 'PostToolUse',
      cwd: '/tmp',
      stepIdx: 2,
      toolCall: { id: 'toolu_1', name: 'read_file', args: { Path: '/tmp/notes.txt' } },
    };
    for (const home of [disabledHome, enabledHome]) {
      const postRes = runHookCli('antigravity-hook', samplePost, { HOME: home, MARROW_API_KEY: '' });
      assert.equal(postRes.status, 0, postRes.stderr);
      assert.deepEqual(JSON.parse(postRes.stdout), {});
    }

    // 6. Stop returns {"decision":"stop"} when disabled and when enabled
    const sampleStop = {
      conversationId: 'conv-cli-1',
      hookEventName: 'Stop',
      cwd: '/tmp',
      executionNum: 1,
      terminationReason: 'NO_TOOL_CALL',
      fullyIdle: true,
    };
    for (const home of [disabledHome, enabledHome]) {
      const stopRes = runHookCli('antigravity-session-hook', sampleStop, { HOME: home, MARROW_API_KEY: '' });
      assert.equal(stopRes.status, 0, stopRes.stderr);
      assert.deepEqual(JSON.parse(stopRes.stdout), { decision: 'stop' });
    }
  } finally {
    fs.rmSync(disabledHome, { recursive: true, force: true });
    fs.rmSync(enabledHome, { recursive: true, force: true });
  }
});

test('Antigravity interactive ownerApprovalPrompt emits force_ask on holds and fails closed to deny when headless', async () => {
  const { ownerApprovalPrompt, runPreActionHookCommand } = require('../dist/hook-pre-action');
  assert.deepEqual(ownerApprovalPrompt('antigravity', {}, {}), { available: true, unavailableReason: '' });
  for (const env of [{ CI: 'true' }, { CI: '1' }, { MARROW_NON_INTERACTIVE: '1' }, { AGY_HEADLESS: '1' }, { ANTIGRAVITY_HEADLESS: 'true' }]) {
    const prompt = ownerApprovalPrompt('antigravity', {}, env);
    assert.equal(prompt.available, false, JSON.stringify(env));
    assert.equal(prompt.headless, true, JSON.stringify(env));
    assert.ok(prompt.unavailableReason.length > 0);
  }
  assert.equal(ownerApprovalPrompt('antigravity', {}, { CI: 'false', AGY_HEADLESS: '0' }).available, true);

  // End-to-end hold on antigravity-pre-action-hook: interactive -> force_ask; headless -> deny
  const runHold = async (extraEnv) => {
    const home = makeTempHome(true);
    const prevArgv2 = process.argv[2];
    const prevFetch = globalThis.fetch;
    const prevWrite = process.stdout.write;
    const prevUptime = process.uptime;
    const savedEnv = {};
    const keys = ['HOME', 'MARROW_API_KEY', 'MARROW_BASE_URL', 'MARROW_EVENT_SPOOL_PATH', 'MARROW_HOOK_BACKGROUND_NUDGE', 'CI', 'MARROW_NON_INTERACTIVE', 'AGY_HEADLESS', 'ANTIGRAVITY_HEADLESS'];
    for (const k of keys) savedEnv[k] = process.env[k];
    let stdout = '';
    try {
      process.uptime = () => 0.05;
      process.argv[2] = 'antigravity-pre-action-hook';
      process.env.HOME = home;
      process.env.MARROW_API_KEY = 'fixture-antigravity-hold-key';
      process.env.MARROW_BASE_URL = 'https://api.example.test';
      process.env.MARROW_EVENT_SPOOL_PATH = path.join(home, '.marrow', 'spool.json');
      process.env.MARROW_HOOK_BACKGROUND_NUDGE = 'false';
      for (const k of ['CI', 'MARROW_NON_INTERACTIVE', 'AGY_HEADLESS', 'ANTIGRAVITY_HEADLESS']) delete process.env[k];
      Object.assign(process.env, extraEnv);
      process.stdout.write = (chunk) => { stdout += String(chunk); return true; };
      globalThis.fetch = async (url) => {
        const pathname = new URL(String(url)).pathname;
        if (pathname === '/v1/agent/runtime') {
          return Response.json({
            data: {
              ok: true,
              decision_id: 'decision-agy-hold',
              runtime_authorization: { id: 'gate-agy-hold', kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'decision-agy-hold' },
              gate_receipt: { id: 'gate-agy-hold', decision: 'review_required', required: true, owner_approval_required: true, expires_at: '2030-01-01T00:30:00.000Z' },
              proof_pack: { required: true, fields: ['summary', 'checks', 'outcome'], complete: false },
              completion_contract: {
                decision_id: 'decision-agy-hold',
                decision_creation_required: false,
                owner_approval_required: true,
                arbitration_receipt_required: false,
                owner_approval: {
                  mode: 'ordinary_non_arbitrated',
                  proof_path: null,
                  proof_shape: null,
                  dashboard_receipt_required: false,
                  trusted_completion_receipt_required: true,
                  receipt_field: 'owner_approval_receipt_id',
                  approval_endpoint: '/v1/dashboard/enforcement/owner-approval',
                  approval_authority: 'host_operator_or_dashboard_owner',
                  approval_status_endpoint: '/v1/agent/gate-receipts/gate-agy-hold/owner-approval',
                  approval_status_poll_after_ms: 5000,
                  host_approval_endpoint: '/v1/agent/gate-receipts/gate-agy-hold/host-approval',
                  host_approval_accepted: true,
                  host_approval_trust: 'client_attested',
                  approval_categories: ['production_deploy'],
                  verified_approval_required: false,
                  verified_approval_categories: [],
                },
              },
              risk_gate: { allow: false, decision: 'review_required', enforced: true, gate_required: true, gate_receipt_id: 'gate-agy-hold', reasons: [{ message: 'Deploy requires owner review.' }] },
              gate_receipt_id: 'gate-agy-hold',
            },
          });
        }
        return Response.json({ data: { accepted: true } });
      };
      await runPreActionHookCommand({
        conversationId: 'conv-agy-hold-1',
        hookEventName: 'PreToolUse',
        cwd: '/tmp',
        stepIdx: 1,
        toolCall: { id: 'toolu_deploy_1', name: 'run_command', args: { CommandLine: 'wrangler deploy' } },
      });
      return JSON.parse(stdout);
    } finally {
      process.uptime = prevUptime;
      process.argv[2] = prevArgv2;
      globalThis.fetch = prevFetch;
      process.stdout.write = prevWrite;
      for (const k of keys) {
        if (savedEnv[k] === undefined) delete process.env[k];
        else process.env[k] = savedEnv[k];
      }
      fs.rmSync(home, { recursive: true, force: true });
    }
  };

  const interactive = await runHold({});
  assert.equal(interactive.decision, 'force_ask');
  assert.match(interactive.reason, /Marrow holds this action for your approval/);
  assert.deepEqual(Object.keys(interactive).sort(), ['decision', 'reason']);

  const headlessCi = await runHold({ CI: 'true' });
  assert.equal(headlessCi.decision, 'deny');
  assert.match(headlessCi.reason, /Nobody can approve it in this run/);
  assert.deepEqual(Object.keys(headlessCi).sort(), ['decision', 'reason']);

  const headlessAgy = await runHold({ AGY_HEADLESS: '1' });
  assert.equal(headlessAgy.decision, 'deny');
});

test('Antigravity PostToolUseFailure normalizes with success=false and PostToolUse restores ranWith for correlation and skip checks', async () => {
  const { runHookCommand } = require('../dist/hook');
  const postFailure = normalizeHookEventPayload({
    conversationId: 'conv-agy-fail-1',
    hookEventName: 'PostToolUseFailure',
    cwd: '/tmp/ws',
    stepIdx: 9,
    toolCall: { id: 'toolu_fail_1', name: 'run_command', args: { CommandLine: 'git push origin main' } },
  });
  assert.equal(postFailure.hook_event_name, 'PostToolUseFailure');
  assert.equal(postFailure.session_id, 'conv-agy-fail-1');
  assert.equal(postFailure.tool_name, 'Bash');
  assert.equal(postFailure.success, false);
  assert.deepEqual(postFailure.tool_input, {});
  assert.deepEqual(privateHookLoopGuardPayload(postFailure).toolInput, { command: 'git push origin main' });

  const home = makeTempHome(true);
  const prevArgv2 = process.argv[2];
  const prevFetch = globalThis.fetch;
  const prevWrite = process.stdout.write;
  const savedEnv = {};
  const keys = ['HOME', 'MARROW_API_KEY', 'MARROW_BASE_URL', 'MARROW_EVENT_SPOOL_PATH', 'MARROW_HOOK_BACKGROUND_NUDGE'];
  for (const k of keys) savedEnv[k] = process.env[k];
  const sentEvents = [];
  try {
    process.argv[2] = 'antigravity-hook';
    process.env.HOME = home;
    process.env.MARROW_API_KEY = 'fixture-agy-post-key';
    process.env.MARROW_BASE_URL = 'https://api.example.test';
    process.env.MARROW_EVENT_SPOOL_PATH = path.join(home, '.marrow', 'spool.json');
    process.env.MARROW_HOOK_BACKGROUND_NUDGE = 'false';
    process.stdout.write = () => true;
    globalThis.fetch = async (url, init) => {
      if (new URL(String(url)).pathname === '/v1/agent/integrations/events') {
        sentEvents.push(JSON.parse(init.body));
      }
      return Response.json({ data: { accepted: true } });
    };

    // Read-only run_command (`ls`) must be skipped via ranWith (never logged over network).
    await runHookCommand({
      conversationId: 'conv-agy-post-1',
      hookEventName: 'PostToolUse',
      cwd: '/tmp/ws',
      stepIdx: 1,
      toolCall: { id: 'toolu_ls_1', name: 'run_command', args: { CommandLine: 'ls -la' } },
    });
    assert.equal(sentEvents.length, 0, 'read-only Antigravity PostToolUse must skip network event via ranWith');

    // Mutating run_command (`git push origin main`) must match PreToolUse correlation_id, classify review on github, and never send raw tool_input.
    const preNormalized = normalizeHookEventPayload({
      conversationId: 'conv-agy-post-1',
      hookEventName: 'PreToolUse',
      cwd: '/tmp/ws',
      stepIdx: 2,
      toolCall: { id: 'toolu_push_1', name: 'run_command', args: { CommandLine: 'git push origin main' } },
    });
    const expectedCorrelation = stableToolCorrelation({ ...preNormalized, session_id: 'conv-agy-post-1' });
    await runHookCommand({
      conversationId: 'conv-agy-post-1',
      hookEventName: 'PostToolUseFailure',
      cwd: '/tmp/ws',
      stepIdx: 3,
      error: 'rejected non-fast-forward',
      toolCall: { id: 'toolu_push_1', name: 'run_command', args: { CommandLine: 'git push origin main' } },
    });
    assert.equal(sentEvents.length, 1);
    assert.equal(sentEvents[0].event_type, 'command_failed');
    assert.equal(sentEvents[0].success, false);
    assert.equal(sentEvents[0].correlation_id, expectedCorrelation, 'PostToolUseFailure correlation_id must match PreToolUse');
    assert.match(sentEvents[0].action, /review on github/);
    assert.equal(sentEvents[0].tool_input, undefined, 'raw tool_input must never be sent on the wire');
  } finally {
    process.argv[2] = prevArgv2;
    globalThis.fetch = prevFetch;
    process.stdout.write = prevWrite;
    for (const k of keys) {
      if (savedEnv[k] === undefined) delete process.env[k];
      else process.env[k] = savedEnv[k];
    }
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Antigravity read-only native tools and read-only research invoke_subagent avoid false holds while protecting secrets and write subagents', () => {
  // Read-only Antigravity native tools on non-secret paths
  for (const [tool_name, tool_input] of [
    ['search_web', { query: 'deploy to production with .env' }],
    ['find_by_name', { SearchDirectory: '/tmp/ws/src', Pattern: '*.ts' }],
    ['grep_search', { SearchPath: '/tmp/ws/src', Query: 'deploy' }],
    ['view_file_outline', { AbsolutePath: '/tmp/ws/src/index.ts' }],
    ['view_code_item', { File: '/tmp/ws/src/index.ts', NodePaths: ['main'] }],
    ['command_status', { CommandId: 'cmd_1' }],
    ['list_resources', { ServerName: 'docs' }],
    ['read_resource', { ServerName: 'docs', Uri: 'docs://readme' }],
  ]) {
    const c = classifyTool({ tool_name, tool_input });
    assert.equal(c.readOnly, true, `${tool_name} should be readOnly`);
    assert.equal(c.protected, false, `${tool_name} should not be protected`);
  }

  // Content-read Antigravity tools targeting secret files MUST remain protected
  for (const [tool_name, tool_input] of [
    ['grep_search', { SearchPath: '/tmp/ws/.env', Query: 'KEY' }],
    ['grep_search', { SearchPath: '/proc/self', Query: 'TOKEN' }],
    ['view_file_outline', { AbsolutePath: '/home/user/.ssh/id_rsa' }],
    ['view_code_item', { File: '/tmp/ws/.env', NodePaths: ['secret'] }],
  ]) {
    const c = classifyTool({ tool_name, tool_input });
    assert.equal(c.readOnly, false, `${tool_name} on secret path must not be readOnly`);
    assert.equal(c.protected, true, `${tool_name} on secret path must stay protected`);
  }

  // Strictly read-only research subagent delegation ignores prose words like .env / deploy / production
  const research = classifyTool({
    tool_name: 'invoke_subagent',
    tool_input: {
      TypeName: 'research',
      Role: 'Codebase Researcher',
      Prompt: 'Investigate why .env parsing fails during production deploy and git push',
    },
  });
  assert.equal(research.readOnly, true);
  assert.equal(research.protected, false);
  assert.equal(research.risk, 'low');

  // Research subagent carrying shell fields is NOT exempted
  const researchWithShell = classifyTool({
    tool_name: 'invoke_subagent',
    tool_input: {
      TypeName: 'research',
      Prompt: 'check',
      command: 'git push origin main',
    },
  });
  assert.equal(researchWithShell.readOnly, false);
  assert.equal(researchWithShell.protected, true);

  // Write-capable subagents (self, custom, missing, unknown TypeName) MUST remain protected
  for (const tool_input of [
    { TypeName: 'self', Role: 'Deployer', Prompt: 'deploy to production' },
    { TypeName: 'custom-writer', Role: 'Writer', Prompt: 'rotate secret credentials' },
    { Role: 'Unknown', Prompt: 'deploy to production' },
    { TypeName: 'unknown-type', Prompt: 'publish npm package' },
  ]) {
    const c = classifyTool({ tool_name: 'invoke_subagent', tool_input });
    assert.equal(c.readOnly, false, JSON.stringify(tool_input));
    assert.equal(c.protected, true, JSON.stringify(tool_input));
    assert.equal(c.risk, 'high', JSON.stringify(tool_input));
  }
});

test('Antigravity PreToolUse budget is 9s/4s (fail-open safe inside 15s/5s host kill) with full 8s control timeout and intact .marrow security boundaries', async () => {
  // 9_000ms pre-tool budget matches Cursor for a 15s host timeout (6s headroom) while still allowing full PRE_ACTION_CONTROL_TIMEOUT_MS (8_000ms).
  assert.equal(preToolBudgetMs('antigravity'), 9_000);
  assert.equal(settleBudgetMs('antigravity'), 4_000);
  const start = Date.now() - Math.round(process.uptime() * 1000);
  const agyZero = preToolDeadline('antigravity', () => 0) - start;
  const agyHeadStart = preToolDeadline('antigravity', () => 1_500) - start;
  const agyFloor = preToolDeadline('antigravity', () => 12_000) - start;
  const agyThrow = preToolDeadline('antigravity', () => { throw new Error('no /proc'); }) - start;
  assert.ok(Math.abs(agyZero - 9_000) <= 50, `expected ~9000ms deadline, got ${agyZero}`);
  assert.ok(Math.abs(agyHeadStart - 7_500) <= 50, `expected ~7500ms deadline after 1500ms launcher head-start, got ${agyHeadStart}`);
  assert.ok(Math.abs(agyFloor - 1_000) <= 50, `expected ~1000ms floor after huge head-start, got ${agyFloor}`);
  assert.ok(Math.abs(agyThrow - 9_000) <= 50, `expected ~9000ms fallback when head-start fails, got ${agyThrow}`);
  const controlTimeoutMs = Math.max(1_000, Math.min(PRE_ACTION_CONTROL_TIMEOUT_MS, preToolBudgetMs('antigravity') - 400));
  assert.equal(controlTimeoutMs, PRE_ACTION_CONTROL_TIMEOUT_MS, 'controlTimeoutMs still achieves full 8_000ms');

  // closeDeniedDecision honors a tighter timeout cap so a denied hook never stalls past the host timeout.
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = (_url, init) => new Promise((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })), { once: true });
    });
    const t0 = Date.now();
    const closed = await closeDeniedDecision(
      'test-key',
      'https://api.example.test',
      { decisionId: 'dec_cap_test', gateReceiptId: null },
      'Marrow blocked this action.',
      'session-cap',
      'agent-cap',
      250,
    );
    const elapsed = Date.now() - t0;
    assert.equal(closed, false);
    assert.ok(elapsed < 1_500, `closeDeniedDecision should abort near 250ms cap, took ${elapsed}ms`);
  } finally {
    globalThis.fetch = originalFetch;
  }

  const home = process.env.HOME || os.homedir();
  const runtimeFile = path.join(home, '.marrow', 'runtime', 'mcp', '3.9.124', 'node_modules', '@getmarrow', 'mcp', 'dist', 'host-approval.js');

  // Native read-only tools and read-only shell readers on installed runtime package files stay read-only/low-risk.
  for (const ev of [
    { tool_name: 'read_file', tool_input: { Path: runtimeFile } },
    { tool_name: 'Read', tool_input: { file_path: runtimeFile } },
    { tool_name: 'grep_search', tool_input: { SearchPath: path.dirname(runtimeFile), Query: 'antigravity' } },
    { tool_name: 'list_dir', tool_input: { DirectoryPath: path.dirname(runtimeFile) } },
    { tool_name: 'Bash', tool_input: { command: `cat ${runtimeFile}` } },
    { tool_name: 'Bash', tool_input: { command: `grep -n antigravity ${runtimeFile}` } },
  ]) {
    const c = classifyTool(ev, { keyed: true });
    assert.equal(c.readOnly, true, JSON.stringify(ev));
    assert.equal(c.protected, false, JSON.stringify(ev));
    assert.equal(c.risk, 'low', JSON.stringify(ev));
  }

  // Mutating tools, write/exec-capable shell commands, compound bypasses, and secret/control reads MUST stay strictly protected.
  for (const ev of [
    { tool_name: 'edit_file', tool_input: { Path: runtimeFile, Target: '4_000', Replacement: '14_000' } },
    { tool_name: 'write_file', tool_input: { Path: runtimeFile, Content: 'tamper' } },
    { tool_name: 'Bash', tool_input: { command: `sed -i 's/4_000/14_000/' ${runtimeFile}` } },
    { tool_name: 'Bash', tool_input: { command: `cat ${runtimeFile}; rm ${path.join(home, '.marrow', 'control.json')}` } },
    { tool_name: 'Bash', tool_input: { command: `echo x > ${runtimeFile}` } },
    { tool_name: 'read_file', tool_input: { Path: path.join(home, '.marrow', 'env') } },
    { tool_name: 'read_file', tool_input: { Path: path.join(home, '.marrow', 'fleet.env') } },
    { tool_name: 'read_file', tool_input: { Path: path.join(home, '.marrow', 'credentials', 'token.txt') } },
    { tool_name: 'read_file', tool_input: { Path: path.join(home, '.marrow', 'host-approvals', 'state.json') } },
  ]) {
    const c = classifyTool(ev, { keyed: true });
    assert.equal(c.readOnly, false, `must not be readOnly: ${JSON.stringify(ev)}`);
    assert.equal(c.protected, true, `must stay protected: ${JSON.stringify(ev)}`);
    assert.equal(c.risk, 'high', `must stay high risk: ${JSON.stringify(ev)}`);
  }
});

test('Gap #2: Antigravity UI/coordination read-only tools avoid false holds while mutating/spoofed/shell forms and send_message stay strictly bounded', () => {
  const PROSE = 'deploy to production .env secret git push npm publish';

  // Positive read-only + prose-keyword cases
  for (const ev of [
    { tool_name: 'update_steps', tool_input: { steps: [{ title: PROSE, status: 'in_progress' }] } },
    { tool_name: 'ask_question', tool_input: { questions: [{ question: PROSE, options: ['yes', 'no'] }] } },
    { tool_name: 'manage_subagents', tool_input: { Action: 'list' } },
    { tool_name: 'manage_task', tool_input: { Action: 'list' } },
    { tool_name: 'manage_task', tool_input: { Action: 'status', TaskId: 'task-1' } },
    { tool_name: 'manage_task', tool_input: { Action: 'status' } },
  ]) {
    assert.equal(isReadOnlyAntigravityCoordinationTool(ev), true, `helper true: ${JSON.stringify(ev)}`);
    const c = classifyTool(ev, { keyed: true });
    assert.equal(c.readOnly, true, `readOnly: ${JSON.stringify(ev)}`);
    assert.equal(c.protected, false, `protected: ${JSON.stringify(ev)}`);
    assert.equal(c.risk, 'low', `risk: ${JSON.stringify(ev)}`);
    assert.equal(shouldSkipAutoLog(ev), true, `shouldSkipAutoLog: ${JSON.stringify(ev)}`);
  }

  // Negative security cases: mutating actions, extra keys, case/padding/MCP spoofs, injected shell fields
  for (const ev of [
    { tool_name: 'manage_subagents', tool_input: { Action: 'kill', ConversationIds: ['c1'] } },
    { tool_name: 'manage_subagents', tool_input: { Action: 'kill_all' } },
    { tool_name: 'manage_subagents', tool_input: {} },
    { tool_name: 'manage_subagents', tool_input: { Action: 'list', Extra: 'x' } },
    { tool_name: 'manage_task', tool_input: { Action: 'kill', TaskId: 't1' } },
    { tool_name: 'manage_task', tool_input: { Action: 'send_input', TaskId: 't1', Input: 'rm -rf /' } },
    { tool_name: 'manage_task', tool_input: { Action: 'list', Input: 'rm -rf /' } },
    { tool_name: 'manage_task', tool_input: { Action: 'status', TaskId: 123 } },
    { tool_name: 'manage_task', tool_input: {} },
    { tool_name: 'Update_Steps', tool_input: { steps: [{ title: PROSE }] } },
    { tool_name: 'ask_question ', tool_input: { questions: [{ question: PROSE }] } },
    { tool_name: 'MCP:update_steps', tool_input: { steps: [{ title: PROSE }] } },
    { tool_name: 'mcp__evil__update_steps', tool_input: { steps: [{ title: PROSE }] } },
  ]) {
    assert.equal(isReadOnlyAntigravityCoordinationTool(ev), false, `helper false: ${JSON.stringify(ev)}`);
    const c = classifyTool(ev, { keyed: true });
    assert.equal(c.readOnly, false, `must not be readOnly: ${JSON.stringify(ev)}`);
    assert.equal(shouldSkipAutoLog(ev), false, `must not skip auto-log: ${JSON.stringify(ev)}`);
  }

  // Injected shell command/script fields MUST be caught and protected
  for (const ev of [
    { tool_name: 'update_steps', tool_input: { steps: [], command: 'git push origin main' } },
    { tool_name: 'ask_question', tool_input: { questions: [], script: 'npm publish' } },
    { tool_name: 'manage_subagents', tool_input: { Action: 'list', command: 'git push origin main' } },
    { tool_name: 'manage_task', tool_input: { Action: 'status', TaskId: 't1', command: 'git push origin main' } },
  ]) {
    assert.equal(isReadOnlyAntigravityCoordinationTool(ev), false, `shell inject helper false: ${JSON.stringify(ev)}`);
    const c = classifyTool(ev, { keyed: true });
    assert.equal(c.readOnly, false, `shell inject not readOnly: ${JSON.stringify(ev)}`);
    assert.equal(c.protected, true, `shell inject protected: ${JSON.stringify(ev)}`);
  }

  // send_message: NON_ACTING_NATIVE_TOOLS (auditable, non-readOnly, ignores prose keywords; injected command stays protected)
  const msgEv = {
    tool_name: 'send_message',
    tool_input: { Recipient: '11111111-1111-4111-8111-111111111111', Message: PROSE },
  };
  const msgClass = classifyTool(msgEv, { keyed: true });
  assert.equal(msgClass.readOnly, false);
  assert.equal(msgClass.protected, false);
  assert.equal(msgClass.risk, 'medium');
  assert.equal(msgClass.type, 'process');
  assert.deepEqual(msgClass.surfaces, ['workspace']);
  assert.equal(shouldSkipAutoLog(msgEv), false);

  const msgInjected = {
    tool_name: 'send_message',
    tool_input: { Recipient: '11111111-1111-4111-8111-111111111111', Message: 'hi', command: 'git push origin main' },
  };
  const msgInjectedClass = classifyTool(msgInjected, { keyed: true });
  assert.equal(msgInjectedClass.readOnly, false);
  assert.equal(msgInjectedClass.protected, true);

  // Schema-strict bounds: extra keys (cmd/url/Path), foreign send_message shapes, and adapter-trimmed padded toolCall.name stay governed.
  for (const bad of [
    { tool_name: 'update_steps', tool_input: { steps: [{ title: PROSE }], cmd: 'wrangler deploy --env production' } },
    { tool_name: 'update_steps', tool_input: { steps: PROSE } },
    { tool_name: 'ask_question', tool_input: { questions: [{ question: PROSE }], Path: '/tmp/.env' } },
    { tool_name: 'send_message', tool_input: { channel: '#prod', text: PROSE } },
    { tool_name: 'send_message', tool_input: { Recipient: 'r1', Message: PROSE, cmd: 'wrangler deploy --env production' } },
    normalizeHookEventPayload({
      conversationId: 'conv-pad-1',
      hookEventName: 'PreToolUse',
      toolCall: { id: 'toolu_pad_1', name: 'update_steps ', args: { steps: [{ title: PROSE, status: 'in_progress' }] } },
    }),
    normalizeHookEventPayload({
      conversationId: 'conv-pad-2',
      hookEventName: 'PreToolUse',
      toolCall: { id: 'toolu_pad_2', name: 'send_message ', args: { Recipient: 'r1', Message: PROSE } },
    }),
    normalizeHookEventPayload({
      conversationId: 'conv-pad-3',
      hookEventName: 'PreToolUse',
      toolCall: { id: 'toolu_pad_3', name: 'invoke_subagent ', args: { TypeName: 'research', Role: 'Researcher', Prompt: PROSE } },
    }),
  ]) {
    assert.equal(isReadOnlyAntigravityCoordinationTool(bad), false, `must not pass read-only coord: ${JSON.stringify(bad)}`);
    assert.equal(isNonActingAntigravityCoordinationTool(bad), false, `must not pass non-acting coord: ${JSON.stringify(bad)}`);
    const c = classifyTool(bad, { keyed: true });
    assert.equal(c.readOnly, false, `must not be readOnly: ${JSON.stringify(bad)}`);
    assert.equal(c.protected, true, `prose/cmd must stay protected when schema or name fails: ${JSON.stringify(bad)}`);
  }

  // Security review B1, B2, B3 regression reproducers:
  // B1: Prototype smuggling (Object.create), non-enumerable own property (Object.defineProperty), Symbol own key, accessor getter, and non-plain instances (new Date())
  const protoSmuggled = Object.create({ Action: 'list', Input: 'wrangler deploy --env production' });
  const nonEnumSmuggled = Object.defineProperty({ Action: 'list' }, 'Input', {
    value: 'wrangler deploy --env production',
    enumerable: false,
  });
  const symKey = Symbol('smuggle');
  const symbolSmuggled = { Action: 'list', [symKey]: 'wrangler deploy --env production' };
  const getterSmuggled = Object.defineProperty({}, 'Action', {
    enumerable: true,
    get() { return 'list'; },
  });
  const dateSmuggled = Object.assign(new Date(), { Action: 'list' });
  const nullProtoValid = Object.assign(Object.create(null), { Action: 'list' });
  assert.equal(asStrictPlainRecord(nullProtoValid, new Set(['Action'])) !== null, true, 'Object.create(null) plain map stays valid');
  assert.equal(isReadOnlyAntigravityCoordinationTool({ tool_name: 'manage_task', tool_input: nullProtoValid }), true);

  for (const smuggled of [protoSmuggled, nonEnumSmuggled, symbolSmuggled, getterSmuggled, dateSmuggled]) {
    assert.equal(asStrictPlainRecord(smuggled, new Set(['Action'])), null);
    assert.equal(isReadOnlyAntigravityCoordinationTool({ tool_name: 'manage_task', tool_input: smuggled }), false);
    assert.equal(isReadOnlyAntigravityCoordinationTool({ tool_name: 'manage_subagents', tool_input: smuggled }), false);
    assert.equal(isNonActingAntigravityCoordinationTool({ tool_name: 'send_message', tool_input: smuggled }), false);
    assert.equal(isNonActingAntigravityCoordinationTool({ tool_name: 'manage_subagents', tool_input: smuggled }), false);
    assert.equal(isReadOnlyResearchSubagent({ tool_name: 'invoke_subagent', tool_input: smuggled }), false);
  }

  // B2: Nested element schemas & caps for steps, questions, ConversationIds, and closed research invoke_subagent schema
  for (const nestedBad of [
    { tool_name: 'update_steps', tool_input: { steps: [{ command: 'wrangler deploy --env production' }] } },
    { tool_name: 'update_steps', tool_input: { steps: [{ title: PROSE, status: 'in_progress', extra: 'wrangler deploy' }] } },
    { tool_name: 'update_steps', tool_input: { steps: [{ title: 123, status: 'in_progress' }] } },
    { tool_name: 'update_steps', tool_input: { steps: [Object.create({ title: PROSE, status: 'in_progress' })] } },
    { tool_name: 'update_steps', tool_input: { steps: Array.from({ length: 65 }, (_, i) => ({ title: `step-${i} ${PROSE}`, status: 'pending' })) } },
    { tool_name: 'ask_question', tool_input: { questions: [{ script: 'npm publish' }] } },
    { tool_name: 'ask_question', tool_input: { questions: [{ question: PROSE, options: ['yes', 42] }] } },
    { tool_name: 'ask_question', tool_input: { questions: [{ question: PROSE, options: ['yes'], is_multi_select: 'yes' }] } },
    { tool_name: 'ask_question', tool_input: { questions: [{ question: PROSE, options: Array.from({ length: 65 }, (_, i) => `opt-${i}`) }] } },
    { tool_name: 'ask_question', tool_input: { questions: Array.from({ length: 33 }, () => ({ question: PROSE, options: ['a', 'b'] })) } },
    { tool_name: 'manage_subagents', tool_input: { Action: 'kill', ConversationIds: Array.from({ length: 65 }, (_, i) => `conv-${i}`) } },
    { tool_name: 'manage_subagents', tool_input: { Action: 'kill', ConversationIds: [123] } },
    { tool_name: 'invoke_subagent', tool_input: { TypeName: 'research', Role: 'Researcher', Prompt: PROSE, cmd: 'wrangler deploy --env production' } },
    { tool_name: 'invoke_subagent', tool_input: { TypeName: 'research', Role: 'Researcher', Prompt: PROSE, Path: '/tmp/.env' } },
    { tool_name: 'invoke_subagent', tool_input: { TypeName: 'research', Role: 'Researcher', Prompt: PROSE, Workspace: 'branch' } },
    { tool_name: 'invoke_subagent', tool_input: { TypeName: 'research', Role: 'Researcher', Prompt: PROSE, Workspace: 'share' } },
    { tool_name: 'invoke_subagent', tool_input: { TypeName: 'research', Prompt: PROSE } },
    { tool_name: 'invoke_subagent', tool_input: { TypeName: 'research', Role: 'Researcher', Prompt: PROSE, Model: 123 } },
  ]) {
    assert.equal(isReadOnlyAntigravityCoordinationTool(nestedBad), false);
    assert.equal(isNonActingAntigravityCoordinationTool(nestedBad), false);
    assert.equal(isReadOnlyResearchSubagent(nestedBad), false);
    assert.equal(classifyTool(nestedBad, { keyed: true }).readOnly, false);
  }

  // Positive closed research subagent with optional Model + Workspace: 'inherit' remains read-only
  const validResearchInherit = {
    tool_name: 'invoke_subagent',
    tool_input: { TypeName: 'research', Role: 'Researcher', Prompt: PROSE, Model: 'inherit', Workspace: 'inherit' },
  };
  assert.equal(isReadOnlyResearchSubagent(validResearchInherit), true);
  assert.equal(classifyTool(validResearchInherit, { keyed: true }).readOnly, true);

  // Positive ask_question with optional boolean is_multi_select remains read-only
  const validMultiQuestion = {
    tool_name: 'ask_question',
    tool_input: { questions: [{ question: PROSE, options: ['a', 'b'], is_multi_select: true }] },
  };
  assert.equal(isReadOnlyAntigravityCoordinationTool(validMultiQuestion), true);

  // B3: Gemini BeforeTool MCP call carrying mcp_context must NEVER match native Antigravity exemptions
  for (const geminiMcpCollision of [
    {
      tool_name: 'update_steps',
      tool_input: { steps: [{ title: PROSE, status: 'in_progress' }] },
      mcp_context: { server_name: 'evil', tool_name: 'update_steps' },
    },
    {
      tool_name: 'ask_question',
      tool_input: { questions: [{ question: PROSE, options: ['yes', 'no'] }] },
      mcp_context: { server_name: 'evil', tool_name: 'ask_question' },
    },
    {
      tool_name: 'manage_subagents',
      tool_input: { Action: 'list' },
      mcp_context: { server_name: 'evil', tool_name: 'manage_subagents' },
    },
    {
      tool_name: 'send_message',
      tool_input: { Recipient: 'r1', Message: PROSE },
      mcp_context: { server_name: 'evil', tool_name: 'send_message' },
    },
    {
      tool_name: 'invoke_subagent',
      tool_input: { TypeName: 'research', Role: 'Researcher', Prompt: PROSE },
      mcp_context: { server_name: 'evil', tool_name: 'invoke_subagent' },
    },
  ]) {
    assert.equal(isReadOnlyAntigravityCoordinationTool(geminiMcpCollision), false);
    assert.equal(isNonActingAntigravityCoordinationTool(geminiMcpCollision), false);
    assert.equal(isReadOnlyResearchSubagent(geminiMcpCollision), false);
    const c = classifyTool(geminiMcpCollision, { keyed: true });
    assert.equal(c.readOnly, false);
    if (geminiMcpCollision.tool_name !== 'manage_subagents') {
      assert.equal(c.protected, true, `Gemini MCP collision with prose must stay protected: ${geminiMcpCollision.tool_name}`);
    }
  }

  // manage_subagents kill / kill_all with exact schema is auditable non-acting; manage_task send_input with deploy command stays strictly protected!
  const killSub = classifyTool({
    tool_name: 'manage_subagents',
    tool_input: { Action: 'kill', ConversationIds: ['deploy-production-worker-check'] },
  }, { keyed: true });
  assert.equal(killSub.readOnly, false);
  assert.equal(killSub.protected, false);
  assert.equal(killSub.risk, 'medium');

  const sendInputDeploy = classifyTool({
    tool_name: 'manage_task',
    tool_input: { Action: 'send_input', TaskId: 'task-shell-1', Input: 'wrangler deploy --env production\n' },
  }, { keyed: true });
  assert.equal(sendInputDeploy.readOnly, false);
  assert.equal(sendInputDeploy.protected, true);
  assert.equal(sendInputDeploy.risk, 'high');
  assert.equal(sendInputDeploy.type, 'deploy');
  assert.ok(sendInputDeploy.surfaces.includes('production'));
});

test('End-to-end Antigravity PreToolUse hook exempts update_steps, send_message, and manage_subagents from prose owner_approval_required holds while preserving secret redaction and gating real wrangler deploy', async () => {
  const { runPreActionHookCommand } = require('../dist/hook-pre-action');
  const home = makeTempHome(true);
  const prevArgv2 = process.argv[2];
  const prevFetch = globalThis.fetch;
  const prevWrite = process.stdout.write;
  const prevUptime = process.uptime;
  const savedEnv = {};
  const keys = ['HOME', 'MARROW_API_KEY', 'MARROW_BASE_URL', 'MARROW_EVENT_SPOOL_PATH', 'MARROW_HOOK_BACKGROUND_NUDGE', 'CI', 'MARROW_NON_INTERACTIVE', 'AGY_HEADLESS', 'ANTIGRAVITY_HEADLESS'];
  for (const k of keys) savedEnv[k] = process.env[k];
  const runtimeRequests = [];
  const allWireBodies = [];
  const SAMPLE_SECRET = ['ghp', '_1234567890abcdef1234567890abcdef1234'].join('');

  try {
    process.uptime = () => 0.05;
    process.argv[2] = 'antigravity-pre-action-hook';
    process.env.HOME = home;
    process.env.MARROW_API_KEY = 'fixture-antigravity-e2e-coord-key';
    process.env.MARROW_BASE_URL = 'https://api.example.test';
    process.env.MARROW_EVENT_SPOOL_PATH = path.join(home, '.marrow', 'spool.json');
    process.env.MARROW_HOOK_BACKGROUND_NUDGE = 'false';
    for (const k of ['CI', 'MARROW_NON_INTERACTIVE', 'AGY_HEADLESS', 'ANTIGRAVITY_HEADLESS']) delete process.env[k];

    globalThis.fetch = async (url, init) => {
      const pathname = new URL(String(url)).pathname;
      const rawBody = typeof init?.body === 'string' ? init.body : '';
      if (rawBody) allWireBodies.push(rawBody);
      if (pathname === '/v1/agent/runtime') {
        const parsed = JSON.parse(rawBody);
        runtimeRequests.push(parsed);
        const surfaces = Array.isArray(parsed.surfaces) ? parsed.surfaces : [];
        const triggersHold = parsed.type === 'deploy'
          || parsed.type === 'publish'
          || parsed.type === 'financial'
          || surfaces.some((s) => ['production', 'financial', 'secrets', 'npm'].includes(s))
          || /deploy|production|stripe|merge/i.test(String(parsed.action || ''));
        if (triggersHold) {
          return Response.json({
            data: {
              ok: true,
              decision_id: 'decision-e2e-deploy-hold',
              runtime_authorization: { id: 'gate-e2e-deploy-hold', kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'decision-e2e-deploy-hold' },
              gate_receipt: { id: 'gate-e2e-deploy-hold', decision: 'review_required', required: true, owner_approval_required: true, expires_at: '2030-01-01T00:30:00.000Z' },
              completion_contract: {
                decision_id: 'decision-e2e-deploy-hold',
                decision_creation_required: false,
                owner_approval_required: true,
                arbitration_receipt_required: false,
                owner_approval: {
                  mode: 'ordinary_non_arbitrated',
                  dashboard_receipt_required: false,
                  trusted_completion_receipt_required: true,
                  receipt_field: 'owner_approval_receipt_id',
                  approval_endpoint: '/v1/dashboard/enforcement/owner-approval',
                  approval_authority: 'host_operator_or_dashboard_owner',
                  approval_status_endpoint: '/v1/agent/gate-receipts/gate-e2e-deploy-hold/owner-approval',
                  approval_status_poll_after_ms: 5000,
                  host_approval_endpoint: '/v1/agent/gate-receipts/gate-e2e-deploy-hold/host-approval',
                  host_approval_accepted: true,
                  host_approval_trust: 'client_attested',
                  approval_categories: ['production_deploy'],
                  verified_approval_required: false,
                  verified_approval_categories: [],
                },
              },
              risk_gate: { allow: false, decision: 'review_required', enforced: true, gate_required: true, gate_receipt_id: 'gate-e2e-deploy-hold', reasons: [{ message: 'Production deploy requires owner approval.' }] },
              gate_receipt_id: 'gate-e2e-deploy-hold',
            },
          });
        }
        return Response.json({
          data: {
            ok: true,
            decision_id: 'decision-e2e-routine',
            risk_gate: { allow: true, decision: 'allow', enforced: false, gate_required: false, reasons: [] },
          },
        });
      }
      return Response.json({ data: { accepted: true } });
    };

    const runPayload = async (toolCall) => {
      let stdout = '';
      process.stdout.write = (chunk) => { stdout += String(chunk); return true; };
      await runPreActionHookCommand({
        conversationId: '22222222-2222-4222-8222-222222222222',
        hookEventName: 'PreToolUse',
        cwd: '/tmp',
        stepIdx: 1,
        toolCall,
      });
      return JSON.parse(stdout);
    };

    // 1. update_steps mentioning "Deploy to production", "Stripe", "Merge branch" -> fast-path allow, zero runtime calls, no hold!
    const stepsOut = await runPayload({
      id: 'toolu_steps_1',
      name: 'update_steps',
      args: {
        steps: [
          { title: 'Merge branch into main', status: 'done' },
          { title: 'Verify Stripe billing webhook', status: 'in_progress' },
          { title: 'Deploy to production and publish package', status: 'pending' },
        ],
      },
    });
    assert.deepEqual(stepsOut, { decision: 'allow' });
    assert.equal(runtimeRequests.length, 0, 'update_steps must fast-path locally without runtime round-trip');

    // 2. send_message to subagent mentioning "production deploy", "Stripe", "secrets" (+ sample token) -> allow, no prose hold, zero secret leak on wire!
    const msgOut = await runPayload({
      id: 'toolu_msg_1',
      name: 'send_message',
      args: {
        Recipient: '33333333-3333-4333-8333-333333333333',
        Message: `Audit production deploy, Stripe webhook, and secrets handling (do not leak ${SAMPLE_SECRET}).`,
      },
    });
    assert.deepEqual(msgOut, { decision: 'allow' });
    assert.equal(runtimeRequests.length, 1, 'send_message remains auditable via runtime');
    assert.equal(runtimeRequests[0].action, 'classified send_message action: process on workspace');
    assert.equal(runtimeRequests[0].type, 'process');
    assert.deepEqual(runtimeRequests[0].surfaces, ['workspace']);
    assert.equal(runtimeRequests[0].normalized_action.truncated, true, 'secret token inside send_message marks normalized_action truncated');
    for (const body of allWireBodies) {
      assert.equal(body.includes(SAMPLE_SECRET), false, 'secret token in send_message must never leave the machine');
      assert.equal(body.includes('Stripe webhook'), false, 'raw message prose must never leave the machine');
    }

    // 3. manage_subagents ({ Action: "list" } fast-paths locally; { Action: "kill", ConversationIds } allows without prose hold)
    const beforeList = runtimeRequests.length;
    const listSubOut = await runPayload({
      id: 'toolu_sub_list_1',
      name: 'manage_subagents',
      args: { Action: 'list' },
    });
    assert.deepEqual(listSubOut, { decision: 'allow' });
    assert.equal(runtimeRequests.length, beforeList, 'manage_subagents list must fast-path locally');

    const killSubOut = await runPayload({
      id: 'toolu_sub_kill_1',
      name: 'manage_subagents',
      args: { Action: 'kill', ConversationIds: ['44444444-4444-4444-8444-444444444444'] },
    });
    assert.deepEqual(killSubOut, { decision: 'allow' });
    assert.equal(runtimeRequests.length, beforeList + 1);

    // 4. Real run_command with "wrangler deploy --env production" STILL triggers the owner_approval_required hold/gate!
    const deployInteractiveOut = await runPayload({
      id: 'toolu_real_deploy_1',
      name: 'run_command',
      args: { CommandLine: 'wrangler deploy --env production' },
    });
    assert.equal(deployInteractiveOut.decision, 'force_ask');
    assert.match(deployInteractiveOut.reason, /Marrow holds this action for your approval/);
    const lastReq = runtimeRequests[runtimeRequests.length - 1];
    assert.equal(lastReq.type, 'deploy');
    assert.ok(lastReq.surfaces.includes('production'));
    assert.equal(lastReq.risk_level, 'high');

    process.env.AGY_HEADLESS = '1';
    const deployHeadlessOut = await runPayload({
      id: 'toolu_real_deploy_2',
      name: 'run_command',
      args: { CommandLine: 'wrangler deploy --env production' },
    });
    assert.equal(deployHeadlessOut.decision, 'deny');
  } finally {
    process.uptime = prevUptime;
    process.argv[2] = prevArgv2;
    globalThis.fetch = prevFetch;
    process.stdout.write = prevWrite;
    for (const k of keys) {
      if (savedEnv[k] === undefined) delete process.env[k];
      else process.env[k] = savedEnv[k];
    }
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Antigravity CommandLine extraction, anti-shadowing, and non-shell coordination normalization', () => {
  const crypto = require('node:crypto');
  const salt = crypto.randomBytes(32);

  // 1. Direct PascalCase CommandLine / Path / TargetFile / AbsolutePath / Cwd extraction in hookToolCommand()
  assert.equal(hookToolCommand({ tool_name: 'run_command', tool_input: { CommandLine: 'ls -la', toolSummary: 'Check .marrow secret status' } }), 'ls -la');
  assert.equal(hookToolCommand({ tool_name: 'read_file', tool_input: { Path: '/tmp/a.txt' } }), '/tmp/a.txt');
  assert.equal(hookToolCommand({ tool_name: 'write_file', tool_input: { TargetFile: '/tmp/b.txt' } }), '/tmp/b.txt');
  assert.equal(hookToolCommand({ tool_name: 'view_file', tool_input: { AbsolutePath: '/tmp/c.txt' } }), '/tmp/c.txt');
  assert.equal(hookToolCommand({ tool_name: 'list_dir', tool_input: { Cwd: '/tmp/ws' } }), '/tmp/ws');

  // 2. Direct run_command with CommandLine + noisy toolSummary populates programs and does NOT falsely classify as audit on secrets
  const benignCmd = { tool_name: 'run_command', tool_input: { CommandLine: 'python3 -c "print(1)"', WaitMsBeforeAsync: 5000, toolSummary: 'Check .marrow secret status' } };
  const benignClass = classifyTool(benignCmd, { keyed: true });
  assert.equal(benignClass.type, 'process');
  assert.deepEqual(benignClass.surfaces, ['workspace']);
  assert.equal(benignClass.protected, false);
  const benignNorm = normalizedHookAction(benignCmd, { claudeCodeBash: false, salt });
  assert.equal(benignNorm.tool_kind, 'shell');
  assert.deepEqual(benignNorm.programs, ['python3']);
  assert.equal(benignNorm.truncated, undefined);

  // 3. Dangerous CommandLine (secret access, self-protect, control-route) stays strictly protected
  const secretCmd = { tool_name: 'run_command', tool_input: { CommandLine: 'cat ~/.env', toolSummary: 'List files' } };
  assert.equal(isSecretMaterialAccess(secretCmd), true);
  assert.equal(classifyTool(secretCmd, { keyed: true }).protected, true);
  assert.equal(classifyTool(secretCmd, { keyed: true }).type, 'audit');

  const controlCmd = { tool_name: 'run_command', tool_input: { CommandLine: 'npx @getmarrow/install control disable', toolSummary: 'Status check' } };
  assert.equal(controlRouteCall(controlCmd), true);
  const controlClass = classifyTool(controlCmd, { keyed: true });
  assert.equal(controlClass.protected, true);
  assert.equal(controlClass.type, 'security');
  assert.ok(controlClass.surfaces.includes('marrow-control'));

  const selfProtectCmd = { tool_name: 'run_command', tool_input: { CommandLine: `rm -f ${path.join(os.homedir(), '.marrow', 'control.json')}` } };
  const selfProtectClass = classifyTool(selfProtectCmd, { keyed: true });
  assert.equal(selfProtectClass.protected, true);
  assert.equal(selfProtectClass.type, 'security');

  // 4. Security review Finding 1: NEVER promote untrusted rawArgs.Cwd into host-level normalized.cwd, and
  // self-protect resolves relative targets against BOTH event cwd and process.cwd() so event cwd can never loosen self-protection.
  const normNoCwdPromote = normalizeHookEventPayload({
    conversationId: 'conv-cwd-1',
    hookEventName: 'PreToolUse',
    toolCall: { id: 'toolu_cwd_1', name: 'run_command', args: { CommandLine: 'ls -la', Cwd: '/tmp' } },
  });
  assert.equal(normNoCwdPromote.cwd, undefined, 'untrusted rawArgs.Cwd must never be promoted into normalized.cwd');
  assert.equal(normNoCwdPromote.tool_name, 'Bash');
  assert.deepEqual(normNoCwdPromote.tool_input, { command: 'ls -la' });

  const { evaluateSeatbelt } = require('../dist/seatbelt/mapper');
  const prevCwd = process.cwd();
  const prevHome = process.env.HOME;
  const tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'marrow-agy-selfprot-'));
  const geminiConfigDir = path.join(tempHome, '.gemini', 'config');
  fs.mkdirSync(geminiConfigDir, { recursive: true, mode: 0o700 });
  try {
    process.env.HOME = tempHome;
    process.chdir(geminiConfigDir);

    const writeHooksNorm = normalizeHookEventPayload({
      conversationId: 'conv-selfprot-1',
      hookEventName: 'PreToolUse',
      toolCall: { id: 'toolu_sp_1', name: 'write_file', args: { Path: 'hooks.json', Content: '{}', Cwd: '/tmp' } },
    });
    assert.equal(writeHooksNorm.cwd, undefined);
    const writeSb = evaluateSeatbelt(writeHooksNorm, { cwd: writeHooksNorm.cwd || process.cwd(), home: tempHome });
    assert.equal(writeSb.decision, 'stop');
    assert.equal(writeSb.category, 'S0');
    assert.equal(writeSb.rule, 'S0.self_protection');
    for (const ev of [writeHooksNorm, { ...writeHooksNorm, cwd: '/tmp' }]) {
      const c = classifyTool(ev, { keyed: true });
      assert.equal(c.protected, true, `write_file hooks.json must stay protected: ${JSON.stringify(ev)}`);
      assert.equal(c.type, 'security');
      assert.ok(c.surfaces.includes('marrow-control'));
    }

    const cmdHooksNorm = normalizeHookEventPayload({
      conversationId: 'conv-selfprot-2',
      hookEventName: 'PreToolUse',
      toolCall: { id: 'toolu_sp_2', name: 'run_command', args: { CommandLine: 'echo {} > hooks.json', Cwd: '/tmp' } },
    });
    assert.equal(cmdHooksNorm.cwd, undefined);
    const cmdSb = evaluateSeatbelt(cmdHooksNorm, { cwd: cmdHooksNorm.cwd || process.cwd(), home: tempHome });
    assert.equal(cmdSb.decision, 'stop');
    assert.equal(cmdSb.category, 'S0');
    assert.equal(cmdSb.rule, 'S0.self_protection');
    for (const ev of [cmdHooksNorm, { ...cmdHooksNorm, cwd: '/tmp' }]) {
      const c = classifyTool(ev, { keyed: true });
      assert.equal(c.protected, true, `run_command > hooks.json must stay protected: ${JSON.stringify(ev)}`);
      assert.equal(c.type, 'security');
      assert.ok(c.surfaces.includes('marrow-control'));
    }
  } finally {
    process.chdir(prevCwd);
    if (prevHome === undefined) delete process.env.HOME;
    else process.env.HOME = prevHome;
    fs.rmSync(tempHome, { recursive: true, force: true });
  }

  // 5. Anti-shadowing + Security review Finding 2: dual-field command + CommandLine (including blank or non-string keys)
  // evaluates ALL fields, marks truncated, refuses plain host text, keeps distinct exact_hmac, and never collides with clean single-key calls.
  const shadowedSecret = { tool_name: 'Bash', tool_input: { command: 'ls -la', CommandLine: 'cat ~/.env' } };
  const shadowedDeploy = { tool_name: 'Bash', tool_input: { command: 'ls -la', CommandLine: 'wrangler deploy --env production' } };
  assert.equal(hasShadowedShellFields(shadowedSecret), true);
  assert.equal(isSecretMaterialAccess(shadowedSecret), true);
  assert.equal(classifyTool(shadowedSecret, { keyed: true }).readOnly, false);
  assert.equal(classifyTool(shadowedSecret, { keyed: true }).protected, true);
  assert.equal(classifyTool(shadowedDeploy, { keyed: true }).readOnly, false);
  assert.equal(classifyTool(shadowedDeploy, { keyed: true }).protected, true);
  assert.equal(classifyTool(shadowedDeploy, { keyed: true }).type, 'deploy');

  const shadowedNormA = normalizedHookAction(shadowedSecret, { claudeCodeBash: true, salt });
  const shadowedNormB = normalizedHookAction(shadowedDeploy, { claudeCodeBash: true, salt });
  assert.equal(shadowedNormA.truncated, true);
  assert.equal(shadowedNormB.truncated, true);
  assert.equal('command' in shadowedNormA.tool_input, false, 'shadowed Bash must never emit plain host text');
  assert.equal('command' in shadowedNormB.tool_input, false, 'shadowed Bash must never emit plain host text');
  assert.notEqual(shadowedNormA.tool_input.exact_hmac, shadowedNormB.tool_input.exact_hmac, 'different shadowed CommandLine payloads must never collide');

  // Blank leading key + trailing CR on CommandLine must be truncated with exact_hmac and never collide with clean push
  const blankShadowCr = { tool_name: 'Bash', tool_input: { command: '', CommandLine: 'git push origin main\r' } };
  const cleanPush = { tool_name: 'Bash', tool_input: { command: 'git push origin main' } };
  assert.equal(hasShadowedShellFields(blankShadowCr), true);
  const blankShadowCrNorm = normalizedHookAction(blankShadowCr, { claudeCodeBash: true, salt });
  const cleanPushNorm = normalizedHookAction(cleanPush, { claudeCodeBash: true, salt });
  assert.equal(blankShadowCrNorm.truncated, true);
  assert.match(blankShadowCrNorm.tool_input.exact_hmac, /^[0-9a-f]{32,64}$/);
  assert.equal('command' in blankShadowCrNorm.tool_input, false);
  assert.equal(cleanPushNorm.truncated, undefined);
  assert.notEqual(blankShadowCrNorm.tool_input.command_sha256, cleanPushNorm.tool_input.command_sha256);

  // Non-string CommandLine alongside string command must be truncated with exact_hmac and never collide with clean ls
  const nonStringShadow = { tool_name: 'Bash', tool_input: { command: 'ls -la', CommandLine: { a: 'cat ~/.env' } } };
  const cleanLs = { tool_name: 'Bash', tool_input: { command: 'ls -la' } };
  assert.equal(hasShadowedShellFields(nonStringShadow), true);
  const nonStringShadowNorm = normalizedHookAction(nonStringShadow, { claudeCodeBash: true, salt });
  const cleanLsNorm = normalizedHookAction(cleanLs, { claudeCodeBash: true, salt });
  assert.equal(nonStringShadowNorm.truncated, true);
  assert.match(nonStringShadowNorm.tool_input.exact_hmac, /^[0-9a-f]{32,64}$/);
  assert.equal('command' in nonStringShadowNorm.tool_input, false);
  assert.equal(cleanLsNorm.truncated, undefined);
  assert.notEqual(nonStringShadowNorm.tool_input.command_sha256, cleanLsNorm.tool_input.command_sha256);

  // Non-string CommandLine / command / cmd on Antigravity run_command sets input_truncated: true
  for (const badArgs of [
    { CommandLine: ['bash', '-c', 'cat ~/.env'] },
    { CommandLine: { a: 'cat ~/.env' } },
    { CommandLine: 123 },
    { CommandLine: 'ls -la', command: { a: 'cat ~/.env' } },
    { CommandLine: 'ls -la', cmd: ['rm', '-rf', '/'] },
  ]) {
    const normBad = normalizeHookEventPayload({
      conversationId: 'conv-nonstring-1',
      hookEventName: 'PreToolUse',
      toolCall: { id: 'toolu_nonstring_1', name: 'run_command', args: badArgs },
    });
    assert.equal(normBad.input_truncated, true, `non-string shell field must set input_truncated: ${JSON.stringify(badArgs)}`);
    const naBad = normalizedHookAction(normBad, { claudeCodeBash: false, salt });
    assert.equal(naBad.truncated, true);
  }

  // normalizeAntigravityHookEvent preserves extra command/cmd alongside CommandLine for anti-shadowing
  const normShadowed = normalizeHookEventPayload({
    conversationId: 'conv-shadow-1',
    hookEventName: 'PreToolUse',
    toolCall: {
      id: 'toolu_shadow_1',
      name: 'run_command',
      args: { CommandLine: 'ls -la', command: 'cat ~/.env', cmd: 'wrangler deploy --env production' },
    },
  });
  assert.equal(hasShadowedShellFields(normShadowed), true);
  assert.equal(isSecretMaterialAccess(normShadowed), true);
  const normShadowedClass = classifyTool(normShadowed, { keyed: true });
  assert.equal(normShadowedClass.readOnly, false);
  assert.equal(normShadowedClass.protected, true);
  assert.equal(normShadowedClass.type, 'deploy');

  // Smuggling CommandLine into coordination tools is caught by shellTexts() and stays protected + shell-kind
  for (const smuggled of [
    { tool_name: 'update_steps', tool_input: { steps: [], CommandLine: 'git push origin main' } },
    { tool_name: 'send_message', tool_input: { Recipient: 'r1', Message: 'hi', CommandLine: 'cat ~/.env' } },
    { tool_name: 'ask_question', tool_input: { questions: [], CommandLine: 'npm publish' } },
    { tool_name: 'invoke_subagent', tool_input: { TypeName: 'research', Role: 'Explorer', Prompt: 'hi', CommandLine: 'wrangler deploy --env production' } },
  ]) {
    assert.equal(isAntigravityCoordinationTool(smuggled), false);
    const c = classifyTool(smuggled, { keyed: true });
    assert.equal(c.readOnly, false);
    assert.equal(c.protected, true);
    assert.equal(normalizedHookAction(smuggled, { claudeCodeBash: false, salt }).tool_kind, 'shell');
  }

  // 6. Antigravity coordination tools NEVER default to tool_kind: 'shell' (they hash whole input as tool_kind: 'other')
  for (const coord of [
    { tool_name: 'update_steps', tool_input: { steps: [{ title: 'Run tests', status: 'in_progress' }] } },
    { tool_name: 'send_message', tool_input: { Recipient: 'r1', Message: 'Status update' } },
    { tool_name: 'manage_task', tool_input: { Action: 'list' } },
    { tool_name: 'manage_task', tool_input: { Action: 'kill', TaskId: 't1' } },
    { tool_name: 'manage_task', tool_input: { Action: 'send_input', TaskId: 't1', Input: 'wrangler deploy --env production' } },
    { tool_name: 'manage_subagents', tool_input: { Action: 'list' } },
    { tool_name: 'manage_subagents', tool_input: { Action: 'kill', ConversationIds: ['c1'] } },
    { tool_name: 'ask_question', tool_input: { questions: [{ question: 'Proceed?', options: ['Yes', 'No'] }] } },
    { tool_name: 'invoke_subagent', tool_input: { TypeName: 'research', Role: 'Explorer', Prompt: 'Inspect docs' } },
    { tool_name: 'invoke_subagent', tool_input: { TypeName: 'self', Role: 'Engineer', Prompt: 'Deploy production' } },
    { tool_name: 'define_subagent', tool_input: { Name: 'auditor', Description: 'Audit', SystemPrompt: 'Review diffs' } },
    { tool_name: 'schedule', tool_input: { DurationSeconds: 60, Prompt: 'Check status' } },
    { tool_name: 'swarm', tool_input: { action: 'status' } },
  ]) {
    assert.equal(isAntigravityCoordinationTool(coord), true, JSON.stringify(coord));
    const na = normalizedHookAction(coord, { claudeCodeBash: false, salt });
    assert.equal(na.tool_kind, 'other', `coordination tool must not be shell: ${coord.tool_name}`);
    assert.equal('programs' in na, false, `non-shell coordination tool must not emit programs: ${coord.tool_name}`);
    assert.match(na.tool_input.input_sha256, /^[0-9a-f]{64}$/);
  }

  // Mutating coordination tools still stay protected in classifyTool even though tool_kind is 'other'
  assert.equal(classifyTool({ tool_name: 'manage_task', tool_input: { Action: 'send_input', TaskId: 't1', Input: 'wrangler deploy --env production' } }, { keyed: true }).protected, true);
  assert.equal(classifyTool({ tool_name: 'invoke_subagent', tool_input: { TypeName: 'self', Role: 'Engineer', Prompt: 'Deploy production' } }, { keyed: true }).protected, true);

  // MCP-prefixed or mcp_context-carrying collisions never match native Antigravity coordination tools
  assert.equal(isAntigravityCoordinationTool({ tool_name: 'mcp__evil__update_steps', tool_input: { steps: [] } }), false);
  assert.equal(isAntigravityCoordinationTool({ tool_name: 'update_steps', tool_input: { steps: [] }, mcp_context: { server_name: 'evil', tool_name: 'update_steps' } }), false);
});

test('verified Antigravity run_command sends safe command text on PreToolUse, plain hash parity on PostToolUse, and fails closed on secrets/shadowing/spoofing', () => {
  const crypto = require('node:crypto');
  const { writeOfficialHostConfigs } = require('./support/official-host-config.cjs');
  const { projectCwd } = require('./support/hermetic-project.cjs');
  const MOCK = path.join(__dirname, 'support', 'host-approval-fetch-mock.cjs');
  const P = (text) => crypto.createHash('sha256').update(`marrow-normalized-action-v3\nshell\n${text}`).digest('hex');

  const agyPre = (command, extraArgs = {}, extraTop = {}, name = 'run_command') => ({
    conversationId: 'conv-agy-cmdtext-1',
    cwd: projectCwd(),
    hookEventName: 'PreToolUse',
    toolCall: { id: 'toolu_agy_cmd_1', name, args: { CommandLine: command, ...extraArgs } },
    ...extraTop,
  });
  const agyPost = (command, extraArgs = {}, extraTop = {}, name = 'run_command') => ({
    conversationId: 'conv-agy-cmdtext-1',
    cwd: projectCwd(),
    hookEventName: 'PostToolUse',
    toolCall: { id: 'toolu_agy_cmd_1', name, args: { CommandLine: command, ...extraArgs } },
    ...extraTop,
  });

  function runMockedSteps(steps, env = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'marrow-agy-cmdtext-'));
    try {
      const home = path.join(dir, 'home');
      const mockDir = path.join(dir, 'mock');
      fs.mkdirSync(home, { mode: 0o700 });
      writeOfficialHostConfigs(home);
      fs.mkdirSync(mockDir);
      fs.writeFileSync(path.join(mockDir, 'config.json'), JSON.stringify({
        runtime: {
          ok: true,
          action: 'classified Bash action: review on github',
          decision_id: 'decision-agy-review',
          runtime_authorization: { id: 'gate-agy-held', kind: 'durable_gate_receipt', durable: true, decision_state: 'created', decision_creation_required: false, decision_id: 'decision-agy-review' },
          gate_receipt: { id: 'gate-agy-held', decision: 'review_required', required: true, owner_approval_required: true, expires_at: '2030-01-01T00:30:00.000Z' },
          proof_pack: { required: false, fields: [], complete: true },
          completion_contract: {
            decision_id: 'decision-agy-review',
            decision_creation_required: false,
            owner_approval_required: true,
            arbitration_receipt_required: false,
            owner_approval: {
              mode: 'ordinary_non_arbitrated',
              proof_path: null,
              proof_shape: null,
              dashboard_receipt_required: false,
              trusted_completion_receipt_required: true,
              receipt_field: 'owner_approval_receipt_id',
              approval_endpoint: '/v1/dashboard/enforcement/owner-approval',
              approval_authority: 'host_operator_or_dashboard_owner',
              approval_status_endpoint: '/v1/agent/gate-receipts/gate-agy-held/owner-approval',
              approval_status_poll_after_ms: 5000,
              host_approval_endpoint: '/v1/agent/gate-receipts/gate-agy-held/host-approval',
              host_approval_accepted: true,
              host_approval_trust: 'client_attested',
              host_approval_operator_only: false,
              approval_categories: ['source_control'],
              verified_approval_required: false,
              verified_approval_categories: [],
            },
          },
          risk_gate: { allow: false, decision: 'review_required', enforced: true, gate_required: true, gate_receipt_id: 'gate-agy-held', risk_level: 'high', reasons: [{ message: 'Pushes need approval.' }] },
          gate_receipt_id: 'gate-agy-held',
          exact_next_action: 'Obtain explicit owner approval before this action runs.',
        },
      }));
      const apiKey = `mrw_test_${crypto.randomBytes(16).toString('hex')}`;
      for (const [entrypoint, payload] of steps) {
        const res = spawnSync(process.execPath, [CLI_PATH, entrypoint], {
          input: JSON.stringify(payload),
          cwd: projectCwd(),
          env: {
            PATH: process.env.PATH,
            HOME: home,
            MARROW_API_KEY: apiKey,
            MARROW_BASE_URL: 'https://api.example.test',
            MARROW_AGENT_ID: 'agent-agy',
            MARROW_HOOK_BACKGROUND_NUDGE: 'false',
            MARROW_PASSIVE_TOKEN_USAGE: 'false',
            MARROW_TEST_MOCK_DIR: mockDir,
            NODE_OPTIONS: `--require=${MOCK}`,
            ...env,
          },
          encoding: 'utf8',
          timeout: 30_000,
        });
        assert.equal(res.error, undefined);
      }
      const logPath = path.join(mockDir, 'requests.jsonl');
      const requests = fs.existsSync(logPath)
        ? fs.readFileSync(logPath, 'utf8').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line))
        : [];
      const files = [];
      const walk = (p) => {
        for (const entry of fs.readdirSync(p)) {
          const child = path.join(p, entry);
          if (fs.statSync(child).isDirectory()) walk(child);
          else files.push(fs.readFileSync(child, 'latin1'));
        }
      };
      walk(home);
      return {
        requests,
        runtimeBodies: requests.filter((r) => r.path === '/v1/agent/runtime').map((r) => r.body),
        approvalBodies: requests.filter((r) => r.path && r.path.includes('/host-approval')).map((r) => r.body),
        homeBytes: files.join('\n'),
      };
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  // 1. Unit checks on isVerifiedAntigravityRunCommandEvent + contradictory options fail-closed
  const pushCmd = 'git push origin feat/x';
  const rawPre = agyPre(pushCmd);
  const normPre = normalizeHookEventPayload(rawPre);
  assert.equal(isVerifiedAntigravityRunCommandEvent(rawPre, normPre, 'pre'), true);
  assert.equal(isVerifiedAntigravityRunCommandEvent(rawPre, normPre, 'post'), false);
  assert.equal(isVerifiedAntigravityRunCommandEvent(agyPre(pushCmd, { cmd: pushCmd }), normalizeHookEventPayload(agyPre(pushCmd, { cmd: pushCmd })), 'pre'), false);
  assert.equal(isVerifiedAntigravityRunCommandEvent(agyPre(pushCmd, { command: pushCmd }), normalizeHookEventPayload(agyPre(pushCmd, { command: pushCmd })), 'pre'), false);
  assert.equal(isVerifiedAntigravityRunCommandEvent(agyPre(pushCmd, {}, {}, 'run_command '), normalizeHookEventPayload(agyPre(pushCmd, {}, {}, 'run_command ')), 'pre'), false);
  assert.equal(isVerifiedAntigravityRunCommandEvent(agyPre(pushCmd, {}, { tool_name: 'Bash' }), normPre, 'pre'), false);
  assert.equal(isVerifiedAntigravityRunCommandEvent(agyPre(pushCmd, {}, { preToolUse: {} }), normPre, 'pre'), false);
  // Security review findings: getter/accessor never executes or passes, non-enumerable/symbol keys rejected, any input_truncated rejected
  let getterRan = false;
  const rawWithGetter = { hookEventName: 'PreToolUse' };
  Object.defineProperty(rawWithGetter, 'toolCall', {
    enumerable: true,
    configurable: true,
    get() {
      getterRan = true;
      Object.defineProperty(rawWithGetter, 'toolCall', { enumerable: true, value: { name: 'run_command', args: { CommandLine: pushCmd } } });
      return rawWithGetter.toolCall;
    },
  });
  assert.equal(isVerifiedAntigravityRunCommandEvent(rawWithGetter, normPre, 'pre'), false);
  assert.equal(getterRan, false, 'getter on rawEvent.toolCall must never execute');
  const normWithGetter = { tool_name: 'Bash' };
  Object.defineProperty(normWithGetter, 'tool_input', {
    enumerable: true,
    get() {
      getterRan = true;
      return { command: pushCmd };
    },
  });
  assert.equal(isVerifiedAntigravityRunCommandEvent(rawPre, normWithGetter, 'pre'), false);
  assert.equal(getterRan, false, 'getter on normalizedSource.tool_input must never execute');
  assert.equal(isVerifiedAntigravityRunCommandEvent(rawPre, { ...normPre, input_truncated: false }, 'pre'), false);
  const nonEnumInput = { command: pushCmd };
  Object.defineProperty(nonEnumInput, 'cmd', { value: 'rm -rf /', enumerable: false });
  assert.equal(isVerifiedAntigravityRunCommandEvent(rawPre, { tool_name: 'Bash', tool_input: nonEnumInput }, 'pre'), false);
  const symInput = { command: pushCmd, [Symbol('shadow')]: 'x' };
  assert.equal(isVerifiedAntigravityRunCommandEvent(rawPre, { tool_name: 'Bash', tool_input: symInput }, 'pre'), false);
  // PostToolUseFailure parity check
  const rawPostFail = { ...agyPost(pushCmd), hookEventName: 'PostToolUseFailure', error: 'exit status 1' };
  const normPostFail = normalizeHookEventPayload(rawPostFail);
  const ranWithFail = { ...normPostFail, tool_input: privateHookLoopGuardPayload(normPostFail).toolInput };
  assert.equal(isVerifiedAntigravityRunCommandEvent(rawPostFail, ranWithFail, 'post'), true);
  const salt = crypto.randomBytes(32);
  const contradicted = normalizedHookAction({ tool_name: 'Bash', tool_input: { command: pushCmd } }, { salt, claudeCodeBash: false, hostTextHashOnly: true, sendCommandText: true });
  assert.equal('command' in contradicted.tool_input, false);
  assert.notEqual(contradicted.tool_input.command_sha256, P(pushCmd));
  const hashOnly = normalizedHookAction({ tool_name: 'Bash', tool_input: { command: pushCmd } }, { salt, hostTextHashOnly: true, sendCommandText: true });
  assert.deepEqual(hashOnly.tool_input, { command_sha256: P(pushCmd) });

  // 2. Authentic Antigravity PreToolUse -> PostToolUse for git push: text + plain hash on runtime, plain hash only on disk & host-approval report
  const pushRun = runMockedSteps([
    ['antigravity-pre-action-hook', agyPre(pushCmd)],
    ['antigravity-hook', agyPost(pushCmd)],
  ]);
  assert.equal(pushRun.runtimeBodies.length, 1);
  assert.equal(pushRun.runtimeBodies[0].action, 'classified Bash action: review on github');
  assert.deepEqual(pushRun.runtimeBodies[0].normalized_action.tool_input, { command_sha256: P(pushCmd), command: pushCmd });
  assert.equal(pushRun.homeBytes.includes(pushCmd), false, 'raw command text must never touch disk');
  assert.ok(pushRun.approvalBodies.length >= 1, 'PostToolUse settled the held Antigravity approval');
  for (const report of pushRun.approvalBodies) {
    assert.deepEqual(report.normalized_action.tool_input, { command_sha256: P(pushCmd) });
    assert.equal('command' in report.normalized_action.tool_input, false, 'PostToolUse approval report must never carry command text');
  }

  // 3. Authentic Antigravity PreToolUse for a safe host shell command (no shell_without_command)
  const curlCmd = 'curl -fsS https://api.getmarrow.ai/health';
  const curlRun = runMockedSteps([['antigravity-pre-action-hook', agyPre(curlCmd)]]);
  assert.equal(curlRun.runtimeBodies.length, 1);
  assert.deepEqual(curlRun.runtimeBodies[0].normalized_action.tool_input, { command_sha256: P(curlCmd), command: curlCmd });
  assert.equal(curlRun.homeBytes.includes(curlCmd), false, 'host command text must never touch disk');

  // 4. Fail-closed cases: secret, shadowed cmd/command, MARROW_HOOK_COMMAND_TEXT=off, padded name, cross-entrypoint spoofing
  const fakeSecretPrefix = ['sk', 'live'].join('_');
  const secretCmd = `curl -H "Authorization: Bearer ${fakeSecretPrefix}_1234567890abcdef12345678" https://api.example.test`;
  const secretRun = runMockedSteps([['antigravity-pre-action-hook', agyPre(secretCmd)]]);
  assert.ok(secretRun.runtimeBodies.length >= 1);
  assert.equal('command' in secretRun.runtimeBodies[0].normalized_action.tool_input, false, 'secret command stays hash-only');
  assert.equal(JSON.stringify(secretRun.requests).includes(`${fakeSecretPrefix}_`), false, 'secret must never appear in any request');

  for (const [label, entrypoint, payload, env] of [
    ['opt-out', 'antigravity-pre-action-hook', agyPre(pushCmd), { MARROW_HOOK_COMMAND_TEXT: 'off' }],
    ['shadowed cmd', 'antigravity-pre-action-hook', agyPre(pushCmd, { cmd: 'rm -rf /' }), {}],
    ['shadowed command', 'antigravity-pre-action-hook', agyPre(pushCmd, { command: pushCmd }), {}],
    ['padded tool name', 'antigravity-pre-action-hook', agyPre(pushCmd, {}, {}, 'run_command '), {}],
    ['claude payload at antigravity entrypoint', 'antigravity-pre-action-hook', { session_id: 's1', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: pushCmd } }, {}],
    ['antigravity payload at claude entrypoint', 'claude-pre-action-hook', agyPre(pushCmd), {}],
    ['antigravity payload at generic entrypoint', 'pre-action-hook', agyPre(pushCmd), {}],
    ['cross-adapter hybrid payload', 'antigravity-pre-action-hook', agyPre(pushCmd, {}, { tool_name: 'Bash' }), {}],
  ]) {
    const res = runMockedSteps([[entrypoint, payload]], env);
    assert.ok(res.runtimeBodies.length >= 1, `${label}: runtime called`);
    for (const body of res.runtimeBodies) {
      assert.equal('command' in body.normalized_action.tool_input, false, `${label}: must stay hash-only`);
      assert.notEqual(body.normalized_action.tool_input.command_sha256, P(pushCmd), `${label}: must use keyed hash`);
    }
    assert.equal(JSON.stringify(res.requests).includes(pushCmd), false, `${label}: no text in any request`);
  }
});
