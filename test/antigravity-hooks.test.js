'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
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
} = require('../dist/hook-pre-action');
const {
  preToolBudgetMs,
  settleBudgetMs,
} = require('../dist/host-approval');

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

  assert.equal(preToolBudgetMs('antigravity'), 4_000);
  assert.equal(settleBudgetMs('antigravity'), 4_000);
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
