import { normalizedHookAction } from './normalized-action';
import { captureCodexNativeUsage } from './codex-native-usage';
import { marrowModelUsage, validateBaseUrl } from './index';
import { extractModelUsageFromUnknown, modelUsageCaptureContextFromEnv } from './habit-loop-copy';
import { backgroundNudgeEnabled, payloadBoundEvent, recordLifecycleEvent } from './lifecycle-spool';
import { classifyTool } from './hook-pre-action';
import { readLocalControlState } from './control-state';
import { recordSessionBypass } from './owner-bypass';
import { armKeylessNotice } from './keyless-notice';
import { marrowSessionId } from './session-id';
import { isOfficialMarrowMcpEvent, isReadOnlyToolEvent, normalizeHookToolName } from './hook-tool-policy';
import { isOfficialMarrowMcpEventOnHost } from './own-server-identity';
import { recordLocalHookActivity } from './hook-activity';
import {
  buildPendingProofHandoffText,
  commitPendingDecisionOutcome,
  flushPendingCommitRetries,
  takePendingDecision,
  type PendingDecisionRecord,
} from './pending-decisions';
import { recordSessionLoopOutcome, type LoopGuardOperation } from './session-loop-guard';
import {
  approvalHostFor,
  flushHoldOutbox,
  hostSessionIdFor,
  noteDialogShown,
  ranHoldDecision,
  settleAfterTool,
  settleToolBatch,
  type HoldContext,
} from './host-approval';
import {
  ACTION_RESULT_HOOK_COMMAND,
  findHookSettingsPath,
  clientReportedHookLifecycleIdentity,
  NATIVE_HOOK_MATCHER,
  isVerifiedAntigravityRunCommandEvent,
  normalizeHookEventPayload,
  PERMISSION_REQUEST_HOOK_COMMAND,
  privateHookLoopGuardPayload,
  readHookSettingsForInstall,
  reconcileMarrowCommandHook,
  resolveNativeHookIdentity,
  stableSessionWorkflowId,
  stableToolCorrelation,
  exactHookTarget,
} from './hook-contract';

export const AUTO_HOOK_COMMAND = ACTION_RESULT_HOOK_COMMAND;
export const AUTO_HOOK_MATCHER = NATIVE_HOOK_MATCHER;
const HOOK_DEBUG = process.env.MARROW_HOOK_DEBUG === 'true';

function debug(msg: string): void {
  if (HOOK_DEBUG) process.stderr.write(msg + '\n');
}

interface HookEvent {
  tool_calls?: unknown;
  transcript_path?: unknown;
  session_id?: string;
  conversation_id?: string;
  generation_id?: string;
  task_id?: string;
  hook_event_name?: string;
  tool_use_id?: string;
  tool_name?: string;
  tool_input?: unknown;
  tool_response?: unknown;
  tool_result?: unknown;
  tool_output?: unknown;
  error?: unknown;
  error_message?: unknown;
  failure_type?: unknown;
  duration_ms?: unknown;
  success?: unknown;
  is_interrupt?: boolean;
}

interface HookInstallResult {
  settingsPath: string;
  installed: boolean;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function getString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

function normalizeToolName(toolName: string): string {
  return normalizeHookToolName(toolName);
}

export function shouldSkipAutoLog(event: HookEvent): boolean {
  return isReadOnlyToolEvent(event);
}

export function deriveAction(event: HookEvent, harness?: string, raw?: unknown): string | null {
  const toolName = getString(event.tool_name);
  if (!toolName || shouldSkipAutoLog(event)) return null;
  if (harness === undefined ? isOfficialMarrowMcpEvent(event) : isOfficialMarrowMcpEventOnHost(harness, event, raw)) return null;
  // An own label whose server the host check did not prove is another server's protected tool.
  // postTool: the PostToolUse path asks no environment-print check, so it never loads the seatbelt mapper (classifyTool).
  if (isOfficialMarrowMcpEvent(event)) return classifyTool(event, { ownUnproven: true, postTool: true }).action;
  return classifyTool(event, { postTool: true }).action;
}

export function deriveToolOutcome(event: HookEvent): { success: boolean; unknown?: boolean; duration_ms?: number } {
  const response = event.tool_output ?? event.tool_response ?? event.tool_result;
  const responseRecord = asRecord(response);
  const errorValue = responseRecord?.error;

  const failed = event.hook_event_name === 'PostToolUseFailure'
    || event.error != null
    || event.error_message != null
    || event.failure_type != null
    || event.success === false
    || errorValue !== undefined && errorValue !== null
    || responseRecord?.is_error === true
    || responseRecord?.success === false
    || (typeof responseRecord?.exit_code === 'number' && responseRecord.exit_code !== 0)
    || /^(?:failed|error|blocked)$/i.test(String(responseRecord?.status || ''));

  const duration = typeof event.duration_ms === 'number' && Number.isFinite(event.duration_ms)
    ? Math.max(0, Math.min(300_000, Math.round(event.duration_ms)))
    : undefined;
  // A host that does not report the result (Cursor's after-execution events): unknown, unless it says it failed.
  const unknown = !failed && (event as Record<string, unknown>).outcome_unknown === true;
  return { success: !failed, ...(unknown ? { unknown: true } : {}), ...(duration === undefined ? {} : { duration_ms: duration }) };
}

async function readStdin(): Promise<string> {
  const chunks: string[] = [];
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return chunks.join('');
}

export function installPostToolUseHook(startDir: string = process.cwd()): HookInstallResult {
  const fs = require('fs') as typeof import('fs');
  const path = require('path') as typeof import('path');

  const settingsPath = findHookSettingsPath(startDir);
  const settings = readHookSettingsForInstall(startDir);

  const hooks = asRecord(settings.hooks) || {};
  const success = reconcileMarrowCommandHook(settings, 'PostToolUse', 'hook', AUTO_HOOK_COMMAND, AUTO_HOOK_MATCHER);
  const failure = reconcileMarrowCommandHook(settings, 'PostToolUseFailure', 'hook', AUTO_HOOK_COMMAND, AUTO_HOOK_MATCHER);

  settings.hooks = {
    ...hooks,
    PostToolUse: success.entries,
    PostToolUseFailure: failure.entries,
  };

  fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
  fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2) + '\n');

  return {
    settingsPath,
    installed: success.changed || failure.changed,
  };
}

let spooledLifecycleEvent = false;
/** True only when the latest runHookCommand call spooled an event for background delivery. */
export function hookSpooledLifecycleEvent(): boolean {
  return spooledLifecycleEvent;
}

function holdContextFor(
  identity: ReturnType<typeof resolveNativeHookIdentity>,
  event: HookEvent,
  sessionIdOverride?: string,
): HoldContext | null {
  const apiKey = identity.environment.apiKey || '';
  if (!apiKey) return null;
  let baseUrl: string;
  try {
    baseUrl = validateBaseUrl(identity.environment.baseUrl || 'https://api.getmarrow.ai');
  } catch {
    return null;
  }
  const sessionId = sessionIdOverride || marrowSessionId(identity.environment.sessionId || getString(event.session_id) || getString(event.conversation_id)
    || getString(event.task_id) || stableSessionWorkflowId(undefined, [identity.harness, process.cwd()]), identity.agent_id);
  return {
    apiKey,
    baseUrl,
    sessionId,
    agentId: identity.agent_id,
    harness: identity.harness,
    host: approvalHostFor(identity.harness),
    hostSessionId: hostSessionIdFor([event.session_id, event.conversation_id, event.task_id], sessionId),
  };
}

/** Model-facing context for a held call that ran (never contains an approval code). */
let heldActionContext: string | null = null;
let lastHookEventName: unknown = null;

function emitHeldActionContext(identity: ReturnType<typeof resolveNativeHookIdentity>, eventName: unknown): boolean {
  const text = heldActionContext;
  heldActionContext = null;
  if (!text || !['claude-code', 'codex', 'mcp-client', 'antigravity', 'gemini'].includes(identity.harness)) return false;
  const hookEventName = identity.harness === 'gemini'
    ? 'AfterTool'
    : eventName === 'PostToolUseFailure'
      ? 'PostToolUseFailure'
      : 'PostToolUse';
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName,
      additionalContext: text,
    },
  }));
  return true;
}

export async function runHookCommand(input?: unknown): Promise<void> {
  spooledLifecycleEvent = false;
  heldActionContext = null;
  lastHookEventName = null;
  const identity = resolveNativeHookIdentity(process.argv[2]);
  if (process.env.MARROW_AUTO_HOOK === 'false') {
    await recordSessionBypass('hooks_switched_off', identity, input);
    if (identity.harness === 'gemini' || identity.harness === 'antigravity') process.stdout.write('{}');
    return;
  }

  // Only a valid file that says "disabled" switches this hook off. A file that cannot be read or is invalid
  // never does: the hook runs as if control were on (the prompt hook tells the person once).
  try { if (!readLocalControlState().enabled) { if (identity.harness === 'gemini' || identity.harness === 'antigravity') process.stdout.write('{}'); return; } }
  catch { /* unreadable control state: keep checking */ }

  try {
    let event: HookEvent;
    let rawEvent: unknown = input;
    if (input === undefined) {
      const raw = (await readStdin()).trim();
      if (!raw) return;
      try {
        rawEvent = JSON.parse(raw);
        event = normalizeHookEventPayload(rawEvent) as HookEvent;
      } catch {
        debug('[marrow-hook] skipped invalid JSON');
        return;
      }
    } else {
      event = normalizeHookEventPayload(input) as HookEvent;
    }
    lastHookEventName = event.hook_event_name;

    const resolvedEnv = identity.environment;
    // MCP-5: control is on and no key resolves, so this hook records nothing: say so once per session, whatever the event is.
    if (!resolvedEnv.apiKey) armKeylessNotice(identity.harness, resolvedEnv.sessionId || getString(event.session_id) || getString(event.conversation_id) || getString(event.task_id));
    if (identity.harness === 'codex' && resolvedEnv.apiKey && process.env.MARROW_PASSIVE_TOKEN_USAGE !== 'false') {
      const context = modelUsageCaptureContextFromEnv();
      const supplied = extractModelUsageFromUnknown(event.tool_response, context)
        || extractModelUsageFromUnknown(event.tool_result, context)
        || extractModelUsageFromUnknown(event.tool_output, context)
        || extractModelUsageFromUnknown(event, context);
      if (!supplied) {
        const codexSessionId = marrowSessionId(resolvedEnv.sessionId || getString(event.session_id) || getString(event.conversation_id) || getString(event.task_id)
          || stableSessionWorkflowId(undefined, [identity.harness, process.cwd()]), identity.agent_id);
        const codexWorkflowId = stableSessionWorkflowId(codexSessionId, event.generation_id || event.tool_use_id || event.task_id);
        await captureCodexNativeUsage(event, resolvedEnv.apiKey,
          validateBaseUrl(resolvedEnv.baseUrl || 'https://api.getmarrow.ai'), identity.agent_id, { workflowId: codexWorkflowId });
      }
    }
    if (event.hook_event_name === 'PostToolBatch') {
      // Claude Code, installed async: decides still-open asked calls of the batch.
      const batchContext = holdContextFor(identity, event);
      if (batchContext) {
        await settleToolBatch(batchContext, { toolCalls: event.tool_calls, transcriptPath: event.transcript_path });
        await flushHoldOutbox(batchContext);
      }
      return;
    }
    if (isOfficialMarrowMcpEventOnHost(identity.harness, event, rawEvent)) {
      return;
    }
    const privateLoopPayload = privateHookLoopGuardPayload(event);
    // Antigravity, Gemini, and Grok after-events keep tool_input empty on the normalized event and
    // retain the executed input only in the private (never sent on wire) payload. Restore it once
    // locally so classification, skip-checks, action derivation, hold settlement, and correlation
    // match PreToolUse without ever placing raw tool_input on the wire.
    const ranWith: HookEvent = privateLoopPayload.toolInput !== undefined
      ? { ...event, tool_input: privateLoopPayload.toolInput }
      : event;
    // Labels and the loop guard's read-only flag only: no mapper on this path (postTool), so it adds ~no latency.
    const classified = classifyTool(ranWith, { ownUnproven: isOfficialMarrowMcpEvent(ranWith), postTool: true });
    const sessionId = marrowSessionId(resolvedEnv.sessionId || getString(event.session_id) || getString(event.conversation_id) || getString(event.task_id)
      || stableSessionWorkflowId(undefined, [identity.harness, process.cwd()]), identity.agent_id);
    const agentId = identity.agent_id;
    const outcome = deriveToolOutcome(event);
    const loopOperation: LoopGuardOperation = {
      sessionId,
      agentId,
      harness: identity.harness,
      toolName: event.tool_name,
      toolInput: ranWith.tool_input,
      invocationId: event.tool_use_id,
      readOnly: classified.readOnly,
    };
    try {
      recordSessionLoopOutcome(
        loopOperation,
        outcome.success,
        privateLoopPayload.toolResult ?? event.tool_output ?? event.tool_response ?? event.tool_result
          ?? { success: event.success, error: event.error, failure_type: event.failure_type },
      );
    } catch {
      debug('[marrow-hook] local loop guard state is unsafe');
    }

    // A held call that ran: the operator allowed it in the host prompt, or a
    // waited hold was approved and retried. Report and close, or hand off.
    const heldContext = holdContextFor(identity, event, sessionId);
    const correlation = stableToolCorrelation({ ...ranWith, session_id: sessionId });
    const hookTarget = exactHookTarget(ranWith);
    let pendingDecision: PendingDecisionRecord | null = null;
    if (heldContext) {
      recordLocalHookActivity({ host: identity.harness, stage: 'native_hooks:action_result' });
      const antigravityPostRunCommand = process.argv[2] === 'antigravity-hook' && identity.harness === 'antigravity'
        && isVerifiedAntigravityRunCommandEvent(rawEvent, ranWith as Record<string, unknown>, 'post');
      const handoff = await settleAfterTool(heldContext, {
        correlation,
        target: hookTarget,
        toolUseId: getString(event.tool_use_id) || null,
        generationId: getString(event.generation_id) || null,
        success: outcome.unknown ? null : outcome.success,
        normalizedAction: () => normalizedHookAction(ranWith, antigravityPostRunCommand ? { hostTextHashOnly: true } : undefined),
      }).catch(() => null);
      if (handoff) {
        heldActionContext = handoff;
      } else {
        const pendingScope = { apiKey: heldContext.apiKey, baseUrl: heldContext.baseUrl, agentId: heldContext.agentId };
        pendingDecision = takePendingDecision(pendingScope, {
          sessionId,
          toolUseId: getString(event.tool_use_id) || null,
          correlation,
          actionHash: hookTarget,
        });
        if (pendingDecision && !outcome.unknown) {
          if (pendingDecision.proof_required && outcome.success) {
            heldActionContext = buildPendingProofHandoffText(pendingDecision);
          } else {
            await commitPendingDecisionOutcome(pendingScope, pendingDecision, {
              success: outcome.success,
              harness: identity.harness,
              timeoutMs: 1_500,
            }).catch(() => undefined);
          }
        } else {
          // Resend due queued reports and spooled commits only when this call did no active settlement work.
          await Promise.all([
            flushHoldOutbox(heldContext, 1, 2_000).catch(() => undefined),
            flushPendingCommitRetries(pendingScope, 1, 1_000).catch(() => 0),
          ]);
        }
      }
    }

    if (shouldSkipAutoLog(ranWith)) {
      debug('[marrow-hook] recorded read-only result locally; skipped network event');
      return;
    }

    const action = deriveAction(ranWith, identity.harness, rawEvent);
    if (!action) return;

    const apiKey = resolvedEnv.apiKey || '';
    if (!apiKey) {
      debug(`[marrow-hook] skipped missing MARROW_API_KEY. ${resolvedEnv.exactFix}`);
      return;
    }

    const baseUrl = validateBaseUrl(resolvedEnv.baseUrl || 'https://api.getmarrow.ai');
    const { success } = outcome;

    const toolName = normalizeToolName(getString(event.tool_name) || 'tool');
    const eventType = toolName === 'bash'
      ? success ? 'command_completed' : 'command_failed'
      : success ? 'tool_completed' : 'tool_failed';
    const lifecycleCorrelation = correlation;
    // One record per attempt: its id names its payload, so the same action run again is a new record.
    // Spool only: PostToolUse runs on every tool call, so it must add ~no latency.
    // cli.ts launches a detached background nudge that delivers the spooled event.
    // With the nudge disabled (MARROW_HOOK_BACKGROUND_NUDGE=false) keep bounded inline delivery.
    const deferred = backgroundNudgeEnabled();
    const holdDecision = ranHoldDecision(heldContext, lifecycleCorrelation, getString(event.tool_use_id) || null, getString(event.generation_id) || null);
    const lifecycleDecision = holdDecision.decision_id
      ? holdDecision
      : pendingDecision
        ? { decision_id: pendingDecision.decision_id }
        : {};
    const workflowId = stableSessionWorkflowId(sessionId, event.generation_id || event.tool_use_id || event.task_id);
    const receipt = await recordLifecycleEvent({
      apiKey,
      baseUrl,
      deferDelivery: deferred,
      event: payloadBoundEvent(`posttool-${lifecycleCorrelation}`, {
        event_type: outcome.unknown ? 'tool_completed' : eventType,
        ...clientReportedHookLifecycleIdentity(identity),
        session_id: sessionId,
        workflow_id: workflowId,
        correlation_id: lifecycleCorrelation,
        // The decision of this call's own local hold or tracked pre-action decision; never from the event.
        ...lifecycleDecision,
        action,
        target: classified.target,
        surfaces: classified.surfaces,
        risk_level: classified.risk,
        // An unknown result is recorded as unknown, never as a success; a known one is the host's result, not a closed outcome.
        ...(outcome.unknown ? { outcome_state: 'unknown' as const } : { success }),
      }),
    });
    spooledLifecycleEvent = deferred && receipt.queued;

    if (identity.harness !== 'grok' && process.env.MARROW_PASSIVE_TOKEN_USAGE !== 'false') {
      const capture = modelUsageCaptureContextFromEnv();
      const usage = extractModelUsageFromUnknown(event.tool_response, capture)
        || extractModelUsageFromUnknown(event.tool_result, capture)
        || extractModelUsageFromUnknown(event.tool_output, capture)
        || extractModelUsageFromUnknown(event, capture);
      if (usage) {
        await marrowModelUsage(apiKey, baseUrl, {
          ...usage,
          workflow_id: usage.workflow_id || workflowId,
          source: 'mcp_post_tool_use',
          marrow_intervention: 'passive_model_usage_capture',
          success,
          action_type: classified.type || 'tool',
        }, sessionId, agentId).catch(() => undefined);
      }
    }

  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    debug(`[marrow-hook] ${message}`);
  } finally {
    const emitted = emitHeldActionContext(identity, lastHookEventName);
    if (!emitted && (identity.harness === 'gemini' || identity.harness === 'antigravity')) {
      process.stdout.write('{}');
    }
  }
}

/**
 * Claude Code PermissionRequest, pass-through: notes that the host is about to
 * show its own permission dialog for an asked (held) call. It never prints a
 * decision, so it cannot answer the dialog; setup installs it with async: true.
 * PermissionRequest input has no tool_use_id, so the call is matched on the
 * session, the tool name and the tool input.
 */
export async function runPermissionRequestHookCommand(input?: unknown): Promise<void> {
  try {
    const identity = resolveNativeHookIdentity(process.argv[2]);
    if (process.env.MARROW_AUTO_HOOK === 'false') { await recordSessionBypass('hooks_switched_off', identity, input); return; }
    try { if (!readLocalControlState().enabled) return; } catch { /* unreadable control state: keep checking */ }
    let event: HookEvent;
    if (input === undefined) {
      const raw = (await readStdin()).trim();
      if (!raw || raw.length > 4 * 1024 * 1024) return;
      event = normalizeHookEventPayload(JSON.parse(raw)) as HookEvent;
    } else {
      event = normalizeHookEventPayload(input) as HookEvent;
    }
    if (event.hook_event_name !== undefined && event.hook_event_name !== 'PermissionRequest') return;
    if (!getString(event.tool_name)) return;
    const context = holdContextFor(identity, event);
    if (!context || context.host !== 'claude-code') return;
    noteDialogShown(context, stableToolCorrelation({ ...event, session_id: context.sessionId }));
  } catch {
    debug('[marrow-hook] permission request marker was not recorded');
  }
}

export function installPermissionRequestHook(startDir: string = process.cwd()): HookInstallResult {
  const fs = require('fs') as typeof import('fs');
  const path = require('path') as typeof import('path');
  const settingsPath = findHookSettingsPath(startDir);
  const settings = readHookSettingsForInstall(startDir);
  const hooks = asRecord(settings.hooks) || {};
  // async: the marker never delays or answers the dialog. PostToolBatch runs
  // the result hook in the background to settle declines.
  const permission = reconcileMarrowCommandHook(settings, 'PermissionRequest', 'permission-request-hook', PERMISSION_REQUEST_HOOK_COMMAND, AUTO_HOOK_MATCHER, { async: true });
  const batch = reconcileMarrowCommandHook(settings, 'PostToolBatch', 'hook', AUTO_HOOK_COMMAND, undefined, { async: true });
  settings.hooks = {
    ...hooks,
    PermissionRequest: permission.entries,
    PostToolBatch: batch.entries,
  };
  fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
  fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2) + '\n');
  return { settingsPath, installed: permission.changed || batch.changed };
}
