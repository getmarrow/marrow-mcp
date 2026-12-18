import { ANTIGRAVITY_USAGE_LIMITS, captureAntigravityNativeUsage } from './antigravity-native-usage';
import { captureClaudeNativeUsage } from './claude-native-usage';
import { captureCodexNativeUsage } from './codex-native-usage';
import { payloadBoundEvent, recordLifecycleEvent } from './lifecycle-spool';
import { marrowModelUsage, marrowSessionEnd, validateBaseUrl } from './index';
import { extractModelUsageFromUnknown, modelUsageCaptureContextFromEnv } from './habit-loop-copy';
import { readFileSync } from 'node:fs';
import {
  findHookSettingsPath,
  clientReportedHookLifecycleIdentity,
  normalizeHookEventPayload,
  readHookSettingsForInstall,
  reconcileMarrowCommandHook,
  resolveNativeHookIdentity,
  SESSION_END_HOOK_COMMAND,
  stableSessionWorkflowId,
} from './hook-contract';
import { readLocalControlState } from './control-state';
import { recordSessionBypass } from './owner-bypass';
import { armKeylessNotice } from './keyless-notice';
import { marrowSessionId } from './session-id';
import { clearSessionLoopGuard } from './session-loop-guard';
import { approvalHostFor, flushHoldOutbox, hostSessionIdFor, noteCursorSession, settleAtPrompt, type HoldContext } from './host-approval';
import { recordLocalHookActivity } from './hook-activity';
import { flushPendingCommitRetries } from './pending-decisions';

export const SESSION_HOOK_COMMAND = SESSION_END_HOOK_COMMAND;
export const ANTIGRAVITY_STOP_BUDGET_MS = 4_500;
const MAX_HOOK_INPUT_BYTES = 64 * 1024;
export const SESSION_END_TIMEOUT_MS = 2_500;
const completedGrokTurns = new Set<string>();
let spooledSessionLifecycleEvent = false;

/** True when the latest runSessionHookCommand spooled a lifecycle event for background delivery. */
export function sessionHookSpooledLifecycleEvent(): boolean {
  return spooledSessionLifecycleEvent;
}

type StopHookSource = {
  session_id?: string;
  conversation_id?: string;
  generation_id?: string;
  tool_use_id?: string;
  task_id?: string;
  transcript_path?: string;
  cwd?: string;
  hook_event_name?: string;
};

function readStopHookInput(input?: unknown): unknown {
  let value = input;
  if (value === undefined) {
    try {
      const raw = readFileSync(0, 'utf8').slice(0, MAX_HOOK_INPUT_BYTES);
      value = raw.trim() ? JSON.parse(raw) : {};
    } catch {
      value = {};
    }
  }
  return value;
}

function readStopHookSource(input: unknown): StopHookSource {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return {};
  const source = normalizeHookEventPayload(input);
  const take = (field: string): string | undefined => {
    const candidate = typeof source[field] === 'string' ? String(source[field]).trim().slice(0, 1024) : '';
    return candidate || undefined;
  };
  return {
    session_id: take('session_id'),
    conversation_id: take('conversation_id'),
    generation_id: take('generation_id'),
    tool_use_id: take('tool_use_id'),
    task_id: take('task_id'),
    transcript_path: take('transcript_path'),
    cwd: take('cwd'),
    hook_event_name: take('hook_event_name'),
  };
}

async function boundedSessionEnd(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string,
  timeoutMs = SESSION_END_TIMEOUT_MS,
): Promise<void> {
  const controller = new AbortController();
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      marrowSessionEnd(apiKey, baseUrl, true, sessionId, agentId, controller.signal),
      new Promise<never>((_resolve, reject) => {
        timeout = setTimeout(() => {
          controller.abort();
          reject(new Error('session end timeout'));
        }, Math.max(50, Math.min(SESSION_END_TIMEOUT_MS, Math.round(timeoutMs))));
      }),
    ]);
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

export function installSessionEndHook(startDir = process.cwd()): { settingsPath: string; installed: boolean } {
  const fs = require('fs') as typeof import('fs');
  const path = require('path') as typeof import('path');
  const target = findHookSettingsPath(startDir);
  const settings = readHookSettingsForInstall(startDir);
  const hooks = settings.hooks && typeof settings.hooks === 'object' && !Array.isArray(settings.hooks)
    ? settings.hooks as Record<string, unknown>
    : {};
  const reconciled = reconcileMarrowCommandHook(settings, 'Stop', 'session-hook', SESSION_HOOK_COMMAND);
  settings.hooks = { ...hooks, Stop: reconciled.entries };
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(settings, null, 2) + '\n');
  return { settingsPath: target, installed: reconciled.changed };
}

export function sessionEndAutoCommitOpen(value?: unknown): boolean {
  if (value === undefined || value === null) return true;
  if (value === false || value === 0 || value === '0' || value === 'false') return false;
  return Boolean(value);
}

export async function runSessionHookCommand(
  input?: unknown,
  options?: { antigravityStopBudgetMs?: number },
): Promise<void> {
  spooledSessionLifecycleEvent = false;
  const startedAt = Date.now();
  const identity = resolveNativeHookIdentity(process.argv[2]);
  try {
    if (process.env.MARROW_AUTO_HOOK === 'false') { await recordSessionBypass('hooks_switched_off', identity, input); return; }
    try { if (!readLocalControlState().enabled) return; } catch { /* unreadable control state: keep checking */ }
    const resolved = identity.environment;
    const payload = readStopHookInput(input);
    const raw = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload as Record<string, unknown> : {};
    if (identity.harness === 'cursor' && raw.hook_event_name === 'sessionStart') {
      // Evidence for Cursor approval prompts: only a local, non-background session is interactive.
      const sessionKey = typeof raw.session_id === 'string' ? raw.session_id : typeof raw.conversation_id === 'string' ? raw.conversation_id : '';
      if (resolved.apiKey && sessionKey) {
        try {
          const context: HoldContext = {
            apiKey: resolved.apiKey,
            baseUrl: validateBaseUrl(resolved.baseUrl || 'https://api.getmarrow.ai'),
            sessionId: sessionKey,
            agentId: identity.agent_id,
            harness: identity.harness,
            host: 'cursor',
            hostSessionId: hostSessionIdFor([sessionKey], sessionKey),
          };
          noteCursorSession(context, { isBackgroundAgent: raw.is_background_agent });
        } catch { /* without evidence Cursor holds are denied, not asked */ }
      }
      process.stdout.write('{}');
      return;
    }
    const source = readStopHookSource(payload);
    const sessionId = marrowSessionId(resolved.sessionId || source.session_id || source.conversation_id || source.task_id
      || stableSessionWorkflowId(undefined, [identity.harness, process.cwd()]), identity.agent_id);
    const agentId = identity.agent_id;
    try { clearSessionLoopGuard({ sessionId, agentId, harness: identity.harness }); } catch { /* session close remains best effort */ }
    if (!resolved.apiKey) {
      armKeylessNotice(identity.harness, resolved.sessionId || (typeof raw.session_id === 'string' ? raw.session_id : undefined));
      return;
    }
    const baseUrl = validateBaseUrl(resolved.baseUrl || 'https://api.getmarrow.ai');
    const holdContext: HoldContext = {
      apiKey: resolved.apiKey,
      baseUrl,
      sessionId,
      agentId,
      harness: identity.harness,
      host: approvalHostFor(identity.harness),
      hostSessionId: hostSessionIdFor([source.session_id, source.conversation_id, source.task_id], sessionId),
    };
    // SessionStart and Stop: a declined dialog can end the turn before PostToolBatch. The session's still-open
    // asked calls are decided from the Claude Code transcript as at UserPromptSubmit; an expired one closes unanswered.
    recordLocalHookActivity({ host: identity.harness, stage: 'native_hooks:session_end' });
    await settleAtPrompt(holdContext, source.transcript_path, source.hook_event_name === 'SessionStart' ? 'SessionStart' : 'Stop').catch(() => 0);
    const workflowId = stableSessionWorkflowId(
      sessionId,
      identity.harness === 'cursor'
        ? [source.conversation_id, source.generation_id, source.tool_use_id]
        : identity.harness === 'cline'
        ? [source.task_id, source.hook_event_name]
        : ['windsurf', 'gemini', 'grok'].includes(identity.harness)
        ? [source.session_id, source.tool_use_id]
        : [source.transcript_path, source.cwd],
    );
    const correlation = workflowId.slice('session-'.length);
    if (identity.harness === 'grok') {
      if (completedGrokTurns.has(correlation)) return;
      completedGrokTurns.add(correlation);
      if (completedGrokTurns.size > 1024) {
        const oldest = completedGrokTurns.values().next().value;
        if (oldest) completedGrokTurns.delete(oldest);
      }
    }
    const lifecycleEventInput = {
      apiKey: resolved.apiKey,
      baseUrl,
      reuseQueuedBase: `session-stop-${correlation}`,
      event: payloadBoundEvent(`session-stop-${correlation}`, {
        event_type: 'session_completed',
        ...clientReportedHookLifecycleIdentity(identity),
        session_id: sessionId,
        workflow_id: workflowId,
        correlation_id: correlation,
        action: identity.harness === 'cline' && source.hook_event_name === 'TaskCancel'
          ? 'agent task cancelled'
          : identity.harness === 'windsurf'
          ? 'cascade response completed'
          : identity.harness === 'gemini' || identity.harness === 'grok' || identity.harness === 'antigravity'
          ? 'agent turn completed'
          : 'agent session ended',
        outcome_state: 'pending',
      }),
    };

    if (identity.harness === 'antigravity') {
      const configuredStopBudgetMs = typeof options?.antigravityStopBudgetMs === 'number'
        && Number.isFinite(options.antigravityStopBudgetMs)
        && options.antigravityStopBudgetMs > 0
        ? Math.min(ANTIGRAVITY_STOP_BUDGET_MS, Math.max(50, Math.floor(options.antigravityStopBudgetMs)))
        : ANTIGRAVITY_STOP_BUDGET_MS;
      const remainingStopBudgetMs = Math.max(50, configuredStopBudgetMs - (Date.now() - startedAt));
      const tasks: Array<Promise<unknown>> = [
        recordLifecycleEvent(lifecycleEventInput)
          .then((receipt) => { if (receipt.queued) spooledSessionLifecycleEvent = true; })
          .catch(() => undefined),
        boundedSessionEnd(resolved.apiKey, baseUrl, sessionId, agentId, remainingStopBudgetMs).catch(() => undefined),
        flushHoldOutbox(holdContext, 2, Math.min(2_000, remainingStopBudgetMs)).catch(() => undefined),
        flushPendingCommitRetries({ apiKey: resolved.apiKey, baseUrl, agentId }, 2, Math.min(1_500, remainingStopBudgetMs)).catch(() => 0),
      ];
      if (process.env.MARROW_PASSIVE_TOKEN_USAGE !== 'false') {
        const usage = extractModelUsageFromUnknown(payload, { ...modelUsageCaptureContextFromEnv(), usage_kind: 'cumulative' });
        if (usage) {
          tasks.push(
            marrowModelUsage(resolved.apiKey, baseUrl, {
              ...usage,
              workflow_id: usage.workflow_id || workflowId,
              source: 'mcp_session_end',
              marrow_intervention: 'passive_model_usage_capture',
              action_type: 'session',
            }, sessionId, agentId).catch(() => undefined),
          );
        } else {
          const submitTimeoutMs = Math.max(50, Math.min(ANTIGRAVITY_USAGE_LIMITS.submitTimeoutMs, remainingStopBudgetMs));
          tasks.push(
            captureAntigravityNativeUsage(payload, resolved.apiKey, baseUrl, sessionId, agentId, {
              submitTimeoutMs,
              workflowId,
            }).catch(() => undefined),
          );
        }
      }
      let stopTimer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          Promise.allSettled(tasks),
          new Promise<void>((resolve) => {
            stopTimer = setTimeout(resolve, remainingStopBudgetMs);
            stopTimer.unref?.();
          }),
        ]);
      } finally {
        if (stopTimer) clearTimeout(stopTimer);
      }
      return;
    }

    const tasks: Array<Promise<unknown>> = [
      recordLifecycleEvent(lifecycleEventInput).then((receipt) => {
        if (receipt.queued) spooledSessionLifecycleEvent = true;
        return receipt;
      }),
      boundedSessionEnd(resolved.apiKey, baseUrl, sessionId, agentId).catch(() => {
        // The pending lifecycle receipt remains durable for later reconciliation.
      }),
      flushHoldOutbox(holdContext, 2, 2_000).catch(() => undefined),
      flushPendingCommitRetries({ apiKey: resolved.apiKey, baseUrl, agentId }, 2, 1_500).catch(() => 0),
    ];

    if (!['windsurf', 'gemini', 'grok'].includes(identity.harness) && process.env.MARROW_PASSIVE_TOKEN_USAGE !== 'false') {
      const usage = extractModelUsageFromUnknown(payload, { ...modelUsageCaptureContextFromEnv(), usage_kind: 'cumulative' });
      if (usage) {
        tasks.push(
          marrowModelUsage(resolved.apiKey, baseUrl, {
            ...usage,
            workflow_id: usage.workflow_id || workflowId,
            source: 'mcp_session_end',
            marrow_intervention: 'passive_model_usage_capture',
            action_type: 'session',
          }, sessionId, agentId).catch(() => undefined),
        );
      } else if (identity.harness === 'codex') {
        tasks.push(
          captureCodexNativeUsage(payload, resolved.apiKey, baseUrl, agentId, { submitTimeoutMs: 1_800, workflowId }).catch(() => undefined),
        );
      } else if (identity.harness === 'claude-code') {
        tasks.push(
          captureClaudeNativeUsage(payload, resolved.apiKey, baseUrl, sessionId, agentId, { submitTimeoutMs: 1_800, workflowId }).catch(() => undefined),
        );
      }
    }
    const settled = await Promise.allSettled(tasks);
    if (settled[0].status === 'rejected') {
      throw settled[0].reason;
    }
  } catch (error) {
    if (!['gemini', 'grok', 'antigravity'].includes(identity.harness)) throw error;
  } finally {
    if (identity.harness === 'gemini') process.stdout.write('{}');
    else if (identity.harness === 'antigravity') process.stdout.write('{"decision":"stop"}');
  }
}
