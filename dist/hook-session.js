"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.SESSION_END_TIMEOUT_MS = exports.ANTIGRAVITY_STOP_BUDGET_MS = exports.SESSION_HOOK_COMMAND = void 0;
exports.sessionHookSpooledLifecycleEvent = sessionHookSpooledLifecycleEvent;
exports.installSessionEndHook = installSessionEndHook;
exports.sessionEndAutoCommitOpen = sessionEndAutoCommitOpen;
exports.runSessionHookCommand = runSessionHookCommand;
const antigravity_native_usage_1 = require("./antigravity-native-usage");
const claude_native_usage_1 = require("./claude-native-usage");
const codex_native_usage_1 = require("./codex-native-usage");
const lifecycle_spool_1 = require("./lifecycle-spool");
const index_1 = require("./index");
const habit_loop_copy_1 = require("./habit-loop-copy");
const node_fs_1 = require("node:fs");
const hook_contract_1 = require("./hook-contract");
const control_state_1 = require("./control-state");
const owner_bypass_1 = require("./owner-bypass");
const keyless_notice_1 = require("./keyless-notice");
const session_id_1 = require("./session-id");
const session_loop_guard_1 = require("./session-loop-guard");
const host_approval_1 = require("./host-approval");
const hook_activity_1 = require("./hook-activity");
const pending_decisions_1 = require("./pending-decisions");
exports.SESSION_HOOK_COMMAND = hook_contract_1.SESSION_END_HOOK_COMMAND;
exports.ANTIGRAVITY_STOP_BUDGET_MS = 4_500;
const MAX_HOOK_INPUT_BYTES = 64 * 1024;
exports.SESSION_END_TIMEOUT_MS = 2_500;
const completedGrokTurns = new Set();
let spooledSessionLifecycleEvent = false;
/** True when the latest runSessionHookCommand spooled a lifecycle event for background delivery. */
function sessionHookSpooledLifecycleEvent() {
    return spooledSessionLifecycleEvent;
}
function readStopHookInput(input) {
    let value = input;
    if (value === undefined) {
        try {
            const raw = (0, node_fs_1.readFileSync)(0, 'utf8').slice(0, MAX_HOOK_INPUT_BYTES);
            value = raw.trim() ? JSON.parse(raw) : {};
        }
        catch {
            value = {};
        }
    }
    return value;
}
function readStopHookSource(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input))
        return {};
    const source = (0, hook_contract_1.normalizeHookEventPayload)(input);
    const take = (field) => {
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
async function boundedSessionEnd(apiKey, baseUrl, sessionId, agentId, timeoutMs = exports.SESSION_END_TIMEOUT_MS) {
    const controller = new AbortController();
    let timeout;
    try {
        await Promise.race([
            (0, index_1.marrowSessionEnd)(apiKey, baseUrl, true, sessionId, agentId, controller.signal),
            new Promise((_resolve, reject) => {
                timeout = setTimeout(() => {
                    controller.abort();
                    reject(new Error('session end timeout'));
                }, Math.max(50, Math.min(exports.SESSION_END_TIMEOUT_MS, Math.round(timeoutMs))));
            }),
        ]);
    }
    finally {
        if (timeout)
            clearTimeout(timeout);
    }
}
function installSessionEndHook(startDir = process.cwd()) {
    const fs = require('fs');
    const path = require('path');
    const target = (0, hook_contract_1.findHookSettingsPath)(startDir);
    const settings = (0, hook_contract_1.readHookSettingsForInstall)(startDir);
    const hooks = settings.hooks && typeof settings.hooks === 'object' && !Array.isArray(settings.hooks)
        ? settings.hooks
        : {};
    const reconciled = (0, hook_contract_1.reconcileMarrowCommandHook)(settings, 'Stop', 'session-hook', exports.SESSION_HOOK_COMMAND);
    settings.hooks = { ...hooks, Stop: reconciled.entries };
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, JSON.stringify(settings, null, 2) + '\n');
    return { settingsPath: target, installed: reconciled.changed };
}
function sessionEndAutoCommitOpen(value) {
    if (value === undefined || value === null)
        return true;
    if (value === false || value === 0 || value === '0' || value === 'false')
        return false;
    return Boolean(value);
}
async function runSessionHookCommand(input, options) {
    spooledSessionLifecycleEvent = false;
    const startedAt = Date.now();
    const identity = (0, hook_contract_1.resolveNativeHookIdentity)(process.argv[2]);
    try {
        if (process.env.MARROW_AUTO_HOOK === 'false') {
            await (0, owner_bypass_1.recordSessionBypass)('hooks_switched_off', identity, input);
            return;
        }
        try {
            if (!(0, control_state_1.readLocalControlState)().enabled)
                return;
        }
        catch { /* unreadable control state: keep checking */ }
        const resolved = identity.environment;
        const payload = readStopHookInput(input);
        const raw = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
        if (identity.harness === 'cursor' && raw.hook_event_name === 'sessionStart') {
            // Evidence for Cursor approval prompts: only a local, non-background session is interactive.
            const sessionKey = typeof raw.session_id === 'string' ? raw.session_id : typeof raw.conversation_id === 'string' ? raw.conversation_id : '';
            if (resolved.apiKey && sessionKey) {
                try {
                    const context = {
                        apiKey: resolved.apiKey,
                        baseUrl: (0, index_1.validateBaseUrl)(resolved.baseUrl || 'https://api.getmarrow.ai'),
                        sessionId: sessionKey,
                        agentId: identity.agent_id,
                        harness: identity.harness,
                        host: 'cursor',
                        hostSessionId: (0, host_approval_1.hostSessionIdFor)([sessionKey], sessionKey),
                    };
                    (0, host_approval_1.noteCursorSession)(context, { isBackgroundAgent: raw.is_background_agent });
                }
                catch { /* without evidence Cursor holds are denied, not asked */ }
            }
            process.stdout.write('{}');
            return;
        }
        const source = readStopHookSource(payload);
        const sessionId = (0, session_id_1.marrowSessionId)(resolved.sessionId || source.session_id || source.conversation_id || source.task_id
            || (0, hook_contract_1.stableSessionWorkflowId)(undefined, [identity.harness, process.cwd()]), identity.agent_id);
        const agentId = identity.agent_id;
        try {
            (0, session_loop_guard_1.clearSessionLoopGuard)({ sessionId, agentId, harness: identity.harness });
        }
        catch { /* session close remains best effort */ }
        if (!resolved.apiKey) {
            (0, keyless_notice_1.armKeylessNotice)(identity.harness, resolved.sessionId || (typeof raw.session_id === 'string' ? raw.session_id : undefined));
            return;
        }
        const baseUrl = (0, index_1.validateBaseUrl)(resolved.baseUrl || 'https://api.getmarrow.ai');
        const holdContext = {
            apiKey: resolved.apiKey,
            baseUrl,
            sessionId,
            agentId,
            harness: identity.harness,
            host: (0, host_approval_1.approvalHostFor)(identity.harness),
            hostSessionId: (0, host_approval_1.hostSessionIdFor)([source.session_id, source.conversation_id, source.task_id], sessionId),
        };
        // SessionStart and Stop: a declined dialog can end the turn before PostToolBatch. The session's still-open
        // asked calls are decided from the Claude Code transcript as at UserPromptSubmit; an expired one closes unanswered.
        (0, hook_activity_1.recordLocalHookActivity)({ host: identity.harness, stage: 'native_hooks:session_end' });
        await (0, host_approval_1.settleAtPrompt)(holdContext, source.transcript_path, source.hook_event_name === 'SessionStart' ? 'SessionStart' : 'Stop').catch(() => 0);
        const workflowId = (0, hook_contract_1.stableSessionWorkflowId)(sessionId, identity.harness === 'cursor'
            ? [source.conversation_id, source.generation_id, source.tool_use_id]
            : identity.harness === 'cline'
                ? [source.task_id, source.hook_event_name]
                : ['windsurf', 'gemini', 'grok'].includes(identity.harness)
                    ? [source.session_id, source.tool_use_id]
                    : [source.transcript_path, source.cwd]);
        const correlation = workflowId.slice('session-'.length);
        if (identity.harness === 'grok') {
            if (completedGrokTurns.has(correlation))
                return;
            completedGrokTurns.add(correlation);
            if (completedGrokTurns.size > 1024) {
                const oldest = completedGrokTurns.values().next().value;
                if (oldest)
                    completedGrokTurns.delete(oldest);
            }
        }
        const lifecycleEventInput = {
            apiKey: resolved.apiKey,
            baseUrl,
            reuseQueuedBase: `session-stop-${correlation}`,
            event: (0, lifecycle_spool_1.payloadBoundEvent)(`session-stop-${correlation}`, {
                event_type: 'session_completed',
                ...(0, hook_contract_1.clientReportedHookLifecycleIdentity)(identity),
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
                ? Math.min(exports.ANTIGRAVITY_STOP_BUDGET_MS, Math.max(50, Math.floor(options.antigravityStopBudgetMs)))
                : exports.ANTIGRAVITY_STOP_BUDGET_MS;
            const remainingStopBudgetMs = Math.max(50, configuredStopBudgetMs - (Date.now() - startedAt));
            const tasks = [
                (0, lifecycle_spool_1.recordLifecycleEvent)(lifecycleEventInput)
                    .then((receipt) => { if (receipt.queued)
                    spooledSessionLifecycleEvent = true; })
                    .catch(() => undefined),
                boundedSessionEnd(resolved.apiKey, baseUrl, sessionId, agentId, remainingStopBudgetMs).catch(() => undefined),
                (0, host_approval_1.flushHoldOutbox)(holdContext, 2, Math.min(2_000, remainingStopBudgetMs)).catch(() => undefined),
                (0, pending_decisions_1.flushPendingCommitRetries)({ apiKey: resolved.apiKey, baseUrl, agentId }, 2, Math.min(1_500, remainingStopBudgetMs)).catch(() => 0),
            ];
            if (process.env.MARROW_PASSIVE_TOKEN_USAGE !== 'false') {
                const usage = (0, habit_loop_copy_1.extractModelUsageFromUnknown)(payload, { ...(0, habit_loop_copy_1.modelUsageCaptureContextFromEnv)(), usage_kind: 'cumulative' });
                if (usage) {
                    tasks.push((0, index_1.marrowModelUsage)(resolved.apiKey, baseUrl, {
                        ...usage,
                        workflow_id: usage.workflow_id || workflowId,
                        source: 'mcp_session_end',
                        marrow_intervention: 'passive_model_usage_capture',
                        action_type: 'session',
                    }, sessionId, agentId).catch(() => undefined));
                }
                else {
                    const submitTimeoutMs = Math.max(50, Math.min(antigravity_native_usage_1.ANTIGRAVITY_USAGE_LIMITS.submitTimeoutMs, remainingStopBudgetMs));
                    tasks.push((0, antigravity_native_usage_1.captureAntigravityNativeUsage)(payload, resolved.apiKey, baseUrl, sessionId, agentId, {
                        submitTimeoutMs,
                        workflowId,
                    }).catch(() => undefined));
                }
            }
            let stopTimer;
            try {
                await Promise.race([
                    Promise.allSettled(tasks),
                    new Promise((resolve) => {
                        stopTimer = setTimeout(resolve, remainingStopBudgetMs);
                        stopTimer.unref?.();
                    }),
                ]);
            }
            finally {
                if (stopTimer)
                    clearTimeout(stopTimer);
            }
            return;
        }
        const tasks = [
            (0, lifecycle_spool_1.recordLifecycleEvent)(lifecycleEventInput).then((receipt) => {
                if (receipt.queued)
                    spooledSessionLifecycleEvent = true;
                return receipt;
            }),
            boundedSessionEnd(resolved.apiKey, baseUrl, sessionId, agentId).catch(() => {
                // The pending lifecycle receipt remains durable for later reconciliation.
            }),
            (0, host_approval_1.flushHoldOutbox)(holdContext, 2, 2_000).catch(() => undefined),
            (0, pending_decisions_1.flushPendingCommitRetries)({ apiKey: resolved.apiKey, baseUrl, agentId }, 2, 1_500).catch(() => 0),
        ];
        if (!['windsurf', 'gemini', 'grok'].includes(identity.harness) && process.env.MARROW_PASSIVE_TOKEN_USAGE !== 'false') {
            const usage = (0, habit_loop_copy_1.extractModelUsageFromUnknown)(payload, { ...(0, habit_loop_copy_1.modelUsageCaptureContextFromEnv)(), usage_kind: 'cumulative' });
            if (usage) {
                tasks.push((0, index_1.marrowModelUsage)(resolved.apiKey, baseUrl, {
                    ...usage,
                    workflow_id: usage.workflow_id || workflowId,
                    source: 'mcp_session_end',
                    marrow_intervention: 'passive_model_usage_capture',
                    action_type: 'session',
                }, sessionId, agentId).catch(() => undefined));
            }
            else if (identity.harness === 'codex') {
                tasks.push((0, codex_native_usage_1.captureCodexNativeUsage)(payload, resolved.apiKey, baseUrl, agentId, { submitTimeoutMs: 1_800, workflowId }).catch(() => undefined));
            }
            else if (identity.harness === 'claude-code') {
                tasks.push((0, claude_native_usage_1.captureClaudeNativeUsage)(payload, resolved.apiKey, baseUrl, sessionId, agentId, { submitTimeoutMs: 1_800, workflowId }).catch(() => undefined));
            }
        }
        const settled = await Promise.allSettled(tasks);
        if (settled[0].status === 'rejected') {
            throw settled[0].reason;
        }
    }
    catch (error) {
        if (!['gemini', 'grok', 'antigravity'].includes(identity.harness))
            throw error;
    }
    finally {
        if (identity.harness === 'gemini')
            process.stdout.write('{}');
        else if (identity.harness === 'antigravity')
            process.stdout.write('{"decision":"stop"}');
    }
}
