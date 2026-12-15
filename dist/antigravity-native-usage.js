"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ANTIGRAVITY_USAGE_LIMITS = void 0;
exports.observeAntigravityNativeUsage = observeAntigravityNativeUsage;
exports.captureAntigravityNativeUsage = captureAntigravityNativeUsage;
const node_fs_1 = require("node:fs");
const node_crypto_1 = require("node:crypto");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const node_perf_hooks_1 = require("node:perf_hooks");
const index_1 = require("./index");
const habit_loop_copy_1 = require("./habit-loop-copy");
const model_usage_1 = require("./model-usage");
const passive_usage_status_1 = require("./passive-usage-status");
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const EMBEDDED_UUID = /[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/gi;
const MODEL = /^[a-zA-Z0-9_.:-]{1,120}$/;
const MAX_SUBMITTED_HISTORY = 16;
exports.ANTIGRAVITY_USAGE_LIMITS = {
    fileBytes: 32 * 1024 * 1024,
    tailBytes: 512 * 1024,
    lineBytes: 64 * 1024,
    lines: 2048,
    readMs: 200,
    submitTimeoutMs: 3_000,
};
function inferAntigravityProvider(model) {
    if (/^gemini(?:[-_.]|$)/i.test(model))
        return 'google';
    if (/^claude(?:[-_.]|$)/i.test(model))
        return 'anthropic';
    if (/^(?:gpt|o1|o3|o4)(?:[-_.]|$)/i.test(model))
        return 'openai';
    return undefined;
}
function verifiedFirstPartyBillingHost(provider, endpoint) {
    if (!provider || !endpoint)
        return undefined;
    try {
        const parsed = new URL(endpoint);
        if (parsed.protocol !== 'https:' || parsed.port || parsed.username || parsed.password)
            return undefined;
        if (provider === 'google' && parsed.hostname === 'generativelanguage.googleapis.com')
            return 'first_party';
        if (provider === 'anthropic' && parsed.hostname === 'api.anthropic.com')
            return 'first_party';
        if (provider === 'openai' && parsed.hostname === 'api.openai.com')
            return 'first_party';
    }
    catch { /* Billing host remains unknown without verified endpoint evidence. */ }
    return undefined;
}
const asRecord = (v) => v && typeof v === 'object' && !Array.isArray(v) ? v : null;
const hash = (v) => (0, node_crypto_1.createHash)('sha256').update(JSON.stringify(v)).digest('hex');
const isNonNegInt = (v) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
function ownedPath(path, directory) {
    try {
        const s = (0, node_fs_1.lstatSync)(path);
        return !s.isSymbolicLink()
            && (directory ? s.isDirectory() : s.isFile())
            && (typeof process.getuid !== 'function' || s.uid === process.getuid())
            && !(s.mode & 0o022);
    }
    catch {
        return false;
    }
}
function safeTranscript(path, root) {
    if (!(0, node_path_1.isAbsolute)(path) || !(0, node_path_1.isAbsolute)(root))
        return false;
    if (path !== (0, node_path_1.resolve)(path))
        return false;
    const rel = (0, node_path_1.relative)(root, path);
    if (!rel || rel.startsWith('..') || (0, node_path_1.isAbsolute)(rel) || !path.endsWith('.jsonl'))
        return false;
    let current = (0, node_path_1.resolve)(path);
    while (current !== (0, node_path_1.dirname)(current)) {
        if (current === root || (0, node_path_1.relative)(root, current).startsWith('..') === false) {
            if (!ownedPath(current, current !== (0, node_path_1.resolve)(path)))
                return false;
        }
        else {
            let stat;
            try {
                stat = (0, node_fs_1.lstatSync)(current);
            }
            catch {
                return false;
            }
            if (stat.isSymbolicLink() || !stat.isDirectory())
                return false;
            if ((stat.mode & 0o002) !== 0 && (stat.mode & 0o1000) === 0)
                return false;
        }
        current = (0, node_path_1.dirname)(current);
    }
    try {
        const realRoot = (0, node_fs_1.realpathSync)(root);
        const realFile = (0, node_fs_1.realpathSync)(path);
        const realRel = (0, node_path_1.relative)(realRoot, realFile);
        if (!realRel || realRel.startsWith('..') || (0, node_path_1.isAbsolute)(realRel))
            return false;
    }
    catch {
        return false;
    }
    return true;
}
function resolveAntigravityTranscriptPath(rawPath, brainRoot, conversationId) {
    const logsDir = (0, node_path_1.join)(brainRoot, conversationId, '.system_generated', 'logs');
    const expected = (0, node_path_1.join)(logsDir, 'transcript.jsonl');
    const expectedFull = (0, node_path_1.join)(logsDir, 'transcript_full.jsonl');
    if (rawPath === undefined || rawPath === null)
        return expected;
    if (typeof rawPath !== 'string')
        return null;
    if (rawPath.trim() === '')
        return expected;
    if (rawPath !== rawPath.trim() || rawPath.includes('\0'))
        return null;
    if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(rawPath))
        return null;
    if (!(0, node_path_1.isAbsolute)(rawPath) || rawPath !== (0, node_path_1.resolve)(rawPath))
        return null;
    if (rawPath === expected)
        return expected;
    if (rawPath === expectedFull)
        return expectedFull;
    // Reject any other path inside brainRoot (e.g. another file or another conversation).
    const relToBrain = (0, node_path_1.relative)(brainRoot, rawPath);
    if (!relToBrain || (!relToBrain.startsWith('..') && !(0, node_path_1.isAbsolute)(relToBrain)))
        return null;
    // Reject paths that resemble another brain/conversation transcript even under a different root.
    if (/[\\/]\.gemini[\\/]antigravity-cli[\\/]brain[\\/]/i.test(rawPath) || /[\\/]\.system_generated[\\/]logs[\\/]/i.test(rawPath)) {
        return null;
    }
    const embeddedUuids = rawPath.match(EMBEDDED_UUID);
    if (embeddedUuids && embeddedUuids.some((id) => id.toLowerCase() !== conversationId.toLowerCase())) {
        return null;
    }
    if (!rawPath.endsWith('.jsonl'))
        return null;
    // Never silently fall back if the caller-supplied path is itself a symlink.
    try {
        if ((0, node_fs_1.lstatSync)(rawPath).isSymbolicLink())
            return null;
    }
    catch {
        /* Non-existent benign workspace path (e.g. <workspace>/.gemini/antigravity/transcript.jsonl) is expected. */
    }
    return expected;
}
function extractConversationId(hook) {
    const candidate = hook.conversationId ?? hook.conversation_id ?? hook.session_id;
    return typeof candidate === 'string' && UUID.test(candidate) ? candidate : null;
}
function readTail(fd, offset, length) {
    const buf = Buffer.alloc(length);
    let pos = 0;
    while (pos < length) {
        const n = (0, node_fs_1.readSync)(fd, buf, pos, length - pos, offset + pos);
        if (n <= 0)
            break;
        pos += n;
    }
    return buf.subarray(0, pos).toString('utf8');
}
/**
 * Reads bounded per-step disjoint token deltas from an Antigravity CLI
 * `transcript.jsonl`. Never reads or retains `content`, `thinking`, or `tool_calls`.
 */
function observeAntigravityNativeUsage(input, previous, options = {}) {
    try {
        const hook = asRecord(input);
        if (!hook)
            return { reason: 'unsupported_shape' };
        if (hook.subagent_transcript_path !== undefined)
            return { reason: 'subagent_binding_unproven' };
        const conversationId = extractConversationId(hook);
        if (!conversationId)
            return { reason: 'transcript_identity_unproven' };
        const brainRoot = (0, node_path_1.resolve)(options.brainRoot || (0, node_path_1.join)((0, node_os_1.homedir)(), '.gemini', 'antigravity-cli', 'brain'));
        const rawPath = hook.transcriptPath ?? hook.transcript_path;
        const file = resolveAntigravityTranscriptPath(rawPath, brainRoot, conversationId);
        if (!file || !safeTranscript(file, brainRoot))
            return { reason: 'transcript_path_rejected' };
        const started = node_perf_hooks_1.performance.now();
        const fd = (0, node_fs_1.openSync)(file, node_fs_1.constants.O_RDONLY | node_fs_1.constants.O_NOFOLLOW | (node_fs_1.constants.O_NONBLOCK ?? 0));
        let tail;
        let offset;
        try {
            const stat = (0, node_fs_1.fstatSync)(fd);
            if (!stat.isFile() || (typeof process.getuid === 'function' && stat.uid !== process.getuid()) || (stat.mode & 0o022)) {
                return { reason: 'transcript_path_rejected' };
            }
            if (stat.size > exports.ANTIGRAVITY_USAGE_LIMITS.fileBytes)
                return { reason: 'transcript_size_limit' };
            offset = Math.max(0, stat.size - exports.ANTIGRAVITY_USAGE_LIMITS.tailBytes);
            tail = readTail(fd, offset, stat.size - offset);
            if ((0, node_fs_1.fstatSync)(fd).size !== stat.size)
                return { reason: 'transcript_changed_during_read' };
        }
        finally {
            (0, node_fs_1.closeSync)(fd);
        }
        if (node_perf_hooks_1.performance.now() - started > exports.ANTIGRAVITY_USAGE_LIMITS.readMs)
            return { reason: 'transcript_time_limit' };
        const lines = tail.split('\n');
        if (offset > 0)
            lines.shift();
        if (lines.length > exports.ANTIGRAVITY_USAGE_LIMITS.lines)
            return { reason: 'transcript_line_limit' };
        const validPrevious = previous
            && previous.version === 1
            && previous.conversation_id === conversationId
            && typeof previous.last_step_index === 'number'
            && Number.isSafeInteger(previous.last_step_index)
            && previous.last_step_index >= -1
            ? previous
            : undefined;
        const priorStepIndex = validPrevious ? validPrevious.last_step_index : -1;
        const priorSubmitted = validPrevious && Array.isArray(validPrevious.submitted)
            ? validPrevious.submitted.filter((id) => typeof id === 'string').slice(-MAX_SUBMITTED_HISTORY)
            : [];
        const byStep = new Map();
        for (const line of lines) {
            if (node_perf_hooks_1.performance.now() - started > exports.ANTIGRAVITY_USAGE_LIMITS.readMs)
                return { reason: 'transcript_time_limit' };
            if (!line || !line.includes('"PLANNER_RESPONSE"'))
                continue;
            if (Buffer.byteLength(line, 'utf8') > exports.ANTIGRAVITY_USAGE_LIMITS.lineBytes)
                continue;
            let parsed;
            try {
                parsed = asRecord(JSON.parse(line));
            }
            catch {
                continue;
            }
            if (!parsed)
                continue;
            if (parsed.type !== 'PLANNER_RESPONSE')
                continue;
            if (parsed.status !== 'DONE' && parsed.status !== 'ERROR')
                continue;
            if (parsed.source !== undefined && parsed.source !== 'MODEL')
                continue;
            const stepIndex = parsed.step_index;
            if (!isNonNegInt(stepIndex) || stepIndex <= priorStepIndex)
                continue;
            const model = parsed.model;
            if (typeof model !== 'string' || !MODEL.test(model))
                continue;
            const inputTokens = parsed.input_tokens;
            const outputTokens = parsed.output_tokens;
            const rawCacheRead = parsed.cache_read_tokens;
            const cacheReadTokens = rawCacheRead === undefined ? 0 : rawCacheRead;
            if (!isNonNegInt(inputTokens) || !isNonNegInt(outputTokens) || !isNonNegInt(cacheReadTokens))
                continue;
            const stepTotal = inputTokens + cacheReadTokens + outputTokens;
            if (!Number.isSafeInteger(stepTotal) || stepTotal <= 0)
                continue;
            const createdAt = parsed.created_at;
            if (typeof createdAt !== 'string' || createdAt.length > 40 || !/^\d{4}-\d{2}-\d{2}T/.test(createdAt))
                continue;
            const createdMs = Date.parse(createdAt);
            if (!Number.isFinite(createdMs))
                continue;
            if (!byStep.has(stepIndex)) {
                byStep.set(stepIndex, {
                    step_index: stepIndex,
                    model,
                    input_tokens: inputTokens,
                    cache_read_tokens: cacheReadTokens,
                    output_tokens: outputTokens,
                    created_at: new Date(createdMs).toISOString(),
                    created_ms: createdMs,
                });
            }
        }
        if (byStep.size === 0)
            return { reason: 'no_new_usage' };
        const ordered = [...byStep.values()].sort((a, b) => a.step_index - b.step_index);
        const maxStepIndex = ordered[ordered.length - 1].step_index;
        const grouped = new Map();
        for (const step of ordered) {
            const list = grouped.get(step.model);
            if (list)
                list.push(step);
            else
                grouped.set(step.model, [step]);
        }
        const effectiveSessionId = options.sessionId || conversationId;
        const usages = [];
        for (const [model, steps] of grouped.entries()) {
            const minStep = steps[0].step_index;
            const maxStep = steps[steps.length - 1].step_index;
            let sumInput = 0;
            let sumCacheRead = 0;
            let sumOutput = 0;
            let latestMs = -Infinity;
            let latestIso = steps[0].created_at;
            for (const step of steps) {
                sumInput += step.input_tokens;
                sumCacheRead += step.cache_read_tokens;
                sumOutput += step.output_tokens;
                if (step.created_ms >= latestMs) {
                    latestMs = step.created_ms;
                    latestIso = step.created_at;
                }
            }
            const totalTokens = sumInput + sumCacheRead + sumOutput;
            if (!Number.isSafeInteger(totalTokens) || totalTokens <= 0)
                return { reason: 'invalid_counters' };
            const provider = inferAntigravityProvider(model);
            const captureContext = (0, habit_loop_copy_1.modelUsageCaptureContextFromEnv)();
            const billingHost = verifiedFirstPartyBillingHost(provider, captureContext.endpoint);
            const usageEventId = `antigravity-native:${hash([conversationId, model, minStep, maxStep, sumInput, sumCacheRead, sumOutput])}`;
            const normalized = (0, model_usage_1.normalizeModelUsage)({
                ...(provider ? { provider } : {}),
                model,
                session_id: effectiveSessionId,
                usage_event_id: usageEventId,
                input_tokens: sumInput,
                cached_tokens: sumCacheRead,
                output_tokens: sumOutput,
                total_tokens: totalTokens,
                token_semantics: 'disjoint',
                usage_kind: 'delta',
                source: 'antigravity_native_usage',
                marrow_intervention: 'passive_model_usage_capture',
                action_type: 'model',
                ...(billingHost ? { billing_host: billingHost } : {}),
                ...(captureContext.billing_mode ? { billing_mode: captureContext.billing_mode } : {}),
                ...(captureContext.pricing_dimensions ? { pricing_dimensions: captureContext.pricing_dimensions } : {}),
                occurred_at: latestIso,
            });
            usages.push(normalized);
        }
        return {
            reason: 'observed_delta',
            checkpoint: {
                version: 1,
                conversation_id: conversationId,
                last_step_index: maxStepIndex,
                submitted: priorSubmitted,
            },
            usages,
        };
    }
    catch {
        return { reason: 'native_usage_unavailable' };
    }
}
function checkpointPath(conversationId, apiKey, agentId, homeDir) {
    const home = (0, node_path_1.resolve)(homeDir || (0, node_os_1.homedir)());
    const parent = (0, node_path_1.join)(home, '.marrow');
    const root = (0, node_path_1.join)(parent, 'antigravity-native-usage');
    try {
        const homeStat = (0, node_fs_1.lstatSync)(home);
        if (homeStat.isSymbolicLink() || !homeStat.isDirectory())
            return null;
        for (const dir of [parent, root]) {
            try {
                (0, node_fs_1.mkdirSync)(dir, { mode: 0o700 });
            }
            catch { /* Validate existing directory below. */ }
            if (!ownedPath(dir, true))
                return null;
        }
        const namespace = hash(`${apiKey}:${agentId || 'account'}`);
        return (0, node_path_1.join)(root, `${hash([namespace, agentId || 'account', conversationId])}.json`);
    }
    catch {
        return null;
    }
}
function writeCheckpointAtomic(file, checkpoint) {
    const temporary = `${file}.${process.pid}.${hash([Date.now(), Math.random()]).slice(0, 8)}.tmp`;
    try {
        (0, node_fs_1.writeFileSync)(temporary, JSON.stringify(checkpoint), { mode: 0o600, flag: 'wx' });
        (0, node_fs_1.chmodSync)(temporary, 0o600);
        try {
            const targetStat = (0, node_fs_1.lstatSync)(file);
            if (targetStat.isSymbolicLink() || !targetStat.isFile())
                return;
            if (typeof process.getuid === 'function' && targetStat.uid !== process.getuid())
                return;
        }
        catch (error) {
            const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
            if (code !== 'ENOENT')
                return;
        }
        (0, node_fs_1.renameSync)(temporary, file);
        (0, node_fs_1.chmodSync)(file, 0o600);
    }
    catch {
        /* Best effort checkpoint only. */
    }
    finally {
        try {
            (0, node_fs_1.unlinkSync)(temporary);
        }
        catch { /* already moved or gone */ }
    }
}
/** Compact private checkpointing and bounded submission for Antigravity CLI Stop hooks. */
async function captureAntigravityNativeUsage(input, apiKey, baseUrl, sessionId, agentId, options = {}) {
    const hook = asRecord(input);
    const recordStatus = (reason, usagesSubmitted = 0, status = (0, passive_usage_status_1.classifyPassiveUsageReason)(reason)) => {
        (0, passive_usage_status_1.recordPassiveUsageStatus)({ harness: 'antigravity', status, reason, usagesSubmitted, homeDir: options.homeDir });
    };
    if (!hook) {
        recordStatus('unsupported_shape');
        return;
    }
    if (hook.subagent_transcript_path !== undefined) {
        recordStatus('subagent_binding_unproven');
        return;
    }
    const conversationId = extractConversationId(hook);
    if (!apiKey)
        return;
    if (!conversationId) {
        recordStatus('transcript_identity_unproven');
        return;
    }
    const file = checkpointPath(conversationId, apiKey, agentId, options.homeDir);
    if (!file) {
        recordStatus('checkpoint_unavailable');
        return;
    }
    let previous;
    try {
        if (ownedPath(file, false) && (0, node_fs_1.lstatSync)(file).size <= 8192) {
            const fd = (0, node_fs_1.openSync)(file, node_fs_1.constants.O_RDONLY | node_fs_1.constants.O_NOFOLLOW | (node_fs_1.constants.O_NONBLOCK ?? 0));
            let saved;
            try {
                if ((0, node_fs_1.fstatSync)(fd).size > 8192)
                    return;
                saved = JSON.parse((0, node_fs_1.readFileSync)(fd, 'utf8'));
            }
            finally {
                (0, node_fs_1.closeSync)(fd);
            }
            const parsed = asRecord(saved);
            if (parsed
                && parsed.version === 1
                && parsed.conversation_id === conversationId
                && typeof parsed.last_step_index === 'number'
                && Number.isSafeInteger(parsed.last_step_index)
                && parsed.last_step_index >= -1
                && Array.isArray(parsed.submitted)
                && parsed.submitted.every((item) => typeof item === 'string')) {
                previous = {
                    version: 1,
                    conversation_id: conversationId,
                    last_step_index: parsed.last_step_index,
                    submitted: parsed.submitted.slice(-MAX_SUBMITTED_HISTORY),
                };
            }
        }
    }
    catch { /* An invalid checkpoint proves no prior progress. */ }
    const result = observeAntigravityNativeUsage(input, previous, {
        brainRoot: options.brainRoot,
        sessionId,
    });
    if (!result.checkpoint || !result.usages || result.usages.length === 0) {
        recordStatus(result.reason);
        return;
    }
    const priorSubmitted = previous?.submitted ?? [];
    const submittedSet = new Set(priorSubmitted);
    const pending = result.usages.filter((usage) => usage.usage_event_id && !submittedSet.has(usage.usage_event_id));
    if (pending.length === 0) {
        // All groups already submitted; ensure last_step_index is up to date.
        if (!previous || previous.last_step_index < result.checkpoint.last_step_index) {
            writeCheckpointAtomic(file, {
                version: 1,
                conversation_id: conversationId,
                last_step_index: result.checkpoint.last_step_index,
                submitted: priorSubmitted.slice(-MAX_SUBMITTED_HISTORY),
            });
        }
        recordStatus('already_submitted');
        return;
    }
    const timeoutMs = typeof options.submitTimeoutMs === 'number' && Number.isFinite(options.submitTimeoutMs) && options.submitTimeoutMs > 0
        ? Math.min(exports.ANTIGRAVITY_USAGE_LIMITS.submitTimeoutMs, Math.round(options.submitTimeoutMs))
        : exports.ANTIGRAVITY_USAGE_LIMITS.submitTimeoutMs;
    const controller = new AbortController();
    let timer;
    let timedOut = false;
    const abortPromise = new Promise((_resolve, reject) => {
        timer = setTimeout(() => {
            timedOut = true;
            controller.abort();
            reject(new Error('antigravity usage submit timeout'));
        }, timeoutMs);
    });
    // Avoid unhandled rejection if all submits resolve before timeout.
    abortPromise.catch(() => undefined);
    const newlySubmitted = [];
    let allSucceeded = true;
    try {
        for (const usage of pending) {
            if (timedOut || controller.signal.aborted) {
                allSucceeded = false;
                break;
            }
            try {
                await Promise.race([
                    (0, index_1.marrowModelUsage)(apiKey, baseUrl, usage, sessionId || conversationId, agentId, controller.signal),
                    abortPromise,
                ]);
                if (usage.usage_event_id)
                    newlySubmitted.push(usage.usage_event_id);
            }
            catch {
                allSucceeded = false;
                break;
            }
        }
    }
    finally {
        if (timer)
            clearTimeout(timer);
    }
    if (allSucceeded) {
        writeCheckpointAtomic(file, {
            version: 1,
            conversation_id: conversationId,
            last_step_index: result.checkpoint.last_step_index,
            submitted: [...priorSubmitted, ...newlySubmitted].slice(-MAX_SUBMITTED_HISTORY),
        });
        recordStatus('observed_delta', newlySubmitted.length, 'ok');
    }
    else if (newlySubmitted.length > 0) {
        // Preserve prior last_step_index so failed groups retry on next Stop while
        // already-submitted groups are deduplicated via `submitted`.
        writeCheckpointAtomic(file, {
            version: 1,
            conversation_id: conversationId,
            last_step_index: previous?.last_step_index ?? -1,
            submitted: [...priorSubmitted, ...newlySubmitted].slice(-MAX_SUBMITTED_HISTORY),
        });
        recordStatus(timedOut ? 'submit_timeout' : 'submit_failed', newlySubmitted.length, 'rejected');
    }
    else {
        recordStatus(timedOut ? 'submit_timeout' : 'submit_failed', 0, 'rejected');
    }
}
