"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CLAUDE_USAGE_LIMITS = void 0;
exports.observeClaudeNativeUsage = observeClaudeNativeUsage;
exports.captureClaudeNativeUsage = captureClaudeNativeUsage;
const node_fs_1 = require("node:fs");
const node_crypto_1 = require("node:crypto");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const node_perf_hooks_1 = require("node:perf_hooks");
const index_1 = require("./index");
const habit_loop_copy_1 = require("./habit-loop-copy");
const hook_contract_1 = require("./hook-contract");
const model_usage_1 = require("./model-usage");
const passive_usage_status_1 = require("./passive-usage-status");
const MODEL = /^[a-zA-Z0-9_.:-]{1,120}$/;
const SAFE_SESSION_ID = /^[a-zA-Z0-9._:-]{1,128}$/;
const KEY_HASH_RE = /^[a-f0-9]{24}$/;
const MAX_SEEN_KEYS = 256;
const MAX_SUBMITTED_HISTORY = 32;
const MAX_CHECKPOINT_BYTES = 32 * 1024;
exports.CLAUDE_USAGE_LIMITS = {
    fileBytes: 64 * 1024 * 1024,
    tailBytes: 1024 * 1024,
    lineBytes: 256 * 1024,
    lines: 4096,
    readMs: 200,
    submitTimeoutMs: 3_000,
};
const asRecord = (v) => v && typeof v === 'object' && !Array.isArray(v) ? v : null;
const hash = (v) => (0, node_crypto_1.createHash)('sha256').update(JSON.stringify(v)).digest('hex');
const isNonNegInt = (v) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
function ownedPrivatePath(path, directory) {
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
/**
 * Validates ownership and permissions on Claude Code's transcript tree.
 * Rejects symlinks, foreign owners, world-writable paths, and foreign-group-writable
 * paths while tolerating Linux User Private Group (0o770 / 0o775 where gid === process.getgid()).
 */
function ownedTranscriptPath(path, directory) {
    try {
        const s = (0, node_fs_1.lstatSync)(path);
        if (s.isSymbolicLink())
            return false;
        if (directory ? !s.isDirectory() : !s.isFile())
            return false;
        if (typeof process.getuid === 'function' && s.uid !== process.getuid())
            return false;
        if ((s.mode & 0o002) !== 0)
            return false;
        if ((s.mode & 0o020) !== 0) {
            if (typeof process.getgid !== 'function' || s.gid !== process.getgid())
                return false;
        }
        return true;
    }
    catch {
        return false;
    }
}
function safeClaudeTranscript(path, root) {
    if (!(0, node_path_1.isAbsolute)(path) || !(0, node_path_1.isAbsolute)(root))
        return false;
    if (path.includes('\0') || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(path))
        return false;
    if (path !== (0, node_path_1.resolve)(path))
        return false;
    const rel = (0, node_path_1.relative)(root, path);
    if (!rel || rel.startsWith('..') || (0, node_path_1.isAbsolute)(rel) || !path.endsWith('.jsonl'))
        return false;
    let current = (0, node_path_1.resolve)(path);
    while (current !== (0, node_path_1.dirname)(current)) {
        if (current === root || (0, node_path_1.relative)(root, current).startsWith('..') === false) {
            if (!ownedTranscriptPath(current, current !== (0, node_path_1.resolve)(path)))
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
function extractSessionKey(hook, filePath) {
    const candidate = hook.session_id ?? hook.sessionId;
    if (typeof candidate === 'string' && SAFE_SESSION_ID.test(candidate.trim())) {
        return candidate.trim();
    }
    const stem = (0, node_path_1.basename)(filePath, '.jsonl');
    if (SAFE_SESSION_ID.test(stem))
        return stem;
    return hash(filePath).slice(0, 32);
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
function safeIdToken(value) {
    if (typeof value !== 'string')
        return null;
    const trimmed = value.trim();
    if (!trimmed || trimmed.length > 160 || /[\r\n\0]/.test(trimmed))
        return null;
    return trimmed;
}
/**
 * Reads bounded, deduplicated per-call disjoint token deltas from a Claude Code
 * JSONL transcript inside `~/.claude/projects/`. Never reads or retains prompt,
 * completion, thinking, or tool content.
 */
function observeClaudeNativeUsage(input, previous, options = {}) {
    try {
        const hook = asRecord(input);
        if (!hook)
            return { reason: 'unsupported_shape' };
        if (hook.subagent_transcript_path !== undefined)
            return { reason: 'subagent_binding_unproven' };
        const rawPath = hook.transcript_path ?? hook.transcriptPath;
        if (typeof rawPath !== 'string' || !rawPath.trim() || rawPath !== rawPath.trim()) {
            return { reason: 'transcript_path_rejected' };
        }
        if (/[\\/]subagents[\\/]/i.test(rawPath)) {
            return { reason: 'subagent_binding_unproven' };
        }
        const projectsRoot = (0, node_path_1.resolve)(options.projectsRoot || (0, node_path_1.join)((0, node_os_1.homedir)(), '.claude', 'projects'));
        if (!safeClaudeTranscript(rawPath, projectsRoot)) {
            return { reason: 'transcript_path_rejected' };
        }
        const sessionKey = extractSessionKey(hook, rawPath);
        const started = node_perf_hooks_1.performance.now();
        const fd = (0, node_fs_1.openSync)(rawPath, node_fs_1.constants.O_RDONLY | node_fs_1.constants.O_NOFOLLOW | (node_fs_1.constants.O_NONBLOCK ?? 0));
        let tail;
        let offset;
        try {
            const stat = (0, node_fs_1.fstatSync)(fd);
            if (!stat.isFile())
                return { reason: 'transcript_path_rejected' };
            if (typeof process.getuid === 'function' && stat.uid !== process.getuid())
                return { reason: 'transcript_path_rejected' };
            if ((stat.mode & 0o002) !== 0)
                return { reason: 'transcript_path_rejected' };
            if ((stat.mode & 0o020) !== 0 && (typeof process.getgid !== 'function' || stat.gid !== process.getgid())) {
                return { reason: 'transcript_path_rejected' };
            }
            if (stat.size > exports.CLAUDE_USAGE_LIMITS.fileBytes)
                return { reason: 'transcript_size_limit' };
            offset = Math.max(0, stat.size - exports.CLAUDE_USAGE_LIMITS.tailBytes);
            tail = readTail(fd, offset, stat.size - offset);
            if ((0, node_fs_1.fstatSync)(fd).size !== stat.size)
                return { reason: 'transcript_changed_during_read' };
        }
        finally {
            (0, node_fs_1.closeSync)(fd);
        }
        if (node_perf_hooks_1.performance.now() - started > exports.CLAUDE_USAGE_LIMITS.readMs)
            return { reason: 'transcript_time_limit' };
        const lines = tail.split('\n');
        if (offset > 0)
            lines.shift();
        if (lines.length > exports.CLAUDE_USAGE_LIMITS.lines)
            return { reason: 'transcript_line_limit' };
        const validPrevious = previous
            && previous.version === 1
            && previous.session_key === sessionKey
            && Array.isArray(previous.seen_keys)
            ? previous
            : undefined;
        const priorSeenKeys = validPrevious
            ? validPrevious.seen_keys.filter((k) => typeof k === 'string' && KEY_HASH_RE.test(k)).slice(-MAX_SEEN_KEYS)
            : [];
        const priorSeenSet = new Set(priorSeenKeys);
        const priorSubmitted = validPrevious && Array.isArray(validPrevious.submitted)
            ? validPrevious.submitted.filter((id) => typeof id === 'string').slice(-MAX_SUBMITTED_HISTORY)
            : [];
        const byKey = new Map();
        let order = 0;
        for (const line of lines) {
            if (node_perf_hooks_1.performance.now() - started > exports.CLAUDE_USAGE_LIMITS.readMs)
                return { reason: 'transcript_time_limit' };
            if (!line || !line.includes('"assistant"') || !line.includes('"usage"'))
                continue;
            if (Buffer.byteLength(line, 'utf8') > exports.CLAUDE_USAGE_LIMITS.lineBytes)
                continue;
            let parsed;
            try {
                parsed = asRecord(JSON.parse(line));
            }
            catch {
                continue;
            }
            if (!parsed || parsed.type !== 'assistant')
                continue;
            if (parsed.isSidechain === true)
                continue;
            if (typeof parsed.agentId === 'string' && parsed.agentId.trim() !== '')
                continue;
            const msg = asRecord(parsed.message);
            const usage = asRecord(msg?.usage);
            if (!msg || !usage)
                continue;
            const model = msg.model;
            if (typeof model !== 'string' || !MODEL.test(model))
                continue;
            const rawInput = usage.input_tokens === undefined ? 0 : usage.input_tokens;
            const rawOutput = usage.output_tokens === undefined ? 0 : usage.output_tokens;
            const rawCacheRead = usage.cache_read_input_tokens === undefined ? 0 : usage.cache_read_input_tokens;
            const rawCacheWrite = usage.cache_creation_input_tokens === undefined ? 0 : usage.cache_creation_input_tokens;
            if (!isNonNegInt(rawInput) || !isNonNegInt(rawOutput) || !isNonNegInt(rawCacheRead) || !isNonNegInt(rawCacheWrite)) {
                continue;
            }
            const total = rawInput + rawOutput + rawCacheRead + rawCacheWrite;
            if (!Number.isSafeInteger(total) || total <= 0)
                continue;
            let cacheTtl;
            if (rawCacheWrite > 0) {
                const creation = asRecord(usage.cache_creation);
                if (creation) {
                    const raw5m = creation.ephemeral_5m_input_tokens === undefined ? 0 : creation.ephemeral_5m_input_tokens;
                    const raw1h = creation.ephemeral_1h_input_tokens === undefined ? 0 : creation.ephemeral_1h_input_tokens;
                    if (isNonNegInt(raw5m) && isNonNegInt(raw1h) && raw5m + raw1h === rawCacheWrite) {
                        cacheTtl = raw5m > 0 && raw1h > 0 ? 'mixed_unresolved' : raw1h > 0 ? '1h' : '5m';
                    }
                    else {
                        cacheTtl = 'unresolved';
                    }
                }
            }
            const msgId = safeIdToken(msg.id);
            const reqId = safeIdToken(parsed.requestId);
            const entryUuid = safeIdToken(parsed.uuid);
            const dedupKey = msgId ? `msg:${msgId}` : reqId ? `req:${reqId}` : entryUuid ? `uuid:${entryUuid}` : null;
            if (!dedupKey)
                continue;
            const keyHash = hash(dedupKey).slice(0, 24);
            let timestampIso;
            let timestampMs = -Infinity;
            const rawTimestamp = parsed.timestamp;
            if (typeof rawTimestamp === 'string' && rawTimestamp.length <= 40 && /^\d{4}-\d{2}-\d{2}T/.test(rawTimestamp)) {
                const ms = Date.parse(rawTimestamp);
                if (Number.isFinite(ms)) {
                    timestampMs = ms;
                    timestampIso = new Date(ms).toISOString();
                }
            }
            const existing = byKey.get(keyHash);
            // Streamed chunks for the same requestId/message.id report cumulative per-call counts;
            // retain the final/largest count so streamed chunks are never double-counted.
            if (!existing || total >= existing.total_tokens) {
                byKey.set(keyHash, {
                    key_hash: keyHash,
                    order: existing ? existing.order : order++,
                    model,
                    input_tokens: rawInput,
                    cache_read_tokens: rawCacheRead,
                    cache_write_tokens: rawCacheWrite,
                    ...(cacheTtl ? { cache_ttl: cacheTtl } : {}),
                    output_tokens: rawOutput,
                    total_tokens: total,
                    timestamp_iso: timestampIso ?? existing?.timestamp_iso,
                    timestamp_ms: Number.isFinite(timestampMs) ? timestampMs : (existing?.timestamp_ms ?? -Infinity),
                });
            }
        }
        const unseen = [...byKey.values()]
            .filter((entry) => !priorSeenSet.has(entry.key_hash))
            .sort((a, b) => a.order - b.order);
        if (unseen.length === 0)
            return { reason: 'no_new_usage' };
        const grouped = new Map();
        for (const call of unseen) {
            const list = grouped.get(call.model);
            if (list)
                list.push(call);
            else
                grouped.set(call.model, [call]);
        }
        const effectiveSessionId = options.sessionId || sessionKey;
        const workflowId = options.workflowId || (0, hook_contract_1.stableSessionWorkflowId)(effectiveSessionId);
        const usages = [];
        for (const [model, calls] of grouped.entries()) {
            let sumInput = 0;
            let sumCacheRead = 0;
            let sumCacheWrite = 0;
            let sumOutput = 0;
            let latestMs = -Infinity;
            let latestIso;
            const keyHashes = [];
            const observedTtls = new Set();
            let hasUnattributedCacheWrite = false;
            for (const call of calls) {
                sumInput += call.input_tokens;
                sumCacheRead += call.cache_read_tokens;
                sumCacheWrite += call.cache_write_tokens;
                sumOutput += call.output_tokens;
                keyHashes.push(call.key_hash);
                if (call.cache_write_tokens > 0) {
                    if (call.cache_ttl)
                        observedTtls.add(call.cache_ttl);
                    else
                        hasUnattributedCacheWrite = true;
                }
                if (call.timestamp_iso && call.timestamp_ms >= latestMs) {
                    latestMs = call.timestamp_ms;
                    latestIso = call.timestamp_iso;
                }
            }
            const totalTokens = sumInput + sumCacheRead + sumCacheWrite + sumOutput;
            if (!Number.isSafeInteger(totalTokens) || totalTokens <= 0)
                return { reason: 'invalid_counters' };
            const provider = /^claude(?:[-_.]|$)/i.test(model) ? 'anthropic' : undefined;
            const captureContext = (0, habit_loop_copy_1.resolveNativeUsageCaptureContext)(provider);
            let resolvedCacheTtl;
            if (sumCacheWrite > 0 && observedTtls.size > 0) {
                if (observedTtls.has('mixed_unresolved') || (observedTtls.has('5m') && observedTtls.has('1h'))) {
                    resolvedCacheTtl = 'mixed_unresolved';
                }
                else if (observedTtls.has('unresolved') || hasUnattributedCacheWrite) {
                    resolvedCacheTtl = 'unresolved';
                }
                else {
                    resolvedCacheTtl = observedTtls.has('1h') ? '1h' : '5m';
                }
            }
            const pricingDimensions = captureContext.pricing_dimensions || resolvedCacheTtl
                ? {
                    ...(captureContext.pricing_dimensions || {}),
                    ...(resolvedCacheTtl ? { cache_ttl: resolvedCacheTtl } : {}),
                }
                : undefined;
            keyHashes.sort();
            const usageEventId = `claude-native:${hash([sessionKey, model, keyHashes, sumInput, sumCacheRead, sumCacheWrite, sumOutput])}`;
            const normalized = (0, model_usage_1.normalizeModelUsage)({
                ...(provider ? { provider } : {}),
                model,
                session_id: effectiveSessionId,
                workflow_id: workflowId,
                usage_event_id: usageEventId,
                input_tokens: sumInput,
                cached_tokens: sumCacheRead,
                ...(sumCacheWrite > 0 ? { cache_write_tokens: sumCacheWrite } : {}),
                output_tokens: sumOutput,
                total_tokens: totalTokens,
                token_semantics: 'disjoint',
                usage_kind: 'delta',
                source: 'claude_native_usage',
                marrow_intervention: 'passive_model_usage_capture',
                action_type: 'model',
                ...(captureContext.billing_host ? { billing_host: captureContext.billing_host } : {}),
                ...(captureContext.billing_mode ? { billing_mode: captureContext.billing_mode } : {}),
                ...(pricingDimensions ? { pricing_dimensions: pricingDimensions } : {}),
                ...(latestIso ? { occurred_at: latestIso } : {}),
            });
            usages.push(normalized);
        }
        const nextSeenKeys = [...priorSeenKeys, ...unseen.map((c) => c.key_hash)].slice(-MAX_SEEN_KEYS);
        return {
            reason: 'observed_delta',
            checkpoint: {
                version: 1,
                session_key: sessionKey,
                seen_keys: nextSeenKeys,
                submitted: priorSubmitted,
            },
            usages,
        };
    }
    catch {
        return { reason: 'native_usage_unavailable' };
    }
}
function checkpointPath(sessionKey, apiKey, agentId, homeDir) {
    const home = (0, node_path_1.resolve)(homeDir || process.env.HOME || (0, node_os_1.homedir)());
    const parent = (0, node_path_1.join)(home, '.marrow');
    const root = (0, node_path_1.join)(parent, 'claude-native-usage');
    try {
        const homeStat = (0, node_fs_1.lstatSync)(home);
        if (homeStat.isSymbolicLink() || !homeStat.isDirectory())
            return null;
        if ((homeStat.mode & 0o002) !== 0 && (homeStat.mode & 0o1000) === 0)
            return null;
        for (const dir of [parent, root]) {
            try {
                (0, node_fs_1.mkdirSync)(dir, { mode: 0o700 });
            }
            catch { /* validate existing directory below */ }
            if (!ownedPrivatePath(dir, true))
                return null;
        }
        const namespace = hash(`${apiKey}:${agentId || 'account'}`);
        return (0, node_path_1.join)(root, `${hash([namespace, agentId || 'account', sessionKey])}.json`);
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
/** Compact private checkpointing and bounded submission for Claude Code Stop hooks. */
async function captureClaudeNativeUsage(input, apiKey, baseUrl, sessionId, agentId, options = {}) {
    const hook = asRecord(input);
    const recordStatus = (reason, usagesSubmitted = 0, status = (0, passive_usage_status_1.classifyPassiveUsageReason)(reason)) => {
        (0, passive_usage_status_1.recordPassiveUsageStatus)({ harness: 'claude-code', status, reason, usagesSubmitted, homeDir: options.homeDir });
    };
    if (!hook) {
        recordStatus('unsupported_shape');
        return;
    }
    if (hook.subagent_transcript_path !== undefined) {
        recordStatus('subagent_binding_unproven');
        return;
    }
    if (!apiKey)
        return;
    const rawPath = hook.transcript_path ?? hook.transcriptPath;
    if (typeof rawPath !== 'string' || !rawPath.trim()) {
        recordStatus('transcript_path_rejected');
        return;
    }
    const sessionKey = extractSessionKey(hook, rawPath.trim());
    const file = checkpointPath(sessionKey, apiKey, agentId, options.homeDir);
    if (!file) {
        recordStatus('checkpoint_unavailable');
        return;
    }
    let previous;
    try {
        if (ownedPrivatePath(file, false) && (0, node_fs_1.lstatSync)(file).size <= MAX_CHECKPOINT_BYTES) {
            const fd = (0, node_fs_1.openSync)(file, node_fs_1.constants.O_RDONLY | node_fs_1.constants.O_NOFOLLOW | (node_fs_1.constants.O_NONBLOCK ?? 0));
            let saved;
            try {
                if ((0, node_fs_1.fstatSync)(fd).size > MAX_CHECKPOINT_BYTES)
                    return;
                saved = JSON.parse((0, node_fs_1.readFileSync)(fd, 'utf8'));
            }
            finally {
                (0, node_fs_1.closeSync)(fd);
            }
            const parsed = asRecord(saved);
            if (parsed
                && parsed.version === 1
                && parsed.session_key === sessionKey
                && Array.isArray(parsed.seen_keys)
                && parsed.seen_keys.every((k) => typeof k === 'string' && KEY_HASH_RE.test(k))
                && Array.isArray(parsed.submitted)
                && parsed.submitted.every((item) => typeof item === 'string')) {
                previous = {
                    version: 1,
                    session_key: sessionKey,
                    seen_keys: parsed.seen_keys.slice(-MAX_SEEN_KEYS),
                    submitted: parsed.submitted.slice(-MAX_SUBMITTED_HISTORY),
                };
            }
        }
    }
    catch { /* An invalid checkpoint proves no prior progress. */ }
    const result = observeClaudeNativeUsage(input, previous, {
        projectsRoot: options.projectsRoot,
        sessionId,
        workflowId: options.workflowId,
    });
    if (!result.checkpoint || !result.usages || result.usages.length === 0) {
        recordStatus(result.reason);
        return;
    }
    const priorSubmitted = previous?.submitted ?? [];
    const submittedSet = new Set(priorSubmitted);
    const pending = result.usages.filter((usage) => usage.usage_event_id && !submittedSet.has(usage.usage_event_id));
    if (pending.length === 0) {
        writeCheckpointAtomic(file, {
            version: 1,
            session_key: sessionKey,
            seen_keys: result.checkpoint.seen_keys,
            submitted: priorSubmitted.slice(-MAX_SUBMITTED_HISTORY),
        });
        recordStatus('already_submitted');
        return;
    }
    const timeoutMs = typeof options.submitTimeoutMs === 'number' && Number.isFinite(options.submitTimeoutMs) && options.submitTimeoutMs > 0
        ? Math.min(exports.CLAUDE_USAGE_LIMITS.submitTimeoutMs, Math.round(options.submitTimeoutMs))
        : exports.CLAUDE_USAGE_LIMITS.submitTimeoutMs;
    const controller = new AbortController();
    let timer;
    let timedOut = false;
    const abortPromise = new Promise((_resolve, reject) => {
        timer = setTimeout(() => {
            timedOut = true;
            controller.abort();
            reject(new Error('claude usage submit timeout'));
        }, timeoutMs);
    });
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
                    (0, index_1.marrowModelUsage)(apiKey, baseUrl, usage, sessionId || sessionKey, agentId, controller.signal),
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
            session_key: sessionKey,
            seen_keys: result.checkpoint.seen_keys,
            submitted: [...priorSubmitted, ...newlySubmitted].slice(-MAX_SUBMITTED_HISTORY),
        });
        recordStatus('observed_delta', newlySubmitted.length, 'ok');
    }
    else if (newlySubmitted.length > 0) {
        writeCheckpointAtomic(file, {
            version: 1,
            session_key: sessionKey,
            seen_keys: previous?.seen_keys ?? [],
            submitted: [...priorSubmitted, ...newlySubmitted].slice(-MAX_SUBMITTED_HISTORY),
        });
        recordStatus(timedOut ? 'submit_timeout' : 'submit_failed', newlySubmitted.length, 'rejected');
    }
    else {
        recordStatus(timedOut ? 'submit_timeout' : 'submit_failed', 0, 'rejected');
    }
}
