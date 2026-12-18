"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.COMMIT_RETRY_TTL_MS = exports.PENDING_DECISION_TTL_MS = exports.MAX_COMMIT_RETRIES = exports.MAX_PENDING_DECISIONS = void 0;
exports.recordPendingDecision = recordPendingDecision;
exports.takePendingDecision = takePendingDecision;
exports.isRetryableCommitError = isRetryableCommitError;
exports.enqueuePendingCommitRetry = enqueuePendingCommitRetry;
exports.buildPendingOutcomeText = buildPendingOutcomeText;
exports.buildPendingProofHandoffText = buildPendingProofHandoffText;
exports.commitPendingDecisionOutcome = commitPendingDecisionOutcome;
exports.flushPendingCommitRetries = flushPendingCommitRetries;
const node_crypto_1 = require("node:crypto");
const node_fs_1 = require("node:fs");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const index_1 = require("./index");
const request_reliability_1 = require("./request-reliability");
const runtime_contract_1 = require("./runtime-contract");
/**
 * Private, bounded local tracker (~/.marrow/pending-decisions/state.json, 0700/0600,
 * never a symlink) linking allowed/warned PreToolUse decisions to their PostToolUse
 * or PostToolUseFailure terminal outcome commits.
 *
 * Stores only identifiers, coarse action metadata, and timestamps (no prompts, tool
 * output, or credentials). Scoped by a keyed hash of (baseUrl, apiKey, agentId) so
 * different keys/agents on the same machine never read each other's records.
 */
const STATE_VERSION = 1;
const STATE_DIR = 'pending-decisions';
const STATE_FILE = 'state.json';
const LOCK_FILE = '.state.lock';
const STATE_MAX_BYTES = 256 * 1024;
exports.MAX_PENDING_DECISIONS = 128;
exports.MAX_COMMIT_RETRIES = 64;
exports.PENDING_DECISION_TTL_MS = 30 * 60 * 1000;
exports.COMMIT_RETRY_TTL_MS = 2 * 60 * 60 * 1000;
const MAX_RETRY_ATTEMPTS = 3;
const RETRY_BACKOFF_MS = [5_000, 30_000, 120_000];
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/;
const HEX_HASH = /^[a-f0-9]{16,64}$/;
function keyRefFor(scope) {
    return (0, node_crypto_1.createHash)('sha256')
        .update(`${scope.baseUrl}|${scope.apiKey}|${scope.agentId || 'account'}`)
        .digest('hex')
        .slice(0, 32);
}
function owned(stat) {
    const current = typeof process.getuid === 'function' ? process.getuid() : null;
    return current == null || stat.uid === current;
}
function exactPrivate(stat, mode) {
    return owned(stat) && !stat.isSymbolicLink() && (stat.mode & 0o777) === mode;
}
function statePaths(home = process.env.HOME || (0, node_os_1.homedir)()) {
    const marrow = (0, node_path_1.join)(home, '.marrow');
    const directory = (0, node_path_1.join)(marrow, STATE_DIR);
    return {
        home,
        marrow,
        directory,
        target: (0, node_path_1.join)(directory, STATE_FILE),
        lock: (0, node_path_1.join)(directory, LOCK_FILE),
    };
}
function safeHome(home) {
    try {
        const stat = (0, node_fs_1.lstatSync)(home);
        if (!stat.isDirectory() || stat.isSymbolicLink())
            return false;
        if ((stat.mode & 0o002) !== 0 && (stat.mode & 0o1000) === 0)
            return false;
        return true;
    }
    catch {
        return false;
    }
}
function ensureDirectories(home) {
    const p = statePaths(home);
    if (!safeHome(p.home))
        return null;
    try {
        if (!(0, node_fs_1.existsSync)(p.marrow))
            (0, node_fs_1.mkdirSync)(p.marrow, { mode: 0o700 });
        const marrowStat = (0, node_fs_1.lstatSync)(p.marrow);
        if (!marrowStat.isDirectory() || marrowStat.isSymbolicLink() || !owned(marrowStat) || (marrowStat.mode & 0o022) !== 0)
            return null;
        if (!(0, node_fs_1.existsSync)(p.directory))
            (0, node_fs_1.mkdirSync)(p.directory, { mode: 0o700 });
        const dirStat = (0, node_fs_1.lstatSync)(p.directory);
        if (!dirStat.isDirectory() || !exactPrivate(dirStat, 0o700))
            return null;
        return p;
    }
    catch {
        return null;
    }
}
function withLock(home, callback) {
    const p = ensureDirectories(home);
    if (!p)
        return null;
    let fd = -1;
    let openedIno = null;
    for (let attempt = 0; attempt < 50; attempt += 1) {
        try {
            fd = (0, node_fs_1.openSync)(p.lock, node_fs_1.constants.O_WRONLY | node_fs_1.constants.O_CREAT | node_fs_1.constants.O_EXCL | (node_fs_1.constants.O_NOFOLLOW || 0), 0o600);
            const opened = (0, node_fs_1.fstatSync)(fd);
            if (!opened.isFile() || !exactPrivate(opened, 0o600)) {
                (0, node_fs_1.closeSync)(fd);
                return null;
            }
            openedIno = opened.ino;
            break;
        }
        catch (error) {
            if (error.code !== 'EEXIST')
                return null;
            let stat;
            try {
                stat = (0, node_fs_1.lstatSync)(p.lock);
            }
            catch {
                continue;
            }
            if (!stat.isFile() || !exactPrivate(stat, 0o600))
                return null;
            if (Date.now() - stat.mtimeMs > 10_000) {
                try {
                    (0, node_fs_1.unlinkSync)(p.lock);
                }
                catch { /* another process removed it */ }
                continue;
            }
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
        }
    }
    if (fd < 0)
        return null;
    try {
        return callback(p);
    }
    finally {
        (0, node_fs_1.closeSync)(fd);
        try {
            if (openedIno !== null && (0, node_fs_1.lstatSync)(p.lock).ino === openedIno)
                (0, node_fs_1.unlinkSync)(p.lock);
        }
        catch { /* best effort */ }
    }
}
function emptyState() {
    return { version: STATE_VERSION, pending: [], retries: [] };
}
function bounded(text, limit) {
    return String(text ?? '')
        .replace(/[\u0000-\u001f\u007f]/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, limit);
}
function validPending(value, now) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return false;
    const r = value;
    return typeof r.id === 'string' && /^pd_[a-f0-9]{16,32}$/.test(r.id)
        && typeof r.key_ref === 'string' && HEX_HASH.test(r.key_ref)
        && typeof r.decision_id === 'string' && SAFE_ID.test(r.decision_id)
        && (r.gate_receipt_id === null || (typeof r.gate_receipt_id === 'string' && SAFE_ID.test(r.gate_receipt_id) && !(0, runtime_contract_1.isDegradedGateReceiptId)(r.gate_receipt_id)))
        && (r.agent_id === null || (typeof r.agent_id === 'string' && r.agent_id.length <= 128))
        && typeof r.session_id === 'string' && r.session_id.length > 0 && r.session_id.length <= 256
        && (r.tool_use_id === null || (typeof r.tool_use_id === 'string' && r.tool_use_id.length <= 200))
        && typeof r.correlation === 'string' && r.correlation.length > 0 && r.correlation.length <= 128
        && typeof r.action_hash === 'string' && r.action_hash.length > 0 && r.action_hash.length <= 128
        && typeof r.action === 'string' && r.action.length <= 320
        && typeof r.target === 'string' && r.target.length <= 256
        && typeof r.action_type === 'string' && r.action_type.length <= 64
        && typeof r.proof_required === 'boolean'
        && Array.isArray(r.proof_fields) && r.proof_fields.length <= 16
        && r.proof_fields.every((f) => typeof f === 'string' && f.length <= 64)
        && typeof r.created_at === 'number' && Number.isFinite(r.created_at)
        && now - r.created_at <= exports.PENDING_DECISION_TTL_MS;
}
function validRetry(value, now) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return false;
    const r = value;
    return typeof r.id === 'string' && /^pr_[a-f0-9]{16,32}$/.test(r.id)
        && typeof r.key_ref === 'string' && HEX_HASH.test(r.key_ref)
        && typeof r.decision_id === 'string' && SAFE_ID.test(r.decision_id)
        && (r.gate_receipt_id === null || (typeof r.gate_receipt_id === 'string' && SAFE_ID.test(r.gate_receipt_id) && !(0, runtime_contract_1.isDegradedGateReceiptId)(r.gate_receipt_id)))
        && (r.agent_id === null || (typeof r.agent_id === 'string' && r.agent_id.length <= 128))
        && typeof r.session_id === 'string' && r.session_id.length > 0 && r.session_id.length <= 256
        && typeof r.success === 'boolean'
        && typeof r.outcome === 'string' && r.outcome.length > 0 && r.outcome.length <= 500
        && typeof r.created_at === 'number' && Number.isFinite(r.created_at)
        && now - r.created_at <= exports.COMMIT_RETRY_TTL_MS
        && typeof r.attempts === 'number' && Number.isSafeInteger(r.attempts) && r.attempts >= 0 && r.attempts < MAX_RETRY_ATTEMPTS
        && typeof r.next_at === 'number' && Number.isFinite(r.next_at);
}
function readStateLocked(target, now) {
    if (!(0, node_fs_1.existsSync)(target))
        return emptyState();
    try {
        const fd = (0, node_fs_1.openSync)(target, node_fs_1.constants.O_RDONLY | (node_fs_1.constants.O_NOFOLLOW || 0));
        let raw;
        try {
            const stat = (0, node_fs_1.fstatSync)(fd);
            if (!stat.isFile() || !exactPrivate(stat, 0o600) || stat.size === 0 || stat.size > STATE_MAX_BYTES) {
                return emptyState();
            }
            raw = JSON.parse((0, node_fs_1.readFileSync)(fd, 'utf8'));
        }
        finally {
            (0, node_fs_1.closeSync)(fd);
        }
        if (!raw || typeof raw !== 'object' || Array.isArray(raw))
            return emptyState();
        const parsed = raw;
        if (parsed.version !== STATE_VERSION)
            return emptyState();
        const pending = Array.isArray(parsed.pending)
            ? parsed.pending.filter((item) => validPending(item, now)).slice(-exports.MAX_PENDING_DECISIONS)
            : [];
        const retries = Array.isArray(parsed.retries)
            ? parsed.retries.filter((item) => validRetry(item, now)).slice(-exports.MAX_COMMIT_RETRIES)
            : [];
        return { version: STATE_VERSION, pending, retries };
    }
    catch {
        return emptyState();
    }
}
function writeStateLocked(target, state) {
    const pruned = {
        version: STATE_VERSION,
        pending: state.pending.slice(-exports.MAX_PENDING_DECISIONS),
        retries: state.retries.slice(-exports.MAX_COMMIT_RETRIES),
    };
    const payload = JSON.stringify(pruned);
    if (Buffer.byteLength(payload, 'utf8') > STATE_MAX_BYTES)
        return;
    const tmp = `${target}.${process.pid}.${(0, node_crypto_1.randomBytes)(4).toString('hex')}.tmp`;
    try {
        (0, node_fs_1.writeFileSync)(tmp, payload, { mode: 0o600, flag: 'wx' });
        (0, node_fs_1.chmodSync)(tmp, 0o600);
        (0, node_fs_1.renameSync)(tmp, target);
        (0, node_fs_1.chmodSync)(target, 0o600);
    }
    catch {
        try {
            (0, node_fs_1.unlinkSync)(tmp);
        }
        catch { /* already moved or absent */ }
    }
}
/**
 * Records a durable decision_id received on an allowed/warned PreToolUse call
 * so PostToolUse / PostToolUseFailure can commit its terminal outcome.
 */
function recordPendingDecision(scope, input) {
    if (!scope.apiKey || !SAFE_ID.test(input.decisionId) || !input.sessionId.trim())
        return false;
    const now = input.now ?? Date.now();
    const keyRef = keyRefFor(scope);
    const gateReceiptId = input.gateReceiptId && SAFE_ID.test(input.gateReceiptId) && !(0, runtime_contract_1.isDegradedGateReceiptId)(input.gateReceiptId)
        ? input.gateReceiptId
        : null;
    const proofFields = Array.isArray(input.proofFields)
        ? input.proofFields.filter((f) => typeof f === 'string' && f.trim().length > 0).slice(0, 16).map((f) => bounded(f, 64))
        : [];
    const record = {
        id: `pd_${(0, node_crypto_1.randomBytes)(12).toString('hex')}`,
        key_ref: keyRef,
        decision_id: input.decisionId,
        gate_receipt_id: gateReceiptId,
        agent_id: scope.agentId ? bounded(scope.agentId, 128) : null,
        session_id: bounded(input.sessionId, 256),
        tool_use_id: input.toolUseId ? bounded(input.toolUseId, 200) : null,
        correlation: bounded(input.correlation, 128),
        action_hash: bounded(input.actionHash, 128),
        action: bounded(input.action, 320),
        target: bounded(input.target, 256),
        action_type: bounded(input.actionType || 'tool', 64),
        proof_required: input.proofRequired === true,
        proof_fields: proofFields,
        created_at: now,
    };
    const saved = withLock(scope.home, (p) => {
        const state = readStateLocked(p.target, now);
        // Deduplicate any prior record for the exact same decision_id under this key_ref.
        state.pending = state.pending.filter((item) => !(item.key_ref === keyRef && item.decision_id === record.decision_id));
        state.pending.push(record);
        if (state.pending.length > exports.MAX_PENDING_DECISIONS) {
            state.pending = state.pending.slice(-exports.MAX_PENDING_DECISIONS);
        }
        writeStateLocked(p.target, state);
        return true;
    });
    return saved === true;
}
/**
 * Atomically finds and removes one matching pending decision for this PostToolUse call.
 * Matches exact tool_use_id first, then falls back to (correlation + action_hash).
 * Fast-returns null without locking when no state file exists.
 */
function takePendingDecision(scope, query) {
    if (!scope.apiKey || !query.sessionId)
        return null;
    const p0 = statePaths(scope.home);
    if (!(0, node_fs_1.existsSync)(p0.target))
        return null;
    const now = query.now ?? Date.now();
    const keyRef = keyRefFor(scope);
    return withLock(scope.home, (p) => {
        const state = readStateLocked(p.target, now);
        let idx = -1;
        if (query.toolUseId) {
            for (let i = state.pending.length - 1; i >= 0; i -= 1) {
                const item = state.pending[i];
                if (item.key_ref === keyRef && item.session_id === query.sessionId && item.tool_use_id === query.toolUseId) {
                    idx = i;
                    break;
                }
            }
        }
        if (idx < 0) {
            for (let i = state.pending.length - 1; i >= 0; i -= 1) {
                const item = state.pending[i];
                if (item.key_ref === keyRef
                    && item.session_id === query.sessionId
                    && item.correlation === query.correlation
                    && item.action_hash === query.actionHash) {
                    idx = i;
                    break;
                }
            }
        }
        if (idx < 0)
            return null;
        const [matched] = state.pending.splice(idx, 1);
        writeStateLocked(p.target, state);
        return matched;
    });
}
function isRetryableCommitError(error) {
    if (error instanceof request_reliability_1.MarrowRequestError) {
        if (error.retryable)
            return true;
        return ['request_timeout', 'dns_unavailable', 'connection_reset', 'service_unavailable', 'rate_limited'].includes(error.code);
    }
    if (error instanceof Error) {
        const msg = error.message.toLowerCase();
        if (error.name === 'AbortError' || /timeout|timed out|abort|econnreset|econnrefused|enotfound|fetch failed/.test(msg)) {
            return true;
        }
    }
    return false;
}
function enqueuePendingCommitRetry(scope, input) {
    if (!scope.apiKey || !SAFE_ID.test(input.decisionId))
        return false;
    const now = input.now ?? Date.now();
    const keyRef = keyRefFor(scope);
    const gateReceiptId = input.gateReceiptId && SAFE_ID.test(input.gateReceiptId) && !(0, runtime_contract_1.isDegradedGateReceiptId)(input.gateReceiptId)
        ? input.gateReceiptId
        : null;
    const record = {
        id: `pr_${(0, node_crypto_1.randomBytes)(12).toString('hex')}`,
        key_ref: keyRef,
        decision_id: input.decisionId,
        gate_receipt_id: gateReceiptId,
        agent_id: scope.agentId ? bounded(scope.agentId, 128) : null,
        session_id: bounded(input.sessionId, 256),
        success: input.success,
        outcome: bounded(input.outcome, 500),
        created_at: now,
        attempts: 0,
        next_at: now + RETRY_BACKOFF_MS[0],
    };
    const saved = withLock(scope.home, (p) => {
        const state = readStateLocked(p.target, now);
        state.retries = state.retries.filter((item) => !(item.key_ref === keyRef && item.decision_id === record.decision_id));
        state.retries.push(record);
        if (state.retries.length > exports.MAX_COMMIT_RETRIES) {
            state.retries = state.retries.slice(-exports.MAX_COMMIT_RETRIES);
        }
        writeStateLocked(p.target, state);
        return true;
    });
    return saved === true;
}
function buildPendingOutcomeText(record, success, harness) {
    const verb = success ? 'completed' : 'failed';
    const receipt = record.gate_receipt_id ? ` (gate receipt ${record.gate_receipt_id})` : '';
    return bounded(`${record.action} ${verb} in ${harness}${receipt}.`, 480);
}
function buildPendingProofHandoffText(record) {
    const receipt = record.gate_receipt_id ? `gate_receipt_id ${record.gate_receipt_id}, ` : '';
    const fields = record.proof_fields.length ? record.proof_fields.join(', ') : 'the required fields';
    return bounded(`Marrow allowed this action under decision_id ${record.decision_id} (${receipt}proof required). Close it with marrow_commit: decision_id ${record.decision_id}, ${receipt}the real success and outcome, and proof with ${fields}.`, 560);
}
/**
 * Commits a matched pending decision's terminal outcome within a strict timeout.
 * On transient failure, spools it in the local retry queue and never throws.
 */
async function commitPendingDecisionOutcome(scope, record, input) {
    const outcome = buildPendingOutcomeText(record, input.success, input.harness);
    const timeoutMs = typeof input.timeoutMs === 'number' && Number.isFinite(input.timeoutMs) && input.timeoutMs > 0
        ? Math.min(3_000, Math.max(150, Math.round(input.timeoutMs)))
        : 1_500;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new DOMException('Timed out', 'AbortError')), timeoutMs);
    timer.unref?.();
    const gateReceiptId = record.gate_receipt_id && !(0, runtime_contract_1.isDegradedGateReceiptId)(record.gate_receipt_id) ? record.gate_receipt_id : null;
    try {
        const result = await (0, index_1.marrowCommit)(scope.apiKey, scope.baseUrl, {
            decision_id: record.decision_id,
            success: input.success,
            outcome,
            ...(gateReceiptId ? { gate_receipt_id: gateReceiptId } : {}),
            auto_gate: false,
        }, record.session_id, record.agent_id || scope.agentId, controller.signal);
        if (result?.committed === true) {
            return { committed: true, spooled: false };
        }
        if (result?.outcome_state === 'observed_unverified') {
            return { committed: false, spooled: false, observedUnverified: true };
        }
        return { committed: false, spooled: false };
    }
    catch (error) {
        if (isRetryableCommitError(error)) {
            const spooled = enqueuePendingCommitRetry(scope, {
                decisionId: record.decision_id,
                gateReceiptId: record.gate_receipt_id,
                sessionId: record.session_id,
                success: input.success,
                outcome,
            });
            return { committed: false, spooled };
        }
        return { committed: false, spooled: false };
    }
    finally {
        clearTimeout(timer);
    }
}
/**
 * Opportunistically flushes due spooled pending-decision commits (bounded by limit & budgetMs).
 */
async function flushPendingCommitRetries(scope, limit = 2, budgetMs = 1_500) {
    if (!scope.apiKey || limit <= 0 || budgetMs <= 0)
        return 0;
    const p0 = statePaths(scope.home);
    if (!(0, node_fs_1.existsSync)(p0.target))
        return 0;
    const now = Date.now();
    const keyRef = keyRefFor(scope);
    const due = withLock(scope.home, (p) => {
        const state = readStateLocked(p.target, now);
        const picked = [];
        const remaining = [];
        for (const item of state.retries) {
            if (picked.length < limit && item.key_ref === keyRef && item.next_at <= now) {
                picked.push(item);
            }
            else {
                remaining.push(item);
            }
        }
        if (picked.length > 0) {
            state.retries = remaining;
            writeStateLocked(p.target, state);
        }
        return picked;
    });
    if (!due || due.length === 0)
        return 0;
    const deadline = Date.now() + budgetMs;
    let flushed = 0;
    const requeue = [];
    for (const item of due) {
        const rem = deadline - Date.now();
        if (rem < 150) {
            requeue.push(item);
            continue;
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(new DOMException('Timed out', 'AbortError')), rem);
        timer.unref?.();
        const retryGateReceiptId = item.gate_receipt_id && !(0, runtime_contract_1.isDegradedGateReceiptId)(item.gate_receipt_id) ? item.gate_receipt_id : null;
        try {
            const result = await (0, index_1.marrowCommit)(scope.apiKey, scope.baseUrl, {
                decision_id: item.decision_id,
                success: item.success,
                outcome: item.outcome,
                ...(retryGateReceiptId ? { gate_receipt_id: retryGateReceiptId } : {}),
                auto_gate: false,
            }, item.session_id, item.agent_id || scope.agentId, controller.signal);
            if (result?.committed === true) {
                flushed += 1;
            }
            // Terminal `observed_unverified` and non-resumable `committed: false` are dropped from the retry queue.
        }
        catch (error) {
            if (isRetryableCommitError(error) && item.attempts + 1 < MAX_RETRY_ATTEMPTS) {
                const nextAttempts = item.attempts + 1;
                const backoff = RETRY_BACKOFF_MS[Math.min(nextAttempts, RETRY_BACKOFF_MS.length - 1)];
                requeue.push({ ...item, attempts: nextAttempts, next_at: Date.now() + backoff });
            }
        }
        finally {
            clearTimeout(timer);
        }
    }
    if (requeue.length > 0) {
        const putNow = Date.now();
        withLock(scope.home, (p) => {
            const state = readStateLocked(p.target, putNow);
            for (const item of requeue) {
                if (!state.retries.some((existing) => existing.key_ref === item.key_ref && existing.decision_id === item.decision_id)) {
                    state.retries.push(item);
                }
            }
            writeStateLocked(p.target, state);
        });
    }
    return flushed;
}
