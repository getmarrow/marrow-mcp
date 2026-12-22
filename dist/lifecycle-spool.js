"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.EMPTY_LEGACY_SPOOL_GRACE_MS = exports.BACKGROUND_NUDGE_MAX_LIFETIME_MS = exports.LIFECYCLE_EVENT_TYPES = void 0;
exports.lifecycleSpoolStatus = lifecycleSpoolStatus;
exports.shouldNudgeLifecycleSpool = shouldNudgeLifecycleSpool;
exports.needsVersionUpgradeRecovery = needsVersionUpgradeRecovery;
exports.quarantineDeadLetterSpools = quarantineDeadLetterSpools;
exports.quarantineLegacyNamespaces = quarantineLegacyNamespaces;
exports.nudgeLifecycleSpool = nudgeLifecycleSpool;
exports.drainLifecycleSpool = drainLifecycleSpool;
exports.payloadBoundEvent = payloadBoundEvent;
exports.recordLifecycleEvent = recordLifecycleEvent;
exports.backgroundNudgeEnabled = backgroundNudgeEnabled;
exports.hasDueLifecycleEvents = hasDueLifecycleEvents;
exports.claimBackgroundNudgeLock = claimBackgroundNudgeLock;
exports.releaseBackgroundNudgeLock = releaseBackgroundNudgeLock;
const node_crypto_1 = require("node:crypto");
const node_fs_1 = require("node:fs");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const redact_1 = require("./redact");
exports.LIFECYCLE_EVENT_TYPES = [
    'activation_profile_registered',
    'prompt_submitted',
    'goal_started',
    'pre_action_checked',
    'risk_gate_requested',
    'tool_completed',
    'tool_failed',
    'command_completed',
    'command_failed',
    'verification_evidence_added',
    'workflow_completed',
    'session_completed',
    'learned_workflow_created',
    'journey_update',
    'subagent_completed',
    'handoff_started',
    'handoff_completed',
    'proof_pack_closed',
    'outcome_committed',
];
const EVENT_TYPES = new Set(exports.LIFECYCLE_EVENT_TYPES);
const RISK_LEVELS = new Set(['low', 'medium', 'high']);
const OUTCOME_STATES = new Set(['pending', 'closed', 'unknown', 'timed_out']);
const INTERVENTION_DISPOSITIONS = new Set(['followed', 'ignored', 'overridden']);
const LIFECYCLE_SOURCES = new Set(['client_self_reported']);
const MAX_EVENTS = 1000;
const MAX_RECORD_BYTES = 4096;
// Maximum parsed metadata is 350 bytes: bounded attempts/status, three canonical
// ISO dates (at most 27 bytes each), enums, booleans, and bounded recovery
// bookkeeping. Keep event admission independent of this local-only envelope so
// legacy near-limit rows can retry.
const MAX_DELIVERY_METADATA_BYTES = 384;
const DELIVERY_METADATA_FIELDS = ['attempts', 'delivery_state', 'last_status',
    'last_attempt_at', 'next_attempt_at', 'retry_reason', 'retry_blocked',
    'recovery_attempts', 'last_recovery_at', 'recovery_exhausted', 'server_owned'];
const MAX_SPOOL_BYTES = 2 * 1024 * 1024;
const MAX_NAMESPACE_FILES = 128;
const MAX_NAMESPACE_DIRECTORY_ENTRIES = 1024;
const MAX_ATTEMPTS = 1_000_000;
const RETRY_BASE_MS = 1_000;
const RETRY_MAX_MS = 60_000;
const MAX_SERVER_RETRY_MS = 7 * 24 * 60 * 60 * 1_000;
const RETRY_REASONS = new Set(['network_error', 'ack_timeout', 'transient_http', 'rate_limited',
    'authentication_rejected', 'schema_rejected', 'permanent_http', 'retry_after_invalid']);
// Inline delivery blocks a hook process, so it keeps the tight 750 ms cap; a timeout
// leaves the event spooled (ack_timeout, scheduled retry).
const PASSIVE_DELIVERY_REQUEST_TIMEOUT_MS = 750;
// Background delivery (nudge, drain, dead-letter recovery) never holds a hook. Server
// acceptance measured p50 551 ms / p90 755 ms, so 2.2 s covers p90 with ~3x margin.
const PASSIVE_BACKGROUND_DELIVERY_TIMEOUT_MS = 2_200;
const BACKGROUND_NUDGE_LOCK_STALE_MS = 30_000;
// Child watchdog, below the stale threshold so a live nudge never has its lock reclaimed.
exports.BACKGROUND_NUDGE_MAX_LIFETIME_MS = 25_000;
const DRAIN_REQUEST_TIMEOUT_MS = 4_000;
const DELIVERY_DRAIN_BUDGET_MS = 30_000;
const NUDGE_DRAIN_BUDGET_MS = 20_000;
const NUDGE_MAX_EVENTS = 40;
const RECOVERY_MAX_ATTEMPTS = 3;
const PROVEN_EXHAUSTED_MAX_ATTEMPTS = RECOVERY_MAX_ATTEMPTS + 1;
const RECOVERY_COOLDOWN_MS = 15 * 60_000;
const RECOVERY_MAX_EVENTS_PER_NUDGE = 5;
const PROVEN_RECOVERY_MAX_EVENTS_PER_NUDGE = 25;
const NAMESPACE_JSON_RE = /^mcp-[a-f0-9]{20}\.json$/;
const NAMESPACE_LOCK_RE = /^mcp-[a-f0-9]{20}\.json\.lock$/;
const SDK_NAMESPACE_JSON_RE = /^sdk-[A-Za-z0-9_-]{1,64}\.json$/;
const VERSION_MARKER_FILENAME = '.mcp-spool-version';
const SAFE_MCP_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
exports.EMPTY_LEGACY_SPOOL_GRACE_MS = 60_000;
const LOCK_WAIT_MS = 20;
// Wall-clock wait budget for one acquisition. An attempt count stretched or shrank with
// scheduler oversleep under load; a deadline does not.
const LOCK_WAIT_BUDGET_MS = 10_000;
const LOCK_STALE_MS = 30_000;
function safeId(value, fallback) {
    const normalized = typeof value === 'string' ? value.trim().slice(0, 128) : '';
    return normalized && /^[A-Za-z0-9._:-]+$/.test(normalized) ? normalized : fallback;
}
function optionalId(value, field) {
    if (value == null || value === '')
        return undefined;
    const id = safeId(value);
    if (!id)
        throw new Error(`invalid lifecycle ${field}`);
    return id;
}
function compactAction(value) {
    const safe = (0, redact_1.redactSensitiveText)(String(value || 'agent lifecycle event'))
        .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[redacted-email]')
        .replace(/\bhttps?:\/\/\S+/gi, '[redacted-url]')
        .replace(/(?:^|\s)(?:\/[A-Za-z0-9._-]+){2,}/g, ' [redacted-path]')
        .replace(/[\u0000-\u001f\u007f]/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 180);
    if (!safe)
        throw new Error('invalid lifecycle action');
    return safe;
}
function surfaceList(value) {
    if (value == null)
        return undefined;
    if (!Array.isArray(value) || value.length > 16)
        throw new Error('invalid lifecycle surfaces');
    const surfaces = value.map((surface) => optionalId(surface, 'surfaces')?.toLowerCase());
    if (surfaces.some((surface) => !surface) || new Set(surfaces).size !== surfaces.length) {
        throw new Error('invalid lifecycle surfaces');
    }
    return [...surfaces].sort();
}
function canonicalTimestamp(value) {
    const timestamp = value == null ? new Date().toISOString() : String(value).trim();
    const parsed = Date.parse(timestamp);
    if (!Number.isFinite(parsed) || new Date(parsed).toISOString() !== timestamp) {
        throw new Error('invalid lifecycle occurred_at');
    }
    return timestamp;
}
function spoolPath(apiKey, agentId) {
    if (process.env.MARROW_EVENT_SPOOL_PATH) {
        return { path: process.env.MARROW_EVENT_SPOOL_PATH, ownsParent: false };
    }
    const namespace = (0, node_crypto_1.createHash)('sha256').update(`${apiKey}:${agentId || 'account'}`).digest('hex').slice(0, 20);
    return { path: (0, node_path_1.join)((0, node_os_1.homedir)(), '.marrow', 'spool', `mcp-${namespace}.json`), ownsParent: true };
}
function currentUid() {
    return typeof process.getuid === 'function' ? process.getuid() : null;
}
function assertSafeFile(path, label) {
    if (!(0, node_fs_1.existsSync)(path))
        return;
    const stat = (0, node_fs_1.lstatSync)(path);
    const uid = currentUid();
    if (stat.isSymbolicLink() || !stat.isFile())
        throw new Error(`lifecycle ${label} must be a regular file`);
    if (uid !== null && stat.uid !== uid)
        throw new Error(`lifecycle ${label} must be owned by the current user`);
    if ((stat.mode & 0o077) !== 0)
        throw new Error(`lifecycle ${label} permissions must be 0600 or stricter`);
}
function ensureParent(path, ownsParent) {
    const parent = (0, node_path_1.resolve)((0, node_path_1.dirname)(path));
    const parsed = (0, node_path_1.parse)(parent);
    let current = parsed.root;
    for (const segment of parent.slice(parsed.root.length).split(node_path_1.sep).filter(Boolean)) {
        current = (0, node_path_1.join)(current, segment);
        try {
            (0, node_fs_1.mkdirSync)(current, { mode: 0o700 });
        }
        catch (error) {
            const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
            if (code !== 'EEXIST')
                throw error;
        }
        const stat = (0, node_fs_1.lstatSync)(current);
        if (stat.isSymbolicLink() || !stat.isDirectory() || (0, node_fs_1.realpathSync)(current) !== current) {
            throw new Error('lifecycle spool path cannot contain symlinked components');
        }
        if ((stat.mode & 0o022) !== 0 && (stat.mode & 0o1000) === 0) {
            throw new Error('lifecycle spool path cannot be nested under a non-sticky writable ancestor');
        }
    }
    const stat = (0, node_fs_1.lstatSync)(parent);
    const uid = currentUid();
    if (ownsParent) {
        if (uid !== null && stat.uid !== uid)
            throw new Error('lifecycle spool directory must be owned by the current user');
        (0, node_fs_1.chmodSync)(parent, 0o700);
    }
    else if ((stat.mode & 0o022) !== 0) {
        throw new Error('custom lifecycle spool directory cannot be group or world writable');
    }
}
function sleep(milliseconds) {
    const lock = new Int32Array(new SharedArrayBuffer(4));
    Atomics.wait(lock, 0, 0, milliseconds);
}
function unlinkQuiet(path) {
    try {
        (0, node_fs_1.unlinkSync)(path);
    }
    catch { /* already gone */ }
}
function withLock(path, ownsParent, operation) {
    ensureParent(path, ownsParent);
    const lockPath = `${path}.lock`;
    let descriptor = null;
    let openedIno = null;
    const deadline = Date.now() + LOCK_WAIT_BUDGET_MS;
    for (;;) {
        try {
            descriptor = (0, node_fs_1.openSync)(lockPath, 'wx', 0o600);
            openedIno = (0, node_fs_1.fstatSync)(descriptor).ino;
            break;
        }
        catch (error) {
            const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
            if (code !== 'EEXIST')
                throw error;
            try {
                assertSafeFile(lockPath, 'spool lock');
                if (Date.now() - (0, node_fs_1.statSync)(lockPath).mtimeMs > LOCK_STALE_MS)
                    (0, node_fs_1.unlinkSync)(lockPath);
            }
            catch (inspectionError) {
                const inspectionCode = inspectionError && typeof inspectionError === 'object' && 'code' in inspectionError
                    ? String(inspectionError.code)
                    : '';
                if (inspectionCode !== 'ENOENT')
                    throw inspectionError;
            }
            const remainingMs = deadline - Date.now();
            if (remainingMs <= 0)
                break;
            // Jittered polling (10-30 ms) keeps a burst of waiters from waking in lockstep.
            sleep(Math.min(remainingMs, LOCK_WAIT_MS / 2 + Math.random() * LOCK_WAIT_MS));
        }
    }
    if (descriptor == null)
        throw new Error('lifecycle spool lock timeout');
    try {
        return operation();
    }
    finally {
        (0, node_fs_1.closeSync)(descriptor);
        try {
            if (openedIno !== null && (0, node_fs_1.lstatSync)(lockPath).ino === openedIno)
                (0, node_fs_1.unlinkSync)(lockPath);
        }
        catch { /* lock already removed */ }
    }
}
function eventPayload(stored) {
    const payload = { ...stored };
    for (const field of DELIVERY_METADATA_FIELDS)
        delete payload[field];
    return payload;
}
function reservedSpoolBytes(events) {
    // The ARRAY already contains payload braces and separators. Merging a metadata
    // object into each nonempty payload replaces its closing brace with a comma
    // and metadata interior: metadata JSON length minus one additional byte.
    return Buffer.byteLength(JSON.stringify(events.map(eventPayload)), 'utf8')
        + events.length * (MAX_DELIVERY_METADATA_BYTES - 1);
}
function validateStoredEvent(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        throw new Error('invalid lifecycle spool record');
    const event = value;
    if (!EVENT_TYPES.has(String(event.event_type)))
        throw new Error('invalid lifecycle event_type');
    if (event.risk_level != null && !RISK_LEVELS.has(String(event.risk_level)))
        throw new Error('invalid lifecycle risk_level');
    if (event.outcome_state != null && !OUTCOME_STATES.has(String(event.outcome_state)))
        throw new Error('invalid lifecycle outcome_state');
    if (event.intervention_disposition != null && !INTERVENTION_DISPOSITIONS.has(String(event.intervention_disposition)))
        throw new Error('invalid lifecycle intervention_disposition');
    if (event.source != null && !LIFECYCLE_SOURCES.has(String(event.source)))
        throw new Error('invalid lifecycle source');
    if (event.action_changed != null && typeof event.action_changed !== 'boolean')
        throw new Error('invalid lifecycle action_changed');
    if (event.last_status != null && (!Number.isInteger(event.last_status)
        || Number(event.last_status) < 0 || Number(event.last_status) > 599))
        throw new Error('invalid lifecycle last_status');
    if (event.retry_reason != null && !RETRY_REASONS.has(event.retry_reason))
        throw new Error('invalid lifecycle retry_reason');
    if (event.retry_blocked != null && typeof event.retry_blocked !== 'boolean')
        throw new Error('invalid lifecycle retry_blocked');
    if (event.recovery_attempts != null && (!Number.isInteger(event.recovery_attempts)
        || Number(event.recovery_attempts) < 0))
        throw new Error('invalid lifecycle recovery_attempts');
    if (event.recovery_exhausted != null && typeof event.recovery_exhausted !== 'boolean')
        throw new Error('invalid lifecycle recovery_exhausted');
    if (event.server_owned != null && typeof event.server_owned !== 'boolean')
        throw new Error('invalid lifecycle server_owned');
    const surfaces = surfaceList(event.surfaces);
    const stored = {
        event_id: safeId(event.event_id) || (() => { throw new Error('invalid lifecycle event_id'); })(),
        event_type: String(event.event_type),
        harness: safeId(event.harness, 'custom') || 'custom',
        // Older spools stored 'unknown' for no agent; that is never sent.
        ...(safeId(event.agent_id) && safeId(event.agent_id) !== 'unknown' ? { agent_id: safeId(event.agent_id) } : {}),
        action: compactAction(event.action),
        ...(event.target ? { target: compactAction(event.target) } : {}),
        ...(surfaces ? { surfaces } : {}),
        ...(safeId(event.workflow_id) ? { workflow_id: safeId(event.workflow_id) } : {}),
        ...(safeId(event.session_id) ? { session_id: safeId(event.session_id) } : {}),
        ...(safeId(event.decision_id) ? { decision_id: safeId(event.decision_id) } : {}),
        ...(safeId(event.correlation_id) ? { correlation_id: safeId(event.correlation_id) } : {}),
        source: 'client_self_reported',
        ...(event.intervention_disposition ? { intervention_disposition: String(event.intervention_disposition) } : {}),
        ...(typeof event.action_changed === 'boolean' ? { action_changed: event.action_changed } : {}),
        ...(event.risk_level ? { risk_level: String(event.risk_level) } : {}),
        ...(event.outcome_state ? { outcome_state: String(event.outcome_state) } : {}),
        ...(typeof event.success === 'boolean' ? { success: event.success } : {}),
        occurred_at: canonicalTimestamp(event.occurred_at),
        attempts: Number.isInteger(event.attempts) && Number(event.attempts) >= 0 ? Math.min(Number(event.attempts), MAX_ATTEMPTS) : 0,
        delivery_state: event.delivery_state === 'dead_letter' ? 'dead_letter' : 'queued',
        ...(Number.isInteger(event.last_status) ? { last_status: Number(event.last_status) } : {}),
        ...(event.last_attempt_at != null ? { last_attempt_at: canonicalTimestamp(event.last_attempt_at) } : {}),
        ...(event.next_attempt_at != null ? { next_attempt_at: canonicalTimestamp(event.next_attempt_at) } : {}),
        ...(RETRY_REASONS.has(event.retry_reason) ? { retry_reason: event.retry_reason } : {}),
        ...(event.retry_blocked === true ? { retry_blocked: true } : {}),
        ...(Number.isInteger(event.recovery_attempts)
            ? { recovery_attempts: Math.min(Number(event.recovery_attempts), MAX_ATTEMPTS) }
            : {}),
        ...(event.last_recovery_at != null ? { last_recovery_at: canonicalTimestamp(event.last_recovery_at) } : {}),
        ...(event.recovery_exhausted === true ? { recovery_exhausted: true } : {}),
        ...(event.server_owned === true ? { server_owned: true } : {}),
    };
    if (Buffer.byteLength(JSON.stringify(eventPayload(stored)), 'utf8') > MAX_RECORD_BYTES) {
        throw new Error('lifecycle spool record exceeds byte limit');
    }
    const metadata = Object.fromEntries(DELIVERY_METADATA_FIELDS
        .filter((field) => stored[field] !== undefined).map((field) => [field, stored[field]]));
    if (Buffer.byteLength(JSON.stringify(metadata), 'utf8') > MAX_DELIVERY_METADATA_BYTES) {
        throw new Error('lifecycle delivery metadata exceeds byte limit');
    }
    return stored;
}
function compact(input) {
    if (!input || typeof input !== 'object')
        throw new Error('invalid lifecycle event');
    if (!EVENT_TYPES.has(String(input.event_type)))
        throw new Error('invalid lifecycle event_type');
    if (input.risk_level != null && !RISK_LEVELS.has(input.risk_level))
        throw new Error('invalid lifecycle risk_level');
    if (input.outcome_state != null && !OUTCOME_STATES.has(input.outcome_state))
        throw new Error('invalid lifecycle outcome_state');
    if (input.intervention_disposition != null && !INTERVENTION_DISPOSITIONS.has(input.intervention_disposition))
        throw new Error('invalid lifecycle intervention_disposition');
    if (input.source != null && !LIFECYCLE_SOURCES.has(input.source))
        throw new Error('invalid lifecycle source');
    if (input.action_changed != null && typeof input.action_changed !== 'boolean')
        throw new Error('invalid lifecycle action_changed');
    const eventId = optionalId(input.event_id, 'event_id') || (0, node_crypto_1.randomUUID)();
    const harness = optionalId(input.harness, 'harness') || 'custom';
    const agentId = optionalId(input.agent_id, 'agent_id');
    const workflowId = optionalId(input.workflow_id, 'workflow_id');
    const sessionId = optionalId(input.session_id, 'session_id');
    const decisionId = optionalId(input.decision_id, 'decision_id');
    const correlationId = optionalId(input.correlation_id, 'correlation_id')
        || decisionId
        || workflowId
        || sessionId
        || eventId;
    const surfaces = surfaceList(input.surfaces);
    return validateStoredEvent({
        event_id: eventId,
        event_type: input.event_type,
        harness,
        ...(agentId && agentId !== 'unknown' ? { agent_id: agentId } : {}),
        action: compactAction(input.action),
        ...(input.target ? { target: compactAction(input.target) } : {}),
        ...(surfaces ? { surfaces } : {}),
        ...(workflowId ? { workflow_id: workflowId } : {}),
        ...(sessionId ? { session_id: sessionId } : {}),
        ...(decisionId ? { decision_id: decisionId } : {}),
        correlation_id: correlationId,
        source: 'client_self_reported',
        ...(input.intervention_disposition ? { intervention_disposition: input.intervention_disposition } : {}),
        ...(typeof input.action_changed === 'boolean' ? { action_changed: input.action_changed } : {}),
        ...(input.risk_level ? { risk_level: input.risk_level } : {}),
        ...(input.outcome_state ? { outcome_state: input.outcome_state } : {}),
        ...(typeof input.success === 'boolean' ? { success: input.success } : {}),
        occurred_at: canonicalTimestamp(input.occurred_at),
        attempts: 0,
        delivery_state: 'queued',
    });
}
function readUnlocked(path) {
    if (!(0, node_fs_1.existsSync)(path))
        return { events: [], recoveredCorruption: false };
    assertSafeFile(path, 'spool file');
    try {
        const parsed = JSON.parse((0, node_fs_1.readFileSync)(path, 'utf8'));
        if (!Array.isArray(parsed))
            throw new Error('invalid lifecycle spool');
        if (parsed.length > MAX_EVENTS)
            throw new Error('lifecycle spool exceeds event capacity');
        return { events: parsed.map(validateStoredEvent), recoveredCorruption: false };
    }
    catch {
        const quarantine = `${path}.corrupt-${Date.now()}-${(0, node_crypto_1.randomUUID)()}`;
        (0, node_fs_1.renameSync)(path, quarantine);
        return { events: [], recoveredCorruption: true };
    }
}
function writeUnlocked(path, events) {
    if (events.length > MAX_EVENTS) {
        throw new Error('lifecycle spool capacity exceeded; receipt was not accepted');
    }
    const serialized = JSON.stringify(events);
    if (Buffer.byteLength(serialized, 'utf8') > MAX_SPOOL_BYTES) {
        throw new Error('lifecycle spool byte capacity exceeded; receipt was not accepted');
    }
    assertSafeFile(path, 'spool file');
    const temporary = `${path}.${process.pid}.${(0, node_crypto_1.randomUUID)()}.tmp`;
    try {
        (0, node_fs_1.writeFileSync)(temporary, serialized, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
        (0, node_fs_1.chmodSync)(temporary, 0o600);
        assertSafeFile(path, 'spool file');
        (0, node_fs_1.renameSync)(temporary, path);
        (0, node_fs_1.chmodSync)(path, 0o600);
    }
    finally {
        try {
            (0, node_fs_1.rmSync)(temporary, { force: true });
        }
        catch { }
    }
}
function mutate(path, ownsParent, operation) {
    return withLock(path, ownsParent, () => {
        const current = readUnlocked(path);
        const result = operation(current.events);
        writeUnlocked(path, current.events);
        return { result, recoveredCorruption: current.recoveredCorruption };
    });
}
function snapshot(path, ownsParent) {
    return withLock(path, ownsParent, () => readUnlocked(path));
}
function retryable(status) {
    return status === 0 || [408, 425, 429].includes(status) || (status >= 500 && status <= 599);
}
function deadLetterClass(event) {
    // A 409 from this route means the server already holds durable evidence for
    // this event id; legacy corpses carry only last_status. Authentication
    // failures always require the owner to restore the credential binding.
    if (event.server_owned === true || event.last_status === 409)
        return 'server_owned';
    if (event.last_status === 401 || event.last_status === 403)
        return 'auth';
    return 'recoverable';
}
function isTerminalMcpDeadLetter(event) {
    if (event.delivery_state !== 'dead_letter')
        return false;
    const classification = deadLetterClass(event);
    return classification === 'auth' || classification === 'server_owned' || event.recovery_exhausted === true;
}
function isTerminalSdkDeadLetter(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return false;
    const row = value;
    const state = row.delivery_state;
    if (state === 'pending' || state === 'queued')
        return false;
    if (state === 'failed') {
        if (row.server_owned === true || row.last_status === 409)
            return true;
        if (row.last_status === 401 || row.last_status === 403)
            return true;
        if (row.recovery_exhausted === true)
            return true;
        if (row.failure_code === 'terminal_rejection' || row.failure_code === 'retry_exhausted')
            return true;
        return false;
    }
    if (state === 'dead_letter') {
        return row.server_owned === true
            || row.last_status === 409
            || row.last_status === 401
            || row.last_status === 403
            || row.recovery_exhausted === true;
    }
    return false;
}
function retryAfter(response) {
    const value = response.headers.get('retry-after');
    if (value == null)
        return {};
    const trimmed = value.trim();
    const milliseconds = /^\d+$/.test(trimmed)
        ? Number(trimmed) * 1_000
        : /^[A-Za-z]{3}, /.test(trimmed) ? Date.parse(trimmed) - Date.now() : NaN;
    // Never turn an invalid or excessive server minimum into an earlier retry.
    if (!Number.isFinite(milliseconds) || milliseconds > MAX_SERVER_RETRY_MS)
        return { retryBlocked: true };
    return { retryAfterMs: Math.max(0, milliseconds) };
}
function dueAt(event) {
    return event.retry_blocked ? Infinity : event.next_attempt_at ? Date.parse(event.next_attempt_at) : 0;
}
/**
 * A retryable failure holds the whole spool, not only its own event: no event is tried until that failure's
 * backoff or server Retry-After ends, at most RETRY_MAX_MS after the failed attempt, so a server that is down
 * gets one POST per wait window and a forged Retry-After holds the other events for at most 60 s. The failed
 * event keeps its own deadline (dueAt). Only queued rows with a past attempt count (every queued row with one
 * failed retryably); a time after now (the clock moved back) holds nothing, as on 3.9.114.
 */
function spoolHoldUntil(events, now) {
    let until = 0;
    for (const row of events) {
        const failedAt = row.delivery_state === 'queued' && row.last_attempt_at ? Date.parse(row.last_attempt_at) : NaN;
        if (failedAt <= now)
            until = Math.max(until, Math.min(dueAt(row), failedAt + RETRY_MAX_MS));
    }
    return until;
}
async function deliver(baseUrl, apiKey, queued, timeoutMs) {
    const controller = new AbortController();
    let timeout;
    let timedOut = false;
    const wireEvent = eventPayload(queued);
    if (!queued.agent_id || queued.agent_id === 'unknown')
        delete wireEvent.agent_id;
    try {
        const response = await Promise.race([
            fetch(`${baseUrl}/v1/agent/integrations/events`, {
                method: 'POST',
                headers: {
                    Authorization: `Bearer ${apiKey}`,
                    'Content-Type': 'application/json',
                    'X-Marrow-Client': 'mcp',
                    ...(queued.session_id ? { 'X-Marrow-Session-Id': queued.session_id } : {}),
                    ...(queued.agent_id && queued.agent_id !== 'unknown' ? { 'X-Marrow-Agent-Id': queued.agent_id } : {}),
                },
                body: JSON.stringify(wireEvent),
                redirect: 'manual',
                signal: controller.signal,
            }),
            new Promise((_resolve, reject) => {
                timeout = setTimeout(() => {
                    timedOut = true;
                    controller.abort();
                    reject(new Error('lifecycle delivery timeout'));
                }, timeoutMs);
            }),
        ]);
        const status = response.status;
        const guidance = status >= 200 && status < 300 ? undefined : (retryable(status) ? retryAfter(response) : {});
        await response.body?.cancel().catch(() => undefined);
        if (status >= 200 && status < 300)
            return { status };
        return { status, ...guidance, reason: guidance?.retryBlocked ? 'retry_after_invalid'
                : status === 401 || status === 403 ? 'authentication_rejected'
                    : status === 400 || status === 422 ? 'schema_rejected'
                        : status === 429 ? 'rate_limited'
                            : retryable(status) ? 'transient_http' : 'permanent_http' };
    }
    catch {
        return { status: 0, reason: timedOut ? 'ack_timeout' : 'network_error' };
    }
    finally {
        if (timeout)
            clearTimeout(timeout);
    }
}
function clearOtherNamespaceStatus() {
    return {
        state: 'clear',
        count: 0,
        non_empty_count: 0,
        count_exact: true,
        scanned: 0,
        scan_limit: MAX_NAMESPACE_FILES,
        directory_entries_scanned: 0,
        directory_entry_limit: MAX_NAMESPACE_DIRECTORY_ENTRIES,
        pending: 0,
        failed: 0,
        event_counts_exact: true,
        unreadable: 0,
        truncated: false,
        blocks_current_namespace: false,
        exact_fix: null,
        safe_recovery_action: null,
        safe_quarantine_action: null,
    };
}
function readInventoryFile(path) {
    assertSafeFile(path, 'spool file');
    const before = (0, node_fs_1.lstatSync)(path);
    if (before.size > MAX_SPOOL_BYTES)
        throw new Error('lifecycle spool is too large');
    const descriptor = (0, node_fs_1.openSync)(path, node_fs_1.constants.O_RDONLY | node_fs_1.constants.O_NOFOLLOW | node_fs_1.constants.O_NONBLOCK);
    try {
        const opened = (0, node_fs_1.fstatSync)(descriptor);
        const uid = currentUid();
        if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino) {
            throw new Error('lifecycle spool changed during inventory');
        }
        if (uid !== null && opened.uid !== uid)
            throw new Error('lifecycle spool file must be owned by the current user');
        if ((opened.mode & 0o077) !== 0)
            throw new Error('lifecycle spool file permissions must be 0600 or stricter');
        if (opened.size > MAX_SPOOL_BYTES)
            throw new Error('lifecycle spool is too large');
        const parsed = JSON.parse((0, node_fs_1.readFileSync)(descriptor, 'utf8'));
        if (!Array.isArray(parsed) || parsed.length > MAX_EVENTS)
            throw new Error('invalid lifecycle spool');
        return {
            events: parsed.map(validateStoredEvent),
            dev: opened.dev,
            ino: opened.ino,
            mtimeMs: opened.mtimeMs,
        };
    }
    finally {
        (0, node_fs_1.closeSync)(descriptor);
    }
}
function isPrivateOwnedDirectory(dirPath) {
    try {
        const resolved = (0, node_path_1.resolve)(dirPath);
        const stat = (0, node_fs_1.lstatSync)(resolved);
        const uid = currentUid();
        return !stat.isSymbolicLink()
            && stat.isDirectory()
            && (0, node_fs_1.realpathSync)(resolved) === resolved
            && (uid === null || stat.uid === uid)
            && (stat.mode & 0o077) === 0;
    }
    catch {
        return false;
    }
}
function tryPruneEmptyLegacyFile(path, expectedDev, expectedIno, now) {
    const lockPath = `${path}.lock`;
    let lockFd = null;
    let lockIno = null;
    try {
        lockFd = (0, node_fs_1.openSync)(lockPath, 'wx', 0o600);
        lockIno = (0, node_fs_1.fstatSync)(lockFd).ino;
    }
    catch {
        return false;
    }
    try {
        const before = (0, node_fs_1.lstatSync)(path);
        const uid = currentUid();
        if (before.isSymbolicLink() || !before.isFile())
            return false;
        if (before.dev !== expectedDev || before.ino !== expectedIno)
            return false;
        if (uid !== null && before.uid !== uid)
            return false;
        if ((before.mode & 0o077) !== 0)
            return false;
        if (before.size > MAX_SPOOL_BYTES)
            return false;
        if (now - before.mtimeMs < exports.EMPTY_LEGACY_SPOOL_GRACE_MS)
            return false;
        const fd = (0, node_fs_1.openSync)(path, node_fs_1.constants.O_RDONLY | node_fs_1.constants.O_NOFOLLOW | node_fs_1.constants.O_NONBLOCK);
        let stillEmpty = false;
        try {
            const opened = (0, node_fs_1.fstatSync)(fd);
            if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino)
                return false;
            if (uid !== null && opened.uid !== uid)
                return false;
            if ((opened.mode & 0o077) !== 0)
                return false;
            if (opened.size > MAX_SPOOL_BYTES)
                return false;
            if (now - opened.mtimeMs < exports.EMPTY_LEGACY_SPOOL_GRACE_MS)
                return false;
            const parsed = JSON.parse((0, node_fs_1.readFileSync)(fd, 'utf8'));
            stillEmpty = Array.isArray(parsed) && parsed.length === 0;
        }
        finally {
            (0, node_fs_1.closeSync)(fd);
        }
        if (!stillEmpty)
            return false;
        (0, node_fs_1.unlinkSync)(path);
        return true;
    }
    catch {
        return false;
    }
    finally {
        if (lockFd !== null)
            (0, node_fs_1.closeSync)(lockFd);
        try {
            if (lockIno !== null && (0, node_fs_1.lstatSync)(lockPath).ino === lockIno)
                (0, node_fs_1.unlinkSync)(lockPath);
        }
        catch { /* lock already removed */ }
    }
}
function otherNamespaceStatus(currentPath, ownsParent) {
    if (!ownsParent)
        return clearOtherNamespaceStatus();
    const parent = (0, node_path_1.dirname)(currentPath);
    if (!(0, node_fs_1.existsSync)(parent))
        return clearOtherNamespaceStatus();
    const currentName = (0, node_path_1.basename)(currentPath);
    const names = [];
    let directoryEntriesScanned = 0;
    let directoryEntriesTruncated = false;
    const directory = (0, node_fs_1.opendirSync)(parent);
    try {
        let entry = directory.readSync();
        while (entry) {
            if (directoryEntriesScanned >= MAX_NAMESPACE_DIRECTORY_ENTRIES) {
                directoryEntriesTruncated = true;
                break;
            }
            directoryEntriesScanned += 1;
            if (entry.name !== currentName && NAMESPACE_JSON_RE.test(entry.name)) {
                names.push(entry.name);
                if (names.length > MAX_NAMESPACE_FILES)
                    break;
            }
            entry = directory.readSync();
        }
    }
    finally {
        directory.closeSync();
    }
    const truncated = names.length > MAX_NAMESPACE_FILES || directoryEntriesTruncated;
    const inspectedNames = names.slice(0, MAX_NAMESPACE_FILES).sort();
    const privateParent = isPrivateOwnedDirectory(parent);
    const now = Date.now();
    let pending = 0;
    let failed = 0;
    let authFailed = 0;
    let unreadable = 0;
    let nonEmptyCount = 0;
    let prunedEmpty = 0;
    for (const name of inspectedNames) {
        const path = (0, node_path_1.join)(parent, name);
        try {
            const inspected = readInventoryFile(path);
            if (inspected.events.length === 0) {
                if (privateParent
                    && now - inspected.mtimeMs >= exports.EMPTY_LEGACY_SPOOL_GRACE_MS
                    && tryPruneEmptyLegacyFile(path, inspected.dev, inspected.ino, now)) {
                    prunedEmpty += 1;
                }
                continue;
            }
            nonEmptyCount += 1;
            for (const event of inspected.events) {
                if (event.delivery_state === 'dead_letter') {
                    failed += 1;
                    if (deadLetterClass(event) === 'auth')
                        authFailed += 1;
                }
                else {
                    pending += 1;
                }
            }
        }
        catch {
            unreadable += 1;
        }
    }
    const attention = pending > 0 || failed > 0 || unreadable > 0 || truncated;
    return {
        state: attention ? 'attention_required' : 'clear',
        count: Math.max(0, names.length - prunedEmpty),
        non_empty_count: nonEmptyCount,
        count_exact: !truncated,
        scanned: inspectedNames.length,
        scan_limit: MAX_NAMESPACE_FILES,
        directory_entries_scanned: directoryEntriesScanned,
        directory_entry_limit: MAX_NAMESPACE_DIRECTORY_ENTRIES,
        pending,
        failed,
        event_counts_exact: !truncated && unreadable === 0,
        unreadable,
        truncated,
        blocks_current_namespace: false,
        exact_fix: attention
            ? truncated
                ? 'The older spool inventory exceeded a bounded scan limit: at most 128 legacy namespace files and 1024 directory entries are inspected per check. Review the owner-only inventory in bounded batches. Legacy debt never blocks or changes the active credential namespace, and Marrow will not replay unverified namespaces under the current key.'
                : authFailed > 0
                    ? 'Older credential or agent spool namespaces exist (including authentication-rejected dead letters from retired or rotated agents). Legacy debt never blocks or changes the active credential namespace, and Marrow will not replay it under the current key because same-tenant ownership cannot be proven. For retired agents, run npx -y --package=@getmarrow/mcp@latest marrow-mcp drain-spool --quarantine-dead to quarantine terminal dead-letter files.'
                    : 'Older credential or agent spool namespaces exist. Legacy debt never blocks or changes the active credential namespace, and Marrow will not replay it under the current key because same-tenant ownership cannot be proven.'
            : null,
        safe_recovery_action: attention
            ? 'For each selected legacy file, restore its original credential from trusted secret storage and its exact original agent identity, then run npx -y --package=@getmarrow/mcp@latest marrow-mcp drain-spool. Never put the credential on the command line and never drain the file under another key or agent identity.'
            : null,
        safe_quarantine_action: attention
            ? authFailed > 0
                ? 'For retired agents whose dead-letter files cannot be re-authenticated, run npx -y --package=@getmarrow/mcp@latest marrow-mcp drain-spool --quarantine-dead to move terminal dead-letter spool files into an owner-only quarantine directory (leaving queued and recoverable files untouched). Otherwise, if the original identity cannot be restored, move only the selected legacy mcp-<20-hex>.json file from the active owner-only spool directory into a separate owner-only quarantine directory. Preserve it unchanged for later authenticated recovery; do not copy, merge, replay, edit, or delete it, and do not move the active namespace file.'
                : 'If the original identity cannot be restored, move only the selected legacy mcp-<20-hex>.json file from the active owner-only spool directory into a separate owner-only quarantine directory. Preserve it unchanged for later authenticated recovery; do not copy, merge, replay, edit, or delete it, and do not move the active namespace file.'
            : null,
    };
}
function lifecycleSpoolStatus(input) {
    const location = spoolPath(input.apiKey, input.agentId);
    const current = snapshot(location.path, location.ownsParent);
    const queued = current.events.filter((event) => event.delivery_state === 'queued');
    const deadLetters = current.events.filter((event) => event.delivery_state === 'dead_letter');
    // Only auth-class dead letters genuinely need the operator. Server-owned
    // conflicts hold durable server evidence, and recoverable classes self-heal
    // through the bounded nudge recovery pass.
    const failed = deadLetters.filter((event) => deadLetterClass(event) === 'auth');
    const serverOwned = deadLetters.filter((event) => deadLetterClass(event) === 'server_owned');
    const recoveryExhausted = deadLetters.filter((event) => deadLetterClass(event) === 'recoverable' && event.recovery_exhausted === true);
    const recoverable = deadLetters.length - failed.length - serverOwned.length - recoveryExhausted.length;
    const otherNamespaces = otherNamespaceStatus(location.path, location.ownsParent);
    const now = Date.now();
    const retryBlocked = queued.filter((event) => event.retry_blocked).length;
    const capacityBlocked = reservedSpoolBytes(current.events) > MAX_SPOOL_BYTES ? current.events.length : 0;
    const retryReasons = {};
    for (const event of current.events) {
        if (event.retry_reason)
            retryReasons[event.retry_reason] = (retryReasons[event.retry_reason] || 0) + 1;
    }
    return {
        state: failed.length > 0 || retryBlocked > 0 || capacityBlocked > 0 ? 'attention_required' : queued.length > 0 ? 'pending' : 'clear',
        pending: queued.length,
        failed: failed.length,
        recoverable,
        server_owned: serverOwned.length,
        recovery_exhausted: recoveryExhausted.length,
        oldest_pending_at: queued.map((event) => event.occurred_at).sort()[0] || null,
        oldest_failed_at: failed.map((event) => event.occurred_at).sort()[0] || null,
        capacity: MAX_EVENTS,
        available: Math.max(0, MAX_EVENTS - current.events.length),
        recovered_corruption: current.recoveredCorruption,
        retry: {
            due: queued.filter((event) => dueAt(event) <= now).length,
            scheduled: queued.filter((event) => Number.isFinite(dueAt(event)) && dueAt(event) > now).length,
            blocked: retryBlocked,
            capacity_blocked: capacityBlocked,
            next_attempt_at: queued.filter((event) => !event.retry_blocked && event.next_attempt_at)
                .map((event) => event.next_attempt_at).sort()[0] || null,
            reasons: retryReasons,
        },
        exact_fix: capacityBlocked > 0
            ? 'The legacy spool has insufficient reserved space for durable retry metadata. No delivery will start. Preserve every record and the original credential/agent binding; arrange an explicitly reviewed capacity repair before draining. Do not delete queued evidence.'
            : retryBlocked > 0
                ? 'The server Retry-After value could not be safely scheduled. Preserve the queued event and original credential/agent binding; inspect server retry guidance before an explicitly approved repair. Automatic delivery will not retry early.'
                : failed.length > 0
                    ? 'The server rejected delivery authentication or authorization. Restore the credential and agent binding, then run npx -y --package=@getmarrow/mcp@latest marrow-mcp drain-spool.'
                    : deadLetters.length > 0
                        ? recoverable > 0
                            ? 'Automatic recovery of these lifecycle dead letters is scheduled during passive nudges with bounded attempts and cooldown; the server holds durable evidence for conflicted events. No local action is required.'
                            : 'The server holds durable evidence for these lifecycle events, or bounded automatic recovery is exhausted; no local action is required. An explicit operator drain (npx -y --package=@getmarrow/mcp@latest marrow-mcp drain-spool) remains available but is not required.'
                        : queued.length > 0
                            ? 'Transient delivery remains queued with a persisted retry schedule. A bounded background owner or later MCP activity/restart retries when due; no delivery is promised while the host is stopped. An explicit drain also respects the schedule.'
                            : null,
        other_namespaces: otherNamespaces,
    };
}
function shouldNudgeLifecycleSpool(spool) {
    return spool.pending > 0 || spool.recoverable > 0;
}
const MAX_AUTH_PROVEN_NAMESPACES = 128;
const authProvenNamespaces = new Set();
const MAX_HARNESS_PROVEN_KEYS = 256;
const harnessProvenNamespaces = new Set();
const MAX_PROVEN_EXHAUSTED_ATTEMPTS = 1024;
const provenExhaustedAttempted = new Set();
function authNamespaceKey(path, apiKey, agentId) {
    const credentialHash = (0, node_crypto_1.createHash)('sha256').update(`${apiKey}:${agentId || 'account'}`).digest('hex');
    return `${path}\0${credentialHash}`;
}
function harnessNamespaceKey(path, apiKey, agentId, harness) {
    return `${authNamespaceKey(path, apiKey, agentId)}\0${harness}`;
}
function noteAuthProven(path, apiKey, agentId) {
    const key = authNamespaceKey(path, apiKey, agentId);
    if (!authProvenNamespaces.has(key) && authProvenNamespaces.size >= MAX_AUTH_PROVEN_NAMESPACES) {
        const oldest = authProvenNamespaces.values().next().value;
        if (oldest !== undefined)
            authProvenNamespaces.delete(oldest);
    }
    authProvenNamespaces.add(key);
}
function clearAuthProven(path, apiKey, agentId) {
    authProvenNamespaces.delete(authNamespaceKey(path, apiKey, agentId));
}
function isAuthProven(path, apiKey, agentId) {
    return authProvenNamespaces.has(authNamespaceKey(path, apiKey, agentId));
}
function markHarnessProven(path, apiKey, agentId, harness) {
    if (!harness)
        return;
    const key = harnessNamespaceKey(path, apiKey, agentId, harness);
    if (!harnessProvenNamespaces.has(key) && harnessProvenNamespaces.size >= MAX_HARNESS_PROVEN_KEYS) {
        const oldest = harnessProvenNamespaces.values().next().value;
        if (oldest !== undefined)
            harnessProvenNamespaces.delete(oldest);
    }
    harnessProvenNamespaces.add(key);
}
function clearHarnessProven(path, apiKey, agentId, harness) {
    if (!harness)
        return;
    harnessProvenNamespaces.delete(harnessNamespaceKey(path, apiKey, agentId, harness));
}
function isHarnessProven(path, apiKey, agentId, harness) {
    if (!harness)
        return false;
    return harnessProvenNamespaces.has(harnessNamespaceKey(path, apiKey, agentId, harness));
}
function provenExhaustedKey(path, apiKey, agentId, eventId) {
    return `${authNamespaceKey(path, apiKey, agentId)}\0${eventId}`;
}
function noteProvenExhaustedAttempted(path, apiKey, agentId, eventId) {
    const key = provenExhaustedKey(path, apiKey, agentId, eventId);
    if (!provenExhaustedAttempted.has(key) && provenExhaustedAttempted.size >= MAX_PROVEN_EXHAUSTED_ATTEMPTS) {
        const oldest = provenExhaustedAttempted.values().next().value;
        if (oldest !== undefined)
            provenExhaustedAttempted.delete(oldest);
    }
    provenExhaustedAttempted.add(key);
}
function hasProvenExhaustedAttempted(path, apiKey, agentId, eventId) {
    return provenExhaustedAttempted.has(provenExhaustedKey(path, apiKey, agentId, eventId));
}
function normalizeMcpVersion(value) {
    if (typeof value !== 'string')
        return null;
    const trimmed = value.trim();
    return SAFE_MCP_VERSION_RE.test(trimmed) ? trimmed : null;
}
function readSafeVersionMarker(spoolDir) {
    const markerPath = (0, node_path_1.join)(spoolDir, VERSION_MARKER_FILENAME);
    const uid = currentUid();
    let before;
    try {
        before = (0, node_fs_1.lstatSync)(markerPath);
    }
    catch (error) {
        const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
        if (code === 'ENOENT')
            return { ok: true, version: null };
        return { ok: false, version: null };
    }
    if (before.isSymbolicLink() || !before.isFile())
        return { ok: false, version: null };
    if (uid !== null && before.uid !== uid)
        return { ok: false, version: null };
    if ((before.mode & 0o077) !== 0)
        return { ok: false, version: null };
    if (before.size > 128)
        return { ok: false, version: null };
    let fd = null;
    try {
        fd = (0, node_fs_1.openSync)(markerPath, node_fs_1.constants.O_RDONLY | node_fs_1.constants.O_NOFOLLOW | node_fs_1.constants.O_NONBLOCK);
        const opened = (0, node_fs_1.fstatSync)(fd);
        if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino)
            return { ok: false, version: null };
        if (uid !== null && opened.uid !== uid)
            return { ok: false, version: null };
        if ((opened.mode & 0o077) !== 0)
            return { ok: false, version: null };
        if (opened.size > 128)
            return { ok: false, version: null };
        const stored = (0, node_fs_1.readFileSync)(fd, 'utf8').trim();
        return { ok: true, version: stored || null };
    }
    catch {
        return { ok: false, version: null };
    }
    finally {
        if (fd !== null)
            (0, node_fs_1.closeSync)(fd);
    }
}
function tryAdvanceVersionMarker(location, mcpVersion) {
    if (!location.ownsParent)
        return false;
    const spoolDir = (0, node_path_1.resolve)((0, node_path_1.dirname)(location.path));
    try {
        ensureParent(location.path, true);
    }
    catch {
        return false;
    }
    const current = readSafeVersionMarker(spoolDir);
    if (!current.ok || current.version === mcpVersion)
        return false;
    const markerPath = (0, node_path_1.join)(spoolDir, VERSION_MARKER_FILENAME);
    const temporary = `${markerPath}.${process.pid}.${(0, node_crypto_1.randomUUID)()}.tmp`;
    const uid = currentUid();
    try {
        (0, node_fs_1.writeFileSync)(temporary, `${mcpVersion}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
        (0, node_fs_1.chmodSync)(temporary, 0o600);
        try {
            const targetStat = (0, node_fs_1.lstatSync)(markerPath);
            if (targetStat.isSymbolicLink() || !targetStat.isFile())
                return false;
            if (uid !== null && targetStat.uid !== uid)
                return false;
            if ((targetStat.mode & 0o077) !== 0)
                return false;
        }
        catch (error) {
            const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
            if (code !== 'ENOENT')
                return false;
        }
        (0, node_fs_1.renameSync)(temporary, markerPath);
        return true;
    }
    catch {
        return false;
    }
    finally {
        try {
            (0, node_fs_1.rmSync)(temporary, { force: true });
        }
        catch { }
    }
}
/**
 * Read-only check for whether an MCP version upgrade should trigger a single
 * bounded recovery nudge for dead-lettered recoverable rows in the active
 * namespace. Performs no disk writes and fails closed on unsafe/symlinked state.
 */
function needsVersionUpgradeRecovery(input) {
    const version = normalizeMcpVersion(input.mcpVersion);
    if (!version)
        return false;
    const location = spoolPath(input.apiKey, input.agentId);
    if (!location.ownsParent)
        return false;
    try {
        if (!(0, node_fs_1.existsSync)(location.path))
            return false;
        const spoolDir = (0, node_path_1.resolve)((0, node_path_1.dirname)(location.path));
        if (!isPrivateOwnedDirectory(spoolDir))
            return false;
        const marker = readSafeVersionMarker(spoolDir);
        if (!marker.ok || marker.version === version)
            return false;
        const inspected = readInventoryFile(location.path);
        return inspected.events.some((row) => row.delivery_state === 'dead_letter' && deadLetterClass(row) === 'recoverable');
    }
    catch {
        return false;
    }
}
async function attemptQueuedDelivery(input) {
    if (reservedSpoolBytes(input.rows ?? snapshot(input.path, input.ownsParent).events) > MAX_SPOOL_BYTES)
        return { status: -1 };
    const result = await deliver(input.baseUrl, input.apiKey, input.event, input.timeoutMs);
    const { status } = result;
    if (status >= 200 && status < 300) {
        noteAuthProven(input.path, input.apiKey, input.agentId);
        markHarnessProven(input.path, input.apiKey, input.agentId, input.event.harness);
    }
    else if (status === 401 || status === 403) {
        clearAuthProven(input.path, input.apiKey, input.agentId);
        clearHarnessProven(input.path, input.apiKey, input.agentId, input.event.harness);
    }
    else if (status === 400 || status === 422) {
        clearHarnessProven(input.path, input.apiKey, input.agentId, input.event.harness);
    }
    let rows = [];
    const written = mutate(input.path, input.ownsParent, (events) => {
        // The persisted rows after this write, returned so callers need not lock again to read them.
        rows = events;
        const current = events.find((row) => row.event_id === input.event.event_id);
        if (!current || current.delivery_state !== 'queued')
            return;
        // Both 2xx and 409 (server already holds durable evidence for this event_id)
        // remove the row from the spool so slots are never leaked toward MAX_EVENTS.
        if ((status >= 200 && status < 300) || status === 409) {
            events.splice(events.indexOf(current), 1);
            return;
        }
        current.attempts = Math.min(MAX_ATTEMPTS, current.attempts + 1);
        current.last_status = status;
        current.last_attempt_at = new Date().toISOString();
        // Concurrent owners may finish out of order. Merge against the locked
        // persisted row so a later failure cannot shorten a server minimum or
        // clear guidance that requires explicit recovery.
        if (!current.retry_blocked)
            current.retry_reason = result.reason;
        if (!retryable(status)) {
            current.delivery_state = 'dead_letter';
            if ((current.recovery_attempts ?? 0) >= RECOVERY_MAX_ATTEMPTS)
                current.recovery_exhausted = true;
        }
        else if (result.retryBlocked || current.retry_blocked) {
            current.retry_blocked = true;
        }
        else {
            const backoffMs = Math.min(RETRY_MAX_MS, RETRY_BASE_MS * 2 ** Math.min(current.attempts - 1, 16));
            const existingMinimum = current.next_attempt_at ? Date.parse(current.next_attempt_at) : 0;
            current.next_attempt_at = new Date(Math.max(existingMinimum, Date.now() + Math.max(backoffMs, result.retryAfterMs || 0))).toISOString();
        }
    });
    return { status, rows, recoveredCorruption: written.recoveredCorruption };
}
function acquireNonBlockingSpoolLock(lockPath) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
        try {
            const fd = (0, node_fs_1.openSync)(lockPath, 'wx', 0o600);
            return { fd, ino: (0, node_fs_1.fstatSync)(fd).ino };
        }
        catch (error) {
            const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
            if (code !== 'EEXIST')
                return null;
            if (attempt > 0)
                return null;
            try {
                const lockStat = (0, node_fs_1.lstatSync)(lockPath);
                const uid = currentUid();
                if (lockStat.isSymbolicLink() || !lockStat.isFile())
                    return null;
                if (uid !== null && lockStat.uid !== uid)
                    return null;
                if ((lockStat.mode & 0o077) !== 0)
                    return null;
                if (Date.now() - lockStat.mtimeMs <= LOCK_STALE_MS)
                    return null;
                (0, node_fs_1.unlinkSync)(lockPath);
            }
            catch {
                return null;
            }
        }
    }
    return null;
}
function createPrunedQuarantineDir(parent, now) {
    const quarantineRoot = (0, node_path_1.join)(parent, 'quarantine');
    ensureParent((0, node_path_1.join)(quarantineRoot, 'placeholder.json'), true);
    const stamp = new Date(now).toISOString().replace(/[:.]/g, '-');
    for (let attempt = 0; attempt < 4; attempt += 1) {
        const leaf = attempt === 0 ? `pruned-${stamp}` : `pruned-${stamp}-${(0, node_crypto_1.randomUUID)().slice(0, 8)}`;
        const candidate = (0, node_path_1.join)(quarantineRoot, leaf);
        try {
            (0, node_fs_1.mkdirSync)(candidate, { mode: 0o700 });
            ensureParent((0, node_path_1.join)(candidate, 'placeholder.json'), true);
            return candidate;
        }
        catch (error) {
            const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
            if (code === 'EEXIST')
                continue;
            throw error;
        }
    }
    throw new Error('could not create lifecycle dead-letter quarantine directory');
}
/**
 * Moves only non-active spool files (other `mcp-<20-hex>.json` namespaces and
 * legacy `sdk-*.json` spools) whose records are ALL terminal dead letters into
 * `<spoolDir>/quarantine/pruned-<timestamp>/`. Active namespace files, files
 * containing any queued/pending or active recoverable events, empty files,
 * symlinks, FIFOs, and unreadable/unsafe files are never moved.
 */
function quarantineDeadLetterSpools(input) {
    const location = spoolPath(input.apiKey, input.agentId);
    if (!location.ownsParent) {
        return { quarantined_files: 0, quarantined_events: 0, quarantine_dir: null, skipped_files: 0 };
    }
    const parent = (0, node_path_1.resolve)((0, node_path_1.dirname)(location.path));
    let parentStat;
    try {
        parentStat = (0, node_fs_1.lstatSync)(parent);
    }
    catch (error) {
        const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
        if (code === 'ENOENT') {
            return { quarantined_files: 0, quarantined_events: 0, quarantine_dir: null, skipped_files: 0 };
        }
        throw error;
    }
    if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
        throw new Error('lifecycle spool path cannot contain symlinked components');
    }
    ensureParent(location.path, true);
    const currentName = (0, node_path_1.basename)(location.path);
    const candidates = [];
    let directoryEntriesScanned = 0;
    const directory = (0, node_fs_1.opendirSync)(parent);
    try {
        let entry = directory.readSync();
        while (entry) {
            if (directoryEntriesScanned >= MAX_NAMESPACE_DIRECTORY_ENTRIES)
                break;
            directoryEntriesScanned += 1;
            if (entry.name !== currentName && (NAMESPACE_JSON_RE.test(entry.name) || SDK_NAMESPACE_JSON_RE.test(entry.name))) {
                candidates.push(entry.name);
                if (candidates.length >= MAX_NAMESPACE_FILES)
                    break;
            }
            entry = directory.readSync();
        }
    }
    finally {
        directory.closeSync();
    }
    candidates.sort();
    if (candidates.length === 0) {
        return { quarantined_files: 0, quarantined_events: 0, quarantine_dir: null, skipped_files: 0 };
    }
    const uid = currentUid();
    const now = typeof input.now === 'number' && Number.isFinite(input.now) ? input.now : Date.now();
    let quarantineDir = null;
    let quarantinedFiles = 0;
    let quarantinedEvents = 0;
    let skippedFiles = 0;
    for (const name of candidates) {
        const source = (0, node_path_1.join)(parent, name);
        if ((0, node_path_1.dirname)(source) !== parent || (0, node_path_1.basename)(source) !== name) {
            skippedFiles += 1;
            continue;
        }
        // Pre-lock safety gate: never create a lock next to a symlink, FIFO, directory, or foreign/world-readable file.
        try {
            const pre = (0, node_fs_1.lstatSync)(source);
            if (pre.isSymbolicLink() || !pre.isFile() || (uid !== null && pre.uid !== uid)
                || (pre.mode & 0o077) !== 0 || pre.size > MAX_SPOOL_BYTES) {
                skippedFiles += 1;
                continue;
            }
        }
        catch {
            skippedFiles += 1;
            continue;
        }
        const lockPath = `${source}.lock`;
        const lock = acquireNonBlockingSpoolLock(lockPath);
        if (!lock) {
            skippedFiles += 1;
            continue;
        }
        let eventCount = 0;
        let expectedDev = -1;
        let expectedIno = -1;
        let eligible = false;
        try {
            const before = (0, node_fs_1.lstatSync)(source);
            if (!before.isSymbolicLink() && before.isFile() && (uid === null || before.uid === uid)
                && (before.mode & 0o077) === 0 && before.size <= MAX_SPOOL_BYTES) {
                const fd = (0, node_fs_1.openSync)(source, node_fs_1.constants.O_RDONLY | node_fs_1.constants.O_NOFOLLOW | node_fs_1.constants.O_NONBLOCK);
                try {
                    const opened = (0, node_fs_1.fstatSync)(fd);
                    if (opened.isFile() && opened.dev === before.dev && opened.ino === before.ino
                        && (uid === null || opened.uid === uid) && (opened.mode & 0o077) === 0
                        && opened.size <= MAX_SPOOL_BYTES) {
                        const parsed = JSON.parse((0, node_fs_1.readFileSync)(fd, 'utf8'));
                        if (Array.isArray(parsed) && parsed.length > 0 && parsed.length <= MAX_EVENTS) {
                            if (NAMESPACE_JSON_RE.test(name)) {
                                const validated = parsed.map(validateStoredEvent);
                                eligible = validated.every(isTerminalMcpDeadLetter);
                            }
                            else {
                                eligible = parsed.every(isTerminalSdkDeadLetter);
                            }
                            if (eligible) {
                                eventCount = parsed.length;
                                expectedDev = opened.dev;
                                expectedIno = opened.ino;
                            }
                        }
                    }
                }
                finally {
                    (0, node_fs_1.closeSync)(fd);
                }
            }
        }
        catch {
            eligible = false;
        }
        if (!eligible) {
            (0, node_fs_1.closeSync)(lock.fd);
            try {
                if ((0, node_fs_1.lstatSync)(lockPath).ino === lock.ino)
                    (0, node_fs_1.unlinkSync)(lockPath);
            }
            catch { /* lock already removed */ }
            skippedFiles += 1;
            continue;
        }
        try {
            // Destination directory validation fails closed (throws) if <spoolDir>/quarantine is unsafe/symlinked.
            if (quarantineDir === null) {
                quarantineDir = createPrunedQuarantineDir(parent, now);
            }
            const destination = (0, node_path_1.join)(quarantineDir, name);
            if ((0, node_path_1.dirname)(destination) !== quarantineDir || (0, node_path_1.basename)(destination) !== name || (0, node_fs_1.existsSync)(destination)) {
                skippedFiles += 1;
            }
            else {
                const preRename = (0, node_fs_1.lstatSync)(source);
                if (preRename.isSymbolicLink() || !preRename.isFile()
                    || preRename.dev !== expectedDev || preRename.ino !== expectedIno) {
                    skippedFiles += 1;
                }
                else {
                    (0, node_fs_1.renameSync)(source, destination);
                    (0, node_fs_1.chmodSync)(destination, 0o600);
                    quarantinedFiles += 1;
                    quarantinedEvents += eventCount;
                }
            }
        }
        finally {
            (0, node_fs_1.closeSync)(lock.fd);
            try {
                if ((0, node_fs_1.lstatSync)(lockPath).ino === lock.ino)
                    (0, node_fs_1.unlinkSync)(lockPath);
            }
            catch { /* lock already removed */ }
        }
    }
    return {
        quarantined_files: quarantinedFiles,
        quarantined_events: quarantinedEvents,
        quarantine_dir: quarantinedFiles > 0 ? quarantineDir : null,
        skipped_files: skippedFiles,
    };
}
function quarantineLegacyNamespaces(input) {
    const location = spoolPath(input.apiKey, input.agentId);
    if (!location.ownsParent)
        return { moved: 0, destination: null };
    const parent = (0, node_path_1.dirname)(location.path);
    if (!(0, node_fs_1.existsSync)(parent))
        return { moved: 0, destination: null };
    const currentName = (0, node_path_1.basename)(location.path);
    const names = [];
    const leftoverLocks = [];
    const directory = (0, node_fs_1.opendirSync)(parent);
    try {
        let entry = directory.readSync();
        while (entry) {
            if (names.length >= MAX_NAMESPACE_FILES && leftoverLocks.length >= MAX_NAMESPACE_FILES)
                break;
            if (entry.name !== currentName && NAMESPACE_JSON_RE.test(entry.name)) {
                names.push(entry.name);
            }
            else if (entry.name !== `${currentName}.lock` && NAMESPACE_LOCK_RE.test(entry.name)) {
                leftoverLocks.push(entry.name);
            }
            entry = directory.readSync();
        }
    }
    finally {
        directory.closeSync();
    }
    if (names.length === 0 && leftoverLocks.length === 0)
        return { moved: 0, destination: null };
    const quarantineDir = (0, node_path_1.join)(parent, 'quarantine');
    ensureParent((0, node_path_1.join)(quarantineDir, 'mcp-placeholder.json'), true);
    let moved = 0;
    for (const name of names) {
        const source = (0, node_path_1.join)(parent, name);
        const destination = (0, node_path_1.join)(quarantineDir, name);
        try {
            assertSafeFile(source, 'legacy spool');
            if ((0, node_fs_1.existsSync)(destination))
                continue;
            withLock(source, true, () => {
                assertSafeFile(source, 'legacy spool');
                (0, node_fs_1.renameSync)(source, destination);
                (0, node_fs_1.chmodSync)(destination, 0o600);
            });
            unlinkQuiet(`${source}.lock`);
            unlinkQuiet(`${destination}.lock`);
            moved += 1;
        }
        catch {
            // Leave unsafe or contested files in place; never replay them under the current key.
            unlinkQuiet(`${source}.lock`);
        }
    }
    for (const name of leftoverLocks) {
        const source = (0, node_path_1.join)(parent, name);
        const jsonName = name.slice(0, -'.lock'.length);
        if (jsonName === currentName || (0, node_fs_1.existsSync)((0, node_path_1.join)(parent, jsonName)))
            continue;
        unlinkQuiet(source);
    }
    return { moved, destination: moved > 0 ? quarantineDir : null };
}
let nudgeInFlight = false;
async function recoverLifecycleDeadLetters(input, deadline) {
    const location = spoolPath(input.apiKey, input.agentId);
    const initialEvents = snapshot(location.path, location.ownsParent).events;
    if (reservedSpoolBytes(initialEvents) > MAX_SPOOL_BYTES)
        return;
    // Trigger 2: MCP version upgrade grants one bounded recovery pass per version
    // for recoverable dead letters in the active namespace (aborting on first failure).
    const normalizedVersion = normalizeMcpVersion(input.mcpVersion);
    const hasRecoverableDeadLetters = initialEvents.some((row) => row.delivery_state === 'dead_letter' && deadLetterClass(row) === 'recoverable');
    let ranVersionUpgrade = false;
    if (normalizedVersion && location.ownsParent && hasRecoverableDeadLetters
        && tryAdvanceVersionMarker(location, normalizedVersion)) {
        ranVersionUpgrade = true;
        mutate(location.path, location.ownsParent, (events) => {
            for (let index = events.length - 1; index >= 0; index -= 1) {
                const row = events[index];
                if (row.delivery_state === 'dead_letter' && deadLetterClass(row) === 'server_owned') {
                    events.splice(index, 1);
                    continue;
                }
                if (row.delivery_state === 'dead_letter' && deadLetterClass(row) === 'recoverable') {
                    delete row.recovery_exhausted;
                    row.recovery_attempts = 0;
                    delete row.last_recovery_at;
                }
            }
        });
        const upgradeAttempted = new Set();
        for (let slot = 0; slot < PROVEN_RECOVERY_MAX_EVENTS_PER_NUDGE; slot += 1) {
            const leftMs = deadline - Date.now();
            if (leftMs <= 0)
                break;
            const attemptNow = Date.now();
            const candidate = mutate(location.path, location.ownsParent, (events) => {
                if (spoolHoldUntil(events, attemptNow) > attemptNow)
                    return undefined;
                for (const row of events) {
                    if (row.delivery_state !== 'dead_letter' || deadLetterClass(row) !== 'recoverable')
                        continue;
                    if (upgradeAttempted.has(row.event_id))
                        continue;
                    row.delivery_state = 'queued';
                    row.attempts = 0;
                    delete row.last_status;
                    delete row.last_attempt_at;
                    delete row.next_attempt_at;
                    delete row.retry_reason;
                    delete row.retry_blocked;
                    row.recovery_attempts = 1;
                    row.last_recovery_at = new Date(attemptNow).toISOString();
                    return { ...row };
                }
                return undefined;
            }).result;
            if (!candidate)
                break;
            upgradeAttempted.add(candidate.event_id);
            const attemptTimeoutMs = Math.min(PASSIVE_BACKGROUND_DELIVERY_TIMEOUT_MS, deadline - Date.now());
            if (attemptTimeoutMs <= 0)
                break;
            const { status } = await attemptQueuedDelivery({
                path: location.path,
                ownsParent: location.ownsParent,
                apiKey: input.apiKey,
                baseUrl: input.baseUrl,
                agentId: input.agentId,
                event: candidate,
                timeoutMs: attemptTimeoutMs,
            });
            if (status < 200 || (status >= 300 && status !== 409))
                break;
        }
        return;
    }
    // Trigger 1: Same-harness 2xx proof bypasses the 15-min cooldown and drains up
    // to PROVEN_RECOVERY_MAX_EVENTS_PER_NUDGE recoverable (including one retry for
    // recovery_exhausted) rows sequentially, aborting and revoking proof on the
    // first non-2xx/non-409 failure.
    let provenDrained = 0;
    let provenAborted = false;
    if (!ranVersionUpgrade && deadline - Date.now() > 0) {
        const provenAttempted = new Set();
        for (let slot = 0; slot < PROVEN_RECOVERY_MAX_EVENTS_PER_NUDGE; slot += 1) {
            const leftMs = deadline - Date.now();
            if (leftMs <= 0)
                break;
            const attemptNow = Date.now();
            const candidate = mutate(location.path, location.ownsParent, (events) => {
                for (let index = events.length - 1; index >= 0; index -= 1) {
                    if (events[index].delivery_state === 'dead_letter' && deadLetterClass(events[index]) === 'server_owned') {
                        events.splice(index, 1);
                    }
                }
                if (spoolHoldUntil(events, attemptNow) > attemptNow)
                    return undefined;
                for (const row of events) {
                    if (row.delivery_state !== 'dead_letter' || deadLetterClass(row) !== 'recoverable')
                        continue;
                    if (!isHarnessProven(location.path, input.apiKey, input.agentId, row.harness))
                        continue;
                    if (provenAttempted.has(row.event_id))
                        continue;
                    if (row.recovery_exhausted === true) {
                        if ((row.recovery_attempts ?? 0) >= PROVEN_EXHAUSTED_MAX_ATTEMPTS)
                            continue;
                        if (hasProvenExhaustedAttempted(location.path, input.apiKey, input.agentId, row.event_id))
                            continue;
                        noteProvenExhaustedAttempted(location.path, input.apiKey, input.agentId, row.event_id);
                        delete row.recovery_exhausted;
                        row.recovery_attempts = PROVEN_EXHAUSTED_MAX_ATTEMPTS;
                    }
                    else {
                        row.recovery_attempts = Math.min(MAX_ATTEMPTS, (row.recovery_attempts ?? 0) + 1);
                    }
                    row.delivery_state = 'queued';
                    row.attempts = 0;
                    delete row.last_status;
                    delete row.last_attempt_at;
                    delete row.next_attempt_at;
                    delete row.retry_reason;
                    delete row.retry_blocked;
                    row.last_recovery_at = new Date(attemptNow).toISOString();
                    return { ...row };
                }
                return undefined;
            }).result;
            if (!candidate)
                break;
            provenAttempted.add(candidate.event_id);
            const attemptTimeoutMs = Math.min(PASSIVE_BACKGROUND_DELIVERY_TIMEOUT_MS, deadline - Date.now());
            if (attemptTimeoutMs <= 0)
                break;
            const { status } = await attemptQueuedDelivery({
                path: location.path,
                ownsParent: location.ownsParent,
                apiKey: input.apiKey,
                baseUrl: input.baseUrl,
                agentId: input.agentId,
                event: candidate,
                timeoutMs: attemptTimeoutMs,
            });
            provenDrained += 1;
            if (status < 200 || (status >= 300 && status !== 409)) {
                clearHarnessProven(location.path, input.apiKey, input.agentId, candidate.harness);
                provenAborted = true;
                break;
            }
        }
    }
    let recoveredCount = 0;
    if (!ranVersionUpgrade && !provenAborted && provenDrained < RECOVERY_MAX_EVENTS_PER_NUDGE) {
        const standardCap = RECOVERY_MAX_EVENTS_PER_NUDGE - provenDrained;
        const now = Date.now();
        const recovered = mutate(location.path, location.ownsParent, (events) => {
            const selected = [];
            for (let index = events.length - 1; index >= 0; index -= 1) {
                const row = events[index];
                if (row.delivery_state === 'dead_letter' && deadLetterClass(row) === 'server_owned') {
                    // The server already holds durable evidence for 409 rows; prune them so
                    // they never leak slots toward MAX_EVENTS.
                    events.splice(index, 1);
                }
            }
            for (const row of events) {
                if (row.delivery_state !== 'dead_letter')
                    continue;
                const classification = deadLetterClass(row);
                if (classification === 'server_owned')
                    continue;
                if (classification === 'auth')
                    continue;
                if (row.recovery_exhausted === true)
                    continue;
                const attempts = row.recovery_attempts ?? 0;
                if (attempts >= RECOVERY_MAX_ATTEMPTS) {
                    row.recovery_exhausted = true;
                    continue;
                }
                if (row.last_recovery_at && now - Date.parse(row.last_recovery_at) < RECOVERY_COOLDOWN_MS)
                    continue;
                if (selected.length >= standardCap)
                    continue;
                row.delivery_state = 'queued';
                row.attempts = 0;
                delete row.last_status;
                delete row.last_attempt_at;
                delete row.next_attempt_at;
                delete row.retry_reason;
                delete row.retry_blocked;
                row.recovery_attempts = attempts + 1;
                row.last_recovery_at = new Date(now).toISOString();
                selected.push({ ...row });
            }
            return selected;
        }).result;
        recoveredCount = recovered.length;
        const remainingMs = deadline - Date.now();
        if (recovered.length > 0 && remainingMs > 0) {
            await drainLifecycleSpool({
                ...input,
                maxEvents: recovered.length,
                budgetMs: remainingMs,
                requestTimeoutMs: PASSIVE_BACKGROUND_DELIVERY_TIMEOUT_MS,
                retryDeadLetters: false,
                retryWithinBudget: false,
            });
        }
    }
    // When a delivery on this exact (spool file, apiKey, agentId) namespace has
    // succeeded with 2xx, allow bounded passive recovery of same-namespace auth
    // dead letters one at a time, aborting immediately if 401/403 recurs.
    const remainingSlots = RECOVERY_MAX_EVENTS_PER_NUDGE - (provenDrained + recoveredCount);
    if (remainingSlots <= 0 || !isAuthProven(location.path, input.apiKey, input.agentId))
        return;
    for (let slot = 0; slot < remainingSlots; slot += 1) {
        const authLeftMs = deadline - Date.now();
        if (authLeftMs <= 0 || !isAuthProven(location.path, input.apiKey, input.agentId))
            break;
        const authNow = Date.now();
        const candidate = mutate(location.path, location.ownsParent, (events) => {
            if (spoolHoldUntil(events, authNow) > authNow)
                return undefined;
            for (const row of events) {
                if (row.delivery_state !== 'dead_letter' || deadLetterClass(row) !== 'auth')
                    continue;
                if (row.recovery_exhausted === true)
                    continue;
                const attempts = row.recovery_attempts ?? 0;
                if (attempts >= RECOVERY_MAX_ATTEMPTS) {
                    row.recovery_exhausted = true;
                    continue;
                }
                if (row.last_recovery_at && authNow - Date.parse(row.last_recovery_at) < RECOVERY_COOLDOWN_MS)
                    continue;
                row.delivery_state = 'queued';
                row.attempts = 0;
                delete row.last_status;
                delete row.last_attempt_at;
                delete row.next_attempt_at;
                delete row.retry_reason;
                delete row.retry_blocked;
                row.recovery_attempts = attempts + 1;
                row.last_recovery_at = new Date(authNow).toISOString();
                return { ...row };
            }
            return undefined;
        }).result;
        if (!candidate)
            break;
        const attemptTimeoutMs = Math.min(PASSIVE_BACKGROUND_DELIVERY_TIMEOUT_MS, deadline - Date.now());
        if (attemptTimeoutMs <= 0)
            break;
        const { status } = await attemptQueuedDelivery({
            path: location.path,
            ownsParent: location.ownsParent,
            apiKey: input.apiKey,
            baseUrl: input.baseUrl,
            agentId: input.agentId,
            event: candidate,
            timeoutMs: attemptTimeoutMs,
        });
        if (status === 401 || status === 403 || status === -1 || retryable(status))
            break;
    }
}
function nudgeLifecycleSpool(input) {
    if (nudgeInFlight)
        return Promise.resolve();
    nudgeInFlight = true;
    const deadline = Date.now() + NUDGE_DRAIN_BUDGET_MS;
    return drainLifecycleSpool({
        ...input,
        maxEvents: NUDGE_MAX_EVENTS,
        budgetMs: NUDGE_DRAIN_BUDGET_MS,
        requestTimeoutMs: PASSIVE_BACKGROUND_DELIVERY_TIMEOUT_MS,
        retryDeadLetters: false,
        retryWithinBudget: true,
    })
        .then(() => recoverLifecycleDeadLetters(input, deadline))
        .then(() => undefined)
        .catch(() => undefined)
        .finally(() => {
        nudgeInFlight = false;
    });
}
async function drainLifecycleSpool(input) {
    const quarantine = input.quarantineDead === true
        ? quarantineDeadLetterSpools({ apiKey: input.apiKey, agentId: input.agentId })
        : undefined;
    const location = spoolPath(input.apiKey, input.agentId);
    const initialEvents = snapshot(location.path, location.ownsParent).events;
    if (reservedSpoolBytes(initialEvents) > MAX_SPOOL_BYTES) {
        const status = lifecycleSpoolStatus({ apiKey: input.apiKey, agentId: input.agentId });
        return quarantine ? { ...status, dead_letter_quarantine: quarantine } : status;
    }
    if (initialEvents.some((row) => row.delivery_state === 'dead_letter' && deadLetterClass(row) === 'server_owned')) {
        mutate(location.path, location.ownsParent, (events) => {
            for (let index = events.length - 1; index >= 0; index -= 1) {
                if (events[index].delivery_state === 'dead_letter' && deadLetterClass(events[index]) === 'server_owned') {
                    events.splice(index, 1);
                }
            }
        });
    }
    const retryDeadLetters = input.retryDeadLetters !== false;
    const maxEvents = Number.isInteger(input.maxEvents)
        ? Math.max(1, Math.min(MAX_EVENTS, Number(input.maxEvents)))
        : retryDeadLetters ? MAX_EVENTS : NUDGE_MAX_EVENTS;
    const budgetMs = Number.isInteger(input.budgetMs)
        ? Math.max(1, Math.min(DELIVERY_DRAIN_BUDGET_MS, Number(input.budgetMs)))
        : retryDeadLetters ? DELIVERY_DRAIN_BUDGET_MS : NUDGE_DRAIN_BUDGET_MS;
    const requestTimeoutMs = Number.isInteger(input.requestTimeoutMs)
        ? Math.max(1, Math.min(DRAIN_REQUEST_TIMEOUT_MS, Number(input.requestTimeoutMs)))
        : DRAIN_REQUEST_TIMEOUT_MS;
    const deliveryDeadline = Date.now() + budgetMs;
    const attempted = new Set();
    let delivered = 0;
    while (delivered < maxEvents && Date.now() < deliveryDeadline) {
        const rows = snapshot(location.path, location.ownsParent).events;
        const candidates = rows.filter((row) => (row.delivery_state === 'queued' && (input.retryWithinBudget || !attempted.has(row.event_id))));
        // After a retryable failure the pass stops: nothing is tried (no queued event, no dead letter) until the hold ends.
        const now = Date.now();
        const holdUntil = spoolHoldUntil(rows, now);
        const held = holdUntil > now;
        let queued = held ? undefined : candidates.find((row) => dueAt(row) <= now);
        if (!queued && retryDeadLetters) {
            const requeued = mutate(location.path, location.ownsParent, (events) => {
                // An explicit drain retries every dead letter the operator can fix,
                // including the auth class. Server-owned conflicts already have durable
                // server evidence and are never replayed.
                const failed = events.find((row) => row.delivery_state === 'dead_letter'
                    && deadLetterClass(row) !== 'server_owned' && !attempted.has(row.event_id));
                if (!failed)
                    return undefined;
                failed.delivery_state = 'queued';
                failed.attempts = 0;
                delete failed.last_status;
                delete failed.last_attempt_at;
                delete failed.next_attempt_at;
                delete failed.retry_reason;
                delete failed.retry_blocked;
                // A manual drain after a credential repair earns a fresh recovery budget.
                delete failed.recovery_exhausted;
                delete failed.recovery_attempts;
                delete failed.last_recovery_at;
                return { ...failed };
            }).result;
            // During the hold a requeued dead letter is only queued; it waits for the hold like every queued event.
            if (requeued && held)
                continue;
            queued = requeued;
        }
        if (!queued) {
            const earliest = Math.max(holdUntil, Math.min(...candidates.map(dueAt)));
            if (!Number.isFinite(earliest) || earliest >= deliveryDeadline)
                break;
            const waitMs = earliest - Date.now();
            if (waitMs > 0)
                await new Promise((resolve) => setTimeout(resolve, waitMs));
            continue;
        }
        attempted.add(queued.event_id);
        const remainingMs = Math.min(requestTimeoutMs, deliveryDeadline - Date.now());
        if (remainingMs <= 0)
            break;
        delivered += 1;
        const { status: deliveredStatus } = await attemptQueuedDelivery({
            path: location.path,
            ownsParent: location.ownsParent,
            apiKey: input.apiKey,
            baseUrl: input.baseUrl,
            agentId: input.agentId,
            event: queued,
            timeoutMs: remainingMs,
        });
        if (deliveredStatus === -1)
            break;
    }
    const finalStatus = lifecycleSpoolStatus({ apiKey: input.apiKey, agentId: input.agentId });
    return quarantine ? { ...finalStatus, dead_letter_quarantine: quarantine } : finalStatus;
}
/** The stored fields a lifecycle event id is bound to. */
const PAYLOAD_FIELDS = [
    'event_type', 'harness', 'agent_id', 'action', 'target', 'surfaces', 'workflow_id', 'session_id', 'decision_id',
    'correlation_id', 'intervention_disposition', 'action_changed', 'risk_level', 'outcome_state', 'success', 'occurred_at',
];
/**
 * A lifecycle event whose id names exactly its payload: `${base}-${12 hex}`
 * of the fields the service stores, with its time fixed. A resend of the
 * stored event carries the same bytes under the same id; a changed payload
 * (another attempt, another turn) gets a new id, so the service never sees one
 * id with two payloads.
 */
function payloadBoundEvent(base, event) {
    const occurredAt = typeof event.occurred_at === 'string' && event.occurred_at ? event.occurred_at : new Date().toISOString();
    let digest;
    try {
        const stored = compact({ ...event, occurred_at: occurredAt, event_id: `${base}-000000000000` });
        digest = (0, node_crypto_1.createHash)('sha256').update(JSON.stringify(PAYLOAD_FIELDS.map((field) => [field, stored[field] ?? null]))).digest('hex').slice(0, 12);
    }
    catch {
        digest = (0, node_crypto_1.randomUUID)().replace(/-/g, '').slice(0, 12);
    }
    return { ...event, occurred_at: occurredAt, event_id: `${base}-${digest}` };
}
async function recordLifecycleEvent(input) {
    const location = spoolPath(input.apiKey, input.event.agent_id);
    const event = compact(input.event);
    // Each lock acquisition re-reads and re-validates the whole spool, so a burst of hook
    // processes serializes on it. Reuse the rows each locked write returns: at most one
    // acquisition before delivery and one after, never a separate re-read.
    let rows = [];
    const queued = mutate(location.path, location.ownsParent, (events) => {
        rows = events;
        const reusePrefix = input.reuseQueuedBase ? `${input.reuseQueuedBase}-` : null;
        const index = events.findIndex((row) => row.event_id === event.event_id
            || (reusePrefix !== null && row.delivery_state === 'queued' && row.event_id.startsWith(reusePrefix)
                && row.event_id.length === reusePrefix.length + 12));
        if (index < 0) {
            if (reservedSpoolBytes([...events, event]) > MAX_SPOOL_BYTES) {
                throw new Error('lifecycle spool capacity insufficient for durable retry metadata; receipt was not accepted');
            }
            events.push(event);
            return event;
        }
        return events[index];
    });
    let recoveredCorruption = queued.recoveredCorruption;
    let deliveryStatus = 0;
    if (!input.deferDelivery && queued.result.delivery_state === 'queued' && dueAt(queued.result) <= Date.now()) {
        const delivery = await attemptQueuedDelivery({
            path: location.path,
            ownsParent: location.ownsParent,
            apiKey: input.apiKey,
            baseUrl: input.baseUrl,
            agentId: input.event.agent_id,
            event: queued.result,
            timeoutMs: PASSIVE_DELIVERY_REQUEST_TIMEOUT_MS,
            rows,
        });
        deliveryStatus = delivery.status;
        if (delivery.rows)
            rows = delivery.rows;
        recoveredCorruption ||= delivery.recoveredCorruption === true;
    }
    if (deliveryStatus >= 200 && deliveryStatus < 300) {
        const previous = rows.find((row) => (row.delivery_state === 'queued' && row.event_id !== queued.result.event_id && dueAt(row) <= Date.now()));
        if (previous) {
            try {
                const retry = await attemptQueuedDelivery({
                    path: location.path,
                    ownsParent: location.ownsParent,
                    apiKey: input.apiKey,
                    baseUrl: input.baseUrl,
                    agentId: input.event.agent_id,
                    event: previous,
                    timeoutMs: PASSIVE_DELIVERY_REQUEST_TIMEOUT_MS,
                    rows,
                });
                if (retry.rows)
                    rows = retry.rows;
                recoveredCorruption ||= retry.recoveredCorruption === true;
            }
            catch {
                // An older receipt retry must not turn a successfully accepted current receipt into a failure.
            }
        }
    }
    const recordedId = queued.result.event_id;
    const current = rows.find((row) => row.event_id === recordedId);
    return {
        event_id: recordedId,
        accepted: !current,
        queued: current?.delivery_state === 'queued',
        failed: current?.delivery_state === 'dead_letter',
        pending: rows.filter((row) => row.delivery_state === 'queued').length,
        recovered_corruption: recoveredCorruption,
    };
}
/** True when PostToolUse may defer delivery to a detached background nudge. */
function backgroundNudgeEnabled() {
    return process.env.MARROW_HOOK_BACKGROUND_NUDGE !== 'false' && Boolean(process.argv[1]);
}
/** Cheap current-namespace check (no other-namespace inventory): any queued event due now? */
function hasDueLifecycleEvents(input) {
    try {
        const location = spoolPath(input.apiKey, input.agentId);
        const rows = snapshot(location.path, location.ownsParent).events;
        return spoolHoldUntil(rows, Date.now()) <= Date.now()
            && rows.some((row) => row.delivery_state === 'queued' && dueAt(row) <= Date.now());
    }
    catch {
        return false;
    }
}
/**
 * Cross-process guard so a burst of hook invocations starts at most one detached
 * background nudge per credential namespace. The lock file holds a random nonce
 * (plus the claiming pid for diagnostics); only the holder of that nonce releases
 * it. Returns the nonce, or null when not claimed. Best effort: any filesystem
 * problem means no background nudge (the event stays spooled).
 */
function claimBackgroundNudgeLock(input) {
    try {
        const lockPath = `${spoolPath(input.apiKey, input.agentId).path}.nudge.lock`;
        const nonce = (0, node_crypto_1.randomUUID)();
        for (let attempt = 0; attempt < 2; attempt += 1) {
            try {
                const fd = (0, node_fs_1.openSync)(lockPath, node_fs_1.constants.O_CREAT | node_fs_1.constants.O_EXCL | node_fs_1.constants.O_WRONLY, 0o600);
                try {
                    (0, node_fs_1.writeFileSync)(fd, `${process.pid}:${nonce}`);
                }
                finally {
                    (0, node_fs_1.closeSync)(fd);
                }
                return nonce;
            }
            catch (error) {
                if (error.code !== 'EEXIST')
                    return null;
                try {
                    if (Date.now() - (0, node_fs_1.statSync)(lockPath).mtimeMs <= BACKGROUND_NUDGE_LOCK_STALE_MS)
                        return null;
                    (0, node_fs_1.unlinkSync)(lockPath);
                }
                catch {
                    return null;
                }
            }
        }
    }
    catch { /* best effort */ }
    return null;
}
/** Release only when the lock still carries this nonce (a reclaimed lock is not ours). */
function releaseBackgroundNudgeLock(input) {
    try {
        const lockPath = `${spoolPath(input.apiKey, input.agentId).path}.nudge.lock`;
        if ((0, node_fs_1.readFileSync)(lockPath, 'utf8').split(':')[1] === input.nonce)
            (0, node_fs_1.unlinkSync)(lockPath);
    }
    catch { /* already gone or not ours */ }
}
