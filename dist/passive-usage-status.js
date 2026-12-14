"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.classifyPassiveUsageReason = classifyPassiveUsageReason;
exports.readPassiveUsageStatus = readPassiveUsageStatus;
exports.compactPassiveUsageStatus = compactPassiveUsageStatus;
exports.recordPassiveUsageStatus = recordPassiveUsageStatus;
const node_fs_1 = require("node:fs");
const node_crypto_1 = require("node:crypto");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const HARNESS_RE = /^[a-z0-9_-]{1,32}$/;
const REASON_RE = /^[a-z0-9_:-]{1,64}$/;
const VALID_STATUSES = new Set(['ok', 'no_delta', 'skipped', 'rejected']);
const MAX_STATUS_BYTES = 8192;
const MAX_HARNESS_ENTRIES = 12;
const NO_DELTA_REASONS = new Set([
    'no_new_usage',
    'already_submitted',
    'current_turn_delta_unavailable',
    'delta_not_proven',
]);
const SKIPPED_REASONS = new Set([
    'subagent_binding_unproven',
    'disabled',
    'unsupported_shape',
    'model_missing',
    'turn_model_mismatch',
]);
function classifyPassiveUsageReason(reason) {
    if (reason === 'observed_delta')
        return 'ok';
    if (NO_DELTA_REASONS.has(reason))
        return 'no_delta';
    if (SKIPPED_REASONS.has(reason))
        return 'skipped';
    return 'rejected';
}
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
function statusFilePath(homeDir, createParent = false) {
    const home = (0, node_path_1.resolve)(homeDir || process.env.HOME || (0, node_os_1.homedir)());
    const parent = (0, node_path_1.join)(home, '.marrow');
    try {
        const homeStat = (0, node_fs_1.lstatSync)(home);
        if (homeStat.isSymbolicLink() || !homeStat.isDirectory())
            return null;
        if ((homeStat.mode & 0o002) !== 0 && (homeStat.mode & 0o1000) === 0)
            return null;
        if (createParent) {
            try {
                (0, node_fs_1.mkdirSync)(parent, { mode: 0o700 });
            }
            catch { /* validate existing directory below */ }
        }
        if (!ownedPrivatePath(parent, true))
            return null;
        return (0, node_path_1.join)(parent, 'passive-usage-status.json');
    }
    catch {
        return null;
    }
}
function sanitizeHarness(value) {
    if (typeof value !== 'string')
        return null;
    const trimmed = value.trim().toLowerCase();
    return HARNESS_RE.test(trimmed) ? trimmed : null;
}
function sanitizeReason(value) {
    if (typeof value !== 'string')
        return 'unknown';
    const trimmed = value.trim().toLowerCase();
    return REASON_RE.test(trimmed) ? trimmed : 'unknown';
}
function sanitizeIso(value) {
    if (typeof value !== 'string' || value.length > 40 || !/^\d{4}-\d{2}-\d{2}T/.test(value))
        return null;
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
}
/**
 * Reads the sanitized local passive-usage capture diagnostics snapshot.
 * Never returns paths, prompts, tokens, or credentials.
 */
function readPassiveUsageStatus(homeDir) {
    const file = statusFilePath(homeDir, false);
    if (!file)
        return null;
    try {
        if (!ownedPrivatePath(file, false))
            return null;
        const fd = (0, node_fs_1.openSync)(file, node_fs_1.constants.O_RDONLY | node_fs_1.constants.O_NOFOLLOW | (node_fs_1.constants.O_NONBLOCK ?? 0));
        let raw;
        try {
            const stat = (0, node_fs_1.fstatSync)(fd);
            if (!stat.isFile() || stat.size === 0 || stat.size > MAX_STATUS_BYTES)
                return null;
            if (typeof process.getuid === 'function' && stat.uid !== process.getuid())
                return null;
            if (stat.mode & 0o022)
                return null;
            raw = JSON.parse((0, node_fs_1.readFileSync)(fd, 'utf8'));
        }
        finally {
            (0, node_fs_1.closeSync)(fd);
        }
        if (!raw || typeof raw !== 'object' || Array.isArray(raw))
            return null;
        const parsed = raw;
        if (parsed.version !== 1)
            return null;
        const updatedAt = sanitizeIso(parsed.updated_at);
        if (!updatedAt)
            return null;
        const rawHarnesses = parsed.harnesses;
        if (!rawHarnesses || typeof rawHarnesses !== 'object' || Array.isArray(rawHarnesses))
            return null;
        const harnesses = {};
        for (const [key, entry] of Object.entries(rawHarnesses).slice(0, MAX_HARNESS_ENTRIES)) {
            const harness = sanitizeHarness(key);
            if (!harness || !entry || typeof entry !== 'object' || Array.isArray(entry))
                continue;
            const item = entry;
            const status = typeof item.status === 'string' && VALID_STATUSES.has(item.status)
                ? item.status
                : null;
            const entryUpdatedAt = sanitizeIso(item.updated_at);
            if (!status || !entryUpdatedAt)
                continue;
            const usagesSubmitted = typeof item.usages_submitted === 'number' && Number.isSafeInteger(item.usages_submitted) && item.usages_submitted >= 0
                ? item.usages_submitted
                : 0;
            harnesses[harness] = {
                harness,
                status,
                reason: sanitizeReason(item.reason),
                updated_at: entryUpdatedAt,
                usages_submitted: usagesSubmitted,
            };
        }
        if (Object.keys(harnesses).length === 0)
            return null;
        return { version: 1, updated_at: updatedAt, harnesses };
    }
    catch {
        return null;
    }
}
function compactPassiveUsageStatus(snapshot) {
    const harnesses = {};
    for (const [key, entry] of Object.entries(snapshot.harnesses)) {
        harnesses[key] = {
            status: entry.status,
            reason: entry.reason,
            updated_at: entry.updated_at,
            ...(entry.usages_submitted > 0 ? { usages_submitted: entry.usages_submitted } : {}),
        };
    }
    return {
        updated_at: snapshot.updated_at,
        harnesses,
    };
}
/**
 * Records a lightweight, non-sensitive local status entry for a passive usage
 * capture attempt so silent drops (e.g. `transcript_path_rejected`) surface in
 * `marrow_agent_status`. Never stores prompts, paths, or secrets.
 */
function recordPassiveUsageStatus(input) {
    const harness = sanitizeHarness(input.harness);
    if (!harness || !VALID_STATUSES.has(input.status))
        return;
    const file = statusFilePath(input.homeDir, true);
    if (!file)
        return;
    const nowIso = new Date().toISOString();
    const reason = sanitizeReason(input.reason);
    const usagesSubmitted = typeof input.usagesSubmitted === 'number' && Number.isSafeInteger(input.usagesSubmitted) && input.usagesSubmitted >= 0
        ? input.usagesSubmitted
        : 0;
    const existing = readPassiveUsageStatus(input.homeDir);
    const harnesses = existing ? { ...existing.harnesses } : {};
    harnesses[harness] = {
        harness,
        status: input.status,
        reason,
        updated_at: nowIso,
        usages_submitted: usagesSubmitted,
    };
    // Bound harness map size.
    const entries = Object.entries(harnesses)
        .sort((a, b) => Date.parse(b[1].updated_at) - Date.parse(a[1].updated_at))
        .slice(0, MAX_HARNESS_ENTRIES);
    const snapshot = {
        version: 1,
        updated_at: nowIso,
        harnesses: Object.fromEntries(entries),
    };
    const salt = (0, node_crypto_1.createHash)('sha256').update(`${process.pid}:${Date.now()}:${Math.random()}`).digest('hex').slice(0, 8);
    const temporary = `${file}.${process.pid}.${salt}.tmp`;
    try {
        (0, node_fs_1.writeFileSync)(temporary, JSON.stringify(snapshot), { mode: 0o600, flag: 'wx' });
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
        /* Best effort diagnostics only. */
    }
    finally {
        try {
            (0, node_fs_1.unlinkSync)(temporary);
        }
        catch { /* already moved or gone */ }
    }
}
