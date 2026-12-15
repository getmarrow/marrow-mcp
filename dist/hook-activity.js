"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.HOOK_ACTIVITY_TTL_MS = void 0;
exports.recordLocalHookActivity = recordLocalHookActivity;
exports.readLocalHookActivity = readLocalHookActivity;
const node_crypto_1 = require("node:crypto");
const node_fs_1 = require("node:fs");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const host_capability_1 = require("./host-capability");
const passive_usage_status_1 = require("./passive-usage-status");
const VALID_STAGES = new Set(host_capability_1.NATIVE_HOOK_ACTIVITY);
const HOST_RE = /^[a-z0-9_-]{1,32}$/;
const MAX_FILE_BYTES = 8_192;
const MAX_HOSTS = 16;
exports.HOOK_ACTIVITY_TTL_MS = 24 * 60 * 60 * 1000;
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
function activityFilePath(homeDir, createParent = false) {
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
            catch { /* validated below */ }
        }
        if (!ownedPrivatePath(parent, true))
            return null;
        return (0, node_path_1.join)(parent, 'hook-activity.json');
    }
    catch {
        return null;
    }
}
function sanitizeHost(value) {
    if (typeof value !== 'string')
        return null;
    const trimmed = value.trim().toLowerCase();
    return HOST_RE.test(trimmed) ? trimmed : null;
}
function sanitizeIso(value, nowMs) {
    if (typeof value !== 'string' || value.length > 40 || !/^\d{4}-\d{2}-\d{2}T/.test(value))
        return null;
    const parsed = Date.parse(value);
    if (!Number.isFinite(parsed))
        return null;
    if (nowMs - parsed > exports.HOOK_ACTIVITY_TTL_MS || parsed - nowMs > 5 * 60 * 1000)
        return null;
    return new Date(parsed).toISOString();
}
function readSnapshot(file, nowMs) {
    const empty = { version: 1, hosts: {} };
    try {
        if (!ownedPrivatePath(file, false))
            return empty;
        const fd = (0, node_fs_1.openSync)(file, node_fs_1.constants.O_RDONLY | (node_fs_1.constants.O_NOFOLLOW || 0) | (node_fs_1.constants.O_NONBLOCK ?? 0));
        let raw;
        try {
            const stat = (0, node_fs_1.fstatSync)(fd);
            if (!stat.isFile() || stat.size === 0 || stat.size > MAX_FILE_BYTES)
                return empty;
            if (typeof process.getuid === 'function' && stat.uid !== process.getuid())
                return empty;
            if (stat.mode & 0o022)
                return empty;
            raw = JSON.parse((0, node_fs_1.readFileSync)(fd, 'utf8'));
        }
        finally {
            (0, node_fs_1.closeSync)(fd);
        }
        if (!raw || typeof raw !== 'object' || Array.isArray(raw))
            return empty;
        const parsed = raw;
        if (parsed.version !== 1 || !parsed.hosts || typeof parsed.hosts !== 'object' || Array.isArray(parsed.hosts))
            return empty;
        const hosts = {};
        for (const [hostKey, rawStages] of Object.entries(parsed.hosts).slice(0, MAX_HOSTS)) {
            const host = sanitizeHost(hostKey);
            if (!host || !rawStages || typeof rawStages !== 'object' || Array.isArray(rawStages))
                continue;
            const stages = {};
            for (const [stage, rawIso] of Object.entries(rawStages)) {
                if (!VALID_STAGES.has(stage))
                    continue;
                const iso = sanitizeIso(rawIso, nowMs);
                if (iso)
                    stages[stage] = iso;
            }
            if (Object.keys(stages).length > 0)
                hosts[host] = stages;
        }
        return { version: 1, hosts };
    }
    catch {
        return empty;
    }
}
/**
 * Records that a keyed native hook stage executed on this host.
 * Only writes when `~/.marrow` already exists as an owned private directory
 * (never creates `~/.marrow` in keyless or isolated dry-run environments).
 */
function recordLocalHookActivity(input) {
    const host = sanitizeHost(input.host);
    if (!host || !VALID_STAGES.has(input.stage))
        return;
    const file = activityFilePath(input.homeDir, false);
    if (!file)
        return;
    const nowDate = input.now ?? new Date();
    const nowMs = nowDate.getTime();
    const nowIso = nowDate.toISOString();
    const snapshot = readSnapshot(file, nowMs);
    const existing = snapshot.hosts[host] || {};
    // Throttle identical stage rewrites within 60 seconds to avoid unnecessary disk churn.
    const priorIso = existing[input.stage];
    if (priorIso && nowMs - Date.parse(priorIso) < 60_000)
        return;
    snapshot.hosts[host] = { ...existing, [input.stage]: nowIso };
    const hostKeys = Object.keys(snapshot.hosts);
    if (hostKeys.length > MAX_HOSTS) {
        for (const drop of hostKeys.slice(0, hostKeys.length - MAX_HOSTS)) {
            delete snapshot.hosts[drop];
        }
    }
    const serialized = JSON.stringify(snapshot);
    if (Buffer.byteLength(serialized, 'utf8') > MAX_FILE_BYTES)
        return;
    const suffix = (0, node_crypto_1.createHash)('sha256').update(`${process.pid}:${nowMs}:${Math.random()}`).digest('hex').slice(0, 8);
    const tmp = `${file}.${process.pid}.${suffix}.tmp`;
    try {
        (0, node_fs_1.writeFileSync)(tmp, serialized, { mode: 0o600, flag: 'wx' });
        (0, node_fs_1.chmodSync)(tmp, 0o600);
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
        (0, node_fs_1.renameSync)(tmp, file);
        (0, node_fs_1.chmodSync)(file, 0o600);
    }
    catch {
        /* Best effort telemetry only. */
    }
    finally {
        try {
            (0, node_fs_1.unlinkSync)(tmp);
        }
        catch { /* already moved or absent */ }
    }
}
/**
 * Reads recently observed client-self-reported native hook activity for a host.
 * Returns [] when no verified local state exists or when the host is generic/unknown.
 */
function readLocalHookActivity(host, options = {}) {
    const normalizedHost = sanitizeHost(host);
    if (!normalizedHost || normalizedHost === 'mcp-client')
        return [];
    const nowMs = options.nowMs ?? Date.now();
    const stages = new Set();
    const file = activityFilePath(options.homeDir, false);
    if (file) {
        const snapshot = readSnapshot(file, nowMs);
        const hostStages = snapshot.hosts[normalizedHost];
        if (hostStages) {
            for (const stage of Object.keys(hostStages)) {
                if (VALID_STAGES.has(stage))
                    stages.add(stage);
            }
        }
    }
    // Fallback signal: recent passive-usage capture for this host proves the Stop hook ran.
    const usageStatus = (0, passive_usage_status_1.readPassiveUsageStatus)(options.homeDir);
    const usageEntry = usageStatus?.harnesses[normalizedHost];
    if (usageEntry && sanitizeIso(usageEntry.updated_at, nowMs)) {
        stages.add('native_hooks:session_end');
    }
    return host_capability_1.NATIVE_HOOK_ACTIVITY.filter((stage) => stages.has(stage));
}
