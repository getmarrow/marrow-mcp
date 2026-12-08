"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.LOOP_GUARD_DIGEST_LIMITS = exports.UnsafeLoopGuardStateError = void 0;
exports.withLoopGuardDigestLimits = withLoopGuardDigestLimits;
exports.loopGuardFullDigest = loopGuardFullDigest;
exports.withLoopGuardPlatform = withLoopGuardPlatform;
exports.pruneLoopGuardStateToBytes = pruneLoopGuardStateToBytes;
exports.consultSessionLoopGuard = consultSessionLoopGuard;
exports.recordSessionLoopOutcome = recordSessionLoopOutcome;
exports.advanceSessionInstructionEpoch = advanceSessionInstructionEpoch;
exports.clearSessionLoopGuard = clearSessionLoopGuard;
exports.sessionLoopGuardPath = sessionLoopGuardPath;
exports.sessionLoopGuardEnabled = sessionLoopGuardEnabled;
exports.runSessionLoopGuardSelfTest = runSessionLoopGuardSelfTest;
const node_crypto_1 = require("node:crypto");
const node_fs_1 = require("node:fs");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const hook_tool_policy_1 = require("./hook-tool-policy");
const win_private_state_1 = require("./win-private-state");
const STATE_VERSION = 1;
const STATE_DIRECTORY = 'session-loop-guard';
const STATE_FILENAME = 'state.json';
const STATE_MAX_BYTES = 256 * 1024;
const STATE_LOW_WATER_BYTES = 192 * 1024;
const LOOP_FLOOR = 3;
const STATE_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_SESSIONS = 64;
const MAX_ENTRIES_PER_SESSION = 256;
class UnsafeLoopGuardStateError extends Error {
    constructor() {
        super('Local Marrow session loop-guard state is unsafe or invalid. Repair ~/.marrow/session-loop-guard before retrying.');
        this.name = 'UnsafeLoopGuardStateError';
    }
}
exports.UnsafeLoopGuardStateError = UnsafeLoopGuardStateError;
function unsafe() { throw new UnsafeLoopGuardStateError(); }
function uid() {
    return typeof process.getuid === 'function' ? process.getuid() : null;
}
function owned(stat) {
    const current = uid();
    return current != null && stat.uid === current;
}
function exactPrivate(stat, mode) {
    return owned(stat) && !stat.isSymbolicLink() && (stat.mode & 0o777) === mode;
}
function canonical(value, depth = 0) {
    if (depth > 8)
        return '[depth]';
    if (value === null || typeof value === 'boolean')
        return value;
    if (typeof value === 'number')
        return Number.isFinite(value) ? value : String(value);
    if (typeof value === 'string')
        return value.slice(0, 16_384);
    if (Array.isArray(value))
        return value.slice(0, 128).map((item) => canonical(item, depth + 1));
    if (value && typeof value === 'object') {
        const source = value;
        return Object.fromEntries(Object.keys(source).sort().slice(0, 128).map((key) => [key.slice(0, 128), canonical(source[key], depth + 1)]));
    }
    return String(value).slice(0, 256);
}
function keyedHash(secret, value) {
    return (0, node_crypto_1.createHmac)('sha256', Buffer.from(secret, 'base64url'))
        .update(JSON.stringify(canonical(value)))
        .digest('hex');
}
/**
 * Bounds of the full-value fingerprint. The hook reads at most 4 MiB of input, so a real call stays far inside them. A bound
 * reached, any error, or a digest that took longer than maxMs gives no full fingerprint: the call is then judged on its cut
 * form with the answer the cut fingerprint gave, or a stricter one, and never passed for it.
 */
exports.LOOP_GUARD_DIGEST_LIMITS = Object.freeze({
    maxBytes: 128 * 1024 * 1024,
    maxNodes: 1_000_000,
    maxDepth: 256,
    maxMs: 250,
});
let digestLimits = exports.LOOP_GUARD_DIGEST_LIMITS;
/** Tests only: run with other digest bounds (a negative maxMs makes every digest overrun). */
function withLoopGuardDigestLimits(limits, run) {
    const previous = digestLimits;
    digestLimits = Object.freeze({ ...previous, ...limits });
    try {
        return run();
    }
    finally {
        digestLimits = previous;
    }
}
class DigestBoundReached extends Error {
}
const DIGEST_BUFFER_BYTES = 64 * 1024;
/** UTF-16 code units per update of a long string: 1 MiB of input. */
const DIGEST_STRING_CHUNK = 512 * 1024;
/**
 * HMAC over every code unit of the value, streamed, or null at a bound. The encoding is one-to-one: every value starts with
 * a type tag, strings and keys carry their length and are fed as UTF-16LE code units (a NUL, a lone surrogate and every other
 * unit stay apart), arrays and objects carry their count, and object keys are sorted. The first byte is 0xff, which never
 * starts the JSON text the cut fingerprints hash, so a full fingerprint never equals a cut one.
 */
function loopGuardFullDigest(secret, value) {
    const limits = digestLimits;
    const started = Date.now();
    try {
        const hmac = (0, node_crypto_1.createHmac)('sha256', Buffer.from(secret, 'base64url'));
        const buffer = Buffer.allocUnsafe(DIGEST_BUFFER_BYTES);
        let used = 0;
        let fed = 0;
        let nodes = 0;
        const check = () => {
            if (fed > limits.maxBytes || nodes > limits.maxNodes || Date.now() - started > limits.maxMs)
                throw new DigestBoundReached();
        };
        const flush = () => {
            if (used > 0)
                hmac.update(buffer.subarray(0, used));
            used = 0;
            check();
        };
        const reserve = (bytes) => {
            fed += bytes;
            if (used + bytes > buffer.length)
                flush();
        };
        const tag = (byte) => {
            reserve(1);
            buffer[used++] = byte;
        };
        const size = (count) => {
            reserve(8);
            buffer.writeDoubleBE(count, used);
            used += 8;
        };
        const text = (value) => {
            size(value.length);
            if (value.length * 2 <= buffer.length) {
                reserve(value.length * 2);
                used += buffer.write(value, used, 'utf16le');
                return;
            }
            flush();
            for (let at = 0; at < value.length; at += DIGEST_STRING_CHUNK) {
                const part = value.slice(at, at + DIGEST_STRING_CHUNK);
                fed += part.length * 2;
                check();
                hmac.update(part, 'utf16le');
            }
            check();
        };
        const walk = (node, depth) => {
            nodes += 1;
            if (depth > limits.maxDepth)
                throw new DigestBoundReached();
            if ((nodes & 0xfff) === 0)
                check();
            if (node === null)
                return tag(0x4e);
            if (node === undefined)
                return tag(0x55);
            if (node === true)
                return tag(0x54);
            if (node === false)
                return tag(0x46);
            if (typeof node === 'number') {
                tag(0x44);
                return text(String(node));
            }
            if (typeof node === 'string') {
                tag(0x53);
                return text(node);
            }
            if (Array.isArray(node)) {
                if (nodes + node.length > limits.maxNodes)
                    throw new DigestBoundReached();
                tag(0x41);
                size(node.length);
                for (let index = 0; index < node.length; index += 1)
                    walk(node[index], depth + 1);
                return;
            }
            if (typeof node === 'object') {
                const source = node;
                const keys = Object.keys(source);
                if (nodes + keys.length > limits.maxNodes)
                    throw new DigestBoundReached();
                keys.sort();
                tag(0x4f);
                size(keys.length);
                for (const key of keys) {
                    text(key);
                    walk(source[key], depth + 1);
                }
                return;
            }
            tag(0x58);
            text(typeof node);
            text(String(node));
        };
        tag(0xff);
        walk(value, 0);
        flush();
        return hmac.digest('hex');
    }
    catch {
        return null;
    }
}
function paths(home = (0, node_os_1.homedir)()) {
    const marrow = (0, node_path_1.join)(home, '.marrow');
    const directory = (0, node_path_1.join)(marrow, STATE_DIRECTORY);
    return { marrow, directory, target: (0, node_path_1.join)(directory, STATE_FILENAME) };
}
let injectedPlatform = null;
function withLoopGuardPlatform(injected, run) {
    const previous = injectedPlatform;
    injectedPlatform = injected;
    let later = false;
    try {
        const result = run();
        if (result && typeof result.then === 'function') {
            later = true;
            return result.finally(() => { injectedPlatform = previous; });
        }
        return result;
    }
    finally {
        if (!later)
            injectedPlatform = previous;
    }
}
function isWin32() {
    return (injectedPlatform ? injectedPlatform.platform : process.platform) === 'win32';
}
// Set while this process holds the state lock, after the lock-time structural check passed.
let lockScoped = null;
/** The ACL proof. Refuses to run while the lock is held: no PowerShell spawn inside the lock. */
function proveWindows(home) {
    if (lockScoped)
        return unsafe();
    let result;
    try {
        result = injectedPlatform ? injectedPlatform.ensure(home) : (0, win_private_state_1.ensureWindowsPrivateState)(home, (0, win_private_state_1.realWindowsDeps)());
    }
    catch {
        return unsafe();
    }
    if (!result.ok)
        return unsafe();
    return { paths: { marrow: result.marrow, directory: result.directory, target: result.target }, proof: result };
}
function verifyWindows(home, proof) {
    try {
        return injectedPlatform ? injectedPlatform.verify(home, proof) : (0, win_private_state_1.verifyWindowsPrivateState)(home, proof, (0, win_private_state_1.realWindowsDeps)());
    }
    catch {
        return false;
    }
}
function ensureDirectoriesWindows(home) {
    const held = lockScoped;
    return held && held.home === home ? held.paths : proveWindows(home).paths;
}
/** A plain file reached through no link, not hard-linked, and the same object before and after open (no O_NOFOLLOW on Windows). */
function windowsPlainFile(fd, path) {
    const byPath = (0, node_fs_1.lstatSync)(path, { bigint: true });
    if (!byPath.isFile() || byPath.isSymbolicLink() || byPath.nlink !== 1n)
        return false;
    if (fd === null)
        return true;
    const opened = (0, node_fs_1.fstatSync)(fd, { bigint: true });
    return opened.isFile() && opened.nlink === 1n && opened.dev === byPath.dev && opened.ino === byPath.ino;
}
function withStateLockWindows(home, callback) {
    const resolved = home ?? (0, node_os_1.homedir)();
    const proven = proveWindows(resolved);
    const lock = (0, node_path_1.join)(proven.paths.directory, '.state.lock');
    let fd = -1;
    let openedIno = null;
    for (let attempt = 0; attempt < 80; attempt += 1) {
        try {
            fd = (0, node_fs_1.openSync)(lock, node_fs_1.constants.O_WRONLY | node_fs_1.constants.O_CREAT | node_fs_1.constants.O_EXCL | (node_fs_1.constants.O_NOFOLLOW || 0), 0o600);
            if (!windowsPlainFile(fd, lock)) {
                (0, node_fs_1.closeSync)(fd);
                fd = -1;
                return unsafe();
            }
            openedIno = (0, node_fs_1.fstatSync)(fd, { bigint: true }).ino;
            break;
        }
        catch (error) {
            if (fd >= 0) {
                try {
                    (0, node_fs_1.closeSync)(fd);
                }
                catch { /* already unsafe */ }
                fd = -1;
            }
            if (error instanceof UnsafeLoopGuardStateError)
                throw error;
            if (error.code !== 'EEXIST')
                return unsafe();
            let stat;
            try {
                stat = (0, node_fs_1.lstatSync)(lock, { bigint: true });
            }
            catch (gone) {
                if (gone.code === 'ENOENT')
                    continue;
                return unsafe();
            }
            // The holder unlinked the lock while we read it: Linux reports 0 links for a plain file in the middle of its unlink.
            // Nothing is left at the path, so this is the ENOENT case above: the next bounded attempt. A hard link (2 or more),
            // a link or a folder at the path stays unsafe, whatever its link count.
            if (stat.isFile() && !stat.isSymbolicLink() && stat.nlink === 0n)
                continue;
            if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n)
                return unsafe();
            if (Date.now() - Number(stat.mtimeMs) > 30_000) {
                try {
                    (0, node_fs_1.unlinkSync)(lock);
                }
                catch (unlinkError) {
                    if (unlinkError.code !== 'ENOENT')
                        throw unlinkError;
                }
                continue;
            }
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
        }
    }
    if (fd < 0)
        return unsafe();
    try {
        // Holding the lock: only the structural half and the folder identity of the proof above.
        if (!verifyWindows(resolved, proven.proof))
            return unsafe();
        lockScoped = { home: resolved, paths: proven.paths };
        return callback();
    }
    finally {
        lockScoped = null;
        (0, node_fs_1.closeSync)(fd);
        try {
            if (openedIno !== null && (0, node_fs_1.lstatSync)(lock, { bigint: true }).ino === openedIno)
                (0, node_fs_1.unlinkSync)(lock);
        }
        catch { /* a stopped process leaves a bounded stale lock */ }
    }
}
function readStateWindows(home) {
    const { target, directory } = ensureDirectoriesWindows(home);
    let stat;
    try {
        stat = (0, node_fs_1.lstatSync)(target, { bigint: true });
    }
    catch (error) {
        if (error.code === 'ENOENT')
            return { state: emptyState(), target, directory };
        return unsafe();
    }
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n || stat.size < 2n || stat.size > BigInt(STATE_MAX_BYTES))
        return unsafe();
    let fd = -1;
    try {
        fd = (0, node_fs_1.openSync)(target, node_fs_1.constants.O_RDONLY | (node_fs_1.constants.O_NOFOLLOW || 0));
        const opened = (0, node_fs_1.fstatSync)(fd, { bigint: true });
        if (!opened.isFile() || opened.nlink !== 1n || opened.dev !== stat.dev || opened.ino !== stat.ino)
            return unsafe();
        const raw = (0, node_fs_1.readFileSync)(fd, 'utf8');
        if (Buffer.byteLength(raw) > STATE_MAX_BYTES)
            return unsafe();
        return { state: validateState(JSON.parse(raw)), target, directory };
    }
    catch (error) {
        if (error instanceof UnsafeLoopGuardStateError)
            throw error;
        return unsafe();
    }
    finally {
        if (fd >= 0)
            (0, node_fs_1.closeSync)(fd);
    }
}
function mkdirIgnoreExist(dir) {
    try {
        (0, node_fs_1.mkdirSync)(dir, { mode: 0o700 });
    }
    catch (error) {
        if (error.code !== 'EEXIST')
            throw error;
    }
}
function ensureDirectories(home = (0, node_os_1.homedir)()) {
    if (isWin32())
        return ensureDirectoriesWindows(home);
    const result = paths(home);
    if (!(0, node_fs_1.existsSync)(result.marrow))
        mkdirIgnoreExist(result.marrow);
    const marrowStat = (0, node_fs_1.lstatSync)(result.marrow);
    if (!marrowStat.isDirectory() || marrowStat.isSymbolicLink() || !owned(marrowStat) || (marrowStat.mode & 0o022) !== 0)
        unsafe();
    if (!(0, node_fs_1.existsSync)(result.directory))
        mkdirIgnoreExist(result.directory);
    const directoryStat = (0, node_fs_1.lstatSync)(result.directory);
    if (!directoryStat.isDirectory() || !exactPrivate(directoryStat, 0o700))
        unsafe();
    return result;
}
function withStateLock(home, callback) {
    if (isWin32())
        return withStateLockWindows(home, callback);
    const { directory } = ensureDirectories(home);
    const lock = (0, node_path_1.join)(directory, '.state.lock');
    let fd = -1;
    let openedIno = null;
    for (let attempt = 0; attempt < 80; attempt += 1) {
        try {
            fd = (0, node_fs_1.openSync)(lock, node_fs_1.constants.O_WRONLY | node_fs_1.constants.O_CREAT | node_fs_1.constants.O_EXCL | (node_fs_1.constants.O_NOFOLLOW || 0), 0o600);
            const opened = (0, node_fs_1.fstatSync)(fd);
            if (!opened.isFile() || !exactPrivate(opened, 0o600))
                return unsafe();
            openedIno = opened.ino;
            break;
        }
        catch (error) {
            if (error.code !== 'EEXIST')
                return unsafe();
            let stat;
            try {
                stat = (0, node_fs_1.lstatSync)(lock);
            }
            catch (statError) {
                // The holder released the lock between our EEXIST and this lstat: take the next bounded attempt. Any other error escapes as before.
                if (statError.code === 'ENOENT')
                    continue;
                throw statError;
            }
            if (!stat.isFile() || !exactPrivate(stat, 0o600))
                return unsafe();
            if (Date.now() - stat.mtimeMs > 30_000) {
                try {
                    (0, node_fs_1.unlinkSync)(lock);
                }
                catch (unlinkError) {
                    if (unlinkError.code !== 'ENOENT')
                        throw unlinkError;
                }
                continue;
            }
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
        }
    }
    if (fd < 0)
        return unsafe();
    try {
        return callback();
    }
    finally {
        (0, node_fs_1.closeSync)(fd);
        try {
            if (openedIno !== null && (0, node_fs_1.lstatSync)(lock).ino === openedIno)
                (0, node_fs_1.unlinkSync)(lock);
        }
        catch { /* a stopped process leaves a bounded stale lock */ }
    }
}
function emptyState() {
    return { version: STATE_VERSION, secret: (0, node_crypto_1.randomBytes)(32).toString('base64url'), sessions: {} };
}
function validEntry(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return false;
    const entry = value;
    return /^[a-f0-9]{64}$/.test(entry.fingerprint)
        && ['poll', 'verification', 'read', 'mutation'].includes(entry.kind)
        && (entry.outcome === null || entry.outcome === 'success' || entry.outcome === 'failure')
        && (entry.result_hash === null || /^[a-f0-9]{64}$/.test(entry.result_hash))
        && Number.isSafeInteger(entry.unchanged_count) && entry.unchanged_count >= 0 && entry.unchanged_count <= 1_000_000
        && Number.isSafeInteger(entry.attempts) && entry.attempts >= 0 && entry.attempts <= 1_000_000
        && Number.isSafeInteger(entry.updated_at) && entry.updated_at > 0
        && /^lgr_[a-f0-9]{24}$/.test(entry.receipt)
        && (entry.cut === undefined || (typeof entry.cut === 'string' && /^[a-f0-9]{16}$/.test(entry.cut)));
}
function validateState(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return unsafe();
    const state = value;
    if (state.version !== STATE_VERSION || !/^[A-Za-z0-9_-]{43}$/.test(state.secret) || !state.sessions || typeof state.sessions !== 'object' || Array.isArray(state.sessions))
        unsafe();
    const sessions = Object.entries(state.sessions);
    if (sessions.length > MAX_SESSIONS || sessions.some(([key]) => !/^[a-f0-9]{64}$/.test(key)))
        unsafe();
    for (const [, session] of sessions) {
        if (!session || typeof session !== 'object' || Array.isArray(session)
            || !Number.isSafeInteger(session.work_epoch) || session.work_epoch < 0
            || !Number.isSafeInteger(session.instruction_epoch) || session.instruction_epoch < 0
            || !Number.isSafeInteger(session.updated_at) || session.updated_at <= 0
            || !session.entries || typeof session.entries !== 'object' || Array.isArray(session.entries)
            || !session.invocations || typeof session.invocations !== 'object' || Array.isArray(session.invocations)
            || Object.keys(session.invocations).length > MAX_ENTRIES_PER_SESSION
            || Object.entries(session.invocations).some(([key, fingerprint]) => !/^[a-f0-9]{64}$/.test(key) || !/^[a-f0-9]{64}$/.test(fingerprint))
            || Object.keys(session.entries).length > MAX_ENTRIES_PER_SESSION
            || Object.entries(session.entries).some(([key, entry]) => !/^[a-f0-9]{64}$/.test(key) || !validEntry(entry)))
            unsafe();
    }
    return state;
}
function readState(home = (0, node_os_1.homedir)()) {
    if (isWin32())
        return readStateWindows(home);
    const { target, directory } = ensureDirectories(home);
    if (!(0, node_fs_1.existsSync)(target))
        return { state: emptyState(), target, directory };
    const stat = (0, node_fs_1.lstatSync)(target);
    if (!stat.isFile() || !exactPrivate(stat, 0o600) || stat.size < 2 || stat.size > STATE_MAX_BYTES)
        return unsafe();
    let fd = -1;
    try {
        fd = (0, node_fs_1.openSync)(target, node_fs_1.constants.O_RDONLY | (node_fs_1.constants.O_NOFOLLOW || 0));
        const opened = (0, node_fs_1.fstatSync)(fd);
        if (!opened.isFile() || opened.ino !== stat.ino || !exactPrivate(opened, 0o600))
            return unsafe();
        const raw = (0, node_fs_1.readFileSync)(fd, 'utf8');
        if (Buffer.byteLength(raw) > STATE_MAX_BYTES)
            return unsafe();
        return { state: validateState(JSON.parse(raw)), target, directory };
    }
    catch (error) {
        if (error instanceof UnsafeLoopGuardStateError)
            throw error;
        return unsafe();
    }
    finally {
        if (fd >= 0)
            (0, node_fs_1.closeSync)(fd);
    }
}
function prune(state, now) {
    for (const [sessionKey, session] of Object.entries(state.sessions)) {
        if (now - session.updated_at > STATE_TTL_MS)
            delete state.sessions[sessionKey];
        else
            for (const [key, entry] of Object.entries(session.entries)) {
                if (now - entry.updated_at > STATE_TTL_MS)
                    delete session.entries[key];
            }
    }
    const sessions = Object.entries(state.sessions).sort((a, b) => b[1].updated_at - a[1].updated_at);
    for (const [key] of sessions.slice(MAX_SESSIONS))
        delete state.sessions[key];
    for (const session of Object.values(state.sessions)) {
        const entries = Object.entries(session.entries).sort((a, b) => b[1].updated_at - a[1].updated_at);
        for (const [key] of entries.slice(MAX_ENTRIES_PER_SESSION))
            delete session.entries[key];
        const liveFingerprints = new Set(Object.keys(session.entries));
        for (const [key, fingerprint] of Object.entries(session.invocations)) {
            if (!liveFingerprints.has(fingerprint))
                delete session.invocations[key];
        }
        for (const key of Object.keys(session.invocations).slice(0, Math.max(0, Object.keys(session.invocations).length - MAX_ENTRIES_PER_SESSION))) {
            delete session.invocations[key];
        }
    }
}
const byKey = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const jsonBytes = (value) => Buffer.byteLength(JSON.stringify(value));
/**
 * Only over the cap: drop the oldest loop-guard entries of OTHER sessions (oldest session first, clamped to `now`,
 * never below LOOP_FLOOR entries and one mapping per kept entry) until the state is under the low-water mark. An entry
 * stamped after `now` (a backward clock step) stays on top of the floor and is never dropped here; master's TTL rule
 * removes it once the clock has passed it. The current session, the secret and the version are never touched.
 * Returns the serialized state, or fails closed as before.
 */
function pruneLoopGuardStateToBytes(state, currentKey, now, cap = STATE_MAX_BYTES, lowWater = STATE_LOW_WATER_BYTES) {
    let raw = `${JSON.stringify(state)}\n`;
    let size = Buffer.byteLength(raw);
    if (size <= cap)
        return raw;
    const others = Object.entries(state.sessions)
        .filter(([key]) => key !== currentKey)
        .sort((a, b) => Math.min(a[1].updated_at, now) - Math.min(b[1].updated_at, now) || byKey(a[0], b[0]));
    for (const [, session] of others) {
        if (size <= lowWater)
            break;
        const entries = Object.entries(session.entries).sort((a, b) => b[1].updated_at - a[1].updated_at || byKey(a[0], b[0]));
        let floor = 0;
        const kept = new Set(entries.filter(([, entry]) => entry.updated_at > now || floor++ < LOOP_FLOOR).map(([key]) => key));
        const mappings = Object.entries(session.invocations);
        const newest = new Map(mappings.map(([key, fingerprint]) => [fingerprint, key]));
        // An item leaves with its key and one comma; the last item of an object has no comma.
        let entryCount = entries.length;
        let mappingCount = mappings.length;
        const dropMapping = (key) => {
            size -= jsonBytes(key) + 1 + jsonBytes(session.invocations[key]) + (mappingCount-- > 1 ? 1 : 0);
            delete session.invocations[key];
        };
        for (const [key, fingerprint] of mappings) {
            if (size <= lowWater)
                break;
            // The newest mapping of an entry that stays is never dropped alone, so a later record still finds its entry.
            if (newest.get(fingerprint) !== key || !(fingerprint in session.entries))
                dropMapping(key);
        }
        const mapped = new Map();
        for (const [key, fingerprint] of mappings)
            mapped.set(fingerprint, [...(mapped.get(fingerprint) ?? []), key]);
        const droppable = entries.filter(([key]) => !kept.has(key)).sort((a, b) => a[1].updated_at - b[1].updated_at || byKey(a[0], b[0]));
        for (const [key, entry] of droppable) {
            if (size <= lowWater)
                break;
            size -= jsonBytes(key) + 1 + jsonBytes(entry) + (entryCount-- > 1 ? 1 : 0);
            delete session.entries[key];
            for (const mapping of mapped.get(key) ?? [])
                if (mapping in session.invocations)
                    dropMapping(mapping);
        }
    }
    raw = `${JSON.stringify(state)}\n`;
    if (Buffer.byteLength(raw) > cap)
        unsafe();
    return raw;
}
function writeState(state, target, directory, currentKey) {
    const now = Date.now();
    prune(state, now);
    const raw = pruneLoopGuardStateToBytes(state, currentKey, now);
    const temporary = (0, node_path_1.join)(directory, `.state-${process.pid}-${(0, node_crypto_1.randomBytes)(8).toString('hex')}.tmp`);
    let fd = -1;
    try {
        fd = (0, node_fs_1.openSync)(temporary, node_fs_1.constants.O_WRONLY | node_fs_1.constants.O_CREAT | node_fs_1.constants.O_EXCL | (node_fs_1.constants.O_NOFOLLOW || 0), 0o600);
        if (isWin32() && !windowsPlainFile(fd, temporary))
            unsafe();
        (0, node_fs_1.writeFileSync)(fd, raw, 'utf8');
        (0, node_fs_1.closeSync)(fd);
        fd = -1;
        (0, node_fs_1.renameSync)(temporary, target);
    }
    finally {
        if (fd >= 0)
            (0, node_fs_1.closeSync)(fd);
        try {
            if ((0, node_fs_1.existsSync)(temporary))
                (0, node_fs_1.unlinkSync)(temporary);
        }
        catch { /* best effort cleanup */ }
    }
}
function sessionKey(state, operation) {
    return keyedHash(state.secret, ['session', operation.sessionId || 'workspace-session', operation.agentId || 'credential-agent', operation.harness]);
}
function getSession(state, operation, now) {
    const key = sessionKey(state, operation);
    const existing = state.sessions[key];
    if (existing)
        return existing;
    const session = { work_epoch: 0, instruction_epoch: 0, updated_at: now, entries: {}, invocations: {} };
    state.sessions[key] = session;
    return session;
}
function operationKind(operation) {
    if (!operation.readOnly)
        return 'mutation';
    const tool = (0, hook_tool_policy_1.normalizeHookToolName)(operation.toolName);
    const command = (0, hook_tool_policy_1.hookToolCommand)({ tool_name: operation.toolName, tool_input: operation.toolInput }).toLowerCase();
    // Claude Code's Monitor is a watch by definition and is re-armed when it expires: a repeat is
    // refused only after it came back unchanged twice, never on the first re-arm.
    if (tool === 'monitor'
        || /(?:^|[_:.-])(?:status|poll|wait|watch|health)(?:$|[_:.-])/.test(tool)
        || /\b(?:status|poll|health|wait|watch)\b/.test(command))
        return 'poll';
    if (/(?:^|[_:.-])(?:test|check|audit|verify|lint|typecheck)(?:$|[_:.-])/.test(tool)
        || /\b(?:test|check|audit|verify|lint|typecheck)\b/.test(command))
        return 'verification';
    return 'read';
}
function operationIdentity(state, session, operation) {
    return keyedHash(state.secret, [
        'operation',
        operation.harness,
        operation.agentId || 'credential-agent',
        (0, hook_tool_policy_1.normalizeHookToolName)(operation.toolName) || 'tool',
        canonical(operation.toolInput ?? null),
        session.work_epoch,
        session.instruction_epoch,
    ]);
}
/** The same fields as operationIdentity with every byte of the tool input, or null when the bounded digest gave none. */
function fullOperationIdentity(state, session, operation) {
    return loopGuardFullDigest(state.secret, [
        'operation-full-v1',
        operation.harness,
        operation.agentId || 'credential-agent',
        (0, hook_tool_policy_1.normalizeHookToolName)(operation.toolName) || 'tool',
        operation.toolInput ?? null,
        session.work_epoch,
        session.instruction_epoch,
    ]);
}
function refusedEntry(entry) {
    if (!entry || !entry.outcome)
        return null;
    const threshold = entry.kind === 'poll' || entry.outcome === 'failure' ? 2 : 1;
    return entry.unchanged_count >= threshold ? entry : null;
}
const cutMark = (cut) => cut.slice(0, 16);
/** The entry keyed by the cut fingerprint itself, and every full-value entry of a call with that cut form. */
function sameCutEntries(session, cut) {
    const mark = cutMark(cut);
    return Object.keys(session.entries).sort(byKey)
        .filter((key) => key === cut || session.entries[key].cut === mark)
        .map((key) => session.entries[key]);
}
/**
 * The cut fingerprint kept one entry for every call of a cut form. Its run of equal outcomes is never longer than the sum of
 * the runs of the split entries that end on the same outcome and result, and its kind is one of theirs, so this refuses
 * whenever that one entry would have, and sometimes more often.
 */
function cutFormRefusal(entries) {
    const anyNotPoll = entries.some((entry) => entry.kind !== 'poll');
    const runs = new Map();
    for (const entry of entries) {
        if (!entry.outcome)
            continue;
        const value = `${entry.outcome}:${entry.result_hash ?? ''}`;
        const run = runs.get(value);
        if (!run)
            runs.set(value, { count: entry.unchanged_count, newest: entry });
        else {
            run.count += entry.unchanged_count;
            if (entry.updated_at >= run.newest.updated_at)
                run.newest = entry;
        }
    }
    for (const run of runs.values()) {
        const threshold = run.newest.outcome === 'success' && anyNotPoll ? 1 : 2;
        if (run.count >= threshold)
            return run.newest;
    }
    return null;
}
const SAFE_TOOL_LABEL = /^[A-Za-z0-9_.:-]{1,64}$/;
/** The tool name only, never its input. Anything that is not a plain name reads as "call". */
function toolLabel(toolName) {
    return typeof toolName === 'string' && SAFE_TOOL_LABEL.test(toolName) ? `${toolName} call` : 'call';
}
function denial(entry, toolName) {
    const call = toolLabel(toolName);
    return entry.outcome === 'success'
        ? `Marrow loop guard: you already ran this exact ${call} in this session and nothing has changed since, so it was not run again. Use the earlier result. If an edit just failed, re-read only the lines you need (Read with offset and limit). Receipt: ${entry.receipt}.`
        : `Marrow loop guard: this exact ${call} already failed in this session and nothing has changed since, so it was not run again. Change something before you try again. Receipt: ${entry.receipt}.`;
}
function consultSessionLoopGuard(operation, options = {}) {
    return withStateLock(options.home, () => {
        const now = options.now ?? Date.now();
        const loaded = readState(options.home);
        const session = getSession(loaded.state, operation, now);
        const full = fullOperationIdentity(loaded.state, session, operation);
        const cut = operationIdentity(loaded.state, session, operation);
        const fingerprint = full ?? cut;
        const kind = operationKind(operation);
        // A fully hashed call is judged on its own entry while every call of its cut form was fully hashed. Once one was not (a
        // bound, an error, an overrun, or state written before full hashing), every call of that form gets the cut answer or a
        // stricter one.
        const opaque = Object.prototype.hasOwnProperty.call(session.entries, cut);
        const refusal = full && !opaque ? refusedEntry(session.entries[full]) : cutFormRefusal(sameCutEntries(session, cut));
        if (refusal) {
            return { allow: false, receipt: refusal.receipt, reason: denial(refusal, operation.toolName), fingerprint };
        }
        const existing = session.entries[fingerprint];
        if (existing) {
            existing.attempts += 1;
            existing.updated_at = now;
        }
        else {
            const receipt = `lgr_${keyedHash(loaded.state.secret, ['receipt', fingerprint]).slice(0, 24)}`;
            session.entries[fingerprint] = {
                fingerprint,
                kind,
                outcome: null,
                result_hash: null,
                unchanged_count: 0,
                attempts: 1,
                updated_at: now,
                receipt,
                ...(full ? { cut: cutMark(cut) } : {}),
            };
        }
        session.updated_at = now;
        if (operation.invocationId) {
            session.invocations[keyedHash(loaded.state.secret, ['invocation', operation.invocationId])] = fingerprint;
        }
        writeState(loaded.state, loaded.target, loaded.directory, sessionKey(loaded.state, operation));
        return { allow: true, receipt: session.entries[fingerprint].receipt, fingerprint };
    });
}
function recordSessionLoopOutcome(operation, success, result, options = {}) {
    withStateLock(options.home, () => {
        const now = options.now ?? Date.now();
        const loaded = readState(options.home);
        const session = getSession(loaded.state, operation, now);
        const invocationKey = operation.invocationId
            ? keyedHash(loaded.state.secret, ['invocation', operation.invocationId])
            : null;
        const mapped = invocationKey && session.invocations[invocationKey] ? session.invocations[invocationKey] : null;
        let fingerprint = mapped;
        if (!fingerprint) {
            const full = fullOperationIdentity(loaded.state, session, operation);
            const cut = operationIdentity(loaded.state, session, operation);
            fingerprint = full && session.entries[full] ? full : cut;
            // No full fingerprint now, a fully hashed entry of this cut form exists, and no invocation says which: keep the
            // outcome on the cut form, which from then on gets the cut answer or a stricter one, rather than lose it.
            if (!full && !session.entries[cut] && sameCutEntries(session, cut).length > 0) {
                session.entries[cut] = {
                    fingerprint: cut,
                    kind: operationKind(operation),
                    outcome: null,
                    result_hash: null,
                    unchanged_count: 0,
                    attempts: 1,
                    updated_at: now,
                    receipt: `lgr_${keyedHash(loaded.state.secret, ['receipt', cut]).slice(0, 24)}`,
                };
            }
        }
        const entry = session.entries[fingerprint];
        if (!entry)
            return;
        const outcome = success ? 'success' : 'failure';
        // The result keeps the cut form: results that differ only past it read as unchanged, the stricter side.
        const resultHash = keyedHash(loaded.state.secret, ['result', canonical(result ?? null)]);
        entry.unchanged_count = entry.outcome === outcome && entry.result_hash === resultHash
            ? entry.unchanged_count + 1
            : 1;
        entry.outcome = outcome;
        entry.result_hash = resultHash;
        entry.updated_at = now;
        session.updated_at = now;
        if (!operation.readOnly && success) {
            session.work_epoch += 1;
            session.entries = {};
            session.invocations = {};
        }
        writeState(loaded.state, loaded.target, loaded.directory, sessionKey(loaded.state, operation));
    });
}
function advanceSessionInstructionEpoch(operation, options = {}) {
    withStateLock(options.home, () => {
        const now = options.now ?? Date.now();
        const loaded = readState(options.home);
        const session = getSession(loaded.state, operation, now);
        session.instruction_epoch += 1;
        session.entries = {};
        session.invocations = {};
        session.updated_at = now;
        writeState(loaded.state, loaded.target, loaded.directory, sessionKey(loaded.state, operation));
    });
}
function clearSessionLoopGuard(operation, options = {}) {
    withStateLock(options.home, () => {
        const loaded = readState(options.home);
        delete loaded.state.sessions[sessionKey(loaded.state, operation)];
        writeState(loaded.state, loaded.target, loaded.directory, null);
    });
}
function sessionLoopGuardPath(home = (0, node_os_1.homedir)()) {
    return paths(home).target;
}
function sessionLoopGuardEnabled(autoHook, localControlEnabled) {
    return autoHook !== 'false' && localControlEnabled;
}
function runSessionLoopGuardSelfTest() {
    const root = (0, node_fs_1.mkdtempSync)((0, node_path_1.join)((0, node_os_1.tmpdir)(), 'marrow-loop-guard-self-test-'));
    const operation = {
        sessionId: 'self-test-session',
        agentId: 'self-test-agent',
        harness: 'self-test',
        toolName: 'Bash',
        toolInput: { command: 'npm test' },
        readOnly: true,
    };
    try {
        const first = consultSessionLoopGuard(operation, { home: root });
        recordSessionLoopOutcome(operation, true, { status: 'passed' }, { home: root });
        const repeat = consultSessionLoopGuard(operation, { home: root });
        if (!first.allow || repeat.allow)
            throw new Error('repeat denial was not enforced');
        const mutation = {
            ...operation,
            toolName: 'Edit',
            toolInput: { patch_hash: 'self-test' },
            readOnly: false,
        };
        if (!consultSessionLoopGuard(mutation, { home: root }).allow)
            throw new Error('mutation was unexpectedly denied');
        recordSessionLoopOutcome(mutation, true, { changed: true }, { home: root });
        if (!consultSessionLoopGuard(operation, { home: root }).allow)
            throw new Error('mutation did not advance the work epoch');
        if (sessionLoopGuardEnabled('true', false))
            throw new Error('owner-disabled loop guard did not bypass');
        return {
            pass: true,
            isolated: true,
            live_hook_observed: false,
            repeat_denied: true,
            mutation_reset: true,
            owner_disabled_bypass: true,
        };
    }
    finally {
        (0, node_fs_1.rmSync)(root, { recursive: true, force: true });
    }
}
