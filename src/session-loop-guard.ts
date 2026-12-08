import { createHmac, randomBytes } from 'node:crypto';
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
  type Stats,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { hookToolCommand, normalizeHookToolName } from './hook-tool-policy';
import { ensureWindowsPrivateState, realWindowsDeps, verifyWindowsPrivateState, type WinEnsure, type WinEnsureOk } from './win-private-state';

const STATE_VERSION = 1;
const STATE_DIRECTORY = 'session-loop-guard';
const STATE_FILENAME = 'state.json';
const STATE_MAX_BYTES = 256 * 1024;
const STATE_LOW_WATER_BYTES = 192 * 1024;
const LOOP_FLOOR = 3;
const STATE_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_SESSIONS = 64;
const MAX_ENTRIES_PER_SESSION = 256;

type LoopOutcome = 'success' | 'failure';
type LoopKind = 'poll' | 'verification' | 'read' | 'mutation';

type LoopEntry = {
  fingerprint: string;
  kind: LoopKind;
  outcome: LoopOutcome | null;
  result_hash: string | null;
  unchanged_count: number;
  attempts: number;
  updated_at: number;
  receipt: string;
  /**
   * Set on an entry keyed by the full-value fingerprint: the first 16 hex of the cut fingerprint of the same call (short, so
   * the state keeps as many entries; a shared prefix only puts more entries in a cut form's group, the stricter side).
   */
  cut?: string;
};

type SessionState = {
  work_epoch: number;
  instruction_epoch: number;
  updated_at: number;
  entries: Record<string, LoopEntry>;
  invocations: Record<string, string>;
};

type GuardState = {
  version: 1;
  secret: string;
  sessions: Record<string, SessionState>;
};

export type LoopGuardOperation = {
  sessionId?: string;
  agentId?: string;
  harness: string;
  toolName?: string;
  toolInput?: unknown;
  invocationId?: string;
  readOnly: boolean;
};

export type LoopGuardDecision = {
  allow: boolean;
  receipt: string;
  reason?: string;
  fingerprint: string;
};

export class UnsafeLoopGuardStateError extends Error {
  constructor() {
    super('Local Marrow session loop-guard state is unsafe or invalid. Repair ~/.marrow/session-loop-guard before retrying.');
    this.name = 'UnsafeLoopGuardStateError';
  }
}

function unsafe(): never { throw new UnsafeLoopGuardStateError(); }

function uid(): number | null {
  return typeof process.getuid === 'function' ? process.getuid() : null;
}

function owned(stat: Stats): boolean {
  const current = uid();
  return current != null && stat.uid === current;
}

function exactPrivate(stat: Stats, mode: number): boolean {
  return owned(stat) && !stat.isSymbolicLink() && (stat.mode & 0o777) === mode;
}

function canonical(value: unknown, depth = 0): unknown {
  if (depth > 8) return '[depth]';
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : String(value);
  if (typeof value === 'string') return value.slice(0, 16_384);
  if (Array.isArray(value)) return value.slice(0, 128).map((item) => canonical(item, depth + 1));
  if (value && typeof value === 'object') {
    const source = value as Record<string, unknown>;
    return Object.fromEntries(Object.keys(source).sort().slice(0, 128).map((key) => [key.slice(0, 128), canonical(source[key], depth + 1)]));
  }
  return String(value).slice(0, 256);
}

function keyedHash(secret: string, value: unknown): string {
  return createHmac('sha256', Buffer.from(secret, 'base64url'))
    .update(JSON.stringify(canonical(value)))
    .digest('hex');
}

type DigestLimits = { maxBytes: number; maxNodes: number; maxDepth: number; maxMs: number };

/**
 * Bounds of the full-value fingerprint. The hook reads at most 4 MiB of input, so a real call stays far inside them. A bound
 * reached, any error, or a digest that took longer than maxMs gives no full fingerprint: the call is then judged on its cut
 * form with the answer the cut fingerprint gave, or a stricter one, and never passed for it.
 */
export const LOOP_GUARD_DIGEST_LIMITS: Readonly<DigestLimits> = Object.freeze({
  maxBytes: 128 * 1024 * 1024,
  maxNodes: 1_000_000,
  maxDepth: 256,
  maxMs: 250,
});

let digestLimits: Readonly<DigestLimits> = LOOP_GUARD_DIGEST_LIMITS;

/** Tests only: run with other digest bounds (a negative maxMs makes every digest overrun). */
export function withLoopGuardDigestLimits<T>(limits: Partial<DigestLimits>, run: () => T): T {
  const previous = digestLimits;
  digestLimits = Object.freeze({ ...previous, ...limits });
  try {
    return run();
  } finally {
    digestLimits = previous;
  }
}

class DigestBoundReached extends Error {}

const DIGEST_BUFFER_BYTES = 64 * 1024;
/** UTF-16 code units per update of a long string: 1 MiB of input. */
const DIGEST_STRING_CHUNK = 512 * 1024;

/**
 * HMAC over every code unit of the value, streamed, or null at a bound. The encoding is one-to-one: every value starts with
 * a type tag, strings and keys carry their length and are fed as UTF-16LE code units (a NUL, a lone surrogate and every other
 * unit stay apart), arrays and objects carry their count, and object keys are sorted. The first byte is 0xff, which never
 * starts the JSON text the cut fingerprints hash, so a full fingerprint never equals a cut one.
 */
export function loopGuardFullDigest(secret: string, value: unknown): string | null {
  const limits = digestLimits;
  const started = Date.now();
  try {
    const hmac = createHmac('sha256', Buffer.from(secret, 'base64url'));
    const buffer = Buffer.allocUnsafe(DIGEST_BUFFER_BYTES);
    let used = 0;
    let fed = 0;
    let nodes = 0;
    const check = (): void => {
      if (fed > limits.maxBytes || nodes > limits.maxNodes || Date.now() - started > limits.maxMs) throw new DigestBoundReached();
    };
    const flush = (): void => {
      if (used > 0) hmac.update(buffer.subarray(0, used));
      used = 0;
      check();
    };
    const reserve = (bytes: number): void => {
      fed += bytes;
      if (used + bytes > buffer.length) flush();
    };
    const tag = (byte: number): void => {
      reserve(1);
      buffer[used++] = byte;
    };
    const size = (count: number): void => {
      reserve(8);
      buffer.writeDoubleBE(count, used);
      used += 8;
    };
    const text = (value: string): void => {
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
    const walk = (node: unknown, depth: number): void => {
      nodes += 1;
      if (depth > limits.maxDepth) throw new DigestBoundReached();
      if ((nodes & 0xfff) === 0) check();
      if (node === null) return tag(0x4e);
      if (node === undefined) return tag(0x55);
      if (node === true) return tag(0x54);
      if (node === false) return tag(0x46);
      if (typeof node === 'number') {
        tag(0x44);
        return text(String(node));
      }
      if (typeof node === 'string') {
        tag(0x53);
        return text(node);
      }
      if (Array.isArray(node)) {
        if (nodes + node.length > limits.maxNodes) throw new DigestBoundReached();
        tag(0x41);
        size(node.length);
        for (let index = 0; index < node.length; index += 1) walk(node[index], depth + 1);
        return;
      }
      if (typeof node === 'object') {
        const source = node as Record<string, unknown>;
        const keys = Object.keys(source);
        if (nodes + keys.length > limits.maxNodes) throw new DigestBoundReached();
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
  } catch {
    return null;
  }
}

function paths(home = homedir()): { marrow: string; directory: string; target: string } {
  const marrow = join(home, '.marrow');
  const directory = join(marrow, STATE_DIRECTORY);
  return { marrow, directory, target: join(directory, STATE_FILENAME) };
}

// ---- Windows (3.9.106 spec, part A2). Chosen only by the real process.platform. ----------------------
// Mode bits and uid mean nothing on Windows, so the private-state proof is src/win-private-state.ts.
// The ACL query (it starts PowerShell) runs BEFORE the state lock is taken, never while it is held;
// inside the lock only the cheap structural half runs. The platform and the proof are one injectable
// set: production uses process.platform and the real proof; a test passes its own through
// withLoopGuardPlatform(). There is no env switch.
export interface LoopGuardPlatform {
  platform: NodeJS.Platform;
  ensure(home: string): WinEnsure;
  verify(home: string, proof: WinEnsureOk): boolean;
}
let injectedPlatform: LoopGuardPlatform | null = null;

export function withLoopGuardPlatform<T>(injected: LoopGuardPlatform, run: () => T): T {
  const previous = injectedPlatform;
  injectedPlatform = injected;
  let later = false;
  try {
    const result = run();
    if (result && typeof (result as { then?: unknown }).then === 'function') {
      later = true;
      return (result as unknown as Promise<unknown>).finally(() => { injectedPlatform = previous; }) as unknown as T;
    }
    return result;
  } finally {
    if (!later) injectedPlatform = previous;
  }
}

function isWin32(): boolean {
  return (injectedPlatform ? injectedPlatform.platform : process.platform) === 'win32';
}

type WindowsProven = { paths: ReturnType<typeof paths>; proof: WinEnsureOk };
// Set while this process holds the state lock, after the lock-time structural check passed.
let lockScoped: { home: string; paths: ReturnType<typeof paths> } | null = null;

/** The ACL proof. Refuses to run while the lock is held: no PowerShell spawn inside the lock. */
function proveWindows(home: string): WindowsProven {
  if (lockScoped) return unsafe();
  let result: WinEnsure;
  try {
    result = injectedPlatform ? injectedPlatform.ensure(home) : ensureWindowsPrivateState(home, realWindowsDeps());
  } catch { return unsafe(); }
  if (!result.ok) return unsafe();
  return { paths: { marrow: result.marrow, directory: result.directory, target: result.target }, proof: result };
}

function verifyWindows(home: string, proof: WinEnsureOk): boolean {
  try {
    return injectedPlatform ? injectedPlatform.verify(home, proof) : verifyWindowsPrivateState(home, proof, realWindowsDeps());
  } catch { return false; }
}

function ensureDirectoriesWindows(home: string): ReturnType<typeof paths> {
  const held = lockScoped;
  return held && held.home === home ? held.paths : proveWindows(home).paths;
}

/** A plain file reached through no link, not hard-linked, and the same object before and after open (no O_NOFOLLOW on Windows). */
function windowsPlainFile(fd: number | null, path: string): boolean {
  const byPath = lstatSync(path, { bigint: true });
  if (!byPath.isFile() || byPath.isSymbolicLink() || byPath.nlink !== 1n) return false;
  if (fd === null) return true;
  const opened = fstatSync(fd, { bigint: true });
  return opened.isFile() && opened.nlink === 1n && opened.dev === byPath.dev && opened.ino === byPath.ino;
}

function withStateLockWindows<T>(home: string | undefined, callback: () => T): T {
  const resolved = home ?? homedir();
  const proven = proveWindows(resolved);
  const lock = join(proven.paths.directory, '.state.lock');
  let fd = -1;
  let openedIno: bigint | null = null;
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try {
      fd = openSync(lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW || 0), 0o600);
      if (!windowsPlainFile(fd, lock)) { closeSync(fd); fd = -1; return unsafe(); }
      openedIno = fstatSync(fd, { bigint: true }).ino;
      break;
    } catch (error) {
      if (fd >= 0) { try { closeSync(fd); } catch { /* already unsafe */ } fd = -1; }
      if (error instanceof UnsafeLoopGuardStateError) throw error;
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') return unsafe();
      let stat;
      try { stat = lstatSync(lock, { bigint: true }); } catch (gone) {
        if ((gone as NodeJS.ErrnoException).code === 'ENOENT') continue;
        return unsafe();
      }
      // The holder unlinked the lock while we read it: Linux reports 0 links for a plain file in the middle of its unlink.
      // Nothing is left at the path, so this is the ENOENT case above: the next bounded attempt. A hard link (2 or more),
      // a link or a folder at the path stays unsafe, whatever its link count.
      if (stat.isFile() && !stat.isSymbolicLink() && stat.nlink === 0n) continue;
      if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n) return unsafe();
      if (Date.now() - Number(stat.mtimeMs) > 30_000) {
        try {
          unlinkSync(lock);
        } catch (unlinkError) {
          if ((unlinkError as NodeJS.ErrnoException).code !== 'ENOENT') throw unlinkError;
        }
        continue;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    }
  }
  if (fd < 0) return unsafe();
  try {
    // Holding the lock: only the structural half and the folder identity of the proof above.
    if (!verifyWindows(resolved, proven.proof)) return unsafe();
    lockScoped = { home: resolved, paths: proven.paths };
    return callback();
  } finally {
    lockScoped = null;
    closeSync(fd);
    try {
      if (openedIno !== null && lstatSync(lock, { bigint: true }).ino === openedIno) unlinkSync(lock);
    } catch { /* a stopped process leaves a bounded stale lock */ }
  }
}

function readStateWindows(home: string): { state: GuardState; target: string; directory: string } {
  const { target, directory } = ensureDirectoriesWindows(home);
  let stat;
  try { stat = lstatSync(target, { bigint: true }); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { state: emptyState(), target, directory };
    return unsafe();
  }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n || stat.size < 2n || stat.size > BigInt(STATE_MAX_BYTES)) return unsafe();
  let fd = -1;
  try {
    fd = openSync(target, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
    const opened = fstatSync(fd, { bigint: true });
    if (!opened.isFile() || opened.nlink !== 1n || opened.dev !== stat.dev || opened.ino !== stat.ino) return unsafe();
    const raw = readFileSync(fd, 'utf8');
    if (Buffer.byteLength(raw) > STATE_MAX_BYTES) return unsafe();
    return { state: validateState(JSON.parse(raw)), target, directory };
  } catch (error) {
    if (error instanceof UnsafeLoopGuardStateError) throw error;
    return unsafe();
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}

function mkdirIgnoreExist(dir: string): void {
  try {
    mkdirSync(dir, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
  }
}

function ensureDirectories(home = homedir()): ReturnType<typeof paths> {
  if (isWin32()) return ensureDirectoriesWindows(home);
  const result = paths(home);
  if (!existsSync(result.marrow)) mkdirIgnoreExist(result.marrow);
  const marrowStat = lstatSync(result.marrow);
  if (!marrowStat.isDirectory() || marrowStat.isSymbolicLink() || !owned(marrowStat) || (marrowStat.mode & 0o022) !== 0) unsafe();
  if (!existsSync(result.directory)) mkdirIgnoreExist(result.directory);
  const directoryStat = lstatSync(result.directory);
  if (!directoryStat.isDirectory() || !exactPrivate(directoryStat, 0o700)) unsafe();
  return result;
}

function withStateLock<T>(home: string | undefined, callback: () => T): T {
  if (isWin32()) return withStateLockWindows(home, callback);
  const { directory } = ensureDirectories(home);
  const lock = join(directory, '.state.lock');
  let fd = -1;
  let openedIno: number | null = null;
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try {
      fd = openSync(lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW || 0), 0o600);
      const opened = fstatSync(fd);
      if (!opened.isFile() || !exactPrivate(opened, 0o600)) return unsafe();
      openedIno = opened.ino;
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') return unsafe();
      let stat: Stats;
      try {
        stat = lstatSync(lock);
      } catch (statError) {
        // The holder released the lock between our EEXIST and this lstat: take the next bounded attempt. Any other error escapes as before.
        if ((statError as NodeJS.ErrnoException).code === 'ENOENT') continue;
        throw statError;
      }
      if (!stat.isFile() || !exactPrivate(stat, 0o600)) return unsafe();
      if (Date.now() - stat.mtimeMs > 30_000) {
        try {
          unlinkSync(lock);
        } catch (unlinkError) {
          if ((unlinkError as NodeJS.ErrnoException).code !== 'ENOENT') throw unlinkError;
        }
        continue;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    }
  }
  if (fd < 0) return unsafe();
  try {
    return callback();
  } finally {
    closeSync(fd);
    try {
      if (openedIno !== null && lstatSync(lock).ino === openedIno) unlinkSync(lock);
    } catch { /* a stopped process leaves a bounded stale lock */ }
  }
}

function emptyState(): GuardState {
  return { version: STATE_VERSION, secret: randomBytes(32).toString('base64url'), sessions: {} };
}

function validEntry(value: unknown): value is LoopEntry {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const entry = value as LoopEntry;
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

function validateState(value: unknown): GuardState {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return unsafe();
  const state = value as GuardState;
  if (state.version !== STATE_VERSION || !/^[A-Za-z0-9_-]{43}$/.test(state.secret) || !state.sessions || typeof state.sessions !== 'object' || Array.isArray(state.sessions)) unsafe();
  const sessions = Object.entries(state.sessions);
  if (sessions.length > MAX_SESSIONS || sessions.some(([key]) => !/^[a-f0-9]{64}$/.test(key))) unsafe();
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
      || Object.entries(session.entries).some(([key, entry]) => !/^[a-f0-9]{64}$/.test(key) || !validEntry(entry))) unsafe();
  }
  return state;
}

function readState(home = homedir()): { state: GuardState; target: string; directory: string } {
  if (isWin32()) return readStateWindows(home);
  const { target, directory } = ensureDirectories(home);
  if (!existsSync(target)) return { state: emptyState(), target, directory };
  const stat = lstatSync(target);
  if (!stat.isFile() || !exactPrivate(stat, 0o600) || stat.size < 2 || stat.size > STATE_MAX_BYTES) return unsafe();
  let fd = -1;
  try {
    fd = openSync(target, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.ino !== stat.ino || !exactPrivate(opened, 0o600)) return unsafe();
    const raw = readFileSync(fd, 'utf8');
    if (Buffer.byteLength(raw) > STATE_MAX_BYTES) return unsafe();
    return { state: validateState(JSON.parse(raw)), target, directory };
  } catch (error) {
    if (error instanceof UnsafeLoopGuardStateError) throw error;
    return unsafe();
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}

function prune(state: GuardState, now: number): void {
  for (const [sessionKey, session] of Object.entries(state.sessions)) {
    if (now - session.updated_at > STATE_TTL_MS) delete state.sessions[sessionKey];
    else for (const [key, entry] of Object.entries(session.entries)) {
      if (now - entry.updated_at > STATE_TTL_MS) delete session.entries[key];
    }
  }
  const sessions = Object.entries(state.sessions).sort((a, b) => b[1].updated_at - a[1].updated_at);
  for (const [key] of sessions.slice(MAX_SESSIONS)) delete state.sessions[key];
  for (const session of Object.values(state.sessions)) {
    const entries = Object.entries(session.entries).sort((a, b) => b[1].updated_at - a[1].updated_at);
    for (const [key] of entries.slice(MAX_ENTRIES_PER_SESSION)) delete session.entries[key];
    const liveFingerprints = new Set(Object.keys(session.entries));
    for (const [key, fingerprint] of Object.entries(session.invocations)) {
      if (!liveFingerprints.has(fingerprint)) delete session.invocations[key];
    }
    for (const key of Object.keys(session.invocations).slice(0, Math.max(0, Object.keys(session.invocations).length - MAX_ENTRIES_PER_SESSION))) {
      delete session.invocations[key];
    }
  }
}

const byKey = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const jsonBytes = (value: unknown): number => Buffer.byteLength(JSON.stringify(value));

/**
 * Only over the cap: drop the oldest loop-guard entries of OTHER sessions (oldest session first, clamped to `now`,
 * never below LOOP_FLOOR entries and one mapping per kept entry) until the state is under the low-water mark. An entry
 * stamped after `now` (a backward clock step) stays on top of the floor and is never dropped here; master's TTL rule
 * removes it once the clock has passed it. The current session, the secret and the version are never touched.
 * Returns the serialized state, or fails closed as before.
 */
export function pruneLoopGuardStateToBytes(state: GuardState, currentKey: string | null, now: number, cap = STATE_MAX_BYTES, lowWater = STATE_LOW_WATER_BYTES): string {
  let raw = `${JSON.stringify(state)}\n`;
  let size = Buffer.byteLength(raw);
  if (size <= cap) return raw;
  const others = Object.entries(state.sessions)
    .filter(([key]) => key !== currentKey)
    .sort((a, b) => Math.min(a[1].updated_at, now) - Math.min(b[1].updated_at, now) || byKey(a[0], b[0]));
  for (const [, session] of others) {
    if (size <= lowWater) break;
    const entries = Object.entries(session.entries).sort((a, b) => b[1].updated_at - a[1].updated_at || byKey(a[0], b[0]));
    let floor = 0;
    const kept = new Set(entries.filter(([, entry]) => entry.updated_at > now || floor++ < LOOP_FLOOR).map(([key]) => key));
    const mappings = Object.entries(session.invocations);
    const newest = new Map(mappings.map(([key, fingerprint]) => [fingerprint, key]));
    // An item leaves with its key and one comma; the last item of an object has no comma.
    let entryCount = entries.length;
    let mappingCount = mappings.length;
    const dropMapping = (key: string): void => {
      size -= jsonBytes(key) + 1 + jsonBytes(session.invocations[key]) + (mappingCount-- > 1 ? 1 : 0);
      delete session.invocations[key];
    };
    for (const [key, fingerprint] of mappings) {
      if (size <= lowWater) break;
      // The newest mapping of an entry that stays is never dropped alone, so a later record still finds its entry.
      if (newest.get(fingerprint) !== key || !(fingerprint in session.entries)) dropMapping(key);
    }
    const mapped = new Map<string, string[]>();
    for (const [key, fingerprint] of mappings) mapped.set(fingerprint, [...(mapped.get(fingerprint) ?? []), key]);
    const droppable = entries.filter(([key]) => !kept.has(key)).sort((a, b) => a[1].updated_at - b[1].updated_at || byKey(a[0], b[0]));
    for (const [key, entry] of droppable) {
      if (size <= lowWater) break;
      size -= jsonBytes(key) + 1 + jsonBytes(entry) + (entryCount-- > 1 ? 1 : 0);
      delete session.entries[key];
      for (const mapping of mapped.get(key) ?? []) if (mapping in session.invocations) dropMapping(mapping);
    }
  }
  raw = `${JSON.stringify(state)}\n`;
  if (Buffer.byteLength(raw) > cap) unsafe();
  return raw;
}

function writeState(state: GuardState, target: string, directory: string, currentKey: string | null): void {
  const now = Date.now();
  prune(state, now);
  const raw = pruneLoopGuardStateToBytes(state, currentKey, now);
  const temporary = join(directory, `.state-${process.pid}-${randomBytes(8).toString('hex')}.tmp`);
  let fd = -1;
  try {
    fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW || 0), 0o600);
    if (isWin32() && !windowsPlainFile(fd, temporary)) unsafe();
    writeFileSync(fd, raw, 'utf8');
    closeSync(fd);
    fd = -1;
    renameSync(temporary, target);
  } finally {
    if (fd >= 0) closeSync(fd);
    try { if (existsSync(temporary)) unlinkSync(temporary); } catch { /* best effort cleanup */ }
  }
}

function sessionKey(state: GuardState, operation: Pick<LoopGuardOperation, 'sessionId' | 'agentId' | 'harness'>): string {
  return keyedHash(state.secret, ['session', operation.sessionId || 'workspace-session', operation.agentId || 'credential-agent', operation.harness]);
}

function getSession(state: GuardState, operation: Pick<LoopGuardOperation, 'sessionId' | 'agentId' | 'harness'>, now: number): SessionState {
  const key = sessionKey(state, operation);
  const existing = state.sessions[key];
  if (existing) return existing;
  const session: SessionState = { work_epoch: 0, instruction_epoch: 0, updated_at: now, entries: {}, invocations: {} };
  state.sessions[key] = session;
  return session;
}

function operationKind(operation: LoopGuardOperation): LoopKind {
  if (!operation.readOnly) return 'mutation';
  const tool = normalizeHookToolName(operation.toolName);
  const command = hookToolCommand({ tool_name: operation.toolName, tool_input: operation.toolInput }).toLowerCase();
  // Claude Code's Monitor is a watch by definition and is re-armed when it expires: a repeat is
  // refused only after it came back unchanged twice, never on the first re-arm.
  if (tool === 'monitor'
    || /(?:^|[_:.-])(?:status|poll|wait|watch|health)(?:$|[_:.-])/.test(tool)
    || /\b(?:status|poll|health|wait|watch)\b/.test(command)) return 'poll';
  if (/(?:^|[_:.-])(?:test|check|audit|verify|lint|typecheck)(?:$|[_:.-])/.test(tool)
    || /\b(?:test|check|audit|verify|lint|typecheck)\b/.test(command)) return 'verification';
  return 'read';
}

function operationIdentity(state: GuardState, session: SessionState, operation: LoopGuardOperation): string {
  return keyedHash(state.secret, [
    'operation',
    operation.harness,
    operation.agentId || 'credential-agent',
    normalizeHookToolName(operation.toolName) || 'tool',
    canonical(operation.toolInput ?? null),
    session.work_epoch,
    session.instruction_epoch,
  ]);
}

/** The same fields as operationIdentity with every byte of the tool input, or null when the bounded digest gave none. */
function fullOperationIdentity(state: GuardState, session: SessionState, operation: LoopGuardOperation): string | null {
  return loopGuardFullDigest(state.secret, [
    'operation-full-v1',
    operation.harness,
    operation.agentId || 'credential-agent',
    normalizeHookToolName(operation.toolName) || 'tool',
    operation.toolInput ?? null,
    session.work_epoch,
    session.instruction_epoch,
  ]);
}

function refusedEntry(entry: LoopEntry | undefined): LoopEntry | null {
  if (!entry || !entry.outcome) return null;
  const threshold = entry.kind === 'poll' || entry.outcome === 'failure' ? 2 : 1;
  return entry.unchanged_count >= threshold ? entry : null;
}

const cutMark = (cut: string): string => cut.slice(0, 16);

/** The entry keyed by the cut fingerprint itself, and every full-value entry of a call with that cut form. */
function sameCutEntries(session: SessionState, cut: string): LoopEntry[] {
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
function cutFormRefusal(entries: LoopEntry[]): LoopEntry | null {
  const anyNotPoll = entries.some((entry) => entry.kind !== 'poll');
  const runs = new Map<string, { count: number; newest: LoopEntry }>();
  for (const entry of entries) {
    if (!entry.outcome) continue;
    const value = `${entry.outcome}:${entry.result_hash ?? ''}`;
    const run = runs.get(value);
    if (!run) runs.set(value, { count: entry.unchanged_count, newest: entry });
    else {
      run.count += entry.unchanged_count;
      if (entry.updated_at >= run.newest.updated_at) run.newest = entry;
    }
  }
  for (const run of runs.values()) {
    const threshold = run.newest.outcome === 'success' && anyNotPoll ? 1 : 2;
    if (run.count >= threshold) return run.newest;
  }
  return null;
}

const SAFE_TOOL_LABEL = /^[A-Za-z0-9_.:-]{1,64}$/;

/** The tool name only, never its input. Anything that is not a plain name reads as "call". */
function toolLabel(toolName: unknown): string {
  return typeof toolName === 'string' && SAFE_TOOL_LABEL.test(toolName) ? `${toolName} call` : 'call';
}

function denial(entry: LoopEntry, toolName: unknown): string {
  const call = toolLabel(toolName);
  return entry.outcome === 'success'
    ? `Marrow loop guard: you already ran this exact ${call} in this session and nothing has changed since, so it was not run again. Use the earlier result. If an edit just failed, re-read only the lines you need (Read with offset and limit). Receipt: ${entry.receipt}.`
    : `Marrow loop guard: this exact ${call} already failed in this session and nothing has changed since, so it was not run again. Change something before you try again. Receipt: ${entry.receipt}.`;
}

export function consultSessionLoopGuard(operation: LoopGuardOperation, options: { home?: string; now?: number } = {}): LoopGuardDecision {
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
    } else {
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

export function recordSessionLoopOutcome(
  operation: LoopGuardOperation,
  success: boolean,
  result: unknown,
  options: { home?: string; now?: number } = {},
): void {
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
    if (!entry) return;
    const outcome: LoopOutcome = success ? 'success' : 'failure';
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

export function advanceSessionInstructionEpoch(
  operation: Pick<LoopGuardOperation, 'sessionId' | 'agentId' | 'harness'>,
  options: { home?: string; now?: number } = {},
): void {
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

export function clearSessionLoopGuard(
  operation: Pick<LoopGuardOperation, 'sessionId' | 'agentId' | 'harness'>,
  options: { home?: string } = {},
): void {
  withStateLock(options.home, () => {
    const loaded = readState(options.home);
    delete loaded.state.sessions[sessionKey(loaded.state, operation)];
    writeState(loaded.state, loaded.target, loaded.directory, null);
  });
}

export function sessionLoopGuardPath(home = homedir()): string {
  return paths(home).target;
}

export function sessionLoopGuardEnabled(autoHook: unknown, localControlEnabled: boolean): boolean {
  return autoHook !== 'false' && localControlEnabled;
}

export function runSessionLoopGuardSelfTest(): {
  pass: true;
  isolated: true;
  live_hook_observed: false;
  repeat_denied: true;
  mutation_reset: true;
  owner_disabled_bypass: true;
} {
  const root = mkdtempSync(join(tmpdir(), 'marrow-loop-guard-self-test-'));
  const operation: LoopGuardOperation = {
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
    if (!first.allow || repeat.allow) throw new Error('repeat denial was not enforced');
    const mutation: LoopGuardOperation = {
      ...operation,
      toolName: 'Edit',
      toolInput: { patch_hash: 'self-test' },
      readOnly: false,
    };
    if (!consultSessionLoopGuard(mutation, { home: root }).allow) throw new Error('mutation was unexpectedly denied');
    recordSessionLoopOutcome(mutation, true, { changed: true }, { home: root });
    if (!consultSessionLoopGuard(operation, { home: root }).allow) throw new Error('mutation did not advance the work epoch');
    if (sessionLoopGuardEnabled('true', false)) throw new Error('owner-disabled loop guard did not bypass');
    return {
      pass: true,
      isolated: true,
      live_hook_observed: false,
      repeat_denied: true,
      mutation_reset: true,
      owner_disabled_bypass: true,
    };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
