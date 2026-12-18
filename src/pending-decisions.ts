import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  type Stats,
} from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { marrowCommit } from './index';
import { MarrowRequestError } from './request-reliability';
import { isDegradedGateReceiptId } from './runtime-contract';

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
export const MAX_PENDING_DECISIONS = 128;
export const MAX_COMMIT_RETRIES = 64;
export const PENDING_DECISION_TTL_MS = 30 * 60 * 1000;
export const COMMIT_RETRY_TTL_MS = 2 * 60 * 60 * 1000;
const MAX_RETRY_ATTEMPTS = 3;
const RETRY_BACKOFF_MS = [5_000, 30_000, 120_000] as const;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/;
const HEX_HASH = /^[a-f0-9]{16,64}$/;

export interface PendingDecisionScope {
  apiKey: string;
  baseUrl: string;
  agentId?: string;
  home?: string;
}

export interface PendingDecisionRecord {
  id: string;
  key_ref: string;
  decision_id: string;
  gate_receipt_id: string | null;
  agent_id: string | null;
  session_id: string;
  tool_use_id: string | null;
  correlation: string;
  action_hash: string;
  action: string;
  target: string;
  action_type: string;
  proof_required: boolean;
  proof_fields: string[];
  created_at: number;
}

export interface PendingCommitRetryRecord {
  id: string;
  key_ref: string;
  decision_id: string;
  gate_receipt_id: string | null;
  agent_id: string | null;
  session_id: string;
  success: boolean;
  outcome: string;
  created_at: number;
  attempts: number;
  next_at: number;
}

interface PendingDecisionState {
  version: 1;
  pending: PendingDecisionRecord[];
  retries: PendingCommitRetryRecord[];
}

function keyRefFor(scope: PendingDecisionScope): string {
  return createHash('sha256')
    .update(`${scope.baseUrl}|${scope.apiKey}|${scope.agentId || 'account'}`)
    .digest('hex')
    .slice(0, 32);
}

function owned(stat: Stats): boolean {
  const current = typeof process.getuid === 'function' ? process.getuid() : null;
  return current == null || stat.uid === current;
}

function exactPrivate(stat: Stats, mode: number): boolean {
  return owned(stat) && !stat.isSymbolicLink() && (stat.mode & 0o777) === mode;
}

function statePaths(home = process.env.HOME || homedir()): { home: string; marrow: string; directory: string; target: string; lock: string } {
  const marrow = join(home, '.marrow');
  const directory = join(marrow, STATE_DIR);
  return {
    home,
    marrow,
    directory,
    target: join(directory, STATE_FILE),
    lock: join(directory, LOCK_FILE),
  };
}

function safeHome(home: string): boolean {
  try {
    const stat = lstatSync(home);
    if (!stat.isDirectory() || stat.isSymbolicLink()) return false;
    if ((stat.mode & 0o002) !== 0 && (stat.mode & 0o1000) === 0) return false;
    return true;
  } catch {
    return false;
  }
}

function ensureDirectories(home?: string): ReturnType<typeof statePaths> | null {
  const p = statePaths(home);
  if (!safeHome(p.home)) return null;
  try {
    if (!existsSync(p.marrow)) mkdirSync(p.marrow, { mode: 0o700 });
    const marrowStat = lstatSync(p.marrow);
    if (!marrowStat.isDirectory() || marrowStat.isSymbolicLink() || !owned(marrowStat) || (marrowStat.mode & 0o022) !== 0) return null;
    if (!existsSync(p.directory)) mkdirSync(p.directory, { mode: 0o700 });
    const dirStat = lstatSync(p.directory);
    if (!dirStat.isDirectory() || !exactPrivate(dirStat, 0o700)) return null;
    return p;
  } catch {
    return null;
  }
}

function withLock<T>(home: string | undefined, callback: (paths: ReturnType<typeof statePaths>) => T): T | null {
  const p = ensureDirectories(home);
  if (!p) return null;
  let fd = -1;
  let openedIno: number | null = null;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    try {
      fd = openSync(p.lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW || 0), 0o600);
      const opened = fstatSync(fd);
      if (!opened.isFile() || !exactPrivate(opened, 0o600)) {
        closeSync(fd);
        return null;
      }
      openedIno = opened.ino;
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') return null;
      let stat: Stats;
      try { stat = lstatSync(p.lock); } catch { continue; }
      if (!stat.isFile() || !exactPrivate(stat, 0o600)) return null;
      if (Date.now() - stat.mtimeMs > 10_000) {
        try { unlinkSync(p.lock); } catch { /* another process removed it */ }
        continue;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    }
  }
  if (fd < 0) return null;
  try {
    return callback(p);
  } finally {
    closeSync(fd);
    try {
      if (openedIno !== null && lstatSync(p.lock).ino === openedIno) unlinkSync(p.lock);
    } catch { /* best effort */ }
  }
}

function emptyState(): PendingDecisionState {
  return { version: STATE_VERSION, pending: [], retries: [] };
}

function bounded(text: unknown, limit: number): string {
  return String(text ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, limit);
}

function validPending(value: unknown, now: number): value is PendingDecisionRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const r = value as PendingDecisionRecord;
  return typeof r.id === 'string' && /^pd_[a-f0-9]{16,32}$/.test(r.id)
    && typeof r.key_ref === 'string' && HEX_HASH.test(r.key_ref)
    && typeof r.decision_id === 'string' && SAFE_ID.test(r.decision_id)
    && (r.gate_receipt_id === null || (typeof r.gate_receipt_id === 'string' && SAFE_ID.test(r.gate_receipt_id) && !isDegradedGateReceiptId(r.gate_receipt_id)))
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
    && now - r.created_at <= PENDING_DECISION_TTL_MS;
}

function validRetry(value: unknown, now: number): value is PendingCommitRetryRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const r = value as PendingCommitRetryRecord;
  return typeof r.id === 'string' && /^pr_[a-f0-9]{16,32}$/.test(r.id)
    && typeof r.key_ref === 'string' && HEX_HASH.test(r.key_ref)
    && typeof r.decision_id === 'string' && SAFE_ID.test(r.decision_id)
    && (r.gate_receipt_id === null || (typeof r.gate_receipt_id === 'string' && SAFE_ID.test(r.gate_receipt_id) && !isDegradedGateReceiptId(r.gate_receipt_id)))
    && (r.agent_id === null || (typeof r.agent_id === 'string' && r.agent_id.length <= 128))
    && typeof r.session_id === 'string' && r.session_id.length > 0 && r.session_id.length <= 256
    && typeof r.success === 'boolean'
    && typeof r.outcome === 'string' && r.outcome.length > 0 && r.outcome.length <= 500
    && typeof r.created_at === 'number' && Number.isFinite(r.created_at)
    && now - r.created_at <= COMMIT_RETRY_TTL_MS
    && typeof r.attempts === 'number' && Number.isSafeInteger(r.attempts) && r.attempts >= 0 && r.attempts < MAX_RETRY_ATTEMPTS
    && typeof r.next_at === 'number' && Number.isFinite(r.next_at);
}

function readStateLocked(target: string, now: number): PendingDecisionState {
  if (!existsSync(target)) return emptyState();
  try {
    const fd = openSync(target, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
    let raw: unknown;
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || !exactPrivate(stat, 0o600) || stat.size === 0 || stat.size > STATE_MAX_BYTES) {
        return emptyState();
      }
      raw = JSON.parse(readFileSync(fd, 'utf8'));
    } finally {
      closeSync(fd);
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return emptyState();
    const parsed = raw as Partial<PendingDecisionState>;
    if (parsed.version !== STATE_VERSION) return emptyState();
    const pending = Array.isArray(parsed.pending)
      ? parsed.pending.filter((item): item is PendingDecisionRecord => validPending(item, now)).slice(-MAX_PENDING_DECISIONS)
      : [];
    const retries = Array.isArray(parsed.retries)
      ? parsed.retries.filter((item): item is PendingCommitRetryRecord => validRetry(item, now)).slice(-MAX_COMMIT_RETRIES)
      : [];
    return { version: STATE_VERSION, pending, retries };
  } catch {
    return emptyState();
  }
}

function writeStateLocked(target: string, state: PendingDecisionState): void {
  const pruned: PendingDecisionState = {
    version: STATE_VERSION,
    pending: state.pending.slice(-MAX_PENDING_DECISIONS),
    retries: state.retries.slice(-MAX_COMMIT_RETRIES),
  };
  const payload = JSON.stringify(pruned);
  if (Buffer.byteLength(payload, 'utf8') > STATE_MAX_BYTES) return;
  const tmp = `${target}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  try {
    writeFileSync(tmp, payload, { mode: 0o600, flag: 'wx' });
    chmodSync(tmp, 0o600);
    renameSync(tmp, target);
    chmodSync(target, 0o600);
  } catch {
    try { unlinkSync(tmp); } catch { /* already moved or absent */ }
  }
}

/**
 * Records a durable decision_id received on an allowed/warned PreToolUse call
 * so PostToolUse / PostToolUseFailure can commit its terminal outcome.
 */
export function recordPendingDecision(
  scope: PendingDecisionScope,
  input: {
    decisionId: string;
    gateReceiptId: string | null;
    sessionId: string;
    toolUseId: string | null;
    correlation: string;
    actionHash: string;
    action: string;
    target: string;
    actionType: string;
    proofRequired?: boolean;
    proofFields?: string[];
    now?: number;
  },
): boolean {
  if (!scope.apiKey || !SAFE_ID.test(input.decisionId) || !input.sessionId.trim()) return false;
  const now = input.now ?? Date.now();
  const keyRef = keyRefFor(scope);
  const gateReceiptId = input.gateReceiptId && SAFE_ID.test(input.gateReceiptId) && !isDegradedGateReceiptId(input.gateReceiptId)
    ? input.gateReceiptId
    : null;
  const proofFields = Array.isArray(input.proofFields)
    ? input.proofFields.filter((f): f is string => typeof f === 'string' && f.trim().length > 0).slice(0, 16).map((f) => bounded(f, 64))
    : [];
  const record: PendingDecisionRecord = {
    id: `pd_${randomBytes(12).toString('hex')}`,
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
    if (state.pending.length > MAX_PENDING_DECISIONS) {
      state.pending = state.pending.slice(-MAX_PENDING_DECISIONS);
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
export function takePendingDecision(
  scope: PendingDecisionScope,
  query: {
    sessionId: string;
    toolUseId: string | null;
    correlation: string;
    actionHash: string;
    now?: number;
  },
): PendingDecisionRecord | null {
  if (!scope.apiKey || !query.sessionId) return null;
  const p0 = statePaths(scope.home);
  if (!existsSync(p0.target)) return null;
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
    if (idx < 0) return null;
    const [matched] = state.pending.splice(idx, 1);
    writeStateLocked(p.target, state);
    return matched;
  });
}

export function isRetryableCommitError(error: unknown): boolean {
  if (error instanceof MarrowRequestError) {
    if (error.retryable) return true;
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

export function enqueuePendingCommitRetry(
  scope: PendingDecisionScope,
  input: {
    decisionId: string;
    gateReceiptId: string | null;
    sessionId: string;
    success: boolean;
    outcome: string;
    now?: number;
  },
): boolean {
  if (!scope.apiKey || !SAFE_ID.test(input.decisionId)) return false;
  const now = input.now ?? Date.now();
  const keyRef = keyRefFor(scope);
  const gateReceiptId = input.gateReceiptId && SAFE_ID.test(input.gateReceiptId) && !isDegradedGateReceiptId(input.gateReceiptId)
    ? input.gateReceiptId
    : null;
  const record: PendingCommitRetryRecord = {
    id: `pr_${randomBytes(12).toString('hex')}`,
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
    if (state.retries.length > MAX_COMMIT_RETRIES) {
      state.retries = state.retries.slice(-MAX_COMMIT_RETRIES);
    }
    writeStateLocked(p.target, state);
    return true;
  });
  return saved === true;
}

export function buildPendingOutcomeText(record: PendingDecisionRecord, success: boolean, harness: string): string {
  const verb = success ? 'completed' : 'failed';
  const receipt = record.gate_receipt_id ? ` (gate receipt ${record.gate_receipt_id})` : '';
  return bounded(`${record.action} ${verb} in ${harness}${receipt}.`, 480);
}

export function buildPendingProofHandoffText(record: PendingDecisionRecord): string {
  const receipt = record.gate_receipt_id ? `gate_receipt_id ${record.gate_receipt_id}, ` : '';
  const fields = record.proof_fields.length ? record.proof_fields.join(', ') : 'the required fields';
  return bounded(
    `Marrow allowed this action under decision_id ${record.decision_id} (${receipt}proof required). Close it with marrow_commit: decision_id ${record.decision_id}, ${receipt}the real success and outcome, and proof with ${fields}.`,
    560,
  );
}

/**
 * Commits a matched pending decision's terminal outcome within a strict timeout.
 * On transient failure, spools it in the local retry queue and never throws.
 */
export async function commitPendingDecisionOutcome(
  scope: PendingDecisionScope,
  record: PendingDecisionRecord,
  input: {
    success: boolean;
    harness: string;
    timeoutMs?: number;
  },
): Promise<{ committed: boolean; spooled: boolean; observedUnverified?: boolean }> {
  const outcome = buildPendingOutcomeText(record, input.success, input.harness);
  const timeoutMs = typeof input.timeoutMs === 'number' && Number.isFinite(input.timeoutMs) && input.timeoutMs > 0
    ? Math.min(3_000, Math.max(150, Math.round(input.timeoutMs)))
    : 1_500;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new DOMException('Timed out', 'AbortError')), timeoutMs);
  timer.unref?.();
  const gateReceiptId = record.gate_receipt_id && !isDegradedGateReceiptId(record.gate_receipt_id) ? record.gate_receipt_id : null;
  try {
    const result = await marrowCommit(
      scope.apiKey,
      scope.baseUrl,
      {
        decision_id: record.decision_id,
        success: input.success,
        outcome,
        ...(gateReceiptId ? { gate_receipt_id: gateReceiptId } : {}),
        auto_gate: false,
      },
      record.session_id,
      record.agent_id || scope.agentId,
      controller.signal,
    );
    if (result?.committed === true) {
      return { committed: true, spooled: false };
    }
    if (result?.outcome_state === 'observed_unverified') {
      return { committed: false, spooled: false, observedUnverified: true };
    }
    return { committed: false, spooled: false };
  } catch (error) {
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
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Opportunistically flushes due spooled pending-decision commits (bounded by limit & budgetMs).
 */
export async function flushPendingCommitRetries(
  scope: PendingDecisionScope,
  limit = 2,
  budgetMs = 1_500,
): Promise<number> {
  if (!scope.apiKey || limit <= 0 || budgetMs <= 0) return 0;
  const p0 = statePaths(scope.home);
  if (!existsSync(p0.target)) return 0;
  const now = Date.now();
  const keyRef = keyRefFor(scope);
  const due = withLock(scope.home, (p) => {
    const state = readStateLocked(p.target, now);
    const picked: PendingCommitRetryRecord[] = [];
    const remaining: PendingCommitRetryRecord[] = [];
    for (const item of state.retries) {
      if (picked.length < limit && item.key_ref === keyRef && item.next_at <= now) {
        picked.push(item);
      } else {
        remaining.push(item);
      }
    }
    if (picked.length > 0) {
      state.retries = remaining;
      writeStateLocked(p.target, state);
    }
    return picked;
  });
  if (!due || due.length === 0) return 0;

  const deadline = Date.now() + budgetMs;
  let flushed = 0;
  const requeue: PendingCommitRetryRecord[] = [];
  for (const item of due) {
    const rem = deadline - Date.now();
    if (rem < 150) {
      requeue.push(item);
      continue;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new DOMException('Timed out', 'AbortError')), rem);
    timer.unref?.();
    const retryGateReceiptId = item.gate_receipt_id && !isDegradedGateReceiptId(item.gate_receipt_id) ? item.gate_receipt_id : null;
    try {
      const result = await marrowCommit(
        scope.apiKey,
        scope.baseUrl,
        {
          decision_id: item.decision_id,
          success: item.success,
          outcome: item.outcome,
          ...(retryGateReceiptId ? { gate_receipt_id: retryGateReceiptId } : {}),
          auto_gate: false,
        },
        item.session_id,
        item.agent_id || scope.agentId,
        controller.signal,
      );
      if (result?.committed === true) {
        flushed += 1;
      }
      // Terminal `observed_unverified` and non-resumable `committed: false` are dropped from the retry queue.
    } catch (error) {
      if (isRetryableCommitError(error) && item.attempts + 1 < MAX_RETRY_ATTEMPTS) {
        const nextAttempts = item.attempts + 1;
        const backoff = RETRY_BACKOFF_MS[Math.min(nextAttempts, RETRY_BACKOFF_MS.length - 1)];
        requeue.push({ ...item, attempts: nextAttempts, next_at: Date.now() + backoff });
      }
    } finally {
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
