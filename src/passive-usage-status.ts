import { chmodSync, constants, closeSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

export type PassiveUsageCaptureStatusKind = 'ok' | 'no_delta' | 'skipped' | 'rejected';

export interface PassiveUsageHarnessStatus {
  harness: string;
  status: PassiveUsageCaptureStatusKind;
  reason: string;
  updated_at: string;
  usages_submitted: number;
}

export interface PassiveUsageStatusSnapshot {
  version: 1;
  updated_at: string;
  harnesses: Record<string, PassiveUsageHarnessStatus>;
}

export interface CompactPassiveUsageStatus {
  updated_at: string;
  harnesses: Record<string, {
    status: PassiveUsageCaptureStatusKind;
    reason: string;
    updated_at: string;
    usages_submitted?: number;
  }>;
}

const HARNESS_RE = /^[a-z0-9_-]{1,32}$/;
const REASON_RE = /^[a-z0-9_:-]{1,64}$/;
const VALID_STATUSES = new Set<PassiveUsageCaptureStatusKind>(['ok', 'no_delta', 'skipped', 'rejected']);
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

export function classifyPassiveUsageReason(reason: string): PassiveUsageCaptureStatusKind {
  if (reason === 'observed_delta') return 'ok';
  if (NO_DELTA_REASONS.has(reason)) return 'no_delta';
  if (SKIPPED_REASONS.has(reason)) return 'skipped';
  return 'rejected';
}

function ownedPrivatePath(path: string, directory: boolean): boolean {
  try {
    const s = lstatSync(path);
    return !s.isSymbolicLink()
      && (directory ? s.isDirectory() : s.isFile())
      && (typeof process.getuid !== 'function' || s.uid === process.getuid())
      && !(s.mode & 0o022);
  } catch {
    return false;
  }
}

function statusFilePath(homeDir?: string, createParent = false): string | null {
  const home = resolve(homeDir || process.env.HOME || homedir());
  const parent = join(home, '.marrow');
  try {
    const homeStat = lstatSync(home);
    if (homeStat.isSymbolicLink() || !homeStat.isDirectory()) return null;
    if ((homeStat.mode & 0o002) !== 0 && (homeStat.mode & 0o1000) === 0) return null;
    if (createParent) {
      try { mkdirSync(parent, { mode: 0o700 }); } catch { /* validate existing directory below */ }
    }
    if (!ownedPrivatePath(parent, true)) return null;
    return join(parent, 'passive-usage-status.json');
  } catch {
    return null;
  }
}

function sanitizeHarness(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().toLowerCase();
  return HARNESS_RE.test(trimmed) ? trimmed : null;
}

function sanitizeReason(value: unknown): string {
  if (typeof value !== 'string') return 'unknown';
  const trimmed = value.trim().toLowerCase();
  return REASON_RE.test(trimmed) ? trimmed : 'unknown';
}

function sanitizeIso(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 40 || !/^\d{4}-\d{2}-\d{2}T/.test(value)) return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
}

/**
 * Reads the sanitized local passive-usage capture diagnostics snapshot.
 * Never returns paths, prompts, tokens, or credentials.
 */
export function readPassiveUsageStatus(homeDir?: string): PassiveUsageStatusSnapshot | null {
  const file = statusFilePath(homeDir, false);
  if (!file) return null;
  try {
    if (!ownedPrivatePath(file, false)) return null;
    const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | (constants.O_NONBLOCK ?? 0));
    let raw: unknown;
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.size === 0 || stat.size > MAX_STATUS_BYTES) return null;
      if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) return null;
      if (stat.mode & 0o022) return null;
      raw = JSON.parse(readFileSync(fd, 'utf8'));
    } finally {
      closeSync(fd);
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const parsed = raw as Record<string, unknown>;
    if (parsed.version !== 1) return null;
    const updatedAt = sanitizeIso(parsed.updated_at);
    if (!updatedAt) return null;
    const rawHarnesses = parsed.harnesses;
    if (!rawHarnesses || typeof rawHarnesses !== 'object' || Array.isArray(rawHarnesses)) return null;

    const harnesses: Record<string, PassiveUsageHarnessStatus> = {};
    for (const [key, entry] of Object.entries(rawHarnesses as Record<string, unknown>).slice(0, MAX_HARNESS_ENTRIES)) {
      const harness = sanitizeHarness(key);
      if (!harness || !entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const item = entry as Record<string, unknown>;
      const status = typeof item.status === 'string' && VALID_STATUSES.has(item.status as PassiveUsageCaptureStatusKind)
        ? item.status as PassiveUsageCaptureStatusKind
        : null;
      const entryUpdatedAt = sanitizeIso(item.updated_at);
      if (!status || !entryUpdatedAt) continue;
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
    if (Object.keys(harnesses).length === 0) return null;
    return { version: 1, updated_at: updatedAt, harnesses };
  } catch {
    return null;
  }
}

export function compactPassiveUsageStatus(snapshot: PassiveUsageStatusSnapshot): CompactPassiveUsageStatus {
  const harnesses: CompactPassiveUsageStatus['harnesses'] = {};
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
export function recordPassiveUsageStatus(input: {
  harness: string;
  status: PassiveUsageCaptureStatusKind;
  reason: string;
  usagesSubmitted?: number;
  homeDir?: string;
}): void {
  const harness = sanitizeHarness(input.harness);
  if (!harness || !VALID_STATUSES.has(input.status)) return;
  const file = statusFilePath(input.homeDir, true);
  if (!file) return;
  const nowIso = new Date().toISOString();
  const reason = sanitizeReason(input.reason);
  const usagesSubmitted = typeof input.usagesSubmitted === 'number' && Number.isSafeInteger(input.usagesSubmitted) && input.usagesSubmitted >= 0
    ? input.usagesSubmitted
    : 0;

  const existing = readPassiveUsageStatus(input.homeDir);
  const harnesses: Record<string, PassiveUsageHarnessStatus> = existing ? { ...existing.harnesses } : {};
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
  const snapshot: PassiveUsageStatusSnapshot = {
    version: 1,
    updated_at: nowIso,
    harnesses: Object.fromEntries(entries),
  };

  const salt = createHash('sha256').update(`${process.pid}:${Date.now()}:${Math.random()}`).digest('hex').slice(0, 8);
  const temporary = `${file}.${process.pid}.${salt}.tmp`;
  try {
    writeFileSync(temporary, JSON.stringify(snapshot), { mode: 0o600, flag: 'wx' });
    chmodSync(temporary, 0o600);
    try {
      const targetStat = lstatSync(file);
      if (targetStat.isSymbolicLink() || !targetStat.isFile()) return;
      if (typeof process.getuid === 'function' && targetStat.uid !== process.getuid()) return;
    } catch (error) {
      const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
      if (code !== 'ENOENT') return;
    }
    renameSync(temporary, file);
    chmodSync(file, 0o600);
  } catch {
    /* Best effort diagnostics only. */
  } finally {
    try { unlinkSync(temporary); } catch { /* already moved or gone */ }
  }
}
