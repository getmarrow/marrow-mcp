import { createHash } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { NATIVE_HOOK_ACTIVITY } from './host-capability';
import { readPassiveUsageStatus } from './passive-usage-status';

/**
 * Compact, owner-only local record (~/.marrow/hook-activity.json, 0600, never a symlink)
 * of which native hook stages have recently executed on this host.
 *
 * Strictly labeled `client_self_reported` in host_capability: records only stage names
 * and ISO timestamps (zero prompts, paths, arguments, or credentials), and NEVER
 * certifies enforcement or coverage.
 */

export type NativeHookActivityStage = (typeof NATIVE_HOOK_ACTIVITY)[number];

const VALID_STAGES = new Set<string>(NATIVE_HOOK_ACTIVITY);
const HOST_RE = /^[a-z0-9_-]{1,32}$/;
const MAX_FILE_BYTES = 8_192;
const MAX_HOSTS = 16;
export const HOOK_ACTIVITY_TTL_MS = 24 * 60 * 60 * 1000;

interface HookActivitySnapshot {
  version: 1;
  hosts: Record<string, Record<string, string>>;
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

function activityFilePath(homeDir?: string, createParent = false): string | null {
  const home = resolve(homeDir || process.env.HOME || homedir());
  const parent = join(home, '.marrow');
  try {
    const homeStat = lstatSync(home);
    if (homeStat.isSymbolicLink() || !homeStat.isDirectory()) return null;
    if ((homeStat.mode & 0o002) !== 0 && (homeStat.mode & 0o1000) === 0) return null;
    if (createParent) {
      try { mkdirSync(parent, { mode: 0o700 }); } catch { /* validated below */ }
    }
    if (!ownedPrivatePath(parent, true)) return null;
    return join(parent, 'hook-activity.json');
  } catch {
    return null;
  }
}

function sanitizeHost(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().toLowerCase();
  return HOST_RE.test(trimmed) ? trimmed : null;
}

function sanitizeIso(value: unknown, nowMs: number): string | null {
  if (typeof value !== 'string' || value.length > 40 || !/^\d{4}-\d{2}-\d{2}T/.test(value)) return null;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return null;
  if (nowMs - parsed > HOOK_ACTIVITY_TTL_MS || parsed - nowMs > 5 * 60 * 1000) return null;
  return new Date(parsed).toISOString();
}

function readSnapshot(file: string, nowMs: number): HookActivitySnapshot {
  const empty: HookActivitySnapshot = { version: 1, hosts: {} };
  try {
    if (!ownedPrivatePath(file, false)) return empty;
    const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK ?? 0));
    let raw: unknown;
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.size === 0 || stat.size > MAX_FILE_BYTES) return empty;
      if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) return empty;
      if (stat.mode & 0o022) return empty;
      raw = JSON.parse(readFileSync(fd, 'utf8'));
    } finally {
      closeSync(fd);
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return empty;
    const parsed = raw as Record<string, unknown>;
    if (parsed.version !== 1 || !parsed.hosts || typeof parsed.hosts !== 'object' || Array.isArray(parsed.hosts)) return empty;
    const hosts: Record<string, Record<string, string>> = {};
    for (const [hostKey, rawStages] of Object.entries(parsed.hosts as Record<string, unknown>).slice(0, MAX_HOSTS)) {
      const host = sanitizeHost(hostKey);
      if (!host || !rawStages || typeof rawStages !== 'object' || Array.isArray(rawStages)) continue;
      const stages: Record<string, string> = {};
      for (const [stage, rawIso] of Object.entries(rawStages as Record<string, unknown>)) {
        if (!VALID_STAGES.has(stage)) continue;
        const iso = sanitizeIso(rawIso, nowMs);
        if (iso) stages[stage] = iso;
      }
      if (Object.keys(stages).length > 0) hosts[host] = stages;
    }
    return { version: 1, hosts };
  } catch {
    return empty;
  }
}

/**
 * Records that a keyed native hook stage executed on this host.
 * Only writes when `~/.marrow` already exists as an owned private directory
 * (never creates `~/.marrow` in keyless or isolated dry-run environments).
 */
export function recordLocalHookActivity(input: {
  host: string;
  stage: NativeHookActivityStage;
  homeDir?: string;
  now?: Date;
}): void {
  const host = sanitizeHost(input.host);
  if (!host || !VALID_STAGES.has(input.stage)) return;
  const file = activityFilePath(input.homeDir, false);
  if (!file) return;
  const nowDate = input.now ?? new Date();
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const snapshot = readSnapshot(file, nowMs);
  const existing = snapshot.hosts[host] || {};
  // Throttle identical stage rewrites within 60 seconds to avoid unnecessary disk churn.
  const priorIso = existing[input.stage];
  if (priorIso && nowMs - Date.parse(priorIso) < 60_000) return;

  snapshot.hosts[host] = { ...existing, [input.stage]: nowIso };
  const hostKeys = Object.keys(snapshot.hosts);
  if (hostKeys.length > MAX_HOSTS) {
    for (const drop of hostKeys.slice(0, hostKeys.length - MAX_HOSTS)) {
      delete snapshot.hosts[drop];
    }
  }
  const serialized = JSON.stringify(snapshot);
  if (Buffer.byteLength(serialized, 'utf8') > MAX_FILE_BYTES) return;
  const suffix = createHash('sha256').update(`${process.pid}:${nowMs}:${Math.random()}`).digest('hex').slice(0, 8);
  const tmp = `${file}.${process.pid}.${suffix}.tmp`;
  try {
    writeFileSync(tmp, serialized, { mode: 0o600, flag: 'wx' });
    chmodSync(tmp, 0o600);
    try {
      const targetStat = lstatSync(file);
      if (targetStat.isSymbolicLink() || !targetStat.isFile()) return;
      if (typeof process.getuid === 'function' && targetStat.uid !== process.getuid()) return;
    } catch (error) {
      const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
      if (code !== 'ENOENT') return;
    }
    renameSync(tmp, file);
    chmodSync(file, 0o600);
  } catch {
    /* Best effort telemetry only. */
  } finally {
    try { unlinkSync(tmp); } catch { /* already moved or absent */ }
  }
}

/**
 * Reads recently observed client-self-reported native hook activity for a host.
 * Returns [] when no verified local state exists or when the host is generic/unknown.
 */
export function readLocalHookActivity(host: string, options: { homeDir?: string; nowMs?: number } = {}): NativeHookActivityStage[] {
  const normalizedHost = sanitizeHost(host);
  if (!normalizedHost || normalizedHost === 'mcp-client') return [];
  const nowMs = options.nowMs ?? Date.now();
  const stages = new Set<NativeHookActivityStage>();

  const file = activityFilePath(options.homeDir, false);
  if (file) {
    const snapshot = readSnapshot(file, nowMs);
    const hostStages = snapshot.hosts[normalizedHost];
    if (hostStages) {
      for (const stage of Object.keys(hostStages)) {
        if (VALID_STAGES.has(stage)) stages.add(stage as NativeHookActivityStage);
      }
    }
  }

  // Fallback signal: recent passive-usage capture for this host proves the Stop hook ran.
  const usageStatus = readPassiveUsageStatus(options.homeDir);
  const usageEntry = usageStatus?.harnesses[normalizedHost];
  if (usageEntry && sanitizeIso(usageEntry.updated_at, nowMs)) {
    stages.add('native_hooks:session_end');
  }

  return NATIVE_HOOK_ACTIVITY.filter((stage) => stages.has(stage));
}
