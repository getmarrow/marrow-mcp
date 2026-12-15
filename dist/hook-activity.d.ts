import { NATIVE_HOOK_ACTIVITY } from './host-capability';
/**
 * Compact, owner-only local record (~/.marrow/hook-activity.json, 0600, never a symlink)
 * of which native hook stages have recently executed on this host.
 *
 * Strictly labeled `client_self_reported` in host_capability: records only stage names
 * and ISO timestamps (zero prompts, paths, arguments, or credentials), and NEVER
 * certifies enforcement or coverage.
 */
export type NativeHookActivityStage = (typeof NATIVE_HOOK_ACTIVITY)[number];
export declare const HOOK_ACTIVITY_TTL_MS: number;
/**
 * Records that a keyed native hook stage executed on this host.
 * Only writes when `~/.marrow` already exists as an owned private directory
 * (never creates `~/.marrow` in keyless or isolated dry-run environments).
 */
export declare function recordLocalHookActivity(input: {
    host: string;
    stage: NativeHookActivityStage;
    homeDir?: string;
    now?: Date;
}): void;
/**
 * Reads recently observed client-self-reported native hook activity for a host.
 * Returns [] when no verified local state exists or when the host is generic/unknown.
 */
export declare function readLocalHookActivity(host: string, options?: {
    homeDir?: string;
    nowMs?: number;
}): NativeHookActivityStage[];
