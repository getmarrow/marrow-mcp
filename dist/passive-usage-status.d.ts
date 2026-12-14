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
export declare function classifyPassiveUsageReason(reason: string): PassiveUsageCaptureStatusKind;
/**
 * Reads the sanitized local passive-usage capture diagnostics snapshot.
 * Never returns paths, prompts, tokens, or credentials.
 */
export declare function readPassiveUsageStatus(homeDir?: string): PassiveUsageStatusSnapshot | null;
export declare function compactPassiveUsageStatus(snapshot: PassiveUsageStatusSnapshot): CompactPassiveUsageStatus;
/**
 * Records a lightweight, non-sensitive local status entry for a passive usage
 * capture attempt so silent drops (e.g. `transcript_path_rejected`) surface in
 * `marrow_agent_status`. Never stores prompts, paths, or secrets.
 */
export declare function recordPassiveUsageStatus(input: {
    harness: string;
    status: PassiveUsageCaptureStatusKind;
    reason: string;
    usagesSubmitted?: number;
    homeDir?: string;
}): void;
