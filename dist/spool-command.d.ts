import type { DeadLetterQuarantineSummary, LifecycleSpoolStatus } from './lifecycle-spool';
export type LifecycleSpoolCommandOutcome = {
    output: {
        ok: boolean;
        scope: 'current_credential_namespace';
        legacy_namespace_debt: boolean;
        lifecycle_spool: LifecycleSpoolStatus;
        quarantined_files?: number;
        quarantined_events?: number;
        quarantine_dir?: string | null;
        skipped_files?: number;
    };
    exitCode: 0 | 1 | 2;
};
/**
 * Maps spool state to the public CLI contract without conflating the active
 * credential namespace with isolated legacy files that this identity cannot
 * safely authenticate, replay, or claim.
 */
export declare function lifecycleSpoolCommandOutcome(status: LifecycleSpoolStatus, drain: boolean, quarantine?: DeadLetterQuarantineSummary): LifecycleSpoolCommandOutcome;
