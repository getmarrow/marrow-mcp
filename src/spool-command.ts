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
export function lifecycleSpoolCommandOutcome(
  status: LifecycleSpoolStatus,
  drain: boolean,
  quarantine?: DeadLetterQuarantineSummary,
): LifecycleSpoolCommandOutcome {
  const currentNamespaceOk = drain ? status.state === 'clear' : status.state !== 'attention_required';
  const exitCode = status.state === 'attention_required'
    ? 2
    : drain && status.state !== 'clear'
      ? 1
      : 0;
  return {
    output: {
      ok: currentNamespaceOk,
      scope: 'current_credential_namespace',
      legacy_namespace_debt: status.other_namespaces.state === 'attention_required',
      lifecycle_spool: status,
      ...(quarantine ? {
        quarantined_files: quarantine.quarantined_files,
        quarantined_events: quarantine.quarantined_events,
        quarantine_dir: quarantine.quarantine_dir,
        skipped_files: quarantine.skipped_files,
      } : {}),
    },
    exitCode,
  };
}
