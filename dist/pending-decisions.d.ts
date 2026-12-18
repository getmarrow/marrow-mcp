export declare const MAX_PENDING_DECISIONS = 128;
export declare const MAX_COMMIT_RETRIES = 64;
export declare const PENDING_DECISION_TTL_MS: number;
export declare const COMMIT_RETRY_TTL_MS: number;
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
/**
 * Records a durable decision_id received on an allowed/warned PreToolUse call
 * so PostToolUse / PostToolUseFailure can commit its terminal outcome.
 */
export declare function recordPendingDecision(scope: PendingDecisionScope, input: {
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
}): boolean;
/**
 * Atomically finds and removes one matching pending decision for this PostToolUse call.
 * Matches exact tool_use_id first, then falls back to (correlation + action_hash).
 * Fast-returns null without locking when no state file exists.
 */
export declare function takePendingDecision(scope: PendingDecisionScope, query: {
    sessionId: string;
    toolUseId: string | null;
    correlation: string;
    actionHash: string;
    now?: number;
}): PendingDecisionRecord | null;
export declare function isRetryableCommitError(error: unknown): boolean;
export declare function enqueuePendingCommitRetry(scope: PendingDecisionScope, input: {
    decisionId: string;
    gateReceiptId: string | null;
    sessionId: string;
    success: boolean;
    outcome: string;
    now?: number;
}): boolean;
export declare function buildPendingOutcomeText(record: PendingDecisionRecord, success: boolean, harness: string): string;
export declare function buildPendingProofHandoffText(record: PendingDecisionRecord): string;
/**
 * Commits a matched pending decision's terminal outcome within a strict timeout.
 * On transient failure, spools it in the local retry queue and never throws.
 */
export declare function commitPendingDecisionOutcome(scope: PendingDecisionScope, record: PendingDecisionRecord, input: {
    success: boolean;
    harness: string;
    timeoutMs?: number;
}): Promise<{
    committed: boolean;
    spooled: boolean;
    observedUnverified?: boolean;
}>;
/**
 * Opportunistically flushes due spooled pending-decision commits (bounded by limit & budgetMs).
 */
export declare function flushPendingCommitRetries(scope: PendingDecisionScope, limit?: number, budgetMs?: number): Promise<number>;
