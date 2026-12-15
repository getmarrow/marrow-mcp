export type MarrowFailureCode = 'authentication_required' | 'permission_denied' | 'proof_required' | 'rate_limited' | 'request_timeout' | 'dns_unavailable' | 'connection_reset' | 'tls_failure' | 'edge_access_denied' | 'service_unavailable' | 'invalid_response' | 'request_failed';
export declare function privacySafeIdempotencyKey(value: unknown): value is string;
/** The backend's own id rule for a signed export id and a bound agent id: 1 to 128 of [A-Za-z0-9._:-]. */
export declare const RECEIPT_OR_AGENT_ID_FORMAT: RegExp;
export interface PendingWriteReceipt {
    contract: 'mcp_write_pending.v1';
    operation: 'think' | 'commit';
    committed: false;
    safe_to_continue: false;
    idempotency_key: string;
    request_hash: string;
}
export declare class MarrowRequestError extends Error {
    readonly code: MarrowFailureCode;
    readonly backendCode: string | null;
    readonly status: number | null;
    readonly retryable: boolean;
    readonly retryAfterMs: number | null;
    readonly exactFix: string;
    readonly fixCommand: string | null;
    readonly currentPlan: string | null;
    readonly requiredFeature: string | null;
    readonly missingFields: string[];
    readonly cfRay: string | null;
    readonly pendingReceipt?: PendingWriteReceipt;
    readonly allowedAgentIds?: string[];
    constructor(input: {
        code: MarrowFailureCode;
        backendCode?: string | null;
        message: string;
        status?: number | null;
        retryable?: boolean;
        retryAfterMs?: number | null;
        exactFix: string;
        fixCommand?: string | null;
        currentPlan?: string | null;
        requiredFeature?: string | null;
        missingFields?: string[];
        cfRay?: string | null;
        pendingReceipt?: PendingWriteReceipt;
        allowedAgentIds?: unknown;
    });
}
export declare function boundedTimeout(url: string): number;
export declare function responseRetryAfter(response: Response): {
    delayMs: number | null;
    valid: boolean;
};
export declare function requestErrorFromResponse(response: Response, detail?: Record<string, unknown>): MarrowRequestError;
export declare function invalidResponseError(): MarrowRequestError;
export declare function normalizeRequestError(error: unknown): MarrowRequestError;
export type ReliableFetchOptions<T = Response> = {
    retryOwner?: 'caller';
    timeoutMs?: number;
    consumeResponse?: (response: Response) => Promise<T>;
};
export declare function reliableFetch<T = Response>(url: string | URL, init?: RequestInit, options?: ReliableFetchOptions<T>): Promise<T>;
export declare function localClientUpdate(): Record<string, unknown>;
export declare function structuredRequestFailure(error: unknown): Record<string, unknown>;
