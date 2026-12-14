import type { ThinkResult, CommitResult, StatusResult, AgentPatternsResult, OrientResult, MarrowAskResult, WorkflowResult, MarrowDashboardResult, MarrowDecisionBriefRequest, MarrowDecisionBriefResult, MarrowAgentRuntimeRequest, MarrowAgentRuntimeResult, MarrowArbitrationRequest, MarrowFirstValueRequest, MarrowFirstValueResult, MarrowWorkflowGateRequest, MarrowWorkflowGateResult, MarrowDigestResult, MarrowAgentStatusResult, MarrowValueReportResult, MarrowModelUsageInput, MarrowModelUsageResult, MarrowNudgeResult, MarrowEnforcementRequest, MarrowEnforcementResult, MarrowApprovalLinkResult, MarrowApprovalWaitSummary, MarrowHostApprovalReport, MarrowHostApprovalResult, MarrowOwnerApprovalStatus, MarrowOwnerApprovalStatusResult } from './types';
import { type CreateApiKeyParams, type CreateApiKeyResult, type GetKeyAuditParams, type GetKeyAuditResult, type ListApiKeysResult, type MarrowApiKey, type RevokeApiKeyResult, type RotateApiKeyResult } from '@getmarrow/sdk';
import { normalizeHomePathsInAction } from './redact';
export { normalizeHomePathsInAction };
import { type LifecycleEvent } from './lifecycle-spool';
import { type OrdinaryApprovalGuidance } from './runtime-contract';
export type { Narrative, CommitResult, CommitInput, MarrowAuditBundleParams } from './types';
/**
 * Delay before resuming a pending write. A server-requested wait (lease field,
 * retry_after_ms or Retry-After, whichever is larger) is honored with a 250 ms floor
 * and no fixed ceiling: the caller stops with the resumable receipt when it does not
 * fit the remaining budget. Without guidance, exponential backoff (250 ms * 2^n,
 * capped at 5 s) with 50-100% jitter.
 */
export declare function writeReconciliationDelayMs(attemptIndex: number, requestedMs: number | null, random?: () => number): number;
declare const AUTO_MANAGED_WRITE: unique symbol;
declare const AUTO_HTTP_TRACE: unique symbol;
/**
 * Validate a path parameter to prevent path traversal attacks.
 * Only allows alphanumeric, hyphens, underscores, and dots, starting with a
 * letter or digit, and never `..` anywhere: `.`, `..` and `a..b` would let a
 * fixed-method request with the caller's key reach another route.
 * Every id the service mints (UUIDs, `lease_`/`replay_`/`rtdec_` forms,
 * template slugs) passes.
 */
export declare function validatePathParam(value: string, paramName: string): string;
/**
 * Validate and sanitize a base URL. Requires HTTPS.
 */
export declare function validateBaseUrl(rawUrl: string): string;
export type MarrowAutoHttpAttempt = {
    route_phase: 'think' | 'commit';
    duration_ms: number;
    status: number | null;
    error_category: string | null;
    typed_timeout: boolean;
    pending_code: string | null;
    replay_code: string | null;
    server_timings_ms: Record<string, number>;
    server_timing_coverage: 'partial' | 'unavailable';
    requested_wait_ms: number | null;
    actual_wait_ms: number;
};
export type MarrowAutoHttpTrace = {
    attempts: MarrowAutoHttpAttempt[];
    dropped_count: number;
};
type AutoHttpTraceBuffer = MarrowAutoHttpTrace;
export declare function marrowAutoHttpTraceFromError(error: unknown): MarrowAutoHttpTrace | null;
export declare function marrowCreateKey(apiKey: string, baseUrl: string, params: CreateApiKeyParams, sessionId?: string, agentId?: string): Promise<CreateApiKeyResult>;
export declare function marrowListKeys(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string): Promise<ListApiKeysResult>;
export declare function marrowGetKey(apiKey: string, baseUrl: string, id: string, sessionId?: string, agentId?: string): Promise<MarrowApiKey | null>;
export declare function marrowRevokeKey(apiKey: string, baseUrl: string, id: string, sessionId?: string, agentId?: string): Promise<RevokeApiKeyResult>;
export declare function marrowRotateKey(apiKey: string, baseUrl: string, id: string, sessionId?: string, agentId?: string): Promise<RotateApiKeyResult>;
export declare function marrowGetKeyAudit(apiKey: string, baseUrl: string, params?: GetKeyAuditParams, sessionId?: string, agentId?: string): Promise<GetKeyAuditResult>;
/**
 * Log intent and get collective intelligence before acting.
 */
export declare function marrowThink(apiKey: string, baseUrl: string, params: {
    action: string;
    target?: string;
    surfaces?: string[];
    type?: string;
    context?: Record<string, unknown>;
    previous_decision_id?: string;
    previous_success?: boolean;
    previous_outcome?: string;
    checkLoop?: boolean;
    source_kind?: 'human_directed' | 'agent_autonomous' | 'scheduled' | 'integration' | 'system' | 'unknown';
    source_confidence?: number;
    human_directed?: boolean;
    instruction_ref?: string | null;
    instruction?: string;
    instruction_hash?: string;
    source_meta?: Record<string, unknown>;
}, sessionId?: string, agentId?: string, signal?: AbortSignal, options?: {
    idempotencyKey?: string;
    requestHash?: string;
    responseMode?: 'ack';
    [AUTO_MANAGED_WRITE]?: true;
    [AUTO_HTTP_TRACE]?: AutoHttpTraceBuffer;
}): Promise<ThinkResult>;
/**
 * Explicitly commit the result of an action to Marrow.
 */
/**
 * A caller-written proof.owner_approval is not an approval: the server issues
 * approvals (host prompt or dashboard) and binds them to the gate receipt. The
 * client never sends such a claim, so a model cannot approve its own hold.
 */
export declare function withoutOwnerApprovalClaim(proof: Record<string, unknown> | undefined): Record<string, unknown> | undefined;
export declare function normalizeFailureCauseCode(value: unknown): string | undefined;
export declare function marrowCommit(apiKey: string, baseUrl: string, params: {
    decision_id: string;
    success: boolean;
    outcome: string;
    caused_by?: string;
    failure_cause_code?: string;
    proof?: Record<string, unknown>;
    gate_receipt_id?: string;
    gate_receipt?: string;
    arbitration_receipt_id?: string;
    owner_approval_receipt_id?: string;
    action?: string;
    target?: string;
    type?: string;
    surfaces?: string[];
    auto_gate?: boolean;
    visibility?: 'shared' | 'private';
    identified_workflow_id?: string;
    identified_workflow?: {
        id?: string | null;
    } | null;
    reused_identified_workflow?: boolean;
    model_usage?: MarrowModelUsageInput;
    modelUsage?: MarrowModelUsageInput;
    [AUTO_MANAGED_WRITE]?: true;
    [AUTO_HTTP_TRACE]?: AutoHttpTraceBuffer;
}, sessionId?: string, agentId?: string, signal?: AbortSignal, idempotencyKey?: string): Promise<CommitResult & {
    runtime_gate?: MarrowAgentRuntimeResult | null;
}>;
export declare function marrowModelUsage(apiKey: string, baseUrl: string, input: MarrowModelUsageInput, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<MarrowModelUsageResult>;
export declare const MARROW_AUTO_RESPONSE_BUDGET_MAX_MS = 8000;
export type MarrowAutoResult = {
    operation_id: string;
    decision_id: string | null;
    committed: boolean;
    phase: 'runtime_pending' | 'think_pending' | 'decision_created' | 'proof_required' | 'review_required' | 'owner_approval_required' | 'commit_pending' | 'closed';
    resumable: boolean;
    retry_after_ms: number | null;
    exact_next_action?: string | null;
    runtime_gate?: MarrowAgentRuntimeResult | null;
    /** Present for an ordinary held action: where its approval stands. */
    approval?: MarrowAutoApprovalState;
    /** gate_denial: a declined hold was closed as a verified denial; the action did not run. */
    /**
     * gate_denial: this call closed the decision as a denial. already_closed /
     * already_closed_denial: the gate receipt was spent earlier (approved and
     * used, or declined and closed); nothing was committed by this call.
     */
    closure?: 'gate_denial' | 'already_closed' | 'already_closed_denial';
    phase_timings_ms: {
        runtime: number | null;
        think: number | null;
        commit: number | null;
        total: number;
    };
    http_attempt_trace: MarrowAutoHttpTrace;
};
export type MarrowAutoApprovalState = {
    state: 'pending' | 'approved' | 'declined' | 'expired' | 'used' | 'not_held' | 'arbitration_review' | 'unavailable' | 'not_found';
    gate_receipt_id: string;
    /**
     * Who can approve this hold: the operator in the host's own prompt or the
     * account owner (one-tap link), or only the account owner. Never the agent.
     */
    approver: OrdinaryApprovalGuidance['approvalAuthority'];
    verified_approval_required: boolean | null;
    verified_approval_categories: string[];
    approval_source: string | null;
    answered_by: string | null;
    poll_after_ms: number;
    expires_at: string | null;
};
/** The owner's one-tap link for one marrow_auto operation. */
export type AutoOwnerLinkState = {
    sent: boolean;
    /** The owner already had a live link for this arbitration; nothing new was sent. */
    alreadySent?: boolean;
    expiresAt?: string | null;
    /** The service sent nothing on purpose (owner_ping_off): quiet by default. */
    notSent?: boolean;
    /** Requested once for a person at the session (person_present: true); the wait text names the channel. */
    chat?: boolean;
    /** The chat request got no answer (timeout, dropped connection, unreadable reply): the link may have been sent. */
    unsure?: boolean;
    channel: string | null;
    attempts: number;
    /** A refusal another request cannot change (no channel, limit reached, receipt not held). */
    finalCode: string | null;
    final: boolean;
};
export type MarrowAutoParams = {
    action: string;
    outcome?: string;
    success?: boolean;
    type?: string;
    context?: Record<string, unknown>;
    source_meta?: Record<string, unknown>;
    proof?: Record<string, unknown>;
    gate_receipt_id?: string;
    arbitration_receipt_id?: string;
    owner_approval_receipt_id?: string;
    action_for_gate?: string;
    surfaces?: string[];
    auto_gate?: boolean;
    operation_id?: string;
    /**
     * Set only when the operator asked to ask the account owner (for example after
     * the owner declined this action): Marrow then sends the owner a one-tap link.
     */
    request_owner_link?: boolean;
};
/**
 * What the status says about an approval of this receipt. "The account owner"
 * only for the owner's verified approval; anything else is named for what it is.
 */
export declare function approvalStatement(status: MarrowOwnerApprovalStatus, gateReceiptId: string): string;
/** `unsure`: the request got no answer (a timeout, a dropped connection or an unreadable reply), so a slow service may have sent it. */
export type ChatOwnerLinkState = {
    sent: boolean;
    alreadySent: boolean;
    channel: string | null;
    expiresAt: string | null;
    reason?: string | null;
    unsure?: boolean;
};
/**
 * Whether a person is at the session for this held action: the operator's own
 * request_owner_link: true (boolean only), or a client that asks its own user
 * (the host advertised elicitation). A hold the owner already declined needs
 * the explicit request. No text is read.
 */
export declare function chatLinkPersonPresent(guidance: Pick<OrdinaryApprovalGuidance, 'hostApprovalRefusal' | 'linkReason' | 'ownerDeclinedAt'>, presence: {
    hostAsksUser: boolean;
    requestOwnerLink: unknown;
}): boolean;
/**
 * One approval-link request (person_present: true) per receipt per process, for as long as the receipt is live; a repeat or a
 * concurrent call gets the first answer. A memory full of live receipts makes no request and answers null: the caller answers
 * the hold as a hold with no link request.
 */
export declare function requestChatOwnerLink(input: {
    apiKey: string;
    baseUrl: string;
    gateReceiptId: string;
    receiptExpiresAt?: string | null;
    sessionId?: string;
    agentId?: string;
    timeoutMs: number;
}): Promise<{
    state: ChatOwnerLinkState;
    repeat: boolean;
} | null>;
/** What the person at the session is told after the one request: the channel only, never a link, token or recipient. */
export declare function chatLinkSentence(state: ChatOwnerLinkState): string;
/**
 * The text an agent follows while auto waits on a held action. It never asks
 * the agent to write an approval: only the account owner (one-tap link) or
 * the operator's host prompt can approve, and the server records it.
 */
export declare function ordinaryHoldWaitText(guidance: OrdinaryApprovalGuidance, link?: AutoOwnerLinkState): string;
/**
 * Bounded outcome logging helper for tool hooks and simple integrations.
 * One outer invocation logs intent and, when an outcome is supplied, continues
 * resumable server phases so the outcome normally closes in-band. If the
 * caller's deadline is reached, the same operation ID resumes without opening
 * another decision.
 */
export declare function marrowAuto(apiKey: string, baseUrl: string, params: MarrowAutoParams, sessionId?: string, agentId?: string, timeoutMs?: number, options?: MarrowAutoOptions): Promise<MarrowAutoResult>;
/** Removes every exact_next_action(s) from a server response (bounded depth). */
export declare function withoutServerNextActions(value: unknown, depth?: number): unknown;
/** What a client can do for marrow_auto beyond HTTP: ask its user in its own dialog (MCP elicitation). */
export type MarrowAutoOptions = {
    /**
     * Shows the client's own dialog to its user (never to the agent) and returns
     * the person's answer: approved, declined, or null (cancelled, no answer).
     */
    elicitApproval?: (request: {
        message: string;
        gateReceiptId: string;
    }) => Promise<'approved' | 'declined' | null>;
    /** The host this MCP client is, for the client-attested report (claude-code, cursor, hermes or other). */
    elicitHost?: string;
    /** The host's session id for the report (the MCP session). */
    elicitHostSessionId?: string;
};
/**
 * The operator marker the backend needs to count an elicitation answer as the
 * operator's. Client-attested: Marrow trusts the MCP client to show the dialog
 * to a person (the agent cannot answer it through any tool argument). A client
 * that let the model answer elicitation requests would make the agent's own
 * answer count as the operator's.
 */
export declare const ELICITATION_HOOK_EVENT = "mcp_elicitation";
/**
 * Get agent patterns and failure history.
 */
export declare function marrowAgentPatterns(apiKey: string, baseUrl: string, params?: {
    type?: string;
    limit?: number;
}, sessionId?: string, agentId?: string): Promise<AgentPatternsResult>;
/**
 * Get the current before-action orientation from GET /v1/agent/orient,
 * falling back to POST /v1/agent/runtime on 404/405 for backwards compatibility.
 */
export declare function marrowOrient(apiKey: string, baseUrl: string, params?: {
    taskType?: string;
    autoWarn?: boolean;
}, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<OrientResult>;
/**
 * Query the collective hive for failure patterns and recommendations.
 */
export declare function marrowAsk(apiKey: string, baseUrl: string, params: {
    query: string;
}, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<MarrowAskResult>;
/**
 * Get API health status.
 */
export declare function marrowStatus(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<StatusResult>;
export declare function marrowWorkflow(apiKey: string, baseUrl: string, params: {
    action: 'register' | 'list' | 'get' | 'update' | 'start' | 'advance' | 'instances';
    workflowId?: string;
    instanceId?: string;
    name?: string;
    description?: string;
    steps?: Array<{
        step: number;
        agent_role?: string;
        action_type?: string;
        description: string;
    }>;
    tags?: string[];
    agentId?: string;
    context?: Record<string, unknown>;
    inputs?: Record<string, unknown>;
    stepCompleted?: number;
    outcome?: string;
    nextAgentId?: string;
    contextUpdate?: Record<string, unknown>;
    status?: string;
}, sessionId?: string, agentId?: string): Promise<WorkflowResult>;
/**
 * Get operator dashboard — account health, top failures, workflow status, saves.
 */
export declare function marrowDashboard(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string): Promise<MarrowDashboardResult>;
/**
 * Get periodic summary of agent activity and Marrow impact.
 */
export declare function marrowDigest(apiKey: string, baseUrl: string, period?: string, sessionId?: string, agentId?: string): Promise<MarrowDigestResult>;
/**
 * Get agent-native proof that Marrow is active and collecting useful signal.
 */
export declare function marrowAgentStatus(apiKey: string, baseUrl: string, period?: string, agentIdFilter?: string, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<MarrowAgentStatusResult>;
/**
 * Get live runtime hook diagnostics from /v1/agent/status.
 */
export declare function marrowRuntimeStatus(apiKey: string, baseUrl: string, fast?: boolean, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<Record<string, unknown>>;
/**
 * Get the compact canonical read context used by passive prompt hooks.
 */
export declare function marrowAgentContext(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<Record<string, unknown>>;
/**
 * Get owner-ready proof of Marrow value for an agent or fleet.
 */
export declare function marrowValueReport(apiKey: string, baseUrl: string, period?: string, agentIdFilter?: string, sessionId?: string, agentId?: string): Promise<MarrowValueReportResult>;
export declare function marrowDecisionBrief(apiKey: string, baseUrl: string, input: MarrowDecisionBriefRequest, sessionId?: string, agentId?: string): Promise<MarrowDecisionBriefResult>;
export declare function marrowWorkflowGate(apiKey: string, baseUrl: string, input: MarrowWorkflowGateRequest, sessionId?: string, agentId?: string): Promise<MarrowWorkflowGateResult>;
export declare function marrowAgentRuntime(apiKey: string, baseUrl: string, input: MarrowAgentRuntimeRequest, sessionId?: string, agentId?: string, signal?: AbortSignal, idempotencyKeyOverride?: string): Promise<MarrowAgentRuntimeResult>;
/**
 * GET /v1/agent/gate-receipts/:id/owner-approval with the agent's own key:
 * whether a held gate receipt was approved (host prompt or dashboard),
 * declined, expired or used. An unknown receipt, or one of another agent or
 * session, answers not_found. Never authorizes anything by itself.
 */
export declare function marrowOwnerApprovalStatus(apiKey: string, baseUrl: string, gateReceiptId: string, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<MarrowOwnerApprovalStatusResult>;
export declare const OWNER_APPROVAL_WAIT_DEFAULT_MS = 15000;
export declare const OWNER_APPROVAL_WAIT_MAX_MS = 120000;
export declare const OWNER_APPROVAL_WAIT_POLL_DEFAULT_MS = 3000;
export declare const OWNER_APPROVAL_WAIT_POLL_MIN_MS = 2000;
export declare const OWNER_APPROVAL_WAIT_POLL_MAX_MS = 10000;
export declare function resolveApprovalWaitMs(value: unknown, defaultMs: number): number;
export declare function clampApprovalWaitPollMs(value: unknown): number;
export declare function isTerminalOwnerApprovalStatus(status: MarrowOwnerApprovalStatus | null | undefined): boolean;
export interface WaitForOwnerApprovalInput {
    apiKey: string;
    baseUrl: string;
    gateReceiptId: string;
    sessionId?: string;
    agentId?: string;
    waitMs: number;
    initialPollAfterMs?: number | null;
    delayBeforeFirstPoll?: boolean;
    /** Optional injectable status checker for unit tests (defaults to marrowOwnerApprovalStatus). */
    checkStatus?: (signal?: AbortSignal) => Promise<MarrowOwnerApprovalStatusResult>;
    /** Optional injectable sleep for unit tests (defaults to real setTimeout). */
    sleep?: (ms: number) => Promise<void>;
    /** Optional injectable clock for unit tests (defaults to Date.now). */
    now?: () => number;
    /** Optional poll interval override for unit tests; production clamps server poll_after_ms to [2000, 10000]. */
    pollIntervalMsOverride?: number;
}
export interface WaitForOwnerApprovalResult {
    kind: 'found' | 'not_found' | 'unavailable';
    status: MarrowOwnerApprovalStatus | null;
    wait: MarrowApprovalWaitSummary;
}
export interface OwnerApprovalRequestView {
    gate_receipt_id: string;
    state: string;
    channel: string | null;
    expires_at: string | null;
    reason?: string;
    hint?: string;
    check_call?: string;
    message: string;
}
/**
 * Polls GET /v1/agent/gate-receipts/:id/owner-approval until the server reports
 * a terminal verdict (approved, declined, expired, superseded, or terminal:true),
 * not_found, or the bounded wait deadline is reached. Never invents approval and
 * never throws on transient poll failures or timeouts.
 */
export declare function waitForOwnerApproval(input: WaitForOwnerApprovalInput): Promise<WaitForOwnerApprovalResult>;
export declare function buildOwnerApprovalStatusView(status: MarrowOwnerApprovalStatus): Record<string, unknown>;
export declare function applyOwnerApprovalWaitToRuntime(runtime: MarrowAgentRuntimeResult, requestView: OwnerApprovalRequestView, waitResult: WaitForOwnerApprovalResult): MarrowAgentRuntimeResult & Record<string, unknown>;
/**
 * POST /v1/agent/gate-receipts/:id/approval-link: asks Marrow to send the
 * account owner a one-tap approval link for one held receipt, to the owner's
 * own channel. The response never contains the link; the owner approves
 * without a login. Returns the channel only (no recipient details).
 */
export declare function marrowRequestApprovalLink(apiKey: string, baseUrl: string, gateReceiptId: string, decisionId: string | null, sessionId?: string, agentId?: string, signal?: AbortSignal, options?: {
    /**
     * Arbitration links: true only when a person at this session asked for the
     * link (client-attested); false when nobody asked. Omitted for other links.
     */
    personPresent?: boolean;
    /** Send exactly one request: never the plain resend a service before round 6 gets. */
    singleRequest?: boolean;
}): Promise<MarrowApprovalLinkResult>;
/** One held action waiting for a person (no action text, link or token). */
export type MarrowHeldAction = {
    gate_receipt_id: string;
    agent_id: string | null;
    decision_type: string | null;
    age_seconds: number;
    expired: boolean;
};
/**
 * GET /v1/agent/held-actions: the held actions still waiting for a person, for
 * the next interactive session's "N held actions are waiting for you". null
 * on a service without the read (404).
 */
export declare function marrowHeldActions(apiKey: string, baseUrl: string, query?: {
    scope?: 'agent' | 'account';
    limit?: number;
}, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<{
    count: number;
    countCapped: boolean;
    more: boolean;
    holds: MarrowHeldAction[];
} | null>;
/**
 * The account's owner-locked categories, for keeping those actions held on a
 * machine that has not seen them yet while Marrow cannot be reached. Agent
 * key; null on a service without the read (404). Proposed route:
 * GET /v1/agent/approval-settings -> { verified_approval_categories, unattended_owner_ping }.
 */
export declare function marrowAgentApprovalSettings(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<{
    verified_approval_categories: string[];
    unattended_owner_ping: boolean | null;
} | null>;
export declare const HELD_ACTIONS_PATH = "/v1/agent/held-actions";
export declare const AGENT_APPROVAL_SETTINGS_PATH = "/v1/agent/approval-settings";
/**
 * POST /v1/agent/gate-receipts/:id/host-approval: the host's Marrow hook
 * records the operator's answer in the host's own permission prompt (or a
 * typed reply). Recorded client-attested; the server labels it an operator
 * answer only with a dialog or typed-reply marker at a human pace. Hooks call
 * this only for an answer the host actually reported; the model never does.
 */
export declare function marrowHostApproval(apiKey: string, baseUrl: string, gateReceiptId: string, report: MarrowHostApprovalReport, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<MarrowHostApprovalResult>;
export declare function marrowEnforcement(apiKey: string, baseUrl: string, input: MarrowEnforcementRequest, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<MarrowEnforcementResult>;
/**
 * Resolve conflicting agent proposals through the existing runtime control
 * plane. This is a client convenience, not a separate backend API.
 */
export declare function marrowArbitrate(apiKey: string, baseUrl: string, input: MarrowArbitrationRequest & {
    action?: string;
    type?: string;
    agent_id?: string;
    session_id?: string;
    surfaces?: string[];
    context?: Record<string, unknown>;
    proof?: Record<string, unknown>;
}, sessionId?: string, agentId?: string): Promise<MarrowAgentRuntimeResult>;
export declare function marrowGovernanceControlPlane(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowHermesIntegration(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowCompletionContracts(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowEvaluateCompletionContract(apiKey: string, baseUrl: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowGovernanceTimeline(apiKey: string, baseUrl: string, options?: {
    agentId?: string;
    limit?: number;
}, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowBuyerProof(apiKey: string, baseUrl: string, options?: {
    agentId?: string;
    periodDays?: number;
}, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
/**
 * Retrieve a paginated Ed25519-signed compliance audit bundle from GET /v1/agent/audit/bundle.
 */
export declare function marrowAuditBundle(apiKey: string, baseUrl: string, params?: {
    limit?: number;
    cursor?: string;
    from?: string;
    to?: string;
    decision?: string;
    agent_id?: string;
}, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<Record<string, unknown>>;
/**
 * Coordinate tenant agents through resource leases and compact proof packets.
 * This is intentionally one MCP surface over the existing governance routes.
 */
export declare function marrowCoordinate(apiKey: string, baseUrl: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
/**
 * Compare already-recorded outcomes and proof for the same task. Marrow does
 * not execute either model or workflow through this endpoint.
 */
export declare function marrowReplayCompare(apiKey: string, baseUrl: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowRecommendGovernanceMode(apiKey: string, baseUrl: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowListPolicyProfiles(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowCreatePolicyProfile(apiKey: string, baseUrl: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowAssignProjectPolicyProfile(apiKey: string, baseUrl: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowResolvePolicy(apiKey: string, baseUrl: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<Record<string, unknown>>;
export declare function marrowFirstValue(apiKey: string, baseUrl: string, input?: MarrowFirstValueRequest, sessionId?: string, agentId?: string): Promise<MarrowFirstValueResult>;
export declare function marrowAgentPerformance(apiKey: string, baseUrl: string, period?: string, agentIdFilter?: string, sessionId?: string, agentId?: string): Promise<unknown>;
export declare function marrowFleetLessons(apiKey: string, baseUrl: string, options?: {
    query?: string;
    type?: string;
    agentId?: string;
    limit?: number;
}, sessionId?: string, agentId?: string): Promise<unknown>;
export declare function marrowRecordDeploymentMemory(apiKey: string, baseUrl: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<unknown>;
export declare function marrowCreateHandoff(apiKey: string, baseUrl: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<unknown>;
export declare function marrowUpdateHandoff(apiKey: string, baseUrl: string, handoffId: string, input: Record<string, unknown>, sessionId?: string, agentId?: string): Promise<unknown>;
export declare function marrowHandoffStatus(apiKey: string, baseUrl: string, options?: {
    status?: string;
    agentId?: string;
    limit?: number;
}, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<unknown>;
/**
 * Get a periodic improvement nudge when Marrow has something worth surfacing.
 */
export declare function marrowNudge(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string): Promise<MarrowNudgeResult>;
/**
 * Explicitly end the current session.
 */
export declare function marrowSessionEnd(apiKey: string, baseUrl: string, autoCommitOpen?: boolean, sessionId?: string, agentId?: string, signal?: AbortSignal): Promise<unknown>;
export declare function marrowIntegrationEvent(apiKey: string, baseUrl: string, event: LifecycleEvent, sessionId?: string, agentId?: string): Promise<unknown>;
export declare function marrowDecisionTrace(apiKey: string, baseUrl: string, decisionId: string, sessionId?: string, agentId?: string): Promise<unknown>;
/** The chain of one gate receipt (GET /v1/agent/governance/chain/:id): `{chain}` as the backend served it in `{data}`. */
export declare function marrowGovernanceChain(apiKey: string, baseUrl: string, gateReceiptId: string, sessionId?: string, agentId?: string): Promise<{
    chain: Record<string, unknown>;
}>;
export declare function marrowSignedReceiptExport(apiKey: string, baseUrl: string, gateReceiptId: string, sessionId?: string, agentId?: string): Promise<string>;
/**
 * Convert a detected decision pattern into an enforced workflow.
 */
export declare function marrowAcceptDetected(apiKey: string, baseUrl: string, detectedId: string, sessionId?: string, agentId?: string): Promise<unknown>;
/**
 * List workflow templates with optional filters.
 */
export declare function marrowListTemplates(apiKey: string, baseUrl: string, params?: {
    industry?: string;
    category?: string;
    limit?: number;
}, sessionId?: string, agentId?: string): Promise<unknown>;
/**
 * Install a workflow template as an active workflow.
 */
export declare function marrowInstallTemplate(apiKey: string, baseUrl: string, slug: string, sessionId?: string, agentId?: string): Promise<unknown>;
