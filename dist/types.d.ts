/**
 * @getmarrow/mcp — Type Definitions
 */
import type { ActionableInsight as SdkActionableInsight, MarrowAskResult as SdkMarrowAskResult, MarrowDashboardResult as SdkMarrowDashboardResult, MarrowDigestResult as SdkMarrowDigestResult, MarrowMemory as SdkMarrowMemory, Narrative as SdkNarrative } from '@getmarrow/sdk';
export type Narrative = SdkNarrative;
export type ActionableInsight = SdkActionableInsight;
export interface ThinkContribution {
    warnings_consulted: number;
    hive_patterns_surfaced: number;
    similar_decisions_found: number;
    workflow_templates_available: number;
    loop_detected: boolean;
    collective_intelligence: boolean;
    team_context_present: boolean;
    has_signal: boolean;
}
export interface CommitContribution {
    success: boolean;
    pattern_reused: boolean;
    linked_to_prior_decision: boolean;
    warning_avoided: boolean;
    identified_workflow_reused?: boolean;
    has_signal: boolean;
}
export type MarrowMemory = SdkMarrowMemory;
export type MarrowAskResult = SdkMarrowAskResult;
export interface VelocityMetric {
    current: number;
    previous: number;
    delta_pct: number;
    direction: 'improving' | 'declining' | 'stable';
}
export type MarrowDashboardResult = SdkMarrowDashboardResult;
export type MarrowDigestResult = SdkMarrowDigestResult;
export interface MarrowValueReportResult {
    period: {
        days: number;
        start: string;
        end: string;
    };
    scope: {
        agent_id: string | null;
    };
    summary: string;
    metrics: {
        decisions: {
            total: number;
            recorded: number;
            successful: number;
            failed: number;
        };
        success_rate: number;
        saves: {
            period: number;
            total: number;
        };
    };
    fleet: {
        active_agents: number;
        top_agents: Array<{
            agent_id: string;
            decisions: number;
            success_rate: number;
        }>;
    };
    risks: {
        top_failure_types: Array<{
            decision_type: string;
            failures: number;
            failure_rate: number;
        }>;
    };
    recommendations: string[];
    improvement: Record<string, unknown>;
}
export interface MarrowDecisionBriefRequest {
    action: string;
    target?: string;
    type?: string;
    agent_id?: string;
    session_id?: string;
    role?: string;
    surfaces?: string[];
    period?: number | string;
    context?: Record<string, unknown>;
    proof?: Record<string, unknown>;
}
export interface MarrowDecisionBriefResult {
    period: {
        days: number;
        start: string;
        end: string;
    };
    scope: {
        agent_id: string | null;
        session_id: string | null;
        role: 'deploy' | 'audit' | 'patch' | 'review' | 'general';
    };
    summary: string;
    risk: {
        level: 'low' | 'medium' | 'high';
        reasons: string[];
        similar_failures: Array<{
            decision_type: string;
            failures: number;
            failure_rate: number;
        }>;
    };
    workflow: {
        recommended: string;
        steps: string[];
        source: 'role_playbook' | 'risk_pattern' | 'general';
    };
    handoff: {
        required: boolean;
        checkpoint_markers: string[];
        stale_after_minutes: number;
    };
    freshness: {
        check_required: boolean;
        surfaces: string[];
        stale_context_warning: boolean;
    };
    quality: {
        minimum_checks: string[];
        outcome_required: boolean;
        score_floor: number;
    };
    role_playbook: {
        role: 'deploy' | 'audit' | 'patch' | 'review' | 'general';
        guidance: string[];
    };
    failure_alerts: Array<{
        decision_type: string;
        message: string;
        severity: 'info' | 'warning' | 'critical';
    }>;
    proof_pack: {
        required: boolean;
        fields: string[];
    };
    source_of_truth: {
        required_surfaces: string[];
        docs_required: boolean;
    };
    fleet_reliability: {
        active_agents: number;
        outcome_coverage: number;
        measurement_risk: 'low' | 'medium' | 'high';
    };
    next_actions: string[];
}
export interface MarrowWorkflowGateRequest {
    action: string;
    description?: string;
    context?: Record<string, unknown>;
    risk_tolerance?: 'low' | 'medium' | 'high';
    requires_approval?: boolean;
}
export interface MarrowWorkflowGateResult {
    allow: boolean;
    decision: 'allow' | 'warn' | 'review_required' | 'block' | 'outcome_observation_only';
    risk_level: 'low' | 'medium' | 'high';
    reasons: Array<{
        code: string;
        severity: string;
        message: string;
    }>;
    /**
     * 'advisory' on a plan without production_action_enforcement; otherwise the
     * enforced receipt or baseline decision, or an arbitration resolution.
     */
    enforcement_decision?: string;
    /** true on an enforcing plan; false with enforcement_decision 'advisory' on an advisory plan. */
    enforced?: boolean;
    entitled?: boolean;
    /** Enforcing plans only: the action needs its gate receipt (and a permit when protected). */
    gate_required?: boolean;
    /** Enforcing plans only: the owner must approve before the action. */
    owner_approval_required?: boolean;
    agent_id?: string | null;
    session_id?: string | null;
    gate_event_id?: string | null;
    gate_receipt_id?: string | null;
    bypass_allowed?: boolean;
    authorization_granted?: boolean;
    permit_eligible?: boolean;
    prior_lessons?: unknown[];
    deployment_playbooks?: unknown[];
    next?: Record<string, unknown>;
}
export interface MarrowRuntimePlanCapability {
    current_plan: string | null;
    evaluation_active: boolean | null;
    mode: 'advisory' | 'pilot' | 'enforced' | 'unknown';
    pre_action_gate_entitled: boolean | null;
    production_enforcement_entitled: boolean | null;
    handoff_status_entitled: boolean | null;
    limits: {
        agents: number | null;
        included_decisions_per_month: number | null;
        decision_overage_behavior: string | null;
    } | null;
}
export interface MarrowAgentRuntimeRequest extends MarrowDecisionBriefRequest {
    decision_id?: string;
    response_mode?: 'slim' | 'expanded';
    risk_level?: 'low' | 'medium' | 'high';
    risk_tolerance?: 'low' | 'medium' | 'high';
    requires_approval?: boolean;
    coordination?: MarrowArbitrationRequest;
    /** The exact action (marrow.gate.v1 `action` shape), secrets removed; hook-classified calls send it. */
    normalized_action?: Record<string, unknown>;
}
export interface MarrowEnforcementRequest {
    operation: 'issue' | 'verify' | 'close' | 'heartbeat';
    permit?: string;
    permit_id?: string;
    action?: string;
    action_type?: string;
    target?: string;
    agent_id?: string;
    session_id?: string;
    harness?: string;
    correlation_id?: string;
    decision_id?: string | null;
    gate_receipt_id?: string | null;
    owner_approval_receipt_id?: string | null;
    proof_requirements?: string[];
    surfaces?: string[];
    success?: boolean;
    evidence?: Record<string, unknown>;
    protocol_version?: 1 | 2;
}
export interface MarrowEnforcementResult {
    permit?: string;
    permit_id?: string;
    verified?: boolean;
    closed?: boolean;
    decision?: 'allow' | 'warn' | 'review_required' | 'block' | 'break_glass';
    expires_at?: string;
    required_proof?: string[];
    exact_next_action?: string;
    credential_capability?: Record<string, unknown>;
    protocol_version?: number;
}
export interface MarrowArbitrationEvidence {
    kind: string;
    reference: string;
}
export interface MarrowArbitrationProposal {
    proposal_id: string;
    agent_id: string;
    action: string;
    rationale?: string;
    confidence?: number;
    risk_level?: 'low' | 'medium' | 'high';
    requires_owner_approval?: boolean;
    evidence?: MarrowArbitrationEvidence[];
}
export interface MarrowArbitrationRequest {
    objective: string;
    owner_intent?: string;
    conflict_type?: 'action_conflict' | 'policy_conflict' | 'evidence_conflict' | 'authority_conflict' | 'risk_conflict';
    proposals: MarrowArbitrationProposal[];
}
export interface MarrowArbitrationReceipt {
    receipt_id: string;
    decision_id: string;
    status: 'open' | 'closed';
    resolution: 'selected' | 'synthesized' | 'review_required' | 'blocked';
    conflict_type: string;
    selected_proposal_id: string | null;
    synthesized_action: string | null;
    proposal_count: number;
    dissent_count: number;
    risk_level: 'low' | 'medium' | 'high';
    confidence: number;
    owner_approval_required: boolean;
    score_components: Array<Record<string, unknown>>;
    policy_basis: Record<string, unknown>;
    exact_next_action: string;
    created_at: string;
    updated_at: string;
    [key: string]: unknown;
}
export interface MarrowFirstValueRequest {
    action?: string;
    type?: string;
    role?: string;
    surfaces?: string[];
    context?: Record<string, unknown>;
    proof?: Record<string, unknown>;
    agent_id?: string | null;
    session_id?: string | null;
}
export interface MarrowFirstValueResult {
    ok: boolean;
    active: boolean;
    headline: string;
    setup_decision_captured: boolean;
    outcome_closed: boolean;
    runtime_gate_active: boolean;
    first_value: Record<string, unknown>;
    history_signal: Record<string, unknown>;
    capture: Record<string, unknown>;
    value_proof: Record<string, unknown>;
    next_action: Record<string, unknown>;
    runtime: MarrowAgentRuntimeResult;
}
export type MarrowInterventionDecision = 'proceed' | 'warn' | 'block' | 'owner_approval_required';
export interface MarrowBeforeActionIntervention {
    contract: 'marrow.before-action-intervention.v1';
    decision: MarrowInterventionDecision;
    allow: boolean;
    must_stop: boolean;
    must_use_before_action: boolean;
    headline: string;
    before_action: string | null;
    exact_next_action: string | null;
    relevant_prior_signal: Record<string, unknown> | null;
    playbook: {
        source: 'fleet_lesson' | 'deployment_memory' | 'workflow_template' | 'marrow_policy' | string;
        lesson: Record<string, unknown> | null;
        deployment_memory: Record<string, unknown> | null;
        template: Record<string, unknown> | null;
        required_steps: string[];
        required_proof: string[];
        missing_proof: string[];
        rollback_required: boolean;
        smoke_required: boolean;
        [key: string]: unknown;
    };
    enforcement: {
        runtime_required_before_side_effects: boolean;
        completion_requires_outcome_commit: boolean;
        commit_endpoint: string;
        proof_pack_required: boolean;
        owner_approval_required: boolean;
        [key: string]: unknown;
    };
    learning_loop: {
        records_warning_followed_or_ignored: boolean;
        records_lesson_reuse: boolean;
        success_updates_future_rankings: boolean;
        failure_becomes_future_warning: boolean;
        [key: string]: unknown;
    };
    agent_copy: string;
    [key: string]: unknown;
}
/**
 * Runtime guidance for a held action (completion_contract.owner_approval), in
 * the expanded and slim runtime shapes. Read it with ordinaryApprovalGuidance();
 * a caller-written proof.owner_approval is never an approval.
 */
export interface MarrowOwnerApprovalGuidance {
    mode?: 'ordinary_non_arbitrated' | 'arbitration_review_required' | string;
    proof_path?: string | null;
    proof_shape?: Record<string, unknown> | null;
    dashboard_receipt_required?: boolean;
    /** Only an approval the server issued (host prompt or dashboard) closes the hold trusted. */
    trusted_completion_receipt_required?: boolean;
    receipt_field?: string;
    /** Dashboard route the account owner uses (dashboard session only). */
    approval_endpoint?: string;
    approval_authority?: 'host_operator_or_dashboard_owner' | 'authenticated_dashboard_owner' | string;
    /** Agent-key read of this receipt's approval state. */
    approval_status_endpoint?: string;
    approval_status_poll_after_ms?: number | null;
    /** Agent-key route that asks Marrow to send the account owner a one-tap approval link (no login). */
    approval_link_endpoint?: string;
    /** Whether a link request would send, and why (owner_locked, owner_decline_stands, unattended_owner_ping). */
    approval_link_available?: boolean;
    approval_link_reason?: string | null;
    /** The owner opted in to one-tap pings for unattended runs. */
    unattended_owner_ping?: boolean | null;
    held_actions_endpoint?: string;
    /** The owner's server-issued receipt is required (arbitration; the field is being renamed). */
    owner_receipt_required?: boolean;
    /** Agent-key route the host hook uses to record the operator's answer (client-attested). */
    host_approval_endpoint?: string;
    /** The operator declined this action in a host prompt earlier: only a marked operator answer counts. */
    host_approval_operator_only?: boolean;
    earlier_decline_at?: string | null;
    host_approval_refusal_reason?: string | null;
    owner_declined_at?: string | null;
    operator_notice?: string | null;
    host_approval_accepted?: boolean;
    host_approval_trust?: 'client_attested' | string;
    approval_categories?: string[];
    /** true: only a dashboard approval counts; null: settings unreadable (also dashboard only). */
    verified_approval_required?: boolean | null;
    verified_approval_categories?: string[];
    arbitration_note?: string | null;
    [key: string]: unknown;
}
/** GET /v1/agent/gate-receipts/:id/owner-approval */
export interface MarrowOwnerApprovalStatus {
    gate_receipt_id: string;
    decision_id: string | null;
    state: 'pending' | 'approved' | 'declined' | 'expired' | 'superseded' | 'used' | 'not_held' | 'arbitration_review' | 'unavailable' | string;
    gate_decision: string | null;
    owner_approval_receipt_id: string | null;
    decided_at: string | null;
    approval_source: 'dashboard' | 'host_prompt' | 'one_tap' | string | null;
    approval_trust: 'verified' | 'client_attested' | string | null;
    approval_answered_by: 'account_owner' | 'host_operator' | 'host_allow_rule' | string | null;
    expires_at: string | null;
    terminal: boolean;
    retryable: boolean;
    poll_after_ms: number | null;
    exact_next_action: string;
    waiver?: Record<string, unknown> | null;
    verdict_retention?: Record<string, unknown> | null;
    trust?: string | null;
    answered_by?: string | null;
}
export interface MarrowOwnerApprovalStatusResult {
    kind: 'found' | 'not_found';
    status: MarrowOwnerApprovalStatus | null;
}
/** POST /v1/agent/gate-receipts/:id/host-approval request body (strict server schema). */
export interface MarrowHostApprovalReport {
    verdict: 'approved' | 'declined';
    host: string;
    host_session_id: string;
    hook_event: string | null;
    pre_action_event_id: string | null;
    asked_at: string;
    answered_at: string;
    decision_id?: string;
    /** The exact action the operator answered for (never stored locally); a service that does not take it gets the report without it. */
    normalized_action?: Record<string, unknown>;
}
export interface MarrowHostApprovalReceipt {
    owner_approval_receipt_id: string | null;
    owner_decline_receipt_id: string | null;
    gate_receipt_id: string;
    decision_id: string | null;
    verdict: 'approved' | 'declined';
    source: 'host_prompt';
    trust: 'client_attested';
    answered_by: 'host_operator' | 'host_allow_rule' | 'owner_chat_preapproval';
    host: string;
    recorded_at: string;
    expires_at: string;
}
export interface MarrowApprovalLink {
    channel: string;
    expires_at: string | null;
}
export interface MarrowApprovalWaitSummary {
    waited_ms: number;
    polls: number;
    auto_detected: boolean;
    timed_out: boolean;
    state: string;
}
export type MarrowApprovalLinkResult = 
/** alreadySent: the owner already has a live link for this arbitration (no new email). */
{
    ok: true;
    link: MarrowApprovalLink;
    alreadySent?: boolean;
} | {
    ok: false;
    status: number | null;
    code: string | null;
    retryable: boolean;
    notSent?: boolean;
    reason?: string | null;
};
export type MarrowHostApprovalResult = {
    ok: true;
    receipt: MarrowHostApprovalReceipt;
    replayed: boolean;
} | {
    ok: false;
    status: number | null;
    code: string | null;
    /** existing_verdict on MARROW_OWNER_APPROVAL_ALREADY_DECIDED / _DECLINED. */
    existingVerdict: 'approved' | 'declined' | null;
    retryable: boolean;
    retryAfterMs: number | null;
    /** The request fields the service rejected (400 invalid). */
    fields?: string[];
};
export interface MarrowAgentRuntimeResult {
    ok: boolean;
    decision_id?: string;
    runtime_authorization?: {
        id: string;
        kind: 'durable_gate_receipt' | 'low_risk_guidance_receipt' | 'outcome_observation_only' | 'degraded_gate_no_authority' | string;
        durable: boolean;
        decision_state: 'created' | 'not_created' | string;
        decision_creation_required: boolean;
        decision_creation_endpoint: string | null;
        authorization_granted?: boolean;
        permit_eligible?: boolean;
        decision_id?: string;
    };
    action: string;
    agent_id: string | null;
    session_id: string | null;
    status: Record<string, unknown>;
    decision_brief: MarrowDecisionBriefResult;
    risk_gate: MarrowWorkflowGateResult;
    plan_access?: Record<string, unknown> | null;
    plan_capability?: MarrowRuntimePlanCapability | null;
    fresh_runtime_response?: boolean;
    guidance_obtained?: boolean;
    authorization_state?: 'hard_gate' | 'low_risk_allowed' | 'enforced_hold' | 'approved_by_owner' | 'advisory_only' | 'unverified';
    hard_gate_obtained?: boolean;
    /** 'slim' for native MCP/SDK/installer clients unless expanded is requested. */
    response_mode?: 'slim' | 'expanded' | string;
    /** Slim shape: risk_gate.enforced as sent by the backend (null when absent). */
    risk_gate_enforced?: boolean | null;
    /** Slim shape: risk_gate.enforcement_decision as sent by the backend. */
    enforcement_decision?: string | null;
    relevant_lessons: unknown[];
    deployment_playbooks: unknown[];
    template_suggestion: Record<string, unknown>;
    gate_receipt_id?: string | null;
    gate_receipt?: {
        id: string;
        kind?: 'durable_gate_receipt' | 'low_risk_guidance_receipt' | 'outcome_observation_only' | 'degraded_gate_no_authority' | string;
        durable?: boolean;
        required: boolean;
        decision?: string;
        authorization_granted?: boolean;
        permit_eligible?: boolean;
        expires_at?: string;
        owner_approval_required?: boolean;
        required_steps?: string[];
        exact_fix?: string;
    } | null;
    proof_pack: {
        required: boolean;
        enforced: boolean;
        fields: string[];
        missing: string[];
        complete: boolean;
        commit_endpoint: string;
        rule: string;
    };
    before_you_act: string | null;
    arbitration?: MarrowArbitrationReceipt | null;
    intervention?: MarrowBeforeActionIntervention;
    runtime_contract?: {
        version: 'agent-runtime-contract.v3' | string;
        source_of_truth?: boolean;
        required_before_side_effects?: boolean;
        one_call_payload?: string[];
        outcome_closure_required?: boolean;
        commit_endpoint?: string;
        idempotency_key_hint?: string;
        fail_open_policy?: string;
        [key: string]: unknown;
    };
    completion_contract?: {
        must_commit_outcome?: boolean;
        commit_endpoint?: string;
        required_commit_fields?: string[];
        decision_creation_required?: boolean;
        decision_creation_endpoint?: string | null;
        decision_state?: 'created' | 'not_created' | string;
        decision_id?: string;
        owner_approval?: MarrowOwnerApprovalGuidance | null;
        [key: string]: unknown;
    };
    risk_gate_event?: {
        id: string | null;
        persistence: 'complete' | 'queued' | 'skipped_low_risk' | 'not_recorded_degraded' | string;
        [key: string]: unknown;
    };
    behavior_governance?: Record<string, unknown>;
    capacity_guidance?: {
        state: 'normal' | 'watch' | 'backpressure' | 'blocked';
        cache_ttl_seconds: number;
        recommended_batch_size: number;
        retry_after_seconds: number;
        safe_parallelism_hint: number;
        status_poll_interval_seconds: number;
        low_risk_continue_after_accept: boolean;
        high_risk_requires_fresh_gate: true;
        exact_next_action: string;
    };
    before_you_act_injection?: {
        required: boolean;
        state?: 'proceed' | 'warn' | 'block' | 'owner_approval_required';
        source: string;
        message: string | null;
        why_now?: string | null;
        noise_policy?: string | null;
        required_proof?: string[];
        missing_proof?: string[];
        owner_approval_required?: boolean;
        untrusted_memory_notice?: string | null;
        untrusted_memory_excerpt?: string | null;
        must_use_before_action: boolean;
        lesson_id: string | null;
        lesson_score: number | null;
        action_pattern: string | null;
        outcome_success: boolean | null;
        playbook_id: string | null;
        risk_level: string;
    };
    runtime_policy?: {
        interruption: 'proceed' | 'warn' | 'block' | 'owner_approval_required';
        quiet_for_normal_work: boolean;
        interrupts_when: string[];
        blocks_only_when: string[];
    };
    exact_next_action: string | null;
    auto_outcome_closure: Record<string, unknown> | null;
    client_update?: Record<string, unknown> | null;
    identified_workflow?: {
        contract?: string;
        matched?: boolean;
        skip_rediscovery?: boolean;
        id?: string | null;
        name?: string | null;
        reuse_instruction?: string;
        exact_next_action?: string;
        token_savings?: {
            expected_tokens_saved?: number;
            method?: string;
            basis?: string;
            confidence?: string;
        };
        [key: string]: unknown;
    } | null;
}
export interface MarrowAgentStatusResult {
    period: {
        days: number;
        start: string;
        end: string;
    };
    scope: {
        agent_id: string | null;
    };
    active: boolean;
    state: 'inactive' | 'warming_up' | 'needs_outcomes' | 'learning' | 'proving_value';
    summary: string;
    signals: {
        decisions_logged: number;
        outcomes_recorded: number;
        outcome_coverage: number;
        success_rate: number;
        saves: {
            period: number;
            total: number;
        };
        active_agents: number;
        first_decision_at: string | null;
        last_decision_at: string | null;
    };
    quality: {
        enough_signal: boolean;
        measurement_risk: 'low' | 'medium' | 'high';
    };
    proof: {
        recent_decision_count: number;
        last_decision_at: string | null;
        has_recent_outcomes: boolean;
        has_prevented_failures: boolean;
        raw_data_exposed: false;
    };
    next_actions: string[];
}
export interface MarrowIntelligence {
    similar: Array<{
        outcome: string;
        confidence: number;
    }>;
    similar_count: number;
    patterns: Array<{
        pattern_id: string;
        decision_type: string;
        frequency: number;
        confidence: number;
    }>;
    patterns_count: number;
    templates: Array<{
        steps: unknown[];
        success_rate: number;
    }>;
    shared: Array<{
        outcome: string;
    }>;
    causal_chain: unknown | null;
    success_rate: number;
    priority_score: number;
    insight: string | null;
    insights: ActionableInsight[];
    cluster_id: string | null;
}
export interface ThinkResult {
    decision_id: string;
    intelligence: MarrowIntelligence;
    stream_url: string;
    previous_committed?: boolean;
    sanitized?: boolean;
    upgrade_hint?: {
        message: string;
        tier: string;
        url: string;
    };
    marrow_contributed?: ThinkContribution;
    loop_warnings?: Array<{
        type: 'LOOP_DETECTED';
        severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
        message: string;
        previousFailure: {
            timestamp: string;
            action: string;
            outcome: string;
            reason: string;
        };
        recommendation?: {
            action: string;
            successCount: number;
            confidence: number;
        };
    }>;
}
export interface CommitInput {
    decision_id: string;
    success: boolean;
    outcome: string;
    caused_by?: string;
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
}
export interface MarrowAuditBundleParams {
    limit?: number;
    cursor?: string;
    from?: string;
    to?: string;
    decision?: string;
    agent_id?: string;
}
export interface CommitResult {
    committed: boolean;
    accepted?: boolean;
    outcome_state?: 'observed_unverified' | 'committed' | string;
    outcome_observation_id?: string | null;
    authorization_granted?: boolean;
    trusted_learning_applied?: boolean;
    governance?: Record<string, unknown> | null;
    exact_next_action?: string | null;
    success_rate?: number;
    insight?: string | null;
    narrative?: Narrative;
    marrow_contributed?: CommitContribution;
    token_value_signal?: MarrowTokenValueSignal | null;
    pre_action_gate?: {
        receipt_id?: string | null;
        decision?: string | null;
        enforced: boolean;
    } | null;
}
export interface MarrowModelUsageInput {
    billing_host?: string;
    usage_event_id?: string;
    occurred_at?: string;
    token_semantics?: 'input_includes_cache' | 'disjoint';
    usage_kind?: 'delta' | 'cumulative';
    usage_role?: 'task' | 'marrow_overhead';
    cache_write_tokens?: number;
    pricing_dimensions?: Record<string, string | number>;
    billing_mode?: 'api' | 'subscription';
    cost_source?: 'provider_response';
    coverage_complete?: boolean;
    overhead_complete?: boolean;
    baseline_usage_id?: string;
    comparison_id?: string;
    task_fingerprint?: string;
    constraints_fingerprint?: string;
    agent_id?: string | null;
    session_id?: string | null;
    workflow_id?: string | null;
    decision_id?: string | null;
    provider?: string;
    model?: string;
    input_tokens?: number;
    output_tokens?: number;
    cached_tokens?: number;
    total_tokens?: number;
    cost_usd?: number;
    latency_ms?: number;
    task_type?: string;
    action_type?: string;
    source?: string;
    marrow_intervention?: string;
    success?: boolean;
    baseline_tokens?: number;
    estimated_tokens_saved?: number;
    estimated_cost_saved_usd?: number;
    estimated_minutes_saved?: number;
}
export interface MarrowTokenValueSignal {
    enabled: true;
    capture_default: string;
    observed: Record<string, unknown>;
    savings: Record<string, unknown>;
    trend: Record<string, unknown>;
    top_models: Array<Record<string, unknown>>;
    proof_line: string;
    exact_next_action: string;
}
export interface MarrowModelUsageResult {
    recorded: boolean;
    usage_id: string;
    /** null when the service has no value signal for this account yet; never filled in locally. */
    token_value_signal: MarrowTokenValueSignal | null;
    value_proof_endpoint: string;
    batch_ingest_equivalent?: Record<string, unknown>;
    exact_next_action: string;
}
export interface StatusResult {
    status: string;
    version: string;
    tiers: number;
    uptime_ms: number;
}
export interface AgentPatternsResult {
    failure_patterns: Array<{
        decision_type: string;
        failure_rate: number;
        count: number;
        last_seen: string;
    }>;
    recurring_decisions: Array<{
        decision_type: string;
        frequency: number;
        avg_confidence: number;
        trend: string;
    }>;
    behavioral_drift: {
        success_rate_7d: number;
        success_rate_30d: number;
        drift: string;
        direction: string;
    };
    top_failure_types: string[];
    generated_at: string;
}
export interface OrientResult {
    warnings: Array<{
        type: string;
        failureRate: number;
        message: string;
        severity?: 'HIGH' | 'MEDIUM' | 'LOW';
    }>;
    serverWarnings?: Array<{
        severity: 'HIGH' | 'MEDIUM' | 'LOW';
        message: string;
        pattern: string;
        recommendation?: string;
    }>;
    loopState?: {
        isOpen: boolean;
        lastCommit: string | null;
    };
    shouldPause: boolean;
    detected_workflows?: unknown[];
    suggested_workflows?: unknown[];
    collective_intelligence?: Record<string, unknown> | null;
    trust?: string | null;
    answered_by?: string | null;
}
export interface WorkflowResult {
    success: boolean;
    data?: Record<string, unknown>;
    error?: string;
}
export interface MarrowNudgeResult {
    nudge: boolean;
    message: string | null;
    metrics: {
        total_decisions: number;
        decisions_since_last_nudge: number;
        nudged_at: string | null;
        nudged_decision_count: number;
        saves_count: number;
        highlights: Array<{
            key: string;
            label: string;
            delta_pct?: number;
            value?: number;
            sentence: string;
        }>;
        improvement?: unknown;
    } | null;
}
