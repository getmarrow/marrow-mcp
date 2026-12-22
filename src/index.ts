import { normalizeModelUsage } from './model-usage';
/**
 * @getmarrow/mcp — API Functions
 */

import { createHash, randomUUID } from 'node:crypto';

import type {
  ThinkResult,
  CommitResult,
  StatusResult,
  AgentPatternsResult,
  OrientResult,
  MarrowAskResult,
  WorkflowResult,
  MarrowDashboardResult,
  MarrowDecisionBriefRequest,
  MarrowDecisionBriefResult,
  MarrowAgentRuntimeRequest,
  MarrowAgentRuntimeResult,
  MarrowArbitrationRequest,
  MarrowFirstValueRequest,
  MarrowFirstValueResult,
  MarrowWorkflowGateRequest,
  MarrowWorkflowGateResult,
  MarrowDigestResult,
  MarrowAgentStatusResult,
  MarrowValueReportResult,
  MarrowModelUsageInput,
  MarrowModelUsageResult,
  MarrowNudgeResult,
  MarrowEnforcementRequest,
  MarrowEnforcementResult,
  MarrowApprovalLinkResult,
  MarrowApprovalWaitSummary,
  MarrowHostApprovalReceipt,
  MarrowHostApprovalReport,
  MarrowHostApprovalResult,
  MarrowOwnerApprovalStatus,
  MarrowOwnerApprovalStatusResult,
} from './types';
import type {
  MarrowClient,
  CreateApiKeyParams,
  CreateApiKeyResult,
  GetKeyAuditParams,
  GetKeyAuditResult,
  ListApiKeysResult,
  MarrowApiKey,
  RevokeApiKeyResult,
  RotateApiKeyResult,
} from '@getmarrow/sdk';
import { normalizeHomePathsInAction, redactSensitiveStrings, redactSensitiveText, redactSensitiveValue } from './redact';
export { normalizeHomePathsInAction };
import { recordLifecycleEvent, type LifecycleEvent } from './lifecycle-spool';
import { MCP_ADAPTER_VERSION } from './hook-contract';
import { invalidResponseError, MarrowRequestError, type PendingWriteReceipt, privacySafeIdempotencyKey, normalizeRequestError, reliableFetch, requestErrorFromResponse, responseRetryAfter } from './request-reliability';
import {
  approvalLinkPath,
  boundedPollAfterMs,
  highRiskRuntimeCanClose,
  highRiskRuntimeCanContinueWithProof,
  hostApprovalPath,
  arbitrationApprovalGuidance,
  ordinaryApprovalGuidance,
  ownerApprovalStatusPath,
  ownerLinkPolicy,
  runtimeDecisionMatchesAutoScope,
  isDegradedGateReceiptId,
  isOutcomeObservationOnlyCorrelationId,
  isOutcomeObservationOnlyRuntime,
  normalizeRuntimeResult,
  runtimeAuthorizationReceiptId,
  type OrdinaryApprovalGuidance,
} from './runtime-contract';

const fetch = reliableFetch;

export type { Narrative, CommitResult, CommitInput, MarrowAuditBundleParams } from './types';

const SOURCE_CLIENTS = new Set(['claude-code', 'cursor', 'windsurf', 'openclaw', 'codex', 'gemini', 'antigravity', 'grok', 'deepseek', 'qwen', 'kimi', 'minimax', 'cline', 'vscode', 'copilot', 'opencode', 'zed', 'continue', 'pi', 'roo-code', 'kilo-code', 'hermes', 'glm', 'custom', 'unknown']);

const SAFE_ARBITRATION_IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/;
const SAFE_ARBITRATION_EVIDENCE_KIND = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,39}$/;
const SAFE_ARBITRATION_EVIDENCE_REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$/;
const SAFE_OUTCOME_OBSERVATION_IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$/;
const SAFE_INSTRUCTION_REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
// Manual think/commit reconciliation (not marrow_auto, which owns its own budget).
// Wall-clock budget across all attempts of one operation; the same idempotency key
// and request hash are reused for every attempt.
const AGENT_WRITE_RECONCILIATION_BUDGET_DEFAULT_MS = 15_000;
const AGENT_WRITE_RECONCILIATION_BUDGET_MIN_MS = 1_000;
const AGENT_WRITE_RECONCILIATION_BUDGET_MAX_MS = 60_000;
const AGENT_WRITE_RECONCILIATION_MAX_ATTEMPTS = 12;
const AGENT_WRITE_RECONCILIATION_MIN_DELAY_MS = 250;
const AGENT_WRITE_RECONCILIATION_MAX_DELAY_MS = 5_000;
// Time that must remain after a wait for the resumed request to be worth sending.
const AGENT_WRITE_RECONCILIATION_REQUEST_MARGIN_MS = 500;

// Optional body field carrying the REAL remaining server lease. Older servers only
// send retry_after_ms (kept at 1000 for old clients). Single place to rename.
const PENDING_LEASE_REMAINING_FIELD = 'lease_remaining_ms';

/** Server-requested wait: lease field if valid, else retry_after_ms; then the larger Retry-After header. */
function pendingWriteRequestedWaitMs(data: Record<string, unknown>, headerWait: { delayMs: number | null; valid: boolean }): number | null {
  // An unreadable Retry-After is never turned into an earlier retry: wait at least 1 s.
  if (!headerWait.valid) return 1_000;
  const lease = traceMs(data[PENDING_LEASE_REMAINING_FIELD]);
  const body = lease !== null ? lease : traceMs(data.retry_after_ms);
  if (body === null && headerWait.delayMs === null) return null;
  return Math.max(body ?? 0, headerWait.delayMs ?? 0);
}

function writeReconciliationBudgetMs(): number {
  const configured = Number(process.env.MARROW_WRITE_RECONCILIATION_BUDGET_MS);
  return Number.isFinite(configured) && process.env.MARROW_WRITE_RECONCILIATION_BUDGET_MS !== ''
    ? Math.min(AGENT_WRITE_RECONCILIATION_BUDGET_MAX_MS,
      Math.max(AGENT_WRITE_RECONCILIATION_BUDGET_MIN_MS, Math.floor(configured)))
    : AGENT_WRITE_RECONCILIATION_BUDGET_DEFAULT_MS;
}

/**
 * Delay before resuming a pending write. A server-requested wait (lease field,
 * retry_after_ms or Retry-After, whichever is larger) is honored with a 250 ms floor
 * and no fixed ceiling: the caller stops with the resumable receipt when it does not
 * fit the remaining budget. Without guidance, exponential backoff (250 ms * 2^n,
 * capped at 5 s) with 50-100% jitter.
 */
export function writeReconciliationDelayMs(
  attemptIndex: number,
  requestedMs: number | null,
  random: () => number = Math.random,
): number {
  if (requestedMs !== null && Number.isFinite(requestedMs) && requestedMs >= 0) {
    return Math.max(AGENT_WRITE_RECONCILIATION_MIN_DELAY_MS, Math.ceil(requestedMs));
  }
  const exponential = Math.min(AGENT_WRITE_RECONCILIATION_MAX_DELAY_MS,
    AGENT_WRITE_RECONCILIATION_MIN_DELAY_MS * 2 ** Math.max(0, Math.min(10, attemptIndex)));
  return Math.min(AGENT_WRITE_RECONCILIATION_MAX_DELAY_MS,
    Math.max(AGENT_WRITE_RECONCILIATION_MIN_DELAY_MS, Math.ceil(exponential * (0.5 + 0.5 * random()))));
}
const AUTO_MANAGED_WRITE = Symbol('marrow-auto-managed-write');
const AUTO_HTTP_TRACE = Symbol('marrow-auto-http-trace');
const AUTO_HTTP_TRACE_ERROR = Symbol('marrow-auto-http-trace-error');
const AUTO_HTTP_TRACE_LIMIT = 12;
const INSTRUCTION_REFERENCE_LONG_DIGIT_RUN = /\d{7,}/;
const INSTRUCTION_REFERENCE_DATE = /(?:^|[._:-])(?:(?:19|20)\d{2}[._:-](?:0?[1-9]|1[0-2])[._:-](?:0?[1-9]|[12]\d|3[01])|(?:0?[1-9]|1[0-2])[._:-](?:0?[1-9]|[12]\d|3[01])[._:-](?:19|20)\d{2})(?:$|[._:-])/;
const INSTRUCTION_REFERENCE_PROVIDER_ID = /^(?:telegram|tg|discord|slack|signal|whatsapp|wa|matrix|imessage|message|msg|chat|user|thread|channel|room|dm|sms|device)[_:.-]?[A-Za-z]*\d+[A-Za-z0-9_-]*$/i;
const INSTRUCTION_REFERENCE_IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const INSTRUCTION_REFERENCE_IPV6 = /^(?:[a-f0-9]{0,4}:){2,}[a-f0-9:.]{0,}$/i;
const INSTRUCTION_REFERENCE_DOMAIN = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;
const INSTRUCTION_REFERENCE_ERROR = 'instruction_ref must be a privacy-safe opaque identifier (1-128 characters using A-Z, a-z, 0-9, ., _, :, or -); date-like references, long digit runs, provider IDs, addresses, and domains are not allowed.';
const SECRETISH_ARBITRATION_REFERENCE =
  /(?:^|[._:-])(?:secret|token|password|credential|api[_-]?key|authorization|bearer)(?:$|[._:-])|^(?:sk|pk|ghp|github_pat|npm|cfut|mrw)_[A-Za-z0-9_-]+$/i;

function preserveOpaqueArbitrationValue(
  value: string,
  pattern: RegExp,
  field: string
): string {
  if (value !== value.trim()
    || !pattern.test(value)
    || SECRETISH_ARBITRATION_REFERENCE.test(value)) {
    throw new TypeError(`Agent arbitration ${field} must be a safe opaque identifier.`);
  }
  return value;
}

function preserveInstructionReference(value: unknown): string {
  if (typeof value !== 'string') {
    throw new TypeError(INSTRUCTION_REFERENCE_ERROR);
  }
  const domainSuffix = value.split('.').pop() || '';
  const domainLike = INSTRUCTION_REFERENCE_DOMAIN.test(value) && /^[a-z]{2,}$/i.test(domainSuffix);
  if (value !== value.trim()
    || !SAFE_INSTRUCTION_REFERENCE.test(value)
    || /^\d+$/.test(value)
    || INSTRUCTION_REFERENCE_LONG_DIGIT_RUN.test(value)
    || INSTRUCTION_REFERENCE_DATE.test(value)
    || INSTRUCTION_REFERENCE_PROVIDER_ID.test(value)
    || INSTRUCTION_REFERENCE_IPV4.test(value)
    || INSTRUCTION_REFERENCE_IPV6.test(value)
    || /^(?:https?:|www\.)/i.test(value)
    || domainLike) {
    throw new TypeError(INSTRUCTION_REFERENCE_ERROR);
  }
  return value;
}

function defaultSourceClient(): string {
  const raw = String(process.env.MARROW_CLIENT || process.env.MARROW_HARNESS || process.env.MARROW_AGENT_CLIENT || '').trim().toLowerCase().replace(/\s+/g, '-').replace(/^@/, '');
  const aliases: Record<string, string> = {
    claude: 'claude-code',
    claude_code: 'claude-code',
    'claude-code': 'claude-code',
    cursor: 'cursor',
    windsurf: 'windsurf',
    openclaw: 'openclaw',
    codex: 'codex',
    'openai-codex': 'codex',
    gemini: 'gemini',
    google: 'gemini',
    antigravity: 'antigravity',
    agy: 'antigravity',
    grok: 'grok',
    deepseek: 'deepseek',
    qwen: 'qwen',
    kimi: 'kimi',
    minimax: 'minimax',
    cline: 'cline',
    vscode: 'vscode',
    'vscode-copilot': 'vscode',
    'vs-code': 'vscode',
    'visual-studio-code': 'vscode',
    copilot: 'copilot',
    'github-copilot': 'copilot',
    opencode: 'opencode',
    'open-code': 'opencode',
    zed: 'zed',
    'zed-editor': 'zed',
    continue: 'continue',
    'continue-dev': 'continue',
    pi: 'pi',
    'pi-coding-agent': 'pi',
    'roo-code': 'roo-code',
    roo_code: 'roo-code',
    roocode: 'roo-code',
    roo: 'roo-code',
    'kilo-code': 'kilo-code',
    kilo_code: 'kilo-code',
    kilocode: 'kilo-code',
    kilo: 'kilo-code',
    hermes: 'hermes',
    'hermes-agent': 'hermes',
    glm: 'glm',
  };
  return aliases[raw] || (SOURCE_CLIENTS.has(raw) ? raw : 'custom');
}


/**
 * Validate a path parameter to prevent path traversal attacks.
 * Only allows alphanumeric, hyphens, underscores, and dots, starting with a
 * letter or digit, and never `..` anywhere: `.`, `..` and `a..b` would let a
 * fixed-method request with the caller's key reach another route.
 * Every id the service mints (UUIDs, `lease_`/`replay_`/`rtdec_` forms,
 * template slugs) passes.
 */
export function validatePathParam(value: string, paramName: string): string {
  if (!value || typeof value !== 'string') {
    throw new Error(`${paramName} is required`);
  }
  if (!/^[a-zA-Z0-9_.\-]+$/.test(value)) {
    throw new Error(`${paramName} contains invalid characters`);
  }
  if (value.length > 256) {
    throw new Error(`${paramName} exceeds maximum length`);
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,255}$/.test(value) || value.includes('..')) {
    throw new Error(`${paramName} must start with a letter or digit and must not contain ".."`);
  }
  return value;
}

const REPLAY_CONSTRAINT_STRING_FIELDS = new Set([
  'environment',
  'tests',
  'policy_profile_id',
  'workflow_type',
  'task_type',
]);
const REPLAY_CONSTRAINT_BOOLEAN_FIELDS = new Set(['required_proof', 'same_workspace']);
const REPLAY_INPUT_FIELDS = new Set([
  'comparison_id',
  'source_decision_id',
  'workspace_binding_id',
  'constraints',
  'baseline',
  'candidate',
]);
const REPLAY_OUTCOME_REFERENCE_FIELDS = new Set(['decision_id', 'label']);
const SAFE_REPLAY_DECISION_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const SAFE_REPLAY_LABEL = /^[A-Za-z0-9._:-]{1,80}$/;
const SAFE_REPLAY_WORKSPACE_BINDING_ID = /^workspace_[a-f0-9]{24}$/;

function boundCoordinationAgent(input: Record<string, unknown>, agentId?: string): string {
  const boundAgentId = typeof agentId === 'string' ? agentId.trim() : '';
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(boundAgentId)) {
    throw new TypeError('A bound Marrow fleet agent id is required for coordination mutations.');
  }
  for (const field of ['agent_id', 'source_agent_id']) {
    const supplied = input[field];
    if (supplied != null && String(supplied).trim() !== boundAgentId) {
      throw new TypeError(`${field} must match the authenticated Marrow fleet agent id.`);
    }
  }
  return boundAgentId;
}

function normalizeReplayConstraints(value: unknown): Record<string, string | boolean> {
  if (value == null) return {};
  if (typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError('constraints must be a bounded object.');
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length > 7) throw new TypeError('constraints exceeds the maximum field count.');
  const normalized: Record<string, string | boolean> = {};
  for (const [key, raw] of entries.sort(([left], [right]) => left.localeCompare(right))) {
    if (REPLAY_CONSTRAINT_BOOLEAN_FIELDS.has(key)) {
      if (typeof raw !== 'boolean') throw new TypeError(`constraints.${key} must be boolean.`);
      normalized[key] = raw;
      continue;
    }
    if (!REPLAY_CONSTRAINT_STRING_FIELDS.has(key)) {
      throw new TypeError(`constraints.${key} is not allowed.`);
    }
    const text = typeof raw === 'string' ? raw.trim() : '';
    if (!/^[A-Za-z0-9._:-]{1,80}$/.test(text)) {
      throw new TypeError(`constraints.${key} must be a bounded identifier.`);
    }
    normalized[key] = text;
  }
  return normalized;
}

function requiredReplayDecisionId(value: unknown, field: string): string {
  if (typeof value !== 'string' || !value) {
    throw new TypeError(`${field} is required.`);
  }
  if (!SAFE_REPLAY_DECISION_ID.test(value)) {
    throw new TypeError(`${field} must be a safe identifier using 1-128 letters, numbers, dots, underscores, colons, or hyphens.`);
  }
  return value;
}

function optionalReplayWorkspaceBindingId(value: unknown): string | undefined {
  if (value == null) return undefined;
  if (typeof value !== 'string' || !SAFE_REPLAY_WORKSPACE_BINDING_ID.test(value)) {
    throw new TypeError('workspace_binding_id must be a valid Marrow workspace binding identifier.');
  }
  return value;
}

function normalizeReplayOutcomeReference(
  value: unknown,
  field: 'baseline' | 'candidate'
): { decision_id: string; label?: string } {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(`${field} must be a bounded replay outcome reference.`);
  }
  const reference = value as Record<string, unknown>;
  if (Object.keys(reference).some((key) => !REPLAY_OUTCOME_REFERENCE_FIELDS.has(key))) {
    throw new TypeError(`${field} contains unsupported fields.`);
  }
  const decisionId = requiredReplayDecisionId(reference.decision_id, `${field}.decision_id`);
  if (!Object.prototype.hasOwnProperty.call(reference, 'label')) {
    return { decision_id: decisionId };
  }
  if (typeof reference.label !== 'string'
    || !SAFE_REPLAY_LABEL.test(reference.label)
    || SECRETISH_ARBITRATION_REFERENCE.test(reference.label)) {
    throw new TypeError(`${field}.label must be a privacy-safe identifier using 1-80 letters, numbers, dots, underscores, colons, or hyphens.`);
  }
  return { decision_id: decisionId, label: reference.label };
}

/**
 * Validate and sanitize a base URL. Requires HTTPS.
 */
export function validateBaseUrl(rawUrl: string): string {
  if (!rawUrl || /[\s\p{Cc}\p{Cf}\\*]/u.test(rawUrl)) {
    throw new Error('MARROW_BASE_URL is not a valid URL');
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    // The raw value is not echoed: it may carry credentials.
    throw new Error('MARROW_BASE_URL is not a valid URL');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('MARROW_BASE_URL must use HTTPS');
  }
  if (parsed.username || parsed.password) {
    throw new Error('MARROW_BASE_URL must not contain a user name or password');
  }
  if (parsed.search || parsed.hash || /[?#]/.test(rawUrl)) {
    throw new Error('MARROW_BASE_URL must not contain a query string or fragment');
  }
  if (/@/.test(rawUrl)) {
    throw new Error('MARROW_BASE_URL is not a valid URL');
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

/**
 * Check HTTP response status and parse JSON safely.
 * Throws a descriptive error for non-OK responses.
 */
async function safeJsonResponse(res: Response): Promise<any> {
  if (!res.ok) {
    let detail: Record<string, unknown> | undefined;
    try {
      const contentType = res.headers.get('content-type') || '';
      if (contentType.includes('json')) detail = await res.json() as Record<string, unknown>;
    } catch (error) {
      const failure = normalizeRequestError(error);
      if (failure.code === 'request_timeout') throw failure;
      // Malformed error bodies do not hide the authoritative HTTP status.
    }
    throw requestErrorFromResponse(res, detail);
  }
  let json: any;
  try {
    json = await res.json();
  } catch (error) {
    const failure = normalizeRequestError(error);
    if (failure.code === 'request_timeout') throw failure;
    throw invalidResponseError();
  }
  if (!json || typeof json !== 'object' || Array.isArray(json) || json.error) {
    throw invalidResponseError();
  }
  return json;
}

async function fetchJsonResponse(url: string, init: RequestInit = {}): Promise<any> {
  return fetch(url, init, { consumeResponse: safeJsonResponse });
}

function requireObjectData(value: unknown): Record<string, any> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length === 0) {
    throw invalidResponseError();
  }
  return value as Record<string, any>;
}

function requireRuntimeResult(value: unknown): MarrowAgentRuntimeResult {
  const runtime = normalizeRuntimeResult(value);
  if (!runtime) throw invalidResponseError();
  return runtime;
}

type QueuedRequest = {
  url: string;
  init: RequestInit;
  attempts: number;
};

const retryQueue: QueuedRequest[] = [];
let retryQueueDraining = false;

function isRetryableStatus(status: number): boolean {
  return [408, 425, 429, 500, 502, 503, 504].includes(status);
}

function isRetryableError(error: unknown): boolean {
  const message = error instanceof Error ? error.message.toLowerCase() : String(error).toLowerCase();
  if (/\b(401|403|unauthorized|forbidden|invalid api key|insufficient scope|proof pack|required proof|policy|blocked)\b/.test(message)) {
    return false;
  }
  return /\b(timeout|timed out|econnreset|enotfound|eai_again|network|fetch failed|temporar|rate limit)\b/.test(message);
}

async function drainRetryQueue(): Promise<void> {
  if (retryQueueDraining || retryQueue.length === 0) return;
  retryQueueDraining = true;
  const remaining: QueuedRequest[] = [];
  try {
    const queued = retryQueue.splice(0, 5);
    for (const item of queued) {
      try {
        const res = await fetch(item.url, item.init);
        const ok = res.ok;
        const status = res.status;
        await res.body?.cancel().catch(() => undefined);
        if (!ok && isRetryableStatus(status) && item.attempts < 2) {
          remaining.push({ ...item, attempts: item.attempts + 1 });
        }
      } catch (error) {
        if (isRetryableError(error) && item.attempts < 2) {
          remaining.push({ ...item, attempts: item.attempts + 1 });
        }
      }
    }
  } finally {
    retryQueue.unshift(...remaining);
    retryQueueDraining = false;
  }
}

async function fetchWithRetryQueue(url: string, init: RequestInit, queueable = false): Promise<any> {
  await drainRetryQueue();
  let queued = false;
  try {
    return await fetch(url, init, { consumeResponse: async (res) => {
      if (queueable && !res.ok && isRetryableStatus(res.status)) {
        if (retryQueue.length >= 25) retryQueue.shift();
        retryQueue.push({ url, init, attempts: 0 });
        queued = true;
      }
      return safeJsonResponse(res);
    } });
  } catch (error) {
    if (queueable && !queued && isRetryableError(error)) {
      if (retryQueue.length >= 25) retryQueue.shift();
      retryQueue.push({ url, init, attempts: 0 });
    }
    throw error;
  }
}

function buildHeaders(
  apiKey: string,
  sessionId?: string,
  contentType?: string,
  agentId?: string
): Record<string, string> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${apiKey}`,
  };
  if (contentType) {
    headers['Content-Type'] = contentType;
  }
  if (sessionId) {
    const safe = sessionId.replace(/[^\x20-\x7E]/g, '').slice(0, 256);
    if (safe) {
      headers['X-Marrow-Session-Id'] = safe;
    }
  }
  if (agentId) {
    const safe = agentId.replace(/[^\x20-\x7E]/g, '').slice(0, 256);
    if (safe) {
      headers['X-Marrow-Agent-Id'] = safe;
    }
  }
  headers['X-Marrow-Client'] = defaultSourceClient();
  headers['X-Marrow-Package'] = '@getmarrow/mcp';
  headers['X-Marrow-Package-Version'] = MCP_ADAPTER_VERSION;
  return headers;
}

function createSdkClient(apiKey: string, baseUrl: string, sessionId?: string, agentId?: string): MarrowClient {
  // Lazy-load @getmarrow/sdk only for key-management calls so hooks avoid eager SDK import overhead.
  const { MarrowClient: SdkClient } = require('@getmarrow/sdk') as typeof import('@getmarrow/sdk');
  return new SdkClient(apiKey, { baseUrl, sessionId, agentId });
}

function runtimeGateReceiptId(runtime: MarrowAgentRuntimeResult | null): string | null {
  return runtimeAuthorizationReceiptId(runtime);
}

function runtimeGateCanAuthorizeCommit(runtime: MarrowAgentRuntimeResult | null): boolean {
  if (!runtimeGateReceiptId(runtime) || !runtime) return false;
  return (runtime.authorization_state === 'hard_gate' && runtime.hard_gate_obtained === true)
    || (runtime.authorization_state === 'advisory_only' && runtime.hard_gate_obtained === false)
    || (runtime.authorization_state === 'low_risk_allowed' && runtime.hard_gate_obtained === false);
}

function runtimeGateCanSubmitOutcomeObservation(runtime: MarrowAgentRuntimeResult | null): boolean {
  if (isOutcomeObservationOnlyRuntime(runtime)) return true;
  const receiptId = runtimeGateReceiptId(runtime);
  return Boolean(
    runtime
    && receiptId
    && runtime.runtime_authorization?.id === receiptId
    && runtime.runtime_authorization.durable === true
    && runtime.fresh_runtime_response === true
    && runtime.guidance_obtained === true,
  );
}

function runtimeGateMatchesCommitScope(
  runtime: MarrowAgentRuntimeResult,
  params: { action: string; decision_id: string },
  sessionId?: string,
  agentId?: string,
): boolean {
  // Match the exact runtime action sent over the wire: secret redaction first, then $HOME -> ~ normalization.
  const action = normalizeHomePathsInAction(redactSensitiveText(params.action));
  const observationOnly = isOutcomeObservationOnlyRuntime(runtime);
  const runtimeDecisionId = observationOnly
    ? runtime.runtime_authorization?.decision_id || runtime.decision_id
    : runtime.runtime_authorization?.decision_state === 'created'
      ? runtime.runtime_authorization.decision_id || runtime.decision_id
      : undefined;
  return runtime.action === action
    && (!observationOnly || Boolean(runtimeDecisionId))
    && (!runtimeDecisionId || runtimeDecisionId === params.decision_id)
    && (!sessionId || !runtime.session_id || runtime.session_id === sessionId)
    && (!agentId || !runtime.agent_id || runtime.agent_id === agentId);
}

function isDurableObservedOutcome(value: Record<string, unknown>): boolean {
  return value.accepted === true
    && value.committed === false
    && value.outcome_state === 'observed_unverified'
    && typeof value.outcome_observation_id === 'string'
    && SAFE_OUTCOME_OBSERVATION_IDENTIFIER.test(value.outcome_observation_id)
    && value.authorization_granted === false
    && value.trusted_learning_applied === false
    && typeof value.exact_next_action === 'string'
    && value.exact_next_action.trim().length > 0;
}

type AgentWriteKind = 'think' | 'commit';

function invocationIdempotencyKey(kind: AgentWriteKind, supplied?: string): string {
  if (supplied !== undefined) {
    if (!privacySafeIdempotencyKey(supplied)) {
      throw new TypeError('Idempotency key must be a bounded privacy-safe identifier.');
    }
    return supplied;
  }
  return `mcp-${kind}:${randomUUID()}`;
}

function reconciliationError(exhausted: boolean, pendingReceipt?: PendingWriteReceipt, retryAfterMs?: number): MarrowRequestError {
  return new MarrowRequestError({
    code: 'invalid_response',
    backendCode: exhausted ? 'MCP_RECONCILIATION_EXHAUSTED' : 'MCP_RECONCILIATION_INVALID',
    message: exhausted
      ? 'Marrow write reconciliation did not complete within the bounded retry window'
      : 'Marrow returned an invalid write reconciliation response',
    status: 202,
    retryable: exhausted,
    // Report the real retry hint (server lease/Retry-After or the backoff that did not fit).
    retryAfterMs: exhausted ? Math.max(250, Math.ceil(retryAfterMs ?? 1000)) : null,
    pendingReceipt,
    exactFix: exhausted
      ? 'Resume with the pending receipt key and request_hash, unchanged arguments, credentials, agent and session. Do not act, create another decision, or assume closure.'
      : 'Check Marrow status and retry explicitly; do not accept or act on the malformed pending response.',
  });
}

function validCorrelationId(value: unknown): value is string {
  return typeof value === 'string'
    && value.length > 0
    && value.length <= 256
    && value === value.trim()
    && !/[\u0000-\u001f\u007f-\u009f]/.test(value);
}

function pendingWriteReconciliation(
  kind: AgentWriteKind,
  value: Record<string, unknown>,
  idempotencyKey: string,
  expectedDecisionId?: string,
): { decisionId: string | null } | null {
  if (value.retryable !== true || value.committed !== false || value.idempotency_key !== idempotencyKey) {
    return null;
  }
  if (kind === 'think') {
    const decisionId = value.decision_id === undefined ? null
      : validCorrelationId(value.decision_id) ? value.decision_id : undefined;
    if (decisionId === undefined) return null;
    const typed = value.reconciliation_contract !== undefined;
    if (typed && (value.reconciliation_contract !== 'agent_write_reconciliation.v1'
      || value.reconciliation_operation !== 'think' || value.safe_to_continue !== false)) return null;
    const canonicalPending = value.phase === 'think_pending' && value.resumable === true
      && value.safe_to_continue !== true
      // The server sizes retry_after_ms to the remaining lease; any finite,
      // non-negative number (or none) is valid guidance and is clamped when used.
      && (value.retry_after_ms === undefined || value.retry_after_ms === null
        || (typeof value.retry_after_ms === 'number' && Number.isFinite(value.retry_after_ms)
          && value.retry_after_ms >= 0));
    const state = value.reconciliation_state;
    const validState = state === 'runtime_continuation_persistence_pending' && value.decision_state === 'created'
      || state === 'runtime_decision_authority_pending' && value.decision_state === 'pending' && decisionId === null
      || state === 'pending' && (value.decision_state === 'pending' && decisionId === null
        || value.decision_state === 'created');
    if (canonicalPending && validState) return { decisionId };
    // Keep the earlier documented identifier-bearing continuation contract compatible.
    if (!typed && decisionId && state === 'runtime_continuation_persistence_pending'
      && value.decision_state === 'created' && value.safe_to_continue !== true) return { decisionId };
    return null;
  }
  if (!validCorrelationId(value.decision_id) || value.decision_id !== expectedDecisionId) return null;
  if (value.reconciliation_state === 'pending') return { decisionId: value.decision_id };
  return value.reconciliation_state === 'runtime_continuation_invalidation_pending'
    && value.outcome_persisted === true ? { decisionId: value.decision_id } : null;
}

async function waitForWriteReconciliation(delayMs: number, signal?: AbortSignal): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const abort = () => {
      if (timer) clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
      reject(normalizeRequestError(signal?.reason || new DOMException('Aborted', 'AbortError')));
    };
    if (signal?.aborted) {
      abort();
      return;
    }
    timer = setTimeout(() => {
      signal?.removeEventListener('abort', abort);
      resolve();
    }, delayMs);
    signal?.addEventListener('abort', abort, { once: true });
  });
}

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
type AutoTraceableError = Error & { [AUTO_HTTP_TRACE_ERROR]?: MarrowAutoHttpTrace };
const AUTO_HTTP_STATE_CODES = new Set([
  'runtime_pending', 'think_pending', 'commit_pending', 'pending',
  'created', 'committed', 'closed', 'replayed', 'idempotent_replay',
  'lost_ack_recovered', 'duplicate', 'original', 'new',
]);

function traceMs(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.min(60_000, Math.round(value))
    : null;
}

function traceCode(value: unknown): string | null {
  const code = typeof value === 'string' ? value.toLowerCase() : '';
  return AUTO_HTTP_STATE_CODES.has(code) ? code : null;
}

function serverTimingEvidence(data?: Record<string, unknown>): Pick<
  MarrowAutoHttpAttempt,
  'server_timings_ms' | 'server_timing_coverage'
> {
  const timings: Record<string, number> = {};
  const add = (name: string, value: unknown) => {
    const duration = traceMs(value);
    if (duration !== null && timings[name] === undefined) timings[name] = duration;
  };
  const performanceShape = data?.performance;
  if (performanceShape && typeof performanceShape === 'object' && !Array.isArray(performanceShape)) {
    const performanceData = performanceShape as Record<string, unknown>;
    add('auth_ms', performanceData.auth_ms);
    add('parse_ms', performanceData.parse_ms);
    const nestedTimings = performanceData.timings;
    if (nestedTimings && typeof nestedTimings === 'object' && !Array.isArray(nestedTimings)) {
      const nestedData = nestedTimings as Record<string, unknown>;
      add('auth_ms', nestedData.auth_ms);
      add('parse_ms', nestedData.parse_ms);
    }
  }
  return {
    server_timings_ms: timings,
    // The backend's detailed think/commit DB and DO stage timings are deferred
    // query-performance records, not response fields. These response spans can
    // therefore be partial at best.
    server_timing_coverage: Object.keys(timings).length ? 'partial' : 'unavailable',
  };
}

function appendAutoHttpAttempt(
  trace: AutoHttpTraceBuffer | undefined,
  input: Omit<MarrowAutoHttpAttempt, 'actual_wait_ms'>,
): MarrowAutoHttpAttempt | null {
  if (!trace) return null;
  if (trace.attempts.length >= AUTO_HTTP_TRACE_LIMIT) {
    trace.dropped_count += 1;
    return null;
  }
  const attempt = { ...input, actual_wait_ms: 0 };
  trace.attempts.push(attempt);
  return attempt;
}

function snapshotAutoHttpTrace(trace: AutoHttpTraceBuffer): MarrowAutoHttpTrace {
  return {
    attempts: trace.attempts.map((attempt) => ({
      ...attempt,
      server_timings_ms: { ...attempt.server_timings_ms },
    })),
    dropped_count: trace.dropped_count,
  };
}

function attachAutoHttpTrace(error: unknown, trace: AutoHttpTraceBuffer): unknown {
  if (error instanceof Error) {
    Object.defineProperty(error, AUTO_HTTP_TRACE_ERROR, {
      value: snapshotAutoHttpTrace(trace),
      configurable: true,
    });
  }
  return error;
}

export function marrowAutoHttpTraceFromError(error: unknown): MarrowAutoHttpTrace | null {
  if (!(error instanceof Error)) return null;
  const trace = (error as AutoTraceableError)[AUTO_HTTP_TRACE_ERROR];
  return trace ? snapshotAutoHttpTrace(trace) : null;
}

async function fetchAgentWrite(
  url: string,
  init: RequestInit,
  kind: AgentWriteKind,
  idempotencyKey: string,
  expectedDecisionId?: string,
  autoManaged = false,
  expectedRequestHash?: string,
  autoHttpTrace?: AutoHttpTraceBuffer,
): Promise<{ response: Response; data: Record<string, unknown> }> {
  const headers = new Headers(init.headers);
  // Bind the canonical wire body and authenticated scope without exposing either.
  const requestHash = createHash('sha256').update(JSON.stringify(canonicalAutoBindingValue({
    url, key: idempotencyKey, body: JSON.parse(String(init.body)),
    authorization: headers.get('Authorization'),
    session: headers.get('X-Marrow-Session-Id'), agent: headers.get('X-Marrow-Agent-Id'),
  }))).digest('hex');
  if (expectedRequestHash !== undefined && (!/^[a-f0-9]{64}$/.test(expectedRequestHash)
    || expectedRequestHash !== requestHash)) {
    throw new TypeError('Pending request hash does not match this exact operation and authenticated scope.');
  }
  const pendingReceipt: PendingWriteReceipt = {
    contract: 'mcp_write_pending.v1', operation: kind, committed: false, safe_to_continue: false,
    idempotency_key: idempotencyKey, request_hash: requestHash,
  };
  let reconciledDecisionId: string | null = null;
  // A manual receipt resume must validate its very first terminal response.
  let reconciling = expectedRequestHash !== undefined;
  const reconciliationStarted = performance.now();
  const reconciliationBudgetMs = writeReconciliationBudgetMs();
  for (let attempt = 0; attempt < AGENT_WRITE_RECONCILIATION_MAX_ATTEMPTS; attempt += 1) {
    // Automatic writes have one retry owner and leave room for exact replay
    // after a lost ACK inside marrowAuto's unchanged total response deadline.
    const requestStarted = performance.now();
    let receivedStatus: number | null = null;
    let response: Response;
    let json: any;
    try {
      const consumed = await reliableFetch(url, init, autoManaged
        ? {
          retryOwner: 'caller',
          timeoutMs: 4_000,
          consumeResponse: async (currentResponse) => {
            receivedStatus = currentResponse.status;
            return { response: currentResponse, json: await safeJsonResponse(currentResponse) };
          },
        }
        : {
          consumeResponse: async (currentResponse) => {
            receivedStatus = currentResponse.status;
            return { response: currentResponse, json: await safeJsonResponse(currentResponse) };
          },
        });
      response = consumed.response;
      json = consumed.json;
    } catch (error) {
      const failure = normalizeRequestError(error);
      appendAutoHttpAttempt(autoHttpTrace, {
        route_phase: kind,
        duration_ms: traceMs(performance.now() - requestStarted) || 0,
        status: receivedStatus ?? failure.status,
        error_category: failure.code,
        typed_timeout: failure.code === 'request_timeout',
        pending_code: null,
        replay_code: null,
        ...serverTimingEvidence(),
        requested_wait_ms: traceMs(failure.retryAfterMs),
      });
      throw error;
    }
    if (!json.data || typeof json.data !== 'object' || Array.isArray(json.data)) {
      appendAutoHttpAttempt(autoHttpTrace, {
        route_phase: kind,
        duration_ms: traceMs(performance.now() - requestStarted) || 0,
        status: response.status,
        error_category: 'invalid_response',
        typed_timeout: false,
        pending_code: null,
        replay_code: null,
        ...serverTimingEvidence(),
        requested_wait_ms: null,
      });
      throw invalidResponseError();
    }
    const data = json.data as Record<string, unknown>;
    const headerWait = responseRetryAfter(response);
    const requestedWait = pendingWriteRequestedWaitMs(data, headerWait);
    const traceAttempt = appendAutoHttpAttempt(autoHttpTrace, {
      route_phase: kind,
      duration_ms: traceMs(performance.now() - requestStarted) || 0,
      status: response.status,
      error_category: null,
      typed_timeout: false,
      pending_code: response.status === 202
        ? traceCode(data.pending_code) || traceCode(data.phase) || `${kind}_pending`
        : null,
      replay_code: traceCode(data.replay_code) || traceCode(data.replay_state)
        || (data.replayed === true ? 'replayed' : null),
      ...serverTimingEvidence(data),
      requested_wait_ms: requestedWait,
    });
    if (autoManaged) {
      const retryGuidance = responseRetryAfter(response);
      if (!retryGuidance.valid) {
        data.resumable = false;
        data.retryable = false;
        data.retry_after_ms = null;
      } else if (retryGuidance.delayMs !== null) {
        const bodyDelay = typeof data.retry_after_ms === 'number' && Number.isFinite(data.retry_after_ms)
          ? data.retry_after_ms : 0;
        data.retry_after_ms = Math.max(bodyDelay, retryGuidance.delayMs);
      }
      if ((data.idempotency_key !== undefined && data.idempotency_key !== idempotencyKey)
        || (kind === 'commit' && data.decision_id !== undefined && data.decision_id !== expectedDecisionId)
        || (response.status === 202 && data.committed === true)) {
        throw reconciliationError(false);
      }
      // Canonical write reconciliation predates auto's phase/resumable fields.
      // Adapt only a validated exact-operation pending response.
      if (response.status === 202 && retryGuidance.valid && data.resumable !== false
        && pendingWriteReconciliation(kind, data, idempotencyKey, expectedDecisionId)) {
        data.phase = `${kind}_pending`;
        data.resumable = true;
      }
    }
    // marrow_auto owns its existing phase/budget continuation contract. Its
    // reserved keys are created only by autoIdempotencyKey below.
    if (response.status === 202 && autoManaged) {
      return { response, data };
    }
    if (response.status !== 202 || (kind === 'commit' && data.outcome_state === 'observed_unverified')) {
      if (reconciling) {
        if (data.idempotency_key !== undefined && data.idempotency_key !== idempotencyKey) {
          throw reconciliationError(false);
        }
        if (kind === 'think' && (!validCorrelationId(data.decision_id)
          || (reconciledDecisionId && data.decision_id !== reconciledDecisionId))) {
          throw reconciliationError(false);
        }
        if (kind === 'commit' && data.decision_id !== undefined && data.decision_id !== expectedDecisionId) {
          throw reconciliationError(false);
        }
      }
      return { response, data };
    }

    const pending = pendingWriteReconciliation(kind, data, idempotencyKey, expectedDecisionId);
    if (!pending || (reconciledDecisionId && pending.decisionId && pending.decisionId !== reconciledDecisionId)) {
      throw reconciliationError(false);
    }
    reconciling = true;
    if (pending.decisionId) reconciledDecisionId = pending.decisionId;
    // Resume the SAME operation after the server's guidance (or jittered backoff).
    // If the wait plus a useful request cannot fit the budget, stop and hand back
    // the resumable pending receipt: never success, never a second decision.
    const delayMs = writeReconciliationDelayMs(attempt, requestedWait);
    const remainingBudget = reconciliationBudgetMs - (performance.now() - reconciliationStarted);
    if (attempt + 1 >= AGENT_WRITE_RECONCILIATION_MAX_ATTEMPTS
      || remainingBudget - delayMs < AGENT_WRITE_RECONCILIATION_REQUEST_MARGIN_MS) {
      throw reconciliationError(true, pendingReceipt, delayMs);
    }
    const waitStarted = performance.now();
    await waitForWriteReconciliation(delayMs, init.signal || undefined);
    if (traceAttempt) traceAttempt.actual_wait_ms = traceMs(performance.now() - waitStarted) || 0;
  }
  throw reconciliationError(true, pendingReceipt);
}

function clampPeriodDays(value: string | number | undefined, defaultDays: number = 7): number {
  const parsed = typeof value === 'number' ? value : parseInt(String(value || defaultDays), 10);
  if (!Number.isFinite(parsed)) return defaultDays;
  return Math.min(90, Math.max(1, Math.floor(parsed)));
}

export async function marrowCreateKey(
  apiKey: string,
  baseUrl: string,
  params: CreateApiKeyParams,
  sessionId?: string,
  agentId?: string
): Promise<CreateApiKeyResult> {
  return createSdkClient(apiKey, baseUrl, sessionId, agentId).createApiKey(params);
}

export async function marrowListKeys(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string
): Promise<ListApiKeysResult> {
  return createSdkClient(apiKey, baseUrl, sessionId, agentId).listApiKeys();
}

export async function marrowGetKey(
  apiKey: string,
  baseUrl: string,
  id: string,
  sessionId?: string,
  agentId?: string
): Promise<MarrowApiKey | null> {
  return createSdkClient(apiKey, baseUrl, sessionId, agentId).getApiKey(id);
}

export async function marrowRevokeKey(
  apiKey: string,
  baseUrl: string,
  id: string,
  sessionId?: string,
  agentId?: string
): Promise<RevokeApiKeyResult> {
  return createSdkClient(apiKey, baseUrl, sessionId, agentId).revokeApiKey(id);
}

export async function marrowRotateKey(
  apiKey: string,
  baseUrl: string,
  id: string,
  sessionId?: string,
  agentId?: string
): Promise<RotateApiKeyResult> {
  return createSdkClient(apiKey, baseUrl, sessionId, agentId).rotateApiKey(id);
}

export async function marrowGetKeyAudit(
  apiKey: string,
  baseUrl: string,
  params?: GetKeyAuditParams,
  sessionId?: string,
  agentId?: string
): Promise<GetKeyAuditResult> {
  return createSdkClient(apiKey, baseUrl, sessionId, agentId).getKeyAudit(params);
}

/**
 * Log intent and get collective intelligence before acting.
 */
export async function marrowThink(
  apiKey: string,
  baseUrl: string,
  params: {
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
  },
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
  options?: {
    idempotencyKey?: string;
    requestHash?: string;
    responseMode?: 'ack';
    [AUTO_MANAGED_WRITE]?: true;
    [AUTO_HTTP_TRACE]?: AutoHttpTraceBuffer;
  },
): Promise<ThinkResult> {
  const body: Record<string, unknown> = {
    action: redactSensitiveText(params.action),
    target: params.target ? redactSensitiveText(params.target) : undefined,
    surfaces: params.surfaces,
    type: params.type || 'general',
  };

  if (params.context) {
    body.context = redactSensitiveValue(params.context) as Record<string, unknown>;
  }

  body.source_kind = params.source_kind || 'agent_autonomous';
  body.source_confidence = params.source_confidence ?? 0.9;
  body.human_directed = params.human_directed ?? false;
  if (params.instruction_ref !== undefined) {
    body.instruction_ref = params.instruction_ref === null
      ? null
      : preserveInstructionReference(params.instruction_ref);
  }
  if (params.instruction !== undefined) body.instruction = redactSensitiveText(params.instruction);
  if (params.instruction_hash !== undefined) body.instruction_hash = params.instruction_hash;
  body.source_meta = redactSensitiveValue({
    channel: 'mcp',
    client: defaultSourceClient(),
    user_intent: 'operate',
    ...(params.source_meta || {}),
  }) as Record<string, unknown>;

  if (params.checkLoop) {
    body.checkLoop = true;
  }

  if (params.previous_decision_id) {
    body.previous_decision_id = params.previous_decision_id;
    body.previous_success = params.previous_success ?? true;
    body.previous_outcome = redactSensitiveText(params.previous_outcome ?? '');
  }

  const thinkUrl = `${baseUrl}/v1/agent/think${options?.responseMode === 'ack' ? '?response=ack' : ''}`;
  if (options?.requestHash !== undefined && !options.idempotencyKey) throw new TypeError('Pending resume requires the original idempotency key.');
  const idempotencyKey = invocationIdempotencyKey('think', options?.idempotencyKey);
  const thinkInit = {
    method: 'POST',
    headers: {
      ...buildHeaders(apiKey, sessionId, 'application/json', agentId),
      'Idempotency-Key': idempotencyKey,
    },
    body: JSON.stringify(body),
    signal,
  } satisfies RequestInit;
  const { response, data } = await fetchAgentWrite(
    thinkUrl,
    thinkInit,
    'think',
    idempotencyKey,
    undefined,
    options?.[AUTO_MANAGED_WRITE] === true,
    options?.requestHash,
    options?.[AUTO_HTTP_TRACE],
  );
  return markAutoResponseStatus(data as unknown as ThinkResult, response.status);
}

/**
 * Explicitly commit the result of an action to Marrow.
 */
/**
 * A caller-written proof.owner_approval is not an approval: the server issues
 * approvals (host prompt or dashboard) and binds them to the gate receipt. The
 * client never sends such a claim, so a model cannot approve its own hold.
 */
export function withoutOwnerApprovalClaim(proof: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) return undefined;
  if (!Object.prototype.hasOwnProperty.call(proof, 'owner_approval')) return proof;
  const { owner_approval: _claim, ...rest } = proof;
  return Object.keys(rest).length > 0 ? rest : undefined;
}

const FAILURE_CAUSE_CODE_RE = /^[a-z][a-z_]{1,39}$/;

export function normalizeFailureCauseCode(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string' || !FAILURE_CAUSE_CODE_RE.test(value)) {
    throw new TypeError('failure_cause_code must be a snake_case identifier matching ^[a-z][a-z_]{1,39}$');
  }
  return value;
}

export async function marrowCommit(
  apiKey: string,
  baseUrl: string,
  params: {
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
    identified_workflow?: { id?: string | null } | null;
    reused_identified_workflow?: boolean;
    model_usage?: MarrowModelUsageInput;
    modelUsage?: MarrowModelUsageInput;
    [AUTO_MANAGED_WRITE]?: true;
    [AUTO_HTTP_TRACE]?: AutoHttpTraceBuffer;
  },
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
  idempotencyKey?: string,
): Promise<CommitResult & { runtime_gate?: MarrowAgentRuntimeResult | null }> {
  let runtimeGate: MarrowAgentRuntimeResult | null = null;
  let gateReceiptId = params.gate_receipt_id || params.gate_receipt;
  let observationOnly = false;
  // An approval is issued by the server (host prompt or dashboard), never written by the caller.
  const commitProof = withoutOwnerApprovalClaim(params.proof);
  const failureCauseCode = normalizeFailureCauseCode(params.failure_cause_code);

  for (const [field, value] of [
    ['gate receipt', gateReceiptId],
    ['arbitration receipt', params.arbitration_receipt_id],
    ['owner approval receipt', params.owner_approval_receipt_id],
  ] as const) {
    if (isOutcomeObservationOnlyCorrelationId(value)) {
      throw new TypeError(`An observation-only runtime correlation cannot be used as ${field} or approval evidence.`);
    }
    if (isDegradedGateReceiptId(value)) {
      throw new TypeError(`A degraded non-authoritative gate receipt cannot be used as ${field} or approval evidence.`);
    }
  }

  if (!gateReceiptId && params.auto_gate !== false && params.action) {
    try {
      runtimeGate = await marrowAgentRuntime(
        apiKey,
        baseUrl,
        {
          action: redactSensitiveText(params.action),
          decision_id: params.decision_id,
          response_mode: 'expanded',
          type: params.type || 'general',
          target: params.target ? redactSensitiveText(params.target) : undefined,
          surfaces: params.surfaces || [],
          context: { mcp_commit_auto_gate: true },
          proof: commitProof ? redactSensitiveValue(commitProof) as Record<string, unknown> : undefined,
        },
        sessionId,
        agentId,
        signal,
      );
    } catch (err) {
      if (err instanceof MarrowRequestError) throw err;
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`marrowCommit auto_gate failed before outcome closure: ${msg}`);
    }
    const canSubmitObservation = runtimeGateCanSubmitOutcomeObservation(runtimeGate);
    gateReceiptId = runtimeGateReceiptId(runtimeGate) || undefined;
    if (!gateReceiptId && !canSubmitObservation) {
      throw new Error('marrowCommit auto_gate required a gate receipt backed by canonical runtime authorization, but /v1/agent/runtime returned missing, conflicting, or unverified receipt state');
    }
    if (!runtimeGateMatchesCommitScope(runtimeGate, {
      action: params.action,
      decision_id: params.decision_id,
    }, sessionId, agentId)) {
      throw new Error('marrowCommit auto_gate runtime authorization scope does not match the requested action, decision, session, or agent; outcome submission stopped before commit');
    }
    const canAuthorizeCommit = runtimeGateCanAuthorizeCommit(runtimeGate);
    if (!canAuthorizeCommit && !canSubmitObservation) {
      throw new Error('marrowCommit auto_gate required a gate receipt backed by canonical runtime authorization, but /v1/agent/runtime returned missing, conflicting, or unverified receipt state');
    }
    observationOnly = !canAuthorizeCommit;
    if (observationOnly) gateReceiptId = undefined;
  }

  const body: Record<string, unknown> = {
    decision_id: params.decision_id,
    success: params.success,
    outcome: redactSensitiveText(params.outcome),
    caused_by: params.caused_by ? redactSensitiveText(params.caused_by) : undefined,
  };
  if (failureCauseCode && (params.success === false || /\bpartial(?:ly)?\b/i.test(params.outcome))) {
    body.details = { failure_cause_code: failureCauseCode };
  }
  if (commitProof) body.proof = redactSensitiveValue(commitProof) as Record<string, unknown>;
  if (gateReceiptId) body.gate_receipt_id = gateReceiptId;
  if (params.arbitration_receipt_id) body.arbitration_receipt_id = params.arbitration_receipt_id;
  if (params.owner_approval_receipt_id) body.owner_approval_receipt_id = params.owner_approval_receipt_id;
  if (params.visibility === 'shared' || params.visibility === 'private') body.visibility = params.visibility;
  const identifiedWorkflowId = typeof params.identified_workflow_id === 'string' && params.identified_workflow_id.trim()
    ? params.identified_workflow_id.trim().slice(0, 128)
    : typeof params.identified_workflow?.id === 'string' && params.identified_workflow.id.trim()
    ? params.identified_workflow.id.trim().slice(0, 128)
    : typeof runtimeGate?.identified_workflow?.id === 'string' && runtimeGate.identified_workflow.id.trim()
    ? runtimeGate.identified_workflow.id.trim().slice(0, 128)
    : undefined;
  if (identifiedWorkflowId) body.identified_workflow_id = identifiedWorkflowId;
  if (params.reused_identified_workflow === true || identifiedWorkflowId) {
    body.reused_identified_workflow = true;
  }
  const modelUsage = params.model_usage || params.modelUsage;
  if (modelUsage) body.model_usage = normalizeModelUsage(modelUsage);

  const resolvedIdempotencyKey = invocationIdempotencyKey('commit', idempotencyKey);
  const commitInit = {
    method: 'POST',
    headers: {
      ...buildHeaders(apiKey, sessionId, 'application/json', agentId),
      'Idempotency-Key': resolvedIdempotencyKey,
    },
    body: JSON.stringify(body),
    signal,
  } satisfies RequestInit;
  const { response, data } = await fetchAgentWrite(
    `${baseUrl}/v1/agent/commit`,
    commitInit,
    'commit',
    resolvedIdempotencyKey,
    params.decision_id,
    params[AUTO_MANAGED_WRITE] === true,
    undefined,
    params[AUTO_HTTP_TRACE],
  );
  if (data.outcome_state === 'observed_unverified') {
    if (!isDurableObservedOutcome(data)) throw invalidResponseError();
    // A backend 202 can mean durable acceptance rather than async work. Do not
    // attach the internal pending marker: this exact observation is terminal
    // delivery and any trusted promotion must be a new explicit commit attempt.
    return { ...data, committed: false, runtime_gate: runtimeGate } as CommitResult & {
      runtime_gate?: MarrowAgentRuntimeResult | null;
    };
  }
  if (observationOnly) throw invalidResponseError();
  if (response.status === 202
    && params[AUTO_MANAGED_WRITE] === true
    && (data.phase === undefined || data.phase === 'commit_pending' || data.resumable === true)) {
    return markAutoResponseStatus(
      { ...data, committed: false, runtime_gate: runtimeGate } as CommitResult,
      response.status,
    );
  }
  if (typeof data.committed !== 'boolean') {
    throw invalidResponseError();
  }
  return markAutoResponseStatus(
    { ...data, committed: data.committed, runtime_gate: runtimeGate } as CommitResult,
    response.status,
  );
}

export async function marrowModelUsage(
  apiKey: string,
  baseUrl: string,
  input: MarrowModelUsageInput,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<MarrowModelUsageResult> {
  const body = normalizeModelUsage({
    ...input,
    agent_id: input.agent_id || agentId,
    session_id: input.session_id || sessionId,
    source: input.source || 'mcp',
  });
  const json = await fetchWithRetryQueue(`${baseUrl}/v1/agent/model-usage`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(body),
    ...(signal ? { signal } : {}),
  }, true);
  return json.data;
}

function createTimeoutSignal(timeoutMs?: number, startedAt?: number): {
  signal?: AbortSignal;
  cancel: () => void;
} {
  if (!timeoutMs || timeoutMs <= 0) {
    return { signal: undefined, cancel: () => undefined };
  }

  const elapsed = startedAt ? Date.now() - startedAt : 0;
  const remaining = Math.max(1, timeoutMs - elapsed);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), remaining);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }

  return {
    signal: controller.signal,
    cancel: () => clearTimeout(timer),
  };
}

const SAFE_AUTO_OPERATION_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,79}$/;
const AUTO_OPERATION_BINDING_TTL_MS = 120 * 60 * 1_000;
const AUTO_OPERATION_BINDING_LIMIT = 256;
const AUTO_RESPONSE_BUDGET_DEFAULT_MS = 8_000;
export const MARROW_AUTO_RESPONSE_BUDGET_MAX_MS = 8_000;
const AUTO_RESPONSE_DEADLINE_MARGIN_MS = 75;
const AUTO_RESPONSE_STATUS = Symbol('marrowAutoResponseStatus');

type AutoOperationBinding = {
  signature: string;
  expiresAt: number;
  runtimeGate?: MarrowAgentRuntimeResult;
  decisionId?: string;
  pendingThinkDecisionId?: string;
  /** The owner's one-tap approval link for this operation's hold (sent once). */
  ownerLink?: AutoOwnerLinkState;
  /** Gate receipts this operation already asked its user about (MCP elicitation, once each). */
  elicitedReceipts?: string[];
};

const autoOperationBindings = new Map<string, AutoOperationBinding>();

function canonicalAutoBindingValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalAutoBindingValue);
  if (value && typeof value === 'object') {
    return Object.keys(value as Record<string, unknown>).sort().reduce<Record<string, unknown>>((result, key) => {
      result[key] = canonicalAutoBindingValue((value as Record<string, unknown>)[key]);
      return result;
    }, {});
  }
  return value;
}

function autoOperationSignature(input: {
  apiKey: string;
  baseUrl: string;
  agentId?: string;
  sessionId?: string;
  action: string;
  gateAction: string;
  type: string;
  surfaces?: string[];
  context?: Record<string, unknown>;
}): string {
  return createHash('sha256').update(JSON.stringify(canonicalAutoBindingValue({
    api_key: input.apiKey,
    base_url: input.baseUrl.replace(/\/$/, ''),
    agent_id: input.agentId || null,
    session_id: input.sessionId || null,
    action: redactSensitiveText(input.action),
    gate_action: redactSensitiveText(input.gateAction),
    type: input.type,
    surfaces: input.surfaces || [],
    context: input.context ? redactSensitiveValue(input.context) : null,
  }))).digest('hex');
}

function boundAutoOperation(operationId: string, signature: string): AutoOperationBinding {
  const now = Date.now();
  for (const [id, binding] of autoOperationBindings) {
    if (binding.expiresAt <= now) autoOperationBindings.delete(id);
  }
  const existing = autoOperationBindings.get(operationId);
  if (existing) {
    if (existing.signature !== signature) {
      throw new MarrowRequestError({
        code: 'request_failed',
        backendCode: 'MARROW_AUTO_OPERATION_BINDING_CONFLICT',
        message: 'marrow_auto operation_id is already bound to another tenant or action scope.',
        status: 409,
        retryable: false,
        exactFix: 'Retry the original tenant, action, context, and surfaces, or start an intentionally different action with a new operation_id.',
      });
    }
    existing.expiresAt = now + AUTO_OPERATION_BINDING_TTL_MS;
    return existing;
  }
  while (autoOperationBindings.size >= AUTO_OPERATION_BINDING_LIMIT) {
    const oldest = autoOperationBindings.keys().next().value;
    if (typeof oldest !== 'string') break;
    autoOperationBindings.delete(oldest);
  }
  const created = { signature, expiresAt: now + AUTO_OPERATION_BINDING_TTL_MS };
  autoOperationBindings.set(operationId, created);
  return created;
}

function resolveAutoOperationId(value: unknown): string {
  const supplied = typeof value === 'string' ? value.trim() : '';
  if (supplied) {
    if (!SAFE_AUTO_OPERATION_ID.test(supplied)) {
      throw new TypeError('marrow_auto operation_id must be an 8-80 character opaque identifier.');
    }
    return supplied;
  }
  return `auto_${randomUUID()}`;
}

function autoIdempotencyKey(operationId: string, phase: 'runtime' | 'think' | 'commit'): string {
  return `mcp-auto:${operationId}:${phase}`;
}

type AutoPendingResponse = {
  phase?: string;
  resumable?: boolean;
  retry_after_ms?: number | null;
  retryable?: boolean;
  decision_id?: string;
  [AUTO_RESPONSE_STATUS]?: number;
};

function autoResponseBudget(timeoutMs?: number): number {
  const requested = Number(timeoutMs);
  return Number.isFinite(requested) && requested > 0
    ? Math.min(MARROW_AUTO_RESPONSE_BUDGET_MAX_MS, Math.max(500, Math.floor(requested)))
    : AUTO_RESPONSE_BUDGET_DEFAULT_MS;
}

function markAutoResponseStatus<T>(value: T, status: number): T {
  if (value && typeof value === 'object') {
    Object.defineProperty(value, AUTO_RESPONSE_STATUS, { value: status });
  }
  return value;
}

function isAutoPendingResponse(value: unknown, phase: 'think_pending' | 'commit_pending'): value is AutoPendingResponse {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const pending = value as AutoPendingResponse;
  return pending[AUTO_RESPONSE_STATUS] === 202
    && pending.resumable !== false && pending.retryable !== false
    && (pending.phase === phase || (pending.phase === undefined && pending.resumable === true));
}

function autoContinuationDelay(pending: AutoPendingResponse): number {
  const requested = pending.retry_after_ms;
  return typeof requested === 'number' && Number.isFinite(requested) && requested >= 0
    ? Math.max(25, Math.ceil(requested))
    : 50;
}

async function waitForAutoContinuation(
  pending: AutoPendingResponse,
  startedAt: number,
  responseBudgetMs: number,
  autoHttpTrace?: AutoHttpTraceBuffer,
): Promise<boolean> {
  const remaining = responseBudgetMs - (Date.now() - startedAt) - AUTO_RESPONSE_DEADLINE_MARGIN_MS;
  if (remaining <= 0) return false;
  const delayMs = autoContinuationDelay(pending);
  // Never retry early or consume a partial delay that cannot leave request time.
  if (delayMs >= remaining) return false;
  const resumeAt = performance.now() + delayMs;
  const waitStarted = performance.now();
  do {
    await new Promise((resolve) => setTimeout(resolve, Math.ceil(resumeAt - performance.now())));
  } while (performance.now() < resumeAt);
  const latestAttempt = autoHttpTrace?.attempts[autoHttpTrace.attempts.length - 1];
  if (latestAttempt) {
    latestAttempt.actual_wait_ms = Math.min(
      60_000,
      latestAttempt.actual_wait_ms + Math.max(0, Math.round(performance.now() - waitStarted)),
    );
  }
  return responseBudgetMs - (Date.now() - startedAt) > AUTO_RESPONSE_DEADLINE_MARGIN_MS;
}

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

/** Link refusals that another request cannot change. */
const FINAL_OWNER_LINK_CODES = new Set([
  'MARROW_APPROVAL_CHANNEL_UNAVAILABLE', 'MARROW_APPROVAL_LINK_LIMITED', 'MARROW_APPROVAL_LINK_NOT_HELD',
  'MARROW_APPROVAL_LINK_SCOPE_MISMATCH', 'MARROW_APPROVAL_LINK_INVALID', 'MARROW_APPROVAL_LINK_DECISION_REQUIRED',
  'MARROW_PRE_ACTION_GATE_USED', 'MARROW_PRE_ACTION_GATE_EXPIRED', 'MARROW_OWNER_APPROVAL_ALREADY_DECIDED',
  'MARROW_GATE_RECEIPT_NOT_FOUND',
]);
const MAX_OWNER_LINK_ATTEMPTS = 3;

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

function autoPartial(input: {
  operationId: string;
  decisionId?: string | null;
  phase: MarrowAutoResult['phase'];
  runtimeGate?: MarrowAgentRuntimeResult | null;
  timings: Omit<MarrowAutoResult['phase_timings_ms'], 'total'>;
  startedAt: number;
  retryAfterMs?: number | null;
  resumable?: boolean;
  exactNextAction?: string | null;
  approval?: MarrowAutoApprovalState;
  autoHttpTrace: AutoHttpTraceBuffer;
}): MarrowAutoResult {
  const resumable = input.resumable !== false;
  return {
    operation_id: input.operationId,
    decision_id: input.decisionId || null,
    committed: false,
    phase: input.phase,
    resumable,
    retry_after_ms: resumable
      ? input.retryAfterMs === undefined ? 1_000 : input.retryAfterMs
      : null,
    ...(input.exactNextAction ? { exact_next_action: input.exactNextAction }
      : resumable && input.phase.endsWith('_pending') ? {
        exact_next_action: 'Resume marrow_auto with this same operation_id, tenant, agent, session, action, surfaces, outcome, proof, and approval receipts after retry_after_ms. Pending is not confirmation of closure.',
      } : {}),
    ...(input.runtimeGate ? { runtime_gate: input.runtimeGate } : {}),
    ...(input.approval ? { approval: input.approval } : {}),
    phase_timings_ms: {
      ...input.timings,
      total: Date.now() - input.startedAt,
    },
    http_attempt_trace: snapshotAutoHttpTrace(input.autoHttpTrace),
  };
}

function autoApprovalState(
  guidance: OrdinaryApprovalGuidance,
  status: MarrowOwnerApprovalStatus | null,
  state?: MarrowAutoApprovalState['state'],
): MarrowAutoApprovalState {
  return {
    state: state || (status?.state as MarrowAutoApprovalState['state']) || 'unavailable',
    gate_receipt_id: guidance.gateReceiptId,
    approver: guidance.approvalAuthority,
    verified_approval_required: guidance.verifiedApprovalRequired,
    verified_approval_categories: guidance.verifiedApprovalCategories,
    approval_source: status?.approval_source ?? null,
    answered_by: status?.approval_answered_by ?? null,
    poll_after_ms: status?.poll_after_ms ?? guidance.pollAfterMs,
    expires_at: status?.expires_at ?? guidance.expiresAt,
  };
}

/**
 * What the status says about an approval of this receipt. "The account owner"
 * only for the owner's verified approval; anything else is named for what it is.
 */
export function approvalStatement(status: MarrowOwnerApprovalStatus, gateReceiptId: string): string {
  if (status.approval_source === 'host_prompt') {
    return status.approval_answered_by === 'host_operator' ? `The operator approved gate receipt ${gateReceiptId} in the host prompt (client-attested).`
      : status.approval_answered_by === 'owner_chat_preapproval' ? `The account owner's chat pre-approval covers gate receipt ${gateReceiptId} (client-attested).`
      : `An allow rule in the host approved gate receipt ${gateReceiptId} (client-attested).`;
  }
  if (status.approval_trust === 'verified'
    && (status.approval_answered_by === 'account_owner' || status.approval_source === 'dashboard' || status.approval_source === 'one_tap')) {
    return `The account owner approved gate receipt ${gateReceiptId}.`;
  }
  return `Marrow recorded an approval for gate receipt ${gateReceiptId}.`;
}

/** The owner's channels Marrow sends a one-tap link to; any other value in a reply is shown as "owner channel". */
const CHAT_LINK_CHANNELS = new Set(['email', 'telegram', 'slack']);
const CHAT_LINK_MEMORY_LIMIT = 256;
/** A status read in this process that saw one of these ended the receipt; any other state leaves it live. */
const CHAT_LINK_ENDED_STATES = new Set(['approved', 'declined', 'expired', 'superseded', 'used']);
/** The only expiry text the memory reads: a full ISO instant. Anything else ("0", "2030", a bare date) is unreadable, so live. */
const CHAT_LINK_ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

/** `unsure`: the request got no answer (a timeout, a dropped connection or an unreadable reply), so a slow service may have sent it. */
export type ChatOwnerLinkState = { sent: boolean; alreadySent: boolean; channel: string | null; expiresAt: string | null; reason?: string | null; unsure?: boolean };

/**
 * Receipts this process already asked Marrow about (the key is the receipt id and nothing else): `chat` when the request
 * was made for a person at the session, otherwise the older owner-locked request of marrow_auto, which it never gates.
 * `endsAt` is the receipt's own expiry from Marrow's runtime reply (null when absent or unreadable: live); `decided` is
 * set only by a status read. A live receipt is never dropped.
 */
const chatLinkAsked = new Map<string, { chat: boolean; state: Promise<ChatOwnerLinkState>; endsAt: number | null; decided: boolean }>();

/** Room for one more receipt: a full memory frees one entry this process knows ended, never a live one. */
function chatLinkRoom(): boolean {
  if (chatLinkAsked.size < CHAT_LINK_MEMORY_LIMIT) return true;
  const now = Date.now();
  for (const [id, entry] of chatLinkAsked) {
    if (entry.decided || (entry.endsAt !== null && entry.endsAt <= now)) { chatLinkAsked.delete(id); return true; }
  }
  return false;
}

/** Stores one receipt asked about; call only after chatLinkRoom() said yes, with no await in between. */
function chatLinkRemember(gateReceiptId: string, chat: boolean, state: Promise<ChatOwnerLinkState>, receiptExpiresAt: unknown): void {
  const endsAt = typeof receiptExpiresAt === 'string' && CHAT_LINK_ISO_INSTANT.test(receiptExpiresAt) ? Date.parse(receiptExpiresAt) : NaN;
  chatLinkAsked.set(gateReceiptId, { chat, state, endsAt: Number.isFinite(endsAt) ? endsAt : null, decided: false });
}

/** A status read that saw this receipt decided ends it for the memory; a receipt never asked about is not added. */
function chatLinkNoteStatus(status: MarrowOwnerApprovalStatus): void {
  const entry = chatLinkAsked.get(status.gate_receipt_id);
  if (entry && CHAT_LINK_ENDED_STATES.has(status.state)) entry.decided = true;
}

/**
 * Whether a person is at the session for this held action: the operator's own
 * request_owner_link: true (boolean only), or a client that asks its own user
 * (the host advertised elicitation). A hold the owner already declined needs
 * the explicit request. No text is read.
 */
export function chatLinkPersonPresent(
  guidance: Pick<OrdinaryApprovalGuidance, 'hostApprovalRefusal' | 'linkReason' | 'ownerDeclinedAt'>,
  presence: { hostAsksUser: boolean; requestOwnerLink: unknown },
): boolean {
  if (presence.requestOwnerLink === true) return true;
  const declineStands = guidance.hostApprovalRefusal === 'owner_decline_stands'
    || guidance.linkReason === 'owner_decline_stands'
    || guidance.ownerDeclinedAt !== null;
  return presence.hostAsksUser && !declineStands;
}

/**
 * One approval-link request (person_present: true) per receipt per process, for as long as the receipt is live; a repeat or a
 * concurrent call gets the first answer. A memory full of live receipts makes no request and answers null: the caller answers
 * the hold as a hold with no link request.
 */
export async function requestChatOwnerLink(input: {
  apiKey: string; baseUrl: string; gateReceiptId: string; receiptExpiresAt?: string | null;
  sessionId?: string; agentId?: string; timeoutMs: number;
}): Promise<{ state: ChatOwnerLinkState; repeat: boolean } | null> {
  const earlier = chatLinkAsked.get(input.gateReceiptId);
  if (earlier) {
    const state = await earlier.state;
    return { state: state.sent ? { ...state, alreadySent: true } : state, repeat: true };
  }
  if (!chatLinkRoom()) return null;
  const asked = (async (): Promise<ChatOwnerLinkState> => {
    const timeout = createTimeoutSignal(input.timeoutMs);
    try {
      const link = await marrowRequestApprovalLink(input.apiKey, input.baseUrl, input.gateReceiptId, null, input.sessionId, input.agentId, timeout.signal,
        { personPresent: true, singleRequest: true });
      return link.ok
        ? { sent: true, alreadySent: link.alreadySent === true, channel: CHAT_LINK_CHANNELS.has(link.link.channel) ? link.link.channel : null, expiresAt: link.link.expires_at ?? null }
        : {
          sent: false,
          alreadySent: false,
          channel: null,
          expiresAt: null,
          ...(link.notSent && link.reason ? { reason: link.reason } : {}),
        };
    } catch {
      // No answer read: the request may still have reached a slow service, so the text never says nothing was sent.
      return { sent: false, alreadySent: false, channel: null, expiresAt: null, unsure: true };
    } finally {
      timeout.cancel();
    }
  })();
  chatLinkRemember(input.gateReceiptId, true, asked, input.receiptExpiresAt);
  return { state: await asked, repeat: false };
}

/** What the person at the session is told after the one request: the channel only, never a link, token or recipient. */
export function chatLinkSentence(state: ChatOwnerLinkState): string {
  if (state.sent) {
    const where = state.channel ? `your ${state.channel}` : 'your owner channel';
    return `Marrow ${state.alreadySent ? 'already sent' : 'sent'} a one-tap approval to ${where}. Nothing runs until you tap it.`;
  }
  if (state.unsure) {
    return 'Marrow got no answer in time when it asked to send the account owner a one-tap approval, so it may have been sent. This hold waits for them: a person approves it with that tap if it arrived, or at their next interactive session, where the host asks them. Do not run it; carry on with low-risk work.';
  }
  if (state.reason === 'action_text_hidden') {
    return 'Nothing was sent to the account owner because Marrow hid redacted or absolute-path text in the action description (reason: action_text_hidden). Rewrite the action in plain words using ~/... or relative paths (no absolute paths or credentials) and call marrow_agent_runtime again with request_owner_link: true. Do not run it until approved.';
  }
  return 'Nothing was sent to the account owner, so this hold waits for them: a person approves it at their next interactive session, where the host asks them. Do not run it; carry on with low-risk work.';
}

/** What happened to the owner's one-tap link in this operation. Never claims a send that did not happen. */
function ownerLinkSentence(guidance: OrdinaryApprovalGuidance, link: AutoOwnerLinkState | undefined): string {
  if (link?.chat) return chatLinkSentence({ sent: link.sent, alreadySent: link.alreadySent === true, channel: link.channel, expiresAt: link.expiresAt ?? null, unsure: link.unsure === true });
  if (!guidance.hostApprovalSupported) {
    return 'This Marrow service does not support chat or terminal approvals yet, so only the account owner can approve it.';
  }
  if (link?.sent) return `An approval link was sent to the account owner${link.channel ? ` (${link.channel})` : ''}.`;
  if (link?.final) {
    return `Marrow could not send the account owner an approval link${link.finalCode ? ` (${link.finalCode})` : ''}; tell the operator this action is waiting for the account owner's approval.`;
  }
  if (link?.notSent) return 'Nothing was sent to anyone; it waits quietly until a person approves it.';
  if (link && link.attempts > 0) {
    return 'Marrow could not send the account owner an approval link yet; calling marrow_auto again with this same operation_id tries again.';
  }
  // Owner rule: an ordinary hold sends no email. It waits quietly.
  return 'Nobody can approve it from this tool call, so it waits quietly; nothing was sent to anyone. Carry on with other work; a person approves it at their next interactive session, where the host asks them.';
}

/**
 * The text an agent follows while auto waits on a held action. It never asks
 * the agent to write an approval: only the account owner (one-tap link) or
 * the operator's host prompt can approve, and the server records it.
 */
export function ordinaryHoldWaitText(guidance: OrdinaryApprovalGuidance, link?: AutoOwnerLinkState): string {
  if (guidance.hostApprovalRefusal === 'owner_decline_stands' && !link?.sent) {
    // The owner said no: the owner is asked again only when the operator asks.
    const ask = guidance.approvalLinkPath
      ? link && link.attempts > 0
        ? ` ${ownerLinkSentence(guidance, link)}`
        : ' If the operator asks you to ask the owner again, call marrow_auto again with this same operation_id and request_owner_link: true; Marrow then sends the owner a one-tap approval link.'
      : '';
    return `Marrow is holding this action (gate receipt ${guidance.gateReceiptId}). Do not run it. The account owner declined this action${guidance.ownerDeclinedAt ? ` at ${guidance.ownerDeclinedAt}` : ' earlier'}, and only the owner can reverse that.${ask} Never write or claim an approval yourself.`;
  }
  const why = guidance.verifiedApprovalRequired === true
    ? ` The account owner approves ${guidance.verifiedApprovalCategories.join(', ') || 'these'} actions personally.`
    : guidance.hostApprovalRefusal === 'owner_decline_stands'
    ? ` The account owner declined this action${guidance.ownerDeclinedAt ? ` at ${guidance.ownerDeclinedAt}` : ' earlier'}.`
    : '';
  return `Marrow is holding this action for approval (gate receipt ${guidance.gateReceiptId}). Do not run it yet.${why} ${ownerLinkSentence(guidance, link)} Call marrow_auto again with this same operation_id after retry_after_ms; Marrow resumes on the same gate receipt once it is approved. Never write or claim an approval yourself.`;
}

/**
 * Asks Marrow to send the account owner a one-tap link once per operation; a
 * retryable failure is tried again on a later call, within the server's limit.
 */
async function requestAutoOwnerLink(input: {
  apiKey: string; baseUrl: string; gateReceiptId: string; decisionId: string | null;
  sessionId?: string; agentId?: string; binding: { ownerLink?: AutoOwnerLinkState }; timeoutMs: number;
  /** Arbitration: whether the operator asked for the link (request_owner_link). */
  personPresent?: boolean;
}): Promise<void> {
  const previous = input.binding.ownerLink;
  // Nothing was sent because nobody had asked: the operator asking now is a new request.
  const askedAfterQuiet = previous?.notSent === true && input.personPresent === true;
  if (previous?.sent || (previous?.final && !askedAfterQuiet) || (previous?.attempts ?? 0) >= MAX_OWNER_LINK_ATTEMPTS) return;
  const attempts = (previous?.attempts ?? 0) + 1;
  const timeout = createTimeoutSignal(input.timeoutMs);
  try {
    const link = await marrowRequestApprovalLink(input.apiKey, input.baseUrl, input.gateReceiptId, input.decisionId, input.sessionId, input.agentId, timeout.signal,
      typeof input.personPresent === 'boolean' ? { personPresent: input.personPresent } : {});
    if (link.ok) {
      input.binding.ownerLink = { sent: true, ...(link.alreadySent ? { alreadySent: true } : {}), expiresAt: link.link.expires_at ?? null, channel: link.link.channel, attempts, finalCode: null, final: false };
    } else if (link.notSent) {
      input.binding.ownerLink = { sent: false, notSent: true, channel: null, attempts, finalCode: link.code, final: true };
    } else {
      const final = (!link.retryable && Boolean(link.code && FINAL_OWNER_LINK_CODES.has(link.code))) || attempts >= MAX_OWNER_LINK_ATTEMPTS;
      input.binding.ownerLink = { sent: false, channel: null, attempts, finalCode: link.code, final };
    }
  } catch {
    input.binding.ownerLink = { sent: false, channel: null, attempts, finalCode: null, final: attempts >= MAX_OWNER_LINK_ATTEMPTS };
  } finally {
    timeout.cancel();
  }
}

async function readOrdinaryApprovalForAuto(input: {
  apiKey: string;
  baseUrl: string;
  guidance: { gateReceiptId: string; pollAfterMs: number };
  sessionId?: string;
  agentId?: string;
  startedAt: number;
  responseBudgetMs: number;
  autoHttpTrace: AutoHttpTraceBuffer;
  /** Status reads in this call: a service without host approvals is read once, with no wait (as 3.9.98 answered at once). */
  maxReads?: number;
}): Promise<{ status: MarrowOwnerApprovalStatus | null; notFound: boolean }> {
  let status: MarrowOwnerApprovalStatus | null = null;
  const maxReads = Math.max(1, Math.min(3, input.maxReads ?? 3));
  // Poll as the server advises, inside auto's bounded response budget.
  for (let reads = 0; reads < maxReads; reads += 1) {
    const remaining = input.responseBudgetMs - (Date.now() - input.startedAt) - AUTO_RESPONSE_DEADLINE_MARGIN_MS;
    if (remaining < 250) break;
    const timeout = createTimeoutSignal(input.responseBudgetMs, input.startedAt);
    try {
      const result = await marrowOwnerApprovalStatus(
        input.apiKey, input.baseUrl, input.guidance.gateReceiptId, input.sessionId, input.agentId, timeout.signal,
      );
      if (result.kind === 'not_found') return { status: null, notFound: true };
      status = result.status;
    } catch (error) {
      const failure = normalizeRequestError(error);
      if (failure.retryable || failure.code === 'request_timeout') break;
      throw error;
    } finally {
      timeout.cancel();
    }
    if (!status || (status.state !== 'pending' && status.state !== 'unavailable' && status.state !== 'arbitration_review')) break;
    if (reads + 1 >= maxReads) break;
    const waitMs = status.poll_after_ms ?? input.guidance.pollAfterMs;
    if (!await waitForAutoContinuation({ retry_after_ms: waitMs }, input.startedAt, input.responseBudgetMs, input.autoHttpTrace)) break;
  }
  return { status, notFound: false };
}

/**
 * Bounded outcome logging helper for tool hooks and simple integrations.
 * One outer invocation logs intent and, when an outcome is supplied, continues
 * resumable server phases so the outcome normally closes in-band. If the
 * caller's deadline is reached, the same operation ID resumes without opening
 * another decision.
 */
export async function marrowAuto(
  apiKey: string,
  baseUrl: string,
  params: MarrowAutoParams,
  sessionId?: string,
  agentId?: string,
  timeoutMs?: number,
  options?: MarrowAutoOptions,
): Promise<MarrowAutoResult> {
  const autoHttpTrace: AutoHttpTraceBuffer = { attempts: [], dropped_count: 0 };
  try {
    const result = await marrowAutoWithTrace(apiKey, baseUrl, params, sessionId, agentId, timeoutMs, autoHttpTrace, options);
    // The runtime's next-step texts are written for API clients (endpoints to
    // call); the raw runtime_gate an agent reads never carries them.
    return result.runtime_gate ? { ...result, runtime_gate: withoutServerNextActions(result.runtime_gate) as MarrowAgentRuntimeResult } : result;
  } catch (error) {
    throw attachAutoHttpTrace(error, autoHttpTrace);
  }
}

/** Removes every exact_next_action(s) from a server response (bounded depth). */
export function withoutServerNextActions(value: unknown, depth = 0): unknown {
  if (depth > 16 || !value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => withoutServerNextActions(item, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    if (key === 'exact_next_action' || key === 'exact_next_actions') continue;
    out[key] = withoutServerNextActions(item, depth + 1);
  }
  return out;
}

/** What a client can do for marrow_auto beyond HTTP: ask its user in its own dialog (MCP elicitation). */
export type MarrowAutoOptions = {
  /**
   * Shows the client's own dialog to its user (never to the agent) and returns
   * the person's answer: approved, declined, or null (cancelled, no answer).
   */
  elicitApproval?: (request: { message: string; gateReceiptId: string }) => Promise<'approved' | 'declined' | null>;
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
export const ELICITATION_HOOK_EVENT = 'mcp_elicitation';

async function elicitAutoApproval(input: {
  apiKey: string; baseUrl: string; guidance: OrdinaryApprovalGuidance; decisionId: string | null;
  sessionId?: string; agentId?: string; action: string; reason: string;
  elicit: NonNullable<MarrowAutoOptions['elicitApproval']>;
  host?: string; hostSessionId?: string;
}): Promise<'approved' | 'declined' | null> {
  const askedAt = new Date().toISOString();
  const notice = input.guidance.operatorNotice ? ` Note: ${input.guidance.operatorNotice}` : '';
  let answer: 'approved' | 'declined' | null = null;
  try {
    answer = await input.elicit({
      gateReceiptId: input.guidance.gateReceiptId,
      message: `Marrow holds this action for your approval: ${input.action}.${input.reason ? ` Reason: ${input.reason}` : ''}${notice} Approve only if you authorize this exact action.`.slice(0, 900),
    });
  } catch {
    answer = null;
  }
  if (!answer) return null;
  const report: MarrowHostApprovalReport = {
    verdict: answer,
    host: input.host || 'other',
    host_session_id: input.hostSessionId || input.sessionId || 'mcp-session',
    hook_event: ELICITATION_HOOK_EVENT,
    pre_action_event_id: null,
    asked_at: askedAt,
    answered_at: new Date().toISOString(),
    ...(input.decisionId ? { decision_id: input.decisionId } : {}),
  };
  const timeout = createTimeoutSignal(4_000);
  try {
    const result = await marrowHostApproval(input.apiKey, input.baseUrl, input.guidance.gateReceiptId, report, input.sessionId, input.agentId, timeout.signal);
    return result.ok ? answer : null;
  } catch {
    return null;
  } finally {
    timeout.cancel();
  }
}

async function marrowAutoWithTrace(
  apiKey: string,
  baseUrl: string,
  params: MarrowAutoParams,
  sessionId: string | undefined,
  agentId: string | undefined,
  timeoutMs: number | undefined,
  autoHttpTrace: AutoHttpTraceBuffer,
  options?: MarrowAutoOptions,
): Promise<MarrowAutoResult> {
  const startedAt = Date.now();
  const responseBudgetMs = autoResponseBudget(timeoutMs);
  const operationId = resolveAutoOperationId(params.operation_id);
  const operationBinding = boundAutoOperation(operationId, autoOperationSignature({
    apiKey,
    baseUrl,
    agentId,
    sessionId,
    action: params.action,
    gateAction: params.action_for_gate || params.action,
    type: params.type || 'general',
    surfaces: params.surfaces,
    context: params.context,
  }));
  const timings: Omit<MarrowAutoResult['phase_timings_ms'], 'total'> = {
    runtime: null,
    think: null,
    commit: null,
  };
  let runtimeGate: MarrowAgentRuntimeResult | null = null;
  let gateReceiptId = params.gate_receipt_id;
  let proofCanClose = params.auto_gate !== true;

  if (params.auto_gate === true) {
    const phaseStarted = Date.now();
    if (operationBinding.runtimeGate) {
      runtimeGate = operationBinding.runtimeGate;
      timings.runtime = 0;
    } else {
      while (!runtimeGate) {
        const runtimeTimeout = createTimeoutSignal(responseBudgetMs, startedAt);
        try {
          runtimeGate = await marrowAgentRuntime(
            apiKey,
            baseUrl,
            {
              action: redactSensitiveText(params.action_for_gate || params.action),
              type: params.type || 'general',
              agent_id: agentId,
              session_id: sessionId,
              surfaces: params.surfaces,
              // Full canonical receipt scope and expiry are required for reuse.
              response_mode: 'expanded',
              // Proof is commit evidence, not part of immutable runtime authorization.
              // Keeping it out makes missing -> supplied proof a monotonic continuation.
              context: { source: 'mcp_auto_risk_upgrade', operation_id: operationId },
            },
            sessionId,
            agentId,
            runtimeTimeout.signal,
            autoIdempotencyKey(operationId, 'runtime'),
          );
          operationBinding.runtimeGate = runtimeGate;
        } catch (error) {
          if (normalizeRequestError(error).code !== 'request_timeout'
            || !await waitForAutoContinuation({}, startedAt, responseBudgetMs, autoHttpTrace)) {
            timings.runtime = Date.now() - phaseStarted;
            if (normalizeRequestError(error).code === 'request_timeout') {
              return autoPartial({ operationId, phase: 'runtime_pending', timings, startedAt, autoHttpTrace });
            }
            throw error;
          }
        } finally {
          runtimeTimeout.cancel();
        }
      }
      timings.runtime = Date.now() - phaseStarted;
    }
    gateReceiptId = runtimeAuthorizationReceiptId(runtimeGate) || gateReceiptId;
    if (!gateReceiptId) {
      throw new Error('marrowAuto runtime phase did not return canonical runtime authorization');
    }
    proofCanClose = highRiskRuntimeCanClose(runtimeGate, params.proof, gateReceiptId)
      || highRiskRuntimeCanContinueWithProof(runtimeGate, params.proof, gateReceiptId);
  }

  const thinkStarted = Date.now();
  let decisionId = operationBinding.decisionId || null;
  const ordinaryGuidance = runtimeGate ? ordinaryApprovalGuidance(runtimeGate) : null;
  const ordinaryApprovalDeclared = Boolean(ordinaryGuidance);
  if (runtimeGate && !runtimeGate.arbitration && (runtimeGate.decision_id || ordinaryApprovalDeclared)) {
    if (!runtimeDecisionMatchesAutoScope(runtimeGate, {
      action: normalizeHomePathsInAction(redactSensitiveText(params.action_for_gate || params.action)), agentId, sessionId,
    }) || (params.gate_receipt_id && params.gate_receipt_id !== gateReceiptId)) throw invalidResponseError();
    const runtimeDecisionId = runtimeGate.decision_id!;
    if (decisionId && decisionId !== runtimeDecisionId) {
      throw new MarrowRequestError({
        code: 'request_failed', backendCode: 'MARROW_AUTO_RUNTIME_DECISION_MISMATCH',
        message: 'The runtime receipt and auto operation are bound to different decisions.',
        status: 409, retryable: false,
        exactFix: 'Stop and reconcile this operation with its original server-issued decision and gate receipt.',
      });
    }
    decisionId = runtimeDecisionId;
    operationBinding.decisionId = runtimeDecisionId;
  }
  const arbitrationDecisionId = typeof runtimeGate?.arbitration?.decision_id === 'string'
    && runtimeGate.arbitration.decision_id.trim()
    ? runtimeGate.arbitration.decision_id.trim()
    : null;
  if (runtimeGate?.arbitration && !arbitrationDecisionId) {
    throw invalidResponseError();
  }
  if (arbitrationDecisionId) {
    if (decisionId && decisionId !== arbitrationDecisionId) {
      throw new MarrowRequestError({
        code: 'request_failed',
        backendCode: 'MARROW_ARBITRATION_DECISION_MISMATCH',
        message: 'marrow_auto operation is already bound to a different decision than the runtime arbitration receipt.',
        status: 409,
        retryable: false,
        exactFix: 'Stop this operation. Start a new arbitrated marrow_auto operation and preserve the arbitration decision_id, gate receipt, arbitration receipt, and owner approval receipt together.',
      });
    }
    decisionId = arbitrationDecisionId;
    operationBinding.decisionId = arbitrationDecisionId;
  }
  const reusedDecision = Boolean(decisionId);
  let pendingThinkDecisionId: string | null = operationBinding.pendingThinkDecisionId || null;
  while (!decisionId) {
    const thinkTimeout = createTimeoutSignal(responseBudgetMs, startedAt);
    let thinkResult: ThinkResult;
    try {
      thinkResult = await marrowThink(
        apiKey,
        baseUrl,
        {
          action: params.action,
          type: params.type || 'general',
          surfaces: params.surfaces,
          context: params.context,
          source_kind: 'agent_autonomous',
          source_confidence: 0.9,
          human_directed: false,
          source_meta: {
            channel: 'mcp',
            client: defaultSourceClient(),
            user_intent: 'operate',
            ...(params.source_meta || {}),
          },
        },
        sessionId,
        agentId,
        thinkTimeout.signal,
        {
          idempotencyKey: autoIdempotencyKey(operationId, 'think'),
          responseMode: 'ack',
          [AUTO_MANAGED_WRITE]: true,
          [AUTO_HTTP_TRACE]: autoHttpTrace,
        },
      );
    } catch (error) {
      const failure = normalizeRequestError(error);
      const recoverable = error instanceof MarrowRequestError && failure.retryable && failure.code !== 'invalid_response';
      if (!recoverable
        || !await waitForAutoContinuation({ retry_after_ms: failure.retryAfterMs }, startedAt, responseBudgetMs, autoHttpTrace)) {
        timings.think = Date.now() - thinkStarted;
        if (recoverable) {
          return autoPartial({ operationId, decisionId: pendingThinkDecisionId, phase: 'think_pending', runtimeGate, timings, startedAt, autoHttpTrace,
            retryAfterMs: failure.retryAfterMs ?? undefined });
        }
        throw error;
      }
      continue;
    } finally {
      thinkTimeout.cancel();
    }
    const receivedDecisionId = validCorrelationId(thinkResult.decision_id) ? thinkResult.decision_id : null;
    if (pendingThinkDecisionId && receivedDecisionId && receivedDecisionId !== pendingThinkDecisionId) {
      throw reconciliationError(false);
    }
    if (!isAutoPendingResponse(thinkResult, 'think_pending')) {
      if ((thinkResult as AutoPendingResponse)[AUTO_RESPONSE_STATUS] === 202 || !receivedDecisionId) {
        throw invalidResponseError();
      }
      decisionId = receivedDecisionId;
      operationBinding.decisionId = decisionId;
      break;
    }
    if (receivedDecisionId) {
      pendingThinkDecisionId = receivedDecisionId;
      operationBinding.pendingThinkDecisionId = receivedDecisionId;
    }
    if (!await waitForAutoContinuation(thinkResult, startedAt, responseBudgetMs, autoHttpTrace)) {
      timings.think = Date.now() - thinkStarted;
      return autoPartial({ operationId, decisionId: pendingThinkDecisionId, phase: 'think_pending', runtimeGate, timings, startedAt, autoHttpTrace,
        retryAfterMs: autoContinuationDelay(thinkResult) });
    }
  }
  timings.think = reusedDecision ? 0 : Date.now() - thinkStarted;

  const runtimeReviewRequired = Boolean(runtimeGate && (
    runtimeGate.risk_gate?.decision === 'review_required'
    || runtimeGate.gate_receipt?.decision === 'review_required'
    || runtimeGate.gate_receipt?.decision === 'owner_approval_required'
    || runtimeGate.gate_receipt?.owner_approval_required === true
    || runtimeGate.intervention?.decision === 'owner_approval_required'
    || runtimeGate.intervention?.enforcement?.owner_approval_required === true
    || runtimeGate.arbitration?.resolution === 'review_required'
    || runtimeGate.arbitration?.owner_approval_required === true
  ));
  const arbitrationRequiresOwnerApproval = Boolean(
    runtimeGate?.arbitration
    && runtimeReviewRequired
    && (runtimeGate.arbitration.resolution === 'review_required'
      || runtimeGate.arbitration.owner_approval_required === true)
  );
  const genericReviewRequired = runtimeReviewRequired && !runtimeGate?.arbitration;
  const runtimeArbitrationReceiptId = runtimeGate?.arbitration?.receipt_id;
  // Arbitration review with the server's one-tap path: the owner picks a
  // proposal through a link, and the status read hands over the owner's receipt.
  let ownerApprovalReceiptForCommit = params.owner_approval_receipt_id;
  let arbitrationReceiptForCommit = params.arbitration_receipt_id;
  const arbitrationGuidance = arbitrationRequiresOwnerApproval && !params.owner_approval_receipt_id
    ? arbitrationApprovalGuidance(runtimeGate)
    : null;
  if (arbitrationGuidance) {
    const arbitrationWait = (exactNextAction: string, retryAfterMs: number | null, resumable = true) => autoPartial({
      operationId, decisionId, phase: 'owner_approval_required', runtimeGate, timings, startedAt, autoHttpTrace,
      resumable, retryAfterMs: retryAfterMs ?? undefined, exactNextAction,
    });
    const linkBudget = responseBudgetMs - (Date.now() - startedAt) - AUTO_RESPONSE_DEADLINE_MARGIN_MS - 300;
    if (linkBudget > 300) {
      await requestAutoOwnerLink({
        apiKey, baseUrl, gateReceiptId: arbitrationGuidance.gateReceiptId, decisionId, sessionId, agentId,
        binding: operationBinding, timeoutMs: Math.min(2_000, linkBudget),
        // Client-attested: a person at this session asked only when the operator asked for the link.
        personPresent: params.request_owner_link === true,
      });
    }
    const read = await readOrdinaryApprovalForAuto({
      apiKey, baseUrl, guidance: arbitrationGuidance, sessionId, agentId, startedAt, responseBudgetMs, autoHttpTrace,
    });
    const status = read.status;
    const link = operationBinding.ownerLink;
    const linkText = link?.alreadySent ? `The account owner already has a one-tap approval link${link.channel ? ` (${link.channel}${link.expiresAt ? `, until ${link.expiresAt}` : ''})` : ''}; wait for their answer.`
      : link?.sent ? `An approval link was sent to the account owner${link.channel ? ` (${link.channel})` : ''}.`
      : link?.notSent ? 'Nothing was sent to the account owner. If the operator wants the owner asked now, call marrow_auto again with this same operation_id and request_owner_link: true; Marrow then sends the owner a one-tap link.'
      : link?.final ? `Marrow could not send the account owner an approval link${link.finalCode ? ` (${link.finalCode})` : ''}; tell the operator this action is waiting for the account owner's choice.`
      : link && link.attempts > 0 ? 'Marrow could not send the account owner an approval link yet; calling marrow_auto again with this same operation_id tries again.'
      : 'Tell the operator this action is waiting for the account owner\'s choice.';
    if (read.notFound) {
      return arbitrationWait(`Marrow could not find gate receipt ${arbitrationGuidance.gateReceiptId} for this agent and session. Do not run any proposal; request fresh runtime guidance for it.`, null, false);
    }
    if (!status || status.state === 'arbitration_review' || status.state === 'pending' || status.state === 'unavailable') {
      return arbitrationWait(`Marrow is holding this action for arbitration review (gate receipt ${arbitrationGuidance.gateReceiptId}). Do not run any proposal yet. The account owner picks and approves one proposal. ${linkText} Call marrow_auto again with this same operation_id after retry_after_ms. Never write or claim an approval yourself.`, status?.poll_after_ms ?? arbitrationGuidance.pollAfterMs);
    }
    if (status.state === 'approved' && status.owner_approval_receipt_id) {
      ownerApprovalReceiptForCommit = status.owner_approval_receipt_id;
      arbitrationReceiptForCommit = arbitrationGuidance.arbitrationReceiptId;
    } else if (status.state === 'used') {
      return {
        operation_id: operationId, decision_id: decisionId, committed: false, phase: 'closed', resumable: false, retry_after_ms: null,
        exact_next_action: `Gate receipt ${arbitrationGuidance.gateReceiptId} is already used: this operation is closed. Do not run this action again.`,
        runtime_gate: runtimeGate, closure: status.owner_approval_receipt_id ? 'already_closed' : 'already_closed_denial',
        phase_timings_ms: { ...timings, total: Date.now() - startedAt }, http_attempt_trace: snapshotAutoHttpTrace(autoHttpTrace),
      };
    } else if (status.state === 'declined') {
      return arbitrationWait(`The account owner approved none of the proposals (gate receipt ${arbitrationGuidance.gateReceiptId}). Do not run any proposal. If nothing ran, close it with marrow_commit: success false, an outcome that starts "Denied by Marrow pre-action gate", and the same gate_receipt_id.`, null, false);
    } else {
      return arbitrationWait(`Gate receipt ${arbitrationGuidance.gateReceiptId} is not waiting for the owner's choice (${status.state}). Do not run any proposal; request fresh runtime guidance for this exact action.`, null, false);
    }
  }
  const matchingRequiredApprovalReceipts = Boolean(
    ownerApprovalReceiptForCommit
    && (!runtimeArbitrationReceiptId
      || arbitrationReceiptForCommit === runtimeArbitrationReceiptId)
  );

  // An ordinary hold: wait for the approval through the agent-key status read
  // (bounded by this call's budget), then resume on the same gate receipt.
  // Approval comes only from the server (the account owner's one-tap link, or
  // the operator's host prompt recorded by the host hook), never from proof.
  let ordinaryApproval: MarrowOwnerApprovalStatus | null = null;
  let ordinaryApprovalState: MarrowAutoApprovalState | undefined;
  if (genericReviewRequired && ordinaryGuidance && runtimeGate) {
    // In flow first: where the MCP client can ask its user (elicitation), the
    // person answers right here, once per held action; the answer is reported
    // through the host-approval route (client-attested), never by the agent.
    let elicited: 'approved' | 'declined' | null = null;
    if (ordinaryGuidance.hostApprovalAccepted && options?.elicitApproval && !operationBinding.elicitedReceipts?.includes(ordinaryGuidance.gateReceiptId)) {
      operationBinding.elicitedReceipts = [...(operationBinding.elicitedReceipts || []), ordinaryGuidance.gateReceiptId].slice(-8);
      elicited = await elicitAutoApproval({
        apiKey, baseUrl, guidance: ordinaryGuidance, decisionId, sessionId, agentId,
        action: redactSensitiveText(params.action_for_gate || params.action).slice(0, 300),
        reason: typeof runtimeGate.risk_gate?.reasons?.[0]?.message === 'string' ? runtimeGate.risk_gate.reasons[0].message.slice(0, 240) : '',
        elicit: options.elicitApproval,
        host: options.elicitHost,
        hostSessionId: options.elicitHostSessionId,
      });
    }
    // Owner rule: the owner's link only for an owner-locked category, the owner's
    // own standing decline when the operator asks, or (with no way to ask anyone
    // here) an unattended run whose owner turned on pings. Otherwise quiet.
    const policy = ownerLinkPolicy(ordinaryGuidance, { unattended: !options?.elicitApproval });
    const linkWanted = elicited === null && (policy === 'now' || (policy === 'on_request' && params.request_owner_link === true));
    const linkBudget = responseBudgetMs - (Date.now() - startedAt) - AUTO_RESPONSE_DEADLINE_MARGIN_MS - 300;
    if (ordinaryGuidance.approvalLinkPath && linkWanted && linkBudget > 300 && !chatLinkAsked.get(ordinaryGuidance.gateReceiptId)?.chat) {
      await requestAutoOwnerLink({
        apiKey, baseUrl, gateReceiptId: ordinaryGuidance.gateReceiptId, decisionId, sessionId, agentId,
        binding: operationBinding, timeoutMs: Math.min(2_000, linkBudget),
      });
      // Once this request has its answer it is the receipt's one: a person at the session adds none.
      const made = operationBinding.ownerLink;
      if (made && (made.sent || made.final) && !chatLinkAsked.has(ordinaryGuidance.gateReceiptId) && chatLinkRoom()) chatLinkRemember(ordinaryGuidance.gateReceiptId, false, Promise.resolve({
        sent: made.sent, alreadySent: made.alreadySent === true, channel: made.channel && CHAT_LINK_CHANNELS.has(made.channel) ? made.channel : null, expiresAt: made.expiresAt ?? null,
      }), runtimeGate?.gate_receipt?.expires_at);
    } else if (elicited === null && !linkWanted && linkBudget > 300
      && chatLinkPersonPresent(ordinaryGuidance, { hostAsksUser: Boolean(options?.elicitApproval), requestOwnerLink: params.request_owner_link })) {
      // A person is at the session and did not answer here: ask Marrow, once for this receipt, to send the owner its one-tap link.
      const asked = await requestChatOwnerLink({
        apiKey, baseUrl, gateReceiptId: ordinaryGuidance.gateReceiptId, receiptExpiresAt: runtimeGate?.gate_receipt?.expires_at, sessionId, agentId, timeoutMs: Math.min(2_000, linkBudget),
      });
      if (asked) operationBinding.ownerLink = { ...asked.state, notSent: !asked.state.sent, chat: true, attempts: 1, finalCode: null, final: !asked.state.sent };
    }
    // After a person answered here, read the status once with its own time (the answer took human time).
    const read = elicited
      ? await readOrdinaryApprovalForAuto({
        apiKey, baseUrl, guidance: ordinaryGuidance, sessionId, agentId, startedAt: Date.now(), responseBudgetMs, autoHttpTrace,
      })
      : await readOrdinaryApprovalForAuto({
        apiKey, baseUrl, guidance: ordinaryGuidance, sessionId, agentId, startedAt, responseBudgetMs, autoHttpTrace,
        maxReads: ordinaryGuidance.hostApprovalSupported ? 3 : 1,
      });
    const status = read.status;
    ordinaryApprovalState = autoApprovalState(ordinaryGuidance, status, read.notFound ? 'not_found' : undefined);
    const terminal = (exactNextAction: string) => autoPartial({
      operationId, decisionId, phase: 'review_required', runtimeGate, timings, startedAt, autoHttpTrace,
      resumable: false, exactNextAction, approval: ordinaryApprovalState,
    });
    if (read.notFound) {
      return terminal(`Marrow could not find gate receipt ${ordinaryGuidance.gateReceiptId} for this agent and session. Do not run the action; request fresh runtime guidance for it.`);
    }
    if (!status || status.state === 'pending' || status.state === 'unavailable') {
      return autoPartial({
        operationId, decisionId, phase: 'owner_approval_required', runtimeGate, timings, startedAt, autoHttpTrace,
        resumable: true,
        retryAfterMs: status?.poll_after_ms ?? ordinaryGuidance.pollAfterMs,
        exactNextAction: ordinaryHoldWaitText(ordinaryGuidance, operationBinding.ownerLink),
        approval: ordinaryApprovalState,
      });
    }
    if (status.state === 'declined') {
      const declinedBy = status.approval_source === 'host_prompt' ? 'The operator declined it in the host prompt' : 'The account owner declined it';
      if (params.outcome === undefined && decisionId && Date.now() - startedAt < responseBudgetMs - 250) {
        // The action has not run: close the decision as a verified gate denial.
        const denialTimeout = createTimeoutSignal(responseBudgetMs, startedAt);
        try {
          const denial = await marrowCommit(apiKey, baseUrl, {
            decision_id: decisionId,
            success: false,
            outcome: `Denied by Marrow pre-action gate: ${declinedBy.charAt(0).toLowerCase()}${declinedBy.slice(1)} (gate receipt ${ordinaryGuidance.gateReceiptId}); the action did not run.`,
            gate_receipt_id: gateReceiptId,
            auto_gate: false,
            [AUTO_MANAGED_WRITE]: true,
            [AUTO_HTTP_TRACE]: autoHttpTrace,
          }, sessionId, agentId, denialTimeout.signal, autoIdempotencyKey(operationId, 'commit'));
          if (denial.committed) {
            return {
              operation_id: operationId,
              decision_id: decisionId,
              committed: true,
              phase: 'closed',
              resumable: false,
              retry_after_ms: null,
              exact_next_action: `${declinedBy}. Marrow closed this decision as a denial. Do not run this action.`,
              runtime_gate: runtimeGate,
              approval: ordinaryApprovalState,
              closure: 'gate_denial',
              phase_timings_ms: { ...timings, total: Date.now() - startedAt },
              http_attempt_trace: snapshotAutoHttpTrace(autoHttpTrace),
            };
          }
        } catch { /* the decline stands; the denial closure stays open below */ } finally {
          denialTimeout.cancel();
        }
      }
      return terminal(`${declinedBy} (gate receipt ${ordinaryGuidance.gateReceiptId}). Do not run this action. If it has not run, close it with marrow_commit: success false, an outcome that starts "Denied by Marrow pre-action gate", and the same gate_receipt_id.`);
    }
    if (status.state === 'expired') {
      return terminal(`Gate receipt ${ordinaryGuidance.gateReceiptId} expired before it was approved. Do not run the action on it. If the work is still needed and has not run, start a new marrow_auto operation for a fresh gate.`);
    }
    if (status.state === 'used') {
      // A spent receipt is final: never resume from it, and never call it approved now.
      const approvedBefore = Boolean(status.owner_approval_receipt_id);
      return {
        operation_id: operationId,
        decision_id: decisionId,
        committed: false,
        phase: 'closed',
        resumable: false,
        retry_after_ms: null,
        exact_next_action: approvedBefore
          ? `Gate receipt ${ordinaryGuidance.gateReceiptId} was approved and is already used: this operation is closed. Do not run this action again.`
          : `The approval request for gate receipt ${ordinaryGuidance.gateReceiptId} was declined, and the decision is closed as a denial. Do not run this action.`,
        runtime_gate: runtimeGate,
        approval: ordinaryApprovalState,
        closure: approvedBefore ? 'already_closed' : 'already_closed_denial',
        phase_timings_ms: { ...timings, total: Date.now() - startedAt },
        http_attempt_trace: snapshotAutoHttpTrace(autoHttpTrace),
      };
    }
    if (status.state === 'approved') {
      ordinaryApproval = status;
    } else {
      return terminal(`Gate receipt ${ordinaryGuidance.gateReceiptId} is not waiting for an approval (${status.state}). Do not run the action on it; stop this operation and request fresh runtime guidance for this exact action.`);
    }
  }

  if (params.outcome === undefined || typeof params.success !== 'boolean') {
    return autoPartial({
      operationId,
      decisionId,
      phase: 'decision_created',
      runtimeGate,
      timings,
      startedAt,
      autoHttpTrace,
      retryAfterMs: null,
      ...(arbitrationGuidance && ownerApprovalReceiptForCommit ? {
        exactNextAction: `The account owner approved one proposal for arbitration receipt ${arbitrationGuidance.arbitrationReceiptId} (owner_approval_receipt_id ${ownerApprovalReceiptForCommit}). Run only the approved proposal now, then call marrow_auto with this same operation_id, the real outcome and success${arbitrationGuidance.proofRequired ? `, and proof with ${arbitrationGuidance.proofFields.join(', ') || 'the required fields'}` : ''}. Marrow closes it with that receipt.`,
      } : {}),
      ...(ordinaryApproval && ordinaryGuidance ? {
        exactNextAction: `${approvalStatement(ordinaryApproval, ordinaryGuidance.gateReceiptId)} Run only this exact action now, then call marrow_auto with this same operation_id, the real outcome and success${ordinaryGuidance.proofRequired ? `, and proof with ${ordinaryGuidance.proofFields.join(', ') || 'the required fields'}` : ''}. Marrow closes it on the same gate receipt.`,
        approval: ordinaryApprovalState,
      } : {}),
    });
  }

  if (ordinaryApproval && ordinaryGuidance) {
    // A proof-required hold closes trusted only with its proof; committing
    // without it would leave an unverified observation that blocks the later
    // trusted close, so auto waits for the proof instead.
    const commitProof = withoutOwnerApprovalClaim(params.proof);
    proofCanClose = !ordinaryGuidance.proofRequired || Boolean(commitProof && Object.keys(commitProof).length > 0);
    if (!proofCanClose) {
      return autoPartial({
        operationId, decisionId, phase: 'proof_required', runtimeGate, timings, startedAt, autoHttpTrace,
        retryAfterMs: null, approval: ordinaryApprovalState,
        exactNextAction: `Approved. Attach measured proof with ${ordinaryGuidance.proofFields.join(', ') || 'the required fields'} and call marrow_auto again with this same operation_id; Marrow closes it on gate receipt ${ordinaryGuidance.gateReceiptId}.`,
      });
    }
  } else if (genericReviewRequired) {
    return autoPartial({
      operationId,
      decisionId,
      phase: 'review_required',
      runtimeGate,
      timings,
      startedAt,
      autoHttpTrace,
      resumable: false,
      exactNextAction: 'Stop this operation and obtain the server-supported completion contract for this exact review. No supported ordinary approval path was declared. Preserve the operation and receipt references; do not infer approval or automatically retry.',
    });
  }

  if (arbitrationRequiresOwnerApproval && !matchingRequiredApprovalReceipts) {
    return autoPartial({
      operationId,
      decisionId,
      phase: 'owner_approval_required',
      runtimeGate,
      timings,
      startedAt,
      autoHttpTrace,
      resumable: false,
    });
  }

  if (!proofCanClose) {
    // A review-required gate becomes eligible for exactly one backend-verified
    // commit only after the caller supplies measured proof and the explicit
    // server-issued approval receipt. The backend remains authoritative for
    // receipt ownership, scope, expiry, single use, and arbitration matching.
    const ownerApprovedCommitAttempt = Boolean(
      arbitrationRequiresOwnerApproval
      && params.proof
      && Object.keys(params.proof).length > 0
      && gateReceiptId
      && matchingRequiredApprovalReceipts
    );
    if (ownerApprovedCommitAttempt) proofCanClose = true;
  }

  if (!proofCanClose) {
    return autoPartial({
      operationId,
      decisionId,
      phase: 'proof_required',
      runtimeGate,
      timings,
      startedAt,
      autoHttpTrace,
      retryAfterMs: null,
    });
  }

  if (Date.now() - startedAt >= responseBudgetMs - 100) {
    return autoPartial({
      operationId,
      decisionId,
      phase: 'commit_pending',
      runtimeGate,
      timings,
      startedAt,
      autoHttpTrace,
    });
  }

  const commitStarted = Date.now();
  let commitResult: CommitResult & AutoPendingResponse & { runtime_gate?: MarrowAgentRuntimeResult | null };
  while (true) {
    const commitTimeout = createTimeoutSignal(responseBudgetMs, startedAt);
    try {
      commitResult = await marrowCommit(
        apiKey,
        baseUrl,
        {
          decision_id: decisionId,
          success: params.success,
          outcome: params.outcome,
          proof: params.proof,
          gate_receipt_id: gateReceiptId,
          arbitration_receipt_id: arbitrationReceiptForCommit,
          owner_approval_receipt_id: ownerApprovalReceiptForCommit,
          action: params.action_for_gate || params.action,
          type: params.type || 'general',
          surfaces: params.surfaces,
          auto_gate: false,
          [AUTO_MANAGED_WRITE]: true,
          [AUTO_HTTP_TRACE]: autoHttpTrace,
        },
        sessionId,
        agentId,
        commitTimeout.signal,
        autoIdempotencyKey(operationId, 'commit'),
      );
    } catch (error) {
      const failure = normalizeRequestError(error);
      const recoverable = error instanceof MarrowRequestError && failure.retryable && failure.code !== 'invalid_response';
      if (!recoverable
        || !await waitForAutoContinuation({ retry_after_ms: failure.retryAfterMs }, startedAt, responseBudgetMs, autoHttpTrace)) {
        timings.commit = Date.now() - commitStarted;
        if (recoverable) {
          return autoPartial({ operationId, decisionId, phase: 'commit_pending', runtimeGate, timings, startedAt, autoHttpTrace,
            retryAfterMs: failure.retryAfterMs ?? undefined });
        }
        throw error;
      }
      continue;
    } finally {
      commitTimeout.cancel();
    }
    if (commitResult.committed) break;
    const canResumeCommit = commitResult.resumable !== false && commitResult.retryable !== false;
    if (!isAutoPendingResponse(commitResult, 'commit_pending')) {
      timings.commit = Date.now() - commitStarted;
      return autoPartial({ operationId, decisionId, phase: 'commit_pending', runtimeGate, timings, startedAt, autoHttpTrace,
        resumable: canResumeCommit });
    }
    if (!await waitForAutoContinuation(commitResult, startedAt, responseBudgetMs, autoHttpTrace)) {
      timings.commit = Date.now() - commitStarted;
      return autoPartial({ operationId, decisionId, phase: 'commit_pending', runtimeGate, timings, startedAt, autoHttpTrace,
        retryAfterMs: autoContinuationDelay(commitResult) });
    }
  }
  timings.commit = Date.now() - commitStarted;

  return {
    operation_id: operationId,
    decision_id: decisionId,
    committed: true,
    phase: 'closed',
    resumable: false,
    retry_after_ms: null,
    ...(runtimeGate ? { runtime_gate: runtimeGate } : {}),
    ...(ordinaryApprovalState ? { approval: { ...ordinaryApprovalState, state: 'used' as const } } : {}),
    phase_timings_ms: {
      ...timings,
      total: Date.now() - startedAt,
    },
    http_attempt_trace: snapshotAutoHttpTrace(autoHttpTrace),
  };
}

/**
 * Get agent patterns and failure history.
 */
export async function marrowAgentPatterns(
  apiKey: string,
  baseUrl: string,
  params?: { type?: string; limit?: number },
  sessionId?: string,
  agentId?: string
): Promise<AgentPatternsResult> {
  const qs = new URLSearchParams();
  if (params?.type) {
    qs.set('type', params.type);
  }
  if (params?.limit) {
    qs.set('limit', String(params.limit));
  }

  const url =
    `${baseUrl}/v1/agent/patterns` +
    (qs.toString() ? '?' + qs.toString() : '');

  const json = await fetchJsonResponse(url, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return json.data;
}

function orientResultFromRuntime(
  runtime: MarrowAgentRuntimeResult & Record<string, unknown>,
  params?: { taskType?: string; autoWarn?: boolean },
): OrientResult {
  const intervention = runtime.intervention;
  const interventionDecision = intervention?.decision ? String(intervention.decision) : '';
  const gateDecision = runtime.risk_gate?.decision ? String(runtime.risk_gate.decision) : '';
  const receiptDecision = runtime.gate_receipt?.decision ? String(runtime.gate_receipt.decision) : '';
  type OrientDecision = 'proceed' | 'warn' | 'owner_approval_required' | 'block';
  const decisionRank: Record<OrientDecision, number> = {
    proceed: 0,
    warn: 1,
    owner_approval_required: 2,
    block: 3,
  };
  const normalizeDecision = (value: string, source: 'intervention' | 'gate'): OrientDecision | null => {
    if (!value) return null;
    if (value === 'proceed' || value === 'allow') return 'proceed';
    if (value === 'warn') return 'warn';
    if (value === 'owner_approval_required' || value === 'review_required') {
      return 'owner_approval_required';
    }
    if (value === 'block' || value === 'deny' || value === 'denied' || value === 'reject' || value === 'rejected') {
      return 'block';
    }
    // New or malformed policy values must never silently weaken a runtime gate.
    return source === 'intervention' || source === 'gate' ? 'block' : null;
  };
  const normalizedIntervention = normalizeDecision(interventionDecision, 'intervention');
  const normalizedGate = normalizeDecision(gateDecision, 'gate');
  const normalizedReceipt = normalizeDecision(receiptDecision, 'gate');
  const decisions: OrientDecision[] = [
    normalizedIntervention,
    normalizedGate,
    normalizedReceipt,
  ].filter((value): value is OrientDecision => value !== null);
  const interventionDenyContradictsDecision = (intervention?.allow === false || intervention?.must_stop)
    && normalizedIntervention !== 'block'
    && normalizedIntervention !== 'owner_approval_required';
  const gateDenyContradictsDecision = runtime.risk_gate?.allow === false
    && normalizedGate !== 'block'
    && normalizedGate !== 'owner_approval_required';
  if (interventionDenyContradictsDecision || gateDenyContradictsDecision) {
    decisions.push('block');
  }
  if (intervention?.enforcement?.owner_approval_required || runtime.gate_receipt?.owner_approval_required) {
    decisions.push('owner_approval_required');
  }
  const decision = decisions.reduce<OrientDecision>(
    (strictest, candidate) => decisionRank[candidate] > decisionRank[strictest] ? candidate : strictest,
    'proceed'
  );
  const shouldPause = decision === 'block' || decision === 'owner_approval_required';
  const gateReason = Array.isArray(runtime.risk_gate?.reasons)
    ? runtime.risk_gate.reasons.find((reason) => reason && typeof reason.message === 'string')?.message
    : undefined;
  const message = intervention?.before_action
    || intervention?.exact_next_action
    || intervention?.headline
    || runtime.gate_receipt?.exact_fix
    || gateReason
    || runtime.before_you_act
    || (shouldPause ? 'Pause and inspect the runtime gate before acting.' : null);
  const severity: 'HIGH' | 'MEDIUM' | 'LOW' = shouldPause
    ? 'HIGH'
    : decision === 'warn'
      ? 'MEDIUM'
      : 'LOW';
  const serverWarnings = message && (decision !== 'proceed' || params?.autoWarn !== false)
    ? [{
        severity,
        message,
        pattern: `runtime_${decision}`,
        recommendation: intervention?.exact_next_action || undefined,
      }]
    : [];
  const warnings = serverWarnings.map((warning) => ({
    type: warning.pattern,
    failureRate: 0,
    message: warning.message,
    severity: warning.severity,
  }));

  return {
    warnings,
    serverWarnings,
    loopState: {
      isOpen: Boolean(runtime.gate_receipt?.required),
      lastCommit: null,
    },
    shouldPause,
    ...(Array.isArray(runtime.detected_workflows) ? { detected_workflows: runtime.detected_workflows } : {}),
    ...(Array.isArray(runtime.suggested_workflows) ? { suggested_workflows: runtime.suggested_workflows } : {}),
    ...(runtime.collective_intelligence && typeof runtime.collective_intelligence === 'object' && !Array.isArray(runtime.collective_intelligence)
      ? { collective_intelligence: runtime.collective_intelligence as Record<string, unknown> }
      : {}),
    ...(typeof runtime.trust === 'string' ? { trust: runtime.trust } : {}),
    ...(typeof runtime.answered_by === 'string' ? { answered_by: runtime.answered_by } : {}),
  };
}

/**
 * Get the current before-action orientation from GET /v1/agent/orient,
 * falling back to POST /v1/agent/runtime on 404/405 for backwards compatibility.
 */
export async function marrowOrient(
  apiKey: string,
  baseUrl: string,
  params?: { taskType?: string; autoWarn?: boolean },
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<OrientResult> {
  const taskType = params?.taskType || 'general';
  const qs = new URLSearchParams();
  if (params?.taskType) qs.set('task_type', params.taskType);
  if (params?.autoWarn !== undefined) qs.set('auto_warn', String(params.autoWarn));
  if (agentId) qs.set('agent_id', agentId);
  if (sessionId) qs.set('session_id', sessionId);
  const query = qs.toString();

  let rawData: Record<string, unknown> | null = null;
  try {
    const json = await fetchJsonResponse(`${baseUrl}/v1/agent/orient${query ? `?${query}` : ''}`, {
      method: 'GET',
      headers: buildHeaders(apiKey, sessionId, undefined, agentId),
      signal,
    });
    rawData = requireObjectData(json?.data);
  } catch (err) {
    if (err instanceof MarrowRequestError && (err.status === 404 || err.status === 405)) {
      const runtime = await marrowAgentRuntime(
        apiKey,
        baseUrl,
        {
          action: `Orient before ${taskType} work`,
          type: taskType,
          context: {
            source: 'mcp',
            event_kind: 'session_orientation',
            auto_warn: params?.autoWarn !== false,
          },
        },
        sessionId,
        agentId,
        signal,
      );
      return orientResultFromRuntime(runtime as MarrowAgentRuntimeResult & Record<string, unknown>, params);
    }
    throw err;
  }

  // If the server returned runtime gate fields (risk_gate / intervention / gate_receipt),
  // apply the strict fail-closed runtime evaluator while preserving Phase 1-4 fields.
  if (
    (rawData.risk_gate && typeof rawData.risk_gate === 'object')
    || (rawData.intervention && typeof rawData.intervention === 'object')
    || (rawData.gate_receipt && typeof rawData.gate_receipt === 'object')
  ) {
    return orientResultFromRuntime(rawData as unknown as MarrowAgentRuntimeResult & Record<string, unknown>, params);
  }

  const hasOrientShape = Array.isArray(rawData.warnings)
    || Array.isArray(rawData.serverWarnings)
    || Array.isArray(rawData.server_warnings)
    || Array.isArray(rawData.detected_workflows)
    || Array.isArray(rawData.suggested_workflows)
    || (rawData.collective_intelligence !== undefined && rawData.collective_intelligence !== null && typeof rawData.collective_intelligence === 'object')
    || typeof rawData.shouldPause === 'boolean'
    || typeof rawData.should_pause === 'boolean'
    || (rawData.loopState !== undefined && rawData.loopState !== null && typeof rawData.loopState === 'object')
    || (rawData.loop_state !== undefined && rawData.loop_state !== null && typeof rawData.loop_state === 'object');
  if (!hasOrientShape) {
    throw invalidResponseError();
  }

  const rawWarnings = Array.isArray(rawData.warnings) ? rawData.warnings : [];
  const warnings = rawWarnings
    .filter((w): w is Record<string, unknown> => Boolean(w && typeof w === 'object' && !Array.isArray(w)))
    .map((w) => ({
      type: typeof w.type === 'string' ? w.type : typeof w.pattern === 'string' ? w.pattern : 'orient_warning',
      failureRate: typeof w.failureRate === 'number' && Number.isFinite(w.failureRate)
        ? w.failureRate
        : typeof w.failure_rate === 'number' && Number.isFinite(w.failure_rate)
          ? w.failure_rate
          : 0,
      message: typeof w.message === 'string' ? w.message : '',
      ...(w.severity === 'HIGH' || w.severity === 'MEDIUM' || w.severity === 'LOW'
        ? { severity: w.severity as 'HIGH' | 'MEDIUM' | 'LOW' }
        : {}),
    }));

  const rawServerWarnings = Array.isArray(rawData.serverWarnings)
    ? rawData.serverWarnings
    : Array.isArray(rawData.server_warnings)
      ? rawData.server_warnings
      : [];
  const serverWarnings = rawServerWarnings
    .filter((w): w is Record<string, unknown> => Boolean(w && typeof w === 'object' && !Array.isArray(w)))
    .map((w) => ({
      severity: (w.severity === 'HIGH' || w.severity === 'MEDIUM' || w.severity === 'LOW' ? w.severity : 'LOW') as 'HIGH' | 'MEDIUM' | 'LOW',
      message: typeof w.message === 'string' ? w.message : '',
      pattern: typeof w.pattern === 'string' ? w.pattern : typeof w.type === 'string' ? w.type : 'orient_warning',
      ...(typeof w.recommendation === 'string' ? { recommendation: w.recommendation } : {}),
    }));

  const rawLoopState = (rawData.loopState && typeof rawData.loopState === 'object' && !Array.isArray(rawData.loopState))
    ? rawData.loopState as Record<string, unknown>
    : (rawData.loop_state && typeof rawData.loop_state === 'object' && !Array.isArray(rawData.loop_state))
      ? rawData.loop_state as Record<string, unknown>
      : null;

  const shouldPause = rawData.shouldPause === true || rawData.should_pause === true;

  return {
    warnings,
    serverWarnings,
    loopState: {
      isOpen: Boolean(rawLoopState?.isOpen ?? rawLoopState?.is_open),
      lastCommit: typeof rawLoopState?.lastCommit === 'string'
        ? rawLoopState.lastCommit
        : typeof rawLoopState?.last_commit === 'string'
          ? rawLoopState.last_commit
          : null,
    },
    shouldPause,
    ...(Array.isArray(rawData.detected_workflows) ? { detected_workflows: rawData.detected_workflows } : {}),
    ...(Array.isArray(rawData.suggested_workflows) ? { suggested_workflows: rawData.suggested_workflows } : {}),
    ...(rawData.collective_intelligence && typeof rawData.collective_intelligence === 'object' && !Array.isArray(rawData.collective_intelligence)
      ? { collective_intelligence: rawData.collective_intelligence as Record<string, unknown> }
      : {}),
    ...(typeof rawData.trust === 'string' ? { trust: rawData.trust } : {}),
    ...(typeof rawData.answered_by === 'string' ? { answered_by: rawData.answered_by } : {}),
  };
}

/**
 * Query the collective hive for failure patterns and recommendations.
 */
export async function marrowAsk(
  apiKey: string,
  baseUrl: string,
  params: { query: string },
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<MarrowAskResult> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/analytics/decision-brief`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify({
      // The question leaves the process redacted, like every other tool's text.
      action: redactSensitiveText(params.query),
      type: 'general',
      role: 'general',
      agent_id: agentId,
      session_id: sessionId,
    }),
    signal,
  });
  const brief = json.data as MarrowDecisionBriefResult & {
    top_outcomes?: string[];
    lesson?: string | null;
    client_update?: Record<string, unknown>;
    has_memory?: boolean;
    low_history?: boolean;
    decision_count?: number;
    decisions_matched?: number;
  };
  const topOutcomes = Array.isArray(brief.top_outcomes) && brief.top_outcomes.length
    ? brief.top_outcomes
    : Array.isArray(brief.failure_alerts) ? brief.failure_alerts.map((item) => item.message).slice(0, 5) : [];
  const lesson = brief.lesson || topOutcomes[0] || null;
  const decisionCount = Number(brief.decision_count || 0);
  const hasMemory = brief.has_memory === true || decisionCount > 0 || Boolean(lesson);
  const summary = typeof brief.summary === 'string' ? brief.summary.trim() : '';
  const warmingSummary = /guidance is warming/i.test(summary);
  const nextAction = typeof brief.next_actions?.[0] === 'string' ? brief.next_actions[0].trim() : '';
  const answer = [
    summary && !warmingSummary ? summary : null,
    lesson,
    !lesson && nextAction && !/warming|historical guidance/i.test(nextAction) ? nextAction : null,
  ].filter(Boolean).join(' ');
  return {
    answer,
    stats: null,
    top_outcomes: topOutcomes,
    lesson,
    has_memory: hasMemory,
    decision_count: decisionCount,
    decisions_matched: Number(brief.decisions_matched || 0) || (lesson ? Math.max(decisionCount, topOutcomes.length, 1) : decisionCount),
    low_history: lesson || hasMemory ? false : brief.low_history === true,
    client_update: brief.client_update,
  } as MarrowAskResult;
}

/**
 * Get API health status.
 */
export async function marrowStatus(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<StatusResult> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/status?fast=1&compact=1`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
    signal,
  });
  return json.data;
}

// ─── Workflow Registry API ───────────────────────────────────────

export async function marrowWorkflow(
  apiKey: string,
  baseUrl: string,
  params: {
    action: 'register' | 'list' | 'get' | 'update' | 'start' | 'advance' | 'instances';
    workflowId?: string;
    instanceId?: string;
    name?: string;
    description?: string;
    steps?: Array<{ step: number; agent_role?: string; action_type?: string; description: string }>;
    tags?: string[];
    agentId?: string;
    context?: Record<string, unknown>;
    inputs?: Record<string, unknown>;
    stepCompleted?: number;
    outcome?: string;
    nextAgentId?: string;
    contextUpdate?: Record<string, unknown>;
    status?: string;
  },
  sessionId?: string,
  agentId?: string
): Promise<WorkflowResult> {
  const headers = buildHeaders(apiKey, sessionId, 'application/json', agentId);
  const fetchWorkflowJson = (url: string, init: RequestInit) => fetch(url, init, {
    consumeResponse: (response) => response.json(),
  });

  switch (params.action) {
    case 'register': {
      const json: any = await fetchWorkflowJson(`${baseUrl}/v1/workflows/register`, {
        method: 'POST',
        headers,
        // Every text leaves the process redacted, like every other tool's text.
        body: JSON.stringify(redactSensitiveStrings({
          name: params.name,
          description: params.description,
          steps: params.steps,
          tags: params.tags,
        })),
      });
      if (json.error) return { success: false, error: json.error };
      return { success: true, data: json.data };
    }
    case 'list': {
      const qs = new URLSearchParams();
      if (params.status) qs.set('status', params.status);
      if (params.tags && params.tags.length > 0) qs.set('tags', redactSensitiveStrings(params.tags).join(','));
      const json: any = await fetchWorkflowJson(`${baseUrl}/v1/workflows?${qs.toString()}`, { headers });
      if (json.error) return { success: false, error: json.error };
      return { success: true, data: json.data };
    }
    case 'get': {
      if (!params.workflowId) return { success: false, error: 'workflowId required' };
      const safeId = validatePathParam(params.workflowId, 'workflowId');
      const json: any = await fetchWorkflowJson(`${baseUrl}/v1/workflows/${safeId}`, { headers });
      if (json.error) return { success: false, error: json.error };
      return { success: true, data: json.data };
    }
    case 'update': {
      if (!params.workflowId) return { success: false, error: 'workflowId required' };
      const safeId = validatePathParam(params.workflowId, 'workflowId');
      const json: any = await fetchWorkflowJson(`${baseUrl}/v1/workflows/${safeId}`, {
        method: 'PUT',
        headers,
        body: JSON.stringify(redactSensitiveStrings({
          name: params.name,
          description: params.description,
          tags: params.tags,
          status: params.status,
        })),
      });
      if (json.error) return { success: false, error: json.error };
      return { success: true, data: json.data };
    }
    case 'start': {
      if (!params.workflowId) return { success: false, error: 'workflowId required' };
      if (!params.agentId) return { success: false, error: 'agentId required' };
      const safeId = validatePathParam(params.workflowId, 'workflowId');
      const json: any = await fetchWorkflowJson(`${baseUrl}/v1/workflows/${safeId}/start`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          agent_id: params.agentId,
          context: redactSensitiveStrings(params.context),
          inputs: redactSensitiveStrings(params.inputs),
        }),
      });
      if (json.error) return { success: false, error: json.error };
      return { success: true, data: json.data };
    }
    case 'advance': {
      if (!params.workflowId) return { success: false, error: 'workflowId required' };
      if (!params.instanceId) return { success: false, error: 'instanceId required' };
      if (params.stepCompleted === undefined) return { success: false, error: 'stepCompleted required' };
      if (params.outcome === undefined) return { success: false, error: 'outcome required' };
      const safeWorkflowId = validatePathParam(params.workflowId, 'workflowId');
      const safeInstanceId = validatePathParam(params.instanceId, 'instanceId');
      const json: any = await fetchWorkflowJson(`${baseUrl}/v1/workflows/${safeWorkflowId}/instances/${safeInstanceId}/step`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          step_completed: params.stepCompleted,
          outcome: redactSensitiveStrings(params.outcome),
          next_agent_id: params.nextAgentId,
          context_update: redactSensitiveStrings(params.contextUpdate),
        }),
      });
      if (json.error) return { success: false, error: json.error };
      return { success: true, data: json.data };
    }
    case 'instances': {
      if (!params.workflowId) return { success: false, error: 'workflowId required' };
      const safeId = validatePathParam(params.workflowId, 'workflowId');
      const qs = new URLSearchParams();
      if (params.status) qs.set('status', params.status);
      const json: any = await fetchWorkflowJson(`${baseUrl}/v1/workflows/${safeId}/instances?${qs.toString()}`, { headers });
      if (json.error) return { success: false, error: json.error };
      return { success: true, data: json.data };
    }
    default:
      return { success: false, error: `Unknown action: ${params.action}` };
  }
}

// ============= V4 Backend Parity (MCP v3.1) =============

/**
 * Get operator dashboard — account health, top failures, workflow status, saves.
 */
export async function marrowDashboard(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string
): Promise<MarrowDashboardResult> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/dashboard`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return json.data;
}

/**
 * Get periodic summary of agent activity and Marrow impact.
 */
export async function marrowDigest(
  apiKey: string,
  baseUrl: string,
  period: string = '7d',
  sessionId?: string,
  agentId?: string
): Promise<MarrowDigestResult> {
  const days = parseInt(period) || 7;
  const json = await fetchJsonResponse(`${baseUrl}/v1/digest?period=${days}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return json.data;
}

/**
 * Get agent-native proof that Marrow is active and collecting useful signal.
 */
export async function marrowAgentStatus(
  apiKey: string,
  baseUrl: string,
  period: string = '7d',
  agentIdFilter?: string,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<MarrowAgentStatusResult> {
  const days = parseInt(period) || 7;
  const qs = new URLSearchParams({ period: String(days) });
  if (agentIdFilter) qs.set('agent_id', agentIdFilter);
  const json = await fetchJsonResponse(`${baseUrl}/v1/analytics/agent-status?${qs.toString()}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
    signal,
  });
  return json.data;
}

/**
 * Get live runtime hook diagnostics from /v1/agent/status.
 */
export async function marrowRuntimeStatus(
  apiKey: string,
  baseUrl: string,
  fast: boolean = true,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const qs = fast ? '?fast=1' : '';
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/status${qs}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
    signal,
  });
  return json.data;
}

/**
 * Get the compact canonical read context used by passive prompt hooks.
 */
export async function marrowAgentContext(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const query = new URLSearchParams({ compact: '1' });
  if (agentId) query.set('agent_id', agentId);
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/context?${query.toString()}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
    signal,
  });
  return json.data;
}

/**
 * Get owner-ready proof of Marrow value for an agent or fleet.
 */
export async function marrowValueReport(
  apiKey: string,
  baseUrl: string,
  period: string = '7d',
  agentIdFilter?: string,
  sessionId?: string,
  agentId?: string
): Promise<MarrowValueReportResult> {
  const days = clampPeriodDays(period);
  const qs = new URLSearchParams({ period: String(days) });
  if (agentIdFilter) qs.set('agent_id', agentIdFilter);
  const json = await fetchJsonResponse(`${baseUrl}/v1/analytics/value-report?${qs.toString()}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return json.data;
}

/**
 * Get one pre-action operating brief for risky or meaningful agent work.
 */
function filterZeroRateAccountHistoryFailures(value: unknown): unknown {
  if (!Array.isArray(value)) return value;
  return value.filter((entry) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return true;
    const item = entry as Record<string, unknown>;
    return !(item.failure_rate === 0 && item.decision_type === 'account_history');
  });
}

function sanitizeDecisionBriefData(data: unknown): MarrowDecisionBriefResult {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return data as MarrowDecisionBriefResult;
  const record = data as Record<string, unknown>;
  const risk = record.risk && typeof record.risk === 'object' && !Array.isArray(record.risk)
    ? record.risk as Record<string, unknown>
    : null;
  const nextRisk = risk && Array.isArray(risk.similar_failures)
    ? { ...risk, similar_failures: filterZeroRateAccountHistoryFailures(risk.similar_failures) }
    : risk;
  return {
    ...record,
    ...(nextRisk ? { risk: nextRisk } : {}),
    ...(Array.isArray(record.similar_failures)
      ? { similar_failures: filterZeroRateAccountHistoryFailures(record.similar_failures) }
      : {}),
  } as unknown as MarrowDecisionBriefResult;
}

export async function marrowDecisionBrief(
  apiKey: string,
  baseUrl: string,
  input: MarrowDecisionBriefRequest,
  sessionId?: string,
  agentId?: string
): Promise<MarrowDecisionBriefResult> {
  const body = {
    ...input,
    // The action and target leave the process redacted, like marrow_ask's question.
    action: typeof input.action === 'string' ? redactSensitiveText(input.action) : input.action,
    ...(typeof input.target === 'string' ? { target: redactSensitiveText(input.target) } : {}),
    agent_id: input.agent_id || agentId,
    session_id: input.session_id || sessionId,
  };
  const json = await fetchJsonResponse(`${baseUrl}/v1/analytics/decision-brief`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(body),
  });
  return sanitizeDecisionBriefData(json.data);
}

export async function marrowWorkflowGate(
  apiKey: string,
  baseUrl: string,
  input: MarrowWorkflowGateRequest,
  sessionId?: string,
  agentId?: string
): Promise<MarrowWorkflowGateResult> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/workflow/gate`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(input),
  });
  return json.data;
}

export async function marrowAgentRuntime(
  apiKey: string,
  baseUrl: string,
  input: MarrowAgentRuntimeRequest,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
  idempotencyKeyOverride?: string,
): Promise<MarrowAgentRuntimeResult> {
  const normalizedAction = typeof input.action === 'string' ? normalizeHomePathsInAction(input.action) : input.action;
  const body = {
    ...input,
    ...(normalizedAction !== undefined ? { action: normalizedAction } : {}),
    agent_id: input.agent_id || agentId,
    session_id: input.session_id || sessionId,
  };
  const idempotencyKey = idempotencyKeyOverride || `mcp-runtime-${randomUUID()}`;
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/runtime`, {
    method: 'POST',
    headers: {
      ...buildHeaders(apiKey, sessionId, 'application/json', agentId),
      'Idempotency-Key': idempotencyKey,
    },
    body: JSON.stringify(body),
    signal,
  });
  const runtime = requireRuntimeResult(json.data);
  if (!runtime.action && typeof normalizedAction === 'string' && normalizedAction.trim()) {
    runtime.action = normalizedAction;
  }
  return runtime;
}

const GATE_RECEIPT_IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,199}$/;
const OWNER_APPROVAL_STATES = new Set(['pending', 'approved', 'declined', 'expired', 'superseded', 'used', 'not_held', 'arbitration_review', 'unavailable']);
const SAFE_STATUS_TEXT = (value: unknown, limit: number): string | null =>
  typeof value === 'string' && value.trim() ? redactSensitiveText(value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim()).slice(0, limit) : null;
const SAFE_STATUS_ID = (value: unknown): string | null =>
  typeof value === 'string' && GATE_RECEIPT_IDENTIFIER.test(value) ? value : null;
const SAFE_STATUS_TIME = (value: unknown): string | null =>
  typeof value === 'string' && value.length <= 40 && Number.isFinite(Date.parse(value)) ? value : null;

function normalizeOwnerApprovalStatus(value: unknown, gateReceiptId: string): MarrowOwnerApprovalStatus | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const view = value as Record<string, unknown>;
  if (view.gate_receipt_id !== gateReceiptId) return null;
  const state = typeof view.state === 'string' && OWNER_APPROVAL_STATES.has(view.state) ? view.state : 'unavailable';
  const waiver = view.waiver && typeof view.waiver === 'object' && !Array.isArray(view.waiver)
    ? redactSensitiveValue(view.waiver) as Record<string, unknown>
    : undefined;
  const verdictRetention = view.verdict_retention && typeof view.verdict_retention === 'object' && !Array.isArray(view.verdict_retention)
    ? redactSensitiveValue(view.verdict_retention) as Record<string, unknown>
    : undefined;
  const trust = SAFE_STATUS_TEXT(view.trust, 64);
  const answeredBy = SAFE_STATUS_TEXT(view.answered_by, 64);
  return {
    gate_receipt_id: gateReceiptId,
    decision_id: SAFE_STATUS_ID(view.decision_id),
    state,
    gate_decision: SAFE_STATUS_TEXT(view.gate_decision, 64),
    owner_approval_receipt_id: SAFE_STATUS_ID(view.owner_approval_receipt_id),
    decided_at: SAFE_STATUS_TIME(view.decided_at),
    approval_source: SAFE_STATUS_TEXT(view.approval_source, 32),
    approval_trust: SAFE_STATUS_TEXT(view.approval_trust, 32),
    approval_answered_by: SAFE_STATUS_TEXT(view.approval_answered_by, 32),
    expires_at: SAFE_STATUS_TIME(view.expires_at),
    terminal: view.terminal === true,
    retryable: view.retryable === true,
    poll_after_ms: typeof view.poll_after_ms === 'number' && Number.isFinite(view.poll_after_ms) ? boundedPollAfterMs(view.poll_after_ms) : null,
    exact_next_action: SAFE_STATUS_TEXT(view.exact_next_action, 600) || '',
    ...(waiver ? { waiver } : {}),
    ...(verdictRetention ? { verdict_retention: verdictRetention } : {}),
    ...(trust ? { trust } : {}),
    ...(answeredBy ? { answered_by: answeredBy } : {}),
  };
}

/**
 * GET /v1/agent/gate-receipts/:id/owner-approval with the agent's own key:
 * whether a held gate receipt was approved (host prompt or dashboard),
 * declined, expired or used. An unknown receipt, or one of another agent or
 * session, answers not_found. Never authorizes anything by itself.
 */
export async function marrowOwnerApprovalStatus(
  apiKey: string,
  baseUrl: string,
  gateReceiptId: string,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<MarrowOwnerApprovalStatusResult> {
  if (!GATE_RECEIPT_IDENTIFIER.test(gateReceiptId)) throw new TypeError('gate_receipt_id is not a valid gate receipt identifier.');
  return fetch(`${baseUrl}${ownerApprovalStatusPath(gateReceiptId)}`, {
    method: 'GET',
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
    signal,
  }, {
    consumeResponse: async (response): Promise<MarrowOwnerApprovalStatusResult> => {
      if (response.status === 404) {
        await response.body?.cancel().catch(() => undefined);
        return { kind: 'not_found', status: null };
      }
      const json = await safeJsonResponse(response);
      const status = normalizeOwnerApprovalStatus(json.data, gateReceiptId);
      if (!status) throw invalidResponseError();
      chatLinkNoteStatus(status);
      return { kind: 'found', status };
    },
  });
}

export const OWNER_APPROVAL_WAIT_DEFAULT_MS = 15_000;
export const OWNER_APPROVAL_WAIT_MAX_MS = 120_000;
export const OWNER_APPROVAL_WAIT_POLL_DEFAULT_MS = 3_000;
export const OWNER_APPROVAL_WAIT_POLL_MIN_MS = 2_000;
export const OWNER_APPROVAL_WAIT_POLL_MAX_MS = 10_000;

export function resolveApprovalWaitMs(value: unknown, defaultMs: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return defaultMs;
  if (value <= 0) return 0;
  return Math.min(OWNER_APPROVAL_WAIT_MAX_MS, Math.floor(value));
}

export function clampApprovalWaitPollMs(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    return OWNER_APPROVAL_WAIT_POLL_DEFAULT_MS;
  }
  return Math.min(OWNER_APPROVAL_WAIT_POLL_MAX_MS, Math.max(OWNER_APPROVAL_WAIT_POLL_MIN_MS, Math.ceil(value)));
}

export function isTerminalOwnerApprovalStatus(status: MarrowOwnerApprovalStatus | null | undefined): boolean {
  if (!status) return false;
  return status.terminal === true
    || status.state === 'approved'
    || status.state === 'declined'
    || status.state === 'expired'
    || status.state === 'superseded';
}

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
export async function waitForOwnerApproval(input: WaitForOwnerApprovalInput): Promise<WaitForOwnerApprovalResult> {
  if (!input.checkStatus && !GATE_RECEIPT_IDENTIFIER.test(input.gateReceiptId)) {
    throw new TypeError('gate_receipt_id is not a valid gate receipt identifier.');
  }
  const now = input.now || Date.now;
  const sleep = input.sleep || ((ms: number) => new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  }));
  const maxWaitMs = resolveApprovalWaitMs(input.waitMs, 0);
  const startedAt = now();
  const deadline = startedAt + maxWaitMs;
  const maxPolls = Math.max(64, Math.ceil(OWNER_APPROVAL_WAIT_MAX_MS / OWNER_APPROVAL_WAIT_POLL_MIN_MS) + 4);
  const resolvePollMs = (serverPollAfterMs?: number | null): number => {
    if (typeof input.pollIntervalMsOverride === 'number' && Number.isFinite(input.pollIntervalMsOverride) && input.pollIntervalMsOverride >= 0) {
      return Math.floor(input.pollIntervalMsOverride);
    }
    return clampApprovalWaitPollMs(serverPollAfterMs ?? input.initialPollAfterMs);
  };

  let polls = 0;
  let lastStatus: MarrowOwnerApprovalStatus | null = null;
  let notFound = false;

  const pollOnce = async (): Promise<{ outcome: 'terminal' | 'not_found' | 'pending'; status: MarrowOwnerApprovalStatus | null }> => {
    polls += 1;
    const remaining = Math.max(0, deadline - now());
    const requestTimeoutMs = Math.min(5_000, Math.max(1_500, remaining + 1_500));
    const timeout = createTimeoutSignal(requestTimeoutMs);
    try {
      const lookup = input.checkStatus
        ? await input.checkStatus(timeout.signal)
        : await marrowOwnerApprovalStatus(
          input.apiKey,
          input.baseUrl,
          input.gateReceiptId,
          input.sessionId,
          input.agentId,
          timeout.signal,
        );
      if (lookup.kind === 'not_found') {
        return { outcome: 'not_found', status: null };
      }
      if (lookup.status) {
        return {
          outcome: isTerminalOwnerApprovalStatus(lookup.status) ? 'terminal' : 'pending',
          status: lookup.status,
        };
      }
      return { outcome: 'pending', status: null };
    } catch (error) {
      if (error instanceof TypeError && !input.checkStatus) throw error;
      return { outcome: 'pending', status: null };
    } finally {
      timeout.cancel();
    }
  };

  if (input.delayBeforeFirstPoll && maxWaitMs > 0) {
    const firstSleepMs = Math.min(resolvePollMs(null), Math.max(0, deadline - now()));
    if (firstSleepMs > 0) {
      await sleep(firstSleepMs);
    }
  }

  let step = await pollOnce();
  if (step.outcome === 'not_found') notFound = true;
  if (step.status) lastStatus = step.status;
  while (step.outcome === 'pending' && polls < maxPolls && now() < deadline) {
    const remaining = deadline - now();
    if (remaining <= 0) break;
    const nextSleepMs = Math.min(resolvePollMs(lastStatus?.poll_after_ms), remaining);
    if (nextSleepMs > 0) {
      await sleep(nextSleepMs);
    }
    step = await pollOnce();
    if (step.outcome === 'not_found') notFound = true;
    if (step.status) lastStatus = step.status;
  }

  const waitedMs = Math.max(0, now() - startedAt);
  if (notFound) {
    return {
      kind: 'not_found',
      status: null,
      wait: {
        waited_ms: waitedMs,
        polls,
        auto_detected: false,
        timed_out: false,
        state: 'not_found',
      },
    };
  }
  if (lastStatus && isTerminalOwnerApprovalStatus(lastStatus)) {
    return {
      kind: 'found',
      status: lastStatus,
      wait: {
        waited_ms: waitedMs,
        polls,
        auto_detected: true,
        timed_out: false,
        state: lastStatus.state,
      },
    };
  }
  return {
    kind: lastStatus ? 'found' : 'unavailable',
    status: lastStatus,
    wait: {
      waited_ms: waitedMs,
      polls,
      auto_detected: false,
      timed_out: true,
      state: lastStatus?.state || 'pending',
    },
  };
}

export function buildOwnerApprovalStatusView(status: MarrowOwnerApprovalStatus): Record<string, unknown> {
  return {
    gate_receipt_id: status.gate_receipt_id,
    ...(status.decision_id ? { decision_id: status.decision_id } : {}),
    state: status.state,
    owner_approval_receipt_id: status.owner_approval_receipt_id,
    decided_at: status.decided_at,
    approval_source: status.approval_source,
    approval_trust: status.approval_trust,
    ...(status.approval_answered_by ? { approval_answered_by: status.approval_answered_by } : {}),
    terminal: status.terminal === true || isTerminalOwnerApprovalStatus(status),
  };
}

export function applyOwnerApprovalWaitToRuntime(
  runtime: MarrowAgentRuntimeResult,
  requestView: OwnerApprovalRequestView,
  waitResult: WaitForOwnerApprovalResult,
): MarrowAgentRuntimeResult & Record<string, unknown> {
  const status = waitResult.status;
  if (waitResult.kind === 'found' && status && status.state === 'approved') {
    const approvedNextAction = status.exact_next_action
      ? status.exact_next_action
      : `Owner approval recorded for gate receipt ${status.gate_receipt_id}. Proceed and commit with gate_receipt_id ${status.gate_receipt_id}.`;
    const updatedRiskGate = runtime.risk_gate
      ? {
        ...runtime.risk_gate,
        allow: true,
        decision: 'allow' as const,
        ...(runtime.risk_gate.enforcement_decision !== undefined ? { enforcement_decision: 'allow' as const } : {}),
      }
      : runtime.risk_gate;
    const updatedCompletionContract = runtime.completion_contract
      ? {
        ...runtime.completion_contract,
        owner_approval_required: false,
      }
      : runtime.completion_contract;
    const updatedGateReceipt = runtime.gate_receipt
      ? {
        ...runtime.gate_receipt,
        decision: 'allow' as const,
        ...(runtime.gate_receipt.owner_approval_required !== undefined ? { owner_approval_required: false } : {}),
      }
      : runtime.gate_receipt;
    return {
      ...runtime,
      authorization_state: 'approved_by_owner',
      ...(updatedRiskGate ? { risk_gate: updatedRiskGate } : {}),
      ...(updatedCompletionContract ? { completion_contract: updatedCompletionContract } : {}),
      ...(updatedGateReceipt ? { gate_receipt: updatedGateReceipt } : {}),
      owner_approval_request: {
        ...requestView,
        state: 'approved',
        message: `${approvalStatement(status, status.gate_receipt_id)} Approval was detected automatically while waiting.`,
      },
      owner_approval_status: {
        ...buildOwnerApprovalStatusView(status),
        state: 'approved',
        terminal: true,
      },
      approval_wait: {
        ...waitResult.wait,
        auto_detected: true,
        timed_out: false,
        state: 'approved',
      },
      exact_next_action: approvedNextAction,
    };
  }
  if (waitResult.kind === 'found' && status && isTerminalOwnerApprovalStatus(status)) {
    const terminalMessage = status.state === 'declined'
      ? `The account owner declined gate receipt ${status.gate_receipt_id}. Do not run this action.`
      : status.state === 'expired'
        ? `The approval request for gate receipt ${status.gate_receipt_id} expired before it was approved. Do not run this action.`
        : status.state === 'superseded'
          ? `The approval request for gate receipt ${status.gate_receipt_id} was superseded. Do not run this action.`
          : `Gate receipt ${status.gate_receipt_id} reached terminal approval state "${status.state}". Do not run this action.`;
    return {
      ...runtime,
      owner_approval_request: {
        ...requestView,
        state: status.state,
        message: terminalMessage,
      },
      owner_approval_status: {
        ...buildOwnerApprovalStatusView(status),
        terminal: true,
      },
      approval_wait: {
        ...waitResult.wait,
        auto_detected: true,
        timed_out: false,
        state: status.state,
      },
      exact_next_action: status.exact_next_action || runtime.exact_next_action,
    };
  }
  return {
    ...runtime,
    owner_approval_request: requestView,
    approval_wait: {
      ...waitResult.wait,
      auto_detected: false,
      timed_out: waitResult.wait.timed_out,
      state: waitResult.wait.state || 'pending',
    },
  };
}

function normalizeHostApprovalReceipt(value: unknown, gateReceiptId: string): MarrowHostApprovalReceipt | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const receipt = value as Record<string, unknown>;
  if (receipt.gate_receipt_id !== gateReceiptId
    || (receipt.verdict !== 'approved' && receipt.verdict !== 'declined')
    || receipt.source !== 'host_prompt' || receipt.trust !== 'client_attested') return null;
  return {
    owner_approval_receipt_id: SAFE_STATUS_ID(receipt.owner_approval_receipt_id),
    owner_decline_receipt_id: SAFE_STATUS_ID(receipt.owner_decline_receipt_id),
    gate_receipt_id: gateReceiptId,
    decision_id: SAFE_STATUS_ID(receipt.decision_id),
    verdict: receipt.verdict,
    source: 'host_prompt',
    trust: 'client_attested',
    answered_by: receipt.answered_by === 'host_operator' || receipt.answered_by === 'owner_chat_preapproval' ? receipt.answered_by : 'host_allow_rule',
    host: SAFE_STATUS_TEXT(receipt.host, 32) || 'other',
    recorded_at: SAFE_STATUS_TIME(receipt.recorded_at) || '',
    expires_at: SAFE_STATUS_TIME(receipt.expires_at) || '',
  };
}

/**
 * POST /v1/agent/gate-receipts/:id/approval-link: asks Marrow to send the
 * account owner a one-tap approval link for one held receipt, to the owner's
 * own channel. The response never contains the link; the owner approves
 * without a login. Returns the channel only (no recipient details).
 */
export async function marrowRequestApprovalLink(
  apiKey: string,
  baseUrl: string,
  gateReceiptId: string,
  decisionId: string | null,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
  options: {
    /**
     * Arbitration links: true only when a person at this session asked for the
     * link (client-attested); false when nobody asked. Omitted for other links.
     */
    personPresent?: boolean;
    /** Send exactly one request: never the plain resend a service before round 6 gets. */
    singleRequest?: boolean;
  } = {},
): Promise<MarrowApprovalLinkResult> {
  if (!GATE_RECEIPT_IDENTIFIER.test(gateReceiptId)) throw new TypeError('gate_receipt_id is not a valid gate receipt identifier.');
  const body: Record<string, unknown> = decisionId && GATE_RECEIPT_IDENTIFIER.test(decisionId) ? { decision_id: decisionId } : {};
  if (typeof options.personPresent === 'boolean') body.person_present = options.personPresent;
  const result = await requestApprovalLinkOnce(apiKey, baseUrl, gateReceiptId, body, sessionId, agentId, signal);
  // A service before round 6 refuses person_present as an unknown field: send the request without it.
  if (!result.ok && !options.singleRequest && 'person_present' in body && result.status === 400 && result.code === 'MARROW_APPROVAL_LINK_INVALID' && result.fields?.includes('person_present')) {
    const { person_present: _omitted, ...plain } = body;
    return requestApprovalLinkOnce(apiKey, baseUrl, gateReceiptId, plain, sessionId, agentId, signal);
  }
  return result;
}

async function requestApprovalLinkOnce(
  apiKey: string,
  baseUrl: string,
  gateReceiptId: string,
  body: Record<string, unknown>,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<MarrowApprovalLinkResult & { fields?: string[] }> {
  return fetch(`${baseUrl}${approvalLinkPath(gateReceiptId)}`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(body),
    signal,
  }, {
    retryOwner: 'caller',
    consumeResponse: async (response): Promise<MarrowApprovalLinkResult & { fields?: string[] }> => {
      let json: Record<string, unknown> | null = null;
      try {
        if ((response.headers.get('content-type') || '').includes('json')) json = await response.json() as Record<string, unknown>;
        else await response.body?.cancel().catch(() => undefined);
      } catch (error) {
        const failure = normalizeRequestError(error);
        if (failure.code === 'request_timeout') throw failure;
        json = null;
      }
      if (response.ok) {
        const data = json?.data && typeof json.data === 'object' ? json.data as Record<string, unknown> : null;
        // Quiet by default: the service sent nothing (owner_ping_off), stored nothing, counted nothing.
        if (data?.sent === false && data.state === 'not_sent') {
          const reason = typeof data.reason === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(data.reason) ? data.reason : null;
          return { ok: false, status: response.status, code: reason || 'not_sent', reason, retryable: false, notSent: true };
        }
        const link = data?.approval_link && typeof data.approval_link === 'object' ? data.approval_link as Record<string, unknown> : null;
        // One live link per arbitration: a repeat names that link and sends nothing new.
        const alreadySent = data?.sent === false && data.state === 'already_sent';
        if (!link || (link.gate_receipt_id !== undefined && link.gate_receipt_id !== gateReceiptId) || (!alreadySent && link.gate_receipt_id !== gateReceiptId)) throw invalidResponseError();
        return { ok: true, ...(alreadySent ? { alreadySent: true } : {}), link: {
          channel: typeof link.channel === 'string' && /^[a-z][a-z0-9_-]{0,31}$/.test(link.channel) ? link.channel : 'owner channel',
          expires_at: SAFE_STATUS_TIME(link.expires_at),
        } };
      }
      const details = json?.details && typeof json.details === 'object' && !Array.isArray(json.details)
        ? json.details as Record<string, unknown>
        : {};
      const code = typeof details.code === 'string' && /^[A-Za-z0-9_.:-]{1,80}$/.test(details.code) ? details.code : null;
      const fields = Array.isArray(details.fields) ? details.fields.filter((field): field is string => typeof field === 'string').slice(0, 10) : undefined;
      return { ok: false, status: response.status, code, retryable: response.status === 429 || response.status >= 500 || details.retryable === true, ...(fields ? { fields } : {}) };
    },
  });
}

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
export async function marrowHeldActions(
  apiKey: string,
  baseUrl: string,
  query: { scope?: 'agent' | 'account'; limit?: number } = {},
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<{ count: number; countCapped: boolean; more: boolean; holds: MarrowHeldAction[] } | null> {
  const params = new URLSearchParams({ scope: query.scope || 'agent', limit: String(Math.min(Math.max(Math.trunc(query.limit || 20), 1), 50)) });
  return fetch(`${baseUrl}${HELD_ACTIONS_PATH}?${params}`, {
    method: 'GET',
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
    signal,
  }, {
    retryOwner: 'caller',
    consumeResponse: async (response) => {
      if (response.status === 404) {
        await response.body?.cancel().catch(() => undefined);
        return null;
      }
      if (!response.ok) throw await requestErrorFromResponse(response);
      const json = await safeJsonResponse(response);
      const data = json.data && typeof json.data === 'object' ? json.data as Record<string, unknown> : null;
      if (!data || !Array.isArray(data.holds)) throw invalidResponseError();
      const holds = data.holds.slice(0, 50).flatMap((item): MarrowHeldAction[] => {
        if (!item || typeof item !== 'object') return [];
        const hold = item as Record<string, unknown>;
        const id = SAFE_STATUS_ID(hold.gate_receipt_id);
        if (!id) return [];
        return [{
          gate_receipt_id: id,
          agent_id: SAFE_STATUS_ID(hold.agent_id),
          decision_type: typeof hold.decision_type === 'string' && /^[A-Za-z0-9][A-Za-z0-9 _.:-]{0,63}$/.test(hold.decision_type) ? hold.decision_type : null,
          age_seconds: typeof hold.age_seconds === 'number' && Number.isFinite(hold.age_seconds) ? Math.max(0, Math.round(hold.age_seconds)) : 0,
          expired: hold.expired === true,
        }];
      });
      const count = typeof data.count === 'number' && Number.isInteger(data.count) && data.count >= holds.length ? Math.min(data.count, 500) : holds.length;
      return { count, countCapped: data.count_capped === true, more: data.more === true, holds };
    },
  });
}

/**
 * The account's owner-locked categories, for keeping those actions held on a
 * machine that has not seen them yet while Marrow cannot be reached. Agent
 * key; null on a service without the read (404). Proposed route:
 * GET /v1/agent/approval-settings -> { verified_approval_categories, unattended_owner_ping }.
 */
export async function marrowAgentApprovalSettings(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<{ verified_approval_categories: string[]; unattended_owner_ping: boolean | null } | null> {
  return fetch(`${baseUrl}${AGENT_APPROVAL_SETTINGS_PATH}`, {
    method: 'GET',
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
    signal,
  }, {
    retryOwner: 'caller',
    consumeResponse: async (response) => {
      if (response.status === 404) {
        await response.body?.cancel().catch(() => undefined);
        return null;
      }
      if (!response.ok) throw await requestErrorFromResponse(response);
      const json = await safeJsonResponse(response);
      const data = json.data && typeof json.data === 'object' ? json.data as Record<string, unknown> : null;
      if (!data || !Array.isArray(data.verified_approval_categories)) throw invalidResponseError();
      return {
        verified_approval_categories: data.verified_approval_categories
          .filter((item): item is string => typeof item === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(item)).slice(0, 16),
        unattended_owner_ping: typeof data.unattended_owner_ping === 'boolean' ? data.unattended_owner_ping : null,
      };
    },
  });
}

export const HELD_ACTIONS_PATH = '/v1/agent/held-actions';
export const AGENT_APPROVAL_SETTINGS_PATH = '/v1/agent/approval-settings';

const HOST_APPROVAL_REPORT_FIELDS = ['verdict', 'host', 'host_session_id', 'hook_event', 'pre_action_event_id', 'asked_at', 'answered_at', 'decision_id', 'normalized_action'] as const;

/**
 * POST /v1/agent/gate-receipts/:id/host-approval: the host's Marrow hook
 * records the operator's answer in the host's own permission prompt (or a
 * typed reply). Recorded client-attested; the server labels it an operator
 * answer only with a dialog or typed-reply marker at a human pace. Hooks call
 * this only for an answer the host actually reported; the model never does.
 */
export async function marrowHostApproval(
  apiKey: string,
  baseUrl: string,
  gateReceiptId: string,
  report: MarrowHostApprovalReport,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<MarrowHostApprovalResult> {
  if (!GATE_RECEIPT_IDENTIFIER.test(gateReceiptId)) throw new TypeError('gate_receipt_id is not a valid gate receipt identifier.');
  const body: Record<string, unknown> = {};
  for (const field of HOST_APPROVAL_REPORT_FIELDS) {
    const value = report[field];
    if ((field === 'decision_id' || field === 'normalized_action') && (value === undefined || value === null)) continue;
    body[field] = value ?? null;
  }
  return fetch(`${baseUrl}${hostApprovalPath(gateReceiptId)}`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(body),
    signal,
  }, {
    // The caller resends the identical report; the server replays it.
    retryOwner: 'caller',
    consumeResponse: async (response): Promise<MarrowHostApprovalResult> => {
      let json: Record<string, unknown> | null = null;
      try {
        if ((response.headers.get('content-type') || '').includes('json')) json = await response.json() as Record<string, unknown>;
        else await response.body?.cancel().catch(() => undefined);
      } catch (error) {
        const failure = normalizeRequestError(error);
        if (failure.code === 'request_timeout') throw failure;
        json = null;
      }
      if (response.ok) {
        const data = json?.data && typeof json.data === 'object' ? json.data as Record<string, unknown> : null;
        const receipt = normalizeHostApprovalReceipt(data?.host_approval, gateReceiptId);
        if (!receipt) throw invalidResponseError();
        return { ok: true, receipt, replayed: data?.replayed === true };
      }
      const details = json?.details && typeof json.details === 'object' && !Array.isArray(json.details)
        ? json.details as Record<string, unknown>
        : {};
      const code = typeof details.code === 'string' && /^[A-Za-z0-9_.:-]{1,80}$/.test(details.code) ? details.code : null;
      const existing = details.existing_verdict === 'approved' || details.existing_verdict === 'declined' ? details.existing_verdict : null;
      const retryAfter = responseRetryAfter(response);
      const fields = Array.isArray(details.fields)
        ? details.fields.filter((item): item is string => typeof item === 'string' && /^[a-z_]{1,64}$/.test(item)).slice(0, 10)
        : [];
      return {
        ok: false,
        status: response.status,
        code,
        existingVerdict: existing,
        retryable: response.status === 429 || response.status >= 500 || details.retryable === true,
        retryAfterMs: retryAfter.valid ? retryAfter.delayMs : null,
        ...(fields.length ? { fields } : {}),
      };
    },
  });
}

export async function marrowEnforcement(
  apiKey: string,
  baseUrl: string,
  input: MarrowEnforcementRequest,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<MarrowEnforcementResult> {
  const body = {
    ...input,
    agent_id: input.agent_id || agentId,
    session_id: input.session_id || sessionId,
  };
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/enforcement`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(body),
    signal,
  });
  return json.data;
}

/**
 * Resolve conflicting agent proposals through the existing runtime control
 * plane. This is a client convenience, not a separate backend API.
 */
export async function marrowArbitrate(
  apiKey: string,
  baseUrl: string,
  input: MarrowArbitrationRequest & {
    action?: string;
    type?: string;
    agent_id?: string;
    session_id?: string;
    surfaces?: string[];
    context?: Record<string, unknown>;
    proof?: Record<string, unknown>;
  },
  sessionId?: string,
  agentId?: string
): Promise<MarrowAgentRuntimeResult> {
  const { action, type, agent_id, session_id, surfaces, context, proof, ...coordination } = input;
  if (!Array.isArray(coordination.proposals)
    || coordination.proposals.length < 2
    || coordination.proposals.length > 8) {
    throw new RangeError('Agent arbitration requires between 2 and 8 proposals.');
  }
  for (const proposal of coordination.proposals) {
    if (Array.isArray(proposal.evidence) && proposal.evidence.length > 8) {
      throw new RangeError('Agent arbitration accepts at most 8 evidence references per proposal.');
    }
  }
  const safeCoordination: MarrowArbitrationRequest = {
    objective: redactSensitiveText(coordination.objective),
    ...(typeof coordination.owner_intent === 'string'
      ? { owner_intent: redactSensitiveText(coordination.owner_intent) }
      : {}),
    ...(coordination.conflict_type ? { conflict_type: coordination.conflict_type } : {}),
    proposals: coordination.proposals.map((proposal) => ({
          proposal_id: preserveOpaqueArbitrationValue(
            proposal.proposal_id,
            SAFE_ARBITRATION_IDENTIFIER,
            'proposal_id'
          ),
          agent_id: preserveOpaqueArbitrationValue(
            proposal.agent_id,
            SAFE_ARBITRATION_IDENTIFIER,
            'agent_id'
          ),
          action: redactSensitiveText(proposal.action),
          ...(typeof proposal.rationale === 'string'
            ? { rationale: redactSensitiveText(proposal.rationale) }
            : {}),
          ...(typeof proposal.confidence === 'number' ? { confidence: proposal.confidence } : {}),
          ...(proposal.risk_level ? { risk_level: proposal.risk_level } : {}),
          ...(typeof proposal.requires_owner_approval === 'boolean'
            ? { requires_owner_approval: proposal.requires_owner_approval }
            : {}),
          ...(Array.isArray(proposal.evidence)
            ? {
                evidence: proposal.evidence.map((evidence) => ({
                  kind: preserveOpaqueArbitrationValue(
                    evidence.kind,
                    SAFE_ARBITRATION_EVIDENCE_KIND,
                    'evidence kind'
                  ),
                  reference: preserveOpaqueArbitrationValue(
                    evidence.reference,
                    SAFE_ARBITRATION_EVIDENCE_REFERENCE,
                    'evidence reference'
                  ),
                })),
              }
            : {}),
        })),
  };
  return marrowAgentRuntime(apiKey, baseUrl, {
    action: redactSensitiveText(action || `Resolve conflicting agent proposals for ${safeCoordination.objective}`),
    type: type || 'coordination',
    agent_id: agent_id || agentId,
    session_id: session_id || sessionId,
    surfaces,
    context: context ? redactSensitiveValue(context) as Record<string, unknown> : undefined,
    proof: proof ? redactSensitiveValue(proof) as Record<string, unknown> : undefined,
    coordination: safeCoordination,
  }, sessionId, agentId);
}

export async function marrowGovernanceControlPlane(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/control-plane`, {
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
  });
  return json.data;
}

export async function marrowHermesIntegration(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/integrations/hermes`, {
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
  });
  return json.data;
}

export async function marrowCompletionContracts(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/completion-contracts`, {
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
  });
  return json.data;
}

export async function marrowEvaluateCompletionContract(
  apiKey: string,
  baseUrl: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/completion-contracts/evaluate`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(input),
  });
  return json.data;
}

export async function marrowGovernanceTimeline(
  apiKey: string,
  baseUrl: string,
  options: { agentId?: string; limit?: number } = {},
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams();
  if (options.agentId || agentId) qs.set('agent_id', options.agentId || agentId || '');
  if (options.limit) qs.set('limit', String(options.limit));
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/timeline${qs.toString() ? `?${qs.toString()}` : ''}`, {
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
  });
  return json.data;
}

export async function marrowBuyerProof(
  apiKey: string,
  baseUrl: string,
  options: { agentId?: string; periodDays?: number } = {},
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams();
  if (options.agentId || agentId) qs.set('agent_id', options.agentId || agentId || '');
  if (options.periodDays) qs.set('period_days', String(options.periodDays));
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/buyer-proof${qs.toString() ? `?${qs.toString()}` : ''}`, {
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
  });
  return requireObjectData(json.data);
}

/**
 * Retrieve a paginated Ed25519-signed compliance audit bundle from GET /v1/agent/audit/bundle.
 */
export async function marrowAuditBundle(
  apiKey: string,
  baseUrl: string,
  params: {
    limit?: number;
    cursor?: string;
    from?: string;
    to?: string;
    decision?: string;
    agent_id?: string;
  } = {},
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams();
  if (typeof params.limit === 'number' && Number.isFinite(params.limit) && params.limit > 0) {
    qs.set('limit', String(Math.floor(params.limit)));
  }
  if (typeof params.cursor === 'string' && params.cursor.trim()) qs.set('cursor', params.cursor.trim());
  if (typeof params.from === 'string' && params.from.trim()) qs.set('from', params.from.trim());
  if (typeof params.to === 'string' && params.to.trim()) qs.set('to', params.to.trim());
  if (typeof params.decision === 'string' && params.decision.trim()) qs.set('decision', params.decision.trim());
  const requestedAgentId = typeof params.agent_id === 'string' && params.agent_id.trim() ? params.agent_id.trim() : undefined;
  if (requestedAgentId || agentId) qs.set('agent_id', requestedAgentId || agentId || '');
  const query = qs.toString();
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/audit/bundle${query ? `?${query}` : ''}`, {
    method: 'GET',
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
    signal,
  });
  if (json && typeof json === 'object' && !Array.isArray(json) && 'data' in json) {
    return requireObjectData(json.data);
  }
  return requireObjectData(json);
}

/**
 * Coordinate tenant agents through resource leases and compact proof packets.
 * This is intentionally one MCP surface over the existing governance routes.
 */
export async function marrowCoordinate(
  apiKey: string,
  baseUrl: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const action = String(input.action || '');
  const headers = buildHeaders(apiKey, sessionId, 'application/json', agentId);
  if (action === 'list_leases') {
    const qs = new URLSearchParams();
    if (typeof input.status === 'string') qs.set('status', input.status);
    if (Number.isFinite(Number(input.limit))) qs.set('limit', String(input.limit));
    const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/leases${qs.toString() ? `?${qs}` : ''}`, { headers });
    return json.data;
  }
  if (action === 'acquire_lease') {
    const boundAgentId = boundCoordinationAgent(input, agentId);
    const body = {
      agent_id: boundAgentId,
      resource_type: input.resource_type,
      resource: typeof input.resource === 'string' ? redactSensitiveText(input.resource) : input.resource,
      workflow_id: input.workflow_id,
      ttl_seconds: input.ttl_seconds,
    };
    const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/leases/acquire`, {
      method: 'POST', headers, body: JSON.stringify(body),
    });
    return json.data;
  }
  if (action === 'release_lease') {
    const boundAgentId = boundCoordinationAgent(input, agentId);
    const leaseId = validatePathParam(String(input.lease_id || ''), 'lease_id');
    if (!leaseId.startsWith('lease_')) throw new TypeError('lease_id must be a Marrow lease identifier.');
    const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/leases/${leaseId}/release`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        agent_id: boundAgentId,
        lease_token: input.lease_token,
      }),
    });
    return json.data;
  }
  if (action === 'list_proof_packets') {
    const qs = new URLSearchParams();
    if (Number.isFinite(Number(input.limit))) qs.set('limit', String(input.limit));
    const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/proof-packets${qs.toString() ? `?${qs}` : ''}`, { headers });
    return json.data;
  }
  if (action === 'create_proof_packet') {
    const boundAgentId = boundCoordinationAgent(input, agentId);
    if (input.parent_agent_id != null) {
      throw new TypeError('parent_agent_id must be assigned by trusted Marrow coordination.');
    }
    const body = redactSensitiveValue({
      source_agent_id: boundAgentId,
      lease_id: input.lease_id,
      decision_id: input.decision_id,
      workflow_id: input.workflow_id,
      proof_pack_id: input.proof_pack_id,
      status: input.status,
      summary: input.summary,
      evidence_refs: input.evidence_refs,
    });
    const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/proof-packets`, {
      method: 'POST', headers, body: JSON.stringify(body),
    });
    return json.data;
  }
  throw new TypeError('Unsupported coordination action.');
}

/**
 * Compare already-recorded outcomes and proof for the same task. Marrow does
 * not execute either model or workflow through this endpoint.
 */
export async function marrowReplayCompare(
  apiKey: string,
  baseUrl: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('Replay comparison input must be an object.');
  }
  if (Object.keys(input).some((field) => !REPLAY_INPUT_FIELDS.has(field))) {
    throw new TypeError('Replay comparison input contains unsupported fields.');
  }
  const hasComparisonId = Object.prototype.hasOwnProperty.call(input, 'comparison_id');
  const hasCreateInput = [
    'source_decision_id',
    'workspace_binding_id',
    'constraints',
    'baseline',
    'candidate',
  ].some((field) => Object.prototype.hasOwnProperty.call(input, field));
  if (hasComparisonId && hasCreateInput) {
    throw new TypeError('comparison_id cannot be combined with replay comparison creation inputs.');
  }
  if (hasComparisonId) {
    const comparisonId = typeof input.comparison_id === 'string' ? input.comparison_id.trim() : '';
    const safeId = validatePathParam(comparisonId, 'comparison_id');
    if (!safeId.startsWith('replay_')) throw new TypeError('comparison_id must be a Marrow replay identifier.');
    const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/replay-comparisons/${safeId}`, {
      headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    });
    return json.data;
  }
  const sourceDecisionId = requiredReplayDecisionId(input.source_decision_id, 'source_decision_id');
  const baseline = normalizeReplayOutcomeReference(input.baseline, 'baseline');
  const candidate = normalizeReplayOutcomeReference(input.candidate, 'candidate');
  if (baseline.decision_id === candidate.decision_id) {
    throw new TypeError('baseline and candidate decision ids must be distinct.');
  }
  const body = redactSensitiveValue({
    source_decision_id: sourceDecisionId,
    workspace_binding_id: optionalReplayWorkspaceBindingId(input.workspace_binding_id),
    constraints: normalizeReplayConstraints(input.constraints),
    baseline,
    candidate,
  });
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/replay-comparisons`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(body),
  });
  return json.data;
}

export async function marrowRecommendGovernanceMode(
  apiKey: string,
  baseUrl: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/mode/recommend`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(input),
  });
  return json.data;
}

export async function marrowListPolicyProfiles(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/policy-profiles`, {
    method: 'GET',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
  });
  return json.data;
}

export async function marrowCreatePolicyProfile(
  apiKey: string,
  baseUrl: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/policy-profiles`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(input),
  });
  return json.data;
}

export async function marrowAssignProjectPolicyProfile(
  apiKey: string,
  baseUrl: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/project-policy-profile`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(input),
  });
  return json.data;
}

export async function marrowResolvePolicy(
  apiKey: string,
  baseUrl: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<Record<string, unknown>> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/policy/resolve`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(input),
  });
  return json.data;
}

export async function marrowFirstValue(
  apiKey: string,
  baseUrl: string,
  input: MarrowFirstValueRequest = {},
  sessionId?: string,
  agentId?: string
): Promise<MarrowFirstValueResult> {
  const body = {
    ...input,
    agent_id: input.agent_id || agentId,
    session_id: input.session_id || sessionId,
  };
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/first-value`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(body),
  });
  return requireObjectData(json.data) as unknown as MarrowFirstValueResult;
}

export async function marrowAgentPerformance(
  apiKey: string,
  baseUrl: string,
  period: string = '7d',
  agentIdFilter?: string,
  sessionId?: string,
  agentId?: string
): Promise<unknown> {
  const qs = new URLSearchParams({ period: String(clampPeriodDays(period)) });
  if (agentIdFilter || agentId) qs.set('agent_id', agentIdFilter || agentId || '');
  const json = await fetchJsonResponse(`${baseUrl}/v1/analytics/agent-performance?${qs.toString()}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return json.data;
}

export async function marrowFleetLessons(
  apiKey: string,
  baseUrl: string,
  options: { query?: string; type?: string; agentId?: string; limit?: number } = {},
  sessionId?: string,
  agentId?: string
): Promise<unknown> {
  const qs = new URLSearchParams();
  if (options.query) qs.set('query', options.query);
  if (options.type) qs.set('type', options.type);
  if (options.agentId || agentId) qs.set('agent_id', options.agentId || agentId || '');
  if (options.limit) qs.set('limit', String(options.limit));
  const json = await fetchJsonResponse(`${baseUrl}/v1/fleet/lessons${qs.toString() ? `?${qs.toString()}` : ''}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return json.data;
}

export async function marrowRecordDeploymentMemory(
  apiKey: string,
  baseUrl: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<unknown> {
  const payload = redactSensitiveValue({
    ...input,
    agent_id: String(input.agent_id || agentId || ''),
    tests: Array.isArray(input.tests) ? input.tests as string[] : undefined,
  });
  const json = await fetchJsonResponse(`${baseUrl}/v1/fleet/deployment-memory`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(payload),
  });
  return json.data;
}

export async function marrowCreateHandoff(
  apiKey: string,
  baseUrl: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<unknown> {
  const payload = redactSensitiveValue({
    ...input,
    from_agent_id: String(input.from_agent_id || agentId || ''),
    to_agent_id: String(input.to_agent_id || ''),
    task: String(input.task || ''),
  });
  const json = await fetchJsonResponse(`${baseUrl}/v1/fleet/handoffs`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(payload),
  });
  return json.data;
}

export async function marrowUpdateHandoff(
  apiKey: string,
  baseUrl: string,
  handoffId: string,
  input: Record<string, unknown>,
  sessionId?: string,
  agentId?: string
): Promise<unknown> {
  const safeId = validatePathParam(handoffId, 'handoffId');
  const payload = redactSensitiveValue({
    status: typeof input.status === 'string' ? input.status : undefined,
    checkpoint: typeof input.checkpoint === 'string' ? input.checkpoint : undefined,
    result_summary: typeof input.result_summary === 'string' ? input.result_summary : undefined,
  });
  const json = await fetchJsonResponse(`${baseUrl}/v1/fleet/handoffs/${safeId}`, {
    method: 'PATCH',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify(payload),
  });
  return json.data;
}

export async function marrowHandoffStatus(
  apiKey: string,
  baseUrl: string,
  options: { status?: string; agentId?: string; limit?: number } = {},
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<unknown> {
  const qs = new URLSearchParams();
  if (options.status) qs.set('status', options.status);
  if (options.agentId || agentId) qs.set('agent_id', options.agentId || agentId || '');
  if (options.limit) qs.set('limit', String(options.limit));
  const json = await fetchJsonResponse(`${baseUrl}/v1/fleet/handoffs/status${qs.toString() ? `?${qs.toString()}` : ''}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
    signal,
  });
  return json.data;
}

/**
 * Get a periodic improvement nudge when Marrow has something worth surfacing.
 */
export async function marrowNudge(
  apiKey: string,
  baseUrl: string,
  sessionId?: string,
  agentId?: string
): Promise<MarrowNudgeResult> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/nudge`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return json.data;
}

/**
 * Explicitly end the current session.
 */
export async function marrowSessionEnd(
  apiKey: string,
  baseUrl: string,
  autoCommitOpen: boolean = false,
  sessionId?: string,
  agentId?: string,
  signal?: AbortSignal,
): Promise<unknown> {
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/session/end`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify({ auto_commit_open: autoCommitOpen }),
    signal,
  });
  return json.data;
}

export async function marrowIntegrationEvent(
  apiKey: string,
  baseUrl: string,
  event: LifecycleEvent,
  sessionId?: string,
  agentId?: string,
): Promise<unknown> {
  return recordLifecycleEvent({
    apiKey,
    baseUrl,
    event: {
      ...event,
      session_id: event.session_id || sessionId,
      agent_id: event.agent_id || agentId,
    },
  });
}

export async function marrowDecisionTrace(
  apiKey: string,
  baseUrl: string,
  decisionId: string,
  sessionId?: string,
  agentId?: string,
): Promise<unknown> {
  const safeId = validatePathParam(decisionId, 'decisionId');
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/trace/${safeId}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return json.data || json;
}

/** The chain of one gate receipt (GET /v1/agent/governance/chain/:id): `{chain}` as the backend served it in `{data}`. */
export async function marrowGovernanceChain(
  apiKey: string,
  baseUrl: string,
  gateReceiptId: string,
  sessionId?: string,
  agentId?: string,
): Promise<{ chain: Record<string, unknown> }> {
  const safeId = validatePathParam(gateReceiptId, 'gateReceiptId');
  const json = await fetchJsonResponse(`${baseUrl}/v1/agent/governance/chain/${safeId}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return { chain: requireObjectData(json.data?.chain) };
}

// The signed export of one gate receipt as its exact body text (at most 65536 bytes, strict UTF-8, any byte-order mark
// kept, never parsed or re-serialised): a verifier gets the bytes Marrow signed. Non-200 fails like every other read.
export async function marrowSignedReceiptExport(
  apiKey: string,
  baseUrl: string,
  gateReceiptId: string,
  sessionId?: string,
  agentId?: string,
): Promise<string> {
  const safeId = validatePathParam(gateReceiptId, 'gateReceiptId');
  return fetch(`${baseUrl}/v1/agent/audit/signed-receipts/${safeId}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  }, { consumeResponse: async (res): Promise<string> => {
    if (res.status !== 200) {
      if (!res.ok) await safeJsonResponse(res);
      throw invalidResponseError();
    }
    const reader = res.body?.getReader();
    if (!reader) throw invalidResponseError();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > 65_536) {
        void reader.cancel().catch(() => undefined);
        throw invalidResponseError();
      }
      chunks.push(value);
    }
    if (total === 0) throw invalidResponseError();
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks));
    } catch {
      throw invalidResponseError();
    }
  } });
}

/**
 * Convert a detected decision pattern into an enforced workflow.
 */
export async function marrowAcceptDetected(
  apiKey: string,
  baseUrl: string,
  detectedId: string,
  sessionId?: string,
  agentId?: string
): Promise<unknown> {
  const safeId = validatePathParam(detectedId, 'detectedId');
  const json = await fetchJsonResponse(`${baseUrl}/v1/workflows/accept-detected`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
    body: JSON.stringify({ detected_id: safeId }),
  });
  return json.data;
}

// ============= Template Marketplace (MCP v3.1.3) =============

/**
 * List workflow templates with optional filters.
 */
export async function marrowListTemplates(
  apiKey: string,
  baseUrl: string,
  params?: { industry?: string; category?: string; limit?: number },
  sessionId?: string,
  agentId?: string
): Promise<unknown> {
  const qs = new URLSearchParams();
  if (params?.industry) qs.set('industry', params.industry);
  if (params?.category) qs.set('category', params.category);
  if (params?.limit) qs.set('limit', String(params.limit));
  const query = qs.toString();
  const json = await fetchJsonResponse(`${baseUrl}/v1/templates${query ? '?' + query : ''}`, {
    headers: buildHeaders(apiKey, sessionId, undefined, agentId),
  });
  return json.data;
}

/**
 * Install a workflow template as an active workflow.
 */
export async function marrowInstallTemplate(
  apiKey: string,
  baseUrl: string,
  slug: string,
  sessionId?: string,
  agentId?: string
): Promise<unknown> {
  const safeSlug = validatePathParam(slug, 'slug');
  const json = await fetchJsonResponse(`${baseUrl}/v1/templates/${safeSlug}/install`, {
    method: 'POST',
    headers: buildHeaders(apiKey, sessionId, 'application/json', agentId),
  });
  return json.data;
}
