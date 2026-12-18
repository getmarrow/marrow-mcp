import type { MarrowModelUsageInput } from './types';
export declare const ANTIGRAVITY_USAGE_LIMITS: {
    readonly fileBytes: number;
    readonly tailBytes: number;
    readonly lineBytes: number;
    readonly lines: 2048;
    readonly readMs: 200;
    readonly submitTimeoutMs: 3000;
};
export interface AntigravityUsageCheckpoint {
    version: 1;
    conversation_id: string;
    last_step_index: number;
    submitted: string[];
}
export interface AntigravityUsageObservation {
    reason: string;
    checkpoint?: AntigravityUsageCheckpoint;
    usages?: MarrowModelUsageInput[];
}
/**
 * Reads bounded per-step disjoint token deltas from an Antigravity CLI
 * `transcript.jsonl`. Never reads or retains `content`, `thinking`, or `tool_calls`.
 */
export declare function observeAntigravityNativeUsage(input: unknown, previous?: AntigravityUsageCheckpoint, options?: {
    brainRoot?: string;
    sessionId?: string;
    workflowId?: string;
}): AntigravityUsageObservation;
/** Compact private checkpointing and bounded submission for Antigravity CLI Stop hooks. */
export declare function captureAntigravityNativeUsage(input: unknown, apiKey: string, baseUrl: string, sessionId?: string, agentId?: string, options?: {
    brainRoot?: string;
    homeDir?: string;
    submitTimeoutMs?: number;
    workflowId?: string;
}): Promise<void>;
