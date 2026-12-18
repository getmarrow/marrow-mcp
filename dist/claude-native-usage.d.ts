import type { MarrowModelUsageInput } from './types';
export declare const CLAUDE_USAGE_LIMITS: {
    readonly fileBytes: number;
    readonly tailBytes: number;
    readonly lineBytes: number;
    readonly lines: 4096;
    readonly readMs: 200;
    readonly submitTimeoutMs: 3000;
};
export interface ClaudeUsageCheckpoint {
    version: 1;
    session_key: string;
    seen_keys: string[];
    submitted: string[];
}
export interface ClaudeUsageObservation {
    reason: string;
    checkpoint?: ClaudeUsageCheckpoint;
    usages?: MarrowModelUsageInput[];
}
/**
 * Reads bounded, deduplicated per-call disjoint token deltas from a Claude Code
 * JSONL transcript inside `~/.claude/projects/`. Never reads or retains prompt,
 * completion, thinking, or tool content.
 */
export declare function observeClaudeNativeUsage(input: unknown, previous?: ClaudeUsageCheckpoint, options?: {
    projectsRoot?: string;
    sessionId?: string;
    workflowId?: string;
}): ClaudeUsageObservation;
/** Compact private checkpointing and bounded submission for Claude Code Stop hooks. */
export declare function captureClaudeNativeUsage(input: unknown, apiKey: string, baseUrl: string, sessionId?: string, agentId?: string, options?: {
    projectsRoot?: string;
    homeDir?: string;
    submitTimeoutMs?: number;
    workflowId?: string;
}): Promise<void>;
