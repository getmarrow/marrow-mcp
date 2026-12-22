import { resolveMarrowEnv, type ResolvedMarrowEnv } from './env';
export declare const MCP_ADAPTER_VERSION = "3.9.133";
export declare const NATIVE_HOOK_MATCHER: string;
/**
 * Matchers older versions wrote, so a hook carrying one needs repair: the
 * released one skips every `mcp__marrow__marrow_*` tool; the r2 one (never
 * released) skips `functions.mcp__marrow__<own>` and, under a full match, any
 * name with a line terminator; the 3.9.102/3.9.103 list skips every built-in
 * outside its fixed list (Monitor, PowerShell, WebFetch, Agent).
 */
export declare const LEGACY_NATIVE_HOOK_MATCHERS: readonly string[];
export declare const GROK_NATIVE_HOOK_MATCHER = "run_terminal_command|search_replace|write|spawn_subagent|use_tool|workflow|image_gen|image_edit|image_to_video|reference_to_video";
export declare const MCP_PACKAGE_SPEC = "@getmarrow/mcp@3.9.133";
export declare const CONTEXT_HOOK_COMMAND: string;
export declare const PRE_ACTION_HOOK_COMMAND: string;
export declare const ACTION_RESULT_HOOK_COMMAND: string;
export declare const SESSION_END_HOOK_COMMAND: string;
/**
 * Pass-through PermissionRequest hook: notes that Claude Code is about to show
 * its own permission dialog for a held call, so the operator's answer can be
 * labelled an operator approval. It never returns a decision and is installed
 * with async: true, so it cannot answer or delay the dialog.
 */
export declare const PERMISSION_REQUEST_HOOK_COMMAND: string;
export declare const GROK_CONTEXT_HOOK_COMMAND: string;
export declare const GROK_PRE_ACTION_HOOK_COMMAND: string;
export declare const GROK_ACTION_RESULT_HOOK_COMMAND: string;
export declare const GROK_SESSION_END_HOOK_COMMAND: string;
export declare const GROK_FIXED_DENIAL = "Marrow blocked this protected action.";
export declare const GROK_LAUNCH_FAILURE = "Marrow governance adapter was unavailable; this action is blocked.";
export declare const MARROW_OUTAGE_WARNING = "Marrow is unavailable (no connection or a server error). This action runs. High-risk actions are held until Marrow answers; try them again then. The record stays queued locally and is sent when Marrow answers.";
/** Marrow did not answer within the hook's time limit (slow, not down); the routine action runs. */
export declare const MARROW_SLOW_WARNING = "Marrow did not answer within this hook's time limit. This action runs. High-risk actions are held until Marrow answers in time; try them again in a moment.";
export declare const GROK_PRE_ACTION_GUARD_COMMAND: string;
export declare const CURSOR_PRE_ACTION_HOOK_COMMAND: string;
export declare const CURSOR_ACTION_RESULT_HOOK_COMMAND: string;
export declare const CURSOR_SESSION_END_HOOK_COMMAND: string;
export declare const CURSOR_CONTEXT_HOOK_COMMAND: string;
export declare const CLINE_PRE_ACTION_HOOK_COMMAND: string;
export declare const CLINE_ACTION_RESULT_HOOK_COMMAND: string;
export declare const CLINE_SESSION_END_HOOK_COMMAND: string;
export declare const WINDSURF_PRE_ACTION_HOOK_COMMAND: string;
export declare const WINDSURF_ACTION_RESULT_HOOK_COMMAND: string;
export declare const WINDSURF_SESSION_END_HOOK_COMMAND: string;
export declare const GEMINI_PRE_ACTION_HOOK_COMMAND: string;
export declare const GEMINI_ACTION_RESULT_HOOK_COMMAND: string;
export declare const GEMINI_SESSION_END_HOOK_COMMAND: string;
export declare const GEMINI_CONTEXT_HOOK_COMMAND: string;
export declare const ANTIGRAVITY_PRE_ACTION_HOOK_COMMAND: string;
export declare const ANTIGRAVITY_ACTION_RESULT_HOOK_COMMAND: string;
export declare const ANTIGRAVITY_SESSION_END_HOOK_COMMAND: string;
export declare const ANTIGRAVITY_CONTEXT_HOOK_COMMAND: string;
export type NativeHookHarness = 'claude-code' | 'cline' | 'codex' | 'cursor' | 'gemini' | 'antigravity' | 'grok' | 'windsurf' | 'mcp-client';
export interface NativeHookIdentity {
    harness: NativeHookHarness;
    identity_source: 'public_cli_entrypoint' | 'generic_fallback';
    client_self_reported: true;
    agent_id?: string;
    environment: ResolvedMarrowEnv;
}
/**
 * Label client-reported hook activity from the public CLI entrypoint. The
 * entrypoint is not host provenance and cannot certify coverage. Hook JSON is
 * deliberately not an identity input, and the authenticated service remains
 * authoritative for the credential-bound agent identity.
 */
export declare function resolveNativeHookIdentity(entrypoint: unknown, options?: Parameters<typeof resolveMarrowEnv>[0]): NativeHookIdentity;
export declare function clientReportedHookLifecycleIdentity(identity: NativeHookIdentity): Pick<import('./lifecycle-spool').LifecycleEvent, 'harness' | 'agent_id' | 'source'>;
type PrivateHookLoopGuardPayload = {
    toolInput?: unknown;
    toolResult?: unknown;
};
export declare function privateHookLoopGuardPayload(event: object): PrivateHookLoopGuardPayload;
/**
 * True only for an authentic raw Antigravity `run_command` hook event (PreToolUse or PostToolUse/PostToolUseFailure)
 * with an unshadowed string `CommandLine` that normalized 1-to-1 into `{ tool_name: 'Bash', tool_input: { command } }`
 * with zero truncation, zero getter/accessor execution, and no cross-adapter routing fields. Fail-closed on every other shape.
 */
export declare function isVerifiedAntigravityRunCommandEvent(rawEvent: unknown, normalizedSource: Record<string, unknown> | null | undefined, stage: 'pre' | 'post'): boolean;
export declare function normalizeHookEventPayload(value: unknown): Record<string, unknown>;
type HookSettings = Record<string, unknown>;
export declare function findHookSettingsPath(startDir?: string): string;
export declare function readHookSettings(startDir?: string): HookSettings;
export declare function assertSafeSetupPath(rootDir: string, targetPath: string, label?: string): {
    rootReal: string;
    targetPath: string;
    parts: string[];
};
export declare function writeSetupFileAtomic(rootDir: string, targetPath: string, content: string, options?: {
    dirMode?: number;
    fileMode?: number;
    label?: string;
}): void;
export declare function readHookSettingsForInstall(startDir?: string): HookSettings;
/**
 * The npx form of an installer local-runtime hook command, or the command
 * unchanged when it is not exactly one (another shape, a suffix, a different
 * runtime path, or versions that differ anywhere in it).
 */
export declare function delocalizeMarrowHookCommand(command: unknown): unknown;
/** Whether a hook command is `canonical` itself or the installer's local form of it. */
export declare function isMarrowHookCommand(command: unknown, canonical: string): boolean;
export type MarrowHookSubcommand = 'context-hook' | 'pre-action-hook' | 'hook' | 'session-hook' | 'permission-request-hook';
export declare function reconcileMarrowCommandHook(settings: HookSettings, eventName: string, subcommand: MarrowHookSubcommand, command: string, matcher?: string, handlerFields?: Record<string, unknown>): {
    entries: unknown[];
    changed: boolean;
};
export declare function hasExactCommandHook(settings: HookSettings, eventName: string, command: string, matcher?: string): boolean;
/**
 * Marrow handlers on a tool event whose matcher is not the current
 * NATIVE_HOOK_MATCHER (an older version's, a hand edit, or none). The host
 * still runs them, but they may skip tools the current matcher covers, so
 * setup rewrites them; until then they are reported, never counted as healthy.
 */
export declare function staleMatcherHooks(settings: HookSettings): Array<{
    event: string;
    subcommand: MarrowHookSubcommand;
    matcher: string | null;
    legacy: boolean;
}>;
export declare function localHookRepairStatus(startDir?: string): {
    needs_repair: boolean;
    stale_matchers: ReturnType<typeof staleMatcherHooks>;
};
export declare function localHookConfigurationFingerprint(startDir?: string): string;
/**
 * The correlation of one tool call (pre- and post-tool events, holds): the
 * session, the tool and the call's normalized action. Calls that differ only
 * in a secret share it; a retry of the same call keeps it.
 */
export declare function stableToolCorrelation(event: {
    session_id?: string;
    tool_use_id?: string;
    tool_name?: string;
    tool_input?: unknown;
}): string;
/**
 * The exact target of one tool call, for binding a hold's approval to it: the
 * tool name exactly as normalised (adapters encode server and tool without
 * ambiguity), whether an adapter built that name from a separate server and
 * tool (Cursor `MCP:a:b` at preToolUse is a tool named `a:b`; at
 * beforeMCPExecution it is server `a`, tool `b`), the nested server and tool
 * fields of the input, and Gemini's mcp_context server and tool. The pre and
 * post events of one call give the same target. Only the hash is kept.
 */
export declare function exactHookTarget(event: {
    hook_event_name?: unknown;
    tool_name?: unknown;
    tool_input?: unknown;
    mcp_context?: unknown;
}): string;
/**
 * The correlation of one submitted prompt: the session and the host's own
 * prompt, turn or generation id, never the prompt text (it may hold a secret). A host
 * that gives no id gets a fresh one per prompt event.
 */
export declare function stablePromptCorrelation(event: {
    session_id?: string;
    prompt_id?: unknown;
    turn_id?: unknown;
    generation_id?: unknown;
}): string;
export declare function stableSessionWorkflowId(sessionId?: string, fallback?: unknown): string;
export declare function grokHookSettingsPath(home?: string): string;
export declare function installGrokNativeHooks(home?: string): {
    settingsPath: string;
    installed: boolean;
};
export {};
