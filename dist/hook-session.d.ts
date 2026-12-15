export declare const SESSION_HOOK_COMMAND: string;
export declare const ANTIGRAVITY_STOP_BUDGET_MS = 4500;
export declare const SESSION_END_TIMEOUT_MS = 2500;
/** True when the latest runSessionHookCommand spooled a lifecycle event for background delivery. */
export declare function sessionHookSpooledLifecycleEvent(): boolean;
export declare function installSessionEndHook(startDir?: string): {
    settingsPath: string;
    installed: boolean;
};
export declare function sessionEndAutoCommitOpen(value?: unknown): boolean;
export declare function runSessionHookCommand(input?: unknown, options?: {
    antigravityStopBudgetMs?: number;
}): Promise<void>;
