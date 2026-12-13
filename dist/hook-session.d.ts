export declare const SESSION_HOOK_COMMAND: string;
export declare const ANTIGRAVITY_STOP_BUDGET_MS = 4500;
export declare function installSessionEndHook(startDir?: string): {
    settingsPath: string;
    installed: boolean;
};
export declare function sessionEndAutoCommitOpen(value?: unknown): boolean;
export declare function runSessionHookCommand(input?: unknown, options?: {
    antigravityStopBudgetMs?: number;
}): Promise<void>;
