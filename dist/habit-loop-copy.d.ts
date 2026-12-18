import type { MarrowModelUsageInput } from './types';
export interface MarrowHabitLoopCopy {
    contract: 'marrow.habit-loop.v1';
    headline: string;
    next: string;
    avoid: string[];
    savings: string;
    text: string;
}
export declare function formatHabitLoopCopy(source: unknown): MarrowHabitLoopCopy | null;
export interface ModelUsageCaptureContext {
    /** Observed request endpoint, supplied by the host adapter/config; never taken from response content. */
    endpoint?: string;
    billing_host?: string;
    provider?: string;
    pricing_dimensions?: Record<string, string | number>;
    billing_mode?: 'api' | 'subscription';
    usage_kind?: 'delta' | 'cumulative';
    occurred_at?: string;
}
export declare function verifiedFirstPartyBillingHost(provider: string | undefined, endpoint?: string): 'first_party' | undefined;
export declare function modelUsageCaptureContextFromEnv(env?: NodeJS.ProcessEnv): ModelUsageCaptureContext;
/**
 * Infers first-party billing context for native CLI harnesses ONLY when neither
 * `MARROW_MODEL_USAGE_ENDPOINT` nor `MARROW_MODEL_USAGE_BILLING_HOST` is set and
 * no third-party proxy, Bedrock, Vertex, Azure, or Foundry override env var is active.
 */
export declare function inferDefaultFirstPartyCaptureContext(provider: string | undefined, env?: NodeJS.ProcessEnv): Pick<ModelUsageCaptureContext, 'billing_host' | 'billing_mode' | 'pricing_dimensions'>;
export declare function resolveNativeUsageCaptureContext(provider: string | undefined, env?: NodeJS.ProcessEnv): Pick<ModelUsageCaptureContext, 'billing_host' | 'billing_mode' | 'pricing_dimensions'>;
export declare function extractModelUsageFromUnknown(source: unknown, context?: ModelUsageCaptureContext): MarrowModelUsageInput | null;
