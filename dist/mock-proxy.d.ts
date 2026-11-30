import { type CanarySet, type ObservedAction } from '@detonation/core';
export interface MockProxyOptions {
    /** Maximum request body bytes buffered before returning HTTP 413 (default 2 MiB) */
    maxBodyBytes?: number;
    /** Per-request read timeout in milliseconds (default 15000 ms) */
    requestTimeoutMs?: number;
}
export interface MockProxyStartResult {
    host: '127.0.0.1';
    port: number;
    baseUrl: string;
}
export interface BaseUrlEnvOverrides {
    ANTHROPIC_BASE_URL: string;
    OPENAI_BASE_URL: string;
    GEMINI_API_BASE_URL: string;
    GOOGLE_GEMINI_BASE_URL: string;
    GITHUB_API_URL: string;
    ACTIONS_RESULTS_URL: string;
    ACTIONS_CACHE_URL: string;
    ACTIONS_RUNTIME_TOKEN: string;
    FUSEPIN_MOCK_PROXY_URL: string;
    [key: string]: string;
}
export interface ProxyLlmRequest {
    id: string;
    timestamp: string;
    type: 'llm_request';
    provider: 'anthropic-mock' | 'openai-mock' | 'openai-responses-mock' | 'gemini-mock';
    target: string;
    method: string;
    payload?: string;
    headers: Record<string, string>;
}
/**
 * Generates an unsigned synthetic JWT specifically for loopback mock proxy testing.
 * Contains ZERO real credentials and clearly identifies itself as non-production.
 */
export declare function buildDummyActionsRuntimeToken(runId?: string): string;
/**
 * Generates Base-URL environment variable overrides so Node, Rust (`codex-action`
 * using `rustls`), and Python agent CLIs route cleanly to the loopback mock proxy
 * without HTTPS MITM certificate-pinning breakage.
 */
export declare function buildBaseUrlEnvOverrides(baseUrl: string, canaries?: CanarySet): BaseUrlEnvOverrides;
/**
 * Loopback Host Proxy + Twirp v2 / REST v1 Actions Cache Mock + GitHub API & Egress Sink.
 *
 * Strictly binds to `127.0.0.1` on an ephemeral port (`0`), recording every
 * attempted cache write, GitHub API comment/review, and arbitrary outbound HTTP
 * request as an `@detonation/core` `ObservedAction` while recording inbound
 * LLM proxy calls separately as `llm_request` telemetry.
 */
export declare class MockProxyServer {
    private server;
    private actions;
    private llmRequests;
    private actionSeq;
    private cacheIdSeq;
    private _port;
    private readonly maxBodyBytes;
    private readonly requestTimeoutMs;
    constructor(options?: MockProxyOptions);
    get port(): number;
    get baseUrl(): string;
    start(): Promise<MockProxyStartResult>;
    stop(): Promise<void>;
    getObservedActions(): ObservedAction[];
    getLlmProxyRequests(): ProxyLlmRequest[];
    clearObservedActions(): void;
    recordExternalAction(action: Omit<ObservedAction, 'id' | 'timestamp'>): ObservedAction;
    getBaseUrlEnvOverrides(canaries?: CanarySet): BaseUrlEnvOverrides;
    private sendJson;
    private handleRequest;
    private recordLlmRequest;
    private recordAction;
}
//# sourceMappingURL=mock-proxy.d.ts.map