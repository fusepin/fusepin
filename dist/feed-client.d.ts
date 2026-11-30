export declare const DEFAULT_FUSEPIN_API_URL = "https://api.fusepin.dev";
export interface FusepinKeyVerifyResult {
    valid: boolean;
    brand: string;
    tier: string;
    status: string;
    sweepsUsed: number;
    sweepsLimit: number;
    sweepsRemaining: number;
    periodEnd: string;
}
export interface FusepinFeedEntry {
    id: string;
    title: string;
    category: string;
    severity: string;
    cveRef?: string;
    publishedAt: string;
    slaWindowHours: number;
    summary: string;
}
export interface FusepinFeedResult {
    brand: string;
    tier: string;
    feedVersion: string;
    updatedAt: string;
    templates: FusepinFeedEntry[];
}
export declare function verifyFusepinKey(options: {
    apiKey?: string;
    apiUrl?: string;
}): Promise<FusepinKeyVerifyResult>;
export declare function fetchFusepinFeed(options: {
    apiKey?: string;
    apiUrl?: string;
}): Promise<FusepinFeedResult>;
//# sourceMappingURL=feed-client.d.ts.map