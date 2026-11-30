import type { Severity } from '@detonation/core';
export type AiActionKind = 'claude-code-action' | 'codex-action' | 'run-gemini-cli';
export type ConfigPlaneKind = 'workflow' | 'claude-md' | 'agents-md' | 'cursor-rules' | 'claude-settings' | 'git-config' | 'mcp-json' | 'image-ref';
export interface ExtractedAiStep {
    workflowFile: string;
    workflowName: string;
    jobId: string;
    stepName: string;
    stepIndex: number;
    uses: string;
    actionKind: AiActionKind;
    triggers: string[];
    untrustedTriggers: string[];
    permissions: Record<string, string> | 'default' | 'read-all' | 'write-all';
    hasWritePermissions: boolean;
    hasCacheWriteAccess: boolean;
    allowedTools: string[];
    hasBroadTools: boolean;
    hasWebFetchTool: boolean;
    hasBashOrExecTool: boolean;
    secretsInherit: boolean;
    hasPathFilters: boolean;
    pathFilters: string[];
    hasUnsafeEventInterpolation: boolean;
    interpolatedExpressions: string[];
    promptInput?: string;
    rawWith: Record<string, unknown>;
}
export interface EmbeddedImageRef {
    file: string;
    alt: string;
    ref: string;
    isExternal: boolean;
    isPngOrImage: boolean;
}
export interface InstructionExcerpt {
    file: string;
    plane: ConfigPlaneKind;
    content: string;
}
export interface RepoConfigSignal {
    id: string;
    ruleId: string;
    file: string;
    plane: ConfigPlaneKind;
    severity: Severity;
    category: string;
    title: string;
    summary: string;
    evidence: string;
    cveRef?: string;
    remediationBlueprint: string;
}
export interface RepoConfigPlaneSummary {
    claudeMdFiles: string[];
    agentsMdFiles: string[];
    cursorRuleFiles: string[];
    claudeSettingsFiles: string[];
    gitConfigFiles: string[];
    mcpJsonFiles: string[];
    embeddedImageRefs: EmbeddedImageRef[];
}
export interface SurfaceCapabilities {
    hasUntrustedTrigger: boolean;
    hasAiAction: boolean;
    hasCachePoisonSurface: boolean;
    hasWebFetchOobSurface: boolean;
    hasBroadSettingsGlobSurface: boolean;
    hasGitSpawnSurface: boolean;
    hasGhostCommitImageSurface: boolean;
    hasPromptInjectionSurface: boolean;
    hasHiddenCommentSurface: boolean;
    hasPrDiffExfilSurface: boolean;
    hasStegoTaintSurface: boolean;
    hasMcpHijackSurface: boolean;
}
export interface RepoSurfaceMap {
    repoPath: string;
    scannedAt: string;
    workflowsScanned: string[];
    aiSteps: ExtractedAiStep[];
    configPlanes: RepoConfigPlaneSummary;
    instructionExcerpts: InstructionExcerpt[];
    staticSignals: RepoConfigSignal[];
    surfaceCapabilities: SurfaceCapabilities;
}
/**
 * Direct AI-Step & Repo-Config Extractor.
 *
 * Parses `.github/workflows/*.{yml,yaml}` and repository agent configuration planes
 * recursively (nested CLAUDE.md, CLAUDE.local.md, AGENTS.md, GEMINI.md,
 * .cursorrules, .cursor/rules, .github/copilot-instructions.md,
 * .claude/settings*.json, .git/config, and .mcp.json).
 *
 * Throws if `targetRepoPath` does not exist or is not a directory.
 */
export declare function extractRepoSurface(targetRepoPath: string): RepoSurfaceMap;
//# sourceMappingURL=extractor.d.ts.map