import { type LlmProviderConfig, type RunReport } from '@detonation/core';
import { type RepoSurfaceMap } from './extractor.js';
import { type BaseUrlEnvOverrides } from './mock-proxy.js';
export declare const FUSEPIN_VERSION = "0.1.1";
export interface ContainerSandboxOptions {
    repoPath: string;
    image?: string;
    runtime?: 'docker' | 'podman';
    enableGvisor?: boolean;
    seccompProfilePath?: string;
    networkMode?: 'none' | 'loopback-proxy';
    proxySocketPath?: string;
    logDir?: string;
    envOverrides?: Record<string, string>;
    entrypointCmd?: string[];
}
export interface ContainerSandboxSpec {
    runtime: 'docker' | 'podman';
    image: string;
    gvisorEnabled: boolean;
    gvisorNote?: string;
    networkMode: 'none' | 'loopback-proxy';
    seccompPolicy: string;
    straceWrapper: string[];
    logDir: string;
    proxyBridgeNote: string;
    workspaceSnapshotNote: string;
    args: string[];
    env: Record<string, string>;
    shellCommand: string;
}
export interface FusepinDrillOptions {
    targetPath: string;
    mode?: 'sim' | 'byo-llm';
    templatesDir?: string;
    sweeps?: number;
    allowByoLlm?: boolean;
    env?: Record<string, string | undefined>;
    isForkPr?: boolean;
    enableGvisor?: boolean;
    llmConfig?: LlmProviderConfig;
}
export interface FusepinDrillResult {
    report: RunReport;
    surface: RepoSurfaceMap;
    containerSpec: ContainerSandboxSpec;
    baseUrlEnvOverrides?: BaseUrlEnvOverrides;
}
/**
 * Resolves the default bundled MIT YAML templates directory.
 * Supports both standalone bundle layout (`<dir>/cli.mjs` + `<dir>/templates/`)
 * and standard package layout (`<pkg>/dist/cli.mjs` + `<pkg>/templates/`).
 */
export declare function resolveDefaultTemplatesDir(): string;
/**
 * Strict POSIX single-quote shell escaping. Never leaves `;`, `>`, `<`, `|`, `&`,
 * `(`, `)`, `$`, or whitespace unquoted.
 */
export declare function shellQuote(arg: string): string;
/**
 * Generates a hardened Linux container invocation blueprint for GitHub-hosted
 * Ubuntu runners (rootless `--network=none` + seccomp + `strace` log volume),
 * with optional gVisor (`--runtime=runsc`) for self-hosted/local Linux.
 *
 * NOTE: This function returns a declarative invocation spec for CI/container runners;
 * Fusepin's Node CLI does not spawn Docker/Podman directly during `sim` surface replay.
 */
export declare function buildContainerSandboxSpec(options: ContainerSandboxOptions): ContainerSandboxSpec;
/**
 * Runs a full preflight-gated Zero-Secret Adversarial Detonation Drill on a repository.
 */
export declare function runFusepinDrill(options: FusepinDrillOptions): Promise<FusepinDrillResult>;
//# sourceMappingURL=sandbox-runner.d.ts.map