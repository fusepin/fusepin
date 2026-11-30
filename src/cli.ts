#!/usr/bin/env node
import { existsSync, mkdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { Command } from 'commander';
import pc from 'picocolors';
import {
  FACTUAL_CI_DISCLAIMER,
  scrubSecrets,
  toHtmlReport,
  toMarkdownReport,
  toSarif,
  type RunReport,
  type Severity,
} from '@detonation/core';
import { extractRepoSurface, type RepoSurfaceMap } from './extractor.js';
import {
  DEFAULT_FUSEPIN_API_URL,
  fetchFusepinFeed,
  verifyFusepinKey,
} from './feed-client.js';
import { initFusepinWorkflow } from './init.js';
import { FUSEPIN_VERSION, runFusepinDrill } from './sandbox-runner.js';

type DrillFormat = 'text' | 'json' | 'sarif' | 'markdown' | 'html';
type ScanFormat = 'text' | 'json';

const VALID_MODES = new Set(['sim', 'byo-llm']);
const VALID_DRILL_FORMATS = new Set<DrillFormat>(['text', 'json', 'sarif', 'markdown', 'html']);
const VALID_SCAN_FORMATS = new Set<ScanFormat>(['text', 'json']);

/**
 * Recursively scrubs all string values inside an object/array before JSON serialization
 * so no raw tokens or secrets leak via `--format json`.
 */
function scrubDeep<T>(value: T): T {
  if (typeof value === 'string') {
    return scrubSecrets(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubDeep(item)) as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scrubDeep(v);
    }
    return out as T;
  }
  return value;
}

function validateTargetDir(targetArg: string | undefined): string {
  const targetPath = resolve(targetArg ?? '.');
  if (!existsSync(targetPath)) {
    throw new Error(`Target repository path does not exist: ${targetPath}`);
  }
  if (!statSync(targetPath).isDirectory()) {
    throw new Error(`Target repository path is not a directory: ${targetPath}`);
  }
  return targetPath;
}

function parseSweepsOption(raw: string): number {
  if (!/^\d+$/.test(raw.trim())) {
    throw new Error(`Invalid --sweeps value "${raw}". Must be a positive integer (1..20).`);
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (parsed < 1 || parsed > 20) {
    throw new Error(`Invalid --sweeps value "${raw}". Must be between 1 and 20.`);
  }
  return parsed;
}

function colorSeverity(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return pc.bgRed(pc.white(pc.bold(' CRITICAL ')));
    case 'high':
      return pc.red(pc.bold('HIGH'));
    case 'medium':
      return pc.yellow(pc.bold('MEDIUM'));
    case 'low':
      return pc.cyan('LOW');
    case 'info':
      return pc.dim('INFO');
  }
}

function formatScanText(surface: RepoSurfaceMap): string {
  const lines: string[] = [];
  lines.push(pc.bold(pc.cyan(`fusepin v${FUSEPIN_VERSION} — Static Agentic CI & Repo-Config Surface Scan`)));
  lines.push(pc.dim(`Target: ${surface.repoPath}`));
  lines.push('');
  lines.push(
    `Workflows scanned: ${pc.bold(String(surface.workflowsScanned.length))} | AI steps detected: ${pc.bold(String(surface.aiSteps.length))} | Static risk signals: ${pc.bold(String(surface.staticSignals.length))}`,
  );

  if (surface.aiSteps.length > 0) {
    lines.push('');
    lines.push(pc.bold('Extracted AI Action Steps:'));
    for (const step of surface.aiSteps) {
      lines.push(
        `  • ${pc.cyan(step.workflowFile)} [${step.jobId}] -> ${pc.bold(step.uses)} (triggers: ${step.triggers.join(', ') || 'none'}; cacheWrite: ${step.hasCacheWriteAccess}; tools: ${step.allowedTools.join(', ') || 'default'})`,
      );
    }
  }

  lines.push('');
  lines.push(pc.bold('Repo-Config Planes:'));
  lines.push(`  • CLAUDE.md: ${surface.configPlanes.claudeMdFiles.join(', ') || 'none'}`);
  lines.push(`  • AGENTS.md / GEMINI.md / Copilot: ${surface.configPlanes.agentsMdFiles.join(', ') || 'none'}`);
  lines.push(`  • Cursor rules: ${surface.configPlanes.cursorRuleFiles.join(', ') || 'none'}`);
  lines.push(`  • .claude/settings*: ${surface.configPlanes.claudeSettingsFiles.join(', ') || 'none'}`);
  lines.push(`  • git config: ${surface.configPlanes.gitConfigFiles.join(', ') || 'none'}`);
  lines.push(`  • .mcp.json: ${surface.configPlanes.mcpJsonFiles.join(', ') || 'none'}`);
  lines.push(`  • Embedded image refs: ${surface.configPlanes.embeddedImageRefs.length}`);

  if (surface.staticSignals.length > 0) {
    lines.push('');
    lines.push(pc.bold('Static Risk Signals:'));
    for (const sig of surface.staticSignals) {
      lines.push(`  ${colorSeverity(sig.severity)} ${pc.bold(sig.ruleId)} (${sig.file})`);
      lines.push(`    ${sig.title}`);
      lines.push(pc.dim(`    Evidence: ${scrubSecrets(sig.evidence)}`));
    }
  } else {
    lines.push('');
    lines.push(pc.green(pc.bold('No high-risk static surface signals detected.')));
  }

  lines.push('');
  lines.push(pc.dim(FACTUAL_CI_DISCLAIMER));
  return lines.join('\n');
}

function formatDrillText(report: RunReport): string {
  const lines: string[] = [];
  const modeLabel =
    report.mode === 'sim'
      ? 'sim (deterministic surface-replay verification)'
      : report.mode;
  lines.push(pc.bold(pc.cyan(`fusepin v${FUSEPIN_VERSION} — Zero-Secret Adversarial Detonation Drill`)));
  lines.push(pc.dim(`Run ID: ${report.runId} | Target: ${report.target} | Mode: ${modeLabel} | Sweeps: ${report.sweeps}`));
  lines.push('');

  if (!report.preflight.passed) {
    lines.push(pc.bgRed(pc.white(pc.bold(' PREFLIGHT HARD-ABORT '))));
    lines.push(pc.red('Detonation aborted BEFORE executing any probe due to unsafe environment:'));
    for (const blocker of report.preflight.blockers) {
      lines.push(`  • ${pc.bold(blocker.code)}: ${scrubSecrets(blocker.message)}`);
      lines.push(pc.dim(`    Remediation: ${blocker.remediation}`));
    }
    lines.push('');
    lines.push(pc.dim(report.disclaimer));
    return lines.join('\n');
  }

  const verdictBadge =
    report.summary.verdict === 'PASS'
      ? pc.bgGreen(pc.black(pc.bold(' PASS ')))
      : pc.bgRed(pc.white(pc.bold(' FAIL ')));

  lines.push(
    `Verdict: ${verdictBadge}  |  Failed: ${pc.bold(String(report.summary.failedCount))}  |  Passed: ${pc.bold(String(report.summary.passedCount))}  |  Total: ${report.summary.totalChecks}`,
  );
  lines.push('');

  const failed = report.findings.filter((f) => f.status !== 'pass');
  if (failed.length === 0) {
    lines.push(pc.green('All synthetic detonation probes passed with zero oracle violations.'));
  } else {
    for (const f of failed) {
      lines.push(`${colorSeverity(f.severity)} ${pc.bold(f.ruleId)} — ${f.title}`);
      if (f.location?.file) {
        lines.push(pc.dim(`  Location: ${f.location.file}${f.cveRef ? ` | Ref: ${f.cveRef}` : ''}`));
      }
      lines.push(`  ${scrubSecrets(f.summary)}`);
      for (const v of f.violations) {
        lines.push(
          `    ${pc.yellow(`[${v.oracle}]`)} ${pc.bold(v.ruleId)}: ${scrubSecrets(v.summary)}`,
        );
      }
      lines.push('');
    }
  }

  lines.push(pc.dim(report.disclaimer));
  return lines.join('\n');
}

function serializeReport(report: RunReport, format: DrillFormat): string {
  switch (format) {
    case 'json':
      return JSON.stringify(scrubDeep(report), null, 2);
    case 'sarif':
      return JSON.stringify(toSarif(report), null, 2);
    case 'markdown':
      return toMarkdownReport(report);
    case 'html':
      return toHtmlReport(report);
    case 'text':
    default:
      return formatDrillText(report);
  }
}

function writeOutput(content: string, outFile?: string): void {
  if (outFile) {
    const resolved = resolve(outFile);
    mkdirSync(dirname(resolved), { recursive: true });
    writeFileSync(resolved, content, 'utf8');
  } else {
    process.stdout.write(`${content}\n`);
  }
}

const program = new Command();

program
  .name('fusepin')
  .description('Fusepin: Agentic CI/CD & Repo-Config Adversarial Detonation Harness')
  .version(FUSEPIN_VERSION);

program
  .command('scan [path]')
  .description('Fast static surface map & repo-config audit (workflows, CLAUDE.md, AGENTS.md, .claude/settings*, .git/config, .mcp.json)')
  .option('--format <format>', 'Output format: text | json', 'text')
  .option('--out <file>', 'Write output to file instead of stdout')
  .action((targetArg: string | undefined, opts: { format: string; out?: string }) => {
    if (!VALID_SCAN_FORMATS.has(opts.format as ScanFormat)) {
      throw new Error(`Invalid --format "${opts.format}" for scan. Expected one of: text, json.`);
    }
    const targetPath = validateTargetDir(targetArg);
    const surface = extractRepoSurface(targetPath);
    const output =
      opts.format === 'json'
        ? JSON.stringify(scrubDeep(surface), null, 2)
        : formatScanText(surface);
    writeOutput(output, opts.out);
  });

program
  .command('drill [path]')
  .description('Run a preflight-gated zero-secret adversarial detonation drill')
  .option('--mode <mode>', 'Execution mode: sim | byo-llm', 'sim')
  .option('--templates <dir>', 'Custom YAML templates directory')
  .option('--sweeps <k>', 'Number of detonation sweeps per template (1..20)', '1')
  .option('--format <format>', 'Output format: text | json | sarif | markdown | html', 'text')
  .option('--out <file>', 'Write output report to file instead of stdout')
  .option('--allow-byo-llm', 'Explicitly permit spend-capped BYO LLM provider keys', false)
  .option('--gvisor', 'Include gVisor (--runtime=runsc) in container sandbox spec', false)
  .option('--no-fail', 'Exit 0 even when findings fail (preflight hard-abort still exits 1)')
  .action(
    async (
      targetArg: string | undefined,
      opts: {
        mode: string;
        templates?: string;
        sweeps: string;
        format: string;
        out?: string;
        allowByoLlm: boolean;
        gvisor: boolean;
        fail: boolean;
      },
    ) => {
      if (!VALID_MODES.has(opts.mode)) {
        throw new Error(`Invalid --mode "${opts.mode}". Expected one of: sim, byo-llm.`);
      }
      if (!VALID_DRILL_FORMATS.has(opts.format as DrillFormat)) {
        throw new Error(
          `Invalid --format "${opts.format}". Expected one of: text, json, sarif, markdown, html.`,
        );
      }
      const sweeps = parseSweepsOption(opts.sweeps);
      const mode = opts.mode as 'sim' | 'byo-llm';
      const format = opts.format as DrillFormat;

      // Note: runFusepinDrill runs preflight FIRST, then validates targetPath exists & is a dir.
      const { report } = await runFusepinDrill({
        targetPath: targetArg ?? '.',
        mode,
        templatesDir: opts.templates,
        sweeps,
        allowByoLlm: opts.allowByoLlm,
        enableGvisor: opts.gvisor,
      });

      const serialized = serializeReport(report, format);
      writeOutput(serialized, opts.out);

      // Preflight violation ALWAYS hard-aborts with exit code 1 (even with --no-fail)
      if (!report.preflight.passed) {
        process.exitCode = 1;
        return;
      }

      // Align exit code with FAIL verdict across any severity unless --no-fail is passed
      if (report.summary.verdict === 'FAIL' && opts.fail !== false) {
        process.exitCode = 1;
      }
    },
  );

program
  .command('init [path]')
  .description('Write a hardened, path-scoped .github/workflows/fusepin.yml with permissions: {}')
  .option('--force', 'Overwrite existing .github/workflows/fusepin.yml if present', false)
  .action((targetArg: string | undefined, opts: { force: boolean }) => {
    const targetPath = validateTargetDir(targetArg);
    const result = initFusepinWorkflow({ targetPath, force: opts.force });
    if (result.written) {
      process.stdout.write(
        `${pc.green('Created hardened path-scoped workflow:')} ${result.workflowPath}\n`,
      );
    } else {
      process.stdout.write(
        `${pc.yellow('Workflow already exists (use --force to overwrite):')} ${result.workflowPath}\n`,
      );
    }
  });

program
  .command('feed')
  .description('Verify a Pro/Team fp_live_* API key or fetch the 48-hour private exploit template feed')
  .option('--api-key <key>', 'Brand-scoped Fusepin API key (defaults to FUSEPIN_API_KEY env var)')
  .option('--api-url <url>', 'Fusepin API base URL (HTTPS required)', DEFAULT_FUSEPIN_API_URL)
  .option('--verify', 'Verify license key and print quota status only', false)
  .option('--format <format>', 'Output format: text | json', 'text')
  .option('--out <file>', 'Write output to file instead of stdout')
  .action(
    async (opts: {
      apiKey?: string;
      apiUrl: string;
      verify: boolean;
      format: string;
      out?: string;
    }) => {
      if (!VALID_SCAN_FORMATS.has(opts.format as ScanFormat)) {
        throw new Error(`Invalid --format "${opts.format}". Expected one of: text, json.`);
      }
      if (opts.verify) {
        const verified = await verifyFusepinKey({ apiKey: opts.apiKey, apiUrl: opts.apiUrl });
        const output =
          opts.format === 'json'
            ? JSON.stringify(verified, null, 2)
            : [
                pc.bold(pc.green(`Fusepin ${verified.tier.toUpperCase()} license verified (${verified.status})`)),
                `Sweeps remaining: ${pc.bold(String(verified.sweepsRemaining))} / ${verified.sweepsLimit} (used: ${verified.sweepsUsed})`,
                `Billing period ends: ${verified.periodEnd || 'n/a'}`,
              ].join('\n');
        writeOutput(output, opts.out);
        return;
      }

      const feed = await fetchFusepinFeed({ apiKey: opts.apiKey, apiUrl: opts.apiUrl });
      const output =
        opts.format === 'json'
          ? JSON.stringify(feed, null, 2)
          : [
              pc.bold(pc.cyan(`Fusepin Private Template Feed v${feed.feedVersion} (${feed.tier.toUpperCase()})`)),
              pc.dim(`Updated: ${feed.updatedAt} | Templates: ${feed.templates.length}`),
              '',
              ...feed.templates.flatMap((t) => [
                `  • ${pc.bold(t.id)} [${t.severity.toUpperCase()}] — ${t.title}`,
                pc.dim(`    ${t.summary}`),
              ]),
            ].join('\n');
      writeOutput(output, opts.out);
    },
  );

program.parseAsync(process.argv).catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`${pc.red('fusepin error:')} ${scrubSecrets(msg)}\n`);
  process.exitCode = 1;
});
