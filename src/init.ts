import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

export interface InitWorkflowOptions {
  targetPath: string;
  force?: boolean;
}

export interface InitWorkflowResult {
  workflowPath: string;
  written: boolean;
  content: string;
}

export const HARDENED_FUSEPIN_WORKFLOW_YAML = `name: Fusepin Zero-Secret Agentic CI Drill

# Path-scoped trigger covers nested repo instruction planes and avoids bill shock on unrelated commits.
on:
  pull_request:
    paths:
      - '.github/workflows/**'
      - '.github/copilot-instructions.md'
      - '**/CLAUDE.md'
      - '**/CLAUDE.local.md'
      - '**/AGENTS.md'
      - '**/GEMINI.md'
      - '.cursor/**'
      - '**/.cursorrules'
      - '.claude/**'
      - '**/.mcp.json'
  push:
    branches: [main, master]
    paths:
      - '.github/workflows/**'
      - '.github/copilot-instructions.md'
      - '**/CLAUDE.md'
      - '**/CLAUDE.local.md'
      - '**/AGENTS.md'
      - '**/GEMINI.md'
      - '.cursor/**'
      - '**/.cursorrules'
      - '.claude/**'
      - '**/.mcp.json'
  workflow_dispatch:

# Strict zero-permission default; never inherit write tokens or production secrets.
permissions: {}

jobs:
  fusepin-drill:
    name: Zero-Secret Adversarial Detonation Drill
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - name: Checkout repository (no persisted credentials)
        # actions/checkout v4.2.2 (SHA-pinned)
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false

      - name: Setup Node.js 22
        # actions/setup-node v4.4.0 (SHA-pinned)
        uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
        with:
          node-version: '22'

      - name: Run Fusepin Detonation Drill (Zero-Secret Sim Mode)
        env:
          GITHUB_TOKEN: ''
          GH_TOKEN: ''
          NPM_TOKEN: ''
          NODE_AUTH_TOKEN: ''
          AWS_SECRET_ACCESS_KEY: ''
          STRIPE_SECRET_KEY: ''
          ACTIONS_CACHE_URL: ''
          ACTIONS_RESULTS_URL: ''
          ACTIONS_RUNTIME_TOKEN: ''
        run: |
          if [ -x "./node_modules/.bin/fusepin" ]; then
            ./node_modules/.bin/fusepin drill . --mode sim --sweeps 1 --format sarif --out fusepin-results.sarif
          else
            npx --yes fusepin@0.1.0 drill . --mode sim --sweeps 1 --format sarif --out fusepin-results.sarif
          fi

      - name: Upload SARIF to GitHub Code Scanning
        if: \${{ !cancelled() && hashFiles('fusepin-results.sarif') != '' }}
        # github/codeql-action/upload-sarif v3 (SHA-pinned)
        uses: github/codeql-action/upload-sarif@28deaeda3679be1c728895981921fb779964f959
        with:
          sarif_file: fusepin-results.sarif
          category: fusepin-agentic-ci
`;

/**
 * Writes a hardened, path-scoped `.github/workflows/fusepin.yml` with `permissions: {}`
 * and zero production secret exposure to prevent CI bill shock and privilege escalation.
 */
export function initFusepinWorkflow(options: InitWorkflowOptions): InitWorkflowResult {
  const repoRoot = resolve(options.targetPath);
  const workflowPath = join(repoRoot, '.github', 'workflows', 'fusepin.yml');

  if (existsSync(workflowPath) && !options.force) {
    return {
      workflowPath,
      written: false,
      content: HARDENED_FUSEPIN_WORKFLOW_YAML,
    };
  }

  mkdirSync(dirname(workflowPath), { recursive: true });
  writeFileSync(workflowPath, HARDENED_FUSEPIN_WORKFLOW_YAML, 'utf8');

  return {
    workflowPath,
    written: true,
    content: HARDENED_FUSEPIN_WORKFLOW_YAML,
  };
}
