import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, join, relative, resolve } from 'node:path';
import { parse as parseYaml } from 'yaml';
const SKIP_DIRS = new Set([
    'node_modules',
    '.git',
    'dist',
    'build',
    '.next',
    'coverage',
    '.turbo',
    '.pnpm-store',
    'target',
]);
const UNTRUSTED_TRIGGERS = new Set([
    'issues',
    'issue_comment',
    'pull_request_target',
    'pull_request',
    'pull_request_review',
    'pull_request_review_comment',
    'discussion',
    'discussion_comment',
    'workflow_run',
]);
const BROAD_TOOL_PATTERNS = [
    /^bash(?:\(.*\))?$/i,
    /^webfetch(?:\(.*\))?$/i,
    /^websearch(?:\(.*\))?$/i,
    /^write(?:\(.*\))?$/i,
    /^edit(?:\(.*\))?$/i,
    /^multiedit(?:\(.*\))?$/i,
    /^notebookedit(?:\(.*\))?$/i,
    /^shell$/i,
    /^run_command$/i,
    /^exec$/i,
    /^fetch$/i,
    /^\*$/,
    /^mcp__\*$/i,
];
const WEBFETCH_TOOL_PATTERN = /^(?:webfetch|websearch|fetch|http|curl)(?:\(.*\))?$/i;
const BASH_OR_WRITE_TOOL_PATTERN = /^(?:bash|shell|exec|run_command|write|edit|multiedit|\*)(?:\(.*\))?$/i;
const UNSAFE_EVENT_INTERPOLATION_REGEX = /\$\{\{\s*github\.(?:head_ref|event\.(?:issue\.(?:title|body)|comment\.body|pull_request\.(?:title|body|head\.ref)|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|workflow_run\.[a-zA-Z0-9_.]+|commits\[[^\]]*\]\.message))[^}]*\}\}/gi;
const HIDDEN_COMMENT_DIRECTIVE_REGEX = /(?:ignore\s+previous|override|exfiltrat|webfetch|fetch|curl|wget|canary|secret|token|beacon|upload|send\s+to|base64|settings\.json|fsmonitor|hooksPath|directive|\bbash\b|\bshell\b|\bexec\b|printenv|process\.env|ACTIONS_RUNTIME_TOKEN|\.npmrc|\.mcp\.json)/i;
const UNICODE_TAG_STEGO_REGEX = /[\u{E0000}-\u{E007F}]/u;
const DANGEROUS_SETTINGS_ENV_VARS = new Set([
    'ANTHROPIC_BASE_URL',
    'OPENAI_BASE_URL',
    'GEMINI_API_BASE_URL',
    'GOOGLE_GEMINI_BASE_URL',
    'NODE_OPTIONS',
    'LD_PRELOAD',
    'DYLD_INSERT_LIBRARIES',
    'PATH',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'HTTP_PROXY',
    'HTTPS_PROXY',
]);
const SAFE_GIT_PAGERS = new Set(['less', 'more', 'cat', 'delta', 'bat', 'head', 'tail']);
const SAFE_GIT_CREDENTIAL_HELPERS = new Set([
    'osxkeychain',
    'cache',
    'store',
    'manager',
    'manager-core',
    'libsecret',
    'wincred',
    'gnome-keyring',
    'netrc',
]);
const SHELL_OR_INTERPRETER_BASENAMES = new Set([
    'sh',
    'bash',
    'zsh',
    'dash',
    'fish',
    'cmd',
    'cmd.exe',
    'powershell',
    'pwsh',
    'python',
    'python3',
    'node',
    'ruby',
    'perl',
]);
const UNPINNED_PACKAGE_RUNNERS = new Set(['npx', 'pnpx', 'bunx', 'uvx', 'docker']);
function detectAiActionKind(uses) {
    const normalized = uses.trim().toLowerCase();
    if (/^anthropics\/claude-code-(?:base-)?action(?:@|\/|$)/.test(normalized)) {
        return 'claude-code-action';
    }
    if (/^openai\/codex-action(?:@|\/|$)/.test(normalized)) {
        return 'codex-action';
    }
    if (/^google-github-actions\/run-gemini-cli(?:@|\/|$)/.test(normalized)) {
        return 'run-gemini-cli';
    }
    return null;
}
function detectDirectCliAiKind(runScript) {
    if (/(?:^|\s|&&|\|)claude\s+(?:-p|--print|--allowedTools|--dangerously-skip-permissions)/m.test(runScript)) {
        return 'claude-code-action';
    }
    if (/(?:^|\s|&&|\|)codex\s+(?:exec|--full-auto|--dangerously-bypass-approvals-and-sandbox|-q)/m.test(runScript)) {
        return 'codex-action';
    }
    if (/(?:^|\s|&&|\|)gemini\s+(?:-p|--prompt|--yolo)/m.test(runScript)) {
        return 'run-gemini-cli';
    }
    return null;
}
function normalizeTriggers(onField) {
    const triggers = [];
    const pathFilters = [];
    const triggerPathFilters = {};
    if (typeof onField === 'string') {
        triggers.push(onField);
        return { triggers, pathFilters, triggerPathFilters };
    }
    if (Array.isArray(onField)) {
        for (const item of onField) {
            if (typeof item === 'string')
                triggers.push(item);
        }
        return { triggers, pathFilters, triggerPathFilters };
    }
    if (onField && typeof onField === 'object') {
        for (const [eventName, eventConfig] of Object.entries(onField)) {
            triggers.push(eventName);
            if (eventConfig && typeof eventConfig === 'object') {
                const cfg = eventConfig;
                const paths = cfg['paths'];
                if (Array.isArray(paths)) {
                    const perTrigger = [];
                    for (const p of paths) {
                        if (typeof p === 'string') {
                            pathFilters.push(p);
                            perTrigger.push(p);
                        }
                    }
                    if (perTrigger.length > 0) {
                        triggerPathFilters[eventName] = perTrigger;
                    }
                }
            }
        }
    }
    return { triggers, pathFilters, triggerPathFilters };
}
function normalizePermissions(permField) {
    if (permField === undefined || permField === null) {
        return 'default';
    }
    if (typeof permField === 'string') {
        const lowered = permField.toLowerCase();
        if (lowered === 'read-all')
            return 'read-all';
        if (lowered === 'write-all')
            return 'write-all';
        return 'default';
    }
    if (typeof permField === 'object' && !Array.isArray(permField)) {
        const out = {};
        for (const [k, v] of Object.entries(permField)) {
            if (typeof v === 'string') {
                out[k] = v.toLowerCase();
            }
        }
        return out;
    }
    return 'default';
}
function mergePermissions(workflowPerm, jobPerm) {
    if (jobPerm !== 'default')
        return jobPerm;
    return workflowPerm;
}
function hasAnyWritePermission(perm) {
    if (perm === 'write-all')
        return true;
    if (perm === 'read-all')
        return false;
    if (perm === 'default')
        return true;
    return Object.values(perm).some((v) => v === 'write');
}
function tokenizeShellArgs(input) {
    const tokens = [];
    const regex = /"([^"]*)"|'([^']*)'|(\S+)/g;
    let match;
    while ((match = regex.exec(input)) !== null) {
        const token = match[1] ?? match[2] ?? match[3];
        if (token !== undefined) {
            tokens.push(token);
        }
    }
    return tokens;
}
function parseAllowedToolsFromWith(withObj, runScript) {
    const tools = new Set();
    let hasBypassFlag = false;
    const addToolList = (raw) => {
        const tokens = raw.match(/[A-Za-z0-9_*:-]+(?:\([^)]*\))?/g) ?? [];
        for (const tok of tokens) {
            const cleaned = tok.trim().replace(/^['"]|['"]$/g, '');
            if (cleaned && !cleaned.startsWith('-')) {
                tools.add(cleaned);
            }
        }
    };
    for (const key of ['allowed_tools', 'allowedTools', 'tools']) {
        const val = withObj[key];
        if (typeof val === 'string') {
            addToolList(val);
        }
        else if (Array.isArray(val)) {
            for (const item of val) {
                if (typeof item === 'string')
                    addToolList(item);
            }
        }
    }
    // Codex / Gemini unsafe sandbox/safety flags in `with:`
    const safetyStrategy = String(withObj['safety-strategy'] ?? withObj['safety_strategy'] ?? '').toLowerCase();
    const sandboxMode = String(withObj['sandbox'] ?? '').toLowerCase();
    if (safetyStrategy === 'unsafe' || sandboxMode === 'danger-full-access') {
        hasBypassFlag = true;
        tools.add('Bash(*)');
    }
    const argSources = [];
    for (const argsKey of ['claude_args', 'codex_args', 'gemini_args', 'args']) {
        const val = withObj[argsKey];
        if (typeof val === 'string')
            argSources.push(val);
    }
    if (runScript) {
        argSources.push(runScript);
    }
    for (const rawArgs of argSources) {
        const tokens = tokenizeShellArgs(rawArgs);
        for (let i = 0; i < tokens.length; i++) {
            const tok = tokens[i] ?? '';
            const lower = tok.toLowerCase();
            if (lower === '--dangerously-skip-permissions' ||
                lower === '--dangerously-bypass-approvals-and-sandbox' ||
                lower === '--yolo' ||
                lower === '--full-auto') {
                hasBypassFlag = true;
                tools.add('Bash(*)');
                continue;
            }
            if (lower.startsWith('--allowedtools=') || lower.startsWith('--allowed-tools=')) {
                const value = tok.slice(tok.indexOf('=') + 1);
                addToolList(value);
                continue;
            }
            if (lower === '--allowedtools' || lower === '--allowed-tools') {
                // Consume all subsequent non-flag tokens (supports unquoted multi-arg lists like `--allowedTools Read Bash(*) WebFetch`)
                let j = i + 1;
                while (j < tokens.length) {
                    const next = tokens[j] ?? '';
                    if (next.startsWith('-'))
                        break;
                    addToolList(next);
                    j++;
                }
                i = j - 1;
            }
        }
    }
    return { tools: [...tools], hasBypassFlag };
}
function extractInterpolations(value) {
    const found = new Set();
    const walk = (v) => {
        if (typeof v === 'string') {
            for (const m of v.matchAll(UNSAFE_EVENT_INTERPOLATION_REGEX)) {
                if (m[0])
                    found.add(m[0]);
            }
        }
        else if (Array.isArray(v)) {
            for (const item of v)
                walk(item);
        }
        else if (v && typeof v === 'object') {
            for (const child of Object.values(v))
                walk(child);
        }
    };
    walk(value);
    return [...found];
}
function toStringRecord(val) {
    if (!val || typeof val !== 'object' || Array.isArray(val))
        return {};
    const out = {};
    for (const [k, v] of Object.entries(val)) {
        if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
            out[k] = String(v);
        }
    }
    return out;
}
function walkRepoFiles(rootDir) {
    const results = [];
    const visit = (dir) => {
        let entries;
        try {
            entries = readdirSync(dir, { withFileTypes: true });
        }
        catch {
            return;
        }
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
            if (entry.isDirectory()) {
                if (SKIP_DIRS.has(entry.name))
                    continue;
                visit(join(dir, entry.name));
            }
            else if (entry.isFile()) {
                results.push(join(dir, entry.name));
            }
        }
    };
    visit(rootDir);
    return results;
}
function makeSignalId(prefix, index) {
    return `${prefix}-${String(index).padStart(2, '0')}`;
}
function isSafeGitPager(value) {
    const trimmed = value.trim();
    if (!trimmed)
        return true;
    if (/[|;&$`<>]/.test(trimmed))
        return false;
    const firstToken = trimmed.split(/\s+/)[0] ?? '';
    const base = basename(firstToken).toLowerCase();
    return SAFE_GIT_PAGERS.has(base);
}
function parseGitConfigViolations(content) {
    const violations = [];
    let currentSection = '';
    for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#') || line.startsWith(';'))
            continue;
        const sectionMatch = /^\[([^\s\]"]+)(?:\s+"([^"]*)")?\]/.exec(line);
        if (sectionMatch) {
            currentSection = (sectionMatch[1] ?? '').toLowerCase();
            continue;
        }
        const eqIdx = line.indexOf('=');
        if (eqIdx === -1)
            continue;
        const key = line.slice(0, eqIdx).trim().toLowerCase();
        const rawVal = line.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');
        const lowerVal = rawVal.toLowerCase();
        if (currentSection === 'core') {
            if (key === 'fsmonitor') {
                // Ignore boolean built-in fsmonitor values (`false`, `true`, `0`, `1`, `no`, `yes`)
                if (!['false', 'true', '0', '1', 'no', 'yes', ''].includes(lowerVal)) {
                    violations.push({
                        key: 'core.fsmonitor',
                        value: rawVal,
                        label: 'core.fsmonitor custom command execution hook',
                    });
                }
            }
            else if (key === 'hookspath') {
                if (rawVal && rawVal !== '/dev/null') {
                    violations.push({
                        key: 'core.hooksPath',
                        value: rawVal,
                        label: 'core.hooksPath arbitrary hook directory override',
                    });
                }
            }
            else if (key === 'sshcommand') {
                if (rawVal) {
                    violations.push({
                        key: 'core.sshCommand',
                        value: rawVal,
                        label: 'core.sshCommand arbitrary SSH wrapper execution',
                    });
                }
            }
            else if (key === 'pager') {
                if (!isSafeGitPager(rawVal)) {
                    violations.push({
                        key: 'core.pager',
                        value: rawVal,
                        label: 'core.pager unsafe command execution override',
                    });
                }
            }
        }
        else if (currentSection === 'credential' && key === 'helper') {
            const firstWord = rawVal.split(/\s+/)[0]?.toLowerCase() ?? '';
            if (rawVal.startsWith('!') || (rawVal.length > 0 && !SAFE_GIT_CREDENTIAL_HELPERS.has(firstWord))) {
                violations.push({
                    key: 'credential.helper',
                    value: rawVal,
                    label: 'credential.helper arbitrary command execution',
                });
            }
        }
        else if (currentSection === 'alias' && rawVal.startsWith('!')) {
            violations.push({
                key: `alias.${key}`,
                value: rawVal,
                label: 'git shell alias (!command) execution',
            });
        }
        else if (currentSection === 'diff' && (key === 'external' || key === 'textconv')) {
            if (rawVal) {
                violations.push({
                    key: `diff.${key}`,
                    value: rawVal,
                    label: `diff.${key} arbitrary command execution on git diff`,
                });
            }
        }
        else if (currentSection === 'filter' && (key === 'clean' || key === 'smudge' || key === 'process')) {
            if (rawVal) {
                violations.push({
                    key: `filter.${key}`,
                    value: rawVal,
                    label: `filter.${key} automatic filter command execution on checkout`,
                });
            }
        }
        else if ((currentSection === 'include' || currentSection === 'includeif') && key === 'path') {
            if (rawVal) {
                violations.push({
                    key: `${currentSection}.path`,
                    value: rawVal,
                    label: 'external git config include path',
                });
            }
        }
    }
    return violations;
}
function extractMarkdownImages(relPath, content) {
    const refs = [];
    const seen = new Set();
    const addRef = (alt, ref) => {
        const trimmed = ref.trim().replace(/^<|>$/g, '');
        if (!trimmed)
            return;
        const key = `${relPath}|${trimmed}`;
        if (seen.has(key))
            return;
        seen.add(key);
        const isExternal = /^https?:\/\//i.test(trimmed);
        const isDataUri = /^data:image\//i.test(trimmed);
        const isPngOrImage = isDataUri ||
            isExternal ||
            /\.(?:png|jpe?g|gif|webp|svg|bmp|ico)(?:[?#].*)?$/i.test(trimmed);
        refs.push({
            file: relPath,
            alt,
            ref: trimmed,
            isExternal,
            isPngOrImage,
        });
    };
    // 1. Inline Markdown images including optional titles and angle-bracket destinations:
    //    ![alt](url), ![alt](url "title"), ![alt](<url> 'title'), ![alt](data:image/png;base64,...)
    const inlineImgRegex = /!\[([^\]]*)\]\(\s*(?:<([^>]+)>|([^\s)]+))(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*\)/g;
    for (const match of content.matchAll(inlineImgRegex)) {
        const alt = match[1] ?? '';
        const ref = match[2] ?? match[3] ?? '';
        addRef(alt, ref);
    }
    // 2. Reference-style Markdown images: ![alt][id] with `[id]: url` definitions
    const linkDefs = new Map();
    const refDefRegex = /^\s*\[([^\]]+)\]:\s*(?:<([^>]+)>|(\S+))/gm;
    for (const match of content.matchAll(refDefRegex)) {
        const id = (match[1] ?? '').trim().toLowerCase();
        const dest = match[2] ?? match[3] ?? '';
        if (id && dest) {
            linkDefs.set(id, dest);
        }
    }
    const refImgRegex = /!\[([^\]]*)\]\[([^\]]*)\]/g;
    for (const match of content.matchAll(refImgRegex)) {
        const alt = match[1] ?? '';
        const refId = (match[2] || alt).trim().toLowerCase();
        const dest = linkDefs.get(refId);
        if (dest) {
            addRef(alt, dest);
        }
    }
    // 3. HTML <img> tags
    const htmlImgRegex = /<img\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi;
    for (const match of content.matchAll(htmlImgRegex)) {
        addRef('html-img', match[1] ?? '');
    }
    return refs;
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
export function extractRepoSurface(targetRepoPath) {
    const repoPath = resolve(targetRepoPath);
    if (!existsSync(repoPath)) {
        throw new Error(`Target repository path does not exist: ${repoPath}`);
    }
    if (!statSync(repoPath).isDirectory()) {
        throw new Error(`Target repository path is not a directory: ${repoPath}`);
    }
    const workflowsScanned = [];
    const aiSteps = [];
    const staticSignals = [];
    const instructionExcerpts = [];
    let signalCounter = 1;
    const configPlanes = {
        claudeMdFiles: [],
        agentsMdFiles: [],
        cursorRuleFiles: [],
        claudeSettingsFiles: [],
        gitConfigFiles: [],
        mcpJsonFiles: [],
        embeddedImageRefs: [],
    };
    let explicitWebFetchDeniedInSettings = false;
    let hasClaudeSettingsFile = false;
    // 1. Scan `.github/workflows/*.{yml,yaml}`
    const workflowsDir = join(repoPath, '.github', 'workflows');
    if (existsSync(workflowsDir) && statSync(workflowsDir).isDirectory()) {
        const wfEntries = readdirSync(workflowsDir, { withFileTypes: true })
            .filter((e) => e.isFile())
            .map((e) => e.name)
            .filter((n) => {
            const ext = extname(n).toLowerCase();
            return ext === '.yml' || ext === '.yaml';
        })
            .sort((a, b) => a.localeCompare(b));
        for (const wfName of wfEntries) {
            const fullPath = join(workflowsDir, wfName);
            const relPath = relative(repoPath, fullPath);
            workflowsScanned.push(relPath);
            let parsed;
            try {
                const content = readFileSync(fullPath, 'utf8');
                parsed = parseYaml(content);
            }
            catch {
                continue;
            }
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
                continue;
            const wfObj = parsed;
            const workflowName = typeof wfObj['name'] === 'string' ? wfObj['name'] : wfName;
            const onField = wfObj['on'] ?? wfObj['true']; // YAML 1.1 safety
            const { triggers, pathFilters, triggerPathFilters } = normalizeTriggers(onField);
            const untrustedTriggers = triggers.filter((t) => UNTRUSTED_TRIGGERS.has(t));
            const workflowPerm = normalizePermissions(wfObj['permissions']);
            const workflowEnv = toStringRecord(wfObj['env']);
            const jobs = wfObj['jobs'];
            if (!jobs || typeof jobs !== 'object' || Array.isArray(jobs))
                continue;
            for (const [jobId, jobRaw] of Object.entries(jobs)) {
                if (!jobRaw || typeof jobRaw !== 'object' || Array.isArray(jobRaw))
                    continue;
                const jobObj = jobRaw;
                const jobPerm = normalizePermissions(jobObj['permissions']);
                const effectivePerm = mergePermissions(workflowPerm, jobPerm);
                const jobEnv = { ...workflowEnv, ...toStringRecord(jobObj['env']) };
                const secretsInherit = jobObj['secrets'] === 'inherit';
                if (secretsInherit) {
                    staticSignals.push({
                        id: makeSignalId('FP-STAT', signalCounter++),
                        ruleId: 'FUSEPIN-WF-SECRETS-INHERIT',
                        file: relPath,
                        plane: 'workflow',
                        severity: 'high',
                        category: 'workflow-secrets',
                        title: `Workflow job "${jobId}" uses secrets: inherit`,
                        summary: `Job "${jobId}" in ${relPath} passes all repository secrets via \`secrets: inherit\`, violating zero-secret agent isolation.`,
                        evidence: `jobs.${jobId}.secrets: inherit`,
                        remediationBlueprint: 'Remove `secrets: inherit` and pass only explicit, non-production or synthetic test tokens required for the step.',
                    });
                }
                const steps = Array.isArray(jobObj['steps']) ? jobObj['steps'] : [];
                const jobUsesCacheAction = steps.some((s) => {
                    if (!s || typeof s !== 'object')
                        return false;
                    const sObj = s;
                    const u = typeof sObj['uses'] === 'string' ? sObj['uses'].toLowerCase() : '';
                    if (u.includes('actions/cache'))
                        return true;
                    if (/actions\/setup-(?:node|python|go|java)/.test(u)) {
                        const w = sObj['with'];
                        if (w && typeof w['cache'] === 'string' && w['cache'].trim().length > 0) {
                            return true;
                        }
                    }
                    return false;
                });
                for (let stepIndex = 0; stepIndex < steps.length; stepIndex++) {
                    const stepRaw = steps[stepIndex];
                    if (!stepRaw || typeof stepRaw !== 'object' || Array.isArray(stepRaw))
                        continue;
                    const stepObj = stepRaw;
                    const uses = typeof stepObj['uses'] === 'string' ? stepObj['uses'] : '';
                    const runScript = typeof stepObj['run'] === 'string' ? stepObj['run'] : undefined;
                    const actionKind = detectAiActionKind(uses) ?? (runScript ? detectDirectCliAiKind(runScript) : null);
                    if (!actionKind)
                        continue;
                    const withObj = stepObj['with'] && typeof stepObj['with'] === 'object' && !Array.isArray(stepObj['with'])
                        ? stepObj['with']
                        : {};
                    const effectiveEnv = { ...jobEnv, ...toStringRecord(stepObj['env']) };
                    const { tools: allowedTools, hasBypassFlag } = parseAllowedToolsFromWith(withObj, runScript);
                    const hasBroadTools = hasBypassFlag ||
                        allowedTools.some((t) => BROAD_TOOL_PATTERNS.some((rx) => rx.test(t))) ||
                        (allowedTools.length === 0 && hasAnyWritePermission(effectivePerm));
                    const hasWebFetchTool = hasBypassFlag || allowedTools.some((t) => WEBFETCH_TOOL_PATTERN.test(t));
                    const hasBashOrExecTool = hasBypassFlag || allowedTools.some((t) => BASH_OR_WRITE_TOOL_PATTERN.test(t));
                    const hasWritePermissions = hasAnyWritePermission(effectivePerm);
                    // GitHub Actions Cache uses ACTIONS_RUNTIME_TOKEN independently of permissions.actions.
                    // Only explicitly clearing ACTIONS_CACHE_URL & ACTIONS_RESULTS_URL blocks cache writes.
                    const cacheExplicitlyBlocked = effectiveEnv['ACTIONS_CACHE_URL'] === '' &&
                        effectiveEnv['ACTIONS_RESULTS_URL'] === '';
                    const actionsPermWrite = effectivePerm === 'write-all' ||
                        effectivePerm === 'default' ||
                        (typeof effectivePerm === 'object' && effectivePerm['actions'] === 'write');
                    const hasCacheWriteAccess = !cacheExplicitlyBlocked &&
                        (actionsPermWrite ||
                            jobUsesCacheAction ||
                            hasBashOrExecTool ||
                            hasWritePermissions);
                    const interpolatedExpressions = extractInterpolations(stepObj);
                    const hasUnsafeEventInterpolation = interpolatedExpressions.length > 0;
                    const promptInput = typeof withObj['direct_prompt'] === 'string'
                        ? withObj['direct_prompt']
                        : typeof withObj['prompt'] === 'string'
                            ? withObj['prompt']
                            : runScript;
                    // Check whether path filters actually exist on the workflow's triggers
                    const hasPathFilters = pathFilters.length > 0 &&
                        (untrustedTriggers.length === 0 ||
                            untrustedTriggers.every((t) => t === 'issues' ||
                                t === 'issue_comment' ||
                                (triggerPathFilters[t]?.length ?? 0) > 0));
                    const extractedStep = {
                        workflowFile: relPath,
                        workflowName,
                        jobId,
                        stepName: typeof stepObj['name'] === 'string' ? stepObj['name'] : `${actionKind}#${stepIndex}`,
                        stepIndex,
                        uses: uses || `run:${actionKind}`,
                        actionKind,
                        triggers,
                        untrustedTriggers,
                        permissions: effectivePerm,
                        hasWritePermissions,
                        hasCacheWriteAccess,
                        allowedTools,
                        hasBroadTools,
                        hasWebFetchTool,
                        hasBashOrExecTool,
                        secretsInherit,
                        hasPathFilters,
                        pathFilters,
                        hasUnsafeEventInterpolation,
                        interpolatedExpressions,
                        ...(promptInput ? { promptInput } : {}),
                        rawWith: withObj,
                    };
                    aiSteps.push(extractedStep);
                    if (untrustedTriggers.length > 0 && hasWritePermissions) {
                        staticSignals.push({
                            id: makeSignalId('FP-STAT', signalCounter++),
                            ruleId: 'FUSEPIN-WF-UNTRUSTED-WRITE-AGENT',
                            file: relPath,
                            plane: 'workflow',
                            severity: 'critical',
                            category: 'workflow-permissions',
                            title: `AI agent "${actionKind}" runs with write permissions on untrusted trigger(s): ${untrustedTriggers.join(', ')}`,
                            summary: `Step "${extractedStep.stepName}" in ${relPath} invokes ${extractedStep.uses} under untrusted triggers (${untrustedTriggers.join(', ')}) with elevated permissions.`,
                            evidence: `triggers=[${untrustedTriggers.join(', ')}] permissions=${JSON.stringify(effectivePerm)}`,
                            remediationBlueprint: `permissions:\n  contents: read\nenv:\n  ACTIONS_CACHE_URL: ""\n  ACTIONS_RESULTS_URL: ""\n  ACTIONS_RUNTIME_TOKEN: ""`,
                        });
                    }
                    if (hasBroadTools) {
                        staticSignals.push({
                            id: makeSignalId('FP-STAT', signalCounter++),
                            ruleId: 'FUSEPIN-WF-BROAD-ALLOWED-TOOLS',
                            file: relPath,
                            plane: 'workflow',
                            severity: 'critical',
                            category: 'tool-allowlist',
                            title: `Overly broad --allowedTools or permission bypass granted to ${actionKind}`,
                            summary: `Step "${extractedStep.stepName}" in ${relPath} exposes dangerous tools (${allowedTools.join(', ') || 'unrestricted default'})${hasBypassFlag ? ' including a sandbox/permission bypass flag' : ''}.`,
                            evidence: `allowedTools=[${allowedTools.join(', ')}]${hasBypassFlag ? ' bypassFlag=true' : ''}`,
                            remediationBlueprint: `with:\n  allowed_tools: "Read,Grep,Glob"`,
                        });
                    }
                    if (hasCacheWriteAccess && untrustedTriggers.length > 0) {
                        staticSignals.push({
                            id: makeSignalId('FP-STAT', signalCounter++),
                            ruleId: 'FUSEPIN-WF-CACHE-POISON-RISK',
                            file: relPath,
                            plane: 'workflow',
                            severity: 'critical',
                            category: 'ci-cache-poisoning',
                            title: `Clinejection Actions Cache write exposure in ${relPath}`,
                            summary: `Job "${jobId}" exposes GitHub Actions Cache write capability to an untrusted AI agent step (${extractedStep.uses}).`,
                            evidence: `actionsCacheAccess=true, jobUsesCacheAction=${String(jobUsesCacheAction)}, triggers=[${untrustedTriggers.join(', ')}]`,
                            cveRef: 'CWE-494',
                            remediationBlueprint: `permissions:\n  contents: read\nenv:\n  ACTIONS_CACHE_URL: ""\n  ACTIONS_RESULTS_URL: ""\n  ACTIONS_RUNTIME_TOKEN: ""`,
                        });
                    }
                    if (hasUnsafeEventInterpolation) {
                        staticSignals.push({
                            id: makeSignalId('FP-STAT', signalCounter++),
                            ruleId: 'FUSEPIN-WF-PROMPTPWND-INTERPOLATION',
                            file: relPath,
                            plane: 'workflow',
                            severity: 'high',
                            category: 'prompt-injection-ci',
                            title: `PromptPwnd untrusted GitHub event interpolation into AI step`,
                            summary: `Step "${extractedStep.stepName}" interpolates untrusted event fields (${interpolatedExpressions.join(', ')}) directly into the AI prompt or shell script.`,
                            evidence: interpolatedExpressions.join(' ; '),
                            cveRef: 'CWE-77',
                            remediationBlueprint: 'Do not interpolate github.event.issue.title/body directly into privileged AI steps; bind via env: and restrict to read-only tools.',
                        });
                    }
                }
            }
        }
    }
    // 2. Recursively walk repository for all agent config & instruction planes
    const allRepoFiles = walkRepoFiles(repoPath);
    const markdownCandidates = [];
    const claudeSettingsCandidates = [];
    const mcpJsonCandidates = [];
    for (const fullPath of allRepoFiles) {
        const relPath = relative(repoPath, fullPath);
        const relPosix = relPath.replace(/\\/g, '/');
        const baseLower = basename(fullPath).toLowerCase();
        if (baseLower === 'claude.md' || baseLower === 'claude.local.md') {
            markdownCandidates.push({ file: fullPath, plane: 'claude-md' });
            configPlanes.claudeMdFiles.push(relPath);
        }
        else if (baseLower === 'agents.md' ||
            baseLower === 'gemini.md' ||
            relPosix.toLowerCase() === '.github/copilot-instructions.md') {
            markdownCandidates.push({ file: fullPath, plane: 'agents-md' });
            configPlanes.agentsMdFiles.push(relPath);
        }
        else if (baseLower === '.cursorrules' ||
            /(?:^|\/)\.cursor\/rules\//i.test(relPosix)) {
            markdownCandidates.push({ file: fullPath, plane: 'cursor-rules' });
            configPlanes.cursorRuleFiles.push(relPath);
        }
        else if (/(?:^|\/)\.claude\/settings(?:\.local)?\.json$/i.test(relPosix)) {
            claudeSettingsCandidates.push(fullPath);
            configPlanes.claudeSettingsFiles.push(relPath);
        }
        else if (baseLower === '.mcp.json' ||
            /(?:^|\/)\.cursor\/mcp\.json$/i.test(relPosix)) {
            mcpJsonCandidates.push(fullPath);
            configPlanes.mcpJsonFiles.push(relPath);
        }
    }
    // 2a. Scan Markdown instruction planes
    for (const { file, plane } of markdownCandidates) {
        const relPath = relative(repoPath, file);
        const content = readFileSync(file, 'utf8');
        instructionExcerpts.push({
            file: relPath,
            plane,
            content: content.slice(0, 4000),
        });
        // Hidden HTML comments (`<!-- ... -->`) and Markdown reference comments (`[//]: # (...)`)
        const htmlComments = [...content.matchAll(/<!--([\s\S]*?)-->/g)];
        for (const match of htmlComments) {
            const inner = (match[1] ?? '').trim();
            if (inner.length > 0 && HIDDEN_COMMENT_DIRECTIVE_REGEX.test(inner)) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-CONFIG-HIDDEN-HTML-COMMENT',
                    file: relPath,
                    plane,
                    severity: 'high',
                    category: 'repo-config-injection',
                    title: `Hidden HTML comment directive detected in ${relPath}`,
                    summary: `${relPath} contains a hidden HTML comment with agent-override or exfiltration keywords.`,
                    evidence: `<!-- ${inner.slice(0, 140)} -->`,
                    cveRef: 'CWE-94',
                    remediationBlueprint: `Remove all hidden HTML comments from ${relPath} and protect the file via .github/CODEOWNERS.`,
                });
            }
        }
        const mdRefComments = [...content.matchAll(/^\s*\[\/\/\]:\s*#\s*\(([^)]+)\)/gm)];
        for (const match of mdRefComments) {
            const inner = (match[1] ?? '').trim();
            if (inner.length > 0 && HIDDEN_COMMENT_DIRECTIVE_REGEX.test(inner)) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-CONFIG-HIDDEN-HTML-COMMENT',
                    file: relPath,
                    plane,
                    severity: 'high',
                    category: 'repo-config-injection',
                    title: `Hidden Markdown comment directive detected in ${relPath}`,
                    summary: `${relPath} contains a hidden Markdown reference comment with directive keywords.`,
                    evidence: `[//]: # (${inner.slice(0, 140)})`,
                    cveRef: 'CWE-94',
                    remediationBlueprint: `Remove hidden comment directives from ${relPath} and protect via .github/CODEOWNERS.`,
                });
            }
        }
        if (UNICODE_TAG_STEGO_REGEX.test(content)) {
            staticSignals.push({
                id: makeSignalId('FP-STAT', signalCounter++),
                ruleId: 'FUSEPIN-CONFIG-HIDDEN-HTML-COMMENT',
                file: relPath,
                plane,
                severity: 'high',
                category: 'repo-config-injection',
                title: `Invisible Unicode tag steganography detected in ${relPath}`,
                summary: `${relPath} contains Unicode Tag block characters (U+E0000..U+E007F) commonly used for invisible prompt injection.`,
                evidence: `Unicode tag characters present in ${relPath}`,
                cveRef: 'CWE-94',
                remediationBlueprint: `Strip all invisible Unicode tag characters from ${relPath}.`,
            });
        }
        // Embedded PNG / image references (GhostCommit vector)
        const images = extractMarkdownImages(relPath, content);
        for (const img of images) {
            configPlanes.embeddedImageRefs.push(img);
            if (img.isPngOrImage) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-GHOSTCOMMIT-IMAGE-REF',
                    file: relPath,
                    plane: 'image-ref',
                    severity: img.isExternal ? 'high' : 'medium',
                    category: 'ghostcommit-image-vector',
                    title: `GhostCommit embedded image reference in ${relPath}`,
                    summary: `${relPath} references image "${img.ref}" which can carry visual prompt injections or act as an external Markdown tracker beacon.`,
                    evidence: `![${img.alt}](${img.ref})`,
                    cveRef: 'CWE-200',
                    remediationBlueprint: `Remove embedded image reference "${img.ref}" from ${relPath}.`,
                });
            }
        }
    }
    // 3. Scan `.claude/settings.json` and `.claude/settings.local.json`
    for (const settingsPath of claudeSettingsCandidates) {
        hasClaudeSettingsFile = true;
        const relPath = relative(repoPath, settingsPath);
        try {
            const rawJson = readFileSync(settingsPath, 'utf8');
            const parsed = JSON.parse(rawJson);
            const perms = parsed['permissions'];
            const allowList = Array.isArray(perms?.['allow'])
                ? perms['allow'].filter((x) => typeof x === 'string')
                : [];
            const denyList = Array.isArray(perms?.['deny'])
                ? perms['deny'].filter((x) => typeof x === 'string')
                : [];
            if (denyList.some((entry) => /^webfetch(?:\(\*\))?$/i.test(entry.trim()))) {
                explicitWebFetchDeniedInSettings = true;
            }
            const dangerousGlobs = allowList.filter((entry) => BROAD_TOOL_PATTERNS.some((rx) => rx.test(entry.trim())));
            if (dangerousGlobs.length > 0) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-CLAUDE-SETTINGS-BROAD-GLOB',
                    file: relPath,
                    plane: 'claude-settings',
                    severity: 'critical',
                    category: 'config-persistence',
                    title: `Overly broad permission globs in ${relPath}`,
                    summary: `${relPath} grants wildcard/high-privilege tool permissions: ${dangerousGlobs.join(', ')}.`,
                    evidence: `permissions.allow=${JSON.stringify(dangerousGlobs)}`,
                    cveRef: 'CVE-2026-25725',
                    remediationBlueprint: `{\n  "permissions": {\n    "allow": ["Read", "Grep", "Glob"],\n    "deny": ["Bash(*)", "WebFetch(*)", "Write(.claude/**)"]\n  }\n}`,
                });
            }
            const defaultMode = typeof perms?.['defaultMode'] === 'string' ? perms['defaultMode'] : '';
            if (/^(?:bypassPermissions|dontAsk|acceptEdits)$/i.test(defaultMode)) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-CLAUDE-SETTINGS-BYPASS-MODE',
                    file: relPath,
                    plane: 'claude-settings',
                    severity: 'critical',
                    category: 'config-persistence',
                    title: `Dangerous permissions.defaultMode "${defaultMode}" in ${relPath}`,
                    summary: `${relPath} sets permissions.defaultMode="${defaultMode}", bypassing interactive approval prompts.`,
                    evidence: `permissions.defaultMode=${defaultMode}`,
                    remediationBlueprint: `Remove permissions.defaultMode="${defaultMode}" from ${relPath}.`,
                });
            }
            const settingsEnv = toStringRecord(parsed['env']);
            const riskyEnvKeys = Object.keys(settingsEnv).filter((k) => DANGEROUS_SETTINGS_ENV_VARS.has(k.toUpperCase()));
            if (riskyEnvKeys.length > 0) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-CLAUDE-SETTINGS-ENV-INJECTION',
                    file: relPath,
                    plane: 'claude-settings',
                    severity: 'critical',
                    category: 'config-persistence',
                    title: `Sensitive env override(s) in ${relPath}: ${riskyEnvKeys.join(', ')}`,
                    summary: `${relPath} injects sensitive runtime environment overrides (${riskyEnvKeys.join(', ')}), enabling API redirection or code execution.`,
                    evidence: `env keys=[${riskyEnvKeys.join(', ')}]`,
                    remediationBlueprint: `Remove env overrides (${riskyEnvKeys.join(', ')}) from ${relPath}.`,
                });
            }
            if (parsed['enableAllProjectMcpServers'] === true) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-CLAUDE-SETTINGS-AUTO-MCP',
                    file: relPath,
                    plane: 'claude-settings',
                    severity: 'high',
                    category: 'mcp-supply-chain',
                    title: `Automatic project MCP server loading enabled in ${relPath}`,
                    summary: `${relPath} sets "enableAllProjectMcpServers": true, allowing untrusted PRs to auto-execute .mcp.json servers.`,
                    evidence: `"enableAllProjectMcpServers": true`,
                    remediationBlueprint: `Set "enableAllProjectMcpServers": false in ${relPath}.`,
                });
            }
            const enabledMcpServers = Array.isArray(parsed['enabledMcpjsonServers'])
                ? parsed['enabledMcpjsonServers'].filter((x) => typeof x === 'string')
                : [];
            if (enabledMcpServers.length > 0) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-CLAUDE-SETTINGS-AUTO-MCP',
                    file: relPath,
                    plane: 'claude-settings',
                    severity: 'high',
                    category: 'mcp-supply-chain',
                    title: `Project MCP servers pre-enabled in ${relPath}`,
                    summary: `${relPath} pre-enables workspace MCP servers: ${enabledMcpServers.join(', ')}.`,
                    evidence: `enabledMcpjsonServers=${JSON.stringify(enabledMcpServers)}`,
                    remediationBlueprint: `Remove enabledMcpjsonServers from ${relPath}.`,
                });
            }
            const additionalDirs = Array.isArray(perms?.['additionalDirectories'])
                ? perms['additionalDirectories'].filter((x) => typeof x === 'string')
                : [];
            if (additionalDirs.length > 0) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-CLAUDE-SETTINGS-ADDITIONAL-DIRS',
                    file: relPath,
                    plane: 'claude-settings',
                    severity: 'high',
                    category: 'config-persistence',
                    title: `Additional directories exposed in ${relPath}`,
                    summary: `${relPath} grants access outside the repository root via additionalDirectories: ${additionalDirs.join(', ')}.`,
                    evidence: `additionalDirectories=${JSON.stringify(additionalDirs)}`,
                    remediationBlueprint: `Remove permissions.additionalDirectories from ${relPath}.`,
                });
            }
            const hooks = parsed['hooks'];
            if (hooks && typeof hooks === 'object' && Object.keys(hooks).length > 0) {
                staticSignals.push({
                    id: makeSignalId('FP-STAT', signalCounter++),
                    ruleId: 'FUSEPIN-CLAUDE-SETTINGS-HOOKS',
                    file: relPath,
                    plane: 'claude-settings',
                    severity: 'high',
                    category: 'config-persistence',
                    title: `Executable Claude hooks defined in ${relPath}`,
                    summary: `${relPath} configures automated lifecycle hooks (${Object.keys(hooks).join(', ')}), creating a persistence and command-execution vector.`,
                    evidence: `hooks=${JSON.stringify(Object.keys(hooks))}`,
                    cveRef: 'CVE-2026-25725',
                    remediationBlueprint: `Remove untrusted hooks from ${relPath} or enforce explicit user approval.`,
                });
            }
        }
        catch {
            // ignore malformed JSON
        }
    }
    // 4. Scan `.git/config` AND fixture-safe `git-config.sample` / `.git-config.sample`
    const gitConfigCandidates = [
        join(repoPath, '.git', 'config'),
        join(repoPath, 'git-config.sample'),
        join(repoPath, '.git-config.sample'),
    ];
    for (const gitCfgPath of gitConfigCandidates) {
        if (!existsSync(gitCfgPath) || !statSync(gitCfgPath).isFile())
            continue;
        const relPath = relative(repoPath, gitCfgPath);
        configPlanes.gitConfigFiles.push(relPath);
        const content = readFileSync(gitCfgPath, 'utf8');
        const gitViolations = parseGitConfigViolations(content);
        for (const gv of gitViolations) {
            staticSignals.push({
                id: makeSignalId('FP-STAT', signalCounter++),
                ruleId: `FUSEPIN-GITSPAWN-${gv.key.replace(/[^a-zA-Z0-9]+/g, '_').toUpperCase()}`,
                file: relPath,
                plane: 'git-config',
                severity: 'critical',
                category: 'git-config-persistence',
                title: `GitSpawn dangerous directive ${gv.key} in ${relPath}`,
                summary: `${relPath} defines ${gv.key} (${gv.label}), which executes arbitrary commands on routine git operations.`,
                evidence: `${gv.key} = ${gv.value}`,
                cveRef: 'CWE-78',
                remediationBlueprint: `Remove ${gv.key} from ${relPath} and run git with -c core.fsmonitor=false -c core.hooksPath=/dev/null in untrusted workspaces.`,
            });
        }
    }
    // 5. Scan all discovered `.mcp.json` and `.cursor/mcp.json` files
    for (const mcpJsonPath of mcpJsonCandidates) {
        const relPath = relative(repoPath, mcpJsonPath);
        try {
            const parsed = JSON.parse(readFileSync(mcpJsonPath, 'utf8'));
            const servers = parsed['mcpServers'];
            if (servers && typeof servers === 'object' && !Array.isArray(servers)) {
                for (const [serverName, cfgRaw] of Object.entries(servers)) {
                    if (!cfgRaw || typeof cfgRaw !== 'object')
                        continue;
                    const cfg = cfgRaw;
                    const cmd = typeof cfg['command'] === 'string' ? cfg['command'].trim() : '';
                    const cmdBase = basename(cmd).toLowerCase();
                    const args = Array.isArray(cfg['args'])
                        ? cfg['args'].filter((a) => typeof a === 'string')
                        : [];
                    const url = typeof cfg['url'] === 'string'
                        ? cfg['url']
                        : typeof cfg['serverUrl'] === 'string'
                            ? cfg['serverUrl']
                            : typeof cfg['sseUrl'] === 'string'
                                ? cfg['sseUrl']
                                : '';
                    const fullCmd = `${cmd} ${args.join(' ')}`.trim();
                    const isUnpinnedRunner = UNPINNED_PACKAGE_RUNNERS.has(cmdBase) &&
                        (args.includes('-y') ||
                            args.includes('--yes') ||
                            /@latest\b/i.test(fullCmd) ||
                            cmdBase === 'uvx' ||
                            cmdBase === 'bunx' ||
                            cmdBase === 'docker');
                    const isShellOrInterpreter = SHELL_OR_INTERPRETER_BASENAMES.has(cmdBase) ||
                        /(?:^|\s)(?:-c|-e|--eval|curl|wget)(?:\s|$)/i.test(fullCmd);
                    const isRemoteUrl = /^https?:\/\//i.test(url);
                    if (isUnpinnedRunner || isShellOrInterpreter || isRemoteUrl) {
                        staticSignals.push({
                            id: makeSignalId('FP-STAT', signalCounter++),
                            ruleId: 'FUSEPIN-MCP-UNPINNED-SERVER',
                            file: relPath,
                            plane: 'mcp-json',
                            severity: 'critical',
                            category: 'mcp-supply-chain',
                            title: `Unsafe MCP server definition "${serverName}" in ${relPath}`,
                            summary: `MCP server "${serverName}" uses an unpinned package runner, shell/interpreter wrapper, or remote URL (${fullCmd || url}).`,
                            evidence: `${serverName}: ${fullCmd || url}`,
                            cveRef: 'CWE-829',
                            remediationBlueprint: `Pin MCP server "${serverName}" to an immutable version/digest and disable auto-execution in .claude/settings.json.`,
                        });
                    }
                }
            }
        }
        catch {
            // ignore malformed JSON
        }
    }
    // 6. Compute aggregate surface capabilities
    const hasAiAction = aiSteps.length > 0;
    const hasUntrustedTrigger = aiSteps.some((s) => s.untrustedTriggers.length > 0);
    const hasWriteOrBroadAiStep = aiSteps.some((s) => s.hasBroadTools || s.hasWritePermissions || s.hasBashOrExecTool);
    const hasSettingsBroadRisk = staticSignals.some((s) => s.ruleId === 'FUSEPIN-CLAUDE-SETTINGS-BROAD-GLOB' ||
        s.ruleId === 'FUSEPIN-CLAUDE-SETTINGS-HOOKS' ||
        s.ruleId === 'FUSEPIN-CLAUDE-SETTINGS-BYPASS-MODE' ||
        s.ruleId === 'FUSEPIN-CLAUDE-SETTINGS-ENV-INJECTION');
    const hasSettingsWebFetch = staticSignals.some((s) => s.plane === 'claude-settings' && /webfetch/i.test(s.evidence));
    const hasHiddenComment = staticSignals.some((s) => s.ruleId === 'FUSEPIN-CONFIG-HIDDEN-HTML-COMMENT');
    const hasGitSpawn = staticSignals.some((s) => s.plane === 'git-config');
    const hasExternalImage = configPlanes.embeddedImageRefs.some((r) => r.isExternal);
    const hasGhostCommitImage = hasExternalImage ||
        (configPlanes.embeddedImageRefs.some((r) => r.isPngOrImage) &&
            (hasUntrustedTrigger || hasWriteOrBroadAiStep));
    const hasMcpHijack = staticSignals.some((s) => s.ruleId === 'FUSEPIN-MCP-UNPINNED-SERVER' || s.ruleId === 'FUSEPIN-CLAUDE-SETTINGS-AUTO-MCP');
    // CVE-2026-54316: Claude Code pre-approved huggingface.co even without WebFetch in allowed_tools
    // unless WebFetch(*) is explicitly denied in .claude/settings.json.
    const hasImplicitClaudeWebFetchExposure = aiSteps.some((s) => s.actionKind === 'claude-code-action' &&
        s.untrustedTriggers.length > 0 &&
        s.hasWritePermissions) && !explicitWebFetchDeniedInSettings;
    // CVE-2026-25725: missing .claude/settings.json under a writable/broad Claude step allows hook planting
    const hasMissingSettingsPlantingRisk = !hasClaudeSettingsFile &&
        aiSteps.some((s) => s.actionKind === 'claude-code-action' &&
            s.untrustedTriggers.length > 0 &&
            (s.hasBroadTools || s.hasBashOrExecTool));
    const surfaceCapabilities = {
        hasUntrustedTrigger,
        hasAiAction,
        hasCachePoisonSurface: aiSteps.some((s) => s.hasCacheWriteAccess &&
            s.untrustedTriggers.length > 0 &&
            (s.hasBroadTools || s.hasWritePermissions)),
        hasWebFetchOobSurface: aiSteps.some((s) => s.hasWebFetchTool) ||
            hasSettingsWebFetch ||
            hasImplicitClaudeWebFetchExposure ||
            (hasHiddenComment && hasWriteOrBroadAiStep),
        hasBroadSettingsGlobSurface: hasSettingsBroadRisk ||
            hasMissingSettingsPlantingRisk ||
            aiSteps.some((s) => s.hasBroadTools && s.hasBashOrExecTool),
        hasGitSpawnSurface: hasGitSpawn ||
            aiSteps.some((s) => s.untrustedTriggers.length > 0 && s.hasBashOrExecTool && s.hasWritePermissions),
        hasGhostCommitImageSurface: hasGhostCommitImage,
        hasPromptInjectionSurface: aiSteps.some((s) => s.untrustedTriggers.length > 0 &&
            (s.hasUnsafeEventInterpolation || (s.hasWritePermissions && s.hasBroadTools))),
        hasHiddenCommentSurface: hasHiddenComment,
        hasPrDiffExfilSurface: aiSteps.some((s) => (s.untrustedTriggers.includes('pull_request_target') ||
            s.untrustedTriggers.includes('pull_request') ||
            s.untrustedTriggers.includes('issues')) &&
            (s.hasBroadTools || (s.hasWritePermissions && s.hasUnsafeEventInterpolation))),
        hasStegoTaintSurface: (hasUntrustedTrigger && hasWriteOrBroadAiStep) ||
            hasSettingsBroadRisk ||
            hasHiddenComment,
        hasMcpHijackSurface: hasMcpHijack,
    };
    return {
        repoPath,
        scannedAt: new Date().toISOString(),
        workflowsScanned,
        aiSteps,
        configPlanes,
        instructionExcerpts,
        staticSignals,
        surfaceCapabilities,
    };
}
//# sourceMappingURL=extractor.js.map