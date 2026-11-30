#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(__dirname, '..');
const distDir = resolve(pkgRoot, 'dist');

// 1. Clean dist/
rmSync(distDir, { recursive: true, force: true });

// 2. Compile TypeScript library outputs & .d.ts declarations (tests excluded via tsconfig.build.json)
const tscBin = resolve(pkgRoot, 'node_modules', '.bin', 'tsc');
execFileSync(tscBin, ['-p', resolve(pkgRoot, 'tsconfig.build.json')], {
  cwd: pkgRoot,
  stdio: 'inherit',
});

const esmRequireBanner = [
  "import { createRequire as __fusepinCreateRequire } from 'node:module';",
  'const require = __fusepinCreateRequire(import.meta.url);',
].join('\n');

// 3. Bundle single-file zero-dependency standalone CLI -> dist/cli.mjs
await build({
  entryPoints: [resolve(pkgRoot, 'src', 'cli.ts')],
  outfile: resolve(distDir, 'cli.mjs'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node22',
  packages: 'bundle',
  banner: {
    js: esmRequireBanner,
  },
  logLevel: 'info',
});

// 4. Bundle single-file zero-dependency standalone ESM library -> dist/index.mjs
await build({
  entryPoints: [resolve(pkgRoot, 'src', 'index.ts')],
  outfile: resolve(distDir, 'index.mjs'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node22',
  packages: 'bundle',
  banner: {
    js: esmRequireBanner,
  },
  logLevel: 'info',
});

// 5. Ensure CLI entrypoints are executable
chmodSync(resolve(distDir, 'cli.mjs'), 0o755);
if (existsSync(resolve(distDir, 'cli.js'))) {
  chmodSync(resolve(distDir, 'cli.js'), 0o755);
}
