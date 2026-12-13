#!/usr/bin/env node
// Waits until the Marketplace serves every expected target platform of one
// extension version. `vsce publish` can report success for a package that the
// Marketplace later drops, so a release is only complete when this passes.
//
//   node scripts/verify-marketplace.mjs --version 0.1.0 \
//     --targets linux-x64,linux-arm64,darwin-x64,darwin-arm64,win32-x64 \
//     [--timeout 1800] [--interval 60]
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : fallback;
};
const pkg = JSON.parse(readFileSync(join(dirname(dirname(fileURLToPath(import.meta.url))), 'package.json'), 'utf8'));
const id = `${pkg.publisher}.${pkg.name}`;
const version = flag('--version', pkg.version);
const targets = flag('--targets', '').split(',').map((value) => value.trim()).filter(Boolean);
const timeoutMs = Number(flag('--timeout', '1800')) * 1000;
const intervalMs = Number(flag('--interval', '60')) * 1000;
if (targets.length === 0) {
  console.error('--targets is required');
  process.exit(2);
}

async function publishedTargets() {
  const response = await fetch('https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json;api-version=3.0-preview.1' },
    // Flags: IncludeVersions | IncludeFiles | IncludeVersionProperties | IncludeAssetUri.
    body: JSON.stringify({ filters: [{ criteria: [{ filterType: 7, value: id }] }], flags: 147 }),
  });
  if (!response.ok) {
    throw new Error(`Marketplace query failed: HTTP ${response.status}`);
  }
  const data = await response.json();
  const extension = data.results?.[0]?.extensions?.[0];
  const versions = extension?.versions ?? [];
  return new Map(versions.filter((item) => item.version === version)
    .map((item) => [item.targetPlatform ?? 'universal', item.flags ?? '']));
}

const deadline = Date.now() + timeoutMs;
for (;;) {
  let found = new Map();
  try {
    found = await publishedTargets();
  } catch (error) {
    console.log(`::warning::${error instanceof Error ? error.message : error}`);
  }
  const missing = targets.filter((target) => !found.has(target));
  console.log(`${new Date().toISOString()} ${id}@${version}: ${[...found].map(([target, flags]) => `${target}(${flags})`).join(', ') || 'none'}; missing: ${missing.join(', ') || 'none'}`);
  if (missing.length === 0) {
    console.log(`All ${targets.length} target platforms are live on the Marketplace.`);
    process.exit(0);
  }
  if (Date.now() + intervalMs > deadline) {
    console.log(`::error::The Marketplace does not serve ${missing.join(', ')} for ${id}@${version}. Re-run the release workflow to publish the missing packages.`);
    process.exit(1);
  }
  await new Promise((resolve) => setTimeout(resolve, intervalMs));
}
