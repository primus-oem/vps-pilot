#!/usr/bin/env node
// Builds the Go core for one VS Code target and places it in extension/bin
// together with a SHA256SUMS file that the extension verifies before use.
//
//   node scripts/bundle-core.mjs                 # current platform
//   node scripts/bundle-core.mjs --target linux-x64
//
// Targets follow `vsce package --target`.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const targets = {
  'linux-x64': ['linux', 'amd64'],
  'linux-arm64': ['linux', 'arm64'],
  'darwin-x64': ['darwin', 'amd64'],
  'darwin-arm64': ['darwin', 'arm64'],
  'win32-x64': ['windows', 'amd64'],
  'win32-arm64': ['windows', 'arm64'],
};

function currentTarget() {
  const arch = process.arch === 'x64' ? 'x64' : process.arch;
  return `${process.platform}-${arch}`;
}

const args = process.argv.slice(2);
const flag = (name) => {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
};
const target = flag('--target') ?? currentTarget();
if (!targets[target]) {
  console.error(`Unsupported target ${target}. Use one of: ${Object.keys(targets).join(', ')}`);
  process.exit(2);
}
const [goos, goarch] = targets[target];

const extensionDir = dirname(dirname(fileURLToPath(import.meta.url)));
const coreDir = join(extensionDir, '..', 'core');
const pkg = JSON.parse(readFileSync(join(extensionDir, 'package.json'), 'utf8'));
const version = flag('--version') ?? pkg.version;
if (!/^\d+\.\d+\.\d+$/.test(version)) {
  console.error(`Invalid version ${version}`);
  process.exit(2);
}

const binDir = join(extensionDir, 'bin');
rmSync(binDir, { recursive: true, force: true });
mkdirSync(binDir, { recursive: true });
const name = goos === 'windows' ? 'vps-pilot.exe' : 'vps-pilot';
const output = join(binDir, name);

execFileSync('go', ['build', '-trimpath', '-ldflags', `-s -w -X main.version=${version}`, '-o', output, './cmd/vps-pilot'], {
  cwd: coreDir,
  stdio: 'inherit',
  env: { ...process.env, GOOS: goos, GOARCH: goarch, CGO_ENABLED: '0' },
});
chmodSync(output, 0o755);
const digest = createHash('sha256').update(readFileSync(output)).digest('hex');
writeFileSync(join(binDir, 'SHA256SUMS'), `${digest}  ${name}\n`);
console.log(`Bundled core ${version} for ${target}: bin/${name} sha256:${digest}`);
