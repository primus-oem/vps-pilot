import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

export interface ServerConfiguration {
  label: string;
  command: string;
  args: string[];
  version: string;
}

export type CoreSource = 'setting' | 'bundled' | 'path';

export interface ResolvedCore {
  command: string;
  source: CoreSource;
}

/** File name of the core inside the extension's bin folder. */
export function bundledBinaryName(platform: NodeJS.Platform = process.platform): string {
  return platform === 'win32' ? 'vps-pilot.exe' : 'vps-pilot';
}

const verified = new Map<string, string>();

/**
 * Verifies a bundled core against bin/SHA256SUMS ("<hex>  <file>" lines, as
 * written by `sha256sum`). A missing or mismatched checksum is an error: a
 * bundled binary is never used unverified. Results are cached per file
 * identity (path, size, mtime) so the hash is computed once per change.
 */
export function verifyBundledBinary(binDir: string, name: string): string {
  const binary = join(binDir, name);
  const sums = join(binDir, 'SHA256SUMS');
  if (!existsSync(sums)) {
    throw new Error(`The bundled VPS Pilot core has no checksum file (${sums}). Reinstall the extension.`);
  }
  const stat = statSync(binary);
  const identity = `${binary}:${stat.size}:${stat.mtimeMs}`;
  if (verified.get(binary) === identity) {
    return binary;
  }
  const expected = readFileSync(sums, 'utf8').split(/\r?\n/)
    .map((line) => line.trim().match(/^([a-f0-9]{64})\s+\*?(.+)$/))
    .find((match) => match?.[2] === name)?.[1];
  if (!expected) {
    throw new Error(`The bundled VPS Pilot core is not listed in ${sums}. Reinstall the extension.`);
  }
  const actual = createHash('sha256').update(readFileSync(binary)).digest('hex');
  if (actual !== expected) {
    throw new Error('The bundled VPS Pilot core does not match its checksum and was not started. Reinstall the extension.');
  }
  verified.set(binary, identity);
  return binary;
}

/**
 * Chooses the core executable: an explicit `vpsPilot.binaryPath` setting
 * wins; otherwise the verified binary bundled with a platform-specific
 * package; otherwise `vps-pilot` from PATH (development installs).
 */
export function resolveCore(configured: string | undefined, extensionPath: string, platform: NodeJS.Platform = process.platform): ResolvedCore {
  const setting = configured?.trim();
  if (setting) {
    return { command: setting, source: 'setting' };
  }
  const binDir = join(extensionPath, 'bin');
  const name = bundledBinaryName(platform);
  if (existsSync(join(binDir, name))) {
    return { command: verifyBundledBinary(binDir, name), source: 'bundled' };
  }
  return { command: 'vps-pilot', source: 'path' };
}

export function validateServerBinary(command: string): string | undefined {
  const result = spawnSync(command, ['version'], {
    encoding: 'utf8',
    timeout: 5000,
    windowsHide: true,
  });
  if (result.error) {
    return result.error.message;
  }
  if (result.status !== 0) {
    return result.stderr.trim() || `exited with status ${result.status ?? 'unknown'}`;
  }
  return undefined;
}

export function createServerConfiguration(command: string, version = '0.1.0'): ServerConfiguration {
  return {
    label: 'VPS Pilot',
    command,
    args: ['mcp'],
    version,
  };
}
