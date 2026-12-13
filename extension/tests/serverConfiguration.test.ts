import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { bundledBinaryName, createServerConfiguration, resolveCore, validateServerBinary } from '../src/serverConfiguration';

function extensionWithCore(content: string, sums?: (digest: string) => string): string {
  const root = mkdtempSync(join(tmpdir(), 'vps-pilot-ext-'));
  mkdirSync(join(root, 'bin'));
  writeFileSync(join(root, 'bin', bundledBinaryName('linux')), content);
  const digest = createHash('sha256').update(content).digest('hex');
  if (sums) {
    writeFileSync(join(root, 'bin', 'SHA256SUMS'), sums(digest));
  }
  return root;
}

test('starts MCP over stdio with the resolved command and extension version', () => {
  assert.deepEqual(createServerConfiguration('/opt/vps-pilot', '1.2.3'), {
    label: 'VPS Pilot', command: '/opt/vps-pilot', args: ['mcp'], version: '1.2.3',
  });
});

test('an explicit setting wins and is trimmed', () => {
  assert.deepEqual(resolveCore('  /opt/vps-pilot  ', '/nonexistent', 'linux'), { command: '/opt/vps-pilot', source: 'setting' });
});

test('falls back to PATH when no core is bundled', () => {
  assert.deepEqual(resolveCore('', '/nonexistent', 'linux'), { command: 'vps-pilot', source: 'path' });
});

test('uses a bundled core whose checksum matches', (t) => {
  const root = extensionWithCore('core-binary', (digest) => `${digest}  vps-pilot\n`);
  t.after(() => rmSync(root, { recursive: true, force: true }));
  assert.deepEqual(resolveCore(undefined, root, 'linux'), { command: join(root, 'bin', 'vps-pilot'), source: 'bundled' });
});

test('refuses a bundled core with a mismatched or missing checksum', (t) => {
  const tampered = extensionWithCore('core-binary', () => `${'0'.repeat(64)}  vps-pilot\n`);
  const missing = extensionWithCore('core-binary');
  const unlisted = extensionWithCore('core-binary', (digest) => `${digest}  other\n`);
  t.after(() => [tampered, missing, unlisted].forEach((root) => rmSync(root, { recursive: true, force: true })));
  assert.throws(() => resolveCore('', tampered, 'linux'), /does not match its checksum/);
  assert.throws(() => resolveCore('', missing, 'linux'), /no checksum file/);
  assert.throws(() => resolveCore('', unlisted, 'linux'), /not listed/);
});

test('uses the Windows executable name', () => {
  assert.equal(bundledBinaryName('win32'), 'vps-pilot.exe');
  assert.equal(bundledBinaryName('darwin'), 'vps-pilot');
});

test('reports an unavailable executable', () => {
  assert.ok(validateServerBinary('/definitely/missing/vps-pilot'));
});
