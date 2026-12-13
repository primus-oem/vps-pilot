// Integration tests run inside a real VS Code Extension Host with the core
// bundled in bin/ (see scripts/bundle-core.mjs). The core uses a private,
// temporary state directory, so the developer's real state is never touched.
// The test suite removes that directory when it finishes.
import { defineConfig } from '@vscode/test-cli';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = mkdtempSync(join(tmpdir(), 'vps-pilot-it-'));

export default defineConfig({
  label: 'integration',
  files: '.test-out/tests/integration/**/*.test.js',
  version: process.env.VSCODE_TEST_VERSION || 'stable',
  workspaceFolder: './tests/fixtures/workspace',
  launchArgs: ['--disable-extensions', '--disable-workspace-trust'],
  env: {
    VPS_PILOT_STATE_DIR: join(root, 'state'),
    VPS_PILOT_IT_ROOT: root,
  },
  mocha: { ui: 'tdd', timeout: 60_000, color: true },
});
