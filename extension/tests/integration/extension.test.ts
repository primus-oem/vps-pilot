// End-to-end tests in a real VS Code Extension Host. The extension uses the
// real core bundled in bin/ with a private temporary state directory
// (VPS_PILOT_STATE_DIR, set by .vscode-test.mjs). No SSH host is contacted:
// every operation exercised here is local (state, manifests, planning).
import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as vscode from 'vscode';
import type { ControlNode } from '../../src/controlTree';
import type { ExtensionApi } from '../../src/extension';

const EXTENSION_ID = 'PetruReaboi.vps-pilot';

function fixture(...parts: string[]): string {
  return join(__dirname, '..', '..', '..', 'tests', 'fixtures', ...parts);
}

function webviewTabs(viewType: string): vscode.Tab[] {
  return vscode.window.tabGroups.all.flatMap((group) => group.tabs)
    .filter((tab) => tab.input instanceof vscode.TabInputWebview && tab.input.viewType.endsWith(viewType));
}

async function waitFor<T>(probe: () => T | undefined | Promise<T | undefined>, what: string, timeoutMs = 15_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await probe();
    if (value) {
      return value;
    }
    if (Date.now() > deadline) {
      throw new Error(`Timed out waiting for ${what}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

function find<K extends ControlNode['kind']>(nodes: ControlNode[], kind: K, predicate: (node: Extract<ControlNode, { kind: K }>) => boolean = () => true): Extract<ControlNode, { kind: K }> {
  const node = nodes.find((item): item is Extract<ControlNode, { kind: K }> => item.kind === kind && predicate(item as Extract<ControlNode, { kind: K }>));
  assert.ok(node, `expected a ${kind} node among ${JSON.stringify(nodes.map((item) => item.kind))}`);
  return node;
}

suite('VPS Pilot in the Extension Host', () => {
  let api: ExtensionApi;
  let core: string;

  suiteSetup(async () => {
    const root = process.env.VPS_PILOT_IT_ROOT;
    assert.ok(root && process.env.VPS_PILOT_STATE_DIR, 'the test runner must isolate the core state directory');
    const extension = vscode.extensions.getExtension<ExtensionApi>(EXTENSION_ID);
    assert.ok(extension, 'extension is installed in the test host');
    api = await extension.activate();
    core = api.resolveCore().command;

    // Seed local state through the real CLI: one host and one application.
    const ssh = join(root, 'ssh');
    mkdirSync(ssh, { recursive: true, mode: 0o700 });
    writeFileSync(join(ssh, 'known_hosts'), 'staging-ssh ssh-ed25519 AAAATEST\n', { mode: 0o600 });
    writeFileSync(join(ssh, 'id_test'), 'test identity placeholder', { mode: 0o600 });
    const run = (...args: string[]): string => execFileSync(core, args, { encoding: 'utf8', env: process.env });
    run('host', 'add', '-alias', 'staging-ssh', '-host', '127.0.0.1', '-user', 'deploy', '-environment', 'staging',
      '-identity', join(ssh, 'id_test'), '-known-hosts', join(ssh, 'known_hosts'));
    run('app', 'import', fixture('shop.yaml'));
    run('app', 'plan', 'shop', 'staging', 'database', '--allow-stateful', 'database', '--backup-ref', 'snap-1');
    api.tree.refresh();
  });

  suiteTeardown(async () => {
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    const root = process.env.VPS_PILOT_IT_ROOT;
    if (root && root.includes('vps-pilot-it-')) {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test('uses the bundled core after verifying its checksum', () => {
    const resolved = api.resolveCore();
    assert.equal(resolved.source, 'bundled');
    const version = execFileSync(resolved.command, ['version'], { encoding: 'utf8' }).trim();
    const expected = (vscode.extensions.getExtension(EXTENSION_ID)!.packageJSON as { version: string }).version;
    assert.equal(version, expected, 'the bundled core is built for this extension version');
  });

  test('registers every contributed command', async () => {
    const contributed = (vscode.extensions.getExtension(EXTENSION_ID)!.packageJSON as { contributes: { commands: Array<{ command: string }> } })
      .contributes.commands.map((item) => item.command);
    const registered = new Set(await vscode.commands.getCommands(true));
    for (const command of contributed) {
      assert.ok(registered.has(command), `${command} is registered`);
    }
  });

  test('the Infrastructure tree shows hosts, applications, services, secrets and releases', async () => {
    const roots = await api.tree.getChildren();
    const hostsGroup = find(roots, 'group', (node) => node.group === 'hosts');
    const appsGroup = find(roots, 'group', (node) => node.group === 'applications');
    assert.equal(hostsGroup.count, 1);
    assert.equal(appsGroup.count, 1);

    const host = find(await api.tree.getChildren(hostsGroup), 'host');
    assert.equal(host.host.alias, 'staging-ssh');
    assert.equal(host.host.endpoint, 'deploy@127.0.0.1:22');
    const hostItem = api.tree.getTreeItem(host);
    assert.equal(hostItem.contextValue, 'host');
    assert.equal(hostItem.command?.command, 'vpsPilot.openHostDashboard');
    assert.doesNotMatch(JSON.stringify(hostItem), /id_test|known_hosts/, 'identity paths are never shown');

    const app = find(await api.tree.getChildren(appsGroup), 'application', (node) => node.application === 'shop');
    const environment = find(await api.tree.getChildren(app), 'environment', (node) => node.environment === 'staging');
    assert.deepEqual(environment.hosts, ['staging-ssh']);
    const [servicesFolder, releasesFolder] = await api.tree.getChildren(environment);
    assert.ok(servicesFolder.kind === 'folder' && servicesFolder.folder === 'services' && servicesFolder.count === 2);

    const services = await api.tree.getChildren(servicesFolder);
    const database = find(services, 'service', (node) => node.service.name === 'database');
    assert.match(String(api.tree.getTreeItem(database).description), /stateful/);
    const apiService = find(services, 'service', (node) => node.service.name === 'api');
    assert.match(String(api.tree.getTreeItem(apiService).description), /1 secret missing/);
    const secret = find(await api.tree.getChildren(apiService), 'secret');
    assert.equal(secret.data.name, 'DB_PASSWORD');
    assert.equal(api.tree.getTreeItem(secret).contextValue, 'secret.missing');

    const release = find(await api.tree.getChildren(releasesFolder), 'release');
    assert.equal(release.release.phase, 'planned');
    assert.equal(release.release.riskLevel, 'critical');
    assert.deepEqual(release.release.services, ['database']);
    assert.equal(api.tree.getTreeItem(release).command?.command, 'vpsPilot.openRelease');
  });

  test('deploy, release and host commands open their panels; the deploy panel is reused', async () => {
    const roots = await api.tree.getChildren();
    const app = find(await api.tree.getChildren(find(roots, 'group', (node) => node.group === 'applications')), 'application');
    const environment = find(await api.tree.getChildren(app), 'environment');
    const releasesFolder = (await api.tree.getChildren(environment))[1];
    const release = find(await api.tree.getChildren(releasesFolder), 'release');
    const host = find(await api.tree.getChildren(find(roots, 'group', (node) => node.group === 'hosts')), 'host');

    await vscode.commands.executeCommand('vpsPilot.openDeploymentWorkflow', environment);
    await waitFor(() => webviewTabs('vpsPilotDeployment').length === 1, 'the deployment panel');
    await vscode.commands.executeCommand('vpsPilot.openRelease', release);
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.equal(webviewTabs('vpsPilotDeployment').length, 1, 'opening a release reuses the single deployment panel');
    assert.equal(webviewTabs('vpsPilotDeployment')[0].label, 'VPS Pilot: Deploy');

    await vscode.commands.executeCommand('vpsPilot.openHostDashboard', host);
    const dashboard = await waitFor(() => webviewTabs('vpsPilotHost')[0], 'the host dashboard');
    assert.equal(dashboard.label, 'Host: staging-ssh');
    await vscode.commands.executeCommand('vpsPilot.openHostDashboard', host);
    assert.equal(webviewTabs('vpsPilotHost').length, 1, 'one dashboard per host');
  });

  test('a refreshed tree reflects state changed outside the editor', async () => {
    execFileSync(core, ['app', 'plan', 'shop', 'staging', 'database', '--allow-stateful', 'database', '--backup-ref', 'snap-2'], { env: process.env });
    api.tree.refresh();
    const roots = await api.tree.getChildren();
    const app = find(await api.tree.getChildren(find(roots, 'group', (node) => node.group === 'applications')), 'application');
    const environment = find(await api.tree.getChildren(app), 'environment');
    const releases = await api.tree.getChildren((await api.tree.getChildren(environment))[1]);
    assert.equal(releases.filter((node) => node.kind === 'release').length, 2);
  });
});
