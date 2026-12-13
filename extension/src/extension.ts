import * as vscode from 'vscode';
import { ControlNode, ControlTreeProvider } from './controlTree';
import { runCore } from './coreClient';
import { DeploymentContext, openDeploymentPanel, openSecretTerminal } from './deploymentView';
import { openHostDashboard } from './hostDashboard';
import { clean, HostRow, parseSecretRequest, secretArgs } from './coreProtocol';
import { createServerConfiguration, validateServerBinary } from './serverConfiguration';

export function activate(context: vscode.ExtensionContext): void {
  const binary = (): string => createServerConfiguration(vscode.workspace.getConfiguration('vpsPilot').get<string>('binaryPath')).command;
  const definitionsChanged = new vscode.EventEmitter<void>();
  const tree = new ControlTreeProvider(binary);
  const treeView = vscode.window.createTreeView('vpsPilot.inventory', { treeDataProvider: tree, showCollapseAll: true });

  let refreshTimer: NodeJS.Timeout | undefined;
  const refreshSoon = (): void => {
    if (refreshTimer) {
      clearTimeout(refreshTimer);
    }
    refreshTimer = setTimeout(() => tree.refresh(), 400);
  };
  const openDeployment = (target: DeploymentContext = {}): void => {
    openDeploymentPanel({ extensionUri: context.extensionUri, binary, onDidChangeState: refreshSoon }, target);
  };
  const dashboardDeps = { extensionUri: context.extensionUri, binary, openDeployment };

  const pickHost = async (): Promise<HostRow | undefined> => {
    let hosts = tree.knownHosts();
    if (hosts.length === 0) {
      await tree.getChildren();
      hosts = tree.knownHosts();
    }
    if (hosts.length === 0) {
      void vscode.window.showInformationMessage('No SSH hosts are configured. Add one with: vps-pilot host add -alias <alias>');
      return undefined;
    }
    const choice = await vscode.window.showQuickPick(
      hosts.map((host) => ({ label: host.alias, description: `${host.environment} · ${host.endpoint}`, host })),
      { placeHolder: 'Choose a host' },
    );
    return choice?.host;
  };

  const runSecret = (fields: Record<string, string>): void => {
    try {
      const terminal = openSecretTerminal(binary(), secretArgs(parseSecretRequest(fields)));
      const closed = vscode.window.onDidCloseTerminal((event) => {
        if (event === terminal) {
          closed.dispose();
          refreshSoon();
        }
      });
      context.subscriptions.push(closed);
    } catch (error) {
      void vscode.window.showErrorMessage(error instanceof Error ? error.message : 'Invalid secret scope');
    }
  };

  const configurationChanged = vscode.workspace.onDidChangeConfiguration((event) => {
    if (event.affectsConfiguration('vpsPilot.binaryPath')) {
      definitionsChanged.fire();
      tree.refresh();
    }
  });

  const commands = [
    vscode.commands.registerCommand('vpsPilot.refreshInventory', () => tree.refresh()),
    vscode.commands.registerCommand('vpsPilot.openDeploymentWorkflow', (node?: ControlNode) => {
      if (node?.kind === 'environment' || node?.kind === 'folder' || node?.kind === 'service') {
        openDeployment({ application: node.application, environment: node.environment });
      } else if (node?.kind === 'application') {
        openDeployment({ application: node.application });
      } else {
        openDeployment();
      }
    }),
    vscode.commands.registerCommand('vpsPilot.openRelease', (node?: ControlNode) => {
      if (node?.kind === 'release') {
        openDeployment({ application: node.application, environment: node.release.environment, digest: node.release.digest });
      }
    }),
    vscode.commands.registerCommand('vpsPilot.openHostDashboard', async (node?: ControlNode) => {
      const host = node?.kind === 'host' ? node.host : await pickHost();
      if (host) {
        openHostDashboard(dashboardDeps, host);
      }
    }),
    vscode.commands.registerCommand('vpsPilot.testHostConnection', async (node?: ControlNode) => {
      const host = node?.kind === 'host' ? node.host : await pickHost();
      if (!host) {
        return;
      }
      await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: `Testing SSH connection to ${host.alias}…` }, async () => {
        try {
          await runCore(binary(), ['host', 'test', '-alias', host.alias], 60_000);
          void vscode.window.showInformationMessage(`SSH connection to ${host.alias} is working.`);
        } catch (error) {
          void vscode.window.showErrorMessage(`SSH connection to ${host.alias} failed: ${error instanceof Error ? clean(error.message) : 'unknown error'}`);
        }
      });
    }),
    vscode.commands.registerCommand('vpsPilot.importManifest', async () => {
      const files = await vscode.window.showOpenDialog({
        canSelectMany: false, openLabel: 'Import manifest', filters: { 'VPS Pilot manifest': ['yaml', 'yml'] },
        defaultUri: vscode.workspace.workspaceFolders?.[0]?.uri,
      });
      const file = files?.[0];
      if (!file || file.scheme !== 'file') {
        return;
      }
      try {
        const output = await runCore(binary(), ['app', 'import', file.fsPath], 30_000);
        void vscode.window.showInformationMessage(clean(output.trim()) || 'Manifest imported.');
        tree.refresh();
      } catch (error) {
        void vscode.window.showErrorMessage(`Import failed: ${error instanceof Error ? clean(error.message) : 'unknown error'}`);
      }
    }),
    vscode.commands.registerCommand('vpsPilot.provisionSecret', async (node?: ControlNode) => {
      if (node?.kind === 'secret') {
        runSecret({
          operation: node.data.version ? 'rotate' : 'bind', application: node.data.application, environment: node.data.environment,
          host: node.data.host, service: node.data.service, name: node.data.name,
        });
        return;
      }
      const operation = await vscode.window.showQuickPick(['bind', 'rotate'], { placeHolder: 'Provision a new secret or rotate an existing one' });
      if (!operation) {
        return;
      }
      const fields: Record<string, string> = { operation };
      for (const [key, prompt] of [
        ['application', 'Application ID'],
        ['environment', 'Environment'],
        ['host', 'SSH host alias'],
        ['service', 'Service name from the manifest'],
        ['name', 'Secret name declared by the service'],
      ] as const) {
        const value = await vscode.window.showInputBox({ prompt, ignoreFocusOut: true });
        if (!value) {
          return;
        }
        fields[key] = value.trim();
      }
      runSecret(fields);
    }),
    vscode.commands.registerCommand('vpsPilot.rotateSecret', (node?: ControlNode) => vscode.commands.executeCommand('vpsPilot.provisionSecret', node)),
  ];

  const provider = vscode.lm.registerMcpServerDefinitionProvider('vps-pilot.mcp', {
    onDidChangeMcpServerDefinitions: definitionsChanged.event,
    provideMcpServerDefinitions: () => {
      const configuration = createServerConfiguration(vscode.workspace.getConfiguration('vpsPilot').get<string>('binaryPath'));
      const validationError = validateServerBinary(configuration.command);
      if (validationError) {
        void vscode.window.showErrorMessage(`VPS Pilot core could not start: ${validationError}`);
        return [];
      }
      return [new vscode.McpStdioServerDefinition(
        configuration.label,
        configuration.command,
        configuration.args,
        undefined,
        configuration.version,
      )];
    },
  });

  context.subscriptions.push(provider, definitionsChanged, configurationChanged, treeView, tree, ...commands, {
    dispose: () => { if (refreshTimer) clearTimeout(refreshTimer); },
  });
}

export function deactivate(): void {}
