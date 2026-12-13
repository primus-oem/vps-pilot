import * as vscode from 'vscode';
import { runCore } from './coreClient';
import {
  clean,
  DeploymentInventory,
  HostRow,
  parseApplicationList,
  parseDeploymentInventory,
  parseHostList,
  parseReleaseList,
  parseSecretBindings,
  phaseLabel,
  ReleaseSummary,
  SecretBindingRow,
  Tone,
} from './coreProtocol';

const TIMEOUT = 15_000;

export type ControlNode =
  | { kind: 'group'; group: 'hosts' | 'applications'; count: number }
  | { kind: 'host'; host: HostRow }
  | { kind: 'application'; application: string }
  | { kind: 'environment'; application: string; environment: string; protected: boolean; hosts: string[] }
  | { kind: 'folder'; folder: 'services' | 'releases'; application: string; environment: string; count?: number }
  | { kind: 'service'; application: string; environment: string; service: DeploymentInventory['services'][number]; secrets: SecretNodeData[] }
  | { kind: 'secret'; data: SecretNodeData }
  | { kind: 'release'; application: string; release: ReleaseSummary }
  | { kind: 'message'; label: string; detail?: string; tone?: Tone };

export interface SecretNodeData {
  application: string;
  environment: string;
  service: string;
  name: string;
  host: string;
  version?: string;
}

const toneColor: Record<Tone, string | undefined> = {
  ok: 'testing.iconPassed',
  error: 'errorForeground',
  warn: 'editorWarning.foreground',
  progress: 'progressBar.background',
  idle: undefined,
};

function icon(id: string, tone?: Tone): vscode.ThemeIcon {
  const color = tone ? toneColor[tone] : undefined;
  return new vscode.ThemeIcon(id, color ? new vscode.ThemeColor(color) : undefined);
}

function phaseIcon(phase: string): vscode.ThemeIcon {
  switch (phase) {
    case 'succeeded': return icon('pass-filled', 'ok');
    case 'failed':
    case 'denied': return icon('error', 'error');
    case 'partial': return icon('warning', 'warn');
    case 'approval_expired': return icon('watch', 'warn');
    case 'executing': return new vscode.ThemeIcon('sync~spin');
    case 'approved': return icon('unlock', 'progress');
    case 'preflighted': return icon('checklist');
    default: return icon('circle-large-outline');
  }
}

function relative(value: string | undefined): string {
  if (!value) {
    return '';
  }
  const text = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value) ? `${value.replace(' ', 'T')}Z` : value;
  const time = new Date(text).getTime();
  if (Number.isNaN(time)) {
    return '';
  }
  const seconds = Math.round((Date.now() - time) / 1000);
  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86400)} d ago`;
}

/**
 * The VPS Pilot sidebar: hosts, applications, environments, services with
 * secret status, and release history. Every node shows metadata only.
 */
export class ControlTreeProvider implements vscode.TreeDataProvider<ControlNode>, vscode.Disposable {
  private readonly changes = new vscode.EventEmitter<ControlNode | undefined>();
  readonly onDidChangeTreeData = this.changes.event;
  private inventories = new Map<string, Promise<DeploymentInventory>>();
  private hosts: HostRow[] = [];

  constructor(private readonly binary: () => string) {}

  refresh(): void {
    this.inventories.clear();
    this.changes.fire(undefined);
  }

  dispose(): void {
    this.changes.dispose();
  }

  knownHosts(): HostRow[] {
    return this.hosts;
  }

  getTreeItem(node: ControlNode): vscode.TreeItem {
    const C = vscode.TreeItemCollapsibleState;
    switch (node.kind) {
      case 'group': {
        const item = new vscode.TreeItem(node.group === 'hosts' ? 'Hosts' : 'Applications', C.Expanded);
        item.description = String(node.count);
        item.iconPath = icon(node.group === 'hosts' ? 'server-environment' : 'package');
        item.contextValue = `group.${node.group}`;
        return item;
      }
      case 'host': {
        const item = new vscode.TreeItem(node.host.alias, C.None);
        item.description = `${node.host.environment} · ${node.host.endpoint}`;
        item.tooltip = new vscode.MarkdownString().appendText(`${node.host.alias}\n${node.host.endpoint}\nEnvironment: ${node.host.environment}\n\nClick to open the host dashboard. Identity paths are not displayed.`);
        item.iconPath = icon('server');
        item.contextValue = 'host';
        item.command = { command: 'vpsPilot.openHostDashboard', title: 'Open Host Dashboard', arguments: [node] };
        return item;
      }
      case 'application': {
        const item = new vscode.TreeItem(node.application, C.Collapsed);
        item.iconPath = icon('package');
        item.contextValue = 'application';
        return item;
      }
      case 'environment': {
        const item = new vscode.TreeItem(node.environment, C.Collapsed);
        item.description = node.hosts.length ? node.hosts.join(', ') : 'no hosts';
        item.tooltip = `${node.application} / ${node.environment}${node.protected ? ' (protected)' : ''}`;
        item.iconPath = icon(node.protected ? 'lock' : 'layers');
        item.contextValue = 'environment';
        return item;
      }
      case 'folder': {
        const item = new vscode.TreeItem(node.folder === 'services' ? 'Services' : 'Releases', node.folder === 'services' ? C.Expanded : C.Collapsed);
        item.iconPath = icon(node.folder === 'services' ? 'symbol-module' : 'history');
        item.contextValue = `folder.${node.folder}`;
        if (node.count !== undefined) {
          item.description = String(node.count);
        }
        return item;
      }
      case 'service': {
        const missing = node.secrets.filter((secret) => !secret.version).length;
        const item = new vscode.TreeItem(node.service.name, node.secrets.length ? C.Collapsed : C.None);
        const parts = [node.service.role || 'service'];
        if (node.service.stateful) parts.push('stateful');
        if (missing) parts.push(`${missing} secret${missing > 1 ? 's' : ''} missing`);
        item.description = parts.join(' · ');
        item.tooltip = `${node.service.name}${node.service.dependencies.length ? `\ndepends on ${node.service.dependencies.join(', ')}` : ''}`;
        item.iconPath = missing ? icon('symbol-class', 'error') : icon(node.service.stateful ? 'database' : 'symbol-class');
        item.contextValue = 'service';
        return item;
      }
      case 'secret': {
        const item = new vscode.TreeItem(node.data.name, C.None);
        item.description = `${node.data.host} · ${node.data.version ?? 'missing'}`;
        item.tooltip = 'Secret values and file locations are never displayed.';
        item.iconPath = node.data.version ? icon('key', 'ok') : icon('key', 'error');
        item.contextValue = node.data.version ? 'secret.present' : 'secret.missing';
        return item;
      }
      case 'release': {
        const release = node.release;
        const item = new vscode.TreeItem(release.services.join(', ') || release.digest.slice(7, 19), C.None);
        item.description = `${phaseLabel(release.phase)} · ${relative(release.lastEventAt || release.createdAt)}`;
        item.tooltip = new vscode.MarkdownString().appendText(
          `Plan ${release.digest}\nPhase: ${phaseLabel(release.phase)}\nRisk: ${release.riskLevel}${release.overrides ? ' (policy override)' : ''}\nCreated: ${release.createdAt}`,
        );
        item.iconPath = phaseIcon(release.phase);
        item.contextValue = 'release';
        item.command = { command: 'vpsPilot.openRelease', title: 'Open Release', arguments: [node] };
        return item;
      }
      case 'message': {
        const item = new vscode.TreeItem(node.label, C.None);
        item.description = node.detail;
        item.tooltip = node.detail;
        item.iconPath = icon(node.tone === 'error' ? 'warning' : 'info', node.tone);
        return item;
      }
    }
  }

  async getChildren(node?: ControlNode): Promise<ControlNode[]> {
    try {
      if (!node) {
        return await this.roots();
      }
      switch (node.kind) {
        case 'group':
          return node.group === 'hosts' ? this.hostNodes() : await this.applicationNodes();
        case 'application':
          return await this.environmentNodes(node.application);
        case 'environment':
          return await this.environmentChildren(node);
        case 'folder':
          return node.folder === 'services' ? await this.serviceNodes(node.application, node.environment) : await this.releaseNodes(node.application, node.environment);
        case 'service':
          return node.secrets.map((data): ControlNode => ({ kind: 'secret', data }));
        default:
          return [];
      }
    } catch (error) {
      return [{ kind: 'message', label: 'Unavailable', detail: error instanceof Error ? clean(error.message, 200) : 'Unknown error', tone: 'error' }];
    }
  }

  private async roots(): Promise<ControlNode[]> {
    const binary = this.binary();
    const [hostsOutput, appsOutput] = await Promise.all([
      runCore(binary, ['host', 'list', '-json'], TIMEOUT),
      runCore(binary, ['app', 'list'], TIMEOUT),
    ]);
    this.hosts = parseHostList(hostsOutput);
    this.applications = parseApplicationList(appsOutput);
    void vscode.commands.executeCommand('setContext', 'vpsPilot.empty', this.hosts.length === 0 && this.applications.length === 0);
    if (this.hosts.length === 0 && this.applications.length === 0) {
      return [];
    }
    return [
      { kind: 'group', group: 'hosts', count: this.hosts.length },
      { kind: 'group', group: 'applications', count: this.applications.length },
    ];
  }

  private applications: string[] = [];

  private hostNodes(): ControlNode[] {
    if (this.hosts.length === 0) {
      return [{ kind: 'message', label: 'No SSH hosts', detail: 'vps-pilot host add -alias <alias>' }];
    }
    return this.hosts.map((host): ControlNode => ({ kind: 'host', host }));
  }

  private async applicationNodes(): Promise<ControlNode[]> {
    if (this.applications.length === 0) {
      return [{ kind: 'message', label: 'No applications', detail: 'Use “Import Manifest” in the title bar' }];
    }
    return this.applications.map((application): ControlNode => ({ kind: 'application', application }));
  }

  private inventory(application: string): Promise<DeploymentInventory> {
    let value = this.inventories.get(application);
    if (!value) {
      value = runCore(this.binary(), ['app', 'inventory', application], TIMEOUT).then(parseDeploymentInventory);
      value.catch(() => this.inventories.delete(application));
      this.inventories.set(application, value);
    }
    return value;
  }

  private async environmentNodes(application: string): Promise<ControlNode[]> {
    const inventory = await this.inventory(application);
    return inventory.environments.map((environment): ControlNode => ({
      kind: 'environment', application, environment: environment.name, protected: environment.protected,
      hosts: environment.hosts.map((id) => inventory.hostAliases[id] ?? id),
    }));
  }

  private async environmentChildren(node: Extract<ControlNode, { kind: 'environment' }>): Promise<ControlNode[]> {
    const inventory = await this.inventory(node.application);
    const environment = inventory.environments.find((item) => item.name === node.environment);
    const count = inventory.services.filter((service) => environment && service.hosts.some((id) => environment.hosts.includes(id))).length;
    return [
      { kind: 'folder', folder: 'services', application: node.application, environment: node.environment, count },
      { kind: 'folder', folder: 'releases', application: node.application, environment: node.environment },
    ];
  }

  private async serviceNodes(application: string, environmentName: string): Promise<ControlNode[]> {
    const [inventory, bindings] = await Promise.all([
      this.inventory(application),
      runCore(this.binary(), ['secret', 'list', '-application', application, '-environment', environmentName], TIMEOUT).then(parseSecretBindings),
    ]);
    const environment = inventory.environments.find((item) => item.name === environmentName);
    if (!environment) {
      return [];
    }
    const nodes = inventory.services
      .filter((service) => service.hosts.some((id) => environment.hosts.includes(id)))
      .map((service): ControlNode => ({
        kind: 'service', application, environment: environmentName, service,
        secrets: secretData(application, environmentName, service, environment.hosts, inventory.hostAliases, bindings),
      }));
    return nodes.length ? nodes : [{ kind: 'message', label: 'No services target this environment' }];
  }

  private async releaseNodes(application: string, environment: string): Promise<ControlNode[]> {
    const releases = parseReleaseList(await runCore(this.binary(), ['app', 'releases', application, '-environment', environment, '-limit', '15'], TIMEOUT));
    if (releases.length === 0) {
      return [{ kind: 'message', label: 'No releases yet', detail: 'Use “Deploy…” on the environment' }];
    }
    return releases.map((release): ControlNode => ({ kind: 'release', application, release }));
  }
}

function secretData(
  application: string,
  environment: string,
  service: DeploymentInventory['services'][number],
  environmentHosts: string[],
  aliases: Record<string, string>,
  bindings: SecretBindingRow[],
): SecretNodeData[] {
  const result: SecretNodeData[] = [];
  for (const name of service.secrets) {
    for (const id of service.hosts.filter((host) => environmentHosts.includes(host))) {
      const host = aliases[id];
      if (!host) {
        continue;
      }
      const present = bindings.find((row) => row.service === service.name && row.name === name && row.host === host && row.status === 'present');
      result.push({ application, environment, service: service.name, name, host, version: present?.version });
    }
  }
  return result;
}
