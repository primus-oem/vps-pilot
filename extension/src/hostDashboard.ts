import * as vscode from 'vscode';
import { runCore } from './coreClient';
import { clean, HostRow, parseApplicationList, parseDeploymentInventory, parseHealth } from './coreProtocol';
import { webviewHtml, webviewOptions } from './webviewHtml';

const HEALTH_TIMEOUT = 60_000;
const LIST_TIMEOUT = 15_000;
const AUTO_INTERVAL = 60_000;

export interface DashboardDeps {
  extensionUri: vscode.Uri;
  binary: () => string;
  openDeployment: (context: { application: string; environment: string }) => void;
}

const open = new Map<string, HostDashboard>();

/** Opens (or reveals) the dashboard of one SSH host. */
export function openHostDashboard(deps: DashboardDeps, host: HostRow): void {
  const existing = open.get(host.alias);
  if (existing) {
    existing.reveal();
    return;
  }
  const panel = vscode.window.createWebviewPanel(
    'vpsPilotHost', `Host: ${host.alias}`, vscode.ViewColumn.Active, webviewOptions(deps.extensionUri),
  );
  panel.iconPath = new vscode.ThemeIcon('server');
  const dashboard = new HostDashboard(panel, deps, host);
  open.set(host.alias, dashboard);
  panel.onDidDispose(() => {
    dashboard.dispose();
    open.delete(host.alias);
  });
  panel.webview.html = webviewHtml(panel.webview, deps.extensionUri, `Host ${host.alias}`, 'dashboard.js');
}

class HostDashboard {
  private busy = false;
  private auto: NodeJS.Timeout | undefined;
  private readonly subscription: vscode.Disposable;

  constructor(private readonly panel: vscode.WebviewPanel, private readonly deps: DashboardDeps, private readonly host: HostRow) {
    this.subscription = panel.webview.onDidReceiveMessage((message: unknown) => { void this.handle(message); });
  }

  reveal(): void {
    this.panel.reveal();
  }

  private disposed = false;

  dispose(): void {
    this.disposed = true;
    if (this.auto) {
      clearInterval(this.auto);
      this.auto = undefined;
    }
    this.subscription.dispose();
  }

  private post(command: string, value?: unknown): void {
    // A health check can finish after the panel was closed.
    if (!this.disposed) {
      void this.panel.webview.postMessage({ command, value });
    }
  }

  private async handle(message: unknown): Promise<void> {
    if (typeof message !== 'object' || message === null) {
      return;
    }
    const { command } = message as Record<string, unknown>;
    switch (command) {
      case 'ready':
        this.post('host', this.host);
        void this.loadDeployments();
        return this.refresh();
      case 'refresh':
        return this.refresh();
      case 'test':
        return this.test();
      case 'auto':
        this.setAuto((message as Record<string, unknown>).enabled === true);
        return;
      case 'plan': {
        const { application, environment } = message as Record<string, unknown>;
        if (typeof application === 'string' && typeof environment === 'string') {
          this.deps.openDeployment({ application, environment });
        }
        return;
      }
      default:
        return;
    }
  }

  private async exclusive(label: string, action: () => Promise<void>): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    this.post('busy', label);
    try {
      await action();
    } catch (error) {
      this.post('error', error instanceof Error ? clean(error.message) : 'Unknown error');
    } finally {
      this.busy = false;
      this.post('busy', '');
    }
  }

  private refresh(): Promise<void> {
    return this.exclusive('Collecting health over SSH…', async () => {
      const output = await runCore(this.deps.binary(), ['host', 'health', '-alias', this.host.alias], HEALTH_TIMEOUT);
      this.post('health', { health: parseHealth(output), checkedAt: new Date().toISOString() });
    });
  }

  private test(): Promise<void> {
    return this.exclusive('Testing the SSH connection…', async () => {
      try {
        await runCore(this.deps.binary(), ['host', 'test', '-alias', this.host.alias], HEALTH_TIMEOUT);
        this.post('connection', { ok: true, text: 'SSH connection ok' });
      } catch (error) {
        this.post('connection', { ok: false, text: 'SSH connection failed' });
        throw error;
      }
    });
  }

  private setAuto(enabled: boolean): void {
    if (this.auto) {
      clearInterval(this.auto);
      this.auto = undefined;
    }
    if (enabled) {
      this.auto = setInterval(() => { void this.refresh(); }, AUTO_INTERVAL);
    }
    this.post('auto', enabled);
  }

  /** Lists the application environments whose services target this host. */
  private async loadDeployments(): Promise<void> {
    try {
      const binary = this.deps.binary();
      const applications = parseApplicationList(await runCore(binary, ['app', 'list'], LIST_TIMEOUT));
      const rows: Array<{ application: string; environment: string; services: string[] }> = [];
      for (const application of applications) {
        const inventory = parseDeploymentInventory(await runCore(binary, ['app', 'inventory', application], LIST_TIMEOUT));
        const hostIds = Object.entries(inventory.hostAliases).filter(([, alias]) => alias === this.host.alias).map(([id]) => id);
        for (const environment of inventory.environments) {
          const ids = environment.hosts.filter((id) => hostIds.includes(id));
          if (ids.length === 0) {
            continue;
          }
          const services = inventory.services.filter((service) => service.hosts.some((id) => ids.includes(id))).map((service) => service.name);
          rows.push({ application, environment: environment.name, services });
        }
      }
      this.post('deployments', rows);
    } catch (error) {
      this.post('error', error instanceof Error ? clean(error.message) : 'Could not load applications');
    }
  }
}
