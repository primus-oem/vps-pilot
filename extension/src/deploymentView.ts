import * as vscode from 'vscode';
import { execCore, runCore } from './coreClient';
import {
  clean,
  isDigest,
  isIdentifier,
  isTerminalPhase,
  parseApplicationList,
  parseDeploymentInventory,
  parsePlan,
  parsePlanRequest,
  parseReleaseList,
  parseSecretBindings,
  parseSecretRequest,
  parseStatus,
  planArgs,
  secretArgs,
} from './coreProtocol';
import { webviewHtml, webviewOptions } from './webviewHtml';

const PLAN_TIMEOUT = 30_000;
const PREFLIGHT_TIMEOUT = 6 * 60_000;
const DEPLOY_TIMEOUT = 45 * 60_000;
const APPROVAL_WAIT = 10 * 60_000;

export interface DeploymentContext {
  application?: string;
  environment?: string;
  digest?: string;
}

export interface DeploymentDeps {
  extensionUri: vscode.Uri;
  binary: () => string;
  /** Called after anything that changes local state (plans, approvals, secrets). */
  onDidChangeState: () => void;
}

let current: { panel: vscode.WebviewPanel; controller: DeploymentController } | undefined;

/**
 * The deployment panel drives the core CLI. It never approves anything
 * itself: approval and secret intake run in an integrated terminal, where the
 * core reads the confirmation or the hidden secret value from a real TTY.
 * There is one panel; opening it again focuses it on the given context.
 */
export function openDeploymentPanel(deps: DeploymentDeps, context: DeploymentContext = {}): void {
  if (current) {
    current.panel.reveal();
    current.controller.focus(context);
    return;
  }
  const panel = vscode.window.createWebviewPanel(
    'vpsPilotDeployment', 'VPS Pilot: Deploy', vscode.ViewColumn.Active, webviewOptions(deps.extensionUri),
  );
  panel.iconPath = new vscode.ThemeIcon('rocket');
  const controller = new DeploymentController(panel, deps, context);
  current = { panel, controller };
  panel.webview.html = webviewHtml(panel.webview, deps.extensionUri, 'VPS Pilot: Deploy', 'deployment.js');
  panel.onDidDispose(() => {
    controller.dispose();
    current = undefined;
  });
}

/** Opens a terminal that runs secret provisioning with hidden input. */
export function openSecretTerminal(binaryPath: string, args: string[]): vscode.Terminal {
  const terminal = vscode.window.createTerminal({
    name: 'VPS Pilot: secret',
    shellPath: binaryPath,
    shellArgs: args,
    isTransient: true,
  });
  terminal.show();
  return terminal;
}

class DeploymentController {
  private busy = false;
  private pollTimer: NodeJS.Timeout | undefined;
  private readonly disposables: vscode.Disposable[] = [];
  private readonly terminals = new Map<vscode.Terminal, () => void>();

  private ready = false;

  constructor(private readonly panel: vscode.WebviewPanel, private readonly deps: DeploymentDeps, private pending: DeploymentContext) {
    this.disposables.push(
      panel.webview.onDidReceiveMessage((message: unknown) => { void this.handle(message); }),
      vscode.window.onDidCloseTerminal((terminal) => {
        const onClose = this.terminals.get(terminal);
        if (onClose) {
          this.terminals.delete(terminal);
          onClose();
        }
      }),
    );
  }

  private get binary(): string {
    return this.deps.binary();
  }

  focus(context: DeploymentContext): void {
    if (!this.ready) {
      this.pending = context;
      return;
    }
    this.sendContext(context);
  }

  private sendContext(context: DeploymentContext): void {
    const value: DeploymentContext = {};
    if (isIdentifier(context.application)) {
      value.application = context.application;
    }
    if (isIdentifier(context.environment)) {
      value.environment = context.environment;
    }
    if (isDigest(context.digest)) {
      value.digest = context.digest;
    }
    if (value.application || value.digest) {
      this.post('context', value);
    }
  }

  private disposed = false;

  dispose(): void {
    this.disposed = true;
    this.stopPolling();
    for (const disposable of this.disposables) {
      disposable.dispose();
    }
  }

  private post(command: string, value: unknown): void {
    // Long operations (preflight, deploy) can finish after the panel was closed.
    if (!this.disposed) {
      void this.panel.webview.postMessage({ command, value });
    }
  }

  private async handle(message: unknown): Promise<void> {
    if (!isRecord(message) || typeof message.command !== 'string') {
      return;
    }
    try {
      switch (message.command) {
        case 'ready':
          await this.loadApplications();
          this.ready = true;
          this.sendContext(this.pending);
          this.pending = {};
          return;
        case 'refresh':
          return await this.loadApplications();
        case 'loadReleases':
          return await this.loadReleases(message.application, message.environment);
        case 'openRelease':
          return await this.openRelease(message.digest);
        case 'selectApplication':
          return await this.loadInventory(message.application);
        case 'loadSecrets':
          return await this.loadSecrets(message.application, message.environment);
        case 'plan':
          return await this.exclusive('Creating plan…', () => this.plan(message));
        case 'preflight':
          return await this.exclusive('Running read-only preflight on the target hosts…', () => this.preflight(message.digest));
        case 'approve':
          return this.approve(message.digest);
        case 'deploy':
          return await this.deploy(message.digest, message.riskLevel);
        case 'reconcile':
          return await this.exclusive('Reconciling against the hosts…', () => this.reconcile(message.digest));
        case 'status':
          await this.refreshStatus(message.digest);
          return;
        case 'secret':
          return this.provisionSecret(message);
        default:
          return;
      }
    } catch (error) {
      this.post('error', errorText(error));
    }
  }

  private async exclusive(label: string, action: () => Promise<void>): Promise<void> {
    if (this.busy) {
      this.post('error', 'Another operation is still running.');
      return;
    }
    this.busy = true;
    this.post('busy', label);
    try {
      await action();
    } finally {
      this.busy = false;
      this.post('busy', '');
    }
  }

  private async loadApplications(): Promise<void> {
    const output = await runCore(this.binary, ['app', 'list'], PLAN_TIMEOUT);
    this.post('applications', parseApplicationList(output));
  }

  private async loadInventory(application: unknown): Promise<void> {
    if (!isIdentifier(application)) {
      throw new Error('Choose an application.');
    }
    const output = await runCore(this.binary, ['app', 'inventory', application], PLAN_TIMEOUT);
    this.post('inventory', { application, inventory: parseDeploymentInventory(output) });
  }

  private async loadSecrets(application: unknown, environment: unknown): Promise<void> {
    if (!isIdentifier(application) || !isIdentifier(environment)) {
      return;
    }
    const output = await runCore(this.binary, ['secret', 'list', '-application', application, '-environment', environment], PLAN_TIMEOUT);
    this.post('secrets', parseSecretBindings(output));
  }

  private async loadReleases(application: unknown, environment: unknown): Promise<void> {
    if (!isIdentifier(application) || !isIdentifier(environment)) {
      return;
    }
    const output = await runCore(this.binary, ['app', 'releases', application, '-environment', environment, '-limit', '20'], PLAN_TIMEOUT);
    this.post('releases', { application, environment, releases: parseReleaseList(output) });
  }

  private async openRelease(digest: unknown): Promise<void> {
    if (!isDigest(digest)) {
      throw new Error('Unknown release.');
    }
    const plan = parsePlan(await runCore(this.binary, ['app', 'show', digest], PLAN_TIMEOUT));
    this.post('plan', plan);
    await this.refreshStatus(plan.digest);
  }

  private async plan(message: Record<string, unknown>): Promise<void> {
    const request = parsePlanRequest(message);
    const output = await runCore(this.binary, planArgs(request), PLAN_TIMEOUT);
    const plan = parsePlan(output);
    this.post('plan', plan);
    this.deps.onDidChangeState();
    await this.refreshStatus(plan.digest);
  }

  private async preflight(digest: unknown): Promise<void> {
    if (!isDigest(digest)) {
      throw new Error('Create a plan first.');
    }
    const output = await runCore(this.binary, ['app', 'preflight', digest], PREFLIGHT_TIMEOUT);
    const plan = parsePlan(output);
    this.post('plan', plan);
    this.deps.onDidChangeState();
    await this.refreshStatus(plan.digest);
  }

  private approve(digest: unknown): void {
    if (!isDigest(digest)) {
      throw new Error('Run preflight before approval.');
    }
    const terminal = vscode.window.createTerminal({
      name: 'VPS Pilot: approve',
      shellPath: this.binary,
      shellArgs: ['app', 'approve', digest],
      isTransient: true,
    });
    terminal.show();
    this.post('info', 'Review the plan in the terminal and type the confirmation phrase there. This panel never approves on your behalf.');
    const started = Date.now();
    this.startPolling(digest, (status) => status.approval.state === 'active' || Date.now() - started > APPROVAL_WAIT);
    this.terminals.set(terminal, () => {
      this.stopPolling();
      this.deps.onDidChangeState();
      void this.refreshStatus(digest).catch((error: unknown) => this.post('error', errorText(error)));
    });
  }

  private async deploy(digest: unknown, riskLevel: unknown): Promise<void> {
    if (!isDigest(digest)) {
      throw new Error('Approve a preflighted plan first.');
    }
    const status = parseStatus(await runCore(this.binary, ['app', 'status', digest], PLAN_TIMEOUT));
    if (status.approval.state !== 'active') {
      throw new Error('The plan has no active approval. Approve it in the terminal first.');
    }
    const critical = riskLevel === 'critical' || status.riskLevel === 'critical';
    const choice = await vscode.window.showWarningMessage(
      critical
        ? 'Deploy a HIGH-RISK plan that overrides the base policy? Data and schema changes are not rolled back automatically.'
        : 'Deploy the approved plan to the target hosts?',
      { modal: true, detail: `Plan ${digest.slice(7, 19)} · approval expires ${status.approval.expires_at ?? 'soon'}` },
      'Deploy',
    );
    if (choice !== 'Deploy') {
      return;
    }
    await this.exclusive('Deploying…', async () => {
      this.startPolling(digest, () => false, 1500);
      try {
        const result = await execCore(this.binary, ['app', 'deploy', digest], DEPLOY_TIMEOUT);
        this.post('result', { ok: result.ok, output: summarizeResult(result.stdout), error: result.ok ? '' : result.stderr });
      } finally {
        this.stopPolling();
        this.deps.onDidChangeState();
        await this.refreshStatus(digest);
      }
    });
  }

  private async reconcile(digest: unknown): Promise<void> {
    if (!isDigest(digest)) {
      throw new Error('Create a plan first.');
    }
    const result = await execCore(this.binary, ['app', 'reconcile', digest], PREFLIGHT_TIMEOUT);
    this.post('result', { ok: result.ok, output: summarizeResult(result.stdout), error: result.ok ? '' : result.stderr });
    await this.refreshStatus(digest);
  }

  private provisionSecret(message: Record<string, unknown>): void {
    const request = parseSecretRequest(message);
    const terminal = openSecretTerminal(this.binary, secretArgs(request));
    this.post('info', `Enter the value for ${request.name} in the terminal. It is sent to the host over SFTP and never passes through this panel.`);
    this.terminals.set(terminal, () => {
      this.deps.onDidChangeState();
      void this.loadSecrets(request.application, request.environment).catch((error: unknown) => this.post('error', errorText(error)));
    });
  }

  private async refreshStatus(digest: unknown): Promise<ReturnType<typeof parseStatus> | undefined> {
    if (!isDigest(digest)) {
      return undefined;
    }
    const status = parseStatus(await runCore(this.binary, ['app', 'status', digest], PLAN_TIMEOUT));
    this.post('status', status);
    return status;
  }

  private startPolling(digest: string, done: (status: ReturnType<typeof parseStatus>) => boolean, intervalMs = 2000): void {
    this.stopPolling();
    const tick = async (): Promise<void> => {
      try {
        const status = await this.refreshStatus(digest);
        if (status && (done(status) || (isTerminalPhase(status.phase) && !this.busy))) {
          this.stopPolling();
        }
      } catch (error) {
        this.post('error', errorText(error));
        this.stopPolling();
      }
    };
    this.pollTimer = setInterval(() => { void tick(); }, intervalMs);
  }

  private stopPolling(): void {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = undefined;
    }
  }
}

function summarizeResult(stdout: string): string {
  try {
    const value: unknown = JSON.parse(stdout);
    if (!isRecord(value)) {
      return '';
    }
    const parts = [`status: ${clean(String(value.status ?? 'unknown'))}`];
    for (const key of ['applied_services', 'attempted_services', 'observed_services', 'divergences']) {
      const list = value[key];
      if (Array.isArray(list) && list.length > 0) {
        parts.push(`${key.replace('_', ' ')}: ${list.map((item) => clean(String(item), 120)).join(', ')}`);
      }
    }
    return parts.join('\n');
  } catch {
    return '';
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorText(error: unknown): string {
  return error instanceof Error ? clean(error.message) : 'Unknown error';
}
