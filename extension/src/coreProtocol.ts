// Pure helpers shared by the deployment webview and its tests. Nothing here
// imports `vscode`: it validates input before it reaches the core CLI and
// validates core output before it reaches the webview.

const identifierPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const aliasPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const digestPattern = /^sha256:[a-f0-9]{64}$/;
const backupPattern = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/;

export interface PlanRequest {
  application: string;
  environment: string;
  services: string[];
  allowStateful: string[];
  allowBindMounts: string[];
  allowPublishedPorts: string[];
  backupReference: string;
}

export interface SecretRequest {
  operation: 'bind' | 'rotate';
  application: string;
  environment: string;
  host: string;
  service: string;
  name: string;
}

export interface RiskFinding {
  code: string;
  severity: string;
  service?: string;
}

export interface ServiceImpact {
  service: string;
  target: string;
  overrides: string[];
  volumes: string[];
  published_ports: string[];
  secrets: string[];
  consequences: string[];
}

export interface PlanSummary {
  digest: string;
  application: string;
  environment: string;
  selected: string[];
  riskLevel: string;
  findings: RiskFinding[];
  diffStatus: string;
  changes: string[];
  targets: string[];
  secrets: string[];
  preflighted: boolean;
  overrides?: {
    stateful_services?: string[];
    bind_mount_services?: string[];
    published_port_services?: string[];
    backup_reference?: string;
  };
  impact: ServiceImpact[];
}

export interface ReleaseEvent {
  type: string;
  status: string;
  occurred_at: string;
  service?: string;
  target?: string;
}

export interface ReleaseStatus {
  digest: string;
  phase: string;
  riskLevel: string;
  approval: { state: string; actor?: string; expires_at?: string };
  events: ReleaseEvent[];
}

export interface SecretBindingRow {
  host: string;
  service: string;
  name: string;
  version: string;
  status: string;
}

export function isIdentifier(value: unknown): value is string {
  return typeof value === 'string' && identifierPattern.test(value);
}

export function isDigest(value: unknown): value is string {
  return typeof value === 'string' && digestPattern.test(value);
}

function identifierList(values: unknown, label: string): string[] {
  if (!Array.isArray(values)) {
    throw new Error(`${label} must be a list`);
  }
  const unique = [...new Set(values.map((value) => (typeof value === 'string' ? value.trim() : value)))];
  for (const value of unique) {
    if (!isIdentifier(value)) {
      throw new Error(`${label} contains an invalid service name`);
    }
  }
  return unique as string[];
}

export function parsePlanRequest(message: Record<string, unknown>): PlanRequest {
  if (!isIdentifier(message.application) || !isIdentifier(message.environment)) {
    throw new Error('Choose an application and environment.');
  }
  const services = identifierList(message.services, 'Services');
  if (services.length === 0) {
    throw new Error('Select at least one service.');
  }
  const request: PlanRequest = {
    application: message.application,
    environment: message.environment,
    services,
    allowStateful: identifierList(message.allowStateful ?? [], 'Stateful overrides'),
    allowBindMounts: identifierList(message.allowBindMounts ?? [], 'Bind-mount overrides'),
    allowPublishedPorts: identifierList(message.allowPublishedPorts ?? [], 'Port overrides'),
    backupReference: typeof message.backupReference === 'string' ? message.backupReference.trim() : '',
  };
  for (const service of [...request.allowStateful, ...request.allowBindMounts, ...request.allowPublishedPorts]) {
    if (!services.includes(service)) {
      throw new Error(`Override for ${service} requires the service to be selected.`);
    }
  }
  if (request.allowStateful.length > 0 && !backupPattern.test(request.backupReference)) {
    throw new Error('A stateful override requires a backup reference (letters, digits and ._:/@+-).');
  }
  if (request.allowStateful.length === 0) {
    request.backupReference = '';
  }
  return request;
}

export function planArgs(request: PlanRequest): string[] {
  const args = ['app', 'plan', request.application, request.environment, request.services.join(',')];
  if (request.allowStateful.length > 0) {
    args.push('--allow-stateful', request.allowStateful.join(','), '--backup-ref', request.backupReference);
  }
  if (request.allowBindMounts.length > 0) {
    args.push('--allow-bind-mounts', request.allowBindMounts.join(','));
  }
  if (request.allowPublishedPorts.length > 0) {
    args.push('--allow-published-ports', request.allowPublishedPorts.join(','));
  }
  return args;
}

export function parseSecretRequest(message: Record<string, unknown>): SecretRequest {
  if (message.operation !== 'bind' && message.operation !== 'rotate') {
    throw new Error('Unknown secret operation.');
  }
  if (!isIdentifier(message.application) || !isIdentifier(message.environment)
    || !isIdentifier(message.service) || !isIdentifier(message.name)
    || typeof message.host !== 'string' || !aliasPattern.test(message.host)) {
    throw new Error('Secret scope is invalid.');
  }
  return {
    operation: message.operation,
    application: message.application,
    environment: message.environment,
    host: message.host,
    service: message.service,
    name: message.name,
  };
}

export function secretArgs(request: SecretRequest): string[] {
  return [
    'secret', request.operation,
    '-application', request.application,
    '-environment', request.environment,
    '-host', request.host,
    '-service', request.service,
    '-name', request.name,
  ];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string').map((item) => clean(item)) : [];
}

export function clean(value: string, limit = 300): string {
  return value.replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/g, ' ').slice(0, limit);
}

function parseJSON(output: string, label: string): unknown {
  try {
    return JSON.parse(output);
  } catch {
    throw new Error(`The core returned invalid ${label} JSON.`);
  }
}

export function parsePlan(output: string): PlanSummary {
  const value = parseJSON(output, 'plan');
  if (!isRecord(value) || !isDigest(value.digest) || typeof value.application !== 'string'
    || typeof value.environment !== 'string' || !isRecord(value.risk) || typeof value.risk.level !== 'string') {
    throw new Error('The core returned an invalid release plan.');
  }
  const findings = Array.isArray(value.risk.findings)
    ? value.risk.findings.filter(isRecord).map((finding) => ({
      code: clean(String(finding.code ?? '')),
      severity: clean(String(finding.severity ?? '')),
      service: typeof finding.service === 'string' ? clean(finding.service) : undefined,
    }))
    : [];
  const diff = isRecord(value.diff) ? value.diff : {};
  const changes = Array.isArray(diff.changes)
    ? diff.changes.filter(isRecord).map((change) => {
      const fields = stringArray(change.fields);
      return clean(`${String(change.action ?? '')} ${String(change.resource ?? '')}${fields.length ? ` (${fields.join(', ')})` : ''}`);
    })
    : [];
  const targets = Array.isArray(value.targets)
    ? value.targets.filter(isRecord).map((target) => clean(`${String(target.id ?? '')} → ${String(target.ssh_alias ?? '')}`))
    : [];
  const secrets = Array.isArray(value.secrets)
    ? value.secrets.filter(isRecord).map((secret) => clean(`${String(secret.service ?? '')}/${String(secret.name ?? '')}@${String(secret.version ?? '')} on ${String(secret.target ?? '')}`))
    : [];
  const impact = Array.isArray(value.impact)
    ? value.impact.filter(isRecord).map((item): ServiceImpact => ({
      service: clean(String(item.service ?? '')),
      target: clean(String(item.target ?? '')),
      overrides: stringArray(item.overrides),
      volumes: stringArray(item.volumes),
      published_ports: stringArray(item.published_ports),
      secrets: stringArray(item.secrets),
      consequences: stringArray(item.consequences),
    }))
    : [];
  let overrides: PlanSummary['overrides'];
  if (isRecord(value.overrides)) {
    overrides = {
      stateful_services: stringArray(value.overrides.stateful_services),
      bind_mount_services: stringArray(value.overrides.bind_mount_services),
      published_port_services: stringArray(value.overrides.published_port_services),
      backup_reference: typeof value.overrides.backup_reference === 'string' ? clean(value.overrides.backup_reference) : undefined,
    };
  }
  return {
    digest: value.digest,
    application: clean(value.application),
    environment: clean(value.environment),
    selected: stringArray(value.selected_services),
    riskLevel: clean(value.risk.level),
    findings,
    diffStatus: typeof diff.status === 'string' ? clean(diff.status) : 'unknown',
    changes,
    targets,
    secrets,
    preflighted: Array.isArray(value.preflight) && value.preflight.length > 0,
    overrides,
    impact,
  };
}

export function parseStatus(output: string): ReleaseStatus {
  const value = parseJSON(output, 'status');
  if (!isRecord(value) || !isDigest(value.digest) || typeof value.phase !== 'string' || !isRecord(value.approval)) {
    throw new Error('The core returned an invalid release status.');
  }
  const events = Array.isArray(value.events)
    ? value.events.filter(isRecord).slice(-200).map((event) => ({
      type: clean(String(event.type ?? '')),
      status: clean(String(event.status ?? '')),
      occurred_at: clean(String(event.occurred_at ?? '')),
      service: typeof event.service === 'string' ? clean(event.service) : undefined,
      target: typeof event.target === 'string' ? clean(event.target) : undefined,
    }))
    : [];
  return {
    digest: value.digest,
    phase: clean(value.phase),
    riskLevel: typeof value.risk_level === 'string' ? clean(value.risk_level) : 'unknown',
    approval: {
      state: typeof value.approval.state === 'string' ? clean(value.approval.state) : 'unknown',
      actor: typeof value.approval.actor === 'string' ? clean(value.approval.actor) : undefined,
      expires_at: typeof value.approval.expires_at === 'string' ? clean(value.approval.expires_at) : undefined,
    },
    events,
  };
}

export function parseSecretBindings(output: string): SecretBindingRow[] {
  const value = parseJSON(output, 'secret binding');
  if (!Array.isArray(value)) {
    throw new Error('The core returned invalid secret bindings.');
  }
  return value.filter(isRecord).map((row) => ({
    host: clean(String(row.host ?? '')),
    service: clean(String(row.service ?? '')),
    name: clean(String(row.name ?? '')),
    version: clean(String(row.version ?? '')),
    status: clean(String(row.status ?? '')),
  }));
}

/** Phases after which polling for progress can stop. */
export function isTerminalPhase(phase: string): boolean {
  return ['succeeded', 'failed', 'partial', 'denied'].includes(phase);
}

export interface DeploymentInventory {
  environments: Array<{ name: string; protected: boolean; hosts: string[] }>;
  services: Array<{
    name: string;
    role: string;
    hosts: string[];
    dependencies: string[];
    secrets: string[];
    stateful: boolean;
  }>;
  hostAliases: Record<string, string>;
}

export function parseDeploymentInventory(output: string): DeploymentInventory {
  const value = parseJSON(output, 'inventory');
  if (!isRecord(value) || !Array.isArray(value.environments) || !Array.isArray(value.services)) {
    throw new Error('The core returned an invalid application inventory.');
  }
  const hostAliases: Record<string, string> = {};
  if (isRecord(value.host_aliases)) {
    for (const [id, alias] of Object.entries(value.host_aliases)) {
      if (isIdentifier(id) && typeof alias === 'string' && aliasPattern.test(alias)) {
        hostAliases[id] = alias;
      }
    }
  }
  return {
    environments: value.environments.filter(isRecord)
      .filter((environment) => isIdentifier(environment.name))
      .map((environment) => ({
        name: environment.name as string,
        protected: environment.protected === true,
        hosts: stringArray(environment.hosts).filter(isIdentifier),
      })),
    services: value.services.filter(isRecord)
      .filter((service) => isIdentifier(service.name))
      .map((service) => ({
        name: service.name as string,
        role: typeof service.role === 'string' ? clean(service.role, 60) : '',
        hosts: stringArray(service.hosts).filter(isIdentifier),
        dependencies: stringArray(service.dependencies).filter(isIdentifier),
        secrets: Array.isArray(service.secret_bindings)
          ? service.secret_bindings.filter(isRecord).map((binding) => binding.name).filter(isIdentifier)
          : [],
        stateful: service.stateful === true || service.managed === true,
      })),
    hostAliases,
  };
}

export function parseApplicationList(output: string): string[] {
  return output.split(/\r?\n/).filter(Boolean).map((row) => row.split('\t')[0]).filter(isIdentifier);
}

export interface HostRow {
  alias: string;
  environment: string;
  endpoint: string;
}

export function parseHostList(output: string): HostRow[] {
  const value = parseJSON(output, 'host list');
  if (!Array.isArray(value)) {
    throw new Error('The core returned an invalid host list.');
  }
  return value.filter(isRecord)
    .filter((row) => typeof row.alias === 'string' && aliasPattern.test(row.alias))
    .map((row) => ({
      alias: row.alias as string,
      environment: clean(String(row.environment ?? ''), 64),
      endpoint: clean(`${String(row.user ?? '')}@${String(row.host ?? '')}:${Number(row.port) || 22}`, 200),
    }));
}

export interface ReleaseSummary {
  digest: string;
  environment: string;
  createdAt: string;
  riskLevel: string;
  services: string[];
  overrides: boolean;
  phase: string;
  lastEventAt?: string;
}

export function parseReleaseList(output: string): ReleaseSummary[] {
  const value = parseJSON(output, 'release history');
  if (!Array.isArray(value)) {
    throw new Error('The core returned an invalid release history.');
  }
  return value.filter(isRecord)
    .filter((row) => isDigest(row.digest) && isIdentifier(row.environment))
    .slice(0, 100)
    .map((row) => ({
      digest: row.digest as string,
      environment: row.environment as string,
      createdAt: clean(String(row.created_at ?? ''), 40),
      riskLevel: clean(String(row.risk_level ?? 'unknown'), 20),
      services: stringArray(row.services).filter(isIdentifier),
      overrides: row.overrides === true,
      phase: clean(String(row.phase ?? 'unknown'), 32),
      lastEventAt: typeof row.last_event_at === 'string' ? clean(row.last_event_at, 40) : undefined,
    }));
}

export type Tone = 'ok' | 'error' | 'warn' | 'progress' | 'idle';

/** Presentation of a release phase shared by the tree and the panels. */
export function phaseTone(phase: string): Tone {
  switch (phase) {
    case 'succeeded':
      return 'ok';
    case 'failed':
    case 'denied':
      return 'error';
    case 'partial':
    case 'approval_expired':
      return 'warn';
    case 'executing':
    case 'approved':
      return 'progress';
    default:
      return 'idle';
  }
}

export function phaseLabel(phase: string): string {
  return ({
    planned: 'planned',
    preflighted: 'preflighted',
    approved: 'approved, ready to deploy',
    approval_expired: 'approval expired',
    executing: 'deploying',
    succeeded: 'deployed',
    failed: 'failed',
    partial: 'partially applied',
    denied: 'denied',
  } as Record<string, string>)[phase] ?? phase;
}

export interface DiskUsage {
  filesystem: string;
  mount: string;
  sizeKb: number;
  usedKb: number;
  availableKb: number;
  usedPercent: number;
}

/** Parses the fixed `df -Pk /` output collected by the core. */
export function parseDiskUsage(raw: string): DiskUsage | undefined {
  const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  for (const line of lines.slice(1).reverse()) {
    const fields = line.split(/\s+/);
    if (fields.length < 6) {
      continue;
    }
    const [filesystem, size, used, available, capacity] = fields;
    const sizeKb = Number(size), usedKb = Number(used), availableKb = Number(available);
    const percent = Number(capacity.replace(/%$/, ''));
    if (![sizeKb, usedKb, availableKb, percent].every(Number.isFinite) || sizeKb <= 0 || percent < 0 || percent > 100) {
      continue;
    }
    return {
      filesystem: clean(filesystem, 120), mount: clean(fields.slice(5).join(' '), 120),
      sizeKb, usedKb, availableKb, usedPercent: percent,
    };
  }
  return undefined;
}

export interface ComposeStackHealth {
  name: string;
  status: string;
  configFiles: string;
  running: number;
  stopped: number;
  tone: Tone;
}

export interface HostHealth {
  status: string;
  system: string;
  uptime: string;
  disk?: DiskUsage;
  diskRaw: string;
  systemd: string;
  systemdTone: Tone;
  dockerAvailable: boolean;
  composeVersion: string;
  stacks: ComposeStackHealth[];
  warning?: string;
}

function stackCounts(status: string): { running: number; stopped: number } {
  let running = 0, stopped = 0;
  for (const match of status.matchAll(/([a-z]+)\((\d+)\)/gi)) {
    const count = Number(match[2]);
    if (match[1].toLowerCase() === 'running') {
      running += count;
    } else {
      stopped += count;
    }
  }
  return { running, stopped };
}

export function parseHealth(output: string): HostHealth {
  const value = parseJSON(output, 'host health');
  if (!isRecord(value) || typeof value.status !== 'string') {
    throw new Error('The core returned an invalid host health report.');
  }
  const text = (key: string, limit = 300): string => (typeof value[key] === 'string' ? clean(value[key] as string, limit) : '');
  const diskRaw = typeof value.disk === 'string' ? value.disk.slice(0, 4096) : '';
  const systemd = text('systemd', 60);
  const stacks = Array.isArray(value.compose_stacks)
    ? value.compose_stacks.filter(isRecord).slice(0, 64).map((stack): ComposeStackHealth => {
      const status = clean(String(stack.status ?? ''), 128);
      const counts = stackCounts(status);
      return {
        name: clean(String(stack.name ?? ''), 128),
        status,
        configFiles: clean(String(stack.config_files ?? ''), 256),
        ...counts,
        tone: counts.stopped > 0 ? (counts.running > 0 ? 'warn' : 'error') : counts.running > 0 ? 'ok' : 'idle',
      };
    })
    : [];
  return {
    status: clean(value.status, 20),
    system: text('system'),
    uptime: text('uptime', 120),
    disk: parseDiskUsage(diskRaw),
    diskRaw: clean(diskRaw.replace(/\n/g, ' '), 400),
    systemd,
    systemdTone: systemd === 'running' ? 'ok' : systemd === 'degraded' ? 'warn' : systemd ? 'error' : 'idle',
    dockerAvailable: value.docker_available === true,
    composeVersion: text('compose_version', 60),
    stacks,
    warning: typeof value.warning === 'string' ? clean(value.warning) : undefined,
  };
}
