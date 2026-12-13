// Renders the real webview scripts from media/ in a DOM and drives them with
// the same messages the extension host sends. Checks the workflow state
// machine, the intents sent back, and that hostile text is never parsed as HTML.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, test } from 'node:test';
import { JSDOM } from 'jsdom';

const media = join(__dirname, '..', '..', 'media');
const digest = `sha256:${'a'.repeat(64)}`;
const evil = '<img src=x onerror="globalThis.pwned=1">';

interface Harness {
  window: JSDOM['window'];
  document: Document;
  sent: Array<Record<string, unknown>>;
  post: (command: string, value?: unknown) => void;
  last: (command: string) => Record<string, unknown> | undefined;
}

const windows: Array<JSDOM['window']> = [];
// Panels run timers (approval countdown); closing the window stops them.
afterEach(() => { windows.splice(0).forEach((window) => window.close()); });

function load(script: string, saved?: unknown): Harness {
  const dom = new JSDOM('<!doctype html><body><div id="app"></div></body>', { runScripts: 'outside-only', pretendToBeVisual: true });
  const window = dom.window;
  windows.push(window);
  const sent: Array<Record<string, unknown>> = [];
  let state = saved;
  Object.assign(window, {
    acquireVsCodeApi: () => ({
      // postMessage structurally clones; the JSON copy also leaves the DOM realm.
      postMessage: (message: Record<string, unknown>) => sent.push(JSON.parse(JSON.stringify(message)) as Record<string, unknown>),
      getState: () => state,
      setState: (value: unknown) => { state = value; },
    }),
  });
  window.eval(readFileSync(join(media, 'common.js'), 'utf8'));
  window.eval(readFileSync(join(media, script), 'utf8'));
  return {
    window,
    document: window.document,
    sent,
    post: (command, value) => window.dispatchEvent(new window.MessageEvent('message', { data: { command, value } })),
    last: (command) => [...sent].reverse().find((message) => message.command === command),
  };
}

function assertNoInjection(h: Harness): void {
  assert.equal(h.document.querySelectorAll('img').length, 0, 'hostile text must not become markup');
  assert.equal((h.window as unknown as { pwned?: number }).pwned, undefined);
}

const inventory = {
  environments: [{ name: 'staging', protected: false, hosts: ['h1'] }, { name: 'prod', protected: true, hosts: ['h2'] }],
  services: [
    { name: 'db', role: 'database', hosts: ['h1', 'h2'], dependencies: [], secrets: [], stateful: true },
    { name: 'api', role: evil, hosts: ['h1'], dependencies: ['db'], secrets: ['DB_PASSWORD'], stateful: false },
    { name: 'web', role: 'frontend', hosts: ['h1'], dependencies: ['api'], secrets: [], stateful: false },
    { name: 'cron', role: 'job', hosts: ['h2'], dependencies: [], secrets: [], stateful: false },
  ],
  hostAliases: { h1: 'stage-1', h2: 'prod-1' },
};

const basePlan = {
  digest, application: 'shop', environment: 'staging', selected: ['api', 'db', 'web'], riskLevel: 'critical',
  findings: [{ code: 'policy_override_stateful', severity: 'critical', service: 'db' }, { code: evil, severity: 'low' }],
  diffStatus: 'changed', changes: ['added service:api', 'rotated secret:api/DB_PASSWORD@staging'], targets: ['staging → stage-1'],
  secrets: ['api/DB_PASSWORD@v1 on staging'], preflighted: false,
  overrides: { stateful_services: ['db'], bind_mount_services: [], published_port_services: [], backup_reference: 'snap-1' },
  impact: [],
};

function card(h: Harness, name: string): HTMLElement {
  const found = [...h.document.querySelectorAll<HTMLElement>('.service')].find((node) => node.querySelector('.name')?.textContent === name);
  assert.ok(found, `service card ${name}`);
  return found;
}

function primary(h: Harness): HTMLButtonElement {
  return h.document.querySelector<HTMLButtonElement>('.actionbar button:last-child')!;
}

function openShop(): Harness {
  const h = load('deployment.js');
  assert.equal(h.sent[0].command, 'ready');
  h.post('applications', ['shop']);
  h.post('context', { application: 'shop', environment: 'staging' });
  h.post('inventory', { application: 'shop', inventory });
  h.post('secrets', []);
  return h;
}

test('deployment panel renders services, graph and secret status for the environment', () => {
  const h = openShop();
  assert.ok(h.last('loadSecrets')?.environment === 'staging');
  assert.ok(h.last('loadReleases'));
  assert.equal(h.document.querySelectorAll('.service').length, 4);
  assert.ok(card(h, 'cron').classList.contains('disabled'), 'service outside the environment is disabled');
  assert.equal(h.document.querySelectorAll('.graph .node').length, 4);
  assert.equal(h.document.querySelectorAll('.graph .edge').length, 2);
  assert.match(h.document.body.textContent ?? '', /1 secret missing/);
  assert.equal(h.document.querySelector('.stepper li.current .name')?.textContent, 'Select');
  assertNoInjection(h);
});

test('selection, dependencies and a stateful override produce the exact plan request', () => {
  const h = openShop();
  card(h, 'web').click();
  h.document.querySelector<HTMLButtonElement>('[title^="Also select"]')!.click();
  assert.equal(h.document.querySelectorAll('.service.selected').length, 3);
  const stateful = [...card(h, 'db').querySelectorAll('.overrides label')].find((label) => /stateful/.test(label.textContent ?? ''))!.querySelector('input')!;
  stateful.checked = true;
  stateful.dispatchEvent(new h.window.Event('change'));
  const backup = h.document.querySelector<HTMLInputElement>('input[placeholder^="e.g. pg"]')!;
  assert.equal(backup.closest('.hidden'), null, 'backup reference appears for a stateful override');
  backup.value = 'snap-1';
  backup.dispatchEvent(new h.window.Event('input'));
  assert.equal(primary(h).textContent, 'Create plan');
  primary(h).click();
  const request = h.last('plan')!;
  assert.deepEqual([...(request.services as string[])].sort(), ['api', 'db', 'web']);
  assert.deepEqual(request.allowStateful, ['db']);
  assert.equal(request.backupReference, 'snap-1');
});

test('the action bar follows plan → preflight → approve → deploy and never approves itself', () => {
  const h = openShop();
  h.post('busy', 'Creating plan…');
  assert.ok(primary(h).disabled, 'actions are disabled while busy');
  h.post('busy', '');
  h.post('plan', basePlan);
  h.post('status', { digest, phase: 'planned', riskLevel: 'critical', approval: { state: 'none' }, events: [] });
  assert.equal(primary(h).textContent, 'Run preflight');
  assert.equal(h.document.querySelector('.stepper li.current .name')?.textContent, 'Preflight');
  assert.match(h.document.body.textContent ?? '', /overrides the base deployment policy/);
  primary(h).click();
  assert.equal(h.sent.at(-1)?.command, 'preflight');

  h.post('plan', { ...basePlan, preflighted: true, impact: [{ service: 'db', target: 'staging', overrides: ['stateful'], volumes: ['volume pgdata → /var/lib/postgresql/data'], published_ports: [], secrets: [], consequences: ['Data is not rolled back automatically.'] }] });
  h.post('status', { digest, phase: 'preflighted', riskLevel: 'critical', approval: { state: 'none' }, events: [] });
  assert.equal(primary(h).textContent, 'Approve in terminal…');
  assert.match(h.document.body.textContent ?? '', /pgdata/);
  primary(h).click();
  assert.equal(h.sent.at(-1)?.command, 'approve');
  assert.equal(h.sent.filter((message) => message.command === 'deploy').length, 0);

  const expires = new Date(Date.now() + 240_000).toISOString();
  h.post('status', { digest, phase: 'approved', riskLevel: 'critical', approval: { state: 'active', expires_at: expires }, events: [{ type: 'approval.created', status: 'ok', occurred_at: new Date().toISOString() }] });
  assert.equal(primary(h).textContent, 'Deploy high-risk plan');
  assert.equal(primary(h).className, 'danger');
  assert.match(h.document.querySelector('.actionbar')?.textContent ?? '', /approval expires in \d:\d\d/);
  primary(h).click();
  assert.deepEqual(h.sent.at(-1), { command: 'deploy', digest, riskLevel: 'critical' });
  assertNoInjection(h);
});

test('deploy progress is shown per service and a partial failure marks the step', () => {
  const h = openShop();
  h.post('plan', { ...basePlan, preflighted: true });
  const now = new Date().toISOString();
  h.post('status', { digest, phase: 'executing', riskLevel: 'critical', approval: { state: 'consumed' }, events: [
    { type: 'compose.up.started', status: 'ok', occurred_at: now, service: 'db', target: 'staging' },
    { type: 'compose.up.completed', status: 'ok', occurred_at: now, service: 'db', target: 'staging' },
    { type: 'compose.up.started', status: 'ok', occurred_at: now, service: 'api', target: 'staging' },
  ] });
  assert.equal(primary(h).textContent, 'Deploying…');
  assert.ok(primary(h).disabled);
  const lanes = [...h.document.querySelectorAll('.lane')].map((lane) => lane.textContent ?? '');
  assert.ok(lanes.some((text) => text.includes('db') && text.includes('healthy')));
  assert.ok(lanes.some((text) => text.includes('api') && text.includes('deploying')));
  assert.ok(lanes.some((text) => text.includes('web') && text.includes('pending')));

  h.post('status', { digest, phase: 'partial', riskLevel: 'critical', approval: { state: 'consumed' }, events: [
    { type: 'compose.up.failed', status: 'error', occurred_at: now, service: 'api', target: 'staging' },
    { type: 'deployment.execution.failed', status: 'partial', occurred_at: now },
  ] });
  assert.ok(h.document.querySelector('.stepper li.failed'));
  assert.equal(primary(h).textContent, 'Create plan');
});

test('changing the selection after planning marks the plan stale; releases open by digest', () => {
  const h = openShop();
  h.post('plan', basePlan);
  h.post('releases', { application: 'shop', environment: 'staging', releases: [{ digest, environment: 'staging', createdAt: '2026-12-13 10:00:00', riskLevel: 'critical', services: ['api', evil], overrides: true, phase: 'partial' }] });
  h.document.querySelector<HTMLButtonElement>('button.link.mono')!.click();
  assert.deepEqual(h.sent.at(-1), { command: 'openRelease', digest });
  card(h, 'web').click();
  assert.match(h.document.body.textContent ?? '', /selection changed/);
  assert.equal(primary(h).textContent, 'Create plan');
  h.post('error', evil);
  assertNoInjection(h);
});

test('a reloaded panel restores its application and reopens the saved plan', () => {
  const h = load('deployment.js', { application: 'shop', environment: 'staging', selected: ['api'], digest });
  h.post('applications', ['shop']);
  assert.equal(h.last('selectApplication')?.application, 'shop');
  h.post('inventory', { application: 'shop', inventory });
  assert.deepEqual(h.last('openRelease'), { command: 'openRelease', digest });
});

test('host dashboard renders health, disk usage and managed applications safely', () => {
  const h = load('dashboard.js');
  assert.equal(h.sent[0].command, 'ready');
  h.post('host', { alias: 'stage-1', environment: 'staging', endpoint: 'deploy@10.0.0.5:22' });
  h.post('busy', 'Collecting health over SSH…');
  assert.ok(h.document.querySelector('.spinner'));
  h.post('health', { checkedAt: new Date().toISOString(), health: {
    status: 'partial', system: evil, uptime: 'up 3 days',
    disk: { filesystem: '/dev/sda1', mount: '/', sizeKb: 1_000_000, usedKb: 950_000, availableKb: 50_000, usedPercent: 95 },
    diskRaw: '', systemd: 'degraded', systemdTone: 'warn', dockerAvailable: true, composeVersion: '2.29.1',
    stacks: [{ name: 'shop', status: 'running(3)', configFiles: evil, running: 3, stopped: 0, tone: 'ok' }],
    warning: 'Some checks unavailable',
  } });
  h.post('busy', '');
  assert.equal(h.document.querySelector<HTMLElement>('.meter > span')?.style.width, '95%');
  assert.ok(h.document.querySelector('.meter.error'), 'disk above 90% is an error');
  assert.match(h.document.body.textContent ?? '', /95% used/);
  h.post('deployments', [{ application: 'shop', environment: 'staging', services: ['api', 'db'] }]);
  [...h.document.querySelectorAll('button')].find((button) => button.textContent === 'Deploy…')!.click();
  assert.deepEqual(h.sent.at(-1), { command: 'plan', application: 'shop', environment: 'staging' });
  const auto = h.document.querySelector<HTMLInputElement>('input[type=checkbox]')!;
  auto.checked = true;
  auto.dispatchEvent(new h.window.Event('change'));
  assert.deepEqual(h.sent.at(-1), { command: 'auto', enabled: true });
  h.post('connection', { ok: false, text: 'SSH connection failed' });
  assert.match(h.document.body.textContent ?? '', /SSH connection failed/);
  assertNoInjection(h);
});
