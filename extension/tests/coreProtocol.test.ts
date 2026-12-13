import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  isTerminalPhase,
  parseDeploymentInventory,
  parseDiskUsage,
  parseHealth,
  parseHostList,
  parsePlan,
  parseReleaseList,
  parsePlanRequest,
  parseSecretRequest,
  parseStatus,
  planArgs,
  phaseTone,
  secretArgs,
} from '../src/coreProtocol';

const digest = `sha256:${'a'.repeat(64)}`;

test('plan arguments carry no override flags by default', () => {
  const request = parsePlanRequest({ application: 'shop', environment: 'staging', services: ['api', 'worker', 'api'] });
  assert.deepEqual(planArgs(request), ['app', 'plan', 'shop', 'staging', 'api,worker']);
});

test('stateful override requires a selected service and a backup reference', () => {
  assert.throws(() => parsePlanRequest({ application: 'shop', environment: 'staging', services: ['api'], allowStateful: ['db'], backupReference: 'snap' }), /selected/);
  assert.throws(() => parsePlanRequest({ application: 'shop', environment: 'staging', services: ['db'], allowStateful: ['db'] }), /backup reference/);
  const request = parsePlanRequest({
    application: 'shop', environment: 'staging', services: ['db'], allowStateful: ['db'],
    allowPublishedPorts: ['db'], backupReference: ' snap-1 ',
  });
  assert.deepEqual(planArgs(request), [
    'app', 'plan', 'shop', 'staging', 'db', '--allow-stateful', 'db', '--backup-ref', 'snap-1',
    '--allow-published-ports', 'db',
  ]);
});

test('webview input cannot smuggle extra CLI arguments', () => {
  assert.throws(() => parsePlanRequest({ application: 'shop', environment: 'staging', services: ['api --allow-stateful db'] }), /invalid/);
  assert.throws(() => parsePlanRequest({ application: '--help', environment: 'staging', services: ['api'] }), /Choose/);
  assert.throws(() => parsePlanRequest({ application: 'shop', environment: 'staging', services: ['db'], allowStateful: ['db'], backupReference: 'x; rm -rf /' }), /backup/);
  assert.throws(() => parseSecretRequest({ operation: 'bind', application: 'shop', environment: 'staging', host: '-oProxyCommand=x', service: 'api', name: 'TOKEN' }), /invalid/);
  assert.throws(() => parseSecretRequest({ operation: 'print', application: 'shop', environment: 'staging', host: 'h', service: 'api', name: 'TOKEN' }), /Unknown/);
});

test('secret arguments are a fixed flag vector', () => {
  const request = parseSecretRequest({ operation: 'rotate', application: 'shop', environment: 'staging', host: 'staging-ssh', service: 'api', name: 'DB_PASSWORD' });
  assert.deepEqual(secretArgs(request), [
    'secret', 'rotate', '-application', 'shop', '-environment', 'staging',
    '-host', 'staging-ssh', '-service', 'api', '-name', 'DB_PASSWORD',
  ]);
});

test('plan parsing keeps impact and strips control characters', () => {
  const plan = parsePlan(JSON.stringify({
    digest, application: 'shop', environment: 'staging', selected_services: ['db'],
    targets: [{ id: 'staging', ssh_alias: 'staging-ssh' }],
    preflight: [{ target_id: 'staging' }],
    secrets: [{ service: 'api', name: 'DB_PASSWORD', version: 'v2', target: 'staging' }],
    overrides: { stateful_services: ['db'], backup_reference: 'snap-1' },
    impact: [{ service: 'db', target: 'staging', overrides: ['stateful'], volumes: ['volume:pgdata->/data (rw)'], published_ports: [], secrets: [], consequences: ['recreates\u001b[31m db'] }],
    risk: { level: 'critical', findings: [{ code: 'policy_override_stateful', severity: 'critical', service: 'db' }] },
    diff: { status: 'changed', changes: [{ resource: 'secret:api/DB_PASSWORD@staging', action: 'rotated', fields: ['version'] }] },
  }));
  assert.equal(plan.riskLevel, 'critical');
  assert.equal(plan.preflighted, true);
  assert.deepEqual(plan.secrets, ['api/DB_PASSWORD@v2 on staging']);
  assert.deepEqual(plan.changes, ['rotated secret:api/DB_PASSWORD@staging (version)']);
  assert.equal(plan.impact[0].consequences[0], 'recreates [31m db');
  assert.equal(plan.overrides?.backup_reference, 'snap-1');
});

test('plan parsing rejects malformed core output', () => {
  assert.throws(() => parsePlan('not json'), /invalid plan JSON/);
  assert.throws(() => parsePlan(JSON.stringify({ digest: 'sha256:short', risk: { level: 'low' } })), /invalid release plan/);
});

test('status parsing and terminal phases', () => {
  const status = parseStatus(JSON.stringify({
    digest, phase: 'executing', risk_level: 'high', approval: { state: 'consumed', actor: 'me' },
    events: [{ type: 'compose.up.started', status: 'ok', occurred_at: 't', service: 'api', target: 'staging' }],
  }));
  assert.equal(status.events[0].service, 'api');
  assert.equal(isTerminalPhase(status.phase), false);
  assert.equal(isTerminalPhase('partial'), true);
});

test('inventory parsing drops entries with unsafe identifiers', () => {
  const inventory = parseDeploymentInventory(JSON.stringify({
    environments: [{ name: 'staging', protected: false, hosts: ['staging', '../x'] }],
    services: [
      { name: 'db', role: 'database', hosts: ['staging'], dependencies: [], secret_bindings: [], stateful: true },
      { name: 'bad name', hosts: [], dependencies: [], secret_bindings: [] },
    ],
    host_aliases: { staging: 'staging-ssh', evil: '-oProxyCommand=x' },
  }));
  assert.deepEqual(inventory.environments[0].hosts, ['staging']);
  assert.equal(inventory.services.length, 1);
  assert.equal(inventory.services[0].stateful, true);
  assert.deepEqual(inventory.hostAliases, { staging: 'staging-ssh' });
});

test('host list keeps safe aliases and never exposes identity paths', () => {
  const hosts = parseHostList(JSON.stringify([
    { alias: 'stage-1', environment: 'staging', user: 'deploy', host: '10.0.0.5', port: 2222, identity_file: '/home/me/.ssh/id' },
    { alias: '--evil', environment: 'x', user: 'u', host: 'h', port: 22 },
    { alias: 'ok', environment: 'prod\u001b[31m', user: 'root', host: 'h', port: 'nan' },
  ]));
  assert.deepEqual(hosts.map((host) => host.alias), ['stage-1', 'ok']);
  assert.equal(hosts[0].endpoint, 'deploy@10.0.0.5:2222');
  assert.equal(hosts[1].endpoint, 'root@h:22');
  assert.doesNotMatch(JSON.stringify(hosts), /id_|\u001b|identity/);
});

test('release history rejects malformed digests and identifiers', () => {
  const releases = parseReleaseList(JSON.stringify([
    { digest, environment: 'staging', created_at: '2026-12-13 10:00:00', risk_level: 'critical', services: ['api', '; rm -rf'], overrides: true, phase: 'succeeded', last_event_at: '2026-12-13T10:05:00Z' },
    { digest: 'sha256:bad', environment: 'staging', phase: 'planned' },
    { digest, environment: '../etc', phase: 'planned' },
  ]));
  assert.equal(releases.length, 1);
  assert.deepEqual(releases[0].services, ['api']);
  assert.equal(releases[0].overrides, true);
  assert.equal(phaseTone(releases[0].phase), 'ok');
  assert.equal(phaseTone('partial'), 'warn');
  assert.equal(phaseTone('unknown-phase'), 'idle');
});

test('disk usage parses df -Pk output and rejects garbage', () => {
  const disk = parseDiskUsage('Filesystem     1024-blocks     Used Available Capacity Mounted on\n/dev/vda1         41152736 30864552  10288184      75% /');
  assert.deepEqual(disk, { filesystem: '/dev/vda1', mount: '/', sizeKb: 41152736, usedKb: 30864552, availableKb: 10288184, usedPercent: 75 });
  assert.equal(parseDiskUsage('df: /: Permission denied'), undefined);
  assert.equal(parseDiskUsage('Filesystem a b c d e\n/dev/x 1 2 3 250% /'), undefined);
});

test('health report is sanitized and derives stack and systemd tones', () => {
  const health = parseHealth(JSON.stringify({
    status: 'partial',
    system: 'Linux 6.8.0 x86_64\u001b]8;;http://evil\u0007',
    uptime: 'up 3 days',
    disk: 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 950 50 95% /',
    systemd: 'degraded',
    docker_available: true,
    compose_version: '2.29.1',
    compose_stacks: [
      { name: 'shop', status: 'running(3)', config_files: '/srv/shop/compose.yaml' },
      { name: 'old', status: 'exited(2)' },
      { name: 'mixed', status: 'running(1), exited(1)' },
    ],
    warning: 'Some Docker/Compose health checks were unavailable',
  }));
  assert.doesNotMatch(health.system, /[\u0000-\u001f]/);
  assert.equal(health.disk?.usedPercent, 95);
  assert.equal(health.systemdTone, 'warn');
  assert.deepEqual(health.stacks.map((stack) => [stack.name, stack.running, stack.stopped, stack.tone]), [
    ['shop', 3, 0, 'ok'], ['old', 0, 2, 'error'], ['mixed', 1, 1, 'warn'],
  ]);
  assert.throws(() => parseHealth('[]'), /invalid host health/);
});
