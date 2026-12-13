// Deployment panel. It only renders data and sends intents to the extension
// host; approval and secret values are handled in a terminal by the core.
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const { el, svg, clear, badge, dot, spinner, banner, shortDigest, formatTime, relativeTime, phaseTone, phaseLabel, riskTone, eventTone } = window.VP;

  const saved = vscode.getState() || {};
  const state = {
    applications: [],
    application: saved.application || '',
    environment: saved.environment || '',
    inventory: null,
    bindings: [],
    releases: [],
    selected: new Set(saved.selected || []),
    overrides: { stateful: new Set(), bind_mount: new Set(), published_ports: new Set() },
    backup: '',
    plan: null,
    planKey: '',
    status: null,
    busy: '',
    pendingDigest: saved.digest || '',
  };

  // ---------- layout ----------
  const app = document.getElementById('app');
  const refs = {};
  function ref(name, node) { refs[name] = node; return node; }

  app.appendChild(el('div', { className: 'header' }, [
    el('div', { className: 'title' }, [
      el('h1', { text: 'Deploy' }),
      ref('subtitle', el('div', { className: 'muted small', text: 'Plan → read-only preflight → approval in a terminal → deploy' })),
    ]),
    el('div', { className: 'controls' }, [
      el('label', { className: 'field' }, ['Application', ref('application', el('select', { 'aria-label': 'Application' }))]),
      el('label', { className: 'field' }, ['Environment', ref('environment', el('select', { 'aria-label': 'Environment' }))]),
      el('button', { className: 'secondary', text: 'Refresh', onclick: () => send('refresh') }),
    ]),
  ]));
  app.appendChild(ref('message', el('div')));
  app.appendChild(ref('stepper', el('ol', { className: 'stepper', 'aria-label': 'Deployment steps' })));

  const left = el('div');
  const right = el('div');
  app.appendChild(el('div', { className: 'layout' }, [left, right]));

  left.appendChild(el('section', { className: 'card' }, [
    el('div', { className: 'card-head' }, [
      el('h2', { text: 'Services' }),
      ref('selectionCount', badge('0 selected')),
      el('div', { className: 'actions' }, [
        ref('selectDeps', el('button', { className: 'link', text: 'Add dependencies', title: 'Also select every service the selection depends on', onclick: selectDependencies })),
        el('button', { className: 'link', text: 'Clear', onclick: () => { state.selected.clear(); resetOverrides(); onSelectionChanged(); } }),
      ]),
    ]),
    ref('services', el('div', { className: 'services' })),
    ref('backupRow', el('div', { className: 'hidden' }, [
      el('div', { className: 'spacer' }),
      el('label', { className: 'field' }, [
        'Backup reference — required for a stateful override; recorded in the plan, not verified',
        ref('backup', el('input', { type: 'text', placeholder: 'e.g. pg-snapshot-2026-12-13', maxlength: '128' })),
      ]),
    ])),
  ]));
  left.appendChild(el('section', { className: 'card' }, [
    el('div', { className: 'card-head' }, [el('h2', { text: 'Dependency graph' }), el('span', { className: 'muted small', text: 'arrows point from a dependency to its dependent · click to select' })]),
    ref('graph', el('div', { className: 'graph' })),
  ]));
  left.appendChild(el('section', { className: 'card' }, [
    el('div', { className: 'card-head' }, [el('h2', { text: 'Secrets' }), el('span', { className: 'muted small', text: 'values are entered in a terminal, never here' })]),
    ref('secrets', el('div')),
  ]));

  right.appendChild(el('section', { className: 'card' }, [
    el('div', { className: 'card-head' }, [el('h2', { text: 'Plan' }), ref('planBadges', el('div', { className: 'row' }))]),
    ref('plan', el('div')),
  ]));
  right.appendChild(ref('impactCard', el('section', { className: 'card hidden' }, [
    el('div', { className: 'card-head' }, [el('h2', { text: 'Impact' }), el('span', { className: 'muted small', text: 'from the preflighted Compose configuration' })]),
    ref('impact', el('div', { className: 'stack' })),
  ])));
  right.appendChild(el('section', { className: 'card' }, [
    el('div', { className: 'card-head' }, [el('h2', { text: 'Progress' }), ref('phaseBadge', el('div', { className: 'row' }))]),
    ref('progress', el('div')),
  ]));
  right.appendChild(el('section', { className: 'card' }, [
    el('div', { className: 'card-head' }, [el('h2', { text: 'Recent releases' })]),
    ref('releases', el('div')),
  ]));

  document.body.appendChild(el('div', { className: 'actionbar' }, [
    el('div', { className: 'inner' }, [
      ref('barStatus', el('div', { className: 'status' })),
      ref('reconcile', el('button', { className: 'secondary', text: 'Reconcile', title: 'Compare the hosts with this plan without changing them', onclick: () => send('reconcile', { digest: state.plan && state.plan.digest }) })),
      ref('newPlan', el('button', { className: 'secondary', text: 'New plan', onclick: resetPlan })),
      ref('primary', el('button', { onclick: primaryAction })),
    ]),
  ]));

  // ---------- messaging ----------
  function send(command, payload) { vscode.postMessage(Object.assign({ command: command }, payload || {})); }
  function persist() {
    vscode.setState({
      application: state.application, environment: state.environment,
      selected: Array.from(state.selected), digest: state.plan ? state.plan.digest : '',
    });
  }
  function show(kind, text) { banner(refs.message, kind, text); }

  // ---------- derived state ----------
  function currentEnv() {
    return state.inventory && state.inventory.environments.find((env) => env.name === state.environment);
  }
  function serviceInEnv(service, env) {
    return Boolean(env) && service.hosts.some((host) => env.hosts.includes(host));
  }
  function selectionKey() {
    const parts = [state.application, state.environment, Array.from(state.selected).sort().join(',')];
    for (const kind of ['stateful', 'bind_mount', 'published_ports']) parts.push(Array.from(state.overrides[kind]).sort().join(','));
    parts.push(state.overrides.stateful.size ? state.backup.trim() : '');
    return parts.join('|');
  }
  function planIsStale() { return Boolean(state.plan) && state.planKey !== '' && state.planKey !== selectionKey(); }
  function approvalState() { return state.status ? state.status.approval.state : 'none'; }
  function phase() { return state.status ? state.status.phase : (state.plan ? (state.plan.preflighted ? 'preflighted' : 'planned') : ''); }

  // ---------- selection ----------
  function resetOverrides() { for (const kind of Object.keys(state.overrides)) state.overrides[kind].clear(); }
  function toggleService(name) {
    const service = state.inventory && state.inventory.services.find((item) => item.name === name);
    if (!service || !serviceInEnv(service, currentEnv()) || state.busy) return;
    if (state.selected.has(name)) {
      state.selected.delete(name);
      for (const kind of Object.keys(state.overrides)) state.overrides[kind].delete(name);
    } else {
      state.selected.add(name);
    }
    onSelectionChanged();
  }
  function selectDependencies() {
    if (!state.inventory) return;
    const env = currentEnv();
    const byName = new Map(state.inventory.services.map((service) => [service.name, service]));
    const queue = Array.from(state.selected);
    while (queue.length) {
      const service = byName.get(queue.shift());
      for (const dep of service ? service.dependencies : []) {
        const target = byName.get(dep);
        if (target && serviceInEnv(target, env) && !state.selected.has(dep)) {
          state.selected.add(dep);
          queue.push(dep);
        }
      }
    }
    onSelectionChanged();
  }
  function onSelectionChanged() {
    persist();
    renderServices();
    renderGraph();
    renderPlan();
    renderBar();
  }

  // ---------- renderers ----------
  function renderApplications() {
    const select = clear(refs.application);
    select.appendChild(el('option', { value: '', text: state.applications.length ? 'Select…' : 'No imported applications' }));
    for (const name of state.applications) select.appendChild(el('option', { value: name, text: name }));
    if (state.applications.includes(state.application)) select.value = state.application;
    else state.application = '';
  }

  function renderEnvironments() {
    const select = clear(refs.environment);
    const inv = state.inventory;
    if (!inv) return;
    for (const env of inv.environments) {
      select.appendChild(el('option', { value: env.name, text: env.name + (env.protected ? ' 🔒' : '') }));
    }
    if (inv.environments.some((env) => env.name === state.environment)) select.value = state.environment;
    state.environment = select.value;
    const env = currentEnv();
    refs.subtitle.textContent = state.application
      ? state.application + ' / ' + (state.environment || '—') + (env && env.protected ? ' · protected environment' : '') + (env ? ' · hosts: ' + (env.hosts.join(', ') || 'none') : '')
      : 'Plan → read-only preflight → approval in a terminal → deploy';
  }

  function secretState(service) {
    const env = currentEnv();
    if (!env || !state.inventory) return { total: 0, missing: 0 };
    let total = 0, missing = 0;
    for (const name of service.secrets) {
      for (const hostId of service.hosts.filter((host) => env.hosts.includes(host))) {
        const alias = state.inventory.hostAliases[hostId];
        total++;
        if (!alias || !state.bindings.some((row) => row.service === service.name && row.name === name && row.host === alias && row.status === 'present')) missing++;
      }
    }
    return { total: total, missing: missing };
  }

  function renderServices() {
    const container = clear(refs.services);
    const inv = state.inventory;
    refs.selectionCount.textContent = state.selected.size + ' selected';
    if (!inv) {
      container.appendChild(el('div', { className: 'empty' }, [
        el('div', { className: 'big', text: state.applications.length ? 'Choose an application' : 'No applications imported yet' }),
        el('div', { text: state.applications.length ? 'Pick an application and environment above.' : 'Import a manifest from the VPS Pilot sidebar or run: vps-pilot app import <manifest.yaml>' }),
      ]));
      refs.backupRow.className = 'hidden';
      return;
    }
    const env = currentEnv();
    for (const service of inv.services) {
      const available = serviceInEnv(service, env);
      const selected = state.selected.has(service.name) && available;
      const secrets = secretState(service);
      const meta = el('div', { className: 'meta' }, [
        badge(service.role || 'service'),
        service.stateful ? badge('stateful', 'warn') : null,
        secrets.total ? badge(secrets.missing ? secrets.missing + ' secret' + (secrets.missing > 1 ? 's' : '') + ' missing' : 'secrets ready', secrets.missing ? 'error' : 'ok') : null,
        available ? null : badge('not in ' + (state.environment || 'environment')),
      ]);
      const missingDeps = service.dependencies.filter((dep) => !state.selected.has(dep));
      const card = el('div', {
        className: 'service' + (selected ? ' selected' : '') + (available ? '' : ' disabled'),
        role: 'checkbox', 'aria-checked': String(selected), tabindex: available ? '0' : '-1',
        onclick: (event) => { if (!event.target.closest('.overrides')) toggleService(service.name); },
        onkeydown: (event) => { if (event.key === ' ' || event.key === 'Enter') { event.preventDefault(); toggleService(service.name); } },
      }, [
        el('div', { className: 'top' }, [
          el('input', { type: 'checkbox', tabindex: '-1', 'aria-hidden': 'true', checked: selected, disabled: !available }),
          el('span', { className: 'name', text: service.name }),
        ]),
        meta,
        service.dependencies.length ? el('div', { className: 'muted small' }, [
          'depends on ' + service.dependencies.join(', '),
          selected && missingDeps.length ? el('span', { className: 'tone-warn', text: ' · not selected: ' + missingDeps.join(', ') }) : null,
        ]) : null,
      ]);
      if (selected) card.appendChild(overrideControls(service));
      container.appendChild(card);
    }
    refs.backupRow.className = state.overrides.stateful.size ? '' : 'hidden';
  }

  function overrideControls(service) {
    const box = el('div', { className: 'overrides' }, [el('span', { className: 'muted', text: 'Policy overrides (raise the plan to critical risk):' })]);
    const kinds = [['bind_mount', 'Allow host bind mounts'], ['published_ports', 'Allow published ports']];
    if (service.stateful) kinds.unshift(['stateful', 'Deploy stateful service']);
    for (const [kind, text] of kinds) {
      const input = el('input', { type: 'checkbox', checked: state.overrides[kind].has(service.name), disabled: Boolean(state.busy) });
      input.addEventListener('change', () => {
        if (input.checked) state.overrides[kind].add(service.name); else state.overrides[kind].delete(service.name);
        refs.backupRow.className = state.overrides.stateful.size ? '' : 'hidden';
        renderPlan();
        renderBar();
      });
      box.appendChild(el('label', {}, [input, kind === 'stateful' ? el('span', { className: 'tone-warn', text: text }) : text]));
    }
    return box;
  }

  function renderGraph() {
    const container = clear(refs.graph);
    const inv = state.inventory;
    if (!inv || !inv.services.length) { container.appendChild(el('div', { className: 'muted', text: 'No services.' })); return; }
    const byName = new Map(inv.services.map((service) => [service.name, service]));
    const depth = new Map();
    const visiting = new Set();
    function depthOf(name) {
      if (depth.has(name)) return depth.get(name);
      if (visiting.has(name)) return 0;
      visiting.add(name);
      const service = byName.get(name);
      let value = 0;
      for (const dep of service ? service.dependencies : []) if (byName.has(dep)) value = Math.max(value, depthOf(dep) + 1);
      visiting.delete(name);
      depth.set(name, value);
      return value;
    }
    const columns = [];
    for (const service of inv.services) {
      const d = depthOf(service.name);
      (columns[d] = columns[d] || []).push(service.name);
    }
    const W = 150, H = 40, GX = 60, GY = 14, PAD = 8;
    const pos = new Map();
    columns.forEach((names, col) => names.forEach((name, row) => pos.set(name, { x: PAD + col * (W + GX), y: PAD + row * (H + GY) })));
    const width = PAD * 2 + columns.length * W + (columns.length - 1) * GX;
    const height = PAD * 2 + Math.max(...columns.map((names) => names.length)) * (H + GY) - GY;
    const env = currentEnv();
    const root = svg('svg', { width: width, height: height, viewBox: '0 0 ' + width + ' ' + height, role: 'img', 'aria-label': 'Service dependency graph' }, [
      svg('defs', {}, [svg('marker', { id: 'arrow', viewBox: '0 0 10 10', refX: '9', refY: '5', markerWidth: '7', markerHeight: '7', orient: 'auto-start-reverse' }, [svg('path', { d: 'M 0 0 L 10 5 L 0 10 z' })])]),
    ]);
    for (const service of inv.services) {
      for (const dep of service.dependencies) {
        const from = pos.get(dep), to = pos.get(service.name);
        if (!from || !to) continue;
        const x1 = from.x + W, y1 = from.y + H / 2, x2 = to.x, y2 = to.y + H / 2;
        const mid = (x1 + x2) / 2;
        const active = state.selected.has(service.name) && state.selected.has(dep);
        root.appendChild(svg('path', { className: 'edge' + (active ? ' active' : ''), d: 'M ' + x1 + ' ' + y1 + ' C ' + mid + ' ' + y1 + ', ' + mid + ' ' + y2 + ', ' + x2 + ' ' + y2, 'marker-end': 'url(#arrow)' }));
      }
    }
    for (const service of inv.services) {
      const p = pos.get(service.name);
      const available = serviceInEnv(service, env);
      const cls = 'node' + (state.selected.has(service.name) && available ? ' selected' : '') + (service.stateful ? ' stateful' : '') + (available ? '' : ' disabled');
      const label = service.name.length > 20 ? service.name.slice(0, 19) + '…' : service.name;
      const node = svg('g', { className: cls, transform: 'translate(' + p.x + ',' + p.y + ')', tabindex: available ? '0' : '-1', role: 'button', 'aria-label': service.name, onclick: () => toggleService(service.name), onkeydown: (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); toggleService(service.name); } } }, [
        svg('title', { text: service.name + (service.stateful ? ' (stateful)' : '') + (service.dependencies.length ? '\ndepends on ' + service.dependencies.join(', ') : '') }),
        svg('rect', { width: W, height: H, rx: '5' }),
        svg('text', { x: '10', y: '17', text: label }),
        svg('text', { className: 'role', x: '10', y: '31', text: (service.role || 'service') + (service.stateful ? ' · stateful' : '') }),
      ]);
      root.appendChild(node);
    }
    container.appendChild(root);
  }

  function renderSecrets() {
    const container = clear(refs.secrets);
    const inv = state.inventory;
    const env = currentEnv();
    if (!inv || !env) { container.appendChild(el('div', { className: 'muted', text: 'Choose an application and environment.' })); return; }
    const rows = [];
    for (const service of inv.services) {
      for (const name of service.secrets) {
        for (const hostId of service.hosts.filter((host) => env.hosts.includes(host))) {
          const alias = inv.hostAliases[hostId];
          const current = alias && state.bindings.find((row) => row.service === service.name && row.name === name && row.host === alias && row.status === 'present');
          rows.push(el('tr', {}, [
            el('td', {}, [el('span', { text: service.name }), state.selected.has(service.name) ? el('span', { className: 'muted small', text: ' · selected' }) : null]),
            el('td', { className: 'mono', text: name }),
            el('td', { text: alias || hostId + ' (no SSH host)' }),
            el('td', {}, [current ? badge(current.version, 'ok') : badge('missing', 'error')]),
            el('td', { className: 'actions' }, [alias ? el('button', {
              className: 'secondary', text: current ? 'Rotate…' : 'Provision…', disabled: Boolean(state.busy),
              onclick: () => send('secret', { operation: current ? 'rotate' : 'bind', application: state.application, environment: state.environment, host: alias, service: service.name, name: name }),
            }) : null]),
          ]));
        }
      }
    }
    if (!rows.length) { container.appendChild(el('div', { className: 'muted', text: 'No secrets are declared for this environment.' })); return; }
    container.appendChild(el('table', {}, [
      el('thead', {}, [el('tr', {}, ['Service', 'Secret', 'Host', 'Version', ''].map((text) => el('th', { text: text })))]),
      el('tbody', {}, rows),
    ]));
  }

  function changeLine(text) {
    const action = text.split(' ')[0];
    const sign = { add: '+', added: '+', remove: '−', removed: '−', update: '~', updated: '~', change: '~', changed: '~', rotated: '↻' }[action] || '•';
    const tone = { '+': 'ok', '−': 'error', '~': 'warn', '↻': 'warn' }[sign] || 'idle';
    return el('li', { className: 'change' }, [el('span', { className: 'sign tone-' + tone, text: sign }), el('span', { text: text })]);
  }

  function renderPlan() {
    const container = clear(refs.plan);
    const badges = clear(refs.planBadges);
    const plan = state.plan;
    if (!plan) {
      container.appendChild(el('div', { className: 'empty' }, [
        el('div', { className: 'big', text: 'No plan yet' }),
        el('div', { text: state.selected.size ? 'Create a plan for the ' + state.selected.size + ' selected service' + (state.selected.size > 1 ? 's' : '') + '.' : 'Select services, then create a plan.' }),
      ]));
      refs.impactCard.className = 'card hidden';
      return;
    }
    badges.appendChild(badge('risk ' + plan.riskLevel, riskTone(plan.riskLevel)));
    badges.appendChild(badge(plan.preflighted ? 'preflighted' : 'not preflighted', plan.preflighted ? 'ok' : undefined));
    if (planIsStale()) container.appendChild(el('div', { className: 'banner warn', text: 'The selection changed after this plan was created. Create a new plan to deploy the current selection.' }));
    if (plan.riskLevel === 'critical') container.appendChild(el('div', { className: 'banner error', text: 'This plan overrides the base deployment policy. Approval requires the high-risk phrase. Review the impact before approving.' }));
    const table = el('table');
    const row = (label, content) => table.appendChild(el('tr', {}, [el('th', { text: label }), el('td', {}, [content])]));
    row('Digest', el('span', { className: 'mono', title: plan.digest, text: shortDigest(plan.digest) }));
    row('Scope', el('span', { text: plan.application + ' / ' + plan.environment + ' → ' + plan.selected.join(', ') }));
    row('Targets', el('ul', { className: 'clean' }, plan.targets.map((target) => el('li', { text: target }))));
    const findings = plan.findings.slice().sort((a, b) => ['critical', 'high', 'medium', 'low'].indexOf(a.severity) - ['critical', 'high', 'medium', 'low'].indexOf(b.severity));
    row('Findings', findings.length ? el('ul', { className: 'clean' }, findings.map((finding) => el('li', {}, [
      badge(finding.severity, riskTone(finding.severity)), el('span', { text: finding.code + (finding.service ? ' · ' + finding.service : '') }),
    ]))) : el('span', { className: 'muted', text: 'none' }));
    row('Changes', plan.changes.length ? el('ul', { className: 'clean' }, plan.changes.map(changeLine)) : el('span', { className: 'muted', text: plan.diffStatus }));
    if (plan.secrets.length) row('Secrets', el('ul', { className: 'clean' }, plan.secrets.map((text) => el('li', { className: 'mono', text: text }))));
    if (plan.overrides) {
      const o = plan.overrides;
      const items = [];
      if ((o.stateful_services || []).length) items.push('stateful: ' + o.stateful_services.join(', '));
      if ((o.bind_mount_services || []).length) items.push('bind mounts: ' + o.bind_mount_services.join(', '));
      if ((o.published_port_services || []).length) items.push('published ports: ' + o.published_port_services.join(', '));
      if (o.backup_reference) items.push('backup: ' + o.backup_reference);
      row('Overrides', el('ul', { className: 'clean' }, items.map((text) => el('li', { className: 'tone-warn', text: text }))));
    }
    container.appendChild(table);
    renderImpact();
  }

  function renderImpact() {
    const container = clear(refs.impact);
    const plan = state.plan;
    if (!plan || !plan.impact.length) { refs.impactCard.className = 'card hidden'; return; }
    refs.impactCard.className = 'card';
    for (const impact of plan.impact) {
      const lines = [];
      for (const text of impact.consequences) lines.push(el('li', { text: '• ' + text }));
      const facts = [];
      if (impact.volumes.length) facts.push(['Mounts', impact.volumes.join('; ')]);
      if (impact.published_ports.length) facts.push(['Ports', impact.published_ports.join(', ')]);
      if (impact.secrets.length) facts.push(['Secrets', impact.secrets.join(', ')]);
      container.appendChild(el('div', { className: 'tile' }, [
        el('div', { className: 'row' }, [
          el('strong', { text: impact.service }), el('span', { className: 'muted', text: 'on ' + impact.target }),
          ...impact.overrides.map((kind) => badge(kind.replace('_', ' '), 'warn')),
        ]),
        lines.length ? el('ul', { className: 'clean small' }, lines) : null,
        ...facts.map(([label, value]) => el('div', { className: 'detail' }, [el('strong', { text: label + ': ' }), value])),
      ]));
    }
  }

  const STEPS = [
    ['Select', 'services & overrides'],
    ['Plan', 'immutable, digest-bound'],
    ['Preflight', 'read-only host checks'],
    ['Approve', 'typed phrase in a terminal'],
    ['Deploy', 'Compose up & health'],
  ];
  function stepIndex() {
    const p = phase();
    if (!state.plan || planIsStale()) return { current: state.selected.size ? 1 : 0, failed: -1 };
    if (p === 'succeeded') return { current: 5, failed: -1 };
    if (['failed', 'partial', 'denied'].includes(p)) return { current: 4, failed: 4 };
    if (p === 'executing' || approvalState() === 'active' || p === 'approved') return { current: 4, failed: -1 };
    if (state.plan.preflighted) return { current: 3, failed: -1 };
    return { current: 2, failed: -1 };
  }
  function renderStepper() {
    const list = clear(refs.stepper);
    const { current, failed } = stepIndex();
    STEPS.forEach(([name, hint], index) => {
      const done = index < current && index !== failed;
      const cls = failed === index ? 'failed' : done ? 'done' : index === current ? 'current' : '';
      const marker = el('span', { className: 'marker' });
      if (failed === index) marker.textContent = '✕';
      else if (done) marker.textContent = '✓';
      else if (index === current && index === 4 && phase() === 'executing') marker.appendChild(spinner());
      else marker.textContent = String(index + 1);
      list.appendChild(el('li', { className: cls, 'aria-current': index === current ? 'step' : null }, [marker, el('span', { className: 'name', text: name }), el('span', { className: 'hint', text: hint })]));
    });
  }

  function laneState(service) {
    const events = (state.status ? state.status.events : []).filter((event) => event.service === service);
    let result = { tone: 'idle', text: 'pending', target: '' };
    for (const event of events) {
      if (event.type === 'compose.up.started') result = { tone: 'progress', text: 'deploying', target: event.target || '' };
      else if (event.type === 'compose.up.completed') result = { tone: 'ok', text: 'healthy', target: event.target || '' };
      else if (event.type === 'compose.up.failed') result = { tone: 'error', text: 'failed', target: event.target || '' };
    }
    return result;
  }
  function humanEvent(type) {
    const text = type.replace(/^deployment\./, '').replace(/\./g, ' ');
    return text.charAt(0).toUpperCase() + text.slice(1);
  }

  function renderProgress() {
    const container = clear(refs.progress);
    const badges = clear(refs.phaseBadge);
    const status = state.status;
    if (!state.plan || !status) { container.appendChild(el('div', { className: 'muted', text: 'Progress appears here once a plan exists.' })); return; }
    badges.appendChild(badge(phaseLabel(status.phase), phaseTone(status.phase)));
    const lanes = el('div', { className: 'lanes' });
    for (const service of state.plan.selected) {
      const lane = laneState(service);
      lanes.appendChild(el('div', { className: 'lane' }, [
        el('span', { className: 'name', text: service }),
        lane.target ? el('span', { className: 'muted small', text: lane.target }) : null,
        el('span', { className: 'state tone-' + lane.tone }, [lane.tone === 'progress' ? spinner() : dot(lane.tone), lane.text]),
      ]));
    }
    container.appendChild(lanes);
    const events = status.events.slice(-60).reverse();
    if (events.length) {
      container.appendChild(el('ul', { className: 'timeline', 'aria-label': 'Journal' }, events.map((event) => el('li', { className: 'tone-' + eventTone(event.status) }, [
        el('span', { className: 'time', title: event.occurred_at, text: formatTime(event.occurred_at) }),
        el('span', { style: undefined }, [
          el('span', { className: 'grow', text: humanEvent(event.type) }),
          event.service ? el('span', { className: 'muted', text: ' · ' + event.service + (event.target ? '@' + event.target : '') }) : null,
          event.status !== 'ok' ? el('span', { text: ' · ' + event.status }) : null,
        ]),
      ]))));
    }
  }

  function renderReleases() {
    const container = clear(refs.releases);
    if (!state.releases.length) { container.appendChild(el('div', { className: 'muted', text: state.application ? 'No releases planned for this environment yet.' : '—' })); return; }
    const rows = state.releases.slice(0, 8).map((release) => el('tr', {}, [
      el('td', {}, [dot(phaseTone(release.phase), release.phase === 'executing')]),
      el('td', {}, [el('button', { className: 'link mono', text: shortDigest(release.digest), title: release.digest, onclick: () => send('openRelease', { digest: release.digest }) })]),
      el('td', { text: release.services.join(', ') }),
      el('td', {}, [badge(phaseLabel(release.phase), phaseTone(release.phase)), release.overrides ? badge('override', 'warn') : null]),
      el('td', { className: 'muted small', title: release.createdAt, text: relativeTime(release.lastEventAt || release.createdAt) }),
    ]));
    container.appendChild(el('table', {}, [el('tbody', {}, rows)]));
  }

  let countdown;
  function renderBar() {
    const bar = clear(refs.barStatus);
    const plan = state.plan;
    const p = phase();
    const approval = approvalState();
    if (state.busy) {
      bar.appendChild(spinner());
      bar.appendChild(el('span', { text: state.busy }));
    } else if (plan) {
      bar.appendChild(el('span', { className: 'mono muted', title: plan.digest, text: shortDigest(plan.digest) }));
      bar.appendChild(badge(phaseLabel(p), phaseTone(p)));
      if (approval === 'active' && state.status.approval.expires_at) {
        bar.appendChild(ref('countdown', el('span', { className: 'muted small' })));
        updateCountdown();
      }
    } else {
      bar.appendChild(el('span', { className: 'muted', text: state.selected.size ? state.selected.size + ' service(s) selected' : 'Select services to deploy' }));
    }
    const busy = Boolean(state.busy);
    refs.reconcile.disabled = busy || !plan || !plan.preflighted;
    refs.newPlan.disabled = busy || !plan;
    const primary = refs.primary;
    primary.className = '';
    let label = 'Create plan', enabled = state.selected.size > 0 && Boolean(state.application && state.environment);
    if (plan && !planIsStale()) {
      if (['succeeded', 'failed', 'partial', 'denied'].includes(p)) { label = 'Create plan'; }
      else if (p === 'executing') { label = 'Deploying…'; enabled = false; }
      else if (approval === 'active') { label = plan.riskLevel === 'critical' ? 'Deploy high-risk plan' : 'Deploy'; enabled = true; if (plan.riskLevel === 'critical') primary.className = 'danger'; }
      else if (plan.preflighted) { label = p === 'approval_expired' ? 'Approve again in terminal…' : 'Approve in terminal…'; enabled = true; }
      else { label = 'Run preflight'; enabled = true; }
    }
    primary.textContent = label;
    primary.disabled = busy || !enabled;
  }
  function updateCountdown() {
    clearInterval(countdown);
    const tick = () => {
      if (!refs.countdown || !state.status || state.status.approval.state !== 'active') { clearInterval(countdown); return; }
      const ms = new Date(state.status.approval.expires_at).getTime() - Date.now();
      if (Number.isNaN(ms)) { refs.countdown.textContent = ''; return; }
      if (ms <= 0) { refs.countdown.textContent = 'approval expired'; clearInterval(countdown); send('status', { digest: state.plan.digest }); return; }
      const s = Math.ceil(ms / 1000);
      refs.countdown.textContent = 'approval expires in ' + Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
    };
    tick();
    countdown = setInterval(tick, 1000);
  }

  function renderAll() {
    renderStepper();
    renderServices();
    renderGraph();
    renderSecrets();
    renderPlan();
    renderProgress();
    renderReleases();
    renderBar();
  }

  // ---------- actions ----------
  function primaryAction() {
    const plan = state.plan;
    const p = phase();
    show('', '');
    if (!plan || planIsStale() || ['succeeded', 'failed', 'partial', 'denied'].includes(p)) {
      send('plan', {
        application: state.application, environment: state.environment, services: Array.from(state.selected),
        allowStateful: Array.from(state.overrides.stateful), allowBindMounts: Array.from(state.overrides.bind_mount),
        allowPublishedPorts: Array.from(state.overrides.published_ports), backupReference: state.backup,
      });
      return;
    }
    if (approvalState() === 'active') { send('deploy', { digest: plan.digest, riskLevel: plan.riskLevel }); return; }
    if (plan.preflighted) { send('approve', { digest: plan.digest }); return; }
    send('preflight', { digest: plan.digest });
  }
  function resetPlan() {
    state.plan = null; state.status = null; state.planKey = '';
    persist();
    renderAll();
  }
  function adoptPlan(plan) {
    const changedScope = plan.application !== state.application || plan.environment !== state.environment;
    state.plan = plan;
    if (changedScope) {
      state.application = plan.application;
      state.environment = plan.environment;
      refs.application.value = plan.application;
      send('selectApplication', { application: plan.application });
    }
    state.selected = new Set(plan.selected);
    resetOverrides();
    const o = plan.overrides || {};
    for (const name of o.stateful_services || []) state.overrides.stateful.add(name);
    for (const name of o.bind_mount_services || []) state.overrides.bind_mount.add(name);
    for (const name of o.published_port_services || []) state.overrides.published_ports.add(name);
    state.backup = o.backup_reference || '';
    refs.backup.value = state.backup;
    state.planKey = selectionKey();
    if (state.status && state.status.digest !== plan.digest) state.status = null;
    persist();
  }

  refs.application.addEventListener('change', () => {
    state.application = refs.application.value;
    state.inventory = null; state.bindings = []; state.releases = []; state.selected.clear(); resetOverrides();
    resetPlan();
    if (state.application) send('selectApplication', { application: state.application });
  });
  refs.environment.addEventListener('change', () => {
    state.environment = refs.environment.value;
    state.selected.clear(); resetOverrides(); resetPlan();
    renderEnvironments();
    send('loadSecrets', { application: state.application, environment: state.environment });
    send('loadReleases', { application: state.application, environment: state.environment });
  });
  refs.backup.addEventListener('input', () => { state.backup = refs.backup.value; renderPlan(); renderBar(); });

  window.addEventListener('message', (event) => {
    const { command, value } = event.data || {};
    switch (command) {
      case 'applications':
        state.applications = value;
        renderApplications();
        if (state.application) send('selectApplication', { application: state.application });
        else renderAll();
        break;
      case 'context':
        if (value.application) {
          const switching = value.application !== state.application || (value.environment && value.environment !== state.environment);
          state.application = value.application;
          if (value.environment) state.environment = value.environment;
          refs.application.value = value.application;
          if (switching) { state.selected.clear(); resetOverrides(); if (!value.digest) resetPlan(); }
          send('selectApplication', { application: value.application });
        }
        if (value.digest) send('openRelease', { digest: value.digest });
        break;
      case 'inventory':
        if (value.application !== state.application) break;
        state.inventory = value.inventory;
        renderEnvironments();
        for (const name of Array.from(state.selected)) {
          const service = state.inventory.services.find((item) => item.name === name);
          if (!service || !serviceInEnv(service, currentEnv())) state.selected.delete(name);
        }
        renderAll();
        send('loadSecrets', { application: state.application, environment: state.environment });
        send('loadReleases', { application: state.application, environment: state.environment });
        if (state.pendingDigest) { send('openRelease', { digest: state.pendingDigest }); state.pendingDigest = ''; }
        break;
      case 'secrets': state.bindings = value; renderServices(); renderSecrets(); break;
      case 'releases': if (value.application === state.application && value.environment === state.environment) { state.releases = value.releases; renderReleases(); } break;
      case 'plan': adoptPlan(value); renderAll(); break;
      case 'status':
        if (state.plan && value.digest === state.plan.digest) {
          const before = state.status ? state.status.phase : '';
          state.status = value;
          renderStepper(); renderProgress(); renderBar();
          if (before && before !== value.phase) send('loadReleases', { application: state.application, environment: state.environment });
        }
        break;
      case 'busy': state.busy = value || ''; renderBar(); renderServices(); renderSecrets(); break;
      case 'result': show(value.ok ? 'ok' : 'error', [value.output, value.error].filter(Boolean).join('\n')); break;
      case 'info': show('info', value); break;
      case 'error': show('error', value); break;
    }
  });

  renderAll();
  send('ready');
})();
