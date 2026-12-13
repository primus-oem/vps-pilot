// Host dashboard. Renders the read-only health report collected by the core
// through fixed, typed SSH operations. Remote text is untrusted: it is shown
// with textContent only.
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const { el, clear, badge, dot, spinner, banner, formatTime, formatKb } = window.VP;

  const state = { host: null, health: null, checkedAt: '', busy: '', auto: false, deployments: [], connection: null };
  const app = document.getElementById('app');
  const refs = {};
  function ref(name, node) { refs[name] = node; return node; }
  function send(command, payload) { vscode.postMessage(Object.assign({ command: command }, payload || {})); }

  app.appendChild(el('div', { className: 'header' }, [
    el('div', { className: 'title' }, [
      ref('title', el('h1', { text: 'Host' })),
      ref('subtitle', el('div', { className: 'muted small' })),
    ]),
    el('div', { className: 'controls' }, [
      ref('auto', el('label', { className: 'row small' }, [
        ref('autoBox', el('input', { type: 'checkbox', onchange: () => send('auto', { enabled: refs.autoBox.checked }) })),
        'Auto-refresh every 60 s',
      ])),
      ref('test', el('button', { className: 'secondary', text: 'Test connection', onclick: () => send('test') })),
      ref('refresh', el('button', { text: 'Refresh health', onclick: () => send('refresh') })),
    ]),
  ]));
  app.appendChild(ref('message', el('div')));
  app.appendChild(ref('summary', el('div', { className: 'row' })));
  app.appendChild(el('div', { className: 'spacer' }));
  app.appendChild(ref('tiles', el('div', { className: 'grid tiles' })));
  app.appendChild(el('div', { className: 'spacer' }));
  app.appendChild(el('div', { className: 'layout' }, [
    el('section', { className: 'card' }, [
      el('div', { className: 'card-head' }, [el('h2', { text: 'Compose projects' }), ref('stackCount', badge('0'))]),
      ref('stacks', el('div')),
    ]),
    el('section', { className: 'card' }, [
      el('div', { className: 'card-head' }, [el('h2', { text: 'Managed applications' }), el('span', { className: 'muted small', text: 'from imported manifests' })]),
      ref('deployments', el('div')),
    ]),
  ]));
  app.appendChild(el('p', { className: 'muted small' }, [
    'Health is collected with fixed read-only commands (uname, uptime, df, systemctl is-system-running, docker version, docker compose ls). Output is size-limited and secrets are redacted by the core.',
  ]));

  function tile(label, value, detail, tone, extra) {
    return el('div', { className: 'tile' }, [
      el('span', { className: 'label', text: label }),
      el('span', { className: 'value' + (tone ? ' tone-' + tone : '') }, [tone ? dot(tone) : null, value || '—']),
      detail ? el('span', { className: 'detail', text: detail }) : null,
      extra || null,
    ]);
  }

  function render() {
    const host = state.host;
    refs.title.textContent = host ? host.alias : 'Host';
    refs.subtitle.textContent = host ? host.endpoint + ' · environment ' + host.environment : '';
    refs.refresh.disabled = Boolean(state.busy);
    refs.test.disabled = Boolean(state.busy);
    refs.autoBox.checked = state.auto;

    const summary = clear(refs.summary);
    const health = state.health;
    if (state.busy) summary.appendChild(el('span', { className: 'row' }, [spinner(), state.busy]));
    if (health) {
      const tone = health.status === 'ok' ? 'ok' : 'warn';
      summary.appendChild(badge(health.status === 'ok' ? 'healthy' : health.status, tone));
      if (state.checkedAt) summary.appendChild(el('span', { className: 'muted small', text: 'checked ' + formatTime(state.checkedAt, true) }));
      if (health.warning) summary.appendChild(el('span', { className: 'tone-warn small', text: health.warning }));
    } else if (!state.busy) {
      summary.appendChild(el('span', { className: 'muted', text: 'No health data yet.' }));
    }
    if (state.connection) summary.appendChild(badge(state.connection.text, state.connection.ok ? 'ok' : 'error'));

    const tiles = clear(refs.tiles);
    if (health) {
      const disk = health.disk;
      let diskTile;
      if (disk) {
        const level = disk.usedPercent >= 90 ? 'error' : disk.usedPercent >= 75 ? 'warn' : '';
        diskTile = tile('Disk ' + disk.mount, disk.usedPercent + '% used', formatKb(disk.availableKb) + ' free of ' + formatKb(disk.sizeKb), level || 'ok',
          el('div', { className: 'meter ' + level, role: 'meter', 'aria-valuenow': String(disk.usedPercent), 'aria-valuemin': '0', 'aria-valuemax': '100' }, [el('span', { style: undefined })]));
        diskTile.querySelector('.meter > span').setAttribute('data-width', String(disk.usedPercent));
      } else {
        diskTile = tile('Disk', 'unavailable', health.diskRaw, 'idle');
      }
      tiles.appendChild(tile('System', health.system, '', ''));
      tiles.appendChild(tile('Uptime', health.uptime.replace(/^up\s+/, ''), '', ''));
      tiles.appendChild(diskTile);
      tiles.appendChild(tile('systemd', health.systemd || 'unknown', health.systemd === 'degraded' ? 'one or more units failed' : '', health.systemdTone));
      tiles.appendChild(tile('Docker', health.dockerAvailable ? 'available' : 'unavailable', '', health.dockerAvailable ? 'ok' : 'error'));
      tiles.appendChild(tile('Compose', health.composeVersion || 'unavailable', '', health.composeVersion ? 'ok' : 'error'));
      // Widths are applied through the CSSOM: the CSP forbids inline style attributes.
      for (const bar of tiles.querySelectorAll('[data-width]')) bar.style.width = Math.max(0, Math.min(100, Number(bar.getAttribute('data-width')))) + '%';
    }

    const stacks = clear(refs.stacks);
    const list = health ? health.stacks : [];
    refs.stackCount.textContent = String(list.length);
    if (!list.length) {
      stacks.appendChild(el('div', { className: 'muted', text: health ? 'No Compose projects reported.' : '—' }));
    } else {
      stacks.appendChild(el('table', {}, [
        el('thead', {}, [el('tr', {}, ['', 'Project', 'Status', 'Config'].map((text) => el('th', { text: text })))]),
        el('tbody', {}, list.map((stack) => el('tr', {}, [
          el('td', {}, [dot(stack.tone)]),
          el('td', { text: stack.name }),
          el('td', { className: 'tone-' + stack.tone, text: stack.status }),
          el('td', { className: 'muted small mono', text: stack.configFiles }),
        ]))),
      ]));
    }

    const deployments = clear(refs.deployments);
    if (!state.deployments.length) {
      deployments.appendChild(el('div', { className: 'muted', text: 'No imported application targets this host.' }));
    } else {
      deployments.appendChild(el('table', {}, [el('tbody', {}, state.deployments.map((item) => el('tr', {}, [
        el('td', {}, [el('strong', { text: item.application }), el('span', { className: 'muted', text: ' / ' + item.environment })]),
        el('td', { className: 'small', text: item.services.join(', ') }),
        el('td', { className: 'actions' }, [el('button', { className: 'secondary', text: 'Deploy…', onclick: () => send('plan', { application: item.application, environment: item.environment }) })]),
      ])))]));
    }
  }

  window.addEventListener('message', (event) => {
    const { command, value } = event.data || {};
    switch (command) {
      case 'host': state.host = value; break;
      case 'health': state.health = value.health; state.checkedAt = value.checkedAt; banner(refs.message, '', ''); break;
      case 'deployments': state.deployments = value; break;
      case 'connection': state.connection = value; break;
      case 'auto': state.auto = Boolean(value); break;
      case 'busy': state.busy = value || ''; break;
      case 'error': banner(refs.message, 'error', value); break;
    }
    render();
  });
  render();
  send('ready');
})();
