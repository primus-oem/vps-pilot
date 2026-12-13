// Shared DOM helpers for VPS Pilot webviews. All text is inserted with
// textContent or text nodes; nothing is ever parsed as HTML.
(function () {
  'use strict';
  const SVG = 'http://www.w3.org/2000/svg';

  function apply(node, attrs) {
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === 'text') node.textContent = String(value);
      else if (key === 'className') node.setAttribute('class', value);
      else if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? '' : String(value));
    }
  }
  function append(node, children) {
    for (const child of children || []) {
      if (child === undefined || child === null || child === false) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }
  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    apply(node, attrs);
    return append(node, children);
  }
  function svg(tag, attrs, children) {
    const node = document.createElementNS(SVG, tag);
    apply(node, attrs);
    return append(node, children);
  }
  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  const PHASE_TONE = {
    succeeded: 'ok', failed: 'error', denied: 'error', partial: 'warn', approval_expired: 'warn',
    executing: 'progress', approved: 'progress',
  };
  const PHASE_LABEL = {
    planned: 'planned', preflighted: 'preflighted', approved: 'approved, ready to deploy',
    approval_expired: 'approval expired', executing: 'deploying', succeeded: 'deployed',
    failed: 'failed', partial: 'partially applied', denied: 'denied',
  };
  const RISK_TONE = { low: 'ok', medium: 'idle', high: 'warn', critical: 'error' };
  const EVENT_TONE = { ok: 'ok', error: 'error', denied: 'error', partial: 'warn' };

  function phaseTone(phase) { return PHASE_TONE[phase] || 'idle'; }
  function phaseLabel(phase) { return PHASE_LABEL[phase] || phase; }
  function riskTone(level) { return RISK_TONE[level] || 'idle'; }
  function eventTone(status) { return EVENT_TONE[status] || 'idle'; }

  function badge(text, tone) {
    return el('span', { className: 'badge ' + (tone ? 'tone-' + tone : 'plain'), text: text });
  }
  function dot(tone, pulse) {
    return el('span', { className: 'dot tone-' + (tone || 'idle') + (pulse ? ' pulse' : '') });
  }
  function spinner() { return el('span', { className: 'spinner tone-progress' }); }
  function shortDigest(digest) { return String(digest || '').replace(/^sha256:/, '').slice(0, 12); }

  /** Formats a core timestamp (RFC 3339 or SQLite "YYYY-MM-DD HH:MM:SS" UTC). */
  function formatTime(value, withDate) {
    if (!value) return '';
    const text = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value) ? value.replace(' ', 'T') + 'Z' : value;
    const date = new Date(text);
    if (Number.isNaN(date.getTime())) return value;
    return withDate ? date.toLocaleString() : date.toLocaleTimeString();
  }
  function relativeTime(value) {
    const text = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value || '') ? value.replace(' ', 'T') + 'Z' : value;
    const date = new Date(text);
    if (!value || Number.isNaN(date.getTime())) return '';
    const seconds = Math.round((Date.now() - date.getTime()) / 1000);
    if (seconds < 60) return 'just now';
    if (seconds < 3600) return Math.floor(seconds / 60) + ' min ago';
    if (seconds < 86400) return Math.floor(seconds / 3600) + ' h ago';
    return Math.floor(seconds / 86400) + ' d ago';
  }
  function formatKb(kb) {
    const units = ['KB', 'MB', 'GB', 'TB'];
    let value = Number(kb) || 0, unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
    return value.toFixed(value >= 10 || unit === 0 ? 0 : 1) + ' ' + units[unit];
  }

  /** Renders a dismissible banner into container. kind: info | ok | warn | error. */
  function banner(container, kind, text) {
    clear(container);
    if (!text) return;
    container.appendChild(el('div', { className: 'banner ' + (kind === 'info' ? '' : kind), role: kind === 'error' ? 'alert' : 'status' }, [
      el('div', { className: 'grow', text: text }),
      el('button', { className: 'link', text: 'Dismiss', onclick: () => clear(container) }),
    ]));
  }

  window.VP = {
    el, svg, clear, badge, dot, spinner, banner, shortDigest, formatTime, relativeTime, formatKb,
    phaseTone, phaseLabel, riskTone, eventTone,
  };
})();
