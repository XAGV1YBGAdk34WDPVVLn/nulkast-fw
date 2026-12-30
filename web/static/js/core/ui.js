import { api } from './api.js';
import { initThemeSwitcher } from './theme.js';

export const $ = (id) => document.getElementById(id);

export function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

export function fmtBytes(b) {
  const n = Number(b || 0);
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

export function fmtBps(bps) {
  const n = Number(bps || 0);
  if (n >= 1e9) return (n / 1e9).toFixed(2) + ' Gbps';
  if (n >= 1e6) return (n / 1e6).toFixed(2) + ' Mbps';
  if (n >= 1e3) return (n / 1e3).toFixed(1) + ' Kbps';
  return n + ' bps';
}

export function fmtTime(ts) {
  return ts ? new Date(ts * 1000).toLocaleTimeString() : '-';
}

export function fmtUptime(secs) {
  const s = Number(secs || 0);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

let toastTimer = null;
export function toast(msg) {
  const el = $('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2800);
}

const NAV_ITEMS = [
  { id: 'overview', href: '/', label: 'Overview' },
  { id: 'services', href: '/services', label: 'Services' },
  { id: 'blocked', href: '/blocked', label: 'Blocked' },
  { id: 'traffic', href: '/traffic', label: 'Live Traffic' },
  { id: 'dns', href: '/dns', label: 'DNS' },
  { id: 'ids', href: '/ids', label: 'IDS / IPS' },
  { id: 'devices', href: '/devices', label: 'Devices' },
  { id: 'schedule', href: '/schedule', label: 'Schedule' },
  { id: 'rules', href: '/rules', label: 'Rules' },
  { id: 'sqm', href: '/sqm', label: 'SQM / CAKE' },
  { id: 'audit', href: '/audit', label: 'Audit' },
];

/**
 * Hydrate the shared topbar, navigation, theme switcher, and rollback banner on every page.
 */
export function initShell(activePageId, stream) {
  const header = $('app-header');
  if (header) {
    header.innerHTML = `
      <div class="brand">
        <a class="brand-link" href="/">
          <span class="status-dot" id="health-dot"></span>
          <span>NulKast-FW</span>
        </a>
        <span id="iface-summary" class="muted">connecting…</span>
      </div>
      <div class="topbar-controls">
        <a id="ib-active-badge" href="/schedule" class="badge badge-danger hidden" style="text-decoration:none;">Internet Blocked</a>
        <span id="ws-badge" class="badge badge-warn">WS: connecting</span>
        <div id="theme-slot"></div>
      </div>`;
    initThemeSwitcher($('theme-slot'));
  }

  const nav = $('app-nav');
  if (nav) {
    nav.innerHTML = NAV_ITEMS.map((item) => `
      <a class="nav-link ${item.id === activePageId ? 'active' : ''}"
         href="${item.href}"
         ${item.id === activePageId ? 'aria-current="page"' : ''}>
        ${esc(item.label)}
      </a>`).join('');
  }

  const banner = $('rollback-banner');
  if (banner) {
    banner.innerHTML = `
      <div>
        <strong>Pending Dead-Man Rollback:</strong>
        <span id="rollback-info"></span>
      </div>
      <div class="banner-actions">
        <button type="button" id="btn-confirm" class="btn btn-ok">Confirm Rules</button>
        <button type="button" id="btn-rollback" class="btn btn-danger">Rollback Now</button>
      </div>`;
    $('btn-confirm').addEventListener('click', async () => {
      try {
        await api.confirmRollback();
        toast('Rules confirmed');
        refreshShellStatus();
      } catch (err) { toast('Error: ' + err.message); }
    });
    $('btn-rollback').addEventListener('click', async () => {
      try {
        await api.triggerRollback();
        toast('Rolled back to last known-good snapshot');
        refreshShellStatus();
      } catch (err) { toast('Error: ' + err.message); }
    });
  }

  if (stream) {
    stream.onStatus((state) => {
      const badge = $('ws-badge');
      if (!badge) return;
      if (state === 'live') {
        badge.textContent = 'WS: live';
        badge.className = 'badge badge-ok';
      } else if (state === 'reconnecting') {
        badge.textContent = 'WS: reconnecting';
        badge.className = 'badge badge-warn';
      } else {
        badge.textContent = 'WS: connecting';
        badge.className = 'badge badge-warn';
      }
    });
    stream.on('rule_changed', () => refreshShellStatus());
    stream.on('firewall_applied', () => refreshShellStatus());
  }

  return refreshShellStatus();
}

export async function refreshShellStatus() {
  try {
    const status = await api.status();
    const summary = $('iface-summary');
    if (summary) {
      summary.textContent = `WAN ${status.wan} · LAN ${status.lan.join(', ')}`;
    }
    const ibBadge = $('ib-active-badge');
    if (ibBadge) {
      if (status.internet_block_active) {
        ibBadge.textContent = `Internet Blocked (${status.internet_block_reason}) · ${status.internet_block_exempt_count} exempt`;
        ibBadge.classList.remove('hidden');
      } else {
        ibBadge.classList.add('hidden');
      }
    }
    const banner = $('rollback-banner');
    if (banner) {
      if (status.pending_rollback) {
        $('rollback-info').textContent = `token ${status.pending_rollback.token} (reverts at ${fmtTime(status.pending_rollback.expires_at_unix)})`;
        banner.classList.remove('hidden');
      } else {
        banner.classList.add('hidden');
      }
    }
    return status;
  } catch (err) {
    toast('Status error: ' + err.message);
    return null;
  }
}

/**
 * High-efficiency, rAF-coalesced ring-buffer table for live firewall streams.
 * Prevents DOM thrashing during packet bursts while supporting pause & instant filtering.
 */
export class LiveStreamTable {
  constructor({ tbody, maxRows = 200, renderRow, matchesFilter, onStats }) {
    this.tbody = tbody;
    this.maxRows = maxRows;
    this.renderRow = renderRow;
    this.matchesFilter = matchesFilter || (() => true);
    this.onStats = onStats || (() => {});
    this.items = [];
    this.pending = [];
    this.paused = false;
    this.bufferedWhilePaused = 0;
    this.dirty = false;
    this.rafScheduled = false;
    this.lastFlushAt = 0;
    this.eventsInWindow = 0;
    this.ratePerSec = 0;

    setInterval(() => {
      this.ratePerSec = this.eventsInWindow;
      this.eventsInWindow = 0;
      this.onStats(this.getStats());
    }, 1000);
  }

  getStats() {
    return {
      total: this.items.length,
      paused: this.paused,
      buffered: this.bufferedWhilePaused,
      ratePerSec: this.ratePerSec,
    };
  }

  seed(rows) {
    this.items = Array.isArray(rows) ? rows.slice(0, this.maxRows) : [];
    this.pending = [];
    this.bufferedWhilePaused = 0;
    this.renderFull();
    this.onStats(this.getStats());
  }

  push(item) {
    this.eventsInWindow += 1;
    if (this.paused) {
      this.pending.unshift(item);
      if (this.pending.length > this.maxRows) this.pending.length = this.maxRows;
      this.bufferedWhilePaused += 1;
      return;
    }
    this.items.unshift(item);
    if (this.items.length > this.maxRows) this.items.length = this.maxRows;
    this.scheduleFlush();
  }

  setPaused(paused) {
    this.paused = !!paused;
    if (!this.paused && this.pending.length > 0) {
      this.items = [...this.pending, ...this.items].slice(0, this.maxRows);
      this.pending = [];
      this.bufferedWhilePaused = 0;
      this.renderFull();
    }
    this.onStats(this.getStats());
  }

  clear() {
    this.items = [];
    this.pending = [];
    this.bufferedWhilePaused = 0;
    this.renderFull();
    this.onStats(this.getStats());
  }

  refilter() {
    this.renderFull();
  }

  scheduleFlush() {
    this.dirty = true;
    if (this.rafScheduled) return;
    this.rafScheduled = true;
    const now = performance.now();
    const wait = Math.max(0, 140 - (now - this.lastFlushAt));
    setTimeout(() => {
      requestAnimationFrame(() => {
        this.rafScheduled = false;
        if (!this.dirty) return;
        this.dirty = false;
        this.lastFlushAt = performance.now();
        this.renderFull();
      });
    }, wait);
  }

  renderFull() {
    if (!this.tbody) return;
    const frag = document.createDocumentFragment();
    let shown = 0;
    for (let i = 0; i < this.items.length; i++) {
      const item = this.items[i];
      if (!this.matchesFilter(item)) continue;
      frag.appendChild(this.renderRow(item));
      shown += 1;
    }
    this.tbody.innerHTML = '';
    if (shown === 0) {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td colspan="10" class="empty-row">No matching events</td>`;
      frag.appendChild(tr);
    }
    this.tbody.appendChild(frag);
  }
}
