import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { ThroughputChart } from '../core/sparkline.js';
import { $, esc, fmtBps, fmtBytes, fmtTime, fmtUptime, initShell, LiveStreamTable, toast } from '../core/ui.js';

const stream = new EventStream(['telemetry', 'flow', 'alert', 'rule']);
const chart = new ThroughputChart($('wan-chart'), 60);

const flowsTable = new LiveStreamTable({
  tbody: $('ov-flows'),
  maxRows: 15,
  renderRow: (f) => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><span class="badge badge-info">${esc(f.proto)}</span></td>
      <td class="mono">${esc(f.src_ip)}:${esc(f.src_port)}</td>
      <td class="mono">${esc(f.dst_ip)}:${esc(f.dst_port)}</td>
      <td class="mono">${fmtBytes((f.bytes_orig || 0) + (f.bytes_reply || 0))}</td>`;
    return tr;
  },
});

const alertsTable = new LiveStreamTable({
  tbody: $('ov-alerts'),
  maxRows: 15,
  renderRow: (a) => {
    const tr = document.createElement('tr');
    const actCls = a.action === 'dropped' ? 'badge-danger' : 'badge-warn';
    tr.innerHTML = `
      <td class="mono">${fmtTime(a.ts)}</td>
      <td><span class="badge badge-info">${esc(a.category)}</span></td>
      <td><span class="badge ${actCls}">${esc(a.action)}</span></td>
      <td class="mono">${esc(a.indicator || a.dst_ip)}</td>`;
    return tr;
  },
});

function renderTelemetry(snap, pushToChart = true) {
  if (!snap || !snap.interfaces) return;
  const wan = snap.interfaces.find((i) => i.role === 'wan') || snap.interfaces[0];
  if (wan) {
    $('wan-iface-badge').textContent = wan.name;
    $('kpi-rx').textContent = fmtBps(wan.rx_bps);
    $('kpi-rx-pps').textContent = `${wan.rx_pps} pps`;
    $('kpi-tx').textContent = fmtBps(wan.tx_bps);
    $('kpi-tx-pps').textContent = `${wan.tx_pps} pps`;
    $('leg-rx').textContent = fmtBps(wan.rx_bps);
    $('leg-tx').textContent = fmtBps(wan.tx_bps);
    if (pushToChart) chart.push(wan.rx_bps, wan.tx_bps);
  }
  $('kpi-conntrack').textContent = snap.conntrack_active ?? 0;
  $('kpi-cpu').textContent = `${Number(snap.cpu_pct || 0).toFixed(1)}%`;
  $('kpi-mem').textContent = `${snap.mem_used_mb} / ${snap.mem_total_mb} MB`;
  $('kpi-uptime').textContent = `up ${fmtUptime(snap.uptime_secs)}`;

  const tbody = $('iface-body');
  if (tbody) {
    tbody.innerHTML = snap.interfaces.map((i) => `
      <tr>
        <td class="mono"><strong>${esc(i.name)}</strong></td>
        <td><span class="badge ${i.role === 'wan' ? 'badge-info' : 'badge-ok'}">${esc(i.role)}</span></td>
        <td class="mono">${fmtBps(i.rx_bps)}</td>
        <td class="mono">${fmtBps(i.tx_bps)}</td>
        <td class="mono">${fmtBytes(i.rx_bytes_total)} / ${fmtBytes(i.tx_bytes_total)}</td>
        <td class="mono">${i.rx_dropped + i.tx_dropped}</td>
      </tr>`).join('') || '<tr><td colspan="6" class="empty-row">Waiting for interface telemetry…</td></tr>';
  }
}

const TOP_BW_SORT_STORAGE_KEY = 'nulkast-top-bw-sort';
const TOP_BW_DEFAULT_DIRS = {
  name: 'asc',
  ip: 'asc',
  rx_bps: 'desc',
  tx_bps: 'desc',
  share: 'desc',
  active_flows: 'desc',
};

function loadTopBwSort() {
  try {
    const raw = localStorage.getItem(TOP_BW_SORT_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && TOP_BW_DEFAULT_DIRS[parsed.key] && (parsed.dir === 'asc' || parsed.dir === 'desc')) {
        return parsed;
      }
    }
  } catch (_) {
    // Ignore storage errors
  }
  return { key: 'share', dir: 'desc' };
}

function saveTopBwSort(sort) {
  try {
    localStorage.setItem(TOP_BW_SORT_STORAGE_KEY, JSON.stringify(sort));
  } catch (_) {
    // Ignore storage errors
  }
}

let topBwSort = loadTopBwSort();
let lastTopBwData = null;

function parseIpv4(ip) {
  const parts = String(ip || '').split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    num = num * 256 + n;
  }
  return num;
}

function compareIps(a, b) {
  const na = parseIpv4(a);
  const nb = parseIpv4(b);
  if (na !== null && nb !== null) return na - nb;
  return String(a || '').localeCompare(String(b || ''), undefined, { numeric: true, sensitivity: 'base' });
}

function compareTopBwDevices(a, b) {
  const mul = topBwSort.dir === 'asc' ? 1 : -1;
  const totalA = (a.rx_bps || 0) + (a.tx_bps || 0);
  const totalB = (b.rx_bps || 0) + (b.tx_bps || 0);
  let cmp = 0;
  switch (topBwSort.key) {
    case 'name':
      cmp = String(a.name || '').localeCompare(String(b.name || ''), undefined, { numeric: true, sensitivity: 'base' });
      break;
    case 'ip':
      cmp = compareIps(a.ip, b.ip);
      break;
    case 'rx_bps':
      cmp = (a.rx_bps || 0) - (b.rx_bps || 0);
      break;
    case 'tx_bps':
      cmp = (a.tx_bps || 0) - (b.tx_bps || 0);
      break;
    case 'active_flows':
      cmp = (a.active_flows || 0) - (b.active_flows || 0);
      break;
    case 'share':
    default:
      cmp = totalA - totalB;
      break;
  }
  if (cmp !== 0) return cmp * mul;
  if (totalB !== totalA) return totalB - totalA;
  return compareIps(a.ip, b.ip);
}

function syncTopBwSortHeaders() {
  const thead = $('ov-top-bw-head');
  if (!thead) return;
  for (const btn of thead.querySelectorAll('.sort-btn[data-sort]')) {
    const th = btn.closest('th');
    if (!th) continue;
    if (btn.dataset.sort === topBwSort.key) {
      th.setAttribute('aria-sort', topBwSort.dir === 'asc' ? 'ascending' : 'descending');
    } else {
      th.setAttribute('aria-sort', 'none');
    }
  }
}

$('ov-top-bw-head')?.addEventListener('click', (ev) => {
  const btn = ev.target.closest('.sort-btn[data-sort]');
  if (!btn) return;
  const key = btn.dataset.sort;
  if (!TOP_BW_DEFAULT_DIRS[key]) return;
  if (topBwSort.key === key) {
    topBwSort = { key, dir: topBwSort.dir === 'asc' ? 'desc' : 'asc' };
  } else {
    topBwSort = { key, dir: TOP_BW_DEFAULT_DIRS[key] };
  }
  saveTopBwSort(topBwSort);
  syncTopBwSortHeaders();
  if (lastTopBwData) renderTopBandwidth(lastTopBwData);
});

syncTopBwSortHeaders();

function renderTopBandwidth(data) {
  lastTopBwData = data;
  const tbody = $('ov-top-bw');
  const summary = $('top-bw-summary');
  if (!tbody) return;
  const devs = ((data && data.devices) || []).slice().sort(compareTopBwDevices);
  const totalAll = Math.max((data?.total_rx_bps || 0) + (data?.total_tx_bps || 0), 1);
  if (summary) {
    summary.textContent = devs.length > 0
      ? `Active: ${devs.length} device${devs.length === 1 ? '' : 's'} · Dn ${fmtBps(data.total_rx_bps)} · Up ${fmtBps(data.total_tx_bps)}`
      : 'All devices idle';
  }
  if (!devs.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-row">No active WAN downloads or uploads right now</td></tr>';
    return;
  }
  tbody.innerHTML = devs.map((d) => {
    const devTotal = (d.rx_bps || 0) + (d.tx_bps || 0);
    const pct = Math.min(100, Math.round((devTotal / totalAll) * 100));
    const rxStyle = d.rx_bps >= 500_000 ? 'color:var(--rx);font-weight:700;' : '';
    const txStyle = d.tx_bps >= 500_000 ? 'color:var(--tx);font-weight:700;' : '';
    const actionBtn = d.mac
      ? `<button type="button" class="btn ${d.paused ? 'btn-ok' : 'btn-danger'}" data-toggle-mac="${esc(d.mac)}" data-paused="${d.paused}">${d.paused ? 'Unpause' : 'Pause'}</button>`
      : '<span class="muted">-</span>';
    return `
      <tr>
        <td><strong>${esc(d.name)}</strong> <span class="badge badge-info" style="margin-left:4px;">${esc(d.category || 'other')}</span></td>
        <td class="mono">${esc(d.ip)}</td>
        <td class="mono" style="${rxStyle}">${fmtBps(d.rx_bps)}</td>
        <td class="mono" style="${txStyle}">${fmtBps(d.tx_bps)}</td>
        <td>
          <div style="display:flex;align-items:center;gap:8px;">
            <div style="flex:1;height:8px;border-radius:4px;background:var(--border);overflow:hidden;">
              <div style="width:${pct}%;height:100%;background:var(--rx);"></div>
            </div>
            <span class="mono muted" style="width:36px;text-align:right;font-size:0.78rem;">${pct}%</span>
          </div>
        </td>
        <td class="mono">${d.active_flows}</td>
        <td>${actionBtn}</td>
      </tr>`;
  }).join('');
}

let topBwInflight = false;
async function refreshTopBandwidth() {
  if (topBwInflight || document.visibilityState === 'hidden') return;
  topBwInflight = true;
  try {
    const data = await api.bandwidthTop();
    renderTopBandwidth(data);
  } catch (_) {
    // Ignore transient poll errors
  } finally {
    topBwInflight = false;
  }
}

$('ov-top-bw')?.addEventListener('click', async (ev) => {
  const btn = ev.target.closest('[data-toggle-mac]');
  if (!btn) return;
  const mac = btn.dataset.toggleMac;
  const isPaused = btn.dataset.paused === 'true';
  btn.disabled = true;
  try {
    if (isPaused) {
      await api.unpauseDevice(mac);
      toast(`Unpaused ${mac}`);
    } else {
      await api.pauseDevice(mac);
      toast(`Paused ${mac}`);
    }
    refreshTopBandwidth();
  } catch (err) {
    toast('Pause error: ' + err.message);
  } finally {
    btn.disabled = false;
  }
});

async function loadInitial() {
  try {
    const [status, tel, topBw, flows, alerts] = await Promise.all([
      initShell('overview', stream),
      api.telemetry(),
      api.bandwidthTop(),
      api.flows(15),
      api.alerts(15),
    ]);
    if (status) {
      $('kpi-flows').textContent = `${status.db.flows_count.toLocaleString()} recorded flows`;
      $('kpi-blocked').textContent = status.blocked_ips + status.blocked_domains;
      $('kpi-blocked-sub').textContent = `${status.blocked_ips} IPs · ${status.blocked_domains} domains`;
      $('kpi-alerts').textContent = status.db.alerts_count.toLocaleString();
      $('db-size-badge').textContent = `SQLite WAL: ${fmtBytes(status.db.db_size_bytes)}`;
    }
    if (tel && Array.isArray(tel.history) && tel.history.length > 0) {
      const rxSeries = [];
      const txSeries = [];
      for (const h of tel.history) {
        const wan = (h.interfaces || []).find((i) => i.role === 'wan') || (h.interfaces || [])[0];
        rxSeries.push(wan ? wan.rx_bps : 0);
        txSeries.push(wan ? wan.tx_bps : 0);
      }
      chart.setSeries(rxSeries, txSeries);
      renderTelemetry(tel.latest, false);
    }
    renderTopBandwidth(topBw);
    flowsTable.seed(flows);
    alertsTable.seed(alerts);
  } catch (err) {
    toast('Load error: ' + err.message);
  }
}

stream.on('telemetry', (snap) => renderTelemetry(snap, true));
stream.on('flow', (f) => flowsTable.push(f));
stream.on('alert', (a) => alertsTable.push(a));

loadInitial();
stream.connect();
setInterval(refreshTopBandwidth, 3000);
