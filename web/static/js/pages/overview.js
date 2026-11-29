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

async function loadInitial() {
  try {
    const [status, tel, flows, alerts] = await Promise.all([
      initShell('overview', stream),
      api.telemetry(),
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
