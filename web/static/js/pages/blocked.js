import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, fmtBytes, fmtTime, initShell, LiveStreamTable, toast } from '../core/ui.js';

const stream = new EventStream(['dns', 'alert', 'rule']);
let kindFilter = 'all';
let queryFilter = '';

const table = new LiveStreamTable({
  tbody: $('blk-body'),
  maxRows: 200,
  matchesFilter: (ev) => {
    if (kindFilter !== 'all' && ev.kind !== kindFilter) return false;
    if (!queryFilter) return true;
    const hay = `${ev.kind} ${ev.source} ${ev.target} ${ev.service} ${ev.detail}`.toLowerCase();
    return hay.includes(queryFilter);
  },
  renderRow: (ev) => {
    const tr = document.createElement('tr');
    const badgeCls = ev.kind === 'ids_drop' ? 'badge-danger' : ev.kind === 'dns_sinkhole' ? 'badge-danger' : 'badge-warn';
    const actionBtn = ev.unblock_domain
      ? `<button type="button" class="btn btn-ghost" data-unblock-domain="${esc(ev.unblock_domain)}">Unblock</button>`
      : `<span class="muted">-</span>`;
    tr.innerHTML = `
      <td class="mono">${fmtTime(ev.ts)}</td>
      <td><span class="badge ${badgeCls}">${esc(ev.kind)}</span></td>
      <td><span class="badge badge-info">${esc(ev.service || '-')}</span></td>
      <td class="mono">${esc(ev.target)} <span class="muted">${esc(ev.detail)}</span></td>
      <td>${actionBtn}</td>`;
    return tr;
  },
  onStats: ({ total, paused, buffered, ratePerSec }) => {
    $('blk-rate').textContent = `${ratePerSec} blocked/s`;
    $('blk-count').textContent = paused ? `${total} events (${buffered} buffered)` : `${total} events`;
  },
});

function renderOverview(data) {
  const c = data.nft_counters || {};
  const wan = c.wan_input_dropped || { packets: 0, bytes: 0 };
  const dstIp = c.blocked_dst_ip_drop || { packets: 0, bytes: 0 };
  const srcIp = c.blocked_src_ip_drop || { packets: 0, bytes: 0 };
  const dot = c.dot_bypass_drop || { packets: 0, bytes: 0 };
  const paused = c.paused_device_drop || { packets: 0, bytes: 0 };
  const fwd = c.forward_dropped || { packets: 0, bytes: 0 };

  $('kpi-sink').textContent = Number(data.recent_sinkholed_count || 0).toLocaleString();
  $('kpi-wan').textContent = Number(wan.packets || 0).toLocaleString();
  $('kpi-wan-sub').textContent = `${fmtBytes(wan.bytes)} unsolicited`;
  $('kpi-ip-drops').textContent = Number((dstIp.packets || 0) + (srcIp.packets || 0)).toLocaleString();
  $('kpi-ip-sub').textContent = `${fmtBytes((dstIp.bytes || 0) + (srcIp.bytes || 0))} (@blocked_ips)`;
  $('kpi-dot').textContent = Number((dot.packets || 0) + (paused.packets || 0)).toLocaleString();
  $('kpi-dot-sub').textContent = `${fmtBytes((dot.bytes || 0) + (paused.bytes || 0))}`;

  $('top-dom-body').innerHTML = (data.top_domains || []).map((d) => `
    <tr>
      <td class="mono">${esc(d.domain)}</td>
      <td><span class="badge badge-info">${esc(d.service)}</span></td>
      <td class="mono"><strong>${d.hits.toLocaleString()}</strong></td>
      <td><button type="button" class="btn btn-ghost" data-unblock-domain="${esc(d.domain)}">Unblock</button></td>
    </tr>`).join('') || '<tr><td colspan="4" class="empty-row">No sinkholed queries yet</td></tr>';

  const rows = [
    ['WAN Input Dropped (Unsolicited)', wan],
    ['Blocked Destination IP (@blocked_ips)', dstIp],
    ['Blocked Source IP (@blocked_ips)', srcIp],
    ['DoT Port 853 Bypass Dropped', dot],
    ['Paused Device MAC Dropped', paused],
    ['Forward Policy Dropped', fwd],
  ];
  $('nft-body').innerHTML = rows.map(([label, pair]) => `
    <tr>
      <td>${esc(label)}</td>
      <td class="mono"><strong>${Number(pair.packets || 0).toLocaleString()}</strong></td>
      <td class="mono">${fmtBytes(pair.bytes || 0)}</td>
    </tr>`).join('');
}

async function load(seedStream = true) {
  try {
    const data = await api.blocked();
    renderOverview(data);
    if (seedStream) table.seed(data.recent_events || []);
  } catch (err) {
    toast('Blocked load error: ' + err.message);
  }
}

$('blk-q').addEventListener('input', (e) => {
  queryFilter = e.target.value.trim().toLowerCase();
  table.refilter();
});

$('blk-pills').addEventListener('click', (e) => {
  const pill = e.target.closest('.pill[data-kind]');
  if (!pill) return;
  $('blk-pills').querySelectorAll('.pill').forEach((p) => p.classList.remove('active'));
  pill.classList.add('active');
  kindFilter = pill.dataset.kind;
  table.refilter();
});

$('btn-pause').addEventListener('click', () => {
  const next = !table.paused;
  table.setPaused(next);
  $('btn-pause').textContent = next ? 'Resume Stream' : 'Pause Stream';
  $('btn-pause').className = next ? 'btn btn-ok' : 'btn btn-warn';
});

$('btn-refresh').addEventListener('click', () => load(false));

document.addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-unblock-domain]');
  if (!btn) return;
  const dom = btn.dataset.unblockDomain;
  try {
    await api.unblockDomain(dom);
    toast(`Removed ${dom} from sinkhole`);
    load(true);
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

// Live WebSocket updates for newly sinkholed DNS & dropped/blocked IDS alerts
stream.on('dns_query', (q) => {
  if (q.action !== 'sinkholed') return;
  table.push({
    ts: q.ts,
    kind: 'dns_sinkhole',
    source: q.client_ip,
    target: q.domain,
    service: 'DNS Sinkhole',
    detail: `DNS ${q.qtype} -> 0.0.0.0`,
    unblock_domain: q.domain,
  });
});

stream.on('alert', (a) => {
  if (a.action !== 'dropped' && a.category !== 'tls_sni_block' && a.category !== 'ja4_malware') return;
  table.push({
    ts: a.ts,
    kind: a.action === 'dropped' ? 'ids_drop' : a.category,
    source: a.src_ip,
    target: `${a.dst_ip}:${a.dst_port} (${a.indicator})`,
    service: a.category,
    detail: a.detail,
    unblock_domain: a.category === 'tls_sni_block' ? a.indicator : null,
  });
});

stream.on('rule_changed', () => load(false));

initShell('blocked', stream);
load(true);
stream.connect();
