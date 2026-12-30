import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, fmtBps, fmtBytes, initShell, toast } from '../core/ui.js';

const stream = new EventStream(['rule']);
let snapshot = { inside: [], wan_neighbors: [], outside_peers: [], wan_drops: {}, wan_iface: 'wan0', ap_status: null };
let devFilter = '';
let catFilter = 'all';
let peerFilter = '';
let dirFilter = 'all';
let autoRefresh = true;
let inflight = false;
let inspectedDevice = null;

function displayName(d) {
  return d.alias || d.hostname || d.vendor || d.ip;
}

function renderLinkCell(d) {
  if (d.connection && d.connection.includes('GHz')) {
    const cls = d.connection === '5 GHz' ? 'badge-ok' : d.connection.includes('IoT') ? 'badge-warn' : 'badge-info';
    const sig = d.signal_dbm != null ? ` ${d.signal_dbm} dBm` : '';
    const rate = d.tx_mbps ? ` · ${Math.round(d.tx_mbps)}M` : '';
    return `<span class="badge ${cls}">${esc(d.connection)}</span><div class="muted mono" style="font-size:0.78rem;">${esc(sig + rate)}</div>`;
  }
  if (d.connection === 'Wired') {
    return `<span class="badge badge-info">Wired</span> <span class="muted mono" style="font-size:0.78rem;">${esc(d.iface)}</span>`;
  }
  return `<span class="mono">${esc(d.iface)}</span> <span class="badge badge-info">${esc(d.neigh_state)}</span>`;
}

function render() {
  const inside = snapshot.inside || [];
  const outside = snapshot.outside_peers || [];
  const wanNeighs = snapshot.wan_neighbors || [];
  const drops = snapshot.wan_drops || {};
  const ap = snapshot.ap_status;

  const inboundCount = outside.filter((p) => p.direction === 'inbound').length;
  $('kpi-inside').textContent = inside.length;
  $('kpi-outside').textContent = outside.length;
  $('kpi-inbound').textContent = inboundCount;
  $('kpi-inbound').style.color = inboundCount > 0 ? 'var(--danger-text)' : 'var(--ok-text)';
  $('kpi-inbound-sub').textContent = inboundCount > 0 ? 'review immediately!' : 'none (policy drop active)';
  $('kpi-drops').textContent = Number(drops.wan_input_packets || 0).toLocaleString();
  $('kpi-drops-sub').textContent = `${fmtBytes(drops.wan_input_bytes || 0)} blocked on ${snapshot.wan_iface || 'wan0'}`;
  $('wan-name').textContent = snapshot.wan_iface || 'wan0';

  const apBadge = $('ap-status-badge');
  if (ap && ap.ok) {
    const temp = ap.temp_c != null ? ` · ${ap.temp_c}°C` : '';
    const link = ap.uplink_mbps ? ` · ${(ap.uplink_mbps / 1000).toFixed(1)}G` : '';
    apBadge.textContent = `AP ${ap.hostname || ap.host}${link}${temp} · 5G:${ap.clients_5g} 2.4G:${ap.clients_2g}`;
    apBadge.className = 'badge badge-ok';
  } else if (ap && !ap.ok) {
    apBadge.textContent = `AP ${ap.host} unreachable`;
    apBadge.className = 'badge badge-warn';
  } else {
    apBadge.className = 'badge badge-info hidden';
  }

  // Build quick IP -> name map for outside peers local_clients
  const ipName = {};
  for (const d of inside) {
    ipName[d.ip] = d.alias || d.hostname || d.ip;
  }

  // Inside devices
  const fInside = inside.filter((d) => {
    if (catFilter !== 'all' && (d.category || 'other') !== catFilter) return false;
    if (!devFilter) return true;
    const hay = `${d.ip} ${d.mac} ${d.alias || ''} ${d.hostname || ''} ${d.vendor || ''} ${d.category || ''} ${d.connection || ''} ${d.iface} ${d.neigh_state}`.toLowerCase();
    return hay.includes(devFilter);
  });
  $('dev-count').textContent = `${fInside.length} of ${inside.length} devices`;
  $('devices-body').innerHTML = fInside.map((d) => {
    const primary = displayName(d);
    const subHost = d.alias && d.hostname && d.alias !== d.hostname ? `<div class="muted mono" style="font-size:0.78rem;">${esc(d.hostname)}</div>` : '';
    const randBadge = d.randomized_mac ? ' <span class="badge badge-warn" title="Randomized / Private MAC">Priv</span>' : '';
    return `
    <tr>
      <td>
        <strong>${esc(primary)}</strong>
        <span class="badge badge-info" style="margin-left:6px;">${esc(d.category || 'other')}</span>
        ${subHost}
      </td>
      <td>
        <div class="mono"><strong>${esc(d.ip)}</strong></div>
        <div class="mono muted" style="font-size:0.78rem;">${esc(d.mac)} ${esc(d.vendor ? '· ' + d.vendor : '')}${randBadge}</div>
      </td>
      <td>${renderLinkCell(d)}</td>
      <td class="mono">${d.active_flows}</td>
      <td class="mono">${(d.live_rx_bps || d.live_tx_bps)
        ? `<span style="${d.live_rx_bps >= 500_000 ? 'color:var(--rx);font-weight:700;' : ''}">${fmtBps(d.live_rx_bps)}</span> / <span style="${d.live_tx_bps >= 500_000 ? 'color:var(--tx);font-weight:700;' : ''}">${fmtBps(d.live_tx_bps)}</span>`
        : '<span class="muted">idle</span>'}</td>
      <td class="mono">${fmtBytes(d.bytes_tx)} / ${fmtBytes(d.bytes_rx)}</td>
      <td>
        <span class="badge ${d.paused ? 'badge-danger' : 'badge-ok'}">${d.paused ? 'paused' : 'active'}</span>
        ${d.exempt_from_internet_block ? ' <span class="badge badge-info" title="Excluded from scheduled/manual internet blocks">exempt</span>' : ''}
      </td>
      <td style="white-space:nowrap;">
        <button type="button" class="btn btn-ghost" data-inspect-ip="${esc(d.ip)}" data-inspect-mac="${esc(d.mac)}">Inspect</button>
        <button type="button" class="btn ${d.exempt_from_internet_block ? 'btn-ghost' : 'btn-ok'}"
                data-toggle-exempt="${esc(d.mac)}" data-exempt="${d.exempt_from_internet_block}"
                title="Exclude device from internet block scheduler">
          ${d.exempt_from_internet_block ? 'Un-exempt' : 'Exempt'}
        </button>
        <button type="button" class="btn ${d.paused ? 'btn-ok' : 'btn-danger'}"
                data-toggle-mac="${esc(d.mac)}" data-paused="${d.paused}">
          ${d.paused ? 'Unpause' : 'Pause'}
        </button>
      </td>
    </tr>`;
  }).join('') || '<tr><td colspan="8" class="empty-row">No matching inside devices</td></tr>';

  // Outside remote peers
  const fOutside = outside.filter((p) => {
    if (dirFilter !== 'all' && p.direction !== dirFilter) return false;
    if (!peerFilter) return true;
    const namedClients = (p.local_clients || []).map((c) => `${c} ${ipName[c] || ''}`).join(' ');
    const hay = `${p.ip} ${p.direction} ${(p.protocols || []).join(' ')} ${(p.ports || []).join(' ')} ${namedClients}`.toLowerCase();
    return hay.includes(peerFilter);
  });
  $('peer-count').textContent = `${fOutside.length} of ${outside.length} remote IPs`;
  $('peers-body').innerHTML = fOutside.map((p) => {
    const isIn = p.direction === 'inbound';
    const ports = (p.ports || []).map((pt) => `:${pt}`).join(', ') || '-';
    const clients = (p.local_clients || []).map((c) => ipName[c] && ipName[c] !== c ? `${ipName[c]} (${c})` : c).join(', ');
    return `
      <tr>
        <td class="mono"><strong>${esc(p.ip)}</strong></td>
        <td><span class="badge ${isIn ? 'badge-danger' : 'badge-info'}">${esc(p.direction)}</span></td>
        <td class="mono">${esc((p.protocols || []).join('/'))} <span class="muted">${esc(ports)}</span></td>
        <td class="mono">${esc(clients)}</td>
        <td class="mono">${p.active_flows}</td>
        <td class="mono">${fmtBytes(p.bytes_tx)} / ${fmtBytes(p.bytes_rx)}</td>
        <td>
          ${p.blocked
            ? `<button type="button" class="btn btn-ok" data-unblock-ip="${esc(p.ip)}">Unblock</button>`
            : `<button type="button" class="btn btn-danger" data-block-ip="${esc(p.ip)}">Block IP</button>`}
        </td>
      </tr>`;
  }).join('') || '<tr><td colspan="7" class="empty-row">No matching outside peers</td></tr>';

  // WAN L2 neighbors
  $('wan-neigh-note').textContent = wanNeighs.length > 1
    ? `Warning: ${wanNeighs.length} L2 neighbors seen on ${snapshot.wan_iface}`
    : 'Expected: ISP gateway only';
  $('wan-neigh-body').innerHTML = wanNeighs.map((n) => `
    <tr>
      <td class="mono">${esc(n.ip)}</td>
      <td class="mono">${esc(n.mac)}</td>
      <td class="mono">${esc(n.iface)}</td>
      <td><span class="badge badge-ok">${esc(n.state)}</span></td>
    </tr>`).join('') || '<tr><td colspan="4" class="empty-row">No WAN L2 neighbors detected</td></tr>';
}

async function openInspector(ip, mac) {
  const dev = (snapshot.inside || []).find((d) => d.mac === mac || d.ip === ip);
  inspectedDevice = dev || { ip, mac, alias: '', hostname: '', category: '', notes: '' };
  $('device-inspector').classList.remove('hidden');
  $('insp-title').textContent = `Device Inspector — ${displayName(inspectedDevice)}`;
  $('insp-sub').textContent = `${inspectedDevice.ip} · ${inspectedDevice.mac}`;
  $('insp-alias').value = inspectedDevice.alias || '';
  $('insp-cat').value = inspectedDevice.category || '';
  $('insp-notes').value = inspectedDevice.notes || '';
  $('insp-domains').innerHTML = '<tr><td colspan="4" class="muted">Loading...</td></tr>';
  $('insp-flows').innerHTML = '<tr><td colspan="4" class="muted">Loading...</td></tr>';
  $('device-inspector').scrollIntoView({ behavior: 'smooth', block: 'nearest' });

  try {
    const det = await api.deviceDetail(ip);
    $('insp-domains').innerHTML = (det.top_domains || []).map((d) => `
      <tr>
        <td class="mono">${esc(d.domain)}</td>
        <td class="mono">${d.queries}</td>
        <td class="mono">${d.blocked > 0 ? `<span class="badge badge-danger">${d.blocked}</span>` : '0'}</td>
        <td><button type="button" class="btn btn-danger" data-insp-block-domain="${esc(d.domain)}">Sinkhole</button></td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty-row">No DNS queries recorded for this device</td></tr>';

    $('insp-flows').innerHTML = (det.recent_flows || []).map((f) => `
      <tr>
        <td><span class="badge badge-info">${esc(f.proto)}</span></td>
        <td class="mono">${esc(f.dst_ip)}:${f.dst_port}</td>
        <td class="mono">${fmtBytes(f.bytes_orig)} / ${fmtBytes(f.bytes_reply)}</td>
        <td class="mono muted">${esc(f.state || 'ACTIVE')}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty-row">No recent flows recorded for this device</td></tr>';
  } catch (err) {
    toast('Inspector error: ' + err.message);
  }
}

async function load() {
  if (inflight) return;
  inflight = true;
  try {
    snapshot = await api.networkPeers();
    render();
  } catch (err) {
    toast('Peers error: ' + err.message);
  } finally {
    inflight = false;
  }
}

$('dev-q').addEventListener('input', (e) => {
  devFilter = e.target.value.trim().toLowerCase();
  render();
});

$('cat-pills').addEventListener('click', (e) => {
  const pill = e.target.closest('.pill[data-cat]');
  if (!pill) return;
  $('cat-pills').querySelectorAll('.pill').forEach((p) => p.classList.remove('active'));
  pill.classList.add('active');
  catFilter = pill.dataset.cat;
  render();
});

$('peer-q').addEventListener('input', (e) => {
  peerFilter = e.target.value.trim().toLowerCase();
  render();
});

$('dir-pills').addEventListener('click', (e) => {
  const pill = e.target.closest('.pill[data-dir]');
  if (!pill) return;
  $('dir-pills').querySelectorAll('.pill').forEach((p) => p.classList.remove('active'));
  pill.classList.add('active');
  dirFilter = pill.dataset.dir;
  render();
});

$('btn-auto').addEventListener('click', () => {
  autoRefresh = !autoRefresh;
  $('btn-auto').textContent = autoRefresh ? 'Auto-Refresh: ON' : 'Auto-Refresh: PAUSED';
  $('btn-auto').className = autoRefresh ? 'btn btn-ok' : 'btn btn-warn';
});

$('btn-refresh').addEventListener('click', load);

$('insp-close').addEventListener('click', () => {
  $('device-inspector').classList.add('hidden');
  inspectedDevice = null;
});

$('insp-save').addEventListener('click', async () => {
  if (!inspectedDevice) return;
  try {
    await api.saveDeviceMeta(inspectedDevice.mac, {
      alias: $('insp-alias').value.trim(),
      category: $('insp-cat').value,
      notes: $('insp-notes').value.trim(),
    });
    toast(`Saved identity for ${inspectedDevice.mac}`);
    await load();
  } catch (err) {
    toast('Save error: ' + err.message);
  }
});

$('insp-domains').addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-insp-block-domain]');
  if (!btn) return;
  try {
    await api.blockDomain(btn.dataset.inspBlockDomain);
    toast(`Sinkholed ${btn.dataset.inspBlockDomain}`);
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

$('devices-body').addEventListener('click', async (e) => {
  const inspBtn = e.target.closest('[data-inspect-ip]');
  if (inspBtn) {
    openInspector(inspBtn.dataset.inspectIp, inspBtn.dataset.inspectMac);
    return;
  }
  const exBtn = e.target.closest('[data-toggle-exempt]');
  if (exBtn) {
    const mac = exBtn.dataset.toggleExempt;
    const isEx = exBtn.dataset.exempt === 'true';
    try {
      if (isEx) await api.removeExemptMac(mac);
      else await api.addExemptMac(mac);
      toast(`${isEx ? 'Removed' : 'Added'} ${mac} ${isEx ? 'from' : 'to'} internet-block exclusions`);
      load();
    } catch (err) {
      toast('Error: ' + err.message);
    }
    return;
  }
  const btn = e.target.closest('[data-toggle-mac]');
  if (!btn) return;
  const mac = btn.dataset.toggleMac;
  const paused = btn.dataset.paused === 'true';
  try {
    if (paused) await api.unpauseDevice(mac);
    else await api.pauseDevice(mac);
    toast(`${paused ? 'Unpaused' : 'Paused'} ${mac}`);
    load();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

$('peers-body').addEventListener('click', async (e) => {
  const blockBtn = e.target.closest('[data-block-ip]');
  const unblockBtn = e.target.closest('[data-unblock-ip]');
  try {
    if (blockBtn) {
      await api.blockIp(blockBtn.dataset.blockIp);
      toast(`Blocked ${blockBtn.dataset.blockIp}`);
      load();
    } else if (unblockBtn) {
      await api.unblockIp(unblockBtn.dataset.unblockIp);
      toast(`Unblocked ${unblockBtn.dataset.unblockIp}`);
      load();
    }
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

stream.on('rule', () => load());

async function init() {
  initShell('devices', stream);
  await load();
  stream.connect();
  setInterval(() => {
    if (autoRefresh) load();
  }, 5000);
}

init();
