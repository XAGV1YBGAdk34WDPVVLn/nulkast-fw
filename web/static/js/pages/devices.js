import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, fmtBytes, initShell, toast } from '../core/ui.js';

const stream = new EventStream(['rule']);
let snapshot = { inside: [], wan_neighbors: [], outside_peers: [], wan_drops: {}, wan_iface: 'wan0' };
let devFilter = '';
let peerFilter = '';
let dirFilter = 'all';
let autoRefresh = true;
let inflight = false;

function render() {
  const inside = snapshot.inside || [];
  const outside = snapshot.outside_peers || [];
  const wanNeighs = snapshot.wan_neighbors || [];
  const drops = snapshot.wan_drops || {};

  const inboundCount = outside.filter((p) => p.direction === 'inbound').length;
  $('kpi-inside').textContent = inside.length;
  $('kpi-outside').textContent = outside.length;
  $('kpi-inbound').textContent = inboundCount;
  $('kpi-inbound').style.color = inboundCount > 0 ? 'var(--danger-text)' : 'var(--ok-text)';
  $('kpi-inbound-sub').textContent = inboundCount > 0 ? 'review immediately!' : 'none (policy drop active)';
  $('kpi-drops').textContent = Number(drops.wan_input_packets || 0).toLocaleString();
  $('kpi-drops-sub').textContent = `${fmtBytes(drops.wan_input_bytes || 0)} blocked on ${snapshot.wan_iface || 'wan0'}`;
  $('wan-name').textContent = snapshot.wan_iface || 'wan0';

  // Inside devices
  const fInside = inside.filter((d) => {
    if (!devFilter) return true;
    return `${d.ip} ${d.mac} ${d.hostname || ''} ${d.iface} ${d.neigh_state}`.toLowerCase().includes(devFilter);
  });
  $('dev-count').textContent = `${fInside.length} of ${inside.length} devices`;
  $('devices-body').innerHTML = fInside.map((d) => `
    <tr>
      <td class="mono"><strong>${esc(d.ip)}</strong></td>
      <td class="mono">${esc(d.mac)}</td>
      <td>${esc(d.hostname || '-')}</td>
      <td class="mono">${esc(d.iface)} <span class="badge badge-info">${esc(d.neigh_state)}</span></td>
      <td class="mono">${d.active_flows}</td>
      <td class="mono">${fmtBytes(d.bytes_tx)} / ${fmtBytes(d.bytes_rx)}</td>
      <td><span class="badge ${d.paused ? 'badge-danger' : 'badge-ok'}">${d.paused ? 'paused' : 'active'}</span></td>
      <td>
        <button type="button" class="btn ${d.paused ? 'btn-ok' : 'btn-danger'}"
                data-toggle-mac="${esc(d.mac)}" data-paused="${d.paused}">
          ${d.paused ? 'Unpause' : 'Pause'}
        </button>
      </td>
    </tr>`).join('') || '<tr><td colspan="8" class="empty-row">No matching inside devices</td></tr>';

  // Outside remote peers
  const fOutside = outside.filter((p) => {
    if (dirFilter !== 'all' && p.direction !== dirFilter) return false;
    if (!peerFilter) return true;
    const hay = `${p.ip} ${p.direction} ${(p.protocols || []).join(' ')} ${(p.ports || []).join(' ')} ${(p.local_clients || []).join(' ')}`.toLowerCase();
    return hay.includes(peerFilter);
  });
  $('peer-count').textContent = `${fOutside.length} of ${outside.length} remote IPs`;
  $('peers-body').innerHTML = fOutside.map((p) => {
    const isIn = p.direction === 'inbound';
    const ports = (p.ports || []).map((pt) => `:${pt}`).join(', ') || '-';
    return `
      <tr>
        <td class="mono"><strong>${esc(p.ip)}</strong></td>
        <td><span class="badge ${isIn ? 'badge-danger' : 'badge-info'}">${esc(p.direction)}</span></td>
        <td class="mono">${esc((p.protocols || []).join('/'))} <span class="muted">${esc(ports)}</span></td>
        <td class="mono">${esc((p.local_clients || []).join(', '))}</td>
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

$('devices-body').addEventListener('click', async (e) => {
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

stream.on('rule_changed', load);

setInterval(() => {
  if (autoRefresh && !document.hidden) load();
}, 3000);

initShell('devices', stream);
load();
stream.connect();
