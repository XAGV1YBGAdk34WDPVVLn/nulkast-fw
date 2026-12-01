import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, fmtTime, initShell, LiveStreamTable, toast } from '../core/ui.js';

const stream = new EventStream(['dns', 'rule']);
let actionFilter = 'all';
let queryFilter = '';
let deviceByIp = {};

const table = new LiveStreamTable({
  tbody: $('dns-body'),
  maxRows: 250,
  matchesFilter: (q) => {
    if (actionFilter !== 'all' && q.action !== actionFilter) return false;
    if (!queryFilter) return true;
    const d = deviceByIp[q.client_ip] || {};
    const hay = `${q.client_ip} ${q.domain} ${q.qtype} ${q.action} ${d.alias || ''} ${d.hostname || ''} ${d.category || ''} ${d.vendor || ''}`.toLowerCase();
    return hay.includes(queryFilter);
  },
  renderRow: (q) => {
    const tr = document.createElement('tr');
    const badge = q.action === 'sinkholed' ? 'badge-danger' : 'badge-ok';
    const d = deviceByIp[q.client_ip];
    const lbl = d ? (d.alias || d.hostname || '') : '';
    const clientCell = lbl ? `<strong>${esc(lbl)}</strong> <span class="muted">(${esc(q.client_ip)})</span>` : esc(q.client_ip);
    tr.innerHTML = `
      <td class="mono">${fmtTime(q.ts)}</td>
      <td class="mono">${clientCell}</td>
      <td class="mono">${esc(q.domain)}</td>
      <td>${esc(q.qtype)}</td>
      <td><span class="badge ${badge}">${esc(q.action)}</span></td>
      <td><button type="button" class="btn btn-danger" data-block-domain="${esc(q.domain)}">Sinkhole</button></td>`;
    return tr;
  },
  onStats: ({ total, paused, buffered, ratePerSec }) => {
    $('dns-rate').textContent = `${ratePerSec} q/s`;
    $('dns-count').textContent = paused ? `${total} rows (${buffered} buffered)` : `${total} rows`;
  },
});

async function loadHosts() {
  try {
    const data = await api.dnsHosts();
    $('local-domain-badge').textContent = `(*.${data.local_domain})`;
    $('hosts-body').innerHTML = data.hosts.map((h) => `
      <tr>
        <td class="mono">${esc(h.domain)}</td>
        <td class="mono">${esc(h.ip)}</td>
        <td><button type="button" class="btn btn-ghost" data-del-host="${esc(h.domain)}">Delete</button></td>
      </tr>`).join('') || '<tr><td colspan="3" class="empty-row">No custom internal DNS records</td></tr>';
  } catch (err) {
    toast('Hosts error: ' + err.message);
  }
}

$('dns-q').addEventListener('input', (e) => {
  queryFilter = e.target.value.trim().toLowerCase();
  table.refilter();
});

$('dns-pills').addEventListener('click', (e) => {
  const pill = e.target.closest('.pill[data-action]');
  if (!pill) return;
  $('dns-pills').querySelectorAll('.pill').forEach((p) => p.classList.remove('active'));
  pill.classList.add('active');
  actionFilter = pill.dataset.action;
  table.refilter();
});

$('btn-pause').addEventListener('click', () => {
  const next = !table.paused;
  table.setPaused(next);
  $('btn-pause').textContent = next ? 'Resume Stream' : 'Pause Stream';
  $('btn-pause').className = next ? 'btn btn-ok' : 'btn btn-warn';
});

$('dns-body').addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-block-domain]');
  if (!btn) return;
  try {
    await api.blockDomain(btn.dataset.blockDomain);
    toast(`Sinkholed ${btn.dataset.blockDomain}`);
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

$('hosts-body').addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-del-host]');
  if (!btn) return;
  try {
    await api.deleteHost(btn.dataset.delHost);
    toast(`Deleted ${btn.dataset.delHost}`);
    loadHosts();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

$('form-host').addEventListener('submit', async (e) => {
  e.preventDefault();
  const domain = $('input-host-domain').value.trim();
  const ip = $('input-host-ip').value.trim();
  try {
    await api.saveHost(domain, ip);
    $('input-host-domain').value = '';
    $('input-host-ip').value = '';
    toast(`Saved ${domain} -> ${ip}`);
    loadHosts();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

stream.on('dns_query', (q) => table.push(q));
stream.on('rule_changed', () => loadHosts());

async function init() {
  initShell('dns', stream);
  const [devs, queries] = await Promise.all([
    api.devices().catch(() => []),
    api.dnsQueries(120).catch(() => []),
    loadHosts(),
  ]);
  deviceByIp = Object.fromEntries((devs || []).map((d) => [d.ip, d]));
  table.seed(queries);
  stream.connect();
}

init();
