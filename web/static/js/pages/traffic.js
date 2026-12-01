import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, fmtBytes, fmtTime, initShell, LiveStreamTable, toast } from '../core/ui.js';

const stream = new EventStream(['flow', 'rule']);
let protoFilter = 'all';
let queryFilter = '';
let deviceByIp = {};

function devLabel(ip) {
  const d = deviceByIp[ip];
  if (!d) return '';
  return d.alias || d.hostname || '';
}

const table = new LiveStreamTable({
  tbody: $('flows-body'),
  maxRows: 250,
  matchesFilter: (f) => {
    if (protoFilter !== 'all' && f.proto !== protoFilter) return false;
    if (!queryFilter) return true;
    const d = deviceByIp[f.src_ip] || {};
    const hay = `${f.proto} ${f.state} ${f.src_ip}:${f.src_port} ${f.dst_ip}:${f.dst_port} ${d.alias || ''} ${d.hostname || ''} ${d.category || ''} ${d.vendor || ''}`.toLowerCase();
    return hay.includes(queryFilter);
  },
  renderRow: (f) => {
    const tr = document.createElement('tr');
    const total = (f.bytes_orig || 0) + (f.bytes_reply || 0);
    const lbl = devLabel(f.src_ip);
    const srcCell = lbl ? `<strong>${esc(lbl)}</strong> <span class="muted">(${esc(f.src_ip)}:${esc(f.src_port)})</span>` : `${esc(f.src_ip)}:${esc(f.src_port)}`;
    tr.innerHTML = `
      <td class="mono">${fmtTime(f.ts)}</td>
      <td><span class="badge badge-info">${esc(f.proto)}</span></td>
      <td class="mono muted">${esc(f.state || 'ACTIVE')}</td>
      <td class="mono">${srcCell}</td>
      <td class="mono">${esc(f.dst_ip)}:${esc(f.dst_port)}</td>
      <td class="mono muted">${fmtBytes(f.bytes_orig)} / ${fmtBytes(f.bytes_reply)}</td>
      <td class="mono"><strong>${fmtBytes(total)}</strong></td>
      <td><button type="button" class="btn btn-danger" data-block-ip="${esc(f.dst_ip)}">Block IP</button></td>`;
    return tr;
  },
  onStats: ({ total, paused, buffered, ratePerSec }) => {
    $('flow-rate').textContent = `${ratePerSec} flows/s`;
    $('flow-count').textContent = paused
      ? `${total} rows (${buffered} buffered)`
      : `${total} rows`;
  },
});

$('filter-q').addEventListener('input', (e) => {
  queryFilter = e.target.value.trim().toLowerCase();
  table.refilter();
});

$('proto-pills').addEventListener('click', (e) => {
  const pill = e.target.closest('.pill[data-proto]');
  if (!pill) return;
  $('proto-pills').querySelectorAll('.pill').forEach((p) => p.classList.remove('active'));
  pill.classList.add('active');
  protoFilter = pill.dataset.proto;
  table.refilter();
});

$('btn-pause').addEventListener('click', () => {
  const next = !table.paused;
  table.setPaused(next);
  $('btn-pause').textContent = next ? 'Resume Stream' : 'Pause Stream';
  $('btn-pause').className = next ? 'btn btn-ok' : 'btn btn-warn';
});

$('btn-clear').addEventListener('click', () => table.clear());

$('flows-body').addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-block-ip]');
  if (!btn) return;
  const ip = btn.dataset.blockIp;
  try {
    await api.blockIp(ip);
    toast(`Blocked ${ip}`);
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

stream.on('flow', (f) => table.push(f));

async function init() {
  initShell('traffic', stream);
  try {
    const [devs, flows] = await Promise.all([api.devices().catch(() => []), api.flows(120)]);
    deviceByIp = Object.fromEntries((devs || []).map((d) => [d.ip, d]));
    table.seed(flows);
  } catch (err) {
    toast('Load error: ' + err.message);
  }
  stream.connect();
}

init();
