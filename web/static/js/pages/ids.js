import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, fmtTime, initShell, LiveStreamTable, toast } from '../core/ui.js';

const stream = new EventStream(['alert', 'rule']);
let actionFilter = 'all';
let queryFilter = '';

const table = new LiveStreamTable({
  tbody: $('alerts-body'),
  maxRows: 250,
  matchesFilter: (a) => {
    if (actionFilter !== 'all' && a.action !== actionFilter) return false;
    if (!queryFilter) return true;
    const hay = `${a.category} ${a.action} ${a.src_ip} ${a.dst_ip}:${a.dst_port} ${a.indicator} ${a.detail}`.toLowerCase();
    return hay.includes(queryFilter);
  },
  renderRow: (a) => {
    const tr = document.createElement('tr');
    const actCls = a.action === 'dropped' ? 'badge-danger' : 'badge-warn';
    tr.innerHTML = `
      <td class="mono">${fmtTime(a.ts)}</td>
      <td><span class="badge badge-info">${esc(a.category)}</span></td>
      <td><span class="badge ${actCls}">${esc(a.action)}</span></td>
      <td class="mono">${esc(a.src_ip)} → ${esc(a.dst_ip)}:${esc(a.dst_port)}</td>
      <td class="mono">${esc(a.indicator)} <span class="muted">${esc(a.detail)}</span></td>`;
    return tr;
  },
  onStats: ({ ratePerSec }) => {
    $('alert-rate').textContent = `${ratePerSec} alerts/s`;
  },
});

async function loadIdsStatusAndRules() {
  try {
    const [ids, inv] = await Promise.all([api.idsStatus(), api.idsRules()]);
    const isDrop = ids.mode === 'drop';
    $('ids-mode-badge').textContent = isDrop ? 'IPS: DROP' : 'IDS: ALERT';
    $('ids-mode-badge').className = 'badge ' + (isDrop ? 'badge-danger' : 'badge-warn');
    $('btn-toggle-ids').textContent = isDrop ? 'Switch to IDS (ALERT)' : 'Switch to IPS (DROP)';
    $('btn-toggle-ids').dataset.nextMode = isDrop ? 'alert' : 'drop';
    $('ids-counts').textContent = `JA4: ${ids.ja4_rules} · Suricata: ${ids.suricata_rules} · Domains: ${ids.blocked_domains}`;

    if (inv) {
      $('custom-rule-count').textContent = `${(inv.custom_rules || []).length} rules`;
      const editor = $('custom-rules-text');
      if (editor && document.activeElement !== editor) {
        editor.value = inv.custom_rules_raw || '';
      }
      const ja4s = inv.ja4_rules || [];
      $('ja4-count').textContent = `${ja4s.length} hashes`;
      $('ja4-body').innerHTML = ja4s.map((j) => `
        <tr>
          <td class="mono">${esc(j.hash)}</td>
          <td><span class="badge badge-warn">${esc(j.label)}</span></td>
        </tr>`).join('') || '<tr><td colspan="2" class="empty-row">No JA4 signatures loaded</td></tr>';
    }
  } catch (err) {
    toast('IDS load error: ' + err.message);
  }
}

$('alert-q').addEventListener('input', (e) => {
  queryFilter = e.target.value.trim().toLowerCase();
  table.refilter();
});

$('alert-pills').addEventListener('click', (e) => {
  const pill = e.target.closest('.pill[data-action]');
  if (!pill) return;
  $('alert-pills').querySelectorAll('.pill').forEach((p) => p.classList.remove('active'));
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

$('btn-toggle-ids').addEventListener('click', async () => {
  const next = $('btn-toggle-ids').dataset.nextMode || 'drop';
  try {
    await api.setIdsMode(next);
    toast(`IDS/IPS mode switched to ${next.toUpperCase()}`);
    loadIdsStatusAndRules();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

$('form-custom-rules').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await api.saveCustomRules($('custom-rules-text').value);
    toast(`Saved & reloaded ${res.saved} custom rules (${res.skipped_unsupported} skipped)`);
    loadIdsStatusAndRules();
  } catch (err) {
    toast('Save error: ' + err.message);
  }
});

document.querySelectorAll('[data-sync-feed]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const source = btn.dataset.syncFeed;
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Syncing…';
    $('sync-status').textContent = `Fetching ${source}…`;
    try {
      const res = await api.syncFeed(source);
      const msg = `${res.source}: ${res.fetched} fetched, ${res.added} new (${res.total_blocked_ips} total blocked IPs)`;
      $('sync-status').textContent = msg;
      toast(msg);
      loadIdsStatusAndRules();
    } catch (err) {
      $('sync-status').textContent = 'Sync error: ' + err.message;
      toast('Sync error: ' + err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  });
});

$('form-feed').addEventListener('submit', async (e) => {
  e.preventDefault();
  const format = $('feed-format').value;
  const content = $('feed-content').value;
  try {
    const res = await api.importFeed(format, content);
    toast(`Imported & persisted ${res.imported} ${format} entries`);
    $('feed-content').value = '';
    loadIdsStatusAndRules();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

stream.on('alert', (a) => table.push(a));
stream.on('rule_changed', () => loadIdsStatusAndRules());

async function init() {
  initShell('ids', stream);
  const [alerts] = await Promise.all([api.alerts(120).catch(() => []), loadIdsStatusAndRules()]);
  table.seed(alerts);
  stream.connect();
}

init();
