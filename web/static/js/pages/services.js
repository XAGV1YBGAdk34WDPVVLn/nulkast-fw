import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, fmtBytes, initShell, toast } from '../core/ui.js';

const stream = new EventStream(['rule']);
let servicesCache = [];
let catFilter = 'all';
let queryFilter = '';
let expandedIds = new Set();

function matches(s) {
  if (catFilter !== 'all' && s.category !== catFilter) return false;
  if (!queryFilter) return true;
  if (`${s.name} ${s.category} ${s.id}`.toLowerCase().includes(queryFilter)) return true;
  if ((s.domains || []).some((d) => d.domain.toLowerCase().includes(queryFilter))) return true;
  if ((s.live_ips || []).some((p) => p.ip.toLowerCase().includes(queryFilter))) return true;
  if ((s.blocked_ips_sample || []).some((ip) => ip.toLowerCase().includes(queryFilter))) return true;
  return false;
}

function render() {
  const list = servicesCache.filter(matches);
  $('svc-count').textContent = `${list.length} groups`;
  const container = $('services-list');

  if (!list.length) {
    container.innerHTML = `<div class="panel panel-body muted">No matching services</div>`;
    return;
  }

  container.innerHTML = list.map((s) => {
    const open = expandedIds.has(s.id) ? 'open' : '';
    const totalBytes = (s.bytes_tx || 0) + (s.bytes_rx || 0);
    const domRows = (s.domains || []).map((d) => `
      <tr>
        <td class="mono">${esc(d.domain)}</td>
        <td class="mono">${d.queries}</td>
        <td>${d.sinkholed > 0
          ? `<span class="badge badge-danger">${d.sinkholed} sinkholed</span>`
          : d.blocked_rule
            ? `<span class="badge badge-warn">blocked rule</span>`
            : `<span class="badge badge-ok">allowed</span>`}</td>
        <td>${d.blocked_rule
          ? `<button type="button" class="btn btn-ghost" data-del-domain="${esc(d.domain)}">Unblock</button>`
          : `<button type="button" class="btn btn-danger" data-block-domain="${esc(d.domain)}">Sinkhole</button>`}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty-row">No recent DNS queries or domain rules</td></tr>';

    const ipRows = (s.live_ips || []).map((p) => `
      <tr>
        <td class="mono">${esc(p.ip)} <span class="muted">${(p.ports || []).map((pt) => ':' + pt).join(',')}</span></td>
        <td class="mono">${p.active_flows}</td>
        <td class="mono">${fmtBytes(p.bytes_tx)} / ${fmtBytes(p.bytes_rx)}</td>
        <td>${p.blocked
          ? `<button type="button" class="btn btn-ok" data-unblock-ip="${esc(p.ip)}">Unblock</button>`
          : `<button type="button" class="btn btn-danger" data-block-ip="${esc(p.ip)}">Block IP</button>`}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty-row">No active live flows right now</td></tr>';

    const blockedIpsBlock = s.blocked_ips_count > 0
      ? `<div class="panel" style="grid-column: 1 / -1;">
           <div class="panel-head">
             <h2>Blocked IP / CIDR Rules (${s.blocked_ips_count.toLocaleString()})</h2>
             <a href="/rules" class="btn btn-ghost">Manage in Rules →</a>
           </div>
           <div class="panel-body mono muted">
             ${(s.blocked_ips_sample || []).map(esc).join(', ')}${s.blocked_ips_count > (s.blocked_ips_sample || []).length ? ` … (+${(s.blocked_ips_count - s.blocked_ips_sample.length).toLocaleString()} more)` : ''}
           </div>
         </div>`
      : '';

    return `
      <details class="service-card" data-svc-id="${esc(s.id)}" ${open}>
        <summary class="service-summary">
          <div class="service-title">
            <span>${esc(s.name)}</span>
            <span class="badge badge-info">${esc(s.category)}</span>
          </div>
          <div class="service-metrics">
            <span class="badge badge-info">${s.active_flows} flows · ${fmtBytes(totalBytes)}</span>
            <span class="badge badge-ok">${s.dns_allowed.toLocaleString()} DNS ok</span>
            ${s.dns_sinkholed > 0 ? `<span class="badge badge-danger">${s.dns_sinkholed.toLocaleString()} sinkholed</span>` : ''}
            ${s.blocked_domains_count > 0 ? `<span class="badge badge-warn">${s.blocked_domains_count} domain rules</span>` : ''}
            ${s.blocked_ips_count > 0 ? `<span class="badge badge-danger">${s.blocked_ips_count.toLocaleString()} blocked IPs</span>` : ''}
          </div>
        </summary>
        <div class="service-body">
          <div class="panel">
            <div class="panel-head"><h2>Domains (Recent DNS &amp; Sinkhole Rules)</h2></div>
            <div class="table-wrap" style="max-height:280px;">
              <table>
                <thead><tr><th>Domain</th><th>Queries</th><th>Status</th><th>Action</th></tr></thead>
                <tbody>${domRows}</tbody>
              </table>
            </div>
          </div>
          <div class="panel">
            <div class="panel-head"><h2>Live Remote IPs</h2></div>
            <div class="table-wrap" style="max-height:280px;">
              <table>
                <thead><tr><th>Remote IP / Ports</th><th>Flows</th><th>Tx / Rx</th><th>Action</th></tr></thead>
                <tbody>${ipRows}</tbody>
              </table>
            </div>
          </div>
          ${blockedIpsBlock}
        </div>
      </details>`;
  }).join('');
}

async function load() {
  try {
    const data = await api.services();
    servicesCache = data.services || [];
    render();
  } catch (err) {
    toast('Services error: ' + err.message);
  }
}

$('svc-q').addEventListener('input', (e) => {
  queryFilter = e.target.value.trim().toLowerCase();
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

$('btn-expand-all').addEventListener('click', () => {
  const cards = document.querySelectorAll('.service-card');
  const allOpen = Array.from(cards).every((c) => c.open);
  cards.forEach((c) => {
    c.open = !allOpen;
    if (c.open) expandedIds.add(c.dataset.svcId);
    else expandedIds.delete(c.dataset.svcId);
  });
  $('btn-expand-all').textContent = allOpen ? 'Expand All' : 'Collapse All';
});

$('services-list').addEventListener('toggle', (e) => {
  const card = e.target;
  if (!card.classList || !card.classList.contains('service-card')) return;
  if (card.open) expandedIds.add(card.dataset.svcId);
  else expandedIds.delete(card.dataset.svcId);
}, true);

$('services-list').addEventListener('click', async (e) => {
  const t = e.target;
  try {
    if (t.dataset.blockDomain) {
      await api.blockDomain(t.dataset.blockDomain);
      toast(`Sinkholed ${t.dataset.blockDomain}`);
      load();
    } else if (t.dataset.delDomain) {
      await api.unblockDomain(t.dataset.delDomain);
      toast(`Unblocked ${t.dataset.delDomain}`);
      load();
    } else if (t.dataset.blockIp) {
      await api.blockIp(t.dataset.blockIp);
      toast(`Blocked ${t.dataset.blockIp}`);
      load();
    } else if (t.dataset.unblockIp) {
      await api.unblockIp(t.dataset.unblockIp);
      toast(`Unblocked ${t.dataset.unblockIp}`);
      load();
    }
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

$('btn-refresh').addEventListener('click', load);
stream.on('rule_changed', load);

initShell('services', stream);
load();
stream.connect();
