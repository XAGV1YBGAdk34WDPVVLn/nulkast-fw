import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, initShell, toast } from '../core/ui.js';

const stream = new EventStream(['rule']);
let rulesCache = { blocked_ips: [], blocked_domains: [], allowed_ports: [] };
let ipMeta = {};
let ipFilter = '';

function renderBlockedIps() {
  const all = rulesCache.blocked_ips || [];
  const filtered = ipFilter
    ? all.filter((ip) => {
        const m = ipMeta[ip] || {};
        const hay = `${ip} ${m.country || ''} ${m.asn || ''} ${m.org || ''} ${m.registry || ''} ${m.source || ''}`.toLowerCase();
        return hay.includes(ipFilter);
      })
    : all;

  const cap = 200;
  const slice = filtered.slice(0, cap);
  $('ips-shown').textContent = filtered.length > cap
    ? `showing ${cap} of ${filtered.length} (filter to narrow)`
    : `${filtered.length} shown`;

  $('list-ips').innerHTML = slice.map((ip) => {
    const m = ipMeta[ip];
    const metaHtml = m
      ? `<div class="muted" style="margin-top:2px;font-family:inherit;font-size:11px;">
           ${m.country ? `<span class="badge badge-info">${esc(m.country)}</span> ` : ''}
           ${m.asn ? `<span class="mono">${esc(m.asn)}</span> · ` : ''}
           ${esc(m.org || m.registry || 'Unknown')}
           ${m.source ? ` · <em>${esc(m.source)}</em>` : ''}
         </div>`
      : '';
    return `<li>
      <div style="min-width:0;overflow:hidden;text-overflow:ellipsis;">
        <div><strong>${esc(ip)}</strong></div>
        ${metaHtml}
      </div>
      <button type="button" class="btn btn-ghost" data-del-ip="${esc(ip)}">Remove</button>
    </li>`;
  }).join('') || '<li class="muted">No matching blocked IPs</li>';
}

async function load() {
  try {
    const [rules, meta] = await Promise.all([api.rules(), api.ipMetadata().catch(() => ({}))]);
    rulesCache = rules;
    ipMeta = meta || {};
    $('cnt-ips').textContent = rules.blocked_ips.length;
    $('cnt-domains').textContent = rules.blocked_domains.length;
    $('cnt-ports').textContent = rules.allowed_ports.length;

    renderBlockedIps();

    $('list-domains').innerHTML = rules.blocked_domains.map((d) =>
      `<li><span>${esc(d)}</span><button type="button" class="btn btn-ghost" data-del-domain="${esc(d)}">Remove</button></li>`
    ).join('') || '<li class="muted">No sinkholed domains</li>';

    $('list-ports').innerHTML = rules.allowed_ports.map((p) =>
      `<li><span>${esc(p.proto)}/${esc(p.port)}</span><button type="button" class="btn btn-ghost" data-del-proto="${esc(p.proto)}" data-del-port="${esc(p.port)}">Close</button></li>`
    ).join('') || '<li class="muted">No open WAN ports</li>';
  } catch (err) {
    toast('Rules error: ' + err.message);
  }
}

$('filter-ips').addEventListener('input', (e) => {
  ipFilter = e.target.value.trim().toLowerCase();
  renderBlockedIps();
});

$('btn-refresh').addEventListener('click', load);

$('form-ip').addEventListener('submit', async (e) => {
  e.preventDefault();
  const ip = $('input-ip').value.trim();
  try {
    await api.blockIp(ip);
    $('input-ip').value = '';
    toast(`Blocked ${ip}`);
    load();
  } catch (err) { toast('Error: ' + err.message); }
});

$('form-domain').addEventListener('submit', async (e) => {
  e.preventDefault();
  const domain = $('input-domain').value.trim();
  try {
    await api.blockDomain(domain);
    $('input-domain').value = '';
    toast(`Sinkholed ${domain}`);
    load();
  } catch (err) { toast('Error: ' + err.message); }
});

$('form-port').addEventListener('submit', async (e) => {
  e.preventDefault();
  const proto = $('input-proto').value;
  const port = parseInt($('input-port').value, 10);
  try {
    await api.allowPort(proto, port);
    $('input-port').value = '';
    toast(`Opened ${proto}/${port}`);
    load();
  } catch (err) { toast('Error: ' + err.message); }
});

document.addEventListener('click', async (e) => {
  const t = e.target;
  try {
    if (t.dataset.delIp) {
      await api.unblockIp(t.dataset.delIp);
      toast(`Unblocked ${t.dataset.delIp}`);
      load();
    } else if (t.dataset.delDomain) {
      await api.unblockDomain(t.dataset.delDomain);
      toast(`Removed ${t.dataset.delDomain}`);
      load();
    } else if (t.dataset.delPort) {
      await api.closePort(t.dataset.delProto, t.dataset.delPort);
      toast(`Closed ${t.dataset.delProto}/${t.dataset.delPort}`);
      load();
    }
  } catch (err) { toast('Error: ' + err.message); }
});

stream.on('rule_changed', load);

initShell('rules', stream);
load();
stream.connect();
