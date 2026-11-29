import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, fmtTime, initShell, toast } from '../core/ui.js';

const stream = new EventStream(['rule']);
let rowsCache = [];
let queryFilter = '';

function render() {
  const rows = rowsCache.filter((a) => {
    if (!queryFilter) return true;
    return `${a.actor} ${a.action} ${a.target} ${a.detail}`.toLowerCase().includes(queryFilter);
  });
  $('audit-count').textContent = `${rows.length} entries`;
  $('audit-body').innerHTML = rows.map((a) => `
    <tr>
      <td class="mono">${fmtTime(a.ts)}</td>
      <td>${esc(a.actor)}</td>
      <td><span class="badge badge-ok">${esc(a.action)}</span></td>
      <td class="mono">${esc(a.target)}</td>
      <td class="muted">${esc(a.detail)}</td>
    </tr>`).join('') || '<tr><td colspan="5" class="empty-row">No audit entries</td></tr>';
}

async function load() {
  try {
    rowsCache = await api.audit(200);
    render();
  } catch (err) {
    toast('Audit error: ' + err.message);
  }
}

$('audit-q').addEventListener('input', (e) => {
  queryFilter = e.target.value.trim().toLowerCase();
  render();
});

$('btn-refresh').addEventListener('click', load);
stream.on('rule_changed', load);

initShell('audit', stream);
load();
stream.connect();
