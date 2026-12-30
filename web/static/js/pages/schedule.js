import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, esc, fmtTime, initShell, toast } from '../core/ui.js';

const stream = new EventStream(['rule']);
const ALL_DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
const DAY_LABELS = { sun: 'Sun', mon: 'Mon', tue: 'Tue', wed: 'Wed', thu: 'Thu', fri: 'Fri', sat: 'Sat' };

let ibData = null;
let lanDevices = [];
let pickerFilter = '';

function deviceDisplayName(d) {
  return d.alias || d.hostname || d.vendor || d.ip || d.mac;
}

function getSelectedDays() {
  const days = [];
  $('day-pills').querySelectorAll('.pill.active').forEach((el) => {
    days.push(el.dataset.day);
  });
  return days;
}

function setSelectedDays(days) {
  const set = new Set((days && days.length ? days : ALL_DAYS).map((d) => d.toLowerCase()));
  $('day-pills').querySelectorAll('.pill').forEach((el) => {
    el.classList.toggle('active', set.has(el.dataset.day));
  });
}

function updateOvernightHint() {
  const start = $('sched-start').value || '22:00';
  const end = $('sched-end').value || '06:30';
  const hint = $('overnight-hint');
  if (start > end) {
    hint.textContent = `Overnight: blocks ${start} → ${end} next morning`;
    hint.className = 'badge badge-info';
  } else if (start === end) {
    hint.textContent = 'Full 24-hour block on selected days';
    hint.className = 'badge badge-warn';
  } else {
    hint.textContent = `Same-day window: ${start} → ${end}`;
    hint.className = 'badge badge-info';
  }
}

function resetScheduleForm() {
  $('sched-edit-id').value = '';
  $('sched-name').value = '';
  $('sched-start').value = '22:00';
  $('sched-end').value = '06:30';
  $('sched-enabled').checked = true;
  $('sched-extra-exempt').value = '';
  setSelectedDays(['sun', 'mon', 'tue', 'wed', 'thu']);
  $('sched-form-heading').textContent = 'Internet Block Schedules';
  $('btn-save-sched').textContent = 'Add Schedule';
  $('btn-cancel-edit').classList.add('hidden');
  updateOvernightHint();
}

function startEditSchedule(s) {
  $('sched-edit-id').value = s.id;
  $('sched-name').value = s.name;
  $('sched-start').value = s.start;
  $('sched-end').value = s.end;
  $('sched-enabled').checked = !!s.enabled;
  $('sched-extra-exempt').value = (s.exempt_macs || []).join(', ');
  setSelectedDays(s.days && s.days.length ? s.days : ALL_DAYS);
  $('sched-form-heading').textContent = `Edit Schedule — ${s.name}`;
  $('btn-save-sched').textContent = 'Save Changes';
  $('btn-cancel-edit').classList.remove('hidden');
  updateOvernightHint();
  $('form-schedule').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function render() {
  if (!ibData) return;
  const cfg = ibData.config || {};
  const eff = ibData.effective || {};
  const exemptMacs = (cfg.exempt_macs || []).map((m) => m.toLowerCase());
  const exemptSet = new Set(exemptMacs);
  const schedules = cfg.schedules || [];
  const activeIds = new Set(eff.active_schedule_ids || []);

  // Build MAC -> device lookup
  const devByMac = new Map();
  for (const d of lanDevices) {
    if (d.mac) devByMac.set(d.mac.toLowerCase(), d);
  }

  // KPIs
  const stateEl = $('kpi-state');
  const reasonEl = $('kpi-reason');
  const masterBadge = $('master-badge');
  const toggleBtn = $('btn-toggle-block-now');

  if (eff.active) {
    stateEl.textContent = 'BLOCKED';
    stateEl.style.color = 'var(--danger-text)';
    const detail = eff.reason === 'manual'
      ? 'Manual override active'
      : `Schedule: ${(eff.active_schedule_names || []).join(', ')}`;
    reasonEl.textContent = `${detail} · ${(eff.exempt_macs || []).length} excluded`;
    masterBadge.textContent = eff.reason === 'manual' ? 'Blocked (Manual)' : 'Blocked (Scheduled)';
    masterBadge.className = 'badge badge-danger';
  } else if (eff.reason === 'snoozed') {
    stateEl.textContent = 'SNOOZED';
    stateEl.style.color = 'var(--warn-text)';
    reasonEl.textContent = `Allowed until ${fmtTime(eff.snoozed_until_unix)}`;
    masterBadge.textContent = 'Snoozed (Allowed)';
    masterBadge.className = 'badge badge-warn';
  } else {
    stateEl.textContent = 'OPEN';
    stateEl.style.color = 'var(--ok-text)';
    reasonEl.textContent = 'All non-paused devices have internet';
    masterBadge.textContent = 'Internet Open';
    masterBadge.className = 'badge badge-ok';
  }

  if (cfg.block_now) {
    toggleBtn.textContent = 'Restore Internet (Turn Off Manual Block)';
    toggleBtn.className = 'btn btn-ok';
  } else {
    toggleBtn.textContent = 'Block Internet Now';
    toggleBtn.className = 'btn btn-danger';
  }

  if (eff.snoozed_until_unix) {
    $('snooze-status').textContent = `Scheduled blocking snoozed until ${fmtTime(eff.snoozed_until_unix)}.`;
    $('btn-clear-snooze').classList.remove('hidden');
  } else {
    $('snooze-status').textContent = 'Pause scheduled blocking temporarily without editing schedules.';
    $('btn-clear-snooze').classList.add('hidden');
  }

  const clockStr = (eff.local_time || '').split(' ').pop() || '--:--';
  $('kpi-clock').textContent = `${(eff.weekday || '').toUpperCase()} ${clockStr}`;
  $('kpi-tz').textContent = eff.timezone || 'System timezone';
  $('kpi-exempt').textContent = exemptMacs.length;
  $('kpi-exempt-sub').textContent = exemptMacs.length === 1 ? '1 device always allowed' : `${exemptMacs.length} devices always allowed`;
  $('exempt-count-badge').textContent = `${exemptMacs.length} excluded`;

  const enabledCount = schedules.filter((s) => s.enabled).length;
  $('kpi-scheds').textContent = schedules.length;
  $('kpi-scheds-sub').textContent = `${enabledCount} enabled · ${activeIds.size} active now`;

  if (document.activeElement !== $('input-tz')) {
    $('input-tz').value = cfg.timezone || '';
  }

  // Excluded devices list
  $('exempt-list').innerHTML = exemptMacs.map((mac) => {
    const dev = devByMac.get(mac);
    const label = dev
      ? `<strong>${esc(deviceDisplayName(dev))}</strong> <span class="muted">(${esc(dev.ip)})</span><div class="muted" style="font-size:11px;">${esc(mac)}${dev.vendor ? ' · ' + esc(dev.vendor) : ''}</div>`
      : `<strong>${esc(mac)}</strong> <span class="muted">(offline / manual MAC)</span>`;
    return `<li>
      <div style="min-width:0;">${label}</div>
      <button type="button" class="btn btn-ghost" data-remove-exempt="${esc(mac)}">Remove</button>
    </li>`;
  }).join('') || '<li class="muted">No excluded devices yet — every device will be blocked during an active window!</li>';

  // LAN device picker (show non-excluded devices first, or all with toggle)
  const filteredDevs = lanDevices.filter((d) => {
    if (!d.mac) return false;
    if (!pickerFilter) return true;
    const hay = `${d.alias || ''} ${d.hostname || ''} ${d.ip || ''} ${d.mac} ${d.vendor || ''} ${d.category || ''}`.toLowerCase();
    return hay.includes(pickerFilter);
  });
  $('picker-count').textContent = `${filteredDevs.length} LAN devices`;
  $('picker-body').innerHTML = filteredDevs.map((d) => {
    const mac = d.mac.toLowerCase();
    const isExempt = exemptSet.has(mac);
    return `<tr>
      <td>
        <strong>${esc(deviceDisplayName(d))}</strong>
        ${d.category ? `<span class="badge badge-info" style="margin-left:5px;">${esc(d.category)}</span>` : ''}
      </td>
      <td class="mono" style="font-size:12px;">
        ${esc(d.ip)}<div class="muted">${esc(mac)}</div>
      </td>
      <td style="text-align:right;">
        ${isExempt
          ? `<button type="button" class="btn btn-ghost" data-remove-exempt="${esc(mac)}">Excluded ✓</button>`
          : `<button type="button" class="btn btn-ok" data-add-exempt="${esc(mac)}">+ Exclude</button>`}
      </td>
    </tr>`;
  }).join('') || '<tr><td colspan="3" class="empty-row">No LAN devices discovered yet</td></tr>';

  // Schedules table
  $('sched-body').innerHTML = schedules.map((s) => {
    const isActive = activeIds.has(s.id);
    const daysText = (!s.days || s.days.length === 0 || s.days.length === 7)
      ? '<span class="badge badge-info">Every day</span>'
      : s.days.map((d) => `<span class="badge badge-info">${esc(DAY_LABELS[d] || d)}</span>`).join(' ');
    const overnight = s.start > s.end ? ' <span class="muted">(overnight)</span>' : '';
    const extraCount = (s.exempt_macs || []).length;
    const stateBadge = !s.enabled
      ? '<span class="badge badge-warn">Disabled</span>'
      : isActive && eff.reason === 'snoozed'
        ? '<span class="badge badge-warn">Snoozed</span>'
        : isActive
          ? '<span class="badge badge-danger">Blocking Now</span>'
          : '<span class="badge badge-ok">Armed</span>';
    return `<tr>
      <td><strong>${esc(s.name)}</strong><div class="mono muted" style="font-size:11px;">${esc(s.id)}</div></td>
      <td>${daysText}</td>
      <td class="mono"><strong>${esc(s.start)} → ${esc(s.end)}</strong>${overnight}</td>
      <td class="mono">${extraCount > 0 ? `${extraCount} extra` : '<span class="muted">global only</span>'}</td>
      <td>${stateBadge}</td>
      <td style="white-space:nowrap;">
        <button type="button" class="btn ${s.enabled ? 'btn-warn' : 'btn-ok'}" data-toggle-sched="${esc(s.id)}">${s.enabled ? 'Disable' : 'Enable'}</button>
        <button type="button" class="btn btn-ghost" data-edit-sched="${esc(s.id)}">Edit</button>
        <button type="button" class="btn btn-danger" data-del-sched="${esc(s.id)}">Delete</button>
      </td>
    </tr>`;
  }).join('') || '<tr><td colspan="6" class="empty-row">No schedules configured yet. Add one above (e.g. Weeknight Bedtime 22:00 → 06:30).</td></tr>';
}

async function load() {
  try {
    const [ib, devs] = await Promise.all([
      api.internetBlock(),
      api.devices().catch(() => []),
    ]);
    ibData = ib;
    lanDevices = Array.isArray(devs) ? devs : [];
    render();
  } catch (err) {
    toast('Schedule error: ' + err.message);
  }
}

$('btn-refresh').addEventListener('click', load);

$('btn-toggle-block-now').addEventListener('click', async () => {
  if (!ibData) return;
  const next = !ibData.config.block_now;
  try {
    ibData = await api.updateInternetBlock({ block_now: next });
    toast(next ? 'Internet blocked for all non-excluded devices' : 'Manual internet block turned off');
    render();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

document.querySelectorAll('[data-snooze]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const mins = parseInt(btn.dataset.snooze, 10);
    try {
      ibData = await api.updateInternetBlock({ snooze_minutes: mins });
      toast(mins > 0 ? `Internet allowed for ${mins} minutes` : 'Snooze cleared — schedules resumed');
      render();
    } catch (err) {
      toast('Error: ' + err.message);
    }
  });
});

$('form-tz').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    ibData = await api.updateInternetBlock({ timezone: $('input-tz').value.trim() });
    toast('Timezone saved');
    render();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

$('form-exempt-mac').addEventListener('submit', async (e) => {
  e.preventDefault();
  const mac = $('input-exempt-mac').value.trim();
  try {
    ibData = await api.addExemptMac(mac);
    $('input-exempt-mac').value = '';
    toast(`Excluded ${mac}`);
    render();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

$('picker-q').addEventListener('input', (e) => {
  pickerFilter = e.target.value.trim().toLowerCase();
  render();
});

$('day-pills').addEventListener('click', (e) => {
  const pill = e.target.closest('.pill[data-day]');
  if (!pill) return;
  pill.classList.toggle('active');
});

document.querySelectorAll('[data-day-preset]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const p = btn.dataset.dayPreset;
    if (p === 'everyday') setSelectedDays(ALL_DAYS);
    else if (p === 'school') setSelectedDays(['sun', 'mon', 'tue', 'wed', 'thu']);
    else if (p === 'weekdays') setSelectedDays(['mon', 'tue', 'wed', 'thu', 'fri']);
    else if (p === 'weekend') setSelectedDays(['fri', 'sat']);
  });
});

$('sched-start').addEventListener('input', updateOvernightHint);
$('sched-end').addEventListener('input', updateOvernightHint);
$('btn-cancel-edit').addEventListener('click', resetScheduleForm);

$('form-schedule').addEventListener('submit', async (e) => {
  e.preventDefault();
  const editId = $('sched-edit-id').value.trim();
  const days = getSelectedDays();
  if (days.length === 0) {
    toast('Select at least one day of the week');
    return;
  }
  const extraRaw = $('sched-extra-exempt').value.trim();
  const extraMacs = extraRaw
    ? extraRaw.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
    : [];
  const payload = {
    name: $('sched-name').value.trim(),
    enabled: $('sched-enabled').checked,
    days: days.length === 7 ? [] : days,
    start: $('sched-start').value,
    end: $('sched-end').value,
    exempt_macs: extraMacs,
  };
  try {
    if (editId) {
      ibData = await api.updateSchedule(editId, payload);
      toast(`Updated schedule "${payload.name}"`);
    } else {
      ibData = await api.createSchedule(payload);
      toast(`Added schedule "${payload.name}"`);
    }
    resetScheduleForm();
    render();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

document.addEventListener('click', async (e) => {
  const addEx = e.target.closest('[data-add-exempt]');
  if (addEx) {
    try {
      ibData = await api.addExemptMac(addEx.dataset.addExempt);
      toast(`Excluded ${addEx.dataset.addExempt}`);
      render();
    } catch (err) { toast('Error: ' + err.message); }
    return;
  }
  const remEx = e.target.closest('[data-remove-exempt]');
  if (remEx) {
    try {
      ibData = await api.removeExemptMac(remEx.dataset.removeExempt);
      toast(`Removed ${remEx.dataset.removeExempt} from exclusions`);
      render();
    } catch (err) { toast('Error: ' + err.message); }
    return;
  }
  const togSched = e.target.closest('[data-toggle-sched]');
  if (togSched && ibData) {
    const s = (ibData.config.schedules || []).find((x) => x.id === togSched.dataset.toggleSched);
    if (!s) return;
    try {
      ibData = await api.updateSchedule(s.id, { ...s, enabled: !s.enabled });
      toast(`${s.name} ${!s.enabled ? 'enabled' : 'disabled'}`);
      render();
    } catch (err) { toast('Error: ' + err.message); }
    return;
  }
  const editSched = e.target.closest('[data-edit-sched]');
  if (editSched && ibData) {
    const s = (ibData.config.schedules || []).find((x) => x.id === editSched.dataset.editSched);
    if (s) startEditSchedule(s);
    return;
  }
  const delSched = e.target.closest('[data-del-sched]');
  if (delSched) {
    try {
      ibData = await api.deleteSchedule(delSched.dataset.delSched);
      toast('Schedule deleted');
      if ($('sched-edit-id').value === delSched.dataset.delSched) resetScheduleForm();
      render();
    } catch (err) { toast('Error: ' + err.message); }
  }
});

stream.on('rule_changed', load);

initShell('schedule', stream);
updateOvernightHint();
load();
stream.connect();
setInterval(load, 15000);
