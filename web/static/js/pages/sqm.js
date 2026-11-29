import { api } from '../core/api.js';
import { EventStream } from '../core/ws.js';
import { $, initShell, toast } from '../core/ui.js';

const stream = new EventStream(['rule']);

async function load() {
  try {
    const sqm = await api.sqm();
    $('sqm-enabled').checked = !!sqm.enabled;
    $('sqm-dl').value = sqm.download_mbps;
    $('sqm-ul').value = sqm.upload_mbps;
    $('sqm-overhead').value = sqm.overhead || 'docsis';
    $('sqm-stats').textContent = `Egress (${sqm.wan}):\n${sqm.egress_qdisc || '(none)'}\n\nIngress (${sqm.ifb_dev}):\n${sqm.ingress_qdisc || '(none)'}`;
  } catch (err) {
    toast('SQM error: ' + err.message);
  }
}

$('btn-refresh').addEventListener('click', load);

$('form-sqm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api.updateSqm({
      enabled: $('sqm-enabled').checked,
      download_mbps: parseInt($('sqm-dl').value, 10),
      upload_mbps: parseInt($('sqm-ul').value, 10),
      overhead: $('sqm-overhead').value,
    });
    toast('SQM configuration saved & applied');
    load();
  } catch (err) {
    toast('Error: ' + err.message);
  }
});

stream.on('rule_changed', load);

initShell('sqm', stream);
load();
stream.connect();
