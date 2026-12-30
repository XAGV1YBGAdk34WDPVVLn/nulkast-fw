/**
 * Clean async REST API v1 client for NulKast-FW.
 */
export async function apiRequest(method, path, body, signal) {
  const opts = { method, headers: {}, signal };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch('/api/v1' + path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

export const api = {
  get: (path, signal) => apiRequest('GET', path, undefined, signal),
  post: (path, body, signal) => apiRequest('POST', path, body, signal),
  del: (path, signal) => apiRequest('DELETE', path, undefined, signal),

  status: (s) => apiRequest('GET', '/status', undefined, s),
  telemetry: (s) => apiRequest('GET', '/telemetry', undefined, s),
  bandwidthTop: (s) => apiRequest('GET', '/bandwidth/top', undefined, s),
  networkPeers: (s) => apiRequest('GET', '/network/peers', undefined, s),
  services: (s) => apiRequest('GET', '/services', undefined, s),
  blocked: (s) => apiRequest('GET', '/blocked', undefined, s),
  rules: (s) => apiRequest('GET', '/rules', undefined, s),
  ipMetadata: (s) => apiRequest('GET', '/rules/ip-metadata', undefined, s),
  devices: (s) => apiRequest('GET', '/devices', undefined, s),
  flows: (limit = 100, s) => apiRequest('GET', `/flows?limit=${limit}`, undefined, s),
  dnsQueries: (limit = 100, s) => apiRequest('GET', `/dns/queries?limit=${limit}`, undefined, s),
  dnsHosts: (s) => apiRequest('GET', '/dns/hosts', undefined, s),
  alerts: (limit = 100, s) => apiRequest('GET', `/alerts?limit=${limit}`, undefined, s),
  idsStatus: (s) => apiRequest('GET', '/ids/status', undefined, s),
  idsRules: (s) => apiRequest('GET', '/ids/rules', undefined, s),
  saveCustomRules: (content) => apiRequest('POST', '/ids/custom-rules', { content }),
  syncFeed: (source) => apiRequest('POST', '/feeds/sync', { source }),
  sqm: (s) => apiRequest('GET', '/sqm', undefined, s),
  internetBlock: (s) => apiRequest('GET', '/internet-block', undefined, s),
  audit: (limit = 100, s) => apiRequest('GET', `/audit?limit=${limit}`, undefined, s),

  blockIp: (ip) => apiRequest('POST', '/rules/ips', { ip }),
  unblockIp: (ip) => apiRequest('DELETE', `/rules/ips/${ip}`),
  blockDomain: (domain) => apiRequest('POST', '/rules/domains', { domain }),
  unblockDomain: (domain) => apiRequest('DELETE', `/rules/domains/${encodeURIComponent(domain)}`),
  allowPort: (proto, port) => apiRequest('POST', '/rules/ports', { proto, port }),
  closePort: (proto, port) => apiRequest('DELETE', `/rules/ports/${proto}/${port}`),
  saveHost: (domain, ip) => apiRequest('POST', '/dns/hosts', { domain, ip }),
  deleteHost: (domain) => apiRequest('DELETE', `/dns/hosts/${encodeURIComponent(domain)}`),
  pauseDevice: (mac) => apiRequest('POST', `/devices/${encodeURIComponent(mac)}/pause`),
  unpauseDevice: (mac) => apiRequest('DELETE', `/devices/${encodeURIComponent(mac)}/pause`),
  saveDeviceMeta: (mac, payload) => apiRequest('PUT', `/devices/${encodeURIComponent(mac)}/meta`, payload),
  deviceDetail: (ip, s) => apiRequest('GET', `/devices/${encodeURIComponent(ip)}/detail`, undefined, s),
  setIdsMode: (mode) => apiRequest('POST', '/ids/mode', { mode }),
  importFeed: (format, content) => apiRequest('POST', '/feeds/import', { format, content, apply: true }),
  updateSqm: (payload) => apiRequest('POST', '/sqm', payload),
  updateInternetBlock: (payload) => apiRequest('PUT', '/internet-block', payload),
  addExemptMac: (mac) => apiRequest('POST', '/internet-block/exempt', { mac }),
  removeExemptMac: (mac) => apiRequest('DELETE', `/internet-block/exempt/${encodeURIComponent(mac)}`),
  createSchedule: (payload) => apiRequest('POST', '/internet-block/schedules', payload),
  updateSchedule: (id, payload) => apiRequest('PUT', `/internet-block/schedules/${encodeURIComponent(id)}`, payload),
  deleteSchedule: (id) => apiRequest('DELETE', `/internet-block/schedules/${encodeURIComponent(id)}`),
  confirmRollback: () => apiRequest('POST', '/firewall/confirm'),
  triggerRollback: () => apiRequest('POST', '/firewall/rollback'),
};
