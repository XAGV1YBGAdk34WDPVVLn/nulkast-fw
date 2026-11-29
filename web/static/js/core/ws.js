/**
 * Topic-filtered, lag-resilient async WebSocket hub.
 * Subscribes only to the topics the active page needs (?topics=...).
 */
export class EventStream {
  constructor(topics = ['telemetry', 'rule']) {
    this.topics = topics;
    this.listeners = new Map();
    this.statusListeners = new Set();
    this.ws = null;
    this.closed = false;
    this.backoffMs = 800;
    this.reconnectTimer = null;
  }

  on(eventType, handler) {
    if (!this.listeners.has(eventType)) this.listeners.set(eventType, new Set());
    this.listeners.get(eventType).add(handler);
    return () => this.listeners.get(eventType)?.delete(handler);
  }

  onStatus(handler) {
    this.statusListeners.add(handler);
    return () => this.statusListeners.delete(handler);
  }

  emitStatus(state) {
    this.statusListeners.forEach((fn) => fn(state));
  }

  connect() {
    this.closed = false;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const qs = this.topics.length ? `?topics=${encodeURIComponent(this.topics.join(','))}` : '';
    const url = `${proto}//${location.host}/api/v1/ws/events${qs}`;
    this.emitStatus('connecting');

    const ws = new WebSocket(url);
    this.ws = ws;

    ws.onopen = () => {
      this.backoffMs = 800;
      this.emitStatus('live');
    };

    ws.onmessage = (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch (_) {
        return;
      }
      const handlers = this.listeners.get(msg.type);
      if (handlers) {
        handlers.forEach((fn) => fn(msg.data, msg));
      }
      const wild = this.listeners.get('*');
      if (wild) {
        wild.forEach((fn) => fn(msg));
      }
    };

    ws.onerror = () => {
      try { ws.close(); } catch (_) {}
    };

    ws.onclose = () => {
      if (this.closed) return;
      this.emitStatus('reconnecting');
      const delay = this.backoffMs;
      this.backoffMs = Math.min(this.backoffMs * 1.6, 8000);
      this.reconnectTimer = setTimeout(() => this.connect(), delay);
    };
  }

  disconnect() {
    this.closed = true;
    clearTimeout(this.reconnectTimer);
    if (this.ws) {
      try { this.ws.close(); } catch (_) {}
      this.ws = null;
    }
  }
}
