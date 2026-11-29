import { fmtBps } from './ui.js';

/**
 * Zero-dependency HiDPI Canvas dual-series throughput chart.
 * Automatically adapts to Dark, Light, and High Contrast CSS theme tokens.
 */
export class ThroughputChart {
  constructor(canvas, maxPoints = 60) {
    this.canvas = canvas;
    this.maxPoints = maxPoints;
    this.rx = [];
    this.tx = [];
    window.addEventListener('nulkast:theme-change', () => this.draw());
    window.addEventListener('resize', () => this.draw());
  }

  setSeries(rxPoints, txPoints) {
    this.rx = rxPoints.slice(-this.maxPoints);
    this.tx = txPoints.slice(-this.maxPoints);
    this.draw();
  }

  push(rxBps, txBps) {
    this.rx.push(Number(rxBps || 0));
    this.tx.push(Number(txBps || 0));
    if (this.rx.length > this.maxPoints) this.rx.shift();
    if (this.tx.length > this.maxPoints) this.tx.shift();
    this.draw();
  }

  draw() {
    const canvas = this.canvas;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const dpr = window.devicePixelRatio || 1;
    const w = Math.floor(rect.width * dpr);
    const h = Math.floor(rect.height * dpr);
    if (canvas.width !== w || canvas.height !== h) {
      canvas.width = w;
      canvas.height = h;
    }

    const ctx = canvas.getContext('2d');
    const cs = getComputedStyle(document.documentElement);
    const border = cs.getPropertyValue('--border').trim() || '#2a313c';
    const muted = cs.getPropertyValue('--muted').trim() || '#8b949e';
    const rxCol = cs.getPropertyValue('--rx').trim() || '#38bdf8';
    const rxFill = cs.getPropertyValue('--rx-fill').trim() || 'rgba(56,189,248,0.16)';
    const txCol = cs.getPropertyValue('--tx').trim() || '#a78bfa';
    const txFill = cs.getPropertyValue('--tx-fill').trim() || 'rgba(167,139,250,0.16)';

    ctx.clearRect(0, 0, w, h);

    const padL = 8 * dpr;
    const padR = 8 * dpr;
    const padT = 18 * dpr;
    const padB = 18 * dpr;
    const cw = w - padL - padR;
    const ch = h - padT - padB;

    const maxVal = Math.max(100_000, ...this.rx, ...this.tx);

    // Horizontal grid lines
    ctx.strokeStyle = border;
    ctx.lineWidth = Math.max(1, dpr * 0.8);
    ctx.setLineDash([3 * dpr, 3 * dpr]);
    for (let i = 0; i <= 3; i++) {
      const y = padT + (ch * i) / 3;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + cw, y);
      ctx.stroke();
    }
    ctx.setLineDash([]);

    // Peak label
    ctx.fillStyle = muted;
    ctx.font = `${11 * dpr}px ui-monospace, SFMono-Regular, Menlo, monospace`;
    ctx.fillText(`peak ${fmtBps(maxVal)}`, padL + 4 * dpr, padT - 5 * dpr);

    const plot = (series, stroke, fill) => {
      if (series.length < 2) return;
      const step = cw / Math.max(1, this.maxPoints - 1);
      const startX = padL + cw - (series.length - 1) * step;

      ctx.beginPath();
      series.forEach((v, idx) => {
        const x = startX + idx * step;
        const y = padT + ch - (Math.min(v, maxVal) / maxVal) * ch;
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2 * dpr;
      ctx.stroke();

      ctx.lineTo(startX + (series.length - 1) * step, padT + ch);
      ctx.lineTo(startX, padT + ch);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    };

    plot(this.rx, rxCol, rxFill);
    plot(this.tx, txCol, txFill);
  }
}
