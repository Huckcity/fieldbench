/**
 * High-DPI HTML5 Canvas Dual-Cursor Oscilloscope with STL Violation Band overlay.
 * Supports pan, wheel zoom, min/max envelope rendering, and zero-order-hold cursor sampling.
 */

import { SCOPE_COLORS, fmtNum } from "./wasm_bridge.js";

const PLOT_PAD = { left: 54, right: 16, top: 22, bottom: 26 };

function computeNiceBounds(waveforms) {
  return waveforms.map((wf) => {
    let min = Infinity;
    let max = -Infinity;
    for (const b of wf.buckets || []) {
      if (b.count > 0) {
        if (b.min < min) min = b.min;
        if (b.max > max) max = b.max;
      }
    }
    if (!Number.isFinite(min) || !Number.isFinite(max)) {
      min = 0;
      max = 1;
    }
    if (Math.abs(max - min) < 1e-9) {
      const span = Math.max(1, Math.abs(min) * 0.15);
      min -= span;
      max += span;
    } else {
      const pad = (max - min) * 0.08;
      min -= pad;
      max += pad;
    }
    return { min, max };
  });
}

function drawOscilloscopeScene(canvas, opts) {
  const {
    waveforms = [],
    startNs = 0,
    endNs = 1,
    violations = [],
    cursorA = null,
    cursorB = null,
    compact = false,
  } = opts;

  const rect = canvas.getBoundingClientRect();
  const width = Math.max(240, Math.floor(rect.width || canvas.clientWidth || 640));
  const height = Math.max(140, Math.floor(rect.height || canvas.clientHeight || 260));
  const dpr = Math.min(2, window.devicePixelRatio || 1);

  if (canvas.width !== Math.floor(width * dpr) || canvas.height !== Math.floor(height * dpr)) {
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
  }

  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  // Anodized chassis backdrop
  ctx.fillStyle = "#0D1014";
  ctx.fillRect(0, 0, width, height);

  const pad = compact
    ? { left: 42, right: 10, top: 18, bottom: 22 }
    : PLOT_PAD;
  const plotW = Math.max(40, width - pad.left - pad.right);
  const plotH = Math.max(40, height - pad.top - pad.bottom);

  const spanNs = Math.max(1, Number(endNs) - Number(startNs));
  const xForNs = (ns) => pad.left + ((Number(ns) - Number(startNs)) / spanNs) * plotW;

  // Graticule grid
  const isNarrow = width < 560;
  ctx.strokeStyle = "#1E2631";
  ctx.lineWidth = 1;
  const vDivs = compact || isNarrow ? 4 : 8;
  const hDivs = compact ? 4 : 5;
  ctx.beginPath();
  for (let i = 0; i <= vDivs; i += 1) {
    const x = Math.round(pad.left + (plotW * i) / vDivs) + 0.5;
    ctx.moveTo(x, pad.top);
    ctx.lineTo(x, pad.top + plotH);
  }
  for (let j = 0; j <= hDivs; j += 1) {
    const y = Math.round(pad.top + (plotH * j) / hDivs) + 0.5;
    ctx.moveTo(pad.left, y);
    ctx.lineTo(pad.left + plotW, y);
  }
  ctx.stroke();

  // Plot frame hairline
  ctx.strokeStyle = "#2A3441";
  ctx.strokeRect(pad.left + 0.5, pad.top + 0.5, plotW, plotH);

  // STL Violation Bands — union overlapping intervals first so multiple failing
  // rules paint one crisp translucent band instead of washing out to opaque red.
  if (violations.length > 0) {
    const rawRanges = [];
    for (const v of violations) {
      if (v.end_ns < startNs || v.start_ns > endNs) continue;
      const s = Math.max(Number(startNs), Number(v.start_ns));
      const e = Math.min(Number(endNs), Math.max(Number(v.end_ns), s + spanNs * 0.006));
      rawRanges.push([s, e]);
    }
    rawRanges.sort((a, b) => a[0] - b[0]);
    const merged = [];
    for (const [s, e] of rawRanges) {
      if (merged.length === 0 || s > merged[merged.length - 1][1]) {
        merged.push([s, e]);
      } else if (e > merged[merged.length - 1][1]) {
        merged[merged.length - 1][1] = e;
      }
    }

    ctx.save();
    ctx.beginPath();
    ctx.rect(pad.left, pad.top, plotW, plotH);
    ctx.clip();

    for (const [s, e] of merged) {
      const x0 = Math.max(pad.left, xForNs(s));
      const x1 = Math.min(pad.left + plotW, xForNs(e));
      const bandW = Math.max(3, x1 - x0);
      ctx.fillStyle = "rgba(251, 113, 133, 0.14)";
      ctx.fillRect(x0, pad.top, bandW, plotH);
      ctx.fillStyle = "#FB7185";
      ctx.fillRect(x0, pad.top, bandW, 3);
    }
    ctx.restore();
  }

  // Empty state
  if (waveforms.length === 0) {
    ctx.fillStyle = "#9AA8B8";
    ctx.font = '12px "JetBrains Mono", monospace';
    ctx.textAlign = "center";
    ctx.fillText("Select signals above to plot waveforms", pad.left + plotW / 2, pad.top + plotH / 2);
    return;
  }

  const bounds = computeNiceBounds(waveforms);

  // CH1 engineering Y-axis ticks (tinted in CH1 cyan so multi-channel auto-scaling is unambiguous)
  ctx.fillStyle = SCOPE_COLORS[0];
  ctx.font = '10px "JetBrains Mono", monospace';
  ctx.textAlign = "right";
  ctx.textBaseline = "middle";
  const b0 = bounds[0];
  for (let j = 0; j <= hDivs; j += 1) {
    const frac = 1 - j / hDivs;
    const val = b0.min + frac * (b0.max - b0.min);
    const y = pad.top + (plotH * j) / hDivs;
    ctx.fillText(fmtNum(val, Math.abs(val) >= 100 ? 0 : 1), pad.left - 6, y);
  }
  if (!compact && waveforms[0]?.unit) {
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    ctx.fillText(waveforms[0].unit, pad.left - 6, 10);
  }

  // X-axis time ticks
  ctx.fillStyle = "#9AA8B8";
  ctx.textBaseline = "top";
  for (let i = 0; i <= vDivs; i += 1) {
    const tNs = Number(startNs) + (spanNs * i) / vDivs;
    const x = pad.left + (plotW * i) / vDivs;
    const label = spanNs < 2_000_000_000
      ? `${(tNs / 1e6).toFixed(0)}ms`
      : `${(tNs / 1e9).toFixed(2)}s`;
    ctx.textAlign = i === 0 ? "left" : i === vDivs ? "right" : "center";
    ctx.fillText(label, x, pad.top + plotH + 6);
  }

  // Draw channel envelopes + traces
  ctx.save();
  ctx.beginPath();
  ctx.rect(pad.left, pad.top, plotW, plotH);
  ctx.clip();

  waveforms.forEach((wf, idx) => {
    const color = SCOPE_COLORS[idx % SCOPE_COLORS.length];
    const { min, max } = bounds[idx];
    const yRange = Math.max(1e-9, max - min);
    const yForVal = (v) => pad.top + plotH - ((v - min) / yRange) * plotH;
    const buckets = wf.buckets || [];
    if (buckets.length === 0) return;

    // Min/max envelope spikes
    ctx.strokeStyle = color;
    ctx.globalAlpha = 0.35;
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (const b of buckets) {
      if (b.count <= 0) continue;
      const midNs = (Number(b.start_ns) + Number(b.end_ns)) / 2;
      const x = xForNs(midNs);
      const yMin = yForVal(b.min);
      const yMax = yForVal(b.max);
      if (Math.abs(yMin - yMax) >= 0.75) {
        ctx.moveTo(x, yMin);
        ctx.lineTo(x, yMax);
      }
    }
    ctx.stroke();

    // Primary crisp signal polyline
    ctx.globalAlpha = 1;
    ctx.strokeStyle = color;
    ctx.lineWidth = compact ? 1.5 : 1.85;
    ctx.beginPath();
    let started = false;
    for (const b of buckets) {
      if (b.count <= 0) continue;
      const midNs = (Number(b.start_ns) + Number(b.end_ns)) / 2;
      const x = xForNs(midNs);
      const y = yForVal(b.last);
      if (!started) {
        ctx.moveTo(x, y);
        started = true;
      } else {
        ctx.lineTo(x, y);
      }
    }
    ctx.stroke();
  });

  ctx.restore();

  // Top legend bar inside scope header
  ctx.font = '10px "JetBrains Mono", monospace';
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";
  const violLabel = violations.length > 0 && !compact
    ? (isNarrow ? `STL FAIL (${violations.length})` : `STL VIOLATION BANDS (${violations.length})`)
    : "";
  const rightLimit = violLabel
    ? width - pad.right - ctx.measureText(violLabel).width - 14
    : width - pad.right;
  let lx = pad.left;
  waveforms.forEach((wf, idx) => {
    const color = SCOPE_COLORS[idx % SCOPE_COLORS.length];
    const shortName = wf.signal_path.split(".").pop() || wf.signal_path;
    const unit = wf.unit && !isNarrow ? ` [${wf.unit}]` : "";
    const text = `CH${idx + 1} ${shortName}${unit}`;
    const itemW = ctx.measureText(text).width + 20;
    if (lx + itemW > rightLimit) return;
    ctx.fillStyle = color;
    ctx.fillRect(lx, 6, 8, 8);
    ctx.fillStyle = "#ECF1F6";
    ctx.fillText(text, lx + 12, 10);
    lx += itemW + 4;
  });

  if (violLabel) {
    ctx.fillStyle = "#FB7185";
    ctx.textAlign = "right";
    ctx.fillText(violLabel, width - pad.right, 10);
  }

  // Dual Measurement Cursors A & B
  const drawCursor = (ns, label, color) => {
    if (ns === null || ns === undefined) return;
    const x = xForNs(ns);
    if (x < pad.left || x > pad.left + plotW) return;
    ctx.save();
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.25;
    ctx.setLineDash([4, 3]);
    ctx.beginPath();
    ctx.moveTo(Math.round(x) + 0.5, pad.top);
    ctx.lineTo(Math.round(x) + 0.5, pad.top + plotH);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = color;
    ctx.fillRect(x - 8, pad.top, 16, 13);
    ctx.fillStyle = "#0D1014";
    ctx.font = 'bold 9.5px "JetBrains Mono", monospace';
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(label, x, pad.top + 6.5);
    ctx.restore();
  };

  drawCursor(cursorA, "A", "#F59E0B");
  drawCursor(cursorB, "B", "#22D3EE");
}

export function renderMiniScope(canvas, waveforms, startNs, endNs, violations = []) {
  drawOscilloscopeScene(canvas, {
    waveforms,
    startNs,
    endNs,
    violations,
    compact: true,
  });
}

export class OscilloscopeController {
  constructor(canvas, callbacks) {
    this.canvas = canvas;
    this.cb = callbacks;
    this.waveforms = [];
    this.startNs = 0;
    this.endNs = 1;
    this.violations = [];
    this.cursorA = null;
    this.cursorB = null;
    this.dragging = false;
    this.dragMoved = false;
    this.dragStartX = 0;
    this.dragInitStartNs = 0;
    this.dragInitEndNs = 0;

    this._bindEvents();
    this._ro = new ResizeObserver(() => this.redraw());
    this._ro.observe(canvas);
  }

  setData({ waveforms, startNs, endNs, violations, cursorA, cursorB }) {
    this.waveforms = waveforms || [];
    this.startNs = Number(startNs || 0);
    this.endNs = Math.max(this.startNs + 1, Number(endNs || 1));
    this.violations = violations || [];
    this.cursorA = cursorA;
    this.cursorB = cursorB;
    this.redraw();
  }

  redraw() {
    drawOscilloscopeScene(this.canvas, {
      waveforms: this.waveforms,
      startNs: this.startNs,
      endNs: this.endNs,
      violations: this.violations,
      cursorA: this.cursorA,
      cursorB: this.cursorB,
      compact: false,
    });
  }

  _nsFromClientX(clientX) {
    const rect = this.canvas.getBoundingClientRect();
    const plotW = Math.max(40, rect.width - PLOT_PAD.left - PLOT_PAD.right);
    const rel = Math.max(0, Math.min(1, (clientX - rect.left - PLOT_PAD.left) / plotW));
    return Math.round(this.startNs + rel * (this.endNs - this.startNs));
  }

  _bindEvents() {
    this.canvas.addEventListener("pointerdown", (e) => {
      this.dragging = true;
      this.dragMoved = false;
      this.dragStartX = e.clientX;
      this.dragInitStartNs = this.startNs;
      this.dragInitEndNs = this.endNs;
      try {
        this.canvas.setPointerCapture?.(e.pointerId);
      } catch {
        // Synthetic PointerEvents in automated tests have no active hardware pointer ID
      }
    });

    this.canvas.addEventListener("pointermove", (e) => {
      if (!this.dragging) return;
      const dx = e.clientX - this.dragStartX;
      if (Math.abs(dx) > 4) this.dragMoved = true;
      if (!this.dragMoved) return;
      const rect = this.canvas.getBoundingClientRect();
      const plotW = Math.max(40, rect.width - PLOT_PAD.left - PLOT_PAD.right);
      const span = this.dragInitEndNs - this.dragInitStartNs;
      const shiftNs = -Math.round((dx / plotW) * span);
      this.cb.onPan?.(this.dragInitStartNs + shiftNs, this.dragInitEndNs + shiftNs);
    });

    const finishPointer = (e) => {
      if (!this.dragging) return;
      this.dragging = false;
      if (!this.dragMoved) {
        const ns = this._nsFromClientX(e.clientX);
        this.cb.onCursorPick?.(ns, e.shiftKey ? "B" : null);
      }
    };

    this.canvas.addEventListener("pointerup", finishPointer);
    this.canvas.addEventListener("pointercancel", () => {
      this.dragging = false;
    });

    this.canvas.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        const factor = e.deltaY < 0 ? 0.72 : 1.38;
        const pivotNs = this._nsFromClientX(e.clientX);
        this.cb.onZoom?.(factor, pivotNs);
      },
      { passive: false }
    );
  }
}
