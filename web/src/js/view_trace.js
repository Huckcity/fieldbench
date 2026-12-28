/**
 * Tab 2: Trace & Oscilloscope
 * High-DPI Dual-Cursor Canvas Plotter (up to 5 signals + STL Violation Bands)
 * paired with a Virtualized/Paginated Bus Trace Table, Inline Bit-Matrix Preview,
 * and native multi-format binary Import/Export (ASC, BLF, MF4, CSV, PCAPNG, Candump).
 */

import { renderBitMatrix } from "./bit_matrix.js";
import { OscilloscopeController } from "./oscilloscope.js";
import {
  ensureValidSelectedSignals,
  getActiveViolations,
  hasFeature,
  notify,
  on,
  state,
} from "./state.js";
import {
  SCOPE_COLORS,
  downloadBytes,
  esc,
  fmtInt,
  fmtNum,
  fmtSec,
} from "./wasm_bridge.js";

const EXPORT_FORMATS = [
  { id: "asc", label: "ASC", ext: "asc", mime: "text/plain", pro: false },
  { id: "csv-decoded", label: "CSV", ext: "csv", mime: "text/csv", pro: false },
  { id: "candump", label: "LOG", ext: "log", mime: "text/plain", pro: false },
  { id: "pcapng", label: "PCAPNG", ext: "pcapng", mime: "application/octet-stream", pro: false },
  { id: "blf", label: "BLF", ext: "blf", mime: "application/octet-stream", pro: true },
  { id: "mf4", label: "MF4", ext: "mf4", mime: "application/octet-stream", pro: true },
];

export function initTraceView(root, actions) {
  root.innerHTML = `
    <!-- Top Half: Dual-Cursor High-DPI Oscilloscope -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">
          OSCILLOSCOPE &amp; STL OVERLAY
          <span class="panel-subtitle" id="scope-window-label">0.000 s – 6.000 s</span>
        </div>
        <div class="toolbar">
          <select id="scope-add-signal" class="select" aria-label="Add signal to oscilloscope" style="max-width:250px;font-family:var(--font-mono);font-size:11.5px;"></select>
          <button type="button" class="btn btn-xs" id="scope-add-btn">+ Plot</button>
          <button type="button" class="btn btn-xs btn-active" id="scope-mode-a" title="Click canvas to place Cursor A">Cursor A</button>
          <button type="button" class="btn btn-xs" id="scope-mode-b" title="Click canvas (or Shift+Click) to place Cursor B">Cursor B</button>
          <button type="button" class="btn btn-xs" data-zoom="1">1x</button>
          <button type="button" class="btn btn-xs" data-zoom="2">2x</button>
          <button type="button" class="btn btn-xs" data-zoom="5">5x</button>
          <button type="button" class="btn btn-xs" id="scope-reset-btn">Reset</button>
        </div>
      </div>

      <div class="signal-chip-bar" id="scope-chips"></div>

      <div class="scope-container">
        <canvas id="main-scope-canvas" aria-label="Interactive CAN Signal Oscilloscope"></canvas>
      </div>

      <div class="cursor-strip" id="scope-cursor-strip">
        <span class="muted">Click canvas to place Cursor A · Shift+Click (or toggle Cursor B) to place Cursor B · Wheel zoom · Drag pan</span>
      </div>
    </div>

    <!-- Bottom Half: Virtualized Trace Table + Inline Bit-Matrix Side Preview -->
    <div class="trace-layout">
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">
            BUS TRACE INSPECTOR
            <span class="panel-subtitle" id="trace-count-label">0 frames</span>
          </div>
          <div class="toolbar">
            <button type="button" class="btn btn-xs btn-primary" id="trace-import-btn" title="100% local in WASM — files never leave your browser">Import Local Log</button>
            <div class="export-group">
              <select id="trace-export-format" class="select mono" aria-label="Export trace format" style="padding:2px 6px;font-size:11px;">
                ${EXPORT_FORMATS.map(
                  (f) => `<option value="${f.id}">${f.label}${f.pro ? " (Pro)" : " (Free)"}</option>`
                ).join("")}
              </select>
              <button type="button" class="btn btn-xs" id="trace-export-btn">Export</button>
            </div>
          </div>
        </div>

        <div class="panel-body" style="padding-bottom:8px;border-bottom:1px solid var(--border-hairline);">
          <div class="toolbar">
            <input type="text" id="trace-filter-id" class="input mono" placeholder="CAN ID (e.g. 0x110)" style="width:145px;" aria-label="Filter by CAN ID">
            <input type="text" id="trace-filter-query" class="input mono" placeholder="Search message / ECU / signal (press /)" style="flex:1;min-width:170px;" aria-label="Search trace messages and signals">
            <select id="trace-filter-ch" class="select mono" aria-label="Filter by CAN channel">
              <option value="">All CH</option>
              <option value="0">CH0</option>
              <option value="1">CH1</option>
            </select>
            <label class="mono" style="display:inline-flex;align-items:center;gap:5px;font-size:11.5px;cursor:pointer;">
              <input type="checkbox" id="trace-filter-err"> Errors only
            </label>
            <label class="mono" style="display:inline-flex;align-items:center;gap:5px;font-size:11.5px;cursor:pointer;">
              <input type="checkbox" id="trace-filter-fd"> CAN-FD only
            </label>
            <button type="button" class="btn btn-xs" id="trace-filter-clear">Clear</button>
          </div>
        </div>

        <div class="table-scroll" style="max-height:460px;overflow-y:auto;">
          <table class="data-table">
            <thead>
              <tr>
                <th>Time (s)</th>
                <th>Δt (ms)</th>
                <th>CH</th>
                <th>ID</th>
                <th>Flags</th>
                <th>Message</th>
                <th>DLC</th>
                <th>Raw Hex Bytes</th>
                <th>Decoded Physical Signals</th>
                <th>E2E</th>
              </tr>
            </thead>
            <tbody id="trace-table-body"></tbody>
          </table>
        </div>

        <div class="panel-header" style="border-top:1px solid var(--border-hairline);border-bottom:0;">
          <span class="mono muted" id="trace-page-info" style="font-size:11.5px;">Showing 0–0 of 0</span>
          <div class="toolbar">
            <button type="button" class="btn btn-xs" id="trace-prev-btn">◀ Prev</button>
            <button type="button" class="btn btn-xs" id="trace-next-btn">Next ▶</button>
          </div>
        </div>
      </div>

      <!-- Inline Bit-Matrix Preview for Clicked Trace Row -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">INLINE BIT MATRIX <span class="panel-subtitle">Click any trace row</span></div>
          <button type="button" class="btn btn-xs" id="trace-open-schema-btn">Full Studio →</button>
        </div>
        <div class="panel-body" id="trace-inline-matrix"></div>
      </div>
    </div>
  `;

  const canvas = root.querySelector("#main-scope-canvas");
  const chipsEl = root.querySelector("#scope-chips");
  const addSelect = root.querySelector("#scope-add-signal");
  const cursorStrip = root.querySelector("#scope-cursor-strip");
  const windowLabel = root.querySelector("#scope-window-label");
  const tbody = root.querySelector("#trace-table-body");
  const countLabel = root.querySelector("#trace-count-label");
  const pageInfo = root.querySelector("#trace-page-info");
  const inlineMatrixEl = root.querySelector("#trace-inline-matrix");

  const filterIdEl = root.querySelector("#trace-filter-id");
  const filterQueryEl = root.querySelector("#trace-filter-query");
  const filterChEl = root.querySelector("#trace-filter-ch");
  const filterErrEl = root.querySelector("#trace-filter-err");
  const filterFdEl = root.querySelector("#trace-filter-fd");

  function getFullDurationNs() {
    const d = Number(state.traceSummary?.duration_ns || 0);
    if (d > 0) return d;
    let maxNs = 1_000_000_000;
    for (const s of state.signalCatalog) {
      if (s.last_ns && s.last_ns > maxNs) maxNs = Number(s.last_ns);
    }
    return maxNs;
  }

  /** What t = 0 means in the user's log: a wall-clock time, or an offset. */
  function logStartLabel() {
    const start = Number(state.traceSummary?.start_ns || 0);
    if (start === 0) return "";
    const isUnixTime = start > 946_684_800e9; // 2000-01-01
    return isUnixTime
      ? ` · t = 0 at ${new Date(start / 1e6).toISOString().replace("T", " ").slice(0, 19)} UTC`
      : ` · t = 0 at ${fmtSec(start, 3)} in the log`;
  }

  function getEffectiveWindow() {
    const full = getFullDurationNs();
    const startNs = state.scopeRange.endNs > 0 ? Math.max(0, state.scopeRange.startNs) : 0;
    const endNs = state.scopeRange.endNs > 0 ? Math.max(startNs + 1_000_000, state.scopeRange.endNs) : full;
    return { startNs, endNs, full };
  }

  const scopeCtrl = new OscilloscopeController(canvas, {
    onPan(newStart, newEnd) {
      const full = getFullDurationNs();
      const span = Math.max(5_000_000, newEnd - newStart);
      let s = Math.max(0, Math.min(full - span, newStart));
      if (span >= full) s = 0;
      state.scopeRange = { startNs: s, endNs: Math.min(full, s + span) };
      renderScope();
    },
    onZoom(factor, pivotNs) {
      const { startNs, endNs, full } = getEffectiveWindow();
      const curSpan = endNs - startNs;
      const nextSpan = Math.max(5_000_000, Math.min(full, Math.round(curSpan * factor)));
      const ratio = (pivotNs - startNs) / Math.max(1, curSpan);
      let s = Math.round(pivotNs - ratio * nextSpan);
      s = Math.max(0, Math.min(full - nextSpan, s));
      state.scopeRange = nextSpan >= full * 0.99 ? { startNs: 0, endNs: 0 } : { startNs: s, endNs: s + nextSpan };
      renderScope();
    },
    onCursorPick(ns, forced) {
      const target = forced || state.activeCursorMode;
      if (target === "B") state.cursorB = ns;
      else state.cursorA = ns;
      renderScope();
    },
  });

  function noSignalsReason() {
    if (!state.traceSummary?.frame_count) return "No capture loaded. Open a BLF, MF4, ASC, TRC or candump log.";
    if (!state.schemaOverview?.messages?.length) return "Raw frames only. Load the DBC for this bus to decode and plot its signals.";
    return `None of the CAN IDs in this capture are in ${esc(state.schemaFile || "the active database")}. Load the DBC for this bus.`;
  }

  function renderSignalControls() {
    ensureValidSelectedSignals();
    addSelect.innerHTML = state.signalCatalog
      .map((s) => `<option value="${esc(s.path)}">${esc(s.path)}${s.unit ? ` (${esc(s.unit)})` : ""}</option>`)
      .join("");

    chipsEl.innerHTML = state.selectedSignals.length === 0
      ? state.signalCatalog.length > 0
        ? `<span class="mono muted" style="font-size:11.5px;">No signals plotted. Choose a signal above and click + Plot.</span>`
        : `<span class="mono" style="font-size:12px;">${noSignalsReason()}</span>
           <button type="button" class="btn btn-xs btn-primary" data-load-dbc>Load DBC / ARXML</button>`
      : state.selectedSignals
          .map((path, idx) => {
            const color = SCOPE_COLORS[idx % SCOPE_COLORS.length];
            const entry = state.signalCatalog.find((c) => c.path === path);
            const unit = entry?.unit ? ` [${entry.unit}]` : "";
            const hasMinMax = entry && Number.isFinite(entry.min) && Number.isFinite(entry.max);
            const rangeStr = hasMinMax
              ? ` <span class="muted">${fmtNum(entry.min, 1)}..${fmtNum(entry.max, 1)}</span>`
              : "";
            return `<span class="sig-chip">
              <span class="sig-swatch" style="background:${color};"></span>
              <span>CH${idx + 1} ${esc(path)}${esc(unit)}${rangeStr}</span>
              <button type="button" class="sig-remove" data-remove-sig="${esc(path)}" title="Remove signal" aria-label="Remove ${esc(path)}">×</button>
            </span>`;
          })
          .join("");

    chipsEl.querySelector("button[data-load-dbc]")?.addEventListener("click", () => actions.triggerFilePicker());
    chipsEl.querySelectorAll("button[data-remove-sig]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.removeSig;
        state.selectedSignals = state.selectedSignals.filter((p) => p !== target);
        renderSignalControls();
        renderScope();
      });
    });
  }

  function renderCursorReadout() {
    if (!state.engine) return;
    const a = state.cursorA;
    const b = state.cursorB;
    if (a === null && b === null) {
      cursorStrip.innerHTML = `<span class="muted">Click plot to set Cursor A · Shift+Click (or Cursor B mode) to set Cursor B · Wheel zoom · Drag pan</span>`;
      return;
    }

    const sampleA = a !== null ? state.engine.sampleSignalsAt(a, state.selectedSignals) : null;
    const sampleB = b !== null ? state.engine.sampleSignalsAt(b, state.selectedSignals) : null;
    const dtNs = a !== null && b !== null ? Math.abs(b - a) : null;
    const freqHz = dtNs && dtNs > 0 ? 1e9 / dtNs : null;

    const headerParts = [
      a !== null ? `<span class="text-amber">tA = ${fmtSec(a, 4)}</span>` : `<span class="muted">tA = —</span>`,
      b !== null ? `<span class="text-cyan">tB = ${fmtSec(b, 4)}</span>` : `<span class="muted">tB = —</span>`,
      dtNs !== null ? `<span>Δt = <strong>${(dtNs / 1e6).toFixed(2)} ms</strong> (${freqHz.toFixed(1)} Hz)</span>` : "",
    ].filter(Boolean).join(" &nbsp;|&nbsp; ");

    const chReadouts = state.selectedSignals
      .map((path, idx) => {
        const color = SCOPE_COLORS[idx % SCOPE_COLORS.length];
        const va = sampleA?.samples?.find((s) => s.path === path)?.value ?? null;
        const vb = sampleB?.samples?.find((s) => s.path === path)?.value ?? null;
        const unit = sampleA?.samples?.find((s) => s.path === path)?.unit || sampleB?.samples?.find((s) => s.path === path)?.unit || "";
        const dy = va !== null && vb !== null ? vb - va : null;
        const short = path.split(".").pop();
        return `<span>
          <span style="color:${color};font-weight:700;">CH${idx + 1}</span> ${esc(short)}:
          A=<strong>${fmtNum(va, 2)}</strong>
          ${vb !== null ? ` B=<strong>${fmtNum(vb, 2)}</strong> Δ=<strong>${fmtNum(dy, 2)}</strong>` : ""}
          ${esc(unit)}
        </span>`;
      })
      .join("");

    cursorStrip.innerHTML = `
      <div>${headerParts}</div>
      <div class="cursor-values-grid">${chReadouts}</div>
    `;
  }

  function renderScope() {
    if (!state.engine) return;
    ensureValidSelectedSignals();
    const { startNs, endNs } = getEffectiveWindow();
    windowLabel.textContent = `${fmtSec(startNs, 3)} – ${fmtSec(endNs, 3)}${logStartLabel()}`;

    const waveforms = [];
    for (const path of state.selectedSignals) {
      try {
        waveforms.push(state.engine.getWaveform(path, startNs, endNs, 420));
      } catch {
        // ignore missing signal after schema switch
      }
    }

    scopeCtrl.setData({
      waveforms,
      startNs,
      endNs,
      violations: getActiveViolations(),
      cursorA: state.cursorA,
      cursorB: state.cursorB,
    });
    renderCursorReadout();
  }

  function renderInlineMatrix() {
    if (!state.engine || !state.schemaOverview) return;
    const msgs = state.schemaOverview.messages || [];
    const msg = msgs.find((m) => m.id === state.selectedTraceMsgId) || (state.traceFile ? null : msgs[0]) || null;
    if (!msg) {
      renderBitMatrix(inlineMatrixEl, { layout: null });
      return;
    }
    state.selectedTraceMsgId = msg.id;
    try {
      const layout = state.engine.getMessageBitLayout(msg.id);
      renderBitMatrix(inlineMatrixEl, { layout, message: msg, compact: true });
    } catch {
      renderBitMatrix(inlineMatrixEl, { layout: null });
    }
  }

  function renderTraceTable() {
    if (!state.engine) return;
    const filter = {
      id: state.traceFilter.id || null,
      query: state.traceFilter.query || null,
      channel: state.traceFilter.channel === "" || state.traceFilter.channel === null
        ? null
        : Number(state.traceFilter.channel),
      errors_only: Boolean(state.traceFilter.errors_only),
      fd_only: Boolean(state.traceFilter.fd_only),
    };

    const page = state.engine.getTracePage(state.traceOffset, state.traceLimit, filter);
    countLabel.textContent = `${fmtInt(page.filtered_count)} matched / ${fmtInt(page.total_frames)} total`;

    if (page.rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="10" class="mono muted" style="padding:18px;text-align:center;">
        No frames captured or matched. Load an ASC, BLF, MF4, or Candump log, or clear trace filters.
      </td></tr>`;
    } else {
      let prevTs = page.rows[0].timestamp_ns;
      tbody.innerHTML = page.rows
        .map((row, i) => {
          const dtMs = i === 0 ? 0 : (Number(row.timestamp_ns) - Number(prevTs)) / 1e6;
          prevTs = row.timestamp_ns;
          const flags = [
            row.fd ? "FD" : "",
            row.brs ? "BRS" : "",
            row.extended ? "EXT" : "",
            row.rtr ? "RTR" : "",
            row.error_frame ? "ERR" : "",
          ].filter(Boolean).join(" ") || "STD";

          const allDecodedText = (row.signals || [])
            .map((s) => {
              const valStr = s.enum_label ? `${s.enum_label} (${s.raw})` : fmtNum(s.physical, 2);
              return `${s.name}=${valStr}${s.unit || ""}`;
            })
            .join(" · ");
          const decoded = (row.signals || [])
            .slice(0, 3)
            .map((s) => {
              const valStr = s.enum_label ? `${s.enum_label} (${s.raw})` : fmtNum(s.physical, 2);
              return `<span>${esc(s.name)}=<b>${esc(valStr)}</b>${s.unit ? esc(s.unit) : ""}</span>`;
            })
            .join("");

          const e2eCell = row.e2e_ok === true
            ? `<span class="pill pill-pass">OK</span>`
            : row.e2e_ok === false
              ? `<span class="pill pill-fail" title="${esc(row.e2e_status || "CRC/Counter mismatch")}">FAIL</span>`
              : `<span class="muted">—</span>`;

          const rowCls = [
            "row-clickable",
            row.error_frame || row.e2e_ok === false ? "row-error" : "",
            row.id === state.selectedTraceMsgId ? "row-selected" : "",
          ].filter(Boolean).join(" ");

          return `<tr class="${rowCls}" data-msg-id="${row.id}">
            <td class="mono">${(Number(row.timestamp_ns) / 1e9).toFixed(4)}</td>
            <td class="mono muted">${dtMs.toFixed(2)}</td>
            <td class="mono">CH${row.channel}</td>
            <td class="mono text-cyan">${esc(row.id_hex)}</td>
            <td class="mono muted">${esc(flags)}</td>
            <td class="mono">${esc(row.message_name || "Unknown")}</td>
            <td class="mono">${row.len}</td>
            <td class="hex-bytes">${esc(row.data_hex)}</td>
            <td><div class="decoded-inline" title="${esc(allDecodedText)}">${decoded || `<span class="muted">raw</span>`}</div></td>
            <td>${e2eCell}</td>
          </tr>`;
        })
        .join("");

      tbody.querySelectorAll("tr[data-msg-id]").forEach((tr) => {
        tr.addEventListener("click", () => {
          state.selectedTraceMsgId = Number(tr.dataset.msgId);
          tbody.querySelectorAll("tr.row-selected").forEach((r) => r.classList.remove("row-selected"));
          tr.classList.add("row-selected");
          renderInlineMatrix();
        });
      });
    }

    const startIdx = page.filtered_count === 0 ? 0 : page.offset + 1;
    const endIdx = Math.min(page.filtered_count, page.offset + page.rows.length);
    pageInfo.textContent = `Showing ${fmtInt(startIdx)}–${fmtInt(endIdx)} of ${fmtInt(page.filtered_count)} frames`;

    root.querySelector("#trace-prev-btn").disabled = page.offset <= 0;
    root.querySelector("#trace-next-btn").disabled = page.offset + page.limit >= page.filtered_count;
  }

  // Bind controls
  root.querySelector("#scope-add-btn").addEventListener("click", () => {
    const path = addSelect.value;
    if (!path) return;
    if (state.selectedSignals.includes(path)) {
      notify(`${path} is already plotted.`, "info");
      return;
    }
    if (state.selectedSignals.length >= 5) {
      notify("Oscilloscope supports up to 5 simultaneous channels. Remove one first.", "warn");
      return;
    }
    state.selectedSignals.push(path);
    renderSignalControls();
    renderScope();
  });

  const modeABtn = root.querySelector("#scope-mode-a");
  const modeBBtn = root.querySelector("#scope-mode-b");
  const syncCursorBtns = () => {
    modeABtn.classList.toggle("btn-active", state.activeCursorMode === "A");
    modeBBtn.classList.toggle("btn-active", state.activeCursorMode === "B");
  };
  modeABtn.addEventListener("click", () => {
    state.activeCursorMode = "A";
    syncCursorBtns();
  });
  modeBBtn.addEventListener("click", () => {
    state.activeCursorMode = "B";
    syncCursorBtns();
  });

  root.querySelectorAll("button[data-zoom]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const z = Number(btn.dataset.zoom);
      const full = getFullDurationNs();
      if (z <= 1) {
        state.scopeRange = { startNs: 0, endNs: 0 };
      } else {
        const { startNs, endNs } = getEffectiveWindow();
        const center = Math.round((startNs + endNs) / 2);
        const span = Math.max(5_000_000, Math.round(full / z));
        const s = Math.max(0, Math.min(full - span, Math.round(center - span / 2)));
        state.scopeRange = { startNs: s, endNs: s + span };
      }
      renderScope();
    });
  });

  root.querySelector("#scope-reset-btn").addEventListener("click", () => {
    state.scopeRange = { startNs: 0, endNs: 0 };
    state.cursorA = null;
    state.cursorB = null;
    renderScope();
  });

  root.querySelector("#trace-import-btn").addEventListener("click", () => {
    actions.triggerFilePicker();
  });

  const exportSelect = root.querySelector("#trace-export-format");
  root.querySelector("#trace-export-btn").addEventListener("click", () => {
    const fmtId = exportSelect.value;
    const meta = EXPORT_FORMATS.find((f) => f.id === fmtId);
    if (meta?.pro && !hasFeature("mf4_blf_export")) {
      actions.openLicenseModal(
        "pro",
        `Binary ${meta.label} export & unlimited >100k-frame traces unlock with Pro ($490/yr or $1,290 perpetual). ASC, CSV, PCAPNG, and Candump LOG exports are free.`
      );
      return;
    }
    try {
      const bytes = state.engine.exportTraceBytes(fmtId);
      const name = `fieldbench_${state.activeScenario || "trace"}.${meta?.ext || fmtId}`;
      downloadBytes(name, bytes, meta?.mime || "application/octet-stream");
      notify(`Exported ${name} (${fmtInt(bytes.length)} bytes).`, "ok");
    } catch (err) {
      notify(`Export failed: ${err}`, "err");
    }
  });

  const applyFilter = () => {
    state.traceFilter.id = filterIdEl.value.trim();
    state.traceFilter.query = filterQueryEl.value.trim();
    state.traceFilter.channel = filterChEl.value;
    state.traceFilter.errors_only = filterErrEl.checked;
    state.traceFilter.fd_only = filterFdEl.checked;
    state.traceOffset = 0;
    renderTraceTable();
  };

  filterIdEl.addEventListener("input", applyFilter);
  filterQueryEl.addEventListener("input", applyFilter);
  filterChEl.addEventListener("change", applyFilter);
  filterErrEl.addEventListener("change", applyFilter);
  filterFdEl.addEventListener("change", applyFilter);

  root.querySelector("#trace-filter-clear").addEventListener("click", () => {
    filterIdEl.value = "";
    filterQueryEl.value = "";
    filterChEl.value = "";
    filterErrEl.checked = false;
    filterFdEl.checked = false;
    applyFilter();
  });

  root.querySelector("#trace-prev-btn").addEventListener("click", () => {
    state.traceOffset = Math.max(0, state.traceOffset - state.traceLimit);
    renderTraceTable();
  });

  root.querySelector("#trace-next-btn").addEventListener("click", () => {
    state.traceOffset += state.traceLimit;
    renderTraceTable();
  });

  root.querySelector("#trace-open-schema-btn").addEventListener("click", () => {
    state.selectedSchemaMsgId = state.selectedTraceMsgId;
    actions.openSchemaMessage(state.selectedTraceMsgId);
  });

  const refreshAll = () => {
    renderSignalControls();
    renderScope();
    renderTraceTable();
    renderInlineMatrix();
  };

  on("data-updated", () => {
    if (state.activeTab === "trace") refreshAll();
  });
  on("scope-focus", () => {
    refreshAll();
  });
  on("tab-changed", (tab) => {
    if (tab === "trace") {
      refreshAll();
      requestAnimationFrame(() => scopeCtrl.redraw());
    }
  });
}
