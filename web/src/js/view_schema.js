/**
 * Tab 3: Bit Matrix & Schema Studio
 * Full interactive 8x8 / 64-byte CAN Bit-Occupancy Grid, Static Linter (FB001-FB015),
 * Tindell-Davis Schedulability & Bus Load Table, ECU Tx/Rx Routing Matrix,
 * Schema Upload (DBC/KCD/SYM/ARXML/LDF/ODX), J1939/EV-600 presets, Cross-Format Compiler & Diff.
 */

import { renderBitMatrix } from "./bit_matrix.js";
import { notify, on, state } from "./state.js";
import { downloadText, esc, fmtCanId, fmtNum } from "./wasm_bridge.js";

export function initSchemaView(root, actions) {
  root.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">
          SCHEMA STUDIO
          <span class="panel-subtitle" id="schema-db-meta">Loading database…</span>
        </div>
        <div class="toolbar">
          <button type="button" class="btn btn-xs btn-primary" id="schema-upload-btn">Load Schema File</button>
          <button type="button" class="btn btn-xs" id="schema-load-ev600">Load EV-600 DB</button>
          <button type="button" class="btn btn-xs btn-cyan" id="schema-load-j1939">Load J1939 Standard DB</button>
        </div>
      </div>

      <div class="panel-body" style="padding:8px 12px;border-bottom:1px solid var(--border-hairline);">
        <div class="subtab-bar" role="tablist">
          <button type="button" class="btn btn-sm btn-active" data-schema-sub="matrix">Bit Matrix &amp; Signals</button>
          <button type="button" class="btn btn-sm" data-schema-sub="lint">Static Linter (FB001–FB015)</button>
          <button type="button" class="btn btn-sm" data-schema-sub="sched">Tindell-Davis Schedulability</button>
          <button type="button" class="btn btn-sm" data-schema-sub="ecu">ECU Tx/Rx Matrix</button>
          <button type="button" class="btn btn-sm" data-schema-sub="export">Cross-Format Compiler &amp; Diff</button>
        </div>
      </div>
    </div>

    <!-- Sub-view 1: Bit Matrix & Signals -->
    <div id="schema-pane-matrix" class="split-aside-left">
      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Messages <span class="panel-subtitle" id="schema-msg-count">0</span></h3>
        </div>
        <div class="panel-body" style="padding:8px;border-bottom:1px solid var(--border-hairline);">
          <input type="text" id="schema-msg-search" class="input mono" placeholder="Filter messages / ID / ECU" style="width:100%;" aria-label="Filter schema messages">
        </div>
        <div class="msg-list" id="schema-msg-list"></div>
      </div>

      <div style="display:flex;flex-direction:column;gap:14px;min-width:0;">
        <div class="panel">
          <div class="panel-header">
            <h3 class="panel-title">8×8 / 64-Byte Bit-Occupancy Matrix</h3>
            <span class="panel-subtitle" id="schema-selected-msg-meta"></span>
          </div>
          <div class="panel-body" id="schema-bit-matrix"></div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <h3 class="panel-title">Signal Definitions</h3>
          </div>
          <div class="table-scroll">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Signal</th>
                  <th>Start</th>
                  <th>Len</th>
                  <th>Byte Order</th>
                  <th>Type</th>
                  <th>Factor</th>
                  <th>Offset</th>
                  <th>Range / Unit</th>
                  <th>Mux</th>
                </tr>
              </thead>
              <tbody id="schema-signals-tbody"></tbody>
            </table>
          </div>
        </div>
      </div>
    </div>

    <!-- Sub-view 2: Static Linter -->
    <div id="schema-pane-lint" class="panel" hidden>
      <div class="panel-header">
        <h3 class="panel-title">Static Linter Findings (FB001–FB015)</h3>
        <span class="panel-subtitle" id="schema-lint-summary"></span>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>Rule</th>
              <th>Severity</th>
              <th>Message</th>
              <th>Signal</th>
              <th>Summary</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody id="schema-lint-tbody"></tbody>
        </table>
      </div>
    </div>

    <!-- Sub-view 3: Tindell-Davis Schedulability -->
    <div id="schema-pane-sched" class="panel" hidden>
      <div class="panel-header">
        <h3 class="panel-title">Tindell-Davis Fixed-Priority WCRT &amp; Bus Load</h3>
        <span class="panel-subtitle" id="schema-sched-summary"></span>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>CAN ID</th>
              <th>Message</th>
              <th>Period (ms)</th>
              <th>Air-Time (µs)</th>
              <th>WCRT (µs)</th>
              <th>Utilization (%)</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody id="schema-sched-tbody"></tbody>
        </table>
      </div>
    </div>

    <!-- Sub-view 4: ECU Tx/Rx Matrix -->
    <div id="schema-pane-ecu" class="panel" hidden>
      <div class="panel-header">
        <h3 class="panel-title">ECU Node Tx / Rx Routing Matrix</h3>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>ECU Node</th>
              <th>Transmits (Tx)</th>
              <th>Receives (Rx)</th>
            </tr>
          </thead>
          <tbody id="schema-ecu-tbody"></tbody>
        </table>
      </div>
    </div>

    <!-- Sub-view 5: Cross-Format Compiler & Semantic Schema Diff -->
    <div id="schema-pane-export" class="split-2" hidden>
      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Cross-Format Schema Compiler</h3>
          <div class="toolbar">
            <select id="schema-export-fmt" class="select mono" aria-label="Export format">
              <option value="dbc">Vector DBC (.dbc)</option>
              <option value="kcd">Kayak KCD (.kcd)</option>
              <option value="sym">PEAK SYM (.sym)</option>
              <option value="arxml">AUTOSAR ARXML (.arxml)</option>
              <option value="ldf">LIN LDF (.ldf)</option>
              <option value="odx">ISO 22901 ODX (.odx)</option>
              <option value="json">Fieldbench IR (.json)</option>
            </select>
            <button type="button" class="btn btn-xs btn-primary" id="schema-export-preview-btn">Compile Preview</button>
            <button type="button" class="btn btn-xs btn-emerald" id="schema-export-download-btn">Download</button>
          </div>
        </div>
        <div class="panel-body">
          <pre id="schema-export-output" class="code-output" style="max-height:420px;">Click "Compile Preview" to emit DBC, KCD, SYM, ARXML, LDF, ODX, or IR JSON from the active BusDatabase.</pre>
        </div>
      </div>

      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Breaking-Change Schema Diff</h3>
          <div class="toolbar">
            <button type="button" class="btn btn-xs" id="schema-diff-seed-btn">Load Modified DBC Sample</button>
            <button type="button" class="btn btn-xs btn-primary" id="schema-diff-run-btn">Run Semantic Diff</button>
          </div>
        </div>
        <div class="panel-body" style="display:flex;flex-direction:column;gap:10px;">
          <textarea id="schema-diff-input" class="textarea" rows="10" placeholder="Paste candidate .dbc / .kcd / .sym / .arxml text to diff against active database…"></textarea>
          <div class="table-scroll" style="max-height:220px;overflow-y:auto;">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Impact</th>
                  <th>Kind</th>
                  <th>Target</th>
                  <th>Before → After</th>
                </tr>
              </thead>
              <tbody id="schema-diff-tbody">
                <tr><td colspan="4" class="mono muted">Paste a schema above and click Run Semantic Diff.</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  `;

  const msgSearch = root.querySelector("#schema-msg-search");
  const msgListEl = root.querySelector("#schema-msg-list");
  const matrixEl = root.querySelector("#schema-bit-matrix");
  const sigTbody = root.querySelector("#schema-signals-tbody");
  const msgMetaEl = root.querySelector("#schema-selected-msg-meta");

  function setSubtab(name) {
    state.schemaSubtab = name;
    root.querySelectorAll("button[data-schema-sub]").forEach((btn) => {
      btn.classList.toggle("btn-active", btn.dataset.schemaSub === name);
    });
    ["matrix", "lint", "sched", "ecu", "export"].forEach((id) => {
      const pane = root.querySelector(`#schema-pane-${id}`);
      if (pane) pane.hidden = id !== name;
    });
  }

  function renderSelectedMessage(selectedSignal = null) {
    const ov = state.schemaOverview;
    if (!ov || !state.engine) return;
    const msgs = ov.messages || [];
    const msg = msgs.find((m) => m.id === state.selectedSchemaMsgId) || msgs[0] || null;
    if (!msg) {
      renderBitMatrix(matrixEl, { layout: null });
      sigTbody.innerHTML = "";
      return;
    }
    state.selectedSchemaMsgId = msg.id;
    msgMetaEl.textContent = `${msg.id_hex} · ${msg.transmitter || "—"} · ${msg.is_fd ? "CAN-FD" : "CAN 2.0"} · ${msg.cycle_time_ms ? `${msg.cycle_time_ms} ms` : "event"}${msg.has_e2e ? ` · E2E ${msg.e2e_profile}` : ""}`;

    try {
      const layout = state.engine.getMessageBitLayout(msg.id);
      renderBitMatrix(matrixEl, {
        layout,
        message: msg,
        compact: false,
        selectedSignal,
        onSelectSignal: (sigName) => {
          sigTbody.querySelectorAll("tr").forEach((tr) => {
            tr.classList.toggle("row-selected", tr.dataset.sigName === sigName);
          });
        },
      });
    } catch (err) {
      matrixEl.innerHTML = `<div class="mono text-fail">${esc(String(err))}</div>`;
    }

    sigTbody.innerHTML = (msg.signals || [])
      .map((s) => {
        const bo = s.byte_order === "big_endian" ? "Motorola (BE)" : "Intel (LE)";
        const muxLabel = s.mux?.kind === "multiplexor"
          ? "M"
          : s.mux?.kind === "multiplexed"
            ? (s.mux.mux_values || []).map(([a, b]) => (a === b ? `m${a}` : `m${a}..${b}`)).join(",")
            : "—";
        const range = `${s.min ?? "—"}..${s.max ?? "—"} ${s.unit || ""}`.trim();
        return `<tr class="row-clickable ${selectedSignal === s.name ? "row-selected" : ""}" data-sig-name="${esc(s.name)}">
          <td class="mono"><strong>${esc(s.name)}</strong></td>
          <td class="mono">${s.start_bit}</td>
          <td class="mono">${s.bit_length}</td>
          <td class="mono muted">${bo}</td>
          <td class="mono muted">${esc(s.value_type)}</td>
          <td class="mono">${s.factor}</td>
          <td class="mono">${s.offset}</td>
          <td class="mono">${esc(range)}</td>
          <td class="mono text-amber">${esc(muxLabel)}</td>
        </tr>`;
      })
      .join("");

    sigTbody.querySelectorAll("tr[data-sig-name]").forEach((tr) => {
      tr.addEventListener("click", () => {
        renderSelectedMessage(tr.dataset.sigName);
      });
    });
  }

  function renderAll() {
    const ov = state.schemaOverview;
    if (!ov) return;
    const db = ov.db_summary;
    root.querySelector("#schema-db-meta").textContent =
      `${db.name} · ${db.message_count} msgs · ${db.signal_count} signals · ${db.node_count} ECUs · ${Math.round(db.nominal_bitrate / 1000)}k${db.data_bitrate ? `/${Math.round(db.data_bitrate / 1000000)}M` : ""}`;

    // Message sidebar list
    const q = msgSearch.value.trim().toLowerCase();
    const msgs = (ov.messages || []).filter((m) => {
      if (!q) return true;
      return (
        m.name.toLowerCase().includes(q) ||
        m.id_hex.toLowerCase().includes(q) ||
        (m.transmitter || "").toLowerCase().includes(q)
      );
    });
    root.querySelector("#schema-msg-count").textContent = `${msgs.length} / ${ov.messages.length}`;

    msgListEl.innerHTML = msgs
      .map((m) => `<button type="button" class="msg-item ${m.id === state.selectedSchemaMsgId ? "active" : ""}" data-schema-msg="${m.id}">
        <div class="msg-item-top">
          <span class="text-cyan">${esc(m.id_hex)}</span>
          <strong>${esc(m.name)}</strong>
        </div>
        <div class="msg-item-sub">
          <span>${esc(m.transmitter || "—")}</span>
          <span>${m.dlc}B${m.is_fd ? " FD" : ""}</span>
          <span>${m.signal_count} sig</span>
          ${m.cycle_time_ms ? `<span>${m.cycle_time_ms}ms</span>` : ""}
          ${m.has_e2e ? `<span class="text-pass">E2E</span>` : ""}
        </div>
      </button>`)
      .join("");

    msgListEl.querySelectorAll("button[data-schema-msg]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedSchemaMsgId = Number(btn.dataset.schemaMsg);
        msgListEl.querySelectorAll(".msg-item").forEach((el) => el.classList.remove("active"));
        btn.classList.add("active");
        renderSelectedMessage();
      });
    });

    renderSelectedMessage();

    // Linter table
    const findings = ov.lint_findings || [];
    const errCount = findings.filter((f) => f.severity === "error").length;
    const warnCount = findings.filter((f) => f.severity === "warning").length;
    root.querySelector("#schema-lint-summary").textContent =
      `${findings.length} findings (${errCount} errors, ${warnCount} warnings)`;
    const lintBody = root.querySelector("#schema-lint-tbody");
    lintBody.innerHTML = findings.length === 0
      ? `<tr><td colspan="6" class="mono text-pass" style="padding:14px;">PASS · 0 lint findings across ${db.message_count} messages and ${db.signal_count} signals.</td></tr>`
      : findings
          .map((f) => {
            const cls = f.severity === "error" ? "pill-fail" : f.severity === "warning" ? "pill-warn" : "pill-cyan";
            return `<tr>
              <td class="mono"><strong>${esc(f.code)}</strong></td>
              <td><span class="pill ${cls}">${esc(String(f.severity).toUpperCase())}</span></td>
              <td class="mono">${esc(f.message_name || (f.message_id != null ? fmtCanId(f.message_id) : "—"))}</td>
              <td class="mono">${esc(f.signal_name || "—")}</td>
              <td>${esc(f.summary)}</td>
              <td class="muted">${esc(f.detail)}</td>
            </tr>`;
          })
          .join("");

    // Tindell-Davis Schedulability table
    const sched = ov.schedulability || [];
    const totalUtil = sched.reduce((acc, r) => acc + Number(r.utilization_pct || 0), 0);
    const allSched = sched.every((r) => r.schedulable);
    root.querySelector("#schema-sched-summary").textContent =
      `Total periodic utilization: ${totalUtil.toFixed(2)}% · ${allSched ? "ALL SCHEDULABLE" : "OVERLOAD DETECTED"}`;
    root.querySelector("#schema-sched-tbody").innerHTML = sched.length === 0
      ? `<tr><td colspan="7" class="mono muted" style="padding:14px;">No cyclic messages with cycle_time_ms defined in this database.</td></tr>`
      : sched
          .map((r) => `<tr>
            <td class="mono text-cyan">${esc(fmtCanId(r.message_id, r.message_id > 0x7ff))}</td>
            <td class="mono"><strong>${esc(r.message_name)}</strong></td>
            <td class="mono">${r.period_ms}</td>
            <td class="mono">${fmtNum(r.air_time_us, 1)}</td>
            <td class="mono">${fmtNum(r.wcrt_us, 1)}</td>
            <td class="mono">${fmtNum(r.utilization_pct, 2)}%</td>
            <td><span class="pill ${r.schedulable ? "pill-pass" : "pill-fail"}">${r.schedulable ? "PASS" : "FAIL"}</span></td>
          </tr>`)
          .join("");

    // ECU Tx/Rx Matrix
    const nodes = ov.nodes || [];
    root.querySelector("#schema-ecu-tbody").innerHTML = nodes.length === 0
      ? `<tr><td colspan="3" class="mono muted">No ECU nodes declared.</td></tr>`
      : nodes
          .map((n) => `<tr>
            <td class="mono"><strong>${esc(n.name)}</strong>${n.comment ? `<div class="muted" style="font-size:11px;">${esc(n.comment)}</div>` : ""}</td>
            <td class="mono">${(n.tx_messages || []).map((m) => `<span class="pill pill-cyan" style="margin:2px;">${esc(m.id_hex)} ${esc(m.name)}</span>`).join("") || `<span class="muted">—</span>`}</td>
            <td class="mono">${(n.rx_messages || []).map((m) => `<span class="pill" style="margin:2px;">${esc(m.id_hex)} ${esc(m.name)}</span>`).join("") || `<span class="muted">—</span>`}</td>
          </tr>`)
          .join("");
  }

  // Bind controls
  root.querySelectorAll("button[data-schema-sub]").forEach((btn) => {
    btn.addEventListener("click", () => setSubtab(btn.dataset.schemaSub));
  });

  msgSearch.addEventListener("input", renderAll);

  root.querySelector("#schema-upload-btn").addEventListener("click", () => actions.triggerFilePicker());

  root.querySelector("#schema-load-ev600").addEventListener("click", () => {
    actions.reloadEv600Demo();
  });

  root.querySelector("#schema-load-j1939").addEventListener("click", () => {
    try {
      const ov = state.engine.loadJ1939Database();
      state.schemaOverview = ov;
      state.dbSummary = ov.db_summary;
      state.selectedSchemaMsgId = ov.messages?.[0]?.id ?? 0;
      renderAll();
      notify(`Loaded SAE J1939 Standard DB (${ov.db_summary.message_count} PGNs, ${ov.db_summary.signal_count} SPNs).`, "ok");
    } catch (err) {
      notify(`Failed to load J1939 DB: ${err}`, "err");
    }
  });

  const exportFmtEl = root.querySelector("#schema-export-fmt");
  const exportOutEl = root.querySelector("#schema-export-output");

  const runExportPreview = () => {
    const fmt = exportFmtEl.value;
    try {
      const text = state.engine.exportSchema(fmt);
      exportOutEl.textContent = text;
      return { fmt, text };
    } catch (err) {
      exportOutEl.textContent = `Export error: ${err}`;
      notify(`Schema export error: ${err}`, "err");
      return null;
    }
  };

  root.querySelector("#schema-export-preview-btn").addEventListener("click", runExportPreview);
  root.querySelector("#schema-export-download-btn").addEventListener("click", () => {
    const res = runExportPreview();
    if (!res) return;
    const base = (state.dbSummary?.name || "fieldbench").replace(/[^a-zA-Z0-9_-]/g, "_");
    downloadText(`${base}.${res.fmt}`, res.text);
    notify(`Downloaded ${base}.${res.fmt}.`, "ok");
  });

  const diffInput = root.querySelector("#schema-diff-input");
  const diffTbody = root.querySelector("#schema-diff-tbody");

  root.querySelector("#schema-diff-seed-btn").addEventListener("click", () => {
    try {
      let dbc = state.engine.exportSchema("dbc");
      // Introduce an intentional scaling change to demonstrate breaking-change detection
      dbc = dbc.replace("(0.1,0)", "(0.2,0)").replace("(0.5,-40)", "(1,-40)");
      diffInput.value = dbc;
      notify("Loaded modified DBC candidate with altered signal scaling.", "info");
    } catch (err) {
      notify(`Could not seed DBC diff: ${err}`, "err");
    }
  });

  root.querySelector("#schema-diff-run-btn").addEventListener("click", () => {
    const txt = diffInput.value.trim();
    if (!txt) {
      notify("Paste candidate schema text first.", "warn");
      return;
    }
    const hint = txt.startsWith("<?xml") || txt.includes("<AUTOSAR") ? "candidate.arxml"
      : txt.includes("<NetworkDefinition") ? "candidate.kcd"
      : txt.startsWith("FormatVersion=") ? "candidate.sym"
      : "candidate.dbc";
    try {
      const diffs = state.engine.diffSchemaAgainstText(hint, txt);
      diffTbody.innerHTML = diffs.length === 0
        ? `<tr><td colspan="4" class="mono text-pass">0 semantic differences detected.</td></tr>`
        : diffs
            .map((d) => `<tr>
              <td><span class="pill ${d.breaking ? "pill-fail" : "pill-cyan"}">${d.breaking ? "BREAKING" : "NON-BREAKING"}</span></td>
              <td class="mono">${esc(d.kind)}</td>
              <td class="mono">${esc(d.target)}</td>
              <td class="mono muted">${esc(d.before)} → <strong>${esc(d.after)}</strong></td>
            </tr>`)
            .join("");
      notify(`Schema diff completed: ${diffs.length} findings.`, diffs.some((d) => d.breaking) ? "warn" : "ok");
    } catch (err) {
      notify(`Schema diff error: ${err}`, "err");
    }
  });

  on("data-updated", renderAll);
  on("tab-changed", (tab) => {
    if (tab === "schema") renderAll();
  });

  return {
    focusMessage(msgId) {
      state.selectedSchemaMsgId = msgId;
      setSubtab("matrix");
      renderAll();
    },
  };
}
