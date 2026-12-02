/**
 * Tab 5: UDS & OBD-II Diagnostics Console
 * ISO 14229-1 ECU session/security/DID/DTC console, 64 KB ISO-TP CAN-FD firmware flasher,
 * SAE J1979 OBD-II Mode 01 PID quick queries, and full decoded UDS/OBD exchange transcript.
 */

import { notify, on, state } from "./state.js";
import { esc, fmtInt, fmtNum } from "./wasm_bridge.js";

const QUICK_UDS = [
  { label: "Extended (10 03)", hex: "10 03", cls: "" },
  { label: "Programming (10 02)", hex: "10 02", cls: "" },
  { label: "Read VIN (22 F1 90)", hex: "22 F1 90", cls: "" },
  { label: "Read SW Ver (22 F1 95)", hex: "22 F1 95", cls: "" },
  { label: "TesterPresent (3E 00)", hex: "3E 00", cls: "" },
  { label: "Hard Reset (11 01)", hex: "11 01", cls: "btn-danger" },
];

const QUICK_OBD = [
  { pid: 0x0c, label: "0x0C RPM" },
  { pid: 0x0d, label: "0x0D Speed" },
  { pid: 0x05, label: "0x05 Coolant" },
  { pid: 0x5b, label: "0x5B HV Pack Life" },
  { pid: 0x42, label: "0x42 Module V" },
  { pid: 0x00, label: "0x00 Supported PIDs" },
];

export function initDiagView(root) {
  root.innerHTML = `
    <!-- ECU Selector & Live State Header -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">
          ISO 14229-1 UDS DIAGNOSTIC CONSOLE
          <span class="panel-subtitle" id="diag-ecu-ids">Tx 0x7E4 / Rx 0x7EC · ISO-TP CAN-FD</span>
        </div>
        <div class="toolbar">
          <button type="button" class="btn btn-sm btn-active" data-ecu-select="bms">BMS (0x7E4 / 0x7EC)</button>
          <button type="button" class="btn btn-sm" data-ecu-select="inverter">Inverter (0x7E0 / 0x7E8)</button>
        </div>
      </div>

      <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;">
        <div class="ecu-state-grid" id="diag-ecu-state"></div>

        <!-- Quick UDS Actions & Raw PDU Sender -->
        <div class="toolbar">
          ${QUICK_UDS.map(
            (q) => `<button type="button" class="btn btn-xs ${q.cls}" data-uds-hex="${q.hex}">${esc(q.label)}</button>`
          ).join("")}
          <button type="button" class="btn btn-xs btn-cyan" id="uds-unlock-btn">Unlock Level 0x01 (27 01/02)</button>
          <button type="button" class="btn btn-xs" id="uds-read-dtcs-btn">Read DTCs (19 02 FF)</button>
          <button type="button" class="btn btn-xs btn-danger" id="uds-clear-dtcs-btn">Clear DTCs (14 FF FF FF)</button>
        </div>

        <form id="uds-raw-form" class="toolbar">
          <input type="text" id="uds-raw-hex" class="input mono" placeholder="Raw UDS Hex PDU (e.g. 22 D0 01 or 31 01 02 01)" style="flex:1;min-width:220px;" aria-label="Raw UDS Hex PDU">
          <button type="submit" class="btn btn-sm btn-primary">Send Raw PDU</button>
        </form>
      </div>
    </div>

    <!-- One-Click 64 KB ISO-TP CAN-FD Firmware Flasher -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">
          ISO-TP CAN-FD FIRMWARE FLASHER
          <span class="panel-subtitle">Programming (0x10 02) → Unlock (0x27) → RequestDownload (0x34) → TransferData (0x36 w/ BSC 255→0) → CRC-32 (0x31 FF01) → Reset (0x11)</span>
        </div>
        <div class="toolbar">
          <select id="uds-flash-size" class="select mono" aria-label="Firmware image size">
            <option value="16">16 KB (64 blocks)</option>
            <option value="64" selected>64 KB (256 blocks · BSC wrap)</option>
            <option value="128">128 KB (512 blocks)</option>
          </select>
          <button type="button" class="btn btn-sm btn-primary" id="uds-flash-btn">Flash Firmware Over ISO-TP</button>
        </div>
      </div>
      <div class="panel-body" id="uds-flash-result">
        <span class="mono muted" style="font-size:12px;">Ready to flash target ECU. Click "Flash Firmware Over ISO-TP" to execute a complete 64 KB CAN-FD transfer with IEEE CRC-32 verification and post-reset SW_VERSION (0xF195) readback.</span>
      </div>
    </div>

    <!-- DTCs + DIDs + OBD-II Mode 01 -->
    <div class="split-2">
      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Active Diagnostic Trouble Codes (DTCs)</h3>
          <span class="panel-subtitle" id="diag-dtc-count">0 active</span>
        </div>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th>J2012 Code</th>
                <th>Status</th>
                <th>Flags</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody id="diag-dtc-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">SAE J1979 OBD-II Mode 01 Quick Query</h3>
          <span class="panel-subtitle">Functional 0x7DF → 0x7E8</span>
        </div>
        <div class="panel-body" style="display:flex;flex-direction:column;gap:10px;">
          <div class="toolbar">
            ${QUICK_OBD.map(
              (o) => `<button type="button" class="btn btn-xs btn-cyan" data-obd-pid="${o.pid}">${esc(o.label)}</button>`
            ).join("")}
          </div>
          <div id="obd-result-box" class="code-output muted" style="min-height:84px;">Select an OBD-II Mode 01 PID above to query the virtual hybrid powertrain responder.</div>
        </div>
      </div>
    </div>

    <!-- Live DID Catalog + Scrollable Exchange Transcript -->
    <div class="split-2">
      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">ECU Data Identifiers (DIDs)</h3>
          <span class="panel-subtitle">Click Read (0x22) on any row</span>
        </div>
        <div class="table-scroll" style="max-height:310px;overflow-y:auto;">
          <table class="data-table">
            <thead>
              <tr>
                <th>DID</th>
                <th>Name</th>
                <th>Decoded Value</th>
                <th>Access</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody id="diag-did-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <div class="panel-header">
          <h3 class="panel-title">Decoded UDS / OBD-II Exchange Transcript</h3>
          <span class="panel-subtitle" id="diag-history-count">0 exchanges</span>
        </div>
        <div class="table-scroll" style="max-height:310px;overflow-y:auto;">
          <table class="data-table">
            <thead>
              <tr>
                <th>ECU</th>
                <th>IDs</th>
                <th>Request</th>
                <th>Response</th>
                <th>Result</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody id="diag-history-tbody"></tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  function refreshState() {
    if (!state.engine) return;
    const ecuState = state.engine.udsGetState(state.selectedEcu);
    state.ecuState = ecuState;

    root.querySelectorAll("button[data-ecu-select]").forEach((btn) => {
      btn.classList.toggle("btn-active", btn.dataset.ecuSelect === state.selectedEcu);
    });

    root.querySelector("#diag-ecu-ids").textContent =
      `${ecuState.ecu_name} · Tx ${ecuState.tx_id_hex} / Rx ${ecuState.rx_id_hex} · ISO-TP CAN-FD`;

    const secUnlocked = Number(ecuState.unlocked_security_level || 0) > 0;
    root.querySelector("#diag-ecu-state").innerHTML = [
      { label: "Active Session", val: String(ecuState.active_session), cls: ecuState.active_session === "Default" ? "" : "text-amber" },
      { label: "Security Access", val: secUnlocked ? `Level 0x0${ecuState.unlocked_security_level} UNLOCKED` : "LOCKED", cls: secUnlocked ? "text-pass" : "text-amber" },
      { label: "Active DTCs", val: String(ecuState.active_dtcs?.length || 0), cls: (ecuState.active_dtcs?.length || 0) > 0 ? "text-fail" : "text-pass" },
      { label: "SW Version (0xF195)", val: ecuState.flash_state?.sw_version || "—", cls: "text-cyan" },
      { label: "Flash CRC-32", val: ecuState.flash_state?.last_crc32_hex || "0x00000000", cls: "" },
      { label: "ECU Resets", val: String(ecuState.reset_count || 0), cls: "" },
    ]
      .map(
        (c) => `<div class="gauge-card">
          <span class="gauge-label">${esc(c.label)}</span>
          <span class="mono ${c.cls}" style="font-size:13.5px;font-weight:700;word-break:break-word;">${esc(c.val)}</span>
        </div>`
      )
      .join("");

    // DTC table
    const dtcs = ecuState.active_dtcs || [];
    root.querySelector("#diag-dtc-count").textContent = `${dtcs.length} active`;
    root.querySelector("#diag-dtc-tbody").innerHTML = dtcs.length === 0
      ? `<tr><td colspan="4" class="mono text-pass" style="padding:12px;">0 active DTCs stored in ${esc(ecuState.ecu_name)}.</td></tr>`
      : dtcs
          .map(
            (d) => `<tr>
              <td class="mono text-fail"><strong>${esc(d.display_code)}</strong></td>
              <td class="mono">${esc(d.status_hex)}</td>
              <td class="mono muted">${esc((d.status_flags || []).join(", ") || "—")}</td>
              <td>${esc(d.description)}</td>
            </tr>`
          )
          .join("");

    // DID table
    const dids = ecuState.dids || [];
    root.querySelector("#diag-did-tbody").innerHTML = dids
      .map(
        (d) => `<tr>
          <td class="mono text-cyan">${esc(d.id_hex)}</td>
          <td class="mono">${esc(d.name)}</td>
          <td class="mono">${esc(d.formatted || "—")}</td>
          <td class="mono muted">${d.locked ? `Sec L${d.write_security_level}` : d.writable ? "R/W" : "RO"}</td>
          <td><button type="button" class="btn btn-xs" data-read-did="${esc(d.id_hex.replace(/^0x/i, ""))}">Read</button></td>
        </tr>`
      )
      .join("");

    root.querySelectorAll("button[data-read-did]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const hexId = btn.dataset.readDid;
        sendHex(`22 ${hexId.slice(0, 2)} ${hexId.slice(2, 4)}`);
      });
    });

    // History table
    const history = state.engine.diagHistory();
    root.querySelector("#diag-history-count").textContent = `${history.length} exchanges`;
    const histBody = root.querySelector("#diag-history-tbody");
    histBody.innerHTML = history.length === 0
      ? `<tr><td colspan="6" class="mono muted" style="padding:12px;">No diagnostic traffic yet. Click a UDS action, OBD-II PID, or 64 KB Flash above.</td></tr>`
      : history
          .slice(-40)
          .reverse()
          .map((ex) => {
            const badge = ex.positive
              ? `<span class="pill pill-pass">POS</span>`
              : `<span class="pill pill-fail">NRC 0x${Number(ex.nrc_code || 0).toString(16).toUpperCase().padStart(2, "0")}</span>`;
            return `<tr class="${ex.positive ? "" : "row-error"}">
              <td class="mono">${esc(ex.ecu.toUpperCase())}</td>
              <td class="mono muted">${esc(ex.tx_id_hex)}→${esc(ex.rx_id_hex)}</td>
              <td class="hex-bytes">${esc(ex.request_hex.slice(0, 29))}${ex.request_hex.length > 29 ? "…" : ""}</td>
              <td class="hex-bytes">${esc(ex.response_hex.slice(0, 29))}${ex.response_hex.length > 29 ? "…" : ""}</td>
              <td>${badge}</td>
              <td class="mono" style="font-size:11.5px;">${esc(ex.summary)}</td>
            </tr>`;
          })
          .join("");
  }

  function sendHex(hex) {
    try {
      const ex = state.engine.udsSendHex(state.selectedEcu, hex);
      refreshState();
      notify(
        ex.positive
          ? `UDS POS · ${ex.summary}`
          : `NRC 0x${Number(ex.nrc_code || 0).toString(16).toUpperCase()} · ${ex.nrc_name || ex.summary}`,
        ex.positive ? "ok" : "warn"
      );
    } catch (err) {
      refreshState();
      notify(`UDS error: ${err}`, "err");
    }
  }

  // Wire controls
  root.querySelectorAll("button[data-ecu-select]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.selectedEcu = btn.dataset.ecuSelect;
      refreshState();
    });
  });

  root.querySelectorAll("button[data-uds-hex]").forEach((btn) => {
    btn.addEventListener("click", () => sendHex(btn.dataset.udsHex));
  });

  root.querySelector("#uds-unlock-btn").addEventListener("click", () => {
    try {
      const res = state.engine.udsUnlock(state.selectedEcu, 1);
      refreshState();
      notify(`SecurityAccess Level 0x01 unlocked on ${res.ecu.toUpperCase()} (${res.wire_frame_count} ISO-TP frames).`, "ok");
    } catch (err) {
      refreshState();
      notify(`Security unlock failed: ${err}`, "err");
    }
  });

  root.querySelector("#uds-read-dtcs-btn").addEventListener("click", () => {
    try {
      const res = state.engine.udsReadDtcs(state.selectedEcu);
      refreshState();
      notify(`ReadDTCInformation (0x19): ${res.count} DTC(s) reported.`, res.count > 0 ? "warn" : "ok");
    } catch (err) {
      refreshState();
      notify(`Read DTCs failed: ${err}`, "err");
    }
  });

  root.querySelector("#uds-clear-dtcs-btn").addEventListener("click", () => {
    try {
      const res = state.engine.udsClearDtcs(state.selectedEcu);
      refreshState();
      notify(`ClearDiagnosticInformation (0x14): ${res.remaining_count} remaining DTCs.`, "ok");
    } catch (err) {
      refreshState();
      notify(`Clear DTCs failed: ${err}`, "err");
    }
  });

  root.querySelector("#uds-raw-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = root.querySelector("#uds-raw-hex");
    const hex = inp.value.trim();
    if (!hex) return;
    sendHex(hex);
  });

  root.querySelector("#uds-flash-btn").addEventListener("click", () => {
    const sizeKb = Number(root.querySelector("#uds-flash-size").value) || 64;
    try {
      const res = state.engine.udsFlashDemo(state.selectedEcu, sizeKb);
      state.lastFlashReport = res;
      root.querySelector("#uds-flash-result").innerHTML = `
        <div class="flash-card">
          <div><span class="gauge-label">STATUS</span><div class="text-pass"><strong>FLASH VERIFIED · PASS</strong></div></div>
          <div><span class="gauge-label">IMAGE SIZE</span><div><strong>${fmtInt(res.bytes_flashed)} B</strong> (${res.size_kb} KB)</div></div>
          <div><span class="gauge-label">BLOCKS / BSC WRAP</span><div><strong>${res.blocks_transferred}</strong> blocks · <strong>${res.bsc_rollovers}</strong> wrap (255→0)</div></div>
          <div><span class="gauge-label">IEEE CRC-32</span><div class="text-cyan"><strong>${esc(res.crc32_hex)}</strong></div></div>
          <div><span class="gauge-label">ISO-TP CAN-FD FRAMES</span><div><strong>${fmtInt(res.wire_frames_used)}</strong> frames (${res.exchanges_count} PDUs)</div></div>
          <div><span class="gauge-label">SW_VERSION (0xF195)</span><div class="text-amber"><strong>${esc(res.sw_version_after || res.ecu_state?.flash_state?.sw_version || "Updated")}</strong></div></div>
        </div>
      `;
      refreshState();
      notify(`Flashed ${res.size_kb} KB to ${res.ecu.toUpperCase()} (${res.blocks_transferred} blocks, CRC ${res.crc32_hex}).`, "ok");
    } catch (err) {
      refreshState();
      notify(`Firmware flash error: ${err}`, "err");
    }
  });

  root.querySelectorAll("button[data-obd-pid]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pid = Number(btn.dataset.obdPid);
      try {
        const res = state.engine.obdQueryPid(pid);
        state.lastObdResult = res;
        const valLine = res.value !== null && res.value !== undefined
          ? `${fmtNum(res.value, 3)} ${res.unit}`
          : `Supported PIDs (${res.supported_pids.length}): ${res.supported_pids.map((p) => "0x" + p.toString(16).toUpperCase().padStart(2, "0")).join(", ")}`;
        root.querySelector("#obd-result-box").textContent =
          `${res.summary}\n` +
          `PID: ${res.pid_hex} (${res.name})\n` +
          `Value: ${valLine}\n` +
          `Request:  ${res.request_hex}\n` +
          `Response: ${res.response_hex}`;
        refreshState();
      } catch (err) {
        root.querySelector("#obd-result-box").textContent = `OBD-II error: ${err}`;
        notify(`OBD-II query error: ${err}`, "err");
      }
    });
  });

  on("tab-changed", (tab) => {
    if (tab === "diag") refreshState();
  });
  on("data-updated", () => {
    if (state.activeTab === "diag") refreshState();
  });
}
