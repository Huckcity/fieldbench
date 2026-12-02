/**
 * Tab 4: Restbus & CAPL Sim
 * Deterministic EV-600 HIL scenario presets, live 50ms-tick interactive 6-ECU EV-600
 * instrument cluster with hardware fault injector switches, and side-by-side Vector CAPL
 * transpiler + sandboxed FBS bytecode VM execution lab.
 */

import { emit, notify, on, setActiveTab, state } from "./state.js";
import { esc, fmtInt, fmtNum } from "./wasm_bridge.js";

let liveTimer = null;

export function initSimView(root, actions) {
  root.innerHTML = `
    <!-- Deterministic Scenario Preset Bar -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">
          EV-600 DETERMINISTIC HIL SCENARIOS
          <span class="panel-subtitle">Reproducible SplitMix64 seed · Updates Oscilloscope, Trace &amp; STL Verdicts</span>
        </div>
        <div class="toolbar">
          <label class="mono muted" style="font-size:11.5px;">Duration (ms)
            <input type="number" id="sim-dur-ms" class="input mono" value="6000" min="500" max="30000" step="500" style="width:80px;margin-left:4px;">
          </label>
          <label class="mono muted" style="font-size:11.5px;">Seed
            <input type="number" id="sim-seed" class="input mono" value="42" min="1" style="width:72px;margin-left:4px;">
          </label>
        </div>
      </div>
      <div class="panel-body">
        <div class="toolbar">
          <button type="button" class="btn btn-emerald" data-scenario="normal">Normal Drive Cycle</button>
          <button type="button" class="btn btn-cyan" data-scenario="hard_braking">Hard Braking + Regen</button>
          <button type="button" class="btn btn-danger" data-scenario="thermal_overload">Thermal Overload (Fault)</button>
          <button type="button" class="btn btn-danger" data-scenario="faulted_bms_crc">Corrupted BMS CRC (Fault)</button>
          <button type="button" class="btn btn-sm" id="sim-jump-scope">Inspect in Oscilloscope →</button>
        </div>
        <div id="sim-scenario-summary" class="mono muted" style="margin-top:10px;font-size:12px;"></div>
      </div>
    </div>

    <!-- Interactive Live EV-600 6-ECU Digital Twin -->
    <div class="split-2">
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">
            LIVE EV-600 INSTRUMENT CLUSTER
            <span class="panel-subtitle" id="live-clock-label">t = 0.00 s · PAUSED</span>
          </div>
          <div class="toolbar">
            <button type="button" class="btn btn-xs btn-primary" id="live-play-btn">▶ Play Twin</button>
            <button type="button" class="btn btn-xs" id="live-step-btn">Step +100ms</button>
            <button type="button" class="btn btn-xs" id="live-reset-btn">Reset</button>
          </div>
        </div>

        <div class="panel-body" style="display:flex;flex-direction:column;gap:10px;">
          <div class="gauge-grid" id="live-gauge-grid"></div>
          <div class="led-strip" id="live-led-strip"></div>

          <div class="table-scroll" style="max-height:175px;overflow-y:auto;border:1px solid var(--border-hairline);">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>ID</th>
                  <th>Message</th>
                  <th>Raw Hex</th>
                  <th>E2E</th>
                </tr>
              </thead>
              <tbody id="live-frames-tbody">
                <tr><td colspan="5" class="mono muted">Press Play Twin or Step +100ms to stream live EV-600 CAN-FD frames.</td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">DRIVER CONTROLS &amp; HARDWARE FAULT INJECTOR</div>
          <span class="panel-subtitle">Applied live on next tick</span>
        </div>
        <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;">
          <div class="control-row">
            <label class="control-label" for="ctrl-accel"><span>ACCEL PEDAL</span><strong id="ctrl-accel-val">35%</strong></label>
            <input type="range" id="ctrl-accel" class="range-input" min="0" max="100" step="1" value="35">
          </div>
          <div class="control-row">
            <label class="control-label" for="ctrl-brake"><span>BRAKE PEDAL</span><strong id="ctrl-brake-val">0%</strong></label>
            <input type="range" id="ctrl-brake" class="range-input" min="0" max="100" step="1" value="0">
          </div>
          <div class="control-row">
            <label class="control-label" for="ctrl-ambient"><span>AMBIENT TEMP</span><strong id="ctrl-ambient-val">25 °C</strong></label>
            <input type="range" id="ctrl-ambient" class="range-input" min="-10" max="50" step="1" value="25">
          </div>

          <div class="toolbar">
            <label class="mono muted" style="font-size:11.5px;">GEAR
              <select id="ctrl-gear" class="select mono" style="margin-left:6px;">
                <option value="0">P (Park)</option>
                <option value="1">R (Reverse)</option>
                <option value="2">N (Neutral)</option>
                <option value="3" selected>D (Drive)</option>
              </select>
            </label>
            <label class="fault-switch" style="padding:5px 10px;">
              <span class="mono">OBC Charge Mode</span>
              <input type="checkbox" id="ctrl-charge">
            </label>
          </div>

          <div style="border-top:1px solid var(--border-hairline);padding-top:10px;">
            <div class="panel-title" style="margin-bottom:8px;">Fault Injection Switches</div>
            <div class="fault-grid">
              <label class="fault-switch" id="sw-overheat">
                <span>Cooling Failure (&gt;60°C)</span>
                <input type="checkbox" id="ctrl-fault-overheat">
              </label>
              <label class="fault-switch" id="sw-crc">
                <span>Corrupt BMS CRC-8</span>
                <input type="checkbox" id="ctrl-fault-crc">
              </label>
              <label class="fault-switch" id="sw-drop">
                <span>Drop Inverter Frames</span>
                <input type="checkbox" id="ctrl-fault-drop">
              </label>
              <label class="fault-switch" id="sw-busoff">
                <span>Force Inverter Bus-Off</span>
                <input type="checkbox" id="ctrl-fault-busoff">
              </label>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Side-by-side CAPL Transpiler & FBS Script Lab -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">
          VECTOR CAPL TRANSPILER &amp; SANDBOXED FBS SCRIPT LAB
          <span class="panel-subtitle">Deterministic fuel-bounded bytecode VM · Executes directly in Browser WASM</span>
        </div>
        <div class="toolbar">
          <button type="button" class="btn btn-xs btn-cyan" id="capl-transpile-btn">Transpile CAPL → FBS</button>
          <button type="button" class="btn btn-xs btn-primary" id="capl-run-btn">Transpile &amp; Run CAPL</button>
          <button type="button" class="btn btn-xs btn-emerald" id="fbs-run-btn">Execute FBS on Bus</button>
        </div>
      </div>
      <div class="panel-body">
        <div class="split-2">
          <div class="control-row">
            <label class="control-label" for="capl-editor"><span>VECTOR CAPL (.can)</span><span id="capl-stats-label">Ready</span></label>
            <textarea id="capl-editor" class="textarea" rows="13" spellcheck="false"></textarea>
          </div>
          <div class="control-row">
            <label class="control-label" for="fbs-editor"><span>FIELDBENCH SCRIPT (.fbs)</span><span id="fbs-stats-label">Sandboxed VM</span></label>
            <textarea id="fbs-editor" class="textarea" rows="13" spellcheck="false"></textarea>
          </div>
        </div>

        <div id="script-output-box" style="margin-top:12px;">
          <pre class="code-output muted" id="script-output-pre">Click "Transpile CAPL → FBS" or "Execute FBS on Bus" to inspect transpiled code, warnings, emitted frames, and script logs.</pre>
        </div>
      </div>
    </div>
  `;

  const gaugeGrid = root.querySelector("#live-gauge-grid");
  const ledStrip = root.querySelector("#live-led-strip");
  const liveClock = root.querySelector("#live-clock-label");
  const livePlayBtn = root.querySelector("#live-play-btn");
  const liveFramesBody = root.querySelector("#live-frames-tbody");
  const caplEditor = root.querySelector("#capl-editor");
  const fbsEditor = root.querySelector("#fbs-editor");
  const scriptOutPre = root.querySelector("#script-output-pre");
  const scenarioSummaryEl = root.querySelector("#sim-scenario-summary");

  function renderTelemetry(snap) {
    const t = snap || {
      time_ms: 0,
      speed_kmh: 0,
      motor_rpm: 0,
      torque_actual_nm: 0,
      pack_voltage_v: 600,
      pack_current_a: 0,
      soc_pct: 80,
      pack_temp_c: 28,
      inverter_temp_c: 32,
      bus_load_pct: 0,
      dtc_count: 0,
      e2e_ok: true,
      thermal_derate: false,
      brake_light_status: false,
      abs_active: false,
      contactor_state: 2,
      latest_frames: [],
    };

    liveClock.textContent = `t = ${(Number(t.time_ms || 0) / 1000).toFixed(2)} s · ${state.livePlaying ? "RUNNING" : "PAUSED"}`;

    const tempClass = t.pack_temp_c > 60 ? "text-fail" : t.pack_temp_c > 50 ? "text-amber" : "";
    gaugeGrid.innerHTML = [
      { label: "Speed", val: fmtNum(t.speed_kmh, 1), unit: "km/h", cls: "text-cyan" },
      { label: "Motor RPM", val: fmtNum(t.motor_rpm, 0), unit: "rpm", cls: "" },
      { label: "Torque", val: fmtNum(t.torque_actual_nm, 1), unit: "Nm", cls: "text-amber" },
      { label: "Pack Voltage", val: fmtNum(t.pack_voltage_v, 1), unit: "V", cls: "" },
      { label: "Pack Current", val: fmtNum(t.pack_current_a, 1), unit: "A", cls: "" },
      { label: "Pack SoC", val: fmtNum(t.soc_pct, 1), unit: "%", cls: "text-pass" },
      { label: "Pack Temp", val: fmtNum(t.pack_temp_c, 1), unit: "°C", cls: tempClass },
      { label: "Bus Load", val: fmtNum(t.bus_load_pct, 1), unit: "%", cls: "" },
    ]
      .map(
        (g) => `<div class="gauge-card">
          <span class="gauge-label">${g.label}</span>
          <span class="gauge-val ${g.cls}">${g.val}<span class="gauge-unit">${g.unit}</span></span>
        </div>`
      )
      .join("");

    ledStrip.innerHTML = `
      <span class="led-item"><span class="led-dot ${t.brake_light_status ? "on-rose" : ""}"></span>BRAKE LIGHT</span>
      <span class="led-item"><span class="led-dot ${t.thermal_derate ? "on-amber" : ""}"></span>THERMAL DERATE</span>
      <span class="led-item"><span class="led-dot ${t.e2e_ok ? "on-emerald" : "on-rose"}"></span>E2E ${t.e2e_ok ? "VALID" : "FAULT"}</span>
      <span class="led-item"><span class="led-dot ${t.abs_active ? "on-cyan" : ""}"></span>ABS ACTIVE</span>
      <span class="led-item"><span class="led-dot ${t.dtc_count > 0 ? "on-rose" : "on-emerald"}"></span>DTC: ${t.dtc_count}</span>
      <span class="led-item"><span class="led-dot ${t.contactor_state === 2 ? "on-emerald" : "on-amber"}"></span>HV CONTACTOR ${t.contactor_state === 2 ? "CLOSED" : t.contactor_state}</span>
    `;

    if (Array.isArray(t.latest_frames) && t.latest_frames.length > 0) {
      liveFramesBody.innerHTML = t.latest_frames
        .slice(-10)
        .reverse()
        .map(
          (f) => `<tr class="${f.e2e_ok === false || f.error_frame ? "row-error" : ""}">
            <td class="mono">${(Number(f.timestamp_ns) / 1e9).toFixed(3)}s</td>
            <td class="mono text-cyan">${esc(f.id_hex)}</td>
            <td class="mono">${esc(f.message_name || "Unknown")}</td>
            <td class="hex-bytes">${esc(f.data_hex)}</td>
            <td>${f.e2e_ok === false ? `<span class="pill pill-fail">FAIL</span>` : f.e2e_ok === true ? `<span class="pill pill-pass">OK</span>` : "—"}</td>
          </tr>`
        )
        .join("");
    }
  }

  function stepLiveOnce(dtMs) {
    if (!state.engine) return;
    try {
      const snap = state.engine.stepEv600Live(dtMs, state.liveControls);
      state.liveTelemetry = snap;
      state.activeScenario = "live";
      state.traceSummary = {
        ...(state.traceSummary || {}),
        frame_count: snap.total_trace_frames,
        duration_ns: snap.time_ms * 1_000_000,
        avg_bus_load_pct: snap.bus_load_pct,
        error_frames: snap.e2e_ok ? 0 : Math.max(1, snap.bms_e2e_errors || 1),
      };
      renderTelemetry(snap);
      emit("strip-refresh");
    } catch (err) {
      stopLive();
      notify(`Live twin error: ${err}`, "err");
    }
  }

  function startLive() {
    if (state.livePlaying) return;
    state.livePlaying = true;
    livePlayBtn.textContent = "⏸ Pause Twin";
    liveTimer = setInterval(() => {
      stepLiveOnce(50);
    }, 65);
  }

  function stopLive() {
    state.livePlaying = false;
    livePlayBtn.textContent = "▶ Play Twin";
    if (liveTimer) {
      clearInterval(liveTimer);
      liveTimer = null;
    }
    if (state.liveTelemetry) {
      renderTelemetry(state.liveTelemetry);
    }
  }

  function toggleLive() {
    if (state.livePlaying) stopLive();
    else startLive();
  }

  // Controls binding
  const bindRange = (id, valId, key, suffix) => {
    const input = root.querySelector(id);
    const label = root.querySelector(valId);
    input.addEventListener("input", () => {
      const v = Number(input.value);
      state.liveControls[key] = v;
      label.textContent = `${v}${suffix}`;
    });
  };
  bindRange("#ctrl-accel", "#ctrl-accel-val", "accel_pedal", "%");
  bindRange("#ctrl-brake", "#ctrl-brake-val", "brake_pedal", "%");
  bindRange("#ctrl-ambient", "#ctrl-ambient-val", "ambient_temp_c", " °C");

  root.querySelector("#ctrl-gear").addEventListener("change", (e) => {
    state.liveControls.gear = Number(e.target.value);
  });

  root.querySelector("#ctrl-charge").addEventListener("change", (e) => {
    state.liveControls.charge_mode = e.target.checked;
  });

  const bindFault = (inputId, wrapId, key) => {
    const inp = root.querySelector(inputId);
    const wrap = root.querySelector(wrapId);
    inp.addEventListener("change", () => {
      state.liveControls[key] = inp.checked;
      wrap.classList.toggle("armed", inp.checked);
    });
  };
  bindFault("#ctrl-fault-overheat", "#sw-overheat", "inject_overheat");
  bindFault("#ctrl-fault-crc", "#sw-crc", "inject_crc_fault");
  bindFault("#ctrl-fault-drop", "#sw-drop", "inject_inverter_drop");
  bindFault("#ctrl-fault-busoff", "#sw-busoff", "inject_bus_off");

  livePlayBtn.addEventListener("click", toggleLive);
  root.querySelector("#live-step-btn").addEventListener("click", () => stepLiveOnce(100));
  root.querySelector("#live-reset-btn").addEventListener("click", () => {
    stopLive();
    const snap = state.engine.resetEv600Live();
    state.liveTelemetry = snap;
    renderTelemetry(snap);
    liveFramesBody.innerHTML = `<tr><td colspan="5" class="mono muted">Live twin reset to t = 0.00 s.</td></tr>`;
    notify("EV-600 live twin reset to t=0.", "info");
  });

  // Scenario buttons
  root.querySelectorAll("button[data-scenario]").forEach((btn) => {
    btn.addEventListener("click", () => {
      stopLive();
      const sc = btn.dataset.scenario;
      const dur = Number(root.querySelector("#sim-dur-ms").value) || 6000;
      const seed = Number(root.querySelector("#sim-seed").value) || 42;
      const res = actions.runScenario(sc, dur, seed);
      if (res) {
        const rep = res.suite_report;
        const stlTxt = rep ? `STL ${rep.passed}/${rep.verdicts.length} ${rep.failed === 0 ? "PASS" : "FAIL"}` : "—";
        scenarioSummaryEl.innerHTML = `Scenario <strong>${esc(res.scenario)}</strong> (${res.duration_ms} ms, seed ${res.seed}): <strong>${fmtInt(res.trace_summary.frame_count)}</strong> frames · avg load <strong>${fmtNum(res.trace_summary.avg_bus_load_pct, 1)}%</strong> · peak pack temp <strong>${fmtNum(res.final_state.pack_temp_c, 1)} °C</strong> · <span class="${rep?.failed ? "text-fail" : "text-pass"}">${esc(stlTxt)}</span>`;
      }
    });
  });

  root.querySelector("#sim-jump-scope").addEventListener("click", () => {
    setActiveTab("trace");
  });

  // CAPL Transpiler & FBS Runner
  root.querySelector("#capl-transpile-btn").addEventListener("click", () => {
    try {
      const rep = state.engine.transpileCapl(caplEditor.value);
      fbsEditor.value = rep.fbs_source;
      state.caplSource = caplEditor.value;
      state.fbsSource = rep.fbs_source;
      root.querySelector("#capl-stats-label").textContent =
        `${rep.total_constructs_translated} constructs · ${rep.warnings.length} warnings`;
      const warnLines = rep.warnings.length === 0
        ? "0 warnings — 100% portable sandboxed FBS."
        : rep.warnings.map((w) => `WARN line ${w.line} [${w.construct}]: ${w.message}`).join("\n");
      scriptOutPre.textContent =
        `CAPL -> FBS transpilation succeeded (${rep.handlers_translated} handlers, ${rep.variables_translated} vars, ${rep.timers_translated} timers, ${rep.messages_translated} msgs)\n${warnLines}`;
      notify("Transpiled CAPL → FBS cleanly.", "ok");
    } catch (err) {
      scriptOutPre.textContent = `Transpile error:\n${err}`;
      notify(`CAPL transpile error: ${err}`, "err");
    }
  });

  const showScriptResult = (label, res) => {
    const warnBlock = res.transpile_report?.warnings?.length
      ? `\nTranspile warnings:\n${res.transpile_report.warnings.map((w) => `  L${w.line} [${w.construct}] ${w.message}`).join("\n")}`
      : "";
    const logsBlock = res.logs.length > 0 ? res.logs.map((l) => `  [LOG] ${l}`).join("\n") : "  (no log() output)";
    scriptOutPre.textContent =
      `${label} complete (${res.duration_ms} ms)\n` +
      `Total bus frames: ${fmtInt(res.frame_count)} | Script emitted frames: ${fmtInt(res.script_frames_count)}\n` +
      `Script assertions: ${res.assertions_passed} passed, ${res.assertions_failed} failed\n` +
      `Logs:\n${logsBlock}${warnBlock}`;

    // Refresh global trace/signal state from script simulation
    state.traceSummary = res.trace_summary;
    state.signalCatalog = state.engine.getSignalCatalog();
    state.activeScenario = res.transpile_report ? "capl-sim" : "fbs-sim";
    emit("data-updated");
    notify(`${label}: ${fmtInt(res.frame_count)} bus frames, ${res.script_frames_count} script frames.`, res.assertions_failed > 0 ? "warn" : "ok");
  };

  root.querySelector("#capl-run-btn").addEventListener("click", () => {
    stopLive();
    try {
      const res = state.engine.runCaplScript(caplEditor.value, 2000);
      if (res.transpile_report?.fbs_source) {
        fbsEditor.value = res.transpile_report.fbs_source;
      }
      showScriptResult("CAPL -> FBS Simulation", res);
    } catch (err) {
      scriptOutPre.textContent = `CAPL execution error:\n${err}`;
      notify(`CAPL run failed: ${err}`, "err");
    }
  });

  root.querySelector("#fbs-run-btn").addEventListener("click", () => {
    stopLive();
    try {
      const res = state.engine.runFbsScript(fbsEditor.value, 2000);
      showScriptResult("FBS Restbus Simulation", res);
    } catch (err) {
      scriptOutPre.textContent = `FBS execution error:\n${err}`;
      notify(`FBS run failed: ${err}`, "err");
    }
  });

  function syncEditors() {
    if (!caplEditor.value && state.caplSource) caplEditor.value = state.caplSource;
    if (!fbsEditor.value && state.fbsSource) fbsEditor.value = state.fbsSource;
    renderTelemetry(state.liveTelemetry);
  }

  on("data-updated", syncEditors);
  on("tab-changed", (tab) => {
    if (tab === "sim") syncEditors();
  });

  return { toggleLive, stopLive };
}
