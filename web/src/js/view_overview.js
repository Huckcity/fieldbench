/**
 * Tab 1: Overview & Pricing
 * Combines the product hero, live interactive EV-600 WASM mini-oscilloscope + Bit Matrix,
 * verified benchmark scoreboard (exact numbers from docs/BENCHMARKS.md), honest Vector CANoe
 * comparison matrix, and self-serve pricing wired to `/api/v1/health` `buy_links`.
 */

import { renderBitMatrix } from "./bit_matrix.js";
import { renderMiniScope } from "./oscilloscope.js";
import {
  emit,
  ensureValidSelectedSignals,
  getActiveViolations,
  notify,
  on,
  setActiveTab,
  state,
} from "./state.js";
import { esc, fmtInt } from "./wasm_bridge.js";

const PREVIEW_SIGNALS = [
  "ABS_WheelSpeeds.VehicleSpeed",
  "Inverter_Status.TorqueActual",
  "BMS_PackStatus.PackTemp",
  "BMS_PackStatus.PackCurrent",
];

let previewMsgId = 0x100; // VCU_DriveCmd 8x8 default (user can toggle to BMS_PackStatus 16B CAN-FD)

function getBuyLink(tier) {
  const links = state.hubHealth?.buy_links;
  if (!links || typeof links !== "object") return null;
  const val = links[tier];
  return typeof val === "string" && val.startsWith("http") ? val : null;
}

export function initOverviewView(root, actions) {
  root.innerHTML = `
    <!-- Hero + Live WASM Instrument Preview -->
    <div class="hero-grid">
      <div class="hero-copy-panel">
        <div style="display:flex;flex-direction:column;gap:12px;">
          <div class="hero-kicker">
            <span class="pill pill-cyan">RUST + WEBASSEMBLY</span>
            <span>CAN 2.0 · CAN-FD · ISO 14229 UDS · STL · BLF · MF4</span>
          </div>
          <h1 class="hero-title">Replace the €15,000 dongle. Simulate, decode, and assert every bus frame in CI.</h1>
          <p class="hero-desc">
            Fieldbench unifies schema linting, 64-byte CAN-FD wire bit-matrices, binary BLF/MF4 oscilloscope plotting,
            deterministic 6-ECU Restbus simulation, Vector CAPL transpilation, ISO 14229 firmware flashing, and
            quantitative Signal Temporal Logic (STL) assertions — running natively on Linux, macOS, Windows, headless CI, and this browser tab.
          </p>
          <div class="hero-actions">
            <button type="button" class="btn btn-primary" id="ov-launch-workbench">Launch Workbench</button>
            <button type="button" class="btn btn-danger" id="ov-run-fault-demo">Run Fault Demo (Thermal Overload)</button>
            <button type="button" class="btn btn-cyan" id="ov-open-flash">64 KB UDS Flash Demo</button>
            <button type="button" class="btn" id="ov-scroll-pricing">Pricing &amp; Buy</button>
          </div>
        </div>

        <div class="hero-wasm-bar" id="ov-wasm-status">
          <span>WASM ENGINE BOOTING…</span>
        </div>
      </div>

      <!-- Live Real-Time WASM Instrument Bench Preview -->
      <div class="hero-preview-panel">
        <div class="panel-header">
          <div class="panel-title">
            LIVE WASM BENCH PREVIEW
            <span class="panel-subtitle" id="ov-preview-meta">EV-600 · 6-ECU CAN-FD</span>
          </div>
          <div class="toolbar">
            <select id="ov-preview-msg-select" class="select" aria-label="Preview CAN Message" style="padding:3px 6px;font-size:11px;font-family:var(--font-mono);"></select>
            <button type="button" class="btn btn-xs" id="ov-preview-normal">Normal</button>
            <button type="button" class="btn btn-xs btn-danger" id="ov-preview-fault">Fault</button>
          </div>
        </div>
        <div class="preview-scope-wrap">
          <canvas id="ov-preview-canvas" aria-label="Live EV-600 CAN Oscilloscope Preview"></canvas>
        </div>
        <div class="preview-matrix-wrap" id="ov-preview-matrix"></div>
      </div>
    </div>

    <!-- Verified Engine Scoreboard Strip (Exact Numbers from docs/BENCHMARKS.md) -->
    <div class="panel">
      <div class="panel-header">
        <h2 class="panel-title">Verified Differential Oracle Scoreboard <span class="panel-subtitle">Reproducible via ./bench/scoreboard · 0 unverified marketing claims</span></h2>
        <span class="pill pill-pass">714 CARGO TESTS · 0 FAIL</span>
      </div>
      <div class="panel-body">
        <div class="scoreboard-grid">
          <div class="score-card">
            <span class="score-label">Schema Oracle (cantools 45.3.0)</span>
            <span class="score-value">7,859 / 7,859</span>
            <span class="score-detail">100% field parity across 12 DBC/KCD/SYM/ARXML matrices (94 msgs, 580 signals) + Tindell-Davis WCRT</span>
          </div>
          <div class="score-card">
            <span class="score-label">Codec &amp; Binary Logs Oracle</span>
            <span class="score-value">967 Checks · 0 Diff</span>
            <span class="score-detail">crccheck (600 AUTOSAR E2E CRCs), cantools (274 bit-pack), python-can (45 BLF/FD64), asammdf (48 MDF4)</span>
          </div>
          <div class="score-card">
            <span class="score-label">STL O(N) vs O(N²) Oracle</span>
            <span class="score-value">550 Formulas · 0 Err</span>
            <span class="score-detail">39,543 evaluation points comparing fast Lemire/Donzé O(N) vs naive O(N²) oracle at tol &lt; 1e-10</span>
          </div>
          <div class="score-card">
            <span class="score-label">ISO 14229-1 UDS &amp; Sim</span>
            <span class="score-value">64 KB ISO-TP Flash</span>
            <span class="score-detail">256 blocks w/ BSC 255→0 rollover + IEEE CRC-32, 56 OBD-II PIDs, 14 CAPL scripts, 1,000-PDU fuzz</span>
          </div>
        </div>
      </div>
    </div>

    <!-- Honest Comparison Matrix -->
    <div class="panel">
      <div class="panel-header">
        <h2 class="panel-title">Bench &amp; CI Comparison <span class="panel-subtitle">Honest scope — Vector CANoe / PEAK PCAN-Explorer / SavvyCAN vs Fieldbench</span></h2>
      </div>
      <div class="panel-body-flush table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>Capability</th>
              <th>Fieldbench</th>
              <th>Vector CANoe / CANalyzer</th>
              <th>PEAK PCAN-Explorer</th>
              <th>SavvyCAN</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><strong>Price / Licensing</strong></td>
              <td class="mono text-pass">$0 Community · $490/yr Pro · $1,990/yr Team (5 seats) · Offline Ed25519 key</td>
              <td class="mono muted">€5,000–€35,000/seat/yr · USB hardware dongle locked</td>
              <td class="mono muted">€600–€1,500/seat + paid add-ins</td>
              <td class="mono muted">Free OSS</td>
            </tr>
            <tr>
              <td><strong>OS / Browser / Headless CI</strong></td>
              <td>Linux, macOS, Windows, Browser WASM, native GitHub Actions CLI</td>
              <td class="muted">Windows-only; heavy VM/dongle CI licenses</td>
              <td class="muted">Windows-only desktop GUI</td>
              <td class="muted">Desktop Qt GUI; no CI assertion runner</td>
            </tr>
            <tr>
              <td><strong>Schemas &amp; Linting</strong></td>
              <td>DBC, KCD, SYM, ARXML, LDF, ODX/CDD · 15 lint rules + Tindell-Davis WCRT + CI schema diff</td>
              <td class="muted">Full AUTOSAR / FlexRay / CAN / LIN (CANdb++)</td>
              <td class="muted">SYM + DBC (via add-in)</td>
              <td class="muted">DBC basic decode</td>
            </tr>
            <tr>
              <td><strong>Binary Trace Logs</strong></td>
              <td>Native ASC, zlib BLF (CAN-FD 64B), ASAM MDF4 (##DT/##DZ), TRC, Candump, PCAPNG, CSV</td>
              <td class="muted">BLF, ASC, MDF4 (industry incumbent)</td>
              <td class="muted">TRC native; limited BLF/MF4</td>
              <td class="muted">ASC, Candump, GVRET, basic BLF</td>
            </tr>
            <tr>
              <td><strong>Restbus &amp; Scripting</strong></td>
              <td>ISO 11898-1 arbitration, E2E P01–P11, 9 fault kinds, sandboxed FBS VM + CAPL transpiler*</td>
              <td class="muted">Native CAPL + Win32 DLLs + FlexRay/SOME-IP full stack</td>
              <td class="muted">VBScript macros</td>
              <td class="muted">Basic frame playback &amp; JS hooks</td>
            </tr>
            <tr>
              <td><strong>UDS ISO 14229 &amp; Flashing</strong></td>
              <td>Full client + Virtual ECU, S3/security lockout, 64 KB ISO-TP flash, OBD-II, XCP DAQ</td>
              <td class="muted">Full ODX/CDD + vFlash (separate paid option)</td>
              <td class="muted">Requires separate PCAN-UDS SDK</td>
              <td class="muted">Basic UDS scanner</td>
            </tr>
            <tr>
              <td><strong>Temporal Assertions (CI)</strong></td>
              <td class="text-pass">Quantitative STL/MTL robustness margins + JUnit XML / SARIF 2.1 / HTML compliance reports</td>
              <td class="muted">vTESTstudio / TFS (separate paid license)</td>
              <td class="muted">None built-in</td>
              <td class="muted">None</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="panel-body" style="padding-top:8px;padding-bottom:8px;border-top:1px solid var(--border-hairline);">
        <span class="mono muted" style="font-size:11.5px;">
          *Honest boundary: Vector Win32 <code>.dll</code> CAPL pragmas and FlexRay/MOST MDF4 blocks are intentionally outside sandbox scope and emit explicit line-numbered warnings.
        </span>
      </div>
    </div>

    <!-- Self-Serve Pricing Grid -->
    <div class="panel" id="ov-pricing-section">
      <div class="panel-header">
        <h2 class="panel-title">Self-Serve Pricing <span class="panel-subtitle">No sales calls · Offline Ed25519 keys · Zero USB dongles</span></h2>
        <button type="button" class="btn btn-sm" id="ov-activate-key-btn">Have an FB1-… Key? Activate Offline</button>
      </div>
      <div class="panel-body">
        <div class="pricing-grid" id="ov-pricing-grid"></div>
      </div>
    </div>
  `;

  const previewCanvas = root.querySelector("#ov-preview-canvas");
  const previewMatrixEl = root.querySelector("#ov-preview-matrix");
  const previewSelect = root.querySelector("#ov-preview-msg-select");

  const LIVE_DEFAULT_LINKS = {
    pro: "https://buy.stripe.com/fZueVeaJSc3L93X5PT9fW0P",
    pro_perpetual: "https://buy.stripe.com/6oUfZi19i4Bj6VPceh9fW0Q",
    team: "https://buy.stripe.com/4gMfZi05e7Nv7ZTgux9fW0R",
    site: "https://buy.stripe.com/6oU6oI8BKffX6VPdil9fW0S",
  };

  const renderPricing = () => {
    const grid = root.querySelector("#ov-pricing-grid");
    const proLink = getBuyLink("pro") || LIVE_DEFAULT_LINKS.pro;
    const proPerpLink = getBuyLink("pro_perpetual") || LIVE_DEFAULT_LINKS.pro_perpetual;
    const teamLink = getBuyLink("team") || LIVE_DEFAULT_LINKS.team;
    const siteLink = getBuyLink("site") || LIVE_DEFAULT_LINKS.site;

    const actionBtn = (tier, label, link, primary = false) => {
      const cls = primary ? "btn btn-primary" : "btn";
      if (link) {
        return `<a class="${cls}" href="${esc(link)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;
      }
      return `<button type="button" class="${cls}" data-buy-tier="${esc(tier)}">${esc(label)}</button>`;
    };

    grid.innerHTML = `
      <div class="price-card">
        <div style="display:flex;flex-direction:column;gap:10px;">
          <div class="price-tier"><span>Community</span><span class="pill">FREE</span></div>
          <div>
            <div class="price-amount">$0</div>
            <div class="price-sub">Forever · Zero install</div>
          </div>
          <ul class="price-list">
            <li>Browser WASM Workbench &amp; EV-600 twin</li>
            <li>CLI DBC/KCD/SYM/ARXML static linter</li>
            <li>Trace viewer &amp; plotter (up to 100k frames)</li>
            <li>Open <code>fb-core</code> IR types</li>
          </ul>
        </div>
        <button type="button" class="btn" data-launch-free="1">Use Community Now</button>
      </div>

      <div class="price-card featured">
        <div style="display:flex;flex-direction:column;gap:10px;">
          <div class="price-tier"><span>Pro</span><span class="pill pill-amber-solid">BENCH STANDARD</span></div>
          <div>
            <div class="price-amount">$490<span style="font-size:13px;font-weight:400;color:var(--ink-muted);">/seat/yr</span></div>
            <div class="price-sub">or $590 perpetual offline Ed25519 key</div>
          </div>
          <ul class="price-list">
            <li>Unlimited trace sizes + binary MF4/BLF/ARXML export</li>
            <li>Restbus &amp; fault-injection simulator</li>
            <li>Vector CAPL → FBS transpiler</li>
            <li>ISO 14229 UDS/OBD-II/XCP + firmware flashing</li>
            <li>Quantitative STL temporal assertion engine</li>
          </ul>
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          ${actionBtn("pro", proLink ? "Buy Pro ($490/yr)" : "Activate Pro Key ($490/yr)", proLink, true)}
          ${proPerpLink && proPerpLink !== proLink
            ? `<a class="btn btn-sm" href="${esc(proPerpLink)}" target="_blank" rel="noopener noreferrer">Buy Perpetual ($590)</a>`
            : ""}
        </div>
      </div>

      <div class="price-card">
        <div style="display:flex;flex-direction:column;gap:10px;">
          <div class="price-tier"><span>Team</span><span class="pill pill-cyan">5 SEATS</span></div>
          <div>
            <div class="price-amount">$1,990<span style="font-size:13px;font-weight:400;color:var(--ink-muted);">/yr</span></div>
            <div class="price-sub">$398/seat/yr · CI + Hosted Hub</div>
          </div>
          <ul class="price-list">
            <li>Everything in Pro for 5 engineers</li>
            <li>Headless Linux/macOS/Windows CI runners</li>
            <li>JUnit XML, SARIF 2.1 &amp; HTML compliance reports</li>
            <li>Hosted Team Trace Hub + shareable permalinks</li>
            <li>Automated trace regression diffing</li>
          </ul>
        </div>
        ${actionBtn("team", teamLink ? "Buy Team ($1,990/yr)" : "Activate Team Key ($1,990/yr)", teamLink, false)}
      </div>

      <div class="price-card">
        <div style="display:flex;flex-direction:column;gap:10px;">
          <div class="price-tier"><span>Site / Enterprise</span><span class="pill pill-violet">UNLIMITED</span></div>
          <div>
            <div class="price-amount">$6,900<span style="font-size:13px;font-weight:400;color:var(--ink-muted);">/yr</span></div>
            <div class="price-sub">Unlimited seats · One organisation</div>
          </div>
          <ul class="price-list">
            <li>Unlimited engineer &amp; CI runner seats</li>
            <li>Self-hosted Team Trace Hub binary</li>
            <li>Fleet HIL SocketCAN / hardware bridge runners</li>
            <li>Custom AUTOSAR E2E &amp; protocol plugins</li>
          </ul>
        </div>
        ${actionBtn("site", siteLink ? "Buy Site ($6,900/yr)" : "Activate Site Key ($6,900/yr)", siteLink, false)}
      </div>
    `;

    grid.querySelectorAll("button[data-launch-free]").forEach((btn) => {
      btn.addEventListener("click", () => setActiveTab("trace"));
    });
    grid.querySelectorAll("button[data-buy-tier]").forEach((btn) => {
      btn.addEventListener("click", () => {
        actions.openLicenseModal(btn.dataset.buyTier);
      });
    });
  };

  const renderPreview = () => {
    if (!state.engine || !state.schemaOverview) return;

    // Populate WASM status bar
    const statusEl = root.querySelector("#ov-wasm-status");
    const rep = state.suiteReport;
    const stlText = rep
      ? `${rep.passed}/${rep.verdicts.length} STL ${rep.failed === 0 ? "PASS" : "FAIL"}`
      : "STL READY";
    const stlClass = rep && rep.failed > 0 ? "pill-fail" : "pill-pass";
    statusEl.innerHTML = `
      <span>
        <span class="text-pass">●</span>
        WASM v${esc(state.version)} READY ·
        ${esc(state.dbSummary?.name || "EV-600")} (${state.dbSummary?.node_count || 6} ECUs, ${fmtInt(state.traceSummary?.frame_count || 0)} frames)
      </span>
      <span class="pill ${stlClass}">${esc(stlText)}</span>
    `;

    const metaEl = root.querySelector("#ov-preview-meta");
    metaEl.textContent = `${state.activeScenario.toUpperCase()} · ${fmtInt(state.traceSummary?.frame_count || 0)} frames · ${(state.traceSummary?.avg_bus_load_pct || 0).toFixed(1)}% load`;

    // Populate message dropdown for inline bit matrix
    const msgs = state.schemaOverview.messages || [];
    if (!msgs.some((m) => m.id === previewMsgId) && msgs.length > 0) {
      previewMsgId = msgs[0].id;
    }
    previewSelect.innerHTML = msgs
      .map((m) => `<option value="${m.id}" ${m.id === previewMsgId ? "selected" : ""}>${esc(m.id_hex)} ${esc(m.name)} (${m.dlc}B)</option>`)
      .join("");

    // Render live WASM waveforms in mini oscilloscope
    const available = new Set(state.signalCatalog.map((s) => s.path));
    const paths = PREVIEW_SIGNALS.filter((p) => available.has(p));
    const pick = paths.length > 0 ? paths : state.signalCatalog.slice(0, 3).map((s) => s.path);
    const durNs = Math.max(1, Number(state.traceSummary?.duration_ns || 6_000_000_000));
    const waveforms = [];
    for (const p of pick) {
      try {
        waveforms.push(state.engine.getWaveform(p, 0, durNs, 220));
      } catch {
        // skip unavailable signal
      }
    }
    renderMiniScope(previewCanvas, waveforms, 0, durNs, getActiveViolations());

    // Render live Bit-Occupancy Matrix for selected message
    const msgObj = msgs.find((m) => m.id === previewMsgId) || null;
    try {
      const layout = state.engine.getMessageBitLayout(previewMsgId);
      renderBitMatrix(previewMatrixEl, {
        layout,
        message: msgObj,
        compact: true,
      });
    } catch {
      renderBitMatrix(previewMatrixEl, { layout: null });
    }
  };

  // Wire buttons
  root.querySelector("#ov-launch-workbench").addEventListener("click", () => {
    setActiveTab("trace");
  });

  root.querySelector("#ov-run-fault-demo").addEventListener("click", () => {
    actions.runScenario("thermal_overload", 6000, 42);
    setActiveTab("trace");
    notify("Thermal Overload fault injected — red STL violation bands plotted on Oscilloscope.", "warn");
  });

  root.querySelector("#ov-open-flash").addEventListener("click", () => {
    setActiveTab("diag");
  });

  root.querySelector("#ov-scroll-pricing").addEventListener("click", () => {
    root.querySelector("#ov-pricing-section")?.scrollIntoView({ behavior: "smooth" });
  });

  root.querySelector("#ov-activate-key-btn").addEventListener("click", () => {
    actions.openLicenseModal("pro");
  });

  root.querySelector("#ov-preview-normal").addEventListener("click", () => {
    actions.runScenario("normal", 6000, 42);
  });

  root.querySelector("#ov-preview-fault").addEventListener("click", () => {
    actions.runScenario("thermal_overload", 6000, 42);
  });

  previewSelect.addEventListener("change", () => {
    previewMsgId = Number(previewSelect.value);
    renderPreview();
  });

  const ro = new ResizeObserver(() => {
    if (state.activeTab === "overview") renderPreview();
  });
  ro.observe(previewCanvas);

  on("data-updated", () => {
    ensureValidSelectedSignals();
    if (state.activeTab === "overview") renderPreview();
  });
  on("hub-updated", renderPricing);
  on("tab-changed", (tab) => {
    if (tab === "overview") {
      renderPreview();
      renderPricing();
    }
  });

  renderPricing();
  renderPreview();
}
