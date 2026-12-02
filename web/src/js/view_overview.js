/**
 * Tab 1: Overview & Pricing
 * Hydrates the pre-rendered semantic landing HTML in `index.html` with live interactive
 * EV-600 WASM oscilloscope waveforms, merged-span Bit-Occupancy Matrix, and dynamic
 * `/api/v1/health` Stripe buy links (zero empty-shell flash before WASM boots).
 */

import { renderBitMatrix } from "./bit_matrix.js";
import { renderMiniScope } from "./oscilloscope.js";
import {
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

const LIVE_DEFAULT_LINKS = {
  pro: "https://buy.stripe.com/fZueVeaJSc3L93X5PT9fW0P",
  pro_perpetual: "https://buy.stripe.com/6oUfZi19i4Bj6VPceh9fW0Q",
  team: "https://buy.stripe.com/4gMfZi05e7Nv7ZTgux9fW0R",
  site: "https://buy.stripe.com/6oU6oI8BKffX6VPdil9fW0S",
};

let previewMsgId = 0x100; // VCU_DriveCmd 8x8 default (switchable to BMS_PackStatus 16B CAN-FD)

function getBuyLink(tier) {
  const links = state.hubHealth?.buy_links;
  if (links && typeof links === "object") {
    const val = links[tier];
    if (typeof val === "string" && val.startsWith("http")) return val;
  }
  return LIVE_DEFAULT_LINKS[tier] || null;
}

export function initOverviewView(root, actions) {
  const previewCanvas = root.querySelector("#ov-preview-canvas");
  const previewMatrixEl = root.querySelector("#ov-preview-matrix");
  const previewSelect = root.querySelector("#ov-preview-msg-select");

  const syncBuyLinks = () => {
    const mapping = [
      ["pro", "a[data-buy-link='pro']"],
      ["pro_perpetual", "a[data-buy-link='pro_perpetual']"],
      ["team", "a[data-buy-link='team']"],
      ["site", "a[data-buy-link='site']"],
    ];
    for (const [tier, sel] of mapping) {
      const href = getBuyLink(tier);
      if (!href) continue;
      document.querySelectorAll(sel).forEach((a) => {
        a.setAttribute("href", href);
      });
    }
  };

  const renderPreview = () => {
    if (!state.engine || !state.schemaOverview) return;

    const statusEl = root.querySelector("#ov-wasm-status");
    const rep = state.suiteReport;
    const stlText = rep
      ? `${rep.passed}/${rep.verdicts.length} STL ${rep.failed === 0 ? "PASS" : "FAIL"}`
      : "STL READY";
    const stlClass = rep && rep.failed > 0 ? "pill-fail" : "pill-pass";
    if (statusEl) {
      statusEl.innerHTML = `
        <span>
          <span class="text-pass">●</span>
          WASM v${esc(state.version)} READY · LOCAL ONLY ·
          ${esc(state.dbSummary?.name || "EV-600")} (${state.dbSummary?.node_count || 6} ECUs, ${fmtInt(state.traceSummary?.frame_count || 0)} frames)
        </span>
        <span class="pill ${stlClass}">${esc(stlText)}</span>
      `;
    }

    const metaEl = root.querySelector("#ov-preview-meta");
    if (metaEl) {
      metaEl.textContent = `${state.activeScenario.toUpperCase()} · ${fmtInt(state.traceSummary?.frame_count || 0)} frames · ${(state.traceSummary?.avg_bus_load_pct || 0).toFixed(1)}% load`;
    }

    const msgs = state.schemaOverview.messages || [];
    if (!msgs.some((m) => m.id === previewMsgId) && msgs.length > 0) {
      previewMsgId = msgs[0].id;
    }
    if (previewSelect) {
      previewSelect.innerHTML = msgs
        .map((m) => `<option value="${m.id}" ${m.id === previewMsgId ? "selected" : ""}>${esc(m.id_hex)} ${esc(m.name)} (${m.dlc}B)</option>`)
        .join("");
    }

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
    if (previewCanvas) {
      renderMiniScope(previewCanvas, waveforms, 0, durNs, getActiveViolations());
    }

    const msgObj = msgs.find((m) => m.id === previewMsgId) || null;
    if (previewMatrixEl) {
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
    }
  };

  root.querySelector("#ov-drop-file-btn")?.addEventListener("click", () => {
    actions.triggerFilePicker();
  });

  root.querySelector("#ov-run-fault-demo")?.addEventListener("click", () => {
    actions.runScenario("thermal_overload", 6000, 42);
    setActiveTab("trace");
    notify("Thermal Overload fault injected — STL violation intervals plotted on Oscilloscope.", "warn");
  });

  root.querySelector("#ov-scroll-pricing")?.addEventListener("click", () => {
    root.querySelector("#ov-pricing-section")?.scrollIntoView({ behavior: "smooth" });
  });

  root.querySelector("#ov-activate-key-btn")?.addEventListener("click", () => {
    actions.openLicenseModal("pro");
  });

  root.querySelectorAll("button[data-launch-free]").forEach((btn) => {
    btn.addEventListener("click", () => setActiveTab("trace"));
  });

  root.querySelector("#ov-preview-normal")?.addEventListener("click", () => {
    actions.runScenario("normal", 6000, 42);
  });

  root.querySelector("#ov-preview-fault")?.addEventListener("click", () => {
    actions.runScenario("thermal_overload", 6000, 42);
  });

  root.querySelector("#ov-preview-open-scope")?.addEventListener("click", () => {
    setActiveTab("trace");
  });

  previewSelect?.addEventListener("change", () => {
    previewMsgId = Number(previewSelect.value);
    renderPreview();
  });

  if (previewCanvas) {
    const ro = new ResizeObserver(() => {
      if (state.activeTab === "overview") renderPreview();
    });
    ro.observe(previewCanvas);
  }

  on("data-updated", () => {
    ensureValidSelectedSignals();
    if (state.activeTab === "overview") renderPreview();
  });
  on("hub-updated", syncBuyLinks);
  on("tab-changed", (tab) => {
    if (tab === "overview") {
      renderPreview();
      syncBuyLinks();
    }
  });

  syncBuyLinks();
  renderPreview();
}
