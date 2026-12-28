/**
 * Fieldbench Workbench Entrypoint (`web/src/js/app.js`).
 * Boots the compiled Rust WASM engine, loads the turnkey EV-600 6-ECU digital twin demo,
 * wires all 7 instrument views, universal file drag-and-drop, offline Ed25519 license modal,
 * Team Hub health detection, and global bench keyboard shortcuts.
 */

import {
  HUB_TOKEN_STORAGE_KEY,
  LICENSE_STORAGE_KEY,
  emit,
  ensureValidSelectedSignals,
  notify,
  on,
  setActiveTab,
  state,
} from "./state.js";
import { initDiagView } from "./view_diag.js";
import { initLicenseView } from "./view_license.js";
import { initOverviewView } from "./view_overview.js";
import { initSchemaView } from "./view_schema.js";
import { initSimView } from "./view_sim.js";
import { initStlView } from "./view_stl.js";
import { initTraceView } from "./view_trace.js";
import { takeHandedOverFiles } from "./handover.js";
import { FieldbenchEngine, fmtInt } from "./wasm_bridge.js";

const SCHEMA_EXTS = new Set(["dbc", "kcd", "sym", "arxml", "ldf", "odx", "cdd", "json"]);
const TRACE_EXTS = new Set(["asc", "blf", "mf4", "mdf", "trc", "log", "pcapng", "csv", "jsonl", "ndjson"]);

function updateBusStrip() {
  const framesEl = document.getElementById("strip-frames");
  const loadEl = document.getElementById("strip-load");
  const loadFill = document.getElementById("strip-load-fill");
  const errEl = document.getElementById("strip-errors");
  const stlPill = document.getElementById("strip-stl-pill");
  const licPill = document.getElementById("strip-license-pill");
  const buyBtn = document.getElementById("strip-buy-btn");
  const stencil = document.getElementById("bus-stencil");

  const db = state.dbSummary;
  const own = [state.schemaFile, state.traceFile].filter(Boolean);
  if (own.length > 0) {
    stencil.textContent = own.join(" · ");
  } else if (db) {
    const nomK = Math.round((db.nominal_bitrate || 500000) / 1000);
    const dataM = db.data_bitrate ? `/${Math.round(db.data_bitrate / 1000000)}M` : "";
    const proto = db.data_bitrate ? "CAN-FD" : "CAN 2.0";
    stencil.textContent = `CH0 · ${proto} ${nomK}k${dataM} · 120Ω TERM`;
  }

  const ts = state.traceSummary;
  const frameCount = Number(ts?.frame_count || 0);
  const loadPct = Math.max(0, Math.min(100, Number(ts?.avg_bus_load_pct || 0)));
  const errCount = Number(ts?.error_frames || 0);

  framesEl.textContent = fmtInt(frameCount);
  loadEl.textContent = `${loadPct.toFixed(1)}%`;
  loadFill.style.width = `${loadPct.toFixed(1)}%`;
  loadFill.className = `load-meter-fill ${loadPct >= 75 ? "crit" : loadPct >= 50 ? "warn" : ""}`;
  errEl.textContent = fmtInt(errCount);
  errEl.className = errCount > 0 ? "text-fail" : "";

  const rep = state.suiteReport;
  if (rep && Array.isArray(rep.verdicts)) {
    const total = rep.verdicts.length;
    const isFail = rep.failed > 0;
    stlPill.textContent = isFail
      ? `${rep.passed}/${total} STL FAIL (${rep.failed})`
      : `${rep.passed}/${total} STL PASS`;
    stlPill.className = `pill pill-btn hide-mobile ${isFail ? "pill-fail" : "pill-pass"}`;
  } else {
    stlPill.textContent = "STL READY";
    stlPill.className = "pill pill-btn hide-mobile";
  }

  const lic = state.licenseStatus;
  if (lic?.valid) {
    licPill.textContent = String(lic.tier || "pro").toUpperCase();
    licPill.className = "pill pill-btn hide-mobile pill-pass";
    if (buyBtn) buyBtn.hidden = true;
  } else {
    licPill.textContent = "COMMUNITY";
    licPill.className = "pill pill-btn hide-mobile";
    if (buyBtn) buyBtn.hidden = false;
  }
}

async function probeHubHealth(baseUrl = "") {
  const cleanBase = String(baseUrl || "").replace(/\/+$/, "");
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 2000);
    const resp = await fetch(`${cleanBase}/api/v1/health`, {
      headers: { Accept: "application/json" },
      signal: ctrl.signal,
    });
    clearTimeout(timer);
    if (!resp.ok) {
      state.hubHealth = null;
    } else {
      const data = await resp.json();
      state.hubHealth = data && typeof data === "object" ? data : null;
    }
  } catch {
    state.hubHealth = null;
  }
  emit("hub-updated");
}

function applyLicenseKey(key, persist = true) {
  const clean = String(key || "").trim();
  const res = state.engine.verifyLicense(clean, Math.floor(Date.now() / 1000));
  state.licenseStatus = res;
  if (persist && res.valid) {
    localStorage.setItem(LICENSE_STORAGE_KEY, clean);
  }
  updateBusStrip();
  emit("license-updated");
  return res;
}

/** Refresh every view after the user's own database or capture replaced something. */
function adoptUserData() {
  state.schemaOverview = state.engine.getSchemaOverview();
  state.dbSummary = state.schemaOverview.db_summary;
  state.traceSummary = state.engine.getTraceSummary();
  state.signalCatalog = state.engine.getSignalCatalog();
  state.suiteReport = null;
  state.scopeRange = { startNs: 0, endNs: 0 };
  state.cursorA = null;
  state.cursorB = null;
  state.traceOffset = 0;
  const msgs = state.schemaOverview.messages || [];
  if (!msgs.some((m) => m.id === state.selectedSchemaMsgId)) {
    state.selectedSchemaMsgId = msgs[0]?.id ?? 0;
  }
  state.selectedTraceMsgId = state.engine.getTracePage(0, 1).rows[0]?.id ?? state.selectedSchemaMsgId;
  ensureValidSelectedSignals();
  emit("data-updated");
  updateBusStrip();
}

const fileExt = (name) => (name.split(".").pop() || "").toLowerCase();

/** Open one file, or a database and a capture dropped together (database first). */
async function handleFiles(files) {
  const list = [...files].sort(
    (a, b) => Number(SCHEMA_EXTS.has(fileExt(b.name))) - Number(SCHEMA_EXTS.has(fileExt(a.name)))
  );
  for (const file of list) await handleFileUpload(file);
}

async function handleFileUpload(file) {
  if (!file || !state.engine) return;
  const ext = fileExt(file.name);

  try {
    if (SCHEMA_EXTS.has(ext)) {
      const text = await file.text();
      const ov = state.engine.loadSchema(file.name, text);
      state.schemaFile = file.name;
      state.selectedSchemaMsgId = ov.messages?.[0]?.id ?? 0;
      adoptUserData();
      setActiveTab(state.traceFile ? "trace" : "schema");
      const decoded = state.traceFile
        ? ` ${fmtInt(state.signalCatalog.length)} of its signals are in ${state.traceFile}.`
        : "";
      notify(`Loaded ${file.name} (${ov.db_summary.message_count} messages, ${ov.db_summary.signal_count} signals).${decoded}`, "ok");
      return;
    }

    if (TRACE_EXTS.has(ext)) {
      const buf = new Uint8Array(await file.arrayBuffer());
      const res = state.engine.loadTraceBytes(file.name, buf);
      const frameCount = Number(res.trace_summary?.frame_count || 0);
      const hasUnlimited = Boolean(state.licenseStatus?.valid && state.licenseStatus?.features?.includes("unlimited_trace"));
      state.traceFile = file.name;
      state.activeScenario = file.name.replace(/\.[^.]+$/, "");
      adoptUserData();
      setActiveTab("trace");
      notify(
        state.signalCatalog.length > 0
          ? `Loaded ${file.name}: ${fmtInt(frameCount)} frames, ${fmtInt(state.signalCatalog.length)} signals decoded.`
          : `Loaded ${file.name}: ${fmtInt(frameCount)} frames. Load its DBC to decode and plot signals.`,
        "ok"
      );
      if (frameCount > 100_000 && !hasUnlimited) {
        notify(
          `${file.name} has ${fmtInt(frameCount)} frames. Commercial use of traces over 100,000 frames needs Pro ($490/yr).`,
          "warn",
          5200
        );
      }
      return;
    }

    if (ext === "fbt") {
      const text = await file.text();
      const rep = state.engine.runStlSuite(text, 10);
      state.fbtSource = text;
      state.suiteReport = rep;
      emit("data-updated");
      updateBusStrip();
      setActiveTab("stl");
      notify(`Evaluated STL suite ${file.name}: ${rep.passed} PASS, ${rep.failed} FAIL.`, rep.failed > 0 ? "warn" : "ok");
      return;
    }

    if (ext === "fbs" || ext === "can") {
      const text = await file.text();
      if (ext === "can") state.caplSource = text;
      else state.fbsSource = text;
      emit("data-updated");
      setActiveTab("sim");
      notify(`Loaded script ${file.name} into Restbus & CAPL Lab.`, "ok");
      return;
    }

    notify(`Unsupported file extension '.${ext}'. Drop a DBC/KCD/SYM/ARXML/ASC/BLF/MF4/TRC/PCAPNG/CSV/FBT/CAPL file.`, "warn");
  } catch (err) {
    notify(`Failed to load ${file.name}: ${err}`, "err");
  }
}

async function boot() {
  const modal = document.getElementById("license-modal");
  const modalInput = document.getElementById("modal-license-input");
  const modalFeedback = document.getElementById("modal-license-feedback");
  const modalTier = document.getElementById("modal-license-tier");
  const modalReason = document.getElementById("modal-upgrade-reason");
  const fileInput = document.getElementById("universal-file-input");
  const dropOverlay = document.getElementById("drop-overlay");

  function openLicenseModal(tierHint = "", reason = "") {
    modalTier.textContent = tierHint ? `Target tier: ${tierHint.toUpperCase()}` : "";
    if (modalReason) {
      if (reason) {
        modalReason.textContent = reason;
        modalReason.hidden = false;
      } else {
        modalReason.textContent = "";
        modalReason.hidden = true;
      }
    }
    modalFeedback.textContent = "";
    modal.hidden = false;
    modalInput.focus();
  }

  function closeLicenseModal() {
    modal.hidden = true;
  }

  let schemaApi = null;
  let simApi = null;

  const actions = {
    triggerFilePicker() {
      fileInput.value = "";
      fileInput.click();
    },
    openLicenseModal,
    probeHubHealth,
    applyLicenseKey,
    openSchemaMessage(msgId) {
      setActiveTab("schema");
      schemaApi?.focusMessage(msgId);
    },
    reloadEv600Demo() {
      const snap = state.engine.loadEv600Demo();
      state.schemaFile = "";
      state.traceFile = "";
      state.dbSummary = snap.db_summary;
      state.traceSummary = snap.trace_summary;
      state.signalCatalog = snap.signal_catalog || [];
      state.suiteReport = snap.suite_report;
      state.fbtSource = snap.default_fbt_source;
      state.fbsSource = snap.default_fbs_source;
      state.caplSource = snap.default_capl_source;
      state.schemaOverview = state.engine.getSchemaOverview();
      state.activeScenario = "normal";
      state.scopeRange = { startNs: 0, endNs: 0 };
      state.cursorA = null;
      state.cursorB = null;
      state.traceOffset = 0;
      ensureValidSelectedSignals();
      updateBusStrip();
      emit("data-updated");
      notify("Loaded canonical EV-600 6-ECU database and Normal Drive Cycle trace.", "ok");
      return snap;
    },
    runScenario(scenario, durationMs = 6000, seed = 42) {
      try {
        const res = state.engine.runEv600Scenario(scenario, durationMs, seed);
        state.schemaFile = "";
        state.traceFile = "";
        state.traceSummary = res.trace_summary;
        state.signalCatalog = res.signal_catalog || [];
        state.suiteReport = res.suite_report;
        state.schemaOverview = state.engine.getSchemaOverview();
        state.dbSummary = state.schemaOverview.db_summary;
        state.activeScenario = res.scenario;
        state.scopeRange = { startNs: 0, endNs: 0 };
        state.cursorA = null;
        state.cursorB = null;
        state.traceOffset = 0;
        ensureValidSelectedSignals();
        updateBusStrip();
        emit("data-updated");
        return res;
      } catch (err) {
        notify(`Scenario '${scenario}' failed: ${err}`, "err");
        return null;
      }
    },
  };

  // Boot WASM engine
  try {
    state.engine = await FieldbenchEngine.create();
    state.version = state.engine.version();
    const fv = document.getElementById("footer-version");
    if (fv) fv.textContent = `v${state.version}`;
  } catch (err) {
    const statusEl = document.getElementById("ov-wasm-status");
    if (statusEl) {
      statusEl.innerHTML = `<span class="text-fail">● WASM ENGINE ERROR: ${String(err)}</span>`;
    }
    console.error("Failed to initialize Fieldbench WASM:", err);
    return;
  }

  // Restore saved license key (or 1-click #activate=FB1-... hash from /claim) & Hub token
  let activatedFromHash = false;
  const hashStr = window.location.hash || "";
  if (hashStr.startsWith("#activate=")) {
    const rawKey = decodeURIComponent(hashStr.slice("#activate=".length)).trim();
    try {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    } catch {
      // ignore history errors in restricted frames
    }
    if (rawKey) {
      const res = applyLicenseKey(rawKey, true);
      activatedFromHash = true;
      notify(
        res.valid
          ? `Activated ${res.tier_display} offline license key in this browser.`
          : `License key from /claim was invalid: ${res.reason}`,
        res.valid ? "ok" : "err",
        5500
      );
    }
  }
  if (!activatedFromHash) {
    const savedKey = localStorage.getItem(LICENSE_STORAGE_KEY);
    if (savedKey) {
      applyLicenseKey(savedKey, false);
    } else {
      state.licenseStatus = state.engine.licenseStatus();
    }
  }
  state.hubToken = localStorage.getItem(HUB_TOKEN_STORAGE_KEY) || "";

  // Load turnkey EV-600 6-ECU demo synchronously inside WASM
  const snap = state.engine.loadEv600Demo();
  state.dbSummary = snap.db_summary;
  state.traceSummary = snap.trace_summary;
  state.signalCatalog = snap.signal_catalog || [];
  state.suiteReport = snap.suite_report;
  state.fbtSource = snap.default_fbt_source;
  state.fbsSource = snap.default_fbs_source;
  state.caplSource = snap.default_capl_source;
  state.schemaOverview = state.engine.getSchemaOverview();
  state.activeScenario = "normal";
  ensureValidSelectedSignals();

  // Initialize all 7 views
  initOverviewView(document.getElementById("view-overview"), actions);
  initTraceView(document.getElementById("view-trace"), actions);
  schemaApi = initSchemaView(document.getElementById("view-schema"), actions);
  simApi = initSimView(document.getElementById("view-sim"), actions);
  initDiagView(document.getElementById("view-diag"), actions);
  initStlView(document.getElementById("view-stl"), actions);
  initLicenseView(document.getElementById("view-license"), actions);

  updateBusStrip();
  emit("data-updated");

  // Support deep linking from SEO/guide pages (`?tab=schema|trace|sim|diag|stl|license`)
  // and post-purchase `/#activate=...` landing directly on License tab.
  const urlTab = new URLSearchParams(window.location.search).get("tab");
  if (activatedFromHash) {
    setActiveTab("license");
  } else if (urlTab) {
    setActiveTab(urlTab);
  }
  const handedOver = await takeHandedOverFiles();
  if (handedOver.length > 0) await handleFiles(handedOver);

  // Wire top strip & navigation buttons
  document.getElementById("brand-home-btn")?.addEventListener("click", () => setActiveTab("overview"));
  document.getElementById("strip-buy-btn")?.addEventListener("click", () => {
    setActiveTab("overview");
    requestAnimationFrame(() => {
      document.getElementById("ov-pricing-section")?.scrollIntoView({ behavior: "smooth" });
    });
  });
  document.getElementById("strip-stl-pill")?.addEventListener("click", () => setActiveTab("stl"));
  document.getElementById("strip-license-pill")?.addEventListener("click", () => openLicenseModal());
  document.getElementById("strip-load-file-btn")?.addEventListener("click", () => actions.triggerFilePicker());

  document.querySelectorAll(".nav-tab[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
  });

  // File picker & universal drag-and-drop
  fileInput.addEventListener("change", () => {
    if (fileInput.files?.length) handleFiles(fileInput.files);
  });

  let dragDepth = 0;
  window.addEventListener("dragenter", (e) => {
    if (e.dataTransfer?.types?.includes("Files")) {
      e.preventDefault();
      dragDepth += 1;
      dropOverlay.hidden = false;
    }
  });
  window.addEventListener("dragover", (e) => {
    if (e.dataTransfer?.types?.includes("Files")) {
      e.preventDefault();
    }
  });
  window.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) dropOverlay.hidden = true;
  });
  window.addEventListener("drop", (e) => {
    e.preventDefault();
    dragDepth = 0;
    dropOverlay.hidden = true;
    if (e.dataTransfer?.files?.length) handleFiles(e.dataTransfer.files);
  });

  // License Modal bindings
  document.getElementById("license-modal-close").addEventListener("click", closeLicenseModal);
  modal.addEventListener("click", (e) => {
    if (e.target === modal) closeLicenseModal();
  });
  document.getElementById("modal-license-verify").addEventListener("click", () => {
    const res = applyLicenseKey(modalInput.value, true);
    modalFeedback.textContent = res.valid
      ? `PASS · Activated ${res.tier_display} (${res.claims?.email || "offline key"}).`
      : `FAIL · ${res.reason}`;
    modalFeedback.className = `mono ${res.valid ? "text-pass" : "text-fail"}`;
    if (res.valid) {
      notify(`Offline license activated: ${res.tier_display}`, "ok");
    }
  });
  document.getElementById("modal-license-open-tab").addEventListener("click", () => {
    closeLicenseModal();
    setActiveTab("license");
  });

  // Global keyboard shortcuts (1-7 views, Space play/pause twin, / focus trace filter, Esc close modal)
  const TAB_KEYS = ["overview", "trace", "schema", "sim", "diag", "stl", "license"];
  window.addEventListener("keydown", (e) => {
    const tag = (e.target?.tagName || "").toUpperCase();
    const editing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.target?.isContentEditable;

    if (e.key === "Escape") {
      if (!modal.hidden) closeLicenseModal();
      if (!dropOverlay.hidden) dropOverlay.hidden = true;
      return;
    }

    if (editing || e.ctrlKey || e.metaKey || e.altKey) return;

    if (e.key >= "1" && e.key <= "7") {
      e.preventDefault();
      setActiveTab(TAB_KEYS[Number(e.key) - 1]);
      return;
    }

    if (e.key === " ") {
      e.preventDefault();
      if (state.activeTab !== "sim") setActiveTab("sim");
      simApi?.toggleLive();
      return;
    }

    if (e.key === "/") {
      e.preventDefault();
      if (state.activeTab !== "trace") setActiveTab("trace");
      requestAnimationFrame(() => {
        document.getElementById("trace-filter-query")?.focus();
      });
    }
  });

  on("strip-refresh", updateBusStrip);

  // Non-blocking Team Hub / Stripe buy-link health probe
  probeHubHealth("");
}

boot();
