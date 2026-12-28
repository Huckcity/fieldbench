/**
 * Shared Workbench reactive state store, pub/sub events, and toast notifications.
 */

export const DEFAULT_SCOPE_SIGNALS = [
  "ABS_WheelSpeeds.VehicleSpeed",
  "Inverter_Status.TorqueActual",
  "BMS_PackStatus.PackTemp",
  "BMS_PackStatus.PackCurrent",
];

export const LICENSE_STORAGE_KEY = "fieldbench.offline_license_key";
export const HUB_TOKEN_STORAGE_KEY = "fieldbench.hub_token";

const listeners = new Map();

export const state = {
  engine: null,
  version: "0.2.0",
  activeTab: "overview",

  // Core data snapshots
  dbSummary: null,
  schemaOverview: null,
  traceSummary: null,
  signalCatalog: [],
  suiteReport: null,
  fbtSource: "",
  fbsSource: "",
  caplSource: "",
  activeScenario: "normal",
  // Names of the user's own files; empty while the EV-600 demo is showing.
  schemaFile: "",
  traceFile: "",

  // Oscilloscope & Trace view state
  selectedSignals: [...DEFAULT_SCOPE_SIGNALS],
  scopeRange: { startNs: 0, endNs: 0 }, // 0/0 = auto full span
  cursorA: null,
  cursorB: null,
  activeCursorMode: "A", // "A" or "B"
  selectedTraceMsgId: 0x110,
  traceFilter: {
    id: "",
    query: "",
    channel: null,
    errors_only: false,
    fd_only: false,
  },
  traceOffset: 0,
  traceLimit: 80,

  // Schema Studio state
  selectedSchemaMsgId: 0x110,
  schemaSubtab: "matrix",

  // Live EV-600 twin state
  livePlaying: false,
  liveControls: {
    accel_pedal: 35,
    brake_pedal: 0,
    ambient_temp_c: 25,
    gear: 3,
    charge_mode: false,
    inject_overheat: false,
    inject_crc_fault: false,
    inject_inverter_drop: false,
    inject_bus_off: false,
  },
  liveTelemetry: null,

  // Diagnostics state
  selectedEcu: "bms",
  ecuState: null,
  lastFlashReport: null,
  lastObdResult: null,

  // STL Regression diff state
  lastDiffReport: null,
  lastSingleStl: null,

  // License & Hub state
  licenseStatus: null,
  hubHealth: null,
  hubBaseUrl: "",
  hubToken: "",
  hubUser: null,
  hubProjects: [],
};

export function on(event, fn) {
  if (!listeners.has(event)) listeners.set(event, new Set());
  listeners.get(event).add(fn);
  return () => listeners.get(event)?.delete(fn);
}

export function emit(event, payload) {
  const set = listeners.get(event);
  if (!set) return;
  for (const fn of set) {
    try {
      fn(payload);
    } catch (err) {
      console.error(`[state] listener error on '${event}':`, err);
    }
  }
}

export function hasFeature(featureKey) {
  const lic = state.licenseStatus;
  if (!lic || !lic.valid || !Array.isArray(lic.features)) return false;
  return lic.features.includes(featureKey);
}

export function notify(message, kind = "info", durationMs = 3600) {
  const rail = document.getElementById("toast-rail");
  if (!rail) return;
  while (rail.children.length >= 2) {
    rail.firstElementChild?.remove();
  }
  const el = document.createElement("div");
  el.className = `toast ${kind === "ok" ? "toast-ok" : kind === "warn" ? "toast-warn" : kind === "err" ? "toast-err" : ""}`;
  el.setAttribute("role", "status");

  const text = document.createElement("span");
  text.textContent = message;
  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "toast-close";
  closeBtn.textContent = "×";
  closeBtn.setAttribute("aria-label", "Dismiss notification");
  closeBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    el.remove();
  });

  el.appendChild(text);
  el.appendChild(closeBtn);
  el.addEventListener("click", () => el.remove());
  rail.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, durationMs);
}

export function getActiveViolations() {
  const rep = state.suiteReport;
  if (!rep || !Array.isArray(rep.verdicts)) return [];
  const out = [];
  for (const v of rep.verdicts) {
    if (v.outcome === "fail" && Array.isArray(v.violations)) {
      for (const interval of v.violations) {
        out.push({
          assertionName: v.name,
          formula: v.formula,
          start_ns: Number(interval.start_ns || 0),
          end_ns: Number(interval.end_ns || 0),
          worst_time_ns: Number(interval.worst_time_ns || interval.start_ns || 0),
          min_robustness: Number(interval.min_robustness || 0),
          blame: interval.blame || v.name,
        });
      }
    }
  }
  return out;
}

export function ensureValidSelectedSignals() {
  const available = new Set(state.signalCatalog.map((s) => s.path));
  state.selectedSignals = state.selectedSignals.filter((p) => available.has(p));
  if (state.selectedSignals.length === 0) {
    for (const def of DEFAULT_SCOPE_SIGNALS) {
      if (available.has(def)) state.selectedSignals.push(def);
    }
  }
  if (state.selectedSignals.length === 0) {
    // Signals that move, before constants and the counters and checksums every frame carries.
    const housekeeping = /(checksum|chksum|crc|counter|cntr|alive|reserved|unused)/i;
    const rank = (s) => (Number(s.max) > Number(s.min) ? 0 : 2) + (housekeeping.test(s.signal_name) ? 1 : 0);
    state.selectedSignals = [...state.signalCatalog]
      .sort((a, b) => rank(a) - rank(b))
      .slice(0, 4)
      .map((s) => s.path);
  }
}

export function setActiveTab(tab) {
  const valid = new Set(["overview", "trace", "schema", "sim", "diag", "stl", "license"]);
  if (!valid.has(tab)) return;
  state.activeTab = tab;

  document.querySelectorAll(".nav-tab[data-tab]").forEach((btn) => {
    const isAct = btn.dataset.tab === tab;
    btn.classList.toggle("active", isAct);
    btn.setAttribute("aria-selected", isAct ? "true" : "false");
  });

  document.querySelectorAll(".view-section[data-view]").forEach((sec) => {
    sec.hidden = sec.dataset.view !== tab;
  });

  emit("tab-changed", tab);
}

export function jumpToScopeInterval(startNs, endNs, candidateFormula = "") {
  const dur = Number(state.traceSummary?.duration_ns || 0);
  const s = Math.max(0, Number(startNs || 0));
  const e = Math.max(s + 50_000_000, Number(endNs || s + 200_000_000));
  const pad = Math.max(250_000_000, Math.floor((e - s) * 0.6));
  state.scopeRange = {
    startNs: Math.max(0, s - pad),
    endNs: dur > 0 ? Math.min(dur, e + pad) : e + pad,
  };
  state.cursorA = s;
  state.cursorB = e;

  // If the failing formula references signals present in our catalog, prioritize them
  if (candidateFormula) {
    const mentioned = state.signalCatalog
      .map((c) => c.path)
      .filter((path) => candidateFormula.includes(path));
    if (mentioned.length > 0) {
      const merged = [...mentioned];
      for (const existing of state.selectedSignals) {
        if (!merged.includes(existing) && merged.length < 5) merged.push(existing);
      }
      state.selectedSignals = merged.slice(0, 5);
    }
  }

  setActiveTab("trace");
  emit("scope-focus", { startNs: s, endNs: e });
}
