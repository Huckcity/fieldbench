/**
 * Typed JavaScript bridge over the compiled Rust WebAssembly module (`../pkg/fb_wasm.js`).
 * Handles BigInt conversion for all Rust `u64` bindings, JSON parsing, HTML escaping,
 * and file download helpers.
 */

import initWasmModule, { FieldbenchWasm, fieldbench_version } from "../pkg/fb_wasm.js";

export const SCOPE_COLORS = [
  "#22D3EE", // CH1 Cyan
  "#F59E0B", // CH2 Amber
  "#34D399", // CH3 Emerald
  "#A78BFA", // CH4 Violet
  "#FB7185", // CH5 Rose
];

export function toU64(value) {
  if (typeof value === "bigint") {
    return value < 0n ? 0n : value;
  }
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return 0n;
  return BigInt(Math.floor(n));
}

export function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function fmtSec(ns, digits = 3) {
  return `${(Number(ns || 0) / 1e9).toFixed(digits)} s`;
}

export function fmtMs(ns, digits = 2) {
  return `${(Number(ns || 0) / 1e6).toFixed(digits)} ms`;
}

export function fmtNum(val, digits = 2) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return "—";
  const n = Number(val);
  if (!Number.isFinite(n)) return String(n);
  return n.toFixed(digits);
}

export function fmtSigned(val, digits = 2) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return "—";
  const n = Number(val);
  if (!Number.isFinite(n)) return String(n);
  return `${n >= 0 ? "+" : ""}${n.toFixed(digits)}`;
}

export function fmtInt(val) {
  return Number(val || 0).toLocaleString("en-US");
}

export function fmtCanId(id, extended = false) {
  const hex = Number(id >>> 0).toString(16).toUpperCase();
  return extended || id > 0x7ff ? `0x${hex.padStart(8, "0")}` : `0x${hex.padStart(3, "0")}`;
}

export function downloadBytes(filename, bytes, mime = "application/octet-stream") {
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadText(filename, text, mime = "text/plain;charset=utf-8") {
  downloadBytes(filename, new TextEncoder().encode(text), mime);
}

export class FieldbenchEngine {
  constructor(raw) {
    this.raw = raw;
  }

  static async create() {
    await initWasmModule();
    const raw = new FieldbenchWasm();
    return new FieldbenchEngine(raw);
  }

  version() {
    return this.raw.version() || fieldbench_version();
  }

  loadEv600Demo() {
    return JSON.parse(this.raw.load_ev600_demo());
  }

  // Schema Studio
  loadSchema(filename, text) {
    return JSON.parse(this.raw.load_schema(filename, text));
  }

  loadJ1939Database() {
    return JSON.parse(this.raw.load_j1939_database());
  }

  exportSchema(format) {
    return this.raw.export_schema(format);
  }

  getSchemaOverview() {
    return JSON.parse(this.raw.get_schema_overview());
  }

  getMessageBitLayout(msgId) {
    return JSON.parse(this.raw.get_message_bit_layout(Number(msgId)));
  }

  diffSchemaAgainstText(otherFilename, otherText) {
    return JSON.parse(this.raw.diff_schema_against_text(otherFilename, otherText));
  }

  // Trace & Oscilloscope
  loadTraceBytes(filename, bytes) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    return JSON.parse(this.raw.load_trace_bytes(filename, u8));
  }

  exportTraceBytes(format) {
    return this.raw.export_trace_bytes(format);
  }

  getTracePage(offset, limit, filterObj = {}) {
    return JSON.parse(this.raw.get_trace_page(offset, limit, JSON.stringify(filterObj || {})));
  }

  getTraceSummary() {
    return JSON.parse(this.raw.get_trace_summary());
  }

  getSignalCatalog() {
    return JSON.parse(this.raw.get_signal_catalog());
  }

  getWaveform(signalPath, startNs, endNs, buckets = 512) {
    return JSON.parse(
      this.raw.get_waveform(signalPath, toU64(startNs), toU64(endNs), Number(buckets))
    );
  }

  sampleSignalsAt(timestampNs, paths) {
    return JSON.parse(
      this.raw.sample_signals_at(toU64(timestampNs), JSON.stringify(paths || []))
    );
  }

  getBusStats() {
    return JSON.parse(this.raw.get_bus_stats());
  }

  // Restbus, EV-600 Live Twin, FBS & CAPL
  runEv600Scenario(scenario, durationMs = 6000, seed = 42) {
    return JSON.parse(
      this.raw.run_ev600_scenario(scenario, toU64(durationMs), toU64(seed))
    );
  }

  stepEv600Live(dtMs, controlsObj = {}) {
    return JSON.parse(
      this.raw.step_ev600_live(toU64(dtMs), JSON.stringify(controlsObj || {}))
    );
  }

  resetEv600Live() {
    return JSON.parse(this.raw.reset_ev600_live());
  }

  runFbsScript(source, durationMs = 2000) {
    return JSON.parse(this.raw.run_fbs_script(source, toU64(durationMs)));
  }

  transpileCapl(source) {
    return JSON.parse(this.raw.transpile_capl(source));
  }

  runCaplScript(source, durationMs = 2000) {
    return JSON.parse(this.raw.run_capl_script(source, toU64(durationMs)));
  }

  // UDS & OBD-II Diagnostics
  udsGetState(ecu) {
    return JSON.parse(this.raw.uds_get_state(ecu));
  }

  udsSendHex(ecu, hexReq) {
    return JSON.parse(this.raw.uds_send_hex(ecu, hexReq));
  }

  udsUnlock(ecu, level = 1) {
    return JSON.parse(this.raw.uds_unlock(ecu, Number(level)));
  }

  udsReadDtcs(ecu) {
    return JSON.parse(this.raw.uds_read_dtcs(ecu));
  }

  udsClearDtcs(ecu) {
    return JSON.parse(this.raw.uds_clear_dtcs(ecu));
  }

  udsFlashDemo(ecu, sizeKb = 64) {
    return JSON.parse(this.raw.uds_flash_demo(ecu, Number(sizeKb)));
  }

  obdQueryPid(pid) {
    return JSON.parse(this.raw.obd_query_pid(Number(pid)));
  }

  diagHistory() {
    return JSON.parse(this.raw.diag_history());
  }

  // STL Assertions, Regression Diff & Reports
  runStlSuite(fbtSource, dtMs = 10) {
    return JSON.parse(this.raw.run_stl_suite(fbtSource, toU64(dtMs)));
  }

  evalSingleStl(formula, dtMs = 10) {
    return JSON.parse(this.raw.eval_single_stl(formula, toU64(dtMs)));
  }

  diffAgainstBaseline() {
    return JSON.parse(this.raw.diff_against_baseline());
  }

  setCurrentAsBaseline() {
    return JSON.parse(this.raw.set_current_as_baseline());
  }

  exportReport(kind) {
    return this.raw.export_report(kind);
  }

  // Licensing
  verifyLicense(key, nowEpochS = Math.floor(Date.now() / 1000)) {
    return JSON.parse(this.raw.verify_license(key, toU64(nowEpochS)));
  }

  licenseStatus() {
    return JSON.parse(this.raw.license_status());
  }
}
