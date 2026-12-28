//! **Fieldbench WASM Engine Binding Layer (`fb-wasm`)**
//!
//! Exposes all 5 Fieldbench core engines (`fb-schema`, `fb-codec`, `fb-diag`, `fb-sim`,
//! `fb-assert`) plus offline Ed25519 license verification (`fb-license`) to the browser
//! Workbench via clean JSON-string and byte-buffer `#[wasm_bindgen]` APIs.
//!
//! All state and logic live in pure-Rust [`FieldbenchSession`] (`session.rs`) so the entire
//! surface is 100% natively testable with `cargo test -p fb-wasm` and compiles cleanly to
//! `wasm32-unknown-unknown`.

pub mod presets;
pub mod session;
pub mod types;

pub use session::FieldbenchSession;

use fb_core::FbError;
use serde::Serialize;
use wasm_bindgen::prelude::*;

fn to_js_err(err: FbError) -> JsValue {
    JsValue::from_str(&err.to_string())
}

fn to_json_res<T: Serialize>(value: &T) -> Result<String, JsValue> {
    serde_json::to_string(value)
        .map_err(|e| JsValue::from_str(&format!("serialization error: {e}")))
}

fn to_json_infallible<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|e| format!("{{\"error\":\"serialization error: {e}\"}}"))
}

/// Returns the Fieldbench platform version string.
#[wasm_bindgen]
pub fn fieldbench_version() -> String {
    fb_core::FIELDBENCH_VERSION.to_string()
}

/// Returns current browser UNIX epoch seconds via `js_sys::Date::now()` on `wasm32`.
#[wasm_bindgen]
pub fn browser_epoch_seconds() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0).max(0.0) as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = js_sys::Date::now;
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Stateful browser Workbench engine instance wrapping [`FieldbenchSession`].
#[wasm_bindgen]
pub struct FieldbenchWasm {
    inner: FieldbenchSession,
}

impl Default for FieldbenchWasm {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl FieldbenchWasm {
    // ========================================================================
    // 1. Bootstrap & Info
    // ========================================================================

    #[wasm_bindgen(constructor)]
    pub fn new() -> FieldbenchWasm {
        FieldbenchWasm {
            inner: FieldbenchSession::new(),
        }
    }

    pub fn version(&self) -> String {
        self.inner.version()
    }

    pub fn load_ev600_demo(&mut self) -> Result<String, JsValue> {
        let snap = self.inner.load_ev600_demo().map_err(to_js_err)?;
        to_json_res(&snap)
    }

    // ========================================================================
    // 2. Schema Studio
    // ========================================================================

    pub fn load_schema(&mut self, filename: &str, text: &str) -> Result<String, JsValue> {
        let overview = self.inner.load_schema(filename, text).map_err(to_js_err)?;
        to_json_res(&overview)
    }

    pub fn load_j1939_database(&mut self) -> Result<String, JsValue> {
        let overview = self.inner.load_j1939_database().map_err(to_js_err)?;
        to_json_res(&overview)
    }

    pub fn export_schema(&self, format: &str) -> Result<String, JsValue> {
        self.inner.export_schema(format).map_err(to_js_err)
    }

    pub fn get_schema_overview(&self) -> String {
        to_json_infallible(&self.inner.get_schema_overview())
    }

    pub fn get_message_bit_layout(&self, msg_id: u32) -> Result<String, JsValue> {
        let layout = self
            .inner
            .get_message_bit_layout(msg_id)
            .map_err(to_js_err)?;
        to_json_res(&layout)
    }

    pub fn diff_schema_against_text(
        &self,
        other_filename: &str,
        other_text: &str,
    ) -> Result<String, JsValue> {
        let findings = self
            .inner
            .diff_schema_against_text(other_filename, other_text)
            .map_err(to_js_err)?;
        to_json_res(&findings)
    }

    // ========================================================================
    // 3. Trace Inspector & Waveform Oscilloscope
    // ========================================================================

    pub fn load_trace_bytes(&mut self, filename: &str, bytes: &[u8]) -> Result<String, JsValue> {
        let res = self
            .inner
            .load_trace_bytes(filename, bytes)
            .map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn export_trace_bytes(&self, format: &str) -> Result<Vec<u8>, JsValue> {
        self.inner.export_trace_bytes(format).map_err(to_js_err)
    }

    pub fn get_trace_page(&self, offset: usize, limit: usize, filter_json: &str) -> String {
        to_json_infallible(&self.inner.get_trace_page(offset, limit, filter_json))
    }

    pub fn get_trace_summary(&self) -> String {
        to_json_infallible(&self.inner.get_trace_summary())
    }

    pub fn get_signal_catalog(&self) -> String {
        to_json_infallible(&self.inner.get_signal_catalog())
    }

    pub fn get_waveform(
        &self,
        signal_path: &str,
        start_ns: u64,
        end_ns: u64,
        buckets: usize,
    ) -> Result<String, JsValue> {
        let wf = self
            .inner
            .get_waveform(signal_path, start_ns, end_ns, buckets)
            .map_err(to_js_err)?;
        to_json_res(&wf)
    }

    pub fn sample_signals_at(&self, timestamp_ns: u64, paths_json: &str) -> String {
        to_json_infallible(&self.inner.sample_signals_at(timestamp_ns, paths_json))
    }

    pub fn get_bus_stats(&self) -> String {
        to_json_infallible(&self.inner.get_bus_stats())
    }

    // ========================================================================
    // 4. Restbus Simulator, EV-600 Live Twin, Fault Injection & FBS/CAPL
    // ========================================================================

    pub fn run_ev600_scenario(
        &mut self,
        scenario: &str,
        duration_ms: u64,
        seed: u64,
    ) -> Result<String, JsValue> {
        let res = self
            .inner
            .run_ev600_scenario(scenario, duration_ms, seed)
            .map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn step_ev600_live(&mut self, dt_ms: u64, controls_json: &str) -> Result<String, JsValue> {
        let snap = self
            .inner
            .step_ev600_live(dt_ms, controls_json)
            .map_err(to_js_err)?;
        to_json_res(&snap)
    }

    pub fn reset_ev600_live(&mut self) -> String {
        to_json_infallible(&self.inner.reset_ev600_live())
    }

    pub fn run_fbs_script(&mut self, source: &str, duration_ms: u64) -> Result<String, JsValue> {
        let res = self
            .inner
            .run_fbs_script(source, duration_ms)
            .map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn transpile_capl(&self, source: &str) -> Result<String, JsValue> {
        let rep = self.inner.transpile_capl(source).map_err(to_js_err)?;
        to_json_res(&rep)
    }

    pub fn run_capl_script(&mut self, source: &str, duration_ms: u64) -> Result<String, JsValue> {
        let res = self
            .inner
            .run_capl_script(source, duration_ms)
            .map_err(to_js_err)?;
        to_json_res(&res)
    }

    // ========================================================================
    // 5. UDS / OBD-II Diagnostics Console
    // ========================================================================

    pub fn uds_get_state(&mut self, ecu: &str) -> String {
        match self.inner.uds_get_state(ecu) {
            Ok(state) => to_json_infallible(&state),
            Err(err) => to_json_infallible(&serde_json::json!({ "error": err.to_string() })),
        }
    }

    pub fn uds_send_hex(&mut self, ecu: &str, hex_req: &str) -> Result<String, JsValue> {
        let ex = self.inner.uds_send_hex(ecu, hex_req).map_err(to_js_err)?;
        to_json_res(&ex)
    }

    pub fn uds_unlock(&mut self, ecu: &str, level: u8) -> Result<String, JsValue> {
        let res = self.inner.uds_unlock(ecu, level).map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn uds_read_dtcs(&mut self, ecu: &str) -> Result<String, JsValue> {
        let res = self.inner.uds_read_dtcs(ecu).map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn uds_clear_dtcs(&mut self, ecu: &str) -> Result<String, JsValue> {
        let res = self.inner.uds_clear_dtcs(ecu).map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn uds_flash_demo(&mut self, ecu: &str, size_kb: usize) -> Result<String, JsValue> {
        let res = self.inner.uds_flash_demo(ecu, size_kb).map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn obd_query_pid(&mut self, pid: u8) -> Result<String, JsValue> {
        let res = self.inner.obd_query_pid(pid).map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn diag_history(&self) -> String {
        to_json_infallible(&self.inner.diag_history())
    }

    // ========================================================================
    // 6. STL Assertion Lab, Regression Diff & Compliance Reports
    // ========================================================================

    pub fn run_stl_suite(&mut self, fbt_source: &str, dt_ms: u64) -> Result<String, JsValue> {
        let rep = self
            .inner
            .run_stl_suite(fbt_source, dt_ms)
            .map_err(to_js_err)?;
        to_json_res(&rep)
    }

    pub fn eval_single_stl(&self, formula: &str, dt_ms: u64) -> Result<String, JsValue> {
        let res = self
            .inner
            .eval_single_stl(formula, dt_ms)
            .map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn diff_against_baseline(&self) -> Result<String, JsValue> {
        let res = self.inner.diff_against_baseline().map_err(to_js_err)?;
        to_json_res(&res)
    }

    pub fn set_current_as_baseline(&mut self) -> String {
        to_json_infallible(&self.inner.set_current_as_baseline())
    }

    pub fn export_report(&mut self, kind: &str) -> Result<String, JsValue> {
        self.inner.export_report(kind).map_err(to_js_err)
    }

    // ========================================================================
    // 7. Offline License Verification
    // ========================================================================

    pub fn verify_license(&mut self, key: &str, now_epoch_s: u64) -> String {
        to_json_infallible(&self.inner.verify_license(key, now_epoch_s))
    }

    pub fn license_status(&self) -> String {
        to_json_infallible(&self.inner.license_status_dto())
    }

    /// Returns the active license status directly as a plain JS object via `serde-wasm-bindgen`.
    pub fn license_status_js(&self) -> Result<JsValue, JsValue> {
        use serde::Serialize as _;
        let serializer = serde_wasm_bindgen::Serializer::json_compatible();
        self.inner
            .license_status_dto()
            .serialize(&serializer)
            .map_err(|e| JsValue::from_str(&format!("js serialization error: {e}")))
    }
}
