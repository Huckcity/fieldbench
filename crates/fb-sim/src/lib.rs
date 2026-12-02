//! `fb-sim`: Deterministic Discrete-Event CAN/CAN-FD Bus Simulator, ISO 11898-1
//! Arbitration Physics, Automatic Restbus Engine, Fault Injection, Sandboxed `fbs`
//! Bytecode Scripting VM, Vector CAPL Subset Transpiler, and 6-ECU EV-600 Digital Twin.
//!
//! 100% deterministic (`SplitMix64` + integer nanosecond clock) and WASM32-compatible.

pub mod bus;
pub mod capl;
pub mod e2e;
pub mod ev600;
pub mod faults;
pub mod fbs_vm;
pub mod restbus;

pub use bus::{
    ArbitrationKey, BusSimulator, ChannelConfig, EcuErrorController, EcuErrorState,
    SLIDING_WINDOW_NS, TransmittedFrame,
};
pub use capl::{CaplTranspileReport, CaplWarning, compile_capl, transpile_capl};
pub use e2e::{
    compute_e2e_crc, corrupt_e2e_crc, counter_modulo, crc8_h2f, crc8_sae_j1850, crc16_ccitt_false,
    crc32_p4, crc64_xz, protect_payload, read_counter, verify_e2e_crc, write_counter,
    write_e2e_crc,
};
pub use ev600::{
    Ev600Controls, Ev600RunResult, Ev600Scenario, Ev600State, Ev600Twin, ev600_database,
    run_ev600_simulation,
};
pub use faults::{FaultEngine, FaultOutcome, FaultStatusReport};
pub use fbs_vm::{CompiledProgram, FbsConfig, FbsRuntime, MessageTarget, Value, compile_fbs};
pub use restbus::{RestbusConfig, RestbusEngine, SignalStimulus};

pub use fb_core::{BusLoadStats, FaultKind, FaultSpec, SimConfig, SimSummary};

use fb_core::{BusDatabase, BusFrame, FbResult};
use serde::{Deserialize, Serialize};

/// Combined output of a full Restbus + Fault Injection + optional FBS/CAPL Script simulation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimRunResult {
    pub frames: Vec<BusFrame>,
    pub summary: SimSummary,
}

/// Run an integrated Restbus + Fault Injection + optional reactive `fbs` (or transpiled CAPL)
/// script co-simulation over `[0, sim_config.duration_ms]` with exact CAN/CAN-FD arbitration.
pub fn run_restbus_simulation(
    db: BusDatabase,
    restbus_config: RestbusConfig,
    sim_config: SimConfig,
    mut script: Option<FbsRuntime>,
) -> FbResult<SimRunResult> {
    let duration_ms = sim_config.duration_ms;
    let end_ns = duration_ms.saturating_mul(1_000_000);

    let mut bus = BusSimulator::new(&sim_config);
    let mut faults = FaultEngine::new(sim_config.seed, sim_config.faults.clone());
    faults.schedule_bus_offs(&mut bus);

    let mut restbus = RestbusEngine::new(db, restbus_config);
    let _ = restbus.schedule_into(&mut bus, Some(&mut faults), duration_ms)?;

    if let Some(rt) = script.as_mut() {
        for f in rt.on_start(0)? {
            bus.enqueue(f.timestamp_ns, "Script", f);
        }

        // Co-simulate bus events and reactive script timers/handlers in exact nanosecond order
        let mut cursor_tx = 0usize;
        loop {
            let next_bus = bus.next_event_ns().filter(|&t| t <= end_ns);
            let next_tmr = rt.next_timer_ns().filter(|&t| t <= end_ns);
            let next_t = match (next_bus, next_tmr) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => break,
            };

            if next_tmr.is_some_and(|t| t <= next_t) {
                for f in rt.poll_timers(next_t)? {
                    bus.enqueue(f.timestamp_ns, "Script", f);
                }
            }

            let _ = bus.run_until(next_t);
            let total_now = bus.transmitted().len();
            if total_now > cursor_tx {
                let batch: Vec<(String, BusFrame)> = bus.transmitted()[cursor_tx..total_now]
                    .iter()
                    .map(|t| (t.ecu.clone(), t.frame.clone()))
                    .collect();
                cursor_tx = total_now;
                for (ecu, frame) in batch {
                    // Prevent script's own transmitted frames from triggering infinite self-echo loops
                    // unless external ECUs transmit; still allow observation of all bus frames except self-echo
                    if ecu != "Script" {
                        for resp in rt.on_frame(&frame)? {
                            let ts = resp.timestamp_ns;
                            bus.enqueue(ts, "Script", resp);
                        }
                    }
                }
            }
        }

        for f in rt.poll_timers(end_ns)? {
            bus.enqueue(f.timestamp_ns, "Script", f);
        }
        for f in rt.on_stop(end_ns)? {
            bus.enqueue(f.timestamp_ns, "Script", f);
        }
        // Drain any remaining frames enqueued at <= end_ns that were waiting on arbitration tail
        let _ = bus.run_all();
    } else {
        let _ = bus.run_all();
    }

    let frames = bus.frames();
    let (passed, failed, logs) = match &script {
        Some(rt) => (
            rt.assertions_passed(),
            rt.assertions_failed(),
            rt.logs().to_vec(),
        ),
        None => (0, 0, Vec::new()),
    };

    let summary = SimSummary {
        duration_ms,
        total_frames: frames.len() as u64,
        bus_stats: bus.bus_stats(end_ns),
        ecu_tx_counts: bus.ecu_tx_counts().clone(),
        faults_triggered: faults.faults_triggered(),
        script_assertions_passed: passed,
        script_assertions_failed: failed,
        script_logs: logs,
    };

    Ok(SimRunResult { frames, summary })
}
