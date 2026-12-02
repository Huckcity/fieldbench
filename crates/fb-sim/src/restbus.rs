//! Automatic Restbus generator, signal waveform synthesizer, multiplexing cycler,
//! alive-counter + E2E CRC protector, and interactive signal override engine.

use crate::bus::BusSimulator;
use crate::e2e;
use crate::faults::FaultEngine;
use fb_core::{BusDatabase, BusFrame, FbResult, FrameDir, MessageDef, MuxRole, SignalDef};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::f64::consts::TAU;

/// Programmable per-signal stimulus waveform evaluated deterministically from simulation time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalStimulus {
    Constant(f64),
    Sine {
        amp: f64,
        freq_hz: f64,
        offset: f64,
        phase: f64,
    },
    Ramp {
        start: f64,
        end: f64,
        period_ms: u64,
    },
    Step {
        low: f64,
        high: f64,
        step_ms: u64,
    },
    Pulse {
        low: f64,
        high: f64,
        period_ms: u64,
        duty: f64,
    },
    Piecewise(Vec<(u64, f64)>),
    Counter {
        modulo: u64,
    },
}

impl SignalStimulus {
    /// Evaluate the physical signal value at `time_ms` and transmission count `tick`.
    pub fn evaluate(&self, time_ms: f64, tick: u64) -> f64 {
        match self {
            SignalStimulus::Constant(v) => *v,
            SignalStimulus::Sine {
                amp,
                freq_hz,
                offset,
                phase,
            } => offset + amp * (TAU * freq_hz * (time_ms / 1000.0) + phase).sin(),
            SignalStimulus::Ramp {
                start,
                end,
                period_ms,
            } => {
                if *period_ms == 0 {
                    return *end;
                }
                let p = *period_ms as f64;
                let frac = (time_ms.rem_euclid(p)) / p;
                start + (end - start) * frac
            }
            SignalStimulus::Step { low, high, step_ms } => {
                if time_ms < *step_ms as f64 {
                    *low
                } else {
                    *high
                }
            }
            SignalStimulus::Pulse {
                low,
                high,
                period_ms,
                duty,
            } => {
                if *period_ms == 0 {
                    return if *duty > 0.0 { *high } else { *low };
                }
                let p = *period_ms as f64;
                let frac = (time_ms.rem_euclid(p)) / p;
                if frac < duty.clamp(0.0, 1.0) {
                    *high
                } else {
                    *low
                }
            }
            SignalStimulus::Piecewise(points) => {
                if points.is_empty() {
                    return 0.0;
                }
                let mut sorted = points.clone();
                sorted.sort_by_key(|(t, _)| *t);
                if time_ms <= sorted[0].0 as f64 {
                    return sorted[0].1;
                }
                let last = sorted[sorted.len() - 1];
                if time_ms >= last.0 as f64 {
                    return last.1;
                }
                for w in sorted.windows(2) {
                    let (t0, v0) = (w[0].0 as f64, w[0].1);
                    let (t1, v1) = (w[1].0 as f64, w[1].1);
                    if time_ms >= t0 && time_ms <= t1 {
                        if (t1 - t0).abs() <= f64::EPSILON {
                            return v1;
                        }
                        let alpha = (time_ms - t0) / (t1 - t0);
                        return v0 + (v1 - v0) * alpha;
                    }
                }
                last.1
            }
            SignalStimulus::Counter { modulo } => {
                let m = (*modulo).max(1);
                (tick % m) as f64
            }
        }
    }
}

/// Configuration for automatic Restbus generation from a `BusDatabase`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestbusConfig {
    /// ECUs excluded from Restbus synthesis (e.g., the real Device-Under-Test ECU).
    #[serde(default)]
    pub exclude_ecus: Vec<String>,
    /// Default bus channel for generated frames.
    #[serde(default)]
    pub channel: u8,
    /// Fallback period in ms for messages without `cycle_time_ms` (`None` skips non-cyclic messages).
    #[serde(default = "default_fallback_cycle_ms")]
    pub default_cycle_ms: Option<u32>,
    /// Automatically compute and write AUTOSAR E2E alive counters + CRCs.
    #[serde(default = "default_true")]
    pub enable_e2e: bool,
    /// Per-signal waveforms keyed by `"MessageName.SignalName"` (or `"SignalName"`).
    #[serde(default)]
    pub stimuli: BTreeMap<String, SignalStimulus>,
}

fn default_fallback_cycle_ms() -> Option<u32> {
    Some(100)
}

fn default_true() -> bool {
    true
}

impl Default for RestbusConfig {
    fn default() -> Self {
        Self {
            exclude_ecus: Vec::new(),
            channel: 0,
            default_cycle_ms: Some(100),
            enable_e2e: true,
            stimuli: BTreeMap::new(),
        }
    }
}

/// Automatic Restbus message synthesizer with stateful alive counters, multiplex cycling,
/// E2E CRC protection, and live interactive signal overrides.
#[derive(Debug, Clone)]
pub struct RestbusEngine {
    db: BusDatabase,
    config: RestbusConfig,
    /// Live signal overrides keyed by `(message_name, signal_name)`.
    overrides: BTreeMap<(String, String), f64>,
    /// Per-message transmission tick counter keyed by `(id, extended)`.
    tx_ticks: BTreeMap<(u32, bool), u64>,
    /// Next scheduled transmission timestamp (ns) for incremental stepping.
    next_due_ns: BTreeMap<(u32, bool), u64>,
}

impl RestbusEngine {
    pub fn new(db: BusDatabase, config: RestbusConfig) -> Self {
        Self {
            db,
            config,
            overrides: BTreeMap::new(),
            tx_ticks: BTreeMap::new(),
            next_due_ns: BTreeMap::new(),
        }
    }

    pub fn database(&self) -> &BusDatabase {
        &self.db
    }

    pub fn config(&self) -> &RestbusConfig {
        &self.config
    }

    /// Set a live interactive override for `msg.sig` that takes immediate precedence over stimuli.
    pub fn set_override(&mut self, msg: impl Into<String>, sig: impl Into<String>, val: f64) {
        self.overrides.insert((msg.into(), sig.into()), val);
    }

    /// Remove a live override for `msg.sig`.
    pub fn clear_override(&mut self, msg: &str, sig: &str) -> bool {
        self.overrides
            .remove(&(msg.to_string(), sig.to_string()))
            .is_some()
    }

    /// Remove all live overrides.
    pub fn clear_all_overrides(&mut self) {
        self.overrides.clear();
    }

    /// Set or replace a signal stimulus waveform for `msg.sig`.
    pub fn set_stimulus(&mut self, msg: &str, sig: &str, stim: SignalStimulus) {
        self.config.stimuli.insert(format!("{msg}.{sig}"), stim);
    }

    /// Exclude an ECU from Restbus synthesis at runtime.
    pub fn exclude_ecu(&mut self, ecu: impl Into<String>) {
        let name = ecu.into();
        if !self.config.exclude_ecus.contains(&name) {
            self.config.exclude_ecus.push(name);
        }
    }

    /// Re-include a previously excluded ECU.
    pub fn include_ecu(&mut self, ecu: &str) {
        self.config.exclude_ecus.retain(|e| e != ecu);
    }

    /// Returns all messages that are active under the current `exclude_ecus` filter and have a cycle period.
    pub fn active_messages(&self) -> Vec<(&MessageDef, u32)> {
        let mut out = Vec::new();
        for msg in &self.db.messages {
            if let Some(tx) = &msg.transmitter
                && self.config.exclude_ecus.iter().any(|ex| ex == tx)
            {
                continue;
            }
            let period = match msg.cycle_time_ms {
                Some(p) if p > 0 => Some(p),
                _ => self.config.default_cycle_ms.filter(|&p| p > 0),
            };
            if let Some(p) = period {
                out.push((msg, p));
            }
        }
        out
    }

    fn resolve_stimulus(&self, msg: &MessageDef, sig: &SignalDef) -> Option<&SignalStimulus> {
        let full = format!("{}.{}", msg.name, sig.name);
        self.config
            .stimuli
            .get(&full)
            .or_else(|| self.config.stimuli.get(&sig.name))
    }

    /// Collect sorted distinct multiplexor values referenced by multiplexed signals in `msg`.
    fn collect_mux_values(msg: &MessageDef) -> Vec<u64> {
        let mut vals = BTreeSet::new();
        for sig in &msg.signals {
            if let MuxRole::Multiplexed { mux_values, .. } = &sig.mux {
                for &(lo, hi) in mux_values {
                    let capped_hi = hi.min(lo.saturating_add(64));
                    for v in lo..=capped_hi {
                        vals.insert(v);
                    }
                }
            }
        }
        vals.into_iter().collect()
    }

    fn is_counter_signal_name(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower == "alivecounter"
            || lower == "alive_counter"
            || lower == "rollingcounter"
            || lower == "rolling_counter"
            || lower == "counter"
            || lower == "bz"
            || lower == "sqc"
    }

    fn is_crc_signal_name(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower == "crc"
            || lower == "crc8"
            || lower == "crc16"
            || lower == "crc32"
            || lower == "checksum"
    }

    /// Synthesize a single frame for `msg` at `timestamp_ns`, advancing its internal tick / alive counter.
    pub fn synthesize_message(
        &mut self,
        msg: &MessageDef,
        timestamp_ns: u64,
    ) -> FbResult<BusFrame> {
        let key = (msg.id, msg.extended);
        let tick = *self.tx_ticks.get(&key).unwrap_or(&0);
        self.tx_ticks.insert(key, tick + 1);

        let time_ms = timestamp_ns as f64 / 1_000_000.0;
        let len = (msg.dlc as usize).min(64);
        let mut data = vec![0u8; len];

        // Select multiplexor value if this message uses multiplexing
        let active_mux_val: Option<u64> = if let Some(mux_sig) = msg.multiplexor() {
            if let Some(&ovr) = self
                .overrides
                .get(&(msg.name.clone(), mux_sig.name.clone()))
            {
                Some(ovr.max(0.0).round() as u64)
            } else if let Some(stim) = self.resolve_stimulus(msg, mux_sig) {
                Some(stim.evaluate(time_ms, tick).max(0.0).round() as u64)
            } else {
                let candidates = Self::collect_mux_values(msg);
                if candidates.is_empty() {
                    Some(0)
                } else {
                    Some(candidates[(tick as usize) % candidates.len()])
                }
            }
        } else {
            None
        };

        for sig in &msg.signals {
            // Check multiplex activity
            let active = match &sig.mux {
                MuxRole::Plain | MuxRole::Multiplexor => true,
                MuxRole::Multiplexed { mux_values, .. } => active_mux_val
                    .map(|v| mux_values.iter().any(|&(lo, hi)| v >= lo && v <= hi))
                    .unwrap_or(false),
            };
            if !active {
                continue;
            }

            // Skip CRC signal when E2E is enabled (E2E protector writes it at the end)
            if self.config.enable_e2e && msg.e2e.is_some() && Self::is_crc_signal_name(&sig.name) {
                continue;
            }

            let physical =
                if let Some(&ovr) = self.overrides.get(&(msg.name.clone(), sig.name.clone())) {
                    ovr
                } else if matches!(sig.mux, MuxRole::Multiplexor) {
                    active_mux_val.unwrap_or(0) as f64
                } else if let Some(stim) = self.resolve_stimulus(msg, sig) {
                    stim.evaluate(time_ms, tick)
                } else if Self::is_counter_signal_name(&sig.name) {
                    let modulo = if sig.bit_length >= 16 {
                        65536u64
                    } else {
                        1u64 << sig.bit_length.max(1)
                    };
                    (tick % modulo) as f64
                } else {
                    (sig.initial_raw as f64) * sig.factor + sig.offset
                };

            fb_codec::encode_signal(&mut data, sig, physical)?;
        }

        // Apply AUTOSAR E2E counter + CRC protection
        if self.config.enable_e2e
            && let Some(e2e_cfg) = &msg.e2e
        {
            let modulo = e2e::counter_modulo(e2e_cfg.profile) as u64;
            let counter = (tick % modulo) as u32;
            // Respect explicit override on AliveCounter if set
            let has_counter_override = msg.signals.iter().any(|s| {
                Self::is_counter_signal_name(&s.name)
                    && self
                        .overrides
                        .contains_key(&(msg.name.clone(), s.name.clone()))
            });
            if has_counter_override {
                e2e::write_e2e_crc(&mut data, e2e_cfg);
            } else {
                e2e::protect_payload(&mut data, e2e_cfg, counter);
            }
        }

        let mut frame = if msg.is_fd || len > 8 {
            BusFrame::can_fd(
                timestamp_ns,
                self.config.channel,
                msg.id,
                msg.extended,
                true,
                &data,
            )
        } else if msg.extended {
            BusFrame::can_ext(timestamp_ns, self.config.channel, msg.id, &data)
        } else {
            BusFrame::can(timestamp_ns, self.config.channel, msg.id, &data)
        };
        frame.dir = FrameDir::Sim;
        Ok(frame)
    }

    /// Synthesize all cyclic Restbus messages across `[0, duration_ms]` and enqueue them
    /// (passing through optional `FaultEngine`) onto `bus`.
    pub fn schedule_into(
        &mut self,
        bus: &mut BusSimulator,
        mut faults: Option<&mut FaultEngine>,
        duration_ms: u64,
    ) -> FbResult<usize> {
        let active: Vec<(MessageDef, u32)> = self
            .active_messages()
            .into_iter()
            .map(|(m, p)| (m.clone(), p))
            .collect();

        // Collect all scheduled `(timestamp_ns, msg_idx)` pairs in deterministic chronological order
        let mut schedule: Vec<(u64, usize)> = Vec::new();
        for (idx, (_, period_ms)) in active.iter().enumerate() {
            let step_ns = (*period_ms as u64).saturating_mul(1_000_000);
            let end_ns = duration_ms.saturating_mul(1_000_000);
            let mut t_ns = 0u64;
            while t_ns <= end_ns {
                schedule.push((t_ns, idx));
                t_ns = t_ns.saturating_add(step_ns);
            }
        }
        schedule.sort_unstable();

        let db_snapshot = self.db.clone();
        let mut enqueued = 0usize;

        for (t_ns, idx) in schedule {
            let msg = &active[idx].0;
            let ecu = msg
                .transmitter
                .clone()
                .unwrap_or_else(|| "Restbus".to_string());
            let frame = self.synthesize_message(msg, t_ns)?;

            if let Some(fe) = faults.as_deref_mut() {
                let outcome = fe.apply(Some(&ecu), frame, Some(&db_snapshot));
                if let Some(out_frame) = outcome.frame {
                    let ts = out_frame.timestamp_ns;
                    bus.enqueue(ts, ecu, out_frame);
                    enqueued += 1;
                }
            } else {
                bus.enqueue(t_ns, ecu, frame);
                enqueued += 1;
            }
        }

        // Inject standalone spoof frames for IDs not present in Restbus
        if let Some(fe) = faults {
            let existing_ids: Vec<u32> = active.iter().map(|(m, _)| m.id).collect();
            let spoofs = fe.generate_standalone_spoofs(0, duration_ms, 20, &existing_ids);
            for spoof in spoofs {
                let ts = spoof.timestamp_ns;
                bus.enqueue(ts, "FaultSpoofer", spoof);
                enqueued += 1;
            }
        }

        Ok(enqueued)
    }

    /// Incrementally generate all Restbus frames due up to `now_ns` (inclusive) for live stepping.
    pub fn step_to(&mut self, now_ns: u64) -> FbResult<Vec<(String, BusFrame)>> {
        let active: Vec<(MessageDef, u32)> = self
            .active_messages()
            .into_iter()
            .map(|(m, p)| (m.clone(), p))
            .collect();

        let mut events: Vec<(u64, usize)> = Vec::new();
        for (idx, (msg, period_ms)) in active.iter().enumerate() {
            let key = (msg.id, msg.extended);
            let step_ns = (*period_ms as u64).saturating_mul(1_000_000);
            let mut due = *self.next_due_ns.get(&key).unwrap_or(&0);
            while due <= now_ns {
                events.push((due, idx));
                due = due.saturating_add(step_ns);
            }
            self.next_due_ns.insert(key, due);
        }
        events.sort_unstable();

        let mut out = Vec::with_capacity(events.len());
        for (t_ns, idx) in events {
            let msg = &active[idx].0;
            let ecu = msg
                .transmitter
                .clone()
                .unwrap_or_else(|| "Restbus".to_string());
            let frame = self.synthesize_message(msg, t_ns)?;
            out.push((ecu, frame));
        }
        Ok(out)
    }
}
