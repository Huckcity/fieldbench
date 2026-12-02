//! Deterministic fault injection engine powered by `fb_core::SplitMix64`.
//!
//! Evaluates active `FaultSpec` rules across the simulation pipeline with runtime
//! add/remove/toggle support for interactive Workbench sessions.

use crate::bus::BusSimulator;
use crate::e2e;
use fb_core::{BusDatabase, BusFrame, FaultKind, FaultSpec, FrameDir, MessageDef, SplitMix64};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Outcome of evaluating all active fault rules against a candidate frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultOutcome {
    /// Resulting frame (`None` if dropped or suppressed by Bus-Off).
    pub frame: Option<BusFrame>,
    /// Additional transmission delay in nanoseconds (already added to `frame.timestamp_ns` if present).
    pub delay_ns: u64,
    /// IDs of fault rules that triggered on this frame.
    pub triggered_ids: Vec<String>,
}

/// Runtime snapshot of fault engine status for UI / diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FaultStatusReport {
    pub total_triggered: u64,
    pub per_fault_counts: BTreeMap<String, u64>,
    pub active_rules: Vec<FaultSpec>,
}

/// Deterministic fault injector evaluating `fb_core::FaultSpec` rules.
#[derive(Debug, Clone)]
pub struct FaultEngine {
    rules: Vec<FaultSpec>,
    rng: SplitMix64,
    faults_triggered: u64,
    per_fault_counts: BTreeMap<String, u64>,
    /// Match counters for `DropEveryN` keyed by fault ID.
    drop_every_n_counts: BTreeMap<String, u64>,
    /// Continuously tracked last-seen counter values keyed by `(id, extended)`.
    last_seen_counter: BTreeMap<(u32, bool), u64>,
    /// Frozen counter value captured per `(fault_id, id, extended)` when `FreezeCounter` triggers.
    frozen_counters: BTreeMap<(String, u32, bool), u64>,
}

impl FaultEngine {
    pub fn new(seed: u64, rules: Vec<FaultSpec>) -> Self {
        Self {
            rules,
            rng: SplitMix64::new(seed ^ 0xA5A5_5A5A_1234_5678),
            faults_triggered: 0,
            per_fault_counts: BTreeMap::new(),
            drop_every_n_counts: BTreeMap::new(),
            last_seen_counter: BTreeMap::new(),
            frozen_counters: BTreeMap::new(),
        }
    }

    /// Add a new fault rule at runtime (replaces any existing rule with the same `id`).
    pub fn add_fault(&mut self, spec: FaultSpec) {
        if let Some(pos) = self.rules.iter().position(|r| r.id == spec.id) {
            self.rules[pos] = spec;
        } else {
            self.rules.push(spec);
        }
    }

    /// Remove a fault rule by ID. Returns `true` if a rule was removed.
    pub fn remove_fault(&mut self, id: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.id != id);
        self.drop_every_n_counts.remove(id);
        self.frozen_counters.retain(|(fid, _, _), _| fid != id);
        self.rules.len() != before
    }

    /// Enable or disable a fault rule by ID. Returns `true` if found.
    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        if let Some(rule) = self.rules.iter_mut().find(|r| r.id == id) {
            rule.enabled = enabled;
            if !enabled {
                self.frozen_counters.retain(|(fid, _, _), _| fid != id);
            }
            true
        } else {
            false
        }
    }

    pub fn faults(&self) -> &[FaultSpec] {
        &self.rules
    }

    pub fn faults_triggered(&self) -> u64 {
        self.faults_triggered
    }

    pub fn per_fault_counts(&self) -> &BTreeMap<String, u64> {
        &self.per_fault_counts
    }

    pub fn status_report(&self) -> FaultStatusReport {
        FaultStatusReport {
            total_triggered: self.faults_triggered,
            per_fault_counts: self.per_fault_counts.clone(),
            active_rules: self.rules.clone(),
        }
    }

    fn record_trigger(&mut self, fault_id: &str, triggered_ids: &mut Vec<String>) {
        self.faults_triggered += 1;
        *self
            .per_fault_counts
            .entry(fault_id.to_string())
            .or_insert(0) += 1;
        triggered_ids.push(fault_id.to_string());
    }

    fn matches_frame(spec: &FaultSpec, frame: &BusFrame, time_ms: u64) -> bool {
        if !spec.enabled {
            return false;
        }
        if spec.channel != frame.channel {
            return false;
        }
        if time_ms < spec.start_ms {
            return false;
        }
        if let Some(end_ms) = spec.end_ms
            && time_ms > end_ms
        {
            return false;
        }
        if let Some(tid) = spec.target_id
            && tid != frame.id
        {
            return false;
        }
        true
    }

    /// Schedule all enabled `BusOff` fault rules directly onto `bus` so ECU error controllers
    /// enter `BusOff`, emit error frames, and recover deterministically.
    pub fn schedule_bus_offs(&self, bus: &mut BusSimulator) {
        for spec in &self.rules {
            if !spec.enabled {
                continue;
            }
            if let FaultKind::BusOff { ecu, duration_ms } = &spec.kind {
                bus.schedule_bus_off(
                    ecu.clone(),
                    spec.start_ms.saturating_mul(1_000_000),
                    *duration_ms,
                    spec.channel,
                );
            }
        }
    }

    /// Generate standalone spoof frames for enabled `SpoofFrame` rules whose `target_id` is set.
    /// Useful when injecting a forged ID that no normal ECU transmits.
    pub fn generate_standalone_spoofs(
        &mut self,
        window_start_ms: u64,
        window_end_ms: u64,
        period_ms: u64,
        existing_ids: &[u32],
    ) -> Vec<BusFrame> {
        let mut out = Vec::new();
        let step = period_ms.max(1);
        let rules_snapshot = self.rules.clone();
        for spec in &rules_snapshot {
            if !spec.enabled {
                continue;
            }
            if let FaultKind::SpoofFrame { payload } = &spec.kind
                && let Some(tid) = spec.target_id
                && !existing_ids.contains(&tid)
            {
                let start = spec.start_ms.max(window_start_ms);
                let end = spec.end_ms.unwrap_or(spec.start_ms).min(window_end_ms);
                if start > end {
                    continue;
                }
                let mut t = start;
                while t <= end {
                    let ts = t.saturating_mul(1_000_000);
                    let mut frame = if payload.len() > 8 {
                        BusFrame::can_fd(ts, spec.channel, tid, tid > 0x7FF, true, payload)
                    } else if tid > 0x7FF {
                        BusFrame::can_ext(ts, spec.channel, tid, payload)
                    } else {
                        BusFrame::can(ts, spec.channel, tid, payload)
                    };
                    frame.dir = FrameDir::Sim;
                    out.push(frame);
                    let mut dummy = Vec::new();
                    self.record_trigger(&spec.id, &mut dummy);
                    if end == start {
                        break;
                    }
                    t = t.saturating_add(step);
                }
            }
        }
        out
    }

    /// Evaluate all active faults against `frame` emitted by optional `ecu`.
    pub fn apply(
        &mut self,
        ecu: Option<&str>,
        mut frame: BusFrame,
        db: Option<&BusDatabase>,
    ) -> FaultOutcome {
        let time_ms = frame.timestamp_ns / 1_000_000;
        let msg_def: Option<MessageDef> =
            db.and_then(|d| d.find_message(frame.id, frame.extended).cloned());

        // Capture current counter value before mutations for FreezeCounter continuity.
        let current_counter = read_frame_counter(&frame, msg_def.as_ref());

        let mut triggered_ids = Vec::new();
        let mut delay_ns = 0u64;

        // Pass 1: Bus-Off & Drop rules (short-circuit if frame is dropped)
        let rule_count = self.rules.len();
        for idx in 0..rule_count {
            let spec = self.rules[idx].clone();
            match &spec.kind {
                FaultKind::BusOff {
                    ecu: target_ecu,
                    duration_ms,
                } => {
                    if !spec.enabled || spec.channel != frame.channel {
                        continue;
                    }
                    let bo_end = spec.start_ms.saturating_add(*duration_ms);
                    let in_window = time_ms >= spec.start_ms
                        && time_ms < bo_end
                        && spec.end_ms.is_none_or(|e| time_ms <= e);
                    if in_window && ecu == Some(target_ecu.as_str()) {
                        self.record_trigger(&spec.id, &mut triggered_ids);
                        return FaultOutcome {
                            frame: None,
                            delay_ns: 0,
                            triggered_ids,
                        };
                    }
                }
                FaultKind::DropEveryN { n } => {
                    if Self::matches_frame(&spec, &frame, time_ms) {
                        let count = self.drop_every_n_counts.entry(spec.id.clone()).or_insert(0);
                        *count += 1;
                        if *n > 0 && (*count).is_multiple_of(*n as u64) {
                            self.record_trigger(&spec.id, &mut triggered_ids);
                            return FaultOutcome {
                                frame: None,
                                delay_ns: 0,
                                triggered_ids,
                            };
                        }
                    }
                }
                FaultKind::DropProb { prob }
                    if Self::matches_frame(&spec, &frame, time_ms) && self.rng.next_bool(*prob) =>
                {
                    self.record_trigger(&spec.id, &mut triggered_ids);
                    return FaultOutcome {
                        frame: None,
                        delay_ns: 0,
                        triggered_ids,
                    };
                }
                _ => {}
            }
        }

        // Check whether a CorruptCrc rule will also apply on this frame (so we don't undo it)
        let has_corrupt_crc = self.rules.iter().any(|r| {
            matches!(r.kind, FaultKind::CorruptCrc) && Self::matches_frame(r, &frame, time_ms)
        });

        // Pass 2: Payload & signal mutations (SpoofFrame, OverrideSignal, FreezeCounter)
        let mut counter_was_frozen = false;
        for idx in 0..rule_count {
            let spec = self.rules[idx].clone();
            if !Self::matches_frame(&spec, &frame, time_ms) {
                continue;
            }
            match &spec.kind {
                FaultKind::SpoofFrame { payload } => {
                    let len = payload.len().min(64);
                    frame.data = [0u8; 64];
                    frame.data[..len].copy_from_slice(&payload[..len]);
                    frame.len = len as u8;
                    if len > 8 {
                        frame.fd = true;
                    }
                    self.record_trigger(&spec.id, &mut triggered_ids);
                }
                FaultKind::OverrideSignal { signal, value } => {
                    if let Some(msg) = &msg_def
                        && let Some(sig) = find_signal_by_name_or_path(msg, signal)
                    {
                        let len = (frame.len as usize).min(64);
                        if fb_codec::encode_signal(&mut frame.data[..len], sig, *value).is_ok() {
                            if !has_corrupt_crc && let Some(e2e_cfg) = &msg.e2e {
                                e2e::write_e2e_crc(&mut frame.data[..len], e2e_cfg);
                            }
                            self.record_trigger(&spec.id, &mut triggered_ids);
                        }
                    }
                }
                FaultKind::FreezeCounter => {
                    let key = (spec.id.clone(), frame.id, frame.extended);
                    let frozen_val = if let Some(&v) = self.frozen_counters.get(&key) {
                        v
                    } else {
                        let initial = self
                            .last_seen_counter
                            .get(&(frame.id, frame.extended))
                            .copied()
                            .or(current_counter)
                            .unwrap_or(0);
                        self.frozen_counters.insert(key, initial);
                        initial
                    };
                    if write_frame_counter(&mut frame, msg_def.as_ref(), frozen_val) {
                        if !has_corrupt_crc
                            && let Some(msg) = &msg_def
                            && let Some(e2e_cfg) = &msg.e2e
                        {
                            let len = (frame.len as usize).min(64);
                            e2e::write_e2e_crc(&mut frame.data[..len], e2e_cfg);
                        }
                        counter_was_frozen = true;
                        self.record_trigger(&spec.id, &mut triggered_ids);
                    }
                }
                _ => {}
            }
        }

        // Update last seen counter if not frozen
        if !counter_was_frozen && let Some(c) = current_counter {
            self.last_seen_counter.insert((frame.id, frame.extended), c);
        }

        // Pass 3: Corruption mutations (CorruptCrc, FlipBit)
        for idx in 0..rule_count {
            let spec = self.rules[idx].clone();
            if !Self::matches_frame(&spec, &frame, time_ms) {
                continue;
            }
            match &spec.kind {
                FaultKind::CorruptCrc => {
                    if corrupt_frame_crc(&mut frame, msg_def.as_ref()) {
                        self.record_trigger(&spec.id, &mut triggered_ids);
                    }
                }
                FaultKind::FlipBit { byte_idx, bit_idx }
                    if *byte_idx < frame.len as usize && *bit_idx < 8 =>
                {
                    frame.data[*byte_idx] ^= 1u8 << *bit_idx;
                    self.record_trigger(&spec.id, &mut triggered_ids);
                }
                _ => {}
            }
        }

        // Pass 4: Timing mutation (DelayMs)
        for idx in 0..rule_count {
            let spec = self.rules[idx].clone();
            if !Self::matches_frame(&spec, &frame, time_ms) {
                continue;
            }
            if let FaultKind::DelayMs { delay_ms } = &spec.kind {
                let d_ns = (delay_ms.max(0.0) * 1_000_000.0).round() as u64;
                delay_ns = delay_ns.saturating_add(d_ns);
                frame.timestamp_ns = frame.timestamp_ns.saturating_add(d_ns);
                self.record_trigger(&spec.id, &mut triggered_ids);
            }
        }

        FaultOutcome {
            frame: Some(frame),
            delay_ns,
            triggered_ids,
        }
    }
}

fn find_signal_by_name_or_path<'a>(
    msg: &'a MessageDef,
    signal: &str,
) -> Option<&'a fb_core::SignalDef> {
    if let Some((m, s)) = signal.split_once('.') {
        if m == msg.name {
            return msg.signal(s);
        }
        return None;
    }
    msg.signal(signal)
}

fn find_counter_signal(msg: &MessageDef) -> Option<&fb_core::SignalDef> {
    msg.signals.iter().find(|s| {
        let lower = s.name.to_ascii_lowercase();
        lower.contains("alivecounter")
            || lower.contains("rollingcounter")
            || lower == "counter"
            || lower == "alive_counter"
            || lower == "bz"
            || lower == "sqc"
    })
}

fn find_crc_signal(msg: &MessageDef) -> Option<&fb_core::SignalDef> {
    msg.signals.iter().find(|s| {
        let lower = s.name.to_ascii_lowercase();
        lower.contains("crc") || lower.contains("checksum")
    })
}

fn read_frame_counter(frame: &BusFrame, msg: Option<&MessageDef>) -> Option<u64> {
    let payload = frame.payload();
    if let Some(m) = msg {
        if let Some(cfg) = &m.e2e {
            return e2e::read_counter(payload, cfg).map(|c| c as u64);
        }
        if let Some(sig) = find_counter_signal(m) {
            return fb_codec::unpack_raw_u64(payload, sig).ok();
        }
    }
    None
}

fn write_frame_counter(frame: &mut BusFrame, msg: Option<&MessageDef>, val: u64) -> bool {
    let len = (frame.len as usize).min(64);
    if let Some(m) = msg {
        if let Some(cfg) = &m.e2e {
            e2e::write_counter(&mut frame.data[..len], cfg, val as u32);
            return true;
        }
        if let Some(sig) = find_counter_signal(m) {
            return fb_codec::pack_raw_u64(&mut frame.data[..len], sig, val).is_ok();
        }
    }
    // Fallback when no DB is attached: low nibble of penultimate byte if len >= 2
    if len >= 2 {
        frame.data[len - 2] = (frame.data[len - 2] & 0xF0) | ((val as u8) & 0x0F);
        true
    } else {
        false
    }
}

fn corrupt_frame_crc(frame: &mut BusFrame, msg: Option<&MessageDef>) -> bool {
    let len = (frame.len as usize).min(64);
    if len == 0 {
        return false;
    }
    if let Some(m) = msg {
        if let Some(cfg) = &m.e2e {
            return e2e::corrupt_e2e_crc(&mut frame.data[..len], cfg);
        }
        if let Some(sig) = find_crc_signal(m)
            && let Ok(raw) = fb_codec::unpack_raw_u64(&frame.data[..len], sig)
        {
            let mask = if sig.bit_length >= 64 {
                u64::MAX
            } else {
                (1u64 << sig.bit_length) - 1
            };
            return fb_codec::pack_raw_u64(&mut frame.data[..len], sig, raw ^ mask).is_ok();
        }
    }
    frame.data[len - 1] ^= 0xFF;
    true
}
