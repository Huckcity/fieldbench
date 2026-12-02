//! Microsecond/nanosecond discrete-event multi-bus CAN/CAN-FD simulator
//! with exact ISO 11898-1 bitwise arbitration, bit-stuffing air-time accounting,
//! 100ms sliding-window peak bus-load tracking, and TEC/REC/Bus-Off state machine.

use fb_core::{BusFrame, BusLoadStats, FrameDir, SimConfig};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};

/// Sliding bus-load peak window length: 100 ms in nanoseconds.
pub const SLIDING_WINDOW_NS: u64 = 100_000_000;

/// Exact ISO 11898-1 CAN wire arbitration priority key.
///
/// Dominant (`0`) wins over recessive (`1`), so a smaller `ArbitrationKey`
/// strictly has higher bus priority:
/// 1. 11-bit Base Identifier (`id & 0x7FF` for standard; `(id >> 18) & 0x7FF` for extended)
/// 2. Bit 12: RTR for standard (`0` = Data, `1` = Remote), SRR for extended (always `1`)
/// 3. Bit 13: IDE (`0` = Standard 11-bit, `1` = Extended 29-bit)
/// 4. Bits 14..31: 18-bit Extended Identifier (`id & 0x3_FFFF` for extended; `0` for standard)
/// 5. Bit 32: Extended RTR (`0` = Data, `1` = Remote)
/// 6. FDF/r0 bit: Classic CAN (`0`) beats CAN-FD (`1`) on identical arbitration header
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArbitrationKey {
    pub base_id: u16,
    pub bit12_rtr_srr: u8,
    pub ide: u8,
    pub ext_id: u32,
    pub ext_rtr: u8,
    pub fd_bit: u8,
}

impl ArbitrationKey {
    pub fn from_frame(frame: &BusFrame) -> Self {
        if frame.extended {
            let masked = frame.id & 0x1FFF_FFFF;
            Self {
                base_id: ((masked >> 18) & 0x7FF) as u16,
                bit12_rtr_srr: 1, // SRR is always recessive (1)
                ide: 1,           // IDE is recessive (1) for extended 29-bit frames
                ext_id: masked & 0x3_FFFF,
                ext_rtr: u8::from(frame.rtr),
                fd_bit: u8::from(frame.fd),
            }
        } else {
            Self {
                base_id: (frame.id & 0x7FF) as u16,
                bit12_rtr_srr: u8::from(frame.rtr),
                ide: 0, // IDE is dominant (0) for standard 11-bit frames
                ext_id: 0,
                ext_rtr: 0,
                fd_bit: u8::from(frame.fd),
            }
        }
    }
}

/// ISO 11898-1 ECU fault confinement state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EcuErrorState {
    /// TEC < 128 and REC < 128. Normal active error flags.
    #[default]
    ErrorActive,
    /// 128 <= TEC < 256 or REC >= 128. Passive error flags; CAN-FD frames set ESI=1.
    ErrorPassive,
    /// TEC >= 256. ECU disconnected from bus until recovery (128 x 11 recessive bits or timer).
    BusOff,
}

/// ISO 11898-1 per-ECU error counter and fault confinement state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcuErrorController {
    pub ecu: String,
    pub tec: u16,
    pub rec: u16,
    pub state: EcuErrorState,
    pub bus_off_count: u32,
    pub bus_off_until_ns: Option<u64>,
    pub recovery_recessive_sequences: u16,
    pub tx_success_count: u64,
    pub tx_error_count: u64,
    pub suppressed_tx_count: u64,
}

impl EcuErrorController {
    /// ISO 11898-1 requires 128 occurrences of 11 consecutive recessive bits for Bus-Off recovery.
    pub const BUS_OFF_RECOVERY_SEQUENCES: u16 = 128;

    pub fn new(ecu: impl Into<String>) -> Self {
        Self {
            ecu: ecu.into(),
            tec: 0,
            rec: 0,
            state: EcuErrorState::ErrorActive,
            bus_off_count: 0,
            bus_off_until_ns: None,
            recovery_recessive_sequences: 0,
            tx_success_count: 0,
            tx_error_count: 0,
            suppressed_tx_count: 0,
        }
    }

    fn refresh_state(&mut self) {
        if self.tec >= 256 {
            self.state = EcuErrorState::BusOff;
        } else if self.tec >= 128 || self.rec >= 128 {
            self.state = EcuErrorState::ErrorPassive;
        } else {
            self.state = EcuErrorState::ErrorActive;
        }
    }

    /// Record a transmit error (+8 TEC per ISO 11898-1). Returns the new state.
    pub fn on_tx_error(&mut self, now_ns: u64, nominal_bitrate: u32) -> EcuErrorState {
        self.tx_error_count += 1;
        if self.state == EcuErrorState::BusOff {
            return self.state;
        }
        let prev = self.state;
        self.tec = self.tec.saturating_add(8);
        self.refresh_state();
        if prev != EcuErrorState::BusOff && self.state == EcuErrorState::BusOff {
            self.bus_off_count += 1;
            self.recovery_recessive_sequences = 0;
            // Minimum ISO 11898-1 Bus-Off recovery time: 128 * 11 = 1408 nominal bits
            let min_recovery_ns = (1408u64 * 1_000_000_000) / nominal_bitrate.max(1) as u64;
            self.bus_off_until_ns = Some(now_ns.saturating_add(min_recovery_ns));
        }
        self.state
    }

    /// Record a successful transmission (-1 TEC down to 0).
    pub fn on_tx_success(&mut self) {
        if self.state == EcuErrorState::BusOff {
            return;
        }
        self.tx_success_count += 1;
        if self.tec > 0 {
            self.tec -= 1;
        }
        self.refresh_state();
    }

    /// Record a receive error (+1 REC, or +8 REC if ECU detected error as primary flag).
    pub fn on_rx_error(&mut self, severe: bool) -> EcuErrorState {
        if self.state == EcuErrorState::BusOff {
            return self.state;
        }
        if self.rec < 128 {
            self.rec = self.rec.saturating_add(if severe { 8 } else { 1 });
        }
        self.refresh_state();
        self.state
    }

    /// Record a successful reception per ISO 11898-1.
    pub fn on_rx_success(&mut self) {
        if self.state == EcuErrorState::BusOff {
            return;
        }
        if self.rec >= 128 {
            self.rec = 127;
        } else if self.rec > 0 {
            self.rec -= 1;
        }
        self.refresh_state();
    }

    /// Force the ECU into Bus-Off state for `duration_ms` milliseconds.
    pub fn force_bus_off(&mut self, now_ns: u64, duration_ms: u64) {
        let was_bus_off = self.state == EcuErrorState::BusOff;
        self.tec = 256;
        self.state = EcuErrorState::BusOff;
        if !was_bus_off {
            self.bus_off_count += 1;
        }
        self.recovery_recessive_sequences = 0;
        self.bus_off_until_ns = Some(now_ns.saturating_add(duration_ms.saturating_mul(1_000_000)));
    }

    /// Observe one 11-consecutive-recessive-bit bus sequence during Bus-Off recovery.
    /// Returns `true` if the ECU has now recovered to `ErrorActive`.
    pub fn on_recessive_sequence(&mut self) -> bool {
        if self.state != EcuErrorState::BusOff {
            return false;
        }
        self.recovery_recessive_sequences = self.recovery_recessive_sequences.saturating_add(1);
        if self.recovery_recessive_sequences >= Self::BUS_OFF_RECOVERY_SEQUENCES {
            self.complete_recovery();
            true
        } else {
            false
        }
    }

    /// Check timed recovery at `now_ns`. Returns `true` if recovery completed.
    pub fn check_recovery(&mut self, now_ns: u64) -> bool {
        if self.state == EcuErrorState::BusOff
            && let Some(until) = self.bus_off_until_ns
            && now_ns >= until
        {
            self.complete_recovery();
            return true;
        }
        false
    }

    /// Complete Bus-Off recovery back to `ErrorActive` with `TEC = 0`, `REC = 0`.
    pub fn complete_recovery(&mut self) {
        self.tec = 0;
        self.rec = 0;
        self.state = EcuErrorState::ErrorActive;
        self.bus_off_until_ns = None;
        self.recovery_recessive_sequences = 0;
    }

    pub fn is_bus_off(&self) -> bool {
        self.state == EcuErrorState::BusOff
    }

    pub fn is_error_passive(&self) -> bool {
        self.state == EcuErrorState::ErrorPassive
    }
}

/// Configuration for one CAN/CAN-FD bus channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelConfig {
    pub channel: u8,
    pub nominal_bitrate: u32,
    pub data_bitrate: Option<u32>,
    pub enable_arbitration: bool,
}

impl ChannelConfig {
    pub fn from_sim_config(channel: u8, cfg: &SimConfig) -> Self {
        Self {
            channel,
            nominal_bitrate: cfg.nominal_bitrate,
            data_bitrate: cfg.data_bitrate,
            enable_arbitration: cfg.enable_arbitration,
        }
    }
}

/// Metadata for a single frame transmitted on a simulated CAN/CAN-FD channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransmittedFrame {
    pub frame: BusFrame,
    pub ecu: String,
    pub enqueue_ns: u64,
    pub tx_start_ns: u64,
    pub tx_end_ns: u64,
    pub air_time_ns: u64,
    pub arbitration_delay_ns: u64,
}

#[derive(Debug, Clone)]
struct PendingTx {
    arb_key: ArbitrationKey,
    enqueue_ns: u64,
    seq: u64,
    ecu: String,
    frame: BusFrame,
}

impl PartialEq for PendingTx {
    fn eq(&self, other: &Self) -> bool {
        self.arb_key == other.arb_key
            && self.enqueue_ns == other.enqueue_ns
            && self.seq == other.seq
    }
}

impl Eq for PendingTx {}

/// Min-heap ordering for `BinaryHeap<PendingTx>`: smaller `ArbitrationKey` wins first,
/// breaking ties by earlier `enqueue_ns` then lower `seq`.
impl Ord for PendingTx {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .arb_key
            .cmp(&self.arb_key)
            .then_with(|| other.enqueue_ns.cmp(&self.enqueue_ns))
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for PendingTx {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
enum EventKind {
    BusOffRecover {
        ecu: String,
    },
    BusOffStart {
        ecu: String,
        duration_ms: u64,
        channel: u8,
    },
    TxError {
        ecu: String,
        channel: u8,
    },
    BusFree {
        channel: u8,
    },
    TxArrival {
        ecu: String,
        frame: BusFrame,
    },
}

impl EventKind {
    fn priority(&self) -> u8 {
        match self {
            EventKind::BusOffRecover { .. } => 0,
            EventKind::BusOffStart { .. } => 1,
            EventKind::TxError { .. } => 2,
            EventKind::BusFree { .. } => 3,
            EventKind::TxArrival { .. } => 4,
        }
    }
}

#[derive(Debug, Clone)]
struct SimEvent {
    time_ns: u64,
    seq: u64,
    kind: EventKind,
}

impl PartialEq for SimEvent {
    fn eq(&self, other: &Self) -> bool {
        self.time_ns == other.time_ns
            && self.kind.priority() == other.kind.priority()
            && self.seq == other.seq
    }
}

impl Eq for SimEvent {}

impl Ord for SimEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .time_ns
            .cmp(&self.time_ns)
            .then_with(|| other.kind.priority().cmp(&self.kind.priority()))
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for SimEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
struct ChannelState {
    config: ChannelConfig,
    bus_free_ns: u64,
    pending: BinaryHeap<PendingTx>,
    frame_count: u64,
    total_bits: u64,
    total_busy_ns: u64,
    arbitration_delays: u64,
    max_arb_delay_ns: u64,
    error_frames: u64,
    first_tx_ns: Option<u64>,
    last_end_ns: u64,
    /// Active `(start_ns, end_ns)` intervals within the trailing 100ms sliding window.
    window_intervals: VecDeque<(u64, u64)>,
    max_window_busy_ns: u64,
}

impl ChannelState {
    fn new(config: ChannelConfig) -> Self {
        Self {
            config,
            bus_free_ns: 0,
            pending: BinaryHeap::new(),
            frame_count: 0,
            total_bits: 0,
            total_busy_ns: 0,
            arbitration_delays: 0,
            max_arb_delay_ns: 0,
            error_frames: 0,
            first_tx_ns: None,
            last_end_ns: 0,
            window_intervals: VecDeque::new(),
            max_window_busy_ns: 0,
        }
    }

    fn record_interval(&mut self, start_ns: u64, end_ns: u64) {
        let air_ns = end_ns.saturating_sub(start_ns);
        self.total_busy_ns = self.total_busy_ns.saturating_add(air_ns);
        if self.first_tx_ns.is_none() {
            self.first_tx_ns = Some(start_ns);
        }
        if end_ns > self.last_end_ns {
            self.last_end_ns = end_ns;
        }

        // Exact 100ms sliding window occupancy check ending at `end_ns`
        self.window_intervals.push_back((start_ns, end_ns));
        let w_start = end_ns.saturating_sub(SLIDING_WINDOW_NS);
        while let Some(&(_, front_end)) = self.window_intervals.front() {
            if front_end <= w_start {
                self.window_intervals.pop_front();
            } else {
                break;
            }
        }
        let mut busy = 0u64;
        for &(s, e) in &self.window_intervals {
            let ov_s = s.max(w_start);
            let ov_e = e.min(end_ns);
            if ov_e > ov_s {
                busy = busy.saturating_add(ov_e - ov_s);
            }
        }
        let capped = busy.min(SLIDING_WINDOW_NS);
        if capped > self.max_window_busy_ns {
            self.max_window_busy_ns = capped;
        }
    }

    fn to_stats(&self, duration_ns: u64) -> BusLoadStats {
        let eff_duration = if duration_ns > 0 {
            duration_ns
        } else if let Some(first) = self.first_tx_ns {
            self.last_end_ns.saturating_sub(first)
        } else {
            0
        };
        let bus_load_pct = if eff_duration > 0 {
            (self.total_busy_ns as f64 / eff_duration as f64) * 100.0
        } else {
            0.0
        };
        let peak_window_load_pct =
            (self.max_window_busy_ns as f64 / SLIDING_WINDOW_NS as f64) * 100.0;
        BusLoadStats {
            channel: self.config.channel,
            frame_count: self.frame_count,
            total_bits: self.total_bits,
            duration_ns: eff_duration,
            bus_load_pct,
            peak_window_load_pct,
            arbitration_delays: self.arbitration_delays,
            max_arb_delay_us: self.max_arb_delay_ns as f64 / 1_000.0,
            error_frames: self.error_frames,
        }
    }
}

/// Deterministic discrete-event multi-channel CAN/CAN-FD bus simulator.
#[derive(Debug, Clone)]
pub struct BusSimulator {
    default_nominal_bitrate: u32,
    default_data_bitrate: Option<u32>,
    default_enable_arbitration: bool,
    channels: BTreeMap<u8, ChannelState>,
    ecus: BTreeMap<String, EcuErrorController>,
    event_queue: BinaryHeap<SimEvent>,
    transmitted: Vec<TransmittedFrame>,
    ecu_tx_counts: BTreeMap<String, u64>,
    now_ns: u64,
    next_seq: u64,
}

impl BusSimulator {
    /// Create a new multi-bus simulator initialized with channel 0 from `SimConfig`.
    pub fn new(config: &SimConfig) -> Self {
        let mut sim = Self {
            default_nominal_bitrate: config.nominal_bitrate,
            default_data_bitrate: config.data_bitrate,
            default_enable_arbitration: config.enable_arbitration,
            channels: BTreeMap::new(),
            ecus: BTreeMap::new(),
            event_queue: BinaryHeap::new(),
            transmitted: Vec::new(),
            ecu_tx_counts: BTreeMap::new(),
            now_ns: 0,
            next_seq: 0,
        };
        sim.add_channel(ChannelConfig::from_sim_config(0, config));
        sim
    }

    /// Add or reconfigure a bus channel.
    pub fn add_channel(&mut self, config: ChannelConfig) {
        let ch = config.channel;
        self.channels.insert(ch, ChannelState::new(config));
    }

    fn ensure_channel(&mut self, channel: u8) -> &mut ChannelState {
        let nom = self.default_nominal_bitrate;
        let data = self.default_data_bitrate;
        let arb = self.default_enable_arbitration;
        self.channels.entry(channel).or_insert_with(|| {
            ChannelState::new(ChannelConfig {
                channel,
                nominal_bitrate: nom,
                data_bitrate: data,
                enable_arbitration: arb,
            })
        })
    }

    fn ensure_ecu(&mut self, ecu: &str) -> &mut EcuErrorController {
        self.ecus
            .entry(ecu.to_string())
            .or_insert_with(|| EcuErrorController::new(ecu))
    }

    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq += 1;
        s
    }

    /// Enqueue a frame for transmission by `ecu` at `enqueue_ns`.
    pub fn enqueue(&mut self, enqueue_ns: u64, ecu: impl Into<String>, mut frame: BusFrame) {
        let ecu_name = ecu.into();
        let ch = frame.channel;
        self.ensure_channel(ch);
        self.ensure_ecu(&ecu_name);
        frame.timestamp_ns = enqueue_ns;
        let seq = self.alloc_seq();
        self.event_queue.push(SimEvent {
            time_ns: enqueue_ns,
            seq,
            kind: EventKind::TxArrival {
                ecu: ecu_name,
                frame,
            },
        });
    }

    /// Schedule a forced Bus-Off interval on `ecu` starting at `start_ns` for `duration_ms`.
    pub fn schedule_bus_off(
        &mut self,
        ecu: impl Into<String>,
        start_ns: u64,
        duration_ms: u64,
        channel: u8,
    ) {
        let ecu_name = ecu.into();
        self.ensure_channel(channel);
        self.ensure_ecu(&ecu_name);
        let seq1 = self.alloc_seq();
        self.event_queue.push(SimEvent {
            time_ns: start_ns,
            seq: seq1,
            kind: EventKind::BusOffStart {
                ecu: ecu_name.clone(),
                duration_ms,
                channel,
            },
        });
        let recover_ns = start_ns.saturating_add(duration_ms.saturating_mul(1_000_000));
        let seq2 = self.alloc_seq();
        self.event_queue.push(SimEvent {
            time_ns: recover_ns,
            seq: seq2,
            kind: EventKind::BusOffRecover { ecu: ecu_name },
        });
    }

    /// Inject a single CAN transmit error (+8 TEC) on `ecu` at `timestamp_ns`.
    /// When TEC reaches 256, `ecu` automatically enters Bus-Off and schedules ISO 11898-1 recovery.
    pub fn inject_tx_error(&mut self, ecu: impl Into<String>, timestamp_ns: u64, channel: u8) {
        let ecu_name = ecu.into();
        self.ensure_channel(channel);
        self.ensure_ecu(&ecu_name);
        let seq = self.alloc_seq();
        self.event_queue.push(SimEvent {
            time_ns: timestamp_ns,
            seq,
            kind: EventKind::TxError {
                ecu: ecu_name,
                channel,
            },
        });
    }

    /// Current simulation clock in nanoseconds.
    pub fn now_ns(&self) -> u64 {
        self.now_ns
    }

    /// Advance the discrete-event engine through all events with `time_ns <= end_ns`.
    /// Returns all frames newly transmitted during this advance.
    pub fn run_until(&mut self, end_ns: u64) -> Vec<TransmittedFrame> {
        let mut emitted = Vec::new();

        while let Some(peek) = self.event_queue.peek() {
            if peek.time_ns > end_ns {
                break;
            }
            let current_t = peek.time_ns;
            self.now_ns = current_t;

            // Drain all events occurring at `current_t` in priority order so simultaneous
            // arrivals enter arbitration together and Bus-Off transitions take effect immediately.
            let mut batch = Vec::new();
            while let Some(ev) = self.event_queue.peek() {
                if ev.time_ns != current_t {
                    break;
                }
                if let Some(popped) = self.event_queue.pop() {
                    batch.push(popped);
                }
            }

            let mut touched_channels: Vec<u8> = Vec::new();

            for ev in batch {
                match ev.kind {
                    EventKind::BusOffRecover { ecu } => {
                        if let Some(ctrl) = self.ecus.get_mut(&ecu) {
                            ctrl.check_recovery(current_t);
                        }
                    }
                    EventKind::BusOffStart {
                        ecu,
                        duration_ms,
                        channel,
                    } => {
                        let ctrl = self.ensure_ecu(&ecu);
                        ctrl.force_bus_off(current_t, duration_ms);
                        self.emit_error_frame(current_t, channel, &ecu, &mut emitted);
                        if !touched_channels.contains(&channel) {
                            touched_channels.push(channel);
                        }
                    }
                    EventKind::TxError { ecu, channel } => {
                        let nom = self.ensure_channel(channel).config.nominal_bitrate;
                        let ctrl = self.ensure_ecu(&ecu);
                        let prev = ctrl.state;
                        let next = ctrl.on_tx_error(current_t, nom);
                        let recovery_until = ctrl.bus_off_until_ns;
                        self.emit_error_frame(current_t, channel, &ecu, &mut emitted);
                        if prev != EcuErrorState::BusOff
                            && next == EcuErrorState::BusOff
                            && let Some(recover_t) = recovery_until
                        {
                            let seq = self.alloc_seq();
                            self.event_queue.push(SimEvent {
                                time_ns: recover_t,
                                seq,
                                kind: EventKind::BusOffRecover { ecu },
                            });
                        }
                        if !touched_channels.contains(&channel) {
                            touched_channels.push(channel);
                        }
                    }
                    EventKind::BusFree { channel } => {
                        if !touched_channels.contains(&channel) {
                            touched_channels.push(channel);
                        }
                    }
                    EventKind::TxArrival { ecu, frame } => {
                        let channel = frame.channel;
                        let arb_key = ArbitrationKey::from_frame(&frame);
                        let seq = ev.seq;
                        let ch = self.ensure_channel(channel);
                        ch.pending.push(PendingTx {
                            arb_key,
                            enqueue_ns: current_t,
                            seq,
                            ecu,
                            frame,
                        });
                        if !touched_channels.contains(&channel) {
                            touched_channels.push(channel);
                        }
                    }
                }
            }

            touched_channels.sort_unstable();

            // Run ISO 11898-1 bitwise arbitration on every touched idle channel
            for ch_id in touched_channels {
                loop {
                    let can_start = match self.channels.get(&ch_id) {
                        Some(ch) => {
                            !ch.pending.is_empty()
                                && (!ch.config.enable_arbitration || ch.bus_free_ns <= current_t)
                        }
                        None => false,
                    };
                    if !can_start {
                        break;
                    }

                    let req = self
                        .channels
                        .get_mut(&ch_id)
                        .and_then(|ch| ch.pending.pop())
                        .expect("non-empty pending checked above");

                    // Enforce ECU Bus-Off suppression
                    let (is_bus_off, is_error_passive) = {
                        let ctrl = self.ensure_ecu(&req.ecu);
                        ctrl.check_recovery(current_t);
                        (ctrl.is_bus_off(), ctrl.is_error_passive())
                    };
                    if is_bus_off {
                        if let Some(ctrl) = self.ecus.get_mut(&req.ecu) {
                            ctrl.suppressed_tx_count += 1;
                        }
                        continue;
                    }

                    let mut frame = req.frame;
                    frame.timestamp_ns = current_t;
                    if frame.fd && is_error_passive {
                        frame.esi = true;
                    }

                    let (nom, data_br, enable_arb) = {
                        let ch = self.channels.get(&ch_id).unwrap();
                        (
                            ch.config.nominal_bitrate,
                            ch.config.data_bitrate,
                            ch.config.enable_arbitration,
                        )
                    };

                    let air_ns = frame.air_time_ns(nom, data_br);
                    let tx_end_ns = current_t.saturating_add(air_ns);
                    let arb_delay_ns = current_t.saturating_sub(req.enqueue_ns);

                    if let Some(ch) = self.channels.get_mut(&ch_id) {
                        ch.frame_count += 1;
                        ch.total_bits += frame.worst_case_bits() as u64;
                        ch.record_interval(current_t, tx_end_ns);
                        if arb_delay_ns > 0 {
                            ch.arbitration_delays += 1;
                            if arb_delay_ns > ch.max_arb_delay_ns {
                                ch.max_arb_delay_ns = arb_delay_ns;
                            }
                        }
                        if enable_arb {
                            ch.bus_free_ns = tx_end_ns;
                        }
                    }

                    if let Some(ctrl) = self.ecus.get_mut(&req.ecu) {
                        ctrl.on_tx_success();
                    }
                    *self.ecu_tx_counts.entry(req.ecu.clone()).or_insert(0) += 1;

                    let tx_rec = TransmittedFrame {
                        frame,
                        ecu: req.ecu,
                        enqueue_ns: req.enqueue_ns,
                        tx_start_ns: current_t,
                        tx_end_ns,
                        air_time_ns: air_ns,
                        arbitration_delay_ns: arb_delay_ns,
                    };
                    self.transmitted.push(tx_rec.clone());
                    emitted.push(tx_rec);

                    if enable_arb {
                        let seq = self.alloc_seq();
                        self.event_queue.push(SimEvent {
                            time_ns: tx_end_ns,
                            seq,
                            kind: EventKind::BusFree { channel: ch_id },
                        });
                        break;
                    }
                }
            }
        }

        if end_ns > self.now_ns {
            self.now_ns = end_ns;
        }
        emitted
    }

    fn emit_error_frame(
        &mut self,
        now_ns: u64,
        channel: u8,
        ecu: &str,
        emitted: &mut Vec<TransmittedFrame>,
    ) {
        let nom = self.ensure_channel(channel).config.nominal_bitrate;
        // Active error frame: 6 dominant flag + 8 delimiter + 3 IFS = 17 nominal bits
        let err_bits = 17u64;
        let air_ns = (err_bits * 1_000_000_000) / nom.max(1) as u64;
        let mut frame = BusFrame::can(now_ns, channel, 0, &[]);
        frame.error_frame = true;
        frame.dir = FrameDir::Sim;

        let (start, end, enable_arb) = {
            let ch = self.ensure_channel(channel);
            ch.error_frames += 1;
            ch.total_bits += err_bits;
            let start = now_ns.max(ch.bus_free_ns);
            let end = start.saturating_add(air_ns);
            ch.record_interval(start, end);
            if ch.config.enable_arbitration && end > ch.bus_free_ns {
                ch.bus_free_ns = end;
            }
            (start, end, ch.config.enable_arbitration)
        };
        frame.timestamp_ns = start;

        if enable_arb {
            let bus_free = self.channels.get(&channel).unwrap().bus_free_ns;
            let seq = self.alloc_seq();
            self.event_queue.push(SimEvent {
                time_ns: bus_free,
                seq,
                kind: EventKind::BusFree { channel },
            });
        }

        let tx_rec = TransmittedFrame {
            frame,
            ecu: ecu.to_string(),
            enqueue_ns: now_ns,
            tx_start_ns: start,
            tx_end_ns: end,
            air_time_ns: air_ns,
            arbitration_delay_ns: start.saturating_sub(now_ns),
        };
        self.transmitted.push(tx_rec.clone());
        emitted.push(tx_rec);
    }

    /// Run until the event queue is completely drained.
    pub fn run_all(&mut self) -> Vec<TransmittedFrame> {
        self.run_until(u64::MAX)
    }

    /// Compute `BusLoadStats` for every configured channel over `duration_ns`.
    pub fn bus_stats(&self, duration_ns: u64) -> Vec<BusLoadStats> {
        self.channels
            .values()
            .map(|ch| ch.to_stats(duration_ns))
            .collect()
    }

    /// Exact total wire-busy nanoseconds simulated on `channel`.
    pub fn total_busy_ns(&self, channel: u8) -> u64 {
        self.channels
            .get(&channel)
            .map(|ch| ch.total_busy_ns)
            .unwrap_or(0)
    }

    /// Current error confinement state of `ecu`.
    pub fn ecu_state(&self, ecu: &str) -> EcuErrorState {
        self.ecus
            .get(ecu)
            .map(|c| c.state)
            .unwrap_or(EcuErrorState::ErrorActive)
    }

    /// Inspect full error controller state for `ecu`.
    pub fn ecu_controller(&self, ecu: &str) -> Option<&EcuErrorController> {
        self.ecus.get(ecu)
    }

    /// Per-ECU transmitted frame counts.
    pub fn ecu_tx_counts(&self) -> &BTreeMap<String, u64> {
        &self.ecu_tx_counts
    }

    /// All transmitted frame records in exact chronological wire order.
    pub fn transmitted(&self) -> &[TransmittedFrame] {
        &self.transmitted
    }

    /// Extract all transmitted `BusFrame`s in exact chronological wire order.
    pub fn frames(&self) -> Vec<BusFrame> {
        self.transmitted.iter().map(|t| t.frame.clone()).collect()
    }

    /// Number of pending events still in the discrete-event queue.
    pub fn pending_event_count(&self) -> usize {
        self.event_queue.len()
    }

    /// Timestamp in nanoseconds of the next pending event in the discrete-event queue, if any.
    pub fn next_event_ns(&self) -> Option<u64> {
        self.event_queue.peek().map(|ev| ev.time_ns)
    }
}
