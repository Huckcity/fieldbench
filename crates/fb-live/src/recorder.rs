//! Oscilloscope-style pre/post [`TriggerRecorder`], ISO 11898-1 [`RollingBusLoad`]
//! telemetry, and [`LiveSession`] wiring any [`LiveBusHandle`] with live `fb-codec`
//! decoding and capture.

use crate::transport::{LiveBusHandle, TransportStats};
use fb_core::{BusDatabase, BusFrame, DecodedFrame, FbResult, TraceLog};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Numeric comparison operator for decoded signal threshold triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalComparator {
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
    Ne,
}

impl SignalComparator {
    pub fn eval(self, actual: f64, threshold: f64) -> bool {
        match self {
            Self::Gt => actual > threshold,
            Self::Ge => actual >= threshold,
            Self::Lt => actual < threshold,
            Self::Le => actual <= threshold,
            Self::Eq => (actual - threshold).abs() <= 1e-9,
            Self::Ne => (actual - threshold).abs() > 1e-9,
        }
    }
}

/// Predicate firing a [`TriggerRecorder`] capture window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerCondition {
    /// Fire when a frame matches `id` (and optional `extended` flag).
    CanId {
        id: u32,
        #[serde(default)]
        extended: Option<bool>,
    },
    /// Fire when `(frame.id & mask) == (id & mask)`.
    CanIdMask { id: u32, mask: u32 },
    /// Fire on any CAN error frame (`frame.error_frame == true`).
    ErrorFrame,
    /// Fire when a decoded signal satisfies `actual <comparator> threshold`.
    SignalThreshold {
        #[serde(default)]
        message_name: Option<String>,
        signal_name: String,
        comparator: SignalComparator,
        threshold: f64,
    },
    /// Fire if any sub-condition matches.
    Any(Vec<TriggerCondition>),
    /// Fire only if all sub-conditions match simultaneously.
    All(Vec<TriggerCondition>),
}

impl TriggerCondition {
    /// Evaluate whether `frame` (and optional `decoded` representation) satisfies this condition.
    pub fn matches(&self, frame: &BusFrame, decoded: Option<&DecodedFrame>) -> bool {
        match self {
            Self::CanId { id, extended } => {
                frame.id == *id && extended.is_none_or(|ext| frame.extended == ext)
            }
            Self::CanIdMask { id, mask } => (frame.id & *mask) == (*id & *mask),
            Self::ErrorFrame => frame.error_frame,
            Self::SignalThreshold {
                message_name,
                signal_name,
                comparator,
                threshold,
            } => {
                let Some(dec) = decoded else {
                    return false;
                };
                if let Some(expected_msg) = message_name
                    && &dec.message_name != expected_msg
                {
                    return false;
                }
                dec.signals
                    .iter()
                    .find(|s| s.name == *signal_name)
                    .is_some_and(|s| comparator.eval(s.physical, *threshold))
            }
            Self::Any(list) => list.iter().any(|c| c.matches(frame, decoded)),
            Self::All(list) => !list.is_empty() && list.iter().all(|c| c.matches(frame, decoded)),
        }
    }
}

/// Lifecycle state of a [`TriggerRecorder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerState {
    /// Continuously filling the pre-trigger circular ring buffer while watching for the trigger.
    Armed,
    /// Trigger fired; capturing the configured number of post-trigger frames.
    Capturing,
    /// Capture window complete; call [`TriggerRecorder::build_trace`] or [`TriggerRecorder::take_trace`].
    Complete,
}

/// Oscilloscope-style pre-trigger circular ring buffer (`N` frames) + post-trigger capture
/// (`M` frames) producing a chronologically ordered [`TraceLog`].
#[derive(Debug, Clone)]
pub struct TriggerRecorder {
    pre_capacity: usize,
    post_target: usize,
    condition: TriggerCondition,
    state: TriggerState,
    pre_ring: VecDeque<BusFrame>,
    trigger_frame: Option<BusFrame>,
    post_frames: Vec<BusFrame>,
    trigger_index: Option<usize>,
    total_frames_seen: u64,
}

impl TriggerRecorder {
    /// Create an armed recorder keeping up to `pre_trigger_frames` before the trigger frame
    /// and capturing `post_trigger_frames` after the trigger frame.
    pub fn new(
        pre_trigger_frames: usize,
        post_trigger_frames: usize,
        condition: TriggerCondition,
    ) -> Self {
        Self {
            pre_capacity: pre_trigger_frames,
            post_target: post_trigger_frames,
            condition,
            state: TriggerState::Armed,
            pre_ring: VecDeque::with_capacity(pre_trigger_frames),
            trigger_frame: None,
            post_frames: Vec::with_capacity(post_trigger_frames),
            trigger_index: None,
            total_frames_seen: 0,
        }
    }

    pub fn state(&self) -> TriggerState {
        self.state
    }

    pub fn is_complete(&self) -> bool {
        self.state == TriggerState::Complete
    }

    pub fn pre_buffered_len(&self) -> usize {
        self.pre_ring.len()
    }

    pub fn post_captured_len(&self) -> usize {
        self.post_frames.len()
    }

    pub fn trigger_index(&self) -> Option<usize> {
        self.trigger_index
    }

    pub fn total_frames_seen(&self) -> u64 {
        self.total_frames_seen
    }

    /// Feed the next observed bus frame (and optional decoded signals) into the recorder.
    pub fn push(&mut self, frame: &BusFrame, decoded: Option<&DecodedFrame>) -> TriggerState {
        self.total_frames_seen = self.total_frames_seen.saturating_add(1);
        match self.state {
            TriggerState::Armed => {
                if self.condition.matches(frame, decoded) {
                    self.trigger_index = Some(self.pre_ring.len());
                    self.trigger_frame = Some(frame.clone());
                    self.state = if self.post_target == 0 {
                        TriggerState::Complete
                    } else {
                        TriggerState::Capturing
                    };
                } else if self.pre_capacity > 0 {
                    if self.pre_ring.len() == self.pre_capacity {
                        self.pre_ring.pop_front();
                    }
                    self.pre_ring.push_back(frame.clone());
                }
            }
            TriggerState::Capturing => {
                self.post_frames.push(frame.clone());
                if self.post_frames.len() >= self.post_target {
                    self.state = TriggerState::Complete;
                }
            }
            TriggerState::Complete => {}
        }
        self.state
    }

    /// Convenience helper that decodes `frame` against `db` (if provided) before calling [`Self::push`].
    pub fn push_with_db(&mut self, frame: &BusFrame, db: Option<&BusDatabase>) -> TriggerState {
        let decoded = db.and_then(|d| fb_codec::decode_frame(d, frame).ok().flatten());
        self.push(frame, decoded.as_ref())
    }

    /// Assemble a clean chronologically ordered [`TraceLog`] once the trigger has fired.
    ///
    /// Returns `None` while still [`TriggerState::Armed`].
    pub fn build_trace(&self) -> Option<TraceLog> {
        let trig = self.trigger_frame.as_ref()?;
        let total = self.pre_ring.len() + 1 + self.post_frames.len();
        let mut frames = Vec::with_capacity(total);
        frames.extend(self.pre_ring.iter().cloned());
        frames.push(trig.clone());
        frames.extend(self.post_frames.iter().cloned());

        // Stable sort guarantees strict chronological order even across multi-channel interleaving.
        frames.sort_by_key(|f| f.timestamp_ns);

        let mut log = TraceLog::from_frames("fieldbench-trigger", frames);
        log.metadata.notes.push(format!(
            "trigger_capture: pre={}, post={}, trigger_ts_ns={}, state={:?}",
            self.pre_ring.len(),
            self.post_frames.len(),
            trig.timestamp_ns,
            self.state
        ));
        Some(log)
    }

    /// Emit the captured [`TraceLog`] (when complete or triggered) and reset to [`TriggerState::Armed`].
    pub fn take_trace(&mut self) -> Option<TraceLog> {
        let trace = self.build_trace()?;
        self.reset();
        Some(trace)
    }

    /// Clear all buffered frames and re-arm the trigger.
    pub fn reset(&mut self) {
        self.state = TriggerState::Armed;
        self.pre_ring.clear();
        self.trigger_frame = None;
        self.post_frames.clear();
        self.trigger_index = None;
    }
}

// ============================================================================
// Rolling Bus Load Estimator (ISO 11898-1 worst-case air time)
// ============================================================================

/// Sliding-window ISO 11898-1 bus load and frame-rate calculator.
#[derive(Debug, Clone)]
pub struct RollingBusLoad {
    nominal_bitrate: u32,
    data_bitrate: Option<u32>,
    window_ns: u64,
    entries: VecDeque<(u64, u64)>, // (timestamp_ns, air_time_ns)
    total_air_time_ns: u64,
    latest_ts_ns: u64,
}

impl RollingBusLoad {
    /// Create a rolling bus-load tracker for `nominal_bitrate` (and optional CAN-FD `data_bitrate`)
    /// over a sliding window of `window_ns` nanoseconds (minimum 1 ms).
    pub fn new(nominal_bitrate: u32, data_bitrate: Option<u32>, window_ns: u64) -> Self {
        Self {
            nominal_bitrate: nominal_bitrate.max(1),
            data_bitrate,
            window_ns: window_ns.max(1_000_000),
            entries: VecDeque::new(),
            total_air_time_ns: 0,
            latest_ts_ns: 0,
        }
    }

    pub fn set_bitrates(&mut self, nominal_bitrate: u32, data_bitrate: Option<u32>) {
        self.nominal_bitrate = nominal_bitrate.max(1);
        self.data_bitrate = data_bitrate;
    }

    /// Record a frame and evict entries that fell outside the sliding window.
    pub fn push_frame(&mut self, frame: &BusFrame) {
        let air_ns = frame.air_time_ns(self.nominal_bitrate, self.data_bitrate);
        if frame.timestamp_ns < self.latest_ts_ns
            && self.latest_ts_ns - frame.timestamp_ns > self.window_ns
        {
            // Timestamp jumped backwards (e.g. replay seek/loop) — reset window cleanly.
            self.clear();
        }
        if frame.timestamp_ns > self.latest_ts_ns {
            self.latest_ts_ns = frame.timestamp_ns;
        }
        self.entries.push_back((frame.timestamp_ns, air_ns));
        self.total_air_time_ns = self.total_air_time_ns.saturating_add(air_ns);

        let cutoff = self.latest_ts_ns.saturating_sub(self.window_ns);
        while let Some(&(ts, old_air)) = self.entries.front() {
            if ts < cutoff {
                self.entries.pop_front();
                self.total_air_time_ns = self.total_air_time_ns.saturating_sub(old_air);
            } else {
                break;
            }
        }
    }

    /// Rolling worst-case bus utilization in percent (`0.0..=100.0`).
    pub fn bus_load_percent(&self) -> f64 {
        if self.entries.is_empty() {
            return 0.0;
        }
        ((self.total_air_time_ns as f64 / self.window_ns as f64) * 100.0).clamp(0.0, 100.0)
    }

    /// Number of frames currently inside the rolling window.
    pub fn frames_in_window(&self) -> usize {
        self.entries.len()
    }

    /// Frame rate in Hz averaged across the sliding window.
    pub fn frame_rate_hz(&self) -> f64 {
        let window_s = self.window_ns as f64 / 1_000_000_000.0;
        self.entries.len() as f64 / window_s
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.total_air_time_ns = 0;
        self.latest_ts_ns = 0;
    }
}

// ============================================================================
// LiveSession
// ============================================================================

/// Configuration for a [`LiveSession`].
#[derive(Debug, Clone)]
pub struct LiveSessionConfig {
    pub nominal_bitrate: u32,
    pub data_bitrate: Option<u32>,
    pub bus_load_window_ns: u64,
}

impl Default for LiveSessionConfig {
    fn default() -> Self {
        Self {
            nominal_bitrate: 500_000,
            data_bitrate: None,
            bus_load_window_ns: 1_000_000_000, // 1 second
        }
    }
}

/// Event yielded by [`LiveSession::next_event`] combining the raw frame, optional live
/// `fb-codec` decode, rolling bus load, and optional trigger recorder state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveFrameEvent {
    pub frame: BusFrame,
    #[serde(default)]
    pub decoded: Option<DecodedFrame>,
    pub bus_load_percent: f64,
    pub frame_rate_hz: f64,
    #[serde(default)]
    pub trigger_state: Option<TriggerState>,
}

/// Aggregate runtime counters for a [`LiveSession`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveSessionStats {
    pub frames_received: u64,
    pub frames_decoded: u64,
    pub frames_sent: u64,
    pub bus_load_percent: f64,
    pub frame_rate_hz: f64,
    pub transport: TransportStats,
}

/// High-level live monitoring session combining any [`LiveBusHandle`], optional
/// [`BusDatabase`] decoding via `fb-codec`, ISO 11898-1 rolling bus-load calculation,
/// latest signal value cache, and an optional [`TriggerRecorder`].
pub struct LiveSession {
    transport: LiveBusHandle,
    database: Option<BusDatabase>,
    bus_load: RollingBusLoad,
    recorder: Option<TriggerRecorder>,
    latest_signals: BTreeMap<String, f64>,
    frames_received: u64,
    frames_decoded: u64,
    frames_sent: u64,
}

impl LiveSession {
    /// Start a live session over `transport` with default 500 kbps / 1s bus-load window.
    pub fn new(transport: LiveBusHandle) -> Self {
        let stats = transport.stats();
        let cfg = LiveSessionConfig {
            nominal_bitrate: if stats.bitrate > 0 {
                stats.bitrate
            } else {
                500_000
            },
            ..Default::default()
        };
        Self::with_config(transport, cfg)
    }

    /// Start a live session over `transport` with explicit [`LiveSessionConfig`].
    pub fn with_config(transport: LiveBusHandle, config: LiveSessionConfig) -> Self {
        Self {
            transport,
            database: None,
            bus_load: RollingBusLoad::new(
                config.nominal_bitrate,
                config.data_bitrate,
                config.bus_load_window_ns,
            ),
            recorder: None,
            latest_signals: BTreeMap::new(),
            frames_received: 0,
            frames_decoded: 0,
            frames_sent: 0,
        }
    }

    /// Attach a [`BusDatabase`] for live signal decoding via `fb-codec` and update bitrates.
    pub fn with_database(mut self, db: BusDatabase) -> Self {
        self.set_database(Some(db));
        self
    }

    /// Attach a [`TriggerRecorder`] to capture pre/post-trigger trace windows automatically.
    pub fn with_recorder(mut self, recorder: TriggerRecorder) -> Self {
        self.recorder = Some(recorder);
        self
    }

    pub fn set_database(&mut self, db: Option<BusDatabase>) {
        if let Some(ref d) = db {
            self.bus_load
                .set_bitrates(d.nominal_bitrate, d.data_bitrate);
        }
        self.database = db;
    }

    pub fn set_recorder(&mut self, recorder: Option<TriggerRecorder>) {
        self.recorder = recorder;
    }

    pub fn recorder(&self) -> Option<&TriggerRecorder> {
        self.recorder.as_ref()
    }

    pub fn recorder_mut(&mut self) -> Option<&mut TriggerRecorder> {
        self.recorder.as_mut()
    }

    /// Receive the next frame from the underlying transport, decode it if a database is
    /// attached, update rolling bus-load & signal cache, and advance any trigger recorder.
    pub async fn next_event(&mut self) -> FbResult<LiveFrameEvent> {
        let frame = self.transport.recv().await?;
        self.frames_received = self.frames_received.saturating_add(1);
        self.bus_load.push_frame(&frame);

        let decoded = if let Some(ref db) = self.database {
            match fb_codec::decode_frame(db, &frame) {
                Ok(Some(dec)) => {
                    self.frames_decoded = self.frames_decoded.saturating_add(1);
                    for sig in &dec.signals {
                        let path = format!("{}.{}", dec.message_name, sig.name);
                        self.latest_signals.insert(path, sig.physical);
                    }
                    Some(dec)
                }
                _ => None,
            }
        } else {
            None
        };

        let trigger_state = self
            .recorder
            .as_mut()
            .map(|rec| rec.push(&frame, decoded.as_ref()));

        Ok(LiveFrameEvent {
            frame,
            decoded,
            bus_load_percent: self.bus_load.bus_load_percent(),
            frame_rate_hz: self.bus_load.frame_rate_hz(),
            trigger_state,
        })
    }

    /// Transmit a frame onto the underlying bus transport.
    pub async fn send(&mut self, frame: BusFrame) -> FbResult<()> {
        self.transport.send(frame).await?;
        self.frames_sent = self.frames_sent.saturating_add(1);
        Ok(())
    }

    /// Extract the captured [`TraceLog`] from the attached trigger recorder (re-arming it).
    pub fn take_captured_trace(&mut self) -> Option<TraceLog> {
        self.recorder.as_mut().and_then(TriggerRecorder::take_trace)
    }

    /// Look up the latest physical value for a decoded `"Message.Signal"` path.
    pub fn latest_signal(&self, path: &str) -> Option<f64> {
        self.latest_signals.get(path).copied()
    }

    /// Read all cached latest physical signal values keyed by `"Message.Signal"`.
    pub fn latest_signals(&self) -> &BTreeMap<String, f64> {
        &self.latest_signals
    }

    /// Snapshot live session statistics including transport counters and rolling bus load.
    pub fn stats(&self) -> LiveSessionStats {
        LiveSessionStats {
            frames_received: self.frames_received,
            frames_decoded: self.frames_decoded,
            frames_sent: self.frames_sent,
            bus_load_percent: self.bus_load.bus_load_percent(),
            frame_rate_hz: self.bus_load.frame_rate_hz(),
            transport: self.transport.stats(),
        }
    }

    /// Close the underlying bus transport cleanly.
    pub async fn close(&self) -> FbResult<()> {
        self.transport.close().await
    }
}
