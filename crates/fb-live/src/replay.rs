//! Trace playback transport (`ReplayTransport`) and live playback controller
//! (`ReplayController`) with accurate drift-compensated inter-frame pacing,
//! burst mode (`speed = 0.0`), looping, pause/resume, single-frame step, and timestamp seek.

use crate::transport::{AtomicTransportStats, BoxFuture, BusTransport, TransportStats};
use fb_core::{BusFrame, FbError, FbResult, TraceLog};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use tokio::task::JoinHandle;

/// Minimum non-zero replay speed multiplier (`0.1x`).
pub const MIN_REPLAY_SPEED: f64 = 0.1;

/// Maximum non-zero replay speed multiplier (`100.0x`).
pub const MAX_REPLAY_SPEED: f64 = 100.0;

/// Validate replay speed: `0.0` (burst) or `0.1..=100.0`.
pub fn validate_replay_speed(speed: f64) -> FbResult<()> {
    if !speed.is_finite() {
        return Err(FbError::Validation(format!(
            "replay speed must be finite, got {speed}"
        )));
    }
    if speed == 0.0 || (MIN_REPLAY_SPEED..=MAX_REPLAY_SPEED).contains(&speed) {
        Ok(())
    } else {
        Err(FbError::Validation(format!(
            "replay speed must be 0.0 (burst) or within {MIN_REPLAY_SPEED}..={MAX_REPLAY_SPEED}, got {speed}"
        )))
    }
}

/// Configuration for [`ReplayTransport`].
#[derive(Debug, Clone)]
pub struct ReplayConfig {
    /// `0.0` = full-speed burst; `0.1..=100.0` = real-time multiplier.
    pub speed: f64,
    /// Restart from frame 0 automatically upon reaching the end of the trace.
    pub looping: bool,
    /// Start in paused state (useful for deterministic `step_frame()` / `seek_ns()`).
    pub start_paused: bool,
    pub channel_name: String,
    pub channel: u8,
    pub bitrate: u32,
    pub buffer_capacity: usize,
}

impl Default for ReplayConfig {
    fn default() -> Self {
        Self {
            speed: 1.0,
            looping: false,
            start_paused: false,
            channel_name: "replay0".to_string(),
            channel: 0,
            bitrate: 500_000,
            buffer_capacity: 4096,
        }
    }
}

/// Observable snapshot of [`ReplayTransport`] playback state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayState {
    pub playing: bool,
    pub paused: bool,
    pub finished: bool,
    pub cursor_index: usize,
    pub total_frames: usize,
    pub current_timestamp_ns: u64,
    pub speed: f64,
    pub looping: bool,
    pub loops_completed: u64,
}

struct SharedControl {
    paused: bool,
    stopped: bool,
    finished: bool,
    looping: bool,
    speed: f64,
    cursor: usize,
    pending_steps: u64,
    loops_completed: u64,
    current_timestamp_ns: u64,
    /// Incremented whenever seek/resume/speed-change invalidates the pacing anchor.
    pacing_epoch: u64,
    total_frames: usize,
}

/// Cloneable live controller for an active [`ReplayTransport`].
#[derive(Clone)]
pub struct ReplayController {
    frames_ts: Arc<Vec<u64>>,
    ctrl: Arc<StdMutex<SharedControl>>,
    notify: Arc<Notify>,
}

impl std::fmt::Debug for ReplayController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayController")
            .field("state", &self.state())
            .finish()
    }
}

impl ReplayController {
    /// Pause playback immediately.
    pub fn pause(&self) {
        if let Ok(mut c) = self.ctrl.lock() {
            c.paused = true;
            c.pacing_epoch = c.pacing_epoch.wrapping_add(1);
        }
        self.notify.notify_waiters();
    }

    /// Resume playback from the current cursor position.
    pub fn resume(&self) {
        if let Ok(mut c) = self.ctrl.lock() {
            c.paused = false;
            c.pacing_epoch = c.pacing_epoch.wrapping_add(1);
        }
        self.notify.notify_waiters();
    }

    /// Emit exactly one frame immediately (primarily used while paused).
    pub fn step_frame(&self) {
        if let Ok(mut c) = self.ctrl.lock() {
            c.pending_steps = c.pending_steps.saturating_add(1);
        }
        self.notify.notify_waiters();
    }

    /// Seek playback cursor to the first frame with `timestamp_ns >= target_ns`.
    ///
    /// Returns the resolved frame index.
    pub fn seek_ns(&self, target_ns: u64) -> usize {
        let idx = self.frames_ts.partition_point(|&ts| ts < target_ns);
        self.seek_index(idx)
    }

    /// Seek playback cursor directly to `index` (clamped to `0..=total_frames`).
    pub fn seek_index(&self, index: usize) -> usize {
        let clamped = index.min(self.frames_ts.len());
        if let Ok(mut c) = self.ctrl.lock() {
            c.cursor = clamped;
            if clamped < c.total_frames {
                c.finished = false;
                c.current_timestamp_ns = self.frames_ts[clamped];
            } else if let Some(&last) = self.frames_ts.last() {
                c.current_timestamp_ns = last;
            }
            c.pacing_epoch = c.pacing_epoch.wrapping_add(1);
        }
        self.notify.notify_waiters();
        clamped
    }

    /// Change playback speed live (`0.0` for burst, or `0.1..=100.0`).
    pub fn set_speed(&self, speed: f64) -> FbResult<()> {
        validate_replay_speed(speed)?;
        if let Ok(mut c) = self.ctrl.lock() {
            c.speed = speed;
            c.pacing_epoch = c.pacing_epoch.wrapping_add(1);
        }
        self.notify.notify_waiters();
        Ok(())
    }

    /// Enable or disable trace looping live.
    pub fn set_looping(&self, looping: bool) {
        if let Ok(mut c) = self.ctrl.lock() {
            c.looping = looping;
            if looping {
                c.finished = false;
            }
        }
        self.notify.notify_waiters();
    }

    /// Stop playback permanently and close the frame stream.
    pub fn stop(&self) {
        if let Ok(mut c) = self.ctrl.lock() {
            c.stopped = true;
            c.finished = true;
        }
        self.notify.notify_waiters();
    }

    /// Snapshot the current playback state.
    pub fn state(&self) -> ReplayState {
        let c = self.ctrl.lock().expect("replay control lock poisoned");
        ReplayState {
            playing: !c.paused && !c.stopped && !c.finished,
            paused: c.paused,
            finished: c.finished,
            cursor_index: c.cursor,
            total_frames: c.total_frames,
            current_timestamp_ns: c.current_timestamp_ns,
            speed: c.speed,
            looping: c.looping,
            loops_completed: c.loops_completed,
        }
    }
}

/// Async transport that replays any [`TraceLog`] with live pacing & transport controls.
pub struct ReplayTransport {
    channel: u8,
    stats: Arc<AtomicTransportStats>,
    controller: ReplayController,
    rx: AsyncMutex<mpsc::Receiver<BusFrame>>,
    worker: StdMutex<Option<JoinHandle<()>>>,
}

impl ReplayTransport {
    /// Start replaying `trace` with the supplied [`ReplayConfig`].
    pub fn new(trace: TraceLog, config: ReplayConfig) -> FbResult<Self> {
        validate_replay_speed(config.speed)?;
        let cap = config.buffer_capacity.max(1);
        let (tx, rx) = mpsc::channel(cap);

        let frames = trace.frames;
        let frames_ts: Arc<Vec<u64>> = Arc::new(frames.iter().map(|f| f.timestamp_ns).collect());
        let first_ts = frames.first().map_or(0, |f| f.timestamp_ns);
        let total_frames = frames.len();

        let ctrl = Arc::new(StdMutex::new(SharedControl {
            paused: config.start_paused,
            stopped: false,
            finished: false,
            looping: config.looping,
            speed: config.speed,
            cursor: 0,
            pending_steps: 0,
            loops_completed: 0,
            current_timestamp_ns: first_ts,
            pacing_epoch: 0,
            total_frames,
        }));
        let notify = Arc::new(Notify::new());
        let stats = Arc::new(AtomicTransportStats::new(
            config.channel_name,
            config.bitrate,
        ));

        let controller = ReplayController {
            frames_ts,
            ctrl: Arc::clone(&ctrl),
            notify: Arc::clone(&notify),
        };

        let worker_stats = Arc::clone(&stats);
        let worker = tokio::spawn(async move {
            run_replay_loop(frames, ctrl, notify, tx, worker_stats).await;
        });

        Ok(Self {
            channel: config.channel,
            stats,
            controller,
            rx: AsyncMutex::new(rx),
            worker: StdMutex::new(Some(worker)),
        })
    }

    /// Parse trace bytes automatically via `fb_codec::detect_and_read_log` and start replay.
    pub fn from_bytes(
        filename_hint: Option<&str>,
        bytes: &[u8],
        config: ReplayConfig,
    ) -> FbResult<Self> {
        let trace = fb_codec::detect_and_read_log(filename_hint, bytes)?;
        Self::new(trace, config)
    }

    /// Load a trace file from disk via `fb_codec::detect_and_read_log` and start replay.
    pub fn from_file(path: &Path, config: ReplayConfig) -> FbResult<Self> {
        let bytes = std::fs::read(path)?;
        let hint = path.file_name().and_then(|n| n.to_str());
        Self::from_bytes(hint, &bytes, config)
    }

    /// Obtain a cloneable [`ReplayController`] for live pause/resume/step/seek/speed control.
    pub fn controller(&self) -> ReplayController {
        self.controller.clone()
    }

    /// Receive the next replayed frame, or `Err(FbError::Transport(...))` on EOF/stop.
    pub async fn recv_frame(&self) -> FbResult<BusFrame> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or_else(|| {
            FbError::Transport(format!(
                "replay transport '{}' finished",
                self.stats.channel_name()
            ))
        })
    }

    pub fn stats(&self) -> TransportStats {
        self.stats.snapshot()
    }

    pub fn stop(&self) {
        self.controller.stop();
        self.stats.set_active(false);
        if let Ok(mut guard) = self.worker.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }
}

impl Drop for ReplayTransport {
    fn drop(&mut self) {
        self.stop();
    }
}

impl BusTransport for ReplayTransport {
    fn name(&self) -> &str {
        self.stats.channel_name()
    }

    fn channel(&self) -> u8 {
        self.channel
    }

    fn send<'a>(&'a self, _frame: BusFrame) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async {
            Err(FbError::Transport(
                "replay transport is read-only and does not accept outbound TX frames".to_string(),
            ))
        })
    }

    fn recv<'a>(&'a self) -> BoxFuture<'a, FbResult<BusFrame>> {
        Box::pin(async move { self.recv_frame().await })
    }

    fn stats(&self) -> TransportStats {
        self.stats.snapshot()
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async move {
            self.stop();
            Ok(())
        })
    }
}

async fn run_replay_loop(
    frames: Vec<BusFrame>,
    ctrl: Arc<StdMutex<SharedControl>>,
    notify: Arc<Notify>,
    tx: mpsc::Sender<BusFrame>,
    stats: Arc<AtomicTransportStats>,
) {
    // Drift-compensated pacing anchor: `(wall_instant, trace_timestamp_ns, pacing_epoch)`
    let mut anchor: Option<(Instant, u64, u64)> = None;

    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        // Register waiter before inspecting shared control state to prevent missed wakeups.
        notified.as_mut().enable();

        let decision = {
            let mut c = ctrl.lock().expect("replay control lock poisoned");
            if c.stopped {
                LoopAction::Stop
            } else if frames.is_empty() {
                c.finished = true;
                LoopAction::Stop
            } else if c.cursor >= frames.len() {
                if c.looping {
                    c.cursor = 0;
                    c.loops_completed = c.loops_completed.saturating_add(1);
                    c.pacing_epoch = c.pacing_epoch.wrapping_add(1);
                    LoopAction::Continue
                } else if c.paused {
                    // Stay alive while paused so caller can `seek_ns()` and keep stepping.
                    c.finished = true;
                    LoopAction::Wait
                } else {
                    c.finished = true;
                    LoopAction::Stop
                }
            } else if c.pending_steps > 0 {
                c.pending_steps -= 1;
                let idx = c.cursor;
                LoopAction::EmitNow { idx }
            } else if c.paused {
                LoopAction::Wait
            } else {
                LoopAction::EmitPaced {
                    idx: c.cursor,
                    speed: c.speed,
                    epoch: c.pacing_epoch,
                }
            }
        };

        match decision {
            LoopAction::Stop => break,
            LoopAction::Continue => {
                anchor = None;
                continue;
            }
            LoopAction::Wait => {
                anchor = None;
                notified.await;
                continue;
            }
            LoopAction::EmitNow { idx } => {
                anchor = None;
                let frame = frames[idx].clone();
                if !send_cancellable(&tx, frame.clone(), &mut notified, &ctrl).await {
                    break;
                }
                advance_after_emit(&ctrl, &stats, idx, frame.timestamp_ns);
            }
            LoopAction::EmitPaced { idx, speed, epoch } => {
                let frame = &frames[idx];
                if speed > 0.0 {
                    let (anchor_wall, anchor_ts) = match anchor {
                        Some((w, t, ep)) if ep == epoch && frame.timestamp_ns >= t => (w, t),
                        _ => {
                            let now = Instant::now();
                            anchor = Some((now, frame.timestamp_ns, epoch));
                            (now, frame.timestamp_ns)
                        }
                    };
                    let delta_trace_ns = frame.timestamp_ns.saturating_sub(anchor_ts);
                    if delta_trace_ns > 0 {
                        let scaled_ns = ((delta_trace_ns as f64) / speed).round() as u64;
                        let target = anchor_wall + Duration::from_nanos(scaled_ns);
                        let now = Instant::now();
                        if target > now {
                            tokio::select! {
                                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(target)) => {}
                                _ = &mut notified => {
                                    // Control state changed (pause/seek/speed/stop); re-evaluate cleanly.
                                    continue;
                                }
                            }
                            // Re-check whether a control command raced right as sleep completed.
                            let changed = {
                                let c = ctrl.lock().expect("replay control lock poisoned");
                                c.stopped || c.paused || c.cursor != idx || c.pacing_epoch != epoch
                            };
                            if changed {
                                continue;
                            }
                        }
                    }
                } else {
                    anchor = None;
                }

                let frame_owned = frame.clone();
                if !send_cancellable(&tx, frame_owned.clone(), &mut notified, &ctrl).await {
                    break;
                }
                advance_after_emit(&ctrl, &stats, idx, frame_owned.timestamp_ns);
            }
        }
    }

    stats.set_active(false);
}

enum LoopAction {
    Stop,
    Continue,
    Wait,
    EmitNow { idx: usize },
    EmitPaced { idx: usize, speed: f64, epoch: u64 },
}

fn advance_after_emit(
    ctrl: &Arc<StdMutex<SharedControl>>,
    stats: &Arc<AtomicTransportStats>,
    emitted_idx: usize,
    timestamp_ns: u64,
) {
    stats.inc_rx();
    let mut c = ctrl.lock().expect("replay control lock poisoned");
    // Only advance if no seek moved the cursor while sending.
    if c.cursor == emitted_idx {
        c.cursor = emitted_idx + 1;
    }
    c.current_timestamp_ns = timestamp_ns;
}

async fn send_cancellable(
    tx: &mpsc::Sender<BusFrame>,
    frame: BusFrame,
    notified: &mut Pin<&mut tokio::sync::futures::Notified<'_>>,
    ctrl: &Arc<StdMutex<SharedControl>>,
) -> bool {
    let permit = loop {
        tokio::select! {
            res = tx.reserve() => {
                match res {
                    Ok(p) => break p,
                    Err(_) => return false,
                }
            }
            _ = notified.as_mut() => {
                let stopped = ctrl.lock().map(|c| c.stopped).unwrap_or(true);
                if stopped {
                    return false;
                }
            }
        }
    };
    permit.send(frame);
    true
}
