//! Core async bus transport abstraction (`BusTransport`), cloneable `LiveBusHandle`,
//! and lock-free `TransportStats` telemetry.

use fb_core::{BusFrame, FbResult};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Dyn-compatible boxed future used by [`BusTransport`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Snapshot of runtime counters and link metadata for a live bus transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TransportStats {
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub dropped_frames: u64,
    pub errors: u64,
    pub bitrate: u32,
    pub channel_name: String,
    pub active: bool,
}

/// Lock-free atomic backing store for [`TransportStats`] shared across async tasks.
#[derive(Debug)]
pub struct AtomicTransportStats {
    tx_frames: AtomicU64,
    rx_frames: AtomicU64,
    dropped_frames: AtomicU64,
    errors: AtomicU64,
    bitrate: AtomicU32,
    active: AtomicBool,
    channel_name: String,
}

impl AtomicTransportStats {
    pub fn new(channel_name: impl Into<String>, bitrate: u32) -> Self {
        Self {
            tx_frames: AtomicU64::new(0),
            rx_frames: AtomicU64::new(0),
            dropped_frames: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            bitrate: AtomicU32::new(bitrate),
            active: AtomicBool::new(true),
            channel_name: channel_name.into(),
        }
    }

    #[inline]
    pub fn inc_tx(&self) {
        self.tx_frames.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_rx(&self) {
        self.rx_frames.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_dropped(&self, n: u64) {
        if n > 0 {
            self.dropped_frames.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn inc_errors(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn set_bitrate(&self, bitrate: u32) {
        self.bitrate.store(bitrate, Ordering::Relaxed);
    }

    #[inline]
    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Release);
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    pub fn channel_name(&self) -> &str {
        &self.channel_name
    }

    pub fn snapshot(&self) -> TransportStats {
        TransportStats {
            tx_frames: self.tx_frames.load(Ordering::Relaxed),
            rx_frames: self.rx_frames.load(Ordering::Relaxed),
            dropped_frames: self.dropped_frames.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            bitrate: self.bitrate.load(Ordering::Relaxed),
            channel_name: self.channel_name.clone(),
            active: self.active.load(Ordering::Acquire),
        }
    }
}

/// Unified asynchronous CAN / CAN-FD bus transport interface implemented by
/// virtual buses, trace replay, SLCAN serial bridges, and UDP/TCP network bridges.
pub trait BusTransport: Send + Sync {
    /// Human-readable interface or channel identifier (e.g. `"vcan0"`, `"slcan0"`, `"udp-can"`).
    fn name(&self) -> &str;

    /// Logical channel index tagged onto frames produced by this transport.
    fn channel(&self) -> u8;

    /// Transmit a single frame onto the bus.
    fn send<'a>(&'a self, frame: BusFrame) -> BoxFuture<'a, FbResult<()>>;

    /// Receive the next frame from the bus.
    fn recv<'a>(&'a self) -> BoxFuture<'a, FbResult<BusFrame>>;

    /// Snapshot current transport counters and active state.
    fn stats(&self) -> TransportStats;

    /// Close the transport cleanly and wake any blocked readers.
    fn close<'a>(&'a self) -> BoxFuture<'a, FbResult<()>>;
}

/// Cloneable type-erased handle to any [`BusTransport`].
#[derive(Clone)]
pub struct LiveBusHandle {
    inner: Arc<dyn BusTransport>,
}

impl std::fmt::Debug for LiveBusHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveBusHandle")
            .field("name", &self.inner.name())
            .field("channel", &self.inner.channel())
            .field("stats", &self.inner.stats())
            .finish()
    }
}

impl LiveBusHandle {
    /// Wrap any concrete [`BusTransport`] in a cloneable [`LiveBusHandle`].
    pub fn new(transport: impl BusTransport + 'static) -> Self {
        Self {
            inner: Arc::new(transport),
        }
    }

    /// Wrap an existing `Arc<dyn BusTransport>`.
    pub fn from_arc(inner: Arc<dyn BusTransport>) -> Self {
        Self { inner }
    }

    pub fn name(&self) -> &str {
        self.inner.name()
    }

    pub fn channel(&self) -> u8 {
        self.inner.channel()
    }

    pub async fn send(&self, frame: BusFrame) -> FbResult<()> {
        self.inner.send(frame).await
    }

    pub async fn recv(&self) -> FbResult<BusFrame> {
        self.inner.recv().await
    }

    pub fn stats(&self) -> TransportStats {
        self.inner.stats()
    }

    pub fn is_active(&self) -> bool {
        self.inner.stats().active
    }

    pub async fn close(&self) -> FbResult<()> {
        self.inner.close().await
    }
}

/// Current wall-clock timestamp in nanoseconds since the Unix epoch.
pub fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}
