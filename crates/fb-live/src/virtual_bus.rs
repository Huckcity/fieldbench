//! Multi-producer / multi-consumer in-process [`VirtualBus`] built on
//! `tokio::sync::broadcast` with optional channel filtering, loopback injection,
//! lag accounting, and [`BusTransport`] endpoints.

use crate::transport::{
    AtomicTransportStats, BoxFuture, BusTransport, LiveBusHandle, TransportStats,
};
use fb_core::{BusFrame, FbError, FbResult, FrameDir};
use std::sync::{Arc, RwLock};
use tokio::sync::{Mutex, broadcast};

/// Configuration for a [`VirtualBus`] instance.
#[derive(Debug, Clone)]
pub struct VirtualBusConfig {
    pub channel_name: String,
    pub channel: u8,
    pub bitrate: u32,
    pub capacity: usize,
    /// Optional bus-wide channel filter; if `Some(ch)`, frames with `frame.channel != ch`
    /// are silently ignored on publish/inject.
    pub channel_filter: Option<u8>,
}

impl Default for VirtualBusConfig {
    fn default() -> Self {
        Self {
            channel_name: "vcan0".to_string(),
            channel: 0,
            bitrate: 500_000,
            capacity: 4096,
            channel_filter: None,
        }
    }
}

struct VirtualBusInner {
    channel: u8,
    channel_filter: Option<u8>,
    tx: RwLock<Option<broadcast::Sender<BusFrame>>>,
    stats: Arc<AtomicTransportStats>,
}

/// Cloneable multi-producer / multi-consumer virtual CAN/CAN-FD bus hub.
#[derive(Clone)]
pub struct VirtualBus {
    inner: Arc<VirtualBusInner>,
}

impl std::fmt::Debug for VirtualBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualBus")
            .field("channel_name", &self.inner.stats.channel_name())
            .field("channel", &self.inner.channel)
            .field("channel_filter", &self.inner.channel_filter)
            .field("subscribers", &self.subscriber_count())
            .field("stats", &self.stats())
            .finish()
    }
}

impl VirtualBus {
    /// Create a virtual bus with the given channel name and ring-buffer capacity.
    pub fn new(channel_name: impl Into<String>, capacity: usize) -> Self {
        Self::with_config(VirtualBusConfig {
            channel_name: channel_name.into(),
            capacity: capacity.max(1),
            ..Default::default()
        })
    }

    /// Create a virtual bus from an explicit [`VirtualBusConfig`].
    pub fn with_config(config: VirtualBusConfig) -> Self {
        let cap = config.capacity.max(1);
        let (tx, _rx) = broadcast::channel(cap);
        Self {
            inner: Arc::new(VirtualBusInner {
                channel: config.channel,
                channel_filter: config.channel_filter,
                tx: RwLock::new(Some(tx)),
                stats: Arc::new(AtomicTransportStats::new(
                    config.channel_name,
                    config.bitrate,
                )),
            }),
        }
    }

    pub fn name(&self) -> &str {
        self.inner.stats.channel_name()
    }

    pub fn channel(&self) -> u8 {
        self.inner.channel
    }

    pub fn channel_filter(&self) -> Option<u8> {
        self.inner.channel_filter
    }

    /// Publish a frame to all active subscribers.
    ///
    /// Returns the number of subscribers that received the frame (`0` when no subscribers
    /// are attached yet, which is not an error). If a bus-wide `channel_filter` is set
    /// and does not match `frame.channel`, returns `Ok(0)` without forwarding.
    pub fn publish(&self, frame: BusFrame) -> FbResult<usize> {
        let guard = self
            .inner
            .tx
            .read()
            .map_err(|_| FbError::Transport("virtual bus lock poisoned".to_string()))?;
        let Some(tx) = guard.as_ref() else {
            return Err(FbError::Transport(format!(
                "virtual bus '{}' is closed",
                self.name()
            )));
        };

        if let Some(filter_ch) = self.inner.channel_filter
            && frame.channel != filter_ch
        {
            return Ok(0);
        }

        self.inner.stats.inc_tx();
        match tx.send(frame) {
            Ok(n) => Ok(n),
            Err(_) => Ok(0),
        }
    }

    /// Loopback-inject a frame onto the virtual bus marked as `FrameDir::Rx` (or retaining
    /// its existing direction via [`VirtualBus::inject_raw`]).
    pub fn inject(&self, mut frame: BusFrame) -> FbResult<usize> {
        frame.dir = FrameDir::Rx;
        self.publish(frame)
    }

    /// Loopback-inject a frame without altering its `dir` field.
    pub fn inject_raw(&self, frame: BusFrame) -> FbResult<usize> {
        self.publish(frame)
    }

    /// Subscribe to all frames published on this virtual bus.
    pub fn subscribe(&self) -> FbResult<VirtualBusSubscriber> {
        self.subscribe_filtered(None)
    }

    /// Subscribe only to frames matching `channel`.
    pub fn subscribe_channel(&self, channel: u8) -> FbResult<VirtualBusSubscriber> {
        self.subscribe_filtered(Some(channel))
    }

    fn subscribe_filtered(&self, channel_filter: Option<u8>) -> FbResult<VirtualBusSubscriber> {
        let guard = self
            .inner
            .tx
            .read()
            .map_err(|_| FbError::Transport("virtual bus lock poisoned".to_string()))?;
        let Some(tx) = guard.as_ref() else {
            return Err(FbError::Transport(format!(
                "virtual bus '{}' is closed",
                self.name()
            )));
        };
        Ok(VirtualBusSubscriber {
            rx: tx.subscribe(),
            channel_filter,
            stats: Arc::clone(&self.inner.stats),
        })
    }

    /// Create a [`BusTransport`]-implementing endpoint attached to this virtual bus.
    pub fn endpoint(&self) -> FbResult<VirtualBusEndpoint> {
        let sub = self.subscribe()?;
        Ok(VirtualBusEndpoint {
            bus: self.clone(),
            rx: Mutex::new(sub),
        })
    }

    /// Create a channel-filtered [`BusTransport`] endpoint attached to this virtual bus.
    pub fn endpoint_channel(&self, channel: u8) -> FbResult<VirtualBusEndpoint> {
        let sub = self.subscribe_channel(channel)?;
        Ok(VirtualBusEndpoint {
            bus: self.clone(),
            rx: Mutex::new(sub),
        })
    }

    /// Convenience helper creating a [`LiveBusHandle`] endpoint on this virtual bus.
    pub fn open_handle(&self) -> FbResult<LiveBusHandle> {
        Ok(LiveBusHandle::new(self.endpoint()?))
    }

    /// Number of currently active subscribers.
    pub fn subscriber_count(&self) -> usize {
        self.inner
            .tx
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(broadcast::Sender::receiver_count))
            .unwrap_or(0)
    }

    /// Live snapshot of bus telemetry counters.
    pub fn stats(&self) -> TransportStats {
        self.inner.stats.snapshot()
    }

    /// Close the virtual bus, dropping the broadcast sender and waking all subscribers.
    pub fn close(&self) {
        self.inner.stats.set_active(false);
        if let Ok(mut guard) = self.inner.tx.write() {
            *guard = None;
        }
    }
}

/// Independent subscriber receiving frames from a [`VirtualBus`].
pub struct VirtualBusSubscriber {
    rx: broadcast::Receiver<BusFrame>,
    channel_filter: Option<u8>,
    stats: Arc<AtomicTransportStats>,
}

impl VirtualBusSubscriber {
    /// Receive the next matching frame, recording any ring-buffer lag in `dropped_frames`.
    pub async fn recv(&mut self) -> FbResult<BusFrame> {
        let (frame, _lagged) = self.recv_with_lag().await?;
        Ok(frame)
    }

    /// Receive the next matching frame along with the number of frames lagged/dropped since
    /// the previous receive.
    pub async fn recv_with_lag(&mut self) -> FbResult<(BusFrame, u64)> {
        let mut total_lagged = 0u64;
        loop {
            match self.rx.recv().await {
                Ok(frame) => {
                    if let Some(ch) = self.channel_filter
                        && frame.channel != ch
                    {
                        continue;
                    }
                    self.stats.inc_rx();
                    return Ok((frame, total_lagged));
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    total_lagged = total_lagged.saturating_add(skipped);
                    self.stats.add_dropped(skipped);
                }
                Err(broadcast::error::RecvError::Closed) => {
                    return Err(FbError::Transport(format!(
                        "virtual bus '{}' closed",
                        self.stats.channel_name()
                    )));
                }
            }
        }
    }

    /// Non-blocking poll for the next matching frame.
    pub fn try_recv(&mut self) -> FbResult<Option<BusFrame>> {
        loop {
            match self.rx.try_recv() {
                Ok(frame) => {
                    if let Some(ch) = self.channel_filter
                        && frame.channel != ch
                    {
                        continue;
                    }
                    self.stats.inc_rx();
                    return Ok(Some(frame));
                }
                Err(broadcast::error::TryRecvError::Empty) => return Ok(None),
                Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                    self.stats.add_dropped(skipped);
                }
                Err(broadcast::error::TryRecvError::Closed) => {
                    return Err(FbError::Transport(format!(
                        "virtual bus '{}' closed",
                        self.stats.channel_name()
                    )));
                }
            }
        }
    }

    /// Unwrap the underlying `tokio::sync::broadcast::Receiver`.
    pub fn into_broadcast_receiver(self) -> broadcast::Receiver<BusFrame> {
        self.rx
    }
}

/// A [`BusTransport`] endpoint backed by a [`VirtualBus`] and its dedicated subscriber.
pub struct VirtualBusEndpoint {
    bus: VirtualBus,
    rx: Mutex<VirtualBusSubscriber>,
}

impl VirtualBusEndpoint {
    pub fn bus(&self) -> &VirtualBus {
        &self.bus
    }
}

impl BusTransport for VirtualBusEndpoint {
    fn name(&self) -> &str {
        self.bus.name()
    }

    fn channel(&self) -> u8 {
        self.bus.channel()
    }

    fn send<'a>(&'a self, frame: BusFrame) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async move {
            self.bus.publish(frame)?;
            Ok(())
        })
    }

    fn recv<'a>(&'a self) -> BoxFuture<'a, FbResult<BusFrame>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            rx.recv().await
        })
    }

    fn stats(&self) -> TransportStats {
        self.bus.stats()
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async move {
            self.bus.close();
            Ok(())
        })
    }
}
