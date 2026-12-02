//! Cross-platform **UDP-CAN** and **TCP-CAN** network bus bridge using the compact
//! `FBCN` binary framing protocol with CRC-16 CCITT-FALSE integrity verification.
//!
//! ## Wire Layout (`FBCN` v1, big-endian)
//! ```text
//! Offset  Size   Field
//! 0       4      Magic: b"FBCN"
//! 4       1      Version: 1
//! 5       1      Flags: bit0=extended, bit1=fd, bit2=brs, bit3=esi, bit4=rtr,
//!                       bit5=error_frame, bits6..7=dir (0=Rx, 1=Tx, 2=Sim)
//! 6       1      Channel (u8)
//! 7       1      Payload length `len` (0..=8 classic, 0..=64 CAN-FD)
//! 8       8      timestamp_ns (u64 BE)
//! 16      4      CAN arbitration ID (u32 BE)
//! 20      len    Payload bytes
//! 20+len  2      CRC-16 CCITT-FALSE (u16 BE) over bytes 0..(20+len)
//! ```
//!
//! Over TCP, each `FBCN` packet is prefixed with a 2-byte big-endian `u16` length header.

use crate::transport::{AtomicTransportStats, BoxFuture, BusTransport, TransportStats};
use fb_codec::crc16_ccitt_false;
use fb_core::{BusFrame, FbError, FbResult, FrameDir};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;

/// 4-byte wire magic header (`FBCN`).
pub const FBCN_MAGIC: [u8; 4] = *b"FBCN";

/// Current `FBCN` binary protocol version.
pub const FBCN_VERSION: u8 = 1;

/// Fixed header length before payload bytes.
pub const FBCN_HEADER_LEN: usize = 20;

/// Trailing CRC-16 CCITT-FALSE checksum length.
pub const FBCN_CRC_LEN: usize = 2;

/// Minimum valid `FBCN` packet size (0-byte payload).
pub const FBCN_MIN_PACKET_LEN: usize = FBCN_HEADER_LEN + FBCN_CRC_LEN;

/// Maximum valid `FBCN` packet size (64-byte CAN-FD payload).
pub const FBCN_MAX_PACKET_LEN: usize = FBCN_HEADER_LEN + 64 + FBCN_CRC_LEN;

const FLAG_EXTENDED: u8 = 0x01;
const FLAG_FD: u8 = 0x02;
const FLAG_BRS: u8 = 0x04;
const FLAG_ESI: u8 = 0x08;
const FLAG_RTR: u8 = 0x10;
const FLAG_ERROR: u8 = 0x20;
const FLAG_DIR_SHIFT: u8 = 6;

fn encode_dir_bits(dir: FrameDir) -> u8 {
    match dir {
        FrameDir::Rx => 0,
        FrameDir::Tx => 1,
        FrameDir::Sim => 2,
    }
}

fn decode_dir_bits(bits: u8) -> FbResult<FrameDir> {
    match bits {
        0 => Ok(FrameDir::Rx),
        1 => Ok(FrameDir::Tx),
        2 => Ok(FrameDir::Sim),
        other => Err(FbError::Transport(format!(
            "invalid FBCN frame direction code {other}"
        ))),
    }
}

/// Encode a [`BusFrame`] into a compact `FBCN` v1 binary packet with trailing CRC-16 CCITT-FALSE.
pub fn encode_net_frame(frame: &BusFrame) -> FbResult<Vec<u8>> {
    let max_len = if frame.fd { 64 } else { 8 };
    if frame.len > max_len {
        return Err(FbError::Transport(format!(
            "cannot encode FBCN frame: payload len {} exceeds {} max ({})",
            frame.len,
            if frame.fd { "CAN-FD" } else { "Classic CAN" },
            max_len
        )));
    }
    let max_id = if frame.extended || frame.error_frame {
        0x1FFF_FFFF
    } else {
        0x7FF
    };
    if frame.id > max_id {
        return Err(FbError::Transport(format!(
            "cannot encode FBCN frame: CAN ID 0x{:X} exceeds maximum 0x{:X}",
            frame.id, max_id
        )));
    }

    let len = frame.len as usize;
    let mut flags = encode_dir_bits(frame.dir) << FLAG_DIR_SHIFT;
    if frame.extended {
        flags |= FLAG_EXTENDED;
    }
    if frame.fd {
        flags |= FLAG_FD;
    }
    if frame.brs {
        flags |= FLAG_BRS;
    }
    if frame.esi {
        flags |= FLAG_ESI;
    }
    if frame.rtr {
        flags |= FLAG_RTR;
    }
    if frame.error_frame {
        flags |= FLAG_ERROR;
    }

    let mut buf = Vec::with_capacity(FBCN_HEADER_LEN + len + FBCN_CRC_LEN);
    buf.extend_from_slice(&FBCN_MAGIC);
    buf.push(FBCN_VERSION);
    buf.push(flags);
    buf.push(frame.channel);
    buf.push(frame.len);
    buf.extend_from_slice(&frame.timestamp_ns.to_be_bytes());
    buf.extend_from_slice(&frame.id.to_be_bytes());
    buf.extend_from_slice(&frame.data[..len]);

    let crc = crc16_ccitt_false(&buf);
    buf.extend_from_slice(&crc.to_be_bytes());
    Ok(buf)
}

/// Decode and CRC-verify an `FBCN` v1 binary packet back into a [`BusFrame`].
pub fn decode_net_frame(bytes: &[u8]) -> FbResult<BusFrame> {
    if bytes.len() < FBCN_MIN_PACKET_LEN {
        return Err(FbError::Transport(format!(
            "FBCN packet too short: {} bytes (minimum {FBCN_MIN_PACKET_LEN})",
            bytes.len()
        )));
    }
    if bytes[0..4] != FBCN_MAGIC {
        return Err(FbError::Transport(format!(
            "invalid FBCN magic bytes: {:02X?}",
            &bytes[0..4]
        )));
    }
    let version = bytes[4];
    if version != FBCN_VERSION {
        return Err(FbError::Transport(format!(
            "unsupported FBCN protocol version {version} (expected {FBCN_VERSION})"
        )));
    }

    let flags = bytes[5];
    let channel = bytes[6];
    let len = bytes[7];
    let extended = (flags & FLAG_EXTENDED) != 0;
    let fd = (flags & FLAG_FD) != 0;
    let brs = (flags & FLAG_BRS) != 0;
    let esi = (flags & FLAG_ESI) != 0;
    let rtr = (flags & FLAG_RTR) != 0;
    let error_frame = (flags & FLAG_ERROR) != 0;
    let dir = decode_dir_bits(flags >> FLAG_DIR_SHIFT)?;

    let max_len = if fd { 64 } else { 8 };
    if len > max_len {
        return Err(FbError::Transport(format!(
            "invalid FBCN payload length {len} for {} frame",
            if fd { "CAN-FD" } else { "Classic CAN" }
        )));
    }

    let expected_total = FBCN_HEADER_LEN + len as usize + FBCN_CRC_LEN;
    if bytes.len() != expected_total {
        return Err(FbError::Transport(format!(
            "FBCN packet length mismatch: header declares {expected_total} bytes, got {}",
            bytes.len()
        )));
    }

    let crc_offset = FBCN_HEADER_LEN + len as usize;
    let received_crc = u16::from_be_bytes([bytes[crc_offset], bytes[crc_offset + 1]]);
    let computed_crc = crc16_ccitt_false(&bytes[..crc_offset]);
    if received_crc != computed_crc {
        return Err(FbError::Transport(format!(
            "FBCN CRC-16 mismatch: expected 0x{computed_crc:04X}, got 0x{received_crc:04X}"
        )));
    }

    let timestamp_ns = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
    let id = u32::from_be_bytes(bytes[16..20].try_into().unwrap());
    let max_id = if extended || error_frame {
        0x1FFF_FFFF
    } else {
        0x7FF
    };
    if id > max_id {
        return Err(FbError::Transport(format!(
            "FBCN CAN ID 0x{id:X} exceeds maximum 0x{max_id:X}"
        )));
    }

    let mut data = [0u8; 64];
    data[..len as usize].copy_from_slice(&bytes[FBCN_HEADER_LEN..crc_offset]);

    Ok(BusFrame {
        timestamp_ns,
        channel,
        id,
        extended,
        fd,
        brs,
        esi,
        rtr,
        error_frame,
        dir,
        len,
        data,
    })
}

/// Write a `u16` length-prefixed `FBCN` frame to an async stream.
pub async fn write_tcp_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &BusFrame,
) -> FbResult<()> {
    let packet = encode_net_frame(frame)?;
    let packet_len = packet.len() as u16;
    let mut framed = Vec::with_capacity(2 + packet.len());
    framed.extend_from_slice(&packet_len.to_be_bytes());
    framed.extend_from_slice(&packet);
    writer.write_all(&framed).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a single `u16` length-prefixed `FBCN` frame from an async stream.
///
/// Returns `Ok(None)` on a clean EOF at a frame boundary, and `Err(...)` on truncated
/// mid-frame EOF, oversized length prefixes, or CRC-16 mismatches.
pub async fn read_tcp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> FbResult<Option<BusFrame>> {
    let mut len_buf = [0u8; 2];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(FbError::Io(e)),
    }

    let packet_len = u16::from_be_bytes(len_buf) as usize;
    if !(FBCN_MIN_PACKET_LEN..=FBCN_MAX_PACKET_LEN).contains(&packet_len) {
        return Err(FbError::Transport(format!(
            "invalid TCP-CAN frame length prefix {packet_len} (allowed {FBCN_MIN_PACKET_LEN}..={FBCN_MAX_PACKET_LEN})"
        )));
    }

    let mut payload = vec![0u8; packet_len];
    reader.read_exact(&mut payload).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            FbError::Transport("truncated TCP-CAN frame (unexpected EOF mid-packet)".to_string())
        } else {
            FbError::Io(e)
        }
    })?;

    decode_net_frame(&payload).map(Some)
}

// ============================================================================
// UDP-CAN Bridge
// ============================================================================

/// Cross-platform UDP-CAN bridge sending & receiving CRC-16 verified `FBCN` datagrams.
pub struct UdpCanBridge {
    socket: UdpSocket,
    peer_addr: RwLock<Option<SocketAddr>>,
    channel: u8,
    stats: Arc<AtomicTransportStats>,
}

impl UdpCanBridge {
    /// Bind a UDP socket on `local_addr` with an optional default destination `peer_addr`.
    pub async fn bind(
        local_addr: impl ToSocketAddrs,
        peer_addr: impl Into<Option<SocketAddr>>,
    ) -> FbResult<Self> {
        let socket = UdpSocket::bind(local_addr).await?;
        let bound = socket.local_addr()?;
        let peer = peer_addr.into();
        Ok(Self {
            socket,
            peer_addr: RwLock::new(peer),
            channel: 0,
            stats: Arc::new(AtomicTransportStats::new(format!("udp://{bound}"), 500_000)),
        })
    }

    pub fn local_addr(&self) -> FbResult<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr.read().ok().and_then(|g| *g)
    }

    pub fn set_peer_addr(&self, peer: SocketAddr) {
        if let Ok(mut g) = self.peer_addr.write() {
            *g = Some(peer);
        }
    }

    /// Encode and send a frame to the configured `peer_addr`.
    pub async fn send_frame(&self, frame: &BusFrame) -> FbResult<()> {
        let peer = self.peer_addr().ok_or_else(|| {
            FbError::Transport(
                "UDP-CAN bridge has no peer_addr configured; call set_peer_addr() or send_frame_to()"
                    .to_string(),
            )
        })?;
        self.send_frame_to(frame, peer).await
    }

    /// Encode and send a frame to an explicit UDP socket address.
    pub async fn send_frame_to(&self, frame: &BusFrame, target: SocketAddr) -> FbResult<()> {
        if !self.stats.is_active() {
            return Err(FbError::Transport("UDP-CAN bridge is closed".to_string()));
        }
        let packet = encode_net_frame(frame)?;
        self.socket.send_to(&packet, target).await?;
        self.stats.inc_tx();
        Ok(())
    }

    /// Receive a single UDP datagram, verify its `FBCN` header & CRC-16, and return `(frame, src)`.
    pub async fn recv_frame(&self) -> FbResult<(BusFrame, SocketAddr)> {
        if !self.stats.is_active() {
            return Err(FbError::Transport("UDP-CAN bridge is closed".to_string()));
        }
        let mut buf = [0u8; 256];
        let (n, src) = self.socket.recv_from(&mut buf).await?;
        match decode_net_frame(&buf[..n]) {
            Ok(frame) => {
                self.stats.inc_rx();
                Ok((frame, src))
            }
            Err(e) => {
                self.stats.inc_errors();
                Err(e)
            }
        }
    }

    pub fn stats(&self) -> TransportStats {
        self.stats.snapshot()
    }

    pub fn close(&self) {
        self.stats.set_active(false);
    }
}

impl BusTransport for UdpCanBridge {
    fn name(&self) -> &str {
        self.stats.channel_name()
    }

    fn channel(&self) -> u8 {
        self.channel
    }

    fn send<'a>(&'a self, frame: BusFrame) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async move { self.send_frame(&frame).await })
    }

    fn recv<'a>(&'a self) -> BoxFuture<'a, FbResult<BusFrame>> {
        Box::pin(async move {
            let (frame, _src) = self.recv_frame().await?;
            Ok(frame)
        })
    }

    fn stats(&self) -> TransportStats {
        self.stats.snapshot()
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async move {
            self.close();
            Ok(())
        })
    }
}

// ============================================================================
// TCP-CAN Server & Reconnect-Safe Client
// ============================================================================

struct ClientSlot {
    id: usize,
    writer: Arc<AsyncMutex<OwnedWriteHalf>>,
}

/// Multi-client TCP-CAN server accepting length-prefixed `FBCN` frames over TCP.
///
/// Handles client disconnects/EOF gracefully so clients can reconnect without restarting
/// the server. Frames sent via [`TcpCanServer::send_frame`] are broadcast to all connected clients.
pub struct TcpCanServer {
    local_addr: SocketAddr,
    channel: u8,
    rx: AsyncMutex<mpsc::Receiver<BusFrame>>,
    clients: Arc<AsyncMutex<Vec<ClientSlot>>>,
    client_count: Arc<AtomicUsize>,
    stats: Arc<AtomicTransportStats>,
    accept_task: StdMutex<Option<JoinHandle<()>>>,
}

impl TcpCanServer {
    /// Bind a TCP-CAN server on `addr` and start accepting connections in the background.
    pub async fn bind(addr: impl ToSocketAddrs) -> FbResult<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (tx, rx) = mpsc::channel(4096);
        let clients: Arc<AsyncMutex<Vec<ClientSlot>>> = Arc::new(AsyncMutex::new(Vec::new()));
        let client_count = Arc::new(AtomicUsize::new(0));
        let stats = Arc::new(AtomicTransportStats::new(
            format!("tcp-server://{local_addr}"),
            500_000,
        ));

        let accept_clients = Arc::clone(&clients);
        let accept_count = Arc::clone(&client_count);
        let accept_stats = Arc::clone(&stats);

        let accept_task = tokio::spawn(async move {
            let mut next_client_id = 1usize;
            while accept_stats.is_active() {
                let (stream, _peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => {
                        if !accept_stats.is_active() {
                            break;
                        }
                        accept_stats.inc_errors();
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let (mut reader, writer) = stream.into_split();
                let cid = next_client_id;
                next_client_id = next_client_id.wrapping_add(1);

                {
                    let mut list = accept_clients.lock().await;
                    list.push(ClientSlot {
                        id: cid,
                        writer: Arc::new(AsyncMutex::new(writer)),
                    });
                    accept_count.store(list.len(), Ordering::Relaxed);
                }

                let tx_clone = tx.clone();
                let clients_clone = Arc::clone(&accept_clients);
                let count_clone = Arc::clone(&accept_count);
                let stats_clone = Arc::clone(&accept_stats);

                tokio::spawn(async move {
                    loop {
                        match read_tcp_frame(&mut reader).await {
                            Ok(Some(frame)) => {
                                stats_clone.inc_rx();
                                if tx_clone.send(frame).await.is_err() {
                                    break;
                                }
                            }
                            Ok(None) => {
                                // Clean client EOF — remove slot cleanly; server stays healthy.
                                break;
                            }
                            Err(_) => {
                                stats_clone.inc_errors();
                                break;
                            }
                        }
                    }
                    let mut list = clients_clone.lock().await;
                    list.retain(|c| c.id != cid);
                    count_clone.store(list.len(), Ordering::Relaxed);
                });
            }
        });

        Ok(Self {
            local_addr,
            channel: 0,
            rx: AsyncMutex::new(rx),
            clients,
            client_count,
            stats,
            accept_task: StdMutex::new(Some(accept_task)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn client_count(&self) -> usize {
        self.client_count.load(Ordering::Relaxed)
    }

    /// Broadcast a frame to all currently connected TCP-CAN clients.
    pub async fn send_frame(&self, frame: &BusFrame) -> FbResult<usize> {
        if !self.stats.is_active() {
            return Err(FbError::Transport("TCP-CAN server is closed".to_string()));
        }
        let snapshot: Vec<(usize, Arc<AsyncMutex<OwnedWriteHalf>>)> = {
            let list = self.clients.lock().await;
            list.iter().map(|c| (c.id, Arc::clone(&c.writer))).collect()
        };

        let mut delivered = 0usize;
        let mut dead_ids = Vec::new();
        for (cid, writer) in snapshot {
            let mut w = writer.lock().await;
            match write_tcp_frame(&mut *w, frame).await {
                Ok(()) => delivered += 1,
                Err(_) => {
                    dead_ids.push(cid);
                }
            }
        }

        if !dead_ids.is_empty() {
            let mut list = self.clients.lock().await;
            list.retain(|c| !dead_ids.contains(&c.id));
            self.client_count.store(list.len(), Ordering::Relaxed);
        }

        if delivered > 0 {
            self.stats.inc_tx();
        }
        Ok(delivered)
    }

    /// Receive the next frame sent by any connected client.
    pub async fn recv_frame(&self) -> FbResult<BusFrame> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| FbError::Transport("TCP-CAN server closed".to_string()))
    }

    pub fn stats(&self) -> TransportStats {
        self.stats.snapshot()
    }

    /// Stop accepting new clients and disconnect existing ones.
    pub async fn shutdown(&self) -> FbResult<()> {
        self.stats.set_active(false);
        if let Ok(mut guard) = self.accept_task.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
        let mut list = self.clients.lock().await;
        for slot in list.drain(..) {
            let mut w = slot.writer.lock().await;
            let _ = w.shutdown().await;
        }
        self.client_count.store(0, Ordering::Relaxed);
        Ok(())
    }
}

impl Drop for TcpCanServer {
    fn drop(&mut self) {
        self.stats.set_active(false);
        if let Ok(mut guard) = self.accept_task.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }
}

impl BusTransport for TcpCanServer {
    fn name(&self) -> &str {
        self.stats.channel_name()
    }

    fn channel(&self) -> u8 {
        self.channel
    }

    fn send<'a>(&'a self, frame: BusFrame) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async move {
            self.send_frame(&frame).await?;
            Ok(())
        })
    }

    fn recv<'a>(&'a self) -> BoxFuture<'a, FbResult<BusFrame>> {
        Box::pin(async move { self.recv_frame().await })
    }

    fn stats(&self) -> TransportStats {
        self.stats.snapshot()
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async move { self.shutdown().await })
    }
}

/// Full-duplex, reconnect-safe TCP-CAN client speaking length-prefixed `FBCN` v1.
pub struct TcpCanClient {
    remote_addr: SocketAddr,
    channel: u8,
    reader: AsyncMutex<Option<OwnedReadHalf>>,
    writer: AsyncMutex<Option<OwnedWriteHalf>>,
    connected: AtomicBool,
    stats: Arc<AtomicTransportStats>,
}

impl TcpCanClient {
    /// Connect to a [`TcpCanServer`] at `addr`.
    pub async fn connect(addr: impl ToSocketAddrs) -> FbResult<Self> {
        let stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        let remote_addr = stream.peer_addr()?;
        let (read_half, write_half) = stream.into_split();

        Ok(Self {
            remote_addr,
            channel: 0,
            reader: AsyncMutex::new(Some(read_half)),
            writer: AsyncMutex::new(Some(write_half)),
            connected: AtomicBool::new(true),
            stats: Arc::new(AtomicTransportStats::new(
                format!("tcp://{remote_addr}"),
                500_000,
            )),
        })
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Re-establish the TCP connection after an EOF or transient network disconnect.
    pub async fn reconnect(&self) -> FbResult<()> {
        let stream = TcpStream::connect(self.remote_addr).await?;
        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();

        let mut r = self.reader.lock().await;
        let mut w = self.writer.lock().await;
        *r = Some(read_half);
        *w = Some(write_half);
        self.connected.store(true, Ordering::Release);
        self.stats.set_active(true);
        Ok(())
    }

    /// Send a length-prefixed `FBCN` frame to the server.
    pub async fn send_frame(&self, frame: &BusFrame) -> FbResult<()> {
        let mut guard = self.writer.lock().await;
        let Some(writer) = guard.as_mut() else {
            return Err(FbError::Transport(format!(
                "TCP-CAN client ({}) is disconnected; call reconnect()",
                self.remote_addr
            )));
        };
        match write_tcp_frame(writer, frame).await {
            Ok(()) => {
                self.stats.inc_tx();
                Ok(())
            }
            Err(e) => {
                *guard = None;
                self.connected.store(false, Ordering::Release);
                self.stats.inc_errors();
                Err(e)
            }
        }
    }

    /// Receive the next length-prefixed `FBCN` frame from the server.
    ///
    /// On peer EOF, marks the client disconnected cleanly so [`TcpCanClient::reconnect`] can recover.
    pub async fn recv_frame(&self) -> FbResult<BusFrame> {
        let mut guard = self.reader.lock().await;
        let Some(reader) = guard.as_mut() else {
            return Err(FbError::Transport(format!(
                "TCP-CAN client ({}) is disconnected; call reconnect()",
                self.remote_addr
            )));
        };
        match read_tcp_frame(reader).await {
            Ok(Some(frame)) => {
                self.stats.inc_rx();
                Ok(frame)
            }
            Ok(None) => {
                *guard = None;
                self.connected.store(false, Ordering::Release);
                Err(FbError::Transport(format!(
                    "TCP-CAN peer {} closed connection (EOF)",
                    self.remote_addr
                )))
            }
            Err(e) => {
                *guard = None;
                self.connected.store(false, Ordering::Release);
                self.stats.inc_errors();
                Err(e)
            }
        }
    }

    pub fn stats(&self) -> TransportStats {
        self.stats.snapshot()
    }

    /// Close the client TCP stream cleanly.
    pub async fn shutdown(&self) -> FbResult<()> {
        self.connected.store(false, Ordering::Release);
        self.stats.set_active(false);
        {
            let mut w = self.writer.lock().await;
            if let Some(mut write_half) = w.take() {
                let _ = write_half.shutdown().await;
            }
        }
        {
            let mut r = self.reader.lock().await;
            *r = None;
        }
        Ok(())
    }
}

impl BusTransport for TcpCanClient {
    fn name(&self) -> &str {
        self.stats.channel_name()
    }

    fn channel(&self) -> u8 {
        self.channel
    }

    fn send<'a>(&'a self, frame: BusFrame) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async move { self.send_frame(&frame).await })
    }

    fn recv<'a>(&'a self) -> BoxFuture<'a, FbResult<BusFrame>> {
        Box::pin(async move { self.recv_frame().await })
    }

    fn stats(&self) -> TransportStats {
        self.stats.snapshot()
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, FbResult<()>> {
        Box::pin(async move { self.shutdown().await })
    }
}
