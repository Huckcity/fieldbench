//! Full Lawicel SLCAN ASCII serial protocol codec (Classic CAN 2.0 + CAN-FD with BRS)
//! and asynchronous [`SlcanStreamBridge`] over any `tokio::io::AsyncRead + AsyncWrite`.
//!
//! Supported frame prefixes:
//! - `t` — Classic Standard (11-bit ID) data frame
//! - `T` — Classic Extended (29-bit ID) data frame
//! - `r` — Classic Standard (11-bit ID) RTR frame
//! - `R` — Classic Extended (29-bit ID) RTR frame
//! - `d` — CAN-FD Standard (11-bit ID, no BRS)
//! - `D` — CAN-FD Extended (29-bit ID, no BRS)
//! - `b` — CAN-FD Standard (11-bit ID, with BRS)
//! - `B` — CAN-FD Extended (29-bit ID, with BRS)

use crate::transport::{AtomicTransportStats, BoxFuture, BusTransport, TransportStats};
use fb_core::{BusFrame, FbError, FbResult, FrameDir};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, WriteHalf};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;

/// Standard Lawicel SLCAN nominal bitrates (`S0`..`S8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SlcanBitrate {
    /// `S0` — 10 kbps
    K10,
    /// `S1` — 20 kbps
    K20,
    /// `S2` — 50 kbps
    K50,
    /// `S3` — 100 kbps
    K100,
    /// `S4` — 125 kbps
    K125,
    /// `S5` — 250 kbps
    K250,
    /// `S6` — 500 kbps
    K500,
    /// `S7` — 800 kbps
    K800,
    /// `S8` — 1000 kbps (1 Mbps)
    M1,
}

impl SlcanBitrate {
    pub const fn code(self) -> char {
        match self {
            Self::K10 => '0',
            Self::K20 => '1',
            Self::K50 => '2',
            Self::K100 => '3',
            Self::K125 => '4',
            Self::K250 => '5',
            Self::K500 => '6',
            Self::K800 => '7',
            Self::M1 => '8',
        }
    }

    pub const fn bps(self) -> u32 {
        match self {
            Self::K10 => 10_000,
            Self::K20 => 20_000,
            Self::K50 => 50_000,
            Self::K100 => 100_000,
            Self::K125 => 125_000,
            Self::K250 => 250_000,
            Self::K500 => 500_000,
            Self::K800 => 800_000,
            Self::M1 => 1_000_000,
        }
    }

    pub fn from_code(c: char) -> FbResult<Self> {
        match c {
            '0' => Ok(Self::K10),
            '1' => Ok(Self::K20),
            '2' => Ok(Self::K50),
            '3' => Ok(Self::K100),
            '4' => Ok(Self::K125),
            '5' => Ok(Self::K250),
            '6' => Ok(Self::K500),
            '7' => Ok(Self::K800),
            '8' => Ok(Self::M1),
            _ => Err(FbError::Codec(format!(
                "invalid SLCAN bitrate code 'S{c}' (expected S0..S8)"
            ))),
        }
    }

    pub fn from_bps(bps: u32) -> FbResult<Self> {
        match bps {
            10_000 => Ok(Self::K10),
            20_000 => Ok(Self::K20),
            50_000 => Ok(Self::K50),
            100_000 => Ok(Self::K100),
            125_000 => Ok(Self::K125),
            250_000 => Ok(Self::K250),
            500_000 => Ok(Self::K500),
            800_000 => Ok(Self::K800),
            1_000_000 => Ok(Self::M1),
            _ => Err(FbError::Validation(format!(
                "unsupported SLCAN standard bitrate {bps} bps"
            ))),
        }
    }
}

/// Lawicel SLCAN adapter control and data commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlcanCommand {
    /// `S0\r`..`S8\r` — set nominal CAN bitrate.
    SetBitrate(SlcanBitrate),
    /// `O\r` — open CAN channel in normal read/write mode.
    Open,
    /// `L\r` — open CAN channel in silent listen-only mode.
    ListenOnly,
    /// `C\r` — close CAN channel.
    Close,
    /// `Z0\r` / `Z1\r` — disable or enable 16-bit millisecond RX timestamps.
    SetTimestamp(bool),
    /// `V\r` — query hardware & firmware version string.
    Version,
    /// `N\r` — query adapter serial number.
    SerialNumber,
    /// `F\r` — read & clear adapter status flags.
    ReadStatusFlags,
    /// CAN / CAN-FD frame line (`t`/`T`/`r`/`R`/`d`/`D`/`b`/`B`).
    Frame(BusFrame),
}

impl SlcanCommand {
    /// Encode a command into its CR-terminated ASCII wire string (`...\r`).
    pub fn encode(&self) -> FbResult<String> {
        match self {
            Self::SetBitrate(rate) => Ok(format!("S{}\r", rate.code())),
            Self::Open => Ok("O\r".to_string()),
            Self::ListenOnly => Ok("L\r".to_string()),
            Self::Close => Ok("C\r".to_string()),
            Self::SetTimestamp(enabled) => Ok(if *enabled {
                "Z1\r".to_string()
            } else {
                "Z0\r".to_string()
            }),
            Self::Version => Ok("V\r".to_string()),
            Self::SerialNumber => Ok("N\r".to_string()),
            Self::ReadStatusFlags => Ok("F\r".to_string()),
            Self::Frame(frame) => encode_slcan_frame(frame),
        }
    }

    /// Decode an ASCII SLCAN command or frame line (with or without trailing `\r`/`\n`).
    pub fn decode(line: &str) -> FbResult<Self> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Err(FbError::Codec("empty SLCAN command line".to_string()));
        }
        let mut chars = trimmed.chars();
        let first = chars.next().unwrap();
        match first {
            'S' => {
                let code = chars
                    .next()
                    .ok_or_else(|| FbError::Codec("truncated SLCAN bitrate command".to_string()))?;
                if chars.next().is_some() {
                    return Err(FbError::Codec(format!(
                        "unexpected trailing characters in SLCAN command '{trimmed}'"
                    )));
                }
                Ok(Self::SetBitrate(SlcanBitrate::from_code(code)?))
            }
            'O' if trimmed.len() == 1 => Ok(Self::Open),
            'L' if trimmed.len() == 1 => Ok(Self::ListenOnly),
            'C' if trimmed.len() == 1 => Ok(Self::Close),
            'Z' => match trimmed {
                "Z0" => Ok(Self::SetTimestamp(false)),
                "Z1" => Ok(Self::SetTimestamp(true)),
                _ => Err(FbError::Codec(format!(
                    "invalid SLCAN timestamp command '{trimmed}' (expected Z0 or Z1)"
                ))),
            },
            'V' if trimmed.len() == 1 => Ok(Self::Version),
            'N' if trimmed.len() == 1 => Ok(Self::SerialNumber),
            'F' if trimmed.len() == 1 => Ok(Self::ReadStatusFlags),
            't' | 'T' | 'r' | 'R' | 'd' | 'D' | 'b' | 'B' => {
                Ok(Self::Frame(decode_slcan_frame(trimmed)?))
            }
            _ => Err(FbError::Codec(format!(
                "unrecognized SLCAN command line '{trimmed}'"
            ))),
        }
    }
}

/// Encode a [`BusFrame`] into a CR-terminated Lawicel SLCAN ASCII string (`...\r`).
pub fn encode_slcan_frame(frame: &BusFrame) -> FbResult<String> {
    encode_slcan_frame_with_timestamp(frame, None)
}

/// Encode a [`BusFrame`] into a Lawicel SLCAN ASCII string with an optional 16-bit
/// millisecond timestamp suffix (`TTTT`).
pub fn encode_slcan_frame_with_timestamp(
    frame: &BusFrame,
    timestamp_ms: Option<u16>,
) -> FbResult<String> {
    if frame.error_frame {
        return Err(FbError::Codec(
            "SLCAN protocol does not support encoding CAN error frames".to_string(),
        ));
    }
    if frame.fd && frame.rtr {
        return Err(FbError::Codec(
            "CAN-FD frames cannot have the RTR flag set (ISO 11898-1)".to_string(),
        ));
    }

    let max_id = if frame.extended { 0x1FFF_FFFF } else { 0x7FF };
    if frame.id > max_id {
        return Err(FbError::Codec(format!(
            "CAN ID 0x{:X} exceeds {}-bit maximum 0x{:X}",
            frame.id,
            if frame.extended { 29 } else { 11 },
            max_id
        )));
    }

    let (prefix, dlc_code, wire_len) = if frame.fd {
        if frame.len > 64 {
            return Err(FbError::Codec(format!(
                "CAN-FD payload length {} exceeds 64 bytes",
                frame.len
            )));
        }
        let dlc = BusFrame::dlc_from_len(frame.len);
        let padded_len = BusFrame::can_fd_len_from_dlc(dlc) as usize;
        let cmd = match (frame.brs, frame.extended) {
            (false, false) => 'd',
            (false, true) => 'D',
            (true, false) => 'b',
            (true, true) => 'B',
        };
        (cmd, dlc, padded_len)
    } else {
        if frame.len > 8 {
            return Err(FbError::Codec(format!(
                "Classic CAN payload length {} exceeds 8 bytes",
                frame.len
            )));
        }
        let cmd = match (frame.rtr, frame.extended) {
            (false, false) => 't',
            (false, true) => 'T',
            (true, false) => 'r',
            (true, true) => 'R',
        };
        (
            cmd,
            frame.len,
            if frame.rtr { 0 } else { frame.len as usize },
        )
    };

    let mut out = String::with_capacity(16 + wire_len * 2 + 5);
    out.push(prefix);
    if frame.extended {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:08X}{:X}", frame.id, dlc_code);
    } else {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:03X}{:X}", frame.id, dlc_code);
    }

    if wire_len > 0 {
        let valid_data = (frame.len as usize).min(wire_len);
        for (i, &byte) in frame.data.iter().enumerate().take(wire_len) {
            let b = if i < valid_data { byte } else { 0 };
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02X}");
        }
    }

    if let Some(ts) = timestamp_ms {
        use std::fmt::Write;
        let _ = write!(&mut out, "{ts:04X}");
    }
    out.push('\r');
    Ok(out)
}

/// Decode a Lawicel SLCAN ASCII frame line (Classic `t`/`T`/`r`/`R` or CAN-FD `d`/`D`/`b`/`B`),
/// with or without trailing `\r`/`\n` and optional 4-hex-digit millisecond timestamp.
pub fn decode_slcan_frame(line: &str) -> FbResult<BusFrame> {
    let s = line.trim_end_matches(['\r', '\n']);
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(FbError::Codec("empty SLCAN frame line".to_string()));
    }

    let (extended, fd, brs, rtr) = match bytes[0] {
        b't' => (false, false, false, false),
        b'T' => (true, false, false, false),
        b'r' => (false, false, false, true),
        b'R' => (true, false, false, true),
        b'd' => (false, true, false, false),
        b'D' => (true, true, false, false),
        b'b' => (false, true, true, false),
        b'B' => (true, true, true, false),
        other => {
            return Err(FbError::Codec(format!(
                "invalid SLCAN frame prefix '{}'",
                other as char
            )));
        }
    };

    let id_hex_len = if extended { 8 } else { 3 };
    let header_len = 1 + id_hex_len + 1; // prefix + ID + 1-hex-digit DLC
    if s.len() < header_len {
        return Err(FbError::Codec(format!(
            "truncated SLCAN frame '{s}': expected at least {header_len} characters"
        )));
    }

    let id_str = &s[1..1 + id_hex_len];
    let id = u32::from_str_radix(id_str, 16)
        .map_err(|_| FbError::Codec(format!("invalid hex CAN ID '{id_str}' in SLCAN frame")))?;
    let max_id = if extended { 0x1FFF_FFFF } else { 0x7FF };
    if id > max_id {
        return Err(FbError::Codec(format!(
            "SLCAN CAN ID 0x{id:X} exceeds maximum 0x{max_id:X}"
        )));
    }

    let dlc_str = &s[1 + id_hex_len..header_len];
    let dlc = u8::from_str_radix(dlc_str, 16)
        .map_err(|_| FbError::Codec(format!("invalid hex DLC '{dlc_str}' in SLCAN frame")))?;

    let (payload_len, wire_data_bytes) = if fd {
        let len = BusFrame::can_fd_len_from_dlc(dlc);
        (len, len as usize)
    } else {
        if dlc > 8 {
            return Err(FbError::Codec(format!(
                "invalid Classic CAN DLC {dlc} (must be 0..=8)"
            )));
        }
        (dlc, if rtr { 0 } else { dlc as usize })
    };

    let rest = &s[header_len..];
    let expected_data_chars = wire_data_bytes * 2;
    let timestamp_ns = if rest.len() == expected_data_chars {
        0u64
    } else if rest.len() == expected_data_chars + 4 {
        let ts_hex = &rest[expected_data_chars..];
        let ts_ms = u16::from_str_radix(ts_hex, 16).map_err(|_| {
            FbError::Codec(format!(
                "invalid 4-hex-digit SLCAN timestamp '{ts_hex}' in frame"
            ))
        })?;
        (ts_ms as u64) * 1_000_000
    } else {
        return Err(FbError::Codec(format!(
            "SLCAN payload length mismatch: expected {expected_data_chars} (or {}) hex chars, got {}",
            expected_data_chars + 4,
            rest.len()
        )));
    };

    let mut data = [0u8; 64];
    for (i, slot) in data.iter_mut().enumerate().take(wire_data_bytes) {
        let pair = &rest[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|_| {
            FbError::Codec(format!(
                "invalid hex payload byte '{pair}' at offset {i} in SLCAN frame"
            ))
        })?;
    }

    Ok(BusFrame {
        timestamp_ns,
        channel: 0,
        id,
        extended,
        fd,
        brs,
        esi: false,
        rtr,
        error_frame: false,
        dir: FrameDir::Rx,
        len: payload_len,
        data,
    })
}

/// Async Lawicel SLCAN bridge operating over any `AsyncRead + AsyncWrite` byte stream
/// (such as a serial port, TCP socket, or `tokio::io::duplex` in tests).
pub struct SlcanStreamBridge<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    channel: u8,
    writer: AsyncMutex<WriteHalf<S>>,
    rx: AsyncMutex<mpsc::Receiver<BusFrame>>,
    stats: Arc<AtomicTransportStats>,
    reader_task: StdMutex<Option<JoinHandle<()>>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> SlcanStreamBridge<S> {
    /// Attach an SLCAN bridge to `stream` and spawn its background RX line parser task.
    pub fn new(stream: S, channel: u8, channel_name: impl Into<String>, bitrate: u32) -> Self {
        Self::with_capacity(stream, channel, channel_name, bitrate, 2048)
    }

    /// Attach an SLCAN bridge with an explicit RX frame buffer capacity.
    pub fn with_capacity(
        stream: S,
        channel: u8,
        channel_name: impl Into<String>,
        bitrate: u32,
        rx_capacity: usize,
    ) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        let (tx, rx) = mpsc::channel(rx_capacity.max(1));
        let stats = Arc::new(AtomicTransportStats::new(channel_name, bitrate));
        let reader_stats = Arc::clone(&stats);

        let reader_task = tokio::spawn(async move {
            let mut reader = BufReader::new(read_half);
            let mut buf = Vec::with_capacity(160);
            loop {
                buf.clear();
                match reader.read_until(b'\r', &mut buf).await {
                    Ok(0) => break, // EOF
                    Ok(_) => {
                        // Strip leading BEL (`\x07`) / LF bytes that some adapters emit
                        let mut slice = buf.as_slice();
                        while let Some((&first, rest)) = slice.split_first() {
                            if first == 0x07 {
                                reader_stats.inc_errors();
                                slice = rest;
                            } else if first == b'\n' {
                                slice = rest;
                            } else {
                                break;
                            }
                        }
                        let trimmed = match std::str::from_utf8(slice) {
                            Ok(s) => s.trim_end_matches(['\r', '\n']),
                            Err(_) => {
                                reader_stats.inc_errors();
                                continue;
                            }
                        };
                        if trimmed.is_empty() {
                            // Bare `\r` ACK from adapter
                            continue;
                        }
                        let first = trimmed.as_bytes()[0];
                        match first {
                            b't' | b'T' | b'r' | b'R' | b'd' | b'D' | b'b' | b'B' => {
                                match decode_slcan_frame(trimmed) {
                                    Ok(mut frame) => {
                                        frame.channel = channel;
                                        frame.dir = FrameDir::Rx;
                                        reader_stats.inc_rx();
                                        if tx.send(frame).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        reader_stats.inc_errors();
                                    }
                                }
                            }
                            b'V' | b'N' | b'F' | b'z' | b'Z' => {
                                // Adapter command acknowledgement / metadata response
                            }
                            _ => {
                                reader_stats.inc_errors();
                            }
                        }
                    }
                    Err(_) => {
                        reader_stats.inc_errors();
                        break;
                    }
                }
            }
            reader_stats.set_active(false);
        });

        Self {
            channel,
            writer: AsyncMutex::new(write_half),
            rx: AsyncMutex::new(rx),
            stats,
            reader_task: StdMutex::new(Some(reader_task)),
        }
    }

    /// Transmit an arbitrary [`SlcanCommand`] over the stream.
    pub async fn send_command(&self, cmd: &SlcanCommand) -> FbResult<()> {
        if !self.stats.is_active() {
            return Err(FbError::Transport(format!(
                "SLCAN bridge '{}' is closed",
                self.stats.channel_name()
            )));
        }
        let encoded = cmd.encode()?;
        let mut writer = self.writer.lock().await;
        writer.write_all(encoded.as_bytes()).await?;
        writer.flush().await?;
        if let SlcanCommand::SetBitrate(rate) = cmd {
            self.stats.set_bitrate(rate.bps());
        }
        if matches!(cmd, SlcanCommand::Frame(_)) {
            self.stats.inc_tx();
        }
        Ok(())
    }

    /// Standard Lawicel adapter startup sequence: `C\r`, `S<n>\r`, `Z<0|1>\r`, `O\r`/`L\r`.
    pub async fn init_adapter(
        &self,
        bitrate: SlcanBitrate,
        listen_only: bool,
        timestamps: bool,
    ) -> FbResult<()> {
        self.send_command(&SlcanCommand::Close).await?;
        self.send_command(&SlcanCommand::SetBitrate(bitrate))
            .await?;
        self.send_command(&SlcanCommand::SetTimestamp(timestamps))
            .await?;
        if listen_only {
            self.send_command(&SlcanCommand::ListenOnly).await?;
        } else {
            self.send_command(&SlcanCommand::Open).await?;
        }
        Ok(())
    }

    /// Encode and transmit a single CAN / CAN-FD frame.
    pub async fn send_frame(&self, frame: &BusFrame) -> FbResult<()> {
        if !self.stats.is_active() {
            return Err(FbError::Transport(format!(
                "SLCAN bridge '{}' is closed",
                self.stats.channel_name()
            )));
        }
        let encoded = encode_slcan_frame(frame)?;
        let mut writer = self.writer.lock().await;
        writer.write_all(encoded.as_bytes()).await?;
        writer.flush().await?;
        self.stats.inc_tx();
        Ok(())
    }

    /// Receive the next decoded frame from the SLCAN stream.
    pub async fn recv_frame(&self) -> FbResult<BusFrame> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or_else(|| {
            FbError::Transport(format!(
                "SLCAN stream '{}' closed (EOF)",
                self.stats.channel_name()
            ))
        })
    }

    pub fn stats(&self) -> TransportStats {
        self.stats.snapshot()
    }

    /// Send `C\r` (best-effort), shut down the stream writer, and stop the reader task.
    pub async fn shutdown(&self) -> FbResult<()> {
        if self.stats.is_active() {
            let mut writer = self.writer.lock().await;
            let _ = writer.write_all(b"C\r").await;
            let _ = writer.flush().await;
            let _ = writer.shutdown().await;
        }
        self.stats.set_active(false);
        if let Ok(mut guard) = self.reader_task.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for SlcanStreamBridge<S> {
    fn drop(&mut self) {
        self.stats.set_active(false);
        if let Ok(mut guard) = self.reader_task.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> BusTransport for SlcanStreamBridge<S> {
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
