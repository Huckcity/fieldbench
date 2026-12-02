//! ISO 15765-2 (ISO-TP) Multi-Frame CAN / CAN-FD Transport State Machine.
//!
//! Supports:
//! - Classic CAN (8-byte) and CAN-FD (TX_DL 8/12/16/20/24/32/48/64 with DLC rounding & 0xCC padding)
//! - Single Frame (1-byte classic PCI & 2-byte CAN-FD PCI)
//! - First Frame (12-bit length <=4095 and 32-bit extended length >4095)
//! - Consecutive Frame (sequence number 1..=15 -> 0 rollover)
//! - Flow Control (CTS=0, WAIT=1 with `max_wft_rx`, OVFLW=2, Block Size BS, STmin ms & 100..900us)
//! - Normal, Extended, and Mixed addressing modes
//! - Deterministic `now_ns`-driven `N_As`, `N_Bs`, and `N_Cr` protocol timers
//! - Multi-channel `IsoTpRouter` and `roundtrip_isotp` test/simulation helper

use fb_core::{BusFrame, FbError, FbResult, FrameDir};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Valid CAN-FD payload lengths rounded upward per ISO 11898-1 / ISO 15765-2.
#[inline]
pub fn can_fd_pad_len(len: usize) -> usize {
    match len {
        0..=8 => len,
        9..=12 => 12,
        13..=16 => 16,
        17..=20 => 20,
        21..=24 => 24,
        25..=32 => 32,
        33..=48 => 48,
        _ => 64,
    }
}

/// Convert an ISO 15765-2 STmin byte into nanoseconds.
/// - `0x00..=0x7F`: 0..=127 ms
/// - `0xF1..=0xF9`: 100..=900 us
/// - Reserved ranges (`0x80..=0xF0`, `0xFA..=0xFF`): 127 ms per ISO 15765-2:2016 Table 20.
#[inline]
pub fn st_min_to_ns(st_min: u8) -> u64 {
    match st_min {
        0x00..=0x7F => (st_min as u64) * 1_000_000,
        0xF1..=0xF9 => ((st_min - 0xF0) as u64) * 100_000,
        _ => 127_000_000,
    }
}

/// Encode a desired separation time in nanoseconds into the closest ISO-TP STmin byte.
#[inline]
pub fn ns_to_st_min(ns: u64) -> u8 {
    if ns == 0 {
        0
    } else if ns <= 900_000 {
        let units = ns.div_ceil(100_000).clamp(1, 9) as u8;
        0xF0 + units
    } else {
        ns.div_ceil(1_000_000).min(127) as u8
    }
}

/// ISO 15765-2 addressing format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum IsoTpAddressing {
    /// Standard 11-bit or 29-bit normal addressing (0 prefix bytes).
    #[default]
    Normal,
    /// Extended addressing: first payload byte carries target address on TX and expected source/target address on RX.
    Extended {
        tx_target_address: u8,
        rx_target_address: u8,
    },
    /// Mixed addressing: first payload byte carries `address_extension` on both TX and RX.
    Mixed { address_extension: u8 },
}

impl IsoTpAddressing {
    #[inline]
    pub fn prefix_len(&self) -> usize {
        match self {
            Self::Normal => 0,
            Self::Extended { .. } | Self::Mixed { .. } => 1,
        }
    }

    #[inline]
    pub fn tx_prefix(&self) -> Option<u8> {
        match *self {
            Self::Normal => None,
            Self::Extended {
                tx_target_address, ..
            } => Some(tx_target_address),
            Self::Mixed { address_extension } => Some(address_extension),
        }
    }

    #[inline]
    pub fn rx_prefix(&self) -> Option<u8> {
        match *self {
            Self::Normal => None,
            Self::Extended {
                rx_target_address, ..
            } => Some(rx_target_address),
            Self::Mixed { address_extension } => Some(address_extension),
        }
    }
}

/// Flow Control status code (`FS` nibble).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum FlowStatus {
    ClearToSend = 0,
    Wait = 1,
    Overflow = 2,
}

impl FlowStatus {
    pub fn from_nibble(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::ClearToSend),
            1 => Some(Self::Wait),
            2 => Some(Self::Overflow),
            _ => None,
        }
    }
}

/// Configuration for a single ISO-TP endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsoTpConfig {
    pub channel: u8,
    pub tx_id: u32,
    pub rx_id: u32,
    pub extended_id: bool,
    pub is_fd: bool,
    pub brs: bool,
    /// Transmit CAN data length (`8` for classic CAN, or `8/12/16/20/24/32/48/64` for CAN-FD).
    pub tx_dl: u8,
    /// Optional padding byte (standard is `Some(0xCC)` or `Some(0x55)`).
    pub padding: Option<u8>,
    pub addressing: IsoTpAddressing,
    /// Block size advertised in RX Flow Control frames (`0` = unlimited).
    pub block_size: u8,
    /// Separation time byte advertised in RX Flow Control frames.
    pub st_min: u8,
    /// Maximum consecutive Flow Control WAIT frames accepted before aborting TX.
    pub max_wft_rx: u8,
    /// Maximum allowed RX payload size before replying with `FC(OVFLW)`.
    pub max_rx_size: usize,
    /// Whether TX frames require an explicit `on_tx_confirm(now_ns)` before `N_As` expires.
    pub require_tx_confirm: bool,
    /// `N_As` timer (TX frame transmission confirmation timeout), default 1s.
    pub n_as_ns: u64,
    /// `N_Bs` timer (waiting for Flow Control timeout), default 1s.
    pub n_bs_ns: u64,
    /// `N_Cr` timer (waiting for next Consecutive Frame timeout), default 1s.
    pub n_cr_ns: u64,
}

impl Default for IsoTpConfig {
    fn default() -> Self {
        Self {
            channel: 0,
            tx_id: 0x7E0,
            rx_id: 0x7E8,
            extended_id: false,
            is_fd: false,
            brs: false,
            tx_dl: 8,
            padding: Some(0xCC),
            addressing: IsoTpAddressing::Normal,
            block_size: 0,
            st_min: 0,
            max_wft_rx: 10,
            max_rx_size: 1024 * 1024,
            require_tx_confirm: false,
            n_as_ns: 1_000_000_000,
            n_bs_ns: 1_000_000_000,
            n_cr_ns: 1_000_000_000,
        }
    }
}

impl IsoTpConfig {
    pub fn classic(tx_id: u32, rx_id: u32) -> Self {
        Self {
            tx_id,
            rx_id,
            extended_id: tx_id > 0x7FF || rx_id > 0x7FF,
            ..Self::default()
        }
    }

    pub fn can_fd(tx_id: u32, rx_id: u32, tx_dl: u8) -> Self {
        let dl = can_fd_pad_len((tx_dl as usize).clamp(8, 64)) as u8;
        Self {
            tx_id,
            rx_id,
            extended_id: tx_id > 0x7FF || rx_id > 0x7FF,
            is_fd: true,
            brs: true,
            tx_dl: dl,
            ..Self::default()
        }
    }

    /// Validated effective transmit data length (8 for classic, 8/12/16/20/24/32/48/64 for FD).
    #[inline]
    pub fn effective_tx_dl(&self) -> usize {
        if self.is_fd {
            can_fd_pad_len((self.tx_dl as usize).clamp(8, 64))
        } else {
            8
        }
    }
}

/// ISO-TP protocol error reported via `IsoTpEvent::Error`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IsoTpError {
    TimeoutAs,
    TimeoutBs,
    TimeoutCr,
    UnexpectedPdu,
    WrongSequenceNumber { expected: u8, got: u8 },
    BufferOverflow,
    WaitLimitExceeded,
    InvalidFrameLength,
    InvalidFlowStatus { fs: u8 },
    Busy,
}

/// Event emitted by `IsoTpEndpoint::on_frame` or `IsoTpEndpoint::poll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsoTpEvent {
    /// A complete ISO-TP SDU has been reassembled.
    RxComplete { payload: Vec<u8>, timestamp_ns: u64 },
    /// A complete ISO-TP SDU has finished transmitting.
    TxComplete {
        bytes_sent: usize,
        timestamp_ns: u64,
    },
    /// Outbound CAN/CAN-FD frame to place on the bus.
    TxFrame(BusFrame),
    /// Protocol or timeout error.
    Error(IsoTpError),
}

#[derive(Debug, Clone)]
enum TxState {
    Idle,
    WaitingForFc {
        payload: Vec<u8>,
        offset: usize,
        next_sn: u8,
        wait_count: u8,
        deadline_bs_ns: u64,
    },
    SendingCfs {
        payload: Vec<u8>,
        offset: usize,
        next_sn: u8,
        block_size: u8,
        block_sent: u8,
        st_min_ns: u64,
        next_cf_ns: u64,
    },
}

#[derive(Debug, Clone)]
enum RxState {
    Idle,
    Receiving {
        buffer: Vec<u8>,
        expected_len: usize,
        next_sn: u8,
        rx_dl: usize,
        block_remaining: u8,
        deadline_cr_ns: u64,
    },
}

/// Complete ISO 15765-2 TX + RX transport endpoint with deterministic `now_ns` timers.
#[derive(Debug, Clone)]
pub struct IsoTpEndpoint {
    config: IsoTpConfig,
    tx: TxState,
    rx: RxState,
    pending_n_as_deadline: Option<u64>,
}

impl IsoTpEndpoint {
    pub fn new(config: IsoTpConfig) -> Self {
        Self {
            config,
            tx: TxState::Idle,
            rx: RxState::Idle,
            pending_n_as_deadline: None,
        }
    }

    pub fn config(&self) -> &IsoTpConfig {
        &self.config
    }

    pub fn is_tx_busy(&self) -> bool {
        !matches!(self.tx, TxState::Idle)
    }

    pub fn is_rx_busy(&self) -> bool {
        !matches!(self.rx, RxState::Idle)
    }

    pub fn reset(&mut self) {
        self.tx = TxState::Idle;
        self.rx = RxState::Idle;
        self.pending_n_as_deadline = None;
    }

    /// Notify endpoint that the lower CAN driver has confirmed transmission of the latest frame.
    /// Clears the active `N_As` timer.
    pub fn on_tx_confirm(&mut self, _now_ns: u64) {
        self.pending_n_as_deadline = None;
    }

    /// Start transmitting `payload` at `now_ns`.
    ///
    /// Returns the immediate outbound frame(s) (SF for single-frame messages, or FF for multi-frame).
    pub fn send(&mut self, payload: &[u8], now_ns: u64) -> FbResult<Vec<BusFrame>> {
        if payload.is_empty() {
            return Err(FbError::Transport(
                "ISO-TP payload must not be empty".into(),
            ));
        }
        if self.is_tx_busy() {
            return Err(FbError::Transport(
                "ISO-TP transmitter is busy with an in-flight transfer".into(),
            ));
        }

        let tx_dl = self.config.effective_tx_dl();
        let addr_len = self.config.addressing.prefix_len();
        let max_sf_classic = 7usize.saturating_sub(addr_len);
        let max_sf_fd = if self.config.is_fd && tx_dl > 8 {
            tx_dl.saturating_sub(2 + addr_len)
        } else {
            0
        };

        // Single Frame path
        if payload.len() <= max_sf_classic {
            let mut raw = Vec::with_capacity(8);
            if let Some(p) = self.config.addressing.tx_prefix() {
                raw.push(p);
            }
            raw.push(payload.len() as u8); // PCI type 0 + SF_DL
            raw.extend_from_slice(payload);
            let frame = self.build_tx_frame(&raw, now_ns, false);
            self.arm_n_as(now_ns);
            return Ok(vec![frame]);
        }

        if payload.len() <= max_sf_fd {
            let mut raw = Vec::with_capacity(tx_dl);
            if let Some(p) = self.config.addressing.tx_prefix() {
                raw.push(p);
            }
            raw.push(0x00); // CAN-FD 2-byte SF escape
            raw.push(payload.len() as u8);
            raw.extend_from_slice(payload);
            let frame = self.build_tx_frame(&raw, now_ns, true);
            self.arm_n_as(now_ns);
            return Ok(vec![frame]);
        }

        // First Frame path (12-bit <=4095 or 32-bit >4095)
        let mut raw = Vec::with_capacity(tx_dl);
        if let Some(p) = self.config.addressing.tx_prefix() {
            raw.push(p);
        }
        let first_chunk_cap = if payload.len() <= 4095 {
            let len12 = payload.len() as u16;
            raw.push(0x10 | ((len12 >> 8) as u8 & 0x0F));
            raw.push((len12 & 0xFF) as u8);
            tx_dl.saturating_sub(addr_len + 2)
        } else {
            let len32 = payload.len() as u32;
            raw.push(0x10);
            raw.push(0x00);
            raw.extend_from_slice(&len32.to_be_bytes());
            tx_dl.saturating_sub(addr_len + 6)
        };
        let take = first_chunk_cap.min(payload.len());
        raw.extend_from_slice(&payload[..take]);
        let frame = self.build_tx_frame(&raw, now_ns, self.config.is_fd && tx_dl > 8);
        self.arm_n_as(now_ns);

        self.tx = TxState::WaitingForFc {
            payload: payload.to_vec(),
            offset: take,
            next_sn: 1,
            wait_count: 0,
            deadline_bs_ns: now_ns.saturating_add(self.config.n_bs_ns),
        };

        Ok(vec![frame])
    }

    /// Process an inbound CAN/CAN-FD frame at `now_ns` and return resulting events.
    pub fn on_frame(&mut self, frame: &BusFrame, now_ns: u64) -> Vec<IsoTpEvent> {
        let mut events = Vec::new();
        if frame.id != self.config.rx_id
            || frame.extended != self.config.extended_id
            || frame.rtr
            || frame.error_frame
        {
            return events;
        }

        let payload = frame.payload();
        let addr_len = self.config.addressing.prefix_len();
        if let Some(expected_prefix) = self.config.addressing.rx_prefix()
            && (payload.is_empty() || payload[0] != expected_prefix)
        {
            return events;
        }
        if payload.len() <= addr_len {
            events.push(IsoTpEvent::Error(IsoTpError::InvalidFrameLength));
            return events;
        }

        let pci_byte = payload[addr_len];
        let pci_type = (pci_byte >> 4) & 0x0F;

        match pci_type {
            0 => self.handle_sf(payload, addr_len, now_ns, &mut events),
            1 => self.handle_ff(payload, addr_len, now_ns, &mut events),
            2 => self.handle_cf(payload, addr_len, now_ns, &mut events),
            3 => self.handle_fc(payload, addr_len, now_ns, &mut events),
            _ => {
                events.push(IsoTpEvent::Error(IsoTpError::UnexpectedPdu));
            }
        }

        events
    }

    /// Advance deterministic protocol timers (`N_As`, `N_Bs`, `N_Cr`) and STmin-paced CF transmission.
    pub fn poll(&mut self, now_ns: u64) -> Vec<IsoTpEvent> {
        let mut events = Vec::new();

        // Check N_As timeout if tx confirmation tracking is active
        if let Some(deadline) = self.pending_n_as_deadline
            && now_ns >= deadline
        {
            self.pending_n_as_deadline = None;
            self.tx = TxState::Idle;
            events.push(IsoTpEvent::Error(IsoTpError::TimeoutAs));
        }

        // Check RX N_Cr timeout
        if let RxState::Receiving { deadline_cr_ns, .. } = &self.rx
            && now_ns >= *deadline_cr_ns
        {
            self.rx = RxState::Idle;
            events.push(IsoTpEvent::Error(IsoTpError::TimeoutCr));
        }

        // Check TX N_Bs timeout or emit scheduled CFs
        enum TxPollAction {
            None,
            TimeoutBs,
            EmitCfs,
        }
        let action = match &self.tx {
            TxState::Idle => TxPollAction::None,
            TxState::WaitingForFc { deadline_bs_ns, .. } => {
                if now_ns >= *deadline_bs_ns {
                    TxPollAction::TimeoutBs
                } else {
                    TxPollAction::None
                }
            }
            TxState::SendingCfs { next_cf_ns, .. } => {
                if now_ns >= *next_cf_ns {
                    TxPollAction::EmitCfs
                } else {
                    TxPollAction::None
                }
            }
        };

        match action {
            TxPollAction::None => {}
            TxPollAction::TimeoutBs => {
                self.tx = TxState::Idle;
                events.push(IsoTpEvent::Error(IsoTpError::TimeoutBs));
            }
            TxPollAction::EmitCfs => {
                self.pump_tx_cfs(now_ns, &mut events);
            }
        }

        events
    }

    /// Build a Flow Control frame (also useful for testing WAIT/OVFLW injection).
    pub fn build_flow_control(
        &self,
        status: FlowStatus,
        block_size: u8,
        st_min: u8,
        now_ns: u64,
    ) -> BusFrame {
        let mut raw = Vec::with_capacity(8);
        if let Some(p) = self.config.addressing.tx_prefix() {
            raw.push(p);
        }
        raw.push(0x30 | (status as u8));
        raw.push(block_size);
        raw.push(st_min);
        self.build_tx_frame(&raw, now_ns, false)
    }

    fn arm_n_as(&mut self, now_ns: u64) {
        if self.config.require_tx_confirm {
            self.pending_n_as_deadline = Some(now_ns.saturating_add(self.config.n_as_ns));
        }
    }

    fn build_tx_frame(&self, raw: &[u8], now_ns: u64, force_fd: bool) -> BusFrame {
        let use_fd = force_fd || self.config.is_fd;
        let pad_byte = self.config.padding.unwrap_or(0xCC);
        let target_len = if use_fd {
            if raw.len() > 8 {
                can_fd_pad_len(raw.len())
            } else if self.config.padding.is_some() {
                8
            } else {
                raw.len()
            }
        } else if self.config.padding.is_some() {
            8
        } else {
            raw.len().min(8)
        };

        let mut buf = [0u8; 64];
        let copy_len = raw.len().min(target_len).min(64);
        buf[..copy_len].copy_from_slice(&raw[..copy_len]);
        for b in &mut buf[copy_len..target_len.min(64)] {
            *b = pad_byte;
        }

        let mut frame = if use_fd {
            BusFrame::can_fd(
                now_ns,
                self.config.channel,
                self.config.tx_id,
                self.config.extended_id,
                self.config.brs,
                &buf[..target_len.min(64)],
            )
        } else if self.config.extended_id {
            BusFrame::can_ext(
                now_ns,
                self.config.channel,
                self.config.tx_id,
                &buf[..target_len.min(8)],
            )
        } else {
            BusFrame::can(
                now_ns,
                self.config.channel,
                self.config.tx_id,
                &buf[..target_len.min(8)],
            )
        };
        frame.dir = FrameDir::Tx;
        frame
    }

    fn handle_sf(
        &mut self,
        payload: &[u8],
        addr_len: usize,
        now_ns: u64,
        events: &mut Vec<IsoTpEvent>,
    ) {
        let low_nibble = (payload[addr_len] & 0x0F) as usize;
        let (sf_dl, data_start) = if payload.len() <= 8 {
            if low_nibble == 0 || addr_len + 1 + low_nibble > payload.len() {
                events.push(IsoTpEvent::Error(IsoTpError::InvalidFrameLength));
                return;
            }
            (low_nibble, addr_len + 1)
        } else {
            // ISO 15765-2:2016: for CAN-FD frames with length > 8, low nibble MUST be 0 and byte+1 is SF_DL
            if low_nibble != 0 || payload.len() < addr_len + 2 {
                events.push(IsoTpEvent::Error(IsoTpError::InvalidFrameLength));
                return;
            }
            let fd_dl = payload[addr_len + 1] as usize;
            let min_fd_sf = 8usize.saturating_sub(addr_len);
            if fd_dl < min_fd_sf || addr_len + 2 + fd_dl > payload.len() {
                events.push(IsoTpEvent::Error(IsoTpError::InvalidFrameLength));
                return;
            }
            (fd_dl, addr_len + 2)
        };

        // Per ISO 15765-2, receiving a valid SF terminates any in-progress RX session
        self.rx = RxState::Idle;
        events.push(IsoTpEvent::RxComplete {
            payload: payload[data_start..data_start + sf_dl].to_vec(),
            timestamp_ns: now_ns,
        });
    }

    fn handle_ff(
        &mut self,
        payload: &[u8],
        addr_len: usize,
        now_ns: u64,
        events: &mut Vec<IsoTpEvent>,
    ) {
        if payload.len() < 8 || payload.len() < addr_len + 2 {
            events.push(IsoTpEvent::Error(IsoTpError::InvalidFrameLength));
            return;
        }
        let len12 = (((payload[addr_len] & 0x0F) as usize) << 8) | (payload[addr_len + 1] as usize);
        let (total_len, data_start) = if len12 != 0 {
            let min_ff_len = if payload.len() <= 8 {
                8usize.saturating_sub(addr_len)
            } else {
                payload.len().saturating_sub(addr_len + 1)
            };
            if len12 < min_ff_len {
                events.push(IsoTpEvent::Error(IsoTpError::InvalidFrameLength));
                return;
            }
            (len12, addr_len + 2)
        } else {
            if payload.len() < addr_len + 6 {
                events.push(IsoTpEvent::Error(IsoTpError::InvalidFrameLength));
                return;
            }
            let len32 = u32::from_be_bytes([
                payload[addr_len + 2],
                payload[addr_len + 3],
                payload[addr_len + 4],
                payload[addr_len + 5],
            ]) as usize;
            if len32 <= 4095 {
                events.push(IsoTpEvent::Error(IsoTpError::InvalidFrameLength));
                return;
            }
            (len32, addr_len + 6)
        };

        if total_len > self.config.max_rx_size {
            self.rx = RxState::Idle;
            let fc = self.build_flow_control(FlowStatus::Overflow, 0, 0, now_ns);
            events.push(IsoTpEvent::TxFrame(fc));
            events.push(IsoTpEvent::Error(IsoTpError::BufferOverflow));
            return;
        }

        let first_slice = &payload[data_start..];
        let copy_len = first_slice.len().min(total_len);
        let mut buffer = Vec::with_capacity(total_len);
        buffer.extend_from_slice(&first_slice[..copy_len]);

        if buffer.len() >= total_len {
            self.rx = RxState::Idle;
            events.push(IsoTpEvent::RxComplete {
                payload: buffer,
                timestamp_ns: now_ns,
            });
            return;
        }

        self.rx = RxState::Receiving {
            buffer,
            expected_len: total_len,
            next_sn: 1,
            rx_dl: payload.len(),
            block_remaining: self.config.block_size,
            deadline_cr_ns: now_ns.saturating_add(self.config.n_cr_ns),
        };

        let fc = self.build_flow_control(
            FlowStatus::ClearToSend,
            self.config.block_size,
            self.config.st_min,
            now_ns,
        );
        self.arm_n_as(now_ns);
        events.push(IsoTpEvent::TxFrame(fc));
    }

    fn handle_cf(
        &mut self,
        payload: &[u8],
        addr_len: usize,
        now_ns: u64,
        events: &mut Vec<IsoTpEvent>,
    ) {
        let sn = payload[addr_len] & 0x0F;
        let data_slice = &payload[addr_len + 1..];

        let mut finished_payload: Option<Vec<u8>> = None;
        let mut send_fc = false;
        let mut error: Option<IsoTpError> = None;

        match &mut self.rx {
            RxState::Idle => {
                // Unexpected CF when not receiving
                events.push(IsoTpEvent::Error(IsoTpError::UnexpectedPdu));
                return;
            }
            RxState::Receiving {
                buffer,
                expected_len,
                next_sn,
                rx_dl,
                block_remaining,
                deadline_cr_ns,
            } => {
                if sn != *next_sn {
                    error = Some(IsoTpError::WrongSequenceNumber {
                        expected: *next_sn,
                        got: sn,
                    });
                } else {
                    let remaining = *expected_len - buffer.len();
                    let max_chunk = (*rx_dl).saturating_sub(addr_len + 1);
                    if (remaining > max_chunk && payload.len() < *rx_dl)
                        || data_slice.len() < remaining.min(max_chunk)
                    {
                        error = Some(IsoTpError::InvalidFrameLength);
                    } else {
                        let take = remaining.min(data_slice.len());
                        buffer.extend_from_slice(&data_slice[..take]);
                        *next_sn = (*next_sn + 1) & 0x0F;
                        if buffer.len() >= *expected_len {
                            finished_payload = Some(std::mem::take(buffer));
                        } else {
                            *deadline_cr_ns = now_ns.saturating_add(self.config.n_cr_ns);
                            if self.config.block_size > 0 {
                                *block_remaining = block_remaining.saturating_sub(1);
                                if *block_remaining == 0 {
                                    *block_remaining = self.config.block_size;
                                    send_fc = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(err) = error {
            self.rx = RxState::Idle;
            events.push(IsoTpEvent::Error(err));
            return;
        }

        if let Some(complete) = finished_payload {
            self.rx = RxState::Idle;
            events.push(IsoTpEvent::RxComplete {
                payload: complete,
                timestamp_ns: now_ns,
            });
            return;
        }

        if send_fc {
            let fc = self.build_flow_control(
                FlowStatus::ClearToSend,
                self.config.block_size,
                self.config.st_min,
                now_ns,
            );
            self.arm_n_as(now_ns);
            events.push(IsoTpEvent::TxFrame(fc));
        }
    }

    fn handle_fc(
        &mut self,
        payload: &[u8],
        addr_len: usize,
        now_ns: u64,
        events: &mut Vec<IsoTpEvent>,
    ) {
        if payload.len() < addr_len + 3 {
            events.push(IsoTpEvent::Error(IsoTpError::InvalidFrameLength));
            return;
        }
        let fs_nibble = payload[addr_len] & 0x0F;
        let bs = payload[addr_len + 1];
        let st_min = payload[addr_len + 2];

        let Some(fs) = FlowStatus::from_nibble(fs_nibble) else {
            self.tx = TxState::Idle;
            events.push(IsoTpEvent::Error(IsoTpError::InvalidFlowStatus {
                fs: fs_nibble,
            }));
            return;
        };

        let tx_state = std::mem::replace(&mut self.tx, TxState::Idle);
        match tx_state {
            TxState::WaitingForFc {
                payload: tx_buf,
                offset,
                next_sn,
                mut wait_count,
                ..
            } => match fs {
                FlowStatus::ClearToSend => {
                    self.tx = TxState::SendingCfs {
                        payload: tx_buf,
                        offset,
                        next_sn,
                        block_size: bs,
                        block_sent: 0,
                        st_min_ns: st_min_to_ns(st_min),
                        next_cf_ns: now_ns,
                    };
                    self.pump_tx_cfs(now_ns, events);
                }
                FlowStatus::Wait => {
                    wait_count = wait_count.saturating_add(1);
                    if wait_count > self.config.max_wft_rx {
                        events.push(IsoTpEvent::Error(IsoTpError::WaitLimitExceeded));
                    } else {
                        self.tx = TxState::WaitingForFc {
                            payload: tx_buf,
                            offset,
                            next_sn,
                            wait_count,
                            deadline_bs_ns: now_ns.saturating_add(self.config.n_bs_ns),
                        };
                    }
                }
                FlowStatus::Overflow => {
                    events.push(IsoTpEvent::Error(IsoTpError::BufferOverflow));
                }
            },
            other => {
                // Ignore unexpected FC while not waiting for one (preserve state)
                self.tx = other;
                events.push(IsoTpEvent::Error(IsoTpError::UnexpectedPdu));
            }
        }
    }

    fn pump_tx_cfs(&mut self, now_ns: u64, events: &mut Vec<IsoTpEvent>) {
        let tx_dl = self.config.effective_tx_dl();
        let addr_len = self.config.addressing.prefix_len();
        let cf_chunk_cap = tx_dl.saturating_sub(addr_len + 1);

        loop {
            let state = std::mem::replace(&mut self.tx, TxState::Idle);
            match state {
                TxState::SendingCfs {
                    payload,
                    mut offset,
                    mut next_sn,
                    block_size,
                    mut block_sent,
                    st_min_ns,
                    next_cf_ns,
                } => {
                    if now_ns < next_cf_ns {
                        self.tx = TxState::SendingCfs {
                            payload,
                            offset,
                            next_sn,
                            block_size,
                            block_sent,
                            st_min_ns,
                            next_cf_ns,
                        };
                        break;
                    }

                    let end = (offset + cf_chunk_cap).min(payload.len());
                    let mut raw = Vec::with_capacity(tx_dl);
                    if let Some(p) = self.config.addressing.tx_prefix() {
                        raw.push(p);
                    }
                    raw.push(0x20 | (next_sn & 0x0F));
                    raw.extend_from_slice(&payload[offset..end]);
                    let frame = self.build_tx_frame(&raw, now_ns, self.config.is_fd && tx_dl > 8);
                    self.arm_n_as(now_ns);
                    events.push(IsoTpEvent::TxFrame(frame));

                    offset = end;
                    next_sn = (next_sn + 1) & 0x0F;
                    block_sent = block_sent.saturating_add(1);

                    if offset >= payload.len() {
                        events.push(IsoTpEvent::TxComplete {
                            bytes_sent: payload.len(),
                            timestamp_ns: now_ns,
                        });
                        // Remains TxState::Idle
                        break;
                    }

                    if block_size > 0 && block_sent >= block_size {
                        self.tx = TxState::WaitingForFc {
                            payload,
                            offset,
                            next_sn,
                            wait_count: 0,
                            deadline_bs_ns: now_ns.saturating_add(self.config.n_bs_ns),
                        };
                        break;
                    }

                    if st_min_ns > 0 {
                        self.tx = TxState::SendingCfs {
                            payload,
                            offset,
                            next_sn,
                            block_size,
                            block_sent,
                            st_min_ns,
                            next_cf_ns: now_ns.saturating_add(st_min_ns),
                        };
                        break;
                    }

                    // st_min_ns == 0: continue emitting immediately within the current block
                    self.tx = TxState::SendingCfs {
                        payload,
                        offset,
                        next_sn,
                        block_size,
                        block_sent,
                        st_min_ns,
                        next_cf_ns: now_ns,
                    };
                }
                other => {
                    self.tx = other;
                    break;
                }
            }
        }
    }
}

/// Multi-channel ISO-TP router dispatching CAN frames across many concurrent ECU links.
#[derive(Debug, Default)]
pub struct IsoTpRouter {
    endpoints: HashMap<String, IsoTpEndpoint>,
}

impl IsoTpRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_endpoint(&mut self, name: impl Into<String>, config: IsoTpConfig) {
        self.endpoints
            .insert(name.into(), IsoTpEndpoint::new(config));
    }

    pub fn endpoint(&self, name: &str) -> Option<&IsoTpEndpoint> {
        self.endpoints.get(name)
    }

    pub fn endpoint_mut(&mut self, name: &str) -> Option<&mut IsoTpEndpoint> {
        self.endpoints.get_mut(name)
    }

    pub fn remove_endpoint(&mut self, name: &str) -> Option<IsoTpEndpoint> {
        self.endpoints.remove(name)
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    /// Route an inbound frame to all matching endpoints on its channel, returning `(endpoint_name, event)`.
    pub fn on_frame(&mut self, frame: &BusFrame, now_ns: u64) -> Vec<(String, IsoTpEvent)> {
        let mut out = Vec::new();
        for (name, ep) in &mut self.endpoints {
            if ep.config().channel == frame.channel
                && ep.config().rx_id == frame.id
                && ep.config().extended_id == frame.extended
            {
                for ev in ep.on_frame(frame, now_ns) {
                    out.push((name.clone(), ev));
                }
            }
        }
        out
    }

    /// Poll all endpoints at `now_ns`.
    pub fn poll_all(&mut self, now_ns: u64) -> Vec<(String, IsoTpEvent)> {
        let mut out = Vec::new();
        for (name, ep) in &mut self.endpoints {
            for ev in ep.poll(now_ns) {
                out.push((name.clone(), ev));
            }
        }
        out
    }
}

/// Deterministic TX <-> RX ISO-TP round-trip simulation helper.
///
/// Transfers `payload` from a sender configured with `tx_cfg` to a receiver configured with `rx_cfg`,
/// advancing simulated time cleanly across STmin and Flow Control handshakes.
/// Returns `(all_bus_frames, reassembled_payload)`.
pub fn roundtrip_isotp(
    tx_cfg: IsoTpConfig,
    rx_cfg: IsoTpConfig,
    payload: &[u8],
) -> FbResult<(Vec<BusFrame>, Vec<u8>)> {
    let mut tx = IsoTpEndpoint::new(tx_cfg);
    let mut rx = IsoTpEndpoint::new(rx_cfg);

    let mut now_ns: u64 = 0;
    let mut wire_frames = Vec::new();
    let mut rx_queue: Vec<BusFrame> = Vec::new();
    let mut tx_queue: Vec<BusFrame> = Vec::new();

    let initial = tx.send(payload, now_ns)?;
    for f in initial {
        wire_frames.push(f.clone());
        rx_queue.push(f);
    }

    let step_ns = st_min_to_ns(rx.config().st_min).max(100_000);
    for _iter in 0..100_000 {
        while !rx_queue.is_empty() {
            let f = rx_queue.remove(0);
            for ev in rx.on_frame(&f, now_ns) {
                match ev {
                    IsoTpEvent::RxComplete { payload, .. } => {
                        return Ok((wire_frames, payload));
                    }
                    IsoTpEvent::TxFrame(fc) => {
                        wire_frames.push(fc.clone());
                        tx_queue.push(fc);
                    }
                    IsoTpEvent::Error(e) => {
                        return Err(FbError::Transport(format!("ISO-TP RX error: {:?}", e)));
                    }
                    IsoTpEvent::TxComplete { .. } => {}
                }
            }
        }

        while !tx_queue.is_empty() {
            let fc = tx_queue.remove(0);
            for ev in tx.on_frame(&fc, now_ns) {
                match ev {
                    IsoTpEvent::TxFrame(cf) => {
                        wire_frames.push(cf.clone());
                        rx_queue.push(cf);
                    }
                    IsoTpEvent::Error(e) => {
                        return Err(FbError::Transport(format!("ISO-TP TX error: {:?}", e)));
                    }
                    IsoTpEvent::TxComplete { .. } | IsoTpEvent::RxComplete { .. } => {}
                }
            }
        }

        if rx_queue.is_empty() && tx_queue.is_empty() {
            now_ns = now_ns.saturating_add(step_ns);
            for ev in tx.poll(now_ns) {
                match ev {
                    IsoTpEvent::TxFrame(cf) => {
                        wire_frames.push(cf.clone());
                        rx_queue.push(cf);
                    }
                    IsoTpEvent::Error(e) => {
                        return Err(FbError::Transport(format!("ISO-TP TX poll error: {:?}", e)));
                    }
                    IsoTpEvent::TxComplete { .. } | IsoTpEvent::RxComplete { .. } => {}
                }
            }
            for ev in rx.poll(now_ns) {
                if let IsoTpEvent::Error(e) = ev {
                    return Err(FbError::Transport(format!("ISO-TP RX poll error: {:?}", e)));
                }
            }
        }
    }

    Err(FbError::Transport(
        "ISO-TP roundtrip did not complete within iteration limit".into(),
    ))
}
