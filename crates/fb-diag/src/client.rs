//! High-level ISO 14229-1 UDS Client, `DiagTransport` abstraction, and self-contained
//! ISO 15765-2 (ISO-TP) Classic CAN & CAN-FD wire-frame transport bridge.

use crate::ecu::{SecurityAlgo, VirtualEcu, routine};
use crate::uds_pdu::{
    Alfid, CommControlType, DidValue, DtcExtDataRecord, DtcRecord, DtcSettingType, IoControlParam,
    ReadDtcRequest, ReadDtcResponse, ResetType, RoutineControlType, SessionTimings, UdsRequest,
    UdsResponse, crc32_ieee, decode_did_value, describe_pdu, service_name, sid,
};
use fb_core::{
    BusFrame, DiagExchange, DiagnosticDatabase, FbError, FbResult, FrameDir, TraceLog, UdsNrc,
    UdsSession,
};
use serde::{Deserialize, Serialize};

/// ISO 15765-2 (ISO-TP) wire framing configuration for Classic CAN and CAN-FD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsoTpConfig {
    pub can_fd: bool,
    pub brs: bool,
    /// Maximum CAN frame payload size (8 for Classic CAN, 12..=64 for CAN-FD).
    pub max_frame_len: usize,
    /// Optional padding byte (e.g. `Some(0xCC)` or `Some(0x55)`).
    pub pad_byte: Option<u8>,
    /// Flow Control block size (`0` = send all consecutive frames without intermediate FC).
    pub block_size: u8,
    /// Flow Control separation time (`STmin`, e.g. `0x00` = 0 ms).
    pub st_min: u8,
    pub channel: u8,
    pub extended_id: bool,
    /// Simulated frame inter-arrival time in nanoseconds for trace capture.
    pub frame_step_ns: u64,
}

impl Default for IsoTpConfig {
    fn default() -> Self {
        Self::classic_can()
    }
}

impl IsoTpConfig {
    pub fn classic_can() -> Self {
        Self {
            can_fd: false,
            brs: false,
            max_frame_len: 8,
            pad_byte: Some(0xCC),
            block_size: 8,
            st_min: 0,
            channel: 0,
            extended_id: false,
            frame_step_ns: 250_000, // 250 us
        }
    }

    pub fn can_fd() -> Self {
        Self {
            can_fd: true,
            brs: true,
            max_frame_len: 64,
            pad_byte: Some(0xCC),
            block_size: 16,
            st_min: 0,
            channel: 0,
            extended_id: false,
            frame_step_ns: 120_000, // 120 us
        }
    }
}

/// Round an ISO-TP CAN-FD frame length up to the next valid ISO 11898-1 CAN-FD DLC length.
pub fn round_can_fd_len(len: usize) -> usize {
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

fn build_bus_frame(
    ts_ns: u64,
    id: u32,
    raw_bytes: &[u8],
    cfg: &IsoTpConfig,
    dir: FrameDir,
) -> BusFrame {
    let mut padded = raw_bytes.to_vec();
    if cfg.can_fd {
        let target_len = if let Some(_pad) = cfg.pad_byte {
            if padded.len() <= 8 {
                8
            } else {
                round_can_fd_len(padded.len())
            }
        } else {
            round_can_fd_len(padded.len())
        };
        if padded.len() < target_len {
            padded.resize(target_len, cfg.pad_byte.unwrap_or(0xCC));
        }
        let mut f = BusFrame::can_fd(ts_ns, cfg.channel, id, cfg.extended_id, cfg.brs, &padded);
        f.dir = dir;
        f
    } else {
        if let Some(pad) = cfg.pad_byte
            && padded.len() < 8
        {
            padded.resize(8, pad);
        }
        let mut f = if cfg.extended_id {
            BusFrame::can_ext(ts_ns, cfg.channel, id, &padded)
        } else {
            BusFrame::can(ts_ns, cfg.channel, id, &padded)
        };
        f.dir = dir;
        f
    }
}

/// Build an ISO 15765-2 Flow Control frame (`0x30 | fs, bs, st_min`).
pub fn make_flow_control_frame(
    id: u32,
    flow_status: u8,
    block_size: u8,
    st_min: u8,
    cfg: &IsoTpConfig,
    ts_ns: u64,
    dir: FrameDir,
) -> BusFrame {
    let pci = 0x30 | (flow_status & 0x0F);
    build_bus_frame(ts_ns, id, &[pci, block_size, st_min], cfg, dir)
}

/// Segment an arbitrary UDS payload into ISO 15765-2 Single Frame or First Frame + Consecutive Frames.
///
/// Supports Classic CAN (8-byte MTU), CAN-FD (up to 64-byte MTU with 2-byte SF escape),
/// and 32-bit First Frame length escape (`> 4095` bytes).
pub fn frame_uds_request(
    id: u32,
    payload: &[u8],
    cfg: &IsoTpConfig,
    start_ts_ns: u64,
    dir: FrameDir,
) -> FbResult<Vec<BusFrame>> {
    if payload.is_empty() {
        return Err(FbError::Transport(
            "cannot frame empty ISO-TP payload".into(),
        ));
    }
    let mtu = if cfg.can_fd {
        round_can_fd_len(cfg.max_frame_len.clamp(8, 64))
    } else {
        8
    };

    // Single Frame check (ISO 15765-2:2016 Table 10)
    if payload.len() <= 7 {
        let mut buf = Vec::with_capacity(1 + payload.len());
        buf.push(payload.len() as u8);
        buf.extend_from_slice(payload);
        return Ok(vec![build_bus_frame(start_ts_ns, id, &buf, cfg, dir)]);
    }
    if cfg.can_fd && payload.len() + 2 <= mtu && payload.len() <= 62 {
        let mut buf = Vec::with_capacity(2 + payload.len());
        buf.push(0x00);
        buf.push(payload.len() as u8);
        buf.extend_from_slice(payload);
        return Ok(vec![build_bus_frame(start_ts_ns, id, &buf, cfg, dir)]);
    }

    // Multi-frame: First Frame + Consecutive Frames
    let mut frames = Vec::new();
    let total_len = payload.len();
    let mut ts = start_ts_ns;

    let (ff_buf, mut offset) = if total_len <= 4095 {
        let ff_cap = mtu - 2;
        let take = ff_cap.min(total_len);
        let mut b = Vec::with_capacity(2 + take);
        b.push(0x10 | (((total_len >> 8) & 0x0F) as u8));
        b.push((total_len & 0xFF) as u8);
        b.extend_from_slice(&payload[..take]);
        (b, take)
    } else {
        let ff_cap = mtu - 6;
        let take = ff_cap.min(total_len);
        let mut b = Vec::with_capacity(6 + take);
        b.push(0x10);
        b.push(0x00);
        b.extend_from_slice(&(total_len as u32).to_be_bytes());
        b.extend_from_slice(&payload[..take]);
        (b, take)
    };
    frames.push(build_bus_frame(ts, id, &ff_buf, cfg, dir));

    let cf_cap = mtu - 1;
    let mut sn: u8 = 1;
    while offset < total_len {
        ts = ts.saturating_add(cfg.frame_step_ns);
        let take = cf_cap.min(total_len - offset);
        let mut cf = Vec::with_capacity(1 + take);
        cf.push(0x20 | (sn & 0x0F));
        cf.extend_from_slice(&payload[offset..offset + take]);
        frames.push(build_bus_frame(ts, id, &cf, cfg, dir));
        offset += take;
        sn = (sn + 1) & 0x0F;
    }

    Ok(frames)
}

/// Reassemble an ISO 15765-2 UDS PDU from a sequence of CAN / CAN-FD `BusFrame`s matching `expected_id`.
///
/// Validates Single Frame (1-byte & CAN-FD 2-byte escape), First Frame (12-bit & 32-bit escape),
/// and strict Consecutive Frame sequence numbering (`1..=15 -> 0 -> 1...`).
pub fn reassemble_uds_frames(frames: &[BusFrame], expected_id: u32) -> FbResult<Vec<u8>> {
    let matching: Vec<&BusFrame> = frames
        .iter()
        .filter(|f| f.id == expected_id && f.len > 0 && (f.data[0] >> 4) != 0x03)
        .collect();

    let first = matching.first().ok_or_else(|| {
        FbError::Transport(format!(
            "no ISO-TP data frames found for CAN ID 0x{expected_id:X}"
        ))
    })?;

    let p0 = first.payload();
    let pci_type = p0[0] >> 4;
    match pci_type {
        0x00 => {
            // Single Frame
            let low = (p0[0] & 0x0F) as usize;
            if low > 0 {
                if p0.len() < 1 + low {
                    return Err(FbError::Transport("truncated ISO-TP Classic SF".into()));
                }
                Ok(p0[1..1 + low].to_vec())
            } else {
                // CAN-FD SF escape: byte 0 = 0x00, byte 1 = SF_DL
                if p0.len() < 2 {
                    return Err(FbError::Transport("truncated ISO-TP FD SF header".into()));
                }
                let sf_dl = p0[1] as usize;
                if sf_dl == 0 || p0.len() < 2 + sf_dl {
                    return Err(FbError::Transport(format!(
                        "invalid ISO-TP FD SF_DL={sf_dl} for frame len={}",
                        p0.len()
                    )));
                }
                Ok(p0[2..2 + sf_dl].to_vec())
            }
        }
        0x01 => {
            // First Frame
            if p0.len() < 2 {
                return Err(FbError::Transport("truncated ISO-TP First Frame".into()));
            }
            let ff_dl_12 = (((p0[0] & 0x0F) as usize) << 8) | (p0[1] as usize);
            let (total_len, data_start) = if ff_dl_12 != 0 {
                (ff_dl_12, 2usize)
            } else {
                if p0.len() < 6 {
                    return Err(FbError::Transport(
                        "truncated ISO-TP 32-bit First Frame".into(),
                    ));
                }
                let len32 = u32::from_be_bytes([p0[2], p0[3], p0[4], p0[5]]) as usize;
                (len32, 6usize)
            };
            if total_len == 0 {
                return Err(FbError::Transport("ISO-TP FF declared zero length".into()));
            }
            let mut out = Vec::with_capacity(total_len);
            let first_chunk = &p0[data_start..];
            let take = first_chunk.len().min(total_len);
            out.extend_from_slice(&first_chunk[..take]);

            let mut expected_sn: u8 = 1;
            for cf in matching.iter().skip(1) {
                if out.len() >= total_len {
                    break;
                }
                let cp = cf.payload();
                if cp.is_empty() || (cp[0] >> 4) != 0x02 {
                    return Err(FbError::Transport(format!(
                        "expected ISO-TP Consecutive Frame, got PCI 0x{:02X}",
                        cp.first().copied().unwrap_or(0)
                    )));
                }
                let sn = cp[0] & 0x0F;
                if sn != expected_sn {
                    return Err(FbError::Transport(format!(
                        "ISO-TP CF sequence error: expected SN {expected_sn}, got {sn}"
                    )));
                }
                let rem = total_len - out.len();
                let take = (cp.len() - 1).min(rem);
                out.extend_from_slice(&cp[1..1 + take]);
                expected_sn = (expected_sn + 1) & 0x0F;
            }
            if out.len() != total_len {
                return Err(FbError::Transport(format!(
                    "incomplete ISO-TP reassembly: got {} of {total_len} bytes",
                    out.len()
                )));
            }
            Ok(out)
        }
        other => Err(FbError::Transport(format!(
            "unexpected initial ISO-TP PCI nibble 0x{other:X}"
        ))),
    }
}

/// Abstract diagnostic transport carrying raw UDS PDUs and recording exchange & wire history.
pub trait DiagTransport {
    fn tx_id(&self) -> u32;
    fn rx_id(&self) -> u32;
    fn now_ns(&self) -> u64;
    fn advance_time_ns(&mut self, delta_ns: u64);
    fn send_raw(&mut self, request: &[u8]) -> FbResult<Option<Vec<u8>>>;
    fn exchanges(&self) -> &[DiagExchange];
    fn wire_frames(&self) -> &[BusFrame] {
        &[]
    }
    fn database(&self) -> Option<&DiagnosticDatabase> {
        None
    }
}

fn record_exchange(
    exchanges: &mut Vec<DiagExchange>,
    timestamp_ns: u64,
    tx_id: u32,
    rx_id: u32,
    request: &[u8],
    response: Option<&[u8]>,
    db: Option<&DiagnosticDatabase>,
) {
    let req_sid = request.first().copied().unwrap_or(0);
    let (positive, nrc, summary) = match response {
        None => (
            true,
            None,
            format!("{} -> <suppressed/no response>", describe_pdu(request, db)),
        ),
        Some(rsp) if rsp.first() == Some(&sid::NEGATIVE_RESPONSE) && rsp.len() >= 3 => {
            let code = UdsNrc::from_u8(rsp[2]);
            (
                false,
                code,
                format!("{} -> {}", describe_pdu(request, db), describe_pdu(rsp, db)),
            )
        }
        Some(rsp) => (
            true,
            None,
            format!("{} -> {}", describe_pdu(request, db), describe_pdu(rsp, db)),
        ),
    };
    exchanges.push(DiagExchange {
        timestamp_ns,
        tx_id,
        rx_id,
        request: request.to_vec(),
        response: response.map(|r| r.to_vec()).unwrap_or_default(),
        service_name: service_name(req_sid).to_string(),
        positive,
        nrc,
        summary,
    });
}

/// Direct in-memory UDS transport connected to a `VirtualEcu` (zero framing overhead).
pub struct DirectEcuTransport {
    pub ecu: VirtualEcu,
    now_ns: u64,
    step_ns: u64,
    exchanges: Vec<DiagExchange>,
}

impl DirectEcuTransport {
    pub fn new(ecu: VirtualEcu) -> Self {
        Self {
            ecu,
            now_ns: 0,
            step_ns: 1_000_000, // 1 ms per exchange
            exchanges: Vec::new(),
        }
    }

    pub fn clear_history(&mut self) {
        self.exchanges.clear();
    }
}

impl DiagTransport for DirectEcuTransport {
    fn tx_id(&self) -> u32 {
        self.ecu.db.tx_id
    }

    fn rx_id(&self) -> u32 {
        self.ecu.db.rx_id
    }

    fn now_ns(&self) -> u64 {
        self.now_ns
    }

    fn advance_time_ns(&mut self, delta_ns: u64) {
        self.now_ns = self.now_ns.saturating_add(delta_ns);
        self.ecu.tick(self.now_ns);
    }

    fn send_raw(&mut self, request: &[u8]) -> FbResult<Option<Vec<u8>>> {
        let ts = self.now_ns;
        let rsp = self.ecu.process_request(request, ts);
        record_exchange(
            &mut self.exchanges,
            ts,
            self.ecu.db.tx_id,
            self.ecu.db.rx_id,
            request,
            rsp.as_deref(),
            Some(&self.ecu.db),
        );
        self.now_ns = self.now_ns.saturating_add(self.step_ns);
        Ok(rsp)
    }

    fn exchanges(&self) -> &[DiagExchange] {
        &self.exchanges
    }

    fn database(&self) -> Option<&DiagnosticDatabase> {
        Some(&self.ecu.db)
    }
}

/// Full ISO 15765-2 CAN / CAN-FD wire-frame transport bridge to a `VirtualEcu`.
///
/// Every UDS request and response is genuinely segmented into SF/FF/FC/CF `BusFrame`s,
/// transmitted on `tx_id` / `rx_id`, reassembled from the wire frames on both ends,
/// and recorded into `wire_frames` for trace export and inspection.
pub struct IsoTpEcuTransport {
    pub ecu: VirtualEcu,
    pub config: IsoTpConfig,
    now_ns: u64,
    exchanges: Vec<DiagExchange>,
    wire_frames: Vec<BusFrame>,
}

impl IsoTpEcuTransport {
    pub fn new(ecu: VirtualEcu, config: IsoTpConfig) -> Self {
        Self {
            ecu,
            config,
            now_ns: 0,
            exchanges: Vec::new(),
            wire_frames: Vec::new(),
        }
    }

    pub fn classic_can(ecu: VirtualEcu) -> Self {
        Self::new(ecu, IsoTpConfig::classic_can())
    }

    pub fn can_fd(ecu: VirtualEcu) -> Self {
        Self::new(ecu, IsoTpConfig::can_fd())
    }

    /// Export all captured ISO-TP CAN / CAN-FD frames as a `fb_core::TraceLog`.
    pub fn to_trace_log(&self) -> TraceLog {
        let fmt = if self.config.can_fd {
            "fb-diag-isotp-canfd"
        } else {
            "fb-diag-isotp-can"
        };
        TraceLog::from_frames(fmt, self.wire_frames.clone())
    }

    /// Transmit a PDU on `data_id` with simulated Flow Control responses on `fc_id`,
    /// returning the reassembled PDU from the wire frames.
    fn wire_roundtrip_pdu(
        &mut self,
        data_id: u32,
        fc_id: u32,
        pdu: &[u8],
        data_dir: FrameDir,
        fc_dir: FrameDir,
    ) -> FbResult<Vec<u8>> {
        let data_frames = frame_uds_request(data_id, pdu, &self.config, self.now_ns, data_dir)?;
        let mut bus_segment = Vec::with_capacity(data_frames.len() + 8);
        let bs = self.config.block_size as usize;

        let mut iter = data_frames.into_iter().peekable();
        if let Some(mut first) = iter.next() {
            first.timestamp_ns = self.now_ns;
            bus_segment.push(first);
            self.now_ns = self.now_ns.saturating_add(self.config.frame_step_ns);

            if iter.peek().is_some() {
                // Multi-frame: receiver emits Flow Control (CTS) after First Frame
                let fc = make_flow_control_frame(
                    fc_id,
                    0x00,
                    self.config.block_size,
                    self.config.st_min,
                    &self.config,
                    self.now_ns,
                    fc_dir,
                );
                bus_segment.push(fc);
                self.now_ns = self.now_ns.saturating_add(self.config.frame_step_ns);

                let mut sent_in_block = 0usize;
                while let Some(mut cf) = iter.next() {
                    cf.timestamp_ns = self.now_ns;
                    bus_segment.push(cf);
                    self.now_ns = self.now_ns.saturating_add(self.config.frame_step_ns);
                    sent_in_block += 1;
                    if bs > 0 && sent_in_block == bs && iter.peek().is_some() {
                        let fc = make_flow_control_frame(
                            fc_id,
                            0x00,
                            self.config.block_size,
                            self.config.st_min,
                            &self.config,
                            self.now_ns,
                            fc_dir,
                        );
                        bus_segment.push(fc);
                        self.now_ns = self.now_ns.saturating_add(self.config.frame_step_ns);
                        sent_in_block = 0;
                    }
                }
            }
        }

        let reassembled = reassemble_uds_frames(&bus_segment, data_id)?;
        self.wire_frames.extend(bus_segment);
        Ok(reassembled)
    }
}

impl DiagTransport for IsoTpEcuTransport {
    fn tx_id(&self) -> u32 {
        self.ecu.db.tx_id
    }

    fn rx_id(&self) -> u32 {
        self.ecu.db.rx_id
    }

    fn now_ns(&self) -> u64 {
        self.now_ns
    }

    fn advance_time_ns(&mut self, delta_ns: u64) {
        self.now_ns = self.now_ns.saturating_add(delta_ns);
        self.ecu.tick(self.now_ns);
    }

    fn send_raw(&mut self, request: &[u8]) -> FbResult<Option<Vec<u8>>> {
        let start_ts = self.now_ns;
        let tx = self.ecu.db.tx_id;
        let rx = self.ecu.db.rx_id;

        // 1. Segment & reassemble Tester -> ECU over CAN/CAN-FD ISO-TP
        let ecu_rx_pdu = if request.is_empty() {
            Vec::new()
        } else {
            self.wire_roundtrip_pdu(tx, rx, request, FrameDir::Tx, FrameDir::Rx)?
        };

        // 2. Process on Virtual ECU
        let ecu_rsp = self.ecu.process_request(&ecu_rx_pdu, self.now_ns);

        // 3. Segment & reassemble ECU -> Tester over CAN/CAN-FD ISO-TP
        let client_rx_pdu = match ecu_rsp {
            None => None,
            Some(ref rsp_bytes) => {
                let wire_rsp =
                    self.wire_roundtrip_pdu(rx, tx, rsp_bytes, FrameDir::Rx, FrameDir::Tx)?;
                Some(wire_rsp)
            }
        };

        record_exchange(
            &mut self.exchanges,
            start_ts,
            tx,
            rx,
            request,
            client_rx_pdu.as_deref(),
            Some(&self.ecu.db),
        );
        Ok(client_rx_pdu)
    }

    fn exchanges(&self) -> &[DiagExchange] {
        &self.exchanges
    }

    fn wire_frames(&self) -> &[BusFrame] {
        &self.wire_frames
    }

    fn database(&self) -> Option<&DiagnosticDatabase> {
        Some(&self.ecu.db)
    }
}

/// Summary report returned by `UdsClient::flash_firmware`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashReport {
    pub address: u32,
    pub bytes_flashed: usize,
    pub blocks_transferred: usize,
    pub block_size_used: usize,
    /// Number of times the 8-bit `blockSequenceCounter` wrapped from `255` to `0`.
    pub bsc_rollovers: usize,
    pub crc32: u32,
    pub wire_frames_used: usize,
    pub sw_version_after: Option<String>,
}

/// High-level ergonomic ISO 14229-1 UDS Client operating over any `DiagTransport`.
pub struct UdsClient<T: DiagTransport> {
    pub transport: T,
}

impl<T: DiagTransport> UdsClient<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn send_raw(&mut self, bytes: &[u8]) -> FbResult<Option<Vec<u8>>> {
        self.transport.send_raw(bytes)
    }

    pub fn send_request(&mut self, req: &UdsRequest) -> FbResult<Option<UdsResponse>> {
        let raw_req = req.encode();
        match self.transport.send_raw(&raw_req)? {
            None => Ok(None),
            Some(raw_rsp) => Ok(Some(UdsResponse::decode(&raw_rsp)?)),
        }
    }

    fn expect_response(&mut self, req: &UdsRequest) -> FbResult<UdsResponse> {
        match self.send_request(req)? {
            Some(UdsResponse::NegativeResponse { request_sid, nrc }) => {
                Err(FbError::Diagnostic(format!(
                    "UDS NRC 0x{:02X} ({}) for SID 0x{:02X} ({})",
                    nrc.code(),
                    nrc.name(),
                    request_sid,
                    service_name(request_sid)
                )))
            }
            Some(rsp) => Ok(rsp),
            None => Err(FbError::Diagnostic(format!(
                "no response received for SID 0x{:02X}",
                req.sid()
            ))),
        }
    }

    pub fn change_session(&mut self, session: UdsSession) -> FbResult<SessionTimings> {
        let req = UdsRequest::DiagnosticSessionControl {
            session,
            suppress_pos_rsp: false,
        };
        match self.expect_response(&req)? {
            UdsResponse::DiagnosticSessionControl { timings, .. } => Ok(timings),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to DiagnosticSessionControl: {other:?}"
            ))),
        }
    }

    pub fn change_session_suppressed(&mut self, session: UdsSession) -> FbResult<()> {
        let req = UdsRequest::DiagnosticSessionControl {
            session,
            suppress_pos_rsp: true,
        };
        match self.send_request(&req)? {
            None => Ok(()),
            Some(UdsResponse::NegativeResponse { request_sid, nrc }) => {
                Err(FbError::Diagnostic(format!(
                    "UDS NRC 0x{:02X} ({}) for suppressed SID 0x{:02X}",
                    nrc.code(),
                    nrc.name(),
                    request_sid
                )))
            }
            Some(other) => Err(FbError::Diagnostic(format!(
                "expected suppressed response, got {other:?}"
            ))),
        }
    }

    pub fn ecu_reset(&mut self, reset_type: ResetType) -> FbResult<Option<u8>> {
        let req = UdsRequest::EcuReset {
            reset_type,
            suppress_pos_rsp: false,
        };
        match self.expect_response(&req)? {
            UdsResponse::EcuReset {
                power_down_time, ..
            } => Ok(power_down_time),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to ECUReset: {other:?}"
            ))),
        }
    }

    pub fn tester_present(&mut self, suppress_pos_rsp: bool) -> FbResult<()> {
        let req = UdsRequest::TesterPresent { suppress_pos_rsp };
        match self.send_request(&req)? {
            None if suppress_pos_rsp => Ok(()),
            Some(UdsResponse::TesterPresent) if !suppress_pos_rsp => Ok(()),
            Some(UdsResponse::NegativeResponse { nrc, .. }) => Err(FbError::Diagnostic(format!(
                "TesterPresent failed: NRC 0x{:02X} ({})",
                nrc.code(),
                nrc.name()
            ))),
            other => Err(FbError::Diagnostic(format!(
                "unexpected TesterPresent response: {other:?}"
            ))),
        }
    }

    /// Perform full ISO 14229-1 SecurityAccess (`0x27`) handshake for odd `level` (e.g. `1`, `3`, `5`).
    /// Honors the ISO 14229-1 §9.4.2 all-zero seed rule (returns `Ok(())` without sending a key).
    pub fn security_unlock(&mut self, level: u8, algo: &dyn SecurityAlgo) -> FbResult<()> {
        if level == 0 || level.is_multiple_of(2) {
            return Err(FbError::Diagnostic(format!(
                "security_unlock requires an odd seed level (1, 3, 5, ...), got {level}"
            )));
        }
        let seed_req = UdsRequest::SecurityAccessRequestSeed {
            level,
            data_record: Vec::new(),
            suppress_pos_rsp: false,
        };
        let seed = match self.expect_response(&seed_req)? {
            UdsResponse::SecurityAccessSeed { seed, .. } => seed,
            other => {
                return Err(FbError::Diagnostic(format!(
                    "unexpected response to requestSeed: {other:?}"
                )));
            }
        };
        // ISO 14229-1 §9.4.2: all-zero seed means level is already unlocked.
        if !seed.is_empty() && seed.iter().all(|&b| b == 0) {
            return Ok(());
        }
        let key = algo.compute_key(level, &seed);
        let key_req = UdsRequest::SecurityAccessSendKey {
            level: level + 1,
            key,
            suppress_pos_rsp: false,
        };
        match self.expect_response(&key_req)? {
            UdsResponse::SecurityAccessKeyAccepted { .. } => Ok(()),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to sendKey: {other:?}"
            ))),
        }
    }

    pub fn read_did(&mut self, did: u16) -> FbResult<Vec<u8>> {
        let req = UdsRequest::ReadDataByIdentifier { dids: vec![did] };
        match self.expect_response(&req)? {
            UdsResponse::ReadDataByIdentifier { records } => {
                if records.len() < 2 {
                    return Err(FbError::Diagnostic(
                        "0x62 response missing DID header".into(),
                    ));
                }
                let wire_did = u16::from_be_bytes([records[0], records[1]]);
                if wire_did != did {
                    return Err(FbError::Diagnostic(format!(
                        "0x62 DID mismatch: expected 0x{did:04X}, got 0x{wire_did:04X}"
                    )));
                }
                Ok(records[2..].to_vec())
            }
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to ReadDataByIdentifier: {other:?}"
            ))),
        }
    }

    pub fn read_dids_raw(&mut self, dids: &[u16]) -> FbResult<Vec<u8>> {
        let req = UdsRequest::ReadDataByIdentifier {
            dids: dids.to_vec(),
        };
        match self.expect_response(&req)? {
            UdsResponse::ReadDataByIdentifier { records } => Ok(records),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to multi-DID ReadDataByIdentifier: {other:?}"
            ))),
        }
    }

    pub fn read_did_decoded(
        &mut self,
        did: u16,
        db: &DiagnosticDatabase,
    ) -> FbResult<(DidValue, String)> {
        let raw = self.read_did(did)?;
        let def = db
            .dids
            .get(&did)
            .ok_or_else(|| FbError::NotFound(format!("DID 0x{did:04X} not in database")))?;
        let val = decode_did_value(&def.data_type, &raw)?;
        let formatted = val.format_with_unit(&def.unit);
        Ok((val, formatted))
    }

    pub fn write_did(&mut self, did: u16, data: &[u8]) -> FbResult<()> {
        let req = UdsRequest::WriteDataByIdentifier {
            did,
            data: data.to_vec(),
        };
        match self.expect_response(&req)? {
            UdsResponse::WriteDataByIdentifier { did: ack } if ack == did => Ok(()),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to WriteDataByIdentifier: {other:?}"
            ))),
        }
    }

    pub fn read_memory(&mut self, address: u32, size: u32) -> FbResult<Vec<u8>> {
        let alfid = Alfid::U32_U32;
        let req = UdsRequest::ReadMemoryByAddress {
            alfid,
            address,
            size,
        };
        match self.expect_response(&req)? {
            UdsResponse::ReadMemoryByAddress { data } => Ok(data),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to ReadMemoryByAddress: {other:?}"
            ))),
        }
    }

    pub fn write_memory(&mut self, address: u32, data: &[u8]) -> FbResult<()> {
        let alfid = Alfid::U32_U32;
        let req = UdsRequest::WriteMemoryByAddress {
            alfid,
            address,
            size: data.len() as u32,
            data: data.to_vec(),
        };
        match self.expect_response(&req)? {
            UdsResponse::WriteMemoryByAddress { .. } => Ok(()),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to WriteMemoryByAddress: {other:?}"
            ))),
        }
    }

    pub fn read_dtcs(&mut self, status_mask: u8) -> FbResult<Vec<DtcRecord>> {
        let req = UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportByStatusMask { status_mask },
            suppress_pos_rsp: false,
        };
        match self.expect_response(&req)? {
            UdsResponse::ReadDtcInformation(ReadDtcResponse::ByStatusMask { dtcs, .. }) => Ok(dtcs),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to ReadDTCByStatusMask: {other:?}"
            ))),
        }
    }

    pub fn read_dtc_count(&mut self, status_mask: u8) -> FbResult<u16> {
        let req = UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportNumberByStatusMask { status_mask },
            suppress_pos_rsp: false,
        };
        match self.expect_response(&req)? {
            UdsResponse::ReadDtcInformation(ReadDtcResponse::NumberByStatusMask {
                count, ..
            }) => Ok(count),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to ReadNumberOfDTCByStatusMask: {other:?}"
            ))),
        }
    }

    pub fn read_supported_dtcs(&mut self) -> FbResult<Vec<DtcRecord>> {
        let req = UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportSupportedDtcs,
            suppress_pos_rsp: false,
        };
        match self.expect_response(&req)? {
            UdsResponse::ReadDtcInformation(ReadDtcResponse::SupportedDtcs { dtcs, .. }) => {
                Ok(dtcs)
            }
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to ReadSupportedDTCs: {other:?}"
            ))),
        }
    }

    pub fn read_dtc_snapshot_raw(&mut self, dtc: u32, record_number: u8) -> FbResult<Vec<u8>> {
        let req = UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportSnapshotByDtcNumber { dtc, record_number },
            suppress_pos_rsp: false,
        };
        match self.expect_response(&req)? {
            UdsResponse::ReadDtcInformation(ReadDtcResponse::SnapshotByDtcNumber {
                raw_records,
                ..
            }) => Ok(raw_records),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to ReadDTCSnapshot: {other:?}"
            ))),
        }
    }

    pub fn read_dtc_ext_data(
        &mut self,
        dtc: u32,
        record_number: u8,
    ) -> FbResult<Vec<DtcExtDataRecord>> {
        let req = UdsRequest::ReadDtcInformation {
            request: ReadDtcRequest::ReportExtDataByDtcNumber { dtc, record_number },
            suppress_pos_rsp: false,
        };
        match self.expect_response(&req)? {
            UdsResponse::ReadDtcInformation(ReadDtcResponse::ExtDataByDtcNumber {
                records,
                ..
            }) => Ok(records),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to ReadDTCExtData: {other:?}"
            ))),
        }
    }

    pub fn clear_dtcs(&mut self, group_of_dtc: u32) -> FbResult<()> {
        let req = UdsRequest::ClearDiagnosticInformation { group_of_dtc };
        match self.expect_response(&req)? {
            UdsResponse::ClearDiagnosticInformation => Ok(()),
            other => Err(FbError::Diagnostic(format!(
                "unexpected response to ClearDiagnosticInformation: {other:?}"
            ))),
        }
    }

    pub fn control_dtc_setting(
        &mut self,
        setting_type: DtcSettingType,
        suppress_pos_rsp: bool,
    ) -> FbResult<()> {
        let req = UdsRequest::ControlDtcSetting {
            setting_type,
            option_record: Vec::new(),
            suppress_pos_rsp,
        };
        match self.send_request(&req)? {
            None if suppress_pos_rsp => Ok(()),
            Some(UdsResponse::ControlDtcSetting { .. }) if !suppress_pos_rsp => Ok(()),
            Some(UdsResponse::NegativeResponse { nrc, .. }) => Err(FbError::Diagnostic(format!(
                "ControlDTCSetting failed: NRC 0x{:02X} ({})",
                nrc.code(),
                nrc.name()
            ))),
            other => Err(FbError::Diagnostic(format!(
                "unexpected ControlDTCSetting response: {other:?}"
            ))),
        }
    }

    pub fn communication_control(
        &mut self,
        control_type: CommControlType,
        comm_type: u8,
        suppress_pos_rsp: bool,
    ) -> FbResult<()> {
        let req = UdsRequest::CommunicationControl {
            control_type,
            comm_type,
            suppress_pos_rsp,
        };
        match self.send_request(&req)? {
            None if suppress_pos_rsp => Ok(()),
            Some(UdsResponse::CommunicationControl { .. }) if !suppress_pos_rsp => Ok(()),
            Some(UdsResponse::NegativeResponse { nrc, .. }) => Err(FbError::Diagnostic(format!(
                "CommunicationControl failed: NRC 0x{:02X} ({})",
                nrc.code(),
                nrc.name()
            ))),
            other => Err(FbError::Diagnostic(format!(
                "unexpected CommunicationControl response: {other:?}"
            ))),
        }
    }

    pub fn start_routine(&mut self, routine_id: u16, option_record: &[u8]) -> FbResult<Vec<u8>> {
        self.routine_control(RoutineControlType::Start, routine_id, option_record)
    }

    pub fn stop_routine(&mut self, routine_id: u16, option_record: &[u8]) -> FbResult<Vec<u8>> {
        self.routine_control(RoutineControlType::Stop, routine_id, option_record)
    }

    pub fn routine_results(&mut self, routine_id: u16) -> FbResult<Vec<u8>> {
        self.routine_control(RoutineControlType::RequestResults, routine_id, &[])
    }

    pub fn routine_control(
        &mut self,
        control_type: RoutineControlType,
        routine_id: u16,
        option_record: &[u8],
    ) -> FbResult<Vec<u8>> {
        let req = UdsRequest::RoutineControl {
            control_type,
            routine_id,
            option_record: option_record.to_vec(),
            suppress_pos_rsp: false,
        };
        match self.expect_response(&req)? {
            UdsResponse::RoutineControl { status_record, .. } => Ok(status_record),
            other => Err(FbError::Diagnostic(format!(
                "unexpected RoutineControl response: {other:?}"
            ))),
        }
    }

    pub fn io_control(
        &mut self,
        did: u16,
        control_param: IoControlParam,
        control_state: &[u8],
    ) -> FbResult<Vec<u8>> {
        let req = UdsRequest::InputOutputControlByIdentifier {
            did,
            control_param,
            control_state: control_state.to_vec(),
        };
        match self.expect_response(&req)? {
            UdsResponse::InputOutputControlByIdentifier { status_record, .. } => Ok(status_record),
            other => Err(FbError::Diagnostic(format!(
                "unexpected IOControl response: {other:?}"
            ))),
        }
    }

    pub fn request_download(&mut self, address: u32, size: u32) -> FbResult<u32> {
        let req = UdsRequest::RequestDownload {
            data_format_id: 0x00,
            alfid: Alfid::U32_U32,
            address,
            size,
        };
        match self.expect_response(&req)? {
            UdsResponse::RequestDownload {
                max_number_of_block_length,
            } => Ok(max_number_of_block_length),
            other => Err(FbError::Diagnostic(format!(
                "unexpected RequestDownload response: {other:?}"
            ))),
        }
    }

    pub fn transfer_data(&mut self, bsc: u8, data: &[u8]) -> FbResult<Vec<u8>> {
        let req = UdsRequest::TransferData {
            block_sequence_counter: bsc,
            data: data.to_vec(),
        };
        match self.expect_response(&req)? {
            UdsResponse::TransferData {
                block_sequence_counter,
                param_record,
            } => {
                if block_sequence_counter != bsc {
                    return Err(FbError::Diagnostic(format!(
                        "TransferData BSC echo mismatch: sent {bsc}, got {block_sequence_counter}"
                    )));
                }
                Ok(param_record)
            }
            other => Err(FbError::Diagnostic(format!(
                "unexpected TransferData response: {other:?}"
            ))),
        }
    }

    pub fn request_transfer_exit(&mut self, param_record: &[u8]) -> FbResult<Vec<u8>> {
        let req = UdsRequest::RequestTransferExit {
            param_record: param_record.to_vec(),
        };
        match self.expect_response(&req)? {
            UdsResponse::RequestTransferExit { param_record } => Ok(param_record),
            other => Err(FbError::Diagnostic(format!(
                "unexpected RequestTransferExit response: {other:?}"
            ))),
        }
    }

    /// Execute a full ISO 14229-1 ECU firmware flash sequence:
    /// 1. ExtendedSession -> ControlDTCSetting(Off) -> CommControl(DisableRxAndTx)
    /// 2. ProgrammingSession -> SecurityAccess unlock
    /// 3. EraseMemory routine (`0xFF00`)
    /// 4. RequestDownload (`0x34`)
    /// 5. Chunked TransferData (`0x36`) with exact `blockSequenceCounter` (`1..=255 -> 0 -> 1...`)
    /// 6. RequestTransferExit (`0x37`) with IEEE CRC-32 verification
    /// 7. CheckProgrammingDependencies (`0xFF01`)
    /// 8. Hard ECUReset (`0x11 0x01`) + post-reset SW Version DID (`0xF195`) readback
    pub fn flash_firmware(
        &mut self,
        address: u32,
        image: &[u8],
        requested_block_size: usize,
        security_level: u8,
        algo: &dyn SecurityAlgo,
    ) -> FbResult<FlashReport> {
        if image.is_empty() {
            return Err(FbError::Diagnostic(
                "cannot flash empty firmware image".into(),
            ));
        }
        let frames_before = self.transport.wire_frames().len();

        // Pre-programming preparation
        self.change_session(UdsSession::Extended)?;
        self.control_dtc_setting(DtcSettingType::Off, false)?;
        self.communication_control(CommControlType::DisableRxAndTx, 0x01, false)?;

        // Enter Programming session & unlock security
        self.change_session(UdsSession::Programming)?;
        self.security_unlock(security_level, algo)?;

        // Erase flash region
        let mut erase_opt = Vec::with_capacity(8);
        erase_opt.extend_from_slice(&address.to_be_bytes());
        erase_opt.extend_from_slice(&(image.len() as u32).to_be_bytes());
        self.start_routine(routine::ERASE_MEMORY, &erase_opt)?;

        // RequestDownload
        let ecu_mbl = self.request_download(address, image.len() as u32)? as usize;
        let ecu_max_payload = ecu_mbl.saturating_sub(2).max(1);
        let chunk_size = if requested_block_size == 0 {
            ecu_max_payload
        } else {
            requested_block_size.min(ecu_max_payload)
        };

        // Chunked TransferData with 1..=255 -> 0 rollover
        let mut bsc: u8 = 1;
        let mut blocks_transferred = 0usize;
        let mut bsc_rollovers = 0usize;
        for chunk in image.chunks(chunk_size) {
            self.transfer_data(bsc, chunk)?;
            blocks_transferred += 1;
            let next_bsc = bsc.wrapping_add(1);
            if bsc == 255 && next_bsc == 0 {
                bsc_rollovers += 1;
            }
            bsc = next_bsc;
        }

        // RequestTransferExit + CRC-32 verification
        let crc = crc32_ieee(image);
        let exit_param = self.request_transfer_exit(&crc.to_be_bytes())?;
        if exit_param.len() >= 4 {
            let ecu_crc =
                u32::from_be_bytes([exit_param[0], exit_param[1], exit_param[2], exit_param[3]]);
            if ecu_crc != crc {
                return Err(FbError::Diagnostic(format!(
                    "flash CRC-32 mismatch: expected 0x{crc:08X}, ECU returned 0x{ecu_crc:08X}"
                )));
            }
        }

        // Check programming dependencies
        self.start_routine(routine::CHECK_PROGRAMMING_DEPENDENCIES, &[])?;

        // Hard ECU Reset to activate new application
        self.ecu_reset(ResetType::Hard)?;

        // Post-reset readback of SW version DID (0xF195) if supported
        let sw_version_after = self.read_did(crate::ecu::did::SW_VERSION).ok().map(|b| {
            String::from_utf8_lossy(&b)
                .trim_end_matches('\0')
                .to_string()
        });

        let frames_after = self.transport.wire_frames().len();

        Ok(FlashReport {
            address,
            bytes_flashed: image.len(),
            blocks_transferred,
            block_size_used: chunk_size,
            bsc_rollovers,
            crc32: crc,
            wire_frames_used: frames_after.saturating_sub(frames_before),
            sw_version_after,
        })
    }
}
