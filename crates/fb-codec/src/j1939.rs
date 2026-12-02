//! SAE J1939-21 Protocol, Multi-Packet Transport (BAM & CMDT), and SAE J1939-73 DM1/DM2 DTC Codec.

use fb_core::{BusFrame, FbError, FbResult, FrameDir};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const PGN_TP_CM: u32 = 0x00EC00; // 60416
pub const PGN_TP_DT: u32 = 0x00EB00; // 60160
pub const PGN_DM1: u32 = 0x00FECA; // 65226 (Active Diagnostic Trouble Codes)
pub const PGN_DM2: u32 = 0x00FECB; // 65227 (Previously Active Diagnostic Trouble Codes)
pub const GLOBAL_ADDRESS: u8 = 0xFF;
pub const MAX_J1939_TP_SIZE: usize = 1785; // 255 packets * 7 bytes

pub const TP_CM_RTS: u8 = 16;
pub const TP_CM_CTS: u8 = 17;
pub const TP_CM_EOM_ACK: u8 = 19;
pub const TP_CM_BAM: u8 = 32;
pub const TP_CM_ABORT: u8 = 255;

/// Default SAE J1939-21 transport timeouts in nanoseconds.
pub const J1939_T1_NS: u64 = 750_000_000; // 750 ms between DT packets
pub const J1939_T2_NS: u64 = 1_250_000_000; // 1250 ms after CTS waiting for DT
pub const J1939_T3_NS: u64 = 1_250_000_000; // 1250 ms waiting for CTS/EOM_ACK

/// Decomposed 29-bit SAE J1939 CAN identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct J1939Id {
    pub priority: u8,
    pub edp: bool,
    pub dp: bool,
    pub pf: u8,
    pub ps: u8,
    pub sa: u8,
}

impl J1939Id {
    /// Decompose a 29-bit CAN arbitration ID into J1939 fields.
    #[inline]
    pub const fn from_can_id(id: u32) -> Self {
        Self {
            priority: ((id >> 26) & 0x07) as u8,
            edp: ((id >> 25) & 1) != 0,
            dp: ((id >> 24) & 1) != 0,
            pf: ((id >> 16) & 0xFF) as u8,
            ps: ((id >> 8) & 0xFF) as u8,
            sa: (id & 0xFF) as u8,
        }
    }

    /// Compose a 29-bit CAN arbitration ID from J1939 fields.
    #[inline]
    pub const fn to_can_id(&self) -> u32 {
        (((self.priority & 0x07) as u32) << 26)
            | ((self.edp as u32) << 25)
            | ((self.dp as u32) << 24)
            | ((self.pf as u32) << 16)
            | ((self.ps as u32) << 8)
            | (self.sa as u32)
    }

    /// True if PDU1 format (`PF < 240`, peer-to-peer with Destination Address in `PS`).
    #[inline]
    pub const fn is_pdu1(&self) -> bool {
        self.pf < 240
    }

    /// True if PDU2 format (`PF >= 240`, broadcast with Group Extension in `PS`).
    #[inline]
    pub const fn is_pdu2(&self) -> bool {
        self.pf >= 240
    }

    /// Parameter Group Number (18-bit). For PDU1, low byte (`PS`) is masked to 0.
    #[inline]
    pub const fn pgn(&self) -> u32 {
        let base = ((self.edp as u32) << 17) | ((self.dp as u32) << 16) | ((self.pf as u32) << 8);
        if self.is_pdu1() {
            base
        } else {
            base | (self.ps as u32)
        }
    }

    /// Destination Address for PDU1 frames (`None` for PDU2 broadcast frames).
    #[inline]
    pub const fn da(&self) -> Option<u8> {
        if self.is_pdu1() { Some(self.ps) } else { None }
    }

    /// Construct a `J1939Id` from priority, 18-bit PGN, source address, and optional destination address.
    /// For PDU1 PGNs (`PF < 240`), `da` populates `PS` (defaulting to `0xFF` global if `None`).
    #[inline]
    pub const fn from_pgn(priority: u8, pgn: u32, sa: u8, da: Option<u8>) -> Self {
        let edp = ((pgn >> 17) & 1) != 0;
        let dp = ((pgn >> 16) & 1) != 0;
        let pf = ((pgn >> 8) & 0xFF) as u8;
        let ps = if pf < 240 {
            match da {
                Some(d) => d,
                None => GLOBAL_ADDRESS,
            }
        } else {
            (pgn & 0xFF) as u8
        };
        Self {
            priority: priority & 0x07,
            edp,
            dp,
            pf,
            ps,
            sa,
        }
    }
}

#[inline]
fn encode_pgn_le24(pgn: u32) -> [u8; 3] {
    [
        (pgn & 0xFF) as u8,
        ((pgn >> 8) & 0xFF) as u8,
        ((pgn >> 16) & 0xFF) as u8,
    ]
}

#[inline]
fn decode_pgn_le24(bytes: &[u8]) -> u32 {
    (bytes[0] as u32) | ((bytes[1] as u32) << 8) | ((bytes[2] as u32) << 16)
}

/// Transport mode of a reassembled J1939 message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum J1939TransportMode {
    Bam,
    Cmdt,
}

/// Events emitted by `J1939Transport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum J1939Event {
    /// Complete multi-packet PGN payload reassembled.
    MessageReceived {
        pgn: u32,
        sa: u8,
        da: u8,
        mode: J1939TransportMode,
        payload: Vec<u8>,
        timestamp_ns: u64,
    },
    /// Outbound transport frame (`TP.CM` or `TP.DT`) to send on CAN.
    TxFrame(BusFrame),
    /// Outbound CMDT transfer acknowledged by `TP.CM_EndOfMsgAck`.
    TxComplete {
        pgn: u32,
        sa: u8,
        da: u8,
        bytes_sent: usize,
        timestamp_ns: u64,
    },
    /// Transport session aborted (received `TP.Conn_Abort` or local timeout/protocol violation).
    Aborted {
        pgn: u32,
        sa: u8,
        da: u8,
        reason: u8,
    },
}

/// Encode a J1939 BAM (Broadcast Announce Message) sequence: 1 `TP.CM_BAM` frame + N `TP.DT` frames.
pub fn encode_bam(
    pgn: u32,
    sa: u8,
    priority: u8,
    payload: &[u8],
    start_ns: u64,
    packet_spacing_ns: u64,
    channel: u8,
) -> FbResult<Vec<BusFrame>> {
    if payload.len() < 9 || payload.len() > MAX_J1939_TP_SIZE {
        return Err(FbError::Transport(format!(
            "J1939 BAM payload length {} out of valid range 9..={}",
            payload.len(),
            MAX_J1939_TP_SIZE
        )));
    }
    let total_size = payload.len() as u16;
    let total_packets = payload.len().div_ceil(7) as u8;
    let pgn_bytes = encode_pgn_le24(pgn);

    let mut frames = Vec::with_capacity(1 + total_packets as usize);

    let cm_id = J1939Id::from_pgn(priority, PGN_TP_CM, sa, Some(GLOBAL_ADDRESS)).to_can_id();
    let cm_data = [
        TP_CM_BAM,
        (total_size & 0xFF) as u8,
        (total_size >> 8) as u8,
        total_packets,
        0xFF,
        pgn_bytes[0],
        pgn_bytes[1],
        pgn_bytes[2],
    ];
    let mut cm_frame = BusFrame::can_ext(start_ns, channel, cm_id, &cm_data);
    cm_frame.dir = FrameDir::Tx;
    frames.push(cm_frame);

    let dt_id = J1939Id::from_pgn(priority, PGN_TP_DT, sa, Some(GLOBAL_ADDRESS)).to_can_id();
    for seq in 1..=total_packets {
        let mut dt_data = [0xFFu8; 8];
        dt_data[0] = seq;
        let offset = ((seq as usize) - 1) * 7;
        let end = (offset + 7).min(payload.len());
        dt_data[1..1 + (end - offset)].copy_from_slice(&payload[offset..end]);
        let ts = start_ns.saturating_add((seq as u64).saturating_mul(packet_spacing_ns));
        let mut dt_frame = BusFrame::can_ext(ts, channel, dt_id, &dt_data);
        dt_frame.dir = FrameDir::Tx;
        frames.push(dt_frame);
    }

    Ok(frames)
}

#[derive(Debug, Clone)]
struct RxSession {
    pgn: u32,
    sa: u8,
    da: u8,
    mode: J1939TransportMode,
    total_size: usize,
    total_packets: u8,
    next_seq: u8,
    cts_remaining: u8,
    max_packets_per_cts: u8,
    buffer: Vec<u8>,
    deadline_ns: u64,
}

#[derive(Debug, Clone)]
struct CmdtTxSession {
    pgn: u32,
    sa: u8,
    da: u8,
    channel: u8,
    priority: u8,
    payload: Vec<u8>,
    total_packets: u8,
    deadline_ns: u64,
}

/// Stateful SAE J1939-21 Transport Engine supporting concurrent BAM and CMDT sessions.
#[derive(Debug, Clone)]
pub struct J1939Transport {
    /// Local node source address for CMDT responder/originator handling (`None` = passive sniffer).
    local_address: Option<u8>,
    /// Maximum packets requested per CTS burst when acting as CMDT responder.
    max_packets_per_cts: u8,
    /// Active RX sessions keyed by `(sa, da)`.
    rx_sessions: HashMap<(u8, u8), RxSession>,
    /// Active CMDT TX sessions keyed by `(sa, da)`.
    tx_sessions: HashMap<(u8, u8), CmdtTxSession>,
}

impl J1939Transport {
    /// Create a passive bus transport reassembler (decodes BAM and observed CMDT without emitting CTS/ACK).
    pub fn passive() -> Self {
        Self {
            local_address: None,
            max_packets_per_cts: 255,
            rx_sessions: HashMap::new(),
            tx_sessions: HashMap::new(),
        }
    }

    /// Create an active J1939 node at `local_address` capable of initiating and answering CMDT handshakes.
    pub fn node(local_address: u8, max_packets_per_cts: u8) -> Self {
        Self {
            local_address: Some(local_address),
            max_packets_per_cts: max_packets_per_cts.max(1),
            rx_sessions: HashMap::new(),
            tx_sessions: HashMap::new(),
        }
    }

    /// Start an active CMDT peer-to-peer multi-packet transmission by emitting `TP.CM_RTS`.
    pub fn start_cmdt_tx(
        &mut self,
        pgn: u32,
        da: u8,
        priority: u8,
        payload: &[u8],
        now_ns: u64,
        channel: u8,
    ) -> FbResult<BusFrame> {
        let sa = self.local_address.ok_or_else(|| {
            FbError::Transport("cannot start CMDT TX on a passive J1939Transport".into())
        })?;
        if da == GLOBAL_ADDRESS {
            return Err(FbError::Transport(
                "CMDT destination address cannot be global (0xFF); use encode_bam".into(),
            ));
        }
        if payload.len() < 9 || payload.len() > MAX_J1939_TP_SIZE {
            return Err(FbError::Transport(format!(
                "J1939 CMDT payload length {} out of valid range 9..={}",
                payload.len(),
                MAX_J1939_TP_SIZE
            )));
        }
        if self.tx_sessions.contains_key(&(sa, da)) {
            return Err(FbError::Transport(format!(
                "CMDT TX session already active for ({:#04X} -> {:#04X})",
                sa, da
            )));
        }

        let total_size = payload.len() as u16;
        let total_packets = payload.len().div_ceil(7) as u8;
        let pgn_bytes = encode_pgn_le24(pgn);
        let rts_id = J1939Id::from_pgn(priority, PGN_TP_CM, sa, Some(da)).to_can_id();
        let rts_data = [
            TP_CM_RTS,
            (total_size & 0xFF) as u8,
            (total_size >> 8) as u8,
            total_packets,
            self.max_packets_per_cts,
            pgn_bytes[0],
            pgn_bytes[1],
            pgn_bytes[2],
        ];
        let mut frame = BusFrame::can_ext(now_ns, channel, rts_id, &rts_data);
        frame.dir = FrameDir::Tx;

        self.tx_sessions.insert(
            (sa, da),
            CmdtTxSession {
                pgn,
                sa,
                da,
                channel,
                priority,
                payload: payload.to_vec(),
                total_packets,
                deadline_ns: now_ns.saturating_add(J1939_T3_NS),
            },
        );

        Ok(frame)
    }

    /// Process an inbound extended CAN frame and return any transport events.
    pub fn on_frame(&mut self, frame: &BusFrame, now_ns: u64) -> Vec<J1939Event> {
        let mut events = Vec::new();
        if !frame.extended || frame.rtr || frame.error_frame || frame.len < 8 {
            return events;
        }
        let jid = J1939Id::from_can_id(frame.id);
        let pgn = jid.pgn();
        let data = frame.payload();

        match pgn {
            PGN_TP_CM => self.handle_tp_cm(jid, data, frame.channel, now_ns, &mut events),
            PGN_TP_DT => self.handle_tp_dt(jid, data, frame.channel, now_ns, &mut events),
            _ => {}
        }

        events
    }

    /// Advance transport timers and abort any expired RX or TX sessions.
    pub fn poll(&mut self, now_ns: u64) -> Vec<J1939Event> {
        let mut events = Vec::new();

        let expired_rx: Vec<(u8, u8)> = self
            .rx_sessions
            .iter()
            .filter(|(_, s)| now_ns >= s.deadline_ns)
            .map(|(&k, _)| k)
            .collect();
        for key in expired_rx {
            if let Some(s) = self.rx_sessions.remove(&key) {
                events.push(J1939Event::Aborted {
                    pgn: s.pgn,
                    sa: s.sa,
                    da: s.da,
                    reason: 3, // J1939-21 timeout
                });
            }
        }

        let expired_tx: Vec<(u8, u8)> = self
            .tx_sessions
            .iter()
            .filter(|(_, s)| now_ns >= s.deadline_ns)
            .map(|(&k, _)| k)
            .collect();
        for key in expired_tx {
            if let Some(s) = self.tx_sessions.remove(&key) {
                events.push(J1939Event::Aborted {
                    pgn: s.pgn,
                    sa: s.sa,
                    da: s.da,
                    reason: 3,
                });
            }
        }

        events
    }

    fn handle_tp_cm(
        &mut self,
        jid: J1939Id,
        data: &[u8],
        channel: u8,
        now_ns: u64,
        events: &mut Vec<J1939Event>,
    ) {
        let control = data[0];
        let da = jid.da().unwrap_or(GLOBAL_ADDRESS);
        let target_pgn = decode_pgn_le24(&data[5..8]);

        match control {
            TP_CM_BAM => {
                if da != GLOBAL_ADDRESS {
                    return;
                }
                let total_size = u16::from_le_bytes([data[1], data[2]]) as usize;
                let total_packets = data[3];
                if !(9..=MAX_J1939_TP_SIZE).contains(&total_size)
                    || total_packets == 0
                    || (total_packets as usize) * 7 < total_size
                {
                    return;
                }
                self.rx_sessions.insert(
                    (jid.sa, GLOBAL_ADDRESS),
                    RxSession {
                        pgn: target_pgn,
                        sa: jid.sa,
                        da: GLOBAL_ADDRESS,
                        mode: J1939TransportMode::Bam,
                        total_size,
                        total_packets,
                        next_seq: 1,
                        cts_remaining: total_packets,
                        max_packets_per_cts: total_packets,
                        buffer: Vec::with_capacity(total_size),
                        deadline_ns: now_ns.saturating_add(J1939_T1_NS),
                    },
                );
            }
            TP_CM_RTS => {
                let total_size = u16::from_le_bytes([data[1], data[2]]) as usize;
                let total_packets = data[3];
                let rts_max = data[4].max(1);
                if !(9..=MAX_J1939_TP_SIZE).contains(&total_size)
                    || total_packets == 0
                    || (total_packets as usize) * 7 < total_size
                {
                    if self.local_address == Some(da) {
                        events.push(J1939Event::TxFrame(Self::make_abort_frame(
                            da, jid.sa, target_pgn, 2, now_ns, channel,
                        )));
                    }
                    return;
                }

                // If acting as an active node, only respond to RTS addressed to us
                if let Some(local) = self.local_address
                    && da != local
                {
                    return;
                }

                let burst = self.max_packets_per_cts.min(rts_max).min(total_packets);
                self.rx_sessions.insert(
                    (jid.sa, da),
                    RxSession {
                        pgn: target_pgn,
                        sa: jid.sa,
                        da,
                        mode: J1939TransportMode::Cmdt,
                        total_size,
                        total_packets,
                        next_seq: 1,
                        cts_remaining: burst,
                        max_packets_per_cts: burst,
                        buffer: Vec::with_capacity(total_size),
                        deadline_ns: now_ns.saturating_add(J1939_T2_NS),
                    },
                );

                if self.local_address == Some(da) {
                    let cts =
                        Self::make_cts_frame(da, jid.sa, burst, 1, target_pgn, now_ns, channel);
                    events.push(J1939Event::TxFrame(cts));
                }
            }
            TP_CM_CTS => {
                // CTS sent from responder (jid.sa) to originator (da)
                let Some(local) = self.local_address else {
                    return;
                };
                if da != local {
                    return;
                }
                let num_packets = data[1];
                let next_packet = data[2];

                let Some(sess) = self.tx_sessions.get_mut(&(local, jid.sa)) else {
                    return;
                };
                if sess.pgn != target_pgn {
                    return;
                }
                if num_packets == 0 {
                    // Connection hold: extend deadline
                    sess.deadline_ns = now_ns.saturating_add(J1939_T3_NS);
                    return;
                }
                if next_packet == 0 || next_packet > sess.total_packets {
                    let pgn = sess.pgn;
                    self.tx_sessions.remove(&(local, jid.sa));
                    events.push(J1939Event::TxFrame(Self::make_abort_frame(
                        local, jid.sa, pgn, 5, now_ns, channel,
                    )));
                    events.push(J1939Event::Aborted {
                        pgn,
                        sa: local,
                        da: jid.sa,
                        reason: 5,
                    });
                    return;
                }

                let dt_id =
                    J1939Id::from_pgn(sess.priority, PGN_TP_DT, sess.sa, Some(sess.da)).to_can_id();
                let mut seq = next_packet;
                let mut sent = 0u8;
                while sent < num_packets && seq <= sess.total_packets {
                    let mut dt = [0xFFu8; 8];
                    dt[0] = seq;
                    let start = ((seq as usize) - 1) * 7;
                    let end = (start + 7).min(sess.payload.len());
                    dt[1..1 + (end - start)].copy_from_slice(&sess.payload[start..end]);
                    let mut f = BusFrame::can_ext(now_ns, sess.channel, dt_id, &dt);
                    f.dir = FrameDir::Tx;
                    events.push(J1939Event::TxFrame(f));
                    seq = seq.saturating_add(1);
                    sent = sent.saturating_add(1);
                }
                sess.deadline_ns = now_ns.saturating_add(J1939_T3_NS);
            }
            TP_CM_EOM_ACK => {
                // EndOfMsgAck sent from responder (jid.sa) to originator (da)
                let Some(local) = self.local_address else {
                    return;
                };
                if da != local {
                    return;
                }
                if let Some(sess) = self.tx_sessions.remove(&(local, jid.sa)) {
                    events.push(J1939Event::TxComplete {
                        pgn: sess.pgn,
                        sa: sess.sa,
                        da: sess.da,
                        bytes_sent: sess.payload.len(),
                        timestamp_ns: now_ns,
                    });
                }
            }
            TP_CM_ABORT => {
                let reason = data[1];
                if self.rx_sessions.remove(&(jid.sa, da)).is_some()
                    || self.tx_sessions.remove(&(da, jid.sa)).is_some()
                {
                    events.push(J1939Event::Aborted {
                        pgn: target_pgn,
                        sa: jid.sa,
                        da,
                        reason,
                    });
                }
            }
            _ => {}
        }
    }

    fn handle_tp_dt(
        &mut self,
        jid: J1939Id,
        data: &[u8],
        channel: u8,
        now_ns: u64,
        events: &mut Vec<J1939Event>,
    ) {
        let da = jid.da().unwrap_or(GLOBAL_ADDRESS);
        let key = (jid.sa, da);
        let seq = data[0];

        let mut finished: Option<RxSession> = None;
        let mut need_next_cts: Option<(u8, u8, u8, u8, u32)> = None;
        let mut abort_info: Option<(u32, u8, u8, bool)> = None;

        if let Some(sess) = self.rx_sessions.get_mut(&key) {
            if seq != sess.next_seq {
                abort_info = Some((
                    sess.pgn,
                    sess.sa,
                    sess.da,
                    sess.mode == J1939TransportMode::Cmdt && self.local_address == Some(sess.da),
                ));
            } else {
                let remaining = sess.total_size - sess.buffer.len();
                let take = remaining.min(7);
                sess.buffer.extend_from_slice(&data[1..1 + take]);
                sess.next_seq = sess.next_seq.saturating_add(1);
                sess.deadline_ns = now_ns.saturating_add(J1939_T1_NS);

                if sess.buffer.len() >= sess.total_size {
                    // Completed!
                    finished = None; // extracted below
                } else if sess.mode == J1939TransportMode::Cmdt {
                    sess.cts_remaining = sess.cts_remaining.saturating_sub(1);
                    if sess.cts_remaining == 0 {
                        let packets_left = sess.total_packets.saturating_sub(sess.next_seq - 1);
                        let burst = sess.max_packets_per_cts.min(packets_left);
                        sess.cts_remaining = burst;
                        sess.deadline_ns = now_ns.saturating_add(J1939_T2_NS);
                        if self.local_address == Some(sess.da) {
                            need_next_cts =
                                Some((sess.da, sess.sa, burst, sess.next_seq, sess.pgn));
                        }
                    }
                }
            }
        } else {
            return;
        }

        if let Some((pgn, sa, da, send_abort)) = abort_info {
            self.rx_sessions.remove(&key);
            if send_abort {
                events.push(J1939Event::TxFrame(Self::make_abort_frame(
                    da, sa, pgn, 5, now_ns, channel,
                )));
            }
            events.push(J1939Event::Aborted {
                pgn,
                sa,
                da,
                reason: 5,
            });
            return;
        }

        if let Some(sess) = self.rx_sessions.get(&key)
            && sess.buffer.len() >= sess.total_size
        {
            finished = self.rx_sessions.remove(&key);
        }

        if let Some(done) = finished {
            if done.mode == J1939TransportMode::Cmdt && self.local_address == Some(done.da) {
                let eom = Self::make_eom_ack_frame(
                    done.da,
                    done.sa,
                    done.total_size as u16,
                    done.total_packets,
                    done.pgn,
                    now_ns,
                    channel,
                );
                events.push(J1939Event::TxFrame(eom));
            }
            events.push(J1939Event::MessageReceived {
                pgn: done.pgn,
                sa: done.sa,
                da: done.da,
                mode: done.mode,
                payload: done.buffer,
                timestamp_ns: now_ns,
            });
        } else if let Some((local, remote, burst, next_pkt, pgn)) = need_next_cts {
            events.push(J1939Event::TxFrame(Self::make_cts_frame(
                local, remote, burst, next_pkt, pgn, now_ns, channel,
            )));
        }
    }

    fn make_cts_frame(
        sa: u8,
        da: u8,
        num_packets: u8,
        next_packet: u8,
        pgn: u32,
        now_ns: u64,
        channel: u8,
    ) -> BusFrame {
        let pgn_b = encode_pgn_le24(pgn);
        let id = J1939Id::from_pgn(7, PGN_TP_CM, sa, Some(da)).to_can_id();
        let data = [
            TP_CM_CTS,
            num_packets,
            next_packet,
            0xFF,
            0xFF,
            pgn_b[0],
            pgn_b[1],
            pgn_b[2],
        ];
        let mut f = BusFrame::can_ext(now_ns, channel, id, &data);
        f.dir = FrameDir::Tx;
        f
    }

    fn make_eom_ack_frame(
        sa: u8,
        da: u8,
        total_size: u16,
        total_packets: u8,
        pgn: u32,
        now_ns: u64,
        channel: u8,
    ) -> BusFrame {
        let pgn_b = encode_pgn_le24(pgn);
        let id = J1939Id::from_pgn(7, PGN_TP_CM, sa, Some(da)).to_can_id();
        let data = [
            TP_CM_EOM_ACK,
            (total_size & 0xFF) as u8,
            (total_size >> 8) as u8,
            total_packets,
            0xFF,
            pgn_b[0],
            pgn_b[1],
            pgn_b[2],
        ];
        let mut f = BusFrame::can_ext(now_ns, channel, id, &data);
        f.dir = FrameDir::Tx;
        f
    }

    fn make_abort_frame(
        sa: u8,
        da: u8,
        pgn: u32,
        reason: u8,
        now_ns: u64,
        channel: u8,
    ) -> BusFrame {
        let pgn_b = encode_pgn_le24(pgn);
        let id = J1939Id::from_pgn(7, PGN_TP_CM, sa, Some(da)).to_can_id();
        let data = [
            TP_CM_ABORT,
            reason,
            0xFF,
            0xFF,
            0xFF,
            pgn_b[0],
            pgn_b[1],
            pgn_b[2],
        ];
        let mut f = BusFrame::can_ext(now_ns, channel, id, &data);
        f.dir = FrameDir::Tx;
        f
    }
}

/// Deterministic TX <-> RX J1939 CMDT round-trip helper returning `(wire_frames, reassembled_payload)`.
pub fn roundtrip_j1939_cmdt(
    pgn: u32,
    sa: u8,
    da: u8,
    max_packets_per_cts: u8,
    payload: &[u8],
) -> FbResult<(Vec<BusFrame>, Vec<u8>)> {
    let mut tx = J1939Transport::node(sa, max_packets_per_cts);
    let mut rx = J1939Transport::node(da, max_packets_per_cts);
    let mut now_ns = 0u64;
    let mut wire = Vec::new();
    let mut to_rx = Vec::new();
    let mut to_tx = Vec::new();

    let rts = tx.start_cmdt_tx(pgn, da, 6, payload, now_ns, 0)?;
    wire.push(rts.clone());
    to_rx.push(rts);

    let mut received: Option<Vec<u8>> = None;
    let mut tx_done = false;

    for _ in 0..10_000 {
        while !to_rx.is_empty() {
            let f = to_rx.remove(0);
            now_ns += 1_000_000;
            for ev in rx.on_frame(&f, now_ns) {
                match ev {
                    J1939Event::TxFrame(out) => {
                        wire.push(out.clone());
                        to_tx.push(out);
                    }
                    J1939Event::MessageReceived { payload, .. } => {
                        received = Some(payload);
                    }
                    J1939Event::Aborted { reason, .. } => {
                        return Err(FbError::Transport(format!(
                            "J1939 CMDT RX aborted with reason {}",
                            reason
                        )));
                    }
                    J1939Event::TxComplete { .. } => {}
                }
            }
        }
        while !to_tx.is_empty() {
            let f = to_tx.remove(0);
            now_ns += 1_000_000;
            for ev in tx.on_frame(&f, now_ns) {
                match ev {
                    J1939Event::TxFrame(out) => {
                        wire.push(out.clone());
                        to_rx.push(out);
                    }
                    J1939Event::TxComplete { .. } => {
                        tx_done = true;
                    }
                    J1939Event::Aborted { reason, .. } => {
                        return Err(FbError::Transport(format!(
                            "J1939 CMDT TX aborted with reason {}",
                            reason
                        )));
                    }
                    J1939Event::MessageReceived { .. } => {}
                }
            }
        }
        if tx_done && let Some(buf) = received {
            return Ok((wire, buf));
        }
        if to_rx.is_empty() && to_tx.is_empty() {
            break;
        }
    }

    Err(FbError::Transport(
        "J1939 CMDT roundtrip did not complete".into(),
    ))
}

// ============================================================================
// SAE J1939-73 DM1 / DM2 Diagnostic Trouble Code Codec
// ============================================================================

/// 2-bit J1939-73 lamp state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum LampState {
    Off = 0,
    On = 1,
    Reserved = 2,
    NotAvailable = 3,
}

impl LampState {
    #[inline]
    pub const fn from_bits(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::Off,
            1 => Self::On,
            2 => Self::Reserved,
            _ => Self::NotAvailable,
        }
    }
}

/// 2-bit J1939-73 lamp flash state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum FlashState {
    SlowFlash = 0,
    FastFlash = 1,
    Reserved = 2,
    Unavailable = 3,
}

impl FlashState {
    #[inline]
    pub const fn from_bits(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::SlowFlash,
            1 => Self::FastFlash,
            2 => Self::Reserved,
            _ => Self::Unavailable,
        }
    }
}

/// J1939 DM1/DM2 2-byte lamp status header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmLampStatus {
    pub mil: LampState,
    pub rsl: LampState,
    pub awl: LampState,
    pub protect: LampState,
    pub mil_flash: FlashState,
    pub rsl_flash: FlashState,
    pub awl_flash: FlashState,
    pub protect_flash: FlashState,
}

impl Default for DmLampStatus {
    fn default() -> Self {
        Self {
            mil: LampState::Off,
            rsl: LampState::Off,
            awl: LampState::Off,
            protect: LampState::Off,
            mil_flash: FlashState::Unavailable,
            rsl_flash: FlashState::Unavailable,
            awl_flash: FlashState::Unavailable,
            protect_flash: FlashState::Unavailable,
        }
    }
}

impl DmLampStatus {
    pub fn decode(bytes: [u8; 2]) -> Self {
        Self {
            mil: LampState::from_bits(bytes[0] >> 6),
            rsl: LampState::from_bits(bytes[0] >> 4),
            awl: LampState::from_bits(bytes[0] >> 2),
            protect: LampState::from_bits(bytes[0]),
            mil_flash: FlashState::from_bits(bytes[1] >> 6),
            rsl_flash: FlashState::from_bits(bytes[1] >> 4),
            awl_flash: FlashState::from_bits(bytes[1] >> 2),
            protect_flash: FlashState::from_bits(bytes[1]),
        }
    }

    pub fn encode(&self) -> [u8; 2] {
        let b0 = ((self.mil as u8) << 6)
            | ((self.rsl as u8) << 4)
            | ((self.awl as u8) << 2)
            | (self.protect as u8);
        let b1 = ((self.mil_flash as u8) << 6)
            | ((self.rsl_flash as u8) << 4)
            | ((self.awl_flash as u8) << 2)
            | (self.protect_flash as u8);
        [b0, b1]
    }
}

/// 4-byte SAE J1939-73 Version 4 Diagnostic Trouble Code (SPN + FMI + CM + OC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct J1939Dtc {
    /// 19-bit Suspect Parameter Number (`0..=524287`).
    pub spn: u32,
    /// 5-bit Failure Mode Identifier (`0..=31`).
    pub fmi: u8,
    /// SPN Conversion Method bit (`false` = Version 4, standard).
    pub cm: bool,
    /// 7-bit Occurrence Count (`0..=127`).
    pub oc: u8,
}

impl J1939Dtc {
    pub fn decode(bytes: [u8; 4]) -> Self {
        let spn = (bytes[0] as u32)
            | ((bytes[1] as u32) << 8)
            | ((((bytes[2] >> 5) & 0x07) as u32) << 16);
        let fmi = bytes[2] & 0x1F;
        let cm = (bytes[3] & 0x80) != 0;
        let oc = bytes[3] & 0x7F;
        Self { spn, fmi, cm, oc }
    }

    pub fn encode(&self) -> [u8; 4] {
        let spn = self.spn & 0x0007_FFFF;
        [
            (spn & 0xFF) as u8,
            ((spn >> 8) & 0xFF) as u8,
            ((((spn >> 16) & 0x07) as u8) << 5) | (self.fmi & 0x1F),
            ((self.cm as u8) << 7) | (self.oc & 0x7F),
        ]
    }
}

/// Decoded DM1 (active) or DM2 (previously active) message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmMessage {
    pub lamps: DmLampStatus,
    pub dtcs: Vec<J1939Dtc>,
}

/// Decode a J1939 DM1 (PGN 65226) or DM2 (PGN 65227) payload (single-frame 8B or multi-packet BAM).
pub fn decode_dm1_dm2(payload: &[u8]) -> FbResult<DmMessage> {
    if payload.len() < 6 {
        return Err(FbError::Codec(format!(
            "DM1/DM2 payload too short: {} bytes (minimum 6)",
            payload.len()
        )));
    }
    let lamps = DmLampStatus::decode([payload[0], payload[1]]);
    let mut dtcs = Vec::new();
    let mut pos = 2usize;
    while pos + 4 <= payload.len() {
        let chunk = [
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ];
        pos += 4;
        // Skip "no fault" [0,0,0,0] or unused [0xFF,0xFF,0xFF,0xFF] slots
        if chunk == [0, 0, 0, 0] || chunk == [0xFF, 0xFF, 0xFF, 0xFF] {
            continue;
        }
        dtcs.push(J1939Dtc::decode(chunk));
    }
    Ok(DmMessage { lamps, dtcs })
}

/// Encode a J1939 DM1/DM2 message.
/// - 0 DTCs -> 8 bytes: `[lamp0, lamp1, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF]`
/// - 1 DTC -> 8 bytes: `[lamp0, lamp1, dtc0..3, 0xFF, 0xFF]`
/// - N >= 2 DTCs -> `2 + 4*N` bytes (suitable for BAM / CMDT transport!)
pub fn encode_dm1_dm2(msg: &DmMessage) -> Vec<u8> {
    let lamp_bytes = msg.lamps.encode();
    if msg.dtcs.is_empty() {
        vec![lamp_bytes[0], lamp_bytes[1], 0, 0, 0, 0, 0xFF, 0xFF]
    } else if msg.dtcs.len() == 1 {
        let d = msg.dtcs[0].encode();
        vec![
            lamp_bytes[0],
            lamp_bytes[1],
            d[0],
            d[1],
            d[2],
            d[3],
            0xFF,
            0xFF,
        ]
    } else {
        let mut out = Vec::with_capacity(2 + msg.dtcs.len() * 4);
        out.extend_from_slice(&lamp_bytes);
        for dtc in &msg.dtcs {
            out.extend_from_slice(&dtc.encode());
        }
        out
    }
}
