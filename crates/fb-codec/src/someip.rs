//! Automotive Ethernet SOME/IP, SOME/IP-SD (Service Discovery), and DoIP (ISO 13400-2) Codecs.

use fb_core::{FbError, FbResult};
use serde::{Deserialize, Serialize};

pub const SOMEIP_HEADER_LEN: usize = 16;
pub const SOMEIP_SD_SERVICE_ID: u16 = 0xFFFF;
pub const SOMEIP_SD_METHOD_ID: u16 = 0x8100;

/// SOME/IP Message Type field (byte 14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SomeIpMessageType {
    Request,
    RequestNoReturn,
    Notification,
    Response,
    Error,
    TpRequest,
    TpRequestNoReturn,
    TpNotification,
    TpResponse,
    TpError,
    Unknown(u8),
}

impl SomeIpMessageType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::Request,
            0x01 => Self::RequestNoReturn,
            0x02 => Self::Notification,
            0x80 => Self::Response,
            0x81 => Self::Error,
            0x20 => Self::TpRequest,
            0x21 => Self::TpRequestNoReturn,
            0x22 => Self::TpNotification,
            0xA0 => Self::TpResponse,
            0xA1 => Self::TpError,
            other => Self::Unknown(other),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Request => 0x00,
            Self::RequestNoReturn => 0x01,
            Self::Notification => 0x02,
            Self::Response => 0x80,
            Self::Error => 0x81,
            Self::TpRequest => 0x20,
            Self::TpRequestNoReturn => 0x21,
            Self::TpNotification => 0x22,
            Self::TpResponse => 0xA0,
            Self::TpError => 0xA1,
            Self::Unknown(v) => v,
        }
    }
}

/// SOME/IP Return Code field (byte 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SomeIpReturnCode {
    Ok,
    NotOk,
    UnknownService,
    UnknownMethod,
    NotReady,
    NotReachable,
    Timeout,
    WrongProtocolVersion,
    WrongInterfaceVersion,
    MalformedMessage,
    WrongMessageType,
    Other(u8),
}

impl SomeIpReturnCode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::Ok,
            0x01 => Self::NotOk,
            0x02 => Self::UnknownService,
            0x03 => Self::UnknownMethod,
            0x04 => Self::NotReady,
            0x05 => Self::NotReachable,
            0x06 => Self::Timeout,
            0x07 => Self::WrongProtocolVersion,
            0x08 => Self::WrongInterfaceVersion,
            0x09 => Self::MalformedMessage,
            0x0A => Self::WrongMessageType,
            other => Self::Other(other),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Ok => 0x00,
            Self::NotOk => 0x01,
            Self::UnknownService => 0x02,
            Self::UnknownMethod => 0x03,
            Self::NotReady => 0x04,
            Self::NotReachable => 0x05,
            Self::Timeout => 0x06,
            Self::WrongProtocolVersion => 0x07,
            Self::WrongInterfaceVersion => 0x08,
            Self::MalformedMessage => 0x09,
            Self::WrongMessageType => 0x0A,
            Self::Other(v) => v,
        }
    }
}

/// Decoded SOME/IP packet (16-byte header + payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SomeIpPacket {
    pub service_id: u16,
    pub method_id: u16,
    pub client_id: u16,
    pub session_id: u16,
    pub protocol_version: u8,
    pub interface_version: u8,
    pub message_type: SomeIpMessageType,
    pub return_code: SomeIpReturnCode,
    pub payload: Vec<u8>,
}

impl SomeIpPacket {
    /// Wire length field (`8 + payload.len()`).
    pub fn wire_length(&self) -> u32 {
        (8usize + self.payload.len()) as u32
    }

    pub fn is_sd(&self) -> bool {
        self.service_id == SOMEIP_SD_SERVICE_ID && self.method_id == SOMEIP_SD_METHOD_ID
    }

    /// Encode this SOME/IP packet to big-endian wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SOMEIP_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.service_id.to_be_bytes());
        out.extend_from_slice(&self.method_id.to_be_bytes());
        out.extend_from_slice(&self.wire_length().to_be_bytes());
        out.extend_from_slice(&self.client_id.to_be_bytes());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.push(self.protocol_version);
        out.push(self.interface_version);
        out.push(self.message_type.to_u8());
        out.push(self.return_code.to_u8());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode a single SOME/IP packet from the start of `bytes`, returning `(packet, consumed_bytes)`.
    pub fn decode_with_len(bytes: &[u8]) -> FbResult<(Self, usize)> {
        if bytes.len() < SOMEIP_HEADER_LEN {
            return Err(FbError::Codec(format!(
                "SOME/IP packet too short: {} bytes (need >= 16)",
                bytes.len()
            )));
        }
        let service_id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let method_id = u16::from_be_bytes([bytes[2], bytes[3]]);
        let length = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if length < 8 {
            return Err(FbError::Codec(format!(
                "SOME/IP length field {} invalid (must be >= 8)",
                length
            )));
        }
        let total = 8usize
            .checked_add(length)
            .ok_or_else(|| FbError::Codec("SOME/IP length overflow".into()))?;
        if bytes.len() < total {
            return Err(FbError::Codec(format!(
                "SOME/IP packet truncated: have {} bytes, need {}",
                bytes.len(),
                total
            )));
        }
        let client_id = u16::from_be_bytes([bytes[8], bytes[9]]);
        let session_id = u16::from_be_bytes([bytes[10], bytes[11]]);
        let protocol_version = bytes[12];
        let interface_version = bytes[13];
        let message_type = SomeIpMessageType::from_u8(bytes[14]);
        let return_code = SomeIpReturnCode::from_u8(bytes[15]);
        let payload = bytes[SOMEIP_HEADER_LEN..total].to_vec();

        Ok((
            Self {
                service_id,
                method_id,
                client_id,
                session_id,
                protocol_version,
                interface_version,
                message_type,
                return_code,
                payload,
            },
            total,
        ))
    }

    pub fn decode(bytes: &[u8]) -> FbResult<Self> {
        let (pkt, _) = Self::decode_with_len(bytes)?;
        Ok(pkt)
    }

    /// Decode one or more concatenated SOME/IP packets (e.g. inside a single UDP datagram or TCP stream).
    pub fn decode_stream(bytes: &[u8]) -> FbResult<Vec<Self>> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let (pkt, used) = Self::decode_with_len(&bytes[offset..])?;
            out.push(pkt);
            offset += used;
        }
        Ok(out)
    }
}

// ============================================================================
// SOME/IP-SD (Service Discovery) Entries & Options
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SomeIpSdEntryType {
    FindService,
    OfferService,
    SubscribeEventgroup,
    SubscribeEventgroupAck,
    Unknown(u8),
}

impl SomeIpSdEntryType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::FindService,
            0x01 => Self::OfferService,
            0x06 => Self::SubscribeEventgroup,
            0x07 => Self::SubscribeEventgroupAck,
            other => Self::Unknown(other),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::FindService => 0x00,
            Self::OfferService => 0x01,
            Self::SubscribeEventgroup => 0x06,
            Self::SubscribeEventgroupAck => 0x07,
            Self::Unknown(v) => v,
        }
    }
}

/// 16-byte SOME/IP-SD entry (Service or Eventgroup entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SomeIpSdEntry {
    pub entry_type: SomeIpSdEntryType,
    pub index_1st_option: u8,
    pub index_2nd_option: u8,
    pub num_options_1: u8,
    pub num_options_2: u8,
    pub service_id: u16,
    pub instance_id: u16,
    pub major_version: u8,
    /// 24-bit TTL in seconds (`0` = StopOffer / StopSubscribe).
    pub ttl: u32,
    /// For Service entries (0x00/0x01): 32-bit minor version.
    /// For Eventgroup entries (0x06/0x07): packed `(initial_data_requested, counter, eventgroup_id)` — also decoded into `eventgroup_id` and `counter`.
    pub minor_version: u32,
    pub eventgroup_id: Option<u16>,
    pub counter: Option<u8>,
}

/// SOME/IP-SD Option (IPv4 Endpoint, IPv6 Endpoint, Configuration, or Raw).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SomeIpSdOption {
    Configuration {
        data: Vec<u8>,
    },
    Ipv4Endpoint {
        addr: [u8; 4],
        l4_proto: u8,
        port: u16,
    },
    Ipv6Endpoint {
        addr: [u8; 16],
        l4_proto: u8,
        port: u16,
    },
    Unknown {
        option_type: u8,
        data: Vec<u8>,
    },
}

/// Decoded SOME/IP-SD message body (`service_id = 0xFFFF`, `method_id = 0x8100`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SomeIpSdPayload {
    pub reboot_flag: bool,
    pub unicast_flag: bool,
    pub explicit_init_flag: bool,
    pub entries: Vec<SomeIpSdEntry>,
    pub options: Vec<SomeIpSdOption>,
}

impl SomeIpSdPayload {
    pub fn decode(bytes: &[u8]) -> FbResult<Self> {
        if bytes.len() < 12 {
            return Err(FbError::Codec(format!(
                "SOME/IP-SD payload too short: {} bytes",
                bytes.len()
            )));
        }
        let flags = bytes[0];
        let reboot_flag = (flags & 0x80) != 0;
        let unicast_flag = (flags & 0x40) != 0;
        let explicit_init_flag = (flags & 0x20) != 0;

        let entries_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if !entries_len.is_multiple_of(16) {
            return Err(FbError::Codec(format!(
                "SOME/IP-SD entries length {} not a multiple of 16",
                entries_len
            )));
        }
        let entries_end = 8usize
            .checked_add(entries_len)
            .ok_or_else(|| FbError::Codec("SOME/IP-SD entries length overflow".into()))?;
        if entries_end + 4 > bytes.len() {
            return Err(FbError::Codec(
                "SOME/IP-SD entries truncated before options length".into(),
            ));
        }

        let mut entries = Vec::with_capacity(entries_len / 16);
        let mut pos = 8;
        while pos < entries_end {
            let e = &bytes[pos..pos + 16];
            let entry_type = SomeIpSdEntryType::from_u8(e[0]);
            let index_1st_option = e[1];
            let index_2nd_option = e[2];
            let num_options_1 = (e[3] >> 4) & 0x0F;
            let num_options_2 = e[3] & 0x0F;
            let service_id = u16::from_be_bytes([e[4], e[5]]);
            let instance_id = u16::from_be_bytes([e[6], e[7]]);
            let major_version = e[8];
            let ttl = ((e[9] as u32) << 16) | ((e[10] as u32) << 8) | (e[11] as u32);
            let tail = u32::from_be_bytes([e[12], e[13], e[14], e[15]]);
            let (eventgroup_id, counter) = match entry_type {
                SomeIpSdEntryType::SubscribeEventgroup
                | SomeIpSdEntryType::SubscribeEventgroupAck => (
                    Some((tail & 0xFFFF) as u16),
                    Some(((tail >> 16) & 0x0F) as u8),
                ),
                _ => (None, None),
            };
            entries.push(SomeIpSdEntry {
                entry_type,
                index_1st_option,
                index_2nd_option,
                num_options_1,
                num_options_2,
                service_id,
                instance_id,
                major_version,
                ttl,
                minor_version: tail,
                eventgroup_id,
                counter,
            });
            pos += 16;
        }

        let options_len = u32::from_be_bytes([
            bytes[entries_end],
            bytes[entries_end + 1],
            bytes[entries_end + 2],
            bytes[entries_end + 3],
        ]) as usize;
        let options_start = entries_end + 4;
        let options_end = options_start
            .checked_add(options_len)
            .ok_or_else(|| FbError::Codec("SOME/IP-SD options length overflow".into()))?;
        if options_end > bytes.len() {
            return Err(FbError::Codec("SOME/IP-SD options array truncated".into()));
        }

        let mut options = Vec::new();
        let mut opos = options_start;
        while opos + 3 <= options_end {
            let opt_len = u16::from_be_bytes([bytes[opos], bytes[opos + 1]]) as usize;
            let opt_type = bytes[opos + 2];
            if opt_len < 1 || opos + 3 + opt_len > options_end {
                return Err(FbError::Codec("SOME/IP-SD option truncated".into()));
            }
            // Note: per spec, opt_len counts from the Reserved byte right after opt_type!
            // Total option bytes = 2 (len) + 1 (type) + opt_len.
            let body = &bytes[opos + 3..opos + 3 + opt_len];
            let opt = match opt_type {
                0x01 => SomeIpSdOption::Configuration {
                    data: body[1..].to_vec(),
                },
                0x04 if body.len() >= 9 => SomeIpSdOption::Ipv4Endpoint {
                    addr: [body[1], body[2], body[3], body[4]],
                    l4_proto: body[6],
                    port: u16::from_be_bytes([body[7], body[8]]),
                },
                0x06 if body.len() >= 21 => {
                    let mut addr = [0u8; 16];
                    addr.copy_from_slice(&body[1..17]);
                    SomeIpSdOption::Ipv6Endpoint {
                        addr,
                        l4_proto: body[18],
                        port: u16::from_be_bytes([body[19], body[20]]),
                    }
                }
                other => SomeIpSdOption::Unknown {
                    option_type: other,
                    data: body.to_vec(),
                },
            };
            options.push(opt);
            opos += 3 + opt_len;
        }

        Ok(Self {
            reboot_flag,
            unicast_flag,
            explicit_init_flag,
            entries,
            options,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let flags = ((self.reboot_flag as u8) << 7)
            | ((self.unicast_flag as u8) << 6)
            | ((self.explicit_init_flag as u8) << 5);
        out.extend_from_slice(&[flags, 0, 0, 0]);
        let entries_len = (self.entries.len() * 16) as u32;
        out.extend_from_slice(&entries_len.to_be_bytes());
        for e in &self.entries {
            out.push(e.entry_type.to_u8());
            out.push(e.index_1st_option);
            out.push(e.index_2nd_option);
            out.push(((e.num_options_1 & 0x0F) << 4) | (e.num_options_2 & 0x0F));
            out.extend_from_slice(&e.service_id.to_be_bytes());
            out.extend_from_slice(&e.instance_id.to_be_bytes());
            out.push(e.major_version);
            out.push(((e.ttl >> 16) & 0xFF) as u8);
            out.push(((e.ttl >> 8) & 0xFF) as u8);
            out.push((e.ttl & 0xFF) as u8);
            let tail = match (e.entry_type, e.eventgroup_id) {
                (
                    SomeIpSdEntryType::SubscribeEventgroup
                    | SomeIpSdEntryType::SubscribeEventgroupAck,
                    Some(eg_id),
                ) => (((e.counter.unwrap_or(0) & 0x0F) as u32) << 16) | (eg_id as u32),
                _ => e.minor_version,
            };
            out.extend_from_slice(&tail.to_be_bytes());
        }

        let mut opts_buf = Vec::new();
        for opt in &self.options {
            match opt {
                SomeIpSdOption::Configuration { data } => {
                    let len = (1 + data.len()) as u16;
                    opts_buf.extend_from_slice(&len.to_be_bytes());
                    opts_buf.push(0x01);
                    opts_buf.push(0x00); // reserved
                    opts_buf.extend_from_slice(data);
                }
                SomeIpSdOption::Ipv4Endpoint {
                    addr,
                    l4_proto,
                    port,
                } => {
                    opts_buf.extend_from_slice(&9u16.to_be_bytes());
                    opts_buf.push(0x04);
                    opts_buf.push(0x00); // reserved
                    opts_buf.extend_from_slice(addr);
                    opts_buf.push(0x00); // reserved
                    opts_buf.push(*l4_proto);
                    opts_buf.extend_from_slice(&port.to_be_bytes());
                }
                SomeIpSdOption::Ipv6Endpoint {
                    addr,
                    l4_proto,
                    port,
                } => {
                    opts_buf.extend_from_slice(&21u16.to_be_bytes());
                    opts_buf.push(0x06);
                    opts_buf.push(0x00); // reserved
                    opts_buf.extend_from_slice(addr);
                    opts_buf.push(0x00); // reserved
                    opts_buf.push(*l4_proto);
                    opts_buf.extend_from_slice(&port.to_be_bytes());
                }
                SomeIpSdOption::Unknown { option_type, data } => {
                    let len = data.len() as u16;
                    opts_buf.extend_from_slice(&len.to_be_bytes());
                    opts_buf.push(*option_type);
                    opts_buf.extend_from_slice(data);
                }
            }
        }
        out.extend_from_slice(&(opts_buf.len() as u32).to_be_bytes());
        out.extend_from_slice(&opts_buf);
        out
    }
}

// ============================================================================
// DoIP (ISO 13400-2) Diagnostics over IP Codec
// ============================================================================

pub const DOIP_HEADER_LEN: usize = 8;
pub const DOIP_VERSION_2012: u8 = 0x02;
pub const DOIP_VERSION_2019: u8 = 0x03;

pub const DOIP_TYPE_GENERIC_NACK: u16 = 0x0000;
pub const DOIP_TYPE_VEHICLE_ID_REQ: u16 = 0x0001;
pub const DOIP_TYPE_VEHICLE_ID_REQ_EID: u16 = 0x0002;
pub const DOIP_TYPE_VEHICLE_ID_REQ_VIN: u16 = 0x0003;
pub const DOIP_TYPE_VEHICLE_ANNOUNCEMENT: u16 = 0x0004;
pub const DOIP_TYPE_ROUTING_ACT_REQ: u16 = 0x0005;
pub const DOIP_TYPE_ROUTING_ACT_RES: u16 = 0x0006;
pub const DOIP_TYPE_ALIVE_CHECK_REQ: u16 = 0x0007;
pub const DOIP_TYPE_ALIVE_CHECK_RES: u16 = 0x0008;
pub const DOIP_TYPE_DIAG_MSG: u16 = 0x8001;
pub const DOIP_TYPE_DIAG_POS_ACK: u16 = 0x8002;
pub const DOIP_TYPE_DIAG_NEG_ACK: u16 = 0x8003;

/// ISO 13400-2 DoIP payload variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DoIpPayload {
    GenericHeaderNack {
        nack_code: u8,
    },
    VehicleIdRequest,
    VehicleIdRequestByEid {
        eid: [u8; 6],
    },
    VehicleIdRequestByVin {
        vin: [u8; 17],
    },
    VehicleAnnouncement {
        vin: [u8; 17],
        logical_address: u16,
        eid: [u8; 6],
        gid: [u8; 6],
        further_action: u8,
        vin_gid_sync_status: Option<u8>,
    },
    RoutingActivationRequest {
        source_address: u16,
        activation_type: u8,
        oem_specific: Option<u32>,
    },
    RoutingActivationResponse {
        tester_address: u16,
        entity_address: u16,
        response_code: u8,
        oem_specific: Option<u32>,
    },
    AliveCheckRequest,
    AliveCheckResponse {
        source_address: u16,
    },
    DiagnosticMessage {
        source_address: u16,
        target_address: u16,
        user_data: Vec<u8>,
    },
    DiagnosticPositiveAck {
        source_address: u16,
        target_address: u16,
        ack_code: u8,
        previous_data: Vec<u8>,
    },
    DiagnosticNegativeAck {
        source_address: u16,
        target_address: u16,
        nack_code: u8,
        previous_data: Vec<u8>,
    },
    Raw {
        payload_type: u16,
        data: Vec<u8>,
    },
}

/// Complete ISO 13400-2 DoIP message (generic header + typed payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoIpMessage {
    pub protocol_version: u8,
    pub payload: DoIpPayload,
}

impl DoIpMessage {
    pub fn new(protocol_version: u8, payload: DoIpPayload) -> Self {
        Self {
            protocol_version,
            payload,
        }
    }

    pub fn payload_type(&self) -> u16 {
        match &self.payload {
            DoIpPayload::GenericHeaderNack { .. } => DOIP_TYPE_GENERIC_NACK,
            DoIpPayload::VehicleIdRequest => DOIP_TYPE_VEHICLE_ID_REQ,
            DoIpPayload::VehicleIdRequestByEid { .. } => DOIP_TYPE_VEHICLE_ID_REQ_EID,
            DoIpPayload::VehicleIdRequestByVin { .. } => DOIP_TYPE_VEHICLE_ID_REQ_VIN,
            DoIpPayload::VehicleAnnouncement { .. } => DOIP_TYPE_VEHICLE_ANNOUNCEMENT,
            DoIpPayload::RoutingActivationRequest { .. } => DOIP_TYPE_ROUTING_ACT_REQ,
            DoIpPayload::RoutingActivationResponse { .. } => DOIP_TYPE_ROUTING_ACT_RES,
            DoIpPayload::AliveCheckRequest => DOIP_TYPE_ALIVE_CHECK_REQ,
            DoIpPayload::AliveCheckResponse { .. } => DOIP_TYPE_ALIVE_CHECK_RES,
            DoIpPayload::DiagnosticMessage { .. } => DOIP_TYPE_DIAG_MSG,
            DoIpPayload::DiagnosticPositiveAck { .. } => DOIP_TYPE_DIAG_POS_ACK,
            DoIpPayload::DiagnosticNegativeAck { .. } => DOIP_TYPE_DIAG_NEG_ACK,
            DoIpPayload::Raw { payload_type, .. } => *payload_type,
        }
    }

    /// Encode this DoIP message into wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        match &self.payload {
            DoIpPayload::GenericHeaderNack { nack_code } => {
                body.push(*nack_code);
            }
            DoIpPayload::VehicleIdRequest | DoIpPayload::AliveCheckRequest => {}
            DoIpPayload::VehicleIdRequestByEid { eid } => {
                body.extend_from_slice(eid);
            }
            DoIpPayload::VehicleIdRequestByVin { vin } => {
                body.extend_from_slice(vin);
            }
            DoIpPayload::VehicleAnnouncement {
                vin,
                logical_address,
                eid,
                gid,
                further_action,
                vin_gid_sync_status,
            } => {
                body.extend_from_slice(vin);
                body.extend_from_slice(&logical_address.to_be_bytes());
                body.extend_from_slice(eid);
                body.extend_from_slice(gid);
                body.push(*further_action);
                if let Some(sync) = vin_gid_sync_status {
                    body.push(*sync);
                }
            }
            DoIpPayload::RoutingActivationRequest {
                source_address,
                activation_type,
                oem_specific,
            } => {
                body.extend_from_slice(&source_address.to_be_bytes());
                body.push(*activation_type);
                body.extend_from_slice(&[0u8; 4]); // ISO reserved
                if let Some(oem) = oem_specific {
                    body.extend_from_slice(&oem.to_be_bytes());
                }
            }
            DoIpPayload::RoutingActivationResponse {
                tester_address,
                entity_address,
                response_code,
                oem_specific,
            } => {
                body.extend_from_slice(&tester_address.to_be_bytes());
                body.extend_from_slice(&entity_address.to_be_bytes());
                body.push(*response_code);
                body.extend_from_slice(&[0u8; 4]); // ISO reserved
                if let Some(oem) = oem_specific {
                    body.extend_from_slice(&oem.to_be_bytes());
                }
            }
            DoIpPayload::AliveCheckResponse { source_address } => {
                body.extend_from_slice(&source_address.to_be_bytes());
            }
            DoIpPayload::DiagnosticMessage {
                source_address,
                target_address,
                user_data,
            } => {
                body.extend_from_slice(&source_address.to_be_bytes());
                body.extend_from_slice(&target_address.to_be_bytes());
                body.extend_from_slice(user_data);
            }
            DoIpPayload::DiagnosticPositiveAck {
                source_address,
                target_address,
                ack_code,
                previous_data,
            } => {
                body.extend_from_slice(&source_address.to_be_bytes());
                body.extend_from_slice(&target_address.to_be_bytes());
                body.push(*ack_code);
                body.extend_from_slice(previous_data);
            }
            DoIpPayload::DiagnosticNegativeAck {
                source_address,
                target_address,
                nack_code,
                previous_data,
            } => {
                body.extend_from_slice(&source_address.to_be_bytes());
                body.extend_from_slice(&target_address.to_be_bytes());
                body.push(*nack_code);
                body.extend_from_slice(previous_data);
            }
            DoIpPayload::Raw { data, .. } => {
                body.extend_from_slice(data);
            }
        }

        let mut out = Vec::with_capacity(DOIP_HEADER_LEN + body.len());
        out.push(self.protocol_version);
        out.push(!self.protocol_version);
        out.extend_from_slice(&self.payload_type().to_be_bytes());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// Decode a DoIP message from `bytes`, returning `(message, consumed_bytes)`.
    pub fn decode_with_len(bytes: &[u8]) -> FbResult<(Self, usize)> {
        if bytes.len() < DOIP_HEADER_LEN {
            return Err(FbError::Codec(format!(
                "DoIP frame too short: {} bytes (need >= 8)",
                bytes.len()
            )));
        }
        let ver = bytes[0];
        let inv_ver = bytes[1];
        if (ver ^ inv_ver) != 0xFF {
            return Err(FbError::Codec(format!(
                "DoIP inverse protocol version mismatch: {:#04X} vs {:#04X}",
                ver, inv_ver
            )));
        }
        let payload_type = u16::from_be_bytes([bytes[2], bytes[3]]);
        let payload_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        let total = DOIP_HEADER_LEN
            .checked_add(payload_len)
            .ok_or_else(|| FbError::Codec("DoIP payload length overflow".into()))?;
        if bytes.len() < total {
            return Err(FbError::Codec(format!(
                "DoIP payload truncated: have {} bytes, need {}",
                bytes.len(),
                total
            )));
        }
        let body = &bytes[DOIP_HEADER_LEN..total];
        let payload = match payload_type {
            DOIP_TYPE_GENERIC_NACK => {
                if body.len() != 1 {
                    return Err(FbError::Codec("DoIP generic NACK must be 1 byte".into()));
                }
                DoIpPayload::GenericHeaderNack { nack_code: body[0] }
            }
            DOIP_TYPE_VEHICLE_ID_REQ => {
                if !body.is_empty() {
                    return Err(FbError::Codec("DoIP VehicleIdRequest must be empty".into()));
                }
                DoIpPayload::VehicleIdRequest
            }
            DOIP_TYPE_VEHICLE_ID_REQ_EID => {
                if body.len() != 6 {
                    return Err(FbError::Codec(
                        "DoIP VehicleIdRequestByEid must be 6 bytes".into(),
                    ));
                }
                let mut eid = [0u8; 6];
                eid.copy_from_slice(body);
                DoIpPayload::VehicleIdRequestByEid { eid }
            }
            DOIP_TYPE_VEHICLE_ID_REQ_VIN => {
                if body.len() != 17 {
                    return Err(FbError::Codec(
                        "DoIP VehicleIdRequestByVin must be 17 bytes".into(),
                    ));
                }
                let mut vin = [0u8; 17];
                vin.copy_from_slice(body);
                DoIpPayload::VehicleIdRequestByVin { vin }
            }
            DOIP_TYPE_VEHICLE_ANNOUNCEMENT => {
                if body.len() != 32 && body.len() != 33 {
                    return Err(FbError::Codec(format!(
                        "DoIP VehicleAnnouncement invalid length {}",
                        body.len()
                    )));
                }
                let mut vin = [0u8; 17];
                vin.copy_from_slice(&body[0..17]);
                let logical_address = u16::from_be_bytes([body[17], body[18]]);
                let mut eid = [0u8; 6];
                eid.copy_from_slice(&body[19..25]);
                let mut gid = [0u8; 6];
                gid.copy_from_slice(&body[25..31]);
                let further_action = body[31];
                let vin_gid_sync_status = if body.len() == 33 {
                    Some(body[32])
                } else {
                    None
                };
                DoIpPayload::VehicleAnnouncement {
                    vin,
                    logical_address,
                    eid,
                    gid,
                    further_action,
                    vin_gid_sync_status,
                }
            }
            DOIP_TYPE_ROUTING_ACT_REQ => {
                if body.len() != 7 && body.len() != 11 {
                    return Err(FbError::Codec(format!(
                        "DoIP RoutingActivationRequest invalid length {}",
                        body.len()
                    )));
                }
                let source_address = u16::from_be_bytes([body[0], body[1]]);
                let activation_type = body[2];
                let oem_specific = if body.len() == 11 {
                    Some(u32::from_be_bytes([body[7], body[8], body[9], body[10]]))
                } else {
                    None
                };
                DoIpPayload::RoutingActivationRequest {
                    source_address,
                    activation_type,
                    oem_specific,
                }
            }
            DOIP_TYPE_ROUTING_ACT_RES => {
                if body.len() != 9 && body.len() != 13 {
                    return Err(FbError::Codec(format!(
                        "DoIP RoutingActivationResponse invalid length {}",
                        body.len()
                    )));
                }
                let tester_address = u16::from_be_bytes([body[0], body[1]]);
                let entity_address = u16::from_be_bytes([body[2], body[3]]);
                let response_code = body[4];
                let oem_specific = if body.len() == 13 {
                    Some(u32::from_be_bytes([body[9], body[10], body[11], body[12]]))
                } else {
                    None
                };
                DoIpPayload::RoutingActivationResponse {
                    tester_address,
                    entity_address,
                    response_code,
                    oem_specific,
                }
            }
            DOIP_TYPE_ALIVE_CHECK_REQ => {
                if !body.is_empty() {
                    return Err(FbError::Codec(
                        "DoIP AliveCheckRequest must be empty".into(),
                    ));
                }
                DoIpPayload::AliveCheckRequest
            }
            DOIP_TYPE_ALIVE_CHECK_RES => {
                if body.len() != 2 {
                    return Err(FbError::Codec(
                        "DoIP AliveCheckResponse must be 2 bytes".into(),
                    ));
                }
                DoIpPayload::AliveCheckResponse {
                    source_address: u16::from_be_bytes([body[0], body[1]]),
                }
            }
            DOIP_TYPE_DIAG_MSG => {
                if body.len() < 4 {
                    return Err(FbError::Codec(
                        "DoIP DiagnosticMessage must be at least 4 bytes".into(),
                    ));
                }
                DoIpPayload::DiagnosticMessage {
                    source_address: u16::from_be_bytes([body[0], body[1]]),
                    target_address: u16::from_be_bytes([body[2], body[3]]),
                    user_data: body[4..].to_vec(),
                }
            }
            DOIP_TYPE_DIAG_POS_ACK => {
                if body.len() < 5 {
                    return Err(FbError::Codec(
                        "DoIP DiagnosticPositiveAck must be at least 5 bytes".into(),
                    ));
                }
                DoIpPayload::DiagnosticPositiveAck {
                    source_address: u16::from_be_bytes([body[0], body[1]]),
                    target_address: u16::from_be_bytes([body[2], body[3]]),
                    ack_code: body[4],
                    previous_data: body[5..].to_vec(),
                }
            }
            DOIP_TYPE_DIAG_NEG_ACK => {
                if body.len() < 5 {
                    return Err(FbError::Codec(
                        "DoIP DiagnosticNegativeAck must be at least 5 bytes".into(),
                    ));
                }
                DoIpPayload::DiagnosticNegativeAck {
                    source_address: u16::from_be_bytes([body[0], body[1]]),
                    target_address: u16::from_be_bytes([body[2], body[3]]),
                    nack_code: body[4],
                    previous_data: body[5..].to_vec(),
                }
            }
            other => DoIpPayload::Raw {
                payload_type: other,
                data: body.to_vec(),
            },
        };

        Ok((
            Self {
                protocol_version: ver,
                payload,
            },
            total,
        ))
    }

    pub fn decode(bytes: &[u8]) -> FbResult<Self> {
        let (msg, _) = Self::decode_with_len(bytes)?;
        Ok(msg)
    }
}
