use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FrameDir {
    #[default]
    Rx,
    Tx,
    Sim,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusFrame {
    pub timestamp_ns: u64,
    pub channel: u8,
    pub id: u32,
    pub extended: bool,
    pub fd: bool,
    pub brs: bool,
    pub esi: bool,
    pub rtr: bool,
    pub error_frame: bool,
    pub dir: FrameDir,
    pub len: u8,
    pub data: [u8; 64],
}

#[derive(Serialize, Deserialize)]
struct BusFrameSerde {
    timestamp_ns: u64,
    channel: u8,
    id: u32,
    extended: bool,
    fd: bool,
    brs: bool,
    esi: bool,
    rtr: bool,
    error_frame: bool,
    dir: FrameDir,
    data: Vec<u8>,
}

impl Serialize for BusFrame {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = (self.len as usize).min(64);
        let helper = BusFrameSerde {
            timestamp_ns: self.timestamp_ns,
            channel: self.channel,
            id: self.id,
            extended: self.extended,
            fd: self.fd,
            brs: self.brs,
            esi: self.esi,
            rtr: self.rtr,
            error_frame: self.error_frame,
            dir: self.dir,
            data: self.data[..len].to_vec(),
        };
        helper.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BusFrame {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let h = BusFrameSerde::deserialize(deserializer)?;
        let len = h.data.len().min(64);
        let mut data = [0u8; 64];
        data[..len].copy_from_slice(&h.data[..len]);
        Ok(Self {
            timestamp_ns: h.timestamp_ns,
            channel: h.channel,
            id: h.id,
            extended: h.extended,
            fd: h.fd,
            brs: h.brs,
            esi: h.esi,
            rtr: h.rtr,
            error_frame: h.error_frame,
            dir: h.dir,
            len: len as u8,
            data,
        })
    }
}

impl BusFrame {
    pub fn can(timestamp_ns: u64, channel: u8, id: u32, payload: &[u8]) -> Self {
        let len = payload.len().min(8);
        let mut data = [0u8; 64];
        data[..len].copy_from_slice(&payload[..len]);
        Self {
            timestamp_ns,
            channel,
            id: id & 0x7FF,
            extended: false,
            fd: false,
            brs: false,
            esi: false,
            rtr: false,
            error_frame: false,
            dir: FrameDir::Rx,
            len: len as u8,
            data,
        }
    }

    pub fn can_ext(timestamp_ns: u64, channel: u8, id: u32, payload: &[u8]) -> Self {
        let len = payload.len().min(8);
        let mut data = [0u8; 64];
        data[..len].copy_from_slice(&payload[..len]);
        Self {
            timestamp_ns,
            channel,
            id: id & 0x1FFF_FFFF,
            extended: true,
            fd: false,
            brs: false,
            esi: false,
            rtr: false,
            error_frame: false,
            dir: FrameDir::Rx,
            len: len as u8,
            data,
        }
    }

    pub fn can_fd(
        timestamp_ns: u64,
        channel: u8,
        id: u32,
        extended: bool,
        brs: bool,
        payload: &[u8],
    ) -> Self {
        let len = payload.len().min(64);
        let mut data = [0u8; 64];
        data[..len].copy_from_slice(&payload[..len]);
        Self {
            timestamp_ns,
            channel,
            id: if extended {
                id & 0x1FFF_FFFF
            } else {
                id & 0x7FF
            },
            extended,
            fd: true,
            brs,
            esi: false,
            rtr: false,
            error_frame: false,
            dir: FrameDir::Rx,
            len: len as u8,
            data,
        }
    }

    pub fn payload(&self) -> &[u8] {
        &self.data[..(self.len as usize).min(64)]
    }

    pub fn can_fd_len_from_dlc(dlc: u8) -> u8 {
        match dlc {
            0..=8 => dlc,
            9 => 12,
            10 => 16,
            11 => 20,
            12 => 24,
            13 => 32,
            14 => 48,
            _ => 64,
        }
    }

    pub fn dlc_from_len(len: u8) -> u8 {
        match len {
            0..=8 => len,
            9..=12 => 9,
            13..=16 => 10,
            17..=20 => 11,
            21..=24 => 12,
            25..=32 => 13,
            33..=48 => 14,
            _ => 15,
        }
    }

    pub fn dlc_code(&self) -> u8 {
        if self.fd {
            Self::dlc_from_len(self.len)
        } else {
            self.len.min(8)
        }
    }

    /// ISO 11898-1 worst-case bit count (including bit-stuffing and 3-bit IFS).
    pub fn worst_case_bits(&self) -> u32 {
        let bytes = self.len as u32;
        if !self.fd {
            // Classic CAN: 47 fixed bits (11-bit ID) or 67 fixed bits (29-bit ID),
            // stuffed section = (34 + 8*n) std or (54 + 8*n) ext, max stuff = floor((stuffed - 1) / 4)
            let (fixed, stuffed) = if self.extended {
                (67u32, 54 + 8 * bytes)
            } else {
                (47u32, 34 + 8 * bytes)
            };
            fixed + 8 * bytes + (stuffed.saturating_sub(1)) / 4
        } else {
            // CAN-FD: arbitration phase + data phase (17-bit CRC for <=16B, 21-bit CRC for >16B, fixed stuff bits)
            let arb_base = if self.extended { 48u32 } else { 29u32 };
            let arb_stuff = arb_base / 4;
            let crc_bits = if bytes <= 16 { 22u32 } else { 27u32 }; // includes fixed stuff bits
            let data_bits = 8 * bytes + (8 * bytes) / 4;
            arb_base + arb_stuff + data_bits + crc_bits + 12
        }
    }

    /// Exact worst-case frame air time in nanoseconds at the given nominal and optional FD data bitrates.
    pub fn air_time_ns(&self, nominal_bitrate: u32, data_bitrate: Option<u32>) -> u64 {
        let nom = nominal_bitrate.max(1) as u64;
        if self.fd
            && self.brs
            && let Some(data_bps) = data_bitrate
        {
            let dbr = data_bps.max(1) as u64;
            let bytes = self.len as u64;
            let arb_bits = if self.extended { 60u64 } else { 36u64 };
            let crc_bits = if bytes <= 16 { 22u64 } else { 27u64 };
            let data_bits = 8 * bytes + (8 * bytes) / 4 + crc_bits + 2;
            let tail_bits = 10u64; // ACK + EOF + IFS at nominal
            return ((arb_bits + tail_bits) * 1_000_000_000) / nom
                + (data_bits * 1_000_000_000) / dbr;
        }
        let bits = self.worst_case_bits() as u64;
        (bits * 1_000_000_000) / nom
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedSignalValue {
    pub name: String,
    pub raw: i64,
    pub raw_u64: u64,
    pub physical: f64,
    pub unit: String,
    #[serde(default)]
    pub enum_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedFrame {
    pub timestamp_ns: u64,
    pub channel: u8,
    pub id: u32,
    pub extended: bool,
    pub message_name: String,
    pub signals: Vec<DecodedSignalValue>,
    #[serde(default)]
    pub e2e_ok: Option<bool>,
    #[serde(default)]
    pub e2e_status: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SignalSample {
    pub timestamp_ns: u64,
    pub value: f64,
    pub raw: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SignalStats {
    pub count: usize,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub rms: f64,
    pub first_ns: u64,
    pub last_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MinMaxBucket {
    pub start_ns: u64,
    pub end_ns: u64,
    pub min: f64,
    pub max: f64,
    pub first: f64,
    pub last: f64,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SignalSeries {
    pub path: String,
    pub unit: String,
    pub timestamps_ns: Vec<u64>,
    pub values: Vec<f64>,
    pub raws: Vec<i64>,
}

impl SignalSeries {
    pub fn new(path: impl Into<String>, unit: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            unit: unit.into(),
            timestamps_ns: Vec::new(),
            values: Vec::new(),
            raws: Vec::new(),
        }
    }

    pub fn push(&mut self, timestamp_ns: u64, value: f64, raw: i64) {
        self.timestamps_ns.push(timestamp_ns);
        self.values.push(value);
        self.raws.push(raw);
    }

    pub fn len(&self) -> usize {
        self.timestamps_ns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.timestamps_ns.is_empty()
    }

    /// Zero-order-hold lookup at `timestamp_ns` (returns the most recent sample `<= timestamp_ns`).
    pub fn value_at_ns(&self, timestamp_ns: u64) -> Option<f64> {
        if self.timestamps_ns.is_empty() {
            return None;
        }
        match self.timestamps_ns.binary_search(&timestamp_ns) {
            Ok(idx) => Some(self.values[idx]),
            Err(0) => None,
            Err(idx) => Some(self.values[idx - 1]),
        }
    }

    pub fn stats(&self) -> Option<SignalStats> {
        if self.values.is_empty() {
            return None;
        }
        let mut min = f64::INFINITY;
        let mut max = f64::NEG_INFINITY;
        let mut sum = 0.0;
        let mut sq_sum = 0.0;
        for &v in &self.values {
            if v < min {
                min = v;
            }
            if v > max {
                max = v;
            }
            sum += v;
            sq_sum += v * v;
        }
        let n = self.values.len() as f64;
        Some(SignalStats {
            count: self.values.len(),
            min,
            max,
            mean: sum / n,
            rms: (sq_sum / n).sqrt(),
            first_ns: *self.timestamps_ns.first().unwrap(),
            last_ns: *self.timestamps_ns.last().unwrap(),
        })
    }

    /// Min/max envelope downsampling for high-FPS oscilloscope rendering over arbitrary zoom windows.
    pub fn downsample_minmax(
        &self,
        start_ns: u64,
        end_ns: u64,
        buckets: usize,
    ) -> Vec<MinMaxBucket> {
        if self.is_empty() || buckets == 0 || end_ns <= start_ns {
            return Vec::new();
        }
        let lo = self.timestamps_ns.partition_point(|&t| t < start_ns);
        let hi = self.timestamps_ns.partition_point(|&t| t <= end_ns);
        if lo >= hi {
            return Vec::new();
        }
        let span = (end_ns - start_ns) as f64;
        let mut out = Vec::with_capacity(buckets);
        let mut idx = lo;
        for b in 0..buckets {
            let b_start = start_ns + ((b as f64 / buckets as f64) * span) as u64;
            let b_end = if b + 1 == buckets {
                end_ns
            } else {
                start_ns + (((b + 1) as f64 / buckets as f64) * span) as u64
            };
            let mut min = f64::INFINITY;
            let mut max = f64::NEG_INFINITY;
            let mut first = 0.0;
            let mut last = 0.0;
            let mut count = 0usize;
            while idx < hi && self.timestamps_ns[idx] <= b_end {
                let v = self.values[idx];
                if count == 0 {
                    first = v;
                }
                last = v;
                if v < min {
                    min = v;
                }
                if v > max {
                    max = v;
                }
                count += 1;
                idx += 1;
            }
            if count > 0 {
                out.push(MinMaxBucket {
                    start_ns: b_start,
                    end_ns: b_end,
                    min,
                    max,
                    first,
                    last,
                    count,
                });
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TraceMetadata {
    pub source_format: String,
    pub start_epoch_ns: u64,
    pub channels: Vec<u8>,
    pub frame_count: usize,
    pub duration_ns: u64,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TraceLog {
    pub metadata: TraceMetadata,
    pub frames: Vec<BusFrame>,
}

impl TraceLog {
    pub fn from_frames(source_format: impl Into<String>, frames: Vec<BusFrame>) -> Self {
        let mut channels = Vec::new();
        for f in &frames {
            if !channels.contains(&f.channel) {
                channels.push(f.channel);
            }
        }
        channels.sort_unstable();
        let duration_ns = match (frames.first(), frames.last()) {
            (Some(a), Some(b)) => b.timestamp_ns.saturating_sub(a.timestamp_ns),
            _ => 0,
        };
        Self {
            metadata: TraceMetadata {
                source_format: source_format.into(),
                start_epoch_ns: 0,
                channels,
                frame_count: frames.len(),
                duration_ns,
                notes: Vec::new(),
            },
            frames,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_frame_bit_times_and_fd_dlc_table() {
        let f = BusFrame::can(1_000, 0, 0x100, &[1, 2, 3, 4, 5, 6, 7, 8]);
        // Classic CAN 11-bit 8-byte worst case: 47 + 64 + floor((34+64-1)/4) = 111 + 24 = 135 bits
        assert_eq!(f.worst_case_bits(), 135);
        // At 500 kbps, 135 bits = 270 us = 270_000 ns
        assert_eq!(f.air_time_ns(500_000, None), 270_000);

        assert_eq!(BusFrame::can_fd_len_from_dlc(15), 64);
        assert_eq!(BusFrame::dlc_from_len(64), 15);
        assert_eq!(BusFrame::can_fd_len_from_dlc(12), 24);
        assert_eq!(BusFrame::dlc_from_len(20), 11);
    }

    #[test]
    fn bus_frame_serde_roundtrip() {
        let f = BusFrame::can_fd(999_000, 1, 0x18FEF100, true, true, &[0xAA; 24]);
        let json = serde_json::to_string(&f).unwrap();
        let back: BusFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(f, back);
    }

    #[test]
    fn signal_series_zoh_and_downsample() {
        let mut s = SignalSeries::new("Motor.RPM", "rpm");
        for i in 0..100u64 {
            s.push(i * 10_000_000, (i as f64) * 50.0, (i * 50) as i64);
        }
        assert_eq!(s.value_at_ns(0), Some(0.0));
        assert_eq!(s.value_at_ns(25_000_000), Some(100.0));
        let buckets = s.downsample_minmax(0, 990_000_000, 10);
        assert_eq!(buckets.len(), 10);
        assert_eq!(buckets[0].min, 0.0);
        assert_eq!(buckets.last().unwrap().max, 4950.0);
    }
}
