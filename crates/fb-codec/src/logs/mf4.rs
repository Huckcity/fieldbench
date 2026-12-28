//! ASAM MDF 4.10 (`.mf4`) Native Binary Measurement Format Reader & Writer.
//!
//! Pure-Rust, WASM32-compatible implementation supporting:
//! - 64-byte `MDF     4.10` ID block
//! - `##HD`, `##FH`, `##MD`, `##DG`, `##CG`, `##SI`, `##CN`, `##CC`, `##TX`, `##DT`, `##DZ`, `##DL`
//! - Zlib-compressed (`##DZ`, deflate & transpose+deflate) and uncompressed (`##DT`) data blocks
//! - **Raw CAN bus logging** (`CAN_DataFrame` channel group with timestamp, BusChannel, ID, IDE,
//!   Dir, EDL, BRS, ESI, RTR, ErrorFrame, DLC, DataLength, DataBytes — readable by `asammdf`!)
//! - **Decoded physical signal channels** (`time` master + `f64` physical channels — readable
//!   directly in `asammdf` via `mdf.get(signal_name)`!)

use fb_core::{BusFrame, FbError, FbResult, FrameDir, SignalSeries, TraceLog};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{Read, Write};

const MDF_ID_MAGIC: &[u8; 8] = b"MDF     ";
/// ID-block magic of a file whose logger lost power or never closed it (CANedge writes all logs so).
const MDF_UNFINALIZED_MAGIC: &[u8; 8] = b"UnFinMF ";
const MDF_VERSION_STR: &[u8; 8] = b"4.10    ";
const MDF_PROGRAM_ID: &[u8; 8] = b"fbcodec ";
const MDF_VERSION_NUM: u16 = 410;

const FLAG_CG_VLSD: u16 = 0x0001;
const FLAG_CG_BUS_EVENT: u16 = 0x0002;
const FLAG_CN_BUS_EVENT: u32 = 0x0400;
const SOURCE_BUS: u8 = 2;
const BUS_TYPE_CAN: u8 = 2;

const CN_TYPE_VALUE: u8 = 0;
const CN_TYPE_VLSD: u8 = 1;
const CN_TYPE_MASTER: u8 = 2;
const CN_TYPE_VIRTUAL: u8 = 6;
const SYNC_TYPE_NONE: u8 = 0;
const SYNC_TYPE_TIME: u8 = 1;

const DT_UINT_LE: u8 = 0;
const DT_UINT_BE: u8 = 1;
const DT_INT_LE: u8 = 2;
const DT_INT_BE: u8 = 3;
const DT_REAL_LE: u8 = 4;
const DT_REAL_BE: u8 = 5;
const DT_BYTEARRAY: u8 = 10;

const MAX_DECOMPRESSED_DZ_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_MDF_LINKS_DEPTH: usize = 4096;

/// Write options for ASAM MDF 4.10 `.mf4` files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mf4WriteOptions {
    /// If `true`, write `##DZ` zlib-compressed data blocks; if `false`, write raw `##DT` blocks.
    pub compress: bool,
    /// Zlib compression level (1..=9, default 6).
    pub compression_level: u32,
}

impl Default for Mf4WriteOptions {
    fn default() -> Self {
        Self {
            compress: false,
            compression_level: 6,
        }
    }
}

// ============================================================================
// Low-level 8-byte aligned MDF4 Binary Builder
// ============================================================================

struct Mf4Builder {
    buf: Vec<u8>,
}

impl Mf4Builder {
    fn new() -> Self {
        let mut buf = vec![0u8; 64];
        buf[0..8].copy_from_slice(MDF_ID_MAGIC);
        buf[8..16].copy_from_slice(MDF_VERSION_STR);
        buf[16..24].copy_from_slice(MDF_PROGRAM_ID);
        buf[28..30].copy_from_slice(&MDF_VERSION_NUM.to_le_bytes());
        Self { buf }
    }

    fn align8(&mut self) {
        let rem = self.buf.len() % 8;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (8 - rem), 0);
        }
    }

    fn patch_u64(&mut self, offset: usize, val: u64) {
        self.buf[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn write_block(&mut self, id: &[u8; 4], links: &[u64], data: &[u8]) -> u64 {
        self.align8();
        let addr = self.buf.len() as u64;
        let block_len = (24 + links.len() * 8 + data.len()) as u64;
        self.buf.extend_from_slice(id);
        self.buf.extend_from_slice(&0u32.to_le_bytes());
        self.buf.extend_from_slice(&block_len.to_le_bytes());
        self.buf
            .extend_from_slice(&(links.len() as u64).to_le_bytes());
        for &l in links {
            self.buf.extend_from_slice(&l.to_le_bytes());
        }
        self.buf.extend_from_slice(data);
        self.align8();
        addr
    }

    fn write_tx(&mut self, text: &str) -> u64 {
        let mut data = text.as_bytes().to_vec();
        data.push(0); // NUL terminator
        while !data.len().is_multiple_of(8) {
            data.push(0);
        }
        self.write_block(b"##TX", &[], &data)
    }

    fn write_md(&mut self, xml: &str) -> u64 {
        let mut data = xml.as_bytes().to_vec();
        data.push(0);
        while !data.len().is_multiple_of(8) {
            data.push(0);
        }
        self.write_block(b"##MD", &[], &data)
    }

    fn write_fh(&mut self, time_ns: u64) -> u64 {
        let md_addr = self.write_md(
            "<FHcomment><TX>Created by Fieldbench fb-codec</TX><tool_id>Fieldbench</tool_id><tool_vendor>Fieldbench</tool_vendor><tool_version>0.2.0</tool_version></FHcomment>",
        );
        let mut data = [0u8; 16];
        data[0..8].copy_from_slice(&time_ns.to_le_bytes());
        self.write_block(b"##FH", &[0, md_addr], &data)
    }

    fn write_si_can(&mut self) -> u64 {
        let name_addr = self.write_tx("CAN");
        let path_addr = self.write_tx("CAN");
        let mut data = [0u8; 8];
        data[0] = SOURCE_BUS;
        data[1] = BUS_TYPE_CAN;
        self.write_block(b"##SI", &[name_addr, path_addr, 0], &data)
    }

    fn write_data_block(&mut self, raw: &[u8], opts: Mf4WriteOptions) -> FbResult<u64> {
        if raw.is_empty() {
            return Ok(0);
        }
        if opts.compress {
            let mut encoder =
                ZlibEncoder::new(Vec::new(), Compression::new(opts.compression_level));
            encoder.write_all(raw)?;
            let compressed = encoder.finish()?;
            let mut dz_data = Vec::with_capacity(24 + compressed.len());
            dz_data.extend_from_slice(b"DT"); // dz_org_block_type
            dz_data.push(0); // dz_zip_type = 0 (deflate)
            dz_data.push(0); // reserved
            dz_data.extend_from_slice(&0u32.to_le_bytes()); // dz_zip_parameter
            dz_data.extend_from_slice(&(raw.len() as u64).to_le_bytes()); // dz_org_data_length
            dz_data.extend_from_slice(&(compressed.len() as u64).to_le_bytes()); // dz_data_length
            dz_data.extend_from_slice(&compressed);
            Ok(self.write_block(b"##DZ", &[], &dz_data))
        } else {
            Ok(self.write_block(b"##DT", &[], raw))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_cn(
        &mut self,
        next_cn: u64,
        composition: u64,
        name: &str,
        unit: Option<&str>,
        cn_type: u8,
        sync_type: u8,
        data_type: u8,
        bit_offset: u8,
        byte_offset: u32,
        bit_count: u32,
        flags: u32,
    ) -> u64 {
        let tx_name = self.write_tx(name);
        let tx_unit = match unit {
            Some(u) if !u.is_empty() => self.write_tx(u),
            _ => 0,
        };
        let mut data = [0u8; 72];
        data[0] = cn_type;
        data[1] = sync_type;
        data[2] = data_type;
        data[3] = bit_offset;
        data[4..8].copy_from_slice(&byte_offset.to_le_bytes());
        data[8..12].copy_from_slice(&bit_count.to_le_bytes());
        data[12..16].copy_from_slice(&flags.to_le_bytes());
        // Links: [cn_next, cn_composition, tx_name, si_source, cc_conv, cn_data, md_unit, md_comment]
        self.write_block(
            b"##CN",
            &[next_cn, composition, tx_name, 0, 0, 0, tx_unit, 0],
            &data,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn write_cg(
        &mut self,
        cn_first: u64,
        acq_name: &str,
        si_source: u64,
        cycles: u64,
        flags: u16,
        path_separator: u16,
        data_bytes: u32,
    ) -> u64 {
        let tx_acq = self.write_tx(acq_name);
        let mut data = [0u8; 32];
        data[0..8].copy_from_slice(&0u64.to_le_bytes()); // record_id
        data[8..16].copy_from_slice(&cycles.to_le_bytes());
        data[16..18].copy_from_slice(&flags.to_le_bytes());
        data[18..20].copy_from_slice(&path_separator.to_le_bytes());
        data[24..28].copy_from_slice(&data_bytes.to_le_bytes());
        data[28..32].copy_from_slice(&0u32.to_le_bytes()); // inval_bytes
        self.write_block(b"##CG", &[0, cn_first, tx_acq, si_source, 0, 0], &data)
    }

    fn write_dg(&mut self, dg_next: u64, cg_first: u64, dg_data: u64) -> u64 {
        let data = [0u8; 8]; // dg_rec_id_size = 0
        self.write_block(b"##DG", &[dg_next, cg_first, dg_data, 0], &data)
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

// ============================================================================
// Raw CAN Bus Logging Writer (`CAN_DataFrame` channel group)
// ============================================================================

/// Fixed 80-byte record layout for `CAN_DataFrame` bus logging:
/// - `0..8`:   `t` (`f64` seconds, time master)
/// - `8..80`:  `CAN_DataFrame` (72-byte structure bytearray)
/// - `8..9`:   `CAN_DataFrame.BusChannel` (`u8`)
/// - `9..13`:  `CAN_DataFrame.ID` (`u32` LE, 29-bit masked arbitration ID)
/// - `13`:     flags byte: bit0=`IDE`, bit1=`Dir`, bit2=`EDL`, bit3=`BRS`, bit4=`ESI`, bit5=`RTR`, bit6=`ErrorFrame`
/// - `14`:     `CAN_DataFrame.DLC` (`u8`, 0..15)
/// - `15`:     `CAN_DataFrame.DataLength` (`u8`, 0..64)
/// - `16..80`: `CAN_DataFrame.DataBytes` (64-byte array)
const CAN_RECORD_BYTES: usize = 80;

/// Write raw CAN / CAN-FD frames to an ASAM MDF 4.10 `.mf4` file (`CAN_DataFrame` bus logging).
pub fn write_mf4_can(frames: &[BusFrame]) -> FbResult<Vec<u8>> {
    write_mf4_can_with_options(frames, Mf4WriteOptions::default())
}

/// Write raw CAN / CAN-FD frames to an ASAM MDF 4.10 `.mf4` file with compression options.
pub fn write_mf4_can_with_options(frames: &[BusFrame], opts: Mf4WriteOptions) -> FbResult<Vec<u8>> {
    let mut b = Mf4Builder::new();

    // Reserve ##HD at offset 0x40 (104 bytes, 6 links at offsets 0x58..0x88)
    let hd_addr = b.write_block(b"##HD", &[0, 0, 0, 0, 0, 0], &[0u8; 32]);
    let fh_addr = b.write_fh(0);

    // Serialize all CAN frame records
    let mut raw = Vec::with_capacity(frames.len() * CAN_RECORD_BYTES);
    for f in frames {
        let mut rec = [0u8; CAN_RECORD_BYTES];
        let ts_s = (f.timestamp_ns as f64) * 1e-9;
        rec[0..8].copy_from_slice(&ts_s.to_le_bytes());
        rec[8] = f.channel;
        let masked_id = if f.extended {
            f.id & 0x1FFF_FFFF
        } else {
            f.id & 0x7FF
        };
        rec[9..13].copy_from_slice(&masked_id.to_le_bytes());
        let mut flags_byte = 0u8;
        if f.extended {
            flags_byte |= 1 << 0;
        }
        if matches!(f.dir, FrameDir::Tx) {
            flags_byte |= 1 << 1;
        }
        if f.fd {
            flags_byte |= 1 << 2;
        }
        if f.brs {
            flags_byte |= 1 << 3;
        }
        if f.esi {
            flags_byte |= 1 << 4;
        }
        if f.rtr {
            flags_byte |= 1 << 5;
        }
        if f.error_frame {
            flags_byte |= 1 << 6;
        }
        rec[13] = flags_byte;
        rec[14] = f.dlc_code();
        let len = (f.len as usize).min(64);
        rec[15] = len as u8;
        rec[16..16 + len].copy_from_slice(&f.data[..len]);
        raw.extend_from_slice(&rec);
    }

    let data_addr = b.write_data_block(&raw, opts)?;
    let si_addr = b.write_si_can();

    // Build CAN_DataFrame sub-channels via cn_composition (full ASAM MDF4 Bus Logging names)
    let cn_databytes = b.write_cn(
        0,
        0,
        "CAN_DataFrame.DataBytes",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_BYTEARRAY,
        0,
        16,
        64 * 8,
        FLAG_CN_BUS_EVENT,
    );
    let cn_datalen = b.write_cn(
        cn_databytes,
        0,
        "CAN_DataFrame.DataLength",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        0,
        15,
        8,
        FLAG_CN_BUS_EVENT,
    );
    let cn_dlc = b.write_cn(
        cn_datalen,
        0,
        "CAN_DataFrame.DLC",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        0,
        14,
        8,
        FLAG_CN_BUS_EVENT,
    );
    let cn_err = b.write_cn(
        cn_dlc,
        0,
        "CAN_DataFrame.ErrorFrame",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        6,
        13,
        1,
        FLAG_CN_BUS_EVENT,
    );
    let cn_rtr = b.write_cn(
        cn_err,
        0,
        "CAN_DataFrame.RTR",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        5,
        13,
        1,
        FLAG_CN_BUS_EVENT,
    );
    let cn_esi = b.write_cn(
        cn_rtr,
        0,
        "CAN_DataFrame.ESI",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        4,
        13,
        1,
        FLAG_CN_BUS_EVENT,
    );
    let cn_brs = b.write_cn(
        cn_esi,
        0,
        "CAN_DataFrame.BRS",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        3,
        13,
        1,
        FLAG_CN_BUS_EVENT,
    );
    let cn_edl = b.write_cn(
        cn_brs,
        0,
        "CAN_DataFrame.EDL",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        2,
        13,
        1,
        FLAG_CN_BUS_EVENT,
    );
    let cn_dir = b.write_cn(
        cn_edl,
        0,
        "CAN_DataFrame.Dir",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        1,
        13,
        1,
        FLAG_CN_BUS_EVENT,
    );
    let cn_ide = b.write_cn(
        cn_dir,
        0,
        "CAN_DataFrame.IDE",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        0,
        13,
        1,
        FLAG_CN_BUS_EVENT,
    );
    let cn_id = b.write_cn(
        cn_ide,
        0,
        "CAN_DataFrame.ID",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        0,
        9,
        32,
        FLAG_CN_BUS_EVENT,
    );
    let cn_bus_ch = b.write_cn(
        cn_id,
        0,
        "CAN_DataFrame.BusChannel",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_UINT_LE,
        0,
        8,
        8,
        FLAG_CN_BUS_EVENT,
    );

    // Parent structure channel `CAN_DataFrame` with cn_composition -> cn_bus_ch
    let cn_frame = b.write_cn(
        0,
        cn_bus_ch,
        "CAN_DataFrame",
        None,
        CN_TYPE_VALUE,
        SYNC_TYPE_NONE,
        DT_BYTEARRAY,
        0,
        8,
        72 * 8,
        FLAG_CN_BUS_EVENT,
    );

    // Master time channel `t`
    let cn_time = b.write_cn(
        cn_frame,
        0,
        "t",
        Some("s"),
        CN_TYPE_MASTER,
        SYNC_TYPE_TIME,
        DT_REAL_LE,
        0,
        0,
        64,
        0,
    );

    let cg_addr = b.write_cg(
        cn_time,
        "CAN_DataFrame",
        si_addr,
        frames.len() as u64,
        FLAG_CG_BUS_EVENT,
        b'.' as u16,
        CAN_RECORD_BYTES as u32,
    );
    let dg_addr = b.write_dg(0, cg_addr, data_addr);

    // Patch ##HD links: link[0] = dg_first, link[1] = fh_first
    b.patch_u64(hd_addr as usize + 24, dg_addr);
    b.patch_u64(hd_addr as usize + 32, fh_addr);

    Ok(b.finish())
}

// ============================================================================
// Decoded Physical Signal Channels Writer (`SignalSeries` -> ASAM MDF 4.10)
// ============================================================================

/// Write decoded physical signal series into an ASAM MDF 4.10 `.mf4` file.
///
/// Each `SignalSeries` is written with a `time` master channel (`f64`, unit `"s"`) and a
/// physical `f64` value channel carrying `series.path` and `series.unit` — directly readable
/// via `asammdf.MDF(...).get(series.path)`.
pub fn write_mf4_signals(series_list: &[SignalSeries]) -> FbResult<Vec<u8>> {
    write_mf4_signals_with_options(series_list, Mf4WriteOptions::default())
}

/// Write decoded physical signal series to an ASAM MDF 4.10 `.mf4` file with compression options.
pub fn write_mf4_signals_with_options(
    series_list: &[SignalSeries],
    opts: Mf4WriteOptions,
) -> FbResult<Vec<u8>> {
    let mut b = Mf4Builder::new();
    let hd_addr = b.write_block(b"##HD", &[0, 0, 0, 0, 0, 0], &[0u8; 32]);
    let fh_addr = b.write_fh(0);

    // Group series with identical timestamps into a single DG/CG when possible, preserving order.
    let mut groups: Vec<Vec<&SignalSeries>> = Vec::new();
    for s in series_list {
        if s.is_empty() {
            continue;
        }
        if let Some(last_grp) = groups.last_mut()
            && last_grp[0].timestamps_ns == s.timestamps_ns
        {
            last_grp.push(s);
            continue;
        }
        groups.push(vec![s]);
    }

    let mut dg_next: u64 = 0;
    for grp in groups.iter().rev() {
        let cycles = grp[0].len();
        let rec_bytes = 8 * (1 + grp.len());
        let mut raw = Vec::with_capacity(cycles * rec_bytes);
        for row in 0..cycles {
            let t_s = (grp[0].timestamps_ns[row] as f64) * 1e-9;
            raw.extend_from_slice(&t_s.to_le_bytes());
            for s in grp {
                raw.extend_from_slice(&s.values[row].to_le_bytes());
            }
        }
        let data_addr = b.write_data_block(&raw, opts)?;

        // Build channel chain in reverse: signals first, then master `time`
        let mut cn_next = 0u64;
        for (idx, s) in grp.iter().enumerate().rev() {
            let byte_off = ((idx + 1) * 8) as u32;
            let unit = if s.unit.is_empty() {
                None
            } else {
                Some(s.unit.as_str())
            };
            cn_next = b.write_cn(
                cn_next,
                0,
                &s.path,
                unit,
                CN_TYPE_VALUE,
                SYNC_TYPE_NONE,
                DT_REAL_LE,
                0,
                byte_off,
                64,
                0,
            );
        }
        let cn_time = b.write_cn(
            cn_next,
            0,
            "time",
            Some("s"),
            CN_TYPE_MASTER,
            SYNC_TYPE_TIME,
            DT_REAL_LE,
            0,
            0,
            64,
            0,
        );

        let cg_name = grp[0].path.split('.').next().unwrap_or("Signals");
        let cg_addr = b.write_cg(cn_time, cg_name, 0, cycles as u64, 0, 0, rec_bytes as u32);
        dg_next = b.write_dg(dg_next, cg_addr, data_addr);
    }

    b.patch_u64(hd_addr as usize + 24, dg_next);
    b.patch_u64(hd_addr as usize + 32, fh_addr);

    Ok(b.finish())
}

// ============================================================================
// ASAM MDF 4.x Binary Reader (##HD -> ##DG -> ##CG -> ##CN -> ##DT/##DZ/##DL)
// ============================================================================

#[inline]
fn r_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn r_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn r_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn r_f64(b: &[u8], off: usize) -> Option<f64> {
    Some(f64::from_bits(r_u64(b, off)?))
}

struct MdfBlock<'a> {
    id: &'a [u8; 4],
    links: Vec<u64>,
    data: &'a [u8],
}

fn parse_block(bytes: &[u8], addr: u64) -> FbResult<MdfBlock<'_>> {
    if addr == 0 {
        return Err(FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: "null block address".into(),
        });
    }
    let off = usize::try_from(addr).map_err(|_| FbError::Parse {
        format: "mf4".into(),
        line: 0,
        message: "block address overflow".into(),
    })?;
    if off.checked_add(24).is_none_or(|e| e > bytes.len()) {
        return Err(FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: format!("block header out of bounds at 0x{:X}", addr),
        });
    }
    let id: &[u8; 4] = bytes[off..off + 4].try_into().unwrap();
    let block_len = r_u64(bytes, off + 8).unwrap_or(0) as usize;
    let link_count = r_u64(bytes, off + 16).unwrap_or(0) as usize;
    if block_len < 24 || link_count > block_len / 8 {
        return Err(FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: format!(
                "invalid block length {} or link count {}",
                block_len, link_count
            ),
        });
    }
    let links_bytes = link_count.checked_mul(8).ok_or_else(|| FbError::Parse {
        format: "mf4".into(),
        line: 0,
        message: "link count overflow".into(),
    })?;
    let data_start = 24usize
        .checked_add(links_bytes)
        .ok_or_else(|| FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: "block header overflow".into(),
        })?;
    if data_start > block_len || off.checked_add(block_len).is_none_or(|e| e > bytes.len()) {
        return Err(FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: format!("block payload out of bounds at 0x{:X}", addr),
        });
    }
    let mut links = Vec::with_capacity(link_count);
    for i in 0..link_count {
        links.push(r_u64(bytes, off + 24 + i * 8).unwrap_or(0));
    }
    let data = &bytes[off + data_start..off + block_len];
    Ok(MdfBlock { id, links, data })
}

fn read_text_block(bytes: &[u8], addr: u64) -> String {
    if addr == 0 {
        return String::new();
    }
    let Ok(blk) = parse_block(bytes, addr) else {
        return String::new();
    };
    if blk.id != b"##TX" && blk.id != b"##MD" {
        return String::new();
    }
    let end = blk
        .data
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(blk.data.len());
    let raw = String::from_utf8_lossy(&blk.data[..end]).trim().to_string();
    // If ##MD XML contains <TX>...</TX>, extract inner text for unit/name
    if blk.id == b"##MD"
        && let (Some(s), Some(e)) = (raw.find("<TX>"), raw.find("</TX>"))
        && e >= s + 4
    {
        return raw[s + 4..e].trim().to_string();
    }
    raw
}

#[derive(Debug, Clone)]
struct ParsedChannel {
    name: String,
    unit: String,
    cn_type: u8,
    sync_type: u8,
    data_type: u8,
    bit_offset: u8,
    byte_offset: usize,
    bit_count: usize,
    linear_conv: Option<(f64, f64)>, // (offset P1, factor P2)
    data_addr: u64,                  // cn_data: ##SD or VLSD ##CG for variable-length channels
}

fn read_conversion(bytes: &[u8], cc_addr: u64) -> Option<(f64, f64)> {
    if cc_addr == 0 {
        return None;
    }
    let blk = parse_block(bytes, cc_addr).ok()?;
    if blk.id != b"##CC" || blk.data.len() < 16 {
        return None;
    }
    let cc_type = blk.data[0];
    if cc_type == 1 && blk.data.len() >= 32 {
        // Linear conversion: cc_val_count at offset 6..8, values start at offset 16 (P1, P2)
        // Standard ##CC data layout: cc_type(1), precision(1), flags(2), ref_count(2), val_count(2), min(8), max(8), vals...
        if blk.data.len() >= 40 {
            let p1 = r_f64(blk.data, 24)?;
            let p2 = r_f64(blk.data, 32)?;
            return Some((p1, p2));
        }
    }
    None
}

fn collect_channels(
    bytes: &[u8],
    first_cn: u64,
    prefix: Option<&str>,
    sep: char,
    out: &mut Vec<ParsedChannel>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    let mut addr = first_cn;
    let mut guard = 0usize;
    while addr != 0 && guard < MAX_MDF_LINKS_DEPTH {
        guard += 1;
        let Ok(blk) = parse_block(bytes, addr) else {
            break;
        };
        if blk.id != b"##CN" || blk.links.len() < 7 || blk.data.len() < 16 {
            break;
        }
        let next_cn = blk.links[0];
        let comp_addr = blk.links[1];
        let tx_name = blk.links[2];
        let cc_addr = blk.links[4];
        let data_addr = blk.links[5];
        let md_unit = blk.links[6];

        let raw_name = read_text_block(bytes, tx_name);
        let full_name = match prefix {
            Some(p) if !p.is_empty() && !raw_name.starts_with(p) => {
                format!("{}{}{}", p, sep, raw_name)
            }
            _ => raw_name,
        };
        let unit = read_text_block(bytes, md_unit);

        let cn_type = blk.data[0];
        let sync_type = blk.data[1];
        let data_type = blk.data[2];
        let bit_offset = blk.data[3];
        let byte_offset = r_u32(blk.data, 4).unwrap_or(0) as usize;
        let bit_count = r_u32(blk.data, 8).unwrap_or(0) as usize;
        let linear_conv = read_conversion(bytes, cc_addr);

        out.push(ParsedChannel {
            name: full_name.clone(),
            unit,
            cn_type,
            sync_type,
            data_type,
            bit_offset,
            byte_offset,
            bit_count,
            linear_conv,
            data_addr,
        });

        if comp_addr != 0
            && let Ok(comp_blk) = parse_block(bytes, comp_addr)
            && comp_blk.id == b"##CN"
        {
            collect_channels(bytes, comp_addr, Some(&full_name), sep, out, depth + 1);
        }

        addr = next_cn;
    }
}

fn mf4_err(message: impl Into<String>) -> FbError {
    FbError::Parse {
        format: "mf4".into(),
        line: 0,
        message: message.into(),
    }
}

/// Concatenate the record bytes behind a data link: `##DT`/`##SD`/`##DZ`, or a `##DL` list of
/// them, optionally wrapped in the `##HL` header that compressed lists carry.
///
/// An unfinalized file leaves its last `##DT` with an empty length; its records run to the end
/// of the file.
fn read_data_payload(bytes: &[u8], data_addr: u64, unfinalized: bool) -> FbResult<Cow<'_, [u8]>> {
    if data_addr == 0 {
        return Ok(Cow::Borrowed(&[]));
    }
    let mut blk = parse_block(bytes, data_addr)?;
    let mut list_addr = data_addr;
    if blk.id == b"##HL" {
        list_addr = blk.links.first().copied().unwrap_or(0);
        if list_addr == 0 {
            return Ok(Cow::Borrowed(&[]));
        }
        blk = parse_block(bytes, list_addr)?;
    }
    if blk.id != b"##DL" {
        return read_leaf_block(bytes, list_addr, &blk, unfinalized);
    }

    let mut combined = Vec::new();
    let mut guard = 0usize;
    while list_addr != 0 && guard < MAX_MDF_LINKS_DEPTH {
        guard += 1;
        let dl = parse_block(bytes, list_addr)?;
        if dl.id != b"##DL" || dl.links.is_empty() {
            break;
        }
        for &child in dl.links[1..].iter().filter(|&&c| c != 0) {
            let leaf = parse_block(bytes, child)?;
            combined.extend_from_slice(&read_leaf_block(bytes, child, &leaf, unfinalized)?);
            if combined.len() as u64 > MAX_PAYLOAD_BYTES {
                return Err(mf4_err("data group is larger than 2 GiB"));
            }
        }
        list_addr = dl.links[0];
    }
    Ok(Cow::Owned(combined))
}

fn read_leaf_block<'a>(
    bytes: &'a [u8],
    addr: u64,
    blk: &MdfBlock<'a>,
    unfinalized: bool,
) -> FbResult<Cow<'a, [u8]>> {
    match blk.id {
        b"##DT" | b"##SD" if unfinalized && blk.data.is_empty() => {
            Ok(Cow::Borrowed(&bytes[addr as usize + 24..]))
        }
        b"##DT" | b"##SD" => Ok(Cow::Borrowed(blk.data)),
        b"##DZ" => decode_dz_block(blk.data).map(Cow::Owned),
        other => Err(mf4_err(format!(
            "unsupported data block {} (MDF 4.2 column storage is not supported)",
            String::from_utf8_lossy(other)
        ))),
    }
}

/// One channel group's records, located inside its data group's payload.
struct GroupRecords<'a> {
    channels: Vec<ParsedChannel>,
    payload: &'a [u8],
    /// Start offset of every record (after its record id).
    rows: Vec<usize>,
    data_bytes: usize,
    /// Variable-length streams (`[u32 length][bytes]…`) by `cn_data` address.
    vlsd: HashMap<u64, Vec<u8>>,
}

impl GroupRecords<'_> {
    fn record(&self, start: usize) -> &[u8] {
        &self.payload[start..start + self.data_bytes]
    }

    fn time_channel(&self) -> Option<&ParsedChannel> {
        self.channels
            .iter()
            .find(|c| c.cn_type == CN_TYPE_MASTER && c.sync_type == SYNC_TYPE_TIME)
    }

    /// The value a variable-length channel's record points at.
    fn vlsd_bytes(&self, ch: &ParsedChannel, rec: &[u8]) -> Option<&[u8]> {
        let stream = self.vlsd.get(&ch.data_addr)?;
        let at = usize::try_from(extract_uint_le(rec, ch)?).ok()?;
        let len = r_u32(stream, at)? as usize;
        stream.get(at.checked_add(4)?..)?.get(..len)
    }
}

fn extract_uint_le(rec: &[u8], ch: &ParsedChannel) -> Option<u64> {
    let n = ch.bit_count.div_ceil(8);
    if n == 0 || n > 8 {
        return None;
    }
    let mut tmp = [0u8; 8];
    tmp[..n].copy_from_slice(rec.get(ch.byte_offset..ch.byte_offset + n)?);
    Some(u64::from_le_bytes(tmp))
}

/// Visit every channel group that has channels, sorted (one group per data group) or unsorted
/// (records of several groups interleaved behind a record id, the way loggers stream to disk).
fn for_each_group(
    bytes: &[u8],
    mut visit: impl FnMut(&GroupRecords<'_>) -> FbResult<()>,
) -> FbResult<()> {
    struct Cg {
        addr: u64,
        cn_first: u64,
        record_id: u64,
        cycles: usize,
        vlsd: bool,
        sep: char,
        data_bytes: usize,
        inval_bytes: usize,
        rows: Vec<usize>,
        stream: Vec<u8>,
    }

    let (mut dg_addr, unfinalized) = validate_mf4_header(bytes)?;
    let mut dg_guard = 0usize;
    while dg_addr != 0 && dg_guard < MAX_MDF_LINKS_DEPTH {
        dg_guard += 1;
        let dg = parse_block(bytes, dg_addr)?;
        if dg.id != b"##DG" || dg.links.len() < 3 {
            break;
        }
        let rec_id_size = dg.data.first().copied().unwrap_or(0) as usize;
        if !matches!(rec_id_size, 0 | 1 | 2 | 4 | 8) {
            return Err(mf4_err(format!("invalid record id size {rec_id_size}")));
        }

        let mut cgs: Vec<Cg> = Vec::new();
        let mut cg_addr = dg.links[1];
        while cg_addr != 0 && cgs.len() < MAX_MDF_LINKS_DEPTH {
            let cg = parse_block(bytes, cg_addr)?;
            if cg.id != b"##CG" || cg.links.len() < 2 || cg.data.len() < 32 {
                break;
            }
            cgs.push(Cg {
                addr: cg_addr,
                cn_first: cg.links[1],
                record_id: r_u64(cg.data, 0).unwrap_or(0),
                cycles: r_u64(cg.data, 8).unwrap_or(0) as usize,
                vlsd: r_u16(cg.data, 16).unwrap_or(0) & FLAG_CG_VLSD != 0,
                sep: match r_u16(cg.data, 18).unwrap_or(0) {
                    0 => '.',
                    c => char::from_u32(c as u32).unwrap_or('.'),
                },
                data_bytes: r_u32(cg.data, 24).unwrap_or(0) as usize,
                inval_bytes: r_u32(cg.data, 28).unwrap_or(0) as usize,
                rows: Vec::new(),
                stream: Vec::new(),
            });
            cg_addr = cg.links[0];
        }

        let payload = read_data_payload(bytes, dg.links[2], unfinalized)?;
        if rec_id_size == 0 {
            if let Some(cg) = cgs.first_mut() {
                let stride = cg.data_bytes.saturating_add(cg.inval_bytes);
                let available = payload.len().checked_div(stride).unwrap_or(0);
                let n = if unfinalized {
                    available
                } else {
                    available.min(cg.cycles)
                };
                cg.rows = (0..n).map(|r| r * stride).collect();
            }
        } else {
            let by_id: HashMap<u64, usize> = cgs
                .iter()
                .enumerate()
                .map(|(i, c)| (c.record_id, i))
                .collect();
            let mut at = 0usize;
            while at + rec_id_size <= payload.len() {
                let mut id = [0u8; 8];
                id[..rec_id_size].copy_from_slice(&payload[at..at + rec_id_size]);
                // An unknown id means a torn tail (or damage): nothing after it can be located.
                let Some(&i) = by_id.get(&u64::from_le_bytes(id)) else {
                    break;
                };
                at += rec_id_size;
                let cg = &mut cgs[i];
                let end = if cg.vlsd {
                    let Some(len) = r_u32(&payload, at) else {
                        break;
                    };
                    at.saturating_add(4).saturating_add(len as usize)
                } else {
                    at.saturating_add(cg.data_bytes)
                        .saturating_add(cg.inval_bytes)
                };
                if end > payload.len() {
                    break;
                }
                if cg.vlsd {
                    cg.stream.extend_from_slice(&payload[at..end]);
                } else {
                    cg.rows.push(at);
                }
                at = end;
            }
        }

        let mut streams: HashMap<u64, Vec<u8>> = HashMap::new();
        for cg in cgs.iter_mut().filter(|c| c.vlsd) {
            streams.insert(cg.addr, std::mem::take(&mut cg.stream));
        }
        for cg in cgs.iter_mut().filter(|c| !c.vlsd) {
            let mut channels = Vec::new();
            collect_channels(bytes, cg.cn_first, None, cg.sep, &mut channels, 0);
            let mut vlsd = HashMap::new();
            for ch in channels.iter().filter(|c| c.cn_type == CN_TYPE_VLSD) {
                let stream = match streams.get(&ch.data_addr) {
                    Some(s) => s.clone(),
                    None if ch.data_addr == 0 || cg.rows.is_empty() => continue,
                    None => read_data_payload(bytes, ch.data_addr, unfinalized)?.into_owned(),
                };
                vlsd.insert(ch.data_addr, stream);
            }
            visit(&GroupRecords {
                channels,
                payload: &payload,
                rows: std::mem::take(&mut cg.rows),
                data_bytes: cg.data_bytes,
                vlsd,
            })?;
        }

        dg_addr = dg.links[0];
    }
    Ok(())
}

fn decode_dz_block(data: &[u8]) -> FbResult<Vec<u8>> {
    if data.len() < 24 {
        return Err(FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: "truncated ##DZ header".into(),
        });
    }
    let zip_type = data[2];
    let zip_param = r_u32(data, 4).unwrap_or(0) as usize;
    let org_len = r_u64(data, 8).unwrap_or(0);
    let zip_len = r_u64(data, 16).unwrap_or(0) as usize;
    if org_len > MAX_DECOMPRESSED_DZ_BYTES || 24 + zip_len > data.len() {
        return Err(FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: "invalid ##DZ lengths".into(),
        });
    }
    let compressed = &data[24..24 + zip_len];
    let mut decoder = ZlibDecoder::new(compressed).take(MAX_DECOMPRESSED_DZ_BYTES);
    let mut out = Vec::with_capacity((org_len as usize).min(16 * 1024 * 1024));
    decoder.read_to_end(&mut out).map_err(|e| FbError::Parse {
        format: "mf4".into(),
        line: 0,
        message: format!("##DZ zlib decompression failed: {}", e),
    })?;

    if zip_type == 1 && zip_param > 0 && out.len() >= zip_param {
        // Un-transpose column-major transposed bytes back to row-major records
        let cols = zip_param;
        let rows = out.len() / cols;
        let rem = out.len() % cols;
        let mut untransposed = vec![0u8; out.len()];
        for c in 0..cols {
            for r in 0..rows {
                untransposed[r * cols + c] = out[c * rows + r];
            }
        }
        if rem > 0 {
            let tail_start = rows * cols;
            untransposed[tail_start..].copy_from_slice(&out[tail_start..]);
        }
        Ok(untransposed)
    } else {
        Ok(out)
    }
}

fn extract_channel_f64(rec: &[u8], ch: &ParsedChannel) -> Option<(f64, i64)> {
    let bo = ch.byte_offset;
    let bits = ch.bit_count;
    let bit_off = ch.bit_offset as usize;
    if bits == 0 {
        return None;
    }

    let (raw_f64, raw_i64) = match ch.data_type {
        DT_UINT_LE => {
            let byte_span = (bit_off + bits).div_ceil(8);
            if byte_span > 8 || bo + byte_span > rec.len() {
                return None;
            }
            let mut tmp = [0u8; 16];
            tmp[..byte_span].copy_from_slice(&rec[bo..bo + byte_span]);
            let mask = if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            let v = ((u128::from_le_bytes(tmp) >> bit_off) as u64) & mask;
            (v as f64, v as i64)
        }
        DT_UINT_BE => {
            let byte_span = (bit_off + bits).div_ceil(8);
            if byte_span > 8 || bo + byte_span > rec.len() {
                return None;
            }
            let mut tmp = [0u8; 16];
            tmp[16 - byte_span..16].copy_from_slice(&rec[bo..bo + byte_span]);
            let trailing = byte_span * 8 - (bit_off + bits);
            let mask = if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            let v = ((u128::from_be_bytes(tmp) >> trailing) as u64) & mask;
            (v as f64, v as i64)
        }
        DT_INT_LE => {
            let byte_span = (bit_off + bits).div_ceil(8);
            if byte_span > 8 || bo + byte_span > rec.len() {
                return None;
            }
            let mut tmp = [0u8; 16];
            tmp[..byte_span].copy_from_slice(&rec[bo..bo + byte_span]);
            let mask = if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            let raw = ((u128::from_le_bytes(tmp) >> bit_off) as u64) & mask;
            let s = crate::bits::sign_extend(raw, bits as u16);
            (s as f64, s)
        }
        DT_INT_BE => {
            let byte_span = (bit_off + bits).div_ceil(8);
            if byte_span > 8 || bo + byte_span > rec.len() {
                return None;
            }
            let mut tmp = [0u8; 16];
            tmp[16 - byte_span..16].copy_from_slice(&rec[bo..bo + byte_span]);
            let trailing = byte_span * 8 - (bit_off + bits);
            let mask = if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            let raw = ((u128::from_be_bytes(tmp) >> trailing) as u64) & mask;
            let s = crate::bits::sign_extend(raw, bits as u16);
            (s as f64, s)
        }
        DT_REAL_LE => {
            if bits == 64 && bo + 8 <= rec.len() {
                let v = r_f64(rec, bo)?;
                (v, v as i64)
            } else if bits == 32 && bo + 4 <= rec.len() {
                let v = f32::from_bits(r_u32(rec, bo)?) as f64;
                (v, v as i64)
            } else {
                return None;
            }
        }
        DT_REAL_BE => {
            if bits == 64 && bo + 8 <= rec.len() {
                let v = f64::from_be_bytes(rec[bo..bo + 8].try_into().ok()?);
                (v, v as i64)
            } else if bits == 32 && bo + 4 <= rec.len() {
                let v = f32::from_be_bytes(rec[bo..bo + 4].try_into().ok()?) as f64;
                (v, v as i64)
            } else {
                return None;
            }
        }
        _ => return None,
    };

    let phys = if let Some((p1, p2)) = ch.linear_conv {
        p1 + p2 * raw_f64
    } else {
        raw_f64
    };
    Some((phys, raw_i64))
}

/// First data group address, and whether the file was never finalized.
fn validate_mf4_header(bytes: &[u8]) -> FbResult<(u64, bool)> {
    if bytes.len() < 64 + 104 {
        return Err(FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: format!("MF4 file too short: {} bytes", bytes.len()),
        });
    }
    let unfinalized = &bytes[0..8] == MDF_UNFINALIZED_MAGIC;
    if &bytes[0..8] != MDF_ID_MAGIC && !unfinalized {
        return Err(FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: "missing MDF ID block magic".into(),
        });
    }
    let hd = parse_block(bytes, 64)?;
    if hd.id != b"##HD" || hd.links.is_empty() {
        return Err(FbError::Parse {
            format: "mf4".into(),
            line: 0,
            message: "missing ##HD header block at offset 0x40".into(),
        });
    }
    Ok((hd.links[0], unfinalized))
}

/// What a bus-logging channel group records, from its composition channel's standard name.
#[derive(Clone, Copy, PartialEq)]
enum CanGroup {
    Data,
    Remote,
    Error,
}

fn can_group_kind(channels: &[ParsedChannel]) -> Option<CanGroup> {
    let has = |part: &str| channels.iter().any(|c| c.name.contains(part));
    if has("CAN_DataFrame") {
        Some(CanGroup::Data)
    } else if has("CAN_RemoteFrame") {
        Some(CanGroup::Remote)
    } else if has("CAN_ErrorFrame") {
        Some(CanGroup::Error)
    } else if ["LIN_", "FLX_", "ETH_", "MOST_"].iter().any(|p| has(p)) {
        None
    } else {
        // Loggers that skip the ASAM names but keep the member names.
        (has(".ID") && has(".DataBytes")).then_some(CanGroup::Data)
    }
}

/// Read raw CAN / CAN-FD frames from an ASAM MDF 4.x `.mf4` bus-logging file: data, remote and
/// error frame groups, sorted or unsorted, finalized or not, merged in time order.
///
/// A file with no CAN bus-logging group is an error rather than an empty trace.
pub fn read_mf4_can(bytes: &[u8]) -> FbResult<TraceLog> {
    let mut frames: Vec<BusFrame> = Vec::new();
    let mut can_groups = 0usize;
    let mut other_channels = 0usize;

    for_each_group(bytes, |g| {
        let Some(kind) = can_group_kind(&g.channels) else {
            other_channels += g
                .channels
                .iter()
                .filter(|c| c.cn_type == CN_TYPE_VALUE)
                .count();
            return Ok(());
        };
        can_groups += 1;
        let member = |name: &str| g.channels.iter().find(|c| c.name.ends_with(name));
        let ch_time = g.time_channel();
        let ch_id = member(".ID");
        let ch_data = member(".DataBytes");
        let ch_bus = member(".BusChannel");
        let ch_ide = member(".IDE");
        let ch_dir = member(".Dir");
        let ch_edl = member(".EDL");
        let ch_brs = member(".BRS");
        let ch_esi = member(".ESI");
        let ch_rtr = member(".RTR");
        let ch_err = member(".ErrorFrame");
        let ch_dlc = member(".DLC");
        let ch_len = member(".DataLength");
        if kind != CanGroup::Error && ch_id.is_none() {
            return Ok(());
        }

        frames.reserve(g.rows.len());
        for (row, &start) in g.rows.iter().enumerate() {
            let rec = g.record(start);
            let raw = |ch: Option<&ParsedChannel>| {
                let c = ch?;
                if c.cn_type == CN_TYPE_VIRTUAL {
                    // No bits in the record: the value is the conversion of the record index
                    // (older CANedge firmware stores constants such as BusChannel and IDE so).
                    let (p1, p2) = c.linear_conv.unwrap_or((0.0, 1.0));
                    return Some((p1 + p2 * row as f64) as i64);
                }
                extract_channel_f64(rec, c).map(|(_, r)| r)
            };
            let flag = |ch: Option<&ParsedChannel>| raw(ch).is_some_and(|r| r != 0);

            let ts_ns = ch_time
                .and_then(|ct| extract_channel_f64(rec, ct))
                .map(|(s, _)| (s.max(0.0) * 1e9).round() as u64)
                .unwrap_or(0);
            let raw_id = raw(ch_id).unwrap_or(0) as u32;
            let extended = raw(ch_ide).map_or((raw_id & 0x8000_0000) != 0, |r| r != 0);
            let id = raw_id & 0x1FFF_FFFF;
            let channel = raw(ch_bus).unwrap_or(0) as u8;
            let rtr = kind == CanGroup::Remote || flag(ch_rtr);
            let data_len = raw(ch_len)
                .map(|r| (r as usize).min(64))
                .or_else(|| raw(ch_dlc).map(|r| BusFrame::can_fd_len_from_dlc(r as u8) as usize));

            let data: &[u8] = match ch_data {
                Some(c) if c.cn_type == CN_TYPE_VLSD => g.vlsd_bytes(c, rec).ok_or_else(|| {
                    mf4_err(format!(
                        "frame {} points at data bytes that are not in the file",
                        frames.len() + 1
                    ))
                })?,
                Some(c) => rec
                    .get(c.byte_offset..)
                    .map_or(&[], |d| &d[..d.len().min(c.bit_count / 8)]),
                None => &[],
            };
            let want = data_len.unwrap_or(if ch_data.is_some() { 8 } else { 0 });
            let data = &data[..data.len().min(want).min(64)];

            let mut f = if flag(ch_edl) {
                BusFrame::can_fd(ts_ns, channel, id, extended, flag(ch_brs), data)
            } else if extended {
                BusFrame::can_ext(ts_ns, channel, id, data)
            } else {
                BusFrame::can(ts_ns, channel, id, data)
            };
            f.esi = flag(ch_esi);
            f.rtr = rtr;
            f.error_frame = kind == CanGroup::Error || flag(ch_err);
            f.dir = if flag(ch_dir) {
                FrameDir::Tx
            } else {
                FrameDir::Rx
            };
            if rtr {
                f.len = want.min(64) as u8;
            }
            frames.push(f);
        }
        Ok(())
    })?;

    if can_groups == 0 {
        return Err(mf4_err(if other_channels > 0 {
            format!(
                "no raw CAN frames in this file: it holds {other_channels} measured or decoded channels. Fieldbench reads MF4 bus logs (CAN_DataFrame groups)"
            )
        } else {
            "no raw CAN frames in this file".to_string()
        }));
    }
    if can_groups > 1 {
        frames.sort_by_key(|f| f.timestamp_ns);
    }
    Ok(TraceLog::from_frames("mf4", frames))
}

/// Read decoded physical signal channels from any ASAM MDF 4.x `.mf4` file.
pub fn read_mf4_signals(bytes: &[u8]) -> FbResult<Vec<SignalSeries>> {
    let mut out = Vec::new();
    for_each_group(bytes, |g| {
        let ch_time = g.time_channel();
        let value_channels: Vec<&ParsedChannel> = g
            .channels
            .iter()
            .filter(|c| c.cn_type == CN_TYPE_VALUE && c.data_type <= DT_REAL_BE && c.bit_count > 0)
            .collect();
        if value_channels.is_empty() || g.data_bytes == 0 {
            return Ok(());
        }
        let mut series_vec: Vec<SignalSeries> = value_channels
            .iter()
            .map(|c| SignalSeries::new(c.name.clone(), c.unit.clone()))
            .collect();
        for (row, &start) in g.rows.iter().enumerate() {
            let rec = g.record(start);
            let ts_ns = ch_time
                .and_then(|ct| extract_channel_f64(rec, ct))
                .map(|(s, _)| (s.max(0.0) * 1e9).round() as u64)
                .unwrap_or(row as u64);
            for (ci, ch) in value_channels.iter().enumerate() {
                if let Some((phys, raw)) = extract_channel_f64(rec, ch) {
                    series_vec[ci].push(ts_ns, phys, raw);
                }
            }
        }
        out.extend(series_vec);
        Ok(())
    })?;
    Ok(out)
}
