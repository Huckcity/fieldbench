use crate::output::{
    CliOutcome, CliResult, Table, TraceOutputFormat, encode_trace_bytes, parse_u8_hex,
    parse_u32_auto, print_json, write_bytes_atomic_parent,
};
use clap::{Args, Subcommand};
use fb_core::{DtcDef, FbError, FbResult, SplitMix64};
use fb_diag::{
    DEFAULT_FLASH_BASE, DiagSequence, DiagSequencer, DiagTransport, IsoTpEcuTransport, ObdResponse,
    UdsClient, VirtualEcu, VirtualObdResponder, XorRotateSecurityAlgo, decode_hex,
    decode_obd_response, encode_hex, is_supported_pids_query, obd_mode,
};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct DiagArgs {
    #[command(subcommand)]
    pub command: DiagCommand,
}

#[derive(Subcommand, Debug)]
pub enum DiagCommand {
    /// Send a raw UDS hex PDU over ISO-TP to a virtual ECU and decode the response & NRC
    Request {
        /// Hexadecimal UDS request PDU (e.g. "22 F1 90" or "22F190")
        hex: String,
        /// Target virtual ECU (bms | inverter)
        #[arg(long, default_value = "bms")]
        ecu: String,
        /// Use ISO-TP CAN-FD 64-byte framing
        #[arg(long)]
        can_fd: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Read or clear active/confirmed DTCs (ISO 14229 0x19 / 0x14) with SAE J2012 formatting
    Dtc {
        /// Target virtual ECU (bms | inverter)
        #[arg(long, default_value = "bms")]
        ecu: String,
        /// Clear all stored DTCs (0x14 0xFF 0xFF 0xFF) before reading back
        #[arg(long)]
        clear: bool,
        /// ISO 14229 DTC status mask byte in hex (default FF)
        #[arg(long, default_value = "FF")]
        status_mask: String,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Run a full ISO 14229-1 + ISO-TP multi-frame firmware flash campaign
    Flash {
        /// Optional firmware binary file to flash (synthesizes deterministic --size-kb image if omitted)
        firmware: Option<PathBuf>,
        /// Target virtual ECU (bms | inverter)
        #[arg(long, default_value = "bms")]
        ecu: String,
        /// Synthetic firmware image size in KiB when no firmware file is supplied
        #[arg(long, default_value_t = 64)]
        size_kb: usize,
        /// Target flash base address (hex or decimal)
        #[arg(long, default_value = "0x08000000")]
        base_addr: String,
        /// UDS SecurityAccess (0x27) level
        #[arg(long, default_value_t = 1)]
        security_level: u8,
        /// Requested TransferData (0x36) chunk size in bytes
        #[arg(long, default_value_t = 1024)]
        block_size: usize,
        /// Use ISO-TP CAN-FD 64-byte framing
        #[arg(long)]
        can_fd: bool,
        /// Transport backend (currently 'virtual')
        #[arg(long, default_value = "virtual")]
        transport: String,
        /// Optional trace output file capturing all ISO-TP wire frames (.blf, .asc, .mf4, etc.)
        #[arg(long)]
        trace_out: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Execute a declarative JSON diagnostic test campaign and exit non-zero on any step failure
    Sequence {
        /// Path to DiagSequence JSON file
        sequence: PathBuf,
        /// Target virtual ECU (bms | inverter)
        #[arg(long, default_value = "bms")]
        ecu: String,
        /// Use ISO-TP CAN-FD 64-byte framing
        #[arg(long)]
        can_fd: bool,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Query an SAE J1979 OBD-II Mode 01 PID (e.g. 0C for EngineRPM, 05 for CoolantTemp)
    Obd {
        /// Mode 01 PID in hex (e.g. 0C, 0x05, 0D, 5B, 00)
        pid_hex: String,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

fn build_virtual_ecu(ecu: &str) -> FbResult<VirtualEcu> {
    match ecu.trim().to_ascii_lowercase().as_str() {
        "bms" | "ev600-bms" | "ev600_bms" | "battery" => Ok(VirtualEcu::ev600_bms()),
        "inverter" | "inv" | "ev600-inverter" | "ev600_inverter" => {
            Ok(VirtualEcu::ev600_inverter())
        }
        other => Err(FbError::Validation(format!(
            "unknown virtual ECU '{other}' (expected 'bms' or 'inverter')"
        ))),
    }
}

fn build_transport(ecu: VirtualEcu, can_fd: bool) -> IsoTpEcuTransport {
    if can_fd {
        IsoTpEcuTransport::can_fd(ecu)
    } else {
        IsoTpEcuTransport::classic_can(ecu)
    }
}

pub fn synthesize_firmware_image(size_bytes: usize, seed: u64) -> Vec<u8> {
    let mut img = vec![0u8; size_bytes];
    let header = b"FIELDBENCH-EV600-FW-V2.5\0";
    let hlen = header.len().min(size_bytes);
    img[..hlen].copy_from_slice(&header[..hlen]);
    let mut rng = SplitMix64::new(seed);
    let mut i = hlen;
    while i < size_bytes {
        let w = rng.next_u64().to_le_bytes();
        let take = (size_bytes - i).min(8);
        img[i..i + take].copy_from_slice(&w[..take]);
        i += take;
    }
    img
}

struct DtcEntryRow {
    code_u24: u32,
    code_hex: String,
    j2012: String,
    status_mask: u8,
    status_hex: String,
    description: String,
}

pub fn run(args: DiagArgs) -> CliResult {
    match args.command {
        DiagCommand::Request {
            hex,
            ecu,
            can_fd,
            json,
        } => cmd_request(&hex, &ecu, can_fd, json),
        DiagCommand::Dtc {
            ecu,
            clear,
            status_mask,
            json,
        } => cmd_dtc(&ecu, clear, &status_mask, json),
        DiagCommand::Flash {
            firmware,
            ecu,
            size_kb,
            base_addr,
            security_level,
            block_size,
            can_fd,
            transport,
            trace_out,
            json,
        } => cmd_flash(
            firmware.as_deref(),
            &ecu,
            size_kb,
            &base_addr,
            security_level,
            block_size,
            can_fd,
            &transport,
            trace_out.as_deref(),
            json,
        ),
        DiagCommand::Sequence {
            sequence,
            ecu,
            can_fd,
            json,
        } => cmd_sequence(&sequence, &ecu, can_fd, json),
        DiagCommand::Obd { pid_hex, json } => cmd_obd(&pid_hex, json),
    }
}

fn cmd_request(hex_pdu: &str, ecu_name: &str, can_fd: bool, json: bool) -> CliResult {
    let req_bytes = decode_hex(hex_pdu)?;
    if req_bytes.is_empty() {
        return Err(FbError::Validation(
            "UDS request hex cannot be empty".into(),
        ));
    }
    let ecu = build_virtual_ecu(ecu_name)?;
    let ecu_label = ecu.db.ecu_name.clone();
    let mut transport = build_transport(ecu, can_fd);
    let _rsp = transport.send_raw(&req_bytes)?;
    let wire_frames = transport.wire_frames().len();
    let exchange = transport
        .exchanges()
        .last()
        .cloned()
        .ok_or_else(|| FbError::Diagnostic("no diagnostic exchange recorded".into()))?;

    let req_hex = encode_hex(&exchange.request);
    let rsp_hex = encode_hex(&exchange.response);
    let nrc_name = exchange.nrc.map(|n| n.name().to_string());
    let nrc_code = exchange.nrc.map(|n| n.code());

    if json {
        let dto = json!({
            "ecu": ecu_label,
            "tx_id": exchange.tx_id,
            "rx_id": exchange.rx_id,
            "request_hex": req_hex,
            "response_hex": rsp_hex,
            "service_name": exchange.service_name,
            "positive": exchange.positive,
            "nrc": nrc_name,
            "nrc_code": nrc_code,
            "summary": exchange.summary,
            "wire_frames": wire_frames,
            "exchange": exchange,
        });
        print_json(&dto)?;
    } else {
        println!(
            "UDS {} (TX 0x{:03X} -> RX 0x{:03X}, {} ISO-TP frame(s))",
            ecu_label, exchange.tx_id, exchange.rx_id, wire_frames
        );
        println!("  Request : {req_hex} ({})", exchange.service_name);
        println!(
            "  Response: {} [{}]",
            if rsp_hex.is_empty() {
                "<no response>".to_string()
            } else {
                rsp_hex
            },
            if exchange.positive {
                "POSITIVE"
            } else {
                "NEGATIVE"
            }
        );
        if let Some(nrc) = exchange.nrc {
            println!("  NRC     : 0x{:02X} ({})", nrc.code(), nrc.name());
        }
        println!("  Decoded : {}", exchange.summary);
    }

    Ok(CliOutcome::Ok)
}

fn cmd_dtc(ecu_name: &str, clear: bool, mask_hex: &str, json: bool) -> CliResult {
    let status_mask = parse_u8_hex(mask_hex)?;
    let ecu = build_virtual_ecu(ecu_name)?;
    let ecu_label = ecu.db.ecu_name.clone();
    let dtc_catalog = ecu.db.dtcs.clone();
    let mut client = UdsClient::new(IsoTpEcuTransport::classic_can(ecu));

    if clear {
        client.clear_dtcs(0xFFFFFF)?;
    }
    let records = client.read_dtcs(status_mask)?;
    let entries: Vec<DtcEntryRow> = records
        .iter()
        .map(|rec| {
            let desc = dtc_catalog
                .get(&rec.code)
                .map(|d| d.description.clone())
                .unwrap_or_else(|| "Manufacturer-specific DTC".to_string());
            DtcEntryRow {
                code_u24: rec.code,
                code_hex: format!("0x{:06X}", rec.code),
                j2012: DtcDef::format_j2012(rec.code),
                status_mask: rec.status,
                status_hex: format!("0x{:02X}", rec.status),
                description: desc,
            }
        })
        .collect();

    if json {
        let dtcs_json: Vec<_> = entries
            .iter()
            .map(|d| {
                json!({
                    "code_u24": d.code_u24,
                    "code_hex": d.code_hex,
                    "j2012": d.j2012,
                    "status_mask": d.status_mask,
                    "status_hex": d.status_hex,
                    "description": d.description,
                })
            })
            .collect();
        let rep = json!({
            "ecu": ecu_label,
            "cleared": clear,
            "status_mask": status_mask,
            "count": entries.len(),
            "dtcs": dtcs_json,
        });
        print_json(&rep)?;
    } else {
        println!(
            "DTC Report: {} | Cleared: {} | Mask: 0x{:02X} | Active/Stored: {}",
            ecu_label,
            if clear { "YES" } else { "NO" },
            status_mask,
            entries.len()
        );
        if entries.is_empty() {
            println!("  [OK] 0 DTCs stored.");
        } else {
            let mut tbl = Table::new(&["J2012", "RAW_24B", "STATUS", "DESCRIPTION"]);
            for d in &entries {
                tbl.push(vec![
                    d.j2012.clone(),
                    d.code_hex.clone(),
                    d.status_hex.clone(),
                    d.description.clone(),
                ]);
            }
            print!("{}", tbl.render());
        }
    }

    Ok(CliOutcome::Ok)
}

#[allow(clippy::too_many_arguments)]
fn cmd_flash(
    firmware_path: Option<&Path>,
    ecu_name: &str,
    size_kb: usize,
    base_addr_str: &str,
    security_level: u8,
    block_size: usize,
    can_fd: bool,
    transport_kind: &str,
    trace_out: Option<&Path>,
    json: bool,
) -> CliResult {
    if !transport_kind.eq_ignore_ascii_case("virtual") {
        return Err(FbError::Validation(format!(
            "unsupported diagnostic transport '{transport_kind}' (supported: 'virtual')"
        )));
    }
    let address = if base_addr_str.trim().is_empty() {
        DEFAULT_FLASH_BASE
    } else {
        parse_u32_auto(base_addr_str)?
    };
    let image = match firmware_path {
        Some(p) => std::fs::read(p)?,
        None => {
            if size_kb == 0 || size_kb > 256 {
                return Err(FbError::Validation(format!(
                    "size-kb must be between 1 and 256 KiB, got {size_kb}"
                )));
            }
            synthesize_firmware_image(size_kb * 1024, 0xF1A5_4001)
        }
    };

    let ecu = build_virtual_ecu(ecu_name)?;
    let ecu_label = ecu.db.ecu_name.clone();
    let mut client = UdsClient::new(build_transport(ecu, can_fd));
    let algo = XorRotateSecurityAlgo::ev600();
    let report = client.flash_firmware(address, &image, block_size, security_level, &algo)?;

    let mut trace_out_str = None;
    if let Some(op) = trace_out {
        let fmt = TraceOutputFormat::infer(None, op)?;
        let trace_log = client.transport().to_trace_log();
        let bytes = encode_trace_bytes(&trace_log.frames, fmt, None, false, true, None)?;
        write_bytes_atomic_parent(op, &bytes)?;
        trace_out_str = Some(op.display().to_string());
    }

    let exchanges = client.transport().exchanges().to_vec();

    if json {
        let mut dto = json!({
            "ecu": ecu_label,
            "address": report.address,
            "base_addr": report.address,
            "bytes_flashed": report.bytes_flashed,
            "bytes_transferred": report.bytes_flashed,
            "blocks_transferred": report.blocks_transferred,
            "block_size_used": report.block_size_used,
            "bsc_rollovers": report.bsc_rollovers,
            "crc32": report.crc32,
            "crc32_hex": format!("0x{:08X}", report.crc32),
            "verified": true,
            "wire_frames_used": report.wire_frames_used,
            "sw_version_after": report.sw_version_after,
            "exchanges": exchanges,
        });
        if let Some(ref p) = trace_out_str {
            dto["trace_out"] = json!(p);
        }
        print_json(&dto)?;
    } else {
        println!(
            "UDS Firmware Flash VERIFIED: {} ({})",
            ecu_label,
            if can_fd {
                "ISO-TP CAN-FD"
            } else {
                "ISO-TP Classic CAN"
            }
        );
        println!("  Base Address      : 0x{:08X}", report.address);
        println!(
            "  Bytes Transferred : {} bytes ({} blocks x {} B)",
            report.bytes_flashed, report.blocks_transferred, report.block_size_used
        );
        println!("  BSC Rollovers     : {}", report.bsc_rollovers);
        println!("  IEEE CRC-32       : 0x{:08X} [MATCH]", report.crc32);
        println!("  ISO-TP Wire Frames: {}", report.wire_frames_used);
        if let Some(ref sw) = report.sw_version_after {
            println!("  SW Version After  : {sw}");
        }
        if let Some(ref p) = trace_out_str {
            println!("  Wire Trace Saved  : {p}");
        }
    }

    Ok(CliOutcome::Ok)
}

fn cmd_sequence(seq_path: &Path, ecu_name: &str, can_fd: bool, json: bool) -> CliResult {
    let text = std::fs::read_to_string(seq_path)?;
    let seq = DiagSequence::from_json(&text)?;
    let ecu = build_virtual_ecu(ecu_name)?;
    let mut transport = build_transport(ecu, can_fd);
    let mut obd = VirtualObdResponder::ev600_hybrid();
    let algo = XorRotateSecurityAlgo::ev600();
    let report = DiagSequencer::new().run(&seq, &mut transport, &algo, Some(&mut obd));

    if json {
        print_json(&json!(report))?;
    } else {
        println!(
            "Diagnostic Sequence: {} | Status: {} | Passed: {}/{} | Elapsed: {:.2} ms",
            report.sequence_name,
            if report.passed { "PASS" } else { "FAIL" },
            report.passed_steps,
            report.passed_steps + report.failed_steps,
            (report.total_elapsed_ns as f64) / 1_000_000.0
        );
        let mut tbl =
            Table::new(&["#", "STEP", "STATUS", "MS", "DETAIL"]).with_right_align(&[0, 3]);
        for s in &report.steps {
            tbl.push(vec![
                (s.step_index + 1).to_string(),
                s.label.clone(),
                if s.passed { "PASS" } else { "FAIL" }.to_string(),
                format!("{:.2}", (s.elapsed_ns as f64) / 1_000_000.0),
                s.detail.clone(),
            ]);
        }
        print!("{}", tbl.render());
    }

    if report.passed {
        Ok(CliOutcome::Ok)
    } else {
        Ok(CliOutcome::Exit(1))
    }
}

fn cmd_obd(pid_hex: &str, json: bool) -> CliResult {
    let pid = parse_u8_hex(pid_hex)?;
    let mut obd = VirtualObdResponder::ev600_hybrid();

    if is_supported_pids_query(pid) {
        let rsp = obd
            .process_request(&[obd_mode::CURRENT_DATA, pid])
            .ok_or_else(|| FbError::Diagnostic("no OBD response".into()))?;
        let decoded = decode_obd_response(&rsp)?;
        let supported = match decoded {
            ObdResponse::CurrentData { supported_pids, .. } => supported_pids
                .into_iter()
                .map(|p| format!("0x{p:02X}"))
                .collect::<Vec<_>>(),
            other => {
                return Err(FbError::Diagnostic(format!(
                    "unexpected OBD supported-PIDs response: {other:?}"
                )));
            }
        };
        if json {
            let dto = json!({
                "mode": obd_mode::CURRENT_DATA,
                "pid": pid,
                "pid_hex": format!("0x{pid:02X}"),
                "name": format!("SupportedPIDs_0x{pid:02X}"),
                "physical": null,
                "unit": "",
                "raw_hex": encode_hex(&rsp),
                "supported_pids": supported,
            });
            print_json(&dto)?;
        } else {
            println!(
                "OBD-II Mode 01 PID 0x{pid:02X} (Supported PIDs): {} supported -> {}",
                supported.len(),
                supported.join(", ")
            );
        }
        return Ok(CliOutcome::Ok);
    }

    let decoded = obd.query_mode01_pid(pid)?;
    if json {
        let dto = json!({
            "mode": obd_mode::CURRENT_DATA,
            "pid": decoded.pid,
            "pid_hex": format!("0x{:02X}", decoded.pid),
            "name": decoded.name,
            "physical": decoded.value,
            "unit": decoded.unit,
            "raw_hex": encode_hex(&decoded.raw),
        });
        print_json(&dto)?;
    } else {
        println!(
            "OBD-II Mode 01 PID 0x{:02X} ({}): {:.3} {} [raw={}]",
            decoded.pid,
            decoded.name,
            decoded.value,
            decoded.unit,
            encode_hex(&decoded.raw)
        );
    }
    Ok(CliOutcome::Ok)
}
