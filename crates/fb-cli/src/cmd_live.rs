use crate::output::{CliOutcome, CliResult, Table, print_json};
use clap::{Args, Subcommand};
use fb_core::{BusFrame, FbError, FbResult, SplitMix64};
use fb_live::{
    ReplayConfig, ReplayTransport, SlcanBitrate, SlcanStreamBridge, SocketCanInterface,
    UdpCanBridge, decode_net_frame, encode_net_frame,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Args, Debug)]
pub struct LiveArgs {
    #[command(subcommand)]
    pub command: LiveCommand,
}

#[derive(Subcommand, Debug)]
pub enum LiveCommand {
    /// List detected Linux SocketCAN interfaces (can*/vcan*/slcan*) from sysfs
    Interfaces {
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Replay a trace log through fb-live's ReplayTransport and measure throughput
    Replay {
        /// Input trace file (ASC/BLF/MF4/TRC/Candump/PCAPNG/CSV/JSONL)
        trace: PathBuf,
        /// Replay speed multiplier (0.0 = full-speed burst, 0.1..=100.0 = paced real-time)
        #[arg(long, default_value_t = 0.0)]
        speed: f64,
        /// Optional maximum number of frames to consume before stopping
        #[arg(long)]
        limit: Option<usize>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Run a self-contained localhost UDP-CAN (FBCN CRC-16) + SLCAN loopback integrity check
    BridgeCheck {
        /// Number of mixed Classic CAN + CAN-FD frames to round-trip on each bridge
        #[arg(long, default_value_t = 50)]
        frames: usize,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

pub fn run(args: LiveArgs) -> CliResult {
    match args.command {
        LiveCommand::Interfaces { json } => cmd_interfaces(json),
        LiveCommand::Replay {
            trace,
            speed,
            limit,
            json,
        } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(cmd_replay(&trace, speed, limit, json))
        }
        LiveCommand::BridgeCheck { frames, json } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(cmd_bridge_check(frames, json))
        }
    }
}

fn cmd_interfaces(json: bool) -> CliResult {
    let ifaces = SocketCanInterface::enumerate()?;
    if json {
        let rep = json!({
            "count": ifaces.len(),
            "interfaces": ifaces,
        });
        print_json(&rep)?;
    } else if ifaces.is_empty() {
        println!(
            "No SocketCAN interfaces detected (create virtual bus: sudo ip link add dev vcan0 type vcan && sudo ip link set up vcan0)."
        );
    } else {
        println!("Detected {} SocketCAN interface(s):", ifaces.len());
        let mut tbl = Table::new(&["NAME", "KIND", "MTU", "CAN-FD", "OPERSTATE", "UP"])
            .with_right_align(&[2]);
        for i in &ifaces {
            tbl.push(vec![
                i.name.clone(),
                if i.is_virtual { "virtual" } else { "hardware" }.to_string(),
                i.mtu.to_string(),
                if i.supports_fd { "YES" } else { "NO" }.to_string(),
                i.operstate.clone(),
                if i.is_up { "UP" } else { "DOWN" }.to_string(),
            ]);
        }
        print!("{}", tbl.render());
    }
    Ok(CliOutcome::Ok)
}

async fn cmd_replay(trace_path: &Path, speed: f64, limit: Option<usize>, json: bool) -> CliResult {
    let cfg = ReplayConfig {
        speed,
        looping: false,
        start_paused: false,
        channel_name: format!(
            "replay:{}",
            trace_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("trace")
        ),
        ..ReplayConfig::default()
    };
    let transport = ReplayTransport::from_file(trace_path, cfg)?;
    let max_frames = limit.unwrap_or(usize::MAX);
    let t0 = Instant::now();

    let mut count = 0usize;
    let mut classic = 0usize;
    let mut fd = 0usize;
    let mut unique_ids = BTreeSet::new();

    while count < max_frames {
        match transport.recv_frame().await {
            Ok(frame) => {
                count += 1;
                if frame.fd {
                    fd += 1;
                } else {
                    classic += 1;
                }
                unique_ids.insert((frame.id, frame.extended));
            }
            Err(_) => break,
        }
    }

    let elapsed = t0.elapsed();
    let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
    let fps = if elapsed.as_secs_f64() > 0.0 {
        (count as f64) / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let stats = transport.stats();
    transport.stop();

    if json {
        let rep = json!({
            "trace": trace_path.display().to_string(),
            "speed": speed,
            "frames_replayed": count,
            "classic_frames": classic,
            "fd_frames": fd,
            "unique_ids": unique_ids.len(),
            "elapsed_ms": elapsed_ms,
            "frames_per_sec": fps,
            "stats": stats,
        });
        print_json(&rep)?;
    } else {
        println!(
            "Live Replay Complete: {} (speed={}) | Frames: {} (classic={}, fd={}) | Unique IDs: {} | Elapsed: {:.2} ms ({:.0} frames/s)",
            trace_path.display(),
            if speed == 0.0 {
                "burst".to_string()
            } else {
                format!("{speed}x")
            },
            count,
            classic,
            fd,
            unique_ids.len(),
            elapsed_ms,
            fps
        );
    }

    Ok(CliOutcome::Ok)
}

fn generate_bridge_test_frames(count: usize) -> Vec<BusFrame> {
    let mut rng = SplitMix64::new(0xB1D6_E001);
    let mut frames = Vec::with_capacity(count);
    for i in 0..count {
        let ts = (i as u64) * 1_000_000;
        let frame = match i % 3 {
            0 => {
                let mut data = [0u8; 8];
                let r = rng.next_u64().to_le_bytes();
                data.copy_from_slice(&r);
                BusFrame::can(ts, 0, 0x100 + (i as u32 % 0x100), &data)
            }
            1 => {
                let mut data = [0u8; 8];
                let r = rng.next_u64().to_le_bytes();
                data.copy_from_slice(&r);
                BusFrame::can_ext(ts, 0, 0x18FE_F100 + (i as u32 % 0x40), &data)
            }
            _ => {
                let mut data = [0u8; 16];
                data[0..8].copy_from_slice(&rng.next_u64().to_le_bytes());
                data[8..16].copy_from_slice(&rng.next_u64().to_le_bytes());
                BusFrame::can_fd(ts, 0, 0x200 + (i as u32 % 0x100), false, true, &data)
            }
        };
        frames.push(frame);
    }
    frames
}

async fn run_udp_loopback(frames: &[BusFrame]) -> FbResult<(usize, bool)> {
    let tx_bridge = UdpCanBridge::bind("127.0.0.1:0", None).await?;
    let rx_bridge = UdpCanBridge::bind("127.0.0.1:0", None).await?;
    let rx_addr = rx_bridge.local_addr()?;
    tx_bridge.set_peer_addr(rx_addr);

    let mut matched = 0usize;
    for orig in frames {
        tx_bridge.send_frame(orig).await?;
        let (got, _) = tokio::time::timeout(Duration::from_secs(2), rx_bridge.recv_frame())
            .await
            .map_err(|_| FbError::Transport("UDP-CAN loopback recv timed out".into()))??;
        if got.id == orig.id
            && got.extended == orig.extended
            && got.fd == orig.fd
            && got.brs == orig.brs
            && got.timestamp_ns == orig.timestamp_ns
            && got.payload() == orig.payload()
        {
            matched += 1;
        }
    }

    // Verify FBCN CRC-16 tamper rejection
    let sample = frames
        .first()
        .cloned()
        .unwrap_or_else(|| BusFrame::can(1000, 0, 0x123, &[1, 2, 3, 4]));
    let mut pkt = encode_net_frame(&sample)?;
    if let Some(last_payload_byte) = pkt.get_mut(20) {
        *last_payload_byte ^= 0x01;
    }
    let tamper_rejected = decode_net_frame(&pkt).is_err();

    tx_bridge.close();
    rx_bridge.close();
    Ok((matched, tamper_rejected))
}

async fn run_slcan_loopback(frames: &[BusFrame]) -> FbResult<usize> {
    let (stream_a, stream_b) = tokio::io::duplex(128 * 1024);
    let tx_bridge = SlcanStreamBridge::new(stream_a, 0, "slcan-tx", 500_000);
    let rx_bridge = SlcanStreamBridge::new(stream_b, 0, "slcan-rx", 500_000);

    tx_bridge
        .init_adapter(SlcanBitrate::K500, false, false)
        .await?;

    let mut matched = 0usize;
    for orig in frames {
        tx_bridge.send_frame(orig).await?;
        let got = tokio::time::timeout(Duration::from_secs(2), rx_bridge.recv_frame())
            .await
            .map_err(|_| FbError::Transport("SLCAN loopback recv timed out".into()))??;
        if got.id == orig.id
            && got.extended == orig.extended
            && got.fd == orig.fd
            && got.brs == orig.brs
            && got.payload() == orig.payload()
        {
            matched += 1;
        }
    }

    Ok(matched)
}

async fn cmd_bridge_check(frame_count: usize, json: bool) -> CliResult {
    let count = frame_count.max(1);
    let frames = generate_bridge_test_frames(count);
    let t0 = Instant::now();

    let (udp_matched, crc_rejected) = run_udp_loopback(&frames).await?;
    let slcan_matched = run_slcan_loopback(&frames).await?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let passed = udp_matched == count && slcan_matched == count && crc_rejected;

    if json {
        let rep = json!({
            "passed": passed,
            "frames_tested": count,
            "udp_can_matched": udp_matched,
            "udp_crc16_tamper_rejected": crc_rejected,
            "slcan_matched": slcan_matched,
            "elapsed_ms": elapsed_ms,
        });
        print_json(&rep)?;
    } else {
        println!(
            "Live Bridge Check [{}] ({:.2} ms)",
            if passed { "PASS" } else { "FAIL" },
            elapsed_ms
        );
        println!(
            "  UDP-CAN (FBCN binary + CRC-16) : {udp_matched}/{count} frames matched | CRC-16 tamper rejected: {}",
            if crc_rejected { "YES" } else { "NO" }
        );
        println!("  SLCAN (Classic + CAN-FD BRS)   : {slcan_matched}/{count} frames matched");
    }

    if passed {
        Ok(CliOutcome::Ok)
    } else {
        Ok(CliOutcome::Exit(1))
    }
}
