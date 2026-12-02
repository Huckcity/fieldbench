//! Differential oracle CLI bridge for `bench/oracle_codec.py`.
//!
//! Exercises `fb-codec` directly against `cantools`, `python-can`, `asammdf`, and `crccheck`.

use fb_codec::{
    BlfWriteOptions, Mf4WriteOptions, crc8_h2f, crc8_sae_j1850, crc16_ccitt_false, crc32_p4,
    crc64_ecma, decode_signal, detect_and_read_log, encode_signal, pack_raw_u64, read_asc,
    read_blf, read_candump, read_mf4_can, read_mf4_signals, read_pcapng, read_trc, unpack_raw_u64,
    write_asc, write_blf, write_blf_with_options, write_candump, write_mf4_can_with_options,
    write_mf4_signals_with_options, write_pcapng, write_trc,
};
use fb_core::{BusFrame, ByteOrder, SignalDef, SignalSeries, ValueType};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let h = std::str::from_utf8(&bytes[i..i + 2]).unwrap();
        out.push(u8::from_str_radix(h, 16).unwrap());
        i += 2;
    }
    out
}

fn encode_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[derive(Serialize)]
struct CrcOut {
    crc8_sae_j1850: u8,
    crc8_h2f: u8,
    crc16_ccitt_false: u16,
    crc32_p4: u32,
    crc64_ecma: u64,
}

#[derive(Deserialize)]
struct BitSignalReq {
    name: String,
    start_bit: u16,
    bit_length: u16,
    byte_order: ByteOrder,
    value_type: ValueType,
    factor: f64,
    offset: f64,
    physical: Option<f64>,
    raw_u64: Option<u64>,
}

#[derive(Deserialize)]
struct BitCaseReq {
    dlc: usize,
    payload_hex: Option<String>,
    signals: Vec<BitSignalReq>,
}

#[derive(Serialize)]
struct BitDecodedSig {
    name: String,
    raw: i64,
    raw_u64: u64,
    physical: f64,
}

#[derive(Serialize)]
struct BitCaseResp {
    payload_hex: String,
    decoded: Vec<BitDecodedSig>,
}

fn read_stdin_string() -> String {
    let mut s = String::new();
    io::stdin().read_to_string(&mut s).expect("read stdin");
    s
}

fn make_sig_def(r: &BitSignalReq) -> SignalDef {
    let mut s = SignalDef::new(&r.name, r.start_bit, r.bit_length);
    s.byte_order = r.byte_order;
    s.value_type = r.value_type;
    s.factor = r.factor;
    s.offset = r.offset;
    s
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage: codec_oracle_bridge <crc|bits-pack|bits-unpack|write-logs|read-log|write-mf4-signals|read-mf4-signals> ..."
        );
        std::process::exit(2);
    }

    match args[1].as_str() {
        "crc" => {
            let hex_inputs: Vec<String> =
                serde_json::from_str(&read_stdin_string()).expect("parse crc inputs");
            let results: Vec<CrcOut> = hex_inputs
                .iter()
                .map(|h| {
                    let data = decode_hex(h);
                    CrcOut {
                        crc8_sae_j1850: crc8_sae_j1850(&data),
                        crc8_h2f: crc8_h2f(&data),
                        crc16_ccitt_false: crc16_ccitt_false(&data),
                        crc32_p4: crc32_p4(&data),
                        crc64_ecma: crc64_ecma(&data),
                    }
                })
                .collect();
            println!("{}", serde_json::to_string(&results).unwrap());
        }
        "bits-pack" => {
            let cases: Vec<BitCaseReq> =
                serde_json::from_str(&read_stdin_string()).expect("parse bits-pack");
            let mut out = Vec::with_capacity(cases.len());
            for c in &cases {
                let mut data = vec![0u8; c.dlc];
                for sr in &c.signals {
                    let sig = make_sig_def(sr);
                    if let Some(raw) = sr.raw_u64 {
                        pack_raw_u64(&mut data, &sig, raw).expect("pack_raw_u64");
                    } else if let Some(phys) = sr.physical {
                        encode_signal(&mut data, &sig, phys).expect("encode_signal");
                    }
                }
                let mut decoded = Vec::with_capacity(c.signals.len());
                for sr in &c.signals {
                    let sig = make_sig_def(sr);
                    let raw_u64 = unpack_raw_u64(&data, &sig).expect("unpack_raw_u64");
                    let dec = decode_signal(&data, &sig).expect("decode_signal");
                    assert_eq!(dec.raw_u64, raw_u64);
                    decoded.push(BitDecodedSig {
                        name: dec.name,
                        raw: dec.raw,
                        raw_u64: dec.raw_u64,
                        physical: dec.physical,
                    });
                }
                out.push(BitCaseResp {
                    payload_hex: encode_hex(&data),
                    decoded,
                });
            }
            println!("{}", serde_json::to_string(&out).unwrap());
        }
        "bits-unpack" => {
            let cases: Vec<BitCaseReq> =
                serde_json::from_str(&read_stdin_string()).expect("parse bits-unpack");
            let mut out = Vec::with_capacity(cases.len());
            for c in &cases {
                let data = decode_hex(c.payload_hex.as_deref().unwrap_or(""));
                let mut decoded = Vec::with_capacity(c.signals.len());
                for sr in &c.signals {
                    let sig = make_sig_def(sr);
                    let dec = decode_signal(&data, &sig).expect("decode_signal");
                    decoded.push(BitDecodedSig {
                        name: dec.name,
                        raw: dec.raw,
                        raw_u64: dec.raw_u64,
                        physical: dec.physical,
                    });
                }
                out.push(BitCaseResp {
                    payload_hex: encode_hex(&data),
                    decoded,
                });
            }
            println!("{}", serde_json::to_string(&out).unwrap());
        }
        "write-logs" => {
            let out_dir = Path::new(&args[2]);
            fs::create_dir_all(out_dir).expect("create out_dir");
            let frames: Vec<BusFrame> =
                serde_json::from_str(&read_stdin_string()).expect("parse frames");
            fs::write(out_dir.join("trace.asc"), write_asc(&frames)).unwrap();
            fs::write(out_dir.join("trace.log"), write_candump(&frames)).unwrap();
            fs::write(out_dir.join("trace.trc"), write_trc(&frames)).unwrap();
            fs::write(out_dir.join("trace.blf"), write_blf(&frames).unwrap()).unwrap();
            fs::write(
                out_dir.join("trace_uncomp.blf"),
                write_blf_with_options(
                    &frames,
                    BlfWriteOptions {
                        compress: false,
                        compression_level: 0,
                        use_fd_64: false,
                    },
                )
                .unwrap(),
            )
            .unwrap();
            fs::write(
                out_dir.join("trace_fd64.blf"),
                write_blf_with_options(
                    &frames,
                    BlfWriteOptions {
                        compress: true,
                        compression_level: 6,
                        use_fd_64: true,
                    },
                )
                .unwrap(),
            )
            .unwrap();
            fs::write(out_dir.join("trace.pcapng"), write_pcapng(&frames)).unwrap();
            fs::write(
                out_dir.join("trace_can.mf4"),
                write_mf4_can_with_options(
                    &frames,
                    Mf4WriteOptions {
                        compress: false,
                        compression_level: 6,
                    },
                )
                .unwrap(),
            )
            .unwrap();
            fs::write(
                out_dir.join("trace_can_dz.mf4"),
                write_mf4_can_with_options(
                    &frames,
                    Mf4WriteOptions {
                        compress: true,
                        compression_level: 6,
                    },
                )
                .unwrap(),
            )
            .unwrap();
            println!("{{\"written\": {}}}", frames.len());
        }
        "read-log" => {
            let fmt = args[2].as_str();
            let path = Path::new(&args[3]);
            let bytes = fs::read(path).expect("read log file");
            let log = match fmt {
                "asc" => read_asc(std::str::from_utf8(&bytes).unwrap()).unwrap(),
                "candump" => read_candump(std::str::from_utf8(&bytes).unwrap()).unwrap(),
                "trc" => read_trc(std::str::from_utf8(&bytes).unwrap()).unwrap(),
                "blf" => read_blf(&bytes).unwrap(),
                "mf4" => read_mf4_can(&bytes).unwrap(),
                "pcapng" => read_pcapng(&bytes).unwrap(),
                "auto" => {
                    detect_and_read_log(path.file_name().and_then(|n| n.to_str()), &bytes).unwrap()
                }
                other => panic!("unknown format {}", other),
            };
            println!("{}", serde_json::to_string(&log.frames).unwrap());
        }
        "write-mf4-signals" => {
            let path = Path::new(&args[2]);
            let compress = args.get(3).is_some_and(|a| a == "--compress");
            let series: Vec<SignalSeries> =
                serde_json::from_str(&read_stdin_string()).expect("parse SignalSeries");
            let bytes = write_mf4_signals_with_options(
                &series,
                Mf4WriteOptions {
                    compress,
                    compression_level: 6,
                },
            )
            .unwrap();
            fs::write(path, &bytes).unwrap();
            println!("{{\"bytes\": {}}}", bytes.len());
        }
        "read-mf4-signals" => {
            let path = Path::new(&args[2]);
            let bytes = fs::read(path).expect("read mf4 signals");
            let series = read_mf4_signals(&bytes).unwrap();
            println!("{}", serde_json::to_string(&series).unwrap());
        }
        other => {
            eprintln!("unknown subcommand: {}", other);
            std::process::exit(2);
        }
    }
}
