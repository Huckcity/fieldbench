//! Real files from other people's loggers and writers (see `fixtures/README.md`). Expected
//! counts and checksums come from asammdf's reading, via `bench/judge_logger_files.py`.

use fb_codec::{detect_and_read_log, read_frames_csv, read_mf4_can};
use fb_core::BusFrame;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).unwrap()
}

/// Same definition as `checksum` in `bench/judge_logger_files.py`.
fn checksum(frames: &[BusFrame]) -> u32 {
    let mut lines: Vec<String> = frames
        .iter()
        .map(|f| {
            let special = f.rtr || f.error_frame;
            let data: String = if special {
                String::new()
            } else {
                f.payload().iter().map(|b| format!("{b:02x}")).collect()
            };
            let id = if f.error_frame { 0 } else { f.id };
            let ext = u8::from(f.extended && !f.error_frame);
            format!("{}|{id:x}|{ext}|{}|{data}\n", f.channel, u8::from(special))
        })
        .collect();
    lines.sort();
    let mut crc = flate2::Crc::new();
    crc.update(lines.concat().as_bytes());
    crc.sum()
}

#[test]
fn mf4_logs_from_other_writers_match_asammdf() {
    for (name, count, crc) in [
        ("canedge-unfinalized-vlsd.mf4", 1_815, 0xd56c_d886),
        ("canedge-virtual-channels.mf4", 2_443, 0x59ce_c713),
        ("canedge-finalized-sd.mf4", 5_477, 0xf4e9_8368),
        ("asammdf-hl.mf4", 50_000, 0xb849_d8a4),
    ] {
        let trace = detect_and_read_log(Some(name), &fixture(name)).unwrap();
        assert_eq!(trace.frames.len(), count, "{name}");
        assert_eq!(checksum(&trace.frames), crc, "{name}");
        assert!(
            trace
                .frames
                .windows(2)
                .all(|w| w[0].timestamp_ns <= w[1].timestamp_ns),
            "{name} is not in time order"
        );
    }
}

#[test]
fn damaged_mf4_logs_never_panic() {
    let whole = fixture("canedge-unfinalized-vlsd.mf4");
    for cut in (0..whole.len()).step_by(997) {
        let _ = read_mf4_can(&whole[..cut]);
    }
    // Headers and block links sit at the front; flip bytes there.
    for at in 0..16_000 {
        let mut bent = whole.clone();
        bent[at] ^= 0xFF;
        let _ = read_mf4_can(&bent);
    }
}

#[test]
fn mf4_cut_off_by_power_loss_keeps_the_frames_before_the_cut() {
    let whole = fixture("canedge-unfinalized-vlsd.mf4");
    let trace = read_mf4_can(&whole[..whole.len() - 5_000]).unwrap();
    assert!((1_600..1_815).contains(&trace.frames.len()));
}

#[test]
fn csv_from_python_can_and_savvycan() {
    let python_can = "timestamp,arbitration_id,extended,remote,error,dlc,data\n\
        1766900000.0002,0x2b9,0,0,0,8,DR4HBw8ePAE=\n\
        1766900000.5,0x18fef100,1,0,0,3,AQID\n";
    let t = read_frames_csv(python_can).unwrap();
    assert_eq!(t.frames[0].timestamp_ns, 1_766_900_000_000_200_000);
    assert_eq!(t.frames[0].id, 0x2B9);
    assert_eq!(
        t.frames[0].payload(),
        [0x0D, 0x1E, 0x07, 0x07, 0x0F, 0x1E, 0x3C, 0x01]
    );
    assert!(t.frames[1].extended);
    assert_eq!(t.frames[1].payload(), [1, 2, 3]);

    let savvycan = "Time Stamp,ID,Extended,Dir,Bus,LEN,D1,D2,D3,D4,D5,D6,D7,D8\n\
        166064000,0000021A,false,Rx,1,3,FE,36,12,\n";
    let t = read_frames_csv(savvycan).unwrap();
    assert_eq!(t.frames[0].timestamp_ns, 166_064_000_000);
    assert_eq!((t.frames[0].id, t.frames[0].channel), (0x21A, 1));
    assert_eq!(t.frames[0].payload(), [0xFE, 0x36, 0x12]);
}

#[test]
fn csv_that_is_not_a_frame_log_is_an_error() {
    let err = read_frames_csv("speed,rpm\n1,2\n").unwrap_err().to_string();
    assert!(err.contains("unrecognized CSV header"), "{err}");
}
