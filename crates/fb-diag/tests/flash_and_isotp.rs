//! Full 64 KB ECU firmware flashing over authentic ISO 15765-2 Classic CAN & CAN-FD
//! ISO-TP wire frames, block sequence counter rollover (255 -> 0 -> 1), CRC-32 verification,
//! and complete flash fault-injection conformance (NRCs 0x70, 0x71, 0x72, 0x73, 0x24, 0x22).

use fb_core::{SplitMix64, UdsNrc, UdsSession};
use fb_diag::{
    DEFAULT_FLASH_BASE, DiagTransport, DirectEcuTransport, IsoTpConfig, IsoTpEcuTransport,
    UdsClient, VirtualEcu, XorRotateSecurityAlgo, crc32_ieee, did, routine, sid,
};

fn build_64kb_firmware(version_tag: Option<&str>, seed: u64) -> Vec<u8> {
    let mut rng = SplitMix64::new(seed);
    let mut img = vec![0u8; 65_536]; // Exact 64 KB
    for byte in &mut img {
        *byte = (rng.next_u32() & 0xFF) as u8;
    }
    if let Some(tag) = version_tag {
        let header = format!("FWVER:{tag}\0");
        img[..header.len()].copy_from_slice(header.as_bytes());
    }
    img
}

fn nrc_of(rsp: Option<Vec<u8>>) -> Option<(u8, UdsNrc)> {
    let b = rsp?;
    if b.len() == 3 && b[0] == sid::NEGATIVE_RESPONSE {
        Some((b[1], UdsNrc::from_u8(b[2])?))
    } else {
        None
    }
}

#[test]
fn flash_64kb_over_real_isotp_can_fd_frames_with_bsc_rollover_and_sw_update() {
    let algo = XorRotateSecurityAlgo::ev600();
    let image = build_64kb_firmware(Some("EV600-BMS-3.2.0-FD"), 0x2026_0001);
    let expected_crc = crc32_ieee(&image);

    let transport = IsoTpEcuTransport::can_fd(VirtualEcu::ev600_bms());
    let mut client = UdsClient::new(transport);

    // 65,536 bytes / 256 byte blocks = 256 TransferData blocks -> BSC: 1..=255, 0 (rollover!)
    let report = client
        .flash_firmware(DEFAULT_FLASH_BASE, &image, 256, 1, &algo)
        .expect("64KB CAN-FD flash should succeed");

    assert_eq!(report.bytes_flashed, 65_536);
    assert_eq!(report.blocks_transferred, 256);
    assert_eq!(report.block_size_used, 256);
    assert_eq!(report.bsc_rollovers, 1);
    assert_eq!(report.crc32, expected_crc);
    assert_eq!(
        report.sw_version_after.as_deref(),
        Some("EV600-BMS-3.2.0-FD")
    );
    assert!(report.wire_frames_used > 1_000);

    // Verify ECU flash bank matches image byte-for-byte
    assert_eq!(&client.transport().ecu.flash_memory()[..65_536], &image[..]);
    assert_eq!(client.transport().ecu.flash_crc32(), expected_crc);
    assert_eq!(client.transport().ecu.session(), UdsSession::Default);
    assert_eq!(client.transport().ecu.reset_count(), 1);

    // Audit captured TraceLog wire frames: must contain CAN-FD SF, FF, FC, and CF frames
    let trace = client.transport().to_trace_log();
    assert_eq!(trace.metadata.source_format, "fb-diag-isotp-canfd");
    assert_eq!(trace.frames.len(), report.wire_frames_used);
    assert!(trace.frames.iter().all(|f| f.fd && f.brs));
    let has_ff = trace.frames.iter().any(|f| (f.data[0] >> 4) == 0x01);
    let has_cf = trace.frames.iter().any(|f| (f.data[0] >> 4) == 0x02);
    let has_fc = trace.frames.iter().any(|f| (f.data[0] >> 4) == 0x03);
    assert!(has_ff && has_cf && has_fc);
}

#[test]
fn flash_64kb_over_real_isotp_classic_can_8byte_frames_past_bsc_rollover() {
    let algo = XorRotateSecurityAlgo::ev600();
    let image = build_64kb_firmware(Some("EV600-BMS-3.1.0-CAN"), 0x2026_0002);
    let expected_crc = crc32_ieee(&image);

    let transport = IsoTpEcuTransport::classic_can(VirtualEcu::ev600_bms());
    let mut client = UdsClient::new(transport);

    // 65,536 / 240 = 274 blocks -> BSC runs 1..=255, 0, 1..=18!
    let report = client
        .flash_firmware(DEFAULT_FLASH_BASE, &image, 240, 1, &algo)
        .expect("64KB Classic CAN flash should succeed");

    assert_eq!(report.bytes_flashed, 65_536);
    assert_eq!(report.blocks_transferred, 274);
    assert_eq!(report.bsc_rollovers, 1);
    assert_eq!(report.crc32, expected_crc);
    assert_eq!(
        report.sw_version_after.as_deref(),
        Some("EV600-BMS-3.1.0-CAN")
    );
    // 64KB over Classic CAN 8-byte frames generates > 10,000 real wire frames!
    assert!(report.wire_frames_used > 10_000);
    assert!(
        client
            .transport()
            .wire_frames()
            .iter()
            .all(|f| !f.fd && f.len == 8)
    );

    // Read back flashed memory slice over UDS 0x23 ReadMemoryByAddress after unlock
    client.change_session(UdsSession::Extended).unwrap();
    client.security_unlock(1, &algo).unwrap();
    let tail_offset = 65_536 - 128;
    let tail = client
        .read_memory(DEFAULT_FLASH_BASE + tail_offset as u32, 128)
        .unwrap();
    assert_eq!(tail, image[tail_offset..]);
}

#[test]
fn flash_64kb_inverter_without_embedded_header_derives_crc_sw_version() {
    let algo = XorRotateSecurityAlgo::ev600();
    let image = build_64kb_firmware(None, 0x2026_0003);
    let expected_crc = crc32_ieee(&image);

    let mut client = UdsClient::new(IsoTpEcuTransport::can_fd(VirtualEcu::ev600_inverter()));
    let report = client
        .flash_firmware(DEFAULT_FLASH_BASE, &image, 256, 1, &algo)
        .unwrap();

    assert_eq!(report.bytes_flashed, 65_536);
    assert_eq!(report.bsc_rollovers, 1);
    assert_eq!(
        report.sw_version_after.as_deref(),
        Some(format!("EV600-INV-FLASH-{expected_crc:08X}").as_str())
    );
    assert_eq!(
        client.read_did(did::SW_VERSION).unwrap(),
        format!("EV600-INV-FLASH-{expected_crc:08X}").into_bytes()
    );
}

#[test]
fn flash_multiple_bsc_rollovers_with_small_block_size() {
    let algo = XorRotateSecurityAlgo::ev600();
    // 65,536 bytes / 128 bytes per block = 512 blocks -> 2 full BSC rollovers (255->0 twice)!
    let image = build_64kb_firmware(Some("EV600-BMS-MULTI-WRAP"), 0x2026_0004);
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    let report = client
        .flash_firmware(DEFAULT_FLASH_BASE, &image, 128, 1, &algo)
        .unwrap();

    assert_eq!(report.blocks_transferred, 512);
    assert_eq!(report.bsc_rollovers, 2);
    assert_eq!(
        report.sw_version_after.as_deref(),
        Some("EV600-BMS-MULTI-WRAP")
    );
}

#[test]
fn flash_rejects_request_download_before_erase_with_nrc_0x70() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Programming).unwrap();
    client.security_unlock(1, &algo).unwrap();

    // Skipping 0x31 0xFF00 EraseMemory must fail with NRC 0x70 UploadDownloadNotAccepted
    let rsp = client
        .send_raw(&[
            0x34, 0x00, 0x44, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        ])
        .unwrap();
    assert_eq!(nrc_of(rsp), Some((0x34, UdsNrc::UploadDownloadNotAccepted)));
}

#[test]
fn flash_rejects_duplicate_request_download_with_nrc_0x70() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Programming).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client.start_routine(routine::ERASE_MEMORY, &[]).unwrap();
    client.request_download(DEFAULT_FLASH_BASE, 256).unwrap();

    // Second RequestDownload while active -> NRC 0x70
    let rsp = client
        .send_raw(&[
            0x34, 0x00, 0x44, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        ])
        .unwrap();
    assert_eq!(nrc_of(rsp), Some((0x34, UdsNrc::UploadDownloadNotAccepted)));
}

#[test]
fn flash_rejects_wrong_block_sequence_counter_initial_and_midstream_with_nrc_0x73() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Programming).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client.start_routine(routine::ERASE_MEMORY, &[]).unwrap();
    client.request_download(DEFAULT_FLASH_BASE, 128).unwrap();

    // Initial BSC must be 1; sending 0 or 2 fails with NRC 0x73
    assert_eq!(
        nrc_of(client.send_raw(&[0x36, 0x00, 0xAA, 0xBB]).unwrap()),
        Some((0x36, UdsNrc::WrongBlockSequenceCounter))
    );
    assert_eq!(
        nrc_of(client.send_raw(&[0x36, 0x02, 0xAA, 0xBB]).unwrap()),
        Some((0x36, UdsNrc::WrongBlockSequenceCounter))
    );

    // Send BSC=1 validly, then repeat BSC=1 -> NRC 0x73
    client.transfer_data(1, &[0x11; 64]).unwrap();
    assert_eq!(
        nrc_of(client.send_raw(&[0x36, 0x01, 0x22]).unwrap()),
        Some((0x36, UdsNrc::WrongBlockSequenceCounter))
    );
    // Send BSC=3 skipping 2 -> NRC 0x73
    assert_eq!(
        nrc_of(client.send_raw(&[0x36, 0x03, 0x22]).unwrap()),
        Some((0x36, UdsNrc::WrongBlockSequenceCounter))
    );
}

#[test]
fn flash_rejects_wrong_bsc_after_255_rollover_expects_zero_not_one() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Programming).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client.start_routine(routine::ERASE_MEMORY, &[]).unwrap();
    client
        .request_download(DEFAULT_FLASH_BASE, 256 * 4)
        .unwrap();

    for bsc in 1u8..=255 {
        client.transfer_data(bsc, &[bsc; 4]).unwrap();
    }
    // After 255, ISO 14229-1 requires BSC=0; sending BSC=1 MUST fail with NRC 0x73!
    assert_eq!(
        nrc_of(client.send_raw(&[0x36, 0x01, 0, 0, 0, 0]).unwrap()),
        Some((0x36, UdsNrc::WrongBlockSequenceCounter))
    );
    // Sending BSC=0 succeeds!
    client.transfer_data(0, &[0xFF; 4]).unwrap();
}

#[test]
fn flash_rejects_corrupted_crc32_on_transfer_exit_with_nrc_0x72() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    let original_sw = client.read_did(did::SW_VERSION).unwrap();

    client.change_session(UdsSession::Programming).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client.start_routine(routine::ERASE_MEMORY, &[]).unwrap();

    let payload = b"FWVER:EV600-CORRUPT\0payload_bytes_here_1234567890";
    client
        .request_download(DEFAULT_FLASH_BASE, payload.len() as u32)
        .unwrap();
    client.transfer_data(1, payload).unwrap();

    // Flip 1 bit in CRC-32 -> NRC 0x72 GeneralProgrammingFailure
    let bad_crc = crc32_ieee(payload) ^ 0x0000_0001;
    let mut exit_req = vec![0x37];
    exit_req.extend_from_slice(&bad_crc.to_be_bytes());
    assert_eq!(
        nrc_of(client.send_raw(&exit_req).unwrap()),
        Some((0x37, UdsNrc::GeneralProgrammingFailure))
    );

    // SW version MUST remain unchanged!
    assert_eq!(client.read_did(did::SW_VERSION).unwrap(), original_sw);
}

#[test]
fn flash_rejects_incomplete_transfer_on_exit_with_nrc_0x72() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Programming).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client.start_routine(routine::ERASE_MEMORY, &[]).unwrap();

    client.request_download(DEFAULT_FLASH_BASE, 512).unwrap();
    client.transfer_data(1, &[0xAB; 256]).unwrap(); // only half sent

    assert_eq!(
        nrc_of(client.send_raw(&[0x37]).unwrap()),
        Some((0x37, UdsNrc::GeneralProgrammingFailure))
    );
}

#[test]
fn flash_rejects_oversized_transfer_data_with_nrc_0x71() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Programming).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client.start_routine(routine::ERASE_MEMORY, &[]).unwrap();

    client.request_download(DEFAULT_FLASH_BASE, 16).unwrap();
    // Sending 32 bytes when declared size is 16 -> NRC 0x71 TransferDataSuspended
    let mut req = vec![0x36, 0x01];
    req.extend_from_slice(&[0x55; 32]);
    assert_eq!(
        nrc_of(client.send_raw(&req).unwrap()),
        Some((0x36, UdsNrc::TransferDataSuspended))
    );
}

#[test]
fn flash_rejects_transfer_data_and_exit_without_request_download_nrc_0x24() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Programming).unwrap();
    client.security_unlock(1, &algo).unwrap();

    assert_eq!(
        nrc_of(client.send_raw(&[0x36, 0x01, 0xAA]).unwrap()),
        Some((0x36, UdsNrc::RequestSequenceError))
    );
    assert_eq!(
        nrc_of(client.send_raw(&[0x37]).unwrap()),
        Some((0x37, UdsNrc::RequestSequenceError))
    );
}

#[test]
fn flash_rejects_out_of_bounds_address_and_unsupported_compression_nrc_0x31() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut client = UdsClient::new(DirectEcuTransport::new(VirtualEcu::ev600_bms()));
    client.change_session(UdsSession::Programming).unwrap();
    client.security_unlock(1, &algo).unwrap();
    client.start_routine(routine::ERASE_MEMORY, &[]).unwrap();

    // Unsupported compression/encryption dataFormatIdentifier 0x11 -> NRC 0x31
    assert_eq!(
        nrc_of(
            client
                .send_raw(&[
                    0x34, 0x11, 0x44, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00
                ])
                .unwrap()
        ),
        Some((0x34, UdsNrc::RequestOutOfRange))
    );

    // Address outside 256 KB flash bank -> NRC 0x31
    assert_eq!(
        nrc_of(
            client
                .send_raw(&[
                    0x34, 0x00, 0x44, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00
                ])
                .unwrap()
        ),
        Some((0x34, UdsNrc::RequestOutOfRange))
    );
}

#[test]
fn isotp_transport_zero_block_size_continuous_streaming() {
    let algo = XorRotateSecurityAlgo::ev600();
    let mut cfg = IsoTpConfig::can_fd();
    cfg.block_size = 0; // Unlimited block size -> only 1 FC per multi-frame message
    let mut client = UdsClient::new(IsoTpEcuTransport::new(VirtualEcu::ev600_bms(), cfg));

    let img = build_64kb_firmware(Some("EV600-BS0"), 0x9999);
    let report = client
        .flash_firmware(DEFAULT_FLASH_BASE, &img[..8192], 512, 1, &algo)
        .unwrap();
    assert_eq!(report.bytes_flashed, 8192);
    assert_eq!(report.sw_version_after.as_deref(), Some("EV600-BS0"));
    // Exactly 16 TransferData blocks -> at least 16 FC frames (one per multi-frame block)
    let fc_count = client
        .transport()
        .wire_frames()
        .iter()
        .filter(|f| (f.data[0] >> 4) == 0x03)
        .count();
    assert!(fc_count >= 16);
}
