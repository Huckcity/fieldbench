#!/usr/bin/env python3
"""Independent differential oracle for Fieldbench Engine 2 (`fb-codec`).

Verifies `fb-codec` against real industry Python reference libraries:
1. `crccheck`   — all 5 AUTOSAR E2E CRC algorithms (SAE J1850, H2F, CCITT-FALSE, P4, ECMA-64)
2. `cantools`   — Intel/Motorola/Signed/Unsigned/Float32/Float64/CAN-FD 64B bit-exact packing & unpacking
3. `python-can` — ASC, Candump, TRC v2.1, and real binary BLF (zlib, uncompressed, FD64) bidirectional interop
4. `asammdf`    — real binary ASAM MDF 4.10 (##DT & ##DZ zlib) decoded signals & raw CAN_DataFrame bidirectional interop
"""

import json
import math
import os
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import asammdf
import can
import cantools.database.can as ct_can
from cantools.database.conversion import BaseConversion
import crccheck.crc as crc_mod
import numpy as np

ROOT = Path(__file__).resolve().parent.parent


def build_bridge() -> Path:
    env = os.environ.copy()
    target_dir = Path(env.get("CARGO_TARGET_DIR", ROOT / "target"))
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env.setdefault("CARGO_BUILD_JOBS", "3")
    cmd = ["cargo", "build", "-p", "fb-codec", "--example", "codec_oracle_bridge"]
    proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + "\n" + proc.stderr + "\n")
        raise RuntimeError(f"Failed to build codec_oracle_bridge: rc={proc.returncode}")
    exe = target_dir / "debug" / "examples" / "codec_oracle_bridge"
    if not exe.exists():
        raise FileNotFoundError(f"Bridge binary not found at {exe}")
    return exe


def run_bridge(exe: Path, args: list[str], stdin_obj=None):
    stdin_str = json.dumps(stdin_obj) if stdin_obj is not None else None
    proc = subprocess.run(
        [str(exe)] + args,
        input=stdin_str,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Bridge failed ({args}): rc={proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads(proc.stdout)


def check_crccheck_oracle(exe: Path) -> int:
    rng = random.Random(20261202)
    payloads: list[bytes] = [
        b"123456789",
        b"",
        b"\x00",
        b"\xff",
        b"\x00\x00\x00\x00",
        b"\x01\x02\x03\x04\x05\x06\x07\x08",
        bytes(range(256)),
    ]
    for _ in range(113):
        length = rng.randint(1, 128)
        payloads.append(rng.randbytes(length))

    res = run_bridge(exe, ["crc"], [p.hex() for p in payloads])
    assert len(res) == len(payloads)

    checks = 0
    for p, got in zip(payloads, res):
        exp_8sae = crc_mod.Crc8SaeJ1850.calc(p)
        exp_8h2f = crc_mod.Crc8Autosar.calc(p)
        exp_16 = crc_mod.Crc16Autosar.calc(p)
        exp_32 = crc_mod.Crc32Autosar.calc(p)
        exp_64 = crc_mod.Crc64Xz.calc(p)

        assert got["crc8_sae_j1850"] == exp_8sae, f"CRC8 SAE mismatch on {p.hex()}"
        assert got["crc8_h2f"] == exp_8h2f, f"CRC8 H2F mismatch on {p.hex()}"
        assert got["crc16_ccitt_false"] == exp_16, f"CRC16 mismatch on {p.hex()}"
        assert got["crc32_p4"] == exp_32, f"CRC32 P4 mismatch on {p.hex()}"
        assert got["crc64_ecma"] == exp_64, f"CRC64 ECMA mismatch on {p.hex()}"
        checks += 5

    # Explicitly assert AUTOSAR official "123456789" check values
    assert res[0]["crc8_sae_j1850"] == 0x4B
    assert res[0]["crc8_h2f"] == 0xDF
    assert res[0]["crc16_ccitt_false"] == 0x29B1
    assert res[0]["crc32_p4"] == 0x1697D06A
    assert res[0]["crc64_ecma"] == 0x995DC9BBDF1939FA
    return checks


def make_cantools_signal(spec: dict) -> ct_can.Signal:
    bo = "little_endian" if spec["byte_order"] == "little_endian" else "big_endian"
    is_signed = spec["value_type"] == "signed"
    is_float = spec["value_type"] in ("float32", "float64")
    return ct_can.Signal(
        name=spec["name"],
        start=spec["start_bit"],
        length=spec["bit_length"],
        byte_order=bo,
        is_signed=is_signed,
        conversion=BaseConversion.factory(
            scale=spec["factor"],
            offset=spec["offset"],
            is_float=is_float,
        ),
    )


def check_cantools_oracle(exe: Path) -> int:
    # Suite of messages covering Intel, Motorola, Signed, Unsigned, odd bit lengths, Float32, Float64, CAN-FD 64B
    test_messages = [
        # 1. Classic 8-byte mixed Intel + Motorola + Signed + odd lengths
        (
            8,
            [
                {"name": "U_Int_12", "start_bit": 0, "bit_length": 12, "byte_order": "little_endian", "value_type": "unsigned", "factor": 0.25, "offset": -50.0, "physical": 412.5},
                {"name": "S_Int_11", "start_bit": 12, "bit_length": 11, "byte_order": "little_endian", "value_type": "signed", "factor": 1.0, "offset": 0.0, "physical": -777.0},
                {"name": "Flag_1", "start_bit": 23, "bit_length": 1, "byte_order": "little_endian", "value_type": "unsigned", "factor": 1.0, "offset": 0.0, "physical": 1.0},
                {"name": "Moto_U13", "start_bit": 31, "bit_length": 13, "byte_order": "big_endian", "value_type": "unsigned", "factor": 0.1, "offset": 10.0, "physical": 521.3},
                {"name": "Moto_S15", "start_bit": 34, "bit_length": 15, "byte_order": "big_endian", "value_type": "signed", "factor": 0.5, "offset": 0.0, "physical": -4096.5},
                {"name": "Tail_U12", "start_bit": 51, "bit_length": 12, "byte_order": "big_endian", "value_type": "unsigned", "factor": 1.0, "offset": 0.0, "physical": 2987.0},
            ],
        ),
        # 2. Classic 8-byte IEEE-754 Float32 (Intel & Motorola)
        (
            8,
            [
                {"name": "F32_LE", "start_bit": 0, "bit_length": 32, "byte_order": "little_endian", "value_type": "float32", "factor": 1.0, "offset": 0.0, "physical": -123.45600128173828},
                {"name": "F32_BE", "start_bit": 39, "bit_length": 32, "byte_order": "big_endian", "value_type": "float32", "factor": 1.0, "offset": 0.0, "physical": 9876.5},
            ],
        ),
        # 3. CAN-FD 64-byte full-span mixed signal layout
        (
            64,
            [
                {"name": "FD_U16_LE", "start_bit": 0, "bit_length": 16, "byte_order": "little_endian", "value_type": "unsigned", "factor": 0.01, "offset": 0.0, "physical": 321.45},
                {"name": "FD_S24_BE", "start_bit": 23, "bit_length": 24, "byte_order": "big_endian", "value_type": "signed", "factor": 0.001, "offset": 0.0, "physical": -1234.567},
                {"name": "FD_F32_LE", "start_bit": 40, "bit_length": 32, "byte_order": "little_endian", "value_type": "float32", "factor": 1.0, "offset": 0.0, "physical": 3.1415927410125732},
                {"name": "FD_U37_LE", "start_bit": 75, "bit_length": 37, "byte_order": "little_endian", "value_type": "unsigned", "factor": 1.0, "offset": 0.0, "physical": 12345678901.0},
                {"name": "FD_S19_BE", "start_bit": 127, "bit_length": 19, "byte_order": "big_endian", "value_type": "signed", "factor": 0.5, "offset": 100.0, "physical": -54321.5},
                {"name": "FD_F64_LE", "start_bit": 256, "bit_length": 64, "byte_order": "little_endian", "value_type": "float64", "factor": 1.0, "offset": 0.0, "physical": -9876543.210987654},
                {"name": "FD_F64_BE", "start_bit": 327, "bit_length": 64, "byte_order": "big_endian", "value_type": "float64", "factor": 1.0, "offset": 0.0, "physical": 42.12345678901234},
                {"name": "FD_S48_LE", "start_bit": 400, "bit_length": 48, "byte_order": "little_endian", "value_type": "signed", "factor": 1.0, "offset": 0.0, "physical": -14073748835532.0},
                {"name": "FD_U52_BE", "start_bit": 463, "bit_length": 52, "byte_order": "big_endian", "value_type": "unsigned", "factor": 1.0, "offset": 0.0, "physical": 2251799813685247.0},
            ],
        ),
    ]

    # Add 120 randomized 8B..64B single/multi-signal test cases
    rng = random.Random(424242)
    for idx in range(120):
        dlc = rng.choice([8, 12, 16, 24, 32, 48, 64])
        is_be = rng.choice([True, False])
        is_signed = rng.choice([True, False])
        bit_len = rng.randint(1, min(52, dlc * 8))
        if not is_be:
            start_bit = rng.randint(0, dlc * 8 - bit_len)
        else:
            # Pick a valid Motorola start_bit that stays within dlc bytes
            while True:
                sb = rng.randint(0, dlc * 8 - 1)
                start_byte = sb // 8
                leading = 7 - (sb % 8)
                span = (leading + bit_len + 7) // 8
                if start_byte + span <= dlc:
                    start_bit = sb
                    break
        if is_signed:
            lo = -(1 << (bit_len - 1))
            hi = (1 << (bit_len - 1)) - 1
            raw_val = rng.randint(lo, hi)
        else:
            raw_val = rng.randint(0, (1 << bit_len) - 1)
        sig = {
            "name": f"Rand_{idx}",
            "start_bit": start_bit,
            "bit_length": bit_len,
            "byte_order": "big_endian" if is_be else "little_endian",
            "value_type": "signed" if is_signed else "unsigned",
            "factor": 1.0,
            "offset": 0.0,
            "physical": float(raw_val),
        }
        test_messages.append((dlc, [sig]))

    # Forward: fb-codec packs -> compare exact payload bytes + cantools decode!
    pack_reqs = [{"dlc": dlc, "signals": sigs} for dlc, sigs in test_messages]
    fb_packed = run_bridge(exe, ["bits-pack"], pack_reqs)

    # Reverse: cantools encodes -> fb-codec unpacks!
    unpack_reqs = []
    checks = 0
    for (dlc, sigs), fb_res in zip(test_messages, fb_packed):
        ct_sigs = [make_cantools_signal(s) for s in sigs]
        ct_msg = ct_can.Message(
            frame_id=0x123,
            name="OracleMsg",
            length=dlc,
            signals=ct_sigs,
            is_fd=(dlc > 8),
        )
        phys_map = {s["name"]: s["physical"] for s in sigs}
        ct_bytes = bytes(ct_msg.encode(phys_map, strict=False))
        fb_bytes = bytes.fromhex(fb_res["payload_hex"])

        assert fb_bytes == ct_bytes, (
            f"Bit-packing mismatch vs cantools!\n"
            f"  fb-codec: {fb_bytes.hex()}\n"
            f"  cantools: {ct_bytes.hex()}\n"
            f"  signals:  {sigs}"
        )

        # Decode fb_bytes with cantools
        ct_decoded = ct_msg.decode(fb_bytes, decode_choices=False)
        for s in sigs:
            got_v = float(ct_decoded[s["name"]])
            exp_v = s["physical"]
            tol = max(1e-5, abs(exp_v) * 1e-6) if s["value_type"] == "float32" else max(1e-9, abs(exp_v) * 1e-12)
            assert math.isclose(got_v, exp_v, rel_tol=1e-6 if s["value_type"] == "float32" else 1e-12, abs_tol=tol), (
                f"cantools decode mismatch for {s['name']}: got {got_v} vs exp {exp_v}"
            )
            checks += 1

        unpack_reqs.append({"dlc": dlc, "payload_hex": ct_bytes.hex(), "signals": sigs})

    fb_unpacked = run_bridge(exe, ["bits-unpack"], unpack_reqs)
    for (dlc, sigs), u_res in zip(test_messages, fb_unpacked):
        for s, dec in zip(sigs, u_res["decoded"]):
            tol = max(1e-5, abs(s["physical"]) * 1e-6) if s["value_type"] == "float32" else max(1e-9, abs(s["physical"]) * 1e-12)
            assert math.isclose(dec["physical"], s["physical"], rel_tol=1e-6 if s["value_type"] == "float32" else 1e-12, abs_tol=tol), (
                f"fb-codec unpack mismatch for {s['name']}: got {dec['physical']} vs exp {s['physical']}"
            )
            checks += 1

    return checks


def check_python_can_and_asammdf_oracle(exe: Path) -> tuple[int, int]:
    # Sample rich mixed CAN + CAN-FD frames
    frames = [
        {
            "timestamp_ns": 10_000_000,
            "channel": 0,
            "id": 0x123,
            "extended": False,
            "fd": False,
            "brs": False,
            "esi": False,
            "rtr": False,
            "error_frame": False,
            "dir": "rx",
            "data": [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        },
        {
            "timestamp_ns": 25_500_000,
            "channel": 1,
            "id": 0x18FEF100,
            "extended": True,
            "fd": False,
            "brs": False,
            "esi": False,
            "rtr": False,
            "error_frame": False,
            "dir": "tx",
            "data": [0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02],
        },
        {
            "timestamp_ns": 50_125_000,
            "channel": 0,
            "id": 0x345,
            "extended": False,
            "fd": True,
            "brs": True,
            "esi": False,
            "rtr": False,
            "error_frame": False,
            "dir": "rx",
            "data": list(range(24)),
        },
        {
            "timestamp_ns": 100_000_000,
            "channel": 1,
            "id": 0x1ABCDE01,
            "extended": True,
            "fd": True,
            "brs": True,
            "esi": True,
            "rtr": False,
            "error_frame": False,
            "dir": "tx",
            "data": [(i * 7 + 3) & 0xFF for i in range(64)],
        },
        {
            "timestamp_ns": 150_750_000,
            "channel": 0,
            "id": 0x7E8,
            "extended": False,
            "fd": True,
            "brs": False,
            "esi": False,
            "rtr": False,
            "error_frame": False,
            "dir": "rx",
            "data": [0x00, 0x0C, 0x62, 0xF1, 0x90, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47],
        },
    ]

    pcan_checks = 0
    mdf_checks = 0

    with tempfile.TemporaryDirectory(prefix="fb_codec_oracle_") as tmp:
        tmp_dir = Path(tmp)
        run_bridge(exe, ["write-logs", str(tmp_dir)], frames)

        def assert_can_msg_matches(msg: can.Message, exp: dict, check_ch_0based: bool = True, tol_s: float = 1e-5):
            assert abs(msg.timestamp - exp["timestamp_ns"] * 1e-9) <= tol_s, (
                f"ts mismatch: {msg.timestamp} vs {exp['timestamp_ns']*1e-9}"
            )
            assert msg.arbitration_id == exp["id"], f"id mismatch: {msg.arbitration_id:#x} vs {exp['id']:#x}"
            assert msg.is_extended_id == exp["extended"], f"ext mismatch"
            assert msg.is_fd == exp["fd"], f"fd mismatch"
            assert msg.bitrate_switch == exp["brs"], f"brs mismatch"
            assert msg.error_state_indicator == exp["esi"], f"esi mismatch"
            assert msg.is_rx == (exp["dir"] == "rx"), f"dir mismatch"
            assert list(msg.data) == exp["data"], f"data mismatch: {list(msg.data)} vs {exp['data']}"
            if check_ch_0based and isinstance(msg.channel, int):
                assert msg.channel == exp["channel"], f"ch mismatch: {msg.channel} vs {exp['channel']}"

        # 1. ASC read by python-can
        with can.io.ASCReader(tmp_dir / "trace.asc", relative_timestamp=True) as r:
            asc_msgs = list(r)
        assert len(asc_msgs) == len(frames), f"ASC count {len(asc_msgs)} != {len(frames)}"
        for m, e in zip(asc_msgs, frames):
            assert_can_msg_matches(m, e, check_ch_0based=True)
            pcan_checks += 1

        # 2. Candump read by python-can
        with can.io.CanutilsLogReader(tmp_dir / "trace.log") as r:
            cd_msgs = list(r)
        assert len(cd_msgs) == len(frames)
        for m, e in zip(cd_msgs, frames):
            assert_can_msg_matches(m, e, check_ch_0based=False)
            assert m.channel == f"can{e['channel']}"
            pcan_checks += 1

        # 3. TRC v2.1 read by python-can
        with can.io.TRCReader(tmp_dir / "trace.trc") as r:
            trc_msgs = list(r)
        assert len(trc_msgs) == len(frames)
        for m, e in zip(trc_msgs, frames):
            assert_can_msg_matches(m, e, check_ch_0based=False)
            assert m.channel == e["channel"] + 1  # TRCReader keeps 1-based bus number
            pcan_checks += 1

        # 4. Real binary BLF (zlib, uncompressed, AND CAN_FD_MESSAGE_64!) read by python-can
        for blf_name in ("trace.blf", "trace_uncomp.blf", "trace_fd64.blf"):
            with can.io.BLFReader(tmp_dir / blf_name) as r:
                blf_msgs = list(r)
            assert len(blf_msgs) == len(frames), f"{blf_name}: {len(blf_msgs)} != {len(frames)}"
            for m, e in zip(blf_msgs, frames):
                assert_can_msg_matches(m, e, check_ch_0based=True, tol_s=1e-7)
                pcan_checks += 1

        # 5. Reverse python-can -> fb-codec: write BLF, ASC, Candump with python-can and read with fb-codec!
        py_blf = tmp_dir / "from_pcan.blf"
        with can.io.BLFWriter(py_blf) as w:
            for e in frames:
                w.on_message_received(
                    can.Message(
                        timestamp=e["timestamp_ns"] * 1e-9,
                        arbitration_id=e["id"],
                        is_extended_id=e["extended"],
                        is_fd=e["fd"],
                        bitrate_switch=e["brs"],
                        error_state_indicator=e["esi"],
                        is_rx=(e["dir"] == "rx"),
                        channel=e["channel"],
                        data=bytes(e["data"]),
                    )
                )
        fb_from_blf = run_bridge(exe, ["read-log", "blf", str(py_blf)])
        assert len(fb_from_blf) == len(frames)
        for got, exp in zip(fb_from_blf, frames):
            assert got["id"] == exp["id"]
            assert got["extended"] == exp["extended"]
            assert got["fd"] == exp["fd"]
            assert got["brs"] == exp["brs"]
            assert got["esi"] == exp["esi"]
            assert got["channel"] == exp["channel"]
            assert got["data"] == exp["data"]
            pcan_checks += 1

        # 5b. Reverse python-can ASCWriter -> fb-codec read-log asc
        py_asc = tmp_dir / "from_pcan.asc"
        with can.io.ASCWriter(py_asc) as w:
            for e in frames:
                w.on_message_received(
                    can.Message(
                        timestamp=e["timestamp_ns"] * 1e-9,
                        arbitration_id=e["id"],
                        is_extended_id=e["extended"],
                        is_fd=e["fd"],
                        bitrate_switch=e["brs"],
                        error_state_indicator=e["esi"],
                        is_rx=(e["dir"] == "rx"),
                        channel=e["channel"],
                        data=bytes(e["data"]),
                    )
                )
        fb_from_asc = run_bridge(exe, ["read-log", "asc", str(py_asc)])
        assert len(fb_from_asc) == len(frames)
        for got, exp in zip(fb_from_asc, frames):
            assert got["id"] == exp["id"]
            assert got["extended"] == exp["extended"]
            assert got["fd"] == exp["fd"]
            assert got["brs"] == exp["brs"]
            assert got["esi"] == exp["esi"]
            assert got["data"] == exp["data"]
            pcan_checks += 1

        # 5c. Reverse python-can CanutilsLogWriter -> fb-codec read-log candump
        py_log = tmp_dir / "from_pcan.log"
        with can.io.CanutilsLogWriter(py_log) as w:
            for e in frames:
                w.on_message_received(
                    can.Message(
                        timestamp=e["timestamp_ns"] * 1e-9,
                        arbitration_id=e["id"],
                        is_extended_id=e["extended"],
                        is_fd=e["fd"],
                        bitrate_switch=e["brs"],
                        error_state_indicator=e["esi"],
                        is_rx=(e["dir"] == "rx"),
                        channel=e["channel"],
                        data=bytes(e["data"]),
                    )
                )
        fb_from_cd = run_bridge(exe, ["read-log", "candump", str(py_log)])
        assert len(fb_from_cd) == len(frames)
        for got, exp in zip(fb_from_cd, frames):
            assert got["id"] == exp["id"]
            assert got["extended"] == exp["extended"]
            assert got["fd"] == exp["fd"]
            assert got["brs"] == exp["brs"]
            assert got["esi"] == exp["esi"]
            assert got["data"] == exp["data"]
            pcan_checks += 1

        # 6. ASAM MDF 4.10 raw CAN (both ##DT uncompressed and ##DZ zlib-compressed) read by asammdf!
        for mf4_name in ("trace_can.mf4", "trace_can_dz.mf4"):
            with asammdf.MDF(tmp_dir / mf4_name) as mdf:
                ids = mdf.get("CAN_DataFrame.ID")
                ides = mdf.get("CAN_DataFrame.IDE")
                buses = mdf.get("CAN_DataFrame.BusChannel")
                dlcs = mdf.get("CAN_DataFrame.DLC")
                lens = mdf.get("CAN_DataFrame.DataLength")
                dbytes = mdf.get("CAN_DataFrame.DataBytes")
                assert len(ids.samples) == len(frames), f"{mf4_name} row count mismatch"
                for i, exp in enumerate(frames):
                    assert abs(float(ids.timestamps[i]) - exp["timestamp_ns"] * 1e-9) < 1e-7
                    assert int(ids.samples[i]) == exp["id"]
                    assert int(ides.samples[i]) == (1 if exp["extended"] else 0)
                    assert int(buses.samples[i]) == exp["channel"]
                    assert int(lens.samples[i]) == len(exp["data"])
                    row_bytes = list(bytes(dbytes.samples[i])[: len(exp["data"])])
                    assert row_bytes == exp["data"], f"{mf4_name} row {i} payload mismatch"
                    assert int(dlcs.samples[i]) >= 0
                    mdf_checks += 1

        # 7. ASAM MDF 4.10 decoded physical signals (both ##DT and ##DZ) read by asammdf!
        sig_series = [
            {
                "path": "Engine.RPM",
                "unit": "rpm",
                "timestamps_ns": [0, 10_000_000, 20_000_000, 30_000_000],
                "values": [800.0, 1250.5, 2400.25, 3600.0],
                "raws": [800, 1250, 2400, 3600],
            },
            {
                "path": "Battery.Voltage",
                "unit": "V",
                "timestamps_ns": [0, 10_000_000, 20_000_000, 30_000_000],
                "values": [12.4, 13.8, 14.1, 14.2],
                "raws": [124, 138, 141, 142],
            },
            {
                "path": "Brake.Pressure",
                "unit": "bar",
                "timestamps_ns": [5_000_000, 25_000_000, 45_000_000],
                "values": [0.0, 45.75, 112.5],
                "raws": [0, 4575, 11250],
            },
        ]
        for suffix, flag in [("sig.mf4", []), ("sig_dz.mf4", ["--compress"])]:
            mf4_path = tmp_dir / suffix
            run_bridge(exe, ["write-mf4-signals", str(mf4_path)] + flag, sig_series)
            with asammdf.MDF(mf4_path) as mdf:
                for exp in sig_series:
                    got = mdf.get(exp["path"])
                    assert got.unit == exp["unit"], f"unit mismatch for {exp['path']}: {got.unit!r}"
                    assert len(got.samples) == len(exp["values"])
                    for t_got, t_exp, v_got, v_exp in zip(
                        got.timestamps, exp["timestamps_ns"], got.samples, exp["values"]
                    ):
                        assert abs(float(t_got) - t_exp * 1e-9) < 1e-8
                        assert math.isclose(float(v_got), v_exp, rel_tol=1e-12, abs_tol=1e-12)
                        mdf_checks += 1

        # 8. Reverse asammdf -> fb-codec: write MDF 4.10 with asammdf (uncompressed & compressed ##DZ) and read with fb-codec!
        for comp_level, fname in [(0, "from_asammdf.mf4"), (2, "from_asammdf_dz.mf4")]:
            mdf_out = tmp_dir / fname
            mdf = asammdf.MDF(version="4.10")
            t = np.array([0.0, 0.05, 0.10, 0.15], dtype=np.float64)
            s_spd = asammdf.Signal(
                samples=np.array([0.0, 32.5, 65.0, 88.25], dtype=np.float64),
                timestamps=t,
                name="Vehicle.Speed",
                unit="km/h",
            )
            s_tmp = asammdf.Signal(
                samples=np.array([-10, 20, 45, 92], dtype=np.int16),
                timestamps=t,
                name="Coolant.Temp",
                unit="C",
            )
            mdf.append([s_spd, s_tmp], acq_name="VehicleBus")
            mdf.save(mdf_out, compression=comp_level)
            mdf.close()

            fb_sigs = run_bridge(exe, ["read-mf4-signals", str(mdf_out)])
            by_name = {s["path"]: s for s in fb_sigs}
            assert "Vehicle.Speed" in by_name and "Coolant.Temp" in by_name
            assert by_name["Vehicle.Speed"]["unit"] == "km/h"
            assert by_name["Coolant.Temp"]["unit"] == "C"
            for got_v, exp_v in zip(by_name["Vehicle.Speed"]["values"], [0.0, 32.5, 65.0, 88.25]):
                assert math.isclose(got_v, exp_v, rel_tol=1e-12, abs_tol=1e-12)
                mdf_checks += 1
            for got_v, exp_v in zip(by_name["Coolant.Temp"]["values"], [-10.0, 20.0, 45.0, 92.0]):
                assert math.isclose(got_v, exp_v, rel_tol=1e-12, abs_tol=1e-12)
                mdf_checks += 1

    return pcan_checks, mdf_checks


def main() -> int:
    exe = build_bridge()
    crc_checks = check_crccheck_oracle(exe)
    cantools_checks = check_cantools_oracle(exe)
    pcan_checks, mdf_checks = check_python_can_and_asammdf_oracle(exe)
    total = crc_checks + cantools_checks + pcan_checks + mdf_checks
    print(
        f"JUDGE_SUMMARY:oracle_passed={total} "
        f"(crccheck={crc_checks}, cantools={cantools_checks}, "
        f"python-can={pcan_checks}, asammdf={mdf_checks})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
