#!/usr/bin/env python3
"""Compare the raw CAN frames Fieldbench reads from real log files with independent readers.

MF4 is judged against asammdf, everything else against python-can: every frame's time (2 us),
bus (MF4), ID, IDE and data must agree.

    pip install python-can asammdf
    cargo build --release --bin fieldbench
    bench/judge_logger_files.py [--checksums] FILE...
"""
import collections
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import warnings
import zlib

import can
import numpy as np
from asammdf import MDF

warnings.filterwarnings("ignore")
logging.disable(logging.CRITICAL)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIELDBENCH = os.environ.get("FIELDBENCH_BIN", os.path.join(ROOT, "target/release/fieldbench"))
GROUPS = ("CAN_DataFrame", "CAN_RemoteFrame", "CAN_ErrorFrame")


def read_asammdf(path):
    frames = []
    with tempfile.TemporaryDirectory() as tmp:
        # asammdf finalizes an unfinalized file in place, so give it a copy.
        mdf = MDF(shutil.copy(path, os.path.join(tmp, "log.mf4")))
        for index, group in enumerate(mdf.groups):
            names = {c.name for c in group.channels}
            base = next((g for g in GROUPS if g in names), None)
            if base is None or not group.channel_group.cycles_nr:
                continue
            signal = mdf.get(base, group=index, raw=True)
            records = signal.samples

            def raw(name, default=0):
                full = f"{base}.{name}"
                return records[full] if full in records.dtype.names else np.full(len(records), default)

            def physical(name):  # bus and IDE can be conversions with no bits of their own
                full = f"{base}.{name}"
                return mdf.get(full, group=index).samples if full in names else np.zeros(len(records))

            ids, ide, bus = raw("ID"), physical("IDE"), physical("BusChannel")
            length, dlc = raw("DataLength", -1), raw("DLC")
            data = raw("DataBytes") if base == "CAN_DataFrame" else None
            for i, t in enumerate(signal.timestamps):
                size = int(length[i]) if length[i] >= 0 else int(dlc[i])
                payload = b"" if data is None else bytes(data[i])[:size]
                frames.append((round(float(t) * 1e6), int(bus[i]), int(ids[i]) & 0x1FFFFFFF, bool(ide[i]), data is None, payload.hex()))
        mdf.close()
    return frames


def read_python_can(path):
    frames = []
    for m in can.LogReader(path):
        special = m.is_remote_frame or m.is_error_frame
        mask = 0x1FFFFFFF if m.is_extended_id else 0x7FF
        frames.append((round(m.timestamp * 1e6), 0, 0 if m.is_error_frame else m.arbitration_id & mask,
                       m.is_extended_id and not m.is_error_frame, special, "" if special else bytes(m.data).hex()))
    return frames


def read_fieldbench(path, buses):
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "frames.jsonl")
        run = subprocess.run([FIELDBENCH, "trace", "convert", path, "--to", "jsonl", "--out", out], capture_output=True, text=True)
        if run.returncode:
            return None, run.stderr.strip()
        frames = []
        with open(out) as lines:
            for line in lines:
                f = json.loads(line)
                error, special = f["error_frame"], f["error_frame"] or f["rtr"]
                frames.append((round(f["timestamp_ns"] / 1000), f["channel"] if buses else 0, 0 if error else f["id"],
                               f["extended"] and not error, special, "" if special else bytes(f["data"]).hex()))
        return frames, ""


def checksum(frames):
    """CRC-32 of the frames without their times, in file-independent order (what the Rust tests expect)."""
    lines = sorted(f"{bus}|{can_id:x}|{int(ext)}|{int(special)}|{data}\n" for _, bus, can_id, ext, special, data in frames)
    return zlib.crc32("".join(lines).encode())


def main(argv):
    show = "--checksums" in argv
    paths = [a for a in argv if not a.startswith("--")]
    agreed = 0
    for path in paths:
        mf4 = path.lower().endswith((".mf4", ".mdf"))
        want = sorted(read_asammdf(path) if mf4 else read_python_can(path))
        got, error = read_fieldbench(path, mf4)
        name = os.path.basename(path)
        if got is None:
            print(f"ERROR {name}: reference {len(want)} frames, fieldbench: {error}")
            continue
        got.sort()
        same = collections.Counter(f[1:] for f in want) == collections.Counter(f[1:] for f in got)
        drift = max((abs(a[0] - b[0]) for a, b in zip(want, got)), default=0)
        ok = same and len(want) == len(got) and drift <= 2
        agreed += ok
        print(f"{'OK   ' if ok else 'DIFF '} {name}: reference {len(want)} frames, fieldbench {len(got)}, max drift {drift} us"
              + (f", crc32 {checksum(want):#010x}" if show else ""))
    print(f"{agreed} / {len(paths)} files agree")
    return 0 if agreed == len(paths) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
