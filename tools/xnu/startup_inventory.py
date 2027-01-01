"""Inventory the startup records linked into the clock fixture, without invoking them."""

import argparse
import hashlib
import json
import re
import struct
import subprocess
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUBSYSTEM = {
    1: "TUNABLES",
    2: "TIMEOUTS",
    3: "LOCKS",
    5: "PMAP_STEAL",
    7: "ZALLOC",
    10: "SCHED",
    14: "MACH_IPC",
}
RECORD = struct.Struct("<IIQQ")


def section(image):
    if len(image) < 32 or struct.unpack_from("<3I", image) != (
        0xFEEDFACF,
        0x100000C,
        0x80000002,
    ):
        raise ValueError("expected ARM64e Mach-O")
    n, size = struct.unpack_from("<II", image, 16)
    pos = 32
    if size + pos > len(image) or not 0 < n <= 128:
        raise ValueError("bad header")
    result = None
    for _ in range(n):
        if pos + 8 > 32 + size:
            raise ValueError("short command")
        kind, length = struct.unpack_from("<II", image, pos)
        if length < 8 or pos + length > 32 + size:
            raise ValueError("bad command")
        if kind == 25:
            if (
                length < 72
                or length != 72 + 80 * struct.unpack_from("<I", image, pos + 64)[0]
            ):
                raise ValueError("bad segment")
            for p in range(pos + 72, pos + length, 80):
                name, seg, addr, count, start = struct.unpack_from(
                    "<16s16sQQI", image, p
                )
                if name != b"__init_entry_set":
                    continue
                if (
                    seg.rstrip(b"\0") != b"__BOOTDATA"
                    or result is not None
                    or not count
                    or count % RECORD.size
                    or start < 32 + size
                    or start + count > len(image)
                ):
                    raise ValueError("invalid startup table")
                result = (addr, image[start : start + count])
        pos += length
    if pos != size + 32:
        raise ValueError("bad load command size")
    return result or (0, b"")


def records(image):
    return [(sub, rank) for sub, rank, _, _ in RECORD.iter_unpack(section(image)[1])]


def callbacks(text, count):
    marker = "RELOCATION RECORDS FOR [__init_entry_set]:"
    if text.count(marker) != 1:
        raise ValueError("missing or duplicate startup relocations")
    values = {}
    for line in text.split(marker)[1].strip().splitlines()[1:]:
        if not line.strip() or line.startswith("RELOCATION RECORDS"):
            break
        address, _, symbol = line.split()
        index, offset = divmod(int(address, 16), RECORD.size)
        if offset == 16:
            continue
        if (
            offset != 8
            or index >= count
            or index in values
            or not re.fullmatch(r"_\w+", symbol)
        ):
            raise ValueError("unexpected startup callback relocation")
        values[index] = symbol
    if len(values) != count:
        raise ValueError("incomplete startup callbacks")
    return [values[i] for i in range(count)]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect(work, folder):
    info = json.loads((folder / "build-info.json").read_text())
    image = folder / "esp/EFI/UniXNU/Payloads/kernel.macho"
    unused = ROOT / "guest/clock/unused.list"
    if (
        info["mode"] != "clock"
        or digest(image) != info["image_sha256"]
        or digest(unused) != info["unused_sha256"]
    ):
        raise ValueError("changed clock fixture")
    traps = set(unused.read_text().splitlines())
    linked = records(image.read_bytes())
    groups = Counter()
    original = []
    for name, expected in info["objects"].items():
        if not re.fullmatch(r"[\w.-]+\.(?:o|cpo)", name):
            raise ValueError("invalid object name")
        paths = [folder / name]
        for stage in ("entry", "runtime", "bootcpu", "kernel"):
            root = work / ("ios-obj-" + stage) / "DEVELOPMENT_ARM64_BCM2837"
            paths.extend(
                root / k / "DEVELOPMENT" / name for k in ("osfmk", "pexpert", "libkern")
            )
        obj = next((p for p in paths if p.is_file() and digest(p) == expected), None)
        if not obj:
            raise ValueError(f"missing matching object {name}")
        rows = records(obj.read_bytes())
        if not rows:
            continue
        original.extend(rows)
        relocs = subprocess.check_output(["llvm-objdump", "-r", obj], text=True)
        for (sub, _), symbol in zip(rows, callbacks(relocs, len(rows)), strict=True):
            groups[sub, symbol] += 1
    if not linked or Counter(linked) != Counter(original):
        raise ValueError("linked startup subsystems/ranks differ from objects")
    return {
        "image_sha256": info["image_sha256"],
        "startup_executed": False,
        "entries": len(linked),
        "through_locks": sum(s <= 3 for s, _ in linked),
        "through_locks_unavailable": sum(
            n for (s, k), n in groups.items() if s <= 3 and k in traps
        ),
        "callbacks": [
            {
                "subsystem": SUBSYSTEM[s],
                "symbol": k,
                "entries": n,
                "unavailable": k in traps,
            }
            for (s, k), n in sorted(groups.items())
        ],
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    p.add_argument("--bundle", type=Path, help="clock fixture directory")
    args = p.parse_args()
    print(json.dumps(inspect(args.work, args.bundle or args.work / "clock"), indent=2))
