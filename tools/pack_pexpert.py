"""Package our self-contained, statically resolved lab image for DarwinBoot."""

import struct
import sys
from pathlib import Path

BASE = 0xFFFFFFF007004000


def require(value):
    if not value:
        raise ValueError("unexpected lab binary layout")


def pack(data):
    # Only accept the exact ABI and layout emitted by our freestanding link.
    require(len(data) >= 32)
    magic, cpu, subtype, kind, count, length = struct.unpack_from("<6I", data)
    require((magic, cpu, subtype, kind) == (0xFEEDFACF, 0x100000C, 0, 2))
    require(0 < count < 100 and 32 + length <= len(data))
    segs = {}
    entry = None
    start = 32
    for _ in range(count):
        require(start + 8 <= 32 + length)
        tag, n = struct.unpack_from("<II", data, start)
        require(8 <= n <= 32 + length - start)
        if tag == 0x19:
            require(n >= 72)
            name, va, sz, off, size = struct.unpack_from("<16s4Q", data, start + 8)
            name = name.rstrip(b"\0")
            require(name not in segs)
            segs[name] = (va, sz, off, size)
        elif tag == 0x80000028:
            require(n == 24 and entry is None)
            entry = struct.unpack_from("<Q", data, start + 8)[0]
        elif tag == 0x80000022:
            require(n == 48)
            # No dyld rebases, binds, weak binds or lazy binds.
            require(not any(struct.unpack_from("<8I", data, start + 8)))
        elif tag in (0x80000034, 0xC, 0x80000018):
            raise ValueError("unexpected dynamic input")
        start += n
    require(start == 32 + length and set(segs) == {b"__TEXT", b"__DATA", b"__LINKEDIT"})
    va, ts, off, fs = segs[b"__TEXT"]
    dva, ds, _, dfs = segs[b"__DATA"]
    require(
        va == off == dfs == 0
        and ts == fs == dva
        and fs <= len(data)
        and 0 < ds <= 1 << 20
    )
    require(
        entry is not None and entry % 4 == 0 and start <= entry < ts and start >= 464
    )

    def seg(name, addr, sz, num, prot):
        return struct.pack(
            "<II16sQQQQiiII", 25, 72, name, BASE + addr, sz, 0, num, prot, prot, 0, 0
        )

    state = bytearray(272)
    struct.pack_into("<Q", state, 256, BASE + entry)
    cmds = (
        seg(b"__TEXT", 0, ts, ts, 5)
        + seg(b"__DATA", ts, ds, 0, 3)
        + struct.pack("<IIII", 5, 288, 6, 68)
        + state
    )
    header = struct.pack("<8I", magic, cpu, subtype, kind, 3, len(cmds), 0, 0) + cmds
    return header.ljust(start, b"\0") + data[start:fs]


if __name__ == "__main__":
    Path(sys.argv[2]).write_bytes(pack(Path(sys.argv[1]).read_bytes()))
