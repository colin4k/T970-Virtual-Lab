"""Pinned clang layout for the StartProbe retry counter and QEMU observations."""

import struct

from inventory import require

MODES = ("attempt1", "attempt2", "attempt3", "attempt4")
COUNTER = "_probe_start.countdown"
# Our arm64e build emits ADRP x8, LDR w9 and STR w9. The private counter
# is the first word of a page, so both PAGEOFF12 displacements are zero.
OPS = {0x34: (0x3D, 0x90000008), 0x38: (0x4C, 0xB9400109), 0x58: (0x4C, 0xB9000109)}


def relocation(code, seen, pos, kind, symbol):
    require(
        pos in OPS
        and pos not in seen
        and symbol == (COUNTER, 14, 2, len(code))
        and OPS[pos] == (kind, struct.unpack_from("<I", code, pos)[0]),
        "unexpected countdown relocation",
    )
    seen.add(pos)


def bind(code, pc, addr):
    delta = (addr - ((pc + 0x34) & ~4095)) // 4096
    require(addr % 4096 == 0 and -(1 << 20) <= delta < 1 << 20, "counter out of range")
    word = OPS[0x34][1] | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5)
    struct.pack_into("<I", code, 0x34, word)


def verify(kc, pc, addr):
    word = struct.unpack("<I", kc.read(pc + 0x34, 4))[0]
    imm = (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3)
    page = ((pc + 0x34) & ~4095) + (((imm ^ 0x100000) - 0x100000) << 12)
    require(
        # The two successor blocks both retain the counter value in w9.
        struct.unpack("<IIII", kc.read(pc + 0x3C, 16))
        == (0x7100093F, 0x540000A2, 0x52800000, 0xD65F03C0)
        and struct.unpack("<I", kc.read(pc + 0x54, 4))[0] == 0x51000529
        and page == addr
        and (word & 0x9F00001F) == OPS[0x34][1]
        and all(
            struct.unpack("<I", kc.read(pc + k, 4))[0] == OPS[k][1]
            for k in (0x38, 0x58)
        ),
        "counter mapping mismatch",
    )


def snapshots(rows):
    # Return only state flags, test counter values and the explicit request index.
    return {
        "snapshots": [
            [r[f"X0{i}"] & 0xFFFFFFFF for i in range(4)]
            for n, r, _ in rows
            if n == "snapshot"
        ],
        "countdown": [
            r["X09"] & 0xFFFFFFFF
            for n, r, _ in rows
            if n in ("countdown_ok", "countdown_fail")
        ],
    }
