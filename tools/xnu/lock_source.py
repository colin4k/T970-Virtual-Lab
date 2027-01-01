"""Build the standalone LOCKS stage from pinned XNU initialization code."""

import hashlib
import sys
from pathlib import Path

GUEST = Path(__file__).resolve().parents[2] / "guest"
SOURCES = {
    "kern/lock_group.c": (
        "771ad80742600c3ce33485682f7d4cdfc4fef1b3fd8c6c141c1cb4165086cf46",
        [],
    ),
    "kern/locks.c": (
        "739fba3d1ceab9f701c0d9174eee0ba760ad5b86886723e4dfe2c321c63a112f",
        [(1, 100), (115, 119), (691, 695), (3702, 3714), (3730, 3735)],
    ),
    "kern/lock_mtx.c": (
        "f9aaba2582d18925fa927cec86d31afa6ab23cc4a9e21339ce18b0470fb4c0e0",
        [(1, 41), (269, 285)],
    ),
    "kern/lock_rw_old.c": (
        "c145415490b54329dc902ae18ab9fce807666cf346c835bf6f753945755fabf2",
        [(1, 70), (204, 221)],
    ),
    "arm/locks_arm.c": (
        "8b0c89050841f9e518801ac4f1936844a684ecdf45c8afdd78cd8a30e546f117",
        [(1, 94), (388, 393)],
    ),
}


def excerpts(root):
    result = {}
    for name, (digest, ranges) in SOURCES.items():
        data = (root / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"unexpected lock source {name}")
        if not ranges:
            result[name] = data + (GUEST / "locks/install.inc").read_bytes()
            continue
        parts = []
        lines = data.splitlines(keepends=True)
        for start, end in ranges:
            parts.append(f'\n#line {start} "{name}"\n'.encode())
            parts.extend(lines[start - 1 : end])
        result[name] = b"".join(parts)
    return result


def registration():
    return (
        (GUEST / "startup/register.inc")
        .read_bytes()
        .replace(b"LAB_COUNT 52", b"LAB_COUNT 55")
        .replace(
            b"lab_lock_boundary(const void *)",
            b"lab_install_lock(struct startup_entry *, unsigned)",
        )
        .replace(b"e->func = lab_lock_boundary;", b"lab_install_lock(e, i);")
    )


if __name__ == "__main__":
    root = Path(sys.argv[1])
    for name, data in excerpts(root).items():
        (root / name).write_bytes(data)
    with (root / "arm64/machine_routines.c").open("ab") as handle:
        handle.write(registration())
