"""Build the synthetic QEMU platform inputs from the pinned one-child tree."""

import struct

from topology import _prop, cpu_tree


def platform_tree(original, frequency):
    tree = cpu_tree(original, True)
    if not frequency:
        return tree
    if frequency not in (1200000000, 1600000000):
        raise ValueError("unknown clock fixture")
    root = _prop(b"name", b"device-tree\0")
    if not tree.startswith(struct.pack("<II", 1, 2) + root):
        raise ValueError("unexpected root")
    result = (
        struct.pack("<II", 2, 3)
        + root
        + _prop(b"target-type", b"T970LAB\0")
        + tree[8 + len(root) :]
    )
    first = _prop(b"name", b"cpu0\0")
    key = struct.pack("<II", 6, 0) + first
    if result.count(key) != 1:
        raise ValueError("expected one cpu0")
    values = (
        (b"timebase-frequency", 19200000),
        (b"bus-frequency", 200000000),
        (b"clock-frequency", frequency),
    )
    clocks = b"".join(_prop(k, struct.pack("<Q", v)) for k, v in values)
    result = result.replace(key, struct.pack("<II", 9, 0) + first + clocks)
    return (
        result
        + struct.pack("<II", 3, 0)
        + _prop(b"name", b"arm-io\0")
        + _prop(b"device_type", b"qemu-virt\0")
        + _prop(b"ranges", struct.pack("<QQQ", 0, 0x09000000, 4096))
    )
