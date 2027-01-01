"""Extend just the pinned synthetic one-child ADT, never an installed tree."""

import hashlib
import struct

FIXTURE = "7bf6ab1a8610b4cab5edf4d5a4b0802ca99fe078edebd5ab3cbe5407c8debc23"


def _prop(name, value):
    return struct.pack("<32sI", name, len(value)) + value + bytes(-len(value) % 4)


def cpu_tree(data, tablet=False):
    if hashlib.sha256(data).hexdigest() != FIXTURE:
        raise ValueError("expected the original QEMU lab ADT")
    # The existing /chosen subtree remains byte-identical. QEMU virt profile
    # uses sequential guest IDs, independent of hardware affinities. Only the primary is marked running.
    count = 8 if tablet else 4
    cpus = struct.pack("<II", 1, count) + _prop(b"name", b"cpus\0")
    for n in range(count):
        cpus += struct.pack("<II", 6 if tablet else 3, 0)
        cpus += _prop(b"name", f"cpu{n}\0".encode())
        cpus += _prop(b"reg", struct.pack("<I", n))
        cpus += _prop(b"state", b"running\0" if n == 0 else b"off\0")
        if tablet:
            cluster = 0 if n < 4 else 1 if n < 7 else 2
            cpus += _prop(b"cluster-type", b"E" if n < 4 else b"P")
            cpus += _prop(b"die-cluster-id", struct.pack("<I", cluster))
            cpus += _prop(b"cluster-core-id", struct.pack("<I", n - (0, 4, 7)[cluster]))
    return struct.pack("<II", 1, 2) + data[8:] + cpus


MACHINE_SHA = "a1eb04ef6e17b597fbfedc41ff84558dcda18768fdb4f59f0dda242f9267800e"
# 1-based, inclusive. Headers, MPIDR helpers, topology storage, the complete
# parser and its property readers, then the lookup functions.
RANGES = ((1, 83), (103, 108), (161, 183), (1029, 1361), (1390, 1481))


# The CPU and cluster pointers in the linked initializer are high virtual
# addresses. DarwinBoot enters the probe before the MMU is enabled.
ADAPTER = b"""
STATIC_IF_KEY_DEFINE_TRUE(mach_assert);
void lab_setup_topology(void);
void lab_setup_topology(void) {
    topology_info.cpus = topology_cpu_array;
    topology_info.clusters = topology_cluster_array;
}
"""


def probe_source(source, tablet=False):
    if hashlib.sha256(source).hexdigest() != MACHINE_SHA:
        raise ValueError("unexpected XNU machine_routines.c")
    lines = source.splitlines(keepends=True)
    unit = (
        b"\n".join(b"".join(lines[first - 1 : last]) for first, last in RANGES)
        + ADAPTER
    )

    if tablet:
        # XNU 12377 adaptation of gts7xlwifi's three-cluster grouping.
        unit = tablet_assignment(unit)
        unit += b"""
_Static_assert(MAX_CPUS == 8 && MAX_CPU_CLUSTERS == 3 && MAX_CPU_CLUSTER_PHY_ID == 2, "tablet limits");
#if HAS_CLUSTER
#error Expected explicit device-tree scheduling clusters
#endif
int lab_verify_clusters(void);
int lab_verify_clusters(void) {
    for (int n=0; n<8; n++) {
        ml_topology_cpu_t *cpu = &topology_info.cpus[n];
        if (cpu->cluster_type != (n<4 ? CLUSTER_TYPE_E : CLUSTER_TYPE_P) ||
            cpu->cluster_core_id != (n<4 ? n : n<7 ? n-4 : 0)) return 0;
    }
    return topology_info.clusters[0].cpu_mask == 0x0f &&
           topology_info.clusters[1].cpu_mask == 0x70 &&
           topology_info.clusters[2].cpu_mask == 0x80;
}
"""
    return unit


def tablet_assignment(unit):
    original = b"uint32_t phys_cluster_id = (cpu->cluster_type == CLUSTER_TYPE_P);"
    if unit.count(original) != 1:
        raise ValueError("unexpected cluster assignment")
    unit = unit.replace(
        original,
        b'uint32_t phys_cluster_id = (uint32_t)ml_readprop(child, "die-cluster-id", ML_READPROP_MANDATORY);',
    )
    return unit


def tablet_limits(data):
    begin = data.index(b"#ifdef ARM64_BOARD_CONFIG_BCM2837")
    end = data.index(b"#endif  /* ARM64_BOARD_CONFIG_BCM2837 */", begin)
    block = data[begin:end]
    key = b"#define MAX_CPU_CLUSTERS               2"
    if block.count(key) != 1:
        raise ValueError("unexpected BCM2837 cluster limit")
    return data[:begin] + block.replace(key, key[:-1] + b"3") + data[end:]


if __name__ == "__main__":
    import sys
    from pathlib import Path

    folder = Path(sys.argv[1])
    tablet = sys.argv[2] == "tablet"
    if tablet or sys.argv[2] == "bootcpu":
        board = folder.parents[1] / "pexpert/pexpert/arm64/board_config.h"
        board.write_bytes(tablet_limits(board.read_bytes()))
    if sys.argv[2] == "bootcpu":
        src = folder / "machine_routines.c"
        data = src.read_bytes()
        if hashlib.sha256(data).hexdigest() != MACHINE_SHA:
            raise ValueError("unexpected machine routines source")
        src.write_bytes(tablet_assignment(data))
        sys.exit(0)
    with (folder / "topology_probe.c").open("xb") as f:
        f.write(probe_source((folder / "machine_routines.c").read_bytes(), tablet))
