"""Boot CPU, scheduler topology and initial thread for the pinned ARM64e ABI."""

import struct

from inventory import require
from native import PA, VA

CASES = ("cpu-reference", "cpu-tablet", "cpu-seven")
TRACE = (
    "_ml_parse_cpu_topology",
    "_PE_parse_boot_argn",
    "_PE_parse_boot_argn",
    "_SecureDTLookupEntry",
    "_SecureDTInitEntryIterator",
    *("_PE_parse_boot_argn",) * 4,
    "_ml_get_boot_cpu_number",
    "_thread_bootstrap",
    "_timer_init",
    "_memcpy",
    "_compact_id_resolve",
    "_machine_set_current_thread",
    "_cpu_bootstrap",
    "_rtclock_early_init",
)
CHECKS = tuple(
    k
    for k in TRACE
    if k
    not in (
        "_PE_parse_boot_argn",
        "_SecureDTLookupEntry",
        "_SecureDTInitEntryIterator",
        "_memcpy",
    )
)
# Read only the required windows from local QEMU RAM.
WINDOWS = (
    ("_topology_info", 0, 56),
    ("_topology_cpu_array", 0, 1024),
    ("_topology_cluster_array", 0, 160),
    ("_boot_cpu_id", 0, 8),
    ("_CpuDataEntries", 0, 16),
    ("_percpu_slot_cpu_data", 0, 56),
    ("_init_thread", 0x230, 24),
    ("_init_thread", 0x298, 8),
    ("_init_thread", 0x5F8, 8),
    ("_ctid_table", 0, 8),
    ("_ctid_table_array0", 0, 8),
)
DATA = tuple(dict.fromkeys([k for k, _, _ in WINDOWS] + ["_excepstack_top"]))
MASKS = {
    "cpu-reference": [15, 240],
    "cpu-tablet": [15, 112, 128],
    "cpu-seven": [15, 112],
}


def folder(case):
    return "bootcpu-reference" if case == "cpu-reference" else "bootcpu-tablet"


def command(case):
    return "t970lab=970" + (" cpus=7" if case == "cpu-seven" else "")


def regions(case, sy):
    return [
        (
            sy[k] - VA + PA + offset,
            240 if k == "_topology_cluster_array" and case != "cpu-reference" else size,
        )
        for k, offset, size in WINDOWS
    ]


def inspect(case, sy, first, blocks, *, locked=False):
    info, cpus, clusters, boot, entries, slot, thread, prio, ctid, table, zero = blocks
    expected = MASKS[case]
    count = sum(m.bit_count() for m in expected)
    n = len(expected)
    require(
        struct.unpack_from("<6I", info) == (2, count, count - 1, n, n - 1, 0),
        "wrong topology header",
    )
    cpu = sy["_topology_cpu_array"]
    cluster = sy["_topology_cluster_array"]
    require(
        struct.unpack_from("<4Q", info, 24) == (cpu, cluster, cpu, cluster),
        "wrong topology pointers",
    )
    masks = []
    for i, m in enumerate(expected):
        ident, kind, total, start, mask = struct.unpack_from("<4IQ", clusters, i * 80)
        require(
            (ident, total, start, mask)
            == (i, m.bit_count(), (m & -m).bit_length() - 1, m),
            "wrong cluster membership",
        )
        masks.append(mask)
    members = []
    for i in range(count):
        logical, phys, group, die, kind = struct.unpack_from("<5I", cpus, i * 128)
        die_cluster, core = struct.unpack_from("<II", cpus, i * 128 + 112)
        index = 0 if i < 4 else 1 if i < 7 else 2
        require(
            (logical, phys, die, die_cluster, core)
            == (i, i, 0, index, i - (0, 4, 7)[index])
            and group < n
            and masks[group] & (1 << i),
            "CPU record and mask differ",
        )
        require(
            kind == struct.unpack_from("<I", clusters, group * 80 + 4)[0],
            "wrong cluster type",
        )
        members.append(
            {
                "cpu": logical,
                "cluster": group,
                "die_cluster": die_cluster,
                "core": core,
                "type": kind,
            }
        )
    ptr = sy["_init_thread"]
    data = sy["_percpu_slot_cpu_data"]
    require(
        struct.unpack_from("<I", boot)[0] == 0
        and struct.unpack_from("<H", slot)[0] == 0
        and struct.unpack("<QQ", entries) == (data - VA + PA, data),
        "wrong boot CPU mapping",
    )
    require(
        struct.unpack_from("<Q", slot, 24)[0] == sy["_intstack_top"]
        and struct.unpack_from("<Q", slot, 40)[0] == sy["_excepstack_top"],
        "incorrect boot stacks",
    )
    require(
        struct.unpack_from("<Q", slot, 48)[0] == ptr
        and struct.unpack_from("<QQI", thread) == (0, data, 2 if locked else 0),
        "thread/CPU binding failed",
    )
    require(
        struct.unpack_from("<H", prio, 4)[0] == 95
        and struct.unpack_from("<I", ctid)[0] == 0xFFFFF,
        "thread template not initialized",
    )
    require(
        struct.unpack("<Q", table)[0] == sy["_ctid_table_array0"]
        and struct.unpack("<Q", zero)[0] == ptr,
        "incorrect compact thread ID mapping",
    )
    resolve = first["_compact_id_resolve"]
    require(
        resolve["X00"] == sy["_ctid_table"] and resolve["X01"] == 0,
        "unexpected compact ID lookup",
    )
    require(
        first["_machine_set_current_thread"]["X00"] == first["_lab_done"]["X18"] == ptr,
        "TPIDR_EL1 does not point to the bootstrap thread",
    )
    for name, delta in (
        ("_machine_set_current_thread", 20),
        ("_cpu_bootstrap", 28),
        ("_rtclock_early_init", 32),
    ):
        origin = first["_thread_bootstrap"]
        require(
            first[name]["X30"] == origin["X30"] + delta
            and first[name]["SP"] == origin["SP"],
            "wrong thread bootstrap return sequence",
        )
    return {
        "stop": "before-rtclock-early-init",
        "bootcpu": {
            "cpu_count": count,
            "masks": [hex(m) for m in masks],
            "members": members,
            "boot_cpu": 0,
            "thread": hex(ptr),
            "cpu_data": hex(data),
            "tpidr_el1": hex(first["_lab_done"]["X18"]),
            "thread_bootstrap_returned": True,
            "scheduler_running": False,
        },
    }
