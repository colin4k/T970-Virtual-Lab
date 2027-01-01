"""Cross-check XNU boot CPU state against a separate virtual-register sample."""

import struct

import clock_check as clock
import timer_check as timers
from inventory import require

MODELS = {"a710": ("cortex-a710", 0xD47), "n2": ("neoverse-n2", 0xD49)}
CASES = tuple(f"{mode}-{model}" for model in MODELS for mode in ("cpuid", "ccidx"))
CHECKS = (
    *timers.CHECKS,
    "_lab_register_dispatch",
    "_machine_read_midr",
    "_do_mvfpid",
    "_machine_do_mvfpid",
    "_do_cacheid",
    "_machine_read_clidr",
    "_machine_write_csselr",
    "_machine_read_ccsidr",
    "_do_debugid",
    "_machine_do_debugid",
    "_cpuid_info",
    "_processor_bootstrap",
    "_processor_init",
    "_sched_update_pset_load_average",
    "_timer_call_setup",
    "_running_timer_clear",
)
WINDOWS = (
    ("_lab_cpuid", 0, 80),
    ("_PAGE_SHIFT_CONST", 0, 8),
    ("_vm_cache_geometry_colors", 0, 8),
    ("_cpuid_cpu_info", 0, 8),
    ("_cpuid_debug_info", 0, 8),
    ("_cpuid_mvfp_info", 0, 16),
    ("_cpuid_cache_info_bitmap", 0, 8),
    ("_cpuid_cache_info_boot_cpu", 0, 8),
    ("_cpuid_cache_info", 0, 200),
    ("_percpu_slot_cpu_data", 0, 16),
    ("_percpu_slot_cpu_data", 0x68, 8),
    ("_sched_available_cores_lock", 0, 16),
    ("_sched_num_psets", 0, 8),
    ("_sched_boot_pset", 0, 8),
    ("_sched_boot_pset_node", 0, 8),
    ("_pset_array", 0, 8),
    ("_pset_array_actual", 0x80, 16),
    ("_percpu_slot_processor", 0, 240),
    ("_percpu_slot_processor", 0x668, 8),
)
DATA = tuple(dict.fromkeys([*timers.DATA, *(k for k, _, _ in WINDOWS), "_pset_nodes"]))
layout = timers.layout


def model(case):
    require(case in CASES, "unknown CPU profile")
    return MODELS[case.split("-")[1]]


def command(case):
    model(case)
    return timers.command("timers-default")


def tree(source, case):
    model(case)
    return timers.tree(source, "timers-default")


def trace(case):
    model(case)
    start = timers.trace("timers-default")
    start.insert(start.index("_lab_register"), "_lab_register_dispatch")
    select = ["_machine_write_csselr", "_machine_read_ccsidr"]
    simple = ["_arm_usimple_lock_init", "_hw_lock_init"]
    return [
        *start[: start.index("_do_cpuid") + 1],
        "_machine_read_midr",
        "_do_mvfpid",
        "_machine_do_mvfpid",
        "_do_cacheid",
        "_machine_read_clidr",
        *select,
        *select,
        "_kprintf",
        *select,
        "_kprintf",
        "_do_debugid",
        "_machine_do_debugid",
        "_cpuid_info",
        "_processor_bootstrap",
        *simple,
        *simple,
        "_lck_ticket_init",
        "_lck_grp_reference",
        "_processor_init",
        "_kprintf",
        "_sched_update_pset_load_average",
        "_timer_call_setup",
        *simple,
        "_running_timer_clear",
        *clock.TRACE[5:],
    ]


def regions(sy):
    return timers.regions(sy) + timers.locks.regions(sy, WINDOWS)


def geometry(value, extended):
    line = 16 << (value & 7)
    ways = ((value >> 3) & (0x1FFFFF if extended else 0x3FF)) + 1
    sets = ((value >> 32) & 0xFFFFFF) + 1 if extended else ((value >> 13) & 0x7FFF) + 1
    return line, ways, sets, line * ways * sets


def cache(case, sample, raw, page_shift, colors):
    midr, clidr, _dfr, selector, d, i, l2, restored, mmfr2, _ctr = sample
    require(
        (midr >> 24) == 0x41
        and (midr >> 16) & 15 == 15
        and (midr >> 4) & 0xFFF == model(case)[1],
        "wrong virtual CPU",
    )
    require(
        selector == restored == 1 and clidr & 0x1FF == 0x23,
        "unexpected cache hierarchy or selector",
    )
    require((mmfr2 >> 20) & 15 == 1, "expected CCIDX format")
    corrected = case.startswith("ccidx-")
    physical = [geometry(v, True) for v in (d, i, l2)]
    actual = [geometry(v, corrected) for v in (d, i, l2)]
    require(
        physical == [(64, 4, 256, 65536), (64, 4, 256, 65536), (64, 8, 1024, 524288)],
        "unexpected virtual cache geometry",
    )
    line, ways, sets, size = actual[2]
    require(
        raw
        == (
            1,
            0,
            actual[1][3],
            0,
            actual[0][3],
            0,
            4,
            line,
            ways,
            size,
            size,
            actual[0][3],
        ),
        "XNU cache mismatch",
    )
    require(
        page_shift == 12 and colors == (sets * line) >> page_shift,
        "wrong cache color count",
    )
    return {
        "model": model(case)[0],
        "registers": dict(
            zip(
                (
                    "midr",
                    "clidr",
                    "dfr0",
                    "csselr",
                    "ccsidr_d",
                    "ccsidr_i",
                    "ccsidr_l2",
                    "restored_csselr",
                    "mmfr2",
                    "ctr",
                ),
                map(hex, sample),
                strict=True,
            )
        ),
        "cache_matches_registers": actual == physical,
        "ccidx_adapter": corrected,
        "register_bytes": [v[3] for v in physical],
        "xnu_bytes": [raw[4], raw[2], raw[9]],
        "page_shift": page_shift,
        "cache_colors": colors,
    }


def inspect(case, sy, first, blocks, table, *, locked=False):
    result = timers.inspect(
        "timers-default", sy, first, blocks[: -len(WINDOWS)], table, processor=True
    )
    b = blocks[-len(WINDOWS) :]

    def read(index, fmt, offset=0):
        name, off, _ = WINDOWS[index]
        return struct.unpack_from("<" + fmt, b[index], ((sy[name] + off) % 8) + offset)

    def word(index):
        return read(index, "Q")[0]

    sample = read(0, "10Q")
    midr, _, dfr = sample[:3]
    require(
        read(3, "I")[0] == ((midr & 0xFFF0FFFF) | 0xD0000)
        and read(9, "4I") == (0, 0x100000C, 2, 0),
        "wrong CPU identity or subtype",
    )
    require(
        read(4, "II") == (((dfr >> 20) & 15) + 1, ((dfr >> 12) & 15) + 1)
        and read(5, "III") == (1, 1, 1),
        "wrong debug or vector capability",
    )
    require(
        read(6, "B")[0] == 2 and word(7) == sy["_cpuid_cache_info"] + 48,
        "wrong boot cluster cache mapping",
    )
    info = cache(case, sample, read(8, "12I", 48), read(1, "I")[0], read(2, "I")[0])
    pset = sy["_pset_array_actual"]
    processor = sy["_percpu_slot_processor"]
    cpu, boot, init, load, setup, stop = (
        first[k]
        for k in (
            "_cpu_init",
            "_processor_bootstrap",
            "_processor_init",
            "_sched_update_pset_load_average",
            "_timer_call_setup",
            "_running_timer_clear",
        )
    )
    require(
        cpu["SP"] == boot["SP"] == init["SP"]
        and cpu["X30"] + 4 == boot["X30"] == init["X30"],
        "wrong CPU bootstrap return",
    )
    require(
        (init["X00"], init["X01"], init["X02"]) == (processor, 0, pset)
        and (load["X00"], load["X01"]) == (pset, 0),
        "wrong processor association",
    )
    require(
        read(10, "B", 1) == (1,) and read(18, "B", 3) == (0,),
        "wrong CPU running or scheduler status",
    )
    require(
        read(11, "QQ") == (sy["_init_thread"] if locked else 0, 0x11)
        and read(12, "B") == (1,)
        and word(13) == word(15) == pset
        and word(14) == sy["_pset_nodes"]
        and read(16, "QQ") == (0x44000000, 0xFFFFF01000144 if locked else 0x144)
        and read(17, "Q", 0x20) == (pset,),
        "wrong initial processor set",
    )
    require(
        setup["X00"] == processor + 0x88
        and setup["X02"] == stop["X00"] == processor
        and read(17, "Q", 0x98) == (0x11,)
        and read(17, "Q", 0xE0) == (processor,),
        "wrong quantum timer",
    )
    info.update(
        {
            "cpu_running": True,
            "processor_online": False,
            "processor_bootstrap_entered": True,
            "processor_bootstrap_returned": False,
            "processor_sets": 1,
            "cpu_subtype": 2,
            "watchpoints": read(4, "II")[0],
            "breakpoints": read(4, "II")[1],
        }
    )
    result["stop"] = "before-running-timer-clear"
    result["timers"]["cpu_init_returned"] = True
    result["cpuid"] = info
    return result
