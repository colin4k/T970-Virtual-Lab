"""Read back the long-term timer and first per-CPU queue in the ARM64e guest."""

import struct

import clock_check as clock
import lock_check as locks
from inventory import require

CASES = ("timers-default", "timers-off", "timers-37ms")
TABLE_SIZE = 60 * locks.startup.RECORD.size
NONE = (1 << 64) - 1
GROUP_NAMES = ("timer_call", "timer_longterm", "timer_queue")
# Match the unsorted table before trusting the typed registration code.
BY_INDEX = {s[0]: s for s in locks.SPECS}
for i, name in enumerate(GROUP_NAMES, 55):
    BY_INDEX[i] = (
        i,
        1,
        "lck_grp_startup_init",
        f"___startup_lck_grp_spec_{name}_lck_grp",
    )
SPECS = tuple(
    BY_INDEX[i]
    for i in (53, 37, 8, 23, 24, 25, 32, 48, 55, 56, 57, 44, 52, 33, 27, 10, 26, 9, 28)
)
# qsort moved thread before compact_id. IDs are assigned in encounter order.
GROUPS = (
    *(locks.GROUPS[i] for i in (0, 6, 2, 3, 4, 5, 1)),
    *((f"_{name}_lck_grp", name, 0, 0) for name in GROUP_NAMES),
)
MUTEXES = tuple(
    (k, offset, 6 if group == 1 else group) for k, offset, group in locks.MUTEXES
)
LOCK_WINDOWS = tuple(
    (k, off, 80 if k == "_lck_grp_table_array0" else size)
    for k, off, size in locks.WINDOWS
) + tuple((k, 0, 56) for k, *_ in GROUPS[7:])
WINDOWS = (
    ("_timer_longterm", 0, 328),
    ("_timer_longterm_queue", 0, 8),
    ("_percpu_slot_cpu_data", 0, 8),
    ("_percpu_slot_cpu_data", 0x118, 64),
    ("_tcoal_prio_params", 0, 176),
    ("_past_deadline_timer_adjustment", 0, 8),
    ("_timer_scan_limit_us", 0, 8),
    ("_timer_scan_interval_us", 0, 8),
    ("_timer_scan_limit_abs", 0, 8),
    ("_timer_scan_interval_abs", 0, 8),
)
DATA = tuple(dict.fromkeys(k for k, _, _ in LOCK_WINDOWS + WINDOWS))
CHECKS = (
    *locks.CHECKS,
    "_timer_call_get_priority_params",
    "_lck_ticket_init",
    "_printf",
    "_kprintf",
    "_cpu_init",
    "_timer_call_queue_init",
    "_do_cpuid",
)


def profile(case):
    require(case in CASES, "unknown timer profile")
    return "locks-debug" if case == "timers-37ms" else "locks-default"


def command(case):
    return (
        locks.command(profile(case))
        + {
            "timers-default": "",
            "timers-off": " longterm=0 timer_scan_limit_us=0 timer_scan_interval_us=1",
            "timers-37ms": " longterm=37 timer_scan_limit_us=701 timer_scan_interval_us=33",
        }[case]
    )


def tree(source, case):
    return locks.tree(source, profile(case))


def trace(case):
    calls = locks.trace(profile(case), specs=SPECS)
    ticks = "_nanoseconds_to_absolutetime"
    calls.extend(["_timer_call_init", "_PE_parse_boot_argn"])
    if case == "timers-37ms":
        calls.extend(["_printf", "_kprintf", ticks])
    return [
        *calls,
        "_lck_ticket_init",
        "_lck_grp_reference",
        "_arm_usimple_lock_init",
        "_hw_lock_init",
        "_timer_call_get_priority_params",
        *([ticks] * 17),
        "_cpu_init",
        "_timer_call_queue_init",
        "_lck_ticket_init",
        "_lck_grp_reference",
        "_do_cpuid",
        *clock.TRACE[5:],
    ]


def layout(image):
    return locks.layout(image, 60, 21, SPECS)


def regions(sy):
    return locks.regions(sy, LOCK_WINDOWS + WINDOWS)


def ticks(us):
    return us * 96 // 5


def queue(raw, address):
    # mpqueue_head_t: circular list, priority queue, idle valid ticket lock.
    require(
        struct.unpack_from("<7Q", raw)
        == (address, address, 0, 0, 0, 0x44000000, 0x144),
        "invalid timer queue or ticket lock",
    )


def coalescing(raw):
    # Fixed DEVELOPMENT_ARM64_BCM2837 build, XNU_TARGET_OS_OSX branch.
    deadlines = struct.unpack_from("<4I", raw)
    shifts = struct.unpack_from("<5i", raw, 16)
    maxima = struct.unpack_from("<5Q", raw, 40)
    scales = struct.unpack_from("<6i", raw, 80)
    qos = struct.unpack_from("<6Q", raw, 104)
    limited = struct.unpack_from("<6I", raw, 152)
    require(
        deadlines == (0, ticks(5000), ticks(30), ticks(50000))
        and shifts == (0, -5, 3, 3, 3)
        and maxima == tuple(map(ticks, (0, 100000, 1000, 1000, 1000)))
        and scales == (3, 2, 1, -2, 3, 3)
        and qos == tuple(map(ticks, (1000, 5000, 20000, 75000, 1000, 1000)))
        and not any(limited),
        "unexpected ARM timer coalescing parameters",
    )
    return {
        "idle_ticks": deadlines[1],
        "interrupt_ticks": deadlines[2],
        "resort_ticks": deadlines[3],
        "max_ticks": list(maxima),
        "qos_ticks": list(qos),
        "qos_scales": list(scales),
    }


def inspect(case, sy, first, blocks, table, *, processor=False):
    result = locks.inspect(
        profile(case),
        sy,
        first,
        blocks[: -len(WINDOWS)],
        table,
        specs=SPECS,
        groups_in_order=GROUPS,
        windows=LOCK_WINDOWS,
        mutexes=MUTEXES,
        ticket_groups=GROUP_NAMES[:2] + (("pset",) if processor else ()),
    )
    timer, cpu = first["_timer_call_init"], first["_cpu_init"]
    require(
        cpu["SP"] == timer["SP"] and cpu["X30"] == timer["X30"] + 4,
        "wrong timer return to arm_init",
    )
    raw, ptr, slot, local, params, *values = blocks[-len(WINDOWS) :]
    base = sy["_timer_longterm"]
    address = sy["_percpu_slot_cpu_data"] + 0x118
    require(
        struct.unpack("<Q", ptr) == (base,)
        and first["_lck_ticket_init"]["X01"] == sy["_timer_longterm_lck_grp"]
        and first["_timer_call_queue_init"]["X00"] == address
        and struct.unpack_from("<I", slot, 4)[0] == 0x100000C,
        "wrong timer queue binding",
    )
    queue(raw, base)
    queue(local, address)
    require(struct.unpack_from("<Q", local, 56)[0] == NONE, "unexpected CPU deadline")
    words = struct.unpack("<41Q", raw)
    enabled = case == "timers-37ms"
    expected = ticks(37000) if enabled else NONE
    require(
        words[11:15] == (expected, expected // 10 if enabled else 0, NONE, NONE)
        and words[36:] == (NONE if enabled else 0, 0, 100000, 100000, 0),
        "wrong long-term threshold",
    )
    require(
        words[19] == 0x11 and words[27] != 0 and words[28] == base,
        "uninitialized deferred timer",
    )
    adjust, limit, interval, limit_abs, interval_abs = (
        struct.unpack("<Q", b)[0] for b in values
    )
    require(
        (limit, interval)
        == {
            "timers-default": (400, 40),
            "timers-off": (0, 1),
            "timers-37ms": (701, 33),
        }[case]
        and (adjust, limit_abs, interval_abs)
        == (ticks(10), ticks(limit), ticks(interval)),
        "wrong scan conversion",
    )
    result["stop"] = "before-do-cpuid"
    result["timers"] = {
        "returned": True,
        "cpu_init_entered": True,
        "cpu_init_returned": False,
        "empty_queues": 2,
        "longterm_enabled": enabled,
        "threshold_ticks": words[11] if enabled else None,
        "margin_ticks": words[12],
        "past_deadline_ticks": adjust,
        "limit_us": limit,
        "interval_us": interval,
        "limit_ticks": limit_abs,
        "interval_ticks": interval_abs,
        "coalescing": coalescing(params),
    }
    return result
