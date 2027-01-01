"""Check the fixed ARM64e LOCKS stage and the return to arm_init."""

import struct
import subprocess

import clock_check as clock
import startup_check as startup
import timeout_check as timeout
from inventory import require
from native import PA, VA

CASES = ("locks-default", "locks-debug", "locks-legacy")
COUNT = 55
EARLY = 19
TABLE_SIZE = COUNT * startup.RECORD.size

# Expected order after this BSD qsort. Equal-rank order is build-specific.
# Each row gives the unsorted index, rank, handler and argument symbol.
SPECS = (
    (53, 0, "lck_group_init", None),
    (48, 1, "lck_grp_startup_init", "___startup_lck_grp_spec_compact_id_lck_grp"),
    (8, 1, "lck_grp_startup_init", "___startup_lck_grp_spec_cpu_lck_grp"),
    (23, 1, "lck_grp_startup_init", "___startup_lck_grp_spec_pset_lck_grp"),
    (24, 1, "lck_grp_startup_init", "___startup_lck_grp_spec_task_lck_grp"),
    (25, 1, "lck_attr_startup_init", "___startup_lck_attr_spec_task_lck_attr"),
    (32, 1, "lck_grp_startup_init", "___startup_lck_grp_spec_processor_updown_grp"),
    (37, 1, "lck_grp_startup_init", "___startup_lck_grp_spec_thread_lck_grp"),
    (44, 2, "compact_id_table_init", "_ctid_table"),
    (52, 2, "compact_id_table_init", "_lck_grp_table"),
    (10, 3, "lck_mtx_startup_init", "___startup_lck_mtx_spec_cpu_xcall_mtx"),
    (9, 3, "lck_rw_startup_init", "___startup_lck_rw_spec_cpu_state_lock"),
    (27, 3, "lck_mtx_startup_init", "___startup_lck_mtx_spec_tasks_corpse_lock"),
    (26, 3, "lck_mtx_startup_init", "___startup_lck_mtx_spec_tasks_threads_lock"),
    (
        28,
        3,
        "usimple_lock_startup_init",
        "___startup_usimple_lock_spec_processor_start_state_lock",
    ),
    (33, 3, "lck_mtx_startup_init", "___startup_lck_mtx_spec_processor_updown_lock"),
)

# First fields of struct _lck_grp_ in kern/lock_group.h.
GROUPS = (
    ("_lck_grp_compat_grp", "Compatibility APIs", 0, 0),
    ("_compact_id_lck_grp", "compact_id", 2, 0),
    ("_cpu_lck_grp", "cpu_lck_grp", 1, 1),
    ("_pset_lck_grp", "pset", 0, 0),
    ("_task_lck_grp", "task", 2, 0),
    ("_processor_updown_grp", "processor_updown", 1, 0),
    ("_thread_lck_grp", "thread", 0, 0),
)
# Two arrays of 12 pointers precede the mutex in compact_id_table.
MUTEXES = (
    ("_ctid_table", 192, 1),
    ("_lck_grp_table", 192, 1),
    ("_cpu_xcall_mtx", 0, 2),
    ("_tasks_threads_lock", 0, 4),
    ("_tasks_corpse_lock", 0, 4),
    ("_processor_updown_lock", 0, 5),
)
ATTRS = ("_LcksOpts", "_lck_attr_default", "_task_lck_attr")
WINDOWS = (
    *((k, 0, 8) for k in ATTRS),
    *((k, 0, 56) for k, *_ in GROUPS),
    *((k, offset, 16) for k, offset, _ in MUTEXES),
    ("_cpu_state_lock", 0, 16),
    ("_processor_start_state_lock", 0, 16),
    ("_lck_grp_table", 0, 8),
    ("_lck_grp_table", 216, 16),
    ("_lck_grp_table_array0", 0, 56),
)
DATA = tuple(dict.fromkeys(k for k, _, _ in WINDOWS))
CHECKS = (
    *timeout.CHECKS[:-1],
    *dict.fromkeys("_" + name for _, _, name, _ in SPECS),
    "_lck_grp_init_flags",
    "_lck_mtx_init",
    "_lck_rw_init",
    "_arm_usimple_lock_init",
    "_hw_lock_init",
    "_lck_grp_reference",
    "_timer_call_init",
)


def profile(case):
    require(case in CASES, "unknown lock profile")
    return "timeout-legacy" if case == "locks-legacy" else "timeout-default"


def command(case):
    return timeout.command(profile(case)) + (
        "" if case == "locks-default" else " lcks=1"
    )


def tree(source, case):
    return timeout.tree(source, profile(case))


def trace(case, *, specs=SPECS):
    timers = len(specs) != len(SPECS)
    calls = timeout.trace(profile(case), locks=True, timers=timers)
    for _, _, name, _ in specs:
        calls.append("_" + name)
        if name == "lck_group_init":
            calls.extend(["_lck_grp_init_flags", "_compact_id_resolve"])
        elif name == "lck_grp_startup_init":
            calls.append("_lck_grp_init_flags")
        elif name in ("lck_mtx_startup_init", "compact_id_table_init"):
            calls.extend(["_lck_mtx_init", "_lck_grp_reference"])
        elif name == "lck_rw_startup_init":
            calls.extend(["_lck_rw_init", "_lck_grp_reference"])
        elif name == "usimple_lock_startup_init":
            calls.extend(["_arm_usimple_lock_init", "_hw_lock_init"])
    if timers:
        return calls
    return [*calls, "_timer_call_init", *clock.TRACE[5:]]


def layout(image, count=COUNT, early=EARLY, specs=SPECS):
    base, rows = startup.layout(image, count, early)
    names = {
        int(r[0], 16): r[2]
        for line in subprocess.check_output(["llvm-nm", image], text=True).splitlines()
        if len(r := line.split()) == 3
    }
    validate(base, rows, names, specs)
    return base, rows


def validate(base, rows, names, specs=SPECS):
    if len(specs) != len(SPECS):
        for i, suffix in enumerate(("limit_us", "interval_us"), 58):
            require(
                rows[i][:3] == (1, 0, 0)
                and names.get(rows[i][3])
                == "___startup_TUNABLES_spec_timer_scan_" + suffix,
                "unexpected scan tunable",
            )
    require(
        {i for i, r in enumerate(rows) if r[0] == 3} == {r[0] for r in specs}
        and rows[54][:3] == (1, 0, 0)
        and names.get(rows[54][3]) == "___startup_TUNABLES_spec_LcksOpts",
        "unexpected lock registration",
    )
    for i, rank, handler, arg in specs:
        address = rows[i][3]
        require(
            rows[i][:3] == (3, rank, 0)
            and (names.get(address) == arg if arg else address == 0)
            and names.get(base + i * startup.RECORD.size, "").startswith(
                "___startup_LOCKS_entry_" + handler + "_"
            ),
            f"unexpected lock spec {i}",
        )


def regions(sy, windows=WINDOWS):
    return [(((sy[k] + offset) & ~7) - VA + PA, size) for k, offset, size in windows]


def inspect(
    case,
    sy,
    first,
    blocks,
    table,
    *,
    specs=SPECS,
    groups_in_order=GROUPS,
    windows=WINDOWS,
    mutexes=MUTEXES,
    ticket_groups=(),
):
    timers = len(specs) != len(SPECS)
    count = len(groups_in_order)
    split = 1 + len(startup.DATA) + len(timeout.DATA)
    result = timeout.inspect(
        profile(case), sy, first, blocks[:split], table, after_locks=True, timers=timers
    )
    rows = list(startup.RECORD.iter_unpack(blocks[0]))
    require(
        [(s, r, a) for s, r, _, a in rows if s == 3]
        == [(3, rank, table[1][i][3]) for i, rank, _, _ in specs],
        "wrong sorted lock arguments",
    )
    seen = set()
    for i, _, name, arg in specs:
        if name not in seen and arg:
            require(
                first["_" + name]["X00"] == table[1][i][3],
                f"wrong first argument for {name}",
            )
        seen.add(name)
    data = {(k, off): b for (k, off, _), b in zip(windows, blocks[split:], strict=True)}
    debug = int(case != "locks-default")
    for k in ATTRS:
        require(
            struct.unpack_from("<I", data[k, 0], sy[k] % 8)[0] == debug, f"wrong {k}"
        )
    flags = debug << 18
    groups = {}
    for index, (k, name, mutex, rw) in enumerate(groups_in_order):
        raw = data[k, 0]
        require(
            struct.unpack_from("<6I", raw)
            == (1, index | flags, 0, int(name in ticket_groups), mutex, rw)
            and raw[24:] == name.encode().ljust(32, b"\0"),
            f"wrong lock group {k}",
        )
        groups[name] = {"id": index, "mutexes": mutex, "rw": rw}
    profiles = []
    for k, off, group in mutexes:
        words = struct.unpack("<4I", data[k, off])
        profiles.append(words[2] >> 31)
        require(
            words == (0x22000000 | flags | group, 0, debug << 31, 0),
            f"wrong mutex {k}",
        )
    require(
        struct.unpack("<4I", data["_cpu_state_lock", 0]) == (0x33000000, 0, 0x420000, 0)
        and struct.unpack("<QQ", data["_processor_start_state_lock", 0]) == (0, 0x11),
        "wrong RW or simple lock",
    )
    require(
        struct.unpack("<Q", data["_lck_grp_table", 0])[0] == sy["_lck_grp_table_array0"]
        and struct.unpack_from("<II", data["_lck_grp_table", 216], 4) == (count, count)
        and struct.unpack(f"<{count}Q", data["_lck_grp_table_array0", 0])
        == (0, *(sy[k] for k, *_ in groups_in_order[1:])),
        "wrong compact group table",
    )
    result["locks"] = {
        "callbacks": len(specs),
        "groups": groups,
        "lcks": debug,
        "profiled_mutexes": sum(profiles),
        "mutexes": len(mutexes),
        "reserved_slot_zero_cleared": True,
        "timer_call_init_executed": timers,
    }
    return result
