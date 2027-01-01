"""Inspect the boot processor just before XNU applies PCM_RECOMMENDED."""

import struct

import cpuid_check as cpu
from inventory import require

CASES = ("running-a710", "running-n2")
REPEATED = ("_timer_call_setup", "_running_timer_clear")
LOCK_PATH = (
    "_ml_set_interrupts_enabled",
    "_ml_set_interrupts_enabled_with_debug",
    "_lck_spin_lock_grp",
    "_hw_lock_lock",
    "__prepare_preemption_disable_measurement",
    "___lck_grp_spin_update_held",
    "_lck_ticket_lock",
    "___lck_grp_ticket_update_held",
    "_sched_processor_change_mode_locked",
)
CHECKS = (*cpu.CHECKS, *LOCK_PATH)
WINDOWS = (
    ("_percpu_slot_processor", 0x88, 256),
    ("_percpu_slot_processor", 0x188, 256),
    ("_pset_array_actual", 0, 64),
    ("_pset_nodes", 0, 64),
    ("_lab_daif", 0, 8),
    ("_kdebug_enable", 0, 8),
    ("_sched_preemption_disable_debug_mode", 0, 8),
    ("_init_thread", 0x240, 8),
    ("_percpu_slot_processor", 0x630, 8),
)
DATA = tuple(dict.fromkeys([*cpu.DATA, *(k for k, _, _ in WINDOWS)]))
layout = cpu.layout


def parent(case):
    require(case in CASES, "unknown running timer case")
    return case.replace("running-", "ccidx-")


def command(case):
    return cpu.command(parent(case))


def tree(source, case):
    return cpu.tree(source, parent(case))


def trace(case):
    sequence = cpu.trace(parent(case))
    position = sequence.index("_running_timer_clear") + 1
    sequence[position:position] = [
        *(
            "_timer_call_setup",
            "_arm_usimple_lock_init",
            "_hw_lock_init",
            "_running_timer_clear",
        )
        * 3,
        *LOCK_PATH,
    ]
    return sequence


def regions(sy):
    return cpu.regions(sy) + cpu.timers.locks.regions(sy, WINDOWS)


def inspect(case, sy, first, blocks, table):
    result = cpu.inspect(
        parent(case), sy, first, blocks[: -len(WINDOWS)], table, locked=True
    )
    b = blocks[-len(WINDOWS) :]
    require(
        all(
            (sy[k] + off) % 8 == 0 and len(data) == size
            for (k, off, size), data in zip(WINDOWS, b, strict=True)
        ),
        "running timer ABI mismatch",
    )
    proc = sy["_percpu_slot_processor"]
    pset = sy["_pset_array_actual"]
    timers = b[0] + b[1]
    names = ("quantum", "preempt", "kperf", "perfcontrol")
    slots = []
    for i, name in enumerate(names):
        suffix = f"#{i + 1}" if i else ""
        setup = first["_timer_call_setup" + suffix]
        clear = first["_running_timer_clear" + suffix]
        start = proc + 0x88 + 128 * i
        require(
            setup["X00"] == start
            and setup["X02"] == proc
            and clear["X00"] == proc
            and clear["X01"] == i
            and setup["SP"] == clear["SP"] == first["_timer_call_setup"]["SP"]
            and clear["X30"] == setup["X30"] + 12
            and setup["X30"] == first["_timer_call_setup"]["X30"] + 44 * i,
            "wrong running timer call sequence",
        )
        words = struct.unpack_from("<16Q", timers, i * 128)
        require(
            words[10] != 0
            and words[:10] == (0, 0, 17, 0, 0, 0, 2**64 - 1, 0, 0, 0)
            and words[11:] == (proc, 0, 0, 0, 0),
            "invalid running timer contents",
        )
        slots.append(
            {
                "timer": name,
                "index": i,
                "offset": hex(start - proc),
                "deadline": hex(words[6]),
                "entry_time": words[14],
            }
        )
    irq, debug, spin, hw, _measure, spin_stats, ticket, ticket_stats, stop = (
        first[n] for n in LOCK_PATH
    )
    daif = int.from_bytes(b[4], "little")
    require(
        irq["X00"] == debug["X00"] == 0
        and debug["X01"] == 1
        and daif == 0x3C0
        and spin["X22"] == 0
        and not any(b[5] + b[6]),
        "unexpected interrupt or diagnostic state",
    )
    require(
        spin["X00"] == hw["X00"] == sy["_sched_available_cores_lock"]
        and spin["X01"] == hw["X01"] == spin_stats["X00"] == 0
        and ticket["X00"] == pset + 0x80
        and ticket["X01"] == ticket_stats["X00"] == sy["_pset_lck_grp"]
        and struct.unpack_from("<I", b[7])[0] == 2,
        "wrong scheduler lock acquisition",
    )
    require(
        struct.unpack_from("<III", b[2], 12) == (0, 0, 1)
        and struct.unpack_from("<3Q", b[2], 0x28) == (1, 1, 1)
        and struct.unpack_from("<Q", b[3])[0] == pset
        and struct.unpack_from("<Q", b[3], 0x38)[0] == 1
        and struct.unpack_from("<I", b[8])[0] == 1,
        "wrong processor set membership",
    )
    require(
        (stop["X00"], stop["X01"], stop["X02"]) == (proc, 0, 1)
        and spin["SP"] == ticket["SP"] == stop["SP"]
        and ticket["X30"] == spin["X30"] + 16
        and stop["X30"] == ticket["X30"] + 128,
        "wrong processor mode request",
    )
    result["stop"] = "before-sched-processor-change-mode-locked"
    result["running"] = {
        "timers": slots,
        "callbacks_executed": False,
        "daif": hex(daif),
        "interrupts_already_masked": True,
        "spin_owner": hex(sy["_init_thread"]),
        "ticket_owner_ctid": 0xFFFFF,
        "preemption_count": 2,
        "pset_cpu_count": 1,
        "cpu_mask": 1,
        "recommended_mask": 1,
        "offline_mask": 1,
        "node_recommended_map": 1,
        "mode_request": "PCM_RECOMMENDED",
        "mode_applied": False,
        "locks_released": False,
    }
    return result
