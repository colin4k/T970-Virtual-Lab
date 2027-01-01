"""Pin XNU sources for the boot processor's four running timers."""

import hashlib
import sys
from pathlib import Path

if __package__:
    from . import timer_source
else:
    import timer_source

TIMER = "kern/timer_call.c"
MASK = "arm/machine_routines_common.c"


def select(data, digest, *ranges):
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("unexpected running timer source")
    lines = data.splitlines(keepends=True)
    return b"".join(
        f"\n#line {a}\n".encode() + b"".join(lines[a - 1 : b]) for a, b in ranges
    )


def excerpts(root):
    base = timer_source.excerpts(root)
    timer = base[TIMER]
    timer += select(
        (root / TIMER).read_bytes(),
        timer_source.SOURCES[TIMER][0],
        (2008, 2029),
        (2140, 2154),
    )
    mask = select(
        (root / MASK).read_bytes(),
        "0daa6e6d9e1c6143d129ea45c73cad57aa06ba28fbf722e21c1486e6ca3c986b",
        (1, 57),
        (1080, 1086),
        (1089, 1145),
    )

    def extend(name, *ranges):
        digest = (timer_source.SOURCES | timer_source.lock_source.SOURCES)[name][0]
        return base[name] + select((root / name).read_bytes(), digest, *ranges)

    # Leave the unavailable contention paths as external branches to
    # the fail-stop handler. Never synthesize a successful acquisition.
    spin = extend("arm/locks_arm.c", (330, 356), (429, 435))
    locks = extend("kern/locks.c", (697, 720))
    locks += b"""
extern hw_lock_status_t hw_lock_lock_contended(hw_lock_t, uintptr_t,
    hw_spin_policy_t LCK_GRP_ARG(lck_grp_t *grp));
uint32_t lockstat_probemap[LS_NPROBES];
"""
    locks += select(
        (root / "kern/locks.c").read_bytes(),
        timer_source.lock_source.SOURCES["kern/locks.c"][0],
        (1022, 1053),
    )
    ticket = extend(
        "kern/lock_ticket.c", (140, 147), (175, 195), (330, 344), (606, 616)
    )
    ticket += b"""
extern void lck_ticket_contended(lck_ticket_t *, uint8_t, thread_t LCK_GRP_ARG(lck_grp_t *grp));
"""
    ticket += select(
        (root / "kern/lock_ticket.c").read_bytes(),
        timer_source.SOURCES["kern/lock_ticket.c"][0],
        (691, 715),
    )
    name = "arm/preemption_disable.c"
    preempt = b"extern void _preemption_disable_snap_start(void);\n" + select(
        (root / name).read_bytes(),
        "8591739b1deea7c37c860e4bb5c8440b1bd719bc75a84ef97955864e41eb753f",
        (1, 44),
        (323, 356),
    )
    return {
        TIMER: timer,
        MASK: mask,
        "arm/locks_arm.c": spin,
        "kern/locks.c": locks,
        "kern/lock_ticket.c": ticket,
        name: preempt,
    }


if __name__ == "__main__":
    root = Path(sys.argv[1])
    for name, data in excerpts(root).items():
        (root / name).write_bytes(data)

PROVIDERS = {
    "_running_timer_clear": "timer_call.o",
    "_timer_call_setup": "timer_call.o",
    "_ml_set_interrupts_enabled": "machine_routines_common.o",
    "_ml_set_interrupts_enabled_with_debug": "machine_routines_common.o",
    "_lck_spin_lock_grp": "locks_arm.o",
    "_hw_lock_lock": "locks.o",
    "_lockstat_probemap": "locks.o",
    "_lck_ticket_lock": "lock_ticket.o",
    "___lck_grp_spin_update_held": "lock_group.o",
    "___lck_grp_ticket_update_held": "lock_group.o",
    "__prepare_preemption_disable_measurement": "preemption_disable.o",
    "_sched_preemption_disable_debug_mode": "observe.o",
    "_kdebug_enable": "observe.o",
    "_lab_daif": "observe.o",
    "_sched_processor_change_mode_locked": "observe.o",
}
