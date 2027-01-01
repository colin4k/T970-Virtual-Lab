"""Compare lock and timer initialization code with the same files in a full XNU build."""

import argparse
import hashlib
import json
from pathlib import Path

if __package__:
    from .timeout_compare import extract
else:
    from timeout_compare import extract

FUNCTIONS = {
    "lock_group.o": (
        "_lck_group_init",
        "_lck_grp_startup_init",
        "_lck_grp_init_flags",
        "_lck_grp_reference",
        "_lck_attr_startup_init",
    ),
    "locks.o": (
        "_lck_mtx_startup_init",
        "_lck_rw_startup_init",
        "_usimple_lock_startup_init",
        "_hw_lock_init",
    ),
    "locks_arm.o": ("_arm_usimple_lock_init",),
    "lock_mtx.o": ("_lck_mtx_init",),
    "lock_rw_old.o": ("_lck_rw_init",),
    "compact_id.o": (
        "_compact_id_table_init",
        "_compact_id_get_locked",
        "_compact_id_resolve",
    ),
    "refcnt.o": ("_os_ref_init_count_internal",),
}


TIMER_FUNCTIONS = {
    "timer_call.o": ("_timer_call_init", "_timer_call_setup", "_timer_call_queue_init"),
    "arm_timer.o": ("_timer_call_get_priority_params",),
    "lock_ticket.o": ("_lck_ticket_init",),
    "cpu.o": ("_cpu_init",),
}


def compare(work, *, timers=False):
    report = {}
    selected = FUNCTIONS | TIMER_FUNCTIONS if timers else FUNCTIONS
    for obj, names in selected.items():
        stage = {"compact_id.o": "bootcpu", "cpu.o": "entry"}.get(
            obj, "timers" if timers else "locks"
        )
        subdir = "libkern" if obj == "refcnt.o" else "osfmk"
        relative = Path("DEVELOPMENT_ARM64_BCM2837") / subdir / "DEVELOPMENT" / obj
        full = work / "ios-obj-kernel" / relative
        guest = work / ("ios-obj-" + stage) / relative
        reference = extract(full, names, allow_leaf=True)
        bodies = extract(guest, names, allow_leaf=True)
        differences = [name for name in names if reference[name] != bodies[name]]
        if differences:
            raise ValueError(f"{obj} differs in {differences}")
        report[obj] = {
            "kernel_sha256": hashlib.sha256(full.read_bytes()).hexdigest(),
            "guest_sha256": hashlib.sha256(guest.read_bytes()).hexdigest(),
            "functions": bodies,
        }
    return {"same_instructions_and_branch26_targets": True, "objects": report}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--work", type=Path, default=Path(__file__).resolve().parents[2] / "out/xnu"
    )
    parser.add_argument("--timers", action="store_true")
    args = parser.parse_args()
    print(json.dumps(compare(args.work, timers=args.timers), indent=2))
