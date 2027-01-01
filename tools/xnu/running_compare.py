"""Audit the selected fast paths against full kernel build objects."""

import argparse
import hashlib
import json
from pathlib import Path

if __package__:
    from .timeout_compare import extract
else:
    from timeout_compare import extract

FUNCTIONS = {
    "timer_call.o": ("_running_timer_clear", "_timer_call_setup", "_timer_call_init"),
    "machine_routines_common.o": (
        "_ml_set_interrupts_enabled",
        "_ml_set_interrupts_enabled_with_debug",
    ),
    "locks_arm.o": ("_lck_spin_lock_grp",),
    "locks.o": ("_hw_lock_lock",),
    "lock_ticket.o": ("_lck_ticket_lock",),
    "preemption_disable.o": ("__prepare_preemption_disable_measurement",),
    "lock_group.o": ("___lck_grp_spin_update_held", "___lck_grp_ticket_update_held"),
    "processor.o": ("_processor_init", "_processor_bootstrap"),
}
# The isolated build leaves out the measurement and duration implementations.
DIFFER = (
    "_ml_set_interrupts_enabled_with_debug",
    "__prepare_preemption_disable_measurement",
)


def compare(work):
    result = {}
    changed = []
    for obj, names in FUNCTIONS.items():
        stage = {"processor.o": "entry", "lock_group.o": "timers"}.get(obj, "running")
        pair = {}
        for role in ("kernel", stage):
            path = (
                work
                / ("ios-obj-" + role)
                / "DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT"
                / obj
            )
            pair[role] = {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "functions": extract(path, names, allow_leaf=True),
            }
        for name in names:
            if pair[stage]["functions"][name] != pair["kernel"]["functions"][name]:
                changed.append(name)
        result[obj] = pair
    if tuple(changed) != DIFFER:
        raise ValueError(f"unexpected differences in running timer path {changed}")
    return {
        "objects": result,
        "different_functions": changed,
        "checked": sum(map(len, FUNCTIONS.values())),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--work", type=Path, default=Path(__file__).resolve().parents[2] / "out/xnu"
    )
    print(json.dumps(compare(p.parse_args().work), indent=2))
