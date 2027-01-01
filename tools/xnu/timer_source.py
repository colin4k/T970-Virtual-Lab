"""Create the isolated timer stage. All inputs are pinned before slicing."""

import hashlib
import sys
from pathlib import Path

if __package__:
    from . import lock_source
else:
    import lock_source

SOURCES = {
    "kern/timer_call.c": (
        "859828b42b8ca5f7ca562c8d32284f99ffd474311ae060cd5908d43d190d755b",
        [(1, 113), (132, 170), (194, 196), (213, 295), (1569, 1610)],
    ),
    "arm/arm_timer.c": (
        "74b459e9845ee005fbe06ab885e43d874320a9a517afb2a734cc5f3ab7a4a700",
        [(1, 56), (276, 307)],
    ),
    "kern/lock_ticket.c": (
        "ff4a045de263122236f99b65d5475323a8193c5dd088022e06825c4f9f6ed47a",
        [(1, 37), (239, 258)],
    ),
}


def replace_once(data, old, new):
    if data.count(old) != 1:
        raise ValueError(f"unexpected timer fixture marker {old!r}")
    return data.replace(old, new)


def unavailable(previous, *, cpuid=False, running=False):
    # The two print routines have no console sink in the isolated guest.
    supplied = {
        "_printf",
        "_kprintf",
        "_lck_ticket_init",
        "_timer_call_queue_init",
        "_timer_call_setup",
        "_do_cpuid",
    }
    if cpuid:
        supplied.update(
            (
                "_cpuid_info",
                "_do_mvfpid",
                "_do_cacheid",
                "_do_debugid",
                "_PAGE_SHIFT_CONST",
                "_sched_available_cores_lock",
                "_sched_num_psets",
                "_running_timer_clear",
                "_sched_clutch_dispatch",
            )
        )
    if running:
        if not cpuid:
            raise ValueError("running timers require the CPU stage")
        supplied.update(
            (
                "_ml_set_interrupts_enabled",
                "_lck_spin_lock_grp",
                "_lck_ticket_lock",
                "_sched_processor_change_mode_locked",
                "_kdebug_enable",
                "_sched_preemption_disable_debug_mode",
            )
        )
        previous = sorted(
            [
                *previous,
                "__preemption_disable_snap_start",
                "_ast_taken_kernel",
                "_dtrace_probe",
                "_get_preemption_level",
                "_hw_lock_lock_contended",
                "_hw_lock_spin_policy",
                "_kern_timeout_start",
                "_lck_ticket_contended",
                "_ml_handle_interrupts_disabled_duration",
                "_ml_handle_stackshot_interrupt_disabled_duration",
                "_sched_debug_pmc_jump_key",
                "_sched_debug_preemption_disable_jump_key",
                "_sched_hygiene_nonspec_tb",
                "_stackshot_active",
            ]
        )
    if not supplied.issubset(previous):
        raise ValueError("unexpected lock boundary list")
    return [k for k in previous if k not in supplied]


def registration():
    return replace_once(lock_source.registration(), b"LAB_COUNT 55", b"LAB_COUNT 60")


def excerpts(root):
    result = lock_source.excerpts(root)
    result["kern/lock_group.c"] = replace_once(
        result["kern/lock_group.c"], b"case 48:", b"case 48: case 55: case 56: case 57:"
    )
    for name, (digest, ranges) in SOURCES.items():
        data = (root / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"unexpected timer source {name}")
        lines = data.splitlines(keepends=True)
        parts = []
        for start, end in ranges:
            parts.append(f'\n#line {start} "{name}"\n'.encode())
            parts.extend(lines[start - 1 : end])
        result[name] = b"".join(parts)
    # These statics lose their consumers in this excerpt. Keep their storage
    # for QMP. A deferred callout must trap if executed in the isolated guest.
    name = "kern/timer_call.c"
    data = result[name]
    for decl in (
        b"static uint64_t timer_scan_interval_abs",
        b"static mpqueue_head_t           *timer_longterm_queue",
    ):
        data = replace_once(data, decl, b"__attribute__((used)) " + decl)
    result[name] = (
        data
        + b"""
extern void lab_unavailable(void) __attribute__((noreturn));
static void timer_longterm_callout(timer_call_param_t p0, timer_call_param_t p1)
{
    (void)p0;
    (void)p1;
    lab_unavailable();
}
"""
    )
    return result


if __name__ == "__main__":
    root = Path(sys.argv[1])
    for name, data in excerpts(root).items():
        (root / name).write_bytes(data)
    with (root / "arm64/machine_routines.c").open("ab") as handle:
        handle.write(registration())
