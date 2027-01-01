"""Verify startup table dispatch and tunable values on the fixed lab guest."""

import struct
import subprocess
from collections import Counter

import clock_check as clock
from inventory import require
from native import PA, VA, WINDOW
from tools.xnu.startup_inventory import RECORD, section
from tools.xnu.topology import _prop

CASES = ("startup-default", "startup-root", "startup-chosen", "startup-args")
MODES = dict(zip(CASES, (2, 1, 0, 1), strict=True))
CHECKS = (
    "_lab_register",
    "_kernel_startup_bootstrap",
    "_qsort",
    "_kernel_startup_initialize_upto",
    "_kernel_startup_tunable_init",
    "_kernel_startup_tunable_dt_init",
    "_ml_unsafe_kernel_text_init",
    "_machine_timeout_init",
)
DATA = (
    "_startup_phase",
    "_startup_entry_cur",
    "_arm_diag",
    "_serverperfmode",
    "_restore_boot",
    "_interrupt_masked_debug_mode",
)
COUNT = 51
TABLE_SIZE = COUNT * RECORD.size
EARLY = 17


def command(case):
    return "t970lab=970" + (
        " -restore diag=970 serverperfmode=1 interrupt-masked-debug-mode=1"
        if case == "startup-args"
        else ""
    )


def tree(source, case):
    require(
        case in CASES
        and len(source) == 2720
        and source.startswith(struct.pack("<II", 2, 3))
        and source[100:152] == struct.pack("<II", 2, 1) + _prop(b"name", b"chosen\0")
        and source[364:408] == _prop(b"name", b"cpus\0"),
        "unexpected startup ADT shape",
    )
    if case == "startup-default":
        return source

    def node(value):
        return (
            struct.pack("<II", 2, 0)
            + _prop(b"name", b"machine-timeouts\0")
            + _prop(b"interrupt-masked-debug-mode", struct.pack("<I", value))
        )

    data = bytearray(source)
    struct.pack_into("<I", data, 4, 4)
    if case != "startup-root":
        struct.pack_into("<I", data, 104, 2)
        data[356:356] = node(0)
    return bytes(data) + node(1)


def trace(case):
    normal = ["_kernel_startup_tunable_init", "_PE_parse_boot_argn"]
    dt = [
        "_kernel_startup_tunable_dt_init",
        "_SecureDTLookupEntry",
        "_PE_parse_boot_argn",
    ]
    return [
        *clock.TRACE[:5],
        "_lab_register",
        "_kernel_startup_bootstrap",
        *(["_qsort"] * 3),
        "_kernel_startup_initialize_upto",
        "_kernel_debug_string_early",
        *normal,
        "_kernel_startup_tunable_dt_init",
        *(["_SecureDTLookupEntry"] * 3),
        *(["_memcpy"] if case != "startup-default" else []),
        "_PE_parse_boot_argn",
        *(normal * 3),
        *(dt * 2),
        *(normal * 2),
        "_ml_unsafe_kernel_text_init",
        "_SecureDTLookupEntry",
        *(normal * 7),
        "_kernel_debug_string_early",
        "_machine_timeout_init",
        *clock.TRACE[5:],
    ]


def layout(image, count=COUNT, early=EARLY):
    addr, raw = section(image.read_bytes())
    require(
        len(raw) == count * RECORD.size
        and VA <= addr <= VA + WINDOW - count * RECORD.size
        and addr % 8 == 0,
        "wrong startup section",
    )
    rows = list(RECORD.iter_unpack(raw))
    require(
        sum(s == 1 for s, _, _, _ in rows) == early
        and all(not fn for _, _, fn, _ in rows),
        "unexpected static startup entries",
    )
    names = {}
    for line in subprocess.check_output(["llvm-nm", image], text=True).splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2].startswith(
            ("___startup_", "___machine_timeout_spec_")
        ):
            names[int(fields[0], 16)] = fields[2]
    validate_specs(rows, names, addr)
    if count != COUNT:
        require(
            rows[COUNT][0] == 1
            and names.get(rows[COUNT][3]) == "___startup_TUNABLES_spec_wdt"
            and [(i, r, a) for i, (s, r, _, a) in enumerate(rows) if s == 2 and r]
            == [(20, 0x7FFFFFFF, 0)],
            "wrong timeout registration",
        )
    return addr, rows


def validate_specs(rows, names, addr):
    # Match the specific C registration fixture. Never infer a callback from
    # its rank alone when the set of object files or linker order changes.
    dt = {1: "interrupt_masked_debug_mode", 12: "PE_esdm_fuses", 13: "PE_vmm_present"}
    require(
        [i for i, (s, r, _, a) in enumerate(rows) if s == 1 and not a] == [22]
        and names.get(addr + 22 * RECORD.size, "").startswith(
            "___startup_TUNABLES_entry_ml_unsafe_kernel_text_init_"
        ),
        "wrong machine tunable",
    )
    for i, (sub, rank, _, arg) in enumerate(rows):
        name = names.get(arg, "")
        if i in dt:
            require(
                sub == 1 and name == "___startup_TUNABLES_DT_spec_" + dt[i],
                "wrong DT tunable position",
            )
        elif sub == 1 and arg:
            require(
                name.startswith("___startup_TUNABLES_spec_"), "wrong argument tunable"
            )
        elif sub == 2 and rank == 0:
            require(name.startswith("___machine_timeout_spec_"), "wrong timeout spec")
    require(
        [i for i, (s, r, _, _) in enumerate(rows) if s == 2 and r == 0]
        == [2, 3, 7, 16, 17],
        "wrong timeout positions",
    )


def regions(sy, table):
    return [(table[0] - VA + PA, len(table[1]) * RECORD.size)] + [
        ((sy[k] - VA + PA) & ~7, 8) for k in DATA
    ]


def inspect(
    case,
    sy,
    first,
    blocks,
    table,
    *,
    after_timeouts=False,
    after_locks=False,
    timers=False,
):
    early = EARLY + int(after_timeouts) + int(after_locks) + 2 * int(timers)
    completed = early + (6 if after_timeouts else 0)
    if after_locks:
        completed += 19 if timers else 16
    phase_expected = 3 if after_locks else 2 if after_timeouts else 1
    base, original = table
    debug, boot, sort, dispatch, stop = [
        first[k]
        for k in (
            "_kernel_debug_string_early",
            "_kernel_startup_bootstrap",
            "_qsort",
            "_kernel_startup_initialize_upto",
            "_machine_timeout_init",
        )
    ]
    require(
        debug["X30"] + 4 == boot["X30"] == dispatch["X30"]
        and debug["SP"] == boot["SP"] == dispatch["SP"]
        and dispatch["X00"] == 3,
        "wrong startup dispatch",
    )
    require(
        (sort["X00"], sort["X01"], sort["X02"]) == (base, len(original), RECORD.size),
        "wrong startup sort arguments",
    )
    raw, *values = blocks
    rows = list(RECORD.iter_unpack(raw))
    require(
        [(s, r) for s, r, _, _ in rows] == sorted((s, r) for s, r, _, _ in original)
        and Counter((s, r, a) for s, r, _, a in rows)
        == Counter((s, r, a) for s, r, _, a in original),
        "wrong sorted records",
    )
    require(
        all(fn for _, _, fn, _ in rows[: completed + int(not after_locks)])
        and rows[early][0] == 2
        and stop["X00"] == rows[early][3] != 0,
        "missing timeout boundary",
    )
    phase, cursor, diag, server, restore, mode = [
        struct.unpack_from("<" + fmt, v, sy[k] % 8)[0]
        for v, k, fmt in zip(values, DATA, "IQIIBI", strict=True)
    ]
    require(
        phase == phase_expected and cursor == base + completed * RECORD.size,
        "tunable phase incomplete",
    )
    require(
        (diag, server, restore)
        == ((970, 1, 1) if case == "startup-args" else (0, 0, 0))
        and mode == MODES[case],
        f"unexpected tunables {(diag, server, restore, mode)}",
    )
    if after_locks:
        timer = first["_timer_call_init"]
        require(
            rows[completed][0] > 3
            and not any(fn for _, _, fn, _ in rows[completed:])
            and timer["X30"] == boot["X30"] + 4
            and timer["SP"] == boot["SP"],
            "bootstrap did not return to arm_init",
        )
    elif after_timeouts:
        require(
            rows[completed][0] == 3
            and first["_lab_lock_boundary"]["X00"] == rows[completed][3],
            "wrong lock boundary",
        )
    return {
        "stop": "before-timer-call-init"
        if after_locks
        else "before-first-lock"
        if after_timeouts
        else "before-machine-timeout-init",
        "startup": {
            "phase": phase,
            "sorted_records": len(rows),
            "completed_tunables": early,
            "arm_diag": diag,
            "serverperfmode": server,
            "restore_boot": bool(restore),
            "interrupt_masked_debug_mode": mode,
            "lab_registration": True,
            "bootstrap_returned": after_locks,
            "timeout_init_executed": after_timeouts,
        },
    }
