"""Check the five XNU timeouts and the subsequent legacy lock calculations."""

import struct

import clock_check as clock
import startup_check as startup
from inventory import require
from native import PA, VA
from tools.xnu.topology import _prop

CASES = ("timeout-default", "timeout-tree", "timeout-args", "timeout-legacy")
COUNT = 52
EARLY = 18
TABLE_SIZE = COUNT * startup.RECORD.size
CHECKS = (
    "_machine_timeout_init_with_suffix",
    "_strlcat",
    "_lab_legacy",
    "_ml_init_lock_timeout",
    "_lab_lock_boundary",
)
DATA = (
    "_lab_before_legacy",
    "_LockTimeOut",
    "_TLockTimeOut",
    "_LockTimeOutUsec",
    "_MutexSpin",
    "_low_MutexSpin",
    "_high_MutexSpin",
    "_ml_wfe_hint_max_interval",
    "_interrupt_masked_timeout",
    "_stackshot_interrupt_masked_timeout",
    "_arm64_ipi_test_timeout",
    "_wdt",
)


def command(case):
    cmd = "t970lab=970"
    if case in ("timeout-args", "timeout-legacy"):
        cmd += " ml-timeout-lock=250000000 ml-timeout-lock-scale=4 ml-timeout-global-scale=3"
    if case == "timeout-legacy":
        cmd += " slto_us=1250 tlto_us=375 mtxspin=70000 max_wfe_us=333"
    return cmd


def tree(source, case):
    startup.tree(source, "startup-default")
    require(case in CASES, "unknown timeout profile")
    if case == "timeout-default":
        return source

    def node(values):
        return (
            struct.pack("<II", 1 + len(values), 0)
            + _prop(b"name", b"machine-timeouts\0")
            + b"".join(
                _prop(k, struct.pack("<I" if k.endswith(b"-scale") else "<Q", v))
                for k, v in values.items()
            )
        )

    out = bytearray(source)
    struct.pack_into("<I", out, 4, 4)
    struct.pack_into("<I", out, 104, 2)
    out[356:356] = node({b"lock": 1500000000, b"lock-scale": 3, b"global-scale": 2})
    return bytes(out) + node(
        {
            b"lock": 1000000000,
            b"lock-scale": 2,
            b"global-scale": 1,
            b"ticket-lock": 2000000000,
            b"arm64-ipi-test": 7599999999,
            b"interrupt-masked": 1,
            b"sshot-interrupt-masked": 4000000,
        }
    )


def trace(case, *, locks=False, timers=False):
    parse = "_PE_parse_boot_argn"
    lookup = "_SecureDTLookupEntry"
    debug = "_kernel_debug_string_early"
    ticks = "_nanoseconds_to_absolutetime"
    normal = ["_kernel_startup_tunable_init", parse]
    dt = ["_kernel_startup_tunable_dt_init", lookup, parse]
    calls = [
        *clock.TRACE[:5],
        "_lab_register",
        "_kernel_startup_bootstrap",
        *(["_qsort"] * 4),
        "_kernel_startup_initialize_upto",
        debug,
        *(normal * 2),
        "_ml_unsafe_kernel_text_init",
        lookup,
        *(normal * 5),
        dt[0],
        lookup,
        lookup,
        lookup,
        parse,
        *(normal * 3),
        *dt,
        *dt,
        *(normal * 4),
        debug,
    ]
    if timers:
        # The two extra tunables and three groups change equal-rank ordering.
        calls = [
            *clock.TRACE[:5],
            "_lab_register",
            "_kernel_startup_bootstrap",
            *(["_qsort"] * 4),
            "_kernel_startup_initialize_upto",
            debug,
            *(normal * 10),
            "_ml_unsafe_kernel_text_init",
            lookup,
            *(normal * 3),
            dt[0],
            lookup,
            lookup,
            lookup,
            parse,
            *(normal * 3),
            *dt,
            *dt,
            *normal,
            debug,
        ]
    elif locks:
        calls = [
            *clock.TRACE[:5],
            "_lab_register",
            "_kernel_startup_bootstrap",
            *(["_qsort"] * 5),
            "_kernel_startup_initialize_upto",
            debug,
            *(normal * 12),
            "_ml_unsafe_kernel_text_init",
            lookup,
            *normal,
            dt[0],
            lookup,
            lookup,
            lookup,
            parse,
            *(normal * 2),
            *dt,
            *dt,
            debug,
        ]
    for i in range(5):
        calls.extend(
            [
                "_machine_timeout_init",
                "_machine_timeout_init_with_suffix",
                *(["_strlcat"] * 8),
                lookup,
                lookup,
                parse,
                parse,
            ]
        )
        if case == "timeout-default" or i == 0:
            calls.append(parse)
        # qsort puts the millisecond IPI record second in this build.
        if case != "timeout-default" and i != 1:
            calls.append(ticks)
    calls.extend(["_lab_legacy", "_ml_init_lock_timeout"])
    if case == "timeout-legacy":
        calls.extend([parse, ticks] * 4)
    else:
        calls.extend(
            [parse, "_absolutetime_to_nanoseconds", parse, parse, parse, ticks]
        )
    if locks:
        return [*calls, debug]
    return [*calls, debug, "_lab_lock_boundary", *clock.TRACE[5:]]


def regions(sy):
    return [(sy[k] - VA + PA, 16 if i == 0 else 8) for i, k in enumerate(DATA)]


def expected(case):
    # Independent integer reference, using picoseconds for external values.
    def ticks(ps):
        return max(1, ps // 1000 * 19200000 // 1000000000)

    global_scale = {
        "timeout-default": 1,
        "timeout-tree": 2,
        "timeout-args": 3,
        "timeout-legacy": 3,
    }[case]
    if case == "timeout-default":
        lock, ticket, masked, sshot, ipi = 6000000, 3000000, 12000, 0xF9999, 100
    else:
        lock = ticks(1500000000) * 3 if case == "timeout-tree" else ticks(250000000) * 4
        ticket = ticks(2000000000)
        masked, sshot, ipi = ticks(1), ticks(4000000), 7599999999 // 1000000000
    lock *= global_scale
    ticket *= global_scale
    before = [lock, ticket]
    if case == "timeout-legacy":
        usec = 1250
        lock = ticks(usec * 1000000)
        ticket = ticks(375 * 1000000)
        spin = ticks(min(70000, 1000000 >> 4) * 1000000)
        wfe = ticks(333 * 1000000)
    else:
        ticket = lock // 2
        usec = lock * 1000000 // 19200000
        spin = 240
        wfe = ticks(500 * 1000000)
    return [
        *before,
        lock,
        ticket,
        usec,
        spin,
        spin,
        spin,
        wfe,
        masked * global_scale,
        sshot * global_scale,
        ipi * global_scale,
        0,
    ]


FIELDS = (
    "initial_lock_ticks",
    "initial_ticket_ticks",
    "lock_ticks",
    "ticket_ticks",
    "lock_us",
    "mutex_spin",
    "low_spin",
    "high_spin",
    "max_wfe_ticks",
    "interrupt_masked_ticks",
    "stackshot_masked_ticks",
    "ipi_ms",
    "wdt",
)


def inspect(case, sy, first, blocks, table, *, after_locks=False, timers=False):
    early = EARLY + int(after_locks) + 2 * int(timers)
    split = 1 + len(startup.DATA)
    result = startup.inspect(
        "startup-default",
        sy,
        first,
        blocks[:split],
        table,
        after_timeouts=True,
        after_locks=after_locks,
        timers=timers,
    )
    rows = list(startup.RECORD.iter_unpack(blocks[0]))
    require(
        rows[early + (3 if timers else 1)][3]
        == sy["___machine_timeout_spec_arm64_ipi_test_timeout"]
        and rows[early + 5][1:2] == (0x7FFFFFFF,),
        "unexpected timeout sequence",
    )
    values = []
    for i, b in enumerate(blocks[split:]):
        values.extend(struct.unpack("<QQ" if i == 0 else "<Q", b))
    require(
        values == expected(case),
        f"unexpected timeouts {values}, expected {expected(case)}",
    )
    result["timeouts"] = dict(zip(FIELDS, values, strict=True))
    return result
