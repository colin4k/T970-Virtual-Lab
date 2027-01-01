"""Verify the early XNU timebase callback and conversion results."""

import math
import struct

from inventory import require
from native import PA, VA

RATES = {"clock-19m2": 19200000, "clock-24m": 24000000, "clock-62m5": 62500000}
CASES = tuple(RATES)
INPUTS = (0, 1, 12, 19200000, 62500000, 999999999, 1000000000, 3000000007)
TRACE = (
    "_PE_register_timebase_callback",
    "_timebase_callback",
    "_kern_feature_override",
    "_PE_parse_boot_argn",
    "_kernel_debug_string_early",
    "_lab_measure",
    *(
        "_absolutetime_to_nanoseconds",
        "_nanoseconds_to_absolutetime",
        "_nanoseconds_to_absolutetime",
    )
    * len(INPUTS),
)
CHECKS = tuple(k for k in dict.fromkeys(TRACE) if k != "_PE_parse_boot_argn")
DATA = ("_RTClockData", "_lab_samples")
NS = 1000000000


def tree(source, hz):
    prop = struct.pack("<32sI", b"timebase-frequency", 8)
    original = prop + struct.pack("<Q", 19200000)
    require(
        hz in RATES.values() and source.count(prop) == source.count(original) == 1,
        "unexpected timebase property",
    )
    return source.replace(original, prop + struct.pack("<Q", hz))


def regions(sy):
    return [
        (sy[key] - VA + PA, n)
        for key, n in zip(DATA, (16, 32 * len(INPUTS)), strict=True)
    ]


def inspect(case, first, blocks):
    hz = RATES[case]
    before, after = first["_rtclock_early_init"], first["_kernel_debug_string_early"]
    require(
        after["X30"] == before["X30"] + 12 and after["SP"] == before["SP"],
        "unexpected clock return",
    )
    raw, samples = blocks
    scale = math.gcd(NS, hz)
    sec, usec, num, den = struct.unpack("<4I", raw)
    require(
        (sec, usec, num, den) == (hz, hz // 1000000, NS // scale, hz // scale),
        f"unexpected RTClockData {(sec, usec, num, den)}",
    )
    require(len(samples) == 32 * len(INPUTS), "wrong sample count")
    rows = []
    for expected, (value, ns, ticks, back) in zip(
        INPUTS, struct.iter_unpack("<4Q", samples), strict=True
    ):
        require(
            value == expected
            and ns == value * NS // hz
            and ticks == value * hz // NS
            and back == ns * hz // NS,
            f"clock conversion mismatch for {expected}",
        )
        rows.append(
            {
                "input": value,
                "ticks_to_ns": ns,
                "ns_to_ticks": ticks,
                "roundtrip_ticks": back,
            }
        )
    return {
        "stop": "at-kernel-debug-string-early",
        "clock": {
            "timebase_hz": hz,
            "usec_divisor": usec,
            "numer": num,
            "denom": den,
            "samples": rows,
            "return_pc": hex(before["X30"]),
            "startup_executed": False,
            "timer_interrupt_verified": False,
        },
    }
