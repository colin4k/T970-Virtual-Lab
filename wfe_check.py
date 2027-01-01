"""Check XNU's event stream configuration without assuming WFE actually sleeps."""

import struct

from inventory import require

RATES = {"wfe-default": None, "wfe-600k": 600000, "wfe-500k": 500000, "wfe-slow": 600}
CASES = tuple(RATES)
TIMEBASE = 19200000
TRACE = (
    "_PE_parse_boot_argn",
    "_flsll",
    "_wfe_timeout_init",
    "_configure_misc_apple_boot_args",
    "_configure_misc_apple_regs",
    "_SecureDTLookupEntry",
    "_check_for_failure_injection",
)
CHECKS = tuple(
    name
    for name in TRACE
    if name not in ("_PE_parse_boot_argn", "_SecureDTLookupEntry")
)
DATA = ("_arm64_eventi",)


def command(case):
    rate = RATES[case]
    return "t970lab=970" + (f" wfe_events_sec={rate}" if rate else "")


def sample(start, end, bit):
    require(0 < start <= end, "counter moved backwards or is unset")
    return {
        "start": start,
        "end": end,
        "ticks": end - start,
        "falling_edges": (end >> (bit + 1)) - (start >> (bit + 1)),
    }


def inspect(case, first, word, timebase, expected=TIMEBASE):
    last = first["_lab_done"]
    require(
        last["X10"] == timebase == expected, "counter frequency and ADT timebase differ"
    )
    rate = RATES[case] or 1000000
    ticks = timebase // rate
    bit = (ticks - 1).bit_length() - 1
    require(
        0 <= bit <= 15 and first["_flsll"]["X00"] == ticks, "unexpected ticks per event"
    )
    require(struct.unpack_from("<I", word)[0] == bit, "unexpected arm64_eventi")
    configure = first["_wfe_timeout_configure"]
    for key, delta in (
        ("_wfe_timeout_init", 4),
        ("_configure_misc_apple_boot_args", 8),
        ("_configure_misc_apple_regs", 16),
    ):
        require(
            first[key]["SP"] == configure["SP"]
            and first[key]["X30"] == configure["X30"] + delta,
            "wrong WFE return sequence",
        )
    require(
        first["_configure_misc_apple_regs"]["X00"] == 1
        and first["_check_for_failure_injection"]["SP"] == configure["SP"],
        "unexpected post-init boundary",
    )
    ctl = last["X09"]
    require(
        ctl == ((bit << 4) | 15)
        and first["_configure_misc_apple_boot_args"]["X08"] == ctl,
        "unexpected CNTKCTL_EL1",
    )
    require(
        last["X14"] == ctl & ~4 and last["X17"] == ctl,
        "event control not disabled and restored",
    )
    return {
        "stop": "before-check-for-failure-injection",
        "wfe": {
            "requested_events_per_second": rate,
            "ticks_per_event": ticks,
            "eventi": bit,
            "cntfrq_el0": last["X10"],
            "cntkctl_el1": hex(ctl),
            "evnten_off": hex(last["X14"]),
            "restored": hex(last["X17"]),
            "enabled": sample(last["X11"], last["X12"], bit),
            "disabled": sample(last["X16"], last["X15"], bit),
            "pairs_returned": True,
            "timer_wakeup_verified": False,
        },
    }
