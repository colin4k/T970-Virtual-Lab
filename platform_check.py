"""Validate the first PE_init_platform call using QEMU execution and memory."""

import struct

from inventory import require
from native import PA, VA

CASES = ("pe-base", "pe-clock", "pe-alt")
FREQUENCIES = dict(zip(CASES, (0, 1200000000, 1600000000), strict=True))
CHECKS = (
    "_ml_page_protection_type",
    "_SecureDTInit",
    "_pe_identify_machine",
    "_pe_arm_get_soc_base_phys",
    "_SecureDTInitEntryIterator",
    "_pe_init_debug",
    "_PE_parse_boot_argn",
    "_configure_timer_apple_regs",
    "_wfe_timeout_configure",
    "_SecureDTFindEntry",
    "_SecureDTLookupEntry",
)
DATA = ("_PE_state", "_gPEClockFrequencyInfo", "_gPESoCBasePhys", "_gTargetTypeBuffer")


def trace(case):
    # The baseline lacks arm-io. pe_identify_machine returns before visiting cpus.
    expanded = FREQUENCIES[case] != 0
    return [
        "_ml_page_protection_type",
        "_SecureDTInit",
        "_pe_identify_machine",
        "_pe_arm_get_soc_base_phys",
        "_SecureDTFindEntry",
        *(["_SecureDTLookupEntry", "_SecureDTInitEntryIterator"] if expanded else []),
        "_SecureDTFindEntry",
        *(["_memcpy"] if expanded else []),
        "_SecureDTFindEntry",
        "_SecureDTLookupEntry",
        "_pe_init_debug",
        *(["_PE_parse_boot_argn"] * 3),
        "_SecureDTLookupEntry",
        "_configure_timer_apple_regs",
        "_wfe_timeout_configure",
    ]


def state(case, data, blocks, timebase=19200000):
    pe, clocks, soc, target = blocks
    # DEVELOPMENT_ARM64_BCM2837, XNU 12377.121.6. Verify ADT and argument
    # pointers at the offsets written by the pinned pe_init.o.
    tree, ptr, length = struct.unpack_from("<QQQ", pe, 0x98)
    require(struct.unpack_from("<I", pe)[0] == 1, "PE_state not initialized")
    require(
        (tree, ptr, length)
        == (
            int(data["adt_va"], 16),
            int(data["global_pointer"], 16),
            data["adt_bytes"],
        ),
        "PE_state input mismatch",
    )
    require(pe[56:80] == b"B" * 8 + b"G" * 8 + b"R" * 8, "unexpected pixel format")
    hz = FREQUENCIES[case]
    rates = struct.unpack("<25Q", clocks)
    base = struct.unpack("<Q", soc)[0]
    if hz:
        require(
            base == 0x09000000 and target == b"T970LAB\0",
            "synthetic platform not identified",
        )
        require(
            rates[:3] == (200000000, hz, timebase)
            and rates[9] == timebase
            and rates[12:15] == (200000000,) * 3
            and rates[15:18] == (hz,) * 3,
            "unexpected CPU, bus or timebase values "
            f"(CPU {rates[1]} Hz, expected {hz} Hz, bus {rates[0]} Hz, timebase {rates[9]} Hz)",
        )
    else:
        require(
            not any(rates) and not base and target == bytes(8),
            "unexpected platform values without arm-io",
        )
    return {
        "initialized": True,
        "device_tree": hex(tree),
        "tree_size": length,
        "args": hex(ptr),
        "target": target.rstrip(b"\0").decode(),
        "soc_base": hex(base),
        "cpu_hz": rates[1],
        "bus_hz": rates[0],
        "timebase_hz": rates[9],
        "dec_hz": rates[2],
    }


def inspect(case, first, data, blocks, timebase=19200000):
    pe = first["_PE_init_platform"]
    init = first["_SecureDTInit"]
    timer = first["_configure_timer_apple_regs"]
    require(
        init["X00"] == int(data["adt_va"], 16) and init["X01"] == data["adt_bytes"],
        "SecureDTInit inputs differ",
    )
    require(
        first["_pe_identify_machine"]["X00"] == pe["X01"],
        "machine identification arguments differ",
    )
    require(
        timer["SP"] == pe["SP"] == first["_wfe_timeout_configure"]["SP"]
        and timer["X30"] == pe["X30"] + 4
        and first["_wfe_timeout_configure"]["X30"] == pe["X30"] + 8,
        "missing platform return",
    )
    result = state(case, data, blocks, timebase)
    return {
        "platform_expert_executed": True,
        "platform_return_verified": True,
        "platform_return_pc": hex(pe["X30"]),
        "timer_return_pc": hex(timer["X30"]),
        "wfe_call_lr": hex(first["_wfe_timeout_configure"]["X30"]),
        "platform": result,
        "stop": "before-wfe-timeout-configure",
    }


def regions(sy):
    return [
        (sy[key] - VA + PA, n) for key, n in zip(DATA, (176, 200, 8, 8), strict=True)
    ]
