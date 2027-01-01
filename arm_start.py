"""Cold-boot the unmodified XNU arm_init.o up to the platform expert call."""

import hashlib
import json
import os
import re
import select
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import bootcpu_check as cpu
import clock_check as clock
import cpuid_check as identity
import lock_check as locks
import platform_check as platform
import running_check as runstage
import startup_check as startup
import timeout_check as timeout
import timer_check as timers
import wfe_check as wfe
from boards import validate_payload, vm_command, vm_tools
from handoff import APP, ENTRY, EXIT, FAILED, hashes
from handoff import LOADER as DRIVER
from inventory import HERE, require
from native import COLD, LOADER, PA, VA, WINDOW, observe
from tools.xnu.running_source import PROVIDERS as RUNNING_PROVIDERS
from tools.xnu.timer_source import unavailable as timer_unavailable

CASES = ("arm-970", "arm-971", "arm-trap")
EARLY = ("_arm_init", "_OSRuntimeSignStructors", "_firstsegfromheader")
AFTER = (
    "_static_if_init",
    "_memcpy",
    "_cpu_data_init",
    "_ml_default_jop_pid",
    "_ml_default_rop_pid",
    "_ml_default_jop_pid",
    "_PE_init_platform",
)
CHECKS = (
    *COLD,
    *EARLY,
    "_nextsegfromheader",
    *AFTER,
    "_lab_done",
    "_lab_fault",
    "_lab_unavailable",
    "_lab_failed",
)
DATA = (
    "_bootstrap_pagetables",
    "_intstack_top",
    "_const_boot_args",
    "_BootArgs",
    "_percpu_slot_cpu_data",
)
SIZE = 0x480


def digest(data):
    return hashlib.sha256(data).hexdigest()


def parse_words(text, address, size):
    data = bytearray()
    for line in text.splitlines():
        pos, colon, values = line.partition(":")
        require(
            colon and int(pos, 16) == address + len(data), "noncontiguous QEMU read"
        )
        for value in values.split():
            require(re.fullmatch("0x[0-9a-fA-F]{1,16}", value), "invalid QEMU read")
            data.extend(struct.pack("<Q", int(value, 16)))
    require(len(data) == size, "short QEMU read")
    return bytes(data)


def memory(channel, regions):
    # Only bounded read commands on the private QEMU monitor pipes.
    with (
        open(channel.with_suffix(".in"), "r+b", buffering=0) as client,
        open(channel.with_suffix(".out"), "r+b", buffering=0) as pipe,
    ):
        pending = bytearray()
        deadline = time.monotonic() + 5

        def receive():
            while b"\n" not in pending:
                require(
                    select.select([pipe], [], [], max(0, deadline - time.monotonic()))[
                        0
                    ],
                    "QMP timeout",
                )
                pending.extend(os.read(pipe.fileno(), 8192))
                require(len(pending) <= 65536, "oversized QMP reply")
            line, _, rest = pending.partition(b"\n")
            pending[:] = rest
            return json.loads(line)

        def request(command, **args):
            client.write(
                json.dumps({"execute": command, "arguments": args}).encode() + b"\n"
            )
            for _ in range(10):
                message = receive()
                if "return" in message:
                    return message["return"]
                require("event" in message, "QEMU monitor command failed")
            raise ValueError("no QMP reply")

        require("QMP" in receive(), "missing QMP greeting")
        request("qmp_capabilities")
        values = []
        for address, size in regions:
            require(
                size
                in (
                    8,
                    16,
                    24,
                    56,
                    160,
                    176,
                    200,
                    240,
                    256,
                    1024,
                    SIZE,
                    startup.TABLE_SIZE,
                    timeout.TABLE_SIZE,
                    locks.TABLE_SIZE,
                    timers.TABLE_SIZE,
                    64,
                    80,
                    328,
                )
                and PA <= address <= PA + WINDOW - size
                and address % 8 == 0,
                "outside test window",
            )
            text = request(
                "human-monitor-command",
                **{"command-line": f"xp /{size // 8}gx 0x{address:x}"},
            )
            values.append(parse_words(text, address, size))
        return values


def verify_copy(source, copy, pointer, dest, command):
    require(len(source) == SIZE and source == copy, "boot arguments differ")
    require(pointer == struct.pack("<Q", dest), "BootArgs does not point to the copy")
    require(struct.unpack_from("<HH", copy) == (2, 2), "unexpected boot_args ABI")
    require(
        struct.unpack_from("<QQQ", copy, 8) == (VA, PA, WINDOW),
        "unexpected RAM mapping",
    )
    tree, length = struct.unpack_from("<QI", copy, 0x60)
    require(length > 0 and VA <= tree <= VA + WINDOW - length, "invalid ADT range")
    require(copy[0x6C:].split(b"\0", 1)[0] == command.encode(), "unexpected argument")
    return {
        "bytes_equal": SIZE,
        "source_sha256": digest(source),
        "copy_sha256": digest(copy),
        "global_pointer": hex(dest),
        "adt_va": hex(tree),
        "adt_bytes": length,
        "command_line": command,
    }


def verify(boot, calls, first, sy, case, segments, read, table=None):
    trap = case == "arm-trap"
    command = "t970lab=" + ("971" if case == "arm-971" else "970")
    if case in runstage.CASES:
        command = runstage.command(case)
    elif case in identity.CASES:
        command = identity.command(case)
    elif case in timers.CASES:
        command = timers.command(case)
    elif case in locks.CASES:
        command = locks.command(case)
    elif case in timeout.CASES:
        command = timeout.command(case)
    elif case in startup.CASES:
        command = startup.command(case)
    elif case in cpu.CASES:
        command = cpu.command(case)
    elif case in wfe.CASES:
        command = wfe.command(case)
    require(
        all(
            boot.count(t) == 1
            for t in (APP, DRIVER, ENTRY, EXIT, "DARWINBOOT: command line: " + command)
        )
        and not FAILED.search(boot),
        "ambiguous or failed handoff",
    )
    addresses = LOADER.findall(boot)
    require(len(addresses) == 1, "ambiguous loader addresses")
    va, pa, args, entry, window = (int(v, 16) for v in addresses[0])
    require(
        (va, pa, window) == (VA, PA, WINDOW) and entry == sy["__start"] - VA + PA,
        "wrong image mapping",
    )
    tail = ("_lab_unavailable", "_lab_failed") if trap else ("_lab_done",)
    running = case in runstage.CASES
    cpuid = running or case in identity.CASES
    queues = cpuid or case in timers.CASES
    lock_stage = (
        runstage if running else identity if cpuid else timers if queues else locks
    )
    locking = queues or case in locks.CASES
    later = locking or case in timeout.CASES
    dispatch = later or case in startup.CASES
    timed = dispatch or case in clock.CASES
    threads = timed or case in cpu.CASES
    stream = threads or case in wfe.CASES
    pe_case = stream or case in platform.CASES
    profile = "pe-clock" if stream else case
    extra = platform.trace(profile) if pe_case else []
    if stream:
        extra.extend(wfe.TRACE)
    if threads:
        extra.extend(cpu.TRACE)
    if timed:
        extra.extend(
            lock_stage.trace(case)
            if locking
            else timeout.trace(case)
            if later
            else startup.trace(case)
            if dispatch
            else clock.TRACE
        )
    expected = [
        *COLD,
        *EARLY,
        *(["_nextsegfromheader"] * segments),
        *AFTER,
        *extra,
        *tail,
    ]
    require(calls == expected, "unexpected arm_init path: " + str(calls[-24:]))
    high = args - PA + VA
    dest = sy["_const_boot_args"]
    require(
        PA <= args <= PA + WINDOW - SIZE and dest + SIZE <= high,
        "invalid or overlapping boot arguments",
    )
    require(
        first["__start"]["X00"] == first["_start_first_cpu"]["X00"] == args,
        "wrong loader argument",
    )
    require(
        first["_set_mmu_ttb"]["X00"] == sy["_bootstrap_pagetables"] - VA + PA,
        "page table mismatch",
    )
    arm = first["_arm_init"]
    require(
        arm["X00"] == high and arm["SP"] == sy["_intstack_top"],
        "arm_init argument or stack mismatch",
    )
    require(
        first["_OSRuntimeSignStructors"]["X00"]
        == first["_firstsegfromheader"]["X00"]
        == VA,
        "wrong Mach-O header",
    )
    require(
        first["_static_if_init"]["X00"] == high + 0x6C, "wrong command line address"
    )
    cp = first["_memcpy"]
    require(
        (cp["X00"], cp["X01"], cp["X02"]) == (dest, high, SIZE),
        "unexpected boot_args copy",
    )
    require(
        first["_cpu_data_init"]["X00"] == sy["_percpu_slot_cpu_data"],
        "wrong boot CPU slot",
    )
    pe = first["_PE_init_platform"]
    require(
        pe["X00"] == 0 and pe["X01"] == dest and pe["SP"] == cp["SP"] < arm["SP"],
        "unexpected platform expert arguments",
    )
    last = first[tail[-1]]
    ttbr = sy["_bootstrap_pagetables"] - VA + PA
    require(
        last["X02"] & 1
        and last["X03"] == ttbr
        and last["X04"] == ttbr + 4096
        and last["X05"] == 4,
        "unexpected MMU state",
    )
    require(
        last["X06"] == dest and last["X07"] == WINDOW, "invalid BootArgs global or size"
    )
    profile_cpu = "cpu-tablet" if timed else case
    hz = clock.RATES.get(case, 19200000)
    src, copy, pointer, *blocks = read(
        [(args, SIZE), (dest - VA + PA, SIZE), (sy["_BootArgs"] - VA + PA, 8)]
        + (platform.regions(sy) if pe_case else [])
        + (cpu.regions(profile_cpu, sy) if threads else [])
        + (clock.regions(sy) if timed else [])
        + (startup.regions(sy, table) if dispatch else [])
        + (timeout.regions(sy) if later else [])
        + (lock_stage.regions(sy) if locking else [])
        + ([(sy["_arm64_eventi"] - VA + PA, 8)] if stream else [])
    )
    data = verify_copy(src, copy, pointer, dest, command)
    require(last["X08"] == int(data["adt_va"], 16), "ADT pointer changed")
    word = blocks.pop() if stream else None
    result = (
        platform.inspect(profile, first, data, blocks[:4], timebase=hz)
        if pe_case
        else {}
    )
    if stream:
        result.update(
            wfe.inspect(
                "wfe-default" if threads else case,
                first,
                word,
                result["platform"]["timebase_hz"],
                expected=hz,
            )
        )
    if threads:
        result.update(
            cpu.inspect(
                profile_cpu, sy, first, blocks[4 : 4 + len(cpu.WINDOWS)], locked=running
            )
        )
    if timed:
        pos = 4 + len(cpu.WINDOWS)
        result.update(
            clock.inspect(
                "clock-19m2" if dispatch else case, first, blocks[pos : pos + 2]
            )
        )
        if dispatch:
            result.update(
                (lock_stage if locking else timeout if later else startup).inspect(
                    case, sy, first, blocks[pos + 2 :], table
                )
            )
            result["clock"]["startup_executed"] = True
    return {
        "case": case,
        "passed": True,
        "errors": [],
        "stop": "expected-trap" if trap else "before-platform-expert",
        "arm_init_c_entered": True,
        "cpu_data_init_returned": True,
        "platform_expert_executed": False,
        "xnu_booted": False,
        "trap_observed": trap,
        "boot_args": data,
        "segments_visited": segments,
        "trace": calls,
        "entry_pc": hex(sy["_arm_init"]),
        "physical_args": hex(args),
        "virtual_args": hex(high),
        "cpu_slot": hex(sy["_percpu_slot_cpu_data"]),
        "platform_call": {"vm_initialized": pe["X00"], "args": hex(pe["X01"])},
        **result,
    }


def image_map(
    image,
    pe_case=False,
    stream=False,
    threads=False,
    timed=False,
    dispatch=False,
    later=False,
    locking=False,
    queues=False,
    cpuid=False,
    running=False,
):
    lock_stage = (
        runstage if running else identity if cpuid else timers if queues else locks
    )
    checks = (*CHECKS, *platform.CHECKS) if pe_case else CHECKS
    data = (*DATA, *platform.DATA) if pe_case else DATA
    if stream:
        checks += wfe.CHECKS
        data += wfe.DATA
    if threads:
        checks += cpu.CHECKS
        data += cpu.DATA
    if timed:
        checks += clock.CHECKS
        data += clock.DATA
    if dispatch:
        checks += startup.CHECKS
        data += startup.DATA
    if later:
        checks += lock_stage.CHECKS if locking else timeout.CHECKS
        if locking:
            data += lock_stage.DATA
        data += (*timeout.DATA, "___machine_timeout_spec_arm64_ipi_test_timeout")
    binary = image.read_bytes()
    require(
        struct.unpack_from("<4I", binary) == (0xFEEDFACF, 0x100000C, 0x80000002, 2),
        "expected ARM64e executable",
    )
    count, size = struct.unpack_from("<II", binary, 16)
    require(0 < count <= 128 and 32 + size <= len(binary), "bad Mach-O header")
    cursor = 32
    segments = 0
    for _ in range(count):
        kind, length = struct.unpack_from("<II", binary, cursor)
        require(length >= 8 and cursor + length <= 32 + size, "bad load command")
        segments += int(kind == 0x19)
        cursor += length
    require(cursor == 32 + size and segments > 0, "missing segments")
    unused = (
        (
            HERE
            / "guest"
            / (
                "locks"
                if locking
                else "startup"
                if dispatch
                else "clock"
                if timed
                else "bootcpu"
                if threads
                else "wfe"
                if stream
                else "platform"
                if pe_case
                else "arm-init"
            )
            / "unused.list"
        )
        .read_text()
        .splitlines()
    )
    if queues:
        unused = timer_unavailable(unused, cpuid=cpuid, running=running)
    sy = {}
    nm = subprocess.check_output(["llvm-nm", "-n", image], text=True)
    for row in nm.splitlines():
        fields = row.split()
        if len(fields) == 3 and fields[2] in (*checks, *data, *unused):
            require(fields[2] not in sy, "duplicate symbol")
            sy[fields[2]] = int(fields[0], 16)
    require(set(sy) == {*checks, *data, *unused}, "missing arm_init checkpoint")
    require(
        all(sy[name] == sy["_lab_unavailable"] for name in unused),
        "unexpected out-of-scope provider",
    )
    watch = {sy[n] - (VA - PA if n in COLD else 0): n for n in checks}
    require(
        len(watch) == len(set(checks))
        and all(VA <= v < VA + WINDOW for v in sy.values()),
        "overlapping or unmapped symbols",
    )
    return sy, watch, segments


def run_arm(case, config, efi=None, seconds=90, base=None):
    running = case in runstage.CASES
    cpuid = running or case in identity.CASES
    queues = cpuid or case in timers.CASES
    lock_stage = (
        runstage if running else identity if cpuid else timers if queues else locks
    )
    locking = queues or case in locks.CASES
    later = locking or case in timeout.CASES
    dispatch = later or case in startup.CASES
    timed = dispatch or case in clock.CASES
    threads = timed or case in cpu.CASES
    stream = threads or case in wfe.CASES
    pe_case = stream or case in platform.CASES
    require((case in CASES or pe_case) and 1 <= seconds <= 300, "invalid scenario")
    root = base or HERE / "out/xnu"
    trap = case == "arm-trap"
    mode = (
        case.split("-")[0]
        if cpuid
        else "timers"
        if queues
        else "locks"
        if locking
        else "timeouts"
        if later
        else "startup"
        if dispatch
        else "clock"
        if timed
        else cpu.folder(case)
        if threads
        else "wfe"
        if stream
        else "platform"
        if pe_case
        else "arm-init"
    )
    folder = root / ("arm-init-trap" if trap else mode)
    info = json.loads((folder / "build-info.json").read_text())
    require(
        info["full_kernel"] is False
        and info["mode"] == mode
        and info["trap_control"] is trap
        and info["providers"]["_arm_init"] == "arm_init.o",
        "wrong arm_init fixture",
    )
    if running:
        require(
            RUNNING_PROVIDERS.items() <= info["providers"].items(),
            "missing running timer provider",
        )
    exe, fw = vm_tools(efi, "tcg")
    with tempfile.TemporaryDirectory(prefix="t970-init-") as tmp:
        esp = Path(tmp) / "esp"
        validate_payload(folder / "esp", "qemu", config)
        shutil.copytree(folder / "esp", esp, symlinks=True)
        validate_payload(esp, "qemu", config)
        manifest = json.loads((folder / "manifest.json").read_text())
        image = "EFI/UniXNU/Payloads/kernel.macho"
        require(
            manifest == hashes(esp) and info["image_sha256"] == manifest[image],
            "fixture changed",
        )
        sy, watch, segments = image_map(
            esp / image,
            pe_case,
            stream,
            threads,
            timed,
            dispatch,
            later,
            locking,
            queues,
            cpuid,
            running,
        )
        table = (
            lock_stage.layout(esp / image)
            if locking
            else startup.layout(esp / image, timeout.COUNT, timeout.EARLY)
            if later
            else startup.layout(esp / image)
            if dispatch
            else None
        )
        if pe_case:
            require(
                info["providers"]["_PE_init_platform"] == "pe_init.o",
                "missing native PE",
            )
            if stream:
                for symbol in (
                    "_wfe_timeout_configure",
                    "_wfe_timeout_init",
                    "_arm64_eventi",
                ):
                    require(
                        info["providers"][symbol] == "machine_routines.o",
                        "missing native event routines",
                    )
            name = "clock" if stream else case.removeprefix("pe-")
            tree = (folder / (name + ".adt")).read_bytes()
            require(digest(tree) == info["trees"][name], "fixture ADT changed")
            if timed:
                for k in (
                    "_rtclock_early_init",
                    "_timebase_callback",
                    "_absolutetime_to_nanoseconds",
                    "_nanoseconds_to_absolutetime",
                ):
                    require(
                        info["providers"][k] == "rtclock.o",
                        "missing native clock routines",
                    )
                tree = (
                    lock_stage.tree(tree, case)
                    if locking
                    else timeout.tree(tree, case)
                    if later
                    else startup.tree(tree, case)
                    if dispatch
                    else clock.tree(tree, clock.RATES[case])
                )
            (esp / (image + ".adt")).write_bytes(tree)
            validate_payload(esp, "qemu", config)
        cfg = esp / "EFI/UniXNU/unixnu.toml"
        if case == "arm-971":
            cfg.write_text(cfg.read_text().replace("t970lab=970", "t970lab=971"))
        if stream:
            cfg.write_text(
                cfg.read_text().replace(
                    "t970lab=970",
                    lock_stage.command(case)
                    if locking
                    else timeout.command(case)
                    if later
                    else startup.command(case)
                    if dispatch
                    else cpu.command(case)
                    if threads
                    else wfe.command(case),
                )
            )
        inputs = hashes(esp)
        channel = Path(tmp) / "qmp"
        for suffix in (".in", ".out"):
            os.mkfifo(channel.with_suffix(suffix), 0o600)
        cmd = vm_command(
            exe,
            fw,
            "tcg",
            config["tablet"]["dram_span_mib"],
            8,
            [("esp", "fat:" + str(esp))],
        )
        if cpuid:
            cmd[cmd.index("-cpu") + 1] = identity.model(
                runstage.parent(case) if running else case
            )[0]
        if stream:
            cmd[cmd.index("-cpu") + 1] += (
                f",cntfrq={clock.RATES.get(case, wfe.TIMEBASE)}"
            )
        cmd += ["-qmp", "pipe:" + str(channel)]

        def check(boot, calls, first, output):
            require(not output, "unexpected test output")
            return verify(
                boot,
                calls,
                first,
                sy,
                case,
                segments,
                lambda spans: memory(channel, spans),
                table,
            )

        result = observe(
            cmd,
            watch,
            seconds,
            inspect_stop=check,
            repeated=runstage.REPEATED if running else (),
        )
    return {
        **result,
        "build": info,
        "inputs": inputs,
        "firmware_sha256": digest(fw.read_bytes()),
        "qemu": subprocess.check_output([exe, "--version"], text=True).splitlines()[0],
    }
