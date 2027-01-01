"""Build a QEMU-only observation fixture with the original XNU arm_init.o."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import cpuid_source
import lock_source
import running_source
import timer_source
from bootstrap import ROOT, sha
from bsd import arm64e
from entry_link import TARGET
from pe_fixture import platform_tree
from timeout_source import excerpt
from topology import MACHINE_SHA, cpu_tree, tablet_assignment, tablet_limits

SOURCE = ROOT / "guest/arm-init"
OSFMK = (
    "start",
    "arm_init",
    "data",
    "machine_routines_asm",
    "static_if",
    "static_if_common",
    "cpu",
    "cpu_common",
    "machine_routines_apple",
    "bcopy",
)
LIBKERN = ("OSRuntime.cpo", "kernel_mach_header.o", "stack_protector.o")


def platform_objects(work, folder, entry, cc, wfe):
    pe = entry.parents[1] / "pexpert/DEVELOPMENT"
    objects = [entry / (name + ".o") for name in ("bzero", "strnlen", "strncmp")]
    objects.extend(
        pe / (name + ".o")
        for name in (
            "pe_init",
            "pe_identify_machine",
            "pe_gen",
            "pe_bootargs",
            "bootargs",
            "device_tree",
        )
    )
    src = work / "xnu-entry/osfmk/arm64/machine_routines.c"
    if sha(src) != MACHINE_SHA:
        raise ValueError("unexpected machine routines source")
    (folder / "page_type.inc").write_bytes(
        b"".join(src.read_bytes().splitlines(keepends=True)[2233:2244])
    )
    if wfe:
        objects.append(entry / "machine_routines.o")
        loose = src.with_name("loose_ends.c")
        if (
            sha(loose)
            != "07b99100ecbdc6ea40a1ce32af2a6fb8f086a1d4b40245c9b4c73c112aaafdaf"
        ):
            raise ValueError("unexpected flsll source")
        (folder / "flsll.inc").write_bytes(
            b"".join(loose.read_bytes().splitlines(keepends=True)[1010:1019])
        )
    support = folder / "strings.o"
    subprocess.run(
        [
            cc,
            "-target",
            "arm64e-apple-ios27.0",
            "-c",
            "-I",
            folder,
            "-ffreestanding",
            "-fno-builtin",
            "-mgeneral-regs-only",
            "-Os",
            *(["-DLAB_WFE"] if wfe else []),
            SOURCE.parent / "platform/strings.c",
            "-o",
            support,
        ],
        check=True,
    )

    if wfe:
        return objects, support

    def instructions(obj):
        text = subprocess.check_output(["llvm-objdump", "-d", obj], text=True)
        body = text.partition("<_ml_page_protection_type>:")[2].partition("\n\n")[0]
        return re.findall(r"^\s*[0-9a-f]+: ([0-9a-f]{8})\s", body, re.MULTILINE)

    expected = instructions(entry / "machine_routines.o")
    if not expected or instructions(support) != expected:
        raise ValueError("page protection query differs from XNU")
    return objects, support


def boot_objects(work, folder, entry, cc, adapted):
    root = work / "xnu-entry"
    kern = root / "osfmk/kern"
    if (
        sha(kern / "debug.c")
        != "f4694593a5dfeb5805efe869da9461d951e58b5ea2c4eb343d25d5ca166fe14c"
        or sha(kern / "upsi.h")
        != "f71506586c36e94daeee331f8702d59e5279f74f0681eddfac7c05c40e9f513a"
    ):
        raise ValueError("unexpected debug source")
    (folder / "stage.inc").write_bytes(
        b"".join((kern / "debug.c").read_bytes().splitlines(keepends=True)[2430:2469])
    )
    stage = folder / "stage.o"
    subprocess.run(
        [
            cc,
            "-target",
            "arm64e-apple-ios27.0",
            "-ffreestanding",
            "-mgeneral-regs-only",
            "-Os",
            "-I",
            kern,
            "-I",
            folder,
            "-c",
            SOURCE.parent / "bootcpu/stage.c",
            "-o",
            stage,
        ],
        check=True,
    )
    other = work / "xnu-bootcpu"
    for name, adapt in (
        ("osfmk/arm64/machine_routines.c", tablet_assignment),
        ("pexpert/pexpert/arm64/board_config.h", tablet_limits),
    ):
        if (other / name).read_bytes() != adapt((root / name).read_bytes()):
            raise ValueError("unexpected three-cluster source")
    boot = work / "ios-obj-bootcpu" / TARGET / "osfmk/DEVELOPMENT"
    return [
        (boot if adapted else entry) / "machine_routines.o",
        entry / "cswitch.o",
        entry / "processor.o",
        stage,
        *[boot / (n + ".o") for n in ("thread", "timer", "compact_id")],
    ]


def build(
    work,
    folder,
    control=False,
    lib_stage="kernel",
    platform=False,
    wfe=False,
    bootcpu=None,
    clock=False,
    startup=False,
    timeouts=False,
    locks=False,
    timers=False,
    cpuid=False,
    ccidx=False,
    running=False,
):
    ccidx = ccidx or running
    cpuid = cpuid or ccidx
    timers = timers or cpuid
    locks = timers or locks
    timeouts = timeouts or locks
    startup = startup or timeouts
    clock = clock or startup
    if clock:
        bootcpu = "tablet"
    wfe = wfe or bool(bootcpu)
    platform = platform or wfe
    pe = (ROOT / "out/pe-current").read_text().strip()
    if not re.fullmatch(r"pexpert\.[A-Za-z0-9]+", pe):
        raise ValueError("build tools/build-pexpert.sh first")
    base = ROOT / "out" / pe
    esp = folder / "esp"
    shutil.copytree(base / "esp", esp, symlinks=True)

    def manifest():
        if any(p.is_symlink() for p in esp.rglob("*")):
            raise ValueError("unexpected symlink")
        return {
            str(p.relative_to(esp)): sha(p)
            for p in sorted(esp.rglob("*"))
            if p.is_file()
        }

    if manifest() != json.loads((base / "manifest.json").read_text()):
        raise ValueError("parser bundle changed")
    payload = esp / "EFI/UniXNU/Payloads"
    adt = payload / "kernel.macho.adt"
    if platform:
        original = adt.read_bytes()
        for name, hz in (("base", 0), ("clock", 1200000000), ("alt", 1600000000)):
            (folder / (name + ".adt")).write_bytes(platform_tree(original, hz))
    adt.write_bytes(cpu_tree(adt.read_bytes(), True))
    image = payload / "kernel.macho"
    image.unlink()
    entry = work / "ios-obj-entry" / TARGET / "osfmk/DEVELOPMENT"
    lib = work / ("ios-obj-" + lib_stage) / TARGET / "libkern/DEVELOPMENT"
    objects = [entry / (name + ".o") for name in OSFMK] + [
        lib / name for name in LIBKERN
    ]
    cc = work / "local/llvm/bin/clang"
    if platform:
        more, support = platform_objects(work, folder, entry, cc, wfe)
        objects = objects[: len(OSFMK)] + more + objects[len(OSFMK) :] + [support]
    if bootcpu:
        objects = [o for o in objects if o.name != "machine_routines.o"]
        objects.extend(boot_objects(work, folder, entry, cc, bootcpu == "tablet"))
    if clock:
        # boot_objects has already checked the digest of debug.c.
        debug = work / "xnu-entry/osfmk/kern/debug.c"
        (folder / "feature.inc").write_bytes(
            b"".join(debug.read_bytes().splitlines(keepends=True)[2302:2307])
        )
        support = folder / "probe.o"
        subprocess.run(
            [
                cc,
                "-target",
                "arm64e-apple-ios27.0",
                "-ffreestanding",
                "-fno-builtin",
                "-mgeneral-regs-only",
                "-Os",
                "-I",
                folder,
                "-c",
                SOURCE.parent / "clock/probe.c",
                "-o",
                support,
            ],
            check=True,
        )
        objects.extend([entry / "rtclock.o", support])
    if startup:
        routines = Path("osfmk/arm64/machine_routines.c")
        registration = (SOURCE.parent / "startup/register.inc").read_bytes()
        stage_name = (
            "timers"
            if timers
            else "locks"
            if locks
            else "timeouts"
            if timeouts
            else "startup"
        )
        if locks:
            selection = timer_source if timers else lock_source
            registration = selection.registration()
            for name, data in selection.excerpts(work / "xnu-entry/osfmk").items():
                if (work / ("xnu-" + stage_name) / "osfmk" / name).read_bytes() != data:
                    raise ValueError(f"unexpected lock excerpt {name}")
        src = work / ("xnu-" + stage_name)
        original = (work / "xnu-bootcpu" / routines).read_bytes()
        if timeouts:
            registration = b"#define LAB_TIMEOUTS 1\n" + registration
            machine = Path("osfmk/kern/machine.c")
            if (src / machine).read_bytes() != excerpt(
                (work / "xnu-entry" / machine).read_bytes()
            ):
                raise ValueError("unexpected machine timeout excerpt")
        combined = (src / routines).read_bytes()
        # Also accept cached 0.13 startup builds. The timeouts stage always
        # requires its own current registration code.
        previous = (
            not timeouts
            and combined.startswith(original)
            and hashlib.sha256(combined[len(original) :]).hexdigest()
            == "ca21b5921f60c8dc58f9c678f250ed513ac831d022c01ee3cf2ecbb6f3092768"
        )
        if not previous and combined != original + registration:
            raise ValueError("unexpected startup fixture source")
        root = work / ("ios-obj-" + stage_name) / TARGET
        objects = [
            root / "osfmk/DEVELOPMENT/machine_routines.o"
            if o.name == "machine_routines.o"
            else o
            for o in objects
        ]
        objects.extend([entry / "startup.o", root / "bsd/DEVELOPMENT/qsort.o"])
        if timeouts:
            concat = folder / "concat.o"
            subprocess.run(
                [
                    cc,
                    "-target",
                    "arm64e-apple-ios27.0",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-mgeneral-regs-only",
                    "-Os",
                    "-c",
                    SOURCE.parent / "timeouts/concat.c",
                    "-o",
                    concat,
                ],
                check=True,
            )
            objects.extend([root / "osfmk/DEVELOPMENT/machine.o", concat])
        if locks:
            objects.extend(
                root / "osfmk/DEVELOPMENT" / Path(name).with_suffix(".o").name
                for name in lock_source.SOURCES
            )
            objects.append(root / "libkern/DEVELOPMENT/refcnt.o")
        if timers:
            objects.extend(
                root / "osfmk/DEVELOPMENT" / Path(name).with_suffix(".o").name
                for name in timer_source.SOURCES
            )
    if cpuid:
        id_stage = "ccidx" if ccidx else "cpuid"
        id_root = work / ("xnu-" + id_stage)
        identity = work / ("ios-obj-" + id_stage) / TARGET / "osfmk/DEVELOPMENT"
        for name in ("cpuid", "machine_cpuid"):
            source = Path("osfmk/arm") / (name + ".c")
            reference = (work / "xnu-entry" / source).read_bytes()
            if ccidx and name == "machine_cpuid":
                reference = cpuid_source.adapt(reference)
            if (id_root / source).read_bytes() != reference:
                raise ValueError(f"unexpected CPU source {name}")
            objects.append(identity / (name + ".o"))
        sched = Path("osfmk/kern/sched_prim.c")
        if (id_root / sched).read_bytes() != cpuid_source.excerpt(
            (work / "xnu-entry" / sched).read_bytes()
        ):
            raise ValueError("unexpected processor registration")
        objects.append(identity / "sched_prim.o")
    if running:
        source = work / "xnu-running/osfmk"
        stage_root = work / "ios-obj-running" / TARGET / "osfmk/DEVELOPMENT"
        for name, expected in running_source.excerpts(work / "xnu-entry/osfmk").items():
            if (source / name).read_bytes() != expected:
                raise ValueError(f"unexpected running source {name}")
            replacement = stage_root / Path(name).with_suffix(".o").name
            if any(o.name == replacement.name for o in objects):
                objects = [
                    replacement if o.name == replacement.name else o for o in objects
                ]
            else:
                objects.append(replacement)
    for obj in objects:
        if arm64e(obj, 1) != 128:
            raise ValueError("wrong ARM64e object ABI")
    header = "pexpert/pexpert/arm64/BCM2837.h"
    if sha(work / "xnu-entry" / header) != sha(work / ("xnu-" + lib_stage) / header):
        raise ValueError("entry and libkern board headers differ")
    runtime = subprocess.check_output(
        ["llvm-objdump", "-dr", lib / "OSRuntime.cpo"], text=True
    )
    body = runtime.partition("<_OSRuntimeSignStructors>:")[2].partition("\n\n")[0]
    for function in ("_firstsegfromheader", "_nextsegfromheader"):
        if not re.search(
            r"ARM64_RELOC_BRANCH26\s+" + function + r"\s*$", body, re.MULTILINE
        ):
            raise ValueError("runtime lacks the expected segment walk")
    listing = (SOURCE.parent / "platform" if platform else SOURCE) / "unused.list"
    if wfe:
        listing = SOURCE.parent / "wfe/unused.list"
    if bootcpu:
        listing = SOURCE.parent / "bootcpu/unused.list"
    if clock:
        listing = SOURCE.parent / "clock/unused.list"
    if startup:
        listing = SOURCE.parent / (
            "locks/unused.list" if locks else "startup/unused.list"
        )
    unused = listing.read_text().splitlines()
    if timers:
        unused = timer_source.unavailable(unused, cpuid=cpuid, running=running)
        listing = folder / "unused.list"
        listing.write_text("".join(k + "\n" for k in unused))
    if (
        not unused
        or sorted(set(unused)) != unused
        or not all(re.fullmatch(r"_[A-Za-z0-9_]+", name) for name in unused)
    ):
        raise ValueError("invalid list of unavailable references")
    (folder / "unused.inc").write_text(
        "".join(f".globl {name}\n{name}:\n" for name in unused)
    )
    stop = folder / "observe.o"
    ld = work / "local/CommandLineTools/usr/bin/ld"
    subprocess.run(
        [
            cc,
            "-target",
            "arm64e-apple-ios27.0",
            "-I",
            folder,
            *(["-DLAB_WFE"] if wfe else []),
            *(["-DLAB_BOOTCPU"] if bootcpu else []),
            *(["-DLAB_RUNNING"] if running else []),
            *(["-DLAB_CPUID"] if cpuid else []),
            *(["-DLAB_TIMERS"] if timers else []),
            *(["-DLAB_LOCKS"] if locks else []),
            *(["-DLAB_TIMEOUTS"] if timeouts else []),
            *(["-DLAB_STARTUP"] if startup else []),
            *(["-DLAB_CLOCK"] if clock else []),
            *(["-DLAB_PLATFORM"] if platform else []),
            *(["-DLAB_TRAP_CONTROL"] if control else []),
            "-c",
            SOURCE / "observe.S",
            "-o",
            stop,
        ],
        check=True,
    )
    subprocess.run(
        [
            ld,
            "-arch",
            "arm64e",
            "-platform_version",
            "ios",
            "27.0",
            "27.0",
            "-e",
            "__start",
            "-static",
            "-S",
            "-kernel",
            "-seg1addr",
            "0xfffffff007004000",
            "-headerpad",
            "0x400",
            "-pagezero_size",
            "0",
            "-no_adhoc_codesign",
            "-dead_strip",
            "-o",
            image,
            *objects,
            stop,
        ],
        check=True,
    )
    if arm64e(image, 2) != 128 or arm64e(stop, 1) != 128:
        raise ValueError("unexpected ABI")
    # Confirm origin of the functions we will claim were executed.
    origins = {}
    for obj in [*objects, stop]:
        nm = subprocess.check_output(["llvm-nm", "--defined-only", obj], text=True)
        for row in nm.splitlines():
            fields = row.split()
            if len(fields) == 3:
                origins.setdefault(fields[-1], []).append(obj.name)
    required = {
        "__start": "start.o",
        "_start_first_cpu": "start.o",
        "_set_mmu_ttb": "machine_routines_asm.o",
        "_arm_init": "arm_init.o",
        "_BootArgs": "arm_init.o",
        "_const_boot_args": "arm_init.o",
        "_OSRuntimeSignStructors": "OSRuntime.cpo",
        "_firstsegfromheader": "kernel_mach_header.o",
        "_nextsegfromheader": "kernel_mach_header.o",
        "_static_if_init": "static_if_common.o",
        "_memcpy": "bcopy.o",
        "_cpu_data_init": "cpu.o",
        "_percpu_slot_cpu_data": "cpu_common.o",
        "_ml_default_jop_pid": "machine_routines_apple.o",
        "_ml_default_rop_pid": "machine_routines_apple.o",
        "_PE_init_platform": "observe.o",
    }
    if platform:
        required.update(
            {
                "_PE_init_platform": "pe_init.o",
                "_PE_state": "pe_init.o",
                "_gPEClockFrequencyInfo": "pe_init.o",
                "_pe_identify_machine": "pe_identify_machine.o",
                "_pe_arm_get_soc_base_phys": "pe_identify_machine.o",
                "_SecureDTInit": "device_tree.o",
                "_SecureDTLookupEntry": "device_tree.o",
                "_pe_init_debug": "pe_gen.o",
                "_PE_parse_boot_argn": "bootargs.o",
                "_configure_timer_apple_regs": "machine_routines_apple.o",
                "_wfe_timeout_configure": "observe.o",
                "_ml_page_protection_type": "strings.o",
            }
        )
    if wfe:
        required.update(
            {
                "_ml_page_protection_type": "machine_routines.o",
                "_wfe_timeout_configure": "machine_routines.o",
                "_wfe_timeout_init": "machine_routines.o",
                "_arm64_eventi": "machine_routines.o",
                "_flsll": "strings.o",
                "_configure_misc_apple_boot_args": "machine_routines_apple.o",
                "_configure_misc_apple_regs": "machine_routines_apple.o",
                "_check_for_failure_injection": "observe.o",
            }
        )
    if bootcpu:
        required.update(
            {
                "_check_for_failure_injection": "stage.o",
                "_ml_parse_cpu_topology": "machine_routines.o",
                "_ml_get_boot_cpu_number": "machine_routines.o",
                "_boot_cpu_id": "processor.o",
                "_thread_bootstrap": "thread.o",
                "_init_thread": "thread.o",
                "_timer_init": "timer.o",
                "_compact_id_resolve": "compact_id.o",
                "_machine_set_current_thread": "cswitch.o",
                "_cpu_bootstrap": "cpu.o",
                "_rtclock_early_init": "observe.o",
            }
        )
    if clock:
        required.update(
            {
                "_rtclock_early_init": "rtclock.o",
                "_timebase_callback": "rtclock.o",
                "_RTClockData": "data.o",
                "_PE_register_timebase_callback": "pe_init.o",
                "_kern_feature_override": "probe.o",
                "_lab_samples": "probe.o",
                "_lab_measure": "probe.o",
                "_kernel_debug_string_early": "observe.o",
                "_absolutetime_to_nanoseconds": "rtclock.o",
                "_nanoseconds_to_absolutetime": "rtclock.o",
            }
        )
    if startup:
        required.update(
            {
                k: "startup.o"
                for k in (
                    "_kernel_startup_bootstrap",
                    "_kernel_startup_initialize_upto",
                    "_kernel_startup_tunable_init",
                    "_kernel_startup_tunable_dt_init",
                    "_startup_phase",
                    "_serverperfmode",
                )
            }
        )
        required["_qsort"] = "qsort.o"
        required["_lab_register"] = "machine_routines.o"
        required["_machine_timeout_init"] = "observe.o"
    if timeouts:
        required.update(
            {
                "_machine_timeout_init": "machine.o",
                "_machine_timeout_init_with_suffix": "machine.o",
                "_lab_before_legacy": "machine_routines.o",
                "_lab_legacy": "machine_routines.o",
                "_lab_lock_boundary": "observe.o",
                "_strlcat": "concat.o",
            }
        )
    if locks:
        del required["_lab_lock_boundary"]
        required["_timer_call_init"] = "observe.o"
        required["_compact_id_table_init"] = "compact_id.o"
        required["_os_ref_init_count_internal"] = "refcnt.o"
        required["_os_ref_retain_internal"] = "refcnt.o"
        for name in (
            "_lab_install_lock",
            "_lck_group_init",
            "_lck_grp_startup_init",
            "_lck_attr_startup_init",
            "_lck_grp_init_flags",
            "_lck_grp_reference",
        ):
            required[name] = "lock_group.o"
        for name in (
            "_lck_mtx_startup_init",
            "_lck_rw_startup_init",
            "_usimple_lock_startup_init",
            "_hw_lock_init",
        ):
            required[name] = "locks.o"
        required["_arm_usimple_lock_init"] = "locks_arm.o"
        required["_lck_mtx_init"] = "lock_mtx.o"
        required["_lck_rw_init"] = "lock_rw_old.o"
    if timers:
        required.update(
            {
                "_timer_call_init": "timer_call.o",
                "_timer_call_queue_init": "timer_call.o",
                "_timer_call_get_priority_params": "arm_timer.o",
                "_lck_ticket_init": "lock_ticket.o",
                "_cpu_init": "cpu.o",
                "_do_cpuid": "observe.o",
                "_printf": "observe.o",
                "_kprintf": "observe.o",
            }
        )
    if cpuid:
        for name in (
            "_do_cpuid",
            "_do_mvfpid",
            "_do_cacheid",
            "_do_debugid",
            "_cpuid_info",
        ):
            required[name] = "cpuid.o"
        for name in (
            "_machine_read_midr",
            "_machine_read_clidr",
            "_machine_write_csselr",
            "_machine_read_ccsidr",
            "_machine_do_debugid",
            "_machine_do_mvfpid",
        ):
            required[name] = "machine_cpuid.o"
        for name in ("_processor_bootstrap", "_processor_init"):
            required[name] = "processor.o"
        for name in (
            "_running_timer_clear",
            "_lab_cpuid",
            "_PAGE_SHIFT_CONST",
            "_vm_cache_geometry_colors",
            "_sched_available_cores_lock",
            "_sched_num_psets",
        ):
            required[name] = "observe.o"
        for name in (
            "_lab_register_dispatch",
            "_sched_update_pset_load_average",
            "_sched_clutch_dispatch",
        ):
            required[name] = "sched_prim.o"
    if running:
        required.update(running_source.PROVIDERS)
    for name, owner in required.items():
        if origins.get(name) != [owner]:
            raise ValueError(f"wrong provider for {name}")
    if any(origins.get(name) != [stop.name] for name in unused):
        raise ValueError("unavailable symbol collides with an actual provider")
    info = {
        "mode": "wfe" if wfe else "platform" if platform else "arm-init",
        "full_kernel": False,
        "trap_control": control,
        "providers": required,
        "unused_sha256": sha(listing),
        "unused_count": len(unused),
        "objects": {o.name: sha(o) for o in objects},
        "observer": sha(stop),
        "image_sha256": sha(image),
    }
    if platform:
        info["trees"] = {
            name: sha(folder / (name + ".adt")) for name in ("base", "clock", "alt")
        }
    if bootcpu:
        info["mode"] = "bootcpu-" + bootcpu
    if clock:
        info["mode"] = "startup" if startup else "clock"
    if timeouts:
        info["mode"] = (
            "running"
            if running
            else id_stage
            if cpuid
            else "timers"
            if timers
            else "locks"
            if locks
            else "timeouts"
        )
        info["timeout_source_sha256"] = sha(src / machine)
    for key, value in (("build-info", info), ("manifest", manifest())):
        (folder / (key + ".json")).write_text(json.dumps(value, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    p.add_argument("--output", type=Path)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--trap-control", action="store_true")
    modes.add_argument("--platform", action="store_true")
    modes.add_argument("--bootcpu", choices=["reference", "tablet"])
    modes.add_argument("--running", action="store_true")
    modes.add_argument("--ccidx", action="store_true")
    modes.add_argument("--cpuid", action="store_true")
    modes.add_argument("--timers", action="store_true")
    modes.add_argument("--locks", action="store_true")
    modes.add_argument("--timeouts", action="store_true")
    modes.add_argument("--startup", action="store_true")
    modes.add_argument("--clock", action="store_true")
    modes.add_argument("--wfe", action="store_true")
    p.add_argument("--lib-stage", choices=("kernel", "runtime"), default="kernel")
    args = p.parse_args()
    work = args.work.resolve()
    output = args.output or work / (
        "arm-init-trap" if args.trap_control else "arm-init"
    )
    if args.platform and not args.output:
        output = work / "platform"
    if args.wfe and not args.output:
        output = work / "wfe"
    if args.bootcpu and not args.output:
        output = work / ("bootcpu-" + args.bootcpu)
    if args.clock and not args.output:
        output = work / "clock"
    if args.startup and not args.output:
        output = work / "startup"
    if args.running and not args.output:
        output = work / "running"
    if args.ccidx and not args.output:
        output = work / "ccidx"
    if args.cpuid and not args.output:
        output = work / "cpuid"
    if args.timers and not args.output:
        output = work / "timers"
    if args.locks and not args.output:
        output = work / "locks"
    if args.timeouts and not args.output:
        output = work / "timeouts"
    if output.exists():
        p.error("use a fresh output directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent.resolve()) as temp:
        folder = Path(temp) / "fixture"
        folder.mkdir()
        build(
            work,
            folder,
            args.trap_control,
            args.lib_stage,
            args.platform,
            args.wfe,
            args.bootcpu,
            args.clock,
            args.startup,
            args.timeouts,
            args.locks,
            args.timers,
            args.cpuid,
            args.ccidx,
            args.running,
        )
        folder.rename(output)
    print("Created", output)
