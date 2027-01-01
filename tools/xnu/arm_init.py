"""Build a QEMU-only observation fixture with the original XNU arm_init.o."""

import argparse
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from bootstrap import ROOT, sha
from bsd import arm64e
from entry_link import TARGET
from topology import cpu_tree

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


def build(work, folder, control=False, lib_stage="kernel"):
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
    adt.write_bytes(cpu_tree(adt.read_bytes(), True))
    image = payload / "kernel.macho"
    image.unlink()
    entry = work / "ios-obj-entry" / TARGET / "osfmk/DEVELOPMENT"
    lib = work / ("ios-obj-" + lib_stage) / TARGET / "libkern/DEVELOPMENT"
    objects = [entry / (name + ".o") for name in OSFMK] + [
        lib / name for name in LIBKERN
    ]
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
    unused = (SOURCE / "unused.list").read_text().splitlines()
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
    cc = work / "local/llvm/bin/clang"
    ld = work / "local/CommandLineTools/usr/bin/ld"
    subprocess.run(
        [
            cc,
            "-target",
            "arm64e-apple-ios27.0",
            "-I",
            folder,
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
    for name, owner in required.items():
        if origins.get(name) != [owner]:
            raise ValueError(f"wrong provider for {name}")
    if any(origins.get(name) != [stop.name] for name in unused):
        raise ValueError("unavailable symbol collides with an actual provider")
    info = {
        "mode": "arm-init",
        "full_kernel": False,
        "trap_control": control,
        "providers": required,
        "unused_sha256": sha(SOURCE / "unused.list"),
        "unused_count": len(unused),
        "objects": {o.name: sha(o) for o in objects},
        "observer": sha(stop),
        "image_sha256": sha(image),
    }
    for key, value in (("build-info", info), ("manifest", manifest())):
        (folder / (key + ".json")).write_text(json.dumps(value, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    p.add_argument("--output", type=Path)
    p.add_argument("--trap-control", action="store_true")
    p.add_argument("--lib-stage", choices=("kernel", "runtime"), default="kernel")
    args = p.parse_args()
    work = args.work.resolve()
    output = args.output or work / (
        "arm-init-trap" if args.trap_control else "arm-init"
    )
    if output.exists():
        p.error("use a fresh output directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent.resolve()) as temp:
        folder = Path(temp) / "fixture"
        folder.mkdir()
        build(work, folder, args.trap_control, args.lib_stage)
        folder.rename(output)
    print("Created", output)
