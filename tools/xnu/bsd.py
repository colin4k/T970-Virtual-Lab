#!/usr/bin/env python3
"""Build a read-only guest from XNU objects and the lab harness."""

import argparse
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from bootstrap import ROOT, run, sha
from topology import cpu_tree


def arm64e(path, kind):
    with path.open("rb") as f:
        data = f.read(16)
    if len(data) != 16:
        raise ValueError("short Mach-O")
    magic, cpu, sub, typ = struct.unpack("<4I", data)
    if (magic, cpu, sub & 0xFFFFFF, typ) != (0xFEEDFACF, 0x100000C, 2, kind):
        raise ValueError(f"invalid Mach-O {path.name}")
    return sub >> 24


def bundle(work, folder, custom=False, kernel_objects=False, osfmk=None):
    marker = (ROOT / "out/pe-current").read_text().strip()
    if not re.fullmatch(r"pexpert\.[A-Za-z0-9]+", marker):
        raise ValueError("build tools/build-pexpert.sh first")
    pe = ROOT / "out" / marker
    esp = folder / "esp"
    shutil.copytree(pe / "esp", esp, symlinks=True)

    def manifest():
        if any(f.is_symlink() for f in esp.rglob("*")):
            raise ValueError("unexpected symlink")
        return {
            str(f.relative_to(esp)): sha(f)
            for f in sorted(esp.rglob("*"))
            if f.is_file()
        }

    if manifest() != json.loads((pe / "manifest.json").read_text()):
        raise ValueError("parser bundle changed")
    source = ROOT / "guest/pexpert"
    cc = work / "local/llvm/bin/clang" if custom else "clang"
    tree = {
        "control": "ios-obj-combined",
        "tablet": "ios-obj-tablet",
        "smp": "ios-obj-tablet",
        "native": "ios-obj-entry",
        "topology": "ios-obj-components",
        "accounting": "ios-obj-components",
    }
    bsd = (
        work
        / tree.get(osfmk, "ios-obj-custom" if custom else "ios-obj")
        / "DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT"
    )
    ld = work / "local/CommandLineTools/usr/bin/ld"
    objects = [bsd / "memchr.o", bsd / "strsep.o"]
    info = {
        "bsd_objects": {o.name: sha(o) for o in objects},
        "guest_arch": "arm64e",
        "full_kernel": False,
        "abi_verified": False,
        "compiler": subprocess.check_output([cc, "--version"], text=True).splitlines()[
            0
        ],
        "linker": subprocess.check_output(
            [ld, "-v"], stderr=subprocess.STDOUT, text=True
        ).splitlines()[0],
    }
    arch = [cc, "-target", "arm64e-apple-ios27.0"]
    if osfmk == "smp":
        arch.append("-DLAB_SMP")
    native = osfmk == "native"
    if native:
        arch.append("-DLAB_NATIVE")
        entry = folder / "boundary.o"
        assembly = ROOT / "guest/native/boundary.S"
        machine = bsd.parents[1] / "osfmk/DEVELOPMENT"
        cold = [
            machine / name for name in ("start.o", "data.o", "machine_routines_asm.o")
        ]
        objects.extend(cold)
        info["cold_objects"] = {o.name: sha(o) for o in cold}
        info["arm_init"] = "lab boundary, no XNU C initialization"
    else:
        entry = folder / "entry.o"
        assembly = source / "entry.S"
    run(*arch, "-DLAB_BSD", "-c", assembly, "-o", entry)
    objects.append(entry)
    src = pe / "xnu/pexpert"
    if kernel_objects:
        pexpert = bsd.parents[1] / "pexpert/DEVELOPMENT"
        parser_objects = [pexpert / "bootargs.o", pexpert / "device_tree.o"]
        objects.extend(parser_objects)
        info["pexpert_objects"] = {o.name: sha(o) for o in parser_objects}
        arch.append("-DLAB_KERNEL_OBJECTS")
        if osfmk:
            arch.append("-DLAB_OSFMK")
            machine = bsd.parents[1] / "osfmk/DEVELOPMENT"
            extra = [machine / "machine_routines_common.o"]
            if osfmk in ("topology", "tablet", "smp", "native"):
                arch.append("-DLAB_TOPOLOGY")
                if native:
                    machine = (
                        work
                        / "ios-obj-tablet"
                        / bsd.parents[1].name
                        / "osfmk/DEVELOPMENT"
                    )
                extra = [machine / "topology_probe.o"]
                adt = esp / "EFI/UniXNU/Payloads/kernel.macho.adt"
                if osfmk in ("tablet", "smp", "native"):
                    arch.append("-DLAB_TABLET")
                adt.write_bytes(
                    cpu_tree(adt.read_bytes(), osfmk in ("tablet", "smp", "native"))
                )
            elif osfmk == "control":
                arch.append("-DLAB_MEMORY_CONTROL")
            objects.extend(extra)
            info["osfmk_mode"] = osfmk
            info["osfmk_objects"] = {o.name: sha(o) for o in extra}
        files = [source / "bsd.c"]
    else:
        files = [src / "gen/bootargs.c", src / "gen/device_tree.c", source / "bsd.c"]
    for file in files:
        obj = folder / (file.stem + ".o")
        run(
            *arch,
            "-fptrauth-returns",
            "-fptrauth-calls",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-mgeneral-regs-only",
            "-mstrict-align",
            "-Os",
            "-Wall",
            "-Werror",
            "-include",
            source / "compat.h",
            "-I",
            pe / "include",
            "-I",
            src,
            "-c",
            file,
            "-o",
            obj,
        )
        objects.append(obj)
    info["object_caps"] = {o.name: arm64e(o, 1) for o in objects}
    image = esp / "EFI/UniXNU/Payloads/kernel.macho"
    link = subprocess.run(
        [
            ld,
            "-arch",
            "arm64e",
            "-platform_version",
            "ios",
            "27.0",
            "27.0",
            "-e",
            "__start" if native else "_lab_start",
            "-static",
            "-S",
            "-kernel",
            "-seg1addr",
            "0xfffffff007004000",
            "-dead_strip",
            "-headerpad",
            "0x400",
            "-pagezero_size",
            "0",
            "-no_adhoc_codesign",
            "-o",
            image,
            *objects,
        ],
        text=True,
        stderr=subprocess.PIPE,
        check=False,
    )
    if link.stderr:
        print(link.stderr)
    link.check_returncode()
    info["abi_warnings"] = link.stderr.count("incompatible arm64e ABI")
    info["image_caps"] = arm64e(image, 2)
    info["image_sha256"] = sha(image)
    symbols = {
        row.split()[-1]
        for row in subprocess.check_output(["llvm-nm", image], text=True).splitlines()
        if row.strip()
    }
    expected = {
        "__start" if native else "_lab_start",
        "_kernel_test",
        "_memchr",
        "_strsep",
        "_PE_parse_boot_argn",
        "_SecureDTGetProperty",
    }
    if osfmk:
        if osfmk not in ("topology", "tablet", "smp", "native"):
            expected.update({"_ml_get_booter_memory_size", "_ml_get_current_core_type"})
        if osfmk in ("topology", "tablet", "smp", "native"):
            expected.update(
                {
                    "_ml_parse_cpu_topology",
                    "_ml_get_cpu_count",
                    "_ml_get_cpu_number_local",
                }
            )
    if osfmk in ("tablet", "smp", "native"):
        expected.add("_lab_verify_clusters")
    if osfmk == "smp":
        expected.update(
            {"_lab_secondary", "_lab_report_core", "_ml_get_cluster_number_local"}
        )
    if native:
        expected.update(
            {
                "_lab_boundary",
                "_arm_init",
                "_lab_done",
                "_lab_failed",
                "_lab_put",
                "_set_mmu_ttb",
                "_intstack_top",
                "_excepstack_top",
                "_start_first_cpu",
                "_bootstrap_pagetables",
                "_ExceptionVectorsBase",
                "common_start",
            }
        )
        if link.stderr.count("incompatible arm64e ABI") or set(
            info["object_caps"].values()
        ) != {128}:
            raise ValueError("native entry requires matching ARM64e objects")
    if not expected <= symbols:
        raise ValueError("missing linked symbol")
    info["linked_symbols"] = sorted(expected)
    for name, value in (("build-info", info), ("manifest", manifest())):
        (folder / (name + ".json")).write_text(json.dumps(value, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    p.add_argument("--output", type=Path)
    p.add_argument(
        "--custom",
        action="store_true",
        help="use the patched compiler and the matching XNU object tree",
    )
    p.add_argument(
        "--kernel-objects",
        action="store_true",
        help="use all four XNU Makefile objects from the custom build",
    )
    p.add_argument(
        "--osfmk",
        choices=("control", "accounting", "topology", "tablet", "smp", "native"),
        help="compare memory accounting or parse the synthetic CPU tree",
    )
    args = p.parse_args()
    if args.osfmk:
        args.kernel_objects = True
    if args.kernel_objects:
        args.custom = True
    work = args.work.resolve()
    output = args.output or work / ("bsd-custom" if args.custom else "bsd")
    if args.kernel_objects and args.output is None:
        output = work / ("osfmk-" + args.osfmk if args.osfmk else "kernel-objects")
    if output.exists():
        p.error("use a fresh output directory")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp) / "bundle"
        folder.mkdir()
        bundle(work, folder, args.custom, args.kernel_objects, args.osfmk)
        folder.rename(output)
    print("Created", output)
