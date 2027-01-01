#!/usr/bin/env python3
"""Build a read-only guest from two real XNU objects and the lab parser harness."""

import argparse
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from bootstrap import ROOT, run, sha


def arm64e(path, kind):
    with path.open("rb") as f:
        data = f.read(16)
    if len(data) != 16:
        raise ValueError("short Mach-O")
    magic, cpu, sub, typ = struct.unpack("<4I", data)
    if (magic, cpu, sub & 0xFFFFFF, typ) != (0xFEEDFACF, 0x100000C, 2, kind):
        raise ValueError(f"invalid Mach-O {path.name}")
    return sub >> 24


def bundle(work, folder):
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
    bsd = work / "ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT"
    ld = work / "local/CommandLineTools/usr/bin/ld"
    objects = [bsd / "memchr.o", bsd / "strsep.o"]
    info = {
        "bsd_objects": {o.name: sha(o) for o in objects},
        "guest_arch": "arm64e",
        "full_kernel": False,
        "abi_verified": False,
        "compiler": subprocess.check_output(
            ["clang", "--version"], text=True
        ).splitlines()[0],
        "linker": subprocess.check_output(
            [ld, "-v"], stderr=subprocess.STDOUT, text=True
        ).splitlines()[0],
    }
    arch = ["clang", "-target", "arm64e-apple-ios27.0"]
    entry = folder / "entry.o"
    run(*arch, "-DLAB_BSD", "-c", source / "entry.S", "-o", entry)
    objects.append(entry)
    src = pe / "xnu/pexpert"
    for file in (src / "gen/bootargs.c", src / "gen/device_tree.c", source / "bsd.c"):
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
            "_lab_start",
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
        "_lab_start",
        "_kernel_test",
        "_memchr",
        "_strsep",
        "_PE_parse_boot_argn",
        "_SecureDTGetProperty",
    }
    if not expected <= symbols:
        raise ValueError("missing linked symbol")
    info["linked_symbols"] = sorted(expected)
    for name, value in (("build-info", info), ("manifest", manifest())):
        (folder / (name + ".json")).write_text(json.dumps(value, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    work = args.work.resolve()
    output = args.output or work / "bsd"
    if output.exists():
        p.error("use a fresh output directory")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp) / "bundle"
        folder.mkdir()
        bundle(work, folder)
        folder.rename(output)
    print("Created", output)
