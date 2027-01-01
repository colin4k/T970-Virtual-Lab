#!/usr/bin/env python3
"""Inspect local build artifacts without publishing source paths or raw logs."""

import argparse
import json
import re
import struct
import subprocess
from pathlib import Path

from bootstrap import LOCK, OBJECTS, ROOT, inputs, probe, sha, verify

BUILTINS = (
    "__builtin_xnu_type_summary",
    "__builtin_xnu_type_signature",
    "__builtin_xnu_types_compatible",
)


def diagnostics(text):
    hits = {}
    for line in text.splitlines():
        if "error:" not in line:
            continue
        if "file not found" in line:
            path = re.search(r"'([A-Za-z0-9_./+-]+\.h)' file not found", line)
            if path and not path[1].startswith(("/", ".")):
                hits.setdefault("missing_headers", set()).add(path[1])
        if "unknown builtin" in line:
            for builtin in BUILTINS:
                if builtin in line:
                    hits.setdefault("unknown_builtins", set()).add(builtin)
    return {k: sorted(v) for k, v in hits.items()}


def object_inventory(folder):
    result = {}
    for path in sorted(folder.rglob("*.o")):
        with path.open("rb") as f:
            data = f.read(16)
        if len(data) != 16:
            continue
        magic, cpu, sub, kind = struct.unpack("<4I", data)
        if (magic, cpu, kind) != (0xFEEDFACF, 0x100000C, 1):
            continue
        result[str(path.relative_to(folder))] = {
            "subtype": sub & 0xFFFFFF,
            "caps": sub >> 24,
            "sha256": sha(path),
        }
    return result


def inspect(work, log, baseline):
    for name, _, _, digest in inputs():
        verify(work / (name + ".tgz"), digest)
    suffix = "" if baseline else "-custom"
    clang = work / "local/llvm/bin/clang"
    traits = {}
    for path in OBJECTS:
        obj = work / "build" / path
        if obj.is_file():
            with obj.open("rb") as stream:
                if stream.read(4) == b"\x7fELF":
                    traits[obj.name] = sha(obj)
    status = "not_installed"
    if clang.is_file():
        try:
            probe(clang)
            status = "passed"
        except subprocess.CalledProcessError:
            status = "failed"
    xnu = work / ("ios-obj" + suffix) / "DEVELOPMENT_ARM64_BCM2837"
    inventory = object_inventory(xnu)
    libs = {}
    for lib in ("libcc_kext.a", "libfirehose_kernel.a"):
        path = work / ("libs" + suffix) / lib
        if path.is_file():
            libs[lib] = {
                "sha256": sha(path),
                "arch": subprocess.check_output(
                    [work / "local/CommandLineTools/usr/bin/lipo", "-archs", path],
                    text=True,
                ).strip(),
            }
    return {
        "inputs_lock_sha256": sha(LOCK),
        "archives_verified": len(list(inputs())),
        "target": "DEVELOPMENT_ARM64_BCM2837",
        "stock_clang_baseline": baseline,
        "custom_clang_feature_probe": status,
        "patched_compiler_objects": traits,
        "sdk_header_files": sum(p.is_file() for p in (work / "sdk").rglob("*.h")),
        "kernel_libraries": libs,
        "kernel_object_count": len(inventory),
        "arm64e_object_count": sum(x["subtype"] == 2 for x in inventory.values()),
        "bsd_dependencies": {
            p: o
            for p, o in inventory.items()
            if p in ("bsd/DEVELOPMENT/memchr.o", "bsd/DEVELOPMENT/strsep.o")
        },
        "diagnostics": diagnostics(log.read_text(errors="replace")),
        "kernel_link_output_present": (
            xnu / "mach.development.bcm2837.unstripped"
        ).is_file(),
        "kernel_boot_verified": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    p.add_argument("--baseline", action="store_true")
    p.add_argument("--log", type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(inspect(args.work, args.log, args.baseline), indent=2))
