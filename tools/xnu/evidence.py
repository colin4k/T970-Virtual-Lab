#!/usr/bin/env python3
"""Inspect local build artifacts without publishing source paths or raw logs."""

import argparse
import json
import re
import struct
import subprocess
from pathlib import Path

from bootstrap import LOCK, OBJECTS, QUALIFIER_SHA, ROOT, inputs, probe, sha, verify

BUILTINS = (
    "__builtin_xnu_type_summary",
    "__builtin_xnu_type_signature",
    "__builtin_xnu_types_compatible",
)


def is_error(line):
    # A compiler can repeat a line of C that contains a literal "error:".
    return re.search(
        r"^(?:.*?:\s+)?(?:fatal )?error:", line
    ) is not None and not re.match(r"^\s*\d+\s*\|", line)


def diagnostics(text):
    hits = {}
    for line in text.splitlines():
        if "No rule to make target" in line:
            match = re.search(
                r"/xnu(?:-machine|-combined|-components|-thread-state|-tablet|-entry|-kernel|-network|-runtime)?/([A-Za-z0-9_./+-]+)'",
                line,
            )
            if match and ".." not in match[1]:
                hits.setdefault("missing_sources", set()).add(match[1])
        if not is_error(line):
            continue
        if (
            "qualifier must take between 1 and 3 arguments" in line
            and "__ptrauth" in line
        ):
            hits.setdefault("compiler_requirements", set()).add("four_argument_ptrauth")
        sym = re.search(r"use of undeclared identifier '([A-Za-z0-9_]+)'", line)
        if sym:
            hits.setdefault("missing_definitions", set()).add(sym[1])
        for label, pattern in (
            ("missing_functions", r"call to undeclared function '([A-Za-z0-9_]+)'"),
            ("missing_members", r"no member named '([A-Za-z0-9_]+)'"),
        ):
            match = re.search(pattern, line)
            if match:
                hits.setdefault(label, set()).add(match[1])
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
    for path in sorted(folder.rglob("*")):
        if path.suffix not in {".o", ".cpo", ".po", ".So"} or not path.is_file():
            continue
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


def inspect(work, log, baseline, machine=False, stage=None, exit_code=None):
    if machine:
        stage = "machine"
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
    qualifier = "not_checked"
    if clang.is_file():
        try:
            probe(clang, require_qualifier=False)
            status = "passed"
        except subprocess.CalledProcessError:
            status = "failed"
    if status == "passed":
        try:
            probe(clang)
            qualifier = "passed"
        except subprocess.CalledProcessError:
            qualifier = "failed"
    xnu = (
        work
        / ("ios-obj-" + stage if stage else "ios-obj" + suffix)
        / "DEVELOPMENT_ARM64_BCM2837"
    )
    if not xnu.is_dir():
        raise ValueError("no XNU build directory for selected stage")
    inventory = object_inventory(xnu)
    sources = work / ("xnu-" + stage if stage else "xnu")
    checks = (
        "arm/machine_routines_common.c",
        "arm64/machine_routines.c",
        "arm64/status.c",
        "arm64/topology_probe.c",
    )
    osfmk = sources / "osfmk"
    text = log.read_text(errors="replace")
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
    extra = {}
    if stage in ("entry", "kernel"):
        from entry_link import selection

        extra["entry_objects"] = {
            str(p): inventory[str(p)]["sha256"]
            for p in selection()
            if str(p) in inventory
        }
        extra["kernel_noctf_output_present"] = any(
            (xnu / f"{prefix}.development.bcm2837.unstripped.noctf").is_file()
            for prefix in ("kernel", "mach")
        )
    if stage == "runtime":
        extra["runtime_objects"] = {
            path: obj["sha256"] for path, obj in inventory.items()
        }
    if stage == "kernel":
        from macos_target import EXPECTED, PATCH

        current = {name: sha(sources / name) for name in EXPECTED}
        generated = (
            xnu / "bsd/bsd.syscalls.master",
            xnu / "bsd/sys/bsd.syscalls.master",
            xnu.parent / "EXPORT_HDRS/bsd/sys/sysproto.h",
        )
        extra["macos_target"] = {
            "expected_patch_sha256": PATCH,
            "generated_bytes": {
                str(p.relative_to(xnu.parent)): p.stat().st_size
                if p.is_file()
                else None
                for p in generated
            },
            "syscall_generation_failed": "syscalls.master: Permission denied" in text,
            "sources": current,
            "matches_adapted_sources": current == EXPECTED,
            "objects": {
                name: obj
                for name, obj in inventory.items()
                if Path(name).name
                in ("vm_compressor.o", "vm_compressor_backing_store.o", "kern_mman.o")
            },
        }
    if stage in ("kernel", "network"):
        extra["header_adapter"] = {
            "patch_sha256": sha(
                work / "core/patches/xnu-12377/public-entitlements-header.patch"
            ),
            "sources": {
                name: sha(sources / name)
                for name in (
                    "EXTERNAL_HEADERS/CoreEntitlements/CoreEntitlements.h",
                    "bsd/net/necp_client.c",
                    "bsd/kern/kern_exec.c",
                )
            },
            "objects": {
                path: obj
                for path, obj in inventory.items()
                if path
                in (
                    "bsd/DEVELOPMENT/necp_client.o",
                    "bsd/DEVELOPMENT/kern_exec.o",
                )
            },
        }
    return {
        **extra,
        "inputs_lock_sha256": sha(LOCK),
        "archives_verified": len(list(inputs())),
        "target": "DEVELOPMENT_ARM64_BCM2837",
        "stock_clang_baseline": baseline,
        "osfmk_only": machine,
        "stage": stage or "build",
        "exit_code": exit_code,
        "board_headers": {
            name: sha(sources / "pexpert/pexpert/arm64" / name)
            for name in ("BCM2837.h", "board_config.h")
        },
        "osfmk_sources": {
            name: sha(osfmk / name) for name in checks if (osfmk / name).is_file()
        },
        "compiler_error_count": sum(is_error(line) for line in text.splitlines()),
        "custom_clang_feature_probe": status,
        "four_argument_qualifier_probe": qualifier,
        "custom_compiler_version": subprocess.check_output(
            [clang, "--version"], text=True
        ).splitlines()[0]
        if clang.is_file()
        else None,
        "cached_qualifier_patch_sha256": QUALIFIER_SHA
        if (work / "qualifier.patch").is_file()
        and sha(work / "qualifier.patch") == QUALIFIER_SHA
        else None,
        "patched_compiler_objects": traits,
        "sdk_header_files": sum(p.is_file() for p in (work / "sdk").rglob("*.h")),
        "kernel_libraries": libs,
        "kernel_object_count": len(inventory),
        "objects_by_component": {
            key: sum(p.startswith(key + "/") for p in inventory)
            for key in sorted({p.split("/")[0] for p in inventory})
        },
        "arm64e_object_count": sum(x["subtype"] == 2 for x in inventory.values()),
        "pexpert_dependencies": {
            p: o
            for p, o in inventory.items()
            if p
            in ("pexpert/DEVELOPMENT/bootargs.o", "pexpert/DEVELOPMENT/device_tree.o")
        },
        "bsd_dependencies": {
            p: o
            for p, o in inventory.items()
            if p in ("bsd/DEVELOPMENT/memchr.o", "bsd/DEVELOPMENT/strsep.o")
        },
        "machine_checks": {
            p: o
            for p, o in inventory.items()
            if p
            in (
                "osfmk/DEVELOPMENT/sleh.o",
                "osfmk/DEVELOPMENT/status.o",
                "osfmk/DEVELOPMENT/topology_probe.o",
                "osfmk/DEVELOPMENT/machine_routines.o",
                "osfmk/DEVELOPMENT/machine_routines_common.o",
            )
        },
        "diagnostics": diagnostics(text),
        "kernel_link_output_present": any(
            (xnu / f"{prefix}.development.bcm2837.unstripped").is_file()
            for prefix in ("kernel", "mach")
        ),
        "kernel_boot_verified": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--baseline", action="store_true")
    mode.add_argument("--machine", action="store_true")
    mode.add_argument(
        "--combined", dest="stage", action="store_const", const="combined"
    )
    mode.add_argument(
        "--components", dest="stage", action="store_const", const="components"
    )
    for name in ("tablet", "thread-state", "entry", "kernel", "network", "runtime"):
        mode.add_argument("--" + name, dest="stage", action="store_const", const=name)
    p.add_argument(
        "--exit-code", type=int, help="record make status if the build finished"
    )
    p.add_argument("--log", type=Path, required=True)
    args = p.parse_args()
    print(
        json.dumps(
            inspect(
                args.work,
                args.log,
                args.baseline,
                args.machine,
                args.stage,
                args.exit_code,
            ),
            indent=2,
        )
    )
