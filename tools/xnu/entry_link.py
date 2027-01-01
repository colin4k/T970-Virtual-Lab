"""Audit real XNU entry objects with ld64. Never load a partially linked image."""

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

from bootstrap import HERE, ROOT, sha
from bsd import arm64e

TARGET = "DEVELOPMENT_ARM64_BCM2837"
REQUIRED = {
    "__start": "start.o",
    "_arm_init": "arm_init.o",
    "_arm_vm_init": "arm_vm_init.o",
    "_kernel_bootstrap": "startup.o",
    "_machine_startup": "machine_routines.o",
    "_intstack_top": "data.o",
    "_excepstack_top": "data.o",
    "_pmap_sign_user_ptr": "pmap.o",
    "_pmap_auth_user_ptr": "pmap.o",
}


def selection():
    paths = []
    for line in (HERE / "entry.list").read_text().splitlines():
        group, *units = line.split()
        if group not in {"osfmk", "bsd", "pexpert"} or not units:
            raise ValueError("unknown or empty component")
        for name in units:
            if not re.fullmatch("[a-zA-Z0-9_]+", name):
                raise ValueError("invalid unit name")
            paths.append(Path(group) / "DEVELOPMENT" / (name + ".o"))
    if len({p.name for p in paths}) != len(paths):
        raise ValueError("duplicate unit")
    return paths


def symbols(path):
    text = subprocess.check_output(["llvm-nm", "-g", "-P", path], text=True)
    defined, undefined = set(), set()
    for row in text.splitlines():
        name, kind, *_ = row.split()
        (undefined if kind == "U" else defined).add(name)
    return defined, undefined


def link(cmd):
    result = subprocess.run(cmd, capture_output=True, check=False, text=True)
    if "incompatible arm64e ABI" in result.stderr:
        raise ValueError("ld64 rejected input ABI")
    return result


def check(work, stage):
    root = work / ("ios-obj-" + stage) / TARGET
    objects = [root / p for p in selection()]
    absent = [obj.name for obj in objects if not obj.is_file()]
    if absent:
        raise ValueError("incomplete entry build, missing " + ", ".join(absent))
    ld = work / "local/CommandLineTools/usr/bin/ld"
    libs = [
        work / "libs-custom" / name for name in ("libcc_kext.a", "libfirehose_kernel.a")
    ]
    definitions = {}
    local_only = []
    refs = {}
    for obj in objects:
        if arm64e(obj, 1) != 128:
            raise ValueError(f"unexpected ARM64e ABI in {obj.name}")
        defined, refs[obj.name] = symbols(obj)
        if not defined:
            local_only.append(obj.name)
        for sym in defined:
            definitions.setdefault(sym, []).append(obj.name)
    for sym, owner in REQUIRED.items():
        if definitions.get(sym) != [owner]:
            raise ValueError(f"wrong provider for {sym}")
    command = [ld, "-arch", "arm64e", "-platform_version", "ios", "27.0", "27.0"]
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        partial = Path(tmp) / "entry.o"
        rel = link(
            [*command, "-r", "-keep_private_externs", "-S", "-o", partial, *objects]
        )
        rel.check_returncode()
        if arm64e(partial, 1) != 128:
            raise ValueError("unexpected output ABI")
        defined, undefined = symbols(partial)
        if not REQUIRED.keys() <= defined or undefined & REQUIRED.keys():
            raise ValueError("missing entry dependency in relocatable output")
        strict = link(
            [
                *command,
                "-kernel",
                "-static",
                "-pie",
                "-e",
                "__start",
                "-image_base",
                "0xfffffff007004000",
                "-pagezero_size",
                "0",
                "-o",
                Path(tmp) / "check.macho",
                *objects,
                *libs,
            ]
        )
        missing = sorted(
            set(
                re.findall(
                    r'^  "([^"]+)", referenced from:', strict.stderr, re.MULTILINE
                )
            )
        )
        if strict.returncode and (
            not missing
            or "Undefined symbols for architecture arm64e:" not in strict.stderr
        ):
            raise ValueError(
                "unexpected strict link failure, inspect the local toolchain"
            )
        if strict.returncode == 0 and missing:
            raise ValueError("inconsistent link result")
        deps = {}
        for name in ("start.o", "arm_init.o", "status.o", "machine_routines.o"):
            needs = refs[name]
            deps[name] = {
                "inputs": len(needs),
                "resolved": {
                    s: definitions[s]
                    for s in sorted(needs & defined)
                    if s in definitions
                },
                "unresolved_in_partial": sorted(needs & undefined),
                "not_retained": sorted(needs - undefined - defined),
                "missing_in_strict": sorted(needs.intersection(missing)),
            }
        return {
            "stage": stage,
            "scope": "entry subset, not full XNU",
            "inputs": {str(p.relative_to(root)): sha(p) for p in objects},
            "libraries": {p.name: sha(p) for p in libs},
            "entry_providers": REQUIRED,
            "no_external_definitions": local_only,
            "relocatable": {
                "exit_code": rel.returncode,
                "arch": "arm64e",
                "sha256": sha(partial),
                "undefined_count": len(undefined),
            },
            "dependencies": deps,
            "strict": {
                "exit_code": strict.returncode,
                "missing_count": len(missing),
                "missing": missing,
            },
            "kernel_boot_verified": False,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=ROOT / "out/xnu")
    parser.add_argument("--stage", choices=["entry", "kernel"], default="entry")
    args = parser.parse_args()
    try:
        report = check(args.work.resolve(), args.stage)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))
    # A successful -r is never grounds to report a successful executable.
    raise SystemExit(report["strict"]["exit_code"])
