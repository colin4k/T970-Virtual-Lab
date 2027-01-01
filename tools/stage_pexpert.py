"""Validate the compiled objects and prepare a private lab-only ESP."""

import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from pack_pexpert import pack


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*cmd, data=None):
    return subprocess.check_output(cmd, input=data, text=True).strip()


def subtype(obj):
    with obj.open("rb") as f:
        header = f.read(16)
    magic, cpu, sub, kind = struct.unpack("<4I", header)
    if (magic, cpu, kind) != (0xFEEDFACF, 0x100000C, 1):
        raise ValueError("expected ARM64 Mach-O object")
    return sub & 0xFFFFFF


def stage(work, rev):
    out = work.parent
    current = (out / "current").read_text().strip()
    if not re.fullmatch(r"build\.[A-Za-z0-9]+", current):
        raise ValueError("bad EFI bundle pointer")
    bundle = out / current
    esp = work / "esp"
    shutil.copytree(bundle / "esp", esp, symlinks=True)

    def manifest():
        if any(p.is_symlink() for p in esp.rglob("*")):
            raise ValueError("unexpected ESP symlink")
        return {
            str(p.relative_to(esp)): digest(p)
            for p in sorted(esp.rglob("*"))
            if p.is_file()
        }

    if manifest() != json.loads((bundle / "manifest.json").read_text()):
        raise ValueError("rebuild the handoff bundle")
    src = work / "xnu/pexpert/gen"
    report = {
        "xnu_revision": rev,
        "components": {},
        "compiler": run("clang", "--version").splitlines()[0],
        "linker": run("ld64.lld", "--version").splitlines()[0],
        "guest_arch": "arm64",
        "full_kernel": False,
    }
    for name in ["bootargs", "device_tree"]:
        objects = {
            arch: subtype(work / f"{arch}-{name}.o") for arch in ["arm64", "arm64e"]
        }
        if objects != {"arm64": 0, "arm64e": 2}:
            raise ValueError(f"unexpected object type for {name}")
        report["components"][name] = {
            "source_sha256": digest(src / (name + ".c")),
            "object_subtypes": objects,
        }
    symbols = {
        line.split()[-1]
        for line in run("llvm-nm", str(work / "lab")).splitlines()
        if line.strip()
    }
    must = {
        "_PE_parse_boot_argn",
        "_SecureDTInit",
        "_SecureDTLookupEntry",
        "_SecureDTGetProperty",
        "_lab_start",
    }
    if not must <= symbols:
        raise ValueError("missing linked parser functions")
    report["linked_symbols"] = sorted(must)
    report["compiler_has_xnu_type_summary"] = (
        run(
            "clang",
            "-target",
            "arm64e-apple-macos26.0",
            "-E",
            "-P",
            "-",
            data="#if __has_builtin(__builtin_xnu_type_summary)\nYES\n#else\nNO\n#endif\n",
        )
        == "YES"
    )
    payload = esp / "EFI/UniXNU/Payloads/kernel.macho"
    payload.write_bytes(pack((work / "lab").read_bytes()))
    cfg = payload.parent.parent / "unixnu.toml"
    text = cfg.read_text()
    if text.count("darwinboot.fixture=1") != 1:
        raise ValueError("unexpected fixture boot arguments")
    cfg.write_text(text.replace("darwinboot.fixture=1", "t970lab=970"))
    report["image_sha256"] = digest(payload)
    for name, content in [("manifest", manifest()), ("build-info", report)]:
        (work / (name + ".json")).write_text(json.dumps(content, indent=2) + "\n")
    tmp = work / "pe-current"
    tmp.write_text(work.name + "\n")
    tmp.replace(out / "pe-current")
    print("Ready: python3 lab.py pexpert --case all")


if __name__ == "__main__":
    stage(Path(sys.argv[1]).resolve(), sys.argv[2])
