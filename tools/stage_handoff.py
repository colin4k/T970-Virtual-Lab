"""Stage a synthetic ARM64 payload. Never change the driver or its production build."""

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path


def replace_once(text, before, after):
    if text.count(before) != 1:
        raise ValueError("unexpected upstream test generator, please review " + before)
    return text.replace(before, after)


def stage(work):
    repo = Path(__file__).resolve().parents[1]
    target = json.loads((repo / "profiles/boards.json").read_text())["tablet"]
    if target["owned_mib"] != 640:
        raise ValueError("unknown tablet window")
    # Work on a disposable copy of the tests only, retain upstream SPDX headers.
    src = work / "driver/Test"
    gen = work / "fixture-src"
    gen.mkdir()
    kernel = replace_once(
        (src / "Kernel.S").read_text(), "cmp x10, #0x2000", "cmp x10, #0x4000"
    )
    (gen / "Kernel.S").write_text(kernel)
    fixture = replace_once(
        (src / "make-fixtures.py").read_text(), "0x200200000", "0x400200000"
    )
    fixture = replace_once(
        fixture,
        "choices=[0x10000000, 0x20000000]",
        "choices=[0x10000000, 0x20000000, 0x28000000]",
    )
    (gen / "make-fixtures.py").write_text(fixture)
    esp = work / "esp"
    payload = esp / "EFI/UniXNU/Payloads"
    payload.mkdir(parents=True)
    boot = esp / "EFI/BOOT"
    boot.mkdir()
    subprocess.run(
        [
            sys.executable,
            str(gen / "make-fixtures.py"),
            str(payload),
            "--memory-size",
            str(target["owned_mib"] << 20),
        ],
        check=True,
    )
    for ext in ["kernel.elf", "kernel-code.bin", "kernel.o"]:
        (payload / ext).unlink()
    base = work / "build"
    shutil.copyfile(
        base / "Build/UniXNU/DEBUG_CLANGPDB/AARCH64/UniXNU.efi", boot / "BOOTAA64.EFI"
    )
    for name in ("DarwinBoot.efi", "DarwinBootValidation.efi"):
        shutil.copyfile(
            base / "build/DarwinBoot/DEBUG_CLANGPDB/AARCH64" / name, payload / name
        )
    shutil.copyfile(repo / "tools/fixture.toml", payload.parent / "unixnu.toml")
    manifest = {
        str(p.relative_to(esp)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(esp.rglob("*"))
        if p.is_file()
    }
    (work / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    # Only switch the default once the full build and generation have succeeded.
    marker = work / "current"
    marker.write_text(work.name + "\n")
    marker.replace(work.parent / "current")
    print("Ready: python3 lab.py handoff --case all")


if __name__ == "__main__":
    stage(Path(sys.argv[1]).resolve())
