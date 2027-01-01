"""Use real UniXNU board.toml inputs, without executing code from their repositories."""

import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib
from pathlib import Path

from inventory import HERE, require
from model import projection


def read_board(path):
    b = path.read_bytes()
    doc = tomllib.loads(b.decode())
    p, ipsw = doc["payload"], doc["ipsw"]
    cpu_regs = p["adt"].get("cpu_regs")
    return {
        "board": doc["board"]["name"],
        "soc": doc["board"]["soc"],
        "defconfig": doc["kernel"]["defconfig"],
        "version": ipsw["version"],
        "build": ipsw["build"],
        "esp_mib": p["size_mib"],
        "loader": p["loader"],
        "dram_span_mib": int(p["dram_size"], 0) >> 20,
        "owned_mib": int(p["adt"]["owned_memory_size"], 0) >> 20,
        "cpu_regs": cpu_regs,
        "board_sha256": hashlib.sha256(b).hexdigest(),
    }


def boards(tablet=None, qemu=None):
    pinned = json.loads((HERE / "profiles/boards.json").read_text())
    data = dict(pinned)
    for k, path in [("tablet", tablet), ("qemu", qemu)]:
        if path:
            data[k] = read_board(path / "board.toml")
    t, q = data["tablet"], data["qemu"]
    require(
        (t["board"], t["soc"], t["loader"]) == ("gts7xlwifi", "SM8250", "firmware"),
        "wrong tablet board",
    )
    require((q["board"], q["loader"]) == ("qemu", "driver"), "wrong QEMU loader")
    require(
        q["cpu_regs"] == "0,1,2,3" and q["dram_span_mib"] == 6144,
        "QEMU profile has changed, review first",
    )
    return dict(
        **data,
        matches_pins=data == pinned,
        same_source_build=(t["version"], t["build"]) == (q["version"], q["build"]),
        interchangeable=False,
    )


def check_pe(path):
    require(path.is_file() and path.stat().st_size >= 128, "missing EFI image")
    with path.open("rb") as f:
        h = f.read(64)
        require(h[:2] == b"MZ", "bad EFI DOS header")
        f.seek(struct.unpack_from("<I", h, 60)[0])
        pe = f.read(96)
        require(
            len(pe) == 96
            and pe[:6] == b"PE\0\0\x64\xaa"
            and pe[24:26] == b"\x0b\x02"
            and pe[92:94] in (b"\x0a\0", b"\x0b\0", b"\x0c\0"),
            "expected AArch64 PE32+ EFI",
        )


def validate_payload(path, target, config):
    """Validate the layout of an already assembled UniXNU ESP, without running its code."""
    require(path.is_dir() and not path.is_symlink(), "expected ESP directory")
    total = 0
    for f in path.rglob("*"):
        require(
            not f.is_symlink() and (f.is_file() or f.is_dir()),
            "not an ordinary ESP entry",
        )
        if f.is_file():
            total += f.stat().st_size
    require(total <= config[target]["esp_mib"] << 20, "payload exceeds configured ESP")
    root = path / "EFI/UniXNU"
    cfg = root / "unixnu.toml"
    require(
        cfg.is_file() and cfg.stat().st_size <= 1 << 20, "missing or large unixnu.toml"
    )
    doc = tomllib.loads(cfg.read_text())
    if target == "qemu":
        check_pe(path / "EFI/BOOT/BOOTAA64.EFI")
        require(
            any(
                d.get("path") == "Payloads/DarwinBoot.efi"
                for d in doc.get("driver", [])
            ),
            "QEMU must load DarwinBoot as a driver",
        )
        check_pe(root / "Payloads/DarwinBoot.efi")
        folder = root / "Payloads"
    else:
        folder = root / "Payloads/gts7xlwifi"
    kernel = folder / "kernel.macho"
    adt = folder / "kernel.macho.adt"
    require(
        kernel.is_file()
        and kernel.stat().st_size >= 32
        and adt.is_file()
        and adt.stat().st_size >= 8,
        "missing or short kernel/ADT",
    )
    with kernel.open("rb") as f:
        require(
            f.read(8) == bytes.fromhex("cffaedfe0c000001"), "expected thin arm64 Mach-O"
        )
    return {
        "target": target,
        "bytes": total,
        "layout_only": True,
        "adt_bytes": adt.stat().st_size,
    }


def vm_tools(efi, accel):
    exe = shutil.which("qemu-system-aarch64")
    require(exe, "install qemu-system-aarch64")
    require(
        accel == "tcg"
        or (platform.system() == "Darwin" and platform.machine() == "arm64"),
        "HVF requires Apple Silicon",
    )
    fw = Path(
        efi
        or os.getenv("T970_EFI")
        or Path(exe).resolve().parents[1] / "share/qemu/edk2-aarch64-code.fd"
    )
    require(
        fw.is_file() and "," not in str(fw),
        "specify EDK II AArch64 firmware with --efi",
    )
    require("," not in str(fw.resolve()), "invalid firmware path")
    return exe, fw


def vm_command(exe, fw, accel, memory, cpus, drives):
    require(all("," not in path for _, path in drives), "invalid QEMU drive path")
    cmd = [
        exe,
        "-M",
        "virt,virtualization=off,secure=off,gic-version=3",
        "-cpu",
        "cortex-a710" if accel == "tcg" else "host",
        "-accel",
        accel,
        "-m",
        str(memory),
        "-smp",
        str(cpus),
        "-nodefaults",
        "-nic",
        "none",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-monitor",
        "none",
        "-no-reboot",
    ]
    if fw.stat().st_size == 64 << 20:
        cmd += ["-drive", f"if=pflash,format=raw,readonly=on,file={fw.resolve()}"]
    else:
        cmd += ["-bios", str(fw.resolve())]
    for key, file in drives:
        cmd += [
            "-drive",
            f"if=none,id={key},format=raw,readonly=on,file={file}",
            "-device",
            "virtio-blk-pci,drive=" + key,
        ]
    return cmd


def smoke(layout, config, heads=None, corrupt=False, efi=None, accel="tcg"):
    exe, fw = vm_tools(efi, accel)
    q = config["qemu"]
    probe = HERE / "guest/BOOTAA64.EFI"
    check_pe(probe)
    with tempfile.TemporaryDirectory(prefix="t970-") as tmp:
        require("," not in tmp, "invalid temporary path")
        esp = Path(tmp) / "esp"
        boot = esp / "EFI/BOOT"
        boot.mkdir(parents=True)
        shutil.copyfile(probe, boot / probe.name)
        disk = Path(tmp) / "lab.raw"
        projection(disk, layout["rows"], heads, corrupt)
        cmd = vm_command(
            exe,
            fw,
            accel,
            q["dram_span_mib"],
            len(q["cpu_regs"].split(",")),
            [("esp", "fat:" + str(esp)), ("lab", str(disk))],
        )
        result = subprocess.run(
            cmd,
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=90,
        )
        log = re.sub(
            r"\x1b\[[0-9;=]*[A-Za-z]", "", result.stdout.decode(errors="replace")
        )
        markers = [line for line in log.splitlines() if line.startswith("T970:")]
        expected = (
            "PROBE_FAILED"
            if corrupt
            else ("AP_HEADERS_OK" if heads is not None else "FIXTURE_OK")
        )
        require(
            result.returncode == 0
            and markers == ["T970:UEFI_ENTRY", "T970:" + expected],
            "UEFI failed: " + log[-900:],
        )
        return {
            "accel": accel,
            "cpus": 4,
            "memory_mib": q["dram_span_mib"],
            "markers": markers,
            "negative_control": corrupt,
            "exit_code": result.returncode,
            "serial": log,
            "qemu": subprocess.check_output([exe, "--version"], text=True).splitlines()[
                0
            ],
            "firmware_sha256": hashlib.sha256(fw.read_bytes()).hexdigest(),
            "probe_sha256": hashlib.sha256(probe.read_bytes()).hexdigest(),
            "xnu_booted": False,
        }
