"""Bounded, read-only QEMU runs for the DarwinBoot synthetic handoff test."""

import hashlib
import json
import os
import re
import selectors
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from boards import validate_payload, vm_command, vm_tools
from inventory import HERE, require

CASES = ("tablet-window", "validation", "bad-adt")
APP = "UNIXNU: UniXNU "
LOADER = "DARWINBOOT: loader v2 installed EL1"
CHECK = "DARWINBOOT-VALIDATION: 33 rejected requests; firmware retained PASS"
VIDEO = (
    "DARWINBOOT-VIDEO-VALIDATION: 8 malformed/unsupported GOP field sets refused PASS"
)
ENTRY = "UNIXNU: boot: entry 'synthetic'"
REFUSED = "DARWINBOOT: boot refused: Compromised Data; firmware retained"
BACK = "UNIXNU: menu: entry 0 returned Compromised Data"
EXIT = "DARWINBOOT: inputs validated; exiting boot services"
PASS = "DARWINBOOT-FIXTURE: boot_args, RAMDisk, TrustCache, zero-fill and MMU-off entry PASS"
FAILED = re.compile(
    r"ASSERT|\bFAIL\b|\bpanic\(|Synchronous Exception|config error:|start failed|Triple fault",
    re.IGNORECASE,
)
ANSI = re.compile(r"\x1b\[[0-9;?=]*[A-Za-z]")
CAP = 2 * 1024 * 1024


def clean(data):
    return ANSI.sub("", data.decode("utf-8", "replace")).replace("\r", "")


def verdict(log, case):
    require(case in CASES, "unknown scenario")
    steps = [APP, LOADER]
    if case == "validation":
        steps += [CHECK, VIDEO]
    steps += [ENTRY]
    reject = case == "bad-adt"
    steps += [REFUSED, BACK] if reject else ["owned=0x28000000", EXIT, PASS]
    found = []
    pos = 0
    for step in steps:
        at = log.find(step, pos)
        if at < 0:
            break
        found.append(step)
        pos = at + len(step)
    reasons = []
    if len(found) != len(steps):
        reasons.append("missing or out of order: " + steps[len(found)])
    if FAILED.search(log):
        reasons.append("firmware or fixture failure")
    if log.count(APP) != 1 or log.count(LOADER) != 1 or log.count(ENTRY) != 1:
        reasons.append("incomplete or repeated boot")
    if reject:
        if (
            EXIT in log
            or "DARWINBOOT-FIXTURE:" in log
            or "hand-off to the kernel" in log
        ):
            reasons.append("unexpected handoff after refusal")
    elif (
        "boot refused" in log[log.find(ENTRY) :] or BACK in log or log.count(PASS) != 1
    ):
        reasons.append("boot failed or ambiguous")
    return {
        "passed": not reasons,
        "observed": found,
        "errors": reasons,
        "fixture_entered": PASS in log,
        "xnu_booted": False,
    }


def collect(cmd, case, seconds):
    # The fixture parks in WFE. Terminate only our own QEMU after a terminal marker.
    data = bytearray()
    stop = "timeout"
    with subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    ) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                deadline = time.monotonic() + seconds
                while time.monotonic() < deadline:
                    if not sel.select(0.2):
                        continue
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        stop = "early-exit"
                        break
                    data.extend(chunk)
                    if len(data) > CAP:
                        stop = "log-limit"
                        break
                    tail = clean(data[-4096:])
                    if FAILED.search(tail):
                        stop = "guest-error"
                        break
                    if (BACK if case == "bad-adt" else PASS) in tail:
                        stop = "terminal-marker"
                        break
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    return clean(data), stop


def hashes(esp):
    return {
        str(p.relative_to(esp)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(esp.rglob("*"))
        if p.is_file()
    }


def run_case(case, config, efi=None, seconds=60, base=None):
    require(case in CASES and 1 <= seconds <= 300, "invalid case or timeout")
    require(config["tablet"]["owned_mib"] == 640, "unexpected tablet window")
    if base is None:
        marker = HERE / "out/current"
        require(
            marker.is_file(),
            "run bash tools/build-handoff.sh first or provide --bundle",
        )
        name = marker.read_text().strip()
        require(re.fullmatch(r"build\.[A-Za-z0-9]+", name), "invalid build marker")
        base = marker.parent / name
    source = base / "esp"
    validate_payload(source, "qemu", config)
    manifest = json.loads((base / "manifest.json").read_text())
    exe, fw = vm_tools(efi, "tcg")
    memory, cpus = (1024, 1) if case == "validation" else (6144, 4)
    with tempfile.TemporaryDirectory(prefix="t970-abi-") as tmp:
        esp = Path(tmp) / "esp"
        shutil.copytree(source, esp, symlinks=True)
        validate_payload(esp, "qemu", config)
        require(hashes(esp) == manifest, "bundle differs from local manifest")
        cfg = esp / "EFI/UniXNU/unixnu.toml"
        payload = cfg.parent / "Payloads"
        if case == "validation":
            cfg.write_text(
                cfg.read_text().replace(
                    "[[entry]]",
                    '[[driver]]\npath = "Payloads/DarwinBootValidation.efi"\n[[entry]]',
                )
            )
        if case == "bad-adt":
            shutil.copyfile(payload / "bad-adt.macho.adt", payload / "kernel.macho.adt")
        details = validate_payload(esp, "qemu", config)
        inputs = hashes(esp)
        cmd = vm_command(exe, fw, "tcg", memory, cpus, [("esp", "fat:" + str(esp))])
        log, stop = collect(cmd, case, seconds)
    result = verdict(log, case)
    if stop != "terminal-marker":
        result["passed"] = False
        result["errors"].append(stop)
    # Keep diagnostics, excluding terminal redraws and host paths.
    lines = [
        x[:280]
        for x in log.splitlines()
        if x.startswith(
            ("UEFI firmware", "UNIXNU:", "DARWINBOOT", "CurrentEL", "entry    pa")
        )
    ]
    return {
        **result,
        "case": case,
        "stop": stop,
        "memory_mib": memory,
        "cpus": cpus,
        "adt_bytes": details["adt_bytes"],
        "qemu": subprocess.check_output([exe, "--version"], text=True).splitlines()[0],
        "firmware_sha256": hashlib.sha256(fw.read_bytes()).hexdigest(),
        "inputs": {
            k: v
            for k, v in inputs.items()
            if k.endswith(
                (
                    ".EFI",
                    ".efi",
                    "kernel.macho",
                    "kernel.macho.adt",
                    "unixnu.toml",
                    "ramdisk.bin",
                )
            )
        },
        "serial_excerpt": lines,
        "serial_tail_on_failure": log[-1200:] if not result["passed"] else "",
    }
