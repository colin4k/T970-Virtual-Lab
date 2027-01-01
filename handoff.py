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
from cpu_features import registers
from inventory import HERE, require

CASES = ("tablet-window", "validation", "bad-adt")
PE_CASES = ("a710", "a55", "bad-arg")
BSD_CASES = ("bsd-970", "bsd-971")
PARSER_CASES = PE_CASES + BSD_CASES
NEGATIVE = ("bad-arg", "bsd-971")
PE_PASS = "PE: XNU_PEXPERT_PASS"
PE_REJECT = "PE: REJECT_ARGUMENT t970lab=971"
PE_STEPS = [
    "PE: PE_parse_boot_argn t970lab=970",
    "PE: SecureDTGetProperty window=640MiB",
    "PE: RAMDisk=16384",
    PE_PASS,
]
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


KERNEL_MARK = "XNU-OBJECTS: BSD + pexpert"


def machine_steps(mode):
    if not mode or mode in ("topology", "tablet", "smp"):
        return []
    return [
        "OSFMK: live=0000000000000000",
        "OSFMK: unspecified=0000000008000000",
        "OSFMK: extra=0000000004000000",
        "OSFMK: excluded="
        + ("ffffffffff000000" if mode == "control" else "0000000000000000"),
    ]


TOPOLOGY = [
    "OSFMK: cpus=0000000000000004 clusters=0000000000000001",
    "OSFMK: boot=0 local=0 map=0123 missing=4",
]


TABLET = [
    "OSFMK: cpus=0000000000000008 clusters=0000000000000003",
    "OSFMK: boot=0 local=0 map=00001112 masks=0f,70,80 missing=8",
]


SMP = [
    f"SMP: slot={n} affinity={n:016x} el=1 logical={n} cluster={cluster}"
    for n, cluster in enumerate("00001112")
] + ["SMP: secondaries=7 released=7"]


def verdict(log, case, kernel_objects=False, osfmk=None):
    pe = case in PARSER_CASES
    require(pe or case in CASES, "unknown scenario")
    require(not kernel_objects or case in BSD_CASES, "unsupported kernel guest")
    require(
        osfmk is None
        or (
            kernel_objects
            and osfmk in ("control", "accounting", "topology", "tablet", "smp")
        ),
        "invalid OSFMK mode",
    )
    memory = machine_steps(osfmk)
    cpus = TOPOLOGY if osfmk == "topology" and case not in NEGATIVE else []
    if osfmk in ("tablet", "smp") and case not in NEGATIVE:
        cpus = TABLET
    smp = SMP if osfmk == "smp" and case not in NEGATIVE else []
    steps = [APP, LOADER]
    if case == "validation":
        steps += [CHECK, VIDEO]
    steps += [ENTRY]
    reject = case == "bad-adt"
    if pe:
        steps += ["owned=0x28000000", EXIT]
        if kernel_objects:
            steps.append(KERNEL_MARK)
        if case in BSD_CASES:
            steps.append("BSD: memchr + strsep value=" + case[-3:])
        steps += memory + ["PE: ENTER", "PE: ISAR1="]
        steps += (
            [PE_REJECT]
            if case in NEGATIVE
            else PE_STEPS[:2] + cpus + smp + PE_STEPS[2:]
        )
    else:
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
    if log.count(KERNEL_MARK) != int(kernel_objects):
        reasons.append("unexpected kernel object marker")
    if [line for line in log.splitlines() if "OSFMK:" in line] != memory + cpus:
        reasons.append("unexpected OSFMK transcript")
    if [line for line in log.splitlines() if "SMP:" in line] != smp:
        reasons.append("unexpected SMP transcript")
    if FAILED.search(log):
        reasons.append("firmware or fixture failure")
    if log.count(APP) != 1 or log.count(LOADER) != 1 or log.count(ENTRY) != 1:
        reasons.append("incomplete or repeated boot")
    if pe:
        bsd_lines = [line for line in log.splitlines() if "BSD:" in line]
        if bsd_lines != (
            ["BSD: memchr + strsep value=" + case[-3:]] if case in BSD_CASES else []
        ):
            reasons.append("unexpected BSD marker count")
        features = registers(log)
        expected = case != "a55"
        if not features or any(
            features[k] != expected for k in ("address_reported", "generic_reported")
        ):
            reasons.append("missing or unexpected boot CPU features")
        observed_pe = [
            line
            for line in log.splitlines()
            if line.startswith("PE: ") and not line.startswith("PE: ISAR1=")
        ]
        if observed_pe != ["PE: ENTER"] + (
            [PE_REJECT] if case in NEGATIVE else PE_STEPS
        ):
            reasons.append("unexpected parser transcript")
        if "boot refused" in log or BACK in log or PASS in log or log.count(EXIT) != 1:
            reasons.append("ambiguous handoff")
    elif reject:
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
        **(
            {"boot_cpu_features": features, "parser_pass_marker": PE_PASS in log}
            if pe
            else {}
        ),
    }


def stream_failure(tail):
    # A read can split the menu's "0 failed" immediately after "fail".
    # Only that word needs a following delimiter. Final verdict uses FAILED
    # on the entire log, where EOF really is a word boundary.
    hit = FAILED.search(tail)
    return hit is not None and (hit.end() < len(tail) or hit.group().lower() != "fail")


def collect(cmd, case, seconds):
    # The fixture parks in WFE. Terminate only our own QEMU after a terminal marker.
    terminal = BACK if case == "bad-adt" else PASS
    if case in PARSER_CASES:
        terminal = PE_REJECT if case in NEGATIVE else PE_PASS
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
                    if stream_failure(tail):
                        stop = "guest-error"
                        break
                    if terminal in tail or (
                        case in PARSER_CASES and (PE_PASS in tail or PE_REJECT in tail)
                    ):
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


def run_case(case, config, efi=None, seconds=60, base=None, *, omit_cpu7=False):
    pe = case in PARSER_CASES
    require((pe or case in CASES) and 1 <= seconds <= 300, "invalid case or timeout")
    require(config["tablet"]["owned_mib"] == 640, "unexpected tablet window")
    if base is None and case in BSD_CASES:
        base = HERE / "out/xnu/bsd"
    if base is None:
        marker = HERE / ("out/pe-current" if pe else "out/current")
        require(
            marker.is_file(),
            "run bash tools/build-pexpert.sh first or provide --bundle"
            if pe
            else "run bash tools/build-handoff.sh first or provide --bundle",
        )
        name = marker.read_text().strip()
        require(
            re.fullmatch(
                r"pexpert\.[A-Za-z0-9]+" if pe else r"build\.[A-Za-z0-9]+", name
            ),
            "invalid build marker",
        )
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
        if pe:
            info = json.loads((base / "build-info.json").read_text())
            require(
                info["image_sha256"] == manifest["EFI/UniXNU/Payloads/kernel.macho"]
                and info["guest_arch"] == ("arm64e" if case in BSD_CASES else "arm64")
                and info["full_kernel"] is False,
                "unexpected parser build",
            )
            if case in BSD_CASES:
                require(
                    info.get("osfmk_mode") != "native",
                    "use lab.py native for this bundle",
                )
                with (payload / "kernel.macho").open("rb") as f:
                    header = f.read(16)
                require(
                    len(header) == 16
                    and int.from_bytes(header[8:11], "little") == 2
                    and header[12:] == bytes.fromhex("02000000")
                    and set(info["bsd_objects"]) == {"memchr.o", "strsep.o"},
                    "expected ARM64e BSD component build",
                )
            require(cfg.read_text().count("t970lab=970") == 1, "expected lab argument")
            if case in NEGATIVE:
                cfg.write_text(cfg.read_text().replace("t970lab=970", "t970lab=971"))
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
        if case in BSD_CASES and info.get("osfmk_mode") in ("tablet", "smp"):
            memory, cpus = config["tablet"]["dram_span_mib"], 8
        if omit_cpu7:
            require(
                case == "bsd-970" and info.get("osfmk_mode") == "smp",
                "requires SMP positive fixture",
            )
            cpus = 7
        cmd = vm_command(exe, fw, "tcg", memory, cpus, [("esp", "fat:" + str(esp))])
        if case == "a55":
            cmd[cmd.index("-cpu") + 1] = "cortex-a55"
        log, stop = collect(cmd, case, seconds)
    kernel_objects = case in BSD_CASES and "pexpert_objects" in info
    if kernel_objects:
        require(
            set(info["pexpert_objects"]) == {"bootargs.o", "device_tree.o"},
            "missing XNU parser object",
        )
    mode = info.get("osfmk_mode") if kernel_objects else None
    if mode is not None:
        names = {"machine_routines_common.o"}
        if mode in ("topology", "tablet", "smp"):
            names = {"topology_probe.o"}
        require(set(info.get("osfmk_objects", {})) == names, "unexpected OSFMK objects")
    result = verdict(log, case, kernel_objects, mode)
    if mode:
        result["accounting_wrap_observed"] = (
            "OSFMK: excluded=ffffffffff000000" in log.splitlines()
        )
        result["topology_verified"] = (
            mode in ("topology", "tablet", "smp")
            and case not in NEGATIVE
            and result["passed"]
            and stop == "terminal-marker"
        )
    if mode == "smp":
        result["smp_verified"] = result["topology_verified"] and all(
            line in log.splitlines() for line in SMP
        )
    if stop != "terminal-marker":
        result["passed"] = False
        result["errors"].append(stop)
    # Keep diagnostics, excluding terminal redraws and host paths.
    lines = [
        x[:280]
        for x in log.splitlines()
        if x.startswith(
            (
                "XNU-OBJECTS:",
                "OSFMK:",
                "SMP:",
                "BSD:",
                "PE:",
                "UEFI firmware",
                "UNIXNU:",
                "DARWINBOOT",
                "CurrentEL",
                "entry    pa",
            )
        )
    ]
    return {
        **result,
        "case": case,
        **({"build": info, "cpu": cmd[cmd.index("-cpu") + 1]} if pe else {}),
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
