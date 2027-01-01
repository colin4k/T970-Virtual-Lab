"""Observe the XNU cold assembly entry in a disposable QEMU guest."""

import hashlib
import json
import re
import selectors
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from boards import validate_payload, vm_command, vm_tools
from handoff import BSD_CASES, CAP, clean, hashes, verdict
from inventory import HERE, require

# The pinned loader places the Mach-O header at these addresses. Verify both
# against its live report before accepting the QEMU trace.
VA = 0xFFFFFFF007004000
PA = 0x49004000
WINDOW = 640 << 20
COLD = ("__start", "_start_first_cpu", "common_start", "_set_mmu_ttb")
HIGH = (
    "_arm_init",
    "_lab_boundary",
    "_kernel_test",
    "_memchr",
    "_strsep",
    "_PE_parse_boot_argn",
)
TREE = ("_SecureDTGetProperty", "_ml_parse_cpu_topology")
WATCH = (*COLD, *HIGH, *TREE, "_lab_done", "_lab_failed", "_lab_put")
SYMBOLS = (*WATCH, "_bootstrap_pagetables", "_ExceptionVectorsBase", "_intstack_top")
FRAME = re.compile(r"^ PC=([0-9a-f]{16}) .*?^PSTATE=[^\n]*\n", re.MULTILINE | re.DOTALL)
LOADER = re.compile(
    r"DARWINBOOT: ARM64 va=(0x\w+) pa=(0x\w+) args=(0x\w+) entry=(0x\w+) owned=(0x\w+)"
)


def points(symbols):
    result = {}
    for name in WATCH:
        va = symbols[name]
        require(VA <= va < VA + WINDOW and not va % 4, "invalid probe address")
        pc = va - VA + PA if name in COLD else va
        require(pc not in result, "overlapping probe addresses")
        result[pc] = name
    return result


def decode(trace, watch, *, repeated=()):
    hits = dict.fromkeys(repeated, 0)
    calls = []
    first = {}
    text = bytearray()
    for match in FRAME.finditer(trace):
        name = watch.get(int(match[1], 16))
        require(name is not None, "unexpected QEMU PC")
        values = {
            k: int(v, 16) for k, v in re.findall(r"(X\d\d|SP)=([0-9a-f]{16})", match[0])
        }
        require(len(values) == 32, "incomplete QEMU frame")
        if name == "_lab_put":
            require(values["X00"] < 128, "invalid output byte")
            text.append(values["X00"])
        else:
            if name in hits:
                hits[name] += 1
                if hits[name] > 1:
                    first[f"{name}#{hits[name]}"] = values
            first.setdefault(name, values)
            calls.append(name)
    return calls, first, text.decode("ascii")


def verify(boot, case, symbols, calls, first, output):
    require(case in BSD_CASES, "invalid parser case")
    match = LOADER.findall(boot)
    require(len(match) == 1, "missing or repeated loader addresses")
    va, pa, args, entry, window = (int(v, 16) for v in match[0])
    require(
        (va, pa, window) == (VA, PA, WINDOW)
        and entry == pa + symbols["__start"] - va
        and pa <= args <= pa + window - 0x480,
        "unexpected loader mapping",
    )
    sequence = [*COLD, *HIGH]
    if case == "bsd-970":
        sequence.extend(TREE)
    sequence.append("_lab_done")
    require(
        list(dict.fromkeys(calls)) == sequence and calls[-1] == "_lab_done",
        "unexpected execution path",
    )
    require(
        all(calls.count(n) == 1 for n in (*COLD, *HIGH[:3], "_lab_done")),
        "repeated entry or return",
    )
    pages = symbols["_bootstrap_pagetables"] - va + pa
    stack = symbols["_intstack_top"]
    require(
        first["__start"]["X00"] == first["_start_first_cpu"]["X00"] == args,
        "wrong physical arguments",
    )
    require(first["_set_mmu_ttb"]["X00"] == pages, "wrong translation table input")
    r = first["_lab_boundary"]
    high = args - pa + va
    require(
        first["_arm_init"]["X00"] == r["X00"] == first["_kernel_test"]["X00"] == high,
        "wrong virtual arguments",
    )
    require(r["X01"] & 1 and r["X06"] == 4 and r["X02"] != 0, "MMU or EL mismatch")
    require(
        r["X03"] == pages and r["X04"] == pages + 4096 and pages % 4096 == 0,
        "unexpected TTBR pair",
    )
    require(
        r["X05"] == symbols["_ExceptionVectorsBase"]
        and r["SP"] == r["X07"] == stack
        and first["_lab_done"]["SP"] == stack,
        "vector or stack mismatch",
    )
    require(
        r["X12"] == symbols["_arm_init"] and r["X14"] == stack - 1,
        "unexpected translation inputs",
    )
    translations = {}
    for i, (name, addr) in enumerate(
        (
            ("args", high),
            ("code", r["X12"]),
            ("adt", r["X13"]),
            ("stack_write", stack - 1),
        )
    ):
        par = r[f"X{8 + i:02}"]
        page = par & 0x0000FFFFFFFFF000
        require(
            va <= addr < va + window
            and not par & 1
            and page == ((addr - va + pa) & ~4095),
            "invalid translation for " + name,
        )
        translations[name] = {
            "va": hex(addr),
            "par": hex(par),
            "pa": hex(page | (addr & 4095)),
        }
    require(
        "PE: " not in boot and "BSD: " not in boot and "OSFMK: " not in boot,
        "parser bytes on wrong channel",
    )
    parser = verdict(boot + "\n" + output, case, True, "tablet")
    require(parser["passed"], "parser failed: " + str(parser["errors"]))
    return {
        "cold_entry_verified": True,
        "mmu_verified": True,
        "topology_verified": case == "bsd-970",
        "argument_rejected": case == "bsd-971",
        "translations": translations,
        "registers": {
            name: hex(r[f"X{i:02}"])
            for i, name in enumerate(
                ("args", "sctlr", "tcr", "ttbr0", "ttbr1", "vbar", "current_el", "sp")
            )
        },
        "checkpoints": [
            {
                "name": name,
                "pc": hex(symbols[name] - (VA - PA if name in COLD else 0)),
                "hits": calls.count(name),
            }
            for name in sequence
        ],
        "parser_output": output.splitlines(),
        "loader": match[0],
    }


def observe(cmd, watch, seconds, *, inspect_stop=None, repeated=()):
    # Only log CPU state at the selected block entries. Guest output bytes
    # arrive via x0 at lab_put. Keep host memory and elapsed time bounded.
    filt = ",".join(hex(pc) + "+4" for pc in watch)
    serial, trace = bytearray(), bytearray()
    deadline = time.monotonic() + seconds
    terminal = [
        f" PC={pc:016x} ".encode()
        for pc, n in watch.items()
        if n in ("_lab_done", "_lab_failed")
    ]
    with (
        selectors.DefaultSelector() as sel,
        subprocess.Popen(
            [*cmd, "-d", "cpu,nochain", "-dfilter", filt],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc,
    ):
        try:
            sel.register(proc.stdout, selectors.EVENT_READ, serial)
            sel.register(proc.stderr, selectors.EVENT_READ, trace)
            while True:
                pending = sel.select(max(0, deadline - time.monotonic()))
                require(
                    pending and time.monotonic() < deadline, "native trace timed out"
                )
                for key, _ in pending:
                    block = key.fileobj.read1(65536)
                    require(block, "QEMU exited before boundary return")
                    key.data.extend(block)
                    require(len(trace) + len(serial) <= CAP, "trace limit exceeded")
                if (
                    any(marker in trace[-2048:] for marker in terminal)
                    and trace.endswith(b"\n")
                    and trace.splitlines()[-1].startswith(b"PSTATE=")
                ):
                    result = (
                        clean(serial),
                        *decode(
                            trace.decode("ascii", errors="replace"),
                            watch,
                            repeated=repeated,
                        ),
                    )
                    if inspect_stop is not None:
                        return inspect_stop(*result)
                    return result
        finally:
            if proc.poll() is None:
                proc.kill()


def run_native(case, config, efi=None, seconds=90, base=None):
    require(case in BSD_CASES and 1 <= seconds <= 300, "invalid native case or timeout")
    base = base or HERE / "out/xnu/osfmk-native"
    info = json.loads((base / "build-info.json").read_text())
    manifest = json.loads((base / "manifest.json").read_text())
    require(
        info["osfmk_mode"] == "native"
        and info["full_kernel"] is False
        and info["image_caps"] == 128
        and info["abi_warnings"] == 0
        and set(info["cold_objects"])
        == {"start.o", "data.o", "machine_routines_asm.o"},
        "expected a native assembly fixture",
    )
    exe, fw = vm_tools(efi, "tcg")
    with tempfile.TemporaryDirectory(prefix="t970-native-") as tmp:
        esp = Path(tmp) / "esp"
        validate_payload(base / "esp", "qemu", config)
        shutil.copytree(base / "esp", esp, symlinks=True)
        validate_payload(esp, "qemu", config)
        rel = "EFI/UniXNU/Payloads/kernel.macho"
        require(
            hashes(esp) == manifest and info["image_sha256"] == manifest[rel],
            "native bundle changed",
        )
        cfg = esp / "EFI/UniXNU/unixnu.toml"
        data = cfg.read_text()
        require(data.count("t970lab=970") == 1, "invalid native argument")
        if case == "bsd-971":
            cfg.write_text(data.replace("t970lab=970", "t970lab=971"))
        inputs = hashes(esp)
        nm = subprocess.check_output(["llvm-nm", "-n", esp / rel], text=True)
        symbols = {}
        for line in nm.splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[2] in SYMBOLS:
                require(fields[2] not in symbols, "duplicate checkpoint")
                symbols[fields[2]] = int(fields[0], 16)
        require(set(symbols) == set(SYMBOLS), "incomplete symbol table")
        memory = config["tablet"]["dram_span_mib"]
        cmd = vm_command(exe, fw, "tcg", memory, 8, [("esp", "fat:" + str(esp))])
        boot, calls, first, output = observe(cmd, points(symbols), seconds)
        evidence = verify(boot, case, symbols, calls, first, output)
    return {
        **evidence,
        "case": case,
        "passed": True,
        "errors": [],
        "stop": "lab-return",
        "build": info,
        "inputs": inputs,
        "cpus": 8,
        "memory_mib": memory,
        "xnu_booted": False,
        "arm_init_c_executed": False,
        "firmware_sha256": hashlib.sha256(fw.read_bytes()).hexdigest(),
        "qemu": subprocess.check_output([exe, "--version"], text=True).splitlines()[0],
    }
