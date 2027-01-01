#!/usr/bin/env python3
"""SM-T970 virtual lab. Local files and disposable QEMU guest only."""

import argparse
import json
import subprocess
import sys
import tarfile
from pathlib import Path

from arm_start import CASES as ARM_CASES
from arm_start import run_arm
from boards import boards, smoke, validate_payload
from bootcpu_check import CASES as CPU_CASES
from clock_check import CASES as CLOCK_CASES
from cpu_features import cpuinfo
from cpuid_check import CASES as CPUID_CASES
from handoff import BSD_CASES, CASES, PE_CASES, run_case
from inventory import compare_pit, profile, require, scan
from lock_check import CASES as LOCK_CASES
from macos_audit import audit
from model import plan, replay
from native import run_native
from platform_check import CASES as PLATFORM_CASES
from running_check import CASES as RUNNING_CASES
from serial_trace import analyze
from startup_check import CASES as STARTUP_CASES
from timeout_check import CASES as TIMEOUT_CASES
from timer_check import CASES as TIMER_CASES
from wfe_check import CASES as WFE_CASES


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--layout",
        choices=["DVK5", "DWB2"],
        default="DVK5",
        help="target partition geometry",
    )
    p.add_argument(
        "--pit", type=Path, help="optional captured PIT to compare with target layout"
    )
    p.add_argument("--tablet-repo", type=Path, help="UniXNU-gts7xlwifi checkout")
    p.add_argument("--qemu-repo", type=Path, help="UniXNU-qemu checkout")
    p.add_argument(
        "--json", type=Path, help="create a new JSON report, never overwrite"
    )
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("boards", help="compare upstream boot profiles")
    esp = sub.add_parser("esp", help="inspect assembled UniXNU ESP directory")
    esp.add_argument("target", choices=["qemu", "tablet"])
    esp.add_argument("directory", type=Path)
    sim = sub.add_parser("replay", help="simulate ordered metadata writes and rollback")
    sim.add_argument(
        "--source",
        choices=["DVK5", "DWB2"],
        help="use stored metadata, no firmware included",
    )
    sim.add_argument("--fail-at", help="inject a -5 error, e.g. DTBO")
    run = sub.add_parser(
        "scan", help="measure actual Odin archives, optionally probe AP in QEMU"
    )
    for slot in ("bl", "ap", "csc"):
        run.add_argument("--" + slot, type=Path)
    run.add_argument("--uefi", action="store_true", help="test AP headers in the guest")
    run.add_argument("--fail-at")
    vm = sub.add_parser("smoke", help="run EFI probe with synthetic markers")
    for sp in (vm, run):
        sp.add_argument(
            "--negative",
            action="store_true",
            help="also verify rejection of a corrupt DTBO marker",
        )
        sp.add_argument("--efi", type=Path, help="EDK II AArch64 firmware")
        sp.add_argument("--accel", choices=["tcg", "hvf"], default="tcg")
    cpu = sub.add_parser("cpuinfo", help="inspect saved Linux CPU feature lines")
    cpu.add_argument("file", type=Path, help="saved /proc/cpuinfo or - for stdin")
    for name, cases, desc in (
        ("handoff", CASES, "run the synthetic DarwinBoot guest"),
        (
            "arm-init",
            ARM_CASES,
            "trace XNU C startup until the platform expert boundary",
        ),
        (
            "platform",
            PLATFORM_CASES,
            "trace XNU platform initialization and verify clocks",
        ),
        (
            "timeouts",
            TIMEOUT_CASES,
            "verify XNU timeout conversion and legacy precedence",
        ),
        (
            "cpuid",
            CPUID_CASES,
            "compare XNU cache discovery with virtual CPU registers",
        ),
        ("running", RUNNING_CASES, "check XNU running timers and scheduler locks"),
        ("timers", TIMER_CASES, "verify XNU long-term and boot CPU timer queues"),
        ("locks", LOCK_CASES, "verify XNU lock initialization and bootstrap return"),
        ("startup", STARTUP_CASES, "verify XNU startup sorting and tunable precedence"),
        ("clock", CLOCK_CASES, "verify XNU timebase callback and conversions"),
        ("bootcpu", CPU_CASES, "verify topology and bootstrap thread in XNU"),
        ("wfe", WFE_CASES, "verify XNU event stream registers and observe WFE returns"),
        ("native", BSD_CASES, "trace cold entry and virtual-address parser"),
        ("bsd", BSD_CASES, "run ARM64e kernel object checks"),
        ("pexpert", PE_CASES, "run standalone XNU parser tests"),
    ):
        boot = sub.add_parser(name, help=desc)
        boot.add_argument("--case", choices=(*cases, "all"), default=cases[0])
        boot.add_argument(
            "--bundle",
            type=Path,
            help="parent of bootcpu-reference/ and bootcpu-tablet/"
            if name == "bootcpu"
            else f"parent of {name}/"
            if name
            in (
                "platform",
                "wfe",
                "clock",
                "startup",
                "timeouts",
                "locks",
                "timers",
                "cpuid",
                "running",
            )
            else "parent of arm-init and arm-init-trap"
            if name == "arm-init"
            else "trusted local build folder with esp/ and manifest.json",
        )
        boot.add_argument("--seconds", type=int, default=60)
        boot.add_argument("--efi", type=Path)
    trace = sub.add_parser(
        "trace", help="classify an existing serial log, no raw text in report"
    )
    trace.add_argument("log", type=Path)
    mac = sub.add_parser(
        "audit-macos", help="check pinned macOS profile against both board repositories"
    )
    mac.add_argument("--core", required=True, type=Path)
    return p


def execute(args):
    layout = profile(args.layout)
    cfg = boards(args.tablet_repo, args.qemu_repo)
    out = {
        "version": "0.18.0",
        "command": args.command,
        "layout": args.layout,
        "entries": len(layout["rows"]),
        "source_csc_pit_sha256": layout["source_pit_sha256"],
        "boards": cfg,
        "named_esp": any(e["partition"].upper() == "ESP" for e in layout["rows"]),
        "physical_writes": False,
        "flash_authorized": False,
        "errors": [],
    }
    if args.pit:
        require(
            args.pit.is_file() and args.pit.stat().st_size <= 1 << 20,
            "expected a small PIT file",
        )
        out["captured_pit"] = compare_pit(args.pit.read_bytes(), layout)
    if args.command == "audit-macos":
        require(
            args.tablet_repo and args.qemu_repo,
            "pass --tablet-repo and --qemu-repo before audit-macos",
        )
        out["macos"] = audit(args.core, args.tablet_repo, args.qemu_repo)
        for target in out["macos"]["targets"]:
            for issue in target["issues"]:
                msg = target["board"] + ": " + issue
                out["errors"].append(msg)
                print("BLOCKED", msg)
    if args.command == "trace":
        require(
            args.log.is_file() and args.log.stat().st_size <= 16 << 20,
            "expected small log",
        )
        out["trace"] = analyze(args.log.read_bytes())
        for session in out["trace"]["sessions"]:
            print(session["state"], session["first_fault"] or "")
    if args.command == "esp":
        out["payload"] = validate_payload(args.directory, args.target, cfg)
    if args.command == "cpuinfo":
        if str(args.file) == "-":
            data = sys.stdin.buffer.read((1 << 20) + 1)
        else:
            require(args.file.is_file(), "expected saved cpuinfo or -")
            with args.file.open("rb") as f:
                data = f.read((1 << 20) + 1)
        out["cpuinfo"] = cpuinfo(data)
        print(json.dumps(out["cpuinfo"], indent=2))
    if args.command in (
        "handoff",
        "pexpert",
        "bsd",
        "native",
        "arm-init",
        "platform",
        "wfe",
        "bootcpu",
        "clock",
        "startup",
        "timeouts",
        "locks",
        "timers",
        "cpuid",
        "running",
    ):
        cases = {
            "handoff": CASES,
            "pexpert": PE_CASES,
            "bsd": BSD_CASES,
            "native": BSD_CASES,
            "arm-init": ARM_CASES,
            "platform": PLATFORM_CASES,
            "wfe": WFE_CASES,
            "bootcpu": CPU_CASES,
            "clock": CLOCK_CASES,
            "startup": STARTUP_CASES,
            "timeouts": TIMEOUT_CASES,
            "locks": LOCK_CASES,
            "timers": TIMER_CASES,
            "cpuid": CPUID_CASES,
            "running": RUNNING_CASES,
        }[args.command]
        out[args.command] = []
        for case in cases if args.case == "all" else (args.case,):
            runner = {
                "native": run_native,
                "arm-init": run_arm,
                "platform": run_arm,
                "wfe": run_arm,
                "bootcpu": run_arm,
                "clock": run_arm,
                "startup": run_arm,
                "timeouts": run_arm,
                "locks": run_arm,
                "timers": run_arm,
                "cpuid": run_arm,
                "running": run_arm,
            }.get(args.command, run_case)
            r = runner(case, cfg, args.efi, args.seconds, args.bundle)
            out[args.command].append(r)
            print(
                case,
                "PASS" if r["passed"] else "FAIL",
                r["stop"],
                *r["errors"],
                flush=True,
            )
            if r.get("accounting_wrap_observed"):
                print(
                    "  Control reproduced unsigned wrap for the excluded-memory sample."
                )
            if "running" in r:
                print(
                    "  Running timers cleared",
                    len(r["running"]["timers"]),
                    "preemption count",
                    r["running"]["preemption_count"],
                    "processor online",
                    r["cpuid"]["processor_online"],
                )
            if "cpuid" in r:
                state = r["cpuid"]
                print(
                    "  CPU",
                    state["model"],
                    "L1D/L1I/L2 bytes",
                    state["xnu_bytes"],
                    "match"
                    if state["cache_matches_registers"]
                    else "expected raw mismatch",
                )
            if "timers" in r:
                t = r["timers"]
                print(
                    "  Timer queues",
                    t["empty_queues"],
                    "scan limit and interval in ticks",
                    t["limit_ticks"],
                    t["interval_ticks"],
                )
            if "locks" in r:
                print(
                    "  Bootstrap returned, lock records",
                    r["locks"]["callbacks"],
                    "profiled mutexes",
                    r["locks"]["profiled_mutexes"],
                )
            if "timeouts" in r:
                values = r["timeouts"]
                print(
                    "  Lock (us)",
                    values["lock_us"],
                    "ticket ticks before and after",
                    values["initial_ticket_ticks"],
                    values["ticket_ticks"],
                )
            if "startup" in r:
                s = r["startup"]
                print(
                    "  Tunables",
                    s["completed_tunables"],
                    "diag",
                    s["arm_diag"],
                    "interrupt-masked-debug-mode",
                    s["interrupt_masked_debug_mode"],
                )
            if "clock" in r:
                c = r["clock"]
                print(
                    "  Hz",
                    c["timebase_hz"],
                    "ns per tick",
                    f"{c['numer']}/{c['denom']}",
                    "samples",
                    len(c["samples"]),
                )
            if "bootcpu" in r:
                state = r["bootcpu"]
                print(
                    "  CPUs",
                    state["cpu_count"],
                    "cluster masks",
                    state["masks"],
                    "current thread",
                    state["tpidr_el1"],
                )
            if "wfe" in r:
                reg = r["wfe"]
                print(
                    "  EVENTI",
                    reg["eventi"],
                    "CNTKCTL_EL1",
                    reg["cntkctl_el1"],
                    "WFE returned with EVNTEN on and off. Wake cause unverified.",
                )
            if r.get("platform_return_verified"):
                pe = r["platform"]
                print(
                    "  PE_init_platform returned. Synthetic CPU, bus and timebase (Hz):",
                    pe["cpu_hz"],
                    pe["bus_hz"],
                    pe["timebase_hz"],
                )
            elif r.get("arm_init_c_entered"):
                print(
                    "  XNU arm_init copied 1152 bytes. CPU data initialized. Stopped before platform expert."
                )
            elif r.get("mmu_verified"):
                print(
                    "  XNU assembly switched to virtual addressing. Lab parser returned. No XNU C startup."
                )
            elif r.get("smp_verified"):
                print(
                    "  All 8 QEMU CPUs reported local IDs and clusters at EL1. Seven secondaries acknowledged release."
                )
            elif r.get("topology_verified"):
                print(f"  OSFMK verified the {r['cpus']}-CPU tree on the boot CPU.")
            out["errors"].extend(r["errors"])
    heads = None
    if args.command in ("replay", "scan"):
        if args.command == "scan":
            files = {
                k.upper(): getattr(args, k)
                for k in ("bl", "ap", "csc")
                if getattr(args, k)
            }
            require(files, "specify at least one --ap, --bl or --csc")
            require(not args.uefi or "AP" in files, "UEFI probe needs --ap")
            require(
                args.uefi or not (args.negative or args.efi or args.accel != "tcg"),
                "specify --uefi",
            )
            print(
                "Reading archives, MD5, LZ4 and sparse geometry...",
                file=sys.stderr,
                flush=True,
            )
            out["archives"], images, heads = scan(files, layout)
            out["source"] = "local files"
        else:
            tag = args.source or args.layout
            images = profile(tag)["images"]
            out["source"] = tag + " metadata"
        out["image_count"] = len(images)
        out["missing_reference_files"] = [
            i["slot"] + "/" + i["name"]
            for i in layout["images"]
            if (i["slot"], i["name"]) not in {(j["slot"], j["name"]) for j in images}
        ]
        out["plan"] = plan(layout, images)
        out["errors"].extend(out["plan"]["errors"])
        if not out["errors"]:
            out["simulation"] = replay(out["plan"], args.fail_at)
    if not out["errors"] and (args.command == "smoke" or getattr(args, "uefi", False)):
        out["uefi"] = [
            smoke(layout, cfg, heads, bad, args.efi, args.accel)
            for bad in ([False, True] if args.negative else [False])
        ]
    return out


def main():
    args = parser().parse_args()
    try:
        result = execute(args)
        if args.json:
            with args.json.open("x", encoding="utf8") as f:
                json.dump(result, f, indent=2, ensure_ascii=False)
                f.write("\n")
        print(
            "T970 Virtual Lab 0.18.0 |",
            result["layout"],
            "|",
            result["entries"],
            "PIT entries",
        )
        if "plan" in result:
            print(
                result["source"],
                result["image_count"],
                "images,",
                len(result["plan"]["items"]),
                "logical targets",
            )
            for msg in result["plan"]["warnings"]:
                print("REVIEW", msg)
            print(
                "Absent from input:",
                len(result["missing_reference_files"]),
                "reference files",
            )
            for msg in result["errors"]:
                print("BLOCKED", msg)
        if "simulation" in result:
            sim = result["simulation"]
            print(
                "Last event:", sim["events"][-1], "rollback:", sim["rollback_verified"]
            )
        for run in result.get("uefi", []):
            print(
                "negative control" if run["negative_control"] else "UEFI",
                *run["markers"],
            )
        if args.command in ("boards", "esp"):
            print(json.dumps(result, indent=2))
        if args.json:
            print("Report:", args.json)
        print(
            "Offline tests only. No signature, rollback index or physical boot verification."
        )
        return 2 if result["errors"] else 0
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        AttributeError,
        tarfile.TarError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        if type(exc).__name__ != "ProbeError":
            raise
        print(f"STOP: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
