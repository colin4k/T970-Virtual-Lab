"""Trace local XNU builds, including the optional module test kernel, in disposable QEMU RAM."""

import argparse
import hashlib
import json
import re
import secrets
import selectors
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import catalogue_trace
import lab_module
import lifecycle
import prelink_trace
import provider_trace
import running_check
from boards import boards, validate_payload, vm_command, vm_tools
from handoff import clean, hashes
from inventory import HERE, require
from native import COLD, FRAME, LOADER, PA, VA, WINDOW
from tools.xnu.topology import _prop

TARGET = "DEVELOPMENT_ARM64_BCM2837"
IMAGE = "mach.development.bcm2837.unstripped"
CASES = (
    "chained",
    "base",
    "dram",
    "seed",
    "defaults",
    "headless",
    "scaled",
    "progress",
)
POINTS = (
    *COLD,
    "_arm_init",
    "_OSRuntimeSignStructors",
    "_static_if_init",
    "_cpu_data_init",
    "_PE_init_platform",
    "_ml_parse_cpu_topology",
    "_ml_get_boot_cpu_number",
    "_thread_bootstrap",
    "_cpu_bootstrap",
    "_rtclock_early_init",
    "_kernel_startup_bootstrap",
    "_timer_call_init",
    "_cpu_init",
    "_processor_bootstrap",
    "_processor_init",
    "_running_timer_clear",
    "_sched_processor_change_mode_locked",
    "_processor_update_offline_state_locked",
    "_arm_vm_init",
    "_PE_get_random_seed",
    "_pmap_bootstrap",
    "_pmap_data_bootstrap",
    "_PE_consistent_debug_inherit",
    "_serial_init",
    "_machine_startup",
    "_kernel_bootstrap",
    "_vm_mem_bootstrap",
    "_sched_init",
    "_kernel_bootstrap_thread",
    "_PE_init_iokit",
    "_InitIOKit",
    "_register_crypto_functions",
    "_crypto_random_kmem_ctx_size",
    "_zalloc_iokit_lockdown",
    "_StartIOKitMatching",
    "_bsd_init",
    "_sleh_synchronous",
    "_panic",
)
TARGETS = (
    "_CleanPoC_DcacheRegion_Force_nopreempt_nohid",
    "_ml_device_is_prod_fused",
    "_pmap_pending_preemption",
    "_bootstrap_pagetables",
    "_ExceptionVectorsBase",
    "_intstack_top",
    "_percpu_slot_processor",
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tree(source, case):
    require(case in CASES, "unknown ADT stage")
    data = bytearray(running_check.tree(source, "running-a710"))
    require(
        data[152:196] == _prop(b"darwinboot-memory-size", struct.pack("<Q", WINDOW)),
        "wrong guest RAM window",
    )
    if case in ("base", "chained"):
        return bytes(data)
    props = [
        _prop(b"dram-base", struct.pack("<Q", PA)),
        _prop(b"dram-size", struct.pack("<Q", WINDOW)),
    ]
    if case != "dram":
        props.append(_prop(b"random-seed", secrets.token_bytes(256)))
    struct.pack_into("<I", data, 100, 2 + len(props))
    data[196:196] = b"".join(props)
    if case in ("defaults", "headless", "scaled", "progress"):
        struct.pack_into("<I", data, 4, 4)
        data += struct.pack("<II", 1, 0) + _prop(b"name", b"defaults\0")
    return bytes(data)


def identify(path, case, extra=()):
    raw = path.read_bytes()
    require(
        len(raw) >= 32
        and struct.unpack_from("<4I", raw) == (0xFEEDFACF, 0x100000C, 0x80000002, 2),
        "expected unstripped ARM64e executable",
    )

    def tool(*args):
        return subprocess.check_output([*args, path], text=True)

    require(not tool("llvm-nm", "-u").strip(), "unresolved kernel symbols")
    header = tool("llvm-objdump", "--macho", "--private-headers")
    chained = "LC_DYLD_CHAINED_FIXUPS" in header
    threaded = re.search(
        r"sectname __thread_starts\s+segname __TEXT\s+addr \w+\s+size (0x\w+)", header
    )
    require(
        chained == (case == "chained")
        and bool(threaded and int(threaded[1], 16)) != chained,
        "wrong kernel link profile",
    )
    sy = {}
    for line in tool("llvm-nm").splitlines():
        row = line.split()
        if len(row) == 3 and row[1] in "SsTt":
            if row[2] in POINTS + TARGETS + extra:
                require(row[2] not in sy, "duplicate checkpoint")
            sy[row[2]] = int(row[0], 16)
    require(
        all(k in sy for k in POINTS + TARGETS)
        and "_lab_unavailable" not in sy
        and "_lab_done" not in sy,
        "incomplete kernel symbols",
    )
    entry = re.findall(r"\bpc (0x[0-9a-f]+)", header)
    require(
        len(entry) == 1 and int(entry[0], 16) == sy["__start"], "wrong Mach-O entry"
    )
    return sy, {
        "bytes": len(raw),
        "sha256": digest(raw),
        "link_format": "chained" if chained else "threaded",
        "entry": entry[0],
        "undefined_symbols": 0,
        "build_platform": re.search(r"platform (\w+)", header)[1],
    }


def watchpoints(sy):
    watch = {sy[n] - (VA - PA if n in COLD else 0): n for n in POINTS}
    watch.update(
        {sy["_ExceptionVectorsBase"] + 128 * i: f"vector-{i}" for i in range(16)}
    )
    require(len(watch) == len(POINTS) + 16, "overlapping checkpoints")
    return watch


def attach_observer(cmd, observer=None):
    """Default-off observation hook. No observer leaves the command unchanged."""
    if observer is None:
        return list(cmd)
    return observer.attach(list(cmd))


def post_entry_deadline(now, verifying):
    """Post-entry observation budget: 75 s for verified profiles, 8 s otherwise."""
    return now + (75 if verifying else 8)


def capture(
    cmd,
    watch,
    seconds,
    *,
    through_faults=False,
    tolerant=False,
    status=None,
    after_entry_seconds=None,
    on_launch=None,
):
    filt = ",".join(hex(pc) + "+4" for pc in watch)
    info = status if status is not None else {}
    verifying = through_faults or provider_trace.ENTRY in watch.values()
    after_entry_limit = (
        (75 if verifying else 8) if after_entry_seconds is None else after_entry_seconds
    )
    started_at = time.monotonic()
    deadline = started_at + seconds
    info.update(
        {
            "mode": "normal",
            "total_limit_seconds": seconds,
            "after_entry_limit_seconds": after_entry_limit,
            "started": False,
            "stop_seen": False,
            "timed_out": False,
            "entry_timed_out": False,
            "trace_limit": False,
            "elapsed_seconds": None,
        }
    )
    if on_launch is not None:
        on_launch(
            "about-to-launch",
            {
                "total_limit_seconds": seconds,
                "after_entry_limit_seconds": after_entry_limit,
                "started": False,
            },
        )
    serial, trace = bytearray(), bytearray()
    marker = f" PC={next(k for k, v in watch.items() if v == '__start'):016x} ".encode()
    stops = tuple(
        f" PC={pc:016x} ".encode()
        for pc, name in watch.items()
        if name == "_panic"
        or (
            not through_faults
            and name.startswith("vector-")
            and "summary_cleared" not in watch.values()
        )
    )
    started = False
    with (
        subprocess.Popen(
            [*cmd, "-d", "cpu,nochain,int", "-dfilter", filt],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc,
        selectors.DefaultSelector() as sel,
    ):
        try:
            sel.register(proc.stdout, selectors.EVENT_READ, serial)
            sel.register(proc.stderr, selectors.EVENT_READ, trace)
            while time.monotonic() < deadline:
                finished = False
                for key, _ in sel.select(max(0, deadline - time.monotonic())):
                    data = key.fileobj.read1(65536)
                    if not data:
                        if tolerant:
                            info["early_exit"] = True
                            finished = True
                            break
                        require(data, "early QEMU exit")
                    key.data.extend(data)
                    if len(serial) + len(trace) > 8 << 20:
                        if tolerant:
                            info["trace_limit"] = True
                            finished = True
                            break
                        require(False, "trace limit exceeded")
                    if not started and marker in trace[-70000:]:
                        started = True
                        info["started"] = True
                        deadline = min(
                            deadline,
                            time.monotonic() + after_entry_limit,
                        )
                        if on_launch is not None:
                            on_launch(
                                "entered-kernel",
                                {
                                    "total_limit_seconds": seconds,
                                    "after_entry_limit_seconds": after_entry_limit,
                                    "started": True,
                                },
                            )
                    if (
                        verifying
                        and started
                        and key.data is trace
                        and any(pattern in trace[-70000:] for pattern in stops)
                    ):
                        info["stop_seen"] = True
                        deadline = min(deadline, time.monotonic() + 0.25)
                if finished:
                    break
            if not started:
                if tolerant:
                    info["entry_timed_out"] = True
                    info["timed_out"] = True
                else:
                    require(started, "kernel entry timed out")
            if not started:
                info["elapsed_seconds"] = round(time.monotonic() - started_at, 3)
                if on_launch is not None:
                    on_launch("finished", dict(info))
                return clean(serial), ""
            info["elapsed_seconds"] = round(time.monotonic() - started_at, 3)
            if not info["stop_seen"] and not info.get("early_exit"):
                info["timed_out"] = True
            if on_launch is not None:
                on_launch("finished", dict(info))
            return clean(serial), trace[trace.index(marker) :].decode(
                "ascii", "replace"
            )
        finally:
            if proc.poll() is None:
                proc.kill()


def read_frames(boot, trace, watch, sy):
    matches = LOADER.findall(boot)
    require(
        len(matches) == 1 and "inputs validated; exiting boot services" in boot,
        "unconfirmed handoff",
    )
    va, pa, args, entry, window = (int(x, 16) for x in matches[0])
    require(
        (va, pa, entry, window) == (VA, PA, sy["__start"] - VA + PA, WINDOW)
        and PA <= args <= PA + WINDOW - 0x480,
        "wrong kernel mapping",
    )
    rows = []
    for m in FRAME.finditer(trace):
        pc = int(m[1], 16)
        require(pc in watch, "unexpected trace point")
        regs = {
            k: int(v, 16) for k, v in re.findall(r"(X\d\d|SP)=([0-9a-f]{16})", m[0])
        }
        require(len(regs) == 32, "incomplete CPU frame")
        rows.append((watch[pc], regs, m.start()))
    return rows, args


def analyze(boot, trace, watch, sy, image, *, module_points=None):
    rows, args = read_frames(boot, trace, watch, sy)
    if module_points and "adjust" in module_points:
        rows = lab_module.classify_summary(rows, trace, sy)
    names = [name for name, _, _ in rows]
    is_fileset = len(image) >= 16 and struct.unpack_from("<I", image, 12)[0] == 12
    if is_fileset:
        require(
            names[:7]
            == [*POINTS[:5], "_PE_set_kc_header", "_OSRuntimeSignStructorsInFileset"],
            "unexpected fileset entry " + str(names[:9]),
        )
        require(
            rows[5][1]["X01"] == VA and rows[5][1]["X02"] == 0,
            "unexpected primary header or slide",
        )
    else:
        require(names[:6] == list(POINTS[:6]), "failed cold entry sequence")
    require(
        rows[0][1]["X00"] == rows[1][1]["X00"] == args
        and rows[3][1]["X00"] == sy["_bootstrap_pagetables"] - VA + PA
        and rows[4][1]["X00"] == args - PA + VA
        and rows[4][1]["SP"] == sy["_intstack_top"]
        and rows[6 if is_fileset else 5][1]["X00"] == VA,
        "invalid physical/virtual handoff",
    )
    first_stop = next(
        (i for i, n in enumerate(names) if n == "_panic" or n.startswith("vector-")),
        len(names),
    )
    progress = rows[:first_stop]
    stop = {"kind": "observation-limit"}
    if first_stop < len(names):
        name, regs, pos = rows[first_stop]
        if name == "_panic":
            offset = regs["X00"] - VA
            require(0 <= offset < min(len(image), 0x18C000), "unmapped panic format")
            # Classify a fixed, read-only format string. Do not persist guest buffers.
            fmt = image[offset : offset + 192].split(b"\0")[0]
            labels = {
                b"Unable to find 'dram-base'": "missing-dram-base",
                b"no random seed": "missing-seed",
                b"image4 interface not available": "image4-unavailable",
                b"amfi interface not available": "amfi-unavailable",
                b"FIPS Kernel POST Failed": "post-failed",
                b"source corecrypto initialization failed": "provider-failed",
                b"(start: %llu, end: %llu)": "timeout",
            }
            stop = {
                "kind": "panic",
                "reason": next((v for k, v in labels.items() if k in fmt), "other"),
                "format_va": hex(regs["X00"]),
            }
        else:
            fault = trace[rows[first_stop - 1][2] : pos].rsplit("Taking exception ", 1)[
                -1
            ]
            pc = re.search(r"with ELR (0x[0-9a-f]+)", fault)
            esr = re.search(r"with ESR 0x[0-9a-f]+/(0x[0-9a-f]+)", fault)
            require(pc and esr, "missing fault record")
            elr = int(pc[1], 16)
            closest = max(
                ((v, k) for k, v in sy.items() if VA <= v <= elr), default=None
            )
            stop = {"kind": "exception", "vector": name, "elr": hex(elr), "esr": esr[1]}
            far = re.search(r"with FAR (0x[0-9a-f]+)", fault)
            if far:
                stop["far"] = far[1]
            if closest:
                stop.update(nearest_symbol=closest[1], offset=hex(elr - closest[0]))
            if far and closest == (elr - 0x40, "_static_if_init"):
                # First vector frame precedes the handler. Keep only the table
                # position and checks required by the standalone diagnostic.
                stop["static_if_frame"] = {
                    "slot": hex(regs["X08"] + 8),
                    "table_start": hex(regs["X09"]),
                    "base_plus_8_is_far": regs["X10"] + 8 == int(far[1], 16),
                    "low_flags": regs["X11"] if regs["X11"] < 4 else None,
                }
    path = names[:first_stop]
    ids = []
    if "_processor_init" in path:
        index = path.index("_processor_init")
        proc = sy["_percpu_slot_processor"]
        require(
            rows[index][1]["X00"] == proc and rows[index][1]["X01"] == 0,
            "wrong boot processor",
        )
        for n, r, _ in progress[index + 1 :]:
            if n == "_sched_processor_change_mode_locked":
                require(
                    ids == [0, 1, 2, 3]
                    and (r["X00"], r["X01"], r["X02"]) == (proc, 0, 1),
                    "unexpected boot processor mode",
                )
                break
            if n == "_running_timer_clear":
                require(r["X00"] == proc, "wrong timer owner")
                ids.append(r["X01"])
    return {
        **(
            {"provider": provider_trace.summarize(progress, sy)}
            if provider_trace.ENTRY in watch.values()
            else {}
        ),
        **(
            {
                "vnguard_registrations": sum(
                    n == "mac_policy_register" and r["X00"] == sy["_vng_policy_conf"]
                    for n, r, _ in progress
                )
            }
            if "mac_policy_register" in watch.values()
            else {}
        ),
        "path": path,
        **(
            {"catalogue": catalogue_trace.summarize(progress)}
            if "catalogue_sample" in watch.values()
            else {}
        ),
        **({"prelink": prelink_trace.summarize(progress, watch)} if is_fileset else {}),
        **(
            {"probe": lab_module.summarize(progress, watch, module_points)}
            if module_points
            else {}
        ),
        "stop": stop,
        "boot_timer_indices": ids,
        "processor_init_calls": path.count("_processor_init"),
        "arm_vm_init_entered": "_arm_vm_init" in path,
        "kernel_bootstrap_entered": "_kernel_bootstrap" in path,
        "iokit_entry": "_PE_init_iokit" in path,
        "matching_entry": "_StartIOKitMatching" in path,
        "bsd_entry": "_bsd_init" in path,
        "boot_complete_verified": False,
    }


EXTENSIONS = {
    "__ZN12KLDBootstrap21readStartupExtensionsEv": "readStartupExtensions",
    "__ZN12KLDBootstrap20readBooterExtensionsEv": "readBooterExtensions",
    "__ZN12KLDBootstrap23readPrelinkedExtensionsEP14mach_header_647kc_kind": "readPrelinkedExtensions",
    "__ZN12KLDBootstrap24loadKernelComponentKextsEv": "loadKernelComponentKexts",
    "__ZN12KLDBootstrap28loadKernelExternalComponentsEv": "loadKernelExternalComponents",
    "__ZN12KLDBootstrap24readBuiltinPersonalitiesEv": "readBuiltinPersonalities",
    "_ConfigureIOKit": "ConfigureIOKit",
    "__ZN12KLDBootstrap22loadSecurityExtensionsEv": "loadSecurityExtensions",
    "__ZN6OSKext4loadEhhP7OSArray": "OSKext::load",
    "__ZN6OSKext5startEb": "OSKext::start",
    "_vnguard_policy_init": "vnguard_policy_init",
    "_mac_policy_register": "mac_policy_register",
    "_amfi_core_entitlements_register": "amfi_core_entitlements_register",
}


def extend_loader(sy, watch):
    require("_vng_policy_conf" in sy, "missing policy identity")
    for symbol, name in EXTENSIONS.items():
        require(
            symbol in sy and sy[symbol] not in watch,
            "missing or overlapping loader checkpoint",
        )
        watch[sy[symbol]] = name


def experiment(
    work,
    case,
    kernel=None,
    seconds=150,
    *,
    provider=False,
    extensions=False,
    fileset=None,
    chained_control=False,
    codeless=False,
    probe_link=None,
    probe_mode="ready",
    catalogue=None,
):
    require(
        not codeless or (fileset is not None and extensions),
        "codeless requires a traced fileset",
    )
    require(
        probe_link is None or (extensions and fileset is not None and not codeless),
        "need extension trace and reader for probe",
    )
    require(
        probe_mode == "ready" or probe_link is not None, "probe mode without fixture"
    )
    require(
        catalogue is None
        or (catalogue in catalogue_trace.PROFILES and probe_mode in lifecycle.MODES),
        "catalogue requires lifecycle",
    )
    provider = provider or extensions
    require(case in CASES and 10 <= seconds <= 300, "invalid linked kernel profile")
    image = kernel or work / "ios-obj-kernel" / TARGET / IMAGE
    require(
        not provider or case == "scaled", "use scaled profile for provider verification"
    )
    if fileset is not None or chained_control:
        require(
            case == "scaled"
            and kernel is not None
            and not (fileset is not None and chained_control),
            "use a scaled member or a standalone comparison",
        )
    extra = provider_trace.REQUIRED if provider else ()
    sy, info = identify(
        image,
        "chained" if fileset is not None or chained_control else case,
        extra + ((*EXTENSIONS, "_vng_policy_conf") if extensions else ()),
    )
    watch = watchpoints(sy)
    if fileset is not None:
        from lab_fileset import assemble

        member_info = info
        source = image.read_bytes()
        require(digest(source) == member_info["sha256"], "member changed")
        obj = source_obj = None
        if probe_link is not None:
            from tools.xnu.fetch_kc import pinned

            link = json.loads(probe_link.read_text())
            require(
                link["chained_sha256"] == member_info["sha256"]
                and link["member_offset"] == 16384
                and link["threaded_relink_identical"]
                and link["undefined_symbols"] == 0,
                "probe build mismatch",
            )
            require(
                ("attempts" in link)
                == (probe_mode in lifecycle.MODES)
                == ("_lab_state_snapshot" in sy),
                "lifecycle build mismatch",
            )
            require(
                (catalogue is not None)
                == (link.get("catalogue") is True)
                == ("_lab_catalogue_snapshot" in sy),
                "catalogue build mismatch",
            )
            if probe_mode in lifecycle.MODES:
                idx = lifecycle.MODES.index(probe_mode)
                obj = pinned(image.with_name(probe_mode + ".o"), link["attempts"][idx])
                source_obj = pinned(image.with_name("source.o"), link["source_sha256"])
            else:
                obj = pinned(image.with_name("probe.o"), link["probe_sha256"])
                require(
                    ("sources" in link) == (probe_mode in lab_module.DUO),
                    "probe mode and build mismatch",
                )
                if probe_mode in lab_module.DUO:
                    variant = "reject" if probe_mode == "reject" else "source"
                    source_obj = pinned(
                        image.with_name(variant + ".o"), link["sources"][variant]
                    )
        binary, layout = assemble(
            fileset,
            source,
            codeless=codeless,
            module=obj,
            mode=probe_mode,
            source_obj=source_obj,
            catalogue=catalogue,
        )
        info = {
            **member_info,
            "link_format": "fileset",
            "sha256": layout["sha256"],
            "bytes": len(binary),
            "member_sha256": member_info["sha256"],
        }
        for symbol in ("_PE_set_kc_header", "_OSRuntimeSignStructorsInFileset"):
            require(
                symbol in sy and sy[symbol] not in watch, "missing fileset checkpoint"
            )
            watch[sy[symbol]] = symbol
    if fileset is None:
        binary = image.read_bytes()
    require(digest(binary) == info["sha256"], "kernel changed")
    if fileset is not None:
        prelink_trace.extend(binary, sy, watch)
        if catalogue is not None:
            catalogue_trace.extend(sy, watch)
        if probe_link is not None:
            lab_module.extend(binary, sy, watch, layout["points"])
    if provider:
        provider_trace.extend(binary, sy, watch)
    if extensions:
        extend_loader(sy, watch)
    boot, trace, env = launch(work, case, binary, watch, seconds)
    result = analyze(
        boot,
        trace,
        watch,
        sy,
        binary,
        module_points=layout["points"] if probe_link is not None else None,
    )
    if probe_link is not None:
        result["layout"] = {k: v for k, v in layout.items() if k != "points"}
    if extensions:
        result["extension_entries"] = {
            n: result["path"].count(n) for n in EXTENSIONS.values()
        }
    if provider:
        # Host-side run label only. Do not hash or expose the ADT seed.
        result["observation_id"] = secrets.token_hex(12)
    return {"kernel": info, **env, **result}


def launch(
    work,
    case,
    binary,
    watch,
    seconds,
    *,
    adt_extra=None,
    through_faults=False,
    observe=None,
    tolerant=False,
    status=None,
    after_entry_seconds=None,
    on_launch=None,
):
    base = work / "running"
    config = boards()
    exe, fw = vm_tools(None, "tcg")
    args = running_check.command("running-a710")
    if case in ("headless", "scaled"):
        args += " -noprogress"
    if case in ("scaled", "progress"):
        args += " ml-timeout-global-scale=100"
    with tempfile.TemporaryDirectory(prefix="t970-full-") as d:
        esp = Path(d) / "esp"
        validate_payload(base / "esp", "qemu", config)
        shutil.copytree(base / "esp", esp, symlinks=True)
        validate_payload(esp, "qemu", config)
        manifest = json.loads((base / "manifest.json").read_text())
        require(hashes(esp) == manifest, "modified loader fixture")
        dst = esp / "EFI/UniXNU/Payloads/kernel.macho"
        dst.write_bytes(binary)
        require(digest(dst.read_bytes()) == digest(binary), "kernel changed")
        raw = (base / "clock.adt").read_bytes()
        require(
            digest(raw)
            == json.loads((base / "build-info.json").read_text())["trees"]["clock"],
            "unexpected ADT",
        )
        adt = tree(raw, case)
        if adt_extra:
            adt = adt_extra(adt)
        dst.with_suffix(".macho.adt").write_bytes(adt)
        cfg = esp / "EFI/UniXNU/unixnu.toml"
        require(
            cfg.read_text().count("t970lab=970") == 1, "unexpected loader arguments"
        )
        cfg.write_text(cfg.read_text().replace("t970lab=970", args))
        validate_payload(esp, "qemu", config)
        cmd = vm_command(
            exe,
            fw,
            "tcg",
            config["tablet"]["dram_span_mib"],
            8,
            [("esp", "fat:" + str(esp))],
        )
        cmd[cmd.index("-cpu") + 1] = "cortex-a710,cntfrq=19200000"
        cmd = attach_observer(cmd, observe)
        observed = None
        if observe is None:
            boot, trace = capture(
                cmd,
                watch,
                seconds,
                through_faults=through_faults,
                tolerant=tolerant,
                status=status,
                after_entry_seconds=after_entry_seconds,
                on_launch=on_launch,
            )
        else:
            if on_launch is not None:
                on_launch(
                    "about-to-launch",
                    {"total_limit_seconds": seconds, "started": False},
                )
            boot, trace, observed = observe.capture(
                cmd,
                watch,
                seconds,
                through_faults=through_faults,
                tolerant=tolerant,
                status=status,
            )
            if on_launch is not None:
                on_launch("finished", dict(status or {}))
        require(
            "DARWINBOOT: command line: " + args + "\n" in boot, "boot arguments changed"
        )
    environment = {
        "case": case,
        "args": args,
        "adt_bytes": len(adt),
        "efi_sha256": digest(fw.read_bytes()),
        "loader_sha256": manifest["EFI/UniXNU/Payloads/DarwinBoot.efi"],
        "qemu": subprocess.check_output([exe, "--version"], text=True).splitlines()[0],
    }
    if observed is not None:
        environment["observation"] = observed
    return boot, trace, environment


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, default=HERE / "out/xnu")
    p.add_argument("--case", choices=CASES, default="headless")
    p.add_argument("--kernel", type=Path)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument(
        "--fileset-prelink",
        type=Path,
        help="verified reader directory for a lab fileset",
    )
    mode.add_argument(
        "--chained-control",
        action="store_true",
        help="use scaled boot inputs on a standalone chained link",
    )
    p.add_argument(
        "--provider",
        action="store_true",
        help="trace the internal provider and its return codes",
    )
    p.add_argument(
        "--extensions",
        action="store_true",
        help="also trace the startup extension loader and security callbacks (implies --provider)",
    )
    p.add_argument(
        "--codeless",
        action="store_true",
        help="add a lab metadata record with no executable",
    )
    p.add_argument(
        "--probe-link", type=Path, help="link report from kc_link.py --member --probe"
    )
    p.add_argument(
        "--probe-mode",
        choices=("ready", "missing", *lab_module.DUO, *lifecycle.MODES),
        default="ready",
    )
    p.add_argument("--seconds", type=int, default=150)
    p.add_argument("--json", type=Path, required=True)
    p.add_argument("--catalogue", choices=catalogue_trace.PROFILES)
    a = p.parse_args()
    require(not a.json.exists(), "use a new result path")
    reader = None
    if a.fileset_prelink is not None:
        from extension_audit import readers

        reader = readers(a.fileset_prelink)
    report = experiment(
        a.work,
        a.case,
        a.kernel,
        a.seconds,
        provider=a.provider,
        extensions=a.extensions,
        fileset=reader,
        chained_control=a.chained_control,
        codeless=a.codeless,
        probe_link=a.probe_link,
        probe_mode=a.probe_mode,
        catalogue=a.catalogue,
    )
    with a.json.open("x") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print(a.case, report["path"][-5:], report["stop"])
