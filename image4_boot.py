"""Run the 25F71 component closure in disposable QEMU, never on a device."""

import argparse
import json
import re
import struct
import sys
import tempfile
from pathlib import Path

import boot_evidence
import image4_collection
import linked_boot as boot
import prelink_trace
from extension_audit import AMFI, IMAGE4
from inventory import require
from native import VA
from tools.xnu.fetch_kc import PINS, pinned
from tools.xnu.topology import _prop

STAGES = ("base", "product", "manifest", "options", "nvram", "sha384")
PROFILE = (*STAGES, "model")
REGISTER = "_img4_interface_register"
TRUST = "_trust_cache_runtime_init"
CORE = "com.apple.kec.corecrypto"

GUARD_PANICS = boot_evidence.GUARD_PANICS

# Literal panic formats produced by the guard checks, mapped to the stable
# category name used by the evidence model.  The table is shared so that the
# v0.28 summarizer and the v0.29 evidence path never disagree.
PANIC_CATEGORIES = {
    b'"AMFI: no /model device tree node!" @%s:%d': "missing-model",
    b'"AMFI: no protected-data-access device tree node!" @%s:%d': "missing-protected-data-access",
    b"panic: failed to get product node": "missing-product",
    b"panic: failed to get manifest properties": "missing-manifest-properties",
    b"IONVRAMCHRPHandler creation failed\n @%s:%d": "missing-chrp",
    b"panic: non-sensical crypto hash method: %s": "missing-hash-method",
    b"amfi interface not available @%s:%d": "missing-amfi",
    b"image4 interface not available @%s:%d": "missing-image4",
}


def amfi_interface_rel(meta):
    """AMFI interface offset from the build metadata or the manifest checkpoint."""
    rel = meta.get("amfi_interface_rel") if isinstance(meta, dict) else None
    if not isinstance(rel, int) or isinstance(rel, bool):
        checkpoints = meta.get("checkpoints") if isinstance(meta, dict) else None
        if isinstance(checkpoints, dict):
            rel = checkpoints.get("__amfi_interface__")
    require(
        isinstance(rel, int) and not isinstance(rel, bool), "missing-interface-source"
    )
    return rel


def fault_rules(member, sy, meta):
    """Resolve the fault rules and the interface source before any launch.

    BR-14: the rules come from the anchors that ``image4_collection.prepare``
    resolved from the fixed cache and wrote into the metadata, plus the return
    code probe.  A missing anchor or probe refuses the whole run; the legacy
    member-symbol resolver is no longer used for production anchors.
    """
    del member, sy
    require(isinstance(meta, dict), "missing-interface-source")
    amfi_interface_rel(meta)
    probe = meta.get("return_abi")
    require(isinstance(probe, dict), "abi-invalid: return ABI probe missing")
    anchors = meta.get("fault_anchors")
    require(
        isinstance(anchors, dict) and anchors, "range-invalid: fault anchors missing"
    )
    return boot_evidence.resolve_rules_from_anchors(probe, anchors)


def registration_reason(name, regs, pending, events, interface, registration):
    """Semantic code of one Image4 registration event, or None when valid."""
    if pending != IMAGE4:
        return "register-owner"
    if regs.get("X00") != interface:
        return "register-interface"
    if regs.get("X30") != registration:
        return "register-return"
    if name in events:
        return "register-duplicate"
    return None


def attribute_stop(trace, rows, binary, rules, events):
    """Attribute a legacy fault stop through the shared BR-4 checks."""
    if not rows or not isinstance(rules, dict):
        return None
    details = fault_details(trace, rows)
    if not isinstance(details, dict):
        return None
    relative = details["elr"] - VA
    opcode = (
        struct.unpack_from("<I", binary, relative)[0]
        if 0 <= relative and relative + 4 <= len(binary)
        else None
    )
    regs = next((r for n, r, _ in reversed(rows) if n.startswith("vector-")), {})
    attributed = boot_evidence.attribute_fault(
        {**details, "opcode": opcode, "regs": regs}, rules, events
    )
    return attributed["category"] if attributed["known_site"] else None


def validate_tree(data):
    """Validate the canonical little-endian template ADT tree.

    Returns None when valid, otherwise a stable reason code: ``adt-truncated``,
    ``adt-alignment``, ``adt-order`` or ``adt-count``.
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) < 8:
        return "adt-truncated"
    end = len(data)

    def parse_node(pos):
        if pos + 8 > end:
            return pos, "adt-truncated"
        if pos % 4:
            return pos, "adt-alignment"
        nprops, nchildren = struct.unpack_from("<II", data, pos)
        pos += 8
        names = []
        for _ in range(nprops):
            if pos % 4:
                return pos, "adt-alignment"
            if pos + 36 > end:
                return pos, "adt-truncated"
            raw = bytes(data[pos : pos + 32])
            name = raw.split(b"\0", 1)[0]
            if (
                not name
                or any(byte < 0x20 or byte > 0x7E for byte in name)
                or raw[len(name) :].strip(b"\0")
            ):
                return pos, "adt-alignment"
            length = struct.unpack_from("<I", data, pos + 32)[0]
            value_end = pos + 36 + length
            padded = pos + 36 + ((length + 3) & ~3)
            if padded > end:
                return pos, "adt-truncated"
            if any(data[value_end:padded]):
                return pos, "adt-alignment"
            text = name.decode("ascii")
            if names and text <= names[-1]:
                return pos, "adt-order"
            names.append(text)
            pos = padded
        for _ in range(nchildren):
            pos, reason = parse_node(pos)
            if reason:
                return pos, reason
        return pos, None

    end_pos, reason = parse_node(0)
    if reason:
        return reason
    if end_pos != end:
        if end_pos % 4:
            return "adt-alignment"
        if any(data[end_pos:end]):
            return "adt-count"
        return "adt-alignment"
    return None


def bank(work):
    pins = {n: PINS[n] for n in ("__init__.py", "util.py")}
    pins["devicetree.py"] = (
        "977866b97ba8e95cdcffba59e242c30dc092218ad864073eaab330db355db534"
    )
    with tempfile.TemporaryDirectory() as td:
        pkg = Path(td) / "unixnu"
        pkg.mkdir()
        for name, h in pins.items():
            (pkg / name).write_bytes(pinned(work / "core/scripts/unixnu" / name, h))
        require(
            not any(k == "unixnu" or k.startswith("unixnu.") for k in sys.modules),
            "preloaded UniXNU",
        )
        sys.path.insert(0, td)
        try:
            from unixnu.devicetree import empty_nvram_proxy

            return empty_nvram_proxy()
        finally:
            sys.path.pop(0)
            for k in ("unixnu.devicetree", "unixnu.util", "unixnu"):
                sys.modules.pop(k, None)


def node(name):
    return struct.pack("<II", 1, 0) + _prop(b"name", name + b"\0")


def extend_tree(data, stage, props):
    level = PROFILE.index(stage)
    require(len(data) >= 736 + len(node(b"cpus")), "short device tree")
    adt = bytearray(data)
    require(
        struct.unpack_from("<I", adt, 4) == (4,)
        and struct.unpack_from("<II", adt, 100) == (5, 1)
        and adt[576 + 8 : 576 + 8 + len(node(b"memory-map")) - 8]
        == node(b"memory-map")[8:]
        and adt[736 : 736 + len(node(b"cpus"))]
        == struct.pack("<II", 1, 8) + node(b"cpus")[8:],
        "unexpected scaled tree",
    )
    if level >= 1:
        struct.pack_into("<I", adt, 4, 5)
        adt += node(b"product")
    if level >= 2:
        struct.pack_into("<I", adt, 104, 2)
        adt[736:736] = node(b"manifest-properties")
    if level >= 3:
        struct.pack_into("<I", adt, 4, 6)
        adt += node(b"options")
    if level >= 4:
        require(
            [n for n, _ in props]
            == [
                "nvram-bank-size",
                "nvram-bank-count",
                "nvram-current-bank",
                "nvram-proxy-data",
            ],
            "unexpected CHRP properties",
        )
        if level >= 5:
            props = [("crypto-hash-method", b"sha2-384\0"), *props]
        struct.pack_into("<I", adt, 100, 5 + len(props))
        adt[576:576] = b"".join(_prop(n.encode(), v) for n, v in props)
    if level >= 6:
        require(
            struct.unpack_from("<I", adt)[0] == 2
            and adt[8:100]
            == _prop(b"name", b"device-tree\0") + _prop(b"target-type", b"T970LAB\0"),
            "wrong root",
        )
        struct.pack_into("<I", adt, 0, 3)
        adt[100:100] = _prop(b"model", b"qemu-entry-fixture\0")
    return bytes(adt)


def checkpoints(sy, binary, points, extra=()):
    watch = boot.watchpoints(sy)
    prelink_trace.extend(binary, sy, watch)
    boot.extend_loader(sy, watch)
    for k in (
        "_PE_set_kc_header",
        "_OSRuntimeSignStructorsInFileset",
        "_register_and_init_prng",
        REGISTER,
        "_amfi_interface_register",
        TRUST,
        "_load_static_trust_cache",
    ):
        require(k in sy and sy[k] not in watch, "bad checkpoint " + k)
        watch[sy[k]] = k
    start = sy["__ZN6OSKext5startEb"]
    end = min(v for v in sy.values() if v > start)
    returns = [
        a + 8
        for a in range(start, end - 4, 4)
        if struct.unpack_from("<II", binary, a - VA) == (0xD29C9FD1, 0xD73F0B51)
    ]
    require(len(returns) == 1, "unexpected OSKext start site")
    points = {**points, returns[0]: "module.return"}
    require(watch.keys().isdisjoint(points), "duplicate checkpoint")
    watch.update(points)
    for address, name in extra:
        require(isinstance(address, int), "bad extra checkpoint address")
        require(address not in watch, "duplicate extra checkpoint")
        watch[address] = name
    return watch


def summarize(
    rows, watch, binary, interface, meta, trace, extra_events=(), *, fault_rules=None
):
    names = [n for n, _, _ in rows]
    require(
        names[:7]
        == [*boot.POINTS[:5], "_PE_set_kc_header", "_OSRuntimeSignStructorsInFileset"]
        and rows[5][1]["X01"] == VA
        and rows[5][1]["X02"] == 0,
        "unexpected primary collection",
    )
    require("_panic" in names, "no confirmed stop")
    rows = rows[: names.index("_panic") + 1]
    registration = next(a for a, name in watch.items() if name == "image4.return")
    callback = next(a for a, name in watch.items() if name == "module.return")
    events = []
    pending = None
    results = {}
    panic = None
    for n, r, pos in rows:
        if n in meta["extensions"]:
            require(
                pending is None and n not in results and r["X30"] == callback,
                "unexpected extension start",
            )
            pending = n
        elif n == "module.return":
            require(pending is not None, "unpaired module return")
            results[pending] = r["X00"] & 0xFFFFFFFF
            pending = None
        elif n == REGISTER:
            require(
                registration_reason(n, r, pending, events, interface, registration)
                is None,
                "invalid Image4 registration",
            )
        elif n == "image4.return":
            require(
                pending == IMAGE4 and events[-1:] == [REGISTER],
                "unpaired Image4 return",
            )
        elif n == "_amfi_interface_register":
            require(
                results.get(AMFI) == 0
                and "amfi_policy" in events
                and r["X00"] == VA + amfi_interface_rel(meta)
                and watch.get(r["X30"]) == "amfi.return"
                and n not in events,
                "invalid AMFI registration",
            )
        elif n == "amfi.return":
            require(events[-1:] == ["_amfi_interface_register"], "unpaired AMFI return")
        elif n in ("panic_npx", "_panic"):
            off = r["X00"] - VA
            if 0 <= off < len(binary) and not panic:
                fmt = binary[off : off + 160].split(b"\0")[0]
                panic = PANIC_CATEGORIES.get(fmt)
        if n in meta["extensions"] or n in (
            REGISTER,
            "image4.return",
            TRUST,
            "_register_crypto_functions",
            "_register_and_init_prng",
            "_amfi_interface_register",
            "amfi_policy",
            "amfi.return",
            "_StartIOKitMatching",
            "_bsd_init",
            "_load_static_trust_cache",
            "_panic",
            *extra_events,
        ):
            events.append(n)
    if not panic and fault_rules is not None:
        panic = attribute_stop(trace, rows, binary, fault_rules, events)
    require(panic, "unclassified stop")
    return {
        "events": events,
        "stop": panic,
        "results": results,
        "incomplete": pending,
        "registered": "image4.return" in events,
        "image4_started": results.get(IMAGE4) == 0,
        "matching": "_StartIOKitMatching" in events,
        "bsd": "_bsd_init" in events,
        "prelink": prelink_trace.summarize(rows, watch),
    }


def fault_details(trace, rows):
    """Return the last guest fault record before the last parsed frame."""
    limit = rows[-1][2] if rows else len(trace)
    window = trace[:limit]
    match = re.findall(
        r"with ESR 0x[0-9a-f]+/(0x[0-9a-f]+)\n"
        r"\.\.\.with FAR (0x[0-9a-f]+)\n"
        r"(?:\.\.\.with (?!ELR )\w+ 0x[0-9a-f]+\n)*"
        r"\.\.\.with ELR (0x[0-9a-f]+)",
        window,
    )
    if match:
        esr, far, elr = match[-1]
        return {"esr": int(esr, 16), "far": int(far, 16), "elr": int(elr, 16)}
    fallback = re.findall(
        r"Taking exception[^\n]*with ELR (0x[0-9a-f]+)\s+"
        r"with ESR 0x[0-9a-f]+/(0x[0-9a-f]+)\s+with FAR (0x[0-9a-f]+)",
        window,
    )
    if fallback:
        elr, esr, far = fallback[-1]
        return {"esr": int(esr, 16), "far": int(far, 16), "elr": int(elr, 16)}
    return None


def run(
    work,
    prelink,
    cache,
    stages,
    early=False,
    *,
    observer=None,
    extra_points=(),
    extra_events=(),
    on_stage=None,
    on_launch=None,
):
    with tempfile.TemporaryDirectory() as td:
        member, (binary, points, interface, meta) = image4_collection.prepare(
            work, Path(td), prelink, cache, early
        )
        sy, info = boot.identify(member, "chained")
        require(info["sha256"] == meta["member_sha256"], "changed member")
        rules = fault_rules(member.read_bytes(), sy, meta)
        watch = checkpoints(sy, binary, points, extra_points)
        props = bank(work)
        observations = []
        for stage in stages:
            print("Cold boot", stage, flush=True)
            serial, trace, env = boot.launch(
                work,
                "scaled",
                binary,
                watch,
                180,
                adt_extra=lambda data, stage=stage: extend_tree(data, stage, props),
                through_faults=True,
                observe=observer,
                on_launch=on_launch,
            )
            rows, _ = boot.read_frames(serial, trace, watch, sy)
            result = summarize(
                rows,
                watch,
                binary,
                interface,
                meta,
                trace,
                extra_events,
                fault_rules=rules,
            )
            observations.append({"stage": stage, "environment": env, **result})
            if on_stage is not None:
                on_stage(
                    {
                        "stage": stage,
                        "stop": result["stop"],
                        "environment": env,
                        "observation": result,
                    }
                )
            print(stage, result["stop"], flush=True)
    return {"build": meta, "observations": observations}


def main(argv=None, *, on_launch=None):
    """Command line entry: same arguments, output lines and exit codes."""
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "prelink", "cache", "json"):
        p.add_argument("--" + arg, type=Path, required=True)
    p.add_argument("--stage", action="append", choices=PROFILE)
    p.add_argument("--early-amfi", action="store_true")
    args = p.parse_args(argv)
    require(
        not args.json.exists() and args.json.parent.is_dir(),
        "use a new report path in an existing directory",
    )
    data = run(
        args.work,
        args.prelink,
        args.cache,
        args.stage or (["sha384", "model"] if args.early_amfi else [*STAGES, "sha384"]),
        args.early_amfi,
        on_launch=on_launch,
    )
    with args.json.open("x") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
