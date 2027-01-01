"""Link the fixed T970 lab probe object into reserved collection segments."""

import hashlib
import plistlib
import re
import struct

import catalogue_trace
import lifecycle
from inventory import require

BUNDLE = "org.t970lab.StartProbe"
SOURCE = "org.t970lab.TickSource"
CLOCK = "_mach_absolute_time"
ADJUST = "_t970_adjust"
DUO = ("paired", "incompatible", "reject")
MACH = "com.apple.kpi.mach"
SLOTS = ("__LAB_HEADER", "__LAB_CONST", "__LAB_CODE", "__LAB_DATA")
SIZE = 16384


def parse_object(raw, *, bundle=BUNDLE, imported=CLOCK, attempt=0):
    """Only the two-section clang output of our compiled lab probes is supported."""

    def read(fmt, at):
        require(
            at >= 0 and at + struct.calcsize("<" + fmt) <= len(raw),
            "truncated probe object",
        )
        return struct.unpack_from("<" + fmt, raw, at)

    require(
        read("4I", 0) == (0xFEEDFACF, 0x100000C, 0x80000002, 1), "wrong probe object"
    )
    cmds = {}
    at = 32
    for _ in range(read("I", 16)[0]):
        kind, size = read("II", at)
        require(kind not in cmds and 8 <= size <= len(raw) - at, "bad object commands")
        cmds[kind] = at
        at += size
    require(
        set(cmds) == {25, 2, 11, 50}
        and at == 32 + read("I", 20)[0]
        and read("I", cmds[25] + 4) == (232,)
        and read("I", cmds[2] + 4) == (24,)
        and read("I", cmds[25] + 64) == (2,),
        "unsupported object layout",
    )
    sy, count, strings, limit = read("4I", cmds[2] + 8)
    require(
        strings + limit <= len(raw) and sy + count * 16 <= strings,
        "invalid symbol bounds",
    )
    symbols = []
    for i in range(count):
        index, kind, sec, _, value = read("IBBHQ", sy + i * 16)
        require(
            index < limit and raw.find(b"\0", strings + index, strings + limit) >= 0,
            "bad symbol name",
        )
        name = raw[strings + index : strings + limit].split(b"\0")[0].decode()
        symbols.append((name, kind, sec, value))
    require(
        [s for s in symbols if s[1] == 1] == [(imported, 1, 0, 0)],
        "unexpected imports",
    )
    require(
        not attempt or (1 <= attempt <= 4 and imported == ADJUST and bundle == BUNDLE),
        "wrong lifecycle object",
    )
    bias = 4 if attempt else 0
    seen = set()
    parts = []
    relocs = {}
    for i, name in enumerate((b"__text", b"__data")):
        hdr = cmds[25] + 72 + 80 * i
        section, segment, addr, n, offset, _, rel, num = read("16s16sQQIIII", hdr)
        require(
            section.rstrip(b"\0") == name
            and 0 < n <= SIZE
            and segment.rstrip(b"\0") == (b"__DATA" if i else b"__TEXT")
            and addr == (len(parts[0]) if i else 0)
            and at <= offset
            and offset + n <= rel
            and rel + num * 8 <= sy
            and num == (4 if attempt and not i else i + 1),
            "wrong probe sections",
        )
        parts.append(bytearray(raw[offset : offset + n]))
        for j in range(num):
            pos, bits = read("II", rel + j * 8)
            require((bits & 0xFFFFFF) < count, "bad relocation symbol")
            sym, kind, sec, value = symbols[bits & 0xFFFFFF]
            require(
                sym not in relocs and pos % 4 == 0 and pos + (8 if i else 4) <= n,
                "invalid relocation",
            )
            if attempt and not i and sym == lifecycle.COUNTER:
                lifecycle.relocation(
                    parts[0], seen, pos, bits >> 24, (sym, kind, sec, value)
                )
                continue
            require(
                bits >> 24 == (0xBE if i else 0x2D), "unexpected arm64 relocation type"
            )
            if i:
                require(
                    kind == 15
                    and sec == 1
                    and value < len(parts[0])
                    and value % 4 == 0,
                    "invalid callback",
                )
            else:
                require(sym == imported, "unexpected call")
            relocs[sym] = (pos, value)
    code, data = parts
    if attempt:
        require(
            len(code) == 108
            and seen == set(lifecycle.OPS)
            and data[:4] == struct.pack("<I", attempt)
            and relocs.get(ADJUST) == (32, 0),
            "bad countdown data",
        )
    require(
        len(data) == 196 + bias
        and data[bias + 16 : bias + 80].rstrip(b"\0") == bundle.encode()
        and set(relocs) == {imported, "_probe_start", "_probe_stop"}
        and relocs["_probe_start"][1] <= relocs[imported][0] < relocs["_probe_stop"][1]
        and ("_kmod_info", 15, 2, len(code) + bias) in symbols
        and relocs["_probe_start"][0] == 180 + bias
        and relocs["_probe_stop"][0] == 188 + bias,
        "wrong kmod ABI",
    )
    exports = [s for s in symbols if s[0] == ADJUST and s[1] != 1]
    if bundle == SOURCE:
        require(len(exports) == 1, "missing or duplicate lab export")
        _, kind, sec, delta = exports[0]
        require(
            kind == 15
            and sec == 1
            and delta % 4 == 0
            and relocs["_probe_stop"][1] < delta < len(code),
            "bad lab export",
        )
        relocs[ADJUST] = (None, delta)
    else:
        require(not exports, "unexpected lab export")
    return code, data, relocs


def metadata(header, kmod, mode, source=None, catalogue=None):
    records = [
        {
            "CFBundleIdentifier": MACH,
            "CFBundleVersion": "25.5.0",
            "OSBundleCompatibleVersion": "8.0.0",
            "CFBundleExecutable": "Mach",
            "CFBundlePackageType": "KEXT",
            "OSKernelResource": True,
            "_PrelinkBundlePath": "/System/Library/Extensions/Mach.kext",
        }
    ]
    if mode == "missing":
        records = []
    records.append(
        {
            "CFBundleIdentifier": BUNDLE,
            "CFBundleVersion": "1.0.0",
            "CFBundlePackageType": "KEXT",
            "CFBundleExecutable": "StartProbe",
            "OSBundleLibraries": {MACH: "25.5.0"},
            "OSBundleRequired": "Root",
            "_PrelinkBundlePath": "/Library/Extensions/StartProbe.kext",
            "_PrelinkExecutableRelativePath": "Contents/MacOS/StartProbe",
            "_PrelinkExecutableLoadAddr": header,
            "_PrelinkExecutableSourceAddr": header,
            "_PrelinkExecutableSize": 4 * SIZE,
            "_PrelinkKmodInfo": kmod,
        }
    )
    if source is not None:
        require(mode in DUO + lifecycle.MODES, "unknown pair fixture")
        consumer = records[-1]
        # Register consumer first to distinguish dictionary order from startup order.
        records.append(
            {
                **consumer,
                "CFBundleIdentifier": SOURCE,
                "OSBundleCompatibleVersion": "1.0.0",
                "CFBundleExecutable": "TickSource",
                "_PrelinkBundlePath": "/Library/Extensions/TickSource.kext",
                "_PrelinkExecutableRelativePath": "Contents/MacOS/TickSource",
                "_PrelinkExecutableLoadAddr": source[0],
                "_PrelinkExecutableSourceAddr": source[0],
                "_PrelinkKmodInfo": source[1],
            }
        )
        consumer["OSBundleLibraries"] = {
            MACH: "25.5.0",
            SOURCE: "2.0.0" if mode == "incompatible" else "1.0.0",
        }
    if catalogue is not None:
        require(
            source is not None and mode in lifecycle.MODES,
            "catalogue requires lifecycle",
        )
        catalogue_trace.declare(consumer, catalogue)
    xml = plistlib.dumps({"_PrelinkInfoDictionary": records})
    return (
        re.sub(
            rb"<integer>([0-9]+)</integer>",
            lambda m: b'<integer size="64">' + hex(int(m[1])).encode() + b"</integer>",
            xml,
        )
        + b"\0"
    )


def slots(image, index, count):
    pages = [next(s for s in image.segments if s["name"] == name) for name in SLOTS]
    require(0 <= index < count and count in (1, 2), "invalid lab slot")
    for s in pages:
        require(
            s["size"] == s["filesize"] == SIZE * count
            and not any(image.read(s["va"], SIZE * count)),
            "invalid reservation",
        )
    return [
        dict(s, va=s["va"] + SIZE * index, fileoff=s["fileoff"] + SIZE * index)
        for s in pages
    ]


def place(image, raw, fixups, obj, seg, pages, bundle, target=None, attempt=0):
    imported = ADJUST if target is not None else CLOCK
    code, data, relocs = parse_object(
        obj, bundle=bundle, imported=imported, attempt=attempt
    )
    base, _const, pc, kmod = [s["va"] for s in pages]
    require(
        len({s["va"] for s in pages}) == 4 and all(s["va"] % SIZE == 0 for s in pages),
        "unaligned or duplicate slots",
    )
    if attempt:
        lifecycle.bind(code, pc, kmod)
    if target is None:
        (target,) = [a for a, names in image.symbols().items() if CLOCK in names]
    pos, _ = relocs[imported]
    diff = target - (pc + pos)
    require(
        diff % 4 == 0
        and -(1 << 27) <= diff < (1 << 27)
        and struct.unpack_from("<I", code, pos)[0] == 0x94000000,
        "invalid BL relocation",
    )
    struct.pack_into("<I", code, pos, 0x94000000 | ((diff // 4) & 0x3FFFFFF))
    for name, stride in [("_probe_start", 2), ("_probe_stop", 0)]:
        off, delta = relocs[name]
        word = struct.unpack_from("<Q", data, off)[0]
        require(
            word == 0x8000E4FE00000000,
            "expected authenticated callback",
        )
        fixups[kmod + off] = (
            pc + delta,
            1,
            (word >> 49) & 3,
            (word >> 32) & 65535,
            (word >> 48) & 1,
        )
        struct.pack_into("<Q", data, off, word | (stride << 51))
    commands = []
    for s, name, prot, sect, n in zip(
        pages,
        ("__TEXT", "__DATA_CONST", "__TEXT_EXEC", "__DATA"),
        (1, 1, 5, 3),
        (None, b"__const", b"__text", b"__data"),
        (0, 8, len(code), len(data)),
        strict=True,
    ):
        section = b""
        fileoff = s["fileoff"] + SIZE
        if sect:
            section = struct.pack(
                "<16s16sQQ8I",
                sect,
                name.encode(),
                s["va"],
                n,
                fileoff,
                2,
                0,
                0,
                0x80000400 if prot == 5 else 0,
                0,
                0,
                0,
            )
        commands.append(seg(name, s["va"], SIZE, fileoff, SIZE, prot, section))
    commands.append(struct.pack("<II16s", 27, 24, hashlib.sha256(obj).digest()[:16]))
    header = (
        image.data[:12]
        + struct.pack("<5I", 11, len(commands), len(b"".join(commands)), 0x80000001, 0)
        + b"".join(commands)
    )
    for s, blob in zip(pages, (header, b"T970v023", code, data), strict=True):
        at = s["fileoff"]
        raw[at : at + len(blob)] = blob
    entry = struct.pack(
        "<IIQQII32s",
        0x80000035,
        64,
        base,
        pages[0]["fileoff"] + SIZE,
        32,
        0,
        bundle.encode(),
    )
    report = {
        "object_sha256": hashlib.sha256(obj).hexdigest(),
        "code_bytes": len(code),
        "imported": imported,
        "callbacks": 2,
    }
    points = {
        "probe_start": pc + relocs["_probe_start"][1],
        "probe_stop": pc + relocs["_probe_stop"][1],
        ("adjust_return" if imported == ADJUST else "clock_return"): pc + pos + 4,
        "kmod": kmod + (4 if attempt else 0),
        **({"countdown_ok": pc + 0x44, "countdown_fail": pc + 0x54} if attempt else {}),
    }
    if bundle == SOURCE:
        points["adjust"] = pc + relocs[ADJUST][1]
    return entry, report, points


def install(image, raw, fixups, obj, mode, seg, source_obj=None, catalogue=None):
    duo = source_obj is not None
    require(
        mode in (DUO + lifecycle.MODES if duo else ("ready", "missing")),
        "wrong lab fixture",
    )
    pages = slots(image, 0, 1 + int(duo))
    target = source_info = None
    if duo:
        src = slots(image, 1, 2)
        other, detail, trace = place(image, raw, fixups, source_obj, seg, src, SOURCE)
        source_info = (src[0]["va"], trace["kmod"])
        target = trace["adjust"]
    attempt = lifecycle.MODES.index(mode) + 1 if mode in lifecycle.MODES else 0
    entry, report, points = place(
        image, raw, fixups, obj, seg, pages, BUNDLE, target, attempt
    )
    report["mode"] = mode
    if catalogue is not None:
        report["catalogue"] = catalogue
    entries = {BUNDLE: entry}
    if duo:
        entries[SOURCE] = other
        report["source"] = detail
        points.update(
            {
                "source_start": trace["probe_start"],
                "source_stop": trace["probe_stop"],
                "source_kmod": trace["kmod"],
                "clock_return": trace["clock_return"],
                "adjust": target,
            }
        )
    return (
        metadata(pages[0]["va"], points["kmod"], mode, source_info, catalogue),
        entries,
        report,
        points,
    )


def verify_mapping(reader, kc, source, bundle, index, count):
    base, offset = kc.entries[bundle]
    child = reader.Image(kc.data, offset)
    require(
        child.kind == 11 and child.base == base and len(child.segments) == 4,
        "bad extension header",
    )
    pages = slots(source, index, count)
    for s, slot, prot in zip(child.segments, pages, (1, 1, 5, 3), strict=True):
        require(
            s["va"] == slot["va"]
            and s["fileoff"] == kc.offset(s["va"], SIZE)
            and s["size"] == s["filesize"] == SIZE
            and struct.unpack_from("<II", kc.data, s["command_offset"] + 56)
            == (prot, prot),
            "bad module mapping",
        )
    return pages[2]["va"]


def branch(kc, after):
    call = after - 4
    word = struct.unpack("<I", kc.read(call, 4))[0]
    target = call + 4 * (((word & 0x3FFFFFF) ^ 0x2000000) - 0x2000000)
    require(word >> 26 == 0b100101, "invalid clock import or lab call")
    return target


def verify(reader, kc, source, points):
    duo = "adjust" in points
    pc = verify_mapping(reader, kc, source, BUNDLE, 0, 1 + int(duo))
    if "countdown_ok" in points:
        lifecycle.verify(kc, pc, points["kmod"] - 4)
    if duo:
        provider = verify_mapping(reader, kc, source, SOURCE, 1, 2)
        require(
            pc <= points["adjust_return"] - 4 < pc + SIZE
            and provider <= points["adjust"] < provider + SIZE
            and branch(kc, points["adjust_return"]) == points["adjust"],
            "incorrect inter-module branch",
        )
    require(
        CLOCK in source.symbols().get(branch(kc, points["clock_return"]), ()),
        "incorrect clock import",
    )
    return {
        **({"cross_call_verified": True} if duo else {}),
        "branch_verified": True,
        "mappings_verified": True,
        "payload_sha256": hashlib.sha256(kc.data[SIZE:-SIZE]).hexdigest(),
    }


def extend(binary, sy, watch, points):
    from native import VA

    start = sy["__ZN6OSKext5startEb"]
    end = min(v for v in sy.values() if v > start)
    matches = [
        a + 8
        for a in range(start, end - 4, 4)
        if struct.unpack_from("<II", binary, a - VA) == (0xD29C9FD1, 0xD73F0B51)
    ]
    require(len(matches) == 1, "missing OSKext start call site")
    extra = {
        "probe_result": sy["__ZL16lab_probe_resulti"],
        "callback_return": matches[0],
        "resolveDependencies": sy["__ZN6OSKext19resolveDependenciesEP7OSArray"],
        "validateKextMapping": sy["__ZN6OSKext19validateKextMappingEb"],
        "initialize_cpp": sy["_OSRuntimeInitializeCPP"],
    }
    if "countdown_ok" in points:
        extra["snapshot"] = sy["_lab_state_snapshot"]
    if "adjust" in points:
        from provider_trace import call_return

        update = sy["__ZN6OSKext25updateLoadedKextSummariesEv"]
        extra["summary_cleared"] = call_return(
            binary, update, sy["_bzero"], min(v for v in sy.values() if v > update)
        )
    for n, addr in {**points, **extra}.items():
        if n not in ("kmod", "source_kmod"):
            require(addr not in watch, "duplicate module checkpoint")
            watch[addr] = n


def summarize(rows, watch, points):
    def frames(label):
        return [regs for n, regs, _ in rows if n == label]

    def status(label):
        return [r["X00"] & 0xFFFFFFFF for r in frames(label)]

    after = next(a for a, n in watch.items() if n == "callback_return")
    pair = {}
    if "adjust" in points:
        pair = {
            "source_entries": len(frames("source_start")),
            "source_stop_entries": len(frames("source_stop")),
            "source_callers": sum(r["X30"] == after for r in frames("source_start")),
            "source_arguments": sum(
                r["X00"] == points["source_kmod"] and r["X01"] == 0
                for r in frames("source_start")
            ),
            "adjust_callers": sum(
                r["X30"] == points["adjust_return"] for r in frames("adjust")
            ),
            "adjust_inputs": status("adjust"),
            "adjust_outputs": status("adjust_return"),
        }
    return {
        **pair,
        **(lifecycle.snapshots(rows) if "countdown_ok" in points else {}),
        "load_results": status("probe_result"),
        "start_entries": len(frames("probe_start")),
        "stop_entries": len(frames("probe_stop")),
        "correct_arguments": sum(
            r["X00"] == points["kmod"] and r["X01"] == 0 for r in frames("probe_start")
        ),
        "matched_callers": sum(r["X30"] == after for r in frames("probe_start")),
        "clock_nonzero": [bool(r["X00"]) for r in frames("clock_return")],
        "callback_results": status("callback_return"),
    }


def classify_summary(rows, trace, sy):
    """Recognize a completed summary clear, never a partial exception sequence."""
    names = [n for n, _, _ in rows]
    if "callback_return" not in names:
        return rows
    first = names.index("callback_return") + 1
    if names[first - 3 : first] != ["source_start", "clock_return", "callback_return"]:
        return rows
    # When publication is requested, XNU visits the provider's empty
    # personality list immediately after its successful start.
    if names[first : first + 1] == ["catalogue_publish"]:
        first += 1
    end = first + 10
    if names[first : end + 1] != ["vector-0", "_sleh_synchronous"] * 5 + [
        "summary_cleared"
    ]:
        return rows
    # X30 holds an opaque signed value inside bzero. Compare it across
    # faults and the observed return, never against an unsigned PC.
    returned = rows[end][1]["X30"]
    # Fixed kernel, 4 KiB pages. Retain every exception in the public path.
    for j in range(5):
        idx = first + 2 * j
        _, regs, at = rows[idx]
        fault = trace[rows[idx - 1][2] : at]
        pc = sy["_bzero"] + (0x20 if j == 0 else 0x48)
        far = re.search(r"with FAR (0x[0-9a-f]+)", fault)
        if not (
            regs["X30"] == returned
            and f"Exception return from AArch64 EL1 to AArch64 EL1 PC {pc:#x}\n"
            in trace[rows[idx + 1][2] : rows[idx + 2][2]]
            and fault.count("Taking exception ") == 1
            and "Taking exception 4 [Data Abort] on CPU 0" in fault
            and "with ESR 0x25/0x9600004f\n" in fault
            and f"with ELR {pc:#x}\n" in fault
            and far
        ):
            return rows
        if j == 0:
            base = int(far[1], 16)
        if base % 4096 or int(far[1], 16) != base + 4096 * j:
            return rows
    return [
        (
            "summary_write_fault" if first <= i < end and n == "vector-0" else n,
            regs,
            pos,
        )
        for i, (n, regs, pos) in enumerate(rows)
    ]
