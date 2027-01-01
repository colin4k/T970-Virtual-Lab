"""Link the fixed T970 lab probe object into reserved collection segments."""

import hashlib
import plistlib
import re
import struct

from inventory import require

BUNDLE = "org.t970lab.StartProbe"
MACH = "com.apple.kpi.mach"
SLOTS = ("__LAB_HEADER", "__LAB_CONST", "__LAB_CODE", "__LAB_DATA")
SIZE = 16384


def parse_object(raw):
    """Only the two-section clang output of tools/xnu/start_probe.c is supported."""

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
        [s for s in symbols if s[1] == 1] == [("_mach_absolute_time", 1, 0, 0)],
        "unexpected imports",
    )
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
            and num == i + 1,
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
                require(sym == "_mach_absolute_time", "unexpected call")
            relocs[sym] = (pos, value)
    code, data = parts
    require(
        len(data) == 196
        and data[16:80].rstrip(b"\0") == BUNDLE.encode()
        and set(relocs) == {"_mach_absolute_time", "_probe_start", "_probe_stop"}
        and relocs["_probe_start"][1]
        <= relocs["_mach_absolute_time"][0]
        < relocs["_probe_stop"][1]
        and ("_kmod_info", 15, 2, len(code)) in symbols
        and relocs["_probe_start"][0] == 180
        and relocs["_probe_stop"][0] == 188,
        "wrong kmod ABI",
    )
    return code, data, relocs


def metadata(header, kmod, mode):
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
    xml = plistlib.dumps({"_PrelinkInfoDictionary": records})
    return (
        re.sub(
            rb"<integer>([0-9]+)</integer>",
            lambda m: b'<integer size="64">' + hex(int(m[1])).encode() + b"</integer>",
            xml,
        )
        + b"\0"
    )


def install(image, raw, fixups, obj, mode, seg):
    require(mode in ("missing", "ready"), "unknown fixture")
    code, data, relocs = parse_object(obj)
    pages = [next(s for s in image.segments if s["name"] == name) for name in SLOTS]
    for s in pages:
        require(
            s["size"] == s["filesize"] == SIZE and not any(image.read(s["va"], SIZE)),
            "nonempty reservation",
        )
    base, _const, pc, kmod = [s["va"] for s in pages]
    require(
        len({s["va"] for s in pages}) == 4 and all(s["va"] % SIZE == 0 for s in pages),
        "unaligned or duplicate slots",
    )
    (clock,) = [
        a for a, names in image.symbols().items() if "_mach_absolute_time" in names
    ]
    pos, _ = relocs["_mach_absolute_time"]
    diff = clock - (pc + pos)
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
        BUNDLE.encode(),
    )
    report = {
        "mode": mode,
        "object_sha256": hashlib.sha256(obj).hexdigest(),
        "code_bytes": len(code),
        "imported": "_mach_absolute_time",
        "callbacks": 2,
    }
    points = {
        "probe_start": pc + relocs["_probe_start"][1],
        "probe_stop": pc + relocs["_probe_stop"][1],
        "clock_return": pc + pos + 4,
        "kmod": kmod,
    }
    return metadata(base, kmod, mode), entry, report, points


def verify(reader, kc, source, points):
    """Re-read the output, independently checking mappings and the sole call."""
    base, offset = kc.entries[BUNDLE]
    child = reader.Image(kc.data, offset)
    require(
        child.kind == 11 and child.base == base and len(child.segments) == 4,
        "bad extension header",
    )
    slots = [next(s for s in source.segments if s["name"] == n) for n in SLOTS]
    for s, slot, prot in zip(child.segments, slots, (1, 1, 5, 3), strict=True):
        require(
            s["va"] == slot["va"]
            and s["fileoff"] == kc.offset(s["va"], SIZE)
            and s["size"] == s["filesize"] == SIZE
            and struct.unpack_from("<II", kc.data, s["command_offset"] + 56)
            == (prot, prot),
            "bad module mapping",
        )
    call = points["clock_return"] - 4
    word = struct.unpack("<I", kc.read(call, 4))[0]
    target = call + 4 * (((word & 0x3FFFFFF) ^ 0x2000000) - 0x2000000)
    require(
        word >> 26 == 0b100101
        and "_mach_absolute_time" in source.symbols().get(target, ()),
        "incorrect clock import",
    )
    return {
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
    for n, addr in {**points, **extra}.items():
        if n != "kmod":
            require(addr not in watch, "duplicate module checkpoint")
            watch[addr] = n


def summarize(rows, watch, points):
    def frames(label):
        return [regs for n, regs, _ in rows if n == label]

    def status(label):
        return [r["X00"] & 0xFFFFFFFF for r in frames(label)]

    after = next(a for a, n in watch.items() if n == "callback_return")
    return {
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
