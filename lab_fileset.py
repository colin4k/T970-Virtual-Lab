"""Build a private lab MH_FILESET with XNU and an optional test member."""

import argparse
import hashlib
import json
import plistlib
import struct
from pathlib import Path

import lab_module
from extension_audit import readers
from inventory import require
from native import VA
from tools.xnu.fetch_kc import pinned

PAD = 0x4000
PAGE = 4096
FIX = 0x80000034
ENTRY = 0x80000035
NAME = "com.apple.kernel"


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def kc_word(word, target):
    # Format 7 and 8 use the same 4-byte stride and authentication fields.
    # The new offset is relative to the collection, with cache level zero.
    delta = target - VA
    require(
        0 <= delta < 1 << 30 and not (word & (1 << 62)), "unrepresentable kernel rebase"
    )
    if not word >> 63:
        require(
            not word & (((1 << 51) - 1) ^ 0xFFFFFFFF), "unsupported high pointer bits"
        )
    return (word & ~0xFFFFFFFF) | delta


def seg(name, addr, size, off, length, prot, section=b""):
    return (
        struct.pack(
            "<II16s4Q4I",
            25,
            72 + len(section),
            name.encode(),
            addr,
            size,
            off,
            length,
            prot,
            prot,
            int(bool(section)),
            0,
        )
        + section
    )


def root_segments(image, *, module=False, front=False):
    by = {s["name"]: s for s in image.segments}
    groups = [
        ("__PRELINK_TEXT", 1, ["__TEXT"]),
        ("__DATA_CONST", 1, ["__DATA_CONST", "__LASTDATA_CONST"]),
        ("__TEXT_EXEC", 5, ["__TEXT_EXEC", "__KLD"]),
        ("__KLDDATA", 3, ["__KLDDATA"]),
        ("__DATA", 3, ["__DATA"]),
        ("__BOOTDATA", 3, ["__BOOTDATA"]),
        ("__LINKINFO", 1, ["__LINKINFO"]),
        ("__LINKEDIT", 1, ["__LINKEDIT"]),
    ]
    if module:
        for index, slot in zip((0, 1, 2, 4), lab_module.SLOTS, strict=True):
            groups[index][2].append(slot)
    if front:
        require(module, "front reservation requires a module layout")
        groups[2][2][:] = ["__LAB_FRONT", "__TEXT_EXEC", "__LAB_CODE", "__KLD"]
    require(
        {n for _, _, names in groups for n in names}
        == {s["name"] for s in image.segments if s["size"]},
        "unexpected nonempty segments",
    )
    roots = [seg("__TEXT", VA, PAD, 0, PAD, 1)]
    top = VA + PAD
    for name, prot, names in groups:
        first = by[names[0]]
        start = top
        for n in names:
            s = by[n]
            require(
                s["va"] == top
                and s["fileoff"] - first["fileoff"] == top - start
                and struct.unpack_from("<II", image.data, s["command_offset"] + 56)
                == (prot, prot),
                "incompatible mapping " + n,
            )
            top += s["size"]
        length = s["fileoff"] - first["fileoff"] + s["filesize"]
        roots.append(
            seg(name, start, top - start, first["fileoff"] + PAD, length, prot)
        )
    require(
        by["__LAST"]["va"]
        == by["__LAB_CODE" if module and not front else "__KLDDATA"]["va"],
        "wrong text boundary",
    )
    return roots, top, by["__LAB_DATA" if module else "__BOOTDATA"]["va"]


def convert(image, roots, raw, fixups):
    # Rebuild the root page index from actual chain heads. Never flatten
    # authenticated entries to plain pointers or perform signing on the host.
    heads = set(fixups)
    for site, (target, *_) in fixups.items():
        off = image.offset(site, 8)
        word = struct.unpack_from("<Q", raw, off)[0]
        stride = (word >> 51) & 2047
        if stride:
            nxt = site + stride * 4
            require(nxt in heads and site // PAGE == nxt // PAGE, "invalid page chain")
            heads.remove(nxt)
        struct.pack_into("<Q", raw, off, kc_word(word, target))
    index = bytearray(struct.pack("<I", len(roots)) + bytes(4 * len(roots)))
    for i, command in enumerate(roots):
        addr, size = struct.unpack_from("<QQ", command, 24)
        items = {p for p in heads if addr <= p < addr + size}
        if not items:
            continue
        heads -= items
        starts = [65535] * ((max(items) - addr) // PAGE + 1)
        for site in items:
            page, offset = divmod(site - addr, PAGE)
            require(starts[page] == 65535, "multiple chain heads on page")
            starts[page] = offset
        index.extend(bytes(-len(index) % 8))
        struct.pack_into("<I", index, 4 + i * 4, len(index))
        index.extend(
            struct.pack(
                "<IHHQIH", 22 + 2 * len(starts), PAGE, 8, addr - VA, 0, len(starts)
            )
        )
        index.extend(struct.pack(f"<{len(starts)}H", *starts))
    require(not heads, "unmapped chains")
    index.extend(bytes(-len(index) % 8))
    return (
        struct.pack("<7I", 0, 32, 32 + len(index), 32 + len(index), 0, 1, 0)
        + bytes(4)
        + index
    )


def relocate_headers(image, raw, data_end):
    # The member retains absolute file offsets. Only the root owns fixups.
    commands = []

    def shift(at):
        value = u32(raw, at)
        if value:
            struct.pack_into("<I", raw, at, value + PAD)

    for kind, at, length in image.commands:
        if kind == FIX:
            continue
        if kind == 25:
            s = next(s for s in image.segments if s["command_offset"] == at)
            if s["name"] in (*lab_module.SLOTS, "__LAB_FRONT"):
                # Keep the original section ordinals for symbols, but transfer
                # the reserved ranges to the second fileset member.
                require(u32(raw, at + 64) == 1, "unexpected reservation")
                struct.pack_into("<3Q", raw, at + 32, 0, 0, 0)
                struct.pack_into("<QI", raw, at + 72 + 40, 0, 0)
            elif s["size"]:
                struct.pack_into("<Q", raw, at + 40, s["fileoff"] + PAD)
            if s["name"] == "__PRELINK_DATA":
                require(not s["size"], "unexpected prelinked data")
                struct.pack_into("<Q", raw, at + 24, data_end)
            for j in range(u32(raw, at + 64)):
                entry = at + 72 + j * 80
                shift(entry + 48)
                shift(entry + 56)
        elif kind == 2:
            shift(at + 8)
            shift(at + 16)
        elif kind == 11:
            for field in range(32, 80, 8):
                shift(at + field)
        elif kind in (0x1E, 0x26):
            shift(at + 8)
        else:
            require(kind in (5, 0x1B, 0x32, 0x2A), "unknown member command")
        commands.append(raw[at : at + length])
    child = b"".join(commands)
    old_size = u32(raw, 20)
    raw[32 : 32 + old_size] = child.ljust(old_size, b"\0")
    struct.pack_into(
        "<3I", raw, 16, len(commands), len(child), u32(raw, 24) | 0x80000000
    )


def prelink_info(codeless):
    # No executable, dependencies, personalities, services or security roles.
    records = (
        [
            {
                "CFBundleIdentifier": "org.t970lab.MetadataProbe",
                "CFBundlePackageType": "KEXT",
                "CFBundleVersion": "1.0.0",
                "_PrelinkBundlePath": "/Library/Extensions/MetadataProbe.kext",
            }
        ]
        if codeless
        else []
    )
    return plistlib.dumps({"_PrelinkInfoDictionary": records}) + b"\0"


def assemble(
    reader,
    source,
    *,
    codeless=False,
    module=None,
    mode="ready",
    source_obj=None,
    catalogue=None,
):
    require(catalogue is None or source_obj is not None, "catalogue requires provider")
    image = reader.Image(source)
    require(
        image.kind == 2
        and image.base == VA + PAD
        and image.command(FIX)
        and not image.entries,
        "unexpected member",
    )
    require(source_obj is None or module is not None, "source without consumer")
    require(not (codeless and module is not None), "incompatible fixtures")
    roots, top, data_end = root_segments(image, module=module is not None)
    raw = bytearray(source)
    fixups = image.fixups()
    require(fixups, "no chained records")
    off, limit = struct.unpack_from("<II", source, image.command(FIX)[0] + 8)
    table = off + u32(source, off + 4)
    rel = struct.unpack_from(f"<{u32(source, table)}I", source, table + 4)
    require(
        all(
            struct.unpack_from("<HH", source, table + x + 4) == (PAGE, 7)
            for x in rel
            if x
        ),
        "need 4 KiB ARM64e kernel chains",
    )
    info = prelink_info(codeless)
    entries = {NAME: (image.base, PAD)}
    more = []
    report = {}
    if module is not None:
        info, members, detail, points = lab_module.install(
            image, raw, fixups, module, mode, seg, source_obj, catalogue
        )
        for bundle, entry in members.items():
            more.append(entry)
            entries[bundle] = struct.unpack_from("<QQ", entry, 8)
        report = {"module": detail, "points": points}
    require(len(info) <= PAD, "metadata overflow")
    pos = (len(raw) + PAD - 1) // PAD * PAD + PAD
    section = struct.pack(
        "<16s16sQQ8I",
        b"__info",
        b"__PRELINK_INFO",
        top,
        len(info),
        pos,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    roots.append(seg("__PRELINK_INFO", top, PAD, pos, PAD, 1, section))
    blob = convert(image, roots, raw, fixups)
    if len(blob) > limit:
        # An added page of writable data can enlarge the page-start index.
        # Use the root's final file-backed padding without moving the symbols.
        last = image.segments[-1]
        require(
            module is not None
            and last["name"] == "__LINKEDIT"
            and len(raw) == last["fileoff"] + last["filesize"]
            and len(raw) + len(blob) <= pos - PAD,
            "chain table outgrew reserved space",
        )
        raw[off : off + limit] = bytes(limit)
        off = len(raw)
        raw.extend(blob)
        roots[-2] = seg(
            "__LINKEDIT",
            last["va"],
            last["size"],
            last["fileoff"] + PAD,
            last["filesize"] + len(blob),
            1,
        )
    else:
        raw[off : off + limit] = blob.ljust(limit, b"\0")
    relocate_headers(image, raw, data_end)
    at, n = image.command(5)
    commands = [
        *roots,
        source[at : at + n],
        struct.pack("<4I", FIX, 16, off + PAD, len(blob)),
        struct.pack("<IIQQII24s", ENTRY, 56, image.base, PAD, 32, 0, NAME.encode()),
    ]
    commands.extend(more)
    cmds = b"".join(commands)
    require(len(cmds) + 32 <= PAD, "header overflow")
    hdr = source[:12] + struct.pack("<5I", 12, len(commands), len(cmds), 0, 0) + cmds
    result = (hdr.ljust(PAD, b"\0") + raw).ljust(pos, b"\0") + info.ljust(PAD, b"\0")
    kc = reader.Image(result)
    member = reader.Image(result, PAD)
    require(
        kc.entries == entries and kc.fixups() == fixups,
        "fixup round trip failed",
    )
    require(member.symbols() == image.symbols(), "symbol table changed")
    if module is not None:
        report["module"].update(lab_module.verify(reader, kc, image, points))
    require(
        kc.kind == 12
        and member.kind == 2
        and member.command(FIX) is None
        and len(kc.sections) == 1
        and kc.read(top, len(info)) == info,
        "unexpected fileset metadata",
    )
    for name in ("__KLD", "__TEXT_EXEC"):
        code = next(s for s in image.segments if s["name"] == name)
        require(
            kc.read(code["va"], code["filesize"])
            == image.read(code["va"], code["filesize"]),
            "changed executable segment",
        )
    mapped = image.mapped()
    require(
        all(
            any(lo <= target < hi for lo, hi in mapped)
            for target, *_ in fixups.values()
        ),
        "unmapped pointer target",
    )
    return result, {
        **report,
        "entries": list(entries),
        "fixups": len(fixups),
        "authenticated": sum(r[1] for r in fixups.values()),
        "code_identical": True,
        "fixups_equal": True,
        "external_extensions": 0,
        **({"lab_executables": len(more)} if module is not None else {}),
        "lab_metadata_records": int(codeless),
        "sha256": hashlib.sha256(result).hexdigest(),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("member", "link", "prelink", "out", "json"):
        p.add_argument("--" + k, required=True, type=Path)
    p.add_argument(
        "--codeless", action="store_true", help="include a single lab metadata record"
    )
    a = p.parse_args()
    require(
        a.out.resolve() != a.json.resolve()
        and not a.out.exists()
        and not a.json.exists(),
        "use new output paths",
    )
    link = json.loads(a.link.read_text())
    require(
        link["member_offset"] == PAD
        and link["threaded_relink_identical"]
        and link["undefined_symbols"] == 0,
        "wrong build",
    )
    data, report = assemble(
        readers(a.prelink),
        pinned(a.member, link["chained_sha256"]),
        codeless=a.codeless,
    )
    with a.out.open("xb") as f:
        f.write(data)
    with a.json.open("x") as f:
        f.write(
            json.dumps(dict(report, member_sha256=link["chained_sha256"]), indent=2)
            + "\n"
        )
