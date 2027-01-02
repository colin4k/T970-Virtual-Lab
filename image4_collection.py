"""Private 25F71 VMA2 Image4 experiment. Only build in an ephemeral directory."""

import itertools
import json
import plistlib
import re
import struct
import subprocess
from pathlib import Path

import extension_audit as audit
import lab_fileset as lab
from inventory import require
from lab_fileset import PAD, VA
from linked_boot import digest
from tools.xnu import macos265
from tools.xnu import verify_provider as build
from tools.xnu.fetch_kc import pinned

MASK = (1 << 64) - 1
REGIONS = (
    ("-Wl,-segment_order,__TEXT", "__LAB_HEADER", "r--", 0x190000, 0x780000),
    ("__LASTDATA_CONST", "__LAB_CONST", "r--", 0x8B4000, 0xE98000),
    ("__LAB_CONST", "__LAB_FRONT", "r-x", 0xE98000, 0x2088000),
    ("__TEXT_EXEC", "__LAB_CODE", "r-x", 0x29DC000, 0x354C000),
    ("__DATA", "__LAB_DATA", "rw-", 0x36AC000, 0x3BA0000),
)
# Two copies of the same inline constant table contain a word resembling
# a B instruction. Verify both windows against the pinned input.
LITERALS = {0x2A028CC, 0x2A0980C}
WINDOW = "1c3055a260a2a2d726ff4558ec5379bae86b83c24a9d60bf08fffa4836d0a8b5"


def early_link(work, folder, base):
    # Build the UniXNU registration hook in a private copy. Only the kext
    # loader translation unit changes. Reuse the stock kernel PRNG object.
    path = "libkern/c++/OSKext.cpp"
    src = work / "xnu-kernel" / path
    copy = folder / path
    copy.parent.mkdir(parents=True)
    copy.write_bytes(
        pinned(src, "9de4165fa6399f653e0bc5c1eeb0ac37af0e02f9f36655e96a749ec632547d2c")
    )
    patch = pinned(
        work / "core/patches/xnu-12377/native-security-init.patch",
        "03f8feda7480bd915ca19d1f040ed590c8474847de89b237914de3f6673b2943",
    )
    env = build.environment(work)
    subprocess.run(
        ["git", "apply", "-"],
        input=patch,
        cwd=folder,
        env=dict(env, GIT_CEILING_DIRECTORIES=str(folder.parent)),
        check=True,
    )
    obj = base / "libkern/DEVELOPMENT/OSKext.cpo"
    entry = json.loads(Path(str(obj) + ".json").read_text().strip().rstrip(","))
    cmd = entry["arguments"]
    require(
        entry["directory"] == str(obj.parent)
        and cmd.count(str(src)) == 1
        and cmd.count("-o") == 1
        and cmd[cmd.index("-o") + 1] == obj.name
        and "-fptrauth-function-pointer-type-discrimination" in cmd,
        "unexpected OSKext flags",
    )
    output = folder / obj.name
    cmd[cmd.index(str(src))] = str(copy)
    cmd[cmd.index("-o") + 1] = str(output)
    subprocess.run(cmd, env=env, cwd=obj.parent, check=True)

    def normalized(text):
        return (
            text.replace(str(folder.resolve()), "<private>")
            .replace(str(base), "<base>")
            .replace(str(work), "<work>")
        )

    compile_record = {
        "source_relative": path,
        "source_sha256": digest(copy.read_bytes()),
        "arguments_sha256": digest(
            "\0".join(normalized(str(token)) for token in cmd).encode()
        ),
        "record_sha256": digest(Path(str(obj) + ".json").read_bytes()),
        "object_sha256": digest(output.read_bytes()),
    }
    (folder / "OSKext.compile.json").write_text(
        json.dumps(compile_record, ensure_ascii=False, indent=2) + "\n"
    )
    lines = (base / "link.filelist").read_text().splitlines()
    require(lines.count(str(obj)) == 1, "unexpected OSKext object count")
    lines[lines.index(str(obj))] = str(output)
    filelist = folder / "link.filelist"
    filelist.write_text("\n".join(lines) + "\n")
    return filelist


def reuse_filelist(lines, base, reuse):
    """Rewrite one filelist entry per mapping; empty reuse returns a copy."""
    updated = list(lines)
    if not reuse:
        return updated
    for old, new in reuse.items():
        old_text = str(old)
        new_text = str(new)
        require(updated.count(old_text) == 1, "expected one link entry to replace")
        require(
            Path(new_text).is_file() and "," not in new_text,
            "replacement object missing or invalid",
        )
        updated[updated.index(old_text)] = new_text
    return updated


def link(work, folder, early=False, *, reuse=None):
    work = work.resolve()
    base = work / "ios-obj-kernel" / build.TARGET
    regions = []
    for after, name, prot, lo, hi in REGIONS:
        region = folder / name
        with region.open("xb") as f:
            f.truncate(hi - lo)
        regions.append((after, name, prot, region.resolve()))
    target = folder / "big.macho"
    if reuse is None:
        filelist = (
            early_link(work, folder.resolve(), base)
            if early
            else base / "link.filelist"
        )
    else:
        oskext = str(base / "libkern/DEVELOPMENT/OSKext.cpo")
        require(early == (oskext in reuse), "OSKext reuse must match early mode")
        lines = (base / "link.filelist").read_text().splitlines()
        filelist = folder / "link.filelist"
        filelist.write_text("\n".join(reuse_filelist(lines, base, reuse)) + "\n")
    build.relink(
        base,
        filelist,
        target.resolve(),
        build.environment(work),
        chained=True,
        member=True,
        regions=regions,
    )
    return target


def validate_branch(pc, target):
    """Semantic verdict for one branch pair: None, branch-alignment or branch-range."""
    if not isinstance(pc, int) or not isinstance(target, int):
        return "branch-alignment"
    if pc % 4 or target % 4:
        return "branch-alignment"
    distance = target - pc
    if not -(1 << 27) <= distance < 1 << 27:
        return "branch-range"
    return None


def branch(pc, target):
    distance = target - pc
    require(validate_branch(pc, target) is None, "invalid branch displacement")
    return 0x14000000 | ((distance // 4) & 0x3FFFFFF)


def validate_segments(segments, reserved):
    """Half-open segment placement: None, segment-overlap or reserved-overlap."""
    ordered = sorted((int(start), int(end)) for start, end in segments)
    for start, end in ordered:
        if end <= start:
            return "segment-overlap"
    for (_first_start, first_end), (second_start, _second_end) in itertools.pairwise(
        ordered
    ):
        if second_start < first_end:
            return "segment-overlap"
    for start, end in ordered:
        if not any(lo <= start and end <= hi for lo, hi, _mode in reserved):
            return "reserved-overlap"
    return None


def chain_fields(word):
    """Split a chained fixup word into its stored fields."""
    return {
        "target": word & 0x3FFFFFFF,
        "div": (word >> 32) & 0xFFFF,
        "addrDiv": (word >> 48) & 1,
        "key": (word >> 49) & 3,
        "auth": (word >> 63) & 1,
        "stride": (word >> 51) & 0xFFF,
    }


def validate_chain_word(word, record, site, following):
    """Compare a stored fixup word with the expected fields.

    Returns None when every field matches, otherwise ``("auth-mismatch", field)``
    naming the first field that differs.
    """
    expected = chain_word(site, following, record)
    if word == expected:
        return None
    stored = chain_fields(word)
    wanted = chain_fields(expected)
    for field in ("auth", "key", "div", "addrDiv", "stride", "target"):
        if stored[field] != wanted[field]:
            return ("auth-mismatch", field)
    return ("auth-mismatch", "unknown")


def chain_word(site, following, record):
    target, auth, key, div, ad = record
    stride = (following - site) // 4 if following // 4096 == site // 4096 else 0
    require(
        site % 4 == following % 4 == 0
        and (not following or following > site)
        and 0 <= stride < 1024
        and 0 <= target - VA < 1 << 30,
        "bad chain",
    )
    word = (stride << 51) | (target - VA)
    if auth:
        word |= 1 << 63 | key << 49 | ad << 48 | div << 32
    return word


def install(raw, image, reserved, delta):
    for s in image.segments:
        a = s["command_offset"] - PAD
        if s["name"] == "__LINKEDIT":
            continue
        p = s["fileoff"] - PAD
        size = s["size"]
        prot = struct.unpack_from("<II", image.data, a + PAD + 56)
        contain = validate_segments([(p + PAD, p + PAD + size)], reserved) is None
        mode_ok = any(
            lo <= p + PAD
            and p + PAD + size <= hi
            and (
                prot[1] == mode
                or (s["name"] == "__DATA_CONST" and mode == 1 and prot == (3, 3))
            )
            for lo, hi, mode in reserved
        )
        require(
            s["va"] + delta == VA + s["fileoff"]
            and size == s["filesize"]
            and contain
            and mode_ok
            and not any(raw[p : p + size]),
            "overlap or unexpected mapping",
        )
        raw[p : p + size] = image.read(s["va"], size)
    for s in image.segments:
        a = s["command_offset"] - PAD
        if s["name"] == "__LINKEDIT":
            struct.pack_into("<QQQQ", raw, a + 24, 0, 0, 0, 0)
            continue
        for x in [a + 24] + [a + 104 + j * 80 for j in range(lab.u32(raw, a + 64))]:
            struct.pack_into("<Q", raw, x, struct.unpack_from("<Q", raw, x)[0] + delta)
    for c, a, z in image.commands:
        if c == 2:
            struct.pack_into("4I", raw, a - PAD + 8, 0, 0, 0, 0)


def assemble(reader, source, original, early=False):
    require(digest(original) == macos265.CACHES["vma2"][-1], "wrong VMA2 collection")
    native = reader.Image(source)
    cache = reader.Image(original)
    _, bundles, images, apple = audit.components(reader, cache)
    view = fixed_view(reader, original)
    require(
        len(images) == 6 and len(bundles) == 13 and native.base == VA + PAD,
        "unexpected closure",
    )
    roots, top, end = lab.root_segments(native, module=True, front=True)
    segments = {s["name"]: s for s in native.segments}
    reserved = []
    for _, n, prot, lo, hi in REGIONS:
        s = segments[n]
        require(
            s["va"] == VA + lo
            and s["fileoff"] == lo - PAD
            and s["size"] == s["filesize"] == hi - lo
            and not any(native.read(s["va"], hi - lo)),
            "reservation moved: " + n,
        )
        reserved.append((lo, hi, {"r--": 1, "r-x": 5, "rw-": 3}[prot]))
    raw = bytearray(source)
    sy = apple.symbols()
    ns = reader.external_definitions(native)
    owner = reader.owner_of(cache, original)
    fix = native.fixups()
    base_count = len(fix)
    delta = VA - cache.base
    bridges = {}
    tables = set()

    def bind(t):
        if owner(t) in images:
            return t + delta
        require(owner(t) == lab.NAME, "target outside dependency closure")
        matches = {ns[s] for s in sy.get(t, ()) if s in ns}
        require(len(matches) == 1, "unresolved or ambiguous kernel import")
        return matches.pop()

    more = []
    for n, i in images.items():
        install(raw, i, reserved, delta)
        d = bundles[n]
        for key in (
            "_PrelinkExecutableLoadAddr",
            "_PrelinkExecutableSourceAddr",
            "_PrelinkKmodInfo",
        ):
            d[key] = (d[key] & MASK) + delta
        k = d["_PrelinkKmodInfo"]
        require(
            struct.unpack_from("<Q", raw, k - VA - PAD + 156)[0] == i.base,
            "bad kmod base",
        )
        struct.pack_into("<Q", raw, k - VA - PAD + 156, i.base + delta)
        name = n.encode() + b"\0"
        name = name.ljust((len(name) + 7) & ~7, b"\0")
        more.append(
            struct.pack(
                "<IIQQII",
                lab.ENTRY,
                32 + len(name),
                i.base + delta,
                i.base - cache.base,
                32,
                0,
            )
            + name
        )
        t = next(s for s in i.segments if s["name"] == "__TEXT_EXEC")
        for off in range(t["fileoff"], t["fileoff"] + t["filesize"], 4):
            instruction = lab.u32(original, off)
            if instruction & 0x7C000000 != 0x14000000:
                continue
            if off in LITERALS:
                require(
                    digest(original[off - 32 : off + 32]) == WINDOW,
                    "changed literal table",
                )
                tables.add(off)
                continue
            imm = instruction & 0x3FFFFFF
            target = cache.base + off + ((imm ^ 0x2000000) - 0x2000000) * 4
            if owner(target) != lab.NAME:
                continue
            v = bind(target)
            a = target - cache.base - PAD
            w = branch(target + delta, v)
            require(
                0x2BF8000 <= a + PAD < 0x354C000
                and lab.u32(raw, a) in (0, w)
                and native.section(v)["segment"] == "__TEXT_EXEC",
                "invalid branch destination",
            )
            struct.pack_into("<I", raw, a, w)
            bridges[target + delta] = v
    require(tables == LITERALS, "missing literal tables")
    for a, (t, *flags) in cache.fixups().items():
        if owner(a) in images:
            require(a + delta not in fix, "fixup collision")
            fix[a + delta] = (bind(t), *flags)
    sites = sorted(fix)
    for a, b in zip(sites, sites[1:] + [0], strict=True):
        struct.pack_into("<Q", raw, a - VA - PAD, chain_word(a, b, fix[a]))

    initializer = audit.address(images[audit.AMFI], "_amfi_register_mac_policy") + delta
    if early:
        require(
            bundles[audit.AMFI].get("AppleSecurityExtension") is True
            and images[audit.AMFI].section(initializer - delta)["segment"]
            == "__TEXT_EXEC",
            "invalid AMFI entry",
        )
        bundles[audit.AMFI]["_NativePrelinkEarlySecurityInit"] = initializer
    xml = plistlib.dumps({"_PrelinkInfoDictionary": list(bundles.values())})
    info = (
        re.sub(
            rb"<integer>(-?[0-9]+)</integer>",
            lambda m: (
                b'<integer size="64">' + hex(int(m[1]) & MASK).encode() + b"</integer>"
            ),
            xml,
        )
        + b"\0"
    )
    size = (len(info) + PAD - 1) & -PAD
    roots.append(lab.seg("__PRELINK_INFO", top, size, top - VA, size, 1))
    blob = lab.convert(native, roots, raw, fix)
    off, limit = struct.unpack_from("<II", raw, native.command(lab.FIX)[0] + 8)
    raw[off : off + limit] = bytes(limit)
    off = len(raw)
    raw.extend(blob)
    last = segments["__LINKEDIT"]
    require(last["fileoff"] + last["filesize"] == off, "unexpected linkedit")
    pos = ((len(raw) + PAD - 1) & -PAD) + PAD
    top = VA + pos
    roots[-2] = lab.seg(
        "__LINKEDIT",
        last["va"],
        top - last["va"],
        last["fileoff"] + PAD,
        len(raw) - last["fileoff"],
        1,
    )
    section = struct.pack(
        "<16s16sQQ8I", b"__info", b"__PRELINK_INFO", top, len(info), pos, *([0] * 7)
    )
    roots[-1] = lab.seg("__PRELINK_INFO", top, size, pos, size, 1, section)

    # XNU maps coalesced executable pages before its own text OR after
    # __LAST. The trailing RX reservation here precedes __KLD, so include
    # it in the native RX mapping. Never give it write permission.
    text = segments["__TEXT_EXEC"]
    tail = segments["__LAB_CODE"]
    require(
        text["va"] + text["size"] == tail["va"]
        and tail["va"] + tail["size"] == segments["__KLD"]["va"],
        "unexpected RX layout",
    )
    for field in (32, 48):
        struct.pack_into(
            "<Q", raw, text["command_offset"] + field, text["size"] + tail["size"]
        )
    lab.relocate_headers(native, raw, end)
    at, n = native.command(5)
    commands = [
        *roots,
        source[at : at + n],
        struct.pack("<4I", lab.FIX, 16, off + PAD, len(blob)),
        struct.pack(
            "<IIQQII24s", lab.ENTRY, 56, native.base, PAD, 32, 0, lab.NAME.encode()
        ),
        *more,
    ]
    cmd = b"".join(commands)
    head = source[:12] + struct.pack("<5I", 12, len(commands), len(cmd), 0, 0) + cmd
    require(len(head) <= PAD, "header overflow")
    out = (head.ljust(PAD, b"\0") + raw).ljust(pos, b"\0") + info.ljust(size, b"\0")
    kc = reader.Image(out)
    require(
        kc.fixups() == fix and set(kc.entries) == {lab.NAME, *images},
        "collection mismatch",
    )
    for s in kc.segments:
        maximum, initial = struct.unpack_from("<II", out, s["command_offset"] + 56)
        require(maximum == initial and initial in (1, 3, 5), "root protection mismatch")
    require(
        len(bridges) == 357 and len(fix) - base_count == 12677,
        "unexpected VMA2 import counts",
    )
    for pc, target in bridges.items():
        require(lab.u32(out, pc - VA) == branch(pc, target), "modified kernel bridge")
    starts = {}
    for n, i in images.items():
        s = next(s for s in i.segments if s["name"] == "__TEXT_EXEC")
        require(
            kc.read(s["va"] + delta, s["size"]) == cache.read(s["va"], s["size"]),
            "changed extension code",
        )
        for sect in i.sections:
            if sect["name"] == "__fips_hmacs":
                require(
                    kc.read(sect["va"] + delta, sect["size"])
                    == cache.read(sect["va"], sect["size"]),
                    "changed integrity field",
                )
        starts[n] = fix[bundles[n]["_PrelinkKmodInfo"] + 180][0]
    for n in ("__TEXT_EXEC", "__KLD"):
        s = segments[n]
        require(
            kc.read(s["va"], s["size"]) == native.read(s["va"], s["size"]),
            "changed kernel code",
        )
    require(
        audit.address(images[audit.AMFI], "_AMFI") + delta == VA + 0xA69F30,
        "unexpected AMFI interface",
    )
    points = {item["address"]: item["name"] for item in extension_points(view, out)}
    interface = audit.address(images[audit.IMAGE4], "___interface") + delta
    return (
        out,
        points,
        interface,
        {
            "early_amfi": early,
            "member_sha256": digest(source),
            "collection_sha256": digest(out),
            "input_sha256": digest(original),
            "amfi_interface_rel": audit.address(images[audit.AMFI], "_AMFI")
            + delta
            - VA,
            "bundles": list(bundles),
            "extensions": list(starts),
            "code_identical": True,
            "integrity_fields_identical": True,
            "bridges": len(bridges),
            "kernel_fixups": base_count,
            "extension_fixups": len(fix) - base_count,
            "fixups_roundtrip": True,
        },
    )


def return_probe(work, member):
    """Compile the return ABI probe against this collection's instruction site."""
    import boot_runs

    data = bytes(member)
    return boot_runs.compile_return_probe(
        work, lambda rel: int.from_bytes(data[rel : rel + 4], "little")
    )


def fixed_view(reader, original):
    """Read-only view of the fixed cache shared by the point and anchor builders.

    Cache images live at the fixed cache base while the collection and the
    linked member live at the kernel base ``VA``; ``delta`` maps one to the
    other and every relative offset is the same in both.
    """
    cache = reader.Image(original)
    _, bundles, images, apple = audit.components(reader, cache)
    return {
        "reader": reader,
        "base": cache.base,
        "delta": VA - cache.base,
        "original": original,
        "images": images,
        "bundles": bundles,
        "apple": apple,
    }


def extension_points(view, collection):
    """Extension observation points from the fixed cache mapped into the collection.

    BR-12: the fixed cache, the collection image and the member symbols are the
    only inputs.  Every extension contributes its startup entry and each
    ``panic_npx`` it contains; ``image4.return``, ``amfi.return`` and
    ``amfi_policy`` are the three extension-return points.  Same-name points at
    several addresses are kept entry by entry.  A missing category, an
    ambiguous site or code that differs from the fixed cache is refused.
    """
    reader = view["reader"]
    base = view["base"]
    delta = view["delta"]
    original = view["original"]
    images = view["images"]
    bundles = view["bundles"]
    cache = reader.Image(original)
    kc = reader.Image(bytes(collection))
    fix = kc.fixups()
    register = audit.address(view["apple"], "_img4_interface_register")
    amfi_register = audit.address(view["apple"], "_amfi_interface_register")
    points = []

    def add(address, name, owner, point_class):
        require(
            isinstance(address, int)
            and not isinstance(address, bool)
            and address >= VA
            and isinstance(name, str)
            and name
            and isinstance(owner, str)
            and owner,
            "observation-incomplete: extension point",
        )
        points.append(
            {
                "address": address,
                "name": name,
                "owner": owner,
                "class": point_class,
            }
        )

    returns = []
    amfi_returns = []
    for name in sorted(images):
        image = images[name]
        section = next(s for s in image.segments if s["name"] == "__TEXT_EXEC")
        require(
            kc.read(section["va"] + delta, section["size"])
            == cache.read(section["va"], section["size"]),
            "digest-mismatch: changed extension code",
        )
        kmod = bundles[name].get("_PrelinkKmodInfo")
        entry = fix.get(kmod + delta + 180) if isinstance(kmod, int) else None
        require(
            isinstance(entry, tuple) and isinstance(entry[0], int),
            "observation-incomplete: extension entry " + name,
        )
        add(entry[0], name, name, "extension-entry")
        for address, names in image.symbols().items():
            if "___panic_npx" in names:
                add(address + delta, "panic_npx", name, "guard-panic")
        for off in range(
            section["fileoff"], section["fileoff"] + section["filesize"], 4
        ):
            instruction = lab.u32(original, off)
            if instruction & 0x7C000000 != 0x14000000:
                continue
            if off in LITERALS:
                require(
                    digest(original[off - 32 : off + 32]) == WINDOW,
                    "changed literal table",
                )
                continue
            imm = instruction & 0x3FFFFFF
            target = base + off + ((imm ^ 0x2000000) - 0x2000000) * 4
            if target == register and name == audit.IMAGE4 and instruction >> 31:
                returns.append(VA + off + 4)
            if target == amfi_register and name == audit.AMFI and instruction >> 31:
                amfi_returns.append(VA + off + 4)
    require(
        len(returns) == 1 and len(amfi_returns) == 1,
        "observation-incomplete: extension return",
    )
    add(returns[0], "image4.return", audit.IMAGE4, "extension-return")
    add(amfi_returns[0], "amfi.return", audit.AMFI, "extension-return")
    add(
        audit.address(images[audit.AMFI], "_amfi_register_mac_policy") + delta,
        "amfi_policy",
        audit.AMFI,
        "extension-return",
    )
    classes = {point["class"] for point in points}
    require(
        classes == {"extension-entry", "extension-return", "guard-panic"},
        "observation-incomplete: extension classes",
    )
    return points


ANCHOR_OWNERS = ("extension", "kernel")


def anchor_ranges(view, anchors, collection=None, member=None):
    """Resolve each fault anchor under its single declared owner (BR-14).

    An extension anchor is resolved in the fixed cache and mapped into the
    collection, where the function bytes must equal the cache bytes.  A kernel
    anchor uses the current member image only.  No fallback between the two
    owners is allowed; an anchor that resolves in both is refused.
    """
    import boot_evidence as be

    base = view["base"]
    delta = view["delta"]
    require(isinstance(anchors, (list, tuple)) and anchors, "range-invalid: anchors")
    result = {}
    kc = view["reader"].Image(bytes(collection)) if collection is not None else None
    cache = view["reader"].Image(view["original"])
    parsed_member = (
        be._parse_macho(member, reason="abi-invalid") if member is not None else None
    )
    for anchor in anchors:
        require(isinstance(anchor, dict), "range-invalid: anchor")
        owner = anchor.get("owner")
        name = anchor.get("name")
        site_rel = anchor.get("site_rel")
        require(owner in ANCHOR_OWNERS, "range-invalid: anchor owner")
        require(isinstance(name, str) and name, "range-invalid: anchor name")
        require(
            isinstance(site_rel, int)
            and not isinstance(site_rel, bool)
            and site_rel >= 0,
            "range-invalid: anchor site",
        )
        if owner == "extension":
            if kc is None:
                raise ValueError("range-invalid: collection required")
            matches = []
            for image_name, image in sorted(view["images"].items()):
                try:
                    section = image.section(base + site_rel)
                except (KeyError, ValueError):
                    section = None
                if section:
                    matches.append((image_name, image, section))
            if not matches:
                raise ValueError("symbol-missing: anchor outside components")
            if len(matches) > 1:
                raise ValueError("symbol-ambiguous: anchor in several components")
            image_name, image, section = matches[0]
            index = {}
            for address, names in image.symbols().items():
                index.setdefault(address - base, set()).update(names)
            starts = sorted(index)
            lower = [entry for entry in starts if entry <= site_rel]
            if not lower:
                raise ValueError("symbol-missing: no function start before anchor")
            start = max(lower)
            names = sorted(index[start])
            if len(names) > 1:
                raise ValueError("symbol-ambiguous: shared address for anchor")
            function = names[0]
            section_rel = section["va"] - base
            section_end = section_rel + section["size"]
            later = [
                entry
                for entry in starts
                if section_rel <= entry < section_end and entry > start
            ]
            function_starts = sorted(
                entry - base
                for entry in image.function_starts()
                if section["va"] <= entry < section["va"] + section["size"]
            )
            later_starts = [entry for entry in function_starts if entry > start]
            candidates = []
            if later:
                candidates.append((min(later), "next-symbol"))
            if later_starts:
                candidates.append((min(later_starts), "function-starts"))
            candidates.append((section_end, "section-end"))
            best = min(entry[0] for entry in candidates)
            order = {"next-symbol": 0, "function-starts": 1, "section-end": 2}
            bound = min(
                (entry for entry in candidates if entry[0] == best),
                key=lambda entry: order[entry[1]],
            )[1]
            if best <= start or not (start <= site_rel < best):
                raise ValueError("range-invalid: anchor range empty")
            size = best - start
            if kc.read(VA + start, size) != cache.read(base + start, size):
                raise ValueError("digest-mismatch: anchor code differs")
            if parsed_member is not None:
                try:
                    be._function_of(member, site_rel, parsed_member)
                except ValueError:
                    pass
                else:
                    raise ValueError("symbol-ambiguous: anchor in both owners")
            resolved = {
                "owner": owner,
                "function": function,
                "start_rel": start,
                "end_rel": best,
                "bound_source": bound,
                "offset_rel": site_rel - start,
                "site_rel": site_rel,
                "component": image_name,
                "section": section["name"],
            }
        else:
            if parsed_member is None:
                raise ValueError("range-invalid: kernel anchor needs member")
            found = be._function_of(member, site_rel, parsed_member)
            for image_name, image in sorted(view["images"].items()):
                try:
                    section = image.section(base + site_rel)
                except (KeyError, ValueError):
                    section = None
                if section:
                    raise ValueError("symbol-ambiguous: anchor in both owners")
            resolved = {
                "owner": owner,
                "function": found["symbol"],
                "start_rel": found["start_rel"],
                "end_rel": found["end_rel"],
                "bound_source": found["bound_source"],
                "offset_rel": site_rel - found["start_rel"],
                "site_rel": site_rel,
                "component": "com.apple.kernel",
                "section": None,
            }
        result[name] = resolved
    return result


def prepare(work, folder, prelink, cache, early=False, *, reuse=None):
    original = pinned(cache, macos265.CACHES["vma2"][-1])
    image = link(work, folder, early, reuse=reuse)
    reader = audit.readers(prelink)
    member, points, interface, meta = assemble(
        reader, image.read_bytes(), original, early
    )
    view = fixed_view(reader, original)
    import boot_runs

    anchors = anchor_ranges(view, boot_runs.FAULT_ANCHORS, member, image.read_bytes())
    meta = {
        **meta,
        "return_abi": return_probe(work, member),
        "fault_anchors": anchors,
        "observation_points": extension_points(view, member),
    }
    return image, (member, points, interface, meta)
