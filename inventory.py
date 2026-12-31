"""Offline inventory for T970. Inputs are ordinary files, never devices."""

import hashlib
import json
import os
import struct
import sys
import tarfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
BLOCK = 4096
CHUNK = 1 << 20
LIMIT = 64 << 30


def require(ok, why):
    if not ok:
        raise ValueError(why)


def profile(tag):
    require(tag in ("DVK5", "DWB2"), "unknown layout")
    return json.loads((HERE / "profiles" / (tag + ".json")).read_text())


def probe_dir():
    root = os.getenv("ODINMAC_ROOT")
    if root:
        return Path(root).expanduser().resolve() / "tools/probe"
    return HERE / "vendor/OdinMac/tools/probe"


def probe():
    # Reuse only the offline APIs of OdinMac. No dependency on pyserial or connected USB.
    root = probe_dir()
    require(
        all((root / n).is_file() for n in ("odin_probe.py", "stock_preview.py")),
        "set ODINMAC_ROOT to the trusted OdinMac checkout (feature/native-cdc-transport)",
    )
    sys.path.insert(0, str(root))
    try:
        import odin_probe
        import stock_preview
    finally:
        sys.path.pop(0)
    return odin_probe, stock_preview


def compare_pit(data, layout):
    pit = probe()[0].parse_pit(data)
    require(pit["entries"] == layout["rows"], "PIT table differs from " + layout["tag"])
    return {
        "entries": pit["count"],
        "sha256": pit["sha256"],
        "csc_byte_match": pit["sha256"] == layout["source_pit_sha256"],
        "table_match": True,
    }


def exact(src, n):
    buf = src.read(n)
    require(len(buf) == n, "truncated image")
    return buf


def measure(src):
    """Track the decoded hash and logical size, including sparse holes. No extraction."""
    sha = hashlib.sha256()
    total = 0

    def take(n):
        nonlocal total
        total += n
        require(total <= LIMIT, "decoded input exceeds 64 GiB")
        buf = exact(src, n)
        sha.update(buf)
        return buf

    initial = take(4)
    sparse = initial == b"\x3a\xff\x26\xed"
    head = b""
    if not sparse:
        require(initial not in (b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18"), "nested LZ4")
        head = initial
        while buf := src.read(CHUNK):
            if len(head) < BLOCK:
                head += buf[: BLOCK - len(head)]
            total += len(buf)
            require(total <= LIMIT, "image exceeds 64 GiB")
            sha.update(buf)
        logical = total
    else:
        major, _, fh, ch, bs, blocks, count, checksum = struct.unpack("<4H4I", take(24))
        require(
            major == 1
            and fh == 28
            and ch == 12
            and bs == BLOCK
            and 0 < blocks <= LIMIT // BLOCK
            and 0 < count <= 1000000,
            "unsupported sparse header",
        )
        logical = blocks * bs
        done = 0
        crc = 0
        for _ in range(count):
            kind, _, n, size = struct.unpack("<HHII", take(ch))
            amount = n * bs
            require(done + n <= blocks, "sparse block overrun")
            if kind == 0xCAC4:
                require(n == 0 and size == ch + 4, "bad sparse CRC chunk")
                # CRC records are optional. Reject if we did not track a CRC.
                require(
                    checksum and struct.unpack("<I", take(4))[0] == crc,
                    "unsupported or bad sparse CRC",
                )
                continue
            expected = {0xCAC1: amount, 0xCAC2: 4, 0xCAC3: 0}.get(kind)
            require(
                n > 0 and expected is not None and size == expected + ch,
                "bad sparse chunk",
            )
            done += n
            pattern = take(4) if kind == 0xCAC2 else bytes(4)
            if kind != 0xCAC1 and not checksum:
                continue
            while amount:
                step = min(CHUNK, amount)
                buf = take(step) if kind == 0xCAC1 else pattern * (step // 4)
                if checksum:
                    crc = zlib.crc32(buf, crc)
                amount -= step
        require(done == blocks and not src.read(1), "sparse length mismatch")
        require(not checksum or checksum == crc, "bad sparse checksum")
    return {
        "logical": logical,
        "decoded": total,
        "sha256": sha.hexdigest(),
        "sparse": sparse,
        "head": head,
    }


def check_header(name, image):
    h, n = image["head"], image["logical"]
    if name in ("boot.img", "recovery.img"):
        require(len(h) >= 48 and h[:8] == b"ANDROID!", "bad Android boot magic")
        version = struct.unpack_from("<I", h, 40)[0]
        page = struct.unpack_from("<I", h, 36)[0] if version <= 2 else 4096
        kernel = struct.unpack_from("<I", h, 8)[0]
        ramdisk = struct.unpack_from("<I", h, 16 if version <= 2 else 12)[0]
        require(
            version <= 4
            and page in (2048, 4096, 8192, 16384)
            and kernel
            and page + ((kernel + page - 1) // page) * page + ramdisk <= n,
            "bad boot header bounds",
        )
    if name == "dtbo.img":
        require(len(h) >= 32, "short DTBO")
        magic, size, header, entry, count, offset, _, _ = struct.unpack_from(">8I", h)
        require(
            magic == 0xD7B7AB1E
            and 32 <= header <= offset
            and entry >= 32
            and count
            and offset + entry * count <= size <= n,
            "bad DTBO bounds",
        )
        require(
            offset + entry * count <= len(h), "DTBO index beyond supported 4 KiB prefix"
        )
        for i in range(count):
            length, pos = struct.unpack_from(">II", h, offset + i * entry)
            require(
                length and offset + entry * count <= pos and pos + length <= size,
                "bad DTBO entry",
            )


def scan(files, layout):
    odin, preview = probe()
    seen, heads, images, archives = set(), {}, [], []
    before = preview.fingerprint(files)
    for slot, path in files.items():
        require(path.is_file() and not path.is_symlink(), "expected a regular file")
        md5 = preview.archive_md5(path) if path.name.endswith(".tar.md5") else "absent"
        require(
            md5 == "match" or (md5 == "absent" and path.suffix == ".tar"),
            "invalid archive or MD5",
        )
        archive = {"slot": slot, "md5": md5, "skipped": []}
        archives.append(archive)
        with tarfile.open(path, "r:") as tar:
            for m in tar:
                name = m.name.removeprefix("./")
                if (m.isdir() and name == "meta-data") or (
                    m.isfile() and name == "meta-data/fota.zip"
                ):
                    archive["skipped"].append(name)
                    continue
                require(
                    m.isfile()
                    and not m.sparse
                    and "/" not in name
                    and "\\" not in name
                    and 0 < m.size <= LIMIT,
                    "unsupported tar member",
                )
                key = name.removesuffix(".lz4")
                require((slot, key) not in seen, "repeated archive member: " + key)
                seen.add((slot, key))
                with tar.extractfile(m) as src:
                    if name.endswith(".pit"):
                        require(
                            slot == "CSC"
                            and "pit" not in archive
                            and m.size <= odin.MAX_PIT,
                            "unexpected PIT",
                        )
                        archive["pit"] = compare_pit(src.read(), layout)
                        continue
                    require(
                        any(e["flash_file"] == key for e in layout["rows"]),
                        "unmapped file: " + key,
                    )
                    img = preview.measure_member(
                        src, name.endswith(".lz4"), consume=measure
                    )
                check_header(key, img)
                head = img.pop("head")
                if key in ("boot.img", "dtbo.img") and slot == "AP":
                    heads[key] = head
                images.append(dict(slot=slot, name=key, **img))
    require(images and before == preview.fingerprint(files), "empty or changed archive")
    return archives, images, heads
