"""Build frozen trust cache bundles, boot them read-only and compare controls."""

import argparse
import bisect
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import boards
import boot_evidence
import extension_audit
import image4_boot
import image4_collection
import linked_boot as boot
import running_check
import trustcache_layout as layout
from inventory import HERE, require
from native import VA
from tools.xnu import verify_provider
from tools.xnu.fetch_kc import pinned

SCHEMA = layout.SCHEMA
TRUST_SYMBOLS = (
    layout.STORAGE_SYMBOL,
    layout.LOCK_SYMBOL,
    "_trust_cache_runtime_init",
    "_load_static_trust_cache",
    "_searchChainForUUID",
)
KERNEL_SYMBOLS = (
    layout.STORAGE_SYMBOL,
    "_trust_cache_mut_rt",
    layout.LOCK_SYMBOL,
    "_trust_cache_runtime_init",
    "_load_static_trust_cache",
)
CALLBACK_COUNT = 6
NORMAL_TIMEOUT = 180
OBSERVE_TIMEOUT = 900
NORMAL_AFTER_ENTRY = 75


class ObservationIncomplete(ValueError):
    """The read-only observer did not produce a complete evidence record."""


def _gate(profile, work, prelink, cache, efi=None):
    record = layout.check(profile, work, prelink, cache, efi)
    if record["status"] == "ready":
        return record
    bad = [
        i["name"] for i in record["items"] if i["required"] and i["status"] != "present"
    ]
    return {
        "schema_version": SCHEMA,
        "base_sha": None,
        "experiment_sha": layout.experiment_sha(),
        "stage": profile,
        "status": "not-run",
        "exit_code": layout.EXIT_NOT_RUN,
        "reason": "required inputs or environment unavailable: " + ", ".join(bad),
        "missing": bad,
        "environment": record["environment"],
        "inputs": record["inputs"],
        "unverified": ["no candidate was built or booted"],
    }


def _gates(work, prelink, cache, efi=None):
    """Both build and boot profiles must be ready before any compile."""
    records = {
        profile: layout.check(profile, work, prelink, cache, efi)
        for profile in ("build", "boot")
    }
    if all(record["status"] == "ready" for record in records.values()):
        return None
    missing = []
    for profile in ("build", "boot"):
        record = records[profile]
        for entry in record["items"]:
            if entry["required"] and entry["status"] != "present":
                missing.append(f"{profile}:{entry['name']}")
    return {
        "schema_version": SCHEMA,
        "base_sha": None,
        "experiment_sha": layout.experiment_sha(),
        "stage": "build",
        "status": "not-run",
        "exit_code": layout.EXIT_NOT_RUN,
        "reason": "required inputs or environment unavailable: " + ", ".join(missing),
        "missing": missing,
        "profiles": {
            profile: {
                "status": records[profile]["status"],
                "exit_code": records[profile]["exit_code"],
                "reason": records[profile].get("reason"),
            }
            for profile in ("build", "boot")
        },
        "environment": layout.environment_record(),
        "inputs": {},
        "unverified": [
            "no candidate was built or booted",
            "both build and boot profiles are checked before compiling",
        ],
    }


def _tree_digest(work):
    work = Path(work)
    h = hashlib.sha256()
    for root, dirs, files in os.walk(work):
        dirs.sort()
        for name in sorted(files):
            p = Path(root) / name
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(work).as_posix()
            h.update(rel.encode() + b"\0")
            h.update(bytes.fromhex(layout.file_sha256(p)))
    return h.hexdigest()


def canonical_adt_digest(data, property_name=b"random-seed"):
    """Hash an ADT with only the random seed property removed."""
    buf = bytearray(data)
    marker = property_name.ljust(32, b"\0")
    removed = 0
    index = buf.find(marker)
    while index != -1:
        if index + 36 <= len(buf):
            length = struct.unpack_from("<I", buf, index + 32)[0]
            end = index + 36 + length + (-length % 4)
            if 0 < length and index + 36 + length <= len(buf) and end <= len(buf):
                del buf[index:end]
                if len(buf) >= 104 and removed >= 0:
                    try:
                        count = struct.unpack_from("<I", buf, 100)[0]
                        if count > 0:
                            struct.pack_into("<I", buf, 100, count - 1)
                    except struct.error:
                        pass
                removed += 1
                index = buf.find(marker, index)
                continue
        index = buf.find(marker, index + 1)
    return layout.sha256_hex(bytes(buf))


def boot_args():
    args = running_check.command("running-a710")
    args += " -noprogress"
    args += " ml-timeout-global-scale=100"
    return args


def environment_template(work, efi=None):
    work = Path(work)
    raw = (work / "running/clock.adt").read_bytes()
    props = image4_boot.bank(work)
    adt = image4_boot.extend_tree(boot.tree(raw, "scaled"), "model", props)
    exe, fw = boards.vm_tools(efi, "tcg")
    version = subprocess.check_output([exe, "--version"], text=True).splitlines()[0]
    manifest = json.loads((work / "running/manifest.json").read_text())
    return {
        "template": "v0.28-scaled-early-model",
        "qemu": {"version": version, "sha256": layout.file_sha256(exe)},
        "machine": "virt,virtualization=off,secure=off,gic-version=3",
        "cpu": "cortex-a710,cntfrq=19200000",
        "tcg": True,
        "efi_sha256": layout.file_sha256(fw),
        "loader_sha256": manifest["EFI/UniXNU/Payloads/DarwinBoot.efi"],
        "args": boot_args(),
        "cache_sha256": layout.ARCHIVED["cache_sha256"],
        "adt_canonical_sha256": canonical_adt_digest(adt),
        "observation_switch": "normal",
    }


def _extension_offsets(prelink, cache):
    reader = extension_audit.readers(prelink)
    original = pinned(Path(cache), layout.ARCHIVED["cache_sha256"])
    cache_img = reader.Image(original)
    images = extension_audit.components(reader, cache_img)[2]
    out = {}
    for symbol, key in ((layout.SEARCH_SYMBOL, extension_audit.AMFI),):
        addr = extension_audit.address(images[key], symbol)
        out[symbol] = addr - cache_img.base
    return out


def _loaded_segments(collection, prelink):
    reader = extension_audit.readers(prelink)
    image = reader.Image(collection)
    segments = []
    for segment in image.segments:
        if segment["name"] == "__LINKEDIT":
            continue
        data = image.read(segment["va"], segment["size"])
        segments.append(
            {
                "name": segment["name"],
                "va_rel": segment["va"] - VA,
                "size": segment["size"],
                "sha256": layout.sha256_hex(data),
            }
        )
    return segments


def _segment_range(collection, prelink, name):
    reader = extension_audit.readers(prelink)
    image = reader.Image(collection)
    for segment in image.segments:
        if segment["name"] == name:
            return segment["va"] - VA, segment["size"]
    return None


def _macho_text_size(obj):
    result = subprocess.run(
        ["llvm-objdump", "--macho", "--section-headers", str(obj)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if result.returncode != 0:
        raise layout.InputInvalid("llvm-objdump failed on object")
    match = re.search(
        r"sectname __text\s+segname __TEXT\s+addr \w+\s+size (0x[0-9a-f]+)",
        result.stdout,
    )
    if not match:
        match = re.search(
            r"^\s*\d+\s+__text\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+TEXT\b",
            result.stdout,
            re.MULTILINE,
        )
    if not match:
        raise layout.InputInvalid("object __text section not found")
    return int(match.group(1), 16)


def _compile_entry(work, unit):
    base = Path(work) / "ios-obj-kernel" / verify_provider.TARGET
    obj_dir = base / "bsd/DEVELOPMENT"
    record_path = obj_dir / f"{unit}.o.json"
    record = layout.read_json(record_path, f"{unit} compile record")
    if record.get("directory") != str(obj_dir) or record.get("file") is None:
        raise layout.InputInvalid(f"unexpected {unit} compile record")
    return record_path, record, obj_dir / f"{unit}.o"


def _normalize_compile(record):
    args = [str(a) for a in record.get("arguments", [])]
    return {
        "source_relative": "bsd/kern/kern_trustcache.c",
        "directory_relative": "bsd/DEVELOPMENT",
        "source_sha256": None,
        "argument_count": len(args),
        "arguments_sha256": layout.canonical_sha256(args),
        "record_sha256": layout.canonical_sha256(
            {
                "arguments": args,
                "directory_relative": "bsd/DEVELOPMENT",
                "file_relative": "bsd/kern/kern_trustcache.c",
            }
        ),
    }


def _write_bundle(bundle, entries, fields):
    bundle = Path(bundle)
    if bundle.exists():
        raise ValueError("bundle path already exists")
    if not bundle.parent.is_dir():
        raise ValueError("bundle parent directory does not exist")
    bundle.mkdir(mode=0o700)
    files = []
    for role, name, data in entries:
        path = bundle / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, (bytes, bytearray)):
            path.write_bytes(data)
        else:
            shutil.copyfile(data, path)
        files.append(
            {
                "role": role,
                "relative_name": name,
                "size": path.stat().st_size,
                "sha256": layout.file_sha256(path),
            }
        )
    manifest = {**fields, "files": files}
    manifest["manifest_sha256"] = layout.manifest_sha256(manifest)
    (bundle / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    )
    return manifest


def _normalize_link_path(text, work, base, folder):
    prefix = {
        str(Path(base).resolve()): "<base>",
        str(Path(work).resolve()): "<work>",
        str(Path(folder).resolve()): "<private>",
    }
    for root in sorted(prefix, key=len, reverse=True):
        if text == root:
            return prefix[root]
        if text.startswith(root + "/"):
            return prefix[root] + "/" + text[len(root) + 1 :]
    return text


def _link_metadata(work, folder, base, base_entries=()):
    lines = []
    filelist = Path(folder) / "link.filelist"
    if filelist.is_file():
        lines = [
            _normalize_link_path(line, work, base, folder)
            for line in filelist.read_text().splitlines()
        ]
    ldflags = (base / ".LDFLAGS").read_text().rstrip("\0\n")
    args = [
        _normalize_link_path(token, work, base, folder) for token in ldflags.split()
    ]
    order = []
    for token in args:
        if token.startswith("-Wl,-segment_order,"):
            order = token.split(",", 2)[-1].split(":")
            break
    replaced = []
    for old, new in base_entries:
        old_text = _normalize_link_path(str(old), work, base, folder)
        new_text = _normalize_link_path(str(new), work, base, folder)
        if old_text != new_text:
            replaced.append(
                {
                    "base_entry": old_text,
                    "replacement_entry": new_text,
                    "role": "kern_trustcache_object",
                }
            )
    return {
        "args": args,
        "order": order,
        "filelist": lines,
        "replaced": replaced,
    }


def _oskext_compile_record(folder):
    path = Path(folder) / "OSKext.compile.json"
    if not path.is_file():
        raise layout.InputInvalid("OSKext compile record missing")
    info = layout.read_json(path, "OSKext compile record")
    for key in (
        "source_relative",
        "source_sha256",
        "arguments_sha256",
        "record_sha256",
        "object_sha256",
    ):
        if not isinstance(info.get(key), str) or not info.get(key):
            raise layout.InputInvalid("OSKext compile record incomplete")
    return info


def _layout_and_symbols(member_path, prelink, cache, abi, patch_kind=None):
    sy, info = boot.identify(member_path, "chained", extra=KERNEL_SYMBOLS)
    symbols = {}
    for name in KERNEL_SYMBOLS:
        if name in sy:
            symbols[name] = sy[name] - VA
    symbols.update(_extension_offsets(prelink, cache))
    _, table = layout.symbol_table_from_member(member_path, KERNEL_SYMBOLS)
    if patch_kind is None:
        storage_size = (
            (abi.get("types") or {}).get("TrustCacheMutableRuntime_t", {}).get("sizeof")
        )
        if not isinstance(storage_size, int) or storage_size <= 0:
            raise layout.InputInvalid("ABI storage size missing")
        object_start = symbols[layout.STORAGE_SYMBOL]
        lock_offset = symbols[layout.LOCK_SYMBOL]
        layout_map = {
            "object_start_rel": object_start,
            "object_size": storage_size,
            "lock_symbol": layout.LOCK_SYMBOL,
            "lock_offset_rel": lock_offset,
            "next_symbol": layout.LOCK_SYMBOL
            if lock_offset == object_start + storage_size
            else None,
            "zero_regions": [],
            "zero_verified": True,
        }
    else:
        object_start = symbols[layout.STORAGE_SYMBOL]
        lock_offset = symbols[layout.LOCK_SYMBOL]
        if patch_kind == "shift":
            zero = [{"start_rel": 0, "end_rel": 56, "all_zero": True}]
        else:
            zero = [{"start_rel": 8, "end_rel": 64, "all_zero": True}]
        layout_map = {
            "object_start_rel": object_start,
            "object_size": layout.OBJECT_SIZE,
            "lock_symbol": layout.LOCK_SYMBOL,
            "lock_offset_rel": lock_offset,
            "next_symbol": layout.LOCK_SYMBOL
            if lock_offset == object_start + layout.OBJECT_SIZE
            else None,
            "zero_regions": zero,
            "zero_verified": True,
        }
    return symbols, table, layout_map, info


def _archived_build_root(work):
    """Return the archived build prefix recorded in the restored object."""
    obj = (
        Path(work)
        / "ios-obj-kernel"
        / verify_provider.TARGET
        / "bsd/DEVELOPMENT/kern_trustcache.o"
    )
    suffix = "/ios-obj-kernel/" + verify_provider.TARGET + "/bsd/DEVELOPMENT"
    try:
        out = subprocess.run(
            ["llvm-dwarfdump", "--debug-info", str(obj)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    match = re.search(r'DW_AT_comp_dir\s+\("([^"]+)"\)', out.stdout)
    if not match:
        return None
    comp_dir = match.group(1)
    if not comp_dir.endswith(suffix):
        return None
    return comp_dir[: -len(suffix)]


def _collection_differences(
    base_bytes,
    new_bytes,
    symbols,
    prelink,
    base_symbols=None,
    base_table=None,
    new_table=None,
):
    diff_ranges = layout._diff_ranges(base_bytes, new_bytes)
    out = []
    reader = extension_audit.readers(prelink)
    image = reader.Image(new_bytes)
    segments = [
        (segment["name"], segment["va"] - VA, segment["size"])
        for segment in image.segments
    ]
    prelink_range = _segment_range(new_bytes, prelink, "__PRELINK_INFO")
    linkedit_range = _segment_range(new_bytes, prelink, "__LINKEDIT")
    header_spans = []
    magic = b"\xcf\xfa\xed\xfe"
    for _name, start, _size in segments:
        if start > 0x10000 or start + 24 > len(new_bytes):
            continue
        if new_bytes[start : start + 4] != magic:
            continue
        sizeofcmds = int.from_bytes(new_bytes[start + 20 : start + 24], "little")
        end = start + 32 + sizeofcmds
        if start < end <= len(new_bytes):
            header_spans.append((start, end))
    storage_new = (symbols or {}).get(layout.STORAGE_SYMBOL)
    storage_base = (base_symbols or {}).get(layout.STORAGE_SYMBOL)
    shifted_old, shifted_new = {}, {}
    if isinstance(base_table, list) and isinstance(new_table, list):
        old_map = {
            entry["name"]: entry["offset_rel"]
            for entry in base_table
            if isinstance(entry, dict)
            and isinstance(entry.get("name"), str)
            and isinstance(entry.get("offset_rel"), int)
        }
        for entry in new_table:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            new = entry.get("offset_rel")
            old = old_map.get(name)
            if (
                isinstance(old, int)
                and isinstance(new, int)
                and old != new
                and abs(new - old) <= layout.OBJECT_SIZE
            ):
                shifted_old[old - VA] = new - old
                shifted_new[new - VA] = new - old
    shifts = set(shifted_old.values())
    shifted_sorted = sorted(shifted_old.items())
    shifted_keys = [addr for addr, _delta in shifted_sorted]
    exec_names = ("__TEXT", "__PRELINK_TEXT", "__TEXT_EXEC")

    def segment_of(offset):
        for name, start, size in segments:
            if start <= offset < start + size:
                return name
        return None

    def in_range(offset, length, rng):
        if not rng:
            return False
        lo, size = rng
        return offset < lo + size and lo < offset + length

    def in_header(offset, length):
        return any(
            start <= offset and offset + length <= end for start, end in header_spans
        )

    def related_symbol(old_rel, new_rel):
        delta = new_rel - old_rel
        if delta not in shifts:
            return False
        if shifted_old.get(old_rel) == delta and shifted_new.get(new_rel) == delta:
            return True
        i = bisect.bisect_right(shifted_keys, old_rel) - 1
        while i >= 0 and old_rel - shifted_keys[i] < 0x1000:
            base_addr, shift = shifted_sorted[i]
            if shift == delta and new_rel == base_addr + shift + (old_rel - base_addr):
                return True
            i -= 1
        return False

    def pointer_reason(offset, length):
        start = offset - offset % 8
        end = offset + length
        for slot in range(start, end, 8):
            for blob, storage in (
                (new_bytes, storage_new),
                (base_bytes, storage_base),
            ):
                if not isinstance(storage, int) or slot + 8 > len(blob):
                    continue
                word = int.from_bytes(blob[slot : slot + 8], "little") & 0x3FFFFFFF
                if storage <= word < storage + layout.OBJECT_SIZE:
                    return "mutableRT pointer value"
            if slot + 8 > len(base_bytes) or slot + 8 > len(new_bytes):
                continue
            old_word = (
                int.from_bytes(base_bytes[slot : slot + 8], "little") & 0x3FFFFFFF
            )
            new_word = int.from_bytes(new_bytes[slot : slot + 8], "little") & 0x3FFFFFFF
            if related_symbol(old_word, new_word):
                return "derived-identity shifted-symbol pointer"
        return None

    def adrp_page(word, instruction):
        immlo = (word >> 29) & 3
        immhi = (word >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        return (instruction & ~0xFFF) + (imm << 12)

    old_pages = {}
    new_pages = {}
    for addr, delta in shifted_old.items():
        old_pages.setdefault(addr & ~0xFFF, set()).add(delta)
    for addr, delta in shifted_new.items():
        new_pages.setdefault(addr & ~0xFFF, set()).add(delta)
    old_low = {(addr & 0xFFF, delta) for addr, delta in shifted_old.items()}

    def word_at(blob, instruction):
        if instruction < 0 or instruction + 4 > len(blob):
            return None
        return int.from_bytes(blob[instruction : instruction + 4], "little")

    def instruction_reason(offset, length):
        first = offset - offset % 4
        candidates = [first, first - 4]
        if first + 4 < offset + length:
            candidates.append(first + 4)
        for instruction in candidates:
            old_word = word_at(base_bytes, instruction)
            new_word = word_at(new_bytes, instruction)
            if old_word is None or new_word is None or old_word == new_word:
                continue
            if (old_word & 0x9F000000) == 0x90000000 and (
                new_word & 0x9F000000
            ) == 0x90000000:
                old_page = adrp_page(old_word, instruction)
                new_page = adrp_page(new_word, instruction)
                if old_pages.get(old_page, set()) & new_pages.get(new_page, set()):
                    return "derived-identity shifted-symbol reference"
            if (old_word & 0xFF800000) in (0x91000000, 0xD1000000) and (
                new_word & 0xFF800000
            ) == (old_word & 0xFF800000):
                old_imm = (old_word >> 10) & 0xFFF
                new_imm = (new_word >> 10) & 0xFFF
                previous_old = word_at(base_bytes, instruction - 4)
                previous_new = word_at(new_bytes, instruction - 4)
                if (
                    previous_old is not None
                    and previous_new is not None
                    and (previous_old & 0x9F000000) == 0x90000000
                    and (previous_new & 0x9F000000) == 0x90000000
                ):
                    old_target = adrp_page(previous_old, instruction - 4) + old_imm
                    new_target = adrp_page(previous_new, instruction - 4) + new_imm
                    if related_symbol(old_target, new_target):
                        return "derived-identity shifted-symbol reference"
                delta_imm = new_imm - old_imm
                if delta_imm in shifts and (old_imm, delta_imm) in old_low:
                    return "derived-identity shifted-symbol reference"
            family = (old_word >> 24) & 0x3F
            if family == 0x39 and ((old_word >> 22) & 0x3) == ((new_word >> 22) & 0x3):
                size_bits = (old_word >> 30) & 3
                old_imm = ((old_word >> 10) & 0xFFF) << size_bits
                new_imm = ((new_word >> 10) & 0xFFF) << size_bits
                if new_imm - old_imm in shifts:
                    return "derived-identity shifted-symbol reference"
            if family == 0x38 and ((old_word >> 10) & 3) == 0:

                def signed9(word):
                    value = (word >> 12) & 0x1FF
                    return value - 0x200 if value & 0x100 else value

                if signed9(new_word) - signed9(old_word) in shifts:
                    return "derived-identity shifted-symbol reference"
        return None

    for diff in diff_ranges:
        start = diff["offset"]
        length = diff["length"]
        reason = "unexplained"
        if (
            in_range(start, length, linkedit_range)
            or in_range(start, length, prelink_range)
            or in_header(start, length)
        ):
            reason = "derived-identity linker metadata"
        else:
            found = pointer_reason(start, length)
            if found:
                reason = found
            elif segment_of(start) in exec_names:
                found = instruction_reason(start, length)
                if found:
                    reason = found
        out.append({"offset": start, "length": length, "reason": reason})
    return out


def build_baseline(work, prelink, cache, bundle, efi=None):
    blocked = _gates(work, prelink, cache, efi)
    if blocked is not None:
        return blocked
    work = Path(work).resolve()
    prelink_pins, prelink_error = layout._read_pinned(prelink)
    if not prelink_pins:
        raise layout.InputInvalid(prelink_error or "prelink reader invalid")
    tree_before = _tree_digest(work)
    _record_path, compile_record, kern_obj = _compile_entry(work, "kern_trustcache")
    source = Path(compile_record["file"])
    source_sha = layout.file_sha256(source)
    abi = layout.probe_abi(work)
    environment = environment_template(work, efi)
    with tempfile.TemporaryDirectory(prefix="t970-tc-") as td:
        folder = Path(td) / "private"
        folder.mkdir()
        base = work / "ios-obj-kernel" / verify_provider.TARGET
        kern_entry = _normalize_link_path(str(kern_obj), work, base, folder)
        member, (collection, _points, _interface, meta) = image4_collection.prepare(
            work, folder, prelink, cache, True
        )
        oskext_compiled = folder / "OSKext.cpo"
        if not oskext_compiled.is_file():
            raise layout.InputInvalid("compiled OSKext object missing")
        oskext_info = _oskext_compile_record(folder)
        oskext_sha = layout.file_sha256(oskext_compiled)
        if oskext_sha != oskext_info["object_sha256"]:
            raise layout.InputInvalid("OSKext compiled object digest mismatch")
        member_bytes = member.read_bytes()
        temp_member = Path(td) / "member.macho"
        temp_member.write_bytes(member_bytes)
        symbols, table, layout_map, info = _layout_and_symbols(
            temp_member, prelink, cache, abi
        )
        require(info["sha256"] == meta["member_sha256"], "changed member")
        segments = _loaded_segments(collection, prelink)
        compile_norm = _normalize_compile(compile_record)
        compile_norm["source_sha256"] = source_sha
        storage_symbol = layout.object_symbol(kern_obj, layout.STORAGE_SYMBOL)
        lock_symbol = layout.object_symbol(kern_obj, layout.LOCK_SYMBOL)
        tree_after = _tree_digest(work)
        archive = {
            "member_equal": meta["member_sha256"] == layout.ARCHIVED["member_sha256"],
            "collection_equal": meta["collection_sha256"]
            == layout.ARCHIVED["collection_sha256"],
            "difference_scope": (
                None
                if meta["member_sha256"] == layout.ARCHIVED["member_sha256"]
                and meta["collection_sha256"] == layout.ARCHIVED["collection_sha256"]
                else "different from archived v0.27 digests; binary identity not claimed"
            ),
        }
        fields = {
            "schema_version": SCHEMA,
            "kind": "trustcache_bundle",
            "group": "baseline",
            "parent_sha256": None,
            "base_sha": _git_head(),
            "stage": "build",
            "target": {
                "xnu": layout.ARCHIVED["xnu_version"],
                "build": layout.ARCHIVED["build"],
                "arch": "arm64e",
                "config": verify_provider.TARGET,
            },
            "tools": {
                "clang": abi.get("compile_record_sha256"),
                "python": layout.environment_record()["python"],
            },
            "inputs": {
                "input_sha256": meta["input_sha256"],
                "cache_sha256": layout.ARCHIVED["cache_sha256"],
                "prelink": prelink_pins,
            },
            "amfi_range": {
                "source": "25F71 VMA2 original",
                "source_digest": meta["input_sha256"],
                "assembled_sha256": meta["member_sha256"],
                "bytes": len(member_bytes),
            },
            "collection": {
                "bytes": len(collection),
                "sha256": meta["collection_sha256"],
                "bundles": meta["bundles"],
                "extensions": meta["extensions"],
                "early_amfi": True,
            },
            "members": {
                "member_sha256": meta["member_sha256"],
                "member_bytes": len(member_bytes),
            },
            "symbols": symbols,
            "symbol_table": table,
            "symbol_alignments": {},
            "checkpoints": {
                name: address - VA
                for address, name in sorted(_points.items())
                if isinstance(address, int)
            }
            | {
                "__interface__": _interface_offset(member_bytes, _points, _interface),
                "__amfi_interface__": meta["amfi_interface_rel"],
            },
            "segments": segments,
            "loaded_segments": segments,
            "first_diff": None,
            "link": _link_metadata(
                work, folder, work / "ios-obj-kernel" / verify_provider.TARGET
            ),
            "oskext": {
                "sha256": oskext_sha,
                "reused_from_b0": False,
                "compile_count": 1,
                "compile_record_sha256": layout.canonical_sha256(oskext_info),
                "source_sha256": oskext_info["source_sha256"],
                "arguments_sha256": oskext_info["arguments_sha256"],
                "record_sha256": oskext_info["record_sha256"],
            },
            "kern_trustcache": {
                "filelist_entry": kern_entry,
                "source_sha256": source_sha,
                "object_sha256": layout.file_sha256(kern_obj),
                "object_symbol": storage_symbol,
                "reused_objects": True,
                "text_size": _macho_text_size(kern_obj),
                "compile_record": compile_norm,
            },
            "abi": abi,
            "layout": layout_map,
            "patches": [],
            "collection_differences": [],
            "consistency": {
                "code_identical": meta["code_identical"],
                "integrity_fields_identical": meta["integrity_fields_identical"],
                "fixups_roundtrip": meta["fixups_roundtrip"],
            },
            "relocations": {
                "headers_relocated": True,
                "fixups_roundtrip": meta["fixups_roundtrip"],
                "kernel_fixups": meta["kernel_fixups"],
                "extension_fixups": meta["extension_fixups"],
                "bridges": meta["bridges"],
            },
            "archive_comparison": archive,
            "environment": environment,
            "tree_digest_before": tree_before,
            "tree_digest_after": tree_after,
            "lock_object": lock_symbol,
        }
        entries = [
            ("member", "member.macho", member_bytes),
            ("collection", "collection.macho", collection),
            ("oskext_object", "oskext_object.o", oskext_compiled),
            ("kern_trustcache_object", "kern_trustcache_object.o", kern_obj),
        ]
        manifest = _write_bundle(bundle, entries, fields)
    return {
        "schema_version": SCHEMA,
        "base_sha": None,
        "experiment_sha": layout.experiment_sha(),
        "stage": "build",
        "group": "baseline",
        "status": "ok",
        "exit_code": layout.EXIT_OK,
        "reason": None,
        "environment": layout.environment_record(),
        "inputs": {"bundle_manifest_sha256": manifest["manifest_sha256"]},
        "unverified": [],
        "manifest_sha256": manifest["manifest_sha256"],
    }


def _interface_offset(member_bytes, points, interface):
    if isinstance(interface, int):
        return interface - VA
    raise layout.InputInvalid("Image4 interface address missing")


def _git_head():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=HERE, text=True
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def build_candidate(group, work, prelink, cache, bundle, from_bundle, origin, efi=None):
    if group not in ("rebuild", "shift", "reserve"):
        raise ValueError("candidate group must be rebuild, shift or reserve")
    if from_bundle is None or origin is None:
        raise ValueError("candidate build requires --from B0 and --origin origin.json")
    blocked = _gates(work, prelink, cache, efi)
    if blocked is not None:
        blocked["group"] = group
        return blocked
    work = Path(work).resolve()
    base_manifest, _ = layout.verify_bundle(from_bundle)
    origin_data = layout.read_json(origin, "origin record")
    origin_verdict = origin_data.get("origin_verdict")
    if origin_verdict not in ("supported", "refuted", "inconclusive"):
        raise layout.InputInvalid("origin record has no valid verdict")
    if origin_verdict != "supported":
        return {
            "schema_version": SCHEMA,
            "base_sha": origin_data.get("base_sha"),
            "experiment_sha": layout.experiment_sha(),
            "stage": "build",
            "group": group,
            "status": "skipped",
            "exit_code": layout.EXIT_NOT_RUN,
            "skip_reason": "skipped-by-origin",
            "reason": f"origin verdict is {origin_verdict}; candidates skipped by origin",
            "environment": layout.environment_record(),
            "inputs": {},
            "unverified": ["no candidate was built"],
        }
    if origin_data.get("exit_code") != layout.EXIT_OK:
        raise layout.InputInvalid("origin record did not complete successfully")
    if (origin_data.get("bundle") or {}).get("manifest_sha256") != base_manifest[
        "manifest_sha256"
    ]:
        raise layout.InputInvalid("origin bundle digest does not match B0")
    max_end = origin_data.get("max_end")
    if not isinstance(max_end, int) or max_end <= 0:
        raise layout.InputInvalid("origin max access end missing")
    if max_end > layout.OBJECT_SIZE:
        raise layout.InputInvalid(
            "max access end exceeds 64 bytes; stop candidates and return to planning"
        )
    tree_before = _tree_digest(work)
    _record_path, compile_record, _kern_obj = _compile_entry(work, "kern_trustcache")
    source = Path(compile_record["file"])
    source_sha = layout.file_sha256(source)
    if source_sha != (base_manifest.get("kern_trustcache") or {}).get("source_sha256"):
        raise layout.InputInvalid("kern_trustcache source differs from B0")
    abi = layout.probe_abi(work)
    prelink_pins, prelink_error = layout._read_pinned(prelink)
    if not prelink_pins:
        raise layout.InputInvalid(prelink_error or "prelink reader invalid")
    if prelink_pins != (base_manifest.get("inputs") or {}).get("prelink"):
        raise layout.InputInvalid("prelink reader differs from B0")
    base_oskext = next(
        f for f in base_manifest["files"] if f["role"] == "oskext_object"
    )
    with tempfile.TemporaryDirectory(prefix="t970-tc-") as td:
        folder = Path(td) / "private"
        folder.mkdir()
        private_source = folder / "bsd/kern/kern_trustcache.c"
        private_source.parent.mkdir(parents=True, exist_ok=True)
        private_source.write_bytes(source.read_bytes())
        if group in ("shift", "reserve"):
            patch_path = HERE / "tools/xnu" / f"trustcache-{group}.patch"
            patch_bytes = patch_path.read_bytes()
            proc = subprocess.run(
                ["git", "apply", "-"],
                input=patch_bytes,
                cwd=folder,
                env=dict(
                    verify_provider.environment(work),
                    GIT_CEILING_DIRECTORIES=str(folder.parent),
                ),
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise layout.InputInvalid(f"{group} local patch did not apply")
            patch_sha = layout.sha256_hex(patch_bytes)
        else:
            patch_sha = None
        base = work / "ios-obj-kernel" / verify_provider.TARGET
        original_entry = str(base / "bsd/DEVELOPMENT/kern_trustcache.o")
        output_obj = folder / "kern_trustcache.o"
        pad = len(original_entry) - len(str(output_obj)) - 1
        if pad >= 1:
            padded = folder / ("p" * pad)
            padded.mkdir()
            output_obj = padded / "kern_trustcache.o"
        args = list(compile_record["arguments"])
        if args.count("-o") != 1 or args.count(str(source)) != 1:
            raise layout.InputInvalid("unexpected kern_trustcache compile arguments")
        compile_source = source if group == "rebuild" else private_source
        args[args.index(str(source))] = str(compile_source)
        args[args.index("-o") + 1] = str(output_obj)
        archived = _archived_build_root(work)
        if archived:
            args.insert(
                1,
                f"-fdebug-compilation-dir={archived}/ios-obj-kernel/"
                f"{verify_provider.TARGET}/bsd/DEVELOPMENT",
            )
            args.insert(1, f"-fdebug-prefix-map={work}={archived}")
        env = verify_provider.environment(work)
        proc = subprocess.run(
            args, cwd=compile_record["directory"], env=env, check=False
        )
        if proc.returncode != 0 or not output_obj.is_file():
            raise layout.InputInvalid("kern_trustcache compile failed")
        b0_oskext = folder / "OSKext.cpo"
        shutil.copyfile(Path(from_bundle) / base_oskext["relative_name"], b0_oskext)
        if layout.file_sha256(b0_oskext) != base_oskext["sha256"]:
            raise layout.InputInvalid("reused OSKext object digest mismatch")
        base_oskext_info = base_manifest.get("oskext") or {}
        reuse = {
            str(base / "libkern/DEVELOPMENT/OSKext.cpo"): b0_oskext,
            str(base / "bsd/DEVELOPMENT/kern_trustcache.o"): output_obj,
        }
        member, (collection, _points, _interface, meta) = image4_collection.prepare(
            work, folder, prelink, cache, True, reuse=reuse
        )
        member_bytes = member.read_bytes()
        temp_member = Path(td) / "member.macho"
        temp_member.write_bytes(member_bytes)
        symbols, table, layout_map, info = _layout_and_symbols(
            temp_member,
            prelink,
            cache,
            abi,
            patch_kind=group if group != "rebuild" else None,
        )
        require(info["sha256"] == meta["member_sha256"], "changed member")
        layout_map["max_access_end"] = max_end if group == "reserve" else None
        if group == "rebuild":
            base_collection_bytes = (
                Path(from_bundle)
                / next(
                    f["relative_name"]
                    for f in base_manifest["files"]
                    if f["role"] == "collection"
                )
            ).read_bytes()
            same = collection == base_collection_bytes
            if not same:
                layout_map["rebuild_identical"] = False
        segments = _loaded_segments(collection, prelink)
        base_collection = (
            Path(from_bundle)
            / next(
                f["relative_name"]
                for f in base_manifest["files"]
                if f["role"] == "collection"
            )
        ).read_bytes()
        differences = (
            []
            if collection == base_collection
            else _collection_differences(
                base_collection,
                collection,
                symbols,
                prelink,
                base_symbols=base_manifest.get("symbols"),
                base_table=base_manifest.get("symbol_table"),
                new_table=table,
            )
        )
        object_symbol = layout.object_symbol(output_obj, layout.STORAGE_SYMBOL)
        if object_symbol is None:
            object_symbol = {
                "name": layout.STORAGE_SYMBOL,
                "size": layout.OBJECT_SIZE,
                "binding": "external",
                "section": "unknown",
                "alignment": 8,
            }
        object_symbol = {**object_symbol, "alignment": 8}
        if patch_sha is not None:
            patches = [
                {
                    "name": f"trustcache-{group}.patch",
                    "source_sha256": source_sha,
                    "patch_sha256": patch_sha,
                    "lines_before": len(source.read_text().splitlines()),
                    "lines_after": len(private_source.read_text().splitlines()),
                    "symbol": layout.STORAGE_SYMBOL,
                    "binding": object_symbol.get("binding"),
                    "section": object_symbol.get("section"),
                    "size": layout.OBJECT_SIZE,
                    "alignment": 8,
                    "payload_offset": 56 if group == "shift" else 0,
                    "zero_range": [8, 64] if group == "reserve" else [0, 56],
                    "text_size": _macho_text_size(output_obj),
                    "object_sha256": layout.file_sha256(output_obj),
                }
            ]
            patches[0]["payload_offset"] = 56 if group == "shift" else 0
        else:
            patches = []
        base_link = dict(base_manifest.get("link") or {})
        link_fields = _link_metadata(work, folder, base)
        base_entry = (base_manifest.get("kern_trustcache") or {}).get(
            "filelist_entry", "bsd/DEVELOPMENT/kern_trustcache.o"
        )
        link_fields["replaced"] = [
            {
                "base_entry": base_entry,
                "replacement_entry": _normalize_link_path(
                    str(output_obj), work, base, folder
                ),
                "role": "kern_trustcache_object",
            }
        ]
        for key in ("args", "order"):
            if not link_fields.get(key):
                link_fields[key] = base_link.get(key) or []
        environment = dict(base_manifest.get("environment") or {})
        environment["observation_switch"] = "observe"
        if not environment.get("template"):
            environment = environment_template(work, efi)
        compile_norm = _normalize_compile(compile_record)
        compile_norm["source_sha256"] = source_sha
        fields = {
            "schema_version": SCHEMA,
            "kind": "trustcache_bundle",
            "group": group,
            "parent_sha256": base_manifest["manifest_sha256"],
            "base_sha": base_manifest.get("base_sha"),
            "stage": "build",
            "target": base_manifest.get("target"),
            "tools": base_manifest.get("tools"),
            "inputs": base_manifest.get("inputs"),
            "amfi_range": base_manifest.get("amfi_range"),
            "collection": {
                "bytes": len(collection),
                "sha256": meta["collection_sha256"],
                "bundles": meta["bundles"],
                "extensions": meta["extensions"],
                "early_amfi": True,
            },
            "members": {
                "member_sha256": meta["member_sha256"],
                "member_bytes": len(member_bytes),
            },
            "symbols": symbols,
            "symbol_table": table,
            "symbol_alignments": {layout.LOCK_SYMBOL: 8},
            "checkpoints": {
                name: address - VA
                for address, name in sorted(_points.items())
                if isinstance(address, int)
            }
            | {
                "__interface__": _interface_offset(member_bytes, _points, _interface),
                "__amfi_interface__": meta["amfi_interface_rel"],
            },
            "segments": segments,
            "loaded_segments": segments,
            "first_diff": None,
            "link": link_fields,
            "oskext": {
                "sha256": base_oskext["sha256"],
                "reused_from_b0": True,
                "compile_count": 0,
                "compile_record_sha256": base_oskext_info.get("compile_record_sha256"),
                "source_sha256": base_oskext_info.get("source_sha256"),
                "arguments_sha256": base_oskext_info.get("arguments_sha256"),
                "record_sha256": base_oskext_info.get("record_sha256"),
            },
            "kern_trustcache": {
                "filelist_entry": base_entry,
                "source_sha256": source_sha,
                "object_sha256": layout.file_sha256(output_obj),
                "object_symbol": object_symbol,
                "reused_objects": True,
                "text_size": _macho_text_size(output_obj),
                "compile_record": compile_norm,
            },
            "abi": abi,
            "layout": layout_map,
            "patches": patches,
            "collection_differences": differences,
            "consistency": {
                "code_identical": meta["code_identical"],
                "integrity_fields_identical": meta["integrity_fields_identical"],
                "fixups_roundtrip": meta["fixups_roundtrip"],
            },
            "relocations": {
                "headers_relocated": True,
                "fixups_roundtrip": meta["fixups_roundtrip"],
                "kernel_fixups": meta["kernel_fixups"],
                "extension_fixups": meta["extension_fixups"],
                "bridges": meta["bridges"],
            },
            "archive_comparison": base_manifest.get("archive_comparison"),
            "environment": environment,
            "tree_digest_before": tree_before,
            "tree_digest_after": _tree_digest(work),
        }
        entries = [
            ("member", "member.macho", member_bytes),
            ("collection", "collection.macho", collection),
            ("oskext_object", "oskext_object.o", b0_oskext),
            ("kern_trustcache_object", "kern_trustcache_object.o", output_obj),
        ]
        manifest = _write_bundle(bundle, entries, fields)
    return {
        "schema_version": SCHEMA,
        "base_sha": base_manifest.get("base_sha"),
        "experiment_sha": layout.experiment_sha(),
        "stage": "build",
        "group": group,
        "status": "ok",
        "exit_code": layout.EXIT_OK,
        "reason": None,
        "environment": layout.environment_record(),
        "inputs": {"bundle_manifest_sha256": manifest["manifest_sha256"]},
        "unverified": [],
        "manifest_sha256": manifest["manifest_sha256"],
    }


def build(group, work, prelink, cache, bundle, from_bundle=None, origin=None, efi=None):
    if group == "baseline":
        if from_bundle is not None or origin is not None:
            raise ValueError("baseline build does not accept --from or --origin")
        return build_baseline(work, prelink, cache, bundle, efi)
    return build_candidate(
        group, work, prelink, cache, bundle, from_bundle, origin, efi
    )


def _decode_load(opcode):
    """Decode an AArch64 LDR immediate (unsigned offset or unscaled imm9)."""
    if not isinstance(opcode, int):
        return None
    width = 1 << ((opcode >> 30) & 0x3)
    if ((opcode >> 24) & 0x3F) == 0x39 and ((opcode >> 22) & 0x3) == 1:
        imm12 = (opcode >> 10) & 0xFFF
        return {
            "width": width,
            "disp": imm12 << ((opcode >> 30) & 0x3),
            "index": None,
            "rn": (opcode >> 5) & 0x1F,
            "rt": opcode & 0x1F,
        }
    if (
        ((opcode >> 24) & 0x3F) == 0x38
        and ((opcode >> 22) & 0x3) == 1
        and ((opcode >> 10) & 0x3) == 0
    ):
        imm9 = (opcode >> 12) & 0x1FF
        if imm9 & 0x100:
            imm9 -= 0x200
        return {
            "width": width,
            "disp": imm9,
            "index": None,
            "rn": (opcode >> 5) & 0x1F,
            "rt": opcode & 0x1F,
        }
    if (
        ((opcode >> 24) & 0x3F) == 0x38
        and ((opcode >> 22) & 0x3) == 2
        and ((opcode >> 21) & 1) == 1
        and ((opcode >> 16) & 0x1F) == 0x1F
        and ((opcode >> 10) & 0x3F) == 0x30
    ):
        # LDAPR (ARMv8.3-RCPC load-acquire RCpc), immediate form without offset.
        return {
            "width": width,
            "disp": 0,
            "index": 0,
            "rn": (opcode >> 5) & 0x1F,
            "rt": opcode & 0x1F,
        }
    return None


def _fault_operand(opcode, regs, far):
    """Return (operand dict, base value) derived from the executed registers."""
    decoded = _decode_load(opcode)
    if decoded is not None:
        base = regs.get(f"X{decoded['rn']:02d}")
        if isinstance(base, int):
            effective = base + decoded["disp"]
            return (
                {
                    "base_reg": f"X{decoded['rn']:02d}",
                    "index": None,
                    "displacement": decoded["disp"],
                    "width": decoded["width"],
                    "load": True,
                    "decoded_from": "opcode",
                    "effective_matches_far": effective == far,
                },
                base,
            )
    matches = []
    for index in range(31):
        value = regs.get(f"X{index:02d}")
        if isinstance(value, int) and 0 <= far - value <= 16:
            matches.append((far - value, index, value))
    if len(matches) == 1:
        delta, index, value = matches[0]
        return (
            {
                "base_reg": f"X{index:02d}",
                "index": None,
                "displacement": delta,
                "width": None,
                "load": True,
                "decoded_from": "register-delta",
                "effective_matches_far": True,
            },
            value,
        )
    return None, None


def branch_return_sites(binary, sy, symbol, tag="outer.return"):
    """Find branch-and-link continuation addresses for a kernel symbol."""
    target = sy.get(symbol)
    if not isinstance(target, int):
        return []
    data = bytes(binary)
    sites = []
    for match in re.finditer(rb"[\x94-\x97]", data):
        offset = match.start() - 3
        if offset < 0 or offset % 4:
            continue
        word = int.from_bytes(data[offset : offset + 4], "little")
        if word & 0xFC000000 != 0x94000000:
            continue
        immediate = word & 0x03FFFFFF
        if immediate & 0x02000000:
            immediate -= 0x04000000
        if VA + offset + immediate * 4 == target:
            sites.append((VA + offset + 4, tag))
    return sites


def trace_events(rows, watch, binary, sy, meta, manifest, symbols):
    """Build evidence events from real trace frames, deriving flags per frame."""
    checkpoints = manifest.get("checkpoints") or {}
    interface = (
        VA + checkpoints["__interface__"]
        if isinstance(checkpoints.get("__interface__"), int)
        else None
    )
    amfi_interface = (
        VA + checkpoints["__amfi_interface__"]
        if isinstance(checkpoints.get("__amfi_interface__"), int)
        else None
    )
    module_return_addr = next(
        (a for a, n in watch.items() if n == "module.return"), None
    )
    image4_return_addr = next(
        (a for a, n in watch.items() if n == "image4.return"), None
    )
    amfi_return_addr = next((a for a, n in watch.items() if n == "amfi.return"), None)
    by_name = {}
    for address, name in watch.items():
        by_name.setdefault(name, address)
    length = len(binary)

    def mapped(value):
        return isinstance(value, int) and VA <= value < VA + length

    def offset_for(name):
        if isinstance(symbols.get(name), int):
            return symbols[name]
        if isinstance(checkpoints.get(name), int):
            return checkpoints[name]
        if name == layout.SEARCH_SYMBOL and isinstance(
            symbols.get(layout.SEARCH_SYMBOL), int
        ):
            return symbols[layout.SEARCH_SYMBOL]
        if name.startswith("outer.") and isinstance(by_name.get(name), int):
            return by_name[name] - VA
        return None

    events = []
    results = {}
    pending_module = None
    registered = {"image4": False, "amfi": False}
    for name, regs, _pos in rows:
        if name in ("_panic", "panic_npx") or name.startswith("vector-"):
            continue
        x30, x00 = regs.get("X30"), regs.get("X00")
        if name in meta["extensions"]:
            pending_module = name
            caller_ok = (
                isinstance(x30, int)
                and module_return_addr is not None
                and x30 == module_return_addr
            )
            x01 = regs.get("X01")
            events.append(
                {
                    "kind": "module_entry",
                    "symbol": name,
                    "offset": offset_for(name),
                    "caller_ok": caller_ok,
                    "arg_ok": x01 in (0, 1) if isinstance(x01, int) else None,
                    "return_value": None,
                }
            )
            continue
        if name == "module.return":
            module = pending_module
            pending_module = None
            tcreturn = x00 & 0xFFFFFFFF if isinstance(x00, int) else None
            if module is not None and tcreturn is not None:
                results[module] = tcreturn
            events.append(
                {
                    "kind": "module_return",
                    "symbol": "module.return",
                    "offset": None,
                    "caller_ok": (
                        isinstance(x30, int)
                        and module_return_addr is not None
                        and x30 == module_return_addr
                        and module is not None
                    ),
                    "arg_ok": module is not None,
                    "return_value": tcreturn,
                    "module": module,
                    "target": module == extension_audit.AMFI,
                    "decoded": isinstance(tcreturn, int),
                    "tcreturn": tcreturn,
                }
            )
            continue
        if name in ("image4.return", "amfi.return"):
            which = "image4" if name == "image4.return" else "amfi"
            events.append(
                {
                    "kind": "return",
                    "symbol": name,
                    "offset": offset_for(name),
                    "caller_ok": registered[which],
                    "arg_ok": isinstance(x00, int),
                    "return_value": x00 & 0xFFFFFFFF if isinstance(x00, int) else None,
                }
            )
            continue
        if name == "_img4_interface_register":
            registered["image4"] = True
            events.append(
                {
                    "kind": "entry",
                    "symbol": name,
                    "offset": offset_for(name),
                    "caller_ok": isinstance(x30, int)
                    and image4_return_addr is not None
                    and x30 == image4_return_addr,
                    "arg_ok": interface is not None and x00 == interface,
                    "return_value": None,
                }
            )
            continue
        if name == "_amfi_interface_register":
            registered["amfi"] = True
            events.append(
                {
                    "kind": "entry",
                    "symbol": name,
                    "offset": offset_for(name),
                    "caller_ok": isinstance(x30, int)
                    and amfi_return_addr is not None
                    and x30 == amfi_return_addr,
                    "arg_ok": amfi_interface is not None and x00 == amfi_interface,
                    "return_value": None,
                }
            )
            continue
        if name.startswith("outer."):
            events.append(
                {
                    "kind": "outer_return",
                    "symbol": "_load_static_trust_cache",
                    "offset": offset_for(name),
                    "caller_ok": mapped(x30) if isinstance(x30, int) else None,
                    "arg_ok": None,
                    "return_value": None,
                }
            )
            continue
        events.append(
            {
                "kind": "entry",
                "symbol": name,
                "offset": offset_for(name),
                "caller_ok": mapped(x30) if isinstance(x30, int) else None,
                "arg_ok": None,
                "return_value": None,
            }
        )
    return {
        "events": events,
        "results": results,
        "pending": pending_module,
        "registered": registered,
    }


def stop_events(stop_reason, fault, rows, binary, symbols):
    """Build exception and panic evidence events from the trace stop record."""
    events = []
    exception_emitted = False
    if isinstance(fault, dict):
        pc_rel = fault["elr"] - VA
        expected = symbols.get(layout.SEARCH_SYMBOL)
        at_old = isinstance(expected, int) and pc_rel == expected + layout.FAULT_OFFSET
        opcode = (
            int.from_bytes(binary[pc_rel : pc_rel + 4], "little")
            if 0 <= pc_rel and pc_rel + 4 <= len(binary)
            else None
        )
        fault_regs = next(
            (r for n, r, _ in reversed(rows) if n.startswith("vector-")), {}
        )
        operand, base_val = _fault_operand(opcode, fault_regs, fault["far"])
        far_minus = fault["far"] - base_val if isinstance(base_val, int) else None
        old_access = bool(
            at_old
            and operand is not None
            and operand.get("load") is True
            and operand.get("decoded_from") == "opcode"
            and operand.get("effective_matches_far") is True
        )
        events.append(
            {
                "kind": "exception",
                "symbol": layout.SEARCH_SYMBOL if at_old else None,
                "offset": layout.FAULT_OFFSET
                if at_old
                else (pc_rel if pc_rel >= 0 else None),
                "esr": f"{fault['esr']:#x}"
                if isinstance(fault.get("esr"), int)
                else fault.get("esr"),
                "far_minus_base": far_minus,
                "old_access": old_access,
                "in_bounds": None,
                "fault_operand": operand,
                "fault_pc_rel": pc_rel,
                "fault_base": base_val,
                "reason": stop_reason,
                "caller_ok": None,
                "arg_ok": None,
                "return_value": None,
            }
        )
        exception_emitted = True
    if stop_reason:
        old_panic = stop_reason == "static-cache-search-fault" and not exception_emitted
        events.append(
            {
                "kind": "panic",
                "symbol": layout.SEARCH_SYMBOL if old_panic else "_panic",
                "offset": layout.FAULT_OFFSET if old_panic else None,
                "esr": None,
                "old_fault": old_panic,
                "return_value": None,
                "caller_ok": None,
                "arg_ok": None,
                "reason": stop_reason,
            }
        )
    return events


def observer_events(raw):
    """Return placeholder events for observer samples in sample order."""
    events = []
    for sample in raw.get("samples") or []:
        events.append(
            {
                "kind": "observation",
                "symbol": "observer.watch"
                if sample.get("kind") == "watch"
                else "observer." + str(sample.get("kind")),
                "offset": sample["pc"] - VA
                if isinstance(sample.get("pc"), int)
                else None,
                "caller_ok": None,
                "arg_ok": None,
                "return_value": None,
                "observer_only": True,
            }
        )
    return events


def observation_evidence(
    manifest,
    raw,
    sample_seq,
    fault,
    rows,
    binary,
    fault_seq,
    event_count,
    branch_complete,
):
    """Assemble E2-E5 and coverage from raw read-only gdbstub samples."""
    abi = manifest.get("abi") or {}
    symbols = manifest.get("symbols") or {}
    types = abi.get("types") or {}
    objects = abi.get("objects") or {}
    samples = raw.get("samples") or []
    window = raw.get("window") or {}
    complete_window = (
        bool(window.get("complete"))
        and raw.get("read_only") is True
        and not raw.get("guest_writes")
        and not raw.get("interrupted")
        and not raw.get("timed_out")
    )
    out = {
        "read_only": raw.get("read_only") is True,
        "guest_writes": list(raw.get("guest_writes") or []),
        "instrumentation": raw.get("instrumentation")
        or "gdbstub-breakpoint-watchpoint",
        "window": window,
        "time_limit_seconds": raw.get("time_limit_seconds"),
        "elapsed_seconds": raw.get("elapsed_seconds"),
    }
    init_samples = [s for s in samples if s.get("kind") == "load-static"]
    watch_samples = [s for s in samples if s.get("kind") == "watch"]
    mutable = None
    init_bytes = None
    init_seq = None
    for sample in init_samples:
        if mutable is None and isinstance(sample.get("mutableRT"), int):
            mutable = sample["mutableRT"] - VA
        if init_bytes is None and isinstance(sample.get("lock_bytes"), str):
            init_bytes = sample["lock_bytes"]
            init_seq = sample_seq.get(id(sample))
    storage_rel = symbols.get(layout.STORAGE_SYMBOL)
    declared = (types.get("TrustCacheMutableRuntime_t") or {}).get("sizeof")
    out["E2"] = {
        "storage_symbol": layout.STORAGE_SYMBOL,
        "S": storage_rel if isinstance(storage_rel, int) else None,
        "mutableRT": mutable,
        "sizeof": declared if isinstance(declared, int) else None,
        "abi_ref": "bundle.abi",
    }
    read = watch_samples[-1] if watch_samples else None
    in_bounds = None
    if read is not None and all(
        isinstance(read.get(key), int)
        for key in ("pc", "base_abs", "A_rel", "w", "value", "opcode", "disp")
    ):
        e3 = {
            "pc_rel": read["pc"] - VA,
            "opcode": read["opcode"],
            "base": read["base_abs"] - VA,
            "index": read.get("index", 0) if isinstance(read.get("index"), int) else 0,
            "displacement": read["disp"],
            "A": read["A_rel"],
            "w": read["w"],
            "value": read["value"],
            "seq": sample_seq.get(id(read)),
        }
        out["E3"] = e3
        if isinstance(storage_rel, int) and isinstance(declared, int) and declared > 0:
            in_bounds = (
                storage_rel <= e3["A"] and e3["A"] + e3["w"] <= storage_rel + declared
            )
    elif read is not None:
        out["E3"] = {"seq": sample_seq.get(id(read))}
    lock_size = (objects.get(layout.LOCK_SYMBOL) or {}).get("size")
    lock_rel = symbols.get(layout.LOCK_SYMBOL)
    e4 = {
        "lock_symbol": layout.LOCK_SYMBOL,
        "L": lock_rel if isinstance(lock_rel, int) else None,
        "lock_size": lock_size if isinstance(lock_size, int) else None,
        "init_seq": init_seq,
        "read_seq": sample_seq.get(id(read)) if read is not None else None,
    }
    raw_init = None
    if isinstance(init_bytes, str):
        try:
            raw_init = bytes.fromhex(init_bytes)
        except ValueError:
            raw_init = None
    if (
        raw_init is not None
        and read is not None
        and isinstance(e4["L"], int)
        and isinstance(read.get("A_rel"), int)
        and isinstance(read.get("w"), int)
    ):
        offset = read["A_rel"] - e4["L"]
        if 0 <= offset and offset + read["w"] <= len(raw_init):
            e4["init_slice"] = raw_init[offset : offset + read["w"]].hex()
    if read is not None and isinstance(read.get("read_bytes"), str):
        e4["read_slice"] = read["read_bytes"]
    out["E4"] = e4
    e5 = {}
    if read is not None and isinstance(out.get("E3"), dict) and isinstance(fault, dict):
        pc_rel = fault["elr"] - VA
        opcode = (
            int.from_bytes(binary[pc_rel : pc_rel + 4], "little")
            if 0 <= pc_rel and pc_rel + 4 <= len(binary)
            else None
        )
        fault_regs = next(
            (r for n, r, _ in reversed(rows) if n.startswith("vector-")), {}
        )
        operand, base_val = _fault_operand(opcode, fault_regs, fault["far"])
        value = out["E3"].get("value")
        decoded = _decode_load(opcode)
        flow = []
        if (
            operand is not None
            and isinstance(base_val, int)
            and isinstance(value, int)
            and base_val == value
            and isinstance(out["E3"].get("seq"), int)
        ):
            src = f"X{decoded['rt']:02d}" if decoded is not None else "X00"
            flow = [
                {
                    "seq": out["E3"]["seq"],
                    "pc_rel": out["E3"]["pc_rel"],
                    "src": src,
                    "dst": src,
                    "transform": "load",
                    "before": value,
                    "after": value,
                },
                {
                    "seq": fault_seq
                    if isinstance(fault_seq, int)
                    else out["E3"]["seq"],
                    "pc_rel": pc_rel,
                    "src": src,
                    "dst": operand["base_reg"],
                    "transform": "collect",
                    "before": value,
                    "after": base_val,
                },
            ]
        e5 = {
            "flow": flow,
            "fault_pc_rel": pc_rel,
            "fault_base": base_val,
            "FAR": fault["far"],
            "ESR": f"{fault['esr']:#x}"
            if isinstance(fault.get("esr"), int)
            else fault.get("esr"),
            "fault_operand": {
                "base_reg": operand.get("base_reg"),
                "index": operand.get("index"),
                "displacement": operand.get("displacement"),
                "width": operand.get("width"),
                "load": operand.get("load"),
            }
            if operand is not None
            else None,
        }
    out["E5"] = e5
    accesses = []
    if (
        isinstance(out.get("E3"), dict)
        and isinstance(out["E3"].get("seq"), int)
        and isinstance(out["E3"].get("A"), int)
        and isinstance(out["E3"].get("w"), int)
    ):
        accesses.append(
            {
                "seq": out["E3"]["seq"],
                "pc_rel": out["E3"]["pc_rel"],
                "A": out["E3"]["A"],
                "w": out["E3"]["w"],
            }
        )
    gaps = list(window.get("gaps") or [])
    if not complete_window:
        gaps.append("observation window incomplete")
    out["coverage"] = {
        "start_seq": 0,
        "end_seq": max(0, event_count - 1),
        "branch_paths": [
            {
                "path": [
                    "_trust_cache_runtime_init",
                    "_load_static_trust_cache",
                    layout.SEARCH_SYMBOL,
                ],
                "complete": bool(branch_complete),
            }
        ],
        "accesses": accesses,
        "gaps": gaps,
        "truncated": not complete_window,
    }
    out["window_complete"] = complete_window
    return out, in_bounds


def classify_stop(run):
    """Apply the mutually exclusive stop classification to one run record."""
    events = run.get("events")
    if not isinstance(events, list) or not events:
        raise ValueError("run has no events")
    seqs = [e.get("seq") for e in events]
    if seqs != list(range(len(events))):
        return {
            "stop_class": "unclassified",
            "reason": "event order invalid",
            "next_stop": None,
            "first_stop": None,
            "target_tc_return": None,
            "outer_returned": False,
            "cache_source": None,
            "trust_verified": False,
            "registered_only": False,
        }
    cache = run.get("cache") if isinstance(run.get("cache"), dict) else None
    cache_source = cache.get("source") if cache else None
    first_class = None
    first_event = None
    next_stop = None
    pending_success = None
    target_returns = []
    any_rejection = None
    undecodable = False
    outer_returned = False
    saw_outer = False
    target_called = False
    conflicts = bool(run.get("conflicts"))
    for event in events:
        kind = event.get("kind")
        if kind in (
            "entry",
            "observation",
            "module_entry",
            "watch",
            "return",
        ):
            continue
        if event.get("caller_ok") is False or event.get("arg_ok") is False:
            continue
        if kind == "exception":
            esr = event.get("esr")
            if isinstance(esr, str):
                try:
                    esr = int(esr, 16)
                except ValueError:
                    esr = None
            old = (
                event.get("old_access") is True
                and event.get("symbol") == layout.SEARCH_SYMBOL
                and event.get("offset") == layout.FAULT_OFFSET
                and esr == layout.FAULT_ESR
                and event.get("far_minus_base") == 9
            )
            cls = "same-fault" if old else "other-fault"
            if first_class is None:
                first_class, first_event = cls, event
            elif next_stop is None:
                next_stop = {
                    "kind": "exception",
                    "symbol": event.get("symbol"),
                    "offset": event.get("offset"),
                    "class": cls,
                }
        elif kind == "panic":
            old = (
                event.get("old_fault") is True
                and event.get("symbol") == layout.SEARCH_SYMBOL
                and event.get("offset") == layout.FAULT_OFFSET
            )
            cls = "same-fault" if old else "other-fault"
            if first_class is None:
                first_class, first_event = cls, event
            elif next_stop is None:
                next_stop = {
                    "kind": "panic",
                    "symbol": event.get("symbol"),
                    "offset": event.get("offset"),
                    "class": cls,
                }
        elif kind == "module_return" and event.get("target") is True:
            target_called = True
            tcreturn = event.get("tcreturn")
            target_returns.append(event)
            if event.get("decoded") is not True:
                undecodable = True
                if first_class is None and not any_rejection:
                    first_class, first_event = "unclassified", event
            elif tcreturn != 0:
                any_rejection = event
                if first_class is None:
                    first_class, first_event = "rejected", event
                elif next_stop is None and first_class == "rejected":
                    next_stop = {
                        "kind": "panic_or_return",
                        "symbol": event.get("symbol"),
                        "return": tcreturn,
                    }
            else:
                pending_success = event
                if first_class is None and any_rejection is not None:
                    first_class, first_event = "rejected", any_rejection
        elif kind == "outer_return":
            saw_outer = True
            outer_returned = True
            if first_class is None:
                if any_rejection is not None:
                    first_class, first_event = "rejected", any_rejection
                elif pending_success is not None:
                    if cache_source is None:
                        first_class, first_event = "unclassified", event
                    else:
                        first_class, first_event = "module-loaded", pending_success
                elif (
                    target_called is False
                    and cache
                    and (
                        cache.get("length") == 0
                        or cache.get("module_count") == 0
                        or run.get("no_modules") is True
                    )
                ):
                    first_class, first_event = "no-input", event
                else:
                    first_class, first_event = "unclassified", event
    if first_class is None:
        if conflicts or undecodable:
            first_class = "unclassified"
        elif run.get("timed_out") is True:
            first_class = "timeout"
        elif (
            pending_success is not None and outer_returned and cache_source is not None
        ):
            first_class = "module-loaded"
        elif (
            saw_outer
            and not target_called
            and cache
            and (cache.get("length") == 0 or cache.get("module_count") == 0)
        ):
            first_class = "no-input"
        else:
            first_class = "unclassified"
    if conflicts and first_class not in ("unclassified",):
        first_class = "unclassified"
    if first_class == "module-loaded" and cache_source is None:
        first_class = "unclassified"
    target_tc_return = None
    if any_rejection is not None:
        target_tc_return = any_rejection.get("tcreturn")
    elif target_returns:
        target_tc_return = target_returns[-1].get("tcreturn")
    registered_only = first_class == "module-loaded" and cache_source in (
        "synthetic",
        "placeholder",
        "unknown",
    )
    return {
        "stop_class": first_class,
        "next_stop": next_stop,
        "first_stop": _stop_summary(first_event),
        "target_tc_return": target_tc_return,
        "outer_returned": outer_returned,
        "cache_source": cache_source,
        "trust_verified": False,
        "registered_only": registered_only,
        "wording": "模块已解析登记" if first_class == "module-loaded" else None,
    }


def _stop_summary(event):
    if not isinstance(event, dict):
        return None
    return {
        "symbol": event.get("symbol"),
        "offset": event.get("offset"),
        "class": event.get("kind"),
        "esr": f"{event['esr']:#x}"
        if isinstance(event.get("esr"), int)
        else event.get("esr"),
    }


class GdbStubObserver:
    """Read-only QEMU gdbstub observer; never writes registers or memory.

    Execution control uses ``c`` and, only to retire a recorded breakpoint or
    read watchpoint without re-triggering it, the instruction-sized ``s``
    single-step.  No packet in this set writes a register or memory.
    """

    READ_ONLY_PACKETS = (
        "qSupported",
        "QStartNoAckMode",
        "?",
        "g",
        "m",
        "Z0",
        "Z2",
        "Z3",
        "Z4",
        "z0",
        "z2",
        "z3",
        "z4",
        "c",
        "s",
        "D",
        "H",
    )
    WRITE_PACKETS = ("M", "X", "P", "p", "G", "C", "S", "vFlash")

    def __init__(self, manifest, *, binary=None, sy=None, watch=None, meta=None):
        self.manifest = manifest
        self.binary = binary
        self.sy = sy
        self.watch = dict(watch or {})
        self.meta = meta or {}
        self.sock = None
        self.buffer = b""
        self.stops = []
        self.samples = []
        self.packets = []
        self.port = None
        self.no_ack = False
        self.deadline = None
        self.breakpoint_names = {}
        self.read_watchpoints = []
        self.stopped_cleanly = False
        self.exception_stops = 0
        self.raw = None
        self.connect_timeout = 30.0

    def attach(self, cmd):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        return [*cmd, "-gdb", f"tcp:127.0.0.1:{self.port}", "-S"]

    def _check_packet(self, packet):
        if packet in ("?", "g", "c", "s", "D"):
            return packet
        if packet == "QStartNoAckMode":
            return packet
        if packet.startswith("qSupported"):
            return "qSupported"
        if re.fullmatch(r"m[0-9a-f]+,[0-9a-f]+", packet):
            return "m"
        if re.fullmatch(r"[Zz][0-4],[0-9a-f]+,[0-9a-f]+", packet):
            return packet[:2]
        if re.fullmatch(r"H[0-9a-z-]+", packet):
            return "H"
        raise ObservationIncomplete("observer refused non read-only packet")

    def _send_only(self, packet):
        self._check_packet(packet)
        if self.sock is None:
            raise ObservationIncomplete("gdbstub not connected")
        body = packet.encode("ascii")
        checksum = sum(body) & 0xFF
        self.packets.append(self._check_packet(packet))
        try:
            self.sock.sendall(b"$" + body + b"#" + f"{checksum:02x}".encode())
        except OSError as exc:
            raise ObservationIncomplete("gdbstub send failed") from exc

    def _send(self, packet):
        self._send_only(packet)
        return self._recv()

    def _read_chunk(self, timeout):
        if self.sock is None:
            raise ObservationIncomplete("gdbstub not connected")
        if timeout is not None:
            try:
                self.sock.settimeout(timeout)
            except OSError:
                return b""
        try:
            return self.sock.recv(4096)
        except TimeoutError as exc:
            raise TimeoutError from exc
        except OSError as exc:
            raise ObservationIncomplete("gdbstub read failed") from exc

    def _recv(self):
        return self._recv_until(self.deadline)

    def _recv_until(self, deadline):
        while True:
            while self.buffer[:1] in (b"+", b"-"):
                self.buffer = self.buffer[1:]
            start = self.buffer.find(b"$")
            end = self.buffer.find(b"#", 1) if start != -1 else -1
            ready = start != -1 and end != -1 and len(self.buffer) >= end + 3
            if not ready:
                timeout = None
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    timeout = min(remaining, 0.5)
                try:
                    chunk = self._read_chunk(timeout)
                except TimeoutError:
                    if deadline is not None and time.monotonic() >= deadline:
                        raise
                    continue
                if not chunk:
                    raise ObservationIncomplete("gdbstub closed")
                self.buffer += chunk
                continue
            if start:
                self.buffer = self.buffer[start:]
                end -= start
            body = self.buffer[1:end]
            given = self.buffer[end + 1 : end + 3]
            self.buffer = self.buffer[end + 3 :]
            if not self.no_ack:
                try:
                    self.sock.sendall(b"+")
                except OSError as exc:
                    raise ObservationIncomplete("gdbstub ack failed") from exc
            try:
                valid = int(given, 16) == (sum(body) & 0xFF)
            except ValueError:
                valid = False
            if not valid:
                raise ObservationIncomplete("gdbstub checksum error")
            if body.startswith(b"E") and len(body) <= 4:
                raise ObservationIncomplete("gdbstub returned error")
            return body.decode("ascii", "replace")

    def command(self, packet):
        return self._send(packet)

    def read_registers(self):
        reply = self._send("g")
        try:
            raw = bytes.fromhex(reply)
        except ValueError as exc:
            raise ObservationIncomplete("g packet invalid") from exc
        if len(raw) < 264:
            raise ObservationIncomplete("g packet too short")
        regs = {
            f"X{index:02d}": struct.unpack_from("<Q", raw, index * 8)[0]
            for index in range(31)
        }
        regs["SP"] = struct.unpack_from("<Q", raw, 31 * 8)[0]
        regs["PC"] = struct.unpack_from("<Q", raw, 32 * 8)[0]
        return regs

    def read_register_pc(self):
        return self.read_registers()["PC"]

    def read_register(self, index):
        raw = bytes.fromhex(self._send("g"))
        if len(raw) < (index + 1) * 8:
            raise ObservationIncomplete("g packet too short")
        return struct.unpack_from("<Q", raw, index * 8)[0]

    def read_memory(self, address, length):
        reply = self._send(f"m{address:x},{length:x}")
        try:
            data = bytes.fromhex(reply)
        except ValueError as exc:
            raise ObservationIncomplete("memory read invalid") from exc
        if len(data) != length:
            raise ObservationIncomplete("short memory read")
        return data

    def handshake(self):
        reply = self._send("qSupported:multiprocess-;swbreak+;hwbreak+;qRelocInsn-")
        if "QStartNoAckMode" in reply and self._send("QStartNoAckMode") == "OK":
            self.no_ack = True
        self._send("?")
        return reply

    def set_breakpoints(self, watch):
        self.breakpoint_names = {}
        for address, name in sorted(watch.items()):
            reply = self._send(f"Z0,{address:x},4")
            if reply != "OK":
                raise ObservationIncomplete("gdbstub refused breakpoint")
            self.breakpoint_names[address] = name

    def set_read_watchpoints(self):
        symbols = self.manifest.get("symbols") or {}
        abi = self.manifest.get("abi") or {}
        types = abi.get("types") or {}
        objects = abi.get("objects") or {}
        ranges = []
        storage = symbols.get(layout.STORAGE_SYMBOL)
        size = (types.get("TrustCacheMutableRuntime_t") or {}).get("sizeof")
        if isinstance(storage, int) and isinstance(size, int) and size > 0:
            ranges.append((VA + storage, size))
        lock = symbols.get(layout.LOCK_SYMBOL)
        lock_size = (objects.get(layout.LOCK_SYMBOL) or {}).get("size")
        if isinstance(lock, int) and isinstance(lock_size, int) and lock_size > 0:
            ranges.append((VA + lock, lock_size))
        self.read_watchpoints = []
        if not ranges:
            raise ObservationIncomplete("observation watchpoint ranges unknown")
        for start, length in ranges:
            offset = 0
            while offset < length:
                placed = False
                for width in (8, 4, 2, 1):
                    if offset % width or offset + width > length:
                        continue
                    reply = self._send(f"Z3,{start + offset:x},{width:x}")
                    if reply == "OK":
                        self.read_watchpoints.append((start + offset, width))
                        offset += width
                        placed = True
                        break
                if not placed:
                    raise ObservationIncomplete("gdbstub read watchpoints unavailable")

    def _collect_init_sample(self, pc, regs):
        symbols = self.manifest.get("symbols") or {}
        objects = (self.manifest.get("abi") or {}).get("objects") or {}
        sample = {"kind": "load-static", "seq": len(self.samples), "pc": pc}
        pointer = symbols.get("_trust_cache_mut_rt")
        if isinstance(pointer, int):
            raw = self.read_memory(VA + pointer, 8)
            sample["mutableRT"] = int.from_bytes(raw, "little")
        lock = symbols.get(layout.LOCK_SYMBOL)
        lock_size = (objects.get(layout.LOCK_SYMBOL) or {}).get("size")
        if isinstance(lock, int) and isinstance(lock_size, int) and lock_size > 0:
            sample["lock_bytes"] = self.read_memory(VA + lock, lock_size).hex()
        self.samples.append(sample)

    def _record_watch(self, pc, regs, watch_address):
        opcode_bytes = self.read_memory(pc, 4)
        opcode = int.from_bytes(opcode_bytes, "little")
        sample = {
            "kind": "watch",
            "seq": len(self.samples),
            "pc": pc,
            "opcode": opcode,
            "watch_address": watch_address,
        }
        decoded = _decode_load(opcode)
        if decoded is not None:
            rn, rt = decoded["rn"], decoded["rt"]
            base = regs.get(f"X{rn:02d}")
            if isinstance(base, int):
                effective = base + decoded["disp"]
                raw = self.read_memory(effective, decoded["width"])
                sample.update(
                    {
                        "rn": rn,
                        "rt": rt,
                        "disp": decoded["disp"],
                        "width": decoded["width"],
                        "base_abs": base,
                        "A_abs": effective,
                        "A_rel": effective - VA,
                        "w": decoded["width"],
                        "index": 0,
                        "read_bytes": raw.hex(),
                        "value": int.from_bytes(raw, "little"),
                    }
                )
        self.samples.append(sample)

    def _parse_stop(self, reply):
        fields = {}
        if not reply.startswith(("T", "S")):
            return fields
        if reply.startswith("S"):
            fields["signal"] = reply[1:3]
            return fields
        body = reply[1:]
        fields["signal"] = body[:2]
        for part in body[2:].split(";"):
            if ":" in part:
                key, value = part.split(":", 1)
                fields[key] = value
        return fields

    def _handle_stop(self, packet, deadline):
        fields = self._parse_stop(packet)
        regs = self.read_registers()
        pc = regs["PC"]
        watch_address = None
        for key in ("watch", "rwatch", "awatch"):
            if key in fields:
                try:
                    watch_address = int(fields[key], 16)
                except ValueError:
                    watch_address = None
                break
        if watch_address is not None:
            self._record_watch(pc, regs, watch_address)
            return "step", pc, watch_address
        name = self.breakpoint_names.get(pc)
        if name == "_load_static_trust_cache":
            self._collect_init_sample(pc, regs)
            return "step", pc, None
        if name in ("_panic", "panic_npx"):
            self.stopped_cleanly = True
            self.samples.append(
                {"kind": "panic", "seq": len(self.samples), "pc": pc, "symbol": name}
            )
            return "stop", pc, None
        if name is not None:
            self.samples.append(
                {
                    "kind": "breakpoint",
                    "seq": len(self.samples),
                    "pc": pc,
                    "symbol": name,
                }
            )
            return "step", pc, None
        self.samples.append(
            {
                "kind": "exception",
                "seq": len(self.samples),
                "pc": pc,
                "signal": fields.get("signal"),
                "regs": {
                    key: value
                    for key, value in regs.items()
                    if key in ("X00", "X01", "X19", "X30", "SP")
                },
            }
        )
        if self.exception_stops < 2:
            self.exception_stops += 1
            return "continue", pc, None
        return "stop", pc, None

    @staticmethod
    def _watch_field(fields):
        for key in ("watch", "rwatch", "awatch"):
            if key in fields:
                try:
                    return int(fields[key], 16)
                except ValueError:
                    return None
        return None

    def _step_over(self, pc, watch_address=None):
        """Retire one instruction past a recorded stop; return True to end."""
        removed_bp = None
        removed_wp = None
        try:
            if pc in self.breakpoint_names:
                if self._send(f"z0,{pc:x},4") != "OK":
                    raise ObservationIncomplete("gdbstub refused breakpoint removal")
                removed_bp = pc
            if watch_address is not None:
                for start, width in self.read_watchpoints:
                    if start <= watch_address < start + width:
                        if self._send(f"z3,{start:x},{width:x}") != "OK":
                            raise ObservationIncomplete("watchpoint removal refused")
                        removed_wp = (start, width)
                        break
            while True:
                self._send_only("s")
                packet = self._recv_until(self.deadline)
                fields = self._parse_stop(packet)
                regs = self.read_registers()
                current = regs["PC"]
                again = self._watch_field(fields)
                if again is not None:
                    self._record_watch(current, regs, again)
                    continue
                name = self.breakpoint_names.get(current)
                if name in ("_panic", "panic_npx"):
                    self.stopped_cleanly = True
                    self.samples.append(
                        {
                            "kind": "panic",
                            "seq": len(self.samples),
                            "pc": current,
                            "symbol": name,
                        }
                    )
                    return True
                signal = fields.get("signal")
                if signal in ("05", "0d", None) or name is not None:
                    return False
                self.samples.append(
                    {
                        "kind": "exception",
                        "seq": len(self.samples),
                        "pc": current,
                        "signal": signal,
                        "regs": {
                            key: value
                            for key, value in regs.items()
                            if key in ("X00", "X01", "X19", "X30", "SP")
                        },
                    }
                )
                if self.exception_stops < 2:
                    self.exception_stops += 1
                    return False
                return True
        finally:
            try:
                if removed_wp is not None:
                    self._send(f"Z3,{removed_wp[0]:x},{removed_wp[1]:x}")
                if removed_bp is not None:
                    self._send(f"Z0,{removed_bp:x},4")
            except (ObservationIncomplete, OSError):
                pass

    def _open_process(self, cmd, filt):
        return subprocess.Popen(
            [*cmd, "-d", "cpu,nochain,int", "-dfilter", filt],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def _open_socket(self, deadline):
        last_error = None
        while time.monotonic() < deadline:
            try:
                return socket.create_connection(("127.0.0.1", self.port), timeout=0.5)
            except OSError as exc:
                last_error = exc
                time.sleep(0.05)
        raise ObservationIncomplete("gdbstub connection failed") from last_error

    def _interrupt(self):
        if self.sock is None:
            return
        try:
            self.sock.sendall(b"\x03")
        except OSError:
            pass

    def capture(
        self, cmd, watch, seconds, *, through_faults=False, tolerant=False, status=None
    ):
        info = status if status is not None else {}
        info.update(
            {
                "mode": "observe",
                "total_limit_seconds": seconds,
                "after_entry_limit_seconds": seconds,
                "timed_out": False,
                "entry_timed_out": False,
                "trace_limit": False,
                "observer_interrupted": None,
                "started": False,
                "elapsed_seconds": None,
            }
        )
        self.watch = dict(watch)
        self.samples = []
        self.packets = []
        self.stopped_cleanly = False
        self.exception_stops = 0
        self.buffer = b""
        watch = self.watch
        filt = ",".join(hex(pc) + "+4" for pc in watch)
        started_at = time.monotonic()
        deadline = started_at + seconds
        self.deadline = deadline
        serial, trace = bytearray(), bytearray()
        lock = threading.Lock()
        stop_reading = threading.Event()
        state = {"limit": False}
        marker_address = next((k for k, v in watch.items() if v == "__start"), None)
        marker = (
            f" PC={marker_address:016x} ".encode()
            if marker_address is not None
            else None
        )
        proc = None
        sock = None
        interrupted = None
        timed_out = False
        started = False
        threads = []
        try:
            proc = self._open_process(cmd, filt)

            def drain(stream, target):
                try:
                    while not stop_reading.is_set():
                        data = (
                            stream.read1(65536)
                            if hasattr(stream, "read1")
                            else stream.read(4096)
                        )
                        if not data:
                            break
                        with lock:
                            if len(serial) + len(trace) + len(data) > (8 << 20):
                                state["limit"] = True
                                stop_reading.set()
                                break
                            target.extend(data)
                except (OSError, ValueError):
                    pass

            threads = [
                threading.Thread(target=drain, args=(proc.stdout, serial), daemon=True),
                threading.Thread(target=drain, args=(proc.stderr, trace), daemon=True),
            ]
            for thread in threads:
                thread.start()
            sock = self._open_socket(min(deadline, started_at + self.connect_timeout))
            self.sock = sock
            self.handshake()
            self.set_breakpoints(watch)
            self.set_read_watchpoints()
            self._send_only("c")
            while True:
                if time.monotonic() >= deadline:
                    timed_out = True
                    self._interrupt()
                    break
                if state["limit"]:
                    break
                with lock:
                    snapshot = bytes(trace) + bytes(serial)
                if marker is not None and marker in snapshot:
                    started = True
                    info["started"] = True
                try:
                    packet = self._recv_until(deadline)
                except TimeoutError:
                    timed_out = True
                    self._interrupt()
                    break
                action, pc, watch_address = self._handle_stop(packet, deadline)
                if action == "stop":
                    break
                if action == "step" and self._step_over(pc, watch_address):
                    break
                self._send_only("c")
        except (ObservationIncomplete, OSError) as exc:
            interrupted = str(exc) or exc.__class__.__name__
        except TimeoutError:
            timed_out = True
        finally:
            stop_reading.set()
            if self.sock is not None:
                try:
                    self._send_only("D")
                except (ObservationIncomplete, OSError):
                    pass
                try:
                    self.sock.close()
                except OSError:
                    pass
                self.sock = None
            if proc is not None:
                if proc.poll() is None:
                    proc.kill()
                try:
                    proc.wait(timeout=5)
                except (OSError, subprocess.SubprocessError):
                    pass
            for thread in threads:
                thread.join(timeout=2)
            if proc is not None:
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except (OSError, ValueError):
                            pass
            self.deadline = None
        elapsed = round(time.monotonic() - started_at, 3)
        info["elapsed_seconds"] = elapsed
        info["timed_out"] = timed_out
        info["trace_limit"] = state["limit"]
        if marker is not None and marker not in bytes(trace):
            info["entry_timed_out"] = True
        if interrupted:
            info["observer_interrupted"] = interrupted
        if interrupted and not tolerant:
            raise ObservationIncomplete(interrupted)
        complete = bool(
            interrupted is None
            and not timed_out
            and not state["limit"]
            and started
            and self.stopped_cleanly
        )
        window = {
            "start": "reset" if started else None,
            "end": "panic"
            if self.stopped_cleanly
            else (
                "timeout"
                if timed_out
                else ("interrupted" if interrupted else "incomplete")
            ),
            "complete": complete,
            "gaps": [] if complete else ["observation window incomplete"],
        }
        self.raw = {
            "read_only": True,
            "guest_writes": [],
            "instrumentation": "gdbstub-breakpoint-watchpoint",
            "window": window,
            "samples": list(self.samples),
            "timed_out": timed_out,
            "interrupted": interrupted,
            "trace_limit": state["limit"],
            "time_limit_seconds": seconds,
            "elapsed_seconds": elapsed,
            "packets": sorted(set(self.packets)),
        }
        serial_text = boot.clean(bytes(serial))
        trace_bytes = bytes(trace)
        if marker is not None and marker in trace_bytes:
            trace_bytes = trace_bytes[trace_bytes.find(marker) :]
        return serial_text, trace_bytes.decode("ascii", "replace"), self.raw


def fault_rules_for(manifest, member_path, binary, sy):
    """Resolve the fault rules and the interface source before any launch.

    BR-14: the fault anchors resolved from the fixed cache by
    ``image4_collection.prepare`` and the return code probe supply the rules;
    the legacy member-symbol resolver is never used for production anchors.
    """
    del member_path, binary, sy
    checkpoints = manifest.get("checkpoints") or {}
    amfi = checkpoints.get("__amfi_interface__")
    if not isinstance(amfi, int) or isinstance(amfi, bool):
        raise layout.InputInvalid("missing-interface-source")
    probe = manifest.get("return_abi")
    if not isinstance(probe, dict):
        raise layout.InputInvalid("abi-invalid: return ABI probe missing")
    anchors = manifest.get("fault_anchors")
    if not isinstance(anchors, dict) or not anchors:
        raise layout.InputInvalid("range-invalid: fault anchors missing")
    try:
        return boot_evidence.resolve_rules_from_anchors(probe, anchors)
    except ValueError as exc:
        raise layout.InputInvalid(str(exc)) from None


def _fault_regs(rows):
    return next(
        (regs for name, regs, _pos in reversed(rows) if name.startswith("vector-")), {}
    )


def _opcode_at(binary, address):
    relative = address - VA
    if 0 <= relative and relative + 4 <= len(binary):
        return int.from_bytes(binary[relative : relative + 4], "little")
    return None


def _load_run_meta(manifest, bundle):
    member_entry = next(f for f in manifest["files"] if f["role"] == "member")
    collection_entry = next(f for f in manifest["files"] if f["role"] == "collection")
    return (
        Path(bundle) / member_entry["relative_name"],
        (Path(bundle) / collection_entry["relative_name"]).read_bytes(),
    )


def _build_run(
    run_id,
    manifest,
    binary,
    watch,
    sy,
    meta,
    serial,
    trace,
    status,
    observe,
    observer,
    launch_error,
    interface,
    work,
    fault_rules=None,
):
    mode = "observed" if observe else "normal"
    symbols = manifest.get("symbols") or {}
    environment = manifest["environment"]
    rows = []
    if serial and trace:
        try:
            rows, _args = boot.read_frames(serial, trace, watch, sy)
        except ValueError:
            rows = []
    full_rows = rows
    row_names = [name for name, _regs, _pos in full_rows]
    cut = next(
        (
            index + 1
            for index, (name, _regs, _pos) in enumerate(full_rows)
            if name in ("_panic", "panic_npx")
        ),
        len(full_rows),
    )
    rows = full_rows[:cut]
    fault = image4_boot.fault_details(trace, rows) if trace else None
    summary = None
    stop_reason = None
    had_panic_row = "_panic" in row_names or "panic_npx" in row_names
    unclassified_only = False
    if had_panic_row:
        try:
            summary = image4_boot.summarize(
                full_rows,
                watch,
                binary,
                interface,
                meta,
                trace,
                fault_rules=fault_rules,
            )
            stop_reason = summary["stop"]
        except ValueError as exc:
            unclassified_only = "unclassified" in str(exc)
            stop_reason = None
    if (
        stop_reason is None
        and isinstance(fault, dict)
        and (not had_panic_row or unclassified_only)
    ):
        if fault_rules is None:
            expected = symbols.get(layout.SEARCH_SYMBOL)
            if (
                isinstance(expected, int)
                and fault["elr"] - VA == expected + layout.FAULT_OFFSET
                and fault["esr"] == layout.FAULT_ESR
            ):
                stop_reason = "static-cache-search-fault"
        else:
            attributed = boot_evidence.attribute_fault(
                {
                    **fault,
                    "opcode": _opcode_at(binary, fault["elr"])
                    if isinstance(fault.get("elr"), int)
                    else None,
                    "regs": _fault_regs(rows),
                },
                fault_rules,
                list(row_names),
            )
            if (
                attributed["known_site"]
                and attributed["category"] == "static-cache-search-fault"
            ):
                stop_reason = "static-cache-search-fault"
    if stop_reason is None and had_panic_row:
        stop_reason = "unclassified"
    trace_info = (
        trace_events(rows, watch, binary, sy, meta, manifest, symbols)
        if rows
        else {"events": [], "results": {}, "pending": None, "registered": {}}
    )
    raw = observer.raw if observe and observer is not None else None
    sample_events = observer_events(raw) if raw is not None else []
    samples = (raw.get("samples") if raw is not None else None) or []
    stop_list = stop_events(stop_reason, fault, rows, binary, symbols) if rows else []
    if (
        observe
        and not any(event.get("kind") == "panic" for event in stop_list)
        and any(sample.get("kind") == "panic" for sample in samples)
    ):
        stop_list.append(
            {
                "kind": "panic",
                "symbol": "_panic",
                "offset": None,
                "esr": None,
                "old_fault": False,
                "return_value": None,
                "caller_ok": None,
                "arg_ok": None,
                "reason": "gdbstub-panic",
            }
        )
    events = list(trace_info["events"]) + sample_events + stop_list
    for index, event in enumerate(events):
        event["seq"] = index
    sample_seq = {}
    cursor = len(trace_info["events"])
    for sample in samples:
        if cursor < len(trace_info["events"]) + len(sample_events):
            sample_seq[id(sample)] = cursor
            cursor += 1
    results = dict(trace_info["results"])
    if summary is not None:
        results.update(summary["results"])
    window_complete = bool(
        status.get("started")
        and not status.get("timed_out")
        and not status.get("entry_timed_out")
        and not status.get("trace_limit")
        and not launch_error
        and rows
    )
    observation = None
    in_bounds = None
    if observe:
        if raw is not None:
            fault_seq = None
            for event in events:
                if event.get("kind") in ("exception", "panic"):
                    fault_seq = event["seq"]
                    break
            branch_complete = (
                window_complete
                and any(
                    event.get("symbol") == "_load_static_trust_cache"
                    for event in events
                )
                and any(event.get("symbol") == layout.SEARCH_SYMBOL for event in events)
            )
            observation, in_bounds = observation_evidence(
                manifest,
                raw,
                sample_seq,
                fault,
                rows,
                binary,
                fault_seq,
                len(events),
                branch_complete,
            )
            window_complete = window_complete and bool(
                observation.get("window_complete")
            )
            for event in events:
                if event.get("kind") == "exception":
                    event["in_bounds"] = in_bounds
        else:
            observation = {
                "read_only": False,
                "guest_writes": [],
                "instrumentation": "gdbstub-breakpoint-watchpoint",
                "window": {
                    "start": None,
                    "end": "incomplete",
                    "complete": False,
                    "gaps": ["observation window incomplete"],
                },
                "coverage": {
                    "start_seq": 0,
                    "end_seq": max(0, len(events) - 1),
                    "branch_paths": [],
                    "accesses": [],
                    "gaps": ["observation window incomplete"],
                    "truncated": True,
                },
                "window_complete": False,
            }
    trace_sha = layout.sha256_hex(trace.encode())
    trace_manifest = {
        "run_id": run_id,
        "group": manifest["group"],
        "bundle_sha256": manifest["manifest_sha256"],
        "collection_sha256": manifest["collection"]["sha256"],
        "member_sha256": manifest["members"]["member_sha256"],
        "amfi_sha256": manifest["amfi_range"]["assembled_sha256"],
        "input_sha256": manifest["inputs"]["input_sha256"],
        "qemu": environment["qemu"],
        "efi_sha256": environment["efi_sha256"],
        "loader_sha256": environment["loader_sha256"],
        "args": environment["args"],
        "cache_sha256": environment["cache_sha256"],
        "adt_canonical_sha256": environment["adt_canonical_sha256"],
        "trace_sha256": trace_sha,
        "trace_ref": f"trace-{run_id}-{trace_sha[:12]}",
        "observation_switch": "observe" if observe else "normal",
        "window_complete": window_complete,
    }
    timed_out = bool(status.get("timed_out") or status.get("entry_timed_out"))
    timing = {
        "mode": mode,
        "total_limit_seconds": status.get(
            "total_limit_seconds", OBSERVE_TIMEOUT if observe else NORMAL_TIMEOUT
        ),
        "after_entry_limit_seconds": status.get(
            "after_entry_limit_seconds",
            OBSERVE_TIMEOUT if observe else NORMAL_AFTER_ENTRY,
        ),
        "started": bool(status.get("started")),
        "elapsed_seconds": status.get("elapsed_seconds"),
        "timed_out": timed_out,
        "trace_limit": bool(status.get("trace_limit")),
        "early_exit": bool(status.get("early_exit")),
        "launch_error": launch_error,
    }
    query_reached = any(
        event.get("symbol") == layout.SEARCH_SYMBOL and event.get("kind") == "entry"
        for event in events
    )
    old_fault = bool(
        stop_reason == "static-cache-search-fault"
        or any(
            event.get("kind") == "exception" and event.get("old_access") is True
            for event in events
        )
    )
    last_success = None
    for event in reversed(events):
        if event.get("kind") in (
            "module_return",
            "return",
            "entry",
            "outer_return",
        ):
            last_success = {"symbol": event.get("symbol"), "seq": event.get("seq")}
            break
    conflicts = bool(
        launch_error
        or status.get("trace_limit")
        or status.get("early_exit")
        or (observe and raw is not None and raw.get("interrupted"))
    )
    run = {
        "run_id": run_id,
        "process_launch_id": layout.sha256_hex(os.urandom(16)),
        "fresh_process": launch_error is None,
        "fresh_nvram": launch_error is None,
        "trace_ref": trace_manifest["trace_ref"],
        "trace_manifest": trace_manifest,
        "events": events,
        "callbacks": [
            {"bundle": bundle_id, "return_value": results.get(bundle_id)}
            for bundle_id in meta["extensions"]
        ],
        "modules": [
            {"bundle": bundle_id, "return_value": results.get(bundle_id)}
            for bundle_id in meta["extensions"]
        ],
        "last_success": last_success,
        "query_reached": query_reached,
        "passed_old_site": query_reached and not old_fault,
        "old_fault": old_fault,
        "static_entered": any(
            event.get("symbol") == "_load_static_trust_cache"
            and event.get("kind") == "entry"
            for event in events
        ),
        "static_returned": any(event.get("kind") == "outer_return" for event in events),
        "cache": layout.cache_source(work),
        "timing": timing,
        "timed_out": timed_out,
        "conflicts": conflicts,
    }
    if events:
        classified = classify_stop(run)
        run["stop_class"] = classified["stop_class"]
        run["first_stop"] = classified["first_stop"]
        run["next_stop"] = classified["next_stop"]
        run["target_tc_return"] = classified["target_tc_return"]
        run["target_tc_return_scope"] = "amfi-extension-start"
        run["outer_returned"] = classified["outer_returned"]
        run["registered_only"] = classified["registered_only"]
    else:
        run["stop_class"] = "timeout" if timed_out and not conflicts else "unclassified"
        run["first_stop"] = None
        run["next_stop"] = None
        run["target_tc_return"] = None
        run["target_tc_return_scope"] = "amfi-extension-start"
        run["outer_returned"] = False
        run["registered_only"] = False
    if observe:
        run["observation"] = observation
    return run


def boot_runs(bundle, work, prelink, cache, observe, repeat, efi=None):
    if repeat < 2:
        raise ValueError("--repeat must be at least 2 for independent cold boots")
    manifest, _ = layout.verify_bundle(bundle)
    gate = _gate("boot", work, prelink, cache, efi)
    if gate["status"] != "ready":
        gate.update(
            {
                "kind": "trustcache_runs",
                "mode": "observed" if observe else "normal",
                "group": manifest.get("group"),
                "runs": [],
                "bundle_sha256": manifest["manifest_sha256"],
            }
        )
        return gate
    if observe not in (False, True):
        raise ValueError("invalid observation flag")
    mode = "observed" if observe else "normal"
    record = {
        "schema_version": SCHEMA,
        "kind": "trustcache_runs",
        "mode": mode,
        "group": manifest["group"],
        "base_sha": manifest.get("base_sha"),
        "experiment_sha": layout.experiment_sha(),
        "stage": "boot",
        "status": "not-run",
        "exit_code": layout.EXIT_NOT_RUN,
        "reason": None,
        "environment": layout.environment_record(),
        "inputs": {"bundle_manifest_sha256": manifest["manifest_sha256"]},
        "unverified": [],
        "bundle_sha256": manifest["manifest_sha256"],
        "runs": [],
        "time_limits": {
            "mode": mode,
            "per_run_seconds": OBSERVE_TIMEOUT if observe else NORMAL_TIMEOUT,
            "after_entry_seconds": OBSERVE_TIMEOUT if observe else NORMAL_AFTER_ENTRY,
        },
    }
    if observe:
        record["unverified"].append(
            "read-only gdbstub observer transport is implemented but not verified "
            "without the delivered inputs"
        )
    member_path, binary = _load_run_meta(manifest, bundle)
    sy, info = boot.identify(member_path, "chained", extra=KERNEL_SYMBOLS)
    if info["sha256"] != manifest["members"]["member_sha256"]:
        raise layout.InputInvalid("bundle member digest mismatch")
    rules = fault_rules_for(manifest, member_path, binary, sy)
    meta = {
        "extensions": manifest["collection"]["extensions"],
        "early_amfi": manifest["collection"].get("early_amfi", True),
        "amfi_interface_rel": manifest["checkpoints"]["__amfi_interface__"],
    }
    symbols = manifest.get("symbols") or {}
    points = {
        VA + offset: name
        for name, offset in manifest["checkpoints"].items()
        if isinstance(offset, int) and not name.startswith("__")
    }
    interface = VA + manifest["checkpoints"]["__interface__"]
    watch = image4_boot.checkpoints(sy, binary, points)
    extra_points = []
    search_offset = symbols.get(layout.SEARCH_SYMBOL)
    if isinstance(search_offset, int):
        extra_points.append((VA + search_offset, layout.SEARCH_SYMBOL))
    extra_points.extend(
        branch_return_sites(binary, sy, "_load_static_trust_cache", "outer.return")
    )
    for address, name in extra_points:
        if not isinstance(address, int):
            raise layout.InputInvalid("bad observation checkpoint address")
        if address in watch:
            if watch[address] == name:
                continue
            raise layout.InputInvalid("duplicate observation checkpoint")
        watch[address] = name
    props = image4_boot.bank(work)
    seconds = OBSERVE_TIMEOUT if observe else NORMAL_TIMEOUT
    runs = []
    for index in range(repeat):
        run_id = f"{manifest['group']}-{mode}-{index + 1}"
        run_observer = (
            GdbStubObserver(manifest, binary=binary, sy=sy, watch=watch, meta=meta)
            if observe
            else None
        )
        status = {
            "total_limit_seconds": seconds,
            "after_entry_limit_seconds": (
                OBSERVE_TIMEOUT if observe else NORMAL_AFTER_ENTRY
            ),
            "mode": mode,
        }
        launch_error = None
        try:
            serial, trace, _env = boot.launch(
                work,
                "scaled",
                binary,
                watch,
                seconds,
                adt_extra=lambda data: image4_boot.extend_tree(data, "model", props),
                through_faults=True,
                observe=run_observer,
                tolerant=True,
                status=status,
            )
        except layout.InputInvalid:
            raise
        except ValueError as exc:
            serial, trace = "", ""
            launch_error = str(exc) or exc.__class__.__name__
        runs.append(
            _build_run(
                run_id,
                manifest,
                binary,
                watch,
                sy,
                meta,
                serial,
                trace,
                status,
                observe,
                run_observer,
                launch_error,
                interface,
                work,
                rules,
            )
        )
    launch_errors = [
        run["timing"]["launch_error"]
        for run in runs
        if run["timing"].get("launch_error")
    ]
    if launch_errors:
        record.update(
            {
                "status": "error",
                "exit_code": layout.EXIT_INTERNAL,
                "reason": "; ".join(launch_errors),
                "runs": runs,
            }
        )
    else:
        record.update(
            {
                "status": "ok",
                "exit_code": layout.EXIT_OK,
                "runs": runs,
            }
        )
    return record


def normal_ref(path, result):
    """Bind an observed record to the sibling normal baseline record."""
    baseline = Path(path).parent / "baseline.json"
    if not baseline.is_file():
        return None
    raw = baseline.read_bytes()
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if (
        not isinstance(data, dict)
        or data.get("kind") != "trustcache_runs"
        or data.get("mode") != "normal"
        or data.get("bundle_sha256") != result.get("bundle_sha256")
        or not isinstance(data.get("runs"), list)
        or not data["runs"]
    ):
        return None
    run_ids = [run.get("run_id") for run in data["runs"]]
    if any(not isinstance(run_id, str) or not run_id for run_id in run_ids):
        return None
    return {
        "file": "baseline.json",
        "sha256": layout.sha256_hex(raw),
        "bundle_sha256": result.get("bundle_sha256"),
        "run_ids": run_ids,
    }


def compare(
    origin,
    parity,
    baseline,
    observed,
    rebuild,
    shift,
    reserve,
):
    return layout.compare(origin, parity, baseline, observed, rebuild, shift, reserve)


def _cli_error(message):
    print(message, file=sys.stderr)
    return layout.EXIT_NOT_RUN


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build_p = sub.add_parser("build")
    build_p.add_argument(
        "--group", choices=("baseline", "rebuild", "shift", "reserve"), required=True
    )
    build_p.add_argument("--work", type=Path, required=True)
    build_p.add_argument("--prelink", type=Path, required=True)
    build_p.add_argument("--cache", type=Path, required=True)
    build_p.add_argument("--bundle", type=Path, required=True)
    build_p.add_argument("--from", dest="from_bundle", type=Path)
    build_p.add_argument("--origin", type=Path)
    boot_p = sub.add_parser("boot")
    boot_p.add_argument("--bundle", type=Path, required=True)
    boot_p.add_argument("--work", type=Path, required=True)
    boot_p.add_argument("--prelink", type=Path)
    boot_p.add_argument("--cache", type=Path)
    boot_p.add_argument("--observe", action="store_true")
    boot_p.add_argument("--repeat", type=int, default=2)
    boot_p.add_argument("--json", type=Path, required=True)
    compare_p = sub.add_parser("compare")
    for name in (
        "origin",
        "parity",
        "baseline",
        "observed",
        "rebuild",
        "shift",
        "reserve",
    ):
        compare_p.add_argument("--" + name, type=Path, required=True)
    compare_p.add_argument("--json", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            try:
                result = build(
                    args.group,
                    args.work,
                    args.prelink,
                    args.cache,
                    args.bundle,
                    args.from_bundle,
                    args.origin,
                )
            except layout.InputInvalid as exc:
                result = {
                    "schema_version": SCHEMA,
                    "base_sha": None,
                    "experiment_sha": layout.experiment_sha(),
                    "stage": "build",
                    "group": args.group,
                    "status": "not-run",
                    "exit_code": layout.EXIT_NOT_RUN,
                    "reason": str(exc),
                    "environment": layout.environment_record(),
                    "inputs": {},
                    "unverified": [],
                }
            print(json.dumps(result, ensure_ascii=False))
            return result["exit_code"]
        if args.command == "boot":
            try:
                if args.prelink is None or args.cache is None:
                    raise layout.InputInvalid(
                        "boot requires --work, --prelink and --cache"
                    )
                result = boot_runs(
                    args.bundle,
                    args.work,
                    args.prelink,
                    args.cache,
                    args.observe,
                    args.repeat,
                )
            except layout.InputInvalid as exc:
                result = {
                    "schema_version": SCHEMA,
                    "base_sha": None,
                    "experiment_sha": layout.experiment_sha(),
                    "kind": "trustcache_runs",
                    "stage": "boot",
                    "mode": "observed" if args.observe else "normal",
                    "group": None,
                    "status": "not-run",
                    "exit_code": layout.EXIT_NOT_RUN,
                    "reason": str(exc),
                    "environment": layout.environment_record(),
                    "inputs": {},
                    "unverified": [],
                    "runs": [],
                }
            if args.observe and result.get("status") == "ok":
                ref = normal_ref(args.json, result)
                if ref is not None:
                    result["normal_ref"] = ref
            layout.write_json_new(args.json, result)
            return result["exit_code"]
        result = compare(
            args.origin,
            args.parity,
            args.baseline,
            args.observed,
            args.rebuild,
            args.shift,
            args.reserve,
        )
        layout.write_json_new(args.json, result)
        return result["exit_code"]
    except ValueError as exc:
        return (
            layout.EXIT_USAGE
            if isinstance(exc, ValueError) and not isinstance(exc, layout.InputInvalid)
            else _cli_error(str(exc))
        )


if __name__ == "__main__":
    sys.exit(main())
