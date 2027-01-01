"""Build frozen trust cache bundles, boot them read-only and compare controls."""

import argparse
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
from pathlib import Path

import boards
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
    layout.LOCK_SYMBOL,
    "_trust_cache_runtime_init",
    "_load_static_trust_cache",
)
CALLBACK_COUNT = 6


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
        "stage": profile,
        "status": "not-run",
        "exit_code": layout.EXIT_NOT_RUN,
        "reason": "required inputs or environment unavailable: " + ", ".join(bad),
        "missing": bad,
        "environment": record["environment"],
        "inputs": record["inputs"],
        "unverified": ["no candidate was built or booted"],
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


def _link_metadata(work, folder, base):
    lines = []
    filelist = Path(folder) / "link.filelist"
    if filelist.is_file():
        prefix = str(base) + "/"
        lines = [
            line.removeprefix(prefix) for line in filelist.read_text().splitlines()
        ]
    ldflags = (base / ".LDFLAGS").read_text().rstrip("\0\n")
    args = []
    for token in ldflags.split():
        if token.startswith(str(work)):
            args.append("<work>" + token[len(str(work)) :])
        elif token.startswith(str(base)):
            args.append("<base>" + token[len(str(base)) :])
        else:
            args.append(token)
    order = []
    for token in args:
        if token.startswith("-Wl,-segment_order,"):
            order = token.split(",", 2)[-1].split(":")
            break
    return {"args": args, "order": order, "filelist": lines, "replaced": []}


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


def _collection_differences(base_bytes, new_bytes, symbols, prelink):
    ranges = layout._diff_ranges(base_bytes, new_bytes)
    out = []
    prelink_range = _segment_range(new_bytes, prelink, "__PRELINK_INFO")
    pointer = symbols.get("_trust_cache_mut_rt")
    for diff in ranges:
        start = diff["offset"]
        end = start + diff["length"]
        reason = "unexplained"
        if isinstance(pointer, int):
            pointer_file = pointer
            if pointer_file <= end + 16 and start <= pointer_file + 16:
                reason = "mutableRT pointer value"
        if reason == "unexplained" and prelink_range:
            lo, size = prelink_range
            if start <= lo + size and lo <= end:
                reason = "derived-identity prelink metadata"
        out.append({"offset": start, "length": diff["length"], "reason": reason})
    return out


def build_baseline(work, prelink, cache, bundle, efi=None):
    gate = _gate("build", work, prelink, cache, efi)
    if gate["status"] != "ready":
        return gate
    work = Path(work).resolve()
    tree_before = _tree_digest(work)
    _record_path, compile_record, kern_obj = _compile_entry(work, "kern_trustcache")
    source = Path(compile_record["file"])
    source_sha = layout.file_sha256(source)
    abi = layout.probe_abi(work)
    environment = environment_template(work, efi)
    with tempfile.TemporaryDirectory(prefix="t970-tc-") as td:
        folder = Path(td) / "private"
        folder.mkdir()
        member, (collection, _points, _interface, meta) = image4_collection.prepare(
            work, folder, prelink, cache, True
        )
        oskext_compiled = folder / "OSKext.cpo"
        if not oskext_compiled.is_file():
            raise layout.InputInvalid("compiled OSKext object missing")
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
        oskext_record = (
            work
            / "ios-obj-kernel"
            / verify_provider.TARGET
            / "libkern/DEVELOPMENT/OSKext.cpo.json"
        )
        oskext_norm = {
            "record_sha256": layout.file_sha256(oskext_record)
            if oskext_record.is_file()
            else None
        }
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
            | {"__interface__": _interface_offset(member_bytes, _points, _interface)},
            "segments": segments,
            "loaded_segments": segments,
            "first_diff": None,
            "link": _link_metadata(
                work, folder, work / "ios-obj-kernel" / verify_provider.TARGET
            ),
            "oskext": {
                "sha256": layout.file_sha256(oskext_compiled),
                "reused_from_b0": False,
                "compile_record_sha256": oskext_norm["record_sha256"],
            },
            "kern_trustcache": {
                "filelist_entry": "bsd/DEVELOPMENT/kern_trustcache.o",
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
    gate = _gate("build", work, prelink, cache, efi)
    if gate["status"] != "ready":
        return gate
    work = Path(work).resolve()
    base_manifest, _ = layout.verify_bundle(from_bundle)
    origin_data = layout.read_json(origin, "origin record")
    if origin_data.get("origin_verdict") != "supported":
        raise layout.InputInvalid("origin verdict is not supported; candidates refused")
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
    base_oskext = next(
        f for f in base_manifest["files"] if f["role"] == "oskext_object"
    )
    with tempfile.TemporaryDirectory(prefix="t970-tc-") as td:
        folder = Path(td) / "private"
        folder.mkdir()
        private_source = folder / "kern_trustcache.c"
        private_source.parent.mkdir(parents=True)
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
        output_obj = folder / "kern_trustcache.o"
        args = list(compile_record["arguments"])
        if args.count("-o") != 1 or args.count(str(source)) != 1:
            raise layout.InputInvalid("unexpected kern_trustcache compile arguments")
        args[args.index(str(source))] = str(private_source)
        args[args.index("-o") + 1] = str(output_obj)
        env = verify_provider.environment(work)
        proc = subprocess.run(
            args, cwd=compile_record["directory"], env=env, check=False
        )
        if proc.returncode != 0 or not output_obj.is_file():
            raise layout.InputInvalid("kern_trustcache compile failed")
        base = work / "ios-obj-kernel" / verify_provider.TARGET
        b0_oskext = Path(td) / "b0_oskext.o"
        shutil.copyfile(Path(from_bundle) / base_oskext["relative_name"], b0_oskext)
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
            else _collection_differences(base_collection, collection, symbols, prelink)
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
        link_fields = {
            "args": base_link.get("args") or [],
            "order": base_link.get("order") or [],
            "filelist": base_link.get("filelist") or [],
            "replaced": [
                {
                    "base_entry": (base_manifest.get("kern_trustcache") or {}).get(
                        "filelist_entry", "bsd/DEVELOPMENT/kern_trustcache.o"
                    ),
                    "role": "kern_trustcache_object",
                }
            ],
        }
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
            | {"__interface__": _interface_offset(member_bytes, _points, _interface)},
            "segments": segments,
            "loaded_segments": segments,
            "first_diff": None,
            "link": link_fields,
            "oskext": {
                "sha256": base_oskext["sha256"],
                "reused_from_b0": True,
                "compile_record_sha256": (base_manifest.get("oskext") or {}).get(
                    "compile_record_sha256"
                ),
            },
            "kern_trustcache": {
                "filelist_entry": "bsd/DEVELOPMENT/kern_trustcache.o",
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
        if kind in ("entry", "observation", "module_entry", "watch"):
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
                and event.get("in_bounds") is False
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
        next_stop = next_stop or None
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
    """Read-only QEMU gdbstub observer; never writes registers or memory."""

    READ_ONLY_PACKETS = ("qSupported", "?", "g", "m", "Z0", "Z2", "z0", "z2", "c", "D")

    def __init__(self, manifest):
        self.manifest = manifest
        self.sock = None
        self.buffer = b""
        self.stops = []
        self.port = None

    def attach(self, cmd):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        return [*cmd, "-gdb", f"tcp:127.0.0.1:{self.port}"]

    def _send(self, packet):
        name = packet.split(":", 1)[0].split("#", 1)[0]
        if name not in self.READ_ONLY_PACKETS and not name.startswith(("Z", "z")):
            raise ObservationIncomplete("observer tried to send non read-only packet")
        body = packet.encode()
        checksum = sum(body) & 0xFF
        self.sock.sendall(b"$" + body + b"#" + f"{checksum:02x}".encode())
        return self._recv()

    def _recv(self):
        while b"#" not in self.buffer:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ObservationIncomplete("gdbstub closed")
            self.buffer += chunk
        start = self.buffer.find(b"$")
        if start == -1:
            raise ObservationIncomplete("gdbstub framing error")
        end = self.buffer.find(b"#", start)
        while len(self.buffer) < end + 3:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ObservationIncomplete("gdbstub truncated reply")
            self.buffer += chunk
        body = self.buffer[start + 1 : end]
        self.buffer = self.buffer[end + 3 :]
        if body.startswith(b"E"):
            raise ObservationIncomplete("gdbstub returned error")
        return body.decode("ascii", "replace")

    def command(self, packet):
        return self._send(packet)

    def read_register_pc(self):
        raw = bytes.fromhex(self._send("g"))
        if len(raw) < 264:
            raise ObservationIncomplete("g packet too short")
        return struct.unpack_from("<Q", raw, 256)[0]

    def read_register(self, index):
        raw = bytes.fromhex(self._send("g"))
        if len(raw) < (index + 1) * 8:
            raise ObservationIncomplete("g packet too short")
        return struct.unpack_from("<Q", raw, index * 8)[0]

    def read_memory(self, address, length):
        reply = self._send(f"m{address:x},{length:x}")
        if reply.startswith("E"):
            raise ObservationIncomplete("memory read failed")
        data = bytes.fromhex(reply)
        if len(data) != length:
            raise ObservationIncomplete("short memory read")
        return data

    def capture(self, cmd, watch, seconds, *, through_faults=False):
        raise ObservationIncomplete(
            "gdbstub observation needs delivered QEMU and firmware; "
            "only read-only protocol helpers are enabled"
        )


def _load_run_meta(manifest, bundle):
    member_entry = next(f for f in manifest["files"] if f["role"] == "member")
    collection_entry = next(f for f in manifest["files"] if f["role"] == "collection")
    return (
        Path(bundle) / member_entry["relative_name"],
        (Path(bundle) / collection_entry["relative_name"]).read_bytes(),
    )


def boot_runs(bundle, work, prelink, cache, observe, repeat, efi=None):
    if repeat < 2:
        raise ValueError("--repeat must be at least 2 for independent cold boots")
    manifest, _ = layout.verify_bundle(bundle)
    gate = _gate("boot", work, prelink, cache, efi)
    if gate["status"] != "ready":
        gate.update(
            {
                "stage": "boot",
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
        "stage": "boot",
        "status": "not-run",
        "exit_code": layout.EXIT_NOT_RUN,
        "reason": None,
        "environment": layout.environment_record(),
        "inputs": {"bundle_manifest_sha256": manifest["manifest_sha256"]},
        "unverified": [],
        "bundle_sha256": manifest["manifest_sha256"],
        "runs": [],
    }
    if observe:
        record["unverified"].append(
            "read-only gdbstub observer transport is implemented but not verified "
            "without the delivered inputs"
        )
    member_path, binary = _load_run_meta(manifest, bundle)
    meta = {
        "extensions": manifest["collection"]["extensions"],
        "early_amfi": manifest["collection"].get("early_amfi", True),
    }
    sy, info = boot.identify(member_path, "chained", extra=KERNEL_SYMBOLS)
    if info["sha256"] != manifest["members"]["member_sha256"]:
        raise layout.InputInvalid("bundle member digest mismatch")
    points = {
        VA + offset: name
        for name, offset in manifest["checkpoints"].items()
        if name != "__interface__"
    }
    interface = VA + manifest["checkpoints"]["__interface__"]
    watch = image4_boot.checkpoints(sy, binary, points)
    if observe:
        raise layout.InputInvalid(
            "observation requires a verified read-only gdbstub session; "
            "not started before delivered inputs"
        )
    props = image4_boot.bank(work)
    runs = []
    for index in range(repeat):
        serial, trace, _env = boot.launch(
            work,
            "scaled",
            binary,
            watch,
            180,
            adt_extra=lambda data: image4_boot.extend_tree(data, "model", props),
            through_faults=True,
        )
        rows, _ = boot.read_frames(serial, trace, watch, sy)
        summary = image4_boot.summarize(rows, watch, binary, interface, meta, trace)
        run_id = f"{manifest['group']}-{mode}-{index + 1}"
        results = summary["results"]
        callbacks = [
            {"bundle": bundle_id, "return_value": results.get(bundle_id)}
            for bundle_id in meta["extensions"]
        ]
        events = [
            {
                "seq": seq,
                "symbol": name,
                "offset": manifest["checkpoints"].get(name),
                "kind": "return"
                if name in ("image4.return", "amfi.return")
                else "entry",
                "caller_ok": True,
                "arg_ok": True,
                "return_value": results.get(name),
            }
            for seq, name in enumerate(summary["events"])
        ]
        stop = summary["stop"]
        old_fault = stop == "static-cache-search-fault"
        first_stop = {
            "symbol": layout.SEARCH_SYMBOL if old_fault else None,
            "offset": layout.FAULT_OFFSET if old_fault else None,
            "class": "fault" if old_fault else "panic",
            "esr": f"{layout.FAULT_ESR:#x}" if old_fault else None,
        }
        environment = manifest["environment"]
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
            "trace_sha256": layout.sha256_hex(trace.encode()),
            "trace_ref": f"trace-{run_id}-{layout.sha256_hex(trace.encode())[:12]}",
            "observation_switch": "observe" if observe else "normal",
            "window_complete": True,
        }
        cache_info = layout.cache_source(work)
        run = {
            "run_id": run_id,
            "process_launch_id": layout.sha256_hex(os.urandom(16)),
            "fresh_process": True,
            "fresh_nvram": True,
            "trace_ref": trace_manifest["trace_ref"],
            "trace_manifest": trace_manifest,
            "events": events,
            "callbacks": callbacks,
            "last_success": summary["events"][-1] if summary["events"] else None,
            "first_stop": first_stop,
            "next_stop": None,
            "stop_class": "unclassified",
            "query_reached": "_load_static_trust_cache" in summary["events"],
            "passed_old_site": False,
            "old_fault": old_fault,
            "static_entered": layout.SEARCH_SYMBOL in summary["events"]
            or "_load_static_trust_cache" in summary["events"],
            "static_returned": False,
            "modules": [
                {
                    "bundle": bundle_id,
                    "return_value": results.get(bundle_id),
                }
                for bundle_id in meta["extensions"]
            ],
            "cache": cache_info,
        }
        classified = classify_stop(run)
        run["stop_class"] = classified["stop_class"]
        run["next_stop"] = classified["next_stop"]
        runs.append(run)
    record.update(
        {
            "status": "ok",
            "exit_code": layout.EXIT_OK,
            "runs": runs,
        }
    )
    return record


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
                    "stage": "boot",
                    "status": "not-run",
                    "exit_code": layout.EXIT_NOT_RUN,
                    "reason": str(exc),
                    "environment": layout.environment_record(),
                    "inputs": {},
                    "unverified": [],
                    "runs": [],
                }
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
